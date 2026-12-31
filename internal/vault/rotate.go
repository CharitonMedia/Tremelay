package vault

import (
	"bytes"
	"context"
	"crypto/subtle"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const (
	rotationPhaseStaged   = "staged"
	rotationPhaseRevoking = "revoking"
	rotationPhaseCleanup  = "cleanup"

	maxProviderNameLen = 64
	maxProviderRefLen  = 128
)

var (
	// ErrRotationFailed means a provider-assisted rotation step could not complete.
	// The text is fixed and does not include secrets, refs, URLs, or provider text.
	ErrRotationFailed = errors.New("credential rotation failed")
	// ErrRotationValidationFailed means the newly minted candidate failed independent
	// validation. Per Invariant 9, the old credential was not promoted over or revoked.
	ErrRotationValidationFailed = errors.New("replacement credential failed validation")
	// ErrRotationRevokeFailed means revoking a predecessor or unvalidated candidate
	// at the provider failed. The pending state remains durably recorded for resume.
	ErrRotationRevokeFailed = errors.New("provider credential revocation failed")
	// ErrRotationPending means a rotation is already pending for this credential.
	ErrRotationPending = errors.New("credential rotation already pending")
)

// RotationTarget carries non-secret metadata supplied to RotationProvider.Mint.
type RotationTarget struct {
	CredentialType string
	// ProviderRef is the provider's stable non-secret identifier for the current
	// active credential, or empty when the provider discovers it from currentSecret.
	ProviderRef string
	// ExpiresAt is an optional caller-requested expiry for the minted credential.
	ExpiresAt *time.Time
}

// MintedCredential is the overlapping replacement produced by RotationProvider.Mint.
// Secret is wiped by the vault session after sealing or upon rejection.
type MintedCredential struct {
	Secret         []byte
	ProviderRef    string
	PredecessorRef string
	ExpiresAt      *time.Time
}

// RotationProvider implements provider-specific overlap-safe credential rotation.
// Implementations MUST NOT log, store, or echo secrets in errors, and MUST send
// any outbound HTTP calls through RotationHTTPClient so Tremelay's SSRF, DNS
// pinning, proxy-refusal, and redirect-refusal defenses apply uniformly.
type RotationProvider interface {
	Name() string
	SupportsType(credType string) bool
	Mint(ctx context.Context, authSecret, currentSecret []byte, target RotationTarget) (MintedCredential, error)
	Validate(ctx context.Context, candidateSecret []byte, candidateRef string) error
	Revoke(ctx context.Context, authSecret []byte, ref string) error
}

// RotateOptions controls one provider-assisted rotation attempt.
type RotateOptions struct {
	// ProviderRef optionally pins the provider's non-secret identifier for the
	// current credential.
	ProviderRef string
	// AuthCredentialID optionally names another active credential in this vault
	// used to authenticate Mint and Revoke calls. Validate always uses the newly
	// minted candidate secret itself.
	AuthCredentialID string
	// ExpiresAt optionally requests an expiry for the replacement credential.
	ExpiresAt *time.Time
	// Resume continues an existing pending rotation (staged, revoking, or cleanup)
	// instead of minting a new replacement.
	Resume bool
}

// RotationInfo is secret-free rotation metadata exposed to the human control plane.
type RotationInfo struct {
	Provider       string     `json:"provider"`
	ProviderRef    string     `json:"provider_ref,omitempty"`
	PendingPhase   string     `json:"pending_phase,omitempty"`
	PendingStarted *time.Time `json:"pending_started,omitempty"`
	PendingRef     string     `json:"pending_ref,omitempty"`
}

// RotationResult is the secret-free outcome returned by rotation operations.
type RotationResult struct {
	Credential    Credential   `json:"credential"`
	SecretVersion uint64       `json:"secret_version"`
	Rotation      RotationInfo `json:"rotation"`
}

type rotationRecord struct {
	Provider    string           `json:"provider"`
	ProviderRef string           `json:"provider_ref,omitempty"`
	Pending     *pendingRotation `json:"pending,omitempty"`
}

type pendingRotation struct {
	Phase              string     `json:"phase"`
	AuthCredID         string     `json:"auth_cred_id,omitempty"`
	StartedAt          time.Time  `json:"started_at"`
	SourceGen          uint64     `json:"source_gen"`
	CandidateSecret    []byte     `json:"candidate_secret,omitempty"`
	CandidateRef       string     `json:"candidate_ref,omitempty"`
	CandidateExpiresAt *time.Time `json:"candidate_expires_at,omitempty"`
	PredecessorRef     string     `json:"predecessor_ref,omitempty"`
}

// RotationHTTPClient executes outbound HTTPS calls for a RotationProvider pinned
// to one canonical HTTPS origin under Tremelay's SSRF, DNS-pinning, proxy-refusal,
// and redirect-refusal controls (ADR 0005, 0006, 0025, 0037).
type RotationHTTPClient struct {
	session *Session
	origin  string
}

// NewRotationHTTPClient constructs an origin-pinned HTTPS client backed by s's
// resolver, dialer, and transport policy.
func (s *Session) NewRotationHTTPClient(origin string) (*RotationHTTPClient, error) {
	if s == nil {
		return nil, ErrInvalid
	}
	canon, err := canonicalRotationOrigin(origin)
	if err != nil {
		return nil, err
	}
	return &RotationHTTPClient{session: s, origin: canon}, nil
}

// Do sends one origin-pinned HTTPS request with bounded body reading, no proxy
// usage, and strict redirect refusal. Callers MUST wipe the returned body bytes
// after parsing if the response may contain secret material.
func (c *RotationHTTPClient) Do(ctx context.Context, method, path string, headers map[string]string, body []byte) (int, []byte, error) {
	if c == nil || c.session == nil {
		return 0, nil, ErrInvalid
	}
	switch method {
	case http.MethodGet, http.MethodPost, http.MethodDelete:
	default:
		return 0, nil, ErrInvalid
	}
	if !pathOK(path) {
		return 0, nil, ErrDeniedMalformed
	}
	target := c.origin + path
	_, host, port, class := classifyTarget(method, target)
	switch class {
	case targetSSRF:
		return 0, nil, ErrDeniedSSRF
	case targetOrigin:
		return 0, nil, ErrDeniedOrigin
	case targetMalformed:
		return 0, nil, ErrDeniedMalformed
	case targetOK:
	default:
		return 0, nil, ErrInvalid
	}
	if ctx == nil {
		ctx = context.Background()
	}
	reqCtx, cancel := context.WithTimeout(ctx, brokerTimeout)
	defer cancel()

	ips, lookupErr := c.session.lookupBroker(reqCtx, host)
	if lookupErr != nil || !publicIPs(ips) {
		return 0, nil, ErrDeniedDestination
	}
	pin := normalizeIP(ips[0])
	if !isPublicIP(pin) {
		return 0, nil, ErrDeniedDestination
	}

	var send io.Reader
	if len(body) > 0 {
		send = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(reqCtx, method, target, send)
	if err != nil || req.URL == nil || req.URL.String() != target || req.URL.User != nil {
		return 0, nil, ErrRotationFailed
	}
	for k, v := range headers {
		if k == "" || hasControl(k) || hasControl(v) || strings.ContainsAny(k, " \t:") {
			return 0, nil, ErrDeniedMalformed
		}
		req.Header.Set(k, v)
	}
	if req.Host != req.URL.Host || req.ContentLength != int64(len(body)) || len(req.TransferEncoding) != 0 {
		return 0, nil, ErrRotationFailed
	}
	defer req.Header.Del("Authorization")

	resp, err := c.session.roundTripInner(req, pin, port)
	if err != nil {
		if resp != nil && resp.Body != nil {
			discardBody(resp.Body)
		}
		if errors.Is(err, errRedirectRefused) {
			return 0, nil, ErrDeniedRedirect
		}
		if errors.Is(err, errDestination) {
			return 0, nil, ErrDeniedDestination
		}
		return 0, nil, ErrRotationFailed
	}
	if resp == nil {
		return 0, nil, ErrRotationFailed
	}
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		if resp.Body != nil {
			discardBody(resp.Body)
		}
		if bareRedirect(resp) {
			return 0, nil, ErrRotationFailed
		}
		return 0, nil, ErrDeniedRedirect
	}
	if bodyNotRedactable(resp.StatusCode, resp.Header) {
		if resp.Body != nil {
			discardBody(resp.Body)
		}
		return 0, nil, ErrRotationFailed
	}
	var respBody []byte
	if resp.Body != nil {
		var readErr error
		respBody, readErr = readLimited(resp.Body)
		_ = resp.Body.Close()
		if readErr != nil || len(respBody) > maxBrokerBody {
			wipe(respBody)
			return 0, nil, ErrRotationFailed
		}
	}
	return resp.StatusCode, respBody, nil
}

func canonicalRotationOrigin(origin string) (string, error) {
	if origin == "" || hasControl(origin) || strings.ContainsAny(origin, " \\@#%?*") {
		return "", ErrInvalid
	}
	u, err := url.Parse(origin)
	if err != nil || u == nil || u.Scheme == "" || u.Host == "" {
		return "", ErrInvalid
	}
	if specialDestination(u.Hostname()) {
		return "", ErrDeniedSSRF
	}
	if u.Scheme != "https" {
		return "", ErrDeniedOrigin
	}
	if u.Path != "" && u.Path != "/" {
		return "", ErrInvalid
	}
	uCopy := *u
	uCopy.Path = "/"
	host, port, built, ok := canonicalForm(&uCopy)
	if !ok {
		return "", ErrInvalid
	}
	want := strings.TrimSuffix(built, "/")
	if origin != want {
		return "", ErrInvalid
	}
	_ = host
	_ = port
	return want, nil
}

// RotateCredential runs or resumes overlap-safe provider-assisted credential
// rotation for credID (ADR 0037).
func (s *Session) RotateCredential(ctx context.Context, credID string, provider RotationProvider, opt RotateOptions) (RotationResult, error) {
	if err := s.begin(); err != nil {
		return RotationResult{}, err
	}
	defer s.end()
	if s.org != nil {
		return RotationResult{}, ErrDenied
	}
	return s.rotateCredentialLocked(ctx, credID, provider, opt)
}

func (s *Session) rotateCredentialLocked(ctx context.Context, credID string, provider RotationProvider, opt RotateOptions) (RotationResult, error) {
	if err := s.live(); err != nil {
		return RotationResult{}, err
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if safeID(credID) == "" || provider == nil || !validProviderName(provider.Name()) {
		return RotationResult{}, s.denyAction(actionRotate, ErrInvalid)
	}
	if opt.ProviderRef != "" && !validProviderRef(opt.ProviderRef) {
		return RotationResult{}, s.denyAction(actionRotate, ErrInvalid)
	}
	reqExp, err := optionalTime(opt.ExpiresAt)
	if err != nil {
		return RotationResult{}, s.denyAction(actionRotate, ErrInvalid)
	}
	idx := credIndex(s.creds, credID)
	if idx < 0 {
		return RotationResult{}, s.denyAction(actionRotate, ErrNotFound)
	}
	c := s.creds[idx]
	if c.Lifecycle.State != StateActive || !provider.SupportsType(c.Type) {
		return RotationResult{}, s.denyAction(actionRotate, ErrInvalid)
	}
	authCredID := opt.AuthCredentialID
	if authCredID == credID {
		authCredID = ""
	}
	if authCredID != "" {
		if safeID(authCredID) == "" {
			return RotationResult{}, s.denyAction(actionRotate, ErrInvalid)
		}
		ai := credIndex(s.creds, authCredID)
		if ai < 0 || s.creds[ai].Lifecycle.State != StateActive {
			return RotationResult{}, s.denyAction(actionRotate, ErrNotFound)
		}
	}

	if c.Rotation != nil && c.Rotation.Pending != nil {
		if !opt.Resume {
			return RotationResult{}, s.denyAction(actionRotate, ErrRotationPending)
		}
		if c.Rotation.Provider != provider.Name() {
			return RotationResult{}, s.denyAction(actionRotate, ErrInvalid)
		}
		if authCredID != "" && authCredID != c.Rotation.Pending.AuthCredID {
			return RotationResult{}, s.denyAction(actionRotate, ErrInvalid)
		}
		if c.Rotation.Pending.AuthCredID != "" {
			ai := credIndex(s.creds, c.Rotation.Pending.AuthCredID)
			if ai < 0 || s.creds[ai].Lifecycle.State != StateActive {
				return RotationResult{}, s.denyAction(actionRotate, ErrNotFound)
			}
		}
		return s.resumeRotationLocked(ctx, credID, provider)
	}
	if opt.Resume {
		return RotationResult{}, s.denyAction(actionRotate, ErrInvalid)
	}

	// Step 0: Audit rotation start BEFORE calling the provider.
	if err := s.commitRotateEvent(s.creds, auditEvent{
		Action:   actionRotate,
		Result:   resultAllowed,
		CredID:   c.ID,
		CredType: c.Type,
		CredGen:  c.Gen,
	}); err != nil {
		return RotationResult{}, err
	}

	targetRef := opt.ProviderRef
	if targetRef == "" && c.Rotation != nil && c.Rotation.Provider == provider.Name() {
		targetRef = c.Rotation.ProviderRef
	}
	expectedGen := c.Gen
	expectedUpdatedAt := c.Lifecycle.UpdatedAt
	currentSecret, ok := s.copySecret(c.ID)
	if !ok {
		return RotationResult{}, ErrNotFound
	}
	defer wipe(currentSecret)

	var authSecret []byte
	if authCredID != "" {
		authSecret, ok = s.copySecret(authCredID)
		if !ok {
			return RotationResult{}, ErrNotFound
		}
	} else {
		authSecret = append([]byte(nil), currentSecret...)
	}
	defer wipe(authSecret)

	var minted MintedCredential
	var mintErr error
	s.duringCallback(func() {
		minted, mintErr = provider.Mint(ctx, authSecret, currentSecret, RotationTarget{
			CredentialType: c.Type,
			ProviderRef:    targetRef,
			ExpiresAt:      cloneTime(reqExp),
		})
	})
	if len(minted.Secret) > 0 {
		defer wipe(minted.Secret)
	}
	if err := s.recheckAfterRotationCallback(credID, authCredID, expectedGen, expectedUpdatedAt, currentSecret, "", ""); err != nil {
		// Any failure before durable staging (concurrent Lock, conflict, stale
		// session, witness error, or IO failure) means minted will never be
		// recorded; attempt best-effort revocation using the retained auth copy
		// so we do not leave an untracked active token at the provider.
		if errors.Is(err, ErrDeniedMember) || errors.Is(err, ErrDeniedRole) || errors.Is(err, ErrDeniedAuthority) {
			// The only permitted post-denial provider call is system compensation
			// of a valid, distinct candidate just minted by this call, as in ADR
			// 0037 step 2. Never validate/promote it or revoke the predecessor.
			if mintErr == nil && validateMinted(minted, currentSecret, targetRef) == nil {
				s.compensateDeniedRotationMint(ctx, c, provider, authSecret, minted.ProviderRef)
			}
		} else if mintErr == nil && validProviderRef(minted.ProviderRef) && minted.ProviderRef != targetRef && minted.ProviderRef != minted.PredecessorRef {
			s.bestEffortRevoke(ctx, provider, authSecret, minted.ProviderRef)
		}
		if errors.Is(err, ErrConflict) {
			return RotationResult{}, s.failConflict(actionRotate, ErrConflict)
		}
		return RotationResult{}, err
	}
	if len(minted.Secret) > 0 {
		s.redactor.Add(minted.Secret)
	}
	if mintErr != nil {
		return RotationResult{}, s.auditRotateProviderFailure(c, mintErr, ErrRotationFailed)
	}
	if err := validateMinted(minted, currentSecret, targetRef); err != nil {
		return RotationResult{}, s.auditRotateProviderFailure(c, err, ErrRotationFailed)
	}
	candExp, err := optionalTime(minted.ExpiresAt)
	if err != nil {
		return RotationResult{}, s.auditRotateProviderFailure(c, ErrRotationFailed, ErrRotationFailed)
	}
	if s.rotateStepFault != nil {
		if err := s.rotateStepFault("before-stage"); err != nil {
			s.bestEffortRevoke(ctx, provider, authSecret, minted.ProviderRef)
			return RotationResult{}, err
		}
	}

	// Step 1: Durably stage the minted candidate BEFORE validation.
	next := cloneCreds(s.creds)
	ni := credIndex(next, credID)
	if ni < 0 {
		return RotationResult{}, ErrNotFound
	}
	stagedSecret := append([]byte(nil), minted.Secret...)
	next[ni].Rotation = &rotationRecord{
		Provider:    provider.Name(),
		ProviderRef: minted.PredecessorRef,
		Pending: &pendingRotation{
			Phase:              rotationPhaseStaged,
			AuthCredID:         authCredID,
			StartedAt:          s.now(),
			SourceGen:          next[ni].Gen,
			CandidateSecret:    stagedSecret,
			CandidateRef:       minted.ProviderRef,
			CandidateExpiresAt: cloneTime(candExp),
			PredecessorRef:     minted.PredecessorRef,
		},
	}
	if err := s.commitRotateEvent(next, auditEvent{
		Action:   actionRotate,
		Result:   resultStaged,
		CredID:   next[ni].ID,
		CredType: next[ni].Type,
		CredGen:  next[ni].Gen,
	}); err != nil {
		wipe(stagedSecret)
		// Best-effort cleanup of the unrecorded minted credential so a local
		// storage/witness fault does not leave an orphan at the provider.
		s.bestEffortRevoke(ctx, provider, authSecret, minted.ProviderRef)
		return RotationResult{}, err
	}
	if s.rotateStepFault != nil {
		if err := s.rotateStepFault("after-stage"); err != nil {
			return RotationResult{}, err
		}
	}
	return s.continueStagedLocked(ctx, credID, provider)
}

func (s *Session) resumeRotationLocked(ctx context.Context, credID string, provider RotationProvider) (RotationResult, error) {
	idx := credIndex(s.creds, credID)
	if idx < 0 {
		return RotationResult{}, ErrNotFound
	}
	c := s.creds[idx]
	if c.Rotation == nil || c.Rotation.Pending == nil {
		return RotationResult{}, s.denyAction(actionRotate, ErrInvalid)
	}
	if err := s.commitRotateEvent(s.creds, auditEvent{
		Action:   actionRotate,
		Result:   resultAllowed,
		CredID:   c.ID,
		CredType: c.Type,
		CredGen:  c.Gen,
	}); err != nil {
		return RotationResult{}, err
	}
	switch c.Rotation.Pending.Phase {
	case rotationPhaseStaged:
		return s.continueStagedLocked(ctx, credID, provider)
	case rotationPhaseRevoking:
		return s.continueRevokingLocked(ctx, credID, provider)
	case rotationPhaseCleanup:
		return s.continueCleanupLocked(ctx, credID, provider, ErrRotationRevokeFailed, false)
	default:
		return RotationResult{}, ErrCorrupt
	}
}

func (s *Session) continueStagedLocked(ctx context.Context, credID string, provider RotationProvider) (RotationResult, error) {
	idx := credIndex(s.creds, credID)
	if idx < 0 {
		return RotationResult{}, ErrNotFound
	}
	c := s.creds[idx]
	if c.Rotation == nil || c.Rotation.Pending == nil || c.Rotation.Pending.Phase != rotationPhaseStaged {
		return RotationResult{}, ErrCorrupt
	}
	candSecret := append([]byte(nil), c.Rotation.Pending.CandidateSecret...)
	defer wipe(candSecret)
	activeSecret := append([]byte(nil), c.Secret...)
	defer wipe(activeSecret)
	candRef := c.Rotation.Pending.CandidateRef
	authCredID := c.Rotation.Pending.AuthCredID
	expectedGen := c.Gen
	expectedUpdatedAt := c.Lifecycle.UpdatedAt

	// Step 2: Independently validate the candidate BEFORE promotion or revocation (Invariant 9).
	var valErr error
	s.duringCallback(func() {
		valErr = provider.Validate(ctx, candSecret, candRef)
	})
	if err := s.recheckAfterRotationCallback(credID, authCredID, expectedGen, expectedUpdatedAt, activeSecret, rotationPhaseStaged, candRef); err != nil {
		if errors.Is(err, ErrConflict) {
			return RotationResult{}, s.failConflict(actionRotate, ErrConflict)
		}
		return RotationResult{}, err
	}
	if valErr != nil {
		// Invariant 9: NEVER promote, NEVER revoke predecessor.
		// Wipe CandidateSecret and move durably to cleanup phase before revoking candidate.
		prevIdx := credIndex(s.creds, credID)
		var prevCand []byte
		if prevIdx >= 0 && s.creds[prevIdx].Rotation != nil && s.creds[prevIdx].Rotation.Pending != nil {
			prevCand = s.creds[prevIdx].Rotation.Pending.CandidateSecret
		}
		next := cloneCreds(s.creds)
		ni := credIndex(next, credID)
		if ni < 0 || next[ni].Rotation == nil || next[ni].Rotation.Pending == nil {
			return RotationResult{}, ErrCorrupt
		}
		wipe(next[ni].Rotation.Pending.CandidateSecret)
		next[ni].Rotation.Pending.CandidateSecret = nil
		next[ni].Rotation.Pending.CandidateExpiresAt = nil
		next[ni].Rotation.Pending.Phase = rotationPhaseCleanup
		auditRes := rotateFailureAuditResult(valErr)
		if err := s.commitRotateEvent(next, auditEvent{
			Action:   actionRotate,
			Result:   auditRes,
			CredID:   next[ni].ID,
			CredType: next[ni].Type,
			CredGen:  next[ni].Gen,
		}); err != nil {
			return RotationResult{}, err
		}
		wipe(prevCand)
		return s.continueCleanupLocked(ctx, credID, provider, rotateFailureReturnError(valErr, ErrRotationValidationFailed), true)
	}
	if s.rotateStepFault != nil {
		if err := s.rotateStepFault("before-promote"); err != nil {
			return RotationResult{}, err
		}
	}

	// Step 3: Atomically promote validated candidate, bump Gen & UpdatedAt,
	// reassess health, wipe CandidateSecret, and transition to revoking phase.
	prevIdx := credIndex(s.creds, credID)
	var prevCand []byte
	if prevIdx >= 0 && s.creds[prevIdx].Rotation != nil && s.creds[prevIdx].Rotation.Pending != nil {
		prevCand = s.creds[prevIdx].Rotation.Pending.CandidateSecret
	}
	next := cloneCreds(s.creds)
	ni := credIndex(next, credID)
	if ni < 0 || next[ni].Rotation == nil || next[ni].Rotation.Pending == nil {
		return RotationResult{}, ErrCorrupt
	}
	oldSecret := next[ni].Secret
	pending := next[ni].Rotation.Pending
	promotedSecret := append([]byte(nil), pending.CandidateSecret...)
	next[ni].Secret = promotedSecret
	if next[ni].Gen == 0 {
		next[ni].Gen = 1
	} else {
		next[ni].Gen++
	}
	next[ni].Lifecycle.UpdatedAt = s.now()
	if pending.CandidateExpiresAt != nil {
		next[ni].Lifecycle.ExpiresAt = cloneTime(pending.CandidateExpiresAt)
	}
	wipe(pending.CandidateSecret)
	next[ni].Rotation = &rotationRecord{
		Provider:    next[ni].Rotation.Provider,
		ProviderRef: pending.CandidateRef,
		Pending: &pendingRotation{
			Phase:          rotationPhaseRevoking,
			AuthCredID:     pending.AuthCredID,
			StartedAt:      pending.StartedAt,
			SourceGen:      next[ni].Gen,
			PredecessorRef: pending.PredecessorRef,
		},
	}
	s.redactor.Add(promotedSecret)

	ids := []string{credID}
	if next[ni].Type == "password" {
		ids = append(ids, reuseChanged(s.creds, next)...)
	}
	rows := []plannedRow{{partial: auditEvent{
		Action:   actionRotate,
		Result:   resultPromoted,
		CredID:   next[ni].ID,
		CredType: next[ni].Type,
		CredGen:  next[ni].Gen,
	}}}
	assessed, err := s.planAssess(next, uniqueIDs(ids), actionHealth, credID, nil)
	if err != nil {
		wipe(promotedSecret)
		return RotationResult{}, s.failConflict(actionRotate, err)
	}
	if err := s.commitPlans(append(rows, assessed...), next, nil); err != nil {
		wipe(promotedSecret)
		return RotationResult{}, err
	}
	wipe(oldSecret)
	wipe(prevCand)
	if s.rotateStepFault != nil {
		if err := s.rotateStepFault("after-promote"); err != nil {
			return RotationResult{}, err
		}
	}
	return s.continueRevokingLocked(ctx, credID, provider)
}

func (s *Session) continueRevokingLocked(ctx context.Context, credID string, provider RotationProvider) (RotationResult, error) {
	idx := credIndex(s.creds, credID)
	if idx < 0 {
		return RotationResult{}, ErrNotFound
	}
	c := s.creds[idx]
	if c.Rotation == nil || c.Rotation.Pending == nil || c.Rotation.Pending.Phase != rotationPhaseRevoking {
		return RotationResult{}, ErrCorrupt
	}
	authCredID := c.Rotation.Pending.AuthCredID
	authSecret, err := s.copyRotationAuthSecret(c.ID, authCredID)
	if err != nil {
		return RotationResult{}, err
	}
	defer wipe(authSecret)
	activeSecret := append([]byte(nil), c.Secret...)
	defer wipe(activeSecret)
	predRef := c.Rotation.Pending.PredecessorRef
	expectedGen := c.Gen
	expectedUpdatedAt := c.Lifecycle.UpdatedAt

	// Step 4: Revoke predecessor at the provider using the validated active secret
	// (or configured management auth credential).
	var revErr error
	s.duringCallback(func() {
		revErr = provider.Revoke(ctx, authSecret, predRef)
	})
	if err := s.recheckAfterRotationCallback(credID, authCredID, expectedGen, expectedUpdatedAt, activeSecret, rotationPhaseRevoking, predRef); err != nil {
		if errors.Is(err, ErrConflict) {
			return RotationResult{}, s.failConflict(actionRotate, ErrConflict)
		}
		return RotationResult{}, err
	}
	if revErr != nil {
		// New credential remains active and revoking state stays durable for resume.
		return RotationResult{}, s.auditRotateProviderFailure(c, revErr, ErrRotationRevokeFailed)
	}
	if s.rotateStepFault != nil {
		if err := s.rotateStepFault("before-complete"); err != nil {
			return RotationResult{}, err
		}
	}

	// Step 5: Durably clear pending state and record completion.
	next := cloneCreds(s.creds)
	ni := credIndex(next, credID)
	if ni < 0 || next[ni].Rotation == nil {
		return RotationResult{}, ErrCorrupt
	}
	next[ni].Rotation.Pending = nil
	if err := s.commitRotateEvent(next, auditEvent{
		Action:   actionRotate,
		Result:   resultCompleted,
		CredID:   next[ni].ID,
		CredType: next[ni].Type,
		CredGen:  next[ni].Gen,
	}); err != nil {
		return RotationResult{}, err
	}
	return rotationResultFor(next[ni]), nil
}

func (s *Session) continueCleanupLocked(ctx context.Context, credID string, provider RotationProvider, causeOnFail error, fromValidationFailure bool) (RotationResult, error) {
	idx := credIndex(s.creds, credID)
	if idx < 0 {
		return RotationResult{}, ErrNotFound
	}
	c := s.creds[idx]
	if c.Rotation == nil || c.Rotation.Pending == nil || c.Rotation.Pending.Phase != rotationPhaseCleanup {
		return RotationResult{}, ErrCorrupt
	}
	authCredID := c.Rotation.Pending.AuthCredID
	authSecret, err := s.copyRotationAuthSecret(c.ID, authCredID)
	if err != nil {
		return RotationResult{}, err
	}
	defer wipe(authSecret)
	activeSecret := append([]byte(nil), c.Secret...)
	defer wipe(activeSecret)
	candRef := c.Rotation.Pending.CandidateRef
	expectedGen := c.Gen
	expectedUpdatedAt := c.Lifecycle.UpdatedAt

	var revErr error
	s.duringCallback(func() {
		revErr = provider.Revoke(ctx, authSecret, candRef)
	})
	if err := s.recheckAfterRotationCallback(credID, authCredID, expectedGen, expectedUpdatedAt, activeSecret, rotationPhaseCleanup, candRef); err != nil {
		if errors.Is(err, ErrConflict) {
			return RotationResult{}, s.failConflict(actionRotate, ErrConflict)
		}
		return RotationResult{}, err
	}
	if revErr != nil {
		// Cleanup pending stays durable so a later --resume or --abort can retry.
		if fromValidationFailure {
			_ = s.auditRotateProviderFailure(c, revErr, ErrRotationRevokeFailed)
			return RotationResult{}, causeOnFail
		}
		return RotationResult{}, s.auditRotateProviderFailure(c, revErr, causeOnFail)
	}
	next := cloneCreds(s.creds)
	ni := credIndex(next, credID)
	if ni < 0 || next[ni].Rotation == nil {
		return RotationResult{}, ErrCorrupt
	}
	next[ni].Rotation.Pending = nil
	if err := s.commitRotateEvent(next, auditEvent{
		Action:   actionRotate,
		Result:   resultAborted,
		CredID:   next[ni].ID,
		CredType: next[ni].Type,
		CredGen:  next[ni].Gen,
	}); err != nil {
		return RotationResult{}, err
	}
	if fromValidationFailure {
		return RotationResult{}, causeOnFail
	}
	return rotationResultFor(next[ni]), nil
}

// AbortRotation cancels a staged or cleanup-pending rotation by revoking the
// unvalidated candidate at the provider and clearing pending state. It refuses
// a rotation in the revoking phase because the replacement is already active.
func (s *Session) AbortRotation(ctx context.Context, credID string, provider RotationProvider) (RotationResult, error) {
	if err := s.begin(); err != nil {
		return RotationResult{}, err
	}
	defer s.end()
	if s.org != nil {
		return RotationResult{}, ErrDenied
	}
	return s.abortRotationLocked(ctx, credID, provider)
}

func (s *Session) abortRotationLocked(ctx context.Context, credID string, provider RotationProvider) (RotationResult, error) {
	if err := s.live(); err != nil {
		return RotationResult{}, err
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if safeID(credID) == "" || provider == nil || !validProviderName(provider.Name()) {
		return RotationResult{}, s.denyAction(actionRotate, ErrInvalid)
	}
	idx := credIndex(s.creds, credID)
	if idx < 0 {
		return RotationResult{}, s.denyAction(actionRotate, ErrNotFound)
	}
	c := s.creds[idx]
	if c.Rotation == nil || c.Rotation.Pending == nil {
		return RotationResult{}, s.denyAction(actionRotate, ErrInvalid)
	}
	if c.Rotation.Provider != provider.Name() {
		return RotationResult{}, s.denyAction(actionRotate, ErrInvalid)
	}
	if c.Rotation.Pending.Phase == rotationPhaseRevoking {
		return RotationResult{}, s.denyAction(actionRotate, ErrRotationPending)
	}
	if c.Rotation.Pending.AuthCredID != "" {
		ai := credIndex(s.creds, c.Rotation.Pending.AuthCredID)
		if ai < 0 || s.creds[ai].Lifecycle.State != StateActive {
			return RotationResult{}, s.denyAction(actionRotate, ErrNotFound)
		}
	}
	if c.Rotation.Pending.Phase == rotationPhaseStaged {
		prevCand := c.Rotation.Pending.CandidateSecret
		next := cloneCreds(s.creds)
		ni := credIndex(next, credID)
		wipe(next[ni].Rotation.Pending.CandidateSecret)
		next[ni].Rotation.Pending.CandidateSecret = nil
		next[ni].Rotation.Pending.CandidateExpiresAt = nil
		next[ni].Rotation.Pending.Phase = rotationPhaseCleanup
		if err := s.commitRotateEvent(next, auditEvent{
			Action:   actionRotate,
			Result:   resultAllowed,
			CredID:   next[ni].ID,
			CredType: next[ni].Type,
			CredGen:  next[ni].Gen,
		}); err != nil {
			return RotationResult{}, err
		}
		wipe(prevCand)
	} else {
		if err := s.commitRotateEvent(s.creds, auditEvent{
			Action:   actionRotate,
			Result:   resultAllowed,
			CredID:   c.ID,
			CredType: c.Type,
			CredGen:  c.Gen,
		}); err != nil {
			return RotationResult{}, err
		}
	}
	return s.continueCleanupLocked(ctx, credID, provider, ErrRotationRevokeFailed, false)
}

// AbandonRotation is an explicit local-only escape hatch that clears pending
// rotation metadata without contacting the provider (for example when a
// provider account is permanently decommissioned). Any staged candidate secret
// is wiped and the currently active secret is preserved untouched.
func (s *Session) AbandonRotation(credID string) (RotationResult, error) {
	if err := s.begin(); err != nil {
		return RotationResult{}, err
	}
	defer s.end()
	if s.org != nil {
		return RotationResult{}, ErrDenied
	}
	return s.abandonRotationLocked(credID)
}

func (s *Session) abandonRotationLocked(credID string) (RotationResult, error) {
	if err := s.live(); err != nil {
		return RotationResult{}, err
	}
	if safeID(credID) == "" {
		return RotationResult{}, s.denyAction(actionRotate, ErrInvalid)
	}
	idx := credIndex(s.creds, credID)
	if idx < 0 {
		return RotationResult{}, s.denyAction(actionRotate, ErrNotFound)
	}
	c := s.creds[idx]
	if c.Rotation == nil || c.Rotation.Pending == nil {
		return RotationResult{}, s.denyAction(actionRotate, ErrInvalid)
	}
	prevCand := c.Rotation.Pending.CandidateSecret
	next := cloneCreds(s.creds)
	ni := credIndex(next, credID)
	if next[ni].Rotation.Pending != nil {
		wipe(next[ni].Rotation.Pending.CandidateSecret)
	}
	next[ni].Rotation.Pending = nil
	if err := s.commitRotateEvent(next, auditEvent{
		Action:   actionRotate,
		Result:   resultAborted,
		CredID:   next[ni].ID,
		CredType: next[ni].Type,
		CredGen:  next[ni].Gen,
	}); err != nil {
		return RotationResult{}, err
	}
	wipe(prevCand)
	return rotationResultFor(next[ni]), nil
}

// RotationStatus returns the secret-free rotation metadata for credID.
func (s *Session) RotationStatus(credID string) (RotationInfo, error) {
	if err := s.begin(); err != nil {
		return RotationInfo{}, err
	}
	defer s.end()
	if s.org != nil {
		return RotationInfo{}, ErrDenied
	}
	return s.rotationStatusLocked(credID)
}

func (s *Session) rotationStatusLocked(credID string) (RotationInfo, error) {
	if safeID(credID) == "" {
		return RotationInfo{}, s.denyAction(actionRotate, ErrInvalid)
	}
	idx := credIndex(s.creds, credID)
	if idx < 0 {
		return RotationInfo{}, s.denyAction(actionRotate, ErrNotFound)
	}
	c := s.creds[idx]
	if err := s.persistEvent(actionList, "", "", resultAllowed); err != nil {
		return RotationInfo{}, err
	}
	if info := rotationInfoOf(c.Rotation); info != nil {
		return *info, nil
	}
	return RotationInfo{}, nil
}

// RejectRotate records a secret-free rotation denial.
func (s *Session) RejectRotate(cause error) error {
	if err := s.begin(); err != nil {
		return err
	}
	defer s.end()
	return s.denyAction(actionRotate, cause)
}

func (s *Session) copyRotationAuthSecret(credID, authCredID string) ([]byte, error) {
	target := credID
	if authCredID != "" {
		target = authCredID
	}
	secret, ok := s.copySecret(target)
	if !ok {
		return nil, ErrNotFound
	}
	return secret, nil
}

// recheckAfterRotationCallback re-verifies session liveness, adopts any
// verified unrelated commits (such as concurrent daemon broker traffic), and
// confirms the target credential and its pending rotation phase were not
// modified while s.mu was released for a provider network call.
func (s *Session) recheckAfterRotationCallback(credID, authCredID string, expectedGen uint64, expectedUpdatedAt time.Time, expectedSecret []byte, expectedPhase, expectedRef string) error {
	if err := s.live(); err != nil {
		return err
	}
	if err := s.adoptLocked(); err != nil {
		return err
	}
	if s.defunct {
		return ErrStale
	}
	if err := s.recheckRotationHumanAuthorityLocked(credID); err != nil {
		return err
	}
	idx := credIndex(s.creds, credID)
	if idx < 0 {
		return ErrConflict
	}
	cur := s.creds[idx]
	if cur.Lifecycle.State != StateActive || cur.Gen != expectedGen || !cur.Lifecycle.UpdatedAt.Equal(expectedUpdatedAt) || !sameSecret(cur.Secret, expectedSecret) {
		return ErrConflict
	}
	if expectedPhase == "" {
		if cur.Rotation != nil && cur.Rotation.Pending != nil {
			return ErrConflict
		}
	} else {
		if cur.Rotation == nil || cur.Rotation.Pending == nil || cur.Rotation.Pending.Phase != expectedPhase {
			return ErrConflict
		}
		switch expectedPhase {
		case rotationPhaseStaged, rotationPhaseCleanup:
			if cur.Rotation.Pending.CandidateRef != expectedRef {
				return ErrConflict
			}
		case rotationPhaseRevoking:
			if cur.Rotation.Pending.PredecessorRef != expectedRef {
				return ErrConflict
			}
		}
	}
	if authCredID != "" {
		ai := credIndex(s.creds, authCredID)
		if ai < 0 || s.creds[ai].Lifecycle.State != StateActive {
			return ErrConflict
		}
	}
	return nil
}

// compensateDeniedRotationMint is not a resumed human operation. It is the
// broker's narrowly bounded orphan cleanup, with system attribution. It only
// runs before staging, for the candidate the interrupted Mint just returned.
func (s *Session) compensateDeniedRotationMint(ctx context.Context, c credential, provider RotationProvider, authSecret []byte, ref string) {
	// Do not revoke any reference currently tracked by the vault, including
	// a concurrent rotation's active or pending credential.
	for _, other := range s.creds {
		r := other.Rotation
		if r == nil || r.Provider != provider.Name() {
			continue
		}
		if r.ProviderRef == ref || (r.Pending != nil && (r.Pending.CandidateRef == ref || r.Pending.PredecessorRef == ref)) {
			return
		}
	}
	event := auditEvent{
		Action: actionRotate, OrgID: s.org.OrgID, ActorRole: actorRoleSystem,
		CredID: c.ID, CredType: c.Type, CredGen: c.Gen, Result: resultAllowed,
	}
	if err := s.commitRotateEvent(s.creds, event); err != nil {
		return
	}
	var revokeErr error
	s.duringCallback(func() { revokeErr = provider.Revoke(ctx, authSecret, ref) })
	// No post-I/O human action or credential state change. Only record the
	// compensation outcome if the verified session is still available.
	if s.live() != nil || s.adoptLocked() != nil || s.defunct {
		return
	}
	event.Result = resultAborted
	if revokeErr != nil {
		event.Result = resultFailed
	}
	_ = s.commitRotateEvent(s.creds, event)
}

func (s *Session) bestEffortRevoke(ctx context.Context, provider RotationProvider, authSecret []byte, ref string) {
	if provider == nil || !validProviderRef(ref) || len(authSecret) == 0 {
		return
	}
	s.duringCallback(func() {
		_ = provider.Revoke(ctx, authSecret, ref)
	})
}

func (s *Session) commitRotateEvent(creds []credential, partial auditEvent) error {
	ev, err := s.nextAuditRow(s.audit, partial)
	if err != nil {
		return err
	}
	if err := s.commitBatch([]auditEvent{ev}, creds, s.agents, s.grants, true, nil); err != nil {
		return err
	}
	s.logf("%s id=%s type=%s result=%s", ev.Action, ev.CredID, ev.CredType, ev.Result)
	return nil
}

func (s *Session) auditRotateProviderFailure(c credential, providerErr, fallback error) error {
	res := rotateFailureAuditResult(providerErr)
	ret := rotateFailureReturnError(providerErr, fallback)
	if err := s.commitRotateEvent(s.creds, auditEvent{
		Action:   actionRotate,
		Result:   res,
		CredID:   c.ID,
		CredType: c.Type,
		CredGen:  c.Gen,
	}); err != nil {
		return err
	}
	return ret
}

func rotateFailureAuditResult(err error) string {
	switch {
	case errors.Is(err, ErrDeniedSSRF):
		return resultDeniedSSRF
	case errors.Is(err, ErrDeniedRedirect):
		return resultDeniedRedirect
	case errors.Is(err, ErrDeniedOrigin):
		return resultDeniedOrigin
	case errors.Is(err, ErrDeniedDestination):
		return resultDeniedDestination
	default:
		return resultFailed
	}
}

func rotateFailureReturnError(err, fallback error) error {
	switch {
	case errors.Is(err, ErrDeniedSSRF):
		return ErrDeniedSSRF
	case errors.Is(err, ErrDeniedRedirect):
		return ErrDeniedRedirect
	case errors.Is(err, ErrDeniedOrigin):
		return ErrDeniedOrigin
	case errors.Is(err, ErrDeniedDestination):
		return ErrDeniedDestination
	default:
		return fallback
	}
}

func validateMinted(m MintedCredential, currentSecret []byte, expectedPredecessor string) error {
	if validateSecret(m.Secret) != nil {
		return ErrRotationFailed
	}
	if subtle.ConstantTimeCompare(m.Secret, currentSecret) == 1 {
		return ErrRotationFailed
	}
	if !validProviderRef(m.ProviderRef) || !validProviderRef(m.PredecessorRef) {
		return ErrRotationFailed
	}
	if m.ProviderRef == m.PredecessorRef {
		return ErrRotationFailed
	}
	if expectedPredecessor != "" && m.PredecessorRef != expectedPredecessor {
		return ErrRotationFailed
	}
	return nil
}

func validProviderName(name string) bool {
	if len(name) == 0 || len(name) > maxProviderNameLen {
		return false
	}
	if name[0] < 'a' || name[0] > 'z' {
		return false
	}
	for i := 1; i < len(name); i++ {
		c := name[i]
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '_' {
			return false
		}
	}
	return true
}

func validProviderRef(ref string) bool {
	if len(ref) == 0 || len(ref) > maxProviderRefLen {
		return false
	}
	for i := 0; i < len(ref); i++ {
		c := ref[i]
		switch {
		case c >= 'a' && c <= 'z':
		case c >= 'A' && c <= 'Z':
		case c >= '0' && c <= '9':
		case c == '-' || c == '_':
		default:
			return false
		}
	}
	return true
}

func validateCredentialRotation(c credential) error {
	if c.Rotation == nil {
		return nil
	}
	r := c.Rotation
	if !validProviderName(r.Provider) {
		return ErrCorrupt
	}
	if r.ProviderRef != "" && !validProviderRef(r.ProviderRef) {
		return ErrCorrupt
	}
	if r.Pending == nil {
		return nil
	}
	p := r.Pending
	if p.StartedAt.IsZero() {
		return ErrCorrupt
	}
	if p.AuthCredID != "" && (safeID(p.AuthCredID) == "" || p.AuthCredID == c.ID) {
		return ErrCorrupt
	}
	switch p.Phase {
	case rotationPhaseStaged:
		if validateSecret(p.CandidateSecret) != nil || subtle.ConstantTimeCompare(p.CandidateSecret, c.Secret) == 1 {
			return ErrCorrupt
		}
		if !validProviderRef(p.CandidateRef) || !validProviderRef(p.PredecessorRef) || p.CandidateRef == p.PredecessorRef {
			return ErrCorrupt
		}
		if r.ProviderRef != "" && r.ProviderRef != p.PredecessorRef {
			return ErrCorrupt
		}
		if p.SourceGen != c.Gen {
			return ErrCorrupt
		}
	case rotationPhaseRevoking:
		if len(p.CandidateSecret) != 0 || p.CandidateRef != "" || p.CandidateExpiresAt != nil {
			return ErrCorrupt
		}
		if !validProviderRef(p.PredecessorRef) || !validProviderRef(r.ProviderRef) || p.PredecessorRef == r.ProviderRef {
			return ErrCorrupt
		}
		if c.Gen == 0 || p.SourceGen != c.Gen {
			return ErrCorrupt
		}
	case rotationPhaseCleanup:
		if len(p.CandidateSecret) != 0 || p.CandidateExpiresAt != nil {
			return ErrCorrupt
		}
		if !validProviderRef(p.CandidateRef) {
			return ErrCorrupt
		}
		if r.ProviderRef != "" && p.CandidateRef == r.ProviderRef {
			return ErrCorrupt
		}
		if p.PredecessorRef != "" && !validProviderRef(p.PredecessorRef) {
			return ErrCorrupt
		}
		if p.SourceGen != c.Gen {
			return ErrCorrupt
		}
	default:
		return ErrCorrupt
	}
	return nil
}

func cloneRotation(r *rotationRecord) *rotationRecord {
	if r == nil {
		return nil
	}
	cp := &rotationRecord{
		Provider:    r.Provider,
		ProviderRef: r.ProviderRef,
	}
	if r.Pending != nil {
		p := *r.Pending
		if len(r.Pending.CandidateSecret) > 0 {
			p.CandidateSecret = append([]byte(nil), r.Pending.CandidateSecret...)
		}
		p.CandidateExpiresAt = cloneTime(r.Pending.CandidateExpiresAt)
		cp.Pending = &p
	}
	return cp
}

func wipeRotation(r *rotationRecord) {
	if r == nil || r.Pending == nil {
		return
	}
	if len(r.Pending.CandidateSecret) > 0 {
		if wipedSecret != nil {
			wipedSecret(r.Pending.CandidateSecret)
		}
		wipe(r.Pending.CandidateSecret)
		r.Pending.CandidateSecret = nil
	}
}

func registerCredentialSecrets(red *Redactor, creds []credential, retain bool) {
	if red == nil {
		return
	}
	var keepSlots map[string]struct{}
	if retain {
		keepSlots = make(map[string]struct{}, len(creds))
	}
	for i := range creds {
		c := creds[i]
		if retain {
			keepSlots[c.ID] = struct{}{}
		}
		if c.Rotation != nil && c.Rotation.Pending != nil && len(c.Rotation.Pending.CandidateSecret) > 0 {
			setCredentialSecrets(red, c.ID, c.Type, c.Secret, c.Rotation.Pending.CandidateSecret)
		} else {
			setCredentialSecrets(red, c.ID, c.Type, c.Secret)
		}
	}
	if retain {
		red.RetainSlots(keepSlots)
	}
}

func rotationInfoOf(r *rotationRecord) *RotationInfo {
	if r == nil {
		return nil
	}
	info := &RotationInfo{
		Provider:    r.Provider,
		ProviderRef: r.ProviderRef,
	}
	if r.Pending != nil {
		info.PendingPhase = r.Pending.Phase
		info.PendingStarted = cloneTime(&r.Pending.StartedAt)
		switch r.Pending.Phase {
		case rotationPhaseRevoking:
			info.PendingRef = r.Pending.PredecessorRef
		case rotationPhaseStaged, rotationPhaseCleanup:
			info.PendingRef = r.Pending.CandidateRef
		}
	}
	return info
}

func rotationResultFor(c credential) RotationResult {
	var info RotationInfo
	if r := rotationInfoOf(c.Rotation); r != nil {
		info = *r
	}
	return RotationResult{
		Credential:    c.public(),
		SecretVersion: c.Gen,
		Rotation:      info,
	}
}
