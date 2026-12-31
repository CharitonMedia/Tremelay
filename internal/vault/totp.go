package vault

import (
	"crypto/subtle"
	"encoding/base32"
	"errors"
	"slices"
	"time"

	"github.com/pquerna/otp"
	"github.com/pquerna/otp/totp"
)

const (
	// OpTOTPGenerate authorizes generating one current 6-digit RFC 6238 TOTP
	// code from a vault-held totp credential. The seed stays in the vault.
	// It does not authorize HTTP, signing, or SSH operations. See ADR 0035.
	OpTOTPGenerate = "totp_generate"

	// CredTypeTOTP is the only credential type totp_generate will use.
	CredTypeTOTP = "totp"

	totpPeriod = 30
	// totpMinSeedBytes is 80 bits (standard 16-char Base32 seeds and above,
	// including 160-bit RFC 6238 SHA-1 seeds).
	totpMinSeedBytes = 10
	// totpMaxSeedBytes bounds decoded seed length before RFC 6238 HMAC-SHA1.
	totpMaxSeedBytes = 128
	// totpMaxEncodedSeed bounds raw stored secret length before parsing:
	// ceil(128/5)*8 = 208 padded Base32 chars plus optional trailing CRLF.
	totpMaxEncodedSeed = 216
)

var totpValidateOpts = totp.ValidateOpts{
	Period:    totpPeriod,
	Skew:      0,
	Digits:    otp.DigitsSix,
	Algorithm: otp.AlgorithmSHA1,
}

// TOTPGenerateRequest is one agent call to generate a current 6-digit TOTP code.
// It names a credential and the granted resource. It has no seed, clock,
// algorithm, digits, or period field.
type TOTPGenerateRequest struct {
	CredentialID string
	Resource     string
}

// TOTPCode is the agent-visible projection of one RFC 6238 code generation.
// Code is always 6 ASCII decimal digits preserving leading zeros.
// ExpiresAt is the UTC end of the current 30-second step on the trusted
// session clock. The seed is never a field.
type TOTPCode struct {
	Code      string    `json:"code"`
	ExpiresAt time.Time `json:"expires_at"`
}

// parseTOTPSeed validates a vault-held RFC 4648 Base32 TOTP seed and returns
// its canonical uppercase unpadded Base32 bytes for pquerna/otp/totp.
// Case-insensitive Base32, optional canonical '=' padding, and an optional
// single trailing LF or CRLF are accepted. URIs (otpauth://), internal
// whitespace, non-canonical trailing pad bits, and seeds outside 10..128
// decoded bytes are rejected with fixed ErrTOTPFailed.
func parseTOTPSeed(raw []byte) ([]byte, error) {
	if len(raw) == 0 || len(raw) > totpMaxEncodedSeed {
		return nil, ErrTOTPFailed
	}
	trimmed := raw
	if trimmed[len(trimmed)-1] == '\n' {
		trimmed = trimmed[:len(trimmed)-1]
		if len(trimmed) > 0 && trimmed[len(trimmed)-1] == '\r' {
			trimmed = trimmed[:len(trimmed)-1]
		}
	}
	if len(trimmed) == 0 {
		return nil, ErrTOTPFailed
	}
	upper := make([]byte, len(trimmed))
	defer wipe(upper)
	seenPad := false
	for i, c := range trimmed {
		switch {
		case c >= 'A' && c <= 'Z':
			if seenPad {
				return nil, ErrTOTPFailed
			}
			upper[i] = c
		case c >= 'a' && c <= 'z':
			if seenPad {
				return nil, ErrTOTPFailed
			}
			upper[i] = c - ('a' - 'A')
		case c >= '2' && c <= '7':
			if seenPad {
				return nil, ErrTOTPFailed
			}
			upper[i] = c
		case c == '=':
			seenPad = true
			upper[i] = c
		default:
			return nil, ErrTOTPFailed
		}
	}
	enc := base32.StdEncoding.WithPadding(base32.NoPadding)
	if seenPad {
		if len(upper)%8 != 0 {
			return nil, ErrTOTPFailed
		}
		enc = base32.StdEncoding
	}
	decoded := make([]byte, enc.DecodedLen(len(upper)))
	defer wipe(decoded)
	n, err := enc.Decode(decoded, upper)
	if err != nil {
		return nil, ErrTOTPFailed
	}
	decoded = decoded[:n]
	if len(decoded) < totpMinSeedBytes || len(decoded) > totpMaxSeedBytes {
		return nil, ErrTOTPFailed
	}
	// Canonical re-encode rejects non-zero unused pad bits and malformed lengths.
	reencoded := make([]byte, enc.EncodedLen(len(decoded)))
	defer wipe(reencoded)
	enc.Encode(reencoded, decoded)
	if subtle.ConstantTimeCompare(reencoded, upper) != 1 {
		return nil, ErrTOTPFailed
	}
	noPad := base32.StdEncoding.WithPadding(base32.NoPadding)
	canonical := make([]byte, noPad.EncodedLen(len(decoded)))
	noPad.Encode(canonical, decoded)
	return canonical, nil
}

func validTOTPCode(code string) bool {
	if len(code) != 6 {
		return false
	}
	for i := 0; i < 6; i++ {
		if code[i] < '0' || code[i] > '9' {
			return false
		}
	}
	return true
}

func generateTOTPCode(canonicalSeed []byte, now time.Time) (TOTPCode, error) {
	u := now.UTC()
	unix := u.Unix()
	if unix < 0 {
		return TOTPCode{}, ErrTOTPFailed
	}
	// pquerna/otp/totp implements RFC 6238 (SHA-1, 6 digits, 30s period).
	code, err := totp.GenerateCodeCustom(string(canonicalSeed), u, totpValidateOpts)
	if err != nil || !validTOTPCode(code) {
		return TOTPCode{}, ErrTOTPFailed
	}
	expiresAt := time.Unix(((unix/totpPeriod)+1)*totpPeriod, 0).UTC()
	return TOTPCode{Code: code, ExpiresAt: expiresAt}, nil
}

func (s *Session) generateTOTP(agentID string, req TOTPGenerateRequest) (TOTPCode, error) {
	if err := s.begin(); err != nil {
		return TOTPCode{}, err
	}
	defer s.end()
	if s.agentExists(agentID) && !s.agentActive(agentID) {
		return s.totpDeny(s.destinationEvent(agentID, req.CredentialID, resultDeniedAgent, OpTOTPGenerate), ErrDeniedAgent)
	}
	if validateResource(req.Resource) != nil || safeID(req.CredentialID) == "" {
		return s.totpDeny(auditEvent{Result: resultDenied}, ErrInvalid)
	}
	partial, cause := s.judge(agentID, req.CredentialID, OpTOTPGenerate, req.Resource)
	if cause != nil {
		return s.totpDeny(partial, cause)
	}
	seed, boundGen, partial, cause := s.prepareTOTPSeed(partial)
	if cause != nil {
		wipe(seed)
		return s.totpDeny(partial, cause)
	}
	g, ok := s.grantByID(partial.GrantID)
	if !ok || g.Resource != req.Resource {
		wipe(seed)
		partial.Result = resultFailed
		return s.totpDeny(partial, ErrTOTPFailed)
	}
	return s.releaseTOTP(partial, seed, boundGen, g.Resource)
}

// totpGenerateExact generates a code for the exact bound handle and no other grant.
// It does not retarget when the credential is replaced or when another grant matches.
func (s *Session) totpGenerateExact(agentID string, bound agentCapGrant) (TOTPCode, error) {
	return s.totpGenerateExactWithCheck(agentID, bound, nil)
}

func (s *Session) totpGenerateExactWithCheck(agentID string, bound agentCapGrant, releaseCheck *RemoteReleaseCheck) (TOTPCode, error) {
	if err := s.begin(); err != nil {
		return TOTPCode{}, err
	}
	defer s.end()
	if s.agentExists(agentID) && !s.agentActive(agentID) {
		return s.totpDeny(s.destinationEvent(agentID, "", resultDeniedAgent, OpTOTPGenerate), ErrDeniedAgent)
	}
	seed, partial, cause := s.prepareExactTOTP(agentID, bound)
	if cause != nil {
		wipe(seed)
		if capHost(cause) {
			return TOTPCode{}, cause
		}
		return s.totpDeny(partial, cause)
	}
	return s.releaseTOTPWithCheck(partial, seed, bound.credGen, bound.resource, releaseCheck)
}

func (s *Session) prepareExactTOTP(agentID string, bound agentCapGrant) ([]byte, auditEvent, error) {
	bare := s.boundAgentDenial(agentID)
	if safeID(agentID) == "" || !s.agentExists(agentID) || safeID(bound.grantID) == "" || bound.operation != OpTOTPGenerate {
		return nil, bare, ErrInvalid
	}
	g, ok := s.grantByID(bound.grantID)
	if !ok || g.AgentID != agentID || !totpGrantShape(g) || g.CredentialID != bound.credID || g.Resource != bound.resource || g.KeyID != bound.keyID {
		return nil, bare, ErrInvalid
	}
	partial := auditEvent{
		AgentID: agentID, GrantID: g.ID, CredID: g.CredentialID,
		CredType: CredTypeTOTP, Operation: OpTOTPGenerate,
	}
	if g.RevokedAt != nil {
		partial.Result = resultDeniedRevoked
		return nil, partial, ErrDeniedRevoked
	}
	now, err := s.evaluationTime()
	if err != nil {
		partial.Result = resultFailed
		return nil, partial, ErrTOTPFailed
	}
	if s.org != nil && !grantAuthorityActive(s.org, g, now) {
		partial.Result = resultDeniedAuthority
		return nil, partial, ErrDeniedAuthority
	}
	if !now.Before(g.ExpiresAt) {
		partial.Result = resultDeniedExpired
		return nil, partial, ErrDeniedExpired
	}
	c, ok := s.credByID(g.CredentialID)
	if !ok || c.Type != CredTypeTOTP || c.Lifecycle.State != StateActive {
		partial.Result = resultFailed
		return nil, partial, ErrTOTPFailed
	}
	if c.Gen != bound.credGen {
		partial.Result = resultDeniedCredential
		return nil, partial, ErrDeniedCredential
	}
	secret, ok := s.copySecret(g.CredentialID)
	if !ok {
		partial.Result = resultFailed
		return nil, partial, ErrTOTPFailed
	}
	defer wipe(secret)
	seed, err := parseTOTPSeed(secret)
	if err != nil {
		partial.Result = resultFailed
		return nil, partial, ErrTOTPFailed
	}
	return seed, partial, nil
}

// prepareTOTPSeed checks the stored credential and seed for an already-allowed decision.
func (s *Session) prepareTOTPSeed(partial auditEvent) ([]byte, uint64, auditEvent, error) {
	g, ok := s.grantByID(partial.GrantID)
	if !ok || !totpGrantShape(g) || g.CredentialID != partial.CredID {
		partial.Result = resultFailed
		return nil, 0, partial, ErrTOTPFailed
	}
	c, ok := s.credByID(partial.CredID)
	if !ok || c.Type != CredTypeTOTP || c.Lifecycle.State != StateActive {
		partial.Result = resultFailed
		return nil, 0, partial, ErrTOTPFailed
	}
	secret, ok := s.copySecret(partial.CredID)
	if !ok {
		partial.Result = resultFailed
		return nil, 0, partial, ErrTOTPFailed
	}
	defer wipe(secret)
	seed, err := parseTOTPSeed(secret)
	if err != nil {
		partial.Result = resultFailed
		return nil, 0, partial, ErrTOTPFailed
	}
	return seed, c.Gen, partial, nil
}

// screenTOTPSeed checks seed usability for Authorize without returning the seed or a code.
func (s *Session) screenTOTPSeed(partial auditEvent) (auditEvent, error) {
	seed, _, ev, err := s.prepareTOTPSeed(partial)
	wipe(seed)
	return ev, err
}

// releaseTOTP commits allowed before generating the code, runs the optional
// test fault callback, rechecks grant/credential binding, computes the 6-digit
// code on the session clock, and commits completed before returning it.
// The generated 6-digit code is never added to Session.redactor and never
// written to audit rows, logs, errors, or notifications (ADR 0035).
func (s *Session) releaseTOTP(partial auditEvent, seed []byte, boundGen uint64, resource string) (TOTPCode, error) {
	return s.releaseTOTPWithCheck(partial, seed, boundGen, resource, nil)
}

func (s *Session) releaseTOTPWithCheck(partial auditEvent, seed []byte, boundGen uint64, resource string, releaseCheck *RemoteReleaseCheck) (TOTPCode, error) {
	defer wipe(seed)
	// The allowed row is durable before the seed is used to compute a code.
	if err := s.totpWrite(partial, resultAllowed); err != nil {
		return TOTPCode{}, err
	}
	fault := s.totpFault
	if fault != nil {
		var faultErr error
		s.duringCallback(func() {
			faultErr = fault()
		})
		if faultErr != nil {
			if werr := s.totpWrite(partial, resultFailed); werr != nil {
				return TOTPCode{}, werr
			}
			return TOTPCode{}, ErrTOTPFailed
		}
	}
	if err := s.runReleaseCheckLocked(partial.AgentID, releaseCheck); err != nil {
		return TOTPCode{}, err
	}
	now, err := s.totpStillBound(partial, seed, boundGen, resource)
	if err != nil {
		if capHost(err) {
			return TOTPCode{}, err
		}
		code := resultFailed
		switch {
		case errors.Is(err, ErrDeniedAgent):
			code = resultDeniedAgent
		case errors.Is(err, ErrDeniedRevoked):
			code = resultDeniedRevoked
		case errors.Is(err, ErrDeniedAuthority):
			code = resultDeniedAuthority
		case errors.Is(err, ErrDeniedExpired):
			code = resultDeniedExpired
		case errors.Is(err, ErrDeniedCredential):
			code = resultDeniedCredential
		}
		if werr := s.totpWrite(partial, code); werr != nil {
			return TOTPCode{}, werr
		}
		return TOTPCode{}, err
	}
	out, err := generateTOTPCode(seed, now)
	if err != nil {
		if werr := s.totpWrite(partial, resultFailed); werr != nil {
			return TOTPCode{}, werr
		}
		return TOTPCode{}, ErrTOTPFailed
	}
	// The completed row is durable before the code is returned.
	// A failed write discards the code.
	if err := s.totpWrite(partial, resultCompleted); err != nil {
		out = TOTPCode{}
		return TOTPCode{}, err
	}
	return out, nil
}

func (s *Session) totpStillBound(partial auditEvent, seed []byte, gen uint64, resource string) (time.Time, error) {
	if err := s.live(); err != nil {
		return time.Time{}, err
	}
	if err := s.adoptLocked(); err != nil {
		return time.Time{}, err
	}
	if !s.agentActive(partial.AgentID) {
		return time.Time{}, ErrDeniedAgent
	}
	g, ok := s.grantByID(partial.GrantID)
	if !ok || g.RevokedAt != nil {
		return time.Time{}, ErrDeniedRevoked
	}
	if !totpGrantShape(g) || g.AgentID != partial.AgentID || g.CredentialID != partial.CredID || g.Resource != resource {
		return time.Time{}, ErrTOTPFailed
	}
	now, err := s.evaluationTime()
	if err != nil {
		return time.Time{}, ErrTOTPFailed
	}
	if s.org != nil && !grantAuthorityActive(s.org, g, now) {
		return time.Time{}, ErrDeniedAuthority
	}
	if !now.Before(g.ExpiresAt) {
		return time.Time{}, ErrDeniedExpired
	}
	c, ok := s.credByID(partial.CredID)
	if !ok || c.Type != CredTypeTOTP || c.Lifecycle.State != StateActive {
		return time.Time{}, ErrTOTPFailed
	}
	if c.Gen != gen {
		return time.Time{}, ErrDeniedCredential
	}
	secret, ok := s.copySecret(partial.CredID)
	if !ok {
		return time.Time{}, ErrTOTPFailed
	}
	defer wipe(secret)
	cur, err := parseTOTPSeed(secret)
	if err != nil {
		return time.Time{}, ErrTOTPFailed
	}
	defer wipe(cur)
	if subtle.ConstantTimeCompare(cur, seed) != 1 {
		return time.Time{}, ErrDeniedCredential
	}
	return now, nil
}

func (s *Session) totpWrite(partial auditEvent, result string) error {
	partial.Action = actionTOTPGenerate
	partial.Result = result
	return s.finish(partial, nil)
}

func (s *Session) totpDeny(partial auditEvent, cause error) (TOTPCode, error) {
	partial.Action = actionTOTPGenerate
	if err := s.finish(partial, cause); err != nil {
		return TOTPCode{}, err
	}
	return TOTPCode{}, cause
}

func soleTOTP(ops []string) bool {
	return len(ops) == 1 && ops[0] == OpTOTPGenerate
}

func totpGrantOK(ops []string, spec GrantSpec, credType string) error {
	if !slices.Contains(ops, OpTOTPGenerate) {
		return nil
	}
	if !soleTOTP(ops) || spec.CredentialClass != "" || spec.CredentialID == "" || credType != CredTypeTOTP {
		return ErrInvalid
	}
	if spec.SSHUsername != "" || len(spec.SSHHostKey) != 0 || len(spec.HTTPMethods) != 0 || spec.HTTPInject != "" || spec.HTTPInjectName != "" {
		return ErrInvalid
	}
	return nil
}

func totpGrantShape(g grantRecord) bool {
	return soleTOTP(g.Operations) && g.CredentialClass == "" && safeID(g.CredentialID) != "" &&
		g.KeyID == "" && g.SSHUsername == "" && len(g.SSHHostKey) == 0 &&
		len(g.HTTPMethods) == 0 && g.HTTPInject == "" && g.HTTPInjectName == ""
}

func totpCredScope(g grantRecord, op string) bool {
	if op != OpTOTPGenerate {
		return true
	}
	return totpGrantShape(g)
}

func validateTOTPGrant(g grantRecord, types map[string]string) error {
	if !slices.Contains(g.Operations, OpTOTPGenerate) {
		return nil
	}
	if !totpGrantShape(g) || types[g.CredentialID] != CredTypeTOTP {
		return ErrCorrupt
	}
	return nil
}
