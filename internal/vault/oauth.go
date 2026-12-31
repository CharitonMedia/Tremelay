package vault

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
)

const (
	// OpOAuthBroker authorizes prefix-scoped HTTP requests backed by an OAuth
	// 2.0 refresh-token credential. The broker exchanges the stored refresh
	// token at the credential's token_url, caches the short-lived access token
	// in memory, injects it as Bearer auth, and returns only a redacted
	// response projection. Neither token is retrievable by agents. See ADR 0036.
	OpOAuthBroker = "oauth_broker"

	// CredTypeOAuth is the only credential type oauth_broker will use.
	CredTypeOAuth = "oauth"

	oauthAuthBasic = "basic"
	oauthAuthPost  = "post"
	oauthAuthNone  = "none"

	// oauthClockSkew is the conservative safety margin subtracted from
	// provider-supplied expires_in and checked against backward clock jumps.
	oauthClockSkew = 30 * time.Second
	// maxOAuthCacheTTL caps in-memory access-token caching regardless of how
	// large a provider's expires_in is.
	maxOAuthCacheTTL = 24 * time.Hour

	maxOAuthCredBytes     = 32 << 10
	maxOAuthTokenResponse = 32 << 10
	maxOAuthClientID      = 256
	maxOAuthClientSecret  = 4096
	maxOAuthRefreshToken  = 8192
	maxOAuthAccessToken   = 16384
	maxOAuthScope         = 1024
)

// oauthCredential is the strict JSON payload stored inside an encrypted
// type="oauth" credential for oauth_broker use.
type oauthCredential struct {
	TokenURL     string `json:"token_url"`
	ClientID     string `json:"client_id"`
	ClientSecret string `json:"client_secret,omitempty"`
	ClientAuth   string `json:"client_auth,omitempty"`
	RefreshToken string `json:"refresh_token"`
	Scope        string `json:"scope,omitempty"`
}

func (c oauthCredential) resolvedClientAuth() string {
	if c.ClientAuth != "" {
		return c.ClientAuth
	}
	if c.ClientSecret != "" {
		return oauthAuthBasic
	}
	return oauthAuthNone
}

// oauthCacheEntry holds one in-memory short-lived access token for a credential.
// It is never persisted to disk and is zeroed on eviction, Lock, or rekey.
type oauthCacheEntry struct {
	accessToken []byte
	credGen     uint64
	refreshHash [sha256.Size]byte
	fetchedAt   time.Time
	usableUntil time.Time
	refreshSeq  uint64
}

type oauthTokenResult struct {
	accessToken     []byte
	rotatedRefresh  []byte
	expiresIn       int64
	providerRevoked bool
}

type oauthResolved struct {
	accessToken      []byte
	redactionSecrets [][]byte
	fromCache        bool
}

func (r *oauthResolved) wipe() {
	if r == nil {
		return
	}
	wipe(r.accessToken)
	r.accessToken = nil
	wipeForms(r.redactionSecrets)
	r.redactionSecrets = nil
}

// parseOAuthCredential strictly parses and validates an encrypted oauth
// credential payload. Duplicate keys (including case-folded aliases), unknown
// fields, null values, non-canonical or non-public token_url values, invalid
// client_auth combinations, and control characters fail closed with ErrInvalid.
func parseOAuthCredential(raw []byte) (oauthCredential, error) {
	if len(raw) == 0 || len(raw) > maxOAuthCredBytes {
		return oauthCredential{}, ErrInvalid
	}
	v, err := parseJSONValue(raw)
	if err != nil || v.kind != 'o' {
		return oauthCredential{}, ErrInvalid
	}
	var c oauthCredential
	for _, kv := range v.obj {
		if kv.v.kind != 's' {
			return oauthCredential{}, ErrInvalid
		}
		switch kv.k {
		case "token_url":
			c.TokenURL = kv.v.s
		case "client_id":
			c.ClientID = kv.v.s
		case "client_secret":
			c.ClientSecret = kv.v.s
		case "client_auth":
			c.ClientAuth = kv.v.s
		case "refresh_token":
			c.RefreshToken = kv.v.s
		case "scope":
			c.Scope = kv.v.s
		default:
			return oauthCredential{}, ErrInvalid
		}
	}
	if _, _, ok := oauthTokenURLParts(c.TokenURL); !ok {
		return oauthCredential{}, ErrInvalid
	}
	if !oauthClientIDOK(c.ClientID) {
		return oauthCredential{}, ErrInvalid
	}
	if c.ClientSecret != "" && (len(c.ClientSecret) > maxOAuthClientSecret || !safeHeaderSecret([]byte(c.ClientSecret))) {
		return oauthCredential{}, ErrInvalid
	}
	switch c.ClientAuth {
	case "":
	case oauthAuthBasic, oauthAuthPost:
		if c.ClientSecret == "" {
			return oauthCredential{}, ErrInvalid
		}
	case oauthAuthNone:
		if c.ClientSecret != "" {
			return oauthCredential{}, ErrInvalid
		}
	default:
		return oauthCredential{}, ErrInvalid
	}
	if len(c.RefreshToken) == 0 || len(c.RefreshToken) > maxOAuthRefreshToken || !safeHeaderSecret([]byte(c.RefreshToken)) {
		return oauthCredential{}, ErrInvalid
	}
	if c.Scope != "" && !oauthScopeOK(c.Scope) {
		return oauthCredential{}, ErrInvalid
	}
	return c, nil
}

// oauthTokenURLParts validates a canonical public HTTPS OAuth token endpoint
// URL (no query, no fragment, no userinfo, no IP literal, no special-use host).
func oauthTokenURLParts(raw string) (host, port string, ok bool) {
	if raw == "" || len(raw) > maxLabel || hasControl(raw) || strings.ContainsAny(raw, " \\@#%?*") {
		return "", "", false
	}
	u, err := url.Parse(raw)
	if err != nil || u == nil {
		return "", "", false
	}
	host, port, built, good := canonicalForm(u)
	if !good || built != raw || u.RawQuery != "" || u.Path == "" || specialDestination(host) {
		return "", "", false
	}
	return host, port, true
}

func oauthClientIDOK(id string) bool {
	if len(id) == 0 || len(id) > maxOAuthClientID {
		return false
	}
	if id[0] == ' ' || id[len(id)-1] == ' ' {
		return false
	}
	for i := 0; i < len(id); i++ {
		if id[i] < 0x20 || id[i] > 0x7e {
			return false
		}
	}
	return true
}

// oauthScopeOK validates RFC 6749 §3.3 space-delimited scope tokens.
func oauthScopeOK(scope string) bool {
	if len(scope) == 0 || len(scope) > maxOAuthScope {
		return false
	}
	if scope[0] == ' ' || scope[len(scope)-1] == ' ' {
		return false
	}
	prevSpace := false
	for i := 0; i < len(scope); i++ {
		c := scope[i]
		if c == ' ' {
			if prevSpace {
				return false
			}
			prevSpace = true
			continue
		}
		prevSpace = false
		if c != 0x21 && !(c >= 0x23 && c <= 0x5b) && !(c >= 0x5d && c <= 0x7e) {
			return false
		}
	}
	return true
}

// oauthReplacementAllowed verifies that replacing a provider-revoked OAuth
// credential supplies a valid OAuth payload with a different refresh token.
func oauthReplacementAllowed(oldRaw, newRaw []byte) bool {
	newCred, err := parseOAuthCredential(newRaw)
	if err != nil {
		return false
	}
	oldCred, err := parseOAuthCredential(oldRaw)
	if err != nil {
		return true
	}
	return subtle.ConstantTimeCompare([]byte(oldCred.RefreshToken), []byte(newCred.RefreshToken)) != 1
}

// setCredentialSecrets registers a credential's current secret bytes under a
// bounded per-credential slot in red (retiring any previously rotated values
// for that credential while retaining optional in-flight previous secrets).
func setCredentialSecrets(red *Redactor, credID, typ string, raw []byte, extra ...[]byte) {
	if red == nil || credID == "" {
		return
	}
	items := make([][]byte, 0, 3+len(extra))
	if len(raw) > 0 {
		items = append(items, raw)
	}
	if typ == CredTypeOAuth && len(raw) > 0 {
		if cred, err := parseOAuthCredential(raw); err == nil {
			items = append(items, []byte(cred.RefreshToken))
			if cred.ClientSecret != "" {
				items = append(items, []byte(cred.ClientSecret))
			}
		}
	}
	if typ == CredTypeDatabase && len(raw) > 0 {
		// Opaque pre-ADR-0038 database credentials remain valid; when raw
		// parses as an ADR 0038 database credential JSON, also register its
		// password explicitly in this credential's bounded redactor slot.
		if cred, err := parseDBCredentialMode(raw, true); err == nil && cred.Password != "" {
			items = append(items, []byte(cred.Password))
		}
	}
	items = append(items, extra...)
	red.SetSlot(credID, items...)
}

// oauthRefreshMatches reports whether c is still an active OAuth credential
// carrying expectedRefresh as its refresh_token (constant-time).
func oauthRefreshMatches(c credential, expectedRefresh string) bool {
	if c.Type != CredTypeOAuth || c.Lifecycle.State != StateActive {
		return false
	}
	parsed, err := parseOAuthCredential(c.Secret)
	if err != nil {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(parsed.RefreshToken), []byte(expectedRefresh)) == 1
}

func (s *Session) wipeOAuthCacheLocked() {
	for id, entry := range s.oauthCache {
		if entry != nil {
			wipe(entry.accessToken)
			entry.accessToken = nil
			wipe(entry.refreshHash[:])
		}
		delete(s.oauthCache, id)
	}
	s.oauthCache = nil
}

func (s *Session) evictOAuthCacheLocked(credID string) {
	if s.oauthCache == nil {
		return
	}
	if entry, ok := s.oauthCache[credID]; ok {
		if entry != nil {
			wipe(entry.accessToken)
			entry.accessToken = nil
			wipe(entry.refreshHash[:])
		}
		delete(s.oauthCache, credID)
	}
}

// reconcileOAuthCacheLocked drops any cached access token whose underlying
// credential was removed, replaced, revoked, or rotated externally.
func (s *Session) reconcileOAuthCacheLocked() {
	for credID, entry := range s.oauthCache {
		c, ok := s.credByID(credID)
		if !ok || c.Type != CredTypeOAuth || c.Lifecycle.State != StateActive || c.Gen != entry.credGen {
			s.evictOAuthCacheLocked(credID)
			continue
		}
		parsed, err := parseOAuthCredential(c.Secret)
		if err != nil {
			s.evictOAuthCacheLocked(credID)
			continue
		}
		sum := sha256.Sum256([]byte(parsed.RefreshToken))
		match := subtle.ConstantTimeCompare(sum[:], entry.refreshHash[:]) == 1
		wipe(sum[:])
		if !match {
			s.evictOAuthCacheLocked(credID)
		}
	}
}

func soleOAuthBroker(ops []string) bool {
	return len(ops) == 1 && ops[0] == OpOAuthBroker
}

func brokerStyleOp(op string) bool {
	return op == OpHTTPBroker || op == OpOAuthBroker
}

// oauthGrantOK validates oauth_broker scope fields at issuance.
func oauthGrantOK(ops []string, spec GrantSpec, credType string) error {
	if !slices.Contains(ops, OpOAuthBroker) {
		return nil
	}
	if !soleOAuthBroker(ops) || spec.CredentialClass != "" || spec.CredentialID == "" || credType != CredTypeOAuth {
		return ErrInvalid
	}
	if spec.SSHUsername != "" || len(spec.SSHHostKey) != 0 || spec.HTTPInjectName != "" {
		return ErrInvalid
	}
	if spec.HTTPInject != "" && spec.HTTPInject != InjectBearer {
		return ErrInvalid
	}
	if err := brokerGrantResourcePolicy(spec.Resource); err != nil {
		return err
	}
	if _, ok := canonicalMethods(spec.HTTPMethods); !ok {
		return ErrInvalid
	}
	return nil
}

// oauthGrantShape reports whether a stored grant is a canonical oauth_broker policy.
func oauthGrantShape(g grantRecord) bool {
	if !soleOAuthBroker(g.Operations) || g.CredentialClass != "" || safeID(g.CredentialID) == "" || g.KeyID != "" {
		return false
	}
	if g.SSHUsername != "" || len(g.SSHHostKey) != 0 {
		return false
	}
	if _, _, _, ok := brokerScope(g.Resource); !ok {
		return false
	}
	canonical, ok := canonicalMethods(g.HTTPMethods)
	return ok && slices.Equal(canonical, g.HTTPMethods) && g.HTTPInject == InjectBearer && g.HTTPInjectName == ""
}

func oauthCredScope(g grantRecord, op string) bool {
	if op != OpOAuthBroker {
		return true
	}
	return oauthGrantShape(g)
}

func validateOAuthGrant(g grantRecord, types map[string]string) error {
	if !slices.Contains(g.Operations, OpOAuthBroker) {
		return nil
	}
	if !oauthGrantShape(g) || types[g.CredentialID] != CredTypeOAuth {
		return ErrCorrupt
	}
	return nil
}

// screenOAuthCred checks oauth credential usability for Authorize without
// performing network I/O or returning any token bytes.
func (s *Session) screenOAuthCred(partial auditEvent) (auditEvent, error) {
	g, ok := s.grantByID(partial.GrantID)
	if !ok || !oauthGrantShape(g) || g.CredentialID != partial.CredID {
		partial.Result = resultFailed
		return partial, ErrBrokerUpstream
	}
	c, ok := s.credByID(partial.CredID)
	if !ok || c.Type != CredTypeOAuth {
		partial.Result = resultFailed
		return partial, ErrBrokerUpstream
	}
	if c.Lifecycle.State != StateActive {
		partial.Result = resultDeniedCredential
		return partial, ErrDeniedCredential
	}
	secret, ok := s.copySecret(partial.CredID)
	if !ok {
		partial.Result = resultFailed
		return partial, ErrBrokerUpstream
	}
	defer wipe(secret)
	if _, err := parseOAuthCredential(secret); err != nil {
		partial.Result = resultFailed
		return partial, ErrBrokerUpstream
	}
	return partial, nil
}

func decideOAuthBroker(grants []grantRecord, agentOK bool, agentID, credID, credType string, credOK bool, origin, method, path string, now time.Time) (result, grantID string) {
	return decideOAuthBrokerOrg(nil, grants, agentOK, agentID, credID, credType, credOK, origin, method, path, now)
}

func decideOAuthBrokerOrg(org *orgCustodyState, grants []grantRecord, agentOK bool, agentID, credID, credType string, credOK bool, origin, method, path string, now time.Time) (result, grantID string) {
	if !agentOK {
		return resultDeniedAgent, ""
	}
	if !credOK || credType != CredTypeOAuth {
		return resultDeniedCredential, ""
	}
	var active, revoked, deniedAuth, expired string
	bestScore, bestID, bestClass := -1, "", ""
	mine := 0
	for i := range grants {
		g := grants[i]
		if g.AgentID != agentID || !soleOAuthBroker(g.Operations) || !grantMatchesCred(g, credID, credType) {
			continue
		}
		mine++
		gOrigin, prefix, ok := brokerGrantScope(g.Resource)
		if !ok {
			continue
		}
		originOK := gOrigin == origin
		pathMatch := pathUnderPrefix(prefix, path)
		methodOK := methodAllowed(g.HTTPMethods, method)
		score := 0
		if originOK {
			score += 4
		}
		if pathMatch {
			score += 2
		}
		if methodOK {
			score += 1
		}
		class := ""
		switch {
		case !originOK:
			class = resultDeniedOrigin
		case !pathMatch:
			class = resultDeniedPath
		case !methodOK:
			class = resultDeniedMethod
		}
		if class != "" {
			if score > bestScore || (score == bestScore && g.ID < bestID) {
				bestScore, bestID, bestClass = score, g.ID, class
			}
			continue
		}
		switch {
		case g.RevokedAt != nil:
			revoked = preferID(revoked, g.ID)
		case org != nil && !grantAuthorityActive(org, g, now):
			deniedAuth = preferID(deniedAuth, g.ID)
		case !now.Before(g.ExpiresAt):
			expired = preferID(expired, g.ID)
		default:
			active = preferID(active, g.ID)
		}
	}
	switch {
	case active != "":
		return resultAllowed, active
	case revoked != "":
		return resultDeniedRevoked, revoked
	case deniedAuth != "":
		return resultDeniedAuthority, deniedAuth
	case expired != "":
		return resultDeniedExpired, expired
	case bestID != "":
		return bestClass, bestID
	case mine == 0:
		return resultDeniedMissing, ""
	}
	return resultDeniedScope, ""
}

func (s *Session) judgeOAuthBroker(agentID, credentialID, origin, method, path string) (auditEvent, error) {
	now, err := s.evaluationTime()
	if err != nil || safeID(agentID) == "" || safeID(credentialID) == "" || !brokerMethod(method) {
		return auditEvent{Result: resultDenied}, ErrInvalid
	}
	agentOK := s.agentExists(agentID)
	credID, credType, credOK := s.lookupCred(credentialID)
	result, grantID := decideOAuthBrokerOrg(s.org, s.grants, agentOK, agentID, credID, credType, credOK, origin, method, path, now)
	partial := auditEvent{Result: result, Operation: OpOAuthBroker, GrantID: grantID}
	if agentOK {
		partial.AgentID = agentID
	}
	if agentOK && credOK && result != resultDeniedAgent {
		partial.CredID = credID
		partial.CredType = credType
	}
	if result != resultAllowed {
		return partial, brokerDenial(result)
	}
	c, ok := s.credByID(credID)
	if !ok || c.Type != CredTypeOAuth || c.Lifecycle.State != StateActive {
		partial.Result = resultDeniedCredential
		return partial, ErrDeniedCredential
	}
	return partial, nil
}

// brokerOAuth is the trusted OAuth refresh-token broker path for one agent id.
func (s *Session) brokerOAuth(agentID string, req HTTPRequest) (HTTPResponse, error) {
	if err := s.begin(); err != nil {
		return HTTPResponse{}, err
	}
	defer s.end()
	return s.brokerOAuthUnlocked(context.Background(), agentID, req, nil)
}

func (s *Session) brokerOAuthUnlocked(ctx context.Context, agentID string, req HTTPRequest, bound *agentCapGrant) (HTTPResponse, error) {
	return s.brokerOAuthUnlockedWithCheck(ctx, agentID, req, bound, nil)
}

func (s *Session) brokerOAuthUnlockedWithCheck(ctx context.Context, agentID string, req HTTPRequest, bound *agentCapGrant, releaseCheck *RemoteReleaseCheck) (HTTPResponse, error) {
	if err := s.live(); err != nil {
		return HTTPResponse{}, err
	}
	if s.agentExists(agentID) && !s.agentActive(agentID) {
		method := ""
		if brokerMethod(req.Method) {
			method = req.Method
		}
		_, err := s.failExchange(s.destinationEvent(agentID, req.CredentialID, resultDeniedAgent, OpOAuthBroker), method, ErrDeniedAgent)
		return HTTPResponse{}, err
	}
	headers, headersOK := canonicalAgentHeaders(req.Headers)
	shapeOK := headersOK && brokerOriginOK(req.Origin) && strings.HasPrefix(req.Path, "/") &&
		len(req.Body) <= maxAgentBody && len(req.Query) <= maxAgentQuery && !bodyMisplaced(req.Method, req.Body)
	if safeID(req.CredentialID) == "" || !brokerMethod(req.Method) || !shapeOK {
		_, err := s.failExchange(auditEvent{Result: resultDenied}, "", ErrInvalid)
		return HTTPResponse{}, err
	}
	target := brokerTarget(req.Origin, req.Path, req.Query)
	_, host, port, class := classifyTarget(req.Method, target)
	switch class {
	case targetInvalid:
		_, err := s.failExchange(auditEvent{Result: resultDenied}, req.Method, ErrInvalid)
		return HTTPResponse{}, err
	case targetMalformed:
		_, err := s.failExchange(s.policyDenial(agentID, req.CredentialID, req.Method, target, resultDeniedMalformed, OpOAuthBroker), req.Method, ErrDeniedMalformed)
		return HTTPResponse{}, err
	case targetSSRF:
		_, err := s.failExchange(s.policyDenial(agentID, req.CredentialID, req.Method, target, resultDeniedSSRF, OpOAuthBroker), req.Method, ErrDeniedSSRF)
		return HTTPResponse{}, err
	case targetOrigin:
		_, err := s.failExchange(s.policyDenial(agentID, req.CredentialID, req.Method, target, resultDeniedOrigin, OpOAuthBroker), req.Method, ErrDeniedOrigin)
		return HTTPResponse{}, err
	}
	var partial auditEvent
	var cause error
	if bound != nil {
		partial, cause = s.judgeExactNetwork(agentID, *bound)
	} else {
		partial, cause = s.judgeOAuthBroker(agentID, req.CredentialID, req.Origin, req.Method, req.Path)
	}
	if cause != nil {
		_, err := s.failExchange(partial, req.Method, cause)
		return HTTPResponse{}, err
	}
	if req.Method == http.MethodDelete && s.policy.Destructive == DestructiveDeny {
		partial.Result = resultDeniedDestructive
		_, err := s.failExchange(partial, req.Method, ErrDeniedDestructive)
		return HTTPResponse{}, err
	}
	g, ok := s.grantByID(partial.GrantID)
	if !ok || !oauthGrantShape(g) {
		partial.Result = resultUpstreamError
		_, err := s.failExchange(partial, req.Method, ErrBrokerUpstream)
		return HTTPResponse{}, err
	}
	if methodOverridden(req.Query, req.Body, headers["Content-Type"]) {
		partial.Result = resultDeniedMalformed
		_, err := s.failExchange(partial, req.Method, ErrDeniedMalformed)
		return HTTPResponse{}, err
	}
	if ctx == nil {
		ctx = context.Background()
	}
	ctx, cancel := context.WithTimeout(ctx, brokerTimeout)
	defer cancel()

	call := brokerAttempt{
		credentialID: req.CredentialID,
		method:       req.Method,
		target:       target,
		operation:    OpOAuthBroker,
		origin:       req.Origin,
		path:         req.Path,
		query:        req.Query,
		headers:      headers,
		body:         req.Body,
		injection:    grantInjection{style: InjectBearer},
		bound:        bound,
		ctx:          ctx,
		releaseCheck: releaseCheck,
	}

	// Resolve API host DNS before spending a refresh token exchange.
	var ips []net.IP
	var lookupErr error
	s.duringCallback(func() {
		ips, lookupErr = s.lookupBroker(ctx, host)
	})
	if err := s.recheckOAuthGrant(agentID, partial, call, false); err != nil {
		return HTTPResponse{}, err
	}
	if lookupErr != nil || len(ips) == 0 || !publicIPs(ips) {
		partial.Result = resultDeniedDestination
		_, err := s.failExchange(partial, req.Method, ErrDeniedDestination)
		return HTTPResponse{}, err
	}
	pin := normalizeIP(ips[0])
	if !isPublicIP(pin) {
		partial.Result = resultDeniedDestination
		_, err := s.failExchange(partial, req.Method, ErrDeniedDestination)
		return HTTPResponse{}, err
	}

	// Run abuse guard before refreshing or transmitting any secret.
	seq := s.header.AuditSeq
	if err := s.abuseHook(AbuseDecision{
		AgentID:      partial.AgentID,
		GrantID:      partial.GrantID,
		CredentialID: partial.CredID,
		Action:       actionClass(req.Method),
		Class:        resultAllowed,
	}); err != nil {
		partial.Result = resultDeniedAbuse
		_, aerr := s.brokerAudit(partial, ErrDeniedAbuse)
		return HTTPResponse{}, aerr
	}
	if bound != nil {
		if err := s.checkExactNetwork(agentID, call, false); err != nil {
			return HTTPResponse{}, err
		}
	} else if s.header.AuditSeq != seq || s.defunct {
		return HTTPResponse{}, ErrStale
	}
	if err := s.live(); err != nil {
		return HTTPResponse{}, err
	}
	if req.Method == http.MethodDelete && s.policy.Destructive == DestructiveDeny {
		partial.Result = resultDeniedDestructive
		_, err := s.failExchange(partial, req.Method, ErrDeniedDestructive)
		return HTTPResponse{}, err
	}

	// Resolve access token (cache hit or singleflight provider refresh).
	resolved, audited, err := s.resolveOAuthToken(ctx, agentID, partial, call, false, false)
	if err != nil {
		if !audited && !capHost(err) {
			return HTTPResponse{}, s.failOAuthBrokerErr(partial, req.Method, err)
		}
		return HTTPResponse{}, err
	}
	defer resolved.wipe()

	// Optional test fault hook after token resolution and before API send.
	if fault := s.oauthFault; fault != nil {
		var faultErr error
		s.duringCallback(func() {
			faultErr = fault()
		})
		if faultErr != nil {
			partial.Result = resultUpstreamError
			_, aerr := s.failExchange(partial, req.Method, ErrBrokerUpstream)
			return HTTPResponse{}, aerr
		}
	}

	// Recheck authority after refresh/callbacks before committing allowed and
	// transmitting the access token.
	if err := s.recheckOAuthGrant(agentID, partial, call, false); err != nil {
		return HTTPResponse{}, err
	}
	if req.Method == http.MethodDelete && s.policy.Destructive == DestructiveDeny {
		partial.Result = resultDeniedDestructive
		_, err := s.failExchange(partial, req.Method, ErrDeniedDestructive)
		return HTTPResponse{}, err
	}
	if !safeHeaderSecret(resolved.accessToken) {
		partial.Result = resultUpstreamError
		_, err := s.failExchange(partial, req.Method, ErrBrokerUpstream)
		return HTTPResponse{}, err
	}

	upstream, err := buildOAuthAPIRequest(ctx, req.Method, target, headers, req.Body)
	if err != nil {
		partial.Result = resultUpstreamError
		_, aerr := s.failExchange(partial, req.Method, ErrBrokerUpstream)
		return HTTPResponse{}, aerr
	}
	if err := s.brokerCommit(partial, resultAllowed); err != nil {
		return HTTPResponse{}, err
	}

	return s.executeOAuthAPI(ctx, agentID, partial, call, upstream, pin, port, &resolved)
}

func (s *Session) executeOAuthAPI(ctx context.Context, agentID string, partial auditEvent, call brokerAttempt, upstream *http.Request, pin net.IP, port string, resolved *oauthResolved) (HTTPResponse, error) {
	retried := false
	for {
		if err := injectCredential(upstream, grantInjection{style: InjectBearer}, resolved.accessToken); err != nil {
			partial.Result = resultUpstreamError
			_, aerr := s.failExchange(partial, call.method, ErrBrokerUpstream)
			return HTTPResponse{}, aerr
		}
		resp, err := s.roundTrip(upstream, pin, port)
		clearCredential(upstream, grantInjection{style: InjectBearer})
		if err != nil {
			s.discard(resp)
			_, ferr := s.failTransport(partial, call.method, err)
			return HTTPResponse{}, ferr
		}
		code := 0
		if resp != nil {
			code = resp.StatusCode
		}
		// Evict any cached access token on every 401 Unauthorized (including
		// freshly fetched tokens and retry replacements) so a rejected token is
		// never reused on a later call. Automatic single-refresh retry remains
		// restricted to previously cached tokens on safe methods (GET/HEAD).
		if code == http.StatusUnauthorized {
			s.evictOAuthCacheLocked(partial.CredID)
			if resolved.fromCache && !retried && (call.method == http.MethodGet || call.method == http.MethodHead) {
				s.discard(resp)
				if err := s.recheckOAuthGrant(agentID, partial, call, true); err != nil {
					return HTTPResponse{}, err
				}
				if ctx.Err() != nil {
					partial.Result = resultUpstreamError
					_, aerr := s.failExchange(partial, call.method, ErrBrokerUpstream)
					return HTTPResponse{}, aerr
				}
				// Preserve the evicted cached access token in redactionSecrets
				// so a reflection of the old token is still caught on retry.
				oldAccess := append([]byte(nil), resolved.accessToken...)
				defer wipe(oldAccess)
				fresh, audited, rerr := s.resolveOAuthToken(ctx, agentID, partial, call, true, true)
				if rerr != nil {
					if capHost(rerr) {
						return HTTPResponse{}, rerr
					}
					if audited {
						return HTTPResponse{}, rerr
					}
					// Close the already-committed broker_http(allowed) row.
					return HTTPResponse{}, s.failOAuthBrokerErr(partial, call.method, rerr)
				}
				fresh.redactionSecrets = append(fresh.redactionSecrets, append([]byte(nil), oldAccess...))
				resolved.wipe()
				*resolved = fresh
				if err := s.recheckOAuthGrant(agentID, partial, call, true); err != nil {
					return HTTPResponse{}, err
				}
				nextReq, berr := buildOAuthAPIRequest(ctx, call.method, call.target, call.headers, call.body)
				if berr != nil {
					partial.Result = resultUpstreamError
					_, aerr := s.failExchange(partial, call.method, ErrBrokerUpstream)
					return HTTPResponse{}, aerr
				}
				upstream = nextReq
				retried = true
				continue
			}
		}

		if bareRedirect(resp) {
			s.discard(resp)
			_, ferr := s.finishKind(partial, call.method, 0, brokerBodyBad)
			return HTTPResponse{}, ferr
		}
		if status, kind := responseClass(code, nil); kind != brokerBodyOK {
			s.discard(resp)
			_, ferr := s.finishKind(partial, call.method, status, kind)
			return HTTPResponse{}, ferr
		}
		if bodyNotRedactable(code, resp.Header) {
			s.discard(resp)
			_, ferr := s.finishKind(partial, call.method, 0, brokerBodyBad)
			return HTTPResponse{}, ferr
		}
		var body []byte
		var truncated bool
		var readErr error
		s.duringCallback(func() { body, truncated, readErr = readTruncating(resp.Body, maxAgentBody) })
		defer wipe(body)
		readable := brokerReadableBody(body, truncated)
		if len(readable) < len(body) {
			wipe(body[len(readable):])
			body = readable
		}
		status, kind := responseClass(code, readErr)
		if kind == brokerBodyOK && bodyNotText(body) {
			kind = brokerBodyBad
		}
		var out HTTPResponse
		if kind == brokerBodyOK {
			projected, perr := projectResponseSecrets(grantInjection{style: InjectBearer}, resolved.redactionSecrets, resp.Header, body, truncated)
			if perr != nil {
				kind = brokerBodyBad
			} else {
				out = projected
			}
		}
		if err := s.checkExactNetwork(partial.AgentID, call, true); err != nil {
			wipe(out.Body)
			return HTTPResponse{}, err
		}
		finalStatus, ferr := s.finishKind(partial, call.method, status, kind)
		if ferr != nil {
			wipe(out.Body)
			return HTTPResponse{}, ferr
		}
		out.StatusCode = finalStatus
		return out, nil
	}
}

func buildOAuthAPIRequest(ctx context.Context, method, target string, headers map[string]string, body []byte) (*http.Request, error) {
	var send *bytes.Reader
	if len(body) > 0 {
		send = bytes.NewReader(body)
	}
	var r *http.Request
	var err error
	if send != nil {
		r, err = http.NewRequestWithContext(ctx, method, target, send)
	} else {
		r, err = http.NewRequestWithContext(ctx, method, target, nil)
	}
	if err != nil {
		return nil, ErrBrokerUpstream
	}
	applyAgentHeaders(r, headers)
	if r.URL == nil || r.URL.String() != target || r.URL.User != nil || r.Host != r.URL.Host ||
		r.Method != method || (r.Body != nil) != (len(body) > 0) ||
		r.ContentLength != int64(len(body)) || len(r.TransferEncoding) != 0 {
		return nil, ErrBrokerUpstream
	}
	return r, nil
}

func (s *Session) recheckOAuthGrant(agentID string, partial auditEvent, call brokerAttempt, sent bool) error {
	if err := s.live(); err != nil {
		return err
	}
	if call.bound != nil {
		return s.checkExactNetwork(agentID, call, sent)
	}
	if err := s.adoptLocked(); err != nil {
		return err
	}
	if s.defunct {
		return ErrStale
	}
	if s.agentExists(agentID) && !s.agentActive(agentID) {
		_, err := s.failExchange(s.destinationEvent(agentID, call.credentialID, resultDeniedAgent, OpOAuthBroker), call.method, ErrDeniedAgent)
		return err
	}
	again, cause := s.judgeOAuthBroker(agentID, call.credentialID, call.origin, call.method, call.path)
	if cause != nil {
		_, err := s.failExchange(again, call.method, cause)
		return err
	}
	if again.GrantID != partial.GrantID {
		// Inspect the originally authorized grant directly so we record its
		// exact terminal state (or an unattributed denied row that satisfies
		// validBrokerAudit) without retargeting onto a second active grant.
		g, ok := s.grantByID(partial.GrantID)
		if ok && g.RevokedAt != nil {
			partial.Result = resultDeniedRevoked
			_, err := s.failExchange(partial, call.method, ErrDeniedRevoked)
			return err
		}
		if ok {
			if now, err := s.evaluationTime(); err == nil {
				if s.org != nil && !grantAuthorityActive(s.org, g, now) {
					partial.Result = resultDeniedAuthority
					_, err := s.failExchange(partial, call.method, ErrDeniedAuthority)
					return err
				}
				if !now.Before(g.ExpiresAt) {
					partial.Result = resultDeniedExpired
					_, err := s.failExchange(partial, call.method, ErrDeniedExpired)
					return err
				}
			}
		}
		_, err := s.failExchange(auditEvent{Result: resultDenied}, call.method, ErrDenied)
		return err
	}
	return nil
}

func (s *Session) failOAuthBrokerErr(partial auditEvent, method string, cause error) error {
	switch {
	case errors.Is(cause, ErrDeniedCredential):
		partial.Result = resultDeniedCredential
	case errors.Is(cause, ErrDeniedRevoked):
		partial.Result = resultDeniedRevoked
	case errors.Is(cause, ErrDeniedAuthority):
		partial.Result = resultDeniedAuthority
	case errors.Is(cause, ErrDeniedExpired):
		partial.Result = resultDeniedExpired
	case errors.Is(cause, ErrDeniedAgent):
		partial.Result = resultDeniedAgent
	default:
		partial.Result = resultUpstreamError
	}
	_, err := s.failExchange(partial, method, cause)
	return err
}

// resolveOAuthToken returns a usable access token from the in-memory cache or
// via a singleflight-serialized provider token refresh. Caller holds s.mu.
// The returned bool reports whether a broker_http or oauth_refresh failure row
// has already been committed for an error result (so callers neither omit nor
// duplicate audit rows).
func (s *Session) resolveOAuthToken(ctx context.Context, agentID string, partial auditEvent, call brokerAttempt, forceRefresh, sent bool) (oauthResolved, bool, error) {
	credID := partial.CredID
	startSeq := s.oauthRefreshSeq[credID]
	waited := false

	for {
		if err := s.live(); err != nil {
			return oauthResolved{}, false, err
		}
		c, ok := s.credByID(credID)
		if !ok || c.Type != CredTypeOAuth || c.Lifecycle.State != StateActive {
			return oauthResolved{}, false, ErrDeniedCredential
		}
		rawSecret, ok := s.copySecret(credID)
		if !ok {
			return oauthResolved{}, false, ErrBrokerUpstream
		}
		cred, perr := parseOAuthCredential(rawSecret)
		wipe(rawSecret)
		if perr != nil {
			return oauthResolved{}, false, ErrBrokerUpstream
		}
		now, err := s.evaluationTime()
		if err != nil {
			return oauthResolved{}, false, ErrBrokerUpstream
		}
		refHash := sha256.Sum256([]byte(cred.RefreshToken))

		// Check in-memory cache unless a forced refresh has not yet been
		// satisfied by a newer refresh completed while we waited.
		useCache := !forceRefresh || (waited && s.oauthRefreshSeq[credID] > startSeq)
		if useCache && s.oauthCache != nil {
			if entry := s.oauthCache[credID]; entry != nil {
				validGen := entry.credGen == c.Gen
				validRef := subtle.ConstantTimeCompare(entry.refreshHash[:], refHash[:]) == 1
				validWindow := !now.Before(entry.fetchedAt.Add(-oauthClockSkew)) && now.Before(entry.usableUntil)
				if validGen && validRef && validWindow && len(entry.accessToken) > 0 {
					access := append([]byte(nil), entry.accessToken...)
					secrets := buildOAuthRedactionSecrets(access, cred.RefreshToken, "", cred.ClientSecret)
					wipe(refHash[:])
					return oauthResolved{
						accessToken:      access,
						redactionSecrets: secrets,
						fromCache:        true,
					}, false, nil
				}
				// Stale or expired entry: wipe immediately.
				s.evictOAuthCacheLocked(credID)
			}
		}
		wipe(refHash[:])

		// If another call on this session is already refreshing credID, wait
		// with s.mu released so we do not race a rotating refresh token.
		if ch, busy := s.oauthRefreshing[credID]; busy {
			waited = true
			var waitErr error
			s.duringCallback(func() {
				select {
				case <-ch:
				case <-ctx.Done():
					waitErr = ctx.Err()
				}
			})
			if waitErr != nil {
				return oauthResolved{}, false, ErrBrokerUpstream
			}
			if err := s.recheckOAuthGrant(agentID, partial, call, sent); err != nil {
				return oauthResolved{}, true, err
			}
			continue
		}

		// Claim the singleflight slot for credID with deferred cleanup so
		// waiting callers are never stranded even on a panic.
		return s.runSingleflightOAuthRefresh(ctx, agentID, partial, call, c.Gen, cred, sent)
	}
}

func (s *Session) runSingleflightOAuthRefresh(ctx context.Context, agentID string, partial auditEvent, call brokerAttempt, startGen uint64, cred oauthCredential, sent bool) (oauthResolved, bool, error) {
	credID := partial.CredID
	if s.oauthRefreshing == nil {
		s.oauthRefreshing = map[string]chan struct{}{}
	}
	ch := make(chan struct{})
	s.oauthRefreshing[credID] = ch
	defer func() {
		if s.oauthRefreshing != nil && s.oauthRefreshing[credID] == ch {
			delete(s.oauthRefreshing, credID)
		}
		close(ch)
	}()
	return s.performOAuthRefresh(ctx, agentID, partial, call, startGen, cred, sent)
}

func buildOAuthRedactionSecrets(accessToken []byte, currentRefresh, oldRefresh, clientSecret string) [][]byte {
	var out [][]byte
	if len(accessToken) > 0 {
		out = append(out, append([]byte(nil), accessToken...))
	}
	if currentRefresh != "" {
		out = append(out, []byte(currentRefresh))
	}
	if oldRefresh != "" && oldRefresh != currentRefresh {
		out = append(out, []byte(oldRefresh))
	}
	if clientSecret != "" {
		out = append(out, []byte(clientSecret))
	}
	return out
}

func (s *Session) performOAuthRefresh(ctx context.Context, agentID string, partial auditEvent, call brokerAttempt, startGen uint64, cred oauthCredential, sent bool) (oauthResolved, bool, error) {
	tokenHost, tokenPort, ok := oauthTokenURLParts(cred.TokenURL)
	if !ok {
		if err := s.oauthRefreshAudit(partial, resultUpstreamError); err != nil {
			return oauthResolved{}, false, err
		}
		return oauthResolved{}, !sent, ErrBrokerUpstream
	}

	// Resolve token_url DNS unlocked.
	var tokenIPs []net.IP
	var lookupErr error
	s.duringCallback(func() {
		tokenIPs, lookupErr = s.lookupBroker(ctx, tokenHost)
	})
	if err := s.recheckOAuthGrant(agentID, partial, call, sent); err != nil {
		return oauthResolved{}, true, err
	}
	if lookupErr != nil || len(tokenIPs) == 0 || !publicIPs(tokenIPs) {
		if err := s.oauthRefreshAudit(partial, resultDeniedDestination); err != nil {
			return oauthResolved{}, false, err
		}
		return oauthResolved{}, !sent, ErrDeniedDestination
	}
	tokenPin := normalizeIP(tokenIPs[0])
	if !isPublicIP(tokenPin) {
		if err := s.oauthRefreshAudit(partial, resultDeniedDestination); err != nil {
			return oauthResolved{}, false, err
		}
		return oauthResolved{}, !sent, ErrDeniedDestination
	}

	// Re-read current credential after DNS callback to ensure we use the
	// freshest stored refresh token, confirm same generation, and verify the
	// pinned tokenHost/tokenPort still matches token_url.
	c, ok := s.credByID(partial.CredID)
	if !ok || c.Type != CredTypeOAuth || c.Lifecycle.State != StateActive {
		return oauthResolved{}, false, ErrDeniedCredential
	}
	if c.Gen != startGen {
		if aerr := s.oauthRefreshAudit(partial, resultUpstreamError); aerr != nil {
			return oauthResolved{}, false, aerr
		}
		return oauthResolved{}, true, ErrConflict
	}
	rawCur, ok := s.copySecret(partial.CredID)
	if !ok {
		return oauthResolved{}, false, ErrBrokerUpstream
	}
	cred, perr := parseOAuthCredential(rawCur)
	wipe(rawCur)
	if perr != nil {
		if err := s.oauthRefreshAudit(partial, resultUpstreamError); err != nil {
			return oauthResolved{}, false, err
		}
		return oauthResolved{}, !sent, ErrBrokerUpstream
	}
	if curHost, curPort, tokOK := oauthTokenURLParts(cred.TokenURL); !tokOK || curHost != tokenHost || curPort != tokenPort {
		if err := s.oauthRefreshAudit(partial, resultUpstreamError); err != nil {
			return oauthResolved{}, false, err
		}
		return oauthResolved{}, !sent, ErrBrokerUpstream
	}

	// Capture fetchedAt BEFORE sending the refresh request so latency errs
	// conservatively toward earlier token expiry.
	fetchedAt, err := s.evaluationTime()
	if err != nil {
		return oauthResolved{}, false, ErrBrokerUpstream
	}

	// Commit oauth_refresh(allowed) BEFORE transmitting refresh_token / client_secret.
	if err := s.oauthRefreshAudit(partial, resultAllowed); err != nil {
		return oauthResolved{}, false, err
	}

	tokenReq, formBody, err := buildOAuthRefreshRequest(ctx, cred)
	if err != nil {
		wipe(formBody)
		if aerr := s.oauthRefreshAudit(partial, resultUpstreamError); aerr != nil {
			return oauthResolved{}, false, aerr
		}
		return oauthResolved{}, !sent, ErrBrokerUpstream
	}
	defer wipe(formBody)

	resp, err := s.roundTrip(tokenReq, tokenPin, tokenPort)
	tokenReq.Header.Del("Authorization")
	if err != nil {
		s.discard(resp)
		if err := s.live(); err != nil {
			return oauthResolved{}, false, err
		}
		if errors.Is(err, errRedirectRefused) {
			if aerr := s.oauthRefreshAudit(partial, resultDeniedRedirect); aerr != nil {
				return oauthResolved{}, false, aerr
			}
			return oauthResolved{}, !sent, ErrDeniedRedirect
		}
		if errors.Is(err, errDestination) {
			if aerr := s.oauthRefreshAudit(partial, resultDeniedDestination); aerr != nil {
				return oauthResolved{}, false, aerr
			}
			return oauthResolved{}, !sent, ErrDeniedDestination
		}
		if aerr := s.oauthRefreshAudit(partial, resultUpstreamError); aerr != nil {
			return oauthResolved{}, false, aerr
		}
		return oauthResolved{}, !sent, ErrBrokerUpstream
	}

	// Guard against 3xx responses returned directly by custom httpDo transports.
	if resp != nil && resp.StatusCode >= 300 && resp.StatusCode < 400 {
		redir := tokenRedirectClass(cred.TokenURL, resp)
		s.discard(resp)
		if err := s.live(); err != nil {
			return oauthResolved{}, false, err
		}
		if redir == resultDeniedRedirect {
			if aerr := s.oauthRefreshAudit(partial, resultDeniedRedirect); aerr != nil {
				return oauthResolved{}, false, aerr
			}
			return oauthResolved{}, !sent, ErrDeniedRedirect
		}
		if aerr := s.oauthRefreshAudit(partial, resultUpstreamError); aerr != nil {
			return oauthResolved{}, false, aerr
		}
		return oauthResolved{}, !sent, ErrBrokerUpstream
	}

	if resp == nil || bodyNotRedactable(resp.StatusCode, resp.Header) {
		s.discard(resp)
		if err := s.live(); err != nil {
			return oauthResolved{}, false, err
		}
		if aerr := s.oauthRefreshAudit(partial, resultUpstreamError); aerr != nil {
			return oauthResolved{}, false, aerr
		}
		return oauthResolved{}, !sent, ErrBrokerUpstream
	}

	var rawResp []byte
	var truncated bool
	var readErr error
	s.duringCallback(func() { rawResp, truncated, readErr = readTruncating(resp.Body, maxOAuthTokenResponse) })
	defer wipe(rawResp)

	if err := s.live(); err != nil {
		return oauthResolved{}, false, err
	}
	if err := s.adoptLocked(); err != nil {
		return oauthResolved{}, false, err
	}
	if readErr != nil || truncated {
		if aerr := s.oauthRefreshAudit(partial, resultUpstreamError); aerr != nil {
			return oauthResolved{}, false, aerr
		}
		return oauthResolved{}, !sent, ErrBrokerUpstream
	}

	tok, tokErr := parseOAuthTokenResponse(resp.StatusCode, rawResp)
	defer wipe(tok.accessToken)
	defer wipe(tok.rotatedRefresh)

	if tokErr != nil {
		if aerr := s.oauthRefreshAudit(partial, resultUpstreamError); aerr != nil {
			return oauthResolved{}, false, aerr
		}
		return oauthResolved{}, !sent, ErrBrokerUpstream
	}

	// Verify the credential has not been replaced, revoked, or concurrently
	// rotated by another unlocked session while roundTrip ran. Because
	// automatic rotations preserve Gen, compare the stored refresh_token with
	// the one actually exchanged rather than relying solely on Gen.
	curCred, curOK := s.credByID(partial.CredID)
	if !curOK || curCred.Type != CredTypeOAuth || curCred.Lifecycle.State != StateActive {
		if aerr := s.oauthRefreshAudit(partial, resultUpstreamError); aerr != nil {
			return oauthResolved{}, false, aerr
		}
		return oauthResolved{}, !sent, ErrDeniedCredential
	}
	if curCred.Gen != startGen || !oauthRefreshMatches(curCred, cred.RefreshToken) {
		if aerr := s.oauthRefreshAudit(partial, resultUpstreamError); aerr != nil {
			return oauthResolved{}, false, aerr
		}
		return oauthResolved{}, true, ErrConflict
	}

	// Provider-side revocation (RFC 6749 invalid_grant).
	if tok.providerRevoked {
		s.evictOAuthCacheLocked(partial.CredID)
		if err := s.persistOAuthRevocation(partial, startGen, cred.RefreshToken); err != nil {
			return oauthResolved{}, !sent, err
		}
		return oauthResolved{}, !sent, ErrDeniedCredential
	}

	// Handle refresh-token rotation if the provider returned a new refresh_token.
	activeRefresh := cred.RefreshToken
	oldRefresh := ""
	rotated := len(tok.rotatedRefresh) > 0 && subtle.ConstantTimeCompare(tok.rotatedRefresh, []byte(cred.RefreshToken)) != 1
	if rotated {
		if err := s.persistOAuthRotation(partial, startGen, cred, tok.rotatedRefresh); err != nil {
			return oauthResolved{}, !sent, err
		}
		oldRefresh = cred.RefreshToken
		activeRefresh = string(tok.rotatedRefresh)
	} else {
		if err := s.oauthRefreshAudit(partial, resultCompleted); err != nil {
			return oauthResolved{}, false, err
		}
	}

	if s.oauthRefreshSeq == nil {
		s.oauthRefreshSeq = map[string]uint64{}
	}
	s.oauthRefreshSeq[partial.CredID]++
	curSeq := s.oauthRefreshSeq[partial.CredID]

	// Cache in memory only when expires_in exceeds the clock-skew margin.
	s.evictOAuthCacheLocked(partial.CredID)
	if tok.expiresIn > 0 {
		ttl := time.Duration(tok.expiresIn) * time.Second
		if ttl > maxOAuthCacheTTL || ttl/time.Second != time.Duration(tok.expiresIn) {
			ttl = maxOAuthCacheTTL
		}
		if ttl > oauthClockSkew {
			if s.oauthCache == nil {
				s.oauthCache = map[string]*oauthCacheEntry{}
			}
			curCred, ok := s.credByID(partial.CredID)
			if ok && curCred.Lifecycle.State == StateActive && curCred.Gen == startGen {
				s.oauthCache[partial.CredID] = &oauthCacheEntry{
					accessToken: append([]byte(nil), tok.accessToken...),
					credGen:     curCred.Gen,
					refreshHash: sha256.Sum256([]byte(activeRefresh)),
					fetchedAt:   fetchedAt,
					usableUntil: fetchedAt.Add(ttl - oauthClockSkew),
					refreshSeq:  curSeq,
				}
			}
		}
	}

	accessCopy := append([]byte(nil), tok.accessToken...)
	secrets := buildOAuthRedactionSecrets(accessCopy, activeRefresh, oldRefresh, cred.ClientSecret)
	return oauthResolved{
		accessToken:      accessCopy,
		redactionSecrets: secrets,
		fromCache:        false,
	}, false, nil
}

func tokenRedirectClass(tokenURL string, resp *http.Response) string {
	if bareRedirect(resp) {
		return resultUpstreamError
	}
	base, err := url.Parse(tokenURL)
	if err != nil {
		return resultDeniedRedirect
	}
	loc, err := base.Parse(resp.Header.Get("Location"))
	if err != nil {
		return resultDeniedRedirect
	}
	if loc.Scheme == base.Scheme && loc.Host == base.Host {
		return resultUpstreamError
	}
	return resultDeniedRedirect
}

func buildOAuthRefreshRequest(ctx context.Context, cred oauthCredential) (*http.Request, []byte, error) {
	auth := cred.resolvedClientAuth()
	var parts []string
	parts = append(parts, "grant_type=refresh_token")
	parts = append(parts, "refresh_token="+url.QueryEscape(cred.RefreshToken))
	if cred.Scope != "" {
		parts = append(parts, "scope="+url.QueryEscape(cred.Scope))
	}
	if auth == oauthAuthNone || auth == oauthAuthPost {
		parts = append(parts, "client_id="+url.QueryEscape(cred.ClientID))
	}
	if auth == oauthAuthPost {
		parts = append(parts, "client_secret="+url.QueryEscape(cred.ClientSecret))
	}
	body := []byte(strings.Join(parts, "&"))
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, cred.TokenURL, bytes.NewReader(body))
	if err != nil {
		wipe(body)
		return nil, nil, ErrBrokerUpstream
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	if auth == oauthAuthBasic {
		// RFC 6749 §2.3.1: URL-encode client_id and client_secret before Basic base64.
		pair := []byte(url.QueryEscape(cred.ClientID) + ":" + url.QueryEscape(cred.ClientSecret))
		encoded := base64.StdEncoding.EncodeToString(pair)
		wipe(pair)
		req.Header.Set("Authorization", "Basic "+encoded)
	}
	if req.URL == nil || req.URL.String() != cred.TokenURL || req.URL.User != nil || req.Host != req.URL.Host ||
		req.ContentLength != int64(len(body)) || len(req.TransferEncoding) != 0 {
		req.Header.Del("Authorization")
		wipe(body)
		return nil, nil, ErrBrokerUpstream
	}
	return req, body, nil
}

// parseOAuthTokenResponse parses a bounded RFC 6749 §5.1 / §5.2 token endpoint
// response strictly. Duplicate top-level JSON keys, non-Bearer token_type,
// invalid expires_in, trailing data, and malformed tokens fail closed while
// ignoring benign extra provider metadata fields (including arrays/objects).
func parseOAuthTokenResponse(status int, body []byte) (oauthTokenResult, error) {
	if status != http.StatusOK && status != http.StatusBadRequest && status != http.StatusUnauthorized {
		return oauthTokenResult{}, ErrBrokerUpstream
	}
	if len(body) == 0 || bodyNotText(body) {
		return oauthTokenResult{}, ErrBrokerUpstream
	}
	fields, err := parseStrictTopLevelJSONObject(body)
	if err != nil {
		return oauthTokenResult{}, ErrBrokerUpstream
	}
	if status == http.StatusBadRequest || status == http.StatusUnauthorized {
		if rawErr, ok := fields["error"]; ok {
			var errCode string
			if json.Unmarshal(rawErr, &errCode) == nil && errCode == "invalid_grant" {
				return oauthTokenResult{providerRevoked: true}, nil
			}
		}
		return oauthTokenResult{}, ErrBrokerUpstream
	}
	rawAccess, ok := fields["access_token"]
	if !ok {
		return oauthTokenResult{}, ErrBrokerUpstream
	}
	var accessToken string
	if err := json.Unmarshal(rawAccess, &accessToken); err != nil || len(accessToken) == 0 || len(accessToken) > maxOAuthAccessToken || !safeHeaderSecret([]byte(accessToken)) {
		return oauthTokenResult{}, ErrBrokerUpstream
	}
	rawType, ok := fields["token_type"]
	if !ok {
		return oauthTokenResult{}, ErrBrokerUpstream
	}
	var tokenType string
	if err := json.Unmarshal(rawType, &tokenType); err != nil || !strings.EqualFold(tokenType, "bearer") {
		return oauthTokenResult{}, ErrBrokerUpstream
	}
	var expiresIn int64
	if rawExp, ok := fields["expires_in"]; ok && string(rawExp) != "null" {
		n, good := parseI64(string(rawExp))
		if !good || n < 0 {
			return oauthTokenResult{}, ErrBrokerUpstream
		}
		expiresIn = n
	}
	var rotated []byte
	if rawRT, ok := fields["refresh_token"]; ok && string(rawRT) != "null" {
		var rt string
		if err := json.Unmarshal(rawRT, &rt); err != nil {
			return oauthTokenResult{}, ErrBrokerUpstream
		}
		if rt != "" {
			if len(rt) > maxOAuthRefreshToken || !safeHeaderSecret([]byte(rt)) {
				return oauthTokenResult{}, ErrBrokerUpstream
			}
			rotated = []byte(rt)
		}
	}
	return oauthTokenResult{
		accessToken:    []byte(accessToken),
		rotatedRefresh: rotated,
		expiresIn:      expiresIn,
	}, nil
}

// parseStrictTopLevelJSONObject reads one JSON object and rejects duplicate
// top-level keys and trailing tokens.
func parseStrictTopLevelJSONObject(body []byte) (map[string]json.RawMessage, error) {
	dec := json.NewDecoder(bytes.NewReader(body))
	tok, err := dec.Token()
	if err != nil {
		return nil, ErrBrokerUpstream
	}
	delim, ok := tok.(json.Delim)
	if !ok || delim != '{' {
		return nil, ErrBrokerUpstream
	}
	fields := map[string]json.RawMessage{}
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return nil, ErrBrokerUpstream
		}
		key, ok := keyTok.(string)
		if !ok {
			return nil, ErrBrokerUpstream
		}
		if _, dup := fields[key]; dup || len(fields) >= 128 {
			return nil, ErrBrokerUpstream
		}
		var raw json.RawMessage
		if err := dec.Decode(&raw); err != nil {
			return nil, ErrBrokerUpstream
		}
		fields[key] = bytes.TrimSpace(raw)
	}
	endTok, err := dec.Token()
	if err != nil {
		return nil, ErrBrokerUpstream
	}
	if endDelim, ok := endTok.(json.Delim); !ok || endDelim != '}' {
		return nil, ErrBrokerUpstream
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return nil, ErrBrokerUpstream
	}
	return fields, nil
}

// persistOAuthRotation atomically persists a provider-rotated refresh token in
// the encrypted vault alongside an oauth_refresh(rotated) audit row.
// credential.Gen and credential.Health stay unchanged so live capability
// handles remain valid and matchHealth stays intact.
func (s *Session) persistOAuthRotation(partial auditEvent, startGen uint64, cred oauthCredential, newRefresh []byte) error {
	next := cloneCreds(s.creds)
	idx := credIndex(next, partial.CredID)
	if idx < 0 || next[idx].Type != CredTypeOAuth || next[idx].Lifecycle.State != StateActive {
		if aerr := s.oauthRefreshAudit(partial, resultUpstreamError); aerr != nil {
			return aerr
		}
		return ErrDeniedCredential
	}
	if next[idx].Gen != startGen || !oauthRefreshMatches(next[idx], cred.RefreshToken) {
		if aerr := s.oauthRefreshAudit(partial, resultUpstreamError); aerr != nil {
			return aerr
		}
		return ErrConflict
	}
	updated := cred
	updated.RefreshToken = string(newRefresh)
	encoded, err := json.Marshal(updated)
	if err != nil {
		return ErrIO
	}
	oldSecret := next[idx].Secret
	next[idx].Secret = encoded
	next[idx].Lifecycle.UpdatedAt = s.now()
	// Replace this credential's bounded redactor slot: retain the new encoded
	// payload, new refresh_token, client_secret, and only the immediately
	// superseded in-flight refresh_token so historical rotations do not grow
	// session memory without bound.
	setCredentialSecrets(s.redactor, partial.CredID, CredTypeOAuth, encoded, []byte(cred.RefreshToken))
	ev := auditEvent{
		Action:    actionOAuthRefresh,
		Result:    resultRotated,
		AgentID:   partial.AgentID,
		GrantID:   partial.GrantID,
		CredID:    partial.CredID,
		CredType:  CredTypeOAuth,
		Operation: OpOAuthBroker,
	}
	if err := s.writeAudit(ev, next, s.agents, s.grants); err != nil {
		// Restore slot to the uncommitted credential bytes on rollback.
		setCredentialSecrets(s.redactor, partial.CredID, CredTypeOAuth, oldSecret)
		wipe(encoded)
		return err
	}
	wipe(oldSecret)
	return nil
}

// persistOAuthRevocation atomically marks an OAuth credential StateRevoked
// alongside an oauth_refresh(provider_revoked) audit row when the provider
// rejects the refresh token with invalid_grant.
func (s *Session) persistOAuthRevocation(partial auditEvent, startGen uint64, exchangedRefresh string) error {
	next := cloneCreds(s.creds)
	idx := credIndex(next, partial.CredID)
	if idx < 0 || next[idx].Type != CredTypeOAuth {
		if aerr := s.oauthRefreshAudit(partial, resultUpstreamError); aerr != nil {
			return aerr
		}
		return ErrDeniedCredential
	}
	if next[idx].Gen != startGen || !oauthRefreshMatches(next[idx], exchangedRefresh) {
		if aerr := s.oauthRefreshAudit(partial, resultUpstreamError); aerr != nil {
			return aerr
		}
		return ErrConflict
	}
	next[idx].Lifecycle.State = StateRevoked
	next[idx].Lifecycle.UpdatedAt = s.now()
	ev := auditEvent{
		Action:    actionOAuthRefresh,
		Result:    resultProviderRevoked,
		AgentID:   partial.AgentID,
		GrantID:   partial.GrantID,
		CredID:    partial.CredID,
		CredType:  CredTypeOAuth,
		Operation: OpOAuthBroker,
	}
	return s.writeAudit(ev, next, s.agents, s.grants)
}

func (s *Session) oauthRefreshAudit(partial auditEvent, result string) error {
	ev := auditEvent{
		Action:    actionOAuthRefresh,
		Result:    result,
		AgentID:   partial.AgentID,
		GrantID:   partial.GrantID,
		CredID:    partial.CredID,
		CredType:  CredTypeOAuth,
		Operation: OpOAuthBroker,
	}
	return s.finish(ev, nil)
}
