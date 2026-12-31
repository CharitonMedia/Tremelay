package vault

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
)

const (
	// OpBrowserFormLogin authorizes one bounded, template-pinned browser login
	// submission in an isolated broker-owned browser. It returns only a fixed
	// receipt and never exposes credentials, cookies, DOM, or session state.
	// See ADR 0040.
	OpBrowserFormLogin = "browser_form_login"

	// CredTypePassword is the only credential type browser_form_login accepts.
	CredTypePassword = "password"

	// BrowserLoginEnctypeForm is the sole supported form encoding in v1.
	BrowserLoginEnctypeForm = "application/x-www-form-urlencoded"

	// BrowserOutcomeSubmitted and BrowserOutcomeRejected are the closed-set
	// agent-visible receipt outcomes for browser_form_login.
	BrowserOutcomeSubmitted = "submitted"
	BrowserOutcomeRejected  = "rejected"

	maxBrowserTemplates      = 64
	maxBrowserIdentLen       = 128
	maxBrowserUsernameLen    = 256
	defaultBrowserLifetime   = 30 * time.Second
	defaultBrowserNavTimeout = 10 * time.Second
	defaultBrowserSubTimeout = 10 * time.Second
)

var (
	// ErrBrowserDisabled means the browser login prototype flag is not enabled.
	ErrBrowserDisabled = errors.New("browser form login is not enabled")
	// ErrBrowserBusy means the daemon's concurrent browser slot cap is saturated.
	ErrBrowserBusy = errors.New("browser form login is busy")
	// ErrBrowserUnsupported means the platform, mode, or browser fails security requirements.
	ErrBrowserUnsupported = errors.New("browser form login is unsupported in this configuration")
	// ErrBrowserUpstream means the browser execution or upstream login failed.
	ErrBrowserUpstream = errors.New("browser form login failed")
	// ErrTemplateNotFound means the named browser login template does not exist.
	ErrTemplateNotFound = errors.New("browser login template not found")
)

// BrowserLoginTemplate is an owner-enrolled, versioned login form binding stored
// inside the encrypted vault document. Every update monotonically increments
// Revision, invalidating grants pinned to earlier revisions.
type BrowserLoginTemplate struct {
	ID                          string `json:"id"`
	Revision                    uint64 `json:"revision"`
	Label                       string `json:"label"`
	LoginURL                    string `json:"login_url"`
	ActionURL                   string `json:"action_url"`
	Method                      string `json:"method"`
	Enctype                     string `json:"enctype"`
	FormID                      string `json:"form_id,omitempty"`
	FormName                    string `json:"form_name,omitempty"`
	Username                    string `json:"username,omitempty"`
	UsernameFieldID             string `json:"username_field_id,omitempty"`
	UsernameFieldName           string `json:"username_field_name,omitempty"`
	PasswordFieldID             string `json:"password_field_id,omitempty"`
	PasswordFieldName           string `json:"password_field_name,omitempty"`
	SubmitControlID             string `json:"submit_control_id,omitempty"`
	SubmitControlName           string `json:"submit_control_name,omitempty"`
	TLSPinSHA256                string `json:"tls_pin_sha256,omitempty"`
	AllowSameOriginSubresources bool   `json:"allow_same_origin_subresources,omitempty"`
	SuccessStatus               []int  `json:"success_status"`
	SuccessElementID            string `json:"success_element_id,omitempty"`
}

// BrowserLoginRequest is one agent-facing call to execute a bound browser login.
// It names only the credential and canonical resource (login URL). Callers
// cannot supply URLs, selectors, scripts, headers, cookies, or secrets.
type BrowserLoginRequest struct {
	CredentialID string
	Resource     string
}

// BrowserLoginReceipt is the closed, bounded agent-visible projection of a
// completed browser_form_login attempt. Cookies, DOM, headers, storage,
// screenshots, DevTools traffic, and credentials are never fields.
type BrowserLoginReceipt struct {
	Outcome     string    `json:"outcome"`
	StatusCode  int       `json:"status_code"`
	TemplateID  string    `json:"template_id"`
	TemplateRev uint64    `json:"template_rev"`
	SubmittedAt time.Time `json:"submitted_at"`
}

// BrowserRunRequest carries the broker-resolved, pre-validated parameters for
// one isolated browser login invocation. Secret is wiped by the caller and
// must be wiped immediately after pipe injection by the runner.
// DialContext, when non-nil (tests only), dials the validated pinned IP:port.
type BrowserRunRequest struct {
	Template     BrowserLoginTemplate
	Workflow     *BrowserWorkflow
	ApprovedHost string
	ApprovedPort string
	PinnedIP     net.IP
	Password     []byte
	DialContext  func(ctx context.Context, network, addr string) (net.Conn, error)
}

// BrowserRunResult is the secret-free outcome returned by a BrowserRunner.
type BrowserRunResult struct {
	Outcome    string
	StatusCode int
	AuditCode  string
	ReadFields map[string]any
}

// BrowserRunner executes one isolated browser form login outside Session.mu.
// revalidate MUST be called before credential injection and again inside CDP
// Fetch.requestPaused before releasing the credential-bearing POST onto the wire.
type BrowserRunner interface {
	RunLogin(ctx context.Context, req BrowserRunRequest, revalidate func() error) (BrowserRunResult, error)
}

// SetBrowserRunner installs the process-local isolated browser runner and its
// concurrency limit (1..2). A nil runner keeps browser_form_login disabled
// (fail-closed, off by default). Agent principals have no method to set it.
func (s *Session) SetBrowserRunner(runner BrowserRunner, maxConcurrent int) error {
	if err := s.begin(); err != nil {
		return err
	}
	defer s.end()
	if s.org != nil {
		return ErrBrowserUnsupported
	}
	if runner == nil {
		s.browserReadEnabled = false
		s.browserRunner = nil
		s.browserSem = nil
		return nil
	}
	if maxConcurrent < 1 || maxConcurrent > 2 {
		return ErrInvalid
	}
	s.browserReadEnabled = false
	s.browserRunner = runner
	s.browserSem = make(chan struct{}, maxConcurrent)
	return nil
}

// CreateBrowserTemplate enrolls a new version-1 login template in the vault.
func (s *Session) CreateBrowserTemplate(tpl BrowserLoginTemplate) (BrowserLoginTemplate, error) {
	if err := s.begin(); err != nil {
		return BrowserLoginTemplate{}, err
	}
	defer s.end()
	if s.org != nil {
		return BrowserLoginTemplate{}, ErrBrowserUnsupported
	}
	if len(s.browserTemplates) >= maxBrowserTemplates {
		return BrowserLoginTemplate{}, s.denyAction(actionBrowserTemplateCreate, ErrInvalid)
	}
	norm, err := normalizeBrowserTemplate(tpl)
	if err != nil {
		return BrowserLoginTemplate{}, s.denyAction(actionBrowserTemplateCreate, err)
	}
	id, err := newID()
	if err != nil {
		return BrowserLoginTemplate{}, err
	}
	norm.ID = id
	norm.Revision = 1
	next := append(append([]BrowserLoginTemplate{}, s.browserTemplates...), norm)
	ev, err := nextEvent(s.audit, actionBrowserTemplateCreate, s.id, "", "", resultAllowed)
	if err != nil {
		return BrowserLoginTemplate{}, err
	}
	if err := s.commitTemplates(ev, next); err != nil {
		return BrowserLoginTemplate{}, err
	}
	return cloneBrowserTemplate(norm), nil
}

// UpdateBrowserTemplate updates an enrolled login template and monotonically
// increments its Revision, invalidating existing grants pinned to older revisions.
func (s *Session) UpdateBrowserTemplate(id string, tpl BrowserLoginTemplate) (BrowserLoginTemplate, error) {
	if err := s.begin(); err != nil {
		return BrowserLoginTemplate{}, err
	}
	defer s.end()
	if s.org != nil {
		return BrowserLoginTemplate{}, ErrBrowserUnsupported
	}
	if safeID(id) == "" {
		return BrowserLoginTemplate{}, s.denyAction(actionBrowserTemplateUpdate, ErrInvalid)
	}
	idx := s.browserTemplateIndex(id)
	if idx < 0 {
		return BrowserLoginTemplate{}, s.denyAction(actionBrowserTemplateUpdate, ErrTemplateNotFound)
	}
	norm, err := normalizeBrowserTemplate(tpl)
	if err != nil {
		return BrowserLoginTemplate{}, s.denyAction(actionBrowserTemplateUpdate, err)
	}
	norm.ID = id
	norm.Revision = s.browserTemplates[idx].Revision + 1
	next := append([]BrowserLoginTemplate{}, s.browserTemplates...)
	next[idx] = norm
	ev, err := nextEvent(s.audit, actionBrowserTemplateUpdate, s.id, "", "", resultAllowed)
	if err != nil {
		return BrowserLoginTemplate{}, err
	}
	if err := s.commitTemplates(ev, next); err != nil {
		return BrowserLoginTemplate{}, err
	}
	return cloneBrowserTemplate(norm), nil
}

// DeleteBrowserTemplate removes an enrolled login template. Existing grants
// referencing the deleted template remain fail-closed on invocation.
func (s *Session) DeleteBrowserTemplate(id string) error {
	if err := s.begin(); err != nil {
		return err
	}
	defer s.end()
	if s.org != nil {
		return ErrBrowserUnsupported
	}
	if safeID(id) == "" {
		return s.denyAction(actionBrowserTemplateDelete, ErrInvalid)
	}
	idx := s.browserTemplateIndex(id)
	if idx < 0 {
		return s.denyAction(actionBrowserTemplateDelete, ErrTemplateNotFound)
	}
	next := append(append([]BrowserLoginTemplate{}, s.browserTemplates[:idx]...), s.browserTemplates[idx+1:]...)
	ev, err := nextEvent(s.audit, actionBrowserTemplateDelete, s.id, "", "", resultAllowed)
	if err != nil {
		return err
	}
	return s.commitTemplates(ev, next)
}

// ListBrowserTemplates returns copies of all human-enrolled browser templates.
func (s *Session) ListBrowserTemplates() ([]BrowserLoginTemplate, error) {
	if err := s.begin(); err != nil {
		return nil, err
	}
	defer s.end()
	if s.org != nil {
		return nil, ErrBrowserUnsupported
	}
	out := make([]BrowserLoginTemplate, len(s.browserTemplates))
	for i := range s.browserTemplates {
		out[i] = cloneBrowserTemplate(s.browserTemplates[i])
	}
	slices.SortFunc(out, func(a, b BrowserLoginTemplate) int {
		return strings.Compare(a.ID, b.ID)
	})
	return out, nil
}

// GetBrowserTemplate returns a copy of one enrolled template by ID.
func (s *Session) GetBrowserTemplate(id string) (BrowserLoginTemplate, error) {
	if err := s.begin(); err != nil {
		return BrowserLoginTemplate{}, err
	}
	defer s.end()
	if s.org != nil {
		return BrowserLoginTemplate{}, ErrBrowserUnsupported
	}
	if safeID(id) == "" {
		return BrowserLoginTemplate{}, ErrInvalid
	}
	idx := s.browserTemplateIndex(id)
	if idx < 0 {
		return BrowserLoginTemplate{}, ErrTemplateNotFound
	}
	return cloneBrowserTemplate(s.browserTemplates[idx]), nil
}

func (s *Session) browserTemplateIndex(id string) int {
	for i := range s.browserTemplates {
		if s.browserTemplates[i].ID == id {
			return i
		}
	}
	return -1
}

func (s *Session) browserTemplateByID(id string) (BrowserLoginTemplate, bool) {
	idx := s.browserTemplateIndex(id)
	if idx < 0 {
		return BrowserLoginTemplate{}, false
	}
	return cloneBrowserTemplate(s.browserTemplates[idx]), true
}

func cloneBrowserTemplate(t BrowserLoginTemplate) BrowserLoginTemplate {
	cp := t
	cp.SuccessStatus = append([]int(nil), t.SuccessStatus...)
	return cp
}

func validBrowserIdent(s string) bool {
	if len(s) == 0 || len(s) > maxBrowserIdentLen {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		ok := (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
			c == '_' || c == '-' || c == '.' || c == ':'
		if !ok {
			return false
		}
	}
	return true
}

func validBrowserUsername(s string) bool {
	if len(s) > maxBrowserUsernameLen {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] > 0x7e {
			return false
		}
	}
	return true
}

func validHexSHA256(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	_, err := hex.DecodeString(s)
	return err == nil
}

// canonicalBrowserHTTPSURL validates a strict canonical public HTTPS URL with
// non-empty path, no query, no fragment, no percent-encoding, and no SSRF/IP host.
func canonicalBrowserHTTPSURL(raw string) (host, port, origin string, err error) {
	if raw == "" || len(raw) > maxLabel || hasControl(raw) || strings.ContainsAny(raw, " \\@#%*?") {
		return "", "", "", ErrInvalid
	}
	canonical, h, p, class := classifyTarget(http.MethodPost, raw)
	if class != targetOK || canonical != http.MethodPost+" "+raw {
		return "", "", "", ErrInvalid
	}
	u, perr := url.Parse(raw)
	if perr != nil || u == nil || u.Scheme != "https" || u.RawQuery != "" || u.Fragment != "" || u.Path == "" {
		return "", "", "", ErrInvalid
	}
	orig := "https://" + h
	if p != "443" {
		orig += ":" + p
	}
	return h, p, orig, nil
}

func normalizeBrowserTemplate(in BrowserLoginTemplate) (BrowserLoginTemplate, error) {
	if err := validateLabel(in.Label); err != nil {
		return BrowserLoginTemplate{}, ErrInvalid
	}
	_, _, loginOrig, err := canonicalBrowserHTTPSURL(in.LoginURL)
	if err != nil {
		return BrowserLoginTemplate{}, ErrInvalid
	}
	_, _, actionOrig, err := canonicalBrowserHTTPSURL(in.ActionURL)
	if err != nil {
		return BrowserLoginTemplate{}, ErrInvalid
	}
	// Same-origin binding enforced strictly in v1 (ADR 0040 Section 5.1).
	if loginOrig != actionOrig {
		return BrowserLoginTemplate{}, ErrInvalid
	}
	method := in.Method
	if method == "" {
		method = http.MethodPost
	}
	if method != http.MethodPost {
		return BrowserLoginTemplate{}, ErrInvalid
	}
	enctype := in.Enctype
	if enctype == "" {
		enctype = BrowserLoginEnctypeForm
	}
	if enctype != BrowserLoginEnctypeForm {
		return BrowserLoginTemplate{}, ErrInvalid
	}
	if in.FormID == "" && in.FormName == "" {
		return BrowserLoginTemplate{}, ErrInvalid
	}
	if (in.FormID != "" && !validBrowserIdent(in.FormID)) || (in.FormName != "" && !validBrowserIdent(in.FormName)) {
		return BrowserLoginTemplate{}, ErrInvalid
	}
	if !validBrowserUsername(in.Username) {
		return BrowserLoginTemplate{}, ErrInvalid
	}
	if in.Username != "" {
		if in.UsernameFieldID == "" && in.UsernameFieldName == "" {
			return BrowserLoginTemplate{}, ErrInvalid
		}
		if (in.UsernameFieldID != "" && !validBrowserIdent(in.UsernameFieldID)) ||
			(in.UsernameFieldName != "" && !validBrowserIdent(in.UsernameFieldName)) {
			return BrowserLoginTemplate{}, ErrInvalid
		}
	} else if in.UsernameFieldID != "" || in.UsernameFieldName != "" {
		return BrowserLoginTemplate{}, ErrInvalid
	}
	if in.PasswordFieldID == "" && in.PasswordFieldName == "" {
		return BrowserLoginTemplate{}, ErrInvalid
	}
	if (in.PasswordFieldID != "" && !validBrowserIdent(in.PasswordFieldID)) ||
		(in.PasswordFieldName != "" && !validBrowserIdent(in.PasswordFieldName)) {
		return BrowserLoginTemplate{}, ErrInvalid
	}
	if in.SubmitControlID == "" && in.SubmitControlName == "" {
		return BrowserLoginTemplate{}, ErrInvalid
	}
	if (in.SubmitControlID != "" && !validBrowserIdent(in.SubmitControlID)) ||
		(in.SubmitControlName != "" && !validBrowserIdent(in.SubmitControlName)) {
		return BrowserLoginTemplate{}, ErrInvalid
	}
	if in.TLSPinSHA256 != "" && !validHexSHA256(in.TLSPinSHA256) {
		return BrowserLoginTemplate{}, ErrInvalid
	}
	if in.SuccessElementID != "" && !validBrowserIdent(in.SuccessElementID) {
		return BrowserLoginTemplate{}, ErrInvalid
	}
	statuses := in.SuccessStatus
	if len(statuses) == 0 {
		statuses = []int{http.StatusOK}
	}
	statuses = append([]int(nil), statuses...)
	slices.Sort(statuses)
	prev := 0
	for _, st := range statuses {
		if st == prev || (st != http.StatusOK && st != http.StatusCreated && st != http.StatusNoContent) {
			return BrowserLoginTemplate{}, ErrInvalid
		}
		prev = st
	}
	out := cloneBrowserTemplate(in)
	out.Method = method
	out.Enctype = enctype
	out.SuccessStatus = statuses
	return out, nil
}

func validateBrowserTemplatesStored(templates []BrowserLoginTemplate) error {
	if len(templates) > maxBrowserTemplates {
		return ErrCorrupt
	}
	seen := make(map[string]struct{}, len(templates))
	for _, t := range templates {
		if safeID(t.ID) == "" || t.Revision == 0 {
			return ErrCorrupt
		}
		if _, dup := seen[t.ID]; dup {
			return ErrCorrupt
		}
		seen[t.ID] = struct{}{}
		norm, err := normalizeBrowserTemplate(t)
		if err != nil {
			return ErrCorrupt
		}
		if norm.Method != t.Method || norm.Enctype != t.Enctype || !slices.Equal(norm.SuccessStatus, t.SuccessStatus) {
			return ErrCorrupt
		}
	}
	return nil
}

func soleBrowserLogin(ops []string) bool {
	return len(ops) == 1 && ops[0] == OpBrowserFormLogin
}

func browserGrantShape(g grantRecord) bool {
	return len(g.Operations) == 1 && browserOperation(g.Operations[0]) &&
		g.CredentialClass == "" && safeID(g.CredentialID) != "" &&
		safeID(g.TemplateID) != "" && g.TemplateRev > 0 &&
		g.KeyID == "" && g.SSHUsername == "" && len(g.SSHHostKey) == 0 &&
		len(g.HTTPMethods) == 0 && g.HTTPInject == "" && g.HTTPInjectName == ""
}

func browserGrantOK(s *Session, ops []string, spec GrantSpec, credType string) (uint64, error) {
	read := slices.Contains(ops, OpBrowserRead)
	if !read && (spec.WorkflowID != "" || spec.WorkflowRev != 0) {
		return 0, ErrInvalid
	}
	if !read && !slices.Contains(ops, OpBrowserFormLogin) {
		if spec.TemplateID != "" || spec.TemplateRev != 0 {
			return 0, ErrInvalid
		}
		return 0, nil
	}
	if s.org != nil {
		return 0, ErrBrowserUnsupported
	}
	if (len(ops) != 1 || !browserOperation(ops[0])) || spec.CredentialClass != "" || spec.CredentialID == "" || credType != CredTypePassword {
		return 0, ErrInvalid
	}
	if spec.SSHUsername != "" || len(spec.SSHHostKey) != 0 || len(spec.HTTPMethods) != 0 || spec.HTTPInject != "" || spec.HTTPInjectName != "" {
		return 0, ErrInvalid
	}
	if safeID(spec.TemplateID) == "" {
		return 0, ErrInvalid
	}
	tpl, ok := s.browserTemplateByID(spec.TemplateID)
	if !ok {
		return 0, ErrTemplateNotFound
	}
	if spec.TemplateRev != 0 && spec.TemplateRev != tpl.Revision {
		return 0, ErrInvalid
	}
	if spec.Resource != tpl.LoginURL {
		return 0, ErrInvalid
	}
	c, ok := s.credByID(spec.CredentialID)
	if !ok || c.Type != CredTypePassword || c.Lifecycle.State != StateActive {
		return 0, ErrInvalid
	}
	if read {
		now, e := s.evaluationTime()
		if e != nil || c.Gen == 0 || c.Lifecycle.ExpiresAt != nil && !now.Before(*c.Lifecycle.ExpiresAt) {
			return 0, ErrDeniedCredential
		}
		w, ok := s.workflowByID(spec.WorkflowID)
		if !ok || !workflowMatchesTemplate(w, tpl) || s.witness == "" {
			return 0, ErrInvalid
		}
	}
	return tpl.Revision, nil
}

func validateBrowserGrant(g grantRecord, credTypes map[string]string, templates map[string]BrowserLoginTemplate) error {
	if !slices.Contains(g.Operations, OpBrowserFormLogin) && !slices.Contains(g.Operations, OpBrowserRead) {
		if g.TemplateID != "" || g.TemplateRev != 0 {
			return ErrCorrupt
		}
		return nil
	}
	if !browserGrantShape(g) || credTypes[g.CredentialID] != CredTypePassword {
		return ErrCorrupt
	}
	if _, _, _, err := canonicalBrowserHTTPSURL(g.Resource); err != nil {
		return ErrCorrupt
	}
	if tpl, ok := templates[g.TemplateID]; ok {
		if g.TemplateRev > tpl.Revision {
			return ErrCorrupt
		}
	}
	return nil
}

func browserLoginResult(result string) bool {
	switch result {
	case resultCompleted, resultUpstreamError, resultFailed,
		resultDeniedDestination, resultDeniedOrigin, resultDeniedSSRF,
		resultDeniedRedirect, resultDeniedMalformed, resultDeniedAbuse:
		return true
	default:
		return false
	}
}

func browserTemplateAction(action string) bool {
	return action == actionBrowserTemplateCreate ||
		action == actionBrowserTemplateUpdate ||
		action == actionBrowserTemplateDelete || action == actionBrowserWorkflowCreate || action == actionBrowserWorkflowUpdate || action == actionBrowserWorkflowDelete
}

func validBrowserOutcome(outcome string) bool {
	return outcome == BrowserOutcomeSubmitted || outcome == BrowserOutcomeRejected
}

func validBrowserStatusCode(code int) bool {
	return code >= 200 && code <= 599 && (code < 300 || code >= 400)
}

func parseTemplateRev(s string) (uint64, bool) {
	if len(s) == 0 || s[0] == '0' {
		return 0, false
	}
	v, err := strconv.ParseUint(s, 10, 64)
	if err != nil || v == 0 {
		return 0, false
	}
	return v, true
}

func (s *Session) screenBrowserLogin(partial auditEvent) (auditEvent, error) {
	if s.org != nil {
		partial.Result = resultDeniedOperation
		return partial, ErrBrowserUnsupported
	}
	g, ok := s.grantByID(partial.GrantID)
	if !ok || !browserGrantShape(g) || g.CredentialID != partial.CredID {
		partial.Result = resultFailed
		return partial, ErrBrowserUpstream
	}
	c, ok := s.credByID(g.CredentialID)
	if !ok || c.Type != CredTypePassword || c.Lifecycle.State != StateActive {
		partial.Result = resultDeniedCredential
		return partial, ErrDeniedCredential
	}
	tpl, ok := s.browserTemplateByID(g.TemplateID)
	if !ok || tpl.Revision != g.TemplateRev || tpl.LoginURL != g.Resource {
		partial.Result = resultDeniedScope
		return partial, ErrDeniedScope
	}
	return partial, nil
}

// brokerBrowserLogin executes one authorized browser_form_login via AgentPrincipal.
func (s *Session) brokerBrowserLogin(ctx context.Context, agentID string, tokenGen uint64, req BrowserLoginRequest, releaseCheck *RemoteReleaseCheck) (BrowserLoginReceipt, error) {
	if err := s.begin(); err != nil {
		return BrowserLoginReceipt{}, err
	}
	defer s.end()
	if err := s.checkAgentTokenLocked(agentID, tokenGen); err != nil {
		return BrowserLoginReceipt{}, err
	}
	if s.org != nil {
		return s.browserDeny(s.destinationEvent(agentID, req.CredentialID, resultDeniedOperation, OpBrowserFormLogin), ErrBrowserUnsupported)
	}
	if s.agentExists(agentID) && !s.agentActive(agentID) {
		return s.browserDeny(s.destinationEvent(agentID, req.CredentialID, resultDeniedAgent, OpBrowserFormLogin), ErrDeniedAgent)
	}
	if safeID(req.CredentialID) == "" || validateResource(req.Resource) != nil {
		return s.browserDeny(auditEvent{Result: resultDenied}, ErrInvalid)
	}
	partial, cause := s.judge(agentID, req.CredentialID, OpBrowserFormLogin, req.Resource)
	if cause != nil {
		return s.browserDeny(partial, cause)
	}
	g, ok := s.grantByID(partial.GrantID)
	if !ok || !browserGrantShape(g) {
		partial.Result = resultFailed
		return s.browserDeny(partial, ErrBrowserUpstream)
	}
	c, ok := s.credByID(g.CredentialID)
	if !ok || c.Type != CredTypePassword || c.Lifecycle.State != StateActive {
		partial.Result = resultDeniedCredential
		return s.browserDeny(partial, ErrDeniedCredential)
	}
	bound := agentCapGrant{
		grantID:     g.ID,
		credID:      g.CredentialID,
		credGen:     c.Gen,
		operation:   OpBrowserFormLogin,
		resource:    g.Resource,
		templateID:  g.TemplateID,
		templateRev: g.TemplateRev,
	}
	return s.executeBrowserLoginLocked(ctx, agentID, tokenGen, bound, releaseCheck, nil)
}

// agentCapBrowserRun executes one exact handle-bound login or read. The
// separate read bytes never become fields of the public login-only receipt.
func (s *Session) agentCapBrowserRun(ctx context.Context, agentID string, tokenGen uint64, bound agentCapGrant, releaseCheck *RemoteReleaseCheck) (BrowserLoginReceipt, []byte, error) {
	if err := s.begin(); err != nil {
		return BrowserLoginReceipt{}, nil, err
	}
	defer s.end()
	if err := s.checkAgentTokenLocked(agentID, tokenGen); err != nil {
		return BrowserLoginReceipt{}, nil, err
	}
	if s.org != nil {
		r, err := s.browserDeny(s.destinationEvent(agentID, bound.credID, resultDeniedOperation, bound.operation), ErrBrowserUnsupported)
		return r, nil, err
	}
	var read []byte
	receipt, err := s.executeBrowserLoginLocked(ctx, agentID, tokenGen, bound, releaseCheck, &read)
	if err != nil {
		return BrowserLoginReceipt{}, nil, err
	}
	return receipt, read, nil
}

// checkAgentTokenLocked checks token generation while holding s.mu (and records
// daemon_auth denial on mismatch, matching requireAgentToken).
func (s *Session) checkAgentTokenLocked(agentID string, gen uint64) error {
	if gen == 0 {
		return nil
	}
	idx := s.agentIndex(agentID)
	if idx < 0 {
		return s.finish(auditEvent{Action: actionDaemonAuth, Result: resultDenied}, ErrUnauthenticated)
	}
	if rec := s.agents[idx]; len(rec.TokenHash) != sha256.Size || rec.tokenGen() != gen {
		return s.finish(auditEvent{Action: actionDaemonAuth, Result: resultDeniedAgent, AgentID: rec.ID}, ErrUnauthenticated)
	}
	return nil
}

func (s *Session) executeBrowserLoginLocked(ctx context.Context, agentID string, tokenGen uint64, bound agentCapGrant, releaseCheck *RemoteReleaseCheck, readResult *[]byte) (BrowserLoginReceipt, error) {
	if s.agentExists(agentID) && !s.agentActive(agentID) {
		return s.browserDeny(s.destinationEvent(agentID, bound.credID, resultDeniedAgent, bound.operation), ErrDeniedAgent)
	}
	tpl, partial, cause := s.prepareExactBrowserLoginLocked(agentID, bound)
	if cause != nil {
		if capHost(cause) {
			return BrowserLoginReceipt{}, cause
		}
		return s.browserDeny(partial, cause)
	}
	// Feature is off by default: a nil runner fails closed before DNS or secret copy.
	runner := s.browserRunner
	sem := s.browserSem
	var wf *BrowserWorkflow
	var readRunner BrowserReadRunner
	if bound.operation == OpBrowserRead {
		var ok bool
		readRunner, ok = runner.(BrowserReadRunner)
		if !ok || !s.browserReadAvailable() || releaseCheck != nil || tokenGen == 0 || readResult == nil {
			partial.Result = resultFailed
			return s.browserDeny(partial, ErrBrowserDisabled)
		}
		g, _ := s.grantByID(bound.grantID)
		w, _ := s.boundWorkflow(g)
		wf = &w
	}
	if runner == nil || sem == nil {
		partial.Result = resultFailed
		return s.browserDeny(partial, ErrBrowserDisabled)
	}
	host, port, _, err := canonicalBrowserHTTPSURL(tpl.LoginURL)
	if err != nil {
		partial.Result = resultDeniedMalformed
		return s.browserDeny(partial, ErrDeniedMalformed)
	}
	// Abuse guard runs before DNS and before any secret is copied (ADR 0006).
	if err := s.abuseHook(AbuseDecision{
		AgentID:      partial.AgentID,
		GrantID:      partial.GrantID,
		CredentialID: partial.CredID,
		Action:       actionWrite,
		Class:        resultAllowed,
	}); err != nil {
		partial.Result = resultDeniedAbuse
		return s.browserDeny(partial, ErrDeniedAbuse)
	}
	// Re-check liveness and binding after abuseHook released s.mu.
	if err := s.browserStillBoundLocked(agentID, tokenGen, bound, releaseCheck); err != nil {
		if capHost(err) {
			return BrowserLoginReceipt{}, err
		}
		return s.browserDenyWithErr(partial, err)
	}
	// Acquire bounded concurrency slot without queuing (ADR 0040 Section 7.3).
	select {
	case sem <- struct{}{}:
		defer func() { <-sem }()
	default:
		partial.Result = resultFailed
		return s.browserDeny(partial, ErrBrowserBusy)
	}

	// Single DNS lookup outside s.mu, enforcing public-IP-only pinning (ADR 0005/0006).
	if ctx == nil {
		ctx = context.Background()
	}
	lifeCtx := s.lifecycleContextLocked()
	runCtx, cancel := context.WithTimeout(ctx, defaultBrowserLifetime)
	defer cancel()
	// Cancel runCtx immediately if Session.Lock() or retirement cancels lifeCtx.
	stopWatch := context.AfterFunc(lifeCtx, cancel)
	defer stopWatch()

	var addrs []net.IP
	var lookupErr error
	s.duringCallback(func() {
		addrs, lookupErr = s.lookupBroker(runCtx, host)
	})
	if err := s.browserStillBoundLocked(agentID, tokenGen, bound, releaseCheck); err != nil {
		if capHost(err) {
			return BrowserLoginReceipt{}, err
		}
		return s.browserDenyWithErr(partial, err)
	}
	if lookupErr != nil || len(addrs) == 0 || !publicIPs(addrs) {
		partial.Result = resultDeniedDestination
		return s.browserDeny(partial, ErrDeniedDestination)
	}
	pinnedIP := normalizeIP(addrs[0])
	if !isPublicIP(pinnedIP) {
		partial.Result = resultDeniedDestination
		return s.browserDeny(partial, ErrDeniedDestination)
	}
	// Copy IP bytes so resolver slice mutation cannot retarget the dial pin.
	pinnedCopy := append(net.IP(nil), pinnedIP...)

	// Durable pre-use authorization audit (+ ADR 0034 witness finalize) MUST
	// succeed BEFORE copying secret bytes or launching Chromium (BR-09).
	if err := s.browserWrite(partial, resultAllowed); err != nil {
		return BrowserLoginReceipt{}, err
	}

	if wf != nil {
		if err := s.browserStillBoundLocked(agentID, tokenGen, bound, releaseCheck); err != nil {
			return s.browserDenyWithErr(partial, err)
		}
	}
	// Copy password into a wipeable buffer only after allowed is durable.
	secret, ok := s.copySecret(bound.credID)
	if !ok {
		_ = s.browserWrite(partial, resultFailed)
		return BrowserLoginReceipt{}, ErrBrowserUpstream
	}
	defer wipe(secret)

	// Revalidate callback runs inside Session.mu BEFORE credential injection
	// AND inside CDP Fetch.requestPaused BEFORE releasing the POST onto the wire.
	revalidate := func() error {
		s.mu.Lock()
		defer s.mu.Unlock()
		if err := s.live(); err != nil {
			return err
		}
		if err := s.adoptLocked(); err != nil {
			return err
		}
		if err := s.runReleaseCheckLocked(agentID, releaseCheck); err != nil {
			return err
		}
		if err := s.checkAgentTokenLocked(agentID, tokenGen); err != nil {
			return err
		}
		return s.browserStillBoundNoAdoptLocked(agentID, tokenGen, bound)
	}

	runReq := BrowserRunRequest{
		Template:     tpl,
		ApprovedHost: host,
		ApprovedPort: port,
		PinnedIP:     pinnedCopy,
		Password:     secret,
		DialContext:  s.dial,
	}

	if wf != nil {
		copyWorkflow := cloneWorkflow(*wf)
		runReq.Workflow = &copyWorkflow
	}
	var runRes BrowserRunResult
	var runErr error
	s.duringCallback(func() {
		if wf != nil {
			runRes, runErr = readRunner.RunRead(runCtx, runReq, revalidate)
		} else {
			runRes, runErr = runner.RunLogin(runCtx, runReq, revalidate)
		}
	})
	var readRaw []byte
	if wf != nil && runErr == nil {
		if runCtx.Err() != nil || runRes.Outcome != BrowserOutcomeSubmitted || runRes.StatusCode != 200 {
			runErr = ErrBrowserUpstream
		} else {
			readRaw, runErr = projectWorkflow(*wf, runRes.ReadFields, secret)
			if runErr == nil && s.redactor.Redact(string(readRaw)) != string(readRaw) {
				readRaw = nil
				runErr = ErrBrowserUpstream
			}
		}
	}
	wipe(secret)

	// Re-check session liveness and remote release custody after runner returns
	// (e.g., Lock(), witness failure, cert expiry/revocation, or token rotation).
	if err := s.live(); err != nil {
		return BrowserLoginReceipt{}, err
	}
	if err := s.adoptLocked(); err != nil {
		return BrowserLoginReceipt{}, err
	}
	if err := s.runReleaseCheckLocked(agentID, releaseCheck); err != nil {
		return BrowserLoginReceipt{}, err
	}
	if runErr != nil {
		if capHost(runErr) {
			return BrowserLoginReceipt{}, runErr
		}
		code := runRes.AuditCode
		if code == "" || !browserAuditResultValid(code) {
			code = browserAuditCodeForErr(runErr)
		}
		if werr := s.browserWrite(partial, code); werr != nil {
			return BrowserLoginReceipt{}, werr
		}
		return BrowserLoginReceipt{}, mapBrowserRunErr(runErr, code)
	}
	if !validBrowserOutcome(runRes.Outcome) || !validBrowserStatusCode(runRes.StatusCode) {
		if werr := s.browserWrite(partial, resultUpstreamError); werr != nil {
			return BrowserLoginReceipt{}, werr
		}
		return BrowserLoginReceipt{}, ErrBrowserUpstream
	}
	now, err := s.evaluationTime()
	if err != nil {
		if werr := s.browserWrite(partial, resultFailed); werr != nil {
			return BrowserLoginReceipt{}, werr
		}
		return BrowserLoginReceipt{}, ErrBrowserUpstream
	}
	receipt := BrowserLoginReceipt{
		Outcome:     runRes.Outcome,
		StatusCode:  runRes.StatusCode,
		TemplateID:  tpl.ID,
		TemplateRev: tpl.Revision,
		SubmittedAt: now.UTC(),
	}
	// Durable completion audit (+ ADR 0034 witness finalize) MUST precede
	// receipt release (BR-09). Failure withholds the receipt.
	if wf != nil {
		if runCtx.Err() != nil {
			return s.browserDenyWithErr(partial, ErrBrowserUpstream)
		}
		if err := s.browserStillBoundLocked(agentID, tokenGen, bound, releaseCheck); err != nil {
			return s.browserDenyWithErr(partial, err)
		}
	}
	if err := s.browserWrite(partial, resultCompleted); err != nil {
		return BrowserLoginReceipt{}, err
	}
	if wf != nil {
		if runCtx.Err() != nil {
			return s.browserDenyWithErr(partial, ErrBrowserUpstream)
		}
		if err := s.browserStillBoundLocked(agentID, tokenGen, bound, releaseCheck); err != nil {
			return s.browserDenyWithErr(partial, err)
		}
		*readResult = readRaw
	}
	return receipt, nil
}

func (s *Session) prepareExactBrowserLoginLocked(agentID string, bound agentCapGrant) (BrowserLoginTemplate, auditEvent, error) {
	bare := s.boundAgentDenial(agentID)
	if safeID(agentID) == "" || !s.agentExists(agentID) || safeID(bound.grantID) == "" || !browserOperation(bound.operation) {
		return BrowserLoginTemplate{}, bare, ErrInvalid
	}
	g, ok := s.grantByID(bound.grantID)
	if !ok || g.AgentID != agentID || !browserGrantShape(g) ||
		g.CredentialID != bound.credID || g.Resource != bound.resource ||
		g.TemplateID != bound.templateID || g.TemplateRev != bound.templateRev || g.WorkflowID != bound.workflowID || g.WorkflowRev != bound.workflowRev || g.Operations[0] != bound.operation {
		return BrowserLoginTemplate{}, bare, ErrInvalid
	}
	partial := auditEvent{
		AgentID: agentID, GrantID: g.ID, CredID: g.CredentialID,
		CredType: CredTypePassword, Operation: bound.operation,
	}
	if g.RevokedAt != nil {
		partial.Result = resultDeniedRevoked
		return BrowserLoginTemplate{}, partial, ErrDeniedRevoked
	}
	now, err := s.evaluationTime()
	if err != nil {
		partial.Result = resultFailed
		return BrowserLoginTemplate{}, partial, ErrBrowserUpstream
	}
	if !now.Before(g.ExpiresAt) {
		partial.Result = resultDeniedExpired
		return BrowserLoginTemplate{}, partial, ErrDeniedExpired
	}
	c, ok := s.credByID(g.CredentialID)
	if !ok || c.Type != CredTypePassword || c.Lifecycle.State != StateActive {
		partial.Result = resultDeniedCredential
		return BrowserLoginTemplate{}, partial, ErrDeniedCredential
	}
	if c.Gen != bound.credGen {
		partial.Result = resultDeniedCredential
		return BrowserLoginTemplate{}, partial, ErrDeniedCredential
	}
	tpl, ok := s.browserTemplateByID(g.TemplateID)
	if !ok || tpl.Revision != g.TemplateRev || tpl.LoginURL != g.Resource {
		partial.Result = resultDeniedScope
		return BrowserLoginTemplate{}, partial, ErrDeniedScope
	}
	if bound.operation == OpBrowserRead {
		if g.BrowserCredGen != bound.credGen || c.Lifecycle.ExpiresAt != nil && !now.Before(*c.Lifecycle.ExpiresAt) {
			partial.Result = resultDeniedCredential
			return BrowserLoginTemplate{}, partial, ErrDeniedCredential
		}
		if _, ok := s.boundWorkflow(g); !ok {
			partial.Result = resultDeniedScope
			return BrowserLoginTemplate{}, partial, ErrDeniedScope
		}
	}
	return tpl, partial, nil
}

func (s *Session) browserStillBoundLocked(agentID string, tokenGen uint64, bound agentCapGrant, releaseCheck *RemoteReleaseCheck) error {
	if err := s.live(); err != nil {
		return err
	}
	if err := s.adoptLocked(); err != nil {
		return err
	}
	if err := s.runReleaseCheckLocked(agentID, releaseCheck); err != nil {
		return err
	}
	return s.browserStillBoundNoAdoptLocked(agentID, tokenGen, bound)
}

func browserCredScope(g grantRecord, op string) bool {
	if !browserOperation(op) {
		return true
	}
	return browserGrantShape(g)
}

func (s *Session) browserStillBoundNoAdoptLocked(agentID string, tokenGen uint64, bound agentCapGrant) error {
	if tokenGen != 0 {
		idx := s.agentIndex(agentID)
		if idx < 0 {
			return ErrUnauthenticated
		}
		rec := s.agents[idx]
		if len(rec.TokenHash) != sha256.Size || rec.tokenGen() != tokenGen {
			return ErrUnauthenticated
		}
	}
	if !s.agentActive(agentID) {
		return ErrDeniedAgent
	}
	g, ok := s.grantByID(bound.grantID)
	if !ok || g.RevokedAt != nil {
		return ErrDeniedRevoked
	}
	if !browserGrantShape(g) || g.AgentID != agentID || g.CredentialID != bound.credID ||
		g.Resource != bound.resource || g.TemplateID != bound.templateID || g.TemplateRev != bound.templateRev || g.WorkflowID != bound.workflowID || g.WorkflowRev != bound.workflowRev || g.Operations[0] != bound.operation {
		return ErrDeniedScope
	}
	now, err := s.evaluationTime()
	if err != nil {
		return ErrBrowserUpstream
	}
	if !now.Before(g.ExpiresAt) {
		return ErrDeniedExpired
	}
	c, ok := s.credByID(bound.credID)
	if !ok || c.Type != CredTypePassword || c.Lifecycle.State != StateActive || c.Gen != bound.credGen {
		return ErrDeniedCredential
	}
	tpl, ok := s.browserTemplateByID(bound.templateID)
	if !ok || tpl.Revision != bound.templateRev || tpl.LoginURL != bound.resource {
		return ErrDeniedScope
	}
	if bound.operation == OpBrowserRead {
		if !s.browserReadAvailable() {
			return ErrBrowserUnsupported
		}
		if g.BrowserCredGen != bound.credGen || c.Lifecycle.ExpiresAt != nil && !now.Before(*c.Lifecycle.ExpiresAt) {
			return ErrDeniedCredential
		}
		if _, ok := s.boundWorkflow(g); !ok {
			return ErrDeniedScope
		}
	}
	return nil
}

func (s *Session) browserWrite(partial auditEvent, result string) error {
	partial.Action = actionBrowserLogin
	partial.Result = result
	return s.finish(partial, nil)
}

func (s *Session) browserDeny(partial auditEvent, cause error) (BrowserLoginReceipt, error) {
	partial.Action = actionBrowserLogin
	if err := s.finish(partial, cause); err != nil {
		return BrowserLoginReceipt{}, err
	}
	return BrowserLoginReceipt{}, cause
}

func (s *Session) browserDenyWithErr(partial auditEvent, cause error) (BrowserLoginReceipt, error) {
	partial.Result = browserAuditCodeForErr(cause)
	return s.browserDeny(partial, cause)
}

func browserAuditResultValid(code string) bool {
	switch code {
	case resultDenied, resultDeniedAgent, resultDeniedCredential, resultDeniedOperation,
		resultDeniedScope, resultDeniedExpired, resultDeniedRevoked, resultDeniedMissing,
		resultDeniedDestination, resultDeniedOrigin, resultDeniedSSRF, resultDeniedRedirect,
		resultDeniedMalformed, resultDeniedAbuse, resultUpstreamError, resultFailed:
		return true
	default:
		return false
	}
}

func browserAuditCodeForErr(err error) string {
	switch {
	case errors.Is(err, ErrDeniedAgent):
		return resultDeniedAgent
	case errors.Is(err, ErrDeniedRevoked):
		return resultDeniedRevoked
	case errors.Is(err, ErrDeniedExpired):
		return resultDeniedExpired
	case errors.Is(err, ErrDeniedCredential):
		return resultDeniedCredential
	case errors.Is(err, ErrDeniedScope):
		return resultDeniedScope
	case errors.Is(err, ErrDeniedOrigin):
		return resultDeniedOrigin
	case errors.Is(err, ErrDeniedSSRF):
		return resultDeniedSSRF
	case errors.Is(err, ErrDeniedRedirect):
		return resultDeniedRedirect
	case errors.Is(err, ErrDeniedDestination):
		return resultDeniedDestination
	case errors.Is(err, ErrDeniedMalformed):
		return resultDeniedMalformed
	case errors.Is(err, ErrDeniedAbuse):
		return resultDeniedAbuse
	case errors.Is(err, ErrBrowserDisabled), errors.Is(err, ErrBrowserBusy), errors.Is(err, ErrBrowserUnsupported):
		return resultFailed
	default:
		return resultUpstreamError
	}
}

func mapBrowserRunErr(err error, code string) error {
	switch code {
	case resultDeniedAgent:
		return ErrDeniedAgent
	case resultDeniedRevoked:
		return ErrDeniedRevoked
	case resultDeniedExpired:
		return ErrDeniedExpired
	case resultDeniedCredential:
		return ErrDeniedCredential
	case resultDeniedScope:
		return ErrDeniedScope
	case resultDeniedOrigin:
		return ErrDeniedOrigin
	case resultDeniedSSRF:
		return ErrDeniedSSRF
	case resultDeniedRedirect:
		return ErrDeniedRedirect
	case resultDeniedDestination:
		return ErrDeniedDestination
	case resultDeniedMalformed:
		return ErrDeniedMalformed
	case resultDeniedAbuse:
		return ErrDeniedAbuse
	}
	if errors.Is(err, ErrBrowserDisabled) || errors.Is(err, ErrBrowserBusy) || errors.Is(err, ErrBrowserUnsupported) {
		return err
	}
	return ErrBrowserUpstream
}
