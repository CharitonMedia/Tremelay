package vault

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type stubBrowserRunner struct {
	fn    func(ctx context.Context, req BrowserRunRequest, revalidate func() error) (BrowserRunResult, error)
	calls atomic.Int32
}

func (r *stubBrowserRunner) RunLogin(ctx context.Context, req BrowserRunRequest, revalidate func() error) (BrowserRunResult, error) {
	r.calls.Add(1)
	if r.fn != nil {
		return r.fn(ctx, req, revalidate)
	}
	if revalidate != nil {
		if err := revalidate(); err != nil {
			return BrowserRunResult{}, err
		}
	}
	return BrowserRunResult{Outcome: BrowserOutcomeSubmitted, StatusCode: 200}, nil
}

func syntheticSentinel(t *testing.T) []byte {
	t.Helper()
	var b [24]byte
	if _, err := rand.Read(b[:]); err != nil {
		t.Fatal(err)
	}
	return []byte("sent_" + hex.EncodeToString(b[:]))
}

func sampleBrowserTemplate() BrowserLoginTemplate {
	return BrowserLoginTemplate{
		Label:            "portal-login",
		LoginURL:         "https://login.trusted.example/signin",
		ActionURL:        "https://login.trusted.example/session",
		Method:           "POST",
		Enctype:          BrowserLoginEnctypeForm,
		FormID:           "login-form",
		Username:         "svc-bot",
		UsernameFieldID:  "user",
		PasswordFieldID:  "pass",
		SubmitControlID:  "submit-btn",
		SuccessStatus:    []int{200},
		SuccessElementID: "logged-in-ok",
	}
}

func setupBrowserVault(t *testing.T, withWitness bool) (*Session, string, []byte, Agent, Credential, BrowserLoginTemplate, Grant, []byte, *bytes.Buffer) {
	t.Helper()
	dir := t.TempDir()
	vaultPath := filepath.Join(dir, "vault.db")
	pass := []byte("test-passphrase-browser-0040")
	var logBuf bytes.Buffer
	logger := log.New(&logBuf, "", 0)

	var s *Session
	var err error
	if withWitness {
		wBase, err := filepath.EvalSymlinks(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		wdir := filepath.Join(wBase, "witness-dir")
		if err := CreateWitnessDir(wdir); err != nil {
			t.Fatal(err)
		}
		wpath := filepath.Join(wdir, "vault.witness")
		s, err = CreateWithWitness(vaultPath, wpath, pass, logger)
	} else {
		s, err = Create(vaultPath, pass, logger)
	}
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Lock() })

	// Inject public IP resolver so publicIPs runs unmodified in unit tests.
	s.resolve = func(_ context.Context, host string) ([]net.IP, error) {
		if host == "login.trusted.example" {
			return []net.IP{net.ParseIP("93.184.216.34")}, nil
		}
		return nil, errors.New("nxdomain")
	}

	sentinel := syntheticSentinel(t)
	cred, err := s.Put("portal-pw", CredTypePassword, sentinel, PutOptions{})
	if err != nil {
		t.Fatal(err)
	}
	agent, err := s.CreateAgent("browser-agent")
	if err != nil {
		t.Fatal(err)
	}
	tpl, err := s.CreateBrowserTemplate(sampleBrowserTemplate())
	if err != nil {
		t.Fatal(err)
	}
	grant, err := s.IssueGrant(GrantSpec{
		AgentID:      agent.ID,
		CredentialID: cred.ID,
		Operations:   []string{OpBrowserFormLogin},
		Resource:     tpl.LoginURL,
		TemplateID:   tpl.ID,
		ExpiresAt:    time.Now().UTC().Add(time.Hour),
	})
	if err != nil {
		t.Fatal(err)
	}
	return s, vaultPath, pass, agent, cred, tpl, grant, sentinel, &logBuf
}

func TestBrowserLoginDisabledByDefault(t *testing.T) {
	s, _, _, agent, cred, tpl, _, _, _ := setupBrowserVault(t, false)
	principal, err := s.Agent(agent.ID)
	if err != nil {
		t.Fatal(err)
	}
	// Feature is off by default when SetBrowserRunner was never called (BR-01).
	_, err = principal.BrokerBrowserLogin(context.Background(), BrowserLoginRequest{
		CredentialID: cred.ID,
		Resource:     tpl.LoginURL,
	})
	if !errors.Is(err, ErrBrowserDisabled) {
		t.Fatalf("expected ErrBrowserDisabled, got %v", err)
	}
	rows, err := s.AuditHistory(AuditFilter{Action: actionBrowserLogin})
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0].Result != resultFailed || rows[0].Operation != OpBrowserFormLogin {
		t.Fatalf("unexpected audit rows: %+v", rows)
	}
}

func TestBrowserLoginHappyPathAndReceipt(t *testing.T) {
	s, _, _, agent, cred, tpl, _, sentinel, _ := setupBrowserVault(t, false)
	var seenPassword []byte
	runner := &stubBrowserRunner{
		fn: func(_ context.Context, req BrowserRunRequest, revalidate func() error) (BrowserRunResult, error) {
			if req.ApprovedHost != "login.trusted.example" || req.ApprovedPort != "443" {
				t.Errorf("unexpected host/port: %s:%s", req.ApprovedHost, req.ApprovedPort)
			}
			if !req.PinnedIP.Equal(net.ParseIP("93.184.216.34")) {
				t.Errorf("unexpected pinned IP: %v", req.PinnedIP)
			}
			seenPassword = append([]byte(nil), req.Password...)
			if err := revalidate(); err != nil {
				return BrowserRunResult{}, err
			}
			return BrowserRunResult{Outcome: BrowserOutcomeSubmitted, StatusCode: 200}, nil
		},
	}
	if err := s.SetBrowserRunner(runner, 1); err != nil {
		t.Fatal(err)
	}

	// 1. Direct AgentPrincipal path.
	principal, err := s.Agent(agent.ID)
	if err != nil {
		t.Fatal(err)
	}
	receipt, err := principal.BrokerBrowserLogin(context.Background(), BrowserLoginRequest{
		CredentialID: cred.ID,
		Resource:     tpl.LoginURL,
	})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(seenPassword, sentinel) {
		t.Fatal("runner did not receive exact password sentinel")
	}
	if receipt.Outcome != BrowserOutcomeSubmitted || receipt.StatusCode != 200 ||
		receipt.TemplateID != tpl.ID || receipt.TemplateRev != 1 || receipt.SubmittedAt.IsZero() {
		t.Fatalf("unexpected receipt: %+v", receipt)
	}

	// 2. AgentCapability TLV v1 path (fields 35..38 coordinated around #57's 31..34).
	capAdapter, err := BindAgentCapability(principal)
	if err != nil {
		t.Fatal(err)
	}
	listReq, err := encodeCapList()
	if err != nil {
		t.Fatal(err)
	}
	listRaw, err := capAdapter.Exchange(listReq)
	if err != nil {
		t.Fatal(err)
	}
	listResp, err := decodeCapResponse(listRaw)
	if err != nil {
		t.Fatal(err)
	}
	if len(listResp.entries) != 1 {
		t.Fatalf("expected 1 catalog entry, got %d", len(listResp.entries))
	}
	entry := listResp.entries[0]
	if entry.operation != OpBrowserFormLogin || entry.resource != tpl.LoginURL ||
		entry.templateID != tpl.ID || entry.templateRev != 1 || entry.status != GrantActive {
		t.Fatalf("unexpected catalog entry: %+v", entry)
	}
	// Describe must succeed and carry exact template binding.
	descReq, _ := encodeCapDescribe(entry.handle)
	descRaw, err := capAdapter.Exchange(descReq)
	if err != nil {
		t.Fatal(err)
	}
	descResp, err := decodeCapResponse(descRaw)
	if err != nil || descResp.entry.templateID != tpl.ID || descResp.entry.templateRev != 1 {
		t.Fatalf("unexpected describe: %+v err=%v", descResp, err)
	}
	// Extra payload argument on browser_form_login invoke must be rejected as malformed.
	badInvoke, _ := encodeCapInvoke(entry.handle, []byte("extra"))
	badRaw, err := capAdapter.Exchange(badInvoke)
	if err != nil {
		t.Fatal(err)
	}
	badResp, err := decodeCapResponse(badRaw)
	if err != nil || badResp.method != capMethodError || badResp.code != capMalformed {
		t.Fatalf("expected malformed for extra payload, got %+v err=%v", badResp, err)
	}
	// Handle-only invoke succeeds and returns TLV fields 15, 35, 36, 37, 38.
	invReq, _ := encodeCapInvoke(entry.handle, nil)
	invRaw, err := capAdapter.Exchange(invReq)
	if err != nil {
		t.Fatal(err)
	}
	invResp, err := decodeCapResponse(invRaw)
	if err != nil || invResp.browser == nil || invResp.browser.Outcome != BrowserOutcomeSubmitted ||
		invResp.browser.StatusCode != 200 || invResp.browser.TemplateID != tpl.ID || invResp.browser.TemplateRev != 1 {
		t.Fatalf("unexpected TLV invoke response: %+v err=%v", invResp, err)
	}

	// 3. MCP projection check (handle-only invoke via projectCap).
	mcpRes, err := projectCap(invRaw, nil)
	if err != nil || mcpRes.IsError {
		t.Fatalf("projectCap failed: %+v err=%v", mcpRes, err)
	}
	rawStruct, err := json.Marshal(mcpRes.StructuredContent)
	if err != nil {
		t.Fatal(err)
	}
	var receiptMap map[string]any
	if err := json.Unmarshal(rawStruct, &receiptMap); err != nil {
		t.Fatal(err)
	}
	if len(receiptMap) != 5 {
		t.Fatalf("receipt must contain exactly 5 bounded fields, got %v", receiptMap)
	}
	for _, forbidden := range []string{"cookie", "cookies", "dom", "html", "headers", "body", "password", "token", "storage", "screenshot"} {
		if _, ok := receiptMap[forbidden]; ok {
			t.Fatalf("forbidden field %q in receipt", forbidden)
		}
	}
}

type captureBrowserNotifier struct {
	buf *bytes.Buffer
}

func (n captureBrowserNotifier) Notify(note Notification) error {
	raw, _ := json.Marshal(note)
	n.buf.Write(raw)
	return nil
}

func TestBrowserLoginAuthzBindingAndRevalidation(t *testing.T) {
	s, _, _, agent, cred, tpl, grant, _, _ := setupBrowserVault(t, false)
	runner := &stubBrowserRunner{}
	if err := s.SetBrowserRunner(runner, 1); err != nil {
		t.Fatal(err)
	}

	// 1. Wrong agent denied before runner.
	otherAgent, err := s.CreateAgent("other-agent")
	if err != nil {
		t.Fatal(err)
	}
	otherP, _ := s.Agent(otherAgent.ID)
	if _, err := otherP.BrokerBrowserLogin(context.Background(), BrowserLoginRequest{CredentialID: cred.ID, Resource: tpl.LoginURL}); !errors.Is(err, ErrDeniedAgent) {
		t.Fatalf("wrong agent: got %v", err)
	}

	// 2. Bind handle on authorized agent over token-authenticated principal.
	tokP, err := s.AuthenticateAgentToken(context.Background(), agent.Token)
	if err != nil {
		t.Fatal(err)
	}
	capAd, err := BindAgentCapability(tokP)
	if err != nil {
		t.Fatal(err)
	}
	listReq, _ := encodeCapList()
	listRaw, _ := capAd.Exchange(listReq)
	listResp, _ := decodeCapResponse(listRaw)
	handle := listResp.entries[0].handle

	// 3. Mid-flight revocation during revalidate() (simulating Fetch.requestPaused before POST release!).
	runner.fn = func(_ context.Context, _ BrowserRunRequest, revalidate func() error) (BrowserRunResult, error) {
		if err := s.RevokeGrant(grant.ID); err != nil {
			t.Fatalf("revoke mid-flight: %v", err)
		}
		if err := revalidate(); !errors.Is(err, ErrDeniedRevoked) {
			t.Fatalf("expected ErrDeniedRevoked from revalidate, got %v", err)
		}
		return BrowserRunResult{AuditCode: resultDeniedRevoked}, ErrDeniedRevoked
	}
	invReq, _ := encodeCapInvoke(handle, nil)
	invRaw, err := capAd.Exchange(invReq)
	if err != nil {
		t.Fatal(err)
	}
	invResp, _ := decodeCapResponse(invRaw)
	if invResp.method != capMethodError || invResp.code != capDeniedRevoked {
		t.Fatalf("expected denied_revoked, got %+v", invResp)
	}

	// 4. Issue fresh grant, then bump template revision -> old grant fails closed with denied_scope.
	g2, err := s.IssueGrant(GrantSpec{
		AgentID: agent.ID, CredentialID: cred.ID, Operations: []string{OpBrowserFormLogin},
		Resource: tpl.LoginURL, TemplateID: tpl.ID, ExpiresAt: time.Now().UTC().Add(time.Hour),
	})
	if err != nil {
		t.Fatal(err)
	}
	_ = g2
	updatedTpl, err := s.UpdateBrowserTemplate(tpl.ID, sampleBrowserTemplate())
	if err != nil {
		t.Fatal(err)
	}
	if updatedTpl.Revision != 2 {
		t.Fatalf("expected revision 2, got %d", updatedTpl.Revision)
	}
	runner.fn = nil
	runner.calls.Store(0)
	if _, err := tokP.BrokerBrowserLogin(context.Background(), BrowserLoginRequest{CredentialID: cred.ID, Resource: tpl.LoginURL}); !errors.Is(err, ErrDeniedScope) {
		t.Fatalf("expected ErrDeniedScope after template rev bump, got %v", err)
	}
	if runner.calls.Load() != 0 {
		t.Fatal("runner must not be called when template_rev mismatched")
	}

	// 5. Issue rev-2 grant, then replace credential (credGen++) -> old handle fails closed before runner.
	_, err = s.IssueGrant(GrantSpec{
		AgentID: agent.ID, CredentialID: cred.ID, Operations: []string{OpBrowserFormLogin},
		Resource: tpl.LoginURL, TemplateID: tpl.ID, ExpiresAt: time.Now().UTC().Add(time.Hour),
	})
	if err != nil {
		t.Fatal(err)
	}
	capAd2, _ := BindAgentCapability(tokP)
	l2, _ := capAd2.Exchange(listReq)
	l2Resp, _ := decodeCapResponse(l2)
	var h2 [32]byte
	for _, e := range l2Resp.entries {
		if e.templateRev == 2 {
			h2 = e.handle
		}
	}
	if _, err := s.Replace(cred.ID, syntheticSentinel(t), LifecycleOptions{}); err != nil {
		t.Fatal(err)
	}
	inv2, _ := encodeCapInvoke(h2, nil)
	r2, err := capAd2.Exchange(inv2)
	if err != nil {
		t.Fatal(err)
	}
	r2Resp, _ := decodeCapResponse(r2)
	if r2Resp.method != capMethodError || r2Resp.code != capDenied {
		t.Fatalf("expected denied after credGen bump, got %+v", r2Resp)
	}
	if runner.calls.Load() != 0 {
		t.Fatal("runner must not be called after credGen bump")
	}

	// 6. Rotate agent token on existing connection -> fails closed before runner.
	newTok, err := s.RotateAgentToken(agent.ID)
	if err != nil {
		t.Fatal(err)
	}
	Wipe(newTok.Token)
	if _, err := tokP.BrokerBrowserLogin(context.Background(), BrowserLoginRequest{CredentialID: cred.ID, Resource: tpl.LoginURL}); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("expected ErrUnauthenticated after token rotation, got %v", err)
	}
	if runner.calls.Load() != 0 {
		t.Fatal("runner must not be called after token rotation")
	}

	// 7. Expired grant on session clock -> denied_expired before runner (on an agent with no revoked grant).
	if _, err := s.IssueGrant(GrantSpec{
		AgentID: otherAgent.ID, CredentialID: cred.ID, Operations: []string{OpBrowserFormLogin},
		Resource: tpl.LoginURL, TemplateID: tpl.ID, ExpiresAt: time.Now().UTC().Add(time.Hour),
	}); err != nil {
		t.Fatal(err)
	}
	s.clock = func() time.Time { return time.Now().UTC().Add(2 * time.Hour) }
	if _, err := otherP.BrokerBrowserLogin(context.Background(), BrowserLoginRequest{CredentialID: cred.ID, Resource: tpl.LoginURL}); !errors.Is(err, ErrDeniedExpired) {
		t.Fatalf("expected ErrDeniedExpired, got %v", err)
	}
	if runner.calls.Load() != 0 {
		t.Fatal("runner must not be called on expired grant")
	}
}

func TestBrowserLoginTemplateAndGrantValidation(t *testing.T) {
	s, vaultPath, pass, agent, cred, tpl, _, _, _ := setupBrowserVault(t, false)
	badTemplates := []struct {
		name string
		mod  func(*BrowserLoginTemplate)
	}{
		{"http_login", func(b *BrowserLoginTemplate) { b.LoginURL = "http://login.trusted.example/signin" }},
		{"loopback", func(b *BrowserLoginTemplate) {
			b.LoginURL = "https://localhost/signin"
			b.ActionURL = "https://localhost/session"
		}},
		{"ip_literal", func(b *BrowserLoginTemplate) {
			b.LoginURL = "https://93.184.216.34/signin"
			b.ActionURL = "https://93.184.216.34/session"
		}},
		{"cross_origin_action", func(b *BrowserLoginTemplate) { b.ActionURL = "https://other.trusted.example/session" }},
		{"get_method", func(b *BrowserLoginTemplate) { b.Method = "GET" }},
		{"bad_enctype", func(b *BrowserLoginTemplate) { b.Enctype = "multipart/form-data" }},
		{"missing_form_id", func(b *BrowserLoginTemplate) { b.FormID = ""; b.FormName = "" }},
		{"css_injection_selector", func(b *BrowserLoginTemplate) { b.FormID = "form > input" }},
		{"missing_pass_id", func(b *BrowserLoginTemplate) { b.PasswordFieldID = ""; b.PasswordFieldName = "" }},
		{"bad_tls_pin", func(b *BrowserLoginTemplate) { b.TLSPinSHA256 = "not-hex" }},
		{"redirect_success_status", func(b *BrowserLoginTemplate) { b.SuccessStatus = []int{302} }},
		{"username_non_ascii", func(b *BrowserLoginTemplate) { b.Username = "josé" }},
		{"username_control", func(b *BrowserLoginTemplate) { b.Username = "user\nname" }},
		{"username_del", func(b *BrowserLoginTemplate) { b.Username = "user\x7f" }},
		{"username_too_long", func(b *BrowserLoginTemplate) { b.Username = strings.Repeat("x", 257) }},
		{"query_in_login_url", func(b *BrowserLoginTemplate) { b.LoginURL = "https://login.trusted.example/signin?x=1" }},
	}
	for _, tc := range badTemplates {
		t.Run(tc.name, func(t *testing.T) {
			b := sampleBrowserTemplate()
			tc.mod(&b)
			if _, err := s.CreateBrowserTemplate(b); !errors.Is(err, ErrInvalid) {
				t.Fatalf("%s: expected ErrInvalid, got %v", tc.name, err)
			}
		})
	}
	badUpdate := sampleBrowserTemplate()
	badUpdate.Username = "josé"
	if _, err := s.UpdateBrowserTemplate(tpl.ID, badUpdate); !errors.Is(err, ErrInvalid) {
		t.Fatalf("non-ASCII username update should fail: %v", err)
	}
	asciiBoundary := sampleBrowserTemplate()
	asciiBoundary.Username = " " + strings.Repeat("x", 254) + "~"
	if _, err := s.CreateBrowserTemplate(asciiBoundary); err != nil {
		t.Fatalf("printable ASCII boundary username should succeed: %v", err)
	}
	// Reject class grants, non-password creds, mixed ops, and template fields on non-browser ops.
	apiCred, err := s.Put("api-k", "api_key", syntheticSentinel(t), PutOptions{})
	if err != nil {
		t.Fatal(err)
	}
	exp := time.Now().UTC().Add(time.Hour)
	if _, err := s.IssueGrant(GrantSpec{AgentID: agent.ID, CredentialClass: CredTypePassword, Operations: []string{OpBrowserFormLogin}, Resource: tpl.LoginURL, TemplateID: tpl.ID, ExpiresAt: exp}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("class grant should fail: %v", err)
	}
	if _, err := s.IssueGrant(GrantSpec{AgentID: agent.ID, CredentialID: apiCred.ID, Operations: []string{OpBrowserFormLogin}, Resource: tpl.LoginURL, TemplateID: tpl.ID, ExpiresAt: exp}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("non-password cred should fail: %v", err)
	}
	if _, err := s.IssueGrant(GrantSpec{AgentID: agent.ID, CredentialID: cred.ID, Operations: []string{OpBrowserFormLogin, OpSign}, Resource: tpl.LoginURL, TemplateID: tpl.ID, ExpiresAt: exp}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("mixed ops should fail: %v", err)
	}
	if _, err := s.IssueGrant(GrantSpec{AgentID: agent.ID, CredentialID: cred.ID, Operations: []string{OpHTTPRequest}, Resource: "GET https://login.trusted.example/a", TemplateID: tpl.ID, ExpiresAt: exp}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("template field on http_request should fail: %v", err)
	}
	// Verify vault reopens cleanly after template update while older grant stays pinned.
	if _, err := s.UpdateBrowserTemplate(tpl.ID, sampleBrowserTemplate()); err != nil {
		t.Fatal(err)
	}
	s.Lock()
	reopened, err := Unlock(vaultPath, pass, nil)
	if err != nil {
		t.Fatalf("unlock after template update failed: %v", err)
	}
	reopened.Lock()
}

func TestBrowserLoginSentinelZeroLeakage(t *testing.T) {
	s, vaultPath, pass, agent, cred, tpl, _, sentinel, logBuf := setupBrowserVault(t, false)
	var alerts bytes.Buffer
	_ = s.SetNotifier(captureBrowserNotifier{buf: &alerts})
	// Test success, denial, and crash error containing sentinel.
	runner := &stubBrowserRunner{
		fn: func(_ context.Context, req BrowserRunRequest, _ func() error) (BrowserRunResult, error) {
			return BrowserRunResult{Outcome: BrowserOutcomeSubmitted, StatusCode: 200}, nil
		},
	}
	_ = s.SetBrowserRunner(runner, 1)
	p, _ := s.Agent(agent.ID)
	receipt, err := p.BrokerBrowserLogin(context.Background(), BrowserLoginRequest{CredentialID: cred.ID, Resource: tpl.LoginURL})
	if err != nil {
		t.Fatal(err)
	}
	// Simulate crash error that attempts to embed sentinel text -> broker must replace with fixed ErrBrowserUpstream.
	runner.fn = func(_ context.Context, req BrowserRunRequest, _ func() error) (BrowserRunResult, error) {
		return BrowserRunResult{AuditCode: resultUpstreamError}, errors.New("crash dump: " + string(req.Password))
	}
	_, crashErr := p.BrokerBrowserLogin(context.Background(), BrowserLoginRequest{CredentialID: cred.ID, Resource: tpl.LoginURL})
	if !errors.Is(crashErr, ErrBrowserUpstream) {
		t.Fatalf("expected fixed ErrBrowserUpstream, got %v", crashErr)
	}

	rawReceipt, _ := json.Marshal(receipt)
	rows, _ := s.AuditHistory(AuditFilter{})
	rawAudit, _ := json.Marshal(rows)
	rawVault, _ := os.ReadFile(vaultPath)

	for name, blob := range map[string][]byte{
		"receipt":   rawReceipt,
		"crashErr":  []byte(crashErr.Error()),
		"audit":     rawAudit,
		"log":       logBuf.Bytes(),
		"alerts":    alerts.Bytes(),
		"vaultFile": rawVault,
	} {
		if bytes.Contains(blob, sentinel) || bytes.Contains(blob, []byte(base64.StdEncoding.EncodeToString(sentinel))) {
			t.Fatalf("sentinel leaked into %s", name)
		}
	}
	if _, err := VerifyAudit(vaultPath, pass); err != nil {
		t.Fatalf("VerifyAudit failed: %v", err)
	}
}

func TestBrowserLoginConcurrencyLockAndNoRetry(t *testing.T) {
	s, _, _, agent, cred, tpl, _, _, _ := setupBrowserVault(t, false)
	started := make(chan struct{})
	ctxCanceled := make(chan struct{})
	release := make(chan struct{})
	runner := &stubBrowserRunner{
		fn: func(ctx context.Context, _ BrowserRunRequest, _ func() error) (BrowserRunResult, error) {
			select {
			case started <- struct{}{}:
			default:
			}
			select {
			case <-ctx.Done():
				close(ctxCanceled)
				return BrowserRunResult{AuditCode: resultUpstreamError}, ctx.Err()
			case <-release:
				return BrowserRunResult{Outcome: BrowserOutcomeSubmitted, StatusCode: 200}, nil
			}
		},
	}
	if err := s.SetBrowserRunner(runner, 1); err != nil {
		t.Fatal(err)
	}
	p, _ := s.Agent(agent.ID)
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		_, _ = p.BrokerBrowserLogin(context.Background(), BrowserLoginRequest{CredentialID: cred.ID, Resource: tpl.LoginURL})
	}()
	<-started

	// 2nd concurrent call fails immediately with ErrBrowserBusy (max_concurrent = 1).
	if _, err := p.BrokerBrowserLogin(context.Background(), BrowserLoginRequest{CredentialID: cred.ID, Resource: tpl.LoginURL}); !errors.Is(err, ErrBrowserBusy) {
		t.Fatalf("expected ErrBrowserBusy, got %v", err)
	}
	// Vault Lock() immediately cancels the in-flight browser ctx (BR-08)!
	s.Lock()
	select {
	case <-ctxCanceled:
	case <-time.After(2 * time.Second):
		close(release)
		t.Fatal("Session.Lock() did not cancel in-flight browser context")
	}
	wg.Wait()
	if runner.calls.Load() != 1 {
		t.Fatalf("expected zero implicit retries (calls=1), got %d", runner.calls.Load())
	}
}

func TestBrowserLoginAuditWitnessOrderingAndFaultInjection(t *testing.T) {
	s, vaultPath, pass, agent, cred, tpl, grant, _, _ := setupBrowserVault(t, true)
	runner := &stubBrowserRunner{}
	if err := s.SetBrowserRunner(runner, 1); err != nil {
		t.Fatal(err)
	}
	p, _ := s.Agent(agent.ID)

	// 1. Fault on pre-use allowed commit -> runner MUST NOT be called (BR-09).
	s.commitFault = func() error { return errors.New("injected sqlite fault") }
	if _, err := p.BrokerBrowserLogin(context.Background(), BrowserLoginRequest{CredentialID: cred.ID, Resource: tpl.LoginURL}); err == nil {
		t.Fatal("expected failure on allowed commit fault")
	}
	if runner.calls.Load() != 0 {
		t.Fatal("runner invoked despite failed allowed audit commit")
	}
	s.commitFault = nil

	// 2. Fault on post-use completed commit -> receipt MUST be withheld (BR-09).
	runner.fn = func(_ context.Context, _ BrowserRunRequest, revalidate func() error) (BrowserRunResult, error) {
		if err := revalidate(); err != nil {
			return BrowserRunResult{}, err
		}
		s.commitFault = func() error { return errors.New("injected completion fault") }
		return BrowserRunResult{Outcome: BrowserOutcomeSubmitted, StatusCode: 200}, nil
	}
	receipt, err := p.BrokerBrowserLogin(context.Background(), BrowserLoginRequest{CredentialID: cred.ID, Resource: tpl.LoginURL})
	if err == nil || receipt.Outcome != "" {
		t.Fatalf("expected withheld receipt on completion audit fault, got receipt=%+v err=%v", receipt, err)
	}
	s.commitFault = nil
	runner.fn = nil

	// 3. Clean run succeeds and verifies with witness; next request after revocation fails with replay/high.
	receipt, err = p.BrokerBrowserLogin(context.Background(), BrowserLoginRequest{CredentialID: cred.ID, Resource: tpl.LoginURL})
	if err != nil || receipt.Outcome != BrowserOutcomeSubmitted {
		t.Fatalf("expected clean receipt, got %+v err=%v", receipt, err)
	}
	if err := s.RevokeGrant(grant.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := p.BrokerBrowserLogin(context.Background(), BrowserLoginRequest{CredentialID: cred.ID, Resource: tpl.LoginURL}); !errors.Is(err, ErrDeniedRevoked) {
		t.Fatalf("expected ErrDeniedRevoked, got %v", err)
	}
	rows, err := s.AuditHistory(AuditFilter{Action: actionBrowserLogin})
	if err != nil {
		t.Fatal(err)
	}
	last := rows[len(rows)-1]
	if last.Result != resultDeniedRevoked || last.Class != ClassReplay || last.Severity != SeverityHigh {
		t.Fatalf("expected replay/high on revoked browser login, got %+v", last)
	}
	wpath := s.witness
	s.Lock()
	if _, _, err := VerifyAuditWithWitness(vaultPath, wpath, pass); err != nil {
		t.Fatalf("VerifyAuditWithWitness failed: %v", err)
	}
}

func TestBrowserLoginRemoteReleaseCheckEnforcement(t *testing.T) {
	s, _, _, agent, cred, tpl, _, _, _ := setupBrowserVault(t, false)
	runner := &stubBrowserRunner{}
	s.SetBrowserRunner(runner, 1)

	var enrolled atomic.Bool
	enrolled.Store(true)
	var certValid atomic.Bool
	certValid.Store(true)

	rc := &RemoteReleaseCheck{
		EnrollmentCheck: func() error {
			if !enrolled.Load() {
				return errors.New("enrollment revoked")
			}
			return nil
		},
		CertValidityCheck: func() error {
			if !certValid.Load() {
				return errors.New("client cert expired")
			}
			return nil
		},
	}
	p, _, err := s.AuthenticateRemoteAgentToken(context.Background(), agent.ID, agent.Token, rc)
	if err != nil {
		t.Fatalf("AuthenticateRemoteAgentToken: %v", err)
	}

	// 1. Mid-flight enrollment revocation before Fetch.continueRequest MUST fail pre-wire revalidation.
	runner.fn = func(_ context.Context, _ BrowserRunRequest, revalidate func() error) (BrowserRunResult, error) {
		enrolled.Store(false)
		if err := revalidate(); err != nil {
			return BrowserRunResult{}, err
		}
		return BrowserRunResult{Outcome: BrowserOutcomeSubmitted, StatusCode: 200}, nil
	}
	if _, err := p.BrokerBrowserLogin(context.Background(), BrowserLoginRequest{CredentialID: cred.ID, Resource: tpl.LoginURL}); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("expected ErrUnauthenticated when remote enrollment revoked mid-flight, got %v", err)
	}

	// 2. Client cert expiry after runner returns MUST withhold receipt release before completed commit.
	enrolled.Store(true)
	runner.fn = func(_ context.Context, _ BrowserRunRequest, revalidate func() error) (BrowserRunResult, error) {
		if err := revalidate(); err != nil {
			return BrowserRunResult{}, err
		}
		certValid.Store(false)
		return BrowserRunResult{Outcome: BrowserOutcomeSubmitted, StatusCode: 200}, nil
	}
	receipt, err := p.BrokerBrowserLogin(context.Background(), BrowserLoginRequest{CredentialID: cred.ID, Resource: tpl.LoginURL})
	if !errors.Is(err, ErrUnauthenticated) || receipt.Outcome != "" {
		t.Fatalf("expected ErrUnauthenticated and withheld receipt on cert expiry before release, got receipt=%+v err=%v", receipt, err)
	}
}

// Ensure io import is used cleanly if extended.
var _ = io.Discard
