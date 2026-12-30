package vault

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// TestRemoteAuthAuditShapeAndVerify covers RM-08 for remote_auth: valid and
// invalid audit shapes, VerifyAudit / VerifyAuditWithWitness integrity,
// cross-agent non-attribution, and sentinel absence from audit/SQLite/logs.
func TestRemoteAuthAuditShapeAndVerify(t *testing.T) {
	var logs bytes.Buffer
	path, pass, session := mustCreate(t, log.New(&logs, "", 0))
	agentA, err := session.CreateAgent("remote-a")
	if err != nil {
		t.Fatal(err)
	}
	agentB, err := session.CreateAgent("remote-b")
	if err != nil {
		t.Fatal(err)
	}
	tokA := append([]byte(nil), agentA.Token...)
	tokB := append([]byte(nil), agentB.Token...)
	Wipe(agentA.Token)
	Wipe(agentB.Token)
	defer Wipe(tokA)
	defer Wipe(tokB)

	// Valid bound remote authentication.
	p, gen, err := session.AuthenticateRemoteAgentToken(t.Context(), agentA.ID, tokA, nil)
	if err != nil || p == nil || p.id != agentA.ID || gen == 0 {
		t.Fatalf("AuthenticateRemoteAgentToken failed: p=%v gen=%d err=%v", p, gen, err)
	}

	// VerifyRemoteAgentToken succeeds with matching token and returns same gen
	// without appending an extra remote_auth/allowed row.
	gotGen, err := session.VerifyRemoteAgentToken(t.Context(), agentA.ID, tokA)
	if err != nil || gotGen != gen {
		t.Fatalf("VerifyRemoteAgentToken: gen=%d want=%d err=%v", gotGen, gen, err)
	}

	// Presenting Agent B's token under Agent A's enrolled cert fails closed with
	// an unattributed remote_auth/denied row (never blaming Agent B).
	if _, _, err := session.AuthenticateRemoteAgentToken(t.Context(), agentA.ID, tokB, nil); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("cross-agent token accepted: %v", err)
	}
	if _, err := session.VerifyRemoteAgentToken(t.Context(), agentA.ID, tokB); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("VerifyRemoteAgentToken cross-agent accepted: %v", err)
	}

	// AuditRemoteAuthDeny records both unattributed and known-agent denials.
	if err := session.AuditRemoteAuthDeny(t.Context(), ""); err != nil {
		t.Fatalf("AuditRemoteAuthDeny unattributed: %v", err)
	}
	if err := session.AuditRemoteAuthDeny(t.Context(), agentA.ID); err != nil {
		t.Fatalf("AuditRemoteAuthDeny attributed: %v", err)
	}
	if err := session.AuditRemoteCapDeny(t.Context(), agentA.ID); err != nil {
		t.Fatalf("AuditRemoteCapDeny: %v", err)
	}

	rows, err := session.AuditHistory(AuditFilter{Action: actionRemoteAuth, Limit: auditPageMax})
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 5 {
		t.Fatalf("got %d remote_auth rows, want 5: %+v", len(rows), rows)
	}
	if rows[0].Result != resultAllowed || rows[0].AgentID != agentA.ID {
		t.Fatalf("row 0 unexpected: %+v", rows[0])
	}
	for _, idx := range []int{1, 2, 3} {
		if rows[idx].Result != resultDenied || rows[idx].AgentID != "" {
			t.Fatalf("row %d must be unattributed denied: %+v", idx, rows[idx])
		}
	}
	if rows[4].Result != resultDeniedAgent || rows[4].AgentID != agentA.ID {
		t.Fatalf("row 4 must be denied_agent for agentA: %+v", rows[4])
	}

	// Shape validator rejects malformed remote_auth rows.
	badShapes := []auditEvent{
		{V: auditCapabilityVersion, Action: actionRemoteAuth, Result: resultDenied, AgentID: agentA.ID},
		{V: auditCapabilityVersion, Action: actionRemoteAuth, Result: resultAllowed, AgentID: ""},
		{V: auditCapabilityVersion, Action: actionRemoteAuth, Result: resultDeniedAgent, AgentID: ""},
		{V: auditCapabilityVersion, Action: actionRemoteAuth, Result: resultAllowed, AgentID: agentA.ID, GrantID: strings.Repeat("a", 32)},
		{V: auditCapabilityVersion, Action: actionRemoteAuth, Result: resultAllowed, AgentID: agentA.ID, Operation: OpHTTPBroker},
		{V: auditCapabilityVersion, Action: actionRemoteAuth, Result: resultCompleted, AgentID: agentA.ID},
	}
	for i, ev := range badShapes {
		if err := validAuditShape(ev); !errors.Is(err, ErrAudit) {
			t.Fatalf("bad shape %d accepted: %+v err=%v", i, ev, err)
		}
	}

	session.Lock()
	if _, err := VerifyAudit(path, pass); err != nil {
		t.Fatalf("VerifyAudit failed: %v", err)
	}
	rawDB, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, sentinel := range [][]byte{tokA, []byte(hex.EncodeToString(tokA)), tokB, []byte(hex.EncodeToString(tokB))} {
		if bytes.Contains(rawDB, sentinel) || bytes.Contains(logs.Bytes(), sentinel) {
			t.Fatalf("token sentinel leaked into vault file or logs")
		}
	}
}

// TestRemoteMCPBoundIdentityAndHandles verifies ADR 0039's single-revision
// (2025-11-25) remote MCP profile, strict duplicate-key/array inspection, and
// handle isolation across bound principals (RM-03, RM-06).
func TestRemoteMCPBoundIdentityAndHandles(t *testing.T) {
	_, _, session := mustCreate(t, log.New(io.Discard, "", 0))
	defer session.Lock()

	agentA, err := session.CreateAgent("remote-mcp-a")
	if err != nil {
		t.Fatal(err)
	}
	agentB, err := session.CreateAgent("remote-mcp-b")
	if err != nil {
		t.Fatal(err)
	}
	tokA := append([]byte(nil), agentA.Token...)
	tokB := append([]byte(nil), agentB.Token...)
	Wipe(agentA.Token)
	Wipe(agentB.Token)

	// Duplicate-key, escaped duplicate-key, and batch rejection in InspectRemoteMCPFrame.
	for _, bad := range []string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","method":"initialize"}`,
		`{"jsonrpc":"2.0","id":1,"method":"initialize","\u006dethod":"ping"}`,
		`[{"jsonrpc":"2.0","id":1,"method":"ping"}]`,
	} {
		info := InspectRemoteMCPFrame([]byte(bad))
		if info.ValidJSON {
			t.Fatalf("expected invalid frame for %s, got %+v", bad, info)
		}
	}

	// Single-revision 2025-11-25 enforcement: 2025-06-18 is rejected with -32022
	// advertising ONLY ["2025-11-25"].
	pA, _, err := session.AuthenticateRemoteAgentToken(t.Context(), agentA.ID, tokA, nil)
	if err != nil {
		t.Fatal(err)
	}
	capA, err := BindAgentCapability(pA)
	if err != nil {
		t.Fatal(err)
	}
	epA, err := BindRemoteMCPEndpoint(capA)
	if err != nil {
		t.Fatal(err)
	}
	c2sR, c2sW := io.Pipe()
	s2cR, s2cW := io.Pipe()
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- epA.Serve(ctx, c2sR, s2cW) }()

	send := func(line string) string {
		t.Helper()
		if _, err := io.WriteString(c2sW, line+"\n"); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, 4096)
		n, err := s2cR.Read(buf)
		if err != nil {
			t.Fatal(err)
		}
		return strings.TrimSpace(string(buf[:n]))
	}

	// 2025-06-18 must be rejected (remote profile supports ONLY 2025-11-25).
	resp0618 := send(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"c","version":"1"}}}`)
	if !strings.Contains(resp0618, `-32022`) || !strings.Contains(resp0618, `["2025-11-25"]`) || strings.Contains(resp0618, `2025-06-18","2025-11-25`) {
		t.Fatalf("expected single-version -32022 for 2025-06-18, got %s", resp0618)
	}

	// 2025-11-25 succeeds.
	resp1125 := send(`{"jsonrpc":"2.0","id":2,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"c","version":"1"}}}`)
	if !strings.Contains(resp1125, `"protocolVersion":"2025-11-25"`) {
		t.Fatalf("expected 2025-11-25 initialize success, got %s", resp1125)
	}
	cancel()
	_ = c2sW.Close()
	_ = s2cR.Close()
	<-done

	// Handle isolation: Agent B cannot invoke Agent A's handle.
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	cred, err := session.Put("attest-a", CredTypeEd25519, der, PutOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := session.IssueGrant(GrantSpec{
		AgentID:      agentA.ID,
		CredentialID: cred.ID,
		Operations:   []string{OpLocalArtifactAttest},
		Resource:     "artifact-a",
		ExpiresAt:    time.Now().UTC().Add(time.Hour),
	}); err != nil {
		t.Fatal(err)
	}
	rawList, err := capA.Exchange(mustEncodeCapList(t))
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := decodeCapResponse(rawList)
	if err != nil || len(decoded.entries) != 1 {
		t.Fatalf("list entries: %v len=%d", err, len(decoded.entries))
	}
	handleA := decoded.entries[0].handle

	pB, _, err := session.AuthenticateRemoteAgentToken(t.Context(), agentB.ID, tokB, nil)
	if err != nil {
		t.Fatal(err)
	}
	capB, err := BindAgentCapability(pB)
	if err != nil {
		t.Fatal(err)
	}
	rawForeign, err := capB.Exchange(mustEncodeCapInvoke(t, handleA, []byte("hello")))
	if err != nil {
		t.Fatal(err)
	}
	foreignResp, err := decodeCapResponse(rawForeign)
	if err != nil || foreignResp.method != capMethodError || foreignResp.code != capUnknownHandle {
		t.Fatalf("expected unknown_handle for foreign handle, got %+v err=%v", foreignResp, err)
	}
}

func mustEncodeCapList(t *testing.T) []byte {
	t.Helper()
	b, err := encodeCapList()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func mustEncodeCapInvoke(t *testing.T, handle [32]byte, payload []byte) []byte {
	t.Helper()
	b, err := encodeCapInvoke(handle, payload)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// TestRemoteMCPReleaseBoundaryCertRevocationAndExpiry enforces ADR 0039
// Clarification 1: certificate expiry or enrollment revocation occurring
// mid-operation (after HTTP admission / allowed commit / DNS lookup, right
// before credential release) aborts before signing, TOTP generation, or
// upstream HTTP credential injection, withholds output, and audits denial.
func TestRemoteMCPReleaseBoundaryCertRevocationAndExpiry(t *testing.T) {
	_, _, session := mustCreate(t, log.New(io.Discard, "", 0))
	defer session.Lock()

	agent, err := session.CreateAgent("release-boundary-agent")
	if err != nil {
		t.Fatal(err)
	}
	tok := append([]byte(nil), agent.Token...)
	Wipe(agent.Token)
	defer Wipe(tok)

	// 1. Ed25519 attestation credential + grant.
	_, attestPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	attestDER, _ := x509.MarshalPKCS8PrivateKey(attestPriv)
	attestCred, err := session.Put("rb-attest", CredTypeEd25519, attestDER, PutOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := session.IssueGrant(GrantSpec{
		AgentID: agent.ID, CredentialID: attestCred.ID,
		Operations: []string{OpLocalArtifactAttest}, Resource: "rb-artifact",
		ExpiresAt: time.Now().UTC().Add(time.Hour),
	}); err != nil {
		t.Fatal(err)
	}

	// 2. TOTP credential + grant.
	totpCred, err := session.Put("rb-totp", CredTypeTOTP, []byte("JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"), PutOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := session.IssueGrant(GrantSpec{
		AgentID: agent.ID, CredentialID: totpCred.ID,
		Operations: []string{OpTOTPGenerate}, Resource: "rb-totp-res",
		ExpiresAt: time.Now().UTC().Add(time.Hour),
	}); err != nil {
		t.Fatal(err)
	}

	// 3. HTTP broker credential + grant + synthetic upstream counter.
	var upstreamHits atomic.Int32
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamHits.Add(1)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("should-never-be-called"))
	}))
	defer upstream.Close()
	apiCred, err := session.Put("rb-api", "api_key", []byte("secret-sentinel-"+randHex(t, 16)), PutOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := session.IssueGrant(GrantSpec{
		AgentID: agent.ID, CredentialID: apiCred.ID,
		Operations:  []string{OpHTTPBroker},
		Resource:    "https://api.example.com/v1",
		HTTPMethods: []string{http.MethodGet},
		HTTPInject:  InjectBearer,
		ExpiresAt:   time.Now().UTC().Add(time.Hour),
	}); err != nil {
		t.Fatal(err)
	}

	var certRevoked atomic.Bool
	var certExpired atomic.Bool
	var expireDuringEnrollment atomic.Bool
	releaseCheck := &RemoteReleaseCheck{
		EnrollmentCheck: func() error {
			if certRevoked.Load() {
				return errors.New("certificate revoked at release boundary")
			}
			// Simulate client certificate expiring while enrollment-registry I/O
			// runs unlocked before Session.mu is reacquired.
			if expireDuringEnrollment.CompareAndSwap(true, false) {
				certExpired.Store(true)
			}
			return nil
		},
		CertValidityCheck: func() error {
			if certExpired.Load() {
				return errors.New("certificate expired at release boundary")
			}
			return nil
		},
	}

	principal, _, err := session.AuthenticateRemoteAgentToken(t.Context(), agent.ID, tok, releaseCheck)
	if err != nil {
		t.Fatal(err)
	}
	capAdapter, err := BindAgentCapability(principal)
	if err != nil {
		t.Fatal(err)
	}
	listRaw, err := capAdapter.Exchange(mustEncodeCapList(t))
	if err != nil {
		t.Fatal(err)
	}
	listResp, err := decodeCapResponse(listRaw)
	if err != nil {
		t.Fatal(err)
	}
	handles := map[string][32]byte{}
	for _, e := range listResp.entries {
		handles[e.operation] = e.handle
	}

	// Subtest A: Attestation revoked mid-operation right before ed25519.Sign.
	certRevoked.Store(false)
	session.attestFault = func() error {
		certRevoked.Store(true)
		return nil
	}
	if out, err := capAdapter.Exchange(mustEncodeCapInvoke(t, handles[OpLocalArtifactAttest], []byte("payload"))); !errors.Is(err, ErrUnauthenticated) || len(out) != 0 {
		t.Fatalf("attest release boundary did not fail closed: out=%x err=%v", out, err)
	}
	session.attestFault = nil

	// Subtest B: TOTP revoked mid-operation right before generateTOTPCode.
	certRevoked.Store(false)
	session.totpFault = func() error {
		certRevoked.Store(true)
		return nil
	}
	if out, err := capAdapter.Exchange(mustEncodeCapInvoke(t, handles[OpTOTPGenerate], nil)); !errors.Is(err, ErrUnauthenticated) || len(out) != 0 {
		t.Fatalf("totp release boundary did not fail closed: out=%x err=%v", out, err)
	}
	session.totpFault = nil

	// Subtest C: HTTP broker revoked during DNS lookup right before injectCredential/dial.
	certRevoked.Store(false)
	origResolve := session.resolve
	origHTTPDo := session.httpDo
	session.resolve = func(ctx context.Context, host string) ([]net.IP, error) {
		certRevoked.Store(true)
		return []net.IP{net.ParseIP("93.184.216.34")}, nil
	}
	session.httpDo = func(req *http.Request) (*http.Response, error) {
		cloned := req.Clone(req.Context())
		cloned.URL.Scheme = "https"
		cloned.URL.Host = strings.TrimPrefix(upstream.URL, "https://")
		cloned.RequestURI = ""
		return upstream.Client().Do(cloned)
	}
	reqMsg, err := encodeBrokerInvoke(handles[OpHTTPBroker], HTTPRequest{Method: http.MethodGet, Path: "/v1/items"})
	if err != nil {
		t.Fatal(err)
	}
	if out, err := capAdapter.Exchange(reqMsg); !errors.Is(err, ErrUnauthenticated) || len(out) != 0 {
		t.Fatalf("http_broker release boundary did not fail closed: out=%x err=%v", out, err)
	}
	if upstreamHits.Load() != 0 {
		t.Fatalf("upstream received %d requests despite release-boundary revocation", upstreamHits.Load())
	}
	session.resolve, session.httpDo = origResolve, origHTTPDo

	// Subtest D: Certificate expires DURING EnrollmentCheck I/O (after entry
	// check passes, before Session.mu is reacquired). CertValidityCheck runs
	// after reacquiring Session.mu and blocks attestation and TOTP release.
	certRevoked.Store(false)
	certExpired.Store(false)
	session.attestFault = func() error {
		expireDuringEnrollment.Store(true)
		return nil
	}
	if out, err := capAdapter.Exchange(mustEncodeCapInvoke(t, handles[OpLocalArtifactAttest], []byte("payload-exp"))); !errors.Is(err, ErrUnauthenticated) || len(out) != 0 {
		t.Fatalf("attest post-lock cert-expiry check did not fail closed: out=%x err=%v", out, err)
	}
	session.attestFault = nil

	certExpired.Store(false)
	session.totpFault = func() error {
		expireDuringEnrollment.Store(true)
		return nil
	}
	if out, err := capAdapter.Exchange(mustEncodeCapInvoke(t, handles[OpTOTPGenerate], nil)); !errors.Is(err, ErrUnauthenticated) || len(out) != 0 {
		t.Fatalf("totp post-lock cert-expiry check did not fail closed: out=%x err=%v", out, err)
	}
	session.totpFault = nil

	// Subtest E: Enrollment revoked while HTTP broker upstream response is in
	// flight (after credential injection). Result-release recheck must withhold
	// the protected response body and fail closed with ErrUnauthenticated.
	certRevoked.Store(false)
	certExpired.Store(false)
	upstreamHits.Store(0)
	session.resolve = func(ctx context.Context, host string) ([]net.IP, error) {
		return []net.IP{net.ParseIP("93.184.216.34")}, nil
	}
	session.httpDo = func(req *http.Request) (*http.Response, error) {
		cloned := req.Clone(req.Context())
		cloned.URL.Scheme = "https"
		cloned.URL.Host = strings.TrimPrefix(upstream.URL, "https://")
		cloned.RequestURI = ""
		resp, err := upstream.Client().Do(cloned)
		certRevoked.Store(true)
		return resp, err
	}
	if out, err := capAdapter.Exchange(reqMsg); !errors.Is(err, ErrUnauthenticated) || len(out) != 0 {
		t.Fatalf("http_broker post-response release check did not withhold response: out=%x err=%v", out, err)
	}
	if upstreamHits.Load() != 1 {
		t.Fatalf("expected 1 upstream request before post-response revocation, got %d", upstreamHits.Load())
	}
	session.resolve, session.httpDo = origResolve, origHTTPDo

	// Subtest F: Agent token rotated mid-operation during EnrollmentCheck /
	// attestFault (after requireAgentToken at entry passed) must fail closed
	// at the release boundary with ErrUnauthenticated.
	certRevoked.Store(false)
	certExpired.Store(false)
	session.attestFault = func() error {
		rotated, rerr := session.RotateAgentToken(agent.ID)
		if rerr != nil {
			return rerr
		}
		Wipe(rotated.Token)
		return nil
	}
	if out, err := capAdapter.Exchange(mustEncodeCapInvoke(t, handles[OpLocalArtifactAttest], []byte("payload-tokrot"))); !errors.Is(err, ErrUnauthenticated) || len(out) != 0 {
		t.Fatalf("attest mid-op token rotation did not fail closed: out=%x err=%v", out, err)
	}
	session.attestFault = nil

	// Re-authenticate with the rotated token (first minting a fresh known token),
	// then revoke it while an upstream HTTP broker response is in flight: the
	// post-response release check must withhold the body and return ErrUnauthenticated.
	rotated2, err := session.RotateAgentToken(agent.ID)
	if err != nil {
		t.Fatal(err)
	}
	tok2 := append([]byte(nil), rotated2.Token...)
	Wipe(rotated2.Token)
	defer Wipe(tok2)
	principal2, _, err := session.AuthenticateRemoteAgentToken(t.Context(), agent.ID, tok2, releaseCheck)
	if err != nil {
		t.Fatal(err)
	}
	capAdapter2, err := BindAgentCapability(principal2)
	if err != nil {
		t.Fatal(err)
	}
	listRaw2, err := capAdapter2.Exchange(mustEncodeCapList(t))
	if err != nil {
		t.Fatal(err)
	}
	listResp2, err := decodeCapResponse(listRaw2)
	if err != nil {
		t.Fatal(err)
	}
	var httpHandle2 [32]byte
	for _, e := range listResp2.entries {
		if e.operation == OpHTTPBroker {
			httpHandle2 = e.handle
		}
	}
	reqMsg2, err := encodeBrokerInvoke(httpHandle2, HTTPRequest{Method: http.MethodGet, Path: "/v1/items"})
	if err != nil {
		t.Fatal(err)
	}
	session.resolve = func(ctx context.Context, host string) ([]net.IP, error) {
		return []net.IP{net.ParseIP("93.184.216.34")}, nil
	}
	session.httpDo = func(req *http.Request) (*http.Response, error) {
		cloned := req.Clone(req.Context())
		cloned.URL.Scheme = "https"
		cloned.URL.Host = strings.TrimPrefix(upstream.URL, "https://")
		cloned.RequestURI = ""
		resp, err := upstream.Client().Do(cloned)
		if rerr := session.RevokeAgentToken(agent.ID); rerr != nil {
			t.Errorf("RevokeAgentToken during upstream response: %v", rerr)
		}
		return resp, err
	}
	if out, err := capAdapter2.Exchange(reqMsg2); !errors.Is(err, ErrUnauthenticated) || len(out) != 0 {
		t.Fatalf("http_broker mid-response token revocation did not withhold response: out=%x err=%v", out, err)
	}
	session.resolve, session.httpDo = origResolve, origHTTPDo
}

// TestRemoteMCPHTTPBrokerMatchingUpstream verifies RM-01 end-to-end with a
// matching synthetic TLS upstream server over the remote 2025-11-25 MCP
// profile using the official go-sdk v1.8.0 client, confirming the permitted
// credentialed operation and strict response redaction.
func TestRemoteMCPHTTPBrokerMatchingUpstream(t *testing.T) {
	path, pass, session := mustCreate(t, log.New(io.Discard, "", 0))
	defer session.Lock()

	secretSentinel := "tremelay-remote-secret-" + randHex(t, 24)
	var gotAuth atomic.Value
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth.Store(r.Header.Get("Authorization"))
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		// Deliberately echo secret to prove redaction over remote MCP too.
		_, _ = w.Write([]byte(`{"ok":true,"echo":"` + secretSentinel + `"}`))
	}))
	defer upstream.Close()

	cred, err := session.Put("remote-http-cred", "api_key", []byte(secretSentinel), PutOptions{})
	if err != nil {
		t.Fatal(err)
	}
	agent, err := session.CreateAgent("remote-http-agent")
	if err != nil {
		t.Fatal(err)
	}
	tok := append([]byte(nil), agent.Token...)
	Wipe(agent.Token)
	defer Wipe(tok)

	if _, err := session.IssueGrant(GrantSpec{
		AgentID: agent.ID, CredentialID: cred.ID,
		Operations:  []string{OpHTTPBroker},
		Resource:    "https://api.example.com/v1",
		HTTPMethods: []string{http.MethodGet},
		HTTPInject:  InjectBearer,
		ExpiresAt:   time.Now().UTC().Add(time.Hour),
	}); err != nil {
		t.Fatal(err)
	}

	// Test-only DNS/HTTP seam matching mcp_broker_test.go (never in shipping binary).
	session.resolve = func(ctx context.Context, host string) ([]net.IP, error) {
		return []net.IP{net.ParseIP("93.184.216.34")}, nil
	}
	session.httpDo = func(req *http.Request) (*http.Response, error) {
		cloned := req.Clone(req.Context())
		cloned.URL.Scheme = "https"
		cloned.URL.Host = strings.TrimPrefix(upstream.URL, "https://")
		cloned.RequestURI = ""
		return upstream.Client().Do(cloned)
	}

	principal, _, err := session.AuthenticateRemoteAgentToken(t.Context(), agent.ID, tok, &RemoteReleaseCheck{
		EnrollmentCheck:   func() error { return nil },
		CertValidityCheck: func() error { return nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	capAdapter, err := BindAgentCapability(principal)
	if err != nil {
		t.Fatal(err)
	}
	ep, err := BindRemoteMCPEndpoint(capAdapter)
	if err != nil {
		t.Fatal(err)
	}
	c2sR, c2sW := io.Pipe()
	s2cR, s2cW := io.Pipe()
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- ep.Serve(ctx, c2sR, s2cW) }()

	client := mcp.NewClient(&mcp.Implementation{Name: "remote-test-client", Version: "1.0.0"}, nil)
	cs, err := client.Connect(ctx, &mcp.IOTransport{Reader: s2cR, Writer: c2sW}, &mcp.ClientSessionOptions{
		ProtocolVersion: RemoteMCPProtocolVersion,
	})
	if err != nil {
		t.Fatalf("client Connect failed: %v", err)
	}
	if cs.InitializeResult().ProtocolVersion != RemoteMCPProtocolVersion {
		t.Fatalf("protocol version = %q, want %q", cs.InitializeResult().ProtocolVersion, RemoteMCPProtocolVersion)
	}

	listRes, err := cs.CallTool(ctx, &mcp.CallToolParams{Name: "list_capabilities", Arguments: map[string]any{}})
	if err != nil || listRes.IsError {
		t.Fatalf("list_capabilities failed: %v %+v", err, listRes)
	}
	var listBody struct {
		Entries []struct {
			Handle    string `json:"handle"`
			Operation string `json:"operation"`
		} `json:"entries"`
	}
	rawListText := listRes.Content[0].(*mcp.TextContent).Text
	if err := json.Unmarshal([]byte(rawListText), &listBody); err != nil || len(listBody.Entries) != 1 {
		t.Fatalf("unexpected list body %q: %v", rawListText, err)
	}
	handle := listBody.Entries[0].Handle
	if _, err := base64.StdEncoding.DecodeString(handle); err != nil {
		t.Fatalf("invalid handle base64: %v", err)
	}

	invRes, err := cs.CallTool(ctx, &mcp.CallToolParams{
		Name: "invoke_capability",
		Arguments: map[string]any{
			"handle": handle,
			"method": http.MethodGet,
			"path":   "/v1/status",
		},
	})
	if err != nil || invRes.IsError {
		t.Fatalf("invoke_capability failed: %v %+v", err, invRes)
	}
	if gotAuth.Load() != "Bearer "+secretSentinel {
		t.Fatalf("upstream did not receive expected injected bearer token: got %v", gotAuth.Load())
	}
	respText := invRes.Content[0].(*mcp.TextContent).Text
	if strings.Contains(respText, secretSentinel) {
		t.Fatalf("secret leaked into remote MCP response: %s", respText)
	}
	if !strings.Contains(respText, "[redacted]") {
		t.Fatalf("expected redacted marker in response: %s", respText)
	}

	_ = cs.Close()
	cancel()
	<-done
	session.Lock()
	if _, err := VerifyAudit(path, pass); err != nil {
		t.Fatalf("VerifyAudit failed: %v", err)
	}
}

// TestRemoteMCPOAuth401RetryReleaseBoundary verifies ADR 0039's
// credential-release boundary on OAuth 401 refresh/retry paths:
//  1. If the remote client certificate expires or is revoked while an initial
//     GET using a cached access token returns 401, the broker MUST NOT send
//     the OAuth refresh_token/client_secret or a retry API request.
//  2. If the remote client certificate expires or is revoked while the OAuth
//     provider token refresh is in flight, the broker MUST NOT transmit the
//     replacement access token to the API upstream.
func TestRemoteMCPOAuth401RetryReleaseBoundary(t *testing.T) {
	runCase := func(t *testing.T, revokeDuring string) {
		path, pass, session := mustCreate(t, log.New(io.Discard, "", 0))
		defer session.Lock()

		refreshSecret := "oauth-refresh-sentinel-" + randHex(t, 12)
		clientSecret := "oauth-client-secret-" + randHex(t, 12)
		oauthPayload := `{"token_url":"https://auth.example.com/oauth/token","client_id":"cid-1","client_secret":"` + clientSecret + `","client_auth":"post","refresh_token":"` + refreshSecret + `"}`
		cred, err := session.Put("remote-oauth-cred", CredTypeOAuth, []byte(oauthPayload), PutOptions{})
		if err != nil {
			t.Fatal(err)
		}
		agent, err := session.CreateAgent("remote-oauth-agent")
		if err != nil {
			t.Fatal(err)
		}
		tok := append([]byte(nil), agent.Token...)
		Wipe(agent.Token)
		defer Wipe(tok)

		if _, err := session.IssueGrant(GrantSpec{
			AgentID:     agent.ID,
			CredentialID: cred.ID,
			Operations:  []string{OpOAuthBroker},
			Resource:    "https://api.example.com/v1",
			HTTPMethods: []string{http.MethodGet},
			HTTPInject:  InjectBearer,
			ExpiresAt:   time.Now().UTC().Add(time.Hour),
		}); err != nil {
			t.Fatal(err)
		}

		var certRevoked atomic.Bool
		var tokenHits atomic.Int32
		var apiHits atomic.Int32

		session.resolve = func(ctx context.Context, host string) ([]net.IP, error) {
			return []net.IP{net.ParseIP("93.184.216.34")}, nil
		}
		session.httpDo = func(req *http.Request) (*http.Response, error) {
			switch req.URL.Host {
			case "auth.example.com":
				n := tokenHits.Add(1)
				if revokeDuring == "refresh" && n == 2 {
					certRevoked.Store(true)
				}
				body := `{"access_token":"tok-gen-` + string(rune('0'+n)) + `","token_type":"Bearer","expires_in":3600}`
				return &http.Response{
					StatusCode: http.StatusOK,
					Header:     http.Header{"Content-Type": []string{"application/json"}},
					Body:       io.NopCloser(strings.NewReader(body)),
				}, nil
			case "api.example.com":
				n := apiHits.Add(1)
				if n == 1 {
					return &http.Response{
						StatusCode: http.StatusOK,
						Header:     http.Header{"Content-Type": []string{"application/json"}},
						Body:       io.NopCloser(strings.NewReader(`{"ok":true}`)),
					}, nil
				}
				if n == 2 {
					if revokeDuring == "initial_401" {
						certRevoked.Store(true)
					}
					if revokeDuring == "response_release" {
						certRevoked.Store(true)
						return &http.Response{
							StatusCode: http.StatusOK,
							Header:     http.Header{"Content-Type": []string{"application/json"}},
							Body:       io.NopCloser(strings.NewReader(`{"sensitive":"must-withhold"}`)),
						}, nil
					}
					return &http.Response{
						StatusCode: http.StatusUnauthorized,
						Header:     http.Header{"Content-Type": []string{"application/json"}},
						Body:       io.NopCloser(strings.NewReader(`{"error":"expired"}`)),
					}, nil
				}
				return &http.Response{
					StatusCode: http.StatusOK,
					Header:     http.Header{"Content-Type": []string{"application/json"}},
					Body:       io.NopCloser(strings.NewReader(`{"retried":true}`)),
				}, nil
			default:
				return nil, errors.New("unexpected host: " + req.URL.Host)
			}
		}

		principal, _, err := session.AuthenticateRemoteAgentToken(t.Context(), agent.ID, tok, &RemoteReleaseCheck{
			EnrollmentCheck: func() error {
				if certRevoked.Load() {
					return errors.New("client cert revoked mid-operation")
				}
				return nil
			},
			CertValidityCheck: func() error {
				if certRevoked.Load() {
					return errors.New("client cert expired mid-operation")
				}
				return nil
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		capAdapter, err := BindAgentCapability(principal)
		if err != nil {
			t.Fatal(err)
		}
		listRaw, err := capAdapter.Exchange(mustEncodeCapList(t))
		if err != nil {
			t.Fatal(err)
		}
		listResp, err := decodeCapResponse(listRaw)
		if err != nil || len(listResp.entries) != 1 {
			t.Fatalf("List failed: %v %+v", err, listResp)
		}
		handle := listResp.entries[0].handle

		reqMsg, err := encodeBrokerInvoke(handle, HTTPRequest{Method: http.MethodGet, Path: "/v1/items"})
		if err != nil {
			t.Fatal(err)
		}

		// Call 1 populates the in-memory OAuth access-token cache (1 token hit, 1 API hit).
		out1, err := capAdapter.Exchange(reqMsg)
		if err != nil || len(out1) == 0 {
			t.Fatalf("call 1 failed: err=%v out=%x", err, out1)
		}
		resp1, err := decodeCapResponse(out1)
		if err != nil || resp1.code != "" || resp1.network.status != http.StatusOK {
			t.Fatalf("call 1 response = %+v, err=%v", resp1, err)
		}
		if tokenHits.Load() != 1 || apiHits.Load() != 1 {
			t.Fatalf("after call 1: tokenHits=%d apiHits=%d, want 1, 1", tokenHits.Load(), apiHits.Load())
		}

		// Call 2 uses the cached access token, receives 401, and hits revocation.
		out2, err := capAdapter.Exchange(reqMsg)
		if !errors.Is(err, ErrUnauthenticated) || len(out2) != 0 {
			t.Fatalf("call 2 out=%x err=%v, want ErrUnauthenticated", out2, err)
		}

		switch revokeDuring {
		case "initial_401":
			if tokenHits.Load() != 1 {
				t.Fatalf("OAuth refresh token was transmitted after revocation during 401: tokenHits=%d, want 1", tokenHits.Load())
			}
			if apiHits.Load() != 2 {
				t.Fatalf("OAuth retry API request was transmitted after revocation during 401: apiHits=%d, want 2", apiHits.Load())
			}
		case "refresh":
			if tokenHits.Load() != 2 {
				t.Fatalf("expected second refresh attempt before mid-refresh revocation: tokenHits=%d, want 2", tokenHits.Load())
			}
			if apiHits.Load() != 2 {
				t.Fatalf("replacement access token was transmitted on retry after mid-refresh revocation: apiHits=%d, want 2", apiHits.Load())
			}
		case "response_release":
			if tokenHits.Load() != 1 || apiHits.Load() != 2 {
				t.Fatalf("response_release counts: tokenHits=%d apiHits=%d, want 1, 2", tokenHits.Load(), apiHits.Load())
			}
		}

		rows, err := session.AuditHistory(AuditFilter{Action: actionRemoteAuth, Limit: auditPageMax})
		if err != nil {
			t.Fatalf("AuditHistory failed: %v", err)
		}
		sawRemoteDeny := false
		for _, row := range rows {
			if row.Result == resultDeniedAgent && row.AgentID == agent.ID {
				sawRemoteDeny = true
			}
		}
		if !sawRemoteDeny {
			t.Fatalf("expected remote_auth denied_agent audit row after mid-OAuth revocation; rows=%+v", rows)
		}

		session.Lock()
		if _, err := VerifyAudit(path, pass); err != nil {
			t.Fatalf("VerifyAudit failed: %v", err)
		}
	}

	t.Run("revoked_during_initial_401_blocks_refresh_and_retry", func(t *testing.T) {
		runCase(t, "initial_401")
	})
	t.Run("revoked_during_refresh_blocks_retry_send", func(t *testing.T) {
		runCase(t, "refresh")
	})
	t.Run("revoked_during_upstream_response_withholds_body", func(t *testing.T) {
		runCase(t, "response_release")
	})
}
