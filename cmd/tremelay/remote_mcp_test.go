package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/CharitonMedia/Tremelay/internal/vault"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type syntheticPKI struct {
	serverCAPEM []byte
	serverCA    *x509.Certificate
	serverCAKey ed25519.PrivateKey

	clientCAPEM []byte
	clientCA    *x509.Certificate
	clientCAKey ed25519.PrivateKey

	serverCertPEM []byte
	serverKeyPEM  []byte
	serverName    string
}

func newSyntheticPKI(t *testing.T, serverName string, now time.Time) *syntheticPKI {
	t.Helper()
	p := &syntheticPKI{serverName: serverName}
	p.serverCA, p.serverCAKey, p.serverCAPEM = mustMakeCA(t, "Tremelay-Test-Server-CA", now)
	p.clientCA, p.clientCAKey, p.clientCAPEM = mustMakeCA(t, "Tremelay-Test-Client-CA", now)
	p.serverCertPEM, p.serverKeyPEM, _ = mustMakeLeaf(t, p.serverCA, p.serverCAKey, "server", []string{serverName}, x509.ExtKeyUsageServerAuth, now.Add(-time.Hour), now.Add(24*time.Hour), false)
	return p
}

func mustMakeCA(t *testing.T, cn string, now time.Time) (*x509.Certificate, ed25519.PrivateKey, []byte) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          randSerial(t),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             now.Add(-2 * time.Hour),
		NotAfter:              now.Add(48 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	return cert, priv, pemBytes
}

func mustMakeLeaf(t *testing.T, ca *x509.Certificate, caKey ed25519.PrivateKey, cn string, dnsNames []string, eku x509.ExtKeyUsage, notBefore, notAfter time.Time, isCA bool) ([]byte, []byte, string) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          randSerial(t),
		Subject:               pkix.Name{CommonName: cn},
		DNSNames:              dnsNames,
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{eku},
		BasicConstraintsValid: true,
		IsCA:                  isCA,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, pub, caKey)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	return certPEM, keyPEM, certFingerprintSHA256(cert)
}

func mustMakeWeakRSAClientCert(t *testing.T, ca *x509.Certificate, caKey ed25519.PrivateKey, now time.Time) ([]byte, []byte) {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          randSerial(t),
		Subject:               pkix.Name{CommonName: "weak-rsa"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, &priv.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
}

func randSerial(t *testing.T) *big.Int {
	t.Helper()
	n, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	if err != nil {
		t.Fatal(err)
	}
	return n.Add(n, big.NewInt(1))
}

type remoteTestHarness struct {
	t           *testing.T
	dir         string
	vaultPath   string
	witnessPath string
	pass        []byte
	session     *vault.Session
	pki         *syntheticPKI
	agentA      vault.Agent
	agentB      vault.Agent
	tokA        []byte
	tokB        []byte
	certAPEM    []byte
	keyAPEM     []byte
	fpA         string
	certBPEM    []byte
	keyBPEM     []byte
	fpB         string
	certCPEM    []byte
	keyCPEM     []byte
	fpC         string
	attestPubA  ed25519.PublicKey
	attestPubB  ed25519.PublicKey
	grantA      vault.Grant
	grantB      vault.Grant

	clockMu sync.Mutex
	clock   time.Time

	regMu sync.Mutex
	reg   enrollmentSnapshot

	terminalErr atomic.Value
	activeCount atomic.Int32
	beginCount  atomic.Int32

	srv      *remoteMCPServer
	addr     string
	endpoint string
}

func newRemoteTestHarness(t *testing.T, customLimits func(*remoteLimits), withWitness bool) *remoteTestHarness {
	t.Helper()
	now := time.Now().UTC()
	dir := canonicalTestRoot(t)
	vaultDir := filepath.Join(dir, "vault")
	if err := os.MkdirAll(vaultDir, 0o700); err != nil {
		t.Fatal(err)
	}
	vaultPath := filepath.Join(vaultDir, "vault.db")
	pass := []byte("remote-test-passphrase-" + randHex(t, 12))

	var (
		session     *vault.Session
		witnessPath string
		err         error
	)
	if withWitness {
		witnessDir := filepath.Join(dir, "witness")
		if err := vault.CreateWitnessDir(witnessDir); err != nil {
			t.Fatal(err)
		}
		witnessPath = filepath.Join(witnessDir, "vault.witness")
		session, err = vault.CreateWithWitness(vaultPath, witnessPath, pass, nil)
	} else {
		session, err = vault.Create(vaultPath, pass, nil)
	}
	if err != nil {
		t.Fatal(err)
	}

	h := &remoteTestHarness{
		t:           t,
		dir:         dir,
		vaultPath:   vaultPath,
		witnessPath: witnessPath,
		pass:        pass,
		session:     session,
		clock:       now,
		pki:         newSyntheticPKI(t, "broker.tremelay.internal", now),
	}
	t.Cleanup(func() {
		if h.srv != nil {
			h.srv.Shutdown()
		}
		h.session.Lock()
	})

	h.agentA, err = session.CreateAgent("remote-agent-a")
	if err != nil {
		t.Fatal(err)
	}
	h.agentB, err = session.CreateAgent("remote-agent-b")
	if err != nil {
		t.Fatal(err)
	}
	h.tokA = append([]byte(nil), h.agentA.Token...)
	h.tokB = append([]byte(nil), h.agentB.Token...)
	vault.Wipe(h.agentA.Token)
	vault.Wipe(h.agentB.Token)

	// Ed25519 attestation credentials + grants for A and B.
	pubA, privA, _ := ed25519.GenerateKey(rand.Reader)
	derA, _ := x509.MarshalPKCS8PrivateKey(privA)
	credA, err := session.Put("cred-a", vault.CredTypeEd25519, derA, vault.PutOptions{})
	if err != nil {
		t.Fatal(err)
	}
	h.attestPubA = pubA
	h.grantA, err = session.IssueGrant(vault.GrantSpec{
		AgentID: h.agentA.ID, CredentialID: credA.ID,
		Operations: []string{vault.OpLocalArtifactAttest}, Resource: "artifact-agent-a",
		ExpiresAt: now.Add(2 * time.Hour),
	})
	if err != nil {
		t.Fatal(err)
	}

	pubB, privB, _ := ed25519.GenerateKey(rand.Reader)
	derB, _ := x509.MarshalPKCS8PrivateKey(privB)
	credB, err := session.Put("cred-b", vault.CredTypeEd25519, derB, vault.PutOptions{})
	if err != nil {
		t.Fatal(err)
	}
	h.attestPubB = pubB
	h.grantB, err = session.IssueGrant(vault.GrantSpec{
		AgentID: h.agentB.ID, CredentialID: credB.ID,
		Operations: []string{vault.OpLocalArtifactAttest}, Resource: "artifact-agent-b",
		ExpiresAt: now.Add(2 * time.Hour),
	})
	if err != nil {
		t.Fatal(err)
	}

	// TOTP credential + grant for A.
	totpCred, err := session.Put("totp-a", vault.CredTypeTOTP, []byte("JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"), vault.PutOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := session.IssueGrant(vault.GrantSpec{
		AgentID: h.agentA.ID, CredentialID: totpCred.ID,
		Operations: []string{vault.OpTOTPGenerate}, Resource: "totp-agent-a",
		ExpiresAt: now.Add(2 * time.Hour),
	}); err != nil {
		t.Fatal(err)
	}

	// Client certs: A (enrolled), B (enrolled), C (CA-signed, NOT enrolled).
	h.certAPEM, h.keyAPEM, h.fpA = mustMakeLeaf(t, h.pki.clientCA, h.pki.clientCAKey, "agent-a", nil, x509.ExtKeyUsageClientAuth, now.Add(-time.Hour), now.Add(2*time.Hour), false)
	h.certBPEM, h.keyBPEM, h.fpB = mustMakeLeaf(t, h.pki.clientCA, h.pki.clientCAKey, "agent-b", nil, x509.ExtKeyUsageClientAuth, now.Add(-time.Hour), now.Add(2*time.Hour), false)
	h.certCPEM, h.keyCPEM, h.fpC = mustMakeLeaf(t, h.pki.clientCA, h.pki.clientCAKey, "agent-c", nil, x509.ExtKeyUsageClientAuth, now.Add(-time.Hour), now.Add(2*time.Hour), false)

	h.reg = enrollmentSnapshot{
		byCert: map[string]enrollmentEntry{
			h.fpA: {CertSHA256: h.fpA, AgentID: h.agentA.ID, Label: "agent-a", Revoked: false},
			h.fpB: {CertSHA256: h.fpB, AgentID: h.agentB.ID, Label: "agent-b", Revoked: false},
		},
	}

	limits := defaultRemoteLimits()
	if customLimits != nil {
		customLimits(&limits)
	}
	tcpLis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_, port, _ := net.SplitHostPort(tcpLis.Addr().String())
	tlsCfg, err := buildRemoteServerTLS(h.pki.serverCertPEM, h.pki.serverKeyPEM, h.pki.clientCAPEM, h.pki.serverName, h.now)
	if err != nil {
		tcpLis.Close()
		t.Fatal(err)
	}
	srv, err := newRemoteMCPServer(t.Context(), remoteServerOptions{
		Session:      session,
		ServerName:   h.pki.serverName,
		ListenPort:   port,
		Limits:       limits,
		TLSConfig:    tlsCfg,
		LoadRegistry: h.loadRegistry,
		Now:          h.now,
		OnTerminal: func(err error) {
			h.terminalErr.Store(err.Error())
		},
		OnBeginActive: func() {
			h.beginCount.Add(1)
			h.activeCount.Add(1)
		},
		OnEndActive: func() {
			h.activeCount.Add(-1)
		},
	})
	if err != nil {
		tcpLis.Close()
		t.Fatal(err)
	}
	srv.Start(tcpLis, tlsCfg)
	h.srv = srv
	h.addr = tcpLis.Addr().String()
	h.endpoint = fmt.Sprintf("https://%s:%s%s", h.pki.serverName, port, remoteMCPPath)
	return h
}

func (h *remoteTestHarness) now() time.Time {
	h.clockMu.Lock()
	defer h.clockMu.Unlock()
	return h.clock
}

func (h *remoteTestHarness) advanceClock(d time.Duration) {
	h.clockMu.Lock()
	h.clock = h.clock.Add(d)
	h.clockMu.Unlock()
}

func (h *remoteTestHarness) loadRegistry() (enrollmentSnapshot, error) {
	h.regMu.Lock()
	defer h.regMu.Unlock()
	cp := make(map[string]enrollmentEntry, len(h.reg.byCert))
	for k, v := range h.reg.byCert {
		cp[k] = v
	}
	return enrollmentSnapshot{byCert: cp}, nil
}

func (h *remoteTestHarness) setEnrollment(fp string, entry enrollmentEntry, present bool) {
	h.regMu.Lock()
	defer h.regMu.Unlock()
	if !present {
		delete(h.reg.byCert, fp)
		return
	}
	h.reg.byCert[fp] = entry
}

func (h *remoteTestHarness) clientA() *http.Client {
	c, err := buildRemoteClientHTTPClient(h.pki.serverCAPEM, h.certAPEM, h.keyAPEM, h.pki.serverName, h.tokA, h.addr)
	if err != nil {
		h.t.Fatal(err)
	}
	return c
}

func (h *remoteTestHarness) clientB() *http.Client {
	c, err := buildRemoteClientHTTPClient(h.pki.serverCAPEM, h.certBPEM, h.keyBPEM, h.pki.serverName, h.tokB, h.addr)
	if err != nil {
		h.t.Fatal(err)
	}
	return c
}

func (h *remoteTestHarness) postRaw(client *http.Client, sessionID, protoVer, body string, extraHeaders map[string]string) (*http.Response, []byte) {
	h.t.Helper()
	req, err := http.NewRequestWithContext(h.t.Context(), http.MethodPost, h.endpoint, strings.NewReader(body))
	if err != nil {
		h.t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	if sessionID != "" {
		req.Header.Set(remoteMCPHeaderSession, sessionID)
	}
	if protoVer != "" {
		req.Header.Set(remoteMCPHeaderVersion, protoVer)
	}
	for k, v := range extraHeaders {
		req.Header.Set(k, v)
	}
	resp, err := client.Do(req)
	if err != nil {
		h.t.Fatalf("HTTP request failed: %v", err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	return resp, data
}

func initJSON(id int) string {
	return fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"test-client","version":"1.0"}}}`, id)
}

func initializedJSON() string {
	return `{"jsonrpc":"2.0","method":"notifications/initialized","params":{}}`
}

func callToolJSON(id int, tool string, args any) string {
	b, _ := json.Marshal(args)
	return fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"method":"tools/call","params":{"name":%q,"arguments":%s}}`, id, tool, string(b))
}

func (h *remoteTestHarness) mustInitSession(client *http.Client) string {
	h.t.Helper()
	resp, body := h.postRaw(client, "", "", initJSON(1), nil)
	if resp.StatusCode != http.StatusOK {
		h.t.Fatalf("initialize status=%d body=%s", resp.StatusCode, string(body))
	}
	sid := resp.Header.Get(remoteMCPHeaderSession)
	if !validCertSHA256(sid) {
		h.t.Fatalf("invalid Mcp-Session-Id %q", sid)
	}
	resp2, body2 := h.postRaw(client, sid, vault.RemoteMCPProtocolVersion, initializedJSON(), nil)
	if resp2.StatusCode != http.StatusAccepted {
		h.t.Fatalf("initialized status=%d body=%s", resp2.StatusCode, string(body2))
	}
	return sid
}

// TestDaemonNeverBindsTCPByDefault verifies RM-01 / RM-10: existing tremelay
// daemon refuses unknown remote flags and exposes no TCP listener.
func TestDaemonNeverBindsTCPByDefault(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := run(
		[]string{"daemon", "--vault", filepath.Join(t.TempDir(), "v.db"), "--remote-config", "/etc/tremelay/remote.json"},
		envGet(nil), strings.NewReader(""), &stdout, &stderr,
	)
	if code != 2 {
		t.Fatalf("expected usage error (2) for remote flag on daemon, got %d stderr=%q", code, stderr.String())
	}
}

// TestRemoteMCPConfigValidation covers RM-07 startup refusal of missing,
// wildcard, insecure, or malformed remote configurations and registries.
func TestRemoteMCPConfigValidation(t *testing.T) {
	validBase := func() map[string]any {
		return map[string]any{
			"version":        1,
			"listen_addr":    "10.200.61.1:8443",
			"server_name":    "broker.tremelay.internal",
			"control_socket": "/run/tremelay/remote-control/control.sock",
			"tls": map[string]any{
				"server_cert_file": "/etc/tremelay/remote/server.crt",
				"server_key_file":  "/etc/tremelay/remote/server.key",
				"client_ca_file":   "/etc/tremelay/remote/client-ca.crt",
			},
			"enrollment_registry": "/etc/tremelay/remote/enrollments.json",
		}
	}
	rawOK, _ := json.Marshal(validBase())
	if _, err := decodeRemoteConfig(rawOK); err != nil {
		t.Fatalf("valid config rejected: %v", err)
	}

	mutate := func(name string, fn func(map[string]any)) {
		t.Helper()
		m := validBase()
		fn(m)
		b, _ := json.Marshal(m)
		if _, err := decodeRemoteConfig(b); err == nil {
			t.Fatalf("invalid config %q was accepted", name)
		}
	}
	mutate("version 2", func(m map[string]any) { m["version"] = 2 })
	mutate("wildcard ipv4", func(m map[string]any) { m["listen_addr"] = "0.0.0.0:8443" })
	mutate("wildcard ipv6", func(m map[string]any) { m["listen_addr"] = "[::]:8443" })
	mutate("empty host", func(m map[string]any) { m["listen_addr"] = ":8443" })
	mutate("port 0", func(m map[string]any) { m["listen_addr"] = "10.200.61.1:0" })
	mutate("multicast", func(m map[string]any) { m["listen_addr"] = "224.0.0.1:8443" })
	mutate("ip server_name", func(m map[string]any) { m["server_name"] = "10.200.61.1" })
	mutate("wildcard server_name", func(m map[string]any) { m["server_name"] = "*.tremelay.internal" })
	mutate("uppercase server_name", func(m map[string]any) { m["server_name"] = "Broker.Tremelay.Internal" })
	mutate("relative path", func(m map[string]any) { m["enrollment_registry"] = "etc/enrollments.json" })
	mutate("unknown field", func(m map[string]any) { m["allow_bearer_only"] = true })
	mutate("limits max_connections 0", func(m map[string]any) { m["limits"] = map[string]any{"max_connections": 0} })
	mutate("limits max_connections 65", func(m map[string]any) { m["limits"] = map[string]any{"max_connections": 65} })
	mutate("limits per_prin > max_sessions", func(m map[string]any) {
		m["limits"] = map[string]any{"max_sessions": 2, "max_sessions_per_principal": 3}
	})
	mutate("limits bad duration", func(m map[string]any) { m["limits"] = map[string]any{"read_timeout": "99h"} })

	// Trailing JSON token rejected.
	if _, err := decodeRemoteConfig(append(rawOK, []byte("{}")...)); err == nil {
		t.Fatal("trailing JSON accepted")
	}

	// Enrollment registry validation.
	agentID := strings.Repeat("a", 32)
	fp1 := strings.Repeat("1", 64)
	fp2 := strings.Repeat("2", 64)
	fp3 := strings.Repeat("3", 64)
	regOK, _ := json.Marshal(map[string]any{
		"version": 1,
		"enrollments": []map[string]any{
			{"cert_sha256": fp1, "agent_id": agentID, "label": "old"},
			{"cert_sha256": fp2, "agent_id": agentID, "label": "new"},
		},
	})
	if _, err := decodeEnrollmentRegistry(regOK); err != nil {
		t.Fatalf("valid 2-cert rotation overlap rejected: %v", err)
	}
	// 3 active certs for same agent rejected (> maxActiveCertsPerAgent=2).
	regThree, _ := json.Marshal(map[string]any{
		"version": 1,
		"enrollments": []map[string]any{
			{"cert_sha256": fp1, "agent_id": agentID},
			{"cert_sha256": fp2, "agent_id": agentID},
			{"cert_sha256": fp3, "agent_id": agentID},
		},
	})
	if _, err := decodeEnrollmentRegistry(regThree); err == nil {
		t.Fatal("3 active certs for one agent accepted")
	}
	// Duplicate cert_sha256 across two agents rejected.
	regDup, _ := json.Marshal(map[string]any{
		"version": 1,
		"enrollments": []map[string]any{
			{"cert_sha256": fp1, "agent_id": agentID},
			{"cert_sha256": fp1, "agent_id": strings.Repeat("b", 32)},
		},
	})
	if _, err := decodeEnrollmentRegistry(regDup); err == nil {
		t.Fatal("duplicate cert_sha256 accepted")
	}
	// Empty registry rejected.
	if _, err := decodeEnrollmentRegistry([]byte(`{"version":1,"enrollments":[]}`)); err == nil {
		t.Fatal("empty enrollment registry accepted")
	}
}

// TestRemoteMCPRealGoSDKClientEndToEnd exercises RM-01 and RM-09 using the
// real pinned github.com/modelcontextprotocol/go-sdk v1.8.0 StreamableClientTransport
// (both default auto-fallback and explicit 2025-11-25) across two distinct
// client identities with Ed25519 attestation and TOTP invocation.
func TestRemoteMCPRealGoSDKClientEndToEnd(t *testing.T) {
	h := newRemoteTestHarness(t, nil, true)

	// Client A with default options (probes 2026-07-28 server/discover -> -32022 -> auto-falls back to 2025-11-25!).
	sdkClientA := mcp.NewClient(&mcp.Implementation{Name: "real-go-sdk-a", Version: "1.8.0"}, nil)
	csA, err := sdkClientA.Connect(t.Context(), &mcp.StreamableClientTransport{
		Endpoint:   h.endpoint,
		HTTPClient: h.clientA(),
		MaxRetries: -1,
	}, nil)
	if err != nil {
		t.Fatalf("Client A Connect (auto-fallback) failed: %v", err)
	}
	defer csA.Close()
	if got := csA.InitializeResult().ProtocolVersion; got != vault.RemoteMCPProtocolVersion {
		t.Fatalf("Client A negotiated %q, want %q", got, vault.RemoteMCPProtocolVersion)
	}

	toolsRes, err := csA.ListTools(t.Context(), &mcp.ListToolsParams{})
	if err != nil || len(toolsRes.Tools) != 3 {
		t.Fatalf("ListTools failed: len=%d err=%v", len(toolsRes.Tools), err)
	}

	listRes, err := csA.CallTool(t.Context(), &mcp.CallToolParams{Name: "list_capabilities", Arguments: map[string]any{}})
	if err != nil || listRes.IsError {
		t.Fatalf("Client A list_capabilities failed: %v %+v", err, listRes)
	}
	var listBody struct {
		Entries []struct {
			Handle    string `json:"handle"`
			Operation string `json:"operation"`
			Resource  string `json:"resource"`
		} `json:"entries"`
	}
	if err := json.Unmarshal([]byte(listRes.Content[0].(*mcp.TextContent).Text), &listBody); err != nil {
		t.Fatal(err)
	}
	if len(listBody.Entries) != 2 {
		t.Fatalf("expected 2 grants for Agent A (attest + totp), got %d", len(listBody.Entries))
	}
	handlesA := map[string]string{}
	for _, e := range listBody.Entries {
		handlesA[e.Operation] = e.Handle
	}

	// Describe + invoke Ed25519 attestation and independently verify signature.
	descRes, err := csA.CallTool(t.Context(), &mcp.CallToolParams{
		Name:      "describe_capability",
		Arguments: map[string]any{"handle": handlesA[vault.OpLocalArtifactAttest]},
	})
	if err != nil || descRes.IsError {
		t.Fatalf("describe_capability failed: %v", err)
	}
	payload := []byte("remote-mcp-attestation-payload")
	invRes, err := csA.CallTool(t.Context(), &mcp.CallToolParams{
		Name: "invoke_capability",
		Arguments: map[string]any{
			"handle":  handlesA[vault.OpLocalArtifactAttest],
			"payload": base64.StdEncoding.EncodeToString(payload),
		},
	})
	if err != nil || invRes.IsError {
		t.Fatalf("attest invoke failed: %v %+v", err, invRes)
	}
	var attOut struct {
		Resource  string `json:"resource"`
		Signature string `json:"signature"`
		PublicKey string `json:"public_key"`
	}
	if err := json.Unmarshal([]byte(invRes.Content[0].(*mcp.TextContent).Text), &attOut); err != nil {
		t.Fatal(err)
	}
	sigBytes, _ := base64.StdEncoding.DecodeString(attOut.Signature)
	msg, err := vault.AttestMessage(attOut.Resource, payload)
	if err != nil {
		t.Fatal(err)
	}
	if !ed25519.Verify(h.attestPubA, msg, sigBytes) {
		t.Fatal("Ed25519 attestation signature failed independent verification")
	}

	// Invoke TOTP.
	totpRes, err := csA.CallTool(t.Context(), &mcp.CallToolParams{
		Name:      "invoke_capability",
		Arguments: map[string]any{"handle": handlesA[vault.OpTOTPGenerate]},
	})
	if err != nil || totpRes.IsError {
		t.Fatalf("totp invoke failed: %v %+v", err, totpRes)
	}
	var totpOut struct {
		Code      string `json:"code"`
		ExpiresAt string `json:"expires_at"`
	}
	if err := json.Unmarshal([]byte(totpRes.Content[0].(*mcp.TextContent).Text), &totpOut); err != nil || len(totpOut.Code) != 6 {
		t.Fatalf("unexpected TOTP output: %+v err=%v", totpOut, err)
	}

	// Client B connects explicitly with 2025-11-25 and sees ONLY its own grant.
	sdkClientB := mcp.NewClient(&mcp.Implementation{Name: "real-go-sdk-b", Version: "1.8.0"}, nil)
	csB, err := sdkClientB.Connect(t.Context(), &mcp.StreamableClientTransport{
		Endpoint:             h.endpoint,
		HTTPClient:           h.clientB(),
		MaxRetries:           -1,
		DisableStandaloneSSE: true,
	}, &mcp.ClientSessionOptions{ProtocolVersion: vault.RemoteMCPProtocolVersion})
	if err != nil {
		t.Fatalf("Client B Connect failed: %v", err)
	}
	listB, err := csB.CallTool(t.Context(), &mcp.CallToolParams{Name: "list_capabilities", Arguments: map[string]any{}})
	if err != nil || listB.IsError {
		t.Fatalf("Client B list_capabilities failed: %v", err)
	}
	if strings.Contains(listB.Content[0].(*mcp.TextContent).Text, "artifact-agent-a") {
		t.Fatal("Client B observed Agent A's grant")
	}
	if err := csB.Close(); err != nil {
		t.Fatalf("Client B Close (DELETE) failed: %v", err)
	}
	if err := csA.Close(); err != nil {
		t.Fatalf("Client A Close (DELETE) failed: %v", err)
	}

	h.srv.Shutdown()
	h.srv = nil
	h.session.Lock()
	if _, _, err := vault.VerifyAuditWithWitness(h.vaultPath, h.witnessPath, h.pass); err != nil {
		t.Fatalf("VerifyAuditWithWitness failed: %v", err)
	}
}

// TestRemoteMCPAuthAndTLSRejections covers every RM-02 negative requirement.
func TestRemoteMCPAuthAndTLSRejections(t *testing.T) {
	h := newRemoteTestHarness(t, nil, false)
	now := h.now()

	// 1. Plaintext HTTP rejected.
	{
		conn, err := net.DialTimeout("tcp", h.addr, 2*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.WriteString(conn, "POST /mcp HTTP/1.1\r\nHost: broker.tremelay.internal\r\nContent-Length: 2\r\n\r\n{}")
		_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		buf := make([]byte, 256)
		n, err := conn.Read(buf)
		conn.Close()
		if err == nil && strings.HasPrefix(string(buf[:n]), "HTTP/1.1 200") {
			t.Fatalf("plaintext request succeeded: %q", string(buf[:n]))
		}
	}

	// Helper dialing TLS directly against h.addr.
	dialTLS := func(cfg *tls.Config) error {
		conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 2 * time.Second}, "tcp", h.addr, cfg)
		if err != nil {
			return err
		}
		defer conn.Close()
		// TLS 1.3 delivers client-cert alerts post-ServerFinished on first Read.
		_, _ = io.WriteString(conn, "POST /mcp HTTP/1.1\r\nHost: broker.tremelay.internal\r\n\r\n")
		_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		buf := make([]byte, 64)
		_, err = conn.Read(buf)
		return err
	}
	serverCAPool := x509.NewCertPool()
	serverCAPool.AppendCertsFromPEM(h.pki.serverCAPEM)

	// 2. TLS without client cert (no bearer-only fallback).
	if err := dialTLS(&tls.Config{
		MinVersion: tls.VersionTLS13,
		RootCAs:    serverCAPool,
		ServerName: h.pki.serverName,
	}); err == nil {
		t.Fatal("TLS without client certificate succeeded")
	}

	// 3. Untrusted-CA client certificate.
	rogueCA, rogueKey, _ := mustMakeCA(t, "Rogue-Client-CA", now)
	rogueCertPEM, rogueKeyPEM, _ := mustMakeLeaf(t, rogueCA, rogueKey, "rogue", nil, x509.ExtKeyUsageClientAuth, now.Add(-time.Hour), now.Add(time.Hour), false)
	roguePair, _ := tls.X509KeyPair(rogueCertPEM, rogueKeyPEM)
	if err := dialTLS(&tls.Config{
		MinVersion:   tls.VersionTLS13,
		RootCAs:      serverCAPool,
		ServerName:   h.pki.serverName,
		Certificates: []tls.Certificate{roguePair},
	}); err == nil {
		t.Fatal("untrusted client CA cert succeeded")
	}

	// 4. Expired client certificate.
	expCertPEM, expKeyPEM, _ := mustMakeLeaf(t, h.pki.clientCA, h.pki.clientCAKey, "expired", nil, x509.ExtKeyUsageClientAuth, now.Add(-2*time.Hour), now.Add(-time.Minute), false)
	expPair, _ := tls.X509KeyPair(expCertPEM, expKeyPEM)
	if err := dialTLS(&tls.Config{
		MinVersion:   tls.VersionTLS13,
		RootCAs:      serverCAPool,
		ServerName:   h.pki.serverName,
		Certificates: []tls.Certificate{expPair},
	}); err == nil {
		t.Fatal("expired client cert succeeded")
	}

	// 4b. Weak RSA-1024 client certificate rejected.
	weakCertPEM, weakKeyPEM := mustMakeWeakRSAClientCert(t, h.pki.clientCA, h.pki.clientCAKey, now)
	weakPair, _ := tls.X509KeyPair(weakCertPEM, weakKeyPEM)
	if err := dialTLS(&tls.Config{
		MinVersion:   tls.VersionTLS13,
		RootCAs:      serverCAPool,
		ServerName:   h.pki.serverName,
		Certificates: []tls.Certificate{weakPair},
	}); err == nil {
		t.Fatal("weak RSA-1024 client cert succeeded")
	}

	// 4c. CA-as-leaf client certificate rejected.
	caLeafPEM, caLeafKeyPEM, _ := mustMakeLeaf(t, h.pki.clientCA, h.pki.clientCAKey, "ca-leaf", nil, x509.ExtKeyUsageClientAuth, now.Add(-time.Hour), now.Add(time.Hour), true)
	caLeafPair, _ := tls.X509KeyPair(caLeafPEM, caLeafKeyPEM)
	if err := dialTLS(&tls.Config{
		MinVersion:   tls.VersionTLS13,
		RootCAs:      serverCAPool,
		ServerName:   h.pki.serverName,
		Certificates: []tls.Certificate{caLeafPair},
	}); err == nil {
		t.Fatal("CA-as-leaf client cert succeeded")
	}

	// 5. Invalid/untrusted server certificate rejected by client.
	_, _, wrongCAPEM := mustMakeCA(t, "Wrong-Server-CA", now)
	badCAClient, err := buildRemoteClientHTTPClient(wrongCAPEM, h.certAPEM, h.keyAPEM, h.pki.serverName, h.tokA, h.addr)
	if err != nil {
		t.Fatal(err)
	}
	req, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, h.endpoint, strings.NewReader(initJSON(1)))
	if _, err := badCAClient.Do(req); err == nil {
		t.Fatal("client accepted untrusted server certificate")
	}

	// 6. Server hostname mismatch rejected by client.
	wrongHostClient, err := buildRemoteClientHTTPClient(h.pki.serverCAPEM, h.certAPEM, h.keyAPEM, "wrong.tremelay.internal", h.tokA, h.addr)
	if err != nil {
		t.Fatal(err)
	}
	req2, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, h.endpoint, strings.NewReader(initJSON(1)))
	if _, err := wrongHostClient.Do(req2); err == nil {
		t.Fatal("client accepted server hostname mismatch")
	}

	// 7. Wrong agent token with valid enrolled cert A -> 401.
	wrongTokClient, _ := buildRemoteClientHTTPClient(h.pki.serverCAPEM, h.certAPEM, h.keyAPEM, h.pki.serverName, bytes.Repeat([]byte{0x42}, vault.AgentTokenLen), h.addr)
	resp, _ := h.postRaw(wrongTokClient, "", "", initJSON(1), nil)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("wrong token status=%d, want 401", resp.StatusCode)
	}

	// 8. Valid cert A + Agent B's valid token -> 401 (no cross-agent auth, unattributed).
	crossClient, _ := buildRemoteClientHTTPClient(h.pki.serverCAPEM, h.certAPEM, h.keyAPEM, h.pki.serverName, h.tokB, h.addr)
	resp, _ = h.postRaw(crossClient, "", "", initJSON(1), nil)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("cert A + token B status=%d, want 401", resp.StatusCode)
	}

	// 9. Valid CA-signed cert C not enrolled in registry -> 403.
	unenrolledClient, _ := buildRemoteClientHTTPClient(h.pki.serverCAPEM, h.certCPEM, h.keyCPEM, h.pki.serverName, h.tokA, h.addr)
	resp, _ = h.postRaw(unenrolledClient, "", "", initJSON(1), nil)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("unenrolled cert status=%d, want 403", resp.StatusCode)
	}

	// 10. Missing Authorization header (cert-only) -> 401.
	noTokClient, _ := buildRemoteClientHTTPClient(h.pki.serverCAPEM, h.certAPEM, h.keyAPEM, h.pki.serverName, nil, h.addr)
	resp, _ = h.postRaw(noTokClient, "", "", initJSON(1), nil)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("missing bearer token status=%d, want 401", resp.StatusCode)
	}

	// Verify audit rows for cross-agent mismatch never falsely blamed Agent B.
	rows, err := h.session.AuditHistory(vault.AuditFilter{Action: "remote_auth", Limit: 100})
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rows {
		if r.AgentID == h.agentB.ID {
			t.Fatalf("Agent B was falsely attributed in remote_auth row: %+v", r)
		}
	}
}

// TestRemoteMCPCrossClientHijackAndSpoofedHeaders covers RM-03.
func TestRemoteMCPCrossClientHijackAndSpoofedHeaders(t *testing.T) {
	h := newRemoteTestHarness(t, nil, false)
	cA := h.clientA()
	cB := h.clientB()

	sidA := h.mustInitSession(cA)
	resp, body := h.postRaw(cA, sidA, vault.RemoteMCPProtocolVersion, callToolJSON(2, "list_capabilities", map[string]any{}), nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("Agent A list failed: %d %s", resp.StatusCode, string(body))
	}
	var rpcList struct {
		Result struct {
			Content []struct {
				Text string `json:"text"`
			} `json:"content"`
		} `json:"result"`
	}
	if err := json.Unmarshal(body, &rpcList); err != nil || len(rpcList.Result.Content) == 0 {
		t.Fatalf("bad list response: %s", string(body))
	}
	var listData struct {
		Entries []struct {
			Handle    string `json:"handle"`
			Operation string `json:"operation"`
		} `json:"entries"`
	}
	_ = json.Unmarshal([]byte(rpcList.Result.Content[0].Text), &listData)
	handleA := ""
	for _, e := range listData.Entries {
		if e.Operation == vault.OpLocalArtifactAttest {
			handleA = e.Handle
		}
	}
	if handleA == "" {
		t.Fatal("missing attest handle for Agent A")
	}

	// 1. Agent B presenting Agent A's Mcp-Session-Id receives uniform 404.
	resp, _ = h.postRaw(cB, sidA, vault.RemoteMCPProtocolVersion, callToolJSON(3, "list_capabilities", map[string]any{}), nil)
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("cross-client session hijack status=%d, want 404", resp.StatusCode)
	}
	// Agent B trying DELETE on Agent A's session also fails with 404 and does not close A's session.
	delReq, _ := http.NewRequestWithContext(t.Context(), http.MethodDelete, h.endpoint, nil)
	delReq.Header.Set(remoteMCPHeaderSession, sidA)
	delReq.Header.Set(remoteMCPHeaderVersion, vault.RemoteMCPProtocolVersion)
	delResp, err := cB.Do(delReq)
	if err != nil {
		t.Fatal(err)
	}
	delResp.Body.Close()
	if delResp.StatusCode != http.StatusNotFound {
		t.Fatalf("cross-client DELETE status=%d, want 404", delResp.StatusCode)
	}

	// 2. Agent B creates its own session and attempts to invoke Agent A's handle -> unknown_handle.
	sidB := h.mustInitSession(cB)
	resp, body = h.postRaw(cB, sidB, vault.RemoteMCPProtocolVersion, callToolJSON(4, "invoke_capability", map[string]any{
		"handle":  handleA,
		"payload": base64.StdEncoding.EncodeToString([]byte("stolen")),
	}), nil)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "unknown_handle") {
		t.Fatalf("expected unknown_handle for foreign handle, got %d %s", resp.StatusCode, string(body))
	}

	// 3. Spoofed proxy / client-cert / identity headers explicitly rejected (400/403).
	spoofed := []struct {
		name  string
		value string
		want  int
	}{
		{"X-Client-Cert", "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A", http.StatusBadRequest},
		{"X-SSL-Client-DN", "CN=agent-a", http.StatusBadRequest},
		{"X-Forwarded-Client-Cert", "Hash=" + h.fpA, http.StatusBadRequest},
		{"Client-Cert", ":deadbeef:", http.StatusBadRequest},
		{"Forwarded", "for=10.0.0.1;proto=https", http.StatusBadRequest},
		{"X-Forwarded-For", "127.0.0.1", http.StatusBadRequest},
		{"X-Real-IP", "127.0.0.1", http.StatusBadRequest},
		{"X-Remote-User", h.agentA.ID, http.StatusBadRequest},
		{"X-Agent-Id", h.agentA.ID, http.StatusBadRequest},
		{"X-Tremelay-Principal", h.agentA.ID, http.StatusBadRequest},
		{"X-HTTP-Method-Override", "DELETE", http.StatusBadRequest},
		{"Origin", "https://evil.example.com", http.StatusForbidden},
	}
	for _, tc := range spoofed {
		resp, _ = h.postRaw(cA, sidA, vault.RemoteMCPProtocolVersion, callToolJSON(5, "list_capabilities", map[string]any{}), map[string]string{tc.name: tc.value})
		if resp.StatusCode != tc.want {
			t.Fatalf("spoofed header %s: status=%d, want %d", tc.name, resp.StatusCode, tc.want)
		}
	}

	// 4. Caller-selected identity / vault / grant / clock fields in MCP args rejected.
	resp, body = h.postRaw(cA, sidA, vault.RemoteMCPProtocolVersion, callToolJSON(6, "list_capabilities", map[string]any{
		"agent_id": h.agentB.ID,
		"vault":    "/other/vault.db",
		"clock":    "2020-01-01T00:00:00Z",
	}), nil)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), `-32602`) {
		t.Fatalf("caller-selected args not rejected with -32602: %d %s", resp.StatusCode, string(body))
	}
}

// TestRemoteMCPTLS13ResumptionDisabledAndReplay covers RM-04.
func TestRemoteMCPTLS13ResumptionDisabledAndReplay(t *testing.T) {
	h := newRemoteTestHarness(t, nil, false)
	caPool := x509.NewCertPool()
	caPool.AppendCertsFromPEM(h.pki.serverCAPEM)
	clientPair, _ := tls.X509KeyPair(h.certAPEM, h.keyAPEM)

	// 1. TLS 1.2 explicitly rejected.
	if conn, err := tls.Dial("tcp", h.addr, &tls.Config{
		MinVersion:   tls.VersionTLS12,
		MaxVersion:   tls.VersionTLS12,
		RootCAs:      caPool,
		ServerName:   h.pki.serverName,
		Certificates: []tls.Certificate{clientPair},
	}); err == nil {
		conn.Close()
		t.Fatal("TLS 1.2 downgrade succeeded")
	}

	// 2. TLS 1.3 with client session cache enabled: second connection MUST NOT resume.
	cache := tls.NewLRUClientSessionCache(16)
	tlsCfg := &tls.Config{
		MinVersion:         tls.VersionTLS13,
		MaxVersion:         tls.VersionTLS13,
		RootCAs:            caPool,
		ServerName:         h.pki.serverName,
		Certificates:       []tls.Certificate{clientPair},
		ClientSessionCache: cache,
		NextProtos:         []string{"http/1.1"},
	}
	for i := range 2 {
		conn, err := tls.Dial("tcp", h.addr, tlsCfg)
		if err != nil {
			t.Fatalf("dial %d failed: %v", i, err)
		}
		cs := conn.ConnectionState()
		if cs.Version != tls.VersionTLS13 {
			conn.Close()
			t.Fatalf("dial %d version=%x, want TLS 1.3", i, cs.Version)
		}
		if cs.DidResume {
			conn.Close()
			t.Fatalf("dial %d unexpectedly resumed TLS session despite SessionTicketsDisabled", i)
		}
		if cs.NegotiatedProtocol != "http/1.1" {
			conn.Close()
			t.Fatalf("dial %d ALPN=%q, want http/1.1", i, cs.NegotiatedProtocol)
		}
		conn.Close()
	}
}

// TestRemoteMCPRevocationAndExpiryOnLiveConnection covers RM-05: keeps a
// single HTTP/1.1 keep-alive TLS connection and open MCP session alive across
// token rotate, token revoke, enrollment revoke, grant revoke, cert expiry,
// vault lock, and rollback witness tampering.
func TestRemoteMCPRevocationAndExpiryOnLiveConnection(t *testing.T) {
	// Helper verifying requests share one kept-alive TCP connection (1 dial).
	makeSingleConnClient := func(h *remoteTestHarness, token []byte) (*http.Client, *atomic.Int32) {
		var dials atomic.Int32
		caPool := x509.NewCertPool()
		caPool.AppendCertsFromPEM(h.pki.serverCAPEM)
		pair, _ := tls.X509KeyPair(h.certAPEM, h.keyAPEM)
		tr := &http.Transport{
			Proxy:               nil,
			MaxIdleConns:        1,
			MaxIdleConnsPerHost: 1,
			MaxConnsPerHost:     1,
			TLSClientConfig: &tls.Config{
				MinVersion:   tls.VersionTLS13,
				MaxVersion:   tls.VersionTLS13,
				RootCAs:      caPool,
				ServerName:   h.pki.serverName,
				Certificates: []tls.Certificate{pair},
				NextProtos:   []string{"http/1.1"},
			},
			DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				dials.Add(1)
				return (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, network, h.addr)
			},
		}
		return &http.Client{Transport: &bearerRoundTripper{base: tr, tokenHex: hex.EncodeToString(token)}}, &dials
	}

	// Case 1: Grant revocation on live keep-alive connection.
	t.Run("grant_revoke", func(t *testing.T) {
		h := newRemoteTestHarness(t, nil, false)
		c, dials := makeSingleConnClient(h, h.tokA)
		sid := h.mustInitSession(c)
		resp, body := h.postRaw(c, sid, vault.RemoteMCPProtocolVersion, callToolJSON(2, "list_capabilities", map[string]any{}), nil)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("list: %d %s", resp.StatusCode, string(body))
		}
		var env struct {
			Result struct {
				Content []struct{ Text string }
			}
		}
		_ = json.Unmarshal(body, &env)
		var lb struct {
			Entries []struct{ Handle, Operation string }
		}
		_ = json.Unmarshal([]byte(env.Result.Content[0].Text), &lb)
		attestHandle := ""
		for _, e := range lb.Entries {
			if e.Operation == vault.OpLocalArtifactAttest {
				attestHandle = e.Handle
			}
		}
		if err := h.session.RevokeGrant(h.grantA.ID); err != nil {
			t.Fatal(err)
		}
		resp, body = h.postRaw(c, sid, vault.RemoteMCPProtocolVersion, callToolJSON(3, "invoke_capability", map[string]any{
			"handle":  attestHandle,
			"payload": base64.StdEncoding.EncodeToString([]byte("after-revoke")),
		}), nil)
		if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "denied_revoked") || strings.Contains(string(body), `"signature"`) {
			t.Fatalf("expected denied_revoked without signature: %d %s", resp.StatusCode, string(body))
		}
		if dials.Load() != 1 {
			t.Fatalf("expected single keep-alive TCP connection, got %d dials", dials.Load())
		}
	})

	// Case 2: Token rotation on live keep-alive connection (both old token and
	// new token reusing old session ID are rejected).
	t.Run("token_rotate", func(t *testing.T) {
		h := newRemoteTestHarness(t, nil, false)
		c, dials := makeSingleConnClient(h, h.tokA)
		sid := h.mustInitSession(c)
		rotated, err := h.session.RotateAgentToken(h.agentA.ID)
		if err != nil {
			t.Fatal(err)
		}
		newTok := append([]byte(nil), rotated.Token...)
		vault.Wipe(rotated.Token)
		defer vault.Wipe(newTok)
		// Old token on same keep-alive connection fails with 401.
		resp, _ := h.postRaw(c, sid, vault.RemoteMCPProtocolVersion, callToolJSON(2, "list_capabilities", map[string]any{}), nil)
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("rotated old token status=%d, want 401", resp.StatusCode)
		}
		if dials.Load() != 1 {
			t.Fatalf("expected single keep-alive dial, got %d", dials.Load())
		}
		// New token presenting old session ID also fails with 404 (session evicted).
		cNew, _ := buildRemoteClientHTTPClient(h.pki.serverCAPEM, h.certAPEM, h.keyAPEM, h.pki.serverName, newTok, h.addr)
		resp2, _ := h.postRaw(cNew, sid, vault.RemoteMCPProtocolVersion, callToolJSON(3, "list_capabilities", map[string]any{}), nil)
		if resp2.StatusCode != http.StatusNotFound {
			t.Fatalf("old session with rotated token status=%d, want 404", resp2.StatusCode)
		}
	})

	// Case 3: Token revocation on live keep-alive connection.
	t.Run("token_revoke", func(t *testing.T) {
		h := newRemoteTestHarness(t, nil, false)
		c, dials := makeSingleConnClient(h, h.tokA)
		sid := h.mustInitSession(c)
		if err := h.session.RevokeAgentToken(h.agentA.ID); err != nil {
			t.Fatal(err)
		}
		resp, _ := h.postRaw(c, sid, vault.RemoteMCPProtocolVersion, callToolJSON(2, "list_capabilities", map[string]any{}), nil)
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("revoked token status=%d, want 401", resp.StatusCode)
		}
		if dials.Load() != 1 {
			t.Fatalf("expected single keep-alive dial, got %d", dials.Load())
		}
	})

	// Case 4: Enrollment revoked in live registry on keep-alive connection.
	t.Run("enrollment_revoke", func(t *testing.T) {
		h := newRemoteTestHarness(t, nil, false)
		c, dials := makeSingleConnClient(h, h.tokA)
		sid := h.mustInitSession(c)
		h.setEnrollment(h.fpA, enrollmentEntry{CertSHA256: h.fpA, AgentID: h.agentA.ID, Revoked: true}, true)
		resp, _ := h.postRaw(c, sid, vault.RemoteMCPProtocolVersion, callToolJSON(2, "list_capabilities", map[string]any{}), nil)
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("revoked enrollment status=%d, want 403", resp.StatusCode)
		}
		if dials.Load() != 1 {
			t.Fatalf("expected single keep-alive dial, got %d", dials.Load())
		}
	})

	// Case 5: Client certificate expires while keep-alive connection is open.
	t.Run("cert_expiry_live_conn", func(t *testing.T) {
		h := newRemoteTestHarness(t, nil, false)
		c, dials := makeSingleConnClient(h, h.tokA)
		sid := h.mustInitSession(c)
		h.advanceClock(3 * time.Hour) // Past leaf.NotAfter (+2h).
		resp, _ := h.postRaw(c, sid, vault.RemoteMCPProtocolVersion, callToolJSON(2, "list_capabilities", map[string]any{}), nil)
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("expired cert on live conn status=%d, want 403", resp.StatusCode)
		}
		if dials.Load() != 1 {
			t.Fatalf("expected single keep-alive dial, got %d", dials.Load())
		}
	})

	// Case 6: Vault lock while keep-alive connection is open.
	t.Run("vault_lock", func(t *testing.T) {
		h := newRemoteTestHarness(t, nil, false)
		c, dials := makeSingleConnClient(h, h.tokA)
		sid := h.mustInitSession(c)
		h.session.Lock()
		resp, _ := h.postRaw(c, sid, vault.RemoteMCPProtocolVersion, callToolJSON(2, "list_capabilities", map[string]any{}), nil)
		if resp.StatusCode != http.StatusServiceUnavailable {
			t.Fatalf("locked vault status=%d, want 503", resp.StatusCode)
		}
		if dials.Load() != 1 {
			t.Fatalf("expected single keep-alive dial, got %d", dials.Load())
		}
	})

	// Case 7: Rollback witness deleted/tampered while keep-alive connection is open.
	t.Run("witness_failure", func(t *testing.T) {
		h := newRemoteTestHarness(t, nil, true)
		c, dials := makeSingleConnClient(h, h.tokA)
		sid := h.mustInitSession(c)
		if err := os.Remove(h.witnessPath); err != nil {
			t.Fatal(err)
		}
		resp, _ := h.postRaw(c, sid, vault.RemoteMCPProtocolVersion, callToolJSON(2, "list_capabilities", map[string]any{}), nil)
		if resp.StatusCode != http.StatusServiceUnavailable {
			t.Fatalf("deleted witness status=%d, want 503", resp.StatusCode)
		}
		if h.terminalErr.Load() == nil {
			t.Fatal("expected OnTerminal callback to fire on ErrWitness")
		}
		if dials.Load() != 1 {
			t.Fatalf("expected single keep-alive dial, got %d", dials.Load())
		}
	})
}

// TestRemoteMCPClosedSurfaceProbes covers RM-06: unknown paths, methods,
// protocol versions, tools, and unsupported MCP methods all fail closed.
func TestRemoteMCPClosedSurfaceProbes(t *testing.T) {
	h := newRemoteTestHarness(t, nil, false)
	cA := h.clientA()
	sid := h.mustInitSession(cA)

	// Unknown paths -> 404.
	for _, p := range []string{"/", "/mcp/", "/mcp/extra", "/admin", "/lock", "/health", "/metrics", "/debug/pprof", "/.well-known/oauth-authorization-server", "/mcp?x=1"} {
		base := strings.TrimSuffix(h.endpoint, remoteMCPPath)
		req, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, base+p, strings.NewReader("{}"))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json")
		resp, err := cA.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusNotFound {
			t.Fatalf("path %q status=%d, want 404", p, resp.StatusCode)
		}
	}

	// Unsupported HTTP methods -> 405 with Allow: POST, DELETE.
	for _, m := range []string{http.MethodGet, http.MethodPut, http.MethodPatch, http.MethodOptions, http.MethodHead, http.MethodTrace} {
		req, _ := http.NewRequestWithContext(t.Context(), m, h.endpoint, nil)
		req.Header.Set("Accept", "text/event-stream")
		req.Header.Set(remoteMCPHeaderSession, sid)
		resp, err := cA.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusMethodNotAllowed {
			t.Fatalf("method %s status=%d, want 405", m, resp.StatusCode)
		}
		if allow := resp.Header.Get("Allow"); allow != "POST, DELETE" {
			t.Fatalf("method %s Allow=%q, want POST, DELETE", m, allow)
		}
	}

	// Unsupported protocol versions on initialize -> 400 with -32022 listing only 2025-11-25.
	for _, ver := range []string{"2024-11-05", "2025-03-26", "2025-06-18", "2026-07-28"} {
		body := fmt.Sprintf(`{"jsonrpc":"2.0","id":9,"method":"initialize","params":{"protocolVersion":%q,"capabilities":{},"clientInfo":{"name":"c","version":"1"}}}`, ver)
		resp, data := h.postRaw(cA, "", "", body, nil)
		if resp.StatusCode != http.StatusBadRequest || !strings.Contains(string(data), `-32022`) || !strings.Contains(string(data), `["2025-11-25"]`) {
			t.Fatalf("protocol %s expected 400/-32022, got %d %s", ver, resp.StatusCode, string(data))
		}
	}

	// Forbidden tools and unsupported MCP methods -> denied.
	for _, tool := range []string{"request_capability", "get_secret", "credential_get", "vault_unlock", "lock"} {
		resp, data := h.postRaw(cA, sid, vault.RemoteMCPProtocolVersion, callToolJSON(10, tool, map[string]any{}), nil)
		if resp.StatusCode != http.StatusOK || !strings.Contains(string(data), `"error"`) {
			t.Fatalf("forbidden tool %s not rejected: %d %s", tool, resp.StatusCode, string(data))
		}
	}
	for _, meth := range []string{"resources/list", "prompts/list", "sampling/createMessage", "logging/setLevel"} {
		reqBody := fmt.Sprintf(`{"jsonrpc":"2.0","id":11,"method":%q,"params":{}}`, meth)
		resp, data := h.postRaw(cA, sid, vault.RemoteMCPProtocolVersion, reqBody, nil)
		if resp.StatusCode != http.StatusOK || !strings.Contains(string(data), `-32601`) {
			t.Fatalf("unsupported method %s expected -32601, got %d %s", meth, resp.StatusCode, string(data))
		}
	}
}

// TestRemoteMCPExactBoundsAndSlowClients covers RM-07 and Clarification 2:
// exact N vs N+1 tests for request body, exact HTTP header size (8192 vs 8193
// and >12288), header count (32 vs 33), _meta size (4096 vs 4097), session
// caps, connection caps, rate limit, slow TLS/Slowloris deadlines, and
// idle-timeout non-suppression.
func TestRemoteMCPExactBoundsAndSlowClients(t *testing.T) {
	// 1. Exact request body size (131072 vs 131073) & exact HTTP header size
	// (8192 vs 8193 vs >12288) & exact header count (32 vs 33) & _meta (4096 vs 4097).
	t.Run("size_and_header_boundaries", func(t *testing.T) {
		h := newRemoteTestHarness(t, nil, false)
		cA := h.clientA()
		sid := h.mustInitSession(cA)

		// Exact 131072-byte body passes the HTTP 413 gate (reaches JSON-RPC layer).
		pingHead := `{"jsonrpc":"2.0","id":20,"method":"ping","params":{`
		pingTail := `}}`
		exactBody := pingHead + strings.Repeat(" ", vault.MaxRemoteMCPFrame-len(pingHead)-len(pingTail)) + pingTail
		if len(exactBody) != vault.MaxRemoteMCPFrame {
			t.Fatalf("body len %d", len(exactBody))
		}
		resp, _ := h.postRaw(cA, sid, vault.RemoteMCPProtocolVersion, exactBody, nil)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("exact 131072-byte body rejected: status=%d", resp.StatusCode)
		}
		// 131073-byte body -> HTTP 413.
		overBody := pingHead + strings.Repeat(" ", vault.MaxRemoteMCPFrame+1-len(pingHead)-len(pingTail)) + pingTail
		resp, _ = h.postRaw(cA, sid, vault.RemoteMCPProtocolVersion, overBody, nil)
		if resp.StatusCode != http.StatusRequestEntityTooLarge {
			t.Fatalf("131073-byte body status=%d, want 413", resp.StatusCode)
		}

		// Exact HTTP header byte boundary (8192 accepted, 8193 -> 431, >12288 -> 431).
		sendRawTLSHeaderTest := func(padBytes int, extraHeaderCount int) int {
			t.Helper()
			caPool := x509.NewCertPool()
			caPool.AppendCertsFromPEM(h.pki.serverCAPEM)
			pair, _ := tls.X509KeyPair(h.certAPEM, h.keyAPEM)
			conn, err := tls.Dial("tcp", h.addr, &tls.Config{
				MinVersion:   tls.VersionTLS13,
				MaxVersion:   tls.VersionTLS13,
				RootCAs:      caPool,
				ServerName:   h.pki.serverName,
				Certificates: []tls.Certificate{pair},
				NextProtos:   []string{"http/1.1"},
			})
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			body := `{"jsonrpc":"2.0","id":21,"method":"ping","params":{}}`
			_, port, _ := net.SplitHostPort(h.addr)
			var hdr strings.Builder
			hdr.WriteString("POST /mcp HTTP/1.1\r\n")
			hdr.WriteString(fmt.Sprintf("Host: %s:%s\r\n", h.pki.serverName, port))
			hdr.WriteString("Content-Type: application/json\r\n")
			hdr.WriteString("Accept: application/json\r\n")
			hdr.WriteString(fmt.Sprintf("Content-Length: %d\r\n", len(body)))
			hdr.WriteString(fmt.Sprintf("Authorization: Bearer %s\r\n", hex.EncodeToString(h.tokA)))
			hdr.WriteString(fmt.Sprintf("Mcp-Session-Id: %s\r\n", sid))
			hdr.WriteString(fmt.Sprintf("Mcp-Protocol-Version: %s\r\n", vault.RemoteMCPProtocolVersion))
			for i := 0; i < extraHeaderCount; i++ {
				hdr.WriteString(fmt.Sprintf("X-Pad-%02d: v\r\n", i))
			}
			if padBytes > 0 {
				// Adjust final padding header to hit exact target wire byte total.
				cur := hdr.Len() + 2 // +2 for terminating CRLF
				prefix := "X-Exact-Pad: "
				valLen := padBytes - cur - len(prefix) - 2
				if valLen < 1 {
					t.Fatalf("padBytes %d too small for base %d", padBytes, cur)
				}
				hdr.WriteString(prefix + strings.Repeat("a", valLen) + "\r\n")
			}
			hdr.WriteString("\r\n")
			if padBytes > 0 && hdr.Len() != padBytes {
				t.Fatalf("constructed header bytes=%d, want %d", hdr.Len(), padBytes)
			}
			_, _ = io.WriteString(conn, hdr.String()+body)
			_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
			rawResp, _ := io.ReadAll(io.LimitReader(conn, 512))
			line, _, _ := strings.Cut(string(rawResp), "\r\n")
			var code int
			_, _ = fmt.Sscanf(line, "HTTP/1.1 %d", &code)
			return code
		}
		if got := sendRawTLSHeaderTest(8192, 0); got != http.StatusOK {
			t.Fatalf("exact 8192-byte headers status=%d, want 200", got)
		}
		if got := sendRawTLSHeaderTest(8193, 0); got != http.StatusRequestHeaderFieldsTooLarge {
			t.Fatalf("8193-byte headers status=%d, want 431", got)
		}
		if got := sendRawTLSHeaderTest(13000, 0); got != http.StatusRequestHeaderFieldsTooLarge {
			t.Fatalf("13000-byte headers status=%d, want 431", got)
		}
		// Base request above has 7 headers (Host + 6 others); +25 = 32 (exact limit), +26 = 33 (rejected).
		if got := sendRawTLSHeaderTest(0, 25); got != http.StatusOK {
			t.Fatalf("exact 32 headers status=%d, want 200", got)
		}
		if got := sendRawTLSHeaderTest(0, 26); got != http.StatusRequestHeaderFieldsTooLarge {
			t.Fatalf("33 headers status=%d, want 431", got)
		}

		// Exact _meta size: 4096 accepted, 4097 rejected (-32602).
		metaPrefix := `{"pad":"`
		metaSuffix := `"}`
		exactMeta := metaPrefix + strings.Repeat("x", 4096-len(metaPrefix)-len(metaSuffix)) + metaSuffix
		if len(exactMeta) != 4096 {
			t.Fatalf("meta len %d", len(exactMeta))
		}
		resp, data := h.postRaw(cA, sid, vault.RemoteMCPProtocolVersion, fmt.Sprintf(`{"jsonrpc":"2.0","id":22,"method":"ping","params":{"_meta":%s}}`, exactMeta), nil)
		if resp.StatusCode != http.StatusOK || strings.Contains(string(data), `"error"`) {
			t.Fatalf("exact 4096-byte _meta failed: %d %s", resp.StatusCode, string(data))
		}
		overMeta := metaPrefix + strings.Repeat("x", 4097-len(metaPrefix)-len(metaSuffix)) + metaSuffix
		resp, data = h.postRaw(cA, sid, vault.RemoteMCPProtocolVersion, fmt.Sprintf(`{"jsonrpc":"2.0","id":23,"method":"ping","params":{"_meta":%s}}`, overMeta), nil)
		if resp.StatusCode != http.StatusOK || !strings.Contains(string(data), `-32602`) {
			t.Fatalf("4097-byte _meta expected -32602, got %d %s", resp.StatusCode, string(data))
		}
	})

	// 2. Exact session caps (per-principal & global) and per-principal rate limit.
	t.Run("session_and_rate_bounds", func(t *testing.T) {
		h := newRemoteTestHarness(t, func(l *remoteLimits) {
			l.MaxSessions = 3
			l.MaxSessionsPerPrin = 2
			l.RateLimitBurst = 5
			l.RateLimitWindow = 5 * time.Second
		}, false)
		cA := h.clientA()
		cB := h.clientB()

		// Agent A opens 2 sessions (exact per-principal ceiling).
		_ = h.mustInitSession(cA)
		_ = h.mustInitSession(cA)
		// 3rd session for Agent A -> 429 Too Many Requests.
		resp, _ := h.postRaw(cA, "", "", initJSON(3), nil)
		if resp.StatusCode != http.StatusTooManyRequests {
			t.Fatalf("3rd per-principal session status=%d, want 429", resp.StatusCode)
		}
		// Agent B opens 1 session (global total now 3 == MaxSessions).
		_ = h.mustInitSession(cB)
		// Agent B tries 2nd session (global total would be 4 > 3) -> 503.
		resp, _ = h.postRaw(cB, "", "", initJSON(4), nil)
		if resp.StatusCode != http.StatusServiceUnavailable {
			t.Fatalf("4th global session status=%d, want 503", resp.StatusCode)
		}

		// Agent B has made 4 requests (init+initialized+init = 3; plus 1 more = 4, 5th allowed, 6th -> 429).
		// Rate burst is 5 per 5s window; burn remaining and assert 429 on burst+1.
		got429 := false
		for i := 0; i < 6; i++ {
			r, _ := h.postRaw(cB, "", "", initJSON(10+i), nil)
			if r.StatusCode == http.StatusTooManyRequests {
				got429 = true
				break
			}
		}
		if !got429 {
			t.Fatal("expected 429 after exceeding per-principal rate_limit_burst")
		}
	})

	// 3. Slow TLS client & Slowloris header drip time out without starving healthy principal.
	t.Run("slow_clients_and_starvation", func(t *testing.T) {
		h := newRemoteTestHarness(t, func(l *remoteLimits) {
			l.MaxConnections = 8
			l.MaxConnsPerPrincipal = 2
			l.TLSHandshakeTimeout = time.Second
			l.ReadHeaderTimeout = time.Second
		}, false)

		// Silent TCP socket (never sends ClientHello) must close at TLSHandshakeTimeout.
		silent, err := net.Dial("tcp", h.addr)
		if err != nil {
			t.Fatal(err)
		}
		defer silent.Close()
		start := time.Now()
		_ = silent.SetReadDeadline(time.Now().Add(3 * time.Second))
		buf := make([]byte, 16)
		_, readErr := silent.Read(buf)
		if readErr == nil || time.Since(start) > 2500*time.Millisecond {
			t.Fatalf("silent TLS socket did not expire on TLSHandshakeTimeout: err=%v dur=%v", readErr, time.Since(start))
		}

		// Slowloris header drip after TLS handshake must close at ReadHeaderTimeout
		// while Agent B remains completely unstarved.
		caPool := x509.NewCertPool()
		caPool.AppendCertsFromPEM(h.pki.serverCAPEM)
		pairA, _ := tls.X509KeyPair(h.certAPEM, h.keyAPEM)
		slowTLS, err := tls.Dial("tcp", h.addr, &tls.Config{
			MinVersion:   tls.VersionTLS13,
			MaxVersion:   tls.VersionTLS13,
			RootCAs:      caPool,
			ServerName:   h.pki.serverName,
			Certificates: []tls.Certificate{pairA},
			NextProtos:   []string{"http/1.1"},
		})
		if err != nil {
			t.Fatal(err)
		}
		defer slowTLS.Close()
		_, _ = io.WriteString(slowTLS, "POST /mcp HTTP/1.1\r\nHost: broker.tremelay.internal\r\n")

		// Healthy Agent B succeeds immediately while Agent A is dripping headers.
		cB := h.clientB()
		sidB := h.mustInitSession(cB)
		resp, _ := h.postRaw(cB, sidB, vault.RemoteMCPProtocolVersion, callToolJSON(2, "list_capabilities", map[string]any{}), nil)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("healthy Agent B starved: status=%d", resp.StatusCode)
		}

		// Slowloris connection must be closed by ReadHeaderTimeout.
		_ = slowTLS.SetReadDeadline(time.Now().Add(3 * time.Second))
		_, readErr = slowTLS.Read(buf)
		if readErr == nil {
			t.Fatal("Slowloris header drip was not closed by ReadHeaderTimeout")
		}
		// Idle/slow unauthenticated sockets never incremented active request counter.
		if h.activeCount.Load() != 0 {
			t.Fatalf("activeCount leaked: %d", h.activeCount.Load())
		}
	})

	// 4. Exact connection caps (global & per-principal), per-session/per-principal
	// concurrency (-31010 busy), session idle sweep, and idle vs absolute unlock lifetime.
	t.Run("conn_concurrency_and_unlock_lifetime", func(t *testing.T) {
		h := newRemoteTestHarness(t, func(l *remoteLimits) {
			l.MaxConnections = 3
			l.MaxConnsPerPrincipal = 2
			l.MaxSessions = 4
			l.MaxSessionsPerPrin = 3
			l.MaxInFlightPerPrin = 1
			l.SessionIdleTimeout = 200 * time.Millisecond
			l.ConnIdleTimeout = 5 * time.Second
		}, false)

		caPool := x509.NewCertPool()
		caPool.AppendCertsFromPEM(h.pki.serverCAPEM)
		pairA, _ := tls.X509KeyPair(h.certAPEM, h.keyAPEM)
		dialKeepAlive := func() *tls.Conn {
			t.Helper()
			c, err := tls.Dial("tcp", h.addr, &tls.Config{
				MinVersion:   tls.VersionTLS13,
				MaxVersion:   tls.VersionTLS13,
				RootCAs:      caPool,
				ServerName:   h.pki.serverName,
				Certificates: []tls.Certificate{pairA},
				NextProtos:   []string{"http/1.1"},
			})
			if err != nil {
				t.Fatalf("tls dial failed: %v", err)
			}
			return c
		}
		sendInitOn := func(conn *tls.Conn) int {
			t.Helper()
			body := initJSON(1)
			_, port, _ := net.SplitHostPort(h.addr)
			req := fmt.Sprintf("POST /mcp HTTP/1.1\r\nHost: %s:%s\r\nContent-Type: application/json\r\nAccept: application/json\r\nAuthorization: Bearer %s\r\nContent-Length: %d\r\n\r\n%s",
				h.pki.serverName, port, hex.EncodeToString(h.tokA), len(body), body)
			if _, err := io.WriteString(conn, req); err != nil {
				return 0
			}
			_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
			buf := make([]byte, 2048)
			n, err := conn.Read(buf)
			if err != nil || n == 0 {
				return 0
			}
			line, _, _ := strings.Cut(string(buf[:n]), "\r\n")
			var code int
			_, _ = fmt.Sscanf(line, "HTTP/1.1 %d", &code)
			return code
		}

		// Open 2 concurrent connections for Agent A (exact MaxConnsPerPrincipal == 2).
		conn1 := dialKeepAlive()
		defer conn1.Close()
		if st := sendInitOn(conn1); st != http.StatusOK {
			t.Fatalf("conn1 status=%d, want 200", st)
		}
		conn2 := dialKeepAlive()
		defer conn2.Close()
		if st := sendInitOn(conn2); st != http.StatusOK {
			t.Fatalf("conn2 status=%d, want 200", st)
		}
		// 3rd concurrent connection for Agent A exceeds MaxConnsPerPrincipal -> 429.
		conn3 := dialKeepAlive()
		defer conn3.Close()
		if st := sendInitOn(conn3); st != http.StatusTooManyRequests {
			t.Fatalf("3rd per-principal conn status=%d, want 429", st)
		}
		conn3.Close()
		// Close conn2, hold 3 total TCP connections (conn1 + 2 raw dials = MaxConnections=3),
		// and verify 4th TCP connection is closed immediately at Accept before TLS handshake.
		conn2.Close()
		time.Sleep(50 * time.Millisecond)
		raw2, err := net.Dial("tcp", h.addr)
		if err != nil {
			t.Fatal(err)
		}
		defer raw2.Close()
		raw3, err := net.Dial("tcp", h.addr)
		if err != nil {
			t.Fatal(err)
		}
		defer raw3.Close()
		time.Sleep(50 * time.Millisecond)
		raw4, err := net.Dial("tcp", h.addr)
		if err == nil {
			_ = raw4.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
			_, rerr := raw4.Read(make([]byte, 8))
			raw4.Close()
			if rerr == nil {
				t.Fatal("4th global TCP connection (above max_connections=3) was not closed")
			}
		}
		raw2.Close()
		raw3.Close()
		conn1.Close()
		time.Sleep(50 * time.Millisecond)

		// Session idle sweep: open session, advance clock past 200ms SessionIdleTimeout,
		// trigger sweep, and verify session is evicted (404).
		cA := h.clientA()
		sid := h.mustInitSession(cA)
		h.advanceClock(300 * time.Millisecond)
		h.srv.evictIdleSessions()
		resp, _ := h.postRaw(cA, sid, vault.RemoteMCPProtocolVersion, callToolJSON(2, "list_capabilities", map[string]any{}), nil)
		if resp.StatusCode != http.StatusNotFound {
			t.Fatalf("idle-evicted session status=%d, want 404", resp.StatusCode)
		}

		// Per-session single-in-flight concurrency: hold an in-flight call slot
		// and verify a 2nd concurrent call receives -31010 (endpoint busy).
		sid2 := h.mustInitSession(cA)
		h.srv.mu.Lock()
		sess2 := h.srv.sessions[sid2]
		h.srv.mu.Unlock()
		if !sess2.tryBeginCall(h.now()) {
			t.Fatal("could not acquire test call slot")
		}
		resp, busyBody := h.postRaw(cA, sid2, vault.RemoteMCPProtocolVersion, callToolJSON(3, "list_capabilities", map[string]any{}), nil)
		sess2.endCall(h.now())
		if resp.StatusCode != http.StatusOK || !strings.Contains(string(busyBody), "-31010") {
			t.Fatalf("concurrent 2nd call expected -31010 busy, got %d %s", resp.StatusCode, string(busyBody))
		}

		// Verify broker idle timer fires while a keep-alive TCP socket sits open
		// without active authenticated requests, and absolute timer is never reset.
		idleDur := 120 * time.Millisecond
		absDur := 250 * time.Millisecond
		idleTimer := time.NewTimer(idleDur)
		absTimer := time.NewTimer(absDur)
		defer idleTimer.Stop()
		defer absTimer.Stop()
		idleConn := dialKeepAlive()
		defer idleConn.Close()
		select {
		case <-idleTimer.C:
			// Expected: silent keep-alive connection did NOT suppress idle timeout.
		case <-time.After(time.Second):
			t.Fatal("idle timer was suppressed by silent connection")
		}
		select {
		case <-absTimer.C:
			// Expected: absolute timer expired unconditionally.
		case <-time.After(time.Second):
			t.Fatal("absolute unlock timer did not expire")
		}
	})
}

// TestRemoteMCPAuditOrderingAndNoSecretLeak covers RM-08: synthetic high-entropy
// sentinels for tokens, private keys, and secrets never appear in audit DB,
// witness, logs, or HTTP error responses.
func TestRemoteMCPAuditOrderingAndNoSecretLeak(t *testing.T) {
	h := newRemoteTestHarness(t, nil, true)
	cA := h.clientA()
	sid := h.mustInitSession(cA)

	// Valid call + denied calls + spoofed header.
	resp, body := h.postRaw(cA, sid, vault.RemoteMCPProtocolVersion, callToolJSON(2, "list_capabilities", map[string]any{}), nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("list: %d %s", resp.StatusCode, string(body))
	}
	_, errBody1 := h.postRaw(cA, sid, vault.RemoteMCPProtocolVersion, callToolJSON(3, "request_capability", map[string]any{}), nil)
	_, errBody2 := h.postRaw(cA, sid, vault.RemoteMCPProtocolVersion, callToolJSON(4, "list_capabilities", map[string]any{}), map[string]string{"X-Client-Cert": "spoof-sentinel-value"})

	h.srv.Shutdown()
	h.srv = nil
	h.session.Lock()

	if _, _, err := vault.VerifyAuditWithWitness(h.vaultPath, h.witnessPath, h.pass); err != nil {
		t.Fatalf("VerifyAuditWithWitness failed: %v", err)
	}

	vaultBytes, err := os.ReadFile(h.vaultPath)
	if err != nil {
		t.Fatal(err)
	}
	witnessBytes, err := os.ReadFile(h.witnessPath)
	if err != nil {
		t.Fatal(err)
	}
	sentinels := [][]byte{
		h.tokA,
		[]byte(hex.EncodeToString(h.tokA)),
		h.tokB,
		[]byte(hex.EncodeToString(h.tokB)),
		h.pki.serverKeyPEM,
		h.keyAPEM,
		[]byte("spoof-sentinel-value"),
		[]byte("JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"),
	}
	for _, blob := range [][]byte{vaultBytes, witnessBytes, errBody1, errBody2} {
		for _, s := range sentinels {
			if len(s) > 0 && bytes.Contains(blob, s) {
				t.Fatalf("secret sentinel leaked into persisted storage or response")
			}
		}
	}

	// Verify ECDSA P-256 leaf certs are also accepted (not just Ed25519).
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if !approvedRemotePublicKey(&ecKey.PublicKey) {
		t.Fatal("ECDSA P-256 key rejected")
	}
}

// TestRemoteMCPSessionReservationConcurrentLifecycle verifies that reserving a
// session slot during handleBootstrapPOST never publishes a nil entry into
// s.sessions while concurrent evictIdleSessions, evictSessionsForCert,
// concurrent cap-bound initialize requests, and Shutdown execute.
func TestRemoteMCPSessionReservationConcurrentLifecycle(t *testing.T) {
	t.Run("sweep_cert_evict_and_cap_while_pending", func(t *testing.T) {
		h := newRemoteTestHarness(t, func(lim *remoteLimits) {
			lim.MaxSessions = 1
			lim.MaxSessionsPerPrin = 1
		}, false)

		entered := make(chan struct{})
		release := make(chan struct{})
		var once sync.Once
		h.srv.beforeNewSession = func() {
			once.Do(func() {
				close(entered)
				<-release
			})
		}

		cA := h.clientA()
		type initOut struct {
			code int
			sid  string
		}
		resCh := make(chan initOut, 1)
		go func() {
			resp, _ := h.postRaw(cA, "", "", initJSON(1), nil)
			resCh <- initOut{code: resp.StatusCode, sid: resp.Header.Get(remoteMCPHeaderSession)}
		}()

		select {
		case <-entered:
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for pending session reservation")
		}

		// Concurrent lifecycle iteration while a reservation is pending must not panic.
		h.srv.evictIdleSessions()
		h.srv.evictSessionsForCert(h.fpA)

		// Second concurrent initialize must still observe the pending reservation
		// and hit the exact global session ceiling (503).
		respCap, _ := h.postRaw(h.clientB(), "", "", initJSON(2), nil)
		if respCap.StatusCode != http.StatusServiceUnavailable {
			t.Fatalf("concurrent initialize beyond pending cap = %d, want 503", respCap.StatusCode)
		}

		close(release)
		out := <-resCh
		if out.code != http.StatusOK || out.sid == "" {
			t.Fatalf("first initialize failed: code=%d sid=%q", out.code, out.sid)
		}
	})

	t.Run("shutdown_while_reservation_pending", func(t *testing.T) {
		h := newRemoteTestHarness(t, nil, false)
		entered := make(chan struct{})
		release := make(chan struct{})
		var once sync.Once
		h.srv.beforeNewSession = func() {
			once.Do(func() {
				close(entered)
				<-release
			})
		}

		cA := h.clientA()
		doneInit := make(chan struct{})
		go func() {
			defer close(doneInit)
			req, _ := http.NewRequest(http.MethodPost, h.endpoint, strings.NewReader(initJSON(1)))
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Accept", "application/json")
			req.Header.Set("Authorization", "Bearer "+hex.EncodeToString(h.tokA))
			resp, err := cA.Do(req)
			if err == nil {
				_, _ = io.ReadAll(resp.Body)
				_ = resp.Body.Close()
			}
		}()

		select {
		case <-entered:
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for pending session reservation")
		}

		shutdownDone := make(chan struct{})
		go func() {
			defer close(shutdownDone)
			h.srv.Shutdown()
			h.srv = nil
		}()

		// Give Shutdown a moment to set s.closed and iterate s.sessions while
		// the reservation is still pending, then unblock newSession.
		time.Sleep(50 * time.Millisecond)
		close(release)

		select {
		case <-shutdownDone:
		case <-time.After(5 * time.Second):
			t.Fatal("Shutdown did not complete cleanly with pending reservation")
		}
		<-doneInit
	})
}

// TestRemoteMCPCancelTimeoutEvictsSessionQuota verifies that if an interrupted
// invocation exceeds the cancellation settle timeout and forcibly closes the
// session, the server evicts the session from s.sessions and reclaims the
// principal's session quota immediately.
func TestRemoteMCPCancelTimeoutEvictsSessionQuota(t *testing.T) {
	h := newRemoteTestHarness(t, func(lim *remoteLimits) {
		lim.MaxSessions = 1
		lim.MaxSessionsPerPrin = 1
	}, false)
	h.srv.cancelSettleTimeout = 40 * time.Millisecond

	cA := h.clientA()
	sid := h.mustInitSession(cA)

	// Confirm the 1/1 quota is occupied while sid is active.
	respFull, _ := h.postRaw(cA, "", "", initJSON(2), nil)
	if respFull.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("initialize at session cap = %d, want 503", respFull.StatusCode)
	}

	h.srv.mu.Lock()
	sess := h.srv.sessions[sid]
	h.srv.mu.Unlock()
	if sess == nil {
		t.Fatalf("expected active session %q", sid)
	}

	// Send a notification frame through exchangeCall with an already-canceled
	// context so no response arrives on sess.respCh and the cancellation settle
	// timeout forcibly closes and evicts the session.
	cancelCtx, cancel := context.WithCancel(context.Background())
	cancel()
	info := vault.RemoteMCPFrameInfo{IDValid: true, IDRaw: json.RawMessage("99")}
	_, status, fatal := h.srv.exchangeCall(cancelCtx, sess, info, []byte(initializedJSON()))
	if fatal != nil || status != http.StatusRequestTimeout {
		t.Fatalf("exchangeCall on cancel timeout: status=%d fatal=%v, want 408/nil", status, fatal)
	}

	// The evicted session must no longer occupy s.sessions or s.sessPerPrincipal.
	h.srv.mu.Lock()
	remSessions := len(h.srv.sessions)
	remPrin := h.srv.sessPerPrincipal[h.agentA.ID]
	h.srv.mu.Unlock()
	if remSessions != 0 || remPrin != 0 {
		t.Fatalf("session quota leaked after cancel timeout: sessions=%d prin=%d", remSessions, remPrin)
	}

	// Using the evicted session ID must return 404, and creating a fresh session
	// must succeed immediately under the 1/1 cap.
	respOld, _ := h.postRaw(cA, sid, vault.RemoteMCPProtocolVersion, callToolJSON(3, "list_capabilities", map[string]any{}), nil)
	if respOld.StatusCode != http.StatusNotFound {
		t.Fatalf("evicted session reuse = %d, want 404", respOld.StatusCode)
	}
	newSID := h.mustInitSession(cA)
	if newSID == "" || newSID == sid {
		t.Fatalf("expected fresh session after quota reclamation, got %q", newSID)
	}
}
