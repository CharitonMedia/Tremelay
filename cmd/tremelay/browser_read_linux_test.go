//go:build linux

package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/CharitonMedia/Tremelay/internal/browsercdp"
	"github.com/CharitonMedia/Tremelay/internal/vault"
)

// The fixture adapter only changes synthetic DNS/dial/CA provision. The
// actual vault, authenticated daemon handler, capability wire, shipping MCP
// command and real isolated Chromium implementation are exercised unmodified.
type browserReadFixtureRunner struct {
	*browsercdp.Runner
	addr string
}

func (r browserReadFixtureRunner) fixtureDial(ctx context.Context, network, dst string) (net.Conn, error) {
	if dst != "93.184.216.34:443" {
		return nil, vault.ErrDeniedDestination
	}
	return (&net.Dialer{}).DialContext(ctx, network, r.addr)
}

func (r browserReadFixtureRunner) RunLogin(ctx context.Context, req vault.BrowserRunRequest, revalidate func() error) (vault.BrowserRunResult, error) {
	req.DialContext = r.fixtureDial
	return r.Runner.RunLogin(ctx, req, revalidate)
}

func (r browserReadFixtureRunner) RunRead(ctx context.Context, req vault.BrowserRunRequest, revalidate func() error) (vault.BrowserRunResult, error) {
	req.DialContext = r.fixtureDial
	return r.Runner.RunRead(ctx, req, revalidate)
}

// Resolve only synthetic fixture DNS in the test helper's own process.
// A local net.Pipe speaks the TCP-length-prefixed DNS exchange used by
// net.Resolver; no DNS query or actual connection leaves the fixture host.
func browserReadFixtureResolver() *net.Resolver {
	return &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
		client, server := net.Pipe()
		go func() {
			defer server.Close()
			var prefix [2]byte
			if _, err := io.ReadFull(server, prefix[:]); err != nil {
				return
			}
			q := make([]byte, int(binary.BigEndian.Uint16(prefix[:])))
			if _, err := io.ReadFull(server, q); err != nil || len(q) < 17 {
				return
			}
			n := 12
			var name []string
			for n < len(q) && q[n] != 0 {
				size := int(q[n])
				n++
				if size > 63 || n+size > len(q) {
					return
				}
				name = append(name, string(q[n:n+size]))
				n += size
			}
			if n+5 > len(q) {
				return
			}
			n++
			typ := binary.BigEndian.Uint16(q[n : n+2])
			end := n + 4
			if strings.Join(name, ".") != "login.trusted.example" {
				return
			}
			resp := append([]byte(nil), q[:end]...)
			binary.BigEndian.PutUint16(resp[2:4], 0x8180)
			for i := 6; i < 12; i++ {
				resp[i] = 0
			}
			if typ == 1 {
				binary.BigEndian.PutUint16(resp[6:8], 1)
				resp = append(resp, 0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 93, 184, 216, 34)
			}
			binary.BigEndian.PutUint16(prefix[:], uint16(len(resp)))
			_, _ = server.Write(append(prefix[:], resp...))
		}()
		return client, nil
	}}
}

func TestBrowserReadFixtureBrokerHelper(t *testing.T) {
	if os.Getenv("TREMELAY_TEST_WORKFLOW_BROKER") != "1" {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	uid, gid, groups, err := isolatedRuntimeCheck()
	if err != nil {
		t.Fatal(err)
	}
	root := os.Getenv("TREMELAY_TEST_WORKFLOW_ROOT")
	cfg, err := loadIsolatedConfig(filepath.Join(root, "etc", "isolated.json"), uid, gid, groups)
	if err != nil {
		t.Fatal(err)
	}
	vaultPath, witnessPath := filepath.Join(root, "vault", "vault.db"), filepath.Join(root, "witness", "witness")
	bcfg, err := loadBrowserConfig(filepath.Join(root, "etc", "browser.json"), uid, vaultPath, cfg)
	if err != nil {
		t.Fatal(err)
	}
	runner, err := browsercdp.NewRunner(bcfg)
	if err != nil {
		t.Fatal(err)
	}
	runner.TestNSSDBDir = filepath.Join(root, "nss")
	runner.TestDiagf = func(format string, args ...any) { fmt.Fprintf(os.Stderr, format+"\n", args...) }
	defer runner.CleanupOrphans()
	net.DefaultResolver = browserReadFixtureResolver()
	pass, err := isolatedPassphrase(ctx, uid, os.Getenv, os.Stdin, os.Stderr)
	if err != nil {
		t.Fatal(err)
	}
	s, err := vault.UnlockWithWitness(vaultPath, witnessPath, pass, nil)
	vault.Wipe(pass)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Lock()
	if err := s.SetBrowserRunner(browserReadFixtureRunner{runner, os.Getenv("TREMELAY_TEST_WORKFLOW_ADDR")}, 1); err != nil {
		t.Fatal(err)
	}
	if err := s.SetBrowserReadEnabled(true); err != nil {
		t.Fatal(err)
	}
	endpoints, err := listenIsolatedEndpoints(cfg, uid)
	if err != nil {
		t.Fatal(err)
	}
	defer endpoints.Close()
	ctx, stop := context.WithCancel(ctx)
	defer stop()
	d := &daemon{session: s, stderr: os.Stderr, ctx: ctx, idle: time.Minute, timer: time.NewTimer(time.Minute), locked: make(chan struct{})}
	defer d.timer.Stop()
	slots := newIsolatedAdmission(isolatedMaxGlobalConns, isolatedMaxPerAgentConns)
	controlSlots := newIsolatedAdmission(isolatedMaxControlConns, isolatedMaxControlConns)
	d.conns.Go(func() { d.acceptIsolated(endpoints.control, controlSlots, uid, d.handleControl) })
	for _, ep := range endpoints.agents {
		ep := ep
		d.conns.Go(func() {
			d.acceptIsolated(ep.listener, slots, ep.binding.UID, func(c net.Conn) { d.handleIsolatedAgent(c, ep.binding) })
		})
	}
	fmt.Fprintln(os.Stdout, "fixture-ready")
	select {
	case <-ctx.Done():
	case <-d.locked:
	case <-d.timer.C:
	}
	stop()
	endpoints.Close()
	d.conns.Wait()
}

func browserReadFixtureCA(t *testing.T, dir string, brokerUID, brokerGID int) (tls.Certificate, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Disposable workflow test CA"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	caDER, err := x509.CreateCertificate(rand.Reader, ca, ca, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leaf := &x509.Certificate{SerialNumber: big.NewInt(2), DNSNames: []string{"login.trusted.example"}, NotBefore: ca.NotBefore, NotAfter: ca.NotAfter, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, leaf, ca, &leafKey.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	caPath := filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(caPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}), 0600); err != nil {
		t.Fatal(err)
	}
	nss := filepath.Join(dir, "nss")
	if err := os.Mkdir(nss, 0700); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{"-d", "sql:" + nss, "-N", "--empty-password"}, {"-d", "sql:" + nss, "-A", "-t", "C,,", "-n", "WorkflowFixtureCA", "-i", caPath}} {
		if out, err := exec.Command("certutil", args...).CombinedOutput(); err != nil {
			t.Fatalf("fixture certutil failed: %v %s", err, out)
		}
	}
	if err := filepath.Walk(nss, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		return os.Chown(path, brokerUID, brokerGID)
	}); err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: leafKey}, hex.EncodeToString(sum[:])
}

// Name shares the existing mandatory real-browser CI test selector.
func TestBrowserLoginRealOSIsolationWorkflowRead(t *testing.T) {
	if os.Geteuid() != 0 {
		if os.Getenv("TREMELAY_REQUIRE_REAL_BROWSER_TESTS") == "1" {
			t.Fatal("real OS workflow test requires root")
		}
		t.Skip("real OS workflow test requires root; verified in Linux CI")
	}
	const brokerUID, brokerGID, agentUID, agentGID, siblingUID, siblingGID = 2101, 2101, 2102, 2102, 2103, 2103
	root, err := os.MkdirTemp("/tmp", "twr-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(root)
	if err := os.Chmod(root, 0755); err != nil {
		t.Fatal(err)
	}
	chrome := os.Getenv("TREMELAY_TEST_CHROME_BIN")
	if chrome == "" {
		for _, p := range []string{"/opt/google/chrome/chrome", "/usr/lib/chromium/chromium", "/usr/bin/google-chrome"} {
			if fi, e := os.Stat(p); e == nil && !fi.IsDir() {
				chrome = p
				break
			}
		}
	}
	chrome, err = filepath.EvalSymlinks(chrome)
	if err != nil || chrome == "" {
		t.Fatal("no patched Chromium fixture executable")
	}
	chromeFile, err := os.Open(chrome)
	if err != nil {
		t.Fatal(err)
	}
	h := sha256.New()
	_, err = io.Copy(h, chromeFile)
	chromeFile.Close()
	if err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(root, "tremelay")
	if out, err := exec.Command("go", "build", "-buildvcs=false", "-o", bin, ".").CombinedOutput(); err != nil {
		t.Fatalf("build CLI: %v %s", err, out)
	}
	helper := filepath.Join(root, "workflow-broker-helper")
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(self)
	if err != nil {
		t.Fatal(err)
	}
	dst, err := os.OpenFile(helper, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0755)
	if err != nil {
		f.Close()
		t.Fatal(err)
	}
	_, err = io.Copy(dst, f)
	dst.Close()
	f.Close()
	if err != nil {
		t.Fatal(err)
	}
	for _, spec := range []struct {
		name     string
		uid, gid int
		mode     os.FileMode
	}{
		{"vault", brokerUID, brokerGID, 0700}, {"witness", brokerUID, brokerGID, 0700}, {"etc", 0, 0, 0755}, {"p", brokerUID, brokerGID, 0700}, {"control", brokerUID, brokerGID, 0700},
		{"agent", brokerUID, agentGID, os.ModeSetgid | 0750}, {"token", agentUID, agentGID, 0700},
	} {
		p := filepath.Join(root, spec.name)
		if err := os.Mkdir(p, 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chown(p, spec.uid, spec.gid); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, spec.mode); err != nil {
			t.Fatal(err)
		}
	}
	vaultPath, witnessPath := filepath.Join(root, "vault", "vault.db"), filepath.Join(root, "witness", "witness")
	pass := "wf-pass-" + randHex(t, 24)
	password := "wf-password-" + randHex(t, 24)
	cookie := "wf-cookie-" + randHex(t, 24)
	csrf := "wf-csrf-" + randHex(t, 24)
	runAs := func(uid, gid int, env []string, args ...string) (string, string, error) {
		c := exec.Command(bin, args...)
		c.Env = append([]string{"PATH=/usr/bin:/bin", "LC_ALL=C.UTF-8"}, env...)
		c.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uint32(uid), Gid: uint32(gid)}}
		var out, er bytes.Buffer
		c.Stdout = &out
		c.Stderr = &er
		e := c.Run()
		return out.String(), er.String(), e
	}
	owner := func(args ...string) string {
		out, er, e := runAs(brokerUID, brokerGID, []string{"TREMELAY_PASSPHRASE=" + pass}, args...)
		if e != nil {
			t.Fatalf("fixture owner command %s failed: %v %s", args[0], e, er)
		}
		return strings.TrimSpace(out)
	}
	owner("vault", "create", "--path", vaultPath)
	owner("witness", "init", "--path", vaultPath, "--witness", witnessPath)
	pwFile := filepath.Join(root, "vault", "pw")
	if err := os.WriteFile(pwFile, []byte(password), 0600); err != nil {
		t.Fatal(err)
	}
	_ = os.Chown(pwFile, brokerUID, brokerGID)
	cred := owner("credential", "put", "--path", vaultPath, "--witness", witnessPath, "--label", "fixture", "--type", "password", "--secret-file", pwFile)
	_ = os.Remove(pwFile)
	stageToken := filepath.Join(root, "vault", "token")
	agent := strings.Split(owner("agent", "create", "--path", vaultPath, "--witness", witnessPath, "--label", "workflow-agent", "--token-file", stageToken), "\n")[0]
	tokenBytes, err := os.ReadFile(stageToken)
	if err != nil {
		t.Fatal(err)
	}
	_ = os.Remove(stageToken)
	token := filepath.Join(root, "token", "agent.token")
	if err := os.WriteFile(token, tokenBytes, 0400); err != nil {
		t.Fatal(err)
	}
	vault.Wipe(tokenBytes)
	_ = os.Chown(token, agentUID, agentGID)
	cert, pin := browserReadFixtureCA(t, root, brokerUID, brokerGID)
	var postCount, readCount atomic.Int32
	var bad atomic.Bool
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		switch r.URL.Path {
		case "/signin":
			_, _ = fmt.Fprintf(w, `<html><body><form id="login" method="POST" action="/session"><input id="password" name="password" type="password" style="width:200px;height:30px"><button id="submit" type="submit" style="width:120px;height:30px">Sign in</button></form></body></html>`)
		case "/session":
			postCount.Add(1)
			_ = r.ParseForm()
			if r.FormValue("password") != password {
				t.Error("fixture credential mismatch")
			}
			http.SetCookie(w, &http.Cookie{Name: "sid", Value: cookie, Secure: true, HttpOnly: true, Path: "/"})
			_, _ = io.WriteString(w, `<div id="ok">Welcome</div>`)
		case "/result":
			readCount.Add(1)
			c, e := r.Cookie("sid")
			if e != nil || c.Value != cookie {
				t.Error("fixture cookie missing")
			}
			if bad.Load() {
				_, _ = fmt.Fprintf(w, `<div id="state">%s</div><div id="active">true</div>`, csrf)
				return
			}
			_, _ = fmt.Fprintf(w, `<div id="state">ready</div><div id="active">true</div><input type="hidden" value="%s">`, csrf)
		default:
			t.Error("unexpected fixture network path")
			http.NotFound(w, r)
		}
	}))
	server.TLS = &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13}
	server.StartTLS()
	defer server.Close()
	tplRaw := owner("browser", "template", "create", "--path", vaultPath, "--witness", witnessPath, "--label", "fixture", "--login-url", "https://login.trusted.example/signin", "--action-url", "https://login.trusted.example/session", "--form-id", "login", "--password-field-id", "password", "--submit-id", "submit", "--success-status", "200", "--success-element-id", "ok", "--tls-pin-sha256", pin)
	var tpl vault.BrowserLoginTemplate
	if err := json.Unmarshal([]byte(tplRaw), &tpl); err != nil || tpl.ID == "" {
		t.Fatal("fixture template metadata invalid")
	}
	definition, _ := json.Marshal(vault.BrowserWorkflow{TemplateID: tpl.ID, TemplateRev: tpl.Revision, ResultURL: "https://login.trusted.example/result", Fields: []vault.BrowserReadField{{Key: "state", ElementID: "state", Kind: "enum", Enum: []string{"ready", "pending"}}, {Key: "active", ElementID: "active", Kind: "boolean"}}})
	// Enrollment JSON excludes owner-generated identity/revision.
	var defMap map[string]any
	_ = json.Unmarshal(definition, &defMap)
	delete(defMap, "id")
	delete(defMap, "revision")
	definition, _ = json.Marshal(defMap)
	wfRaw := owner("browser", "workflow", "create", "--path", vaultPath, "--witness", witnessPath, "--definition", string(definition))
	var wf vault.BrowserWorkflow
	if err := json.Unmarshal([]byte(wfRaw), &wf); err != nil || wf.ID == "" {
		t.Fatal("fixture workflow metadata invalid")
	}
	grant := owner("grant", "create", "--path", vaultPath, "--witness", witnessPath, "--agent", agent, "--credential", cred, "--operation", vault.OpBrowserRead, "--resource", "https://login.trusted.example/signin", "--workflow", wf.ID, "--expires", time.Now().UTC().Add(time.Hour).Format(time.RFC3339))
	owner("grant", "create", "--path", vaultPath, "--witness", witnessPath, "--agent", agent, "--credential", cred, "--operation", vault.OpBrowserFormLogin, "--resource", tpl.LoginURL, "--template", tpl.ID, "--expires", time.Now().UTC().Add(time.Hour).Format(time.RFC3339))
	ctrl, socket := filepath.Join(root, "control", "control.sock"), filepath.Join(root, "agent", "daemon.sock")
	iso, _ := json.Marshal(isolatedConfig{Version: 1, ControlSocket: ctrl, Agents: []isolatedAgentBinding{{AgentID: agent, UID: agentUID, GID: agentGID, Socket: socket}}})
	bcfg, _ := json.Marshal(browsercdp.Config{Version: 1, Binary: chrome, BinarySHA256: hex.EncodeToString(h.Sum(nil)), MinChromiumMajor: browsercdp.MinSupportedChromiumMajor, ProfileRoot: filepath.Join(root, "p"), MaxConcurrent: 1})
	for name, raw := range map[string][]byte{"isolated.json": iso, "browser.json": bcfg} {
		p := filepath.Join(root, "etc", name)
		if err := os.WriteFile(p, raw, 0400); err != nil {
			t.Fatal(err)
		}
		_ = os.Chown(p, brokerUID, brokerGID)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	broker := exec.CommandContext(ctx, helper, "-test.run=^TestBrowserReadFixtureBrokerHelper$")
	broker.Env = []string{"PATH=/usr/bin:/bin", "LC_ALL=C.UTF-8", "TREMELAY_TEST_WORKFLOW_BROKER=1", "TREMELAY_TEST_WORKFLOW_ROOT=" + root, "TREMELAY_TEST_WORKFLOW_ADDR=" + server.Listener.Addr().String()}
	broker.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: brokerUID, Gid: brokerGID}}
	broker.Stdin = strings.NewReader(pass + "\n")
	var brokerOut, brokerErr bytes.Buffer
	broker.Stdout = &brokerOut
	broker.Stderr = &brokerErr
	if err := broker.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = broker.Process.Kill(); _ = broker.Wait() }()
	for deadline := time.Now().Add(15 * time.Second); ; {
		if _, e := os.Stat(socket); e == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("fixture broker endpoint unavailable")
		}
		time.Sleep(50 * time.Millisecond)
	}
	if _, _, err := runAs(siblingUID, siblingGID, []string{"TREMELAY_DAEMON_SOCKET=" + socket, "TREMELAY_BROKER_UID=" + strconv.Itoa(brokerUID)}, "mcp", "--daemon", "--token-file", token); err == nil {
		t.Fatal("sibling agent gained access")
	}
	probe := exec.Command("/bin/sh", "-c", `exec 3<"$1"`, "probe", fmt.Sprintf("/proc/%d/mem", broker.Process.Pid))
	probe.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: agentUID, Gid: agentGID}}
	probe.Stdout = io.Discard
	probe.Stderr = io.Discard
	if err := probe.Run(); err == nil {
		t.Fatal("agent could read broker memory")
	}
	mcp := exec.CommandContext(ctx, bin, "mcp", "--daemon", "--token-file", token)
	mcp.Env = []string{"PATH=/usr/bin:/bin", "LC_ALL=C.UTF-8", "TREMELAY_DAEMON_SOCKET=" + socket, "TREMELAY_BROKER_UID=" + strconv.Itoa(brokerUID)}
	mcp.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: agentUID, Gid: agentGID}}
	var mcpErr bytes.Buffer
	mcp.Stderr = &mcpErr
	in, err := mcp.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	out, err := mcp.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := mcp.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { in.Close(); _ = mcp.Process.Kill(); _ = mcp.Wait() }()
	scan := bufio.NewScanner(out)
	scan.Buffer(make([]byte, 65536), 262144)
	call := func(req string) string {
		t.Helper()
		if _, err := fmt.Fprintln(in, req); err != nil {
			t.Fatal(err)
		}
		if !scan.Scan() {
			t.Fatal("fixture MCP response missing")
		}
		return scan.Text()
	}
	transcript := call(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"workflow-fixture","version":"1"}}}`)
	_, _ = fmt.Fprintln(in, `{"jsonrpc":"2.0","method":"notifications/initialized"}`)
	list := call(`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"list_capabilities","arguments":{}}}`)
	transcript += "\n" + list
	var listed struct {
		Result struct {
			StructuredContent struct {
				Entries []struct{ Handle, Operation string }
			} `json:"structuredContent"`
		} `json:"result"`
	}
	if e := json.Unmarshal([]byte(list), &listed); e != nil {
		t.Fatal(e)
	}
	handle, loginHandle := "", ""
	for _, entry := range listed.Result.StructuredContent.Entries {
		if entry.Operation == vault.OpBrowserRead {
			handle = entry.Handle
		} else if entry.Operation == vault.OpBrowserFormLogin {
			loginHandle = entry.Handle
		}
	}
	if handle == "" || loginHandle == "" {
		t.Fatal("workflow capability missing in shipping MCP")
	}
	login := call(fmt.Sprintf(`{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"invoke_capability","arguments":{"handle":%q}}}`, loginHandle))
	transcript += "\n" + login
	if strings.Contains(login, `"isError":true`) || !strings.Contains(login, `"submitted"`) || strings.Contains(login, `"fields"`) || postCount.Load() != 1 || readCount.Load() != 0 {
		t.Fatal("receipt-only login compatibility failed")
	}
	invoke := func(id int) string {
		return call(fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"method":"tools/call","params":{"name":"invoke_capability","arguments":{"handle":%q}}}`, id, handle))
	}
	success := invoke(3)
	transcript += "\n" + success
	var response struct {
		Result struct {
			IsError           bool           `json:"isError"`
			StructuredContent map[string]any `json:"structuredContent"`
		} `json:"result"`
	}
	if err := json.Unmarshal([]byte(success), &response); err != nil || response.Result.IsError {
		diagnostic := success
		for _, secret := range []string{password, cookie, csrf, pass} {
			diagnostic = strings.ReplaceAll(diagnostic, secret, "[redacted]")
		}
		_ = broker.Process.Kill()
		_ = broker.Wait()
		brokerDiagnostic := brokerErr.String()
		for _, secret := range []string{password, cookie, csrf, pass} {
			brokerDiagnostic = strings.ReplaceAll(brokerDiagnostic, secret, "[redacted]")
		}
		t.Fatalf("shipping MCP workflow invocation failed: %s broker=%s", diagnostic, brokerDiagnostic)
	}
	data, ok := response.Result.StructuredContent["fields"].(map[string]any)
	if !ok || len(data) != 2 || data["state"] != "ready" || data["active"] != true || postCount.Load() != 2 || readCount.Load() != 1 {
		t.Fatal("workflow receipt or network count invalid")
	}
	if entries, e := os.ReadDir(filepath.Join(root, "p")); e != nil || len(entries) != 0 {
		t.Fatal("browser profile existed at result handoff")
	}
	bad.Store(true)
	denied := invoke(4)
	transcript += "\n" + denied
	if !strings.Contains(denied, `"isError":true`) || strings.Contains(denied, `"fields"`) || postCount.Load() != 3 || readCount.Load() != 2 {
		t.Fatal("invalid projection did not fail closed")
	}
	owner("grant", "revoke", "--path", vaultPath, "--witness", witnessPath, "--id", grant)
	stale := invoke(5)
	transcript += "\n" + stale
	if !strings.Contains(stale, `"isError":true`) || postCount.Load() != 3 || readCount.Load() != 2 {
		t.Fatal("open MCP connection retained revoked workflow authority")
	}
	in.Close()
	_ = mcp.Wait()
	if _, _, err := runAs(brokerUID, brokerGID, []string{"TREMELAY_DAEMON_SOCKET=" + ctrl}, "lock"); err != nil {
		t.Fatal("fixture lock failed")
	}
	_ = broker.Wait()
	audit := owner("audit", "list", "--path", vaultPath, "--witness", witnessPath)
	owner("audit", "verify", "--path", vaultPath, "--witness", witnessPath)
	for _, secret := range []string{password, cookie, csrf} {
		if strings.Contains(transcript, secret) || strings.Contains(mcpErr.String(), secret) || strings.Contains(brokerOut.String(), secret) || strings.Contains(brokerErr.String(), secret) || strings.Contains(audit, secret) {
			t.Fatal("synthetic sentinel leaked")
		}
	}
	if !strings.Contains(audit, vault.OpBrowserRead) || !strings.Contains(audit, "completed") {
		t.Fatal("workflow audit completion absent")
	}
}
