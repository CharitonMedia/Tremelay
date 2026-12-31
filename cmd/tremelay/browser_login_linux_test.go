//go:build linux

package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/CharitonMedia/Tremelay/internal/browsercdp"
	"github.com/CharitonMedia/Tremelay/internal/vault"
)

func TestBrowserLoginCLITemplateGrantAndDesktopRefusal(t *testing.T) {
	dir := t.TempDir()
	vaultPath := filepath.Join(dir, "vault.db")
	secretFile := filepath.Join(dir, "pw.txt")
	if err := os.WriteFile(secretFile, []byte("synthetic-cli-pw-99887766"), 0o600); err != nil {
		t.Fatal(err)
	}
	env := func(k string) string {
		if k == "TREMELAY_PASSPHRASE" {
			return "test-cli-passphrase-0040"
		}
		return ""
	}
	runCLI := func(args ...string) (int, string, string) {
		var out, errBuf bytes.Buffer
		code := run(args, env, strings.NewReader(""), &out, &errBuf)
		return code, out.String(), errBuf.String()
	}

	if code, _, errStr := runCLI("vault", "create", "--path", vaultPath); code != 0 {
		t.Fatalf("vault create failed (%d): %s", code, errStr)
	}
	code, credOut, errStr := runCLI("credential", "put", "--path", vaultPath, "--label", "portal", "--type", "password", "--secret-file", secretFile)
	if code != 0 {
		t.Fatalf("credential put failed (%d): %s", code, errStr)
	}
	credID := strings.TrimSpace(credOut)
	code, agOut, errStr := runCLI("agent", "create", "--path", vaultPath, "--label", "ag1")
	if code != 0 {
		t.Fatalf("agent create failed (%d): %s", code, errStr)
	}
	agentID := strings.TrimSpace(agOut)

	// Enroll template via CLI.
	code, tplOut, errStr := runCLI(
		"browser", "template", "create",
		"--path", vaultPath,
		"--label", "portal-login",
		"--login-url", "https://login.trusted.example/signin",
		"--action-url", "https://login.trusted.example/session",
		"--form-id", "login-form",
		"--username", "svc-bot",
		"--username-field-id", "user",
		"--password-field-id", "pass",
		"--submit-id", "submit-btn",
	)
	if code != 0 {
		t.Fatalf("browser template create failed (%d): %s", code, errStr)
	}
	var tplMeta struct {
		ID       string `json:"id"`
		Revision uint64 `json:"revision"`
	}
	if err := json.Unmarshal([]byte(tplOut), &tplMeta); err != nil || tplMeta.ID == "" || tplMeta.Revision != 1 {
		t.Fatalf("unexpected template output %q: %v", tplOut, err)
	}

	// Issue browser_form_login grant via CLI.
	exp := time.Now().UTC().Add(time.Hour).Format(time.RFC3339)
	code, gOut, errStr := runCLI(
		"grant", "create",
		"--path", vaultPath,
		"--agent", agentID,
		"--credential", credID,
		"--operation", vault.OpBrowserFormLogin,
		"--resource", "https://login.trusted.example/signin",
		"--template", tplMeta.ID,
		"--expires", exp,
	)
	if code != 0 || strings.TrimSpace(gOut) == "" {
		t.Fatalf("grant create failed (%d): out=%q err=%q", code, gOut, errStr)
	}

	// Update template -> revision 2.
	code, updOut, errStr := runCLI(
		"browser", "template", "update",
		"--path", vaultPath,
		"--id", tplMeta.ID,
		"--label", "portal-login-v2",
		"--login-url", "https://login.trusted.example/signin",
		"--action-url", "https://login.trusted.example/session",
		"--form-id", "login-form",
		"--password-field-id", "pass",
		"--submit-id", "submit-btn",
	)
	if code != 0 || !strings.Contains(updOut, `"revision":2`) {
		t.Fatalf("template update failed (%d): out=%q err=%q", code, updOut, errStr)
	}

	// Verify audit chain is valid and secret-free.
	if code, _, errStr := runCLI("audit", "verify", "--path", vaultPath); code != 0 {
		t.Fatalf("audit verify failed (%d): %s", code, errStr)
	}

	// Desktop mode with --enable-browser-login-prototype MUST fail closed (BR-10).
	code, _, errStr = runCLI(
		"daemon", "--vault", vaultPath,
		"--enable-browser-login-prototype", "--browser-config", "/nonexistent/browser.json",
	)
	if code == 0 || !strings.Contains(errStr, "unsupported") {
		t.Fatalf("desktop mode must refuse browser prototype: code=%d err=%q", code, errStr)
	}

	// Flag parse errors must never echo secret-like values.
	sentinelFlag := "FLAG_SENTINEL_NEVER_ECHO_9988"
	code, _, errStr = runCLI("browser", "template", "create", "--bogus-flag="+sentinelFlag)
	if code != 2 || strings.Contains(errStr, sentinelFlag) {
		t.Fatalf("bad flag echoed argument: code=%d err=%q", code, errStr)
	}
}

func TestBrowserLoginRealOSIsolationAndAgentProbeRefusal(t *testing.T) {
	if os.Geteuid() != 0 {
		if os.Getenv("TREMELAY_REQUIRE_REAL_BROWSER_TESTS") == "1" {
			t.Fatal("TREMELAY_REQUIRE_REAL_BROWSER_TESTS=1 requires running multi-UID test as root")
		}
		t.Skip("multi-UID OS isolation test requires root; verified in Linux CI")
	}

	const (
		brokerUID = 2101
		brokerGID = 2101
		agentAUID = 2102
		agentAGID = 2102
		agentBUID = 2103
		agentBGID = 2103
	)

	chromeBin := os.Getenv("TREMELAY_TEST_CHROME_BIN")
	for _, cand := range []string{"/opt/google/chrome/chrome", "/usr/lib/chromium/chromium", "/usr/bin/google-chrome", "/usr/bin/google-chrome-stable", "/usr/bin/chromium", "/usr/bin/chromium-browser"} {
		if chromeBin != "" {
			break
		}
		if fi, err := os.Stat(cand); err == nil && !fi.IsDir() {
			chromeBin = cand
			break
		}
	}
	if chromeBin == "" {
		t.Fatal("no Chromium/Chrome binary found for multi-UID test")
	}
	resolvedChrome, err := filepath.EvalSymlinks(chromeBin)
	if err != nil {
		t.Fatal(err)
	}
	chromeBytes, err := os.ReadFile(resolvedChrome)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(chromeBytes)
	chromeSHA := hex.EncodeToString(sum[:])

	rootDir, err := os.MkdirTemp("/tmp", "tbr-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(rootDir)
	if err := os.Chmod(rootDir, 0o755); err != nil {
		t.Fatal(err)
	}

	binPath := filepath.Join(rootDir, "tremelay")
	build := exec.Command("go", "build", "-buildvcs=false", "-o", binPath, ".")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build tremelay binary failed: %v: %s", err, out)
	}
	if err := os.Chown(binPath, 0, 0); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(binPath, 0o755); err != nil {
		t.Fatal(err)
	}

	// Provision broker-only vault, config, profile_root, control dir, and per-agent dirs.
	vaultDir := filepath.Join(rootDir, "vault")
	cfgDir := filepath.Join(rootDir, "etc")
	profRoot := filepath.Join(rootDir, "p")
	ctrlDir := filepath.Join(rootDir, "control")
	agADir := filepath.Join(rootDir, "agent-a")
	agBDir := filepath.Join(rootDir, "agent-b")
	tokADir := filepath.Join(rootDir, "tok-a")
	for _, d := range []struct {
		p    string
		u, g int
		m    os.FileMode
	}{
		{vaultDir, brokerUID, brokerGID, 0o700},
		{cfgDir, 0, 0, 0o755},
		{profRoot, brokerUID, brokerGID, 0o700},
		{ctrlDir, brokerUID, brokerGID, 0o700},
		{agADir, brokerUID, agentAGID, os.ModeSetgid | 0o750},
		{agBDir, brokerUID, agentBGID, os.ModeSetgid | 0o750},
		{tokADir, agentAUID, agentAGID, 0o700},
	} {
		if err := os.Mkdir(d.p, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chown(d.p, d.u, d.g); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(d.p, d.m); err != nil {
			t.Fatal(err)
		}
	}

	// Place an orphaned profile dir before startup to verify crash-recovery sweeper runs on startup (Correction #4).
	orphanDir := filepath.Join(profRoot, "run-orphaned-from-crash")
	if err := os.Mkdir(orphanDir, 0o700); err != nil {
		t.Fatal(err)
	}
	_ = os.Chown(orphanDir, brokerUID, brokerGID)
	_ = os.WriteFile(filepath.Join(orphanDir, "Cookies"), []byte("old-cookie"), 0o600)
	_ = os.Chown(filepath.Join(orphanDir, "Cookies"), brokerUID, brokerGID)

	runAs := func(uid, gid int, extraEnv []string, stdin string, args ...string) (string, string, error) {
		c := exec.Command(binPath, args...)
		c.Env = append([]string{"PATH=/usr/bin:/bin", "LC_ALL=C.UTF-8"}, extraEnv...)
		c.Stdin = strings.NewReader(stdin)
		var outBuf, errBuf bytes.Buffer
		c.Stdout = &outBuf
		c.Stderr = &errBuf
		c.SysProcAttr = &syscall.SysProcAttr{
			Credential: &syscall.Credential{Uid: uint32(uid), Gid: uint32(gid)},
		}
		err := c.Run()
		return outBuf.String(), errBuf.String(), err
	}

	vaultPath := filepath.Join(vaultDir, "vault.db")
	pass := "isolated-browser-passphrase-0040"
	passEnv := []string{"TREMELAY_PASSPHRASE=" + pass}
	if out, errOut, err := runAs(brokerUID, brokerGID, passEnv, "", "vault", "create", "--path", vaultPath); err != nil {
		t.Fatalf("vault create: %v: out=%q err=%q", err, out, errOut)
	}
	pwFile := filepath.Join(vaultDir, "pw")
	_ = os.WriteFile(pwFile, []byte("sent_iso_pw_918273645564738291"), 0o600)
	_ = os.Chown(pwFile, brokerUID, brokerGID)
	credOut, credErr, err := runAs(brokerUID, brokerGID, passEnv, "", "credential", "put", "--path", vaultPath, "--label", "web", "--type", "password", "--secret-file", pwFile)
	if err != nil {
		t.Fatalf("cred put: %v: out=%q err=%q", err, credOut, credErr)
	}
	credID := strings.TrimSpace(credOut)
	stageTok := filepath.Join(vaultDir, "ag-a.tok")
	agAOut, agAErr, err := runAs(brokerUID, brokerGID, passEnv, "", "agent", "create", "--path", vaultPath, "--label", "agent-a", "--token-file", stageTok)
	if err != nil {
		t.Fatalf("agent create A: %v: out=%q err=%q", err, agAOut, agAErr)
	}
	agentAID := strings.Split(strings.TrimSpace(agAOut), "\n")[0]
	tokBytes, _ := os.ReadFile(stageTok)
	_ = os.Remove(stageTok)
	tokAPath := filepath.Join(tokADir, "token")
	_ = os.WriteFile(tokAPath, tokBytes, 0o400)
	_ = os.Chown(tokAPath, agentAUID, agentAGID)

	agBOut, agBErr, err := runAs(brokerUID, brokerGID, passEnv, "", "agent", "create", "--path", vaultPath, "--label", "agent-b")
	if err != nil {
		t.Fatalf("agent create B: %v: out=%q err=%q", err, agBOut, agBErr)
	}
	agentBID := strings.TrimSpace(agBOut)

	tplOut, tplErr, err := runAs(brokerUID, brokerGID, passEnv, "",
		"browser", "template", "create",
		"--path", vaultPath, "--label", "portal",
		"--login-url", "https://login.trusted.example/signin",
		"--action-url", "https://login.trusted.example/session",
		"--form-id", "login-form", "--password-field-id", "pass", "--submit-id", "submit-btn",
	)
	if err != nil {
		t.Fatalf("template create: %v: out=%q err=%q", err, tplOut, tplErr)
	}
	var tplMeta struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal([]byte(tplOut), &tplMeta); err != nil || tplMeta.ID == "" {
		t.Fatalf("decode template create output %q: %v", tplOut, err)
	}

	exp := time.Now().UTC().Add(time.Hour).Format(time.RFC3339)
	if out, errOut, err := runAs(brokerUID, brokerGID, passEnv, "",
		"grant", "create", "--path", vaultPath, "--agent", agentAID,
		"--credential", credID, "--operation", vault.OpBrowserFormLogin,
		"--resource", "https://login.trusted.example/signin", "--template", tplMeta.ID, "--expires", exp,
	); err != nil {
		t.Fatalf("grant create: %v: out=%q err=%q", err, out, errOut)
	}

	isoCfgPath := filepath.Join(cfgDir, "isolated.json")
	isoJSON, _ := json.Marshal(isolatedConfig{
		Version:       1,
		ControlSocket: filepath.Join(ctrlDir, "control.sock"),
		Agents: []isolatedAgentBinding{
			{AgentID: agentAID, UID: agentAUID, GID: agentAGID, Socket: filepath.Join(agADir, "daemon.sock")},
			{AgentID: agentBID, UID: agentBUID, GID: agentBGID, Socket: filepath.Join(agBDir, "daemon.sock")},
		},
	})
	_ = os.WriteFile(isoCfgPath, isoJSON, 0o400)
	_ = os.Chown(isoCfgPath, brokerUID, brokerGID)

	browserCfgPath := filepath.Join(cfgDir, "browser.json")
	bJSON, _ := json.Marshal(browsercdp.Config{
		Version:          1,
		Binary:           chromeBin,
		BinarySHA256:     chromeSHA,
		MinChromiumMajor: browsercdp.MinSupportedChromiumMajor,
		ProfileRoot:      profRoot,
		MaxConcurrent:    1,
	})
	_ = os.WriteFile(browserCfgPath, bJSON, 0o400)
	_ = os.Chown(browserCfgPath, brokerUID, brokerGID)

	// Start isolated daemon with --enable-browser-login-prototype over a private passphrase pipe.
	pr, pw, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod("/proc/self/fd/"+strconv.Itoa(int(pr.Fd())), 0o600)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	dCmd := exec.CommandContext(ctx, binPath,
		"daemon", "--vault", vaultPath,
		"--mode", "isolated", "--isolated-config", isoCfgPath,
		"--enable-browser-login-prototype", "--browser-config", browserCfgPath,
	)
	dCmd.Stdin = pr
	dCmd.Env = []string{"PATH=/usr/bin:/bin", "LC_ALL=C.UTF-8"}
	var dOut, dErr bytes.Buffer
	dCmd.Stdout = &dOut
	dCmd.Stderr = &dErr
	dCmd.SysProcAttr = &syscall.SysProcAttr{
		Credential: &syscall.Credential{Uid: brokerUID, Gid: brokerGID},
	}
	if err := dCmd.Start(); err != nil {
		t.Fatalf("start isolated daemon: %v", err)
	}
	pr.Close()
	_, _ = pw.WriteString(pass + "\n")
	pw.Close()
	defer func() {
		_ = dCmd.Process.Signal(syscall.SIGTERM)
		_ = dCmd.Wait()
	}()

	// Wait for control.sock readiness.
	ctrlSock := filepath.Join(ctrlDir, "control.sock")
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(ctrlSock); err == nil {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if _, err := os.Stat(ctrlSock); err != nil {
		t.Fatalf("daemon did not become ready: stdout=%q stderr=%q", dOut.String(), dErr.String())
	}

	// Verify startup crash-recovery sweeper wiped orphanDir automatically (Correction #4)!
	if _, err := os.Stat(orphanDir); !os.IsNotExist(err) {
		t.Fatalf("startup orphan crash recovery did not delete %s", orphanDir)
	}

	// BR-05: Adversarial non-admin agent probes (profile_root, browser.json, /proc/<broker>/mem).
	probeCmd := exec.Command("/bin/sh", "-c", fmt.Sprintf(
		`ls %q 2>/dev/null && exit 10; cat %q 2>/dev/null && exit 11; head -c 1 /proc/%d/mem 2>/dev/null && exit 12; exit 0`,
		profRoot, browserCfgPath, dCmd.Process.Pid,
	))
	probeCmd.SysProcAttr = &syscall.SysProcAttr{
		Credential: &syscall.Credential{Uid: agentBUID, Gid: agentBGID},
	}
	if out, err := probeCmd.CombinedOutput(); err != nil {
		t.Fatalf("adversarial agent probe breached isolation: %v: %s", err, out)
	}

	// Verify agent-a can discover the browser_form_login capability via isolated MCP over SO_PEERCRED.
	// Use interactive pipes so stdin EOF does not cancel the session before tools/call responds.
	mcpCmd := exec.CommandContext(ctx, binPath, "mcp", "--daemon", "--token-file", tokAPath)
	mcpCmd.Env = []string{
		"PATH=/usr/bin:/bin",
		"LC_ALL=C.UTF-8",
		"TREMELAY_DAEMON_SOCKET=" + filepath.Join(agADir, "daemon.sock"),
		"TREMELAY_BROKER_UID=" + strconv.Itoa(brokerUID),
	}
	mcpCmd.SysProcAttr = &syscall.SysProcAttr{
		Credential: &syscall.Credential{Uid: uint32(agentAUID), Gid: uint32(agentAGID)},
	}
	var mcpErrBuf bytes.Buffer
	mcpCmd.Stderr = &mcpErrBuf
	mcpInPipe, err := mcpCmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	mcpOutPipe, err := mcpCmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := mcpCmd.Start(); err != nil {
		t.Fatalf("start agent-a mcp: %v", err)
	}
	mcpScan := bufio.NewScanner(mcpOutPipe)
	mcpScan.Buffer(make([]byte, 0, 64*1024), 256*1024)
	if _, err := fmt.Fprintln(mcpInPipe, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"test","version":"1"}}}`); err != nil {
		t.Fatalf("write mcp initialize: %v", err)
	}
	if !mcpScan.Scan() {
		_ = mcpInPipe.Close()
		_ = mcpCmd.Wait()
		t.Fatalf("no initialize response: err=%v stderr=%q", mcpScan.Err(), mcpErrBuf.String())
	}
	initResp := mcpScan.Text()
	if _, err := fmt.Fprintln(mcpInPipe, `{"jsonrpc":"2.0","method":"notifications/initialized"}`); err != nil {
		t.Fatalf("write mcp initialized: %v", err)
	}
	if _, err := fmt.Fprintln(mcpInPipe, `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"list_capabilities","arguments":{}}}`); err != nil {
		t.Fatalf("write mcp list_capabilities: %v", err)
	}
	if !mcpScan.Scan() {
		_ = mcpInPipe.Close()
		_ = mcpCmd.Wait()
		t.Fatalf("no list_capabilities response: init=%q err=%v stderr=%q", initResp, mcpScan.Err(), mcpErrBuf.String())
	}
	mcpOut := initResp + "\n" + mcpScan.Text()
	_ = mcpInPipe.Close()
	_ = mcpCmd.Wait()
	mcpErr := mcpErrBuf.String()
	if !strings.Contains(mcpOut, vault.OpBrowserFormLogin) || !strings.Contains(mcpOut, tplMeta.ID) {
		t.Fatalf("agent-a isolated MCP discovery failed: out=%q stderr=%q", mcpOut, mcpErr)
	}
	if strings.Contains(mcpOut, "sent_iso_pw_") || strings.Contains(mcpErr, "sent_iso_pw_") {
		t.Fatalf("secret leaked in MCP discovery output!")
	}

	// Lock via broker-only control.sock and verify clean shutdown.
	if out, errOut, err := runAs(brokerUID, brokerGID, []string{"TREMELAY_DAEMON_SOCKET=" + ctrlSock}, "", "lock"); err != nil {
		t.Fatalf("broker control lock failed: %v: out=%q err=%q", err, out, errOut)
	}
	_ = dCmd.Wait()
}
