//go:build linux || darwin || windows

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pquerna/otp"
	"github.com/pquerna/otp/totp"

	"github.com/CharitonMedia/Tremelay/internal/vault"
)

func TestCLITOTPAndDaemonMCP(t *testing.T) {
	dir := t.TempDir()
	vaultPath := filepath.Join(dir, "vault.db")
	pass := randHex(t, 16)
	env := daemonTestEnv(t)
	env["TREMELAY_PASSPHRASE"] = pass

	// Synthetic RFC 6238 test seed (never a real credential).
	const syntheticSeed = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
	seedFile := filepath.Join(dir, "seed.txt")
	if err := os.WriteFile(seedFile, []byte(syntheticSeed+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	apiFile := filepath.Join(dir, "api.txt")
	if err := os.WriteFile(apiFile, []byte("synthetic-api-key-12345"), 0o600); err != nil {
		t.Fatal(err)
	}

	runCLI := func(args ...string) (int, string, string) {
		var out, errBuf bytes.Buffer
		code := run(args, envGet(env), strings.NewReader(""), &out, &errBuf)
		return code, strings.TrimSpace(out.String()), errBuf.String()
	}

	if code, _, stderr := runCLI("vault", "create", "--path", vaultPath); code != 0 {
		t.Fatalf("vault create %d: %s", code, stderr)
	}
	code, credID, stderr := runCLI("credential", "put", "--path", vaultPath, "--label", "synth-totp", "--type", vault.CredTypeTOTP, "--secret-file", seedFile)
	if code != 0 || credID == "" {
		t.Fatalf("credential put totp %d: %s", code, stderr)
	}
	code, apiCredID, stderr := runCLI("credential", "put", "--path", vaultPath, "--label", "synth-api", "--type", "api_key", "--secret-file", apiFile)
	if code != 0 || apiCredID == "" {
		t.Fatalf("credential put api %d: %s", code, stderr)
	}
	tokenFile := filepath.Join(dir, "agent.token")
	code, agentOut, stderr := runCLI("agent", "create", "--path", vaultPath, "--label", "totp-agent", "--token-file", tokenFile)
	if code != 0 {
		t.Fatalf("agent create %d: %s", code, stderr)
	}
	agentID := strings.Split(agentOut, "\n")[0]
	expires := time.Now().UTC().Add(time.Hour).Format(time.RFC3339)

	// Negative CLI grant create checks: class grant and non-totp credential rejected.
	if code, _, _ := runCLI("grant", "create", "--path", vaultPath, "--agent", agentID, "--class", vault.CredTypeTOTP,
		"--operation", vault.OpTOTPGenerate, "--resource", "mfa:cli", "--expires", expires); code == 0 {
		t.Fatal("class totp_generate grant unexpectedly succeeded")
	}
	if code, _, _ := runCLI("grant", "create", "--path", vaultPath, "--agent", agentID, "--credential", apiCredID,
		"--operation", vault.OpTOTPGenerate, "--resource", "mfa:cli", "--expires", expires); code == 0 {
		t.Fatal("api_key totp_generate grant unexpectedly succeeded")
	}

	// Positive CLI grant create + capability list + authorize.
	const resource = "mfa:cli-demo"
	code, grantID, stderr := runCLI("grant", "create", "--path", vaultPath, "--agent", agentID, "--credential", credID,
		"--operation", vault.OpTOTPGenerate, "--resource", resource, "--expires", expires)
	if code != 0 || grantID == "" {
		t.Fatalf("grant create %d: %s", code, stderr)
	}
	code, authOut, stderr := runCLI("capability", "authorize", "--path", vaultPath, "--agent", agentID,
		"--credential", credID, "--operation", vault.OpTOTPGenerate, "--resource", resource)
	if code != 0 || authOut != "allowed "+grantID {
		t.Fatalf("capability authorize %d: %q %s", code, authOut, stderr)
	}

	// Launch live daemon and invoke totp_generate over `tremelay mcp --daemon`.
	daemonOut, daemonErr := &daemonOutput{}, &daemonOutput{}
	daemonExit := make(chan int, 1)
	var waitOnce sync.Once
	var daemonCode int
	waitDaemon := func() int {
		waitOnce.Do(func() {
			select {
			case daemonCode = <-daemonExit:
			case <-time.After(15 * time.Second):
				daemonCode = -1
				t.Error("daemon did not exit")
			}
		})
		return daemonCode
	}
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		daemonExit <- serveDaemonWithLifetime(ctx, vaultPath, time.Minute, defaultUnlockLifetime, "", envGet(env), strings.NewReader(""), daemonOut, daemonErr)
	}()
	t.Cleanup(func() {
		cancel()
		waitDaemon()
	})
	deadline := time.Now().Add(20 * time.Second)
	for !strings.Contains(daemonOut.String(), "\n") {
		if time.Now().After(deadline) {
			t.Fatalf("daemon did not start: %s", daemonErr.String())
		}
		time.Sleep(20 * time.Millisecond)
	}

	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	var relayErr daemonOutput
	relayExit := make(chan int, 1)
	go func() {
		relayExit <- run([]string{"mcp", "--daemon", "--token-file", tokenFile}, envGet(env), inR, outW, &relayErr)
		_ = outW.Close()
	}()

	dec := json.NewDecoder(outR)
	send := func(msg string) map[string]any {
		t.Helper()
		if _, err := io.WriteString(inW, msg+"\n"); err != nil {
			t.Fatal(err)
		}
		var resp map[string]any
		if err := dec.Decode(&resp); err != nil {
			t.Fatalf("decode response for %s: %v (stderr=%s)", msg, err, relayErr.String())
		}
		return resp
	}

	initResp := send(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"totp-test","version":"1.0"}}}`)
	if initResp["error"] != nil {
		t.Fatalf("initialize error: %+v", initResp)
	}
	if _, err := io.WriteString(inW, `{"jsonrpc":"2.0","method":"notifications/initialized"}`+"\n"); err != nil {
		t.Fatal(err)
	}

	listResp := send(`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"list_capabilities","arguments":{}}}`)
	listRes := listResp["result"].(map[string]any)
	sc := listRes["structuredContent"].(map[string]any)
	entries := sc["entries"].([]any)
	if len(entries) != 1 {
		t.Fatalf("entries: %+v", entries)
	}
	entry := entries[0].(map[string]any)
	if entry["operation"] != vault.OpTOTPGenerate || entry["resource"] != resource {
		t.Fatalf("entry: %+v", entry)
	}
	handle := entry["handle"].(string)

	nowBefore := time.Now().UTC()
	invResp := send(`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"invoke_capability","arguments":{"handle":"` + handle + `"}}}`)
	nowAfter := time.Now().UTC()
	invRes := invResp["result"].(map[string]any)
	if isErr, _ := invRes["isError"].(bool); isErr {
		t.Fatalf("invoke error: %+v", invRes)
	}
	totpOut := invRes["structuredContent"].(map[string]any)
	gotCode := totpOut["code"].(string)
	gotExpStr := totpOut["expires_at"].(string)
	gotExp, err := time.Parse(time.RFC3339, gotExpStr)
	if err != nil {
		t.Fatalf("parse expires_at %q: %v", gotExpStr, err)
	}
	if len(gotCode) != 6 {
		t.Fatalf("unexpected code %q", gotCode)
	}
	// Validate the returned code matches RFC 6238 for the observed time window.
	opts := totp.ValidateOpts{Period: 30, Skew: 1, Digits: otp.DigitsSix, Algorithm: otp.AlgorithmSHA1}
	okBefore, _ := totp.ValidateCustom(gotCode, syntheticSeed, nowBefore, opts)
	okAfter, _ := totp.ValidateCustom(gotCode, syntheticSeed, nowAfter, opts)
	if !okBefore && !okAfter {
		t.Fatalf("returned code %q did not validate against RFC 6238 seed", gotCode)
	}
	if !gotExp.After(nowBefore.Add(-time.Second)) || gotExp.After(nowAfter.Add(31*time.Second)) {
		t.Fatalf("expires_at %v out of expected 30s window around [%v, %v]", gotExp, nowBefore, nowAfter)
	}

	_ = inW.Close()
	select {
	case rc := <-relayExit:
		if rc != 0 {
			t.Fatalf("relay exit %d: %s", rc, relayErr.String())
		}
	case <-time.After(10 * time.Second):
		t.Fatal("relay did not exit")
	}

	cancel()
	if rc := waitDaemon(); rc != 0 {
		t.Fatalf("daemon exit %d: %s", rc, daemonErr.String())
	}

	// Ensure seed and generated code never appeared in daemon logs or audit list output.
	if strings.Contains(daemonErr.String(), syntheticSeed) || strings.Contains(daemonErr.String(), gotCode) {
		t.Fatalf("daemon stderr leaked seed or code: %q", daemonErr.String())
	}
	code, auditOut, stderr := runCLI("audit", "list", "--path", vaultPath, "--action", "totp_generate")
	if code != 0 || !strings.Contains(auditOut, `"result":"allowed"`) || !strings.Contains(auditOut, `"result":"completed"`) {
		t.Fatalf("audit list %d: %q %s", code, auditOut, stderr)
	}
	if strings.Contains(auditOut, syntheticSeed) {
		t.Fatalf("audit list leaked seed: %q", auditOut)
	}
	if code, _, stderr := runCLI("audit", "verify", "--path", vaultPath); code != 0 {
		t.Fatalf("audit verify %d: %s", code, stderr)
	}
}
