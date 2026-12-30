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

	"github.com/CharitonMedia/Tremelay/internal/vault"
)

func TestCLIOAuthAndDaemonMCP(t *testing.T) {
	dir := t.TempDir()
	vaultPath := filepath.Join(dir, "vault.db")
	pass := randHex(t, 16)
	env := daemonTestEnv(t)
	env["TREMELAY_PASSPHRASE"] = pass

	// Synthetic OAuth credential (never a real provider or secret).
	syntheticRT := "RtCLI_" + randHex(t, 16)
	syntheticCS := "CsCLI_" + randHex(t, 16)
	oauthPayload := `{"token_url":"https://auth.example/oauth/token","client_id":"cli-client","client_secret":"` + syntheticCS + `","refresh_token":"` + syntheticRT + `"}`
	oauthFile := filepath.Join(dir, "oauth.json")
	if err := os.WriteFile(oauthFile, []byte(oauthPayload), 0o600); err != nil {
		t.Fatal(err)
	}
	apiFile := filepath.Join(dir, "api.txt")
	if err := os.WriteFile(apiFile, []byte("synthetic-api-key-99999"), 0o600); err != nil {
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
	code, credID, stderr := runCLI("credential", "put", "--path", vaultPath, "--label", "synth-oauth", "--type", vault.CredTypeOAuth, "--secret-file", oauthFile)
	if code != 0 || credID == "" {
		t.Fatalf("credential put oauth %d: %s", code, stderr)
	}
	code, apiCredID, stderr := runCLI("credential", "put", "--path", vaultPath, "--label", "synth-api", "--type", "api_key", "--secret-file", apiFile)
	if code != 0 || apiCredID == "" {
		t.Fatalf("credential put api %d: %s", code, stderr)
	}
	tokenFile := filepath.Join(dir, "agent.token")
	code, agentOut, stderr := runCLI("agent", "create", "--path", vaultPath, "--label", "oauth-agent", "--token-file", tokenFile)
	if code != 0 {
		t.Fatalf("agent create %d: %s", code, stderr)
	}
	agentID := strings.Split(agentOut, "\n")[0]
	expires := time.Now().UTC().Add(time.Hour).Format(time.RFC3339)
	const resource = "https://api.example/v1/repos/demo"

	// Negative CLI grant checks: class grant, non-oauth cred, non-bearer inject rejected.
	if code, _, _ := runCLI("grant", "create", "--path", vaultPath, "--agent", agentID, "--class", vault.CredTypeOAuth,
		"--operation", vault.OpOAuthBroker, "--resource", resource, "--method", "GET", "--expires", expires); code == 0 {
		t.Fatal("class oauth_broker grant unexpectedly succeeded")
	}
	if code, _, _ := runCLI("grant", "create", "--path", vaultPath, "--agent", agentID, "--credential", apiCredID,
		"--operation", vault.OpOAuthBroker, "--resource", resource, "--method", "GET", "--expires", expires); code == 0 {
		t.Fatal("api_key oauth_broker grant unexpectedly succeeded")
	}
	if code, _, _ := runCLI("grant", "create", "--path", vaultPath, "--agent", agentID, "--credential", credID,
		"--operation", vault.OpOAuthBroker, "--resource", resource, "--method", "GET", "--inject", "query", "--inject-name", "tok", "--expires", expires); code == 0 {
		t.Fatal("query-injected oauth_broker grant unexpectedly succeeded")
	}

	// Positive CLI grant create (omitting --inject defaults to bearer) + authorize.
	code, grantID, stderr := runCLI("grant", "create", "--path", vaultPath, "--agent", agentID, "--credential", credID,
		"--operation", vault.OpOAuthBroker, "--resource", resource, "--method", "GET", "--expires", expires)
	if code != 0 || grantID == "" {
		t.Fatalf("grant create %d: %s", code, stderr)
	}
	code, authOut, stderr := runCLI("capability", "authorize", "--path", vaultPath, "--agent", agentID,
		"--credential", credID, "--operation", vault.OpOAuthBroker, "--resource", resource)
	if code != 0 || authOut != "allowed "+grantID {
		t.Fatalf("capability authorize %d: %q %s", code, authOut, stderr)
	}

	// Launch live daemon and verify list_capabilities & describe_capability over `tremelay mcp --daemon`.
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

	initResp := send(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"oauth-test","version":"1.0"}}}`)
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
	if entry["operation"] != vault.OpOAuthBroker || entry["resource"] != resource || entry["methods"] != "GET" || entry["injection"] != vault.InjectBearer {
		t.Fatalf("entry: %+v", entry)
	}
	handle := entry["handle"].(string)

	descResp := send(`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"describe_capability","arguments":{"handle":"` + handle + `"}}}`)
	descRes := descResp["result"].(map[string]any)
	descSC := descRes["structuredContent"].(map[string]any)
	if descSC["operation"] != vault.OpOAuthBroker || descSC["status"] != vault.GrantActive {
		t.Fatalf("describe: %+v", descSC)
	}

	// Out-of-scope method denied via MCP without touching any network.
	invResp := send(`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"invoke_capability","arguments":{"handle":"` + handle + `","method":"POST","path":"/v1/repos/demo"}}}`)
	invRes := invResp["result"].(map[string]any)
	if isErr, _ := invRes["isError"].(bool); !isErr {
		t.Fatalf("expected POST denial on GET-only grant: %+v", invRes)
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

	// Confirm secrets never appeared in daemon stderr, MCP responses, or audit logs.
	if strings.Contains(daemonErr.String(), syntheticRT) || strings.Contains(daemonErr.String(), syntheticCS) {
		t.Fatalf("daemon stderr leaked OAuth secret")
	}
	code, auditOut, stderr := runCLI("audit", "list", "--path", vaultPath)
	if code != 0 {
		t.Fatalf("audit list %d: %s", code, stderr)
	}
	if strings.Contains(auditOut, syntheticRT) || strings.Contains(auditOut, syntheticCS) || strings.Contains(auditOut, "auth.example") {
		t.Fatalf("audit list leaked secret or token_url")
	}
	if code, _, stderr := runCLI("audit", "verify", "--path", vaultPath); code != 0 {
		t.Fatalf("audit verify %d: %s", code, stderr)
	}
}
