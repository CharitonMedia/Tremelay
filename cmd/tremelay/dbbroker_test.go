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

func TestCLIDBQueryAndDaemonMCP(t *testing.T) {
	dir := t.TempDir()
	vaultPath := filepath.Join(dir, "vault.db")
	pass := randHex(t, 16)
	env := daemonTestEnv(t)
	env["TREMELAY_PASSPHRASE"] = pass

	syntheticPW := "DbCLISentinel_" + randHex(t, 16)
	stmtID := randHex(t, 16)
	dbPayload, err := json.Marshal(map[string]any{
		"version":       1,
		"engine":        "postgres",
		"host":          "orders-ro.db.example.com",
		"port":          5432,
		"database":      "orders",
		"role":          "tremelay_ro",
		"password":      syntheticPW,
		"tls":           map[string]any{"mode": "verify-full"},
		"allowed_cidrs": []string{"10.42.0.0/16"},
		"statements": []any{
			map[string]any{
				"statement_id": stmtID,
				"name":         "list_orders",
				"rev":          1,
				"sql":          "SELECT order_id, status FROM app.orders WHERE customer_id = $1 LIMIT 10",
				"params": []any{
					map[string]any{"name": "customer_id", "type": "int64", "nullable": false},
				},
				"columns": []any{
					map[string]any{"name": "order_id", "type": "int64", "nullable": false},
					map[string]any{"name": "status", "type": "text", "nullable": false, "max_bytes": 64},
				},
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	dbFile := filepath.Join(dir, "db.json")
	if err := os.WriteFile(dbFile, dbPayload, 0o600); err != nil {
		t.Fatal(err)
	}
	opaqueFile := filepath.Join(dir, "opaque.txt")
	if err := os.WriteFile(opaqueFile, []byte("legacy-opaque-db-secret"), 0o600); err != nil {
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
	code, credID, stderr := runCLI("credential", "put", "--path", vaultPath, "--label", "pg-orders", "--type", vault.CredTypeDatabase, "--secret-file", dbFile)
	if code != 0 || credID == "" {
		t.Fatalf("credential put database %d: %s", code, stderr)
	}
	// Clarification 5: existing opaque database credentials still store and retrieve normally.
	code, opaqueCredID, stderr := runCLI("credential", "put", "--path", vaultPath, "--label", "legacy-db", "--type", vault.CredTypeDatabase, "--secret-file", opaqueFile)
	if code != 0 || opaqueCredID == "" {
		t.Fatalf("credential put opaque database %d: %s", code, stderr)
	}
	tokenFile := filepath.Join(dir, "agent.token")
	code, agentOut, stderr := runCLI("agent", "create", "--path", vaultPath, "--label", "db-agent", "--token-file", tokenFile)
	if code != 0 {
		t.Fatalf("agent create %d: %s", code, stderr)
	}
	agentID := strings.Split(agentOut, "\n")[0]
	expires := time.Now().UTC().Add(time.Hour).Format(time.RFC3339)
	const resource = "db:list_orders@1"

	// Negative CLI grant checks: class grant, opaque database cred, unknown statement rev.
	if code, _, _ := runCLI("grant", "create", "--path", vaultPath, "--agent", agentID, "--class", vault.CredTypeDatabase,
		"--operation", vault.OpDBQuery, "--resource", resource, "--expires", expires); code == 0 {
		t.Fatal("class db_query grant unexpectedly succeeded")
	}
	if code, _, _ := runCLI("grant", "create", "--path", vaultPath, "--agent", agentID, "--credential", opaqueCredID,
		"--operation", vault.OpDBQuery, "--resource", resource, "--expires", expires); code == 0 {
		t.Fatal("opaque database db_query grant unexpectedly succeeded")
	}
	if code, _, _ := runCLI("grant", "create", "--path", vaultPath, "--agent", agentID, "--credential", credID,
		"--operation", vault.OpDBQuery, "--resource", "db:list_orders@2", "--expires", expires); code == 0 {
		t.Fatal("unknown statement rev db_query grant unexpectedly succeeded")
	}

	// Positive CLI grant create + capability list + capability authorize.
	code, grantID, stderr := runCLI("grant", "create", "--path", vaultPath, "--agent", agentID, "--credential", credID,
		"--operation", vault.OpDBQuery, "--resource", resource, "--expires", expires)
	if code != 0 || grantID == "" {
		t.Fatalf("grant create %d: %s", code, stderr)
	}
	code, capOut, stderr := runCLI("capability", "list", "--path", vaultPath, "--agent", agentID)
	if code != 0 || !strings.Contains(capOut, stmtID) || strings.Contains(capOut, "SELECT") || strings.Contains(capOut, syntheticPW) {
		t.Fatalf("capability list %d: out=%q err=%s", code, capOut, stderr)
	}
	code, authOut, stderr := runCLI("capability", "authorize", "--path", vaultPath, "--agent", agentID,
		"--credential", credID, "--operation", vault.OpDBQuery, "--resource", resource)
	if code != 0 || authOut != "allowed "+grantID {
		t.Fatalf("capability authorize %d: %q %s", code, authOut, stderr)
	}

	// Launch live daemon and verify list/describe/malformed-invoke + live token revocation on an open MCP connection (DB-02).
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

	initResp := send(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"db-test","version":"1.0"}}}`)
	if initResp["error"] != nil {
		t.Fatalf("initialize error: %+v", initResp)
	}
	if _, err := io.WriteString(inW, `{"jsonrpc":"2.0","method":"notifications/initialized"}`+"\n"); err != nil {
		t.Fatal(err)
	}

	listResp := send(`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"list_capabilities","arguments":{}}}`)
	rawList, _ := json.Marshal(listResp)
	if strings.Contains(string(rawList), "SELECT") || strings.Contains(string(rawList), syntheticPW) || strings.Contains(string(rawList), "orders-ro.db.example.com") {
		t.Fatalf("MCP list_capabilities leaked sensitive DB details: %s", rawList)
	}
	entries := listResp["result"].(map[string]any)["structuredContent"].(map[string]any)["entries"].([]any)
	if len(entries) != 1 {
		t.Fatalf("entries: %+v", entries)
	}
	entry := entries[0].(map[string]any)
	if entry["operation"] != vault.OpDBQuery || entry["resource"] != resource || entry["statement_id"] != stmtID {
		t.Fatalf("unexpected entry: %+v", entry)
	}
	handle := entry["handle"].(string)

	// Describe capability returns active status + schema.
	descResp := send(`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"describe_capability","arguments":{"handle":"` + handle + `"}}}`)
	descSC := descResp["result"].(map[string]any)["structuredContent"].(map[string]any)
	if descSC["operation"] != vault.OpDBQuery || descSC["status"] != vault.GrantActive || descSC["statement_id"] != stmtID {
		t.Fatalf("describe: %+v", descSC)
	}

	// Missing required parameter fails closed locally before any DNS or DB dial.
	invBad := send(`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"invoke_capability","arguments":{"handle":"` + handle + `","params":{}}}}`)
	invBadRes := invBad["result"].(map[string]any)
	if isErr, _ := invBadRes["isError"].(bool); !isErr {
		t.Fatalf("expected missing param refusal: %+v", invBadRes)
	}

	// DB-02: Revoke agent token via CLI while the MCP daemon connection stays open;
	// next call on the SAME open connection MUST fail closed immediately.
	if code, _, stderr := runCLI("agent", "token", "revoke", "--path", vaultPath, "--agent", agentID); code != 0 {
		t.Fatalf("agent token revoke %d: %s", code, stderr)
	}
	invAfterRevoke := send(`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"invoke_capability","arguments":{"handle":"` + handle + `","params":{"customer_id":1}}}}`)
	if invAfterRevoke["error"] == nil {
		t.Fatalf("expected RPC error after token revocation on open MCP connection, got %+v", invAfterRevoke)
	}

	_ = inW.Close()
	select {
	case <-relayExit:
	case <-time.After(10 * time.Second):
		t.Fatal("relay did not exit")
	}
	cancel()
	if rc := waitDaemon(); rc != 0 {
		t.Fatalf("daemon exit %d: %s", rc, daemonErr.String())
	}

	if strings.Contains(daemonErr.String(), syntheticPW) || strings.Contains(relayErr.String(), syntheticPW) {
		t.Fatal("database password sentinel leaked into daemon/relay stderr")
	}
	code, auditOut, stderr := runCLI("audit", "list", "--path", vaultPath, "--action", "db_query")
	if code != 0 || !strings.Contains(auditOut, stmtID) || strings.Contains(auditOut, syntheticPW) || strings.Contains(auditOut, "SELECT") {
		t.Fatalf("audit list %d: out=%q err=%s", code, auditOut, stderr)
	}
	if code, _, stderr := runCLI("audit", "verify", "--path", vaultPath); code != 0 {
		t.Fatalf("audit verify %d: %s", code, stderr)
	}
}
