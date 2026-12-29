//go:build linux || darwin || windows

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/CharitonMedia/Tremelay/internal/vault"
)

func canonicalTestRoot(t *testing.T) string {
	t.Helper()
	raw := t.TempDir()
	real, err := filepath.EvalSymlinks(raw)
	if err != nil {
		return raw
	}
	return real
}

// End-to-end CLI + live daemon regression covering hardened rollback witness:
// create, grant, backup, live daemon serve, live CLI revoke, bypass refusal,
// lock/restart, stale snapshot + valid historical checkpoint refusal, live
// daemon tamper shutdown, and explicit owner-authorized emergency recovery.
func TestCLIAndDaemonRollbackWitnessEndToEnd(t *testing.T) {
	root := canonicalTestRoot(t)
	vaultDir := filepath.Join(root, "vault")
	witnessDir := filepath.Join(root, "witness")
	backupDir := filepath.Join(root, "backups")
	for _, d := range []string{vaultDir, backupDir} {
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	vaultPath := filepath.Join(vaultDir, "vault.db")
	witnessPath := filepath.Join(witnessDir, "vault.witness")
	pass := randHex(t, 16)
	env := daemonTestEnv(t)
	env["TREMELAY_PASSPHRASE"] = pass

	cli := func(args ...string) (int, string, string) {
		var out, errBuf bytes.Buffer
		code := run(args, envGet(env), strings.NewReader(""), &out, &errBuf)
		return code, out.String(), errBuf.String()
	}

	// 1. Provision owner-only witness directory and create hardened vault.
	if code, _, errOut := cli("witness", "mkdir", "--dir", witnessDir); code != 0 {
		t.Fatalf("witness mkdir failed (%d): %s", code, errOut)
	}
	if code, _, errOut := cli("vault", "create", "--path", vaultPath, "--witness", witnessPath); code != 0 {
		t.Fatalf("vault create --witness failed (%d): %s", code, errOut)
	}

	// 2. Store synthetic signing key, create agent with token, issue grant.
	seed := randBytes(t, ed25519.SeedSize)
	key := ed25519.NewKeyFromSeed(seed)
	vault.Wipe(seed)
	der, err := x509.MarshalPKCS8PrivateKey(key)
	vault.Wipe(key)
	if err != nil {
		t.Fatal(err)
	}
	secretFile := filepath.Join(root, "key.der")
	if err := os.WriteFile(secretFile, der, 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, errOut := cli("credential", "put", "--path", vaultPath, "--witness", witnessPath,
		"--label", "sign", "--type", vault.CredTypeEd25519, "--secret-file", secretFile)
	if code != 0 {
		t.Fatalf("credential put failed (%d): %s", code, errOut)
	}
	credID := strings.TrimSpace(out)

	tokenFile := filepath.Join(root, "agent.token")
	code, out, errOut = cli("agent", "create", "--path", vaultPath, "--witness", witnessPath,
		"--label", "bot", "--token-file", tokenFile)
	if code != 0 {
		t.Fatalf("agent create failed (%d): %s", code, errOut)
	}
	agentID := strings.Fields(out)[0]

	expires := time.Now().UTC().Add(time.Hour).Format(time.RFC3339)
	code, out, errOut = cli("grant", "create", "--path", vaultPath, "--witness", witnessPath,
		"--agent", agentID, "--credential", credID,
		"--operation", "local_artifact_attest", "--resource", "build/pkg", "--expires", expires)
	if code != 0 {
		t.Fatalf("grant create failed (%d): %s", code, errOut)
	}
	grantID := strings.TrimSpace(out)

	// 3. Take an authentic backup + valid checkpoint BEFORE revoking.
	snapPath := filepath.Join(backupDir, "snap-before-revoke.db")
	code, cpText, errOut := cli("vault", "backup", "--path", vaultPath, "--output", snapPath)
	if code != 0 {
		t.Fatalf("vault backup failed (%d): %s", code, errOut)
	}
	cpFile := filepath.Join(backupDir, "snap-before-revoke.cp")
	if err := os.WriteFile(cpFile, []byte(cpText), 0o600); err != nil {
		t.Fatal(err)
	}

	// 4. Start live daemon in hardened witness mode and verify agent works.
	startHardenedDaemon := func(vPath string) (*daemonFixture, context.CancelFunc) {
		ctx, cancel := context.WithCancel(context.Background())
		f := &daemonFixture{
			t:      t,
			env:    env,
			path:   vPath,
			pass:   pass,
			stdout: &daemonOutput{},
			stderr: &daemonOutput{},
			exit:   make(chan int, 1),
			cancel: cancel,
		}
		go func() {
			f.exit <- serveDaemonWithWitness(ctx, vPath, witnessPath, time.Hour, "", envGet(env), strings.NewReader(""), f.stdout, f.stderr)
		}()
		deadline := time.Now().Add(10 * time.Second)
		for time.Now().Before(deadline) {
			if line := strings.TrimSpace(f.stdout.String()); line != "" {
				f.endpoint = line
				return f, cancel
			}
			if f.exited() {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		return f, cancel
	}

	df, cancel := startHardenedDaemon(vaultPath)
	if df.endpoint == "" {
		cancel()
		t.Fatalf("hardened daemon failed to start: stderr=%s", df.stderr.String())
	}

	// Authenticate over the live daemon socket/pipe before revoke.
	conn, err := daemonDial(envGet(env))
	if err != nil {
		cancel()
		t.Fatalf("daemonDial: %v", err)
	}
	tok, err := readAgentToken(tokenFile)
	if err != nil {
		conn.Close()
		cancel()
		t.Fatal(err)
	}
	hello := daemonHelloLine(daemonVerbAuth, tok)
	if err := daemonRequest(conn, string(hello)); err != nil {
		conn.Close()
		cancel()
		t.Fatalf("agent auth before revoke failed: %v", err)
	}
	conn.Close()

	// 5. Attempting a human CLI command WITHOUT --witness MUST fail closed
	// (cannot bypass hardened witness mode).
	if code, _, errOut := cli("grant", "revoke", "--path", vaultPath, "--id", grantID); code == 0 || !strings.Contains(errOut, "rollback witness") {
		cancel()
		t.Fatalf("CLI without --witness should fail closed: code=%d stderr=%q", code, errOut)
	}

	// 6. Revoke grant AND revoke token WITH --witness while daemon runs.
	if code, _, errOut := cli("grant", "revoke", "--path", vaultPath, "--witness", witnessPath, "--id", grantID); code != 0 {
		cancel()
		t.Fatalf("grant revoke --witness failed (%d): %s", code, errOut)
	}
	if code, _, errOut := cli("agent", "token", "revoke", "--path", vaultPath, "--witness", witnessPath, "--agent", agentID); code != 0 {
		cancel()
		t.Fatalf("agent token revoke --witness failed (%d): %s", code, errOut)
	}

	// Daemon adopts the witness-verified revocation live and refuses the token.
	conn2, err := daemonDial(envGet(env))
	if err != nil {
		cancel()
		t.Fatalf("daemonDial after revoke: %v", err)
	}
	if err := daemonRequest(conn2, string(hello)); err == nil {
		conn2.Close()
		cancel()
		t.Fatal("revoked token should be refused by live daemon")
	}
	conn2.Close()
	vault.Wipe(hello)
	vault.Wipe(tok)

	// 7. Lock daemon cleanly.
	if code, _, errOut := cli("lock"); code != 0 {
		cancel()
		t.Fatalf("lock failed (%d): %s", code, errOut)
	}
	if code := df.wait(t, 10*time.Second); code != 0 {
		t.Fatalf("daemon lock exit = %d, stderr = %s", code, df.stderr.String())
	}
	cancel()

	// 8. Audit verify --witness succeeds; witness status reports clean finalized state.
	if code, _, errOut := cli("audit", "verify", "--path", vaultPath, "--witness", witnessPath); code != 0 {
		t.Fatalf("audit verify --witness failed (%d): %s", code, errOut)
	}
	code, stOut, errOut := cli("witness", "status", "--witness", witnessPath)
	if code != 0 {
		t.Fatalf("witness status failed (%d): %s", code, errOut)
	}
	var st vault.WitnessStatus
	if err := json.Unmarshal([]byte(stOut), &st); err != nil || st.HasPending || st.AuditSeq == 0 {
		t.Fatalf("unexpected witness status JSON %q: %v", stOut, err)
	}

	// 9. Stale snapshot + its valid historical checkpoint MUST fail both
	// vault restore --witness AND daemon startup against the old snapshot.
	restoredDir := filepath.Join(root, "restored")
	if err := os.Mkdir(restoredDir, 0o700); err != nil {
		t.Fatal(err)
	}
	staleDest := filepath.Join(restoredDir, "stale-dest.db")
	if code, _, errOut := cli("vault", "restore", "--input", snapPath, "--path", staleDest, "--checkpoint-file", cpFile, "--witness", witnessPath); code == 0 || !strings.Contains(errOut, "rollback witness") {
		t.Fatalf("stale vault restore --witness should fail: code=%d stderr=%q", code, errOut)
	}
	staleDaemon, cancelStale := startHardenedDaemon(snapPath)
	if staleDaemon.endpoint != "" {
		cancelStale()
		t.Fatal("daemon started on stale snapshot!")
	}
	if code := staleDaemon.wait(t, 10*time.Second); code == 0 {
		t.Fatal("daemon on stale snapshot exited 0")
	}
	cancelStale()
	if !strings.Contains(staleDaemon.stderr.String(), "rollback witness") {
		t.Fatalf("expected rollback witness diagnostic, got %q", staleDaemon.stderr.String())
	}

	// 10. Deleting witness while a hardened daemon is running causes it to lock
	// and exit non-zero on the next request.
	liveWitnessBackup, err := os.ReadFile(witnessPath)
	if err != nil {
		t.Fatal(err)
	}
	df2, cancel2 := startHardenedDaemon(vaultPath)
	if df2.endpoint == "" {
		cancel2()
		t.Fatalf("second hardened daemon failed to start: %s", df2.stderr.String())
	}
	if err := os.Remove(witnessPath); err != nil {
		cancel2()
		t.Fatal(err)
	}
	conn3, err := daemonDial(envGet(env))
	if err == nil {
		_ = daemonRequest(conn3, string(daemonHelloLine(daemonVerbAuth, randBytes(t, vault.AgentTokenLen))))
		conn3.Close()
	}
	if code := df2.wait(t, 10*time.Second); code != 1 {
		cancel2()
		t.Fatalf("daemon with deleted witness exited %d, want 1; stderr=%s", code, df2.stderr.String())
	}
	cancel2()
	wf, err := vault.OpenExclusiveOwnerOnly(witnessPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := wf.Write(liveWitnessBackup); err != nil {
		wf.Close()
		t.Fatal(err)
	}
	if err := wf.Close(); err != nil {
		t.Fatal(err)
	}

	// 11. Explicit owner-authorized emergency recovery flow:
	// restore with --allow-emergency-unwitnessed-restore -> witness reset
	// requires --confirm-rollback-reset -> then audit verify --witness succeeds.
	recDest := filepath.Join(restoredDir, "recovered.db")
	if code, _, errOut := cli("vault", "restore", "--input", snapPath, "--path", recDest, "--checkpoint-file", cpFile, "--allow-emergency-unwitnessed-restore"); code != 0 {
		t.Fatalf("emergency restore failed (%d): %s", code, errOut)
	}
	// Reset without confirmation flag MUST refuse (exit 2).
	if code, _, _ := cli("witness", "reset", "--path", recDest, "--witness", witnessPath); code != 2 {
		t.Fatalf("witness reset without confirm: got %d, want 2", code)
	}
	// Reset with confirmation flag succeeds.
	if code, _, errOut := cli("witness", "reset", "--path", recDest, "--witness", witnessPath, "--confirm-rollback-reset"); code != 0 {
		t.Fatalf("witness reset --confirm-rollback-reset failed (%d): %s", code, errOut)
	}
	if code, _, errOut := cli("audit", "verify", "--path", recDest, "--witness", witnessPath); code != 0 {
		t.Fatalf("audit verify --witness after emergency reset failed (%d): %s", code, errOut)
	}
}

func TestCLIWitnessFlagParseErrorsOmitSentinel(t *testing.T) {
	badSyntax := "--=" + humanFlagSentinel
	for _, args := range [][]string{
		{"witness", "init", "--path", "/tmp/v", badSyntax},
		{"witness", "status", badSyntax},
		{"witness", "reset", "--path", "/tmp/v", badSyntax},
		{"witness", "mkdir", badSyntax},
	} {
		var stdout, stderr bytes.Buffer
		if code := run(args, envGet(nil), strings.NewReader(""), &stdout, &stderr); code == 0 {
			t.Fatalf("%v succeeded", args)
		}
		if strings.Contains(stdout.String()+stderr.String(), humanFlagSentinel) {
			t.Fatalf("%v echoed sentinel", args)
		}
	}
}
