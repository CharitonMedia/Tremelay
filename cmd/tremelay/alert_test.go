//go:build linux || darwin || windows

package main

import (
	"bufio"
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/CharitonMedia/Tremelay/internal/vault"
)

const alertHelperSecretSentinel = "ALERT_HELPER_STDERR_SENTINEL_7b4e9c1a5f2d8036e4b1a9c2"

// testAlertHelper runs inside a copied test binary invoked via --alert-command.
// It uses only files inside its own directory so no arguments or extra
// environment variables are required on Linux, macOS, or Windows.
func testAlertHelper(mode string) int {
	if os.Getenv("TREMELAY_PASSPHRASE") != "" || len(os.Args) != 1 {
		fmt.Fprintln(os.Stderr, "environment or argv violation")
		return 99
	}
	exe, err := os.Executable()
	if err != nil {
		return 98
	}
	dir := filepath.Dir(exe)
	raw, err := io.ReadAll(os.Stdin)
	if err != nil {
		return 97
	}
	appendFile := func(name string, data []byte) error {
		f, err := os.OpenFile(filepath.Join(dir, name), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
		if err != nil {
			return err
		}
		_, werr := f.Write(data)
		cerr := f.Close()
		if werr != nil {
			return werr
		}
		return cerr
	}
	switch mode {
	case "ok":
		if err := appendFile("alerts.jsonl", raw); err != nil {
			return 2
		}
		return 0
	case "fail":
		fmt.Fprintln(os.Stdout, alertHelperSecretSentinel)
		fmt.Fprintln(os.Stderr, alertHelperSecretSentinel)
		_ = appendFile("failed.jsonl", raw)
		return 1
	case "partial":
		// Write only the first line, then fail with secret-bearing stderr.
		first := raw
		if idx := bytes.IndexByte(raw, '\n'); idx >= 0 {
			first = raw[:idx+1]
		}
		_ = appendFile("alerts.jsonl", first)
		fmt.Fprintln(os.Stderr, alertHelperSecretSentinel)
		return 1
	case "hang":
		_ = os.WriteFile(filepath.Join(dir, "started"), []byte("1"), 0o600)
		deadline := time.Now().Add(30 * time.Second)
		for time.Now().Before(deadline) {
			if _, err := os.Stat(filepath.Join(dir, "stop")); err == nil {
				return 1
			}
			time.Sleep(20 * time.Millisecond)
		}
		return 0
	case "slow-ok":
		_ = os.WriteFile(filepath.Join(dir, "started"), []byte("1"), 0o600)
		deadline := time.Now().Add(15 * time.Second)
		for time.Now().Before(deadline) {
			if _, err := os.Stat(filepath.Join(dir, "release")); err == nil {
				if err := appendFile("alerts.jsonl", raw); err != nil {
					return 2
				}
				return 0
			}
			time.Sleep(20 * time.Millisecond)
		}
		return 1
	case "fail-then-ok":
		marker := filepath.Join(dir, "attempt1")
		if _, err := os.Stat(marker); os.IsNotExist(err) {
			_ = os.WriteFile(marker, []byte("1"), 0o600)
			_ = appendFile("attempt1.jsonl", raw)
			fmt.Fprintln(os.Stderr, alertHelperSecretSentinel)
			return 1
		}
		if err := appendFile("alerts.jsonl", raw); err != nil {
			return 2
		}
		return 0
	default:
		return 96
	}
}

func makeTestBinaryCopy(t *testing.T, dir, name string) string {
	t.Helper()
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(exe)
	if err != nil {
		t.Fatal(err)
	}
	dst := filepath.Join(dir, name)
	if err := os.WriteFile(dst, data, 0o700); err != nil {
		t.Fatal(err)
	}
	return dst
}

func alertHelperBin(t *testing.T, mode string) (bin, dir, out string) {
	t.Helper()
	dir = t.TempDir()
	bin = makeTestBinaryCopy(t, dir, "tremelay-alert-test-"+mode)
	out = filepath.Join(dir, "alerts.jsonl")
	return bin, dir, out
}

func readAlertJSONL(t *testing.T, path string) []map[string]any {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		t.Fatal(err)
	}
	defer f.Close()
	var lines []map[string]any
	scan := bufio.NewScanner(f)
	for scan.Scan() {
		var line map[string]any
		if err := json.Unmarshal(scan.Bytes(), &line); err != nil {
			t.Fatalf("alert line %q: %v", scan.Text(), err)
		}
		lines = append(lines, line)
	}
	if err := scan.Err(); err != nil {
		t.Fatal(err)
	}
	return lines
}

func waitAlertJSONL(t *testing.T, path string, want int) []map[string]any {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for {
		lines := readAlertJSONL(t, path)
		if len(lines) >= want {
			return lines
		}
		if time.Now().After(deadline) {
			t.Fatalf("alert file %s has %d lines, want %d", path, len(lines), want)
		}
		time.Sleep(25 * time.Millisecond)
	}
}

func waitFile(t *testing.T, path string, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		if _, err := os.Stat(path); err == nil {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", path)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func unlockRetryStale(t *testing.T, vaultPath string, pass []byte) *vault.Session {
	t.Helper()
	for range 50 {
		s, err := vault.Unlock(vaultPath, pass, nil)
		if err == nil {
			return s
		}
		if !errors.Is(err, vault.ErrStale) {
			t.Fatalf("unlock %s: %v", vaultPath, err)
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("unlock %s never won CAS against live daemon", vaultPath)
	return nil
}

func auditNotifyCounts(t *testing.T, vaultPath string, pass []byte, refSeq uint64) (attempted, delivered, failed int) {
	t.Helper()
	s := unlockRetryStale(t, vaultPath, pass)
	defer s.Lock()
	rows, err := s.AuditHistory(vault.AuditFilter{Action: "notify", Limit: 100})
	if err != nil {
		t.Fatalf("audit history: %v", err)
	}
	for _, r := range rows {
		if refSeq != 0 && r.RefSeq != refSeq {
			continue
		}
		switch r.Result {
		case "attempted":
			attempted++
		case "delivered":
			delivered++
		case "failed":
			failed++
		}
	}
	return attempted, delivered, failed
}

func waitAuditNotify(t *testing.T, vaultPath string, pass []byte, refSeq uint64, wantAttempted, wantDelivered, wantFailed int) {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for {
		att, del, fail := auditNotifyCounts(t, vaultPath, pass, refSeq)
		if att == wantAttempted && del == wantDelivered && fail == wantFailed {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("audit notify counts for ref=%d: got attempted=%d delivered=%d failed=%d, want %d/%d/%d",
				refSeq, att, del, fail, wantAttempted, wantDelivered, wantFailed)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func latestReplaySeq(t *testing.T, vaultPath string, pass []byte) uint64 {
	t.Helper()
	s := unlockRetryStale(t, vaultPath, pass)
	defer s.Lock()
	rows, err := s.AuditHistory(vault.AuditFilter{Class: vault.ClassReplay, Limit: 100})
	if err != nil {
		t.Fatal(err)
	}
	var seq uint64
	for _, r := range rows {
		if r.Action == "local_attest" && r.Seq > seq {
			seq = r.Seq
		}
	}
	if seq == 0 {
		t.Fatal("missing local_attest replay audit event")
	}
	return seq
}

func TestAlertSinkFailurePartialWriteTimeoutAndPassphraseStrip(t *testing.T) {
	notes := []vault.Notification{
		{Severity: vault.SeverityHigh, Class: vault.ClassSecretProbe, AuditSeq: 1, AuditHash: strings.Repeat("a", 64)},
		{Severity: vault.SeverityHigh, Class: vault.ClassReplay, AuditSeq: 2, AuditHash: strings.Repeat("b", 64)},
	}

	t.Run("ok strips TREMELAY_PASSPHRASE and delivers full batch", func(t *testing.T) {
		t.Setenv("TREMELAY_PASSPHRASE", "super-secret-passphrase-value")
		bin, _, out := alertHelperBin(t, "ok")
		var stderr bytes.Buffer
		sink := newAlertSink(bin, &stderr)
		if err := sink.deliver(context.Background(), notes, 5*time.Second); err != nil {
			t.Fatalf("ok helper failed: %v (stderr=%q)", err, stderr.String())
		}
		lines := readAlertJSONL(t, out)
		if len(lines) != 2 {
			t.Fatalf("got %d lines, want 2", len(lines))
		}
		if stderr.Len() != 0 {
			t.Fatalf("unexpected stderr: %q", stderr.String())
		}
	})

	t.Run("non-zero exit with secret stderr is not acknowledged and leaks nothing", func(t *testing.T) {
		bin, _, _ := alertHelperBin(t, "fail")
		var stderr bytes.Buffer
		sink := newAlertSink(bin, &stderr)
		if err := sink.deliver(context.Background(), notes, 5*time.Second); err != errAlertFailed {
			t.Fatalf("fail helper err=%v, want errAlertFailed", err)
		}
		if strings.Contains(stderr.String(), alertHelperSecretSentinel) {
			t.Fatal("helper stderr/stdout sentinel leaked to daemon stderr")
		}
	})

	t.Run("partial write before failure is not acknowledged", func(t *testing.T) {
		bin, _, out := alertHelperBin(t, "partial")
		var stderr bytes.Buffer
		sink := newAlertSink(bin, &stderr)
		if err := sink.deliver(context.Background(), notes, 5*time.Second); err != errAlertFailed {
			t.Fatalf("partial helper err=%v, want errAlertFailed", err)
		}
		lines := readAlertJSONL(t, out)
		if len(lines) != 1 {
			t.Fatalf("expected 1 partial line on disk, got %d", len(lines))
		}
		if strings.Contains(stderr.String(), alertHelperSecretSentinel) {
			t.Fatal("partial helper stderr sentinel leaked to daemon stderr")
		}
	})

	t.Run("timeout ends hung helper and returns failure", func(t *testing.T) {
		bin, dir, _ := alertHelperBin(t, "hang")
		t.Cleanup(func() { _ = os.WriteFile(filepath.Join(dir, "stop"), []byte("1"), 0o600) })
		var stderr bytes.Buffer
		sink := newAlertSink(bin, &stderr)
		if err := sink.deliver(context.Background(), notes, 300*time.Millisecond); err != errAlertFailed {
			t.Fatalf("hung helper err=%v, want errAlertFailed", err)
		}
	})
}

func TestAlertSinkRunRetriesWithinCapAndRateLimits(t *testing.T) {
	dir := t.TempDir()
	vaultPath := filepath.Join(dir, "vault.db")
	pass := []byte("correct-horse-battery-staple")
	s, err := vault.Create(vaultPath, pass, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Lock()
	cred, err := s.Put("api", "api_key", []byte("secret-value-not-for-alert"), vault.PutOptions{})
	if err != nil {
		t.Fatal(err)
	}
	agent, err := s.CreateAgent("worker")
	if err != nil {
		t.Fatal(err)
	}
	exp := time.Now().Add(time.Hour).UTC()
	grant, err := s.IssueGrant(vault.GrantSpec{
		AgentID:      agent.ID,
		CredentialID: cred.ID,
		Operations:   []string{vault.OpHTTPRequest},
		Resource:     "https://example.com/v1",
		ExpiresAt:    exp,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.RevokeGrant(grant.ID); err != nil {
		t.Fatal(err)
	}
	principal, err := s.Agent(agent.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := principal.Authorize(cred.ID, vault.OpHTTPRequest, "https://example.com/v1"); err == nil {
		t.Fatal("revoked grant authorized")
	}

	bin, helperDir, out := alertHelperBin(t, "fail-then-ok")
	var stderr daemonOutput
	sink := newAlertSink(bin, &stderr)
	sink.interval = 60 * time.Millisecond
	sink.poll = 20 * time.Millisecond
	sink.timeout = 5 * time.Second

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		sink.run(ctx, s, nil)
	}()

	// Attempt 1 fails and writes attempt1.jsonl; attempt 2 succeeds after interval.
	lines := waitAlertJSONL(t, out, 1)
	if len(lines) != 1 || lines[0]["class"] != vault.ClassReplay {
		t.Fatalf("recovered alert=%+v", lines)
	}
	if len(readAlertJSONL(t, filepath.Join(helperDir, "attempt1.jsonl"))) != 1 {
		t.Fatal("missing first failed attempt record")
	}
	srcSeq := uint64(lines[0]["audit_seq"].(float64))
	waitAuditNotify(t, vaultPath, pass, srcSeq, 2, 1, 1)
	cancel()
	<-done

	if strings.Contains(stderr.String(), alertHelperSecretSentinel) {
		t.Fatal("helper stderr sentinel leaked to daemon stderr")
	}
	raw, err := os.ReadFile(vaultPath)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(raw, []byte(alertHelperSecretSentinel)) {
		t.Fatal("helper stderr sentinel leaked into vault audit")
	}
	if _, err := vault.VerifyAudit(vaultPath, pass); err != nil {
		t.Fatalf("VerifyAudit: %v", err)
	}
}

func TestDaemonAlertPartialFailureAndRestartRecovery(t *testing.T) {
	f := startDaemon(t, time.Hour)
	f.cancel()
	f.wait(t, 15*time.Second)

	// Start daemon with partial-write helper that fails on attempt 1.
	partialBin, _, partialOut := alertHelperBin(t, "partial")
	f.alertCommand = partialBin
	f.launch(t, time.Hour)

	worker := f.agents[0]
	agent := f.relay(t, worker.tokenFile)
	before := capabilityEntries(t, agent.capabilities(t))
	f.cliRetryStale(t, "grant", "revoke", "--path", f.path, "--id", f.grantIDFor(t, worker.id, worker.resource))
	if frame, signed := agent.attest(t, 4, before[0].Handle); signed {
		t.Fatalf("revoked grant signed: %q", frame)
	}
	srcSeq := latestReplaySeq(t, f.path, []byte(f.pass))
	waitAlertJSONL(t, partialOut, 1)
	waitAuditNotify(t, f.path, []byte(f.pass), srcSeq, 1, 0, 1)

	// Daemon shutdown runs final attempt 2 (also partial -> fails), hitting cap of 2.
	agent.finish(t)
	f.cancel()
	if code := f.wait(t, 15*time.Second); code != 0 {
		t.Fatalf("daemon exited %d: %q", code, f.stderr.String())
	}
	if strings.Contains(f.stderr.String(), alertHelperSecretSentinel) {
		t.Fatal("helper stderr sentinel leaked to daemon stderr")
	}
	att, del, fail := auditNotifyCounts(t, f.path, []byte(f.pass), srcSeq)
	if att != 2 || del != 0 || fail != 2 {
		t.Fatalf("after two partial failures: attempted=%d delivered=%d failed=%d", att, del, fail)
	}
	raw, err := os.ReadFile(f.path)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(raw, []byte(alertHelperSecretSentinel)) {
		t.Fatal("helper stderr sentinel leaked into vault")
	}

	// Restart daemon with a working helper: the capped event MUST NOT exceed 2 attempts.
	okBin, _, okOut := alertHelperBin(t, "ok")
	f.alertCommand = okBin
	f.launch(t, time.Hour)
	time.Sleep(400 * time.Millisecond)
	if got := readAlertJSONL(t, okOut); len(got) != 0 {
		t.Fatalf("restart exceeded two-attempt cap: %+v", got)
	}
	f.cancel()
	if code := f.wait(t, 15*time.Second); code != 0 {
		t.Fatalf("restarted daemon exited %d: %q", code, f.stderr.String())
	}
	if _, err := vault.VerifyAudit(f.path, []byte(f.pass)); err != nil {
		t.Fatalf("VerifyAudit: %v", err)
	}
}

// Hard-kill a live daemon process while its alert helper is executing mid-flight.
// Verify the vault remains audit-consistent with no false delivery, and that a
// restarted daemon recovers and delivers the pending alert cleanly.
func TestDaemonAlertHardCrashAndRestartRecovery(t *testing.T) {
	f := startDaemon(t, time.Hour)
	f.cancel()
	f.wait(t, 15*time.Second)

	worker := f.agents[0]
	token := f.token(t, worker)

	hangBin, hangDir, _ := alertHelperBin(t, "hang")
	t.Cleanup(func() { _ = os.WriteFile(filepath.Join(hangDir, "stop"), []byte("1"), 0o600) })

	daemonExe := makeTestBinaryCopy(t, t.TempDir(), "tremelay-daemon-test")
	cmd := exec.Command(daemonExe, "daemon", "--vault", f.path, "--idle-timeout", "1h", "--alert-command", hangBin)
	env := append([]string{}, os.Environ()...)
	for k, v := range f.env {
		env = append(env, k+"="+v)
	}
	cmd.Env = env
	stdoutPipe, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	var daemonStderr daemonOutput
	cmd.Stderr = &daemonStderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	killed := false
	t.Cleanup(func() {
		if !killed && cmd.Process != nil {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		}
	})

	// Wait for the child daemon to print its endpoint line.
	epCh := make(chan string, 1)
	go func() {
		r := bufio.NewReader(stdoutPipe)
		line, _ := r.ReadString('\n')
		epCh <- strings.TrimSpace(line)
	}()
	select {
	case ep := <-epCh:
		if ep == "" {
			t.Fatalf("child daemon printed empty endpoint; stderr=%q", daemonStderr.String())
		}
	case <-time.After(15 * time.Second):
		t.Fatalf("child daemon did not start; stderr=%q", daemonStderr.String())
	}

	// Trigger a high-risk event and wait until the hang helper starts running
	// (meaning notify/attempted is already durable on disk).
	agent := f.relay(t, worker.tokenFile)
	before := capabilityEntries(t, agent.capabilities(t))
	f.cliRetryStale(t, "grant", "revoke", "--path", f.path, "--id", f.grantIDFor(t, worker.id, worker.resource))
	if frame, signed := agent.attest(t, 4, before[0].Handle); signed {
		t.Fatalf("revoked grant signed: %q", frame)
	}
	srcSeq := latestReplaySeq(t, f.path, []byte(f.pass))
	waitFile(t, filepath.Join(hangDir, "started"), 15*time.Second)

	// Abruptly crash the daemon process mid-flight (SIGKILL / TerminateProcess).
	if err := cmd.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	_ = cmd.Wait()
	killed = true
	_ = agent.in.Close()
	<-agent.exit
	// Release the orphaned hang helper so Windows temp dir cleanup succeeds.
	_ = os.WriteFile(filepath.Join(hangDir, "stop"), []byte("1"), 0o600)

	// On-disk audit must verify cleanly with 1 unmatched attempt and 0 delivered.
	if _, err := vault.VerifyAudit(f.path, []byte(f.pass)); err != nil {
		t.Fatalf("VerifyAudit after hard crash: %v", err)
	}
	att, del, fail := auditNotifyCounts(t, f.path, []byte(f.pass), srcSeq)
	if att != 1 || del != 0 || fail != 0 {
		t.Fatalf("after hard crash: attempted=%d delivered=%d failed=%d", att, del, fail)
	}

	// Restart daemon on the same vault with a working helper: pending alert is recovered.
	okBin, _, okOut := alertHelperBin(t, "ok")
	f.alertCommand = okBin
	f.launch(t, time.Hour)
	lines := waitAlertJSONL(t, okOut, 1)
	if uint64(lines[0]["audit_seq"].(float64)) != srcSeq || lines[0]["class"] != vault.ClassReplay {
		t.Fatalf("recovered alert=%+v want seq=%d", lines[0], srcSeq)
	}
	waitAuditNotify(t, f.path, []byte(f.pass), srcSeq, 2, 1, 0)
	rawOut, err := os.ReadFile(okOut)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(rawOut), token) || strings.Contains(string(rawOut), f.pass) {
		t.Fatal("recovered alert disclosed token or passphrase")
	}
	f.cancel()
	if code := f.wait(t, 15*time.Second); code != 0 {
		t.Fatalf("restarted daemon exited %d: %q", code, f.stderr.String())
	}
	if _, err := vault.VerifyAudit(f.path, []byte(f.pass)); err != nil {
		t.Fatalf("VerifyAudit after restart recovery: %v", err)
	}

	// A third daemon start must not send a duplicate alert for the delivered event.
	okBin2, _, okOut2 := alertHelperBin(t, "ok")
	f.alertCommand = okBin2
	f.launch(t, time.Hour)
	time.Sleep(400 * time.Millisecond)
	if got := readAlertJSONL(t, okOut2); len(got) != 0 {
		t.Fatalf("already-delivered alert resent on next restart: %+v", got)
	}
	f.cancel()
	if code := f.wait(t, 15*time.Second); code != 0 {
		t.Fatalf("second restart exited %d: %q", code, f.stderr.String())
	}
}

func TestDaemonAlertSlowHelperDoesNotBlockAgentsOrControlPlane(t *testing.T) {
	f := startDaemon(t, time.Hour)
	f.cancel()
	f.wait(t, 15*time.Second)

	slowBin, slowDir, slowOut := alertHelperBin(t, "slow-ok")
	t.Cleanup(func() { _ = os.WriteFile(filepath.Join(slowDir, "release"), []byte("1"), 0o600) })
	f.alertCommand = slowBin
	f.launch(t, time.Hour)

	worker0, worker1 := f.agents[0], f.agents[1]
	agent0 := f.relay(t, worker0.tokenFile)
	agent1 := f.relay(t, worker1.tokenFile)
	caps0 := capabilityEntries(t, agent0.capabilities(t))
	caps1 := capabilityEntries(t, agent1.capabilities(t))

	// Trigger high-risk event on agent0 and wait for slow-ok helper to block.
	f.cliRetryStale(t, "grant", "revoke", "--path", f.path, "--id", f.grantIDFor(t, worker0.id, worker0.resource))
	if frame, signed := agent0.attest(t, 4, caps0[0].Handle); signed {
		t.Fatalf("revoked grant signed: %q", frame)
	}
	srcSeq := latestReplaySeq(t, f.path, []byte(f.pass))
	waitFile(t, filepath.Join(slowDir, "started"), 15*time.Second)

	// While the alert helper is still blocked:
	// 1) Agent1's normal operations must complete without waiting on the helper.
	for i := 0; i < 3; i++ {
		if frame, signed := agent1.attest(t, 10+i, caps1[0].Handle); !signed {
			t.Fatalf("agent1 call %d refused while alert helper blocked: %q", i, frame)
		}
	}
	// 2) Control plane commits to the vault file concurrently.
	f.cliRetryStale(t, "grant", "create", "--path", f.path, "--agent", worker1.id, "--credential", f.credID,
		"--operation", vault.OpLocalArtifactAttest, "--resource", "extra-resource",
		"--expires", time.Now().Add(time.Hour).UTC().Format(time.RFC3339))

	// Release the slow helper; outcome commit must adopt concurrent commits cleanly.
	if err := os.WriteFile(filepath.Join(slowDir, "release"), []byte("1"), 0o600); err != nil {
		t.Fatal(err)
	}
	lines := waitAlertJSONL(t, slowOut, 1)
	if uint64(lines[0]["audit_seq"].(float64)) != srcSeq {
		t.Fatalf("alert seq=%v want %d", lines[0]["audit_seq"], srcSeq)
	}
	waitAuditNotify(t, f.path, []byte(f.pass), srcSeq, 1, 1, 0)

	agent0.finish(t)
	agent1.finish(t)
	f.cancel()
	if code := f.wait(t, 15*time.Second); code != 0 {
		t.Fatalf("daemon exited %d: %q", code, f.stderr.String())
	}
	if strings.Contains(f.stderr.String(), errAlertFailed.Error()) || strings.Contains(f.stderr.String(), "alert audit update failed") {
		t.Fatalf("unexpected alert error on stderr: %q", f.stderr.String())
	}
	if _, err := vault.VerifyAudit(f.path, []byte(f.pass)); err != nil {
		t.Fatalf("VerifyAudit: %v", err)
	}
}

func TestDaemonAlertPollerLocksOnTamperedVault(t *testing.T) {
	f := startDaemon(t, time.Hour)
	f.cancel()
	f.wait(t, 15*time.Second)

	okBin, _, _ := alertHelperBin(t, "ok")
	f.alertCommand = okBin
	f.launch(t, time.Hour)

	// Tamper with the vault on disk while the daemon is idle with --alert-command.
	db, err := sql.Open("sqlite", f.path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`UPDATE vault SET audit_seq = audit_seq - 1`); err != nil {
		db.Close()
		t.Fatal(err)
	}
	db.Close()

	if code := f.wait(t, 15*time.Second); code != 1 {
		t.Fatalf("daemon exit code=%d, want 1 on tampered vault (stderr=%q)", code, f.stderr.String())
	}
	if !strings.Contains(f.stderr.String(), errDaemonTerminal.Error()) {
		t.Fatalf("missing terminal diagnostic: %q", f.stderr.String())
	}
}

func TestAlertCommandValidationAndEnvCrossPlatform(t *testing.T) {
	bin, dir, _ := alertHelperBin(t, "ok")
	if err := checkAlertCommand(bin); err != nil {
		t.Fatalf("valid executable refused: %v", err)
	}
	nonExec := filepath.Join(dir, "not-exec.txt")
	if err := os.WriteFile(nonExec, []byte("plain"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"alert", "./alert", dir, nonExec, bin + ".missing"} {
		if checkAlertCommand(bad) == nil {
			t.Errorf("accepted invalid alert command %q", bad)
		}
	}
	got := alertEnv([]string{"PATH=/bin", "TREMELAY_PASSPHRASE=secret", "Tremelay_Passphrase=secret2", "HOME=/h"})
	if strings.Join(got, " ") != "PATH=/bin HOME=/h" {
		t.Fatalf("alertEnv=%q", got)
	}
}
