//go:build linux

package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
	"golang.org/x/sys/unix"

	"github.com/CharitonMedia/Tremelay/internal/vault"
)

// TestIsolatedLinuxStartupRefusals exercises Linux isolated-mode custody and
// configuration refusals that do not require root privileges.
func TestIsolatedLinuxStartupRefusals(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("unprivileged startup refusal checks run as non-root")
	}
	uid := uint32(os.Getuid())
	gid := uint32(os.Getgid())
	root := socketDir(t)

	// 1. TREMELAY_PASSPHRASE in environment is always refused in isolated mode.
	{
		var stdout, stderr bytes.Buffer
		code := run(
			[]string{"daemon", "--vault", filepath.Join(root, "vault.db"), "--mode", "isolated", "--isolated-config", filepath.Join(root, "isolated.json")},
			envGet(map[string]string{"TREMELAY_PASSPHRASE": randHex(t, 16)}),
			strings.NewReader(""), &stdout, &stderr,
		)
		if code != 1 || !strings.Contains(stderr.String(), errIsolatedPassphraseEnv.Error()) {
			t.Fatalf("env passphrase refusal: code=%d stderr=%q", code, stderr.String())
		}
	}

	// 2. Vault custody checks: relative path, group/world bits, symlink, wide parent dir.
	vdir := filepath.Join(root, "vaultdir")
	if err := os.Mkdir(vdir, 0o700); err != nil {
		t.Fatal(err)
	}
	vpath := filepath.Join(vdir, "vault.db")
	if err := os.WriteFile(vpath, []byte("placeholder"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := checkVaultCustody(vpath, uid); err != nil {
		t.Fatalf("valid vault custody rejected: %v", err)
	}
	if err := checkVaultCustody("relative/vault.db", uid); err != errIsolatedCustody {
		t.Fatalf("relative vault accepted: %v", err)
	}
	if err := os.Chmod(vpath, 0o640); err != nil {
		t.Fatal(err)
	}
	if err := checkVaultCustody(vpath, uid); err != errIsolatedCustody {
		t.Fatalf("group-readable vault accepted: %v", err)
	}
	if err := os.Chmod(vpath, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(vdir, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := checkVaultCustody(vpath, uid); err != errIsolatedCustody {
		t.Fatalf("group-accessible vault dir accepted: %v", err)
	}
	if err := os.Chmod(vdir, 0o700); err != nil {
		t.Fatal(err)
	}
	vlink := filepath.Join(vdir, "vault-link.db")
	if err := os.Symlink(vpath, vlink); err != nil {
		t.Fatal(err)
	}
	if err := checkVaultCustody(vlink, uid); err != errIsolatedCustody {
		t.Fatalf("symlink vault accepted: %v", err)
	}

	// 3. Config file custody and broker UID/GID collision checks.
	cfgDir := filepath.Join(root, "cfg")
	if err := os.Mkdir(cfgDir, 0o700); err != nil {
		t.Fatal(err)
	}
	idA := strings.Repeat("a", 32)
	cfgPath := filepath.Join(cfgDir, "isolated.json")
	cfgJSON := fmt.Sprintf(`{"version":1,"control_socket":%q,"agents":[{"agent_id":%q,"uid":%d,"gid":%d,"socket":%q}]}`,
		filepath.Join(root, "ctrl", "control.sock"),
		idA, uid+100, gid+100, filepath.Join(root, "a", "daemon.sock"))
	if err := os.WriteFile(cfgPath, []byte(cfgJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadIsolatedConfig(cfgPath, uid, gid, nil); err != nil {
		t.Fatalf("valid config custody rejected: %v", err)
	}
	// Shared supplementary group between broker and agent must fail closed.
	if _, err := loadIsolatedConfig(cfgPath, uid, gid, []uint32{gid + 100}); err != errIsolatedConfig {
		t.Fatalf("broker supplementary group matching agent GID accepted: %v", err)
	}
	if err := os.Chmod(cfgPath, 0o640); err != nil {
		t.Fatal(err)
	}
	if _, err := loadIsolatedConfig(cfgPath, uid, gid, nil); err != errIsolatedCustody {
		t.Fatalf("group-readable config accepted: %v", err)
	}
	if err := os.Chmod(cfgPath, 0o600); err != nil {
		t.Fatal(err)
	}
	cfgLink := filepath.Join(cfgDir, "link.json")
	if err := os.Symlink(cfgPath, cfgLink); err != nil {
		t.Fatal(err)
	}
	if _, err := loadIsolatedConfig(cfgLink, uid, gid, nil); err != errIsolatedCustody {
		t.Fatalf("symlink config accepted: %v", err)
	}
	// Agent UID equal to broker UID or GID equal to broker GID must fail closed.
	selfUIDCfg := filepath.Join(cfgDir, "selfuid.json")
	if err := os.WriteFile(selfUIDCfg, []byte(fmt.Sprintf(
		`{"version":1,"control_socket":%q,"agents":[{"agent_id":%q,"uid":%d,"gid":%d,"socket":%q}]}`,
		filepath.Join(root, "ctrl", "control.sock"), idA, uid, gid+100, filepath.Join(root, "a", "daemon.sock"),
	)), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadIsolatedConfig(selfUIDCfg, uid, gid, nil); err != errIsolatedConfig {
		t.Fatalf("broker uid mapped as agent accepted: %v", err)
	}
	selfGIDCfg := filepath.Join(cfgDir, "selfgid.json")
	if err := os.WriteFile(selfGIDCfg, []byte(fmt.Sprintf(
		`{"version":1,"control_socket":%q,"agents":[{"agent_id":%q,"uid":%d,"gid":%d,"socket":%q}]}`,
		filepath.Join(root, "ctrl", "control.sock"), idA, uid+100, gid, filepath.Join(root, "a", "daemon.sock"),
	)), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadIsolatedConfig(selfGIDCfg, uid, gid, nil); err != errIsolatedConfig {
		t.Fatalf("broker gid mapped as agent accepted: %v", err)
	}

	// 3b. Binary / --alert-command custody checks: refuse symlink and untrusted parent dir.
	binDir := filepath.Join(root, "bin")
	if err := os.Mkdir(binDir, 0o700); err != nil {
		t.Fatal(err)
	}
	alertBin := filepath.Join(binDir, "alert.sh")
	if err := os.WriteFile(alertBin, []byte("#!/bin/sh\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := checkBinaryCustody(alertBin, uid, false); err != nil {
		t.Fatalf("valid alert binary rejected: %v", err)
	}
	alertLink := filepath.Join(binDir, "alert-link")
	if err := os.Symlink(alertBin, alertLink); err != nil {
		t.Fatal(err)
	}
	if _, err := checkBinaryCustody(alertLink, uid, false); err != errIsolatedCustody {
		t.Fatalf("symlink alert binary accepted: %v", err)
	}
	openBinDir := filepath.Join(root, "open-bin")
	if err := os.Mkdir(openBinDir, 0o775); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(openBinDir, 0o775); err != nil {
		t.Fatal(err)
	}
	openAlertLink := filepath.Join(openBinDir, "alert-link")
	if err := os.Symlink(alertBin, openAlertLink); err != nil {
		t.Fatal(err)
	}
	if _, err := checkBinaryCustody(openAlertLink, uid, true); err != errIsolatedCustody {
		t.Fatalf("symlink inside group-writable directory accepted: %v", err)
	}

	// 4. Per-agent socket directory custody refusals (missing setgid, group-writable, world bits, symlink).
	agentDir := filepath.Join(root, "agent-sock")
	if err := os.Mkdir(agentDir, 0o750); err != nil {
		t.Fatal(err)
	}
	binding := isolatedAgentBinding{
		AgentID: idA,
		UID:     uid + 100,
		GID:     gid,
		Socket:  filepath.Join(agentDir, "daemon.sock"),
	}
	// Missing setgid bit.
	if _, err := listenIsolatedAgentSocket(binding, uid); err != errIsolatedCustody {
		t.Fatalf("agent dir without setgid accepted: %v", err)
	}
	// Group-writable setgid dir (2770).
	if err := os.Chmod(agentDir, os.ModeSetgid|0o770); err != nil {
		t.Fatal(err)
	}
	if _, err := listenIsolatedAgentSocket(binding, uid); err != errIsolatedCustody {
		t.Fatalf("group-writable agent dir accepted: %v", err)
	}
	// World-accessible setgid dir (2755).
	if err := os.Chmod(agentDir, os.ModeSetgid|0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := listenIsolatedAgentSocket(binding, uid); err != errIsolatedCustody {
		t.Fatalf("world-accessible agent dir accepted: %v", err)
	}
	// Proper 2750 dir, but a regular file sits at the socket path.
	if err := os.Chmod(agentDir, os.ModeSetgid|0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(binding.Socket, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := listenIsolatedAgentSocket(binding, uid); err != errIsolatedCustody {
		t.Fatalf("regular file at agent socket accepted: %v", err)
	}
}

// TestIsolatedPassphrasePipe verifies that isolated mode reads passphrases
// from private anonymous pipes owned by broker or root, strips line endings,
// and rejects regular files, world-readable FIFOs, and foreign pipe owners.
func TestIsolatedPassphrasePipe(t *testing.T) {
	brokerUID := uint32(os.Getuid())
	// Regular file must be refused.
	regPath := filepath.Join(t.TempDir(), "pass.txt")
	if err := os.WriteFile(regPath, []byte("secret-passphrase\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	reg, err := os.Open(regPath)
	if err != nil {
		t.Fatal(err)
	}
	defer reg.Close()
	if _, err := isolatedPassphrase(t.Context(), brokerUID, nil, reg, io.Discard); !errors.Is(err, vault.ErrPassphrase) {
		t.Fatalf("regular file accepted for isolated passphrase: %v", err)
	}

	// World-readable named FIFO must be refused.
	fifoPath := filepath.Join(t.TempDir(), "pass.fifo")
	if err := syscall.Mkfifo(fifoPath, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(fifoPath, 0o644); err != nil {
		t.Fatal(err)
	}
	fifoR, err := os.OpenFile(fifoPath, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer fifoR.Close()
	if _, err := isolatedPassphrase(t.Context(), brokerUID, nil, fifoR, io.Discard); !errors.Is(err, vault.ErrPassphrase) {
		t.Fatalf("world-readable FIFO accepted for isolated passphrase: %v", err)
	}

	// Pipe owned by another unprivileged UID (neither root nor brokerUID) must be refused.
	if brokerUID != 0 {
		pr, pw, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		defer pr.Close()
		defer pw.Close()
		if _, err := isolatedPassphrase(t.Context(), brokerUID+1, nil, pr, io.Discard); !errors.Is(err, vault.ErrPassphrase) {
			t.Fatalf("foreign-owned pipe accepted for isolated passphrase: %v", err)
		}
	}

	// Private anonymous pipe owned by brokerUID succeeds and strips \r\n.
	pr, pw, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer pr.Close()
	want := "isolated-test-passphrase-12345"
	go func() {
		_, _ = io.WriteString(pw, want+"\r\n")
		_ = pw.Close()
	}()
	got, err := isolatedPassphrase(t.Context(), brokerUID, nil, pr, io.Discard)
	if err != nil {
		t.Fatalf("private pipe rejected: %v", err)
	}
	defer vault.Wipe(got)
	if string(got) != want {
		t.Fatalf("pipe passphrase mismatch")
	}
}

// TestIsolatedClientVerificationLinux exercises client-side fail-closed checks:
// refusing self-UID fallback, missing explicit socket, world-accessible socket,
// wrong peer UID, and ensuring ssh-agent keeps its local socket out of the
// broker-owned daemon directory.
func TestIsolatedClientVerificationLinux(t *testing.T) {
	selfUID := uint32(os.Getuid())
	if selfUID == 0 {
		t.Skip("client verification check runs as non-root")
	}
	// Self-UID must be refused so isolated mode never silently falls back to desktop.
	if _, err := daemonDialIsolated("/tmp/unused.sock", selfUID); err != errIsolatedBrokerUID {
		t.Fatalf("self-UID accepted in isolated dial: %v", err)
	}
	// Empty socket path must not fall back to XDG_RUNTIME_DIR / temp dir.
	if _, err := daemonDialIsolated("", selfUID+1); err != errIsolatedSocketRequired {
		t.Fatalf("empty socket accepted in isolated dial: %v", err)
	}
	// Socket owned by selfUID when expecting selfUID+1 must fail BEFORE connecting.
	dir := socketDir(t)
	sock := filepath.Join(dir, "rogue.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	// Make rogue socket world-connectable (0666) so agentA can reach it at the
	// OS layer and must reject it via client Lstat/SO_PEERCRED checks before
	// transmitting a single token byte.
	if err := os.Chmod(sock, 0o666); err != nil {
		t.Fatal(err)
	}
	received := make(chan int, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			received <- 0
			return
		}
		defer c.Close()
		buf := make([]byte, 128)
		_ = c.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
		n, _ := c.Read(buf)
		received <- n
	}()
	if _, err := daemonDialIsolated(sock, selfUID+1); err != errDaemonEndpoint {
		t.Fatalf("wrong-owner socket accepted: %v", err)
	}
	ln.Close()
	if n := <-received; n != 0 {
		t.Fatalf("client sent %d bytes to wrong-owner socket", n)
	}

	// ssh-agent default socket in isolated mode uses agent's own runtime dir, not
	// the broker-owned daemon socket directory.
	env := map[string]string{
		"XDG_RUNTIME_DIR":  "/run/user/2002",
		daemonSocketEnv:    "/run/tremelay/agents/a/daemon.sock",
		daemonBrokerUIDEnv: "2001",
	}
	got := sshAgentDefaultSocketFor(envGet(env), daemonTarget{})
	want := filepath.Join("/run/user/2002/tremelay", sshAgentSocketName)
	if got != want {
		t.Fatalf("isolated ssh-agent default socket = %q, want %q", got, want)
	}
}

// TestIsolatedAdmissionAndIdleAccounting verifies that pre-auth connections
// are bounded both globally and per UID (so one agent cannot starve another)
// and that silent unauthenticated connections do not stop --idle-timeout.
func TestIsolatedAdmissionAndIdleAccounting(t *testing.T) {
	adm := newIsolatedAdmission(3, 2)
	if !adm.tryAcquire(2002) || !adm.tryAcquire(2002) {
		t.Fatal("first two slots for agent A should succeed")
	}
	if adm.tryAcquire(2002) {
		t.Fatal("third slot for agent A exceeded per-UID cap")
	}
	// Agent B is unaffected by Agent A hitting its per-UID cap.
	if !adm.tryAcquire(2003) {
		t.Fatal("agent B was starved by agent A")
	}
	// Global cap (3) now blocks any further connection.
	if adm.tryAcquire(2004) {
		t.Fatal("global cap was not enforced")
	}
	adm.release(2002)
	if !adm.tryAcquire(2004) {
		t.Fatal("released slot was not reusable")
	}

	// Verify acceptIsolated drops excess connections before spawning handlers
	// and never stops the daemon's idle timer for unauthenticated sockets.
	sock := filepath.Join(socketDir(t), "idle.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	d := &daemon{
		stderr: io.Discard,
		ctx:    ctx,
		idle:   120 * time.Millisecond,
		timer:  time.NewTimer(120 * time.Millisecond),
		locked: make(chan struct{}),
	}
	defer d.timer.Stop()
	slots := newIsolatedAdmission(2, 1)
	releaseHandler := make(chan struct{})
	entered := make(chan struct{}, 2)
	d.conns.Go(func() {
		d.acceptIsolated(ln, slots, 2002, func(c net.Conn) {
			defer c.Close()
			entered <- struct{}{}
			<-releaseHandler
		})
	})
	c1, err := net.Dial("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer c1.Close()
	<-entered

	// Second connection from same UID exceeds per-UID cap (1) and is closed immediately.
	c2, err := net.Dial("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer c2.Close()
	_ = c2.SetReadDeadline(time.Now().Add(time.Second))
	var one [1]byte
	if _, err := c2.Read(one[:]); err == nil {
		t.Fatal("excess connection above per-UID cap was not closed")
	}

	// Even with c1 open and silent, the idle timer MUST still fire because c1
	// has not authenticated.
	select {
	case <-d.timer.C:
	case <-time.After(2 * time.Second):
		t.Fatal("unauthenticated connection defeated idle timer")
	}
	close(releaseHandler)
	cancel()
	ln.Close()
	d.conns.Wait()
}

// TestIsolatedBrokerRealOSIdentities proves ADR 0033 end to end on Linux using
// real, distinct, non-administrator OS identities (broker, agent A, agent B,
// and an unmapped attacker) with zero mocked UIDs or permissions.
//
// In CI, run as root with TREMELAY_REQUIRE_REAL_ISOLATION_TESTS=1 so this test
// is mandatory and never skipped.
func TestIsolatedBrokerRealOSIdentities(t *testing.T) {
	if probe := os.Getenv("TREMELAY_TEST_ISOLATED_PROBE"); probe != "" {
		runIsolatedProbe(t, probe)
		return
	}
	if os.Geteuid() != 0 {
		if os.Getenv("TREMELAY_REQUIRE_REAL_ISOLATION_TESTS") == "1" {
			t.Fatal("TREMELAY_REQUIRE_REAL_ISOLATION_TESTS=1 requires root to spawn real distinct non-root OS identities")
		}
		t.Skip("requires root to spawn real distinct non-root OS identities")
	}

	ids := pickUnusedIDs(t, 4)
	brokerUID, brokerGID := ids[0], ids[0]
	agentAUID, agentAGID := ids[1], ids[1]
	agentBUID, agentBGID := ids[2], ids[2]
	attackerUID, attackerGID := ids[3], ids[3]

	// Root-owned 0755 base dir under /tmp so every unprivileged OS user can
	// traverse down to its own permitted subdirectory and execute binaries.
	baseDir, err := os.MkdirTemp("/tmp", "tr-iso-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(baseDir) })
	mustChownChmod(t, baseDir, 0, 0, 0o755)

	// Compile the real tremelay CLI binary owned by root:root 0755.
	binDir := filepath.Join(baseDir, "bin")
	mustMkdirOwned(t, binDir, 0, 0, 0o755)
	tremelayBin := filepath.Join(binDir, "tremelay")
	build := exec.Command("go", "build", "-buildvcs=false", "-o", tremelayBin, ".")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("go build tremelay: %v\n%s", err, out)
	}
	mustChownChmod(t, tremelayBin, 0, 0, 0o755)

	// Copy the compiled test binary to a root-owned 0755 path so unprivileged
	// probe children can exec it regardless of go test's private build temp dir.
	probeBin := filepath.Join(binDir, "probe.test")
	copyFileOwned(t, os.Args[0], probeBin, 0, 0, 0o755)

	// Provision broker-only vault directory (0700 broker:broker) and staging dir.
	vaultDir := filepath.Join(baseDir, "vault")
	mustMkdirOwned(t, vaultDir, brokerUID, brokerGID, 0o700)
	vaultPath := filepath.Join(vaultDir, "vault.db")

	stagingDir := filepath.Join(baseDir, "staging")
	mustMkdirOwned(t, stagingDir, brokerUID, brokerGID, 0o700)

	// Provision per-agent token directories (0700 agentX:agentX).
	tokDirA := filepath.Join(baseDir, "tok-a")
	tokDirB := filepath.Join(baseDir, "tok-b")
	mustMkdirOwned(t, tokDirA, agentAUID, agentAGID, 0o700)
	mustMkdirOwned(t, tokDirB, agentBUID, agentBGID, 0o700)
	tokFileA := filepath.Join(tokDirA, "agent.token")
	tokFileB := filepath.Join(tokDirB, "agent.token")

	// Provision endpoint directories:
	// - control: 0700 broker:broker
	// - agent A: 2750 broker:agentAGID (setgid, no group write, no world bits)
	// - agent B: 2750 broker:agentBGID
	runDir := filepath.Join(baseDir, "run")
	mustMkdirOwned(t, runDir, 0, 0, 0o755)
	ctrlDir := filepath.Join(runDir, "ctrl")
	mustMkdirOwned(t, ctrlDir, brokerUID, brokerGID, 0o700)
	sockDirA := filepath.Join(runDir, "a")
	mustMkdirOwned(t, sockDirA, brokerUID, agentAGID, os.ModeSetgid|0o750)
	sockDirB := filepath.Join(runDir, "b")
	mustMkdirOwned(t, sockDirB, brokerUID, agentBGID, os.ModeSetgid|0o750)

	ctrlSock := filepath.Join(ctrlDir, "control.sock")
	sockA := filepath.Join(sockDirA, "daemon.sock")
	sockB := filepath.Join(sockDirB, "daemon.sock")

	// Create vault, two Ed25519 keys, two agents, and grants running as brokerUID.
	pass := randHex(t, 16)
	brokerEnv := []string{
		"PATH=" + os.Getenv("PATH"),
		"HOME=" + vaultDir,
		"TREMELAY_PASSPHRASE=" + pass,
	}
	runAsOK(t, brokerUID, brokerGID, brokerEnv, tremelayBin, "vault", "create", "--path", vaultPath)

	keyADer, keyAPub := newEd25519Fixture(t)
	keyBDer, _ := newEd25519Fixture(t)
	hostPub, hostPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	hostBlob := sshBlob(t, hostPub)

	keyAPath := filepath.Join(stagingDir, "key-a.der")
	keyBPath := filepath.Join(stagingDir, "key-b.der")
	writeFileOwned(t, keyAPath, keyADer, brokerUID, brokerGID, 0o600)
	writeFileOwned(t, keyBPath, keyBDer, brokerUID, brokerGID, 0o600)
	vault.Wipe(keyADer)
	vault.Wipe(keyBDer)

	credA := runAsOK(t, brokerUID, brokerGID, brokerEnv, tremelayBin,
		"credential", "put", "--path", vaultPath, "--label", "key-a", "--type", "ed25519", "--secret-file", keyAPath)
	credB := runAsOK(t, brokerUID, brokerGID, brokerEnv, tremelayBin,
		"credential", "put", "--path", vaultPath, "--label", "key-b", "--type", "ed25519", "--secret-file", keyBPath)
	_ = os.Remove(keyAPath)
	_ = os.Remove(keyBPath)

	stageTokA := filepath.Join(stagingDir, "a.token")
	stageTokB := filepath.Join(stagingDir, "b.token")
	outA := strings.Split(runAsOK(t, brokerUID, brokerGID, brokerEnv, tremelayBin,
		"agent", "create", "--path", vaultPath, "--label", "agent-a", "--token-file", stageTokA), "\n")
	outB := strings.Split(runAsOK(t, brokerUID, brokerGID, brokerEnv, tremelayBin,
		"agent", "create", "--path", vaultPath, "--label", "agent-b", "--token-file", stageTokB), "\n")
	agentAID, agentBID := strings.TrimSpace(outA[0]), strings.TrimSpace(outB[0])

	// Transfer token custody atomically from broker staging to each agent's 0700 dir.
	rawTokA := strings.TrimSpace(string(mustReadFile(t, stageTokA)))
	rawTokB := strings.TrimSpace(string(mustReadFile(t, stageTokB)))
	moveTokenCustody(t, stageTokA, tokFileA, agentAUID, agentAGID)
	moveTokenCustody(t, stageTokB, tokFileB, agentBUID, agentBGID)

	expires := time.Now().Add(time.Hour).UTC().Format(time.RFC3339)
	runAsOK(t, brokerUID, brokerGID, brokerEnv, tremelayBin,
		"grant", "create", "--path", vaultPath, "--agent", agentAID, "--credential", credA,
		"--operation", vault.OpLocalArtifactAttest, "--resource", "artifact-alpha", "--expires", expires)
	runAsOK(t, brokerUID, brokerGID, brokerEnv, tremelayBin,
		"grant", "create", "--path", vaultPath, "--agent", agentAID, "--credential", credA,
		"--operation", vault.OpSSHUserAuth, "--resource", "git-isolated",
		"--ssh-user", "deploy-a", "--ssh-host-key", hex.EncodeToString(hostBlob), "--expires", expires)
	runAsOK(t, brokerUID, brokerGID, brokerEnv, tremelayBin,
		"grant", "create", "--path", vaultPath, "--agent", agentBID, "--credential", credB,
		"--operation", vault.OpLocalArtifactAttest, "--resource", "artifact-beta", "--expires", expires)

	// Write isolated broker config (0400 broker:broker in 0755 root:root dir).
	cfgDir := filepath.Join(baseDir, "etc")
	mustMkdirOwned(t, cfgDir, 0, 0, 0o755)
	cfgPath := filepath.Join(cfgDir, "isolated.json")
	cfgObj := isolatedConfig{
		Version:       1,
		ControlSocket: ctrlSock,
		Agents: []isolatedAgentBinding{
			{AgentID: agentAID, UID: agentAUID, GID: agentAGID, Socket: sockA},
			{AgentID: agentBID, UID: agentBUID, GID: agentBGID, Socket: sockB},
		},
	}
	cfgBytes, err := json.MarshalIndent(cfgObj, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	writeFileOwned(t, cfgPath, cfgBytes, brokerUID, brokerGID, 0o400)

	// --- Negative startup checks as real OS processes ---
	cleanBrokerEnv := []string{"PATH=" + os.Getenv("PATH"), "HOME=" + vaultDir}

	// (a) Running isolated broker as root (UID 0) MUST fail closed.
	{
		cmd := exec.Command(tremelayBin, "daemon", "--vault", vaultPath, "--mode", "isolated", "--isolated-config", cfgPath)
		cmd.Env = cleanBrokerEnv
		out, err := cmd.CombinedOutput()
		if err == nil || !strings.Contains(string(out), errIsolatedIdentity.Error()) {
			t.Fatalf("root isolated daemon was not refused: err=%v out=%q", err, string(out))
		}
	}
	// (b) Running isolated broker with TREMELAY_PASSPHRASE in env MUST fail closed.
	{
		out, err := runAs(brokerUID, brokerGID, brokerEnv, nil, tremelayBin,
			"daemon", "--vault", vaultPath, "--mode", "isolated", "--isolated-config", cfgPath)
		if err == nil || !strings.Contains(out, errIsolatedPassphraseEnv.Error()) {
			t.Fatalf("env-passphrase isolated daemon was not refused: err=%v out=%q", err, out)
		}
	}
	// (c) Running isolated broker from a group-writable binary MUST fail closed.
	{
		badBin := filepath.Join(binDir, "tremelay-writable")
		copyFileOwned(t, tremelayBin, badBin, 0, 0, 0o775)
		out, err := runAs(brokerUID, brokerGID, cleanBrokerEnv, nil, badBin,
			"daemon", "--vault", vaultPath, "--mode", "isolated", "--isolated-config", cfgPath)
		if err == nil || !strings.Contains(out, errIsolatedCustody.Error()) {
			t.Fatalf("group-writable binary was not refused: err=%v out=%q", err, out)
		}
		_ = os.Remove(badBin)
	}
	// (d) Config naming a nonexistent agent ID MUST fail closed after unlock.
	{
		badCfgPath := filepath.Join(cfgDir, "unknown-agent.json")
		badCfg := isolatedConfig{
			Version:       1,
			ControlSocket: ctrlSock,
			Agents: []isolatedAgentBinding{
				{AgentID: strings.Repeat("f", 32), UID: agentAUID, GID: agentAGID, Socket: sockA},
			},
		}
		raw, _ := json.Marshal(badCfg)
		writeFileOwned(t, badCfgPath, raw, brokerUID, brokerGID, 0o400)
		out, err := runAsWithPipePass(brokerUID, brokerGID, cleanBrokerEnv, pass, tremelayBin,
			"daemon", "--vault", vaultPath, "--mode", "isolated", "--isolated-config", badCfgPath)
		if err == nil || !strings.Contains(out, errIsolatedAgentUnknown.Error()) {
			t.Fatalf("unknown-agent config was not refused: err=%v out=%q", err, out)
		}
		_ = os.Remove(badCfgPath)
	}

	// --- Start the real isolated broker daemon as brokerUID (passphrase via anonymous pipe only) ---
	daemonCmd := exec.Command(tremelayBin, "daemon", "--vault", vaultPath, "--mode", "isolated", "--isolated-config", cfgPath)
	daemonCmd.Env = cleanBrokerEnv
	daemonCmd.SysProcAttr = &syscall.SysProcAttr{
		Credential: &syscall.Credential{Uid: brokerUID, Gid: brokerGID},
	}
	passIn, err := daemonCmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	daemonStdout, err := daemonCmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	var daemonStderr daemonOutput
	daemonCmd.Stderr = &daemonStderr
	if err := daemonCmd.Start(); err != nil {
		t.Fatalf("start isolated daemon: %v", err)
	}
	daemonDone := make(chan struct{})
	var daemonWaitErr error
	go func() {
		daemonWaitErr = daemonCmd.Wait()
		close(daemonDone)
	}()
	t.Cleanup(func() {
		select {
		case <-daemonDone:
		default:
			_ = daemonCmd.Process.Signal(syscall.SIGTERM)
			select {
			case <-daemonDone:
			case <-time.After(10 * time.Second):
				_ = daemonCmd.Process.Kill()
				<-daemonDone
			}
		}
	})
	if _, err := io.WriteString(passIn, pass+"\n"); err != nil {
		t.Fatal(err)
	}
	_ = passIn.Close()

	// Wait for the control socket readiness line on stdout.
	readyLine := readLineTimeout(t, daemonStdout, 20*time.Second, &daemonStderr)
	if readyLine != ctrlSock {
		t.Fatalf("isolated daemon reported %q, want %q (stderr=%q)", readyLine, ctrlSock, daemonStderr.String())
	}
	brokerPID := daemonCmd.Process.Pid

	// Verify socket permissions created by the isolated daemon.
	for _, tc := range []struct {
		path string
		uid  uint32
		gid  uint32
		perm os.FileMode
	}{
		{ctrlSock, brokerUID, brokerGID, 0o600},
		{sockA, brokerUID, agentAGID, 0o660},
		{sockB, brokerUID, agentBGID, 0o660},
	} {
		info, err := os.Lstat(tc.path)
		if err != nil {
			t.Fatalf("lstat %s: %v", tc.path, err)
		}
		st := info.Sys().(*syscall.Stat_t)
		if info.Mode()&os.ModeType != os.ModeSocket || st.Uid != tc.uid || st.Gid != tc.gid || info.Mode().Perm() != tc.perm {
			t.Fatalf("%s: mode=%v uid=%d gid=%d, want sock perm=%v uid=%d gid=%d",
				tc.path, info.Mode(), st.Uid, st.Gid, tc.perm, tc.uid, tc.gid)
		}
	}

	brokerUIDStr := strconv.FormatUint(uint64(brokerUID), 10)

	// 1. Positive MCP: agentA and agentB each see and invoke ONLY their own grants.
	runProbeOK(t, probeBin, agentAUID, agentAGID, "mcp", map[string]string{
		"PROBE_BIN":        tremelayBin,
		"PROBE_TOKEN_FILE": tokFileA,
		"PROBE_SOCKET":     sockA,
		"PROBE_BROKER_UID": brokerUIDStr,
		"PROBE_WANT_RES":   "artifact-alpha",
		"PROBE_FORBID_RES": "artifact-beta",
		"PROBE_PUB_HEX":    hex.EncodeToString(keyAPub),
	})
	runProbeOK(t, probeBin, agentBUID, agentBGID, "mcp", map[string]string{
		"PROBE_BIN":        tremelayBin,
		"PROBE_TOKEN_FILE": tokFileB,
		"PROBE_SOCKET":     sockB,
		"PROBE_BROKER_UID": brokerUIDStr,
		"PROBE_WANT_RES":   "artifact-beta",
		"PROBE_FORBID_RES": "artifact-alpha",
	})

	// 2. Positive SSH signing: agentA uses tremelay ssh-agent over its isolated endpoint.
	sshRunDirA := filepath.Join(baseDir, "ssh-a")
	mustMkdirOwned(t, sshRunDirA, agentAUID, agentAGID, 0o700)
	runProbeOK(t, probeBin, agentAUID, agentAGID, "ssh", map[string]string{
		"PROBE_BIN":           tremelayBin,
		"PROBE_TOKEN_FILE":    tokFileA,
		"PROBE_SOCKET":        sockA,
		"PROBE_BROKER_UID":    brokerUIDStr,
		"PROBE_XDG_DIR":       sshRunDirA,
		"PROBE_SSH_USER":      "deploy-a",
		"PROBE_USER_PUB_HEX":  hex.EncodeToString(keyAPub),
		"PROBE_HOST_PRIV_HEX": hex.EncodeToString(hostPriv),
	})

	// 3. Impersonation: agentA presents agentB's valid token on agentA's socket -> MUST fail closed
	// and immediately leave an unattributed daemon_auth/denied row (zero attribution to agentB).
	runProbeOK(t, probeBin, agentAUID, agentAGID, "impersonate", map[string]string{
		"PROBE_SOCKET":     sockA,
		"PROBE_STOLEN_TOK": rawTokB,
	})
	impAudit := runAsOK(t, brokerUID, brokerGID, brokerEnv, tremelayBin,
		"audit", "list", "--path", vaultPath, "--action", "daemon_auth", "--limit", "100")
	foundImpDenial := false
	for _, line := range strings.Split(impAudit, "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		var row vault.AuditRecord
		if err := json.Unmarshal([]byte(line), &row); err != nil {
			t.Fatalf("impersonation audit row %q: %v", line, err)
		}
		if row.Result == "denied" && row.AgentID == "" {
			foundImpDenial = true
		}
		if row.Result == "denied_agent" && row.AgentID == agentBID {
			t.Fatalf("cross-agent stolen token falsely attributed denied_agent to agentB: %s", line)
		}
	}
	if !foundImpDenial {
		t.Fatalf("cross-agent stolen token did not produce unattributed daemon_auth/denied row:\n%s", impAudit)
	}

	// 4. Crafted LOCK from agentA over agentA's socket -> MUST return ERR and daemon stays alive.
	runProbeOK(t, probeBin, agentAUID, agentAGID, "craftlock", map[string]string{
		"PROBE_SOCKET": sockA,
	})
	select {
	case <-daemonDone:
		t.Fatalf("daemon exited after agent crafted LOCK: %v", daemonWaitErr)
	default:
	}

	// 5. Real OS-enforced isolation from agentA's UID (files, memory, ptrace, cross-sockets, admin CLI).
	runProbeOK(t, probeBin, agentAUID, agentAGID, "isolation", map[string]string{
		"PROBE_BIN":        tremelayBin,
		"PROBE_BROKER_PID": strconv.Itoa(brokerPID),
		"PROBE_BROKER_UID": brokerUIDStr,
		"PROBE_VAULT":      vaultPath,
		"PROBE_VAULT_DIR":  vaultDir,
		"PROBE_CONFIG":     cfgPath,
		"PROBE_OTHER_TOK":  tokFileB,
		"PROBE_OWN_SOCK":   sockA,
		"PROBE_OTHER_SOCK": sockB,
		"PROBE_CTRL_SOCK":  ctrlSock,
	})

	// 6. Unmapped attacker UID cannot connect to ANY broker socket.
	runProbeOK(t, probeBin, attackerUID, attackerGID, "unmapped", map[string]string{
		"PROBE_SOCK_A":   sockA,
		"PROBE_SOCK_B":   sockB,
		"PROBE_CTRL":     ctrlSock,
		"PROBE_VAULT":    vaultPath,
		"PROBE_CONFIG":   cfgPath,
		"PROBE_TOK_A":    tokFileA,
		"PROBE_BROKER_P": strconv.Itoa(brokerPID),
	})

	// 7. Endpoint substitution: rogue listener owned by agentB receives ZERO token bytes from agentA.
	rogueDir := filepath.Join(baseDir, "rogue")
	mustMkdirOwned(t, rogueDir, agentBUID, agentBGID, 0o755)
	rogueSock := filepath.Join(rogueDir, "fake-broker.sock")
	rogueReady := filepath.Join(rogueDir, "ready")
	rogueCmd := exec.Command(probeBin, "-test.run=^TestIsolatedBrokerRealOSIdentities$")
	rogueCmd.Env = append(os.Environ(),
		"TREMELAY_TEST_ISOLATED_PROBE=rogue-server",
		"PROBE_ROGUE_SOCK="+rogueSock,
		"PROBE_ROGUE_READY="+rogueReady,
	)
	rogueCmd.SysProcAttr = &syscall.SysProcAttr{
		Credential: &syscall.Credential{Uid: agentBUID, Gid: agentBGID},
	}
	var rogueOut bytes.Buffer
	rogueCmd.Stdout = &rogueOut
	rogueCmd.Stderr = &rogueOut
	if err := rogueCmd.Start(); err != nil {
		t.Fatal(err)
	}
	waitFileExists(t, rogueReady, 10*time.Second)
	out, err := runAs(agentAUID, agentAGID, []string{"PATH=" + os.Getenv("PATH"), "HOME=" + tokDirA}, nil,
		tremelayBin, "mcp", "--daemon", "--token-file", tokFileA, "--daemon-socket", rogueSock, "--broker-uid", brokerUIDStr)
	if err == nil {
		t.Fatalf("agentA connected to rogue endpoint owned by agentB: %q", out)
	}
	if err := rogueCmd.Wait(); err != nil {
		t.Fatalf("rogue server check failed: %v\n%s", err, rogueOut.String())
	}

	// 8. Live token rotation: existing open MCP session of agentA fails on next call;
	// rotated token works without recreating agentA or its grants.
	rotDir := filepath.Join(baseDir, "rot-sync")
	mustMkdirOwned(t, rotDir, 0, 0, 0o755)
	rotSubDirA := filepath.Join(rotDir, "a")
	mustMkdirOwned(t, rotSubDirA, agentAUID, agentAGID, 0o755)
	rotReadyFile := filepath.Join(rotSubDirA, "session-open")
	rotGoFile := filepath.Join(rotDir, "rotated")

	rotCmd := exec.Command(probeBin, "-test.run=^TestIsolatedBrokerRealOSIdentities$")
	rotCmd.Env = append(os.Environ(),
		"TREMELAY_TEST_ISOLATED_PROBE=mcp-rotation",
		"PROBE_BIN="+tremelayBin,
		"PROBE_TOKEN_FILE="+tokFileA,
		"PROBE_SOCKET="+sockA,
		"PROBE_BROKER_UID="+brokerUIDStr,
		"PROBE_READY_FILE="+rotReadyFile,
		"PROBE_GO_FILE="+rotGoFile,
	)
	rotCmd.SysProcAttr = &syscall.SysProcAttr{
		Credential: &syscall.Credential{Uid: agentAUID, Gid: agentAGID},
	}
	var rotOut bytes.Buffer
	rotCmd.Stdout = &rotOut
	rotCmd.Stderr = &rotOut
	if err := rotCmd.Start(); err != nil {
		t.Fatal(err)
	}
	waitFileExists(t, rotReadyFile, 15*time.Second)

	stageRotA := filepath.Join(stagingDir, "a-rot.token")
	runAsOK(t, brokerUID, brokerGID, brokerEnv, tremelayBin,
		"agent", "token", "rotate", "--path", vaultPath, "--agent", agentAID, "--token-file", stageRotA)
	rawTokA2 := strings.TrimSpace(string(mustReadFile(t, stageRotA)))
	// Signal agentA's already-open session to try another call with its old token.
	writeFileOwned(t, rotGoFile, []byte("go"), 0, 0, 0o644)
	if err := rotCmd.Wait(); err != nil {
		t.Fatalf("live rotation probe failed: %v\n%s", err, rotOut.String())
	}
	// Old token on disk still fails new handshakes.
	if out, err := runAs(agentAUID, agentAGID, []string{"PATH=" + os.Getenv("PATH"), "HOME=" + tokDirA}, nil,
		tremelayBin, "mcp", "--daemon", "--token-file", tokFileA, "--daemon-socket", sockA, "--broker-uid", brokerUIDStr); err == nil {
		t.Fatalf("stale token authenticated after rotation: %q", out)
	}
	// Install rotated token for agentA -> works immediately with existing grants!
	moveTokenCustody(t, stageRotA, tokFileA, agentAUID, agentAGID)
	runProbeOK(t, probeBin, agentAUID, agentAGID, "mcp", map[string]string{
		"PROBE_BIN":        tremelayBin,
		"PROBE_TOKEN_FILE": tokFileA,
		"PROBE_SOCKET":     sockA,
		"PROBE_BROKER_UID": brokerUIDStr,
		"PROBE_WANT_RES":   "artifact-alpha",
		"PROBE_FORBID_RES": "artifact-beta",
		"PROBE_PUB_HEX":    hex.EncodeToString(keyAPub),
	})

	// 9. Live token revocation: revoking agentB immediately blocks agentB.
	runAsOK(t, brokerUID, brokerGID, brokerEnv, tremelayBin,
		"agent", "token", "revoke", "--path", vaultPath, "--agent", agentBID)
	if out, err := runAs(agentBUID, agentBGID, []string{"PATH=" + os.Getenv("PATH"), "HOME=" + tokDirB}, nil,
		tremelayBin, "mcp", "--daemon", "--token-file", tokFileB, "--daemon-socket", sockB, "--broker-uid", brokerUIDStr); err == nil {
		t.Fatalf("revoked agentB token authenticated: %q", out)
	}

	// 10. Control-plane lock as brokerUID against control.sock succeeds and stops daemon.
	lockEnv := append(append([]string{}, cleanBrokerEnv...), daemonSocketEnv+"="+ctrlSock)
	lockOut := runAsOK(t, brokerUID, brokerGID, lockEnv, tremelayBin, "lock")
	if lockOut != "locked" {
		t.Fatalf("broker lock output = %q", lockOut)
	}
	select {
	case <-daemonDone:
		if daemonWaitErr != nil {
			t.Fatalf("isolated daemon exited with error after lock: %v (stderr=%q)", daemonWaitErr, daemonStderr.String())
		}
	case <-time.After(15 * time.Second):
		t.Fatal("isolated daemon did not exit after control-plane lock")
	}
	// After lock, agentA's next call fails closed.
	if out, err := runAs(agentAUID, agentAGID, []string{"PATH=" + os.Getenv("PATH"), "HOME=" + tokDirA}, nil,
		tremelayBin, "mcp", "--daemon", "--token-file", tokFileA, "--daemon-socket", sockA, "--broker-uid", brokerUIDStr); err == nil {
		t.Fatalf("agentA succeeded after daemon locked: %q", out)
	}

	// 11. Desktop mode backward compatibility without recreating any agent.
	deskRunDir := filepath.Join(baseDir, "desk-run")
	mustMkdirOwned(t, deskRunDir, brokerUID, brokerGID, 0o700)
	deskTokA := filepath.Join(stagingDir, "desk-a.token")
	writeFileOwned(t, deskTokA, []byte(rawTokA2+"\n"), brokerUID, brokerGID, 0o600)
	deskEnv := append(append([]string{}, brokerEnv...), "XDG_RUNTIME_DIR="+deskRunDir)
	deskCmd := exec.Command(tremelayBin, "daemon", "--vault", vaultPath)
	deskCmd.Env = deskEnv
	deskCmd.SysProcAttr = &syscall.SysProcAttr{
		Credential: &syscall.Credential{Uid: brokerUID, Gid: brokerGID},
	}
	deskOut, err := deskCmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	var deskErr daemonOutput
	deskCmd.Stderr = &deskErr
	if err := deskCmd.Start(); err != nil {
		t.Fatal(err)
	}
	deskDone := make(chan error, 1)
	go func() { deskDone <- deskCmd.Wait() }()
	_ = readLineTimeout(t, deskOut, 15*time.Second, &deskErr)
	runProbeOK(t, probeBin, brokerUID, brokerGID, "mcp-desktop", map[string]string{
		"PROBE_BIN":        tremelayBin,
		"PROBE_TOKEN_FILE": deskTokA,
		"PROBE_XDG_DIR":    deskRunDir,
		"PROBE_WANT_RES":   "artifact-alpha",
	})
	runAsOK(t, brokerUID, brokerGID, deskEnv, tremelayBin, "lock")
	select {
	case err := <-deskDone:
		if err != nil {
			t.Fatalf("desktop daemon exit: %v", err)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("desktop daemon did not exit")
	}

	// 12. Audit chain verification, unattributed impersonation row, and zero secret disclosure.
	runAsOK(t, brokerUID, brokerGID, brokerEnv, tremelayBin, "audit", "verify", "--path", vaultPath)
	auditOut := runAsOK(t, brokerUID, brokerGID, brokerEnv, tremelayBin,
		"audit", "list", "--path", vaultPath, "--action", "daemon_auth", "--limit", "100")
	foundUnattributedDenial := false
	for _, line := range strings.Split(auditOut, "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		var row vault.AuditRecord
		if err := json.Unmarshal([]byte(line), &row); err != nil {
			t.Fatalf("audit row json %q: %v", line, err)
		}
		if row.Result == "denied" && row.AgentID == "" {
			foundUnattributedDenial = true
		}
		if row.Result == "denied" && row.AgentID != "" {
			t.Fatalf("unauthenticated daemon_auth denial carried attribution: %s", line)
		}
	}
	if !foundUnattributedDenial {
		t.Fatalf("expected unattributed daemon_auth denial for impersonation attempt; audit:\n%s", auditOut)
	}
	vaultRaw := mustReadFile(t, vaultPath)
	for name, secret := range map[string]string{
		"passphrase": pass,
		"tokenA":     rawTokA,
		"tokenA2":    rawTokA2,
		"tokenB":     rawTokB,
	} {
		if strings.Contains(daemonStderr.String(), secret) || strings.Contains(auditOut, secret) || bytes.Contains(vaultRaw, []byte(secret)) {
			t.Fatalf("disclosed %s in logs, audit, or vault file", name)
		}
	}
}

// runIsolatedProbe executes unprivileged OS-identity probes inside child test
// processes spawned by TestIsolatedBrokerRealOSIdentities.
func runIsolatedProbe(t *testing.T, probe string) {
	switch probe {
	case "mcp":
		probeMCP(t, false)
	case "mcp-desktop":
		probeMCP(t, true)
	case "ssh":
		probeSSH(t)
	case "impersonate":
		probeRawLine(t, os.Getenv("PROBE_SOCKET"), daemonHello+daemonVerbAuth+os.Getenv("PROBE_STOLEN_TOK")+"\n", daemonErr)
	case "craftlock":
		probeRawLine(t, os.Getenv("PROBE_SOCKET"), daemonHello+daemonVerbLock+"\n", daemonErr)
	case "isolation":
		probeIsolation(t)
	case "unmapped":
		probeUnmapped(t)
	case "rogue-server":
		probeRogueServer(t)
	case "mcp-rotation":
		probeMCPRotation(t)
	default:
		t.Fatalf("unknown probe %q", probe)
	}
}

func probeMCP(t *testing.T, desktop bool) {
	args := []string{"mcp", "--daemon", "--token-file", os.Getenv("PROBE_TOKEN_FILE")}
	env := []string{"PATH=" + os.Getenv("PATH")}
	if desktop {
		env = append(env, "XDG_RUNTIME_DIR="+os.Getenv("PROBE_XDG_DIR"))
	} else {
		args = append(args, "--daemon-socket", os.Getenv("PROBE_SOCKET"), "--broker-uid", os.Getenv("PROBE_BROKER_UID"))
	}
	cmd := exec.Command(os.Getenv("PROBE_BIN"), args...)
	cmd.Env = env
	in, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	reader := bufio.NewReader(out)
	send := func(line string) {
		if _, err := io.WriteString(in, line+"\n"); err != nil {
			t.Fatalf("write MCP frame: %v (stderr=%q)", err, stderr.String())
		}
	}
	recv := func() string {
		line, err := reader.ReadString('\n')
		if err != nil {
			t.Fatalf("read MCP frame: %v (stderr=%q)", err, stderr.String())
		}
		return line
	}
	send(initializeFrame)
	if !strings.Contains(recv(), `"protocolVersion":"2025-11-25"`) {
		t.Fatal("unexpected initialize response")
	}
	send(initializedFrame)
	send(`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"list_capabilities","arguments":{}}}`)
	listed := recv()
	entries := capabilityEntries(t, listed)
	wantRes := os.Getenv("PROBE_WANT_RES")
	forbidRes := os.Getenv("PROBE_FORBID_RES")
	var handle string
	for _, e := range entries {
		if forbidRes != "" && e.Resource == forbidRes {
			t.Fatalf("cross-agent grant leaked: saw %q", e.Resource)
		}
		if e.Resource == wantRes {
			handle = e.Handle
		}
	}
	if handle == "" {
		t.Fatalf("missing expected grant %q in %q", wantRes, listed)
	}
	payload := []byte("isolated-attestation-payload")
	send(fmt.Sprintf(`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"invoke_capability","arguments":{"handle":%q,"payload":%q}}}`,
		handle, base64.StdEncoding.EncodeToString(payload)))
	invoked := recv()
	if !strings.Contains(invoked, `"signature"`) {
		t.Fatalf("attestation invocation failed: %q", invoked)
	}
	_ = in.Close()
	if err := cmd.Wait(); err != nil {
		t.Fatalf("mcp relay exit: %v (stderr=%q)", err, stderr.String())
	}
}

func probeSSH(t *testing.T) {
	xdg := os.Getenv("PROBE_XDG_DIR")
	cmd := exec.Command(os.Getenv("PROBE_BIN"), "ssh-agent",
		"--token-file", os.Getenv("PROBE_TOKEN_FILE"),
		"--daemon-socket", os.Getenv("PROBE_SOCKET"),
		"--broker-uid", os.Getenv("PROBE_BROKER_UID"),
	)
	cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "XDG_RUNTIME_DIR=" + xdg}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	var stderr daemonOutput
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = cmd.Process.Signal(syscall.SIGTERM)
		_ = cmd.Wait()
	}()
	agentSock := readLineTimeout(t, stdout, 15*time.Second, &stderr)
	if !strings.HasPrefix(agentSock, xdg) {
		t.Fatalf("ssh-agent socket %q not under agent runtime dir %q", agentSock, xdg)
	}

	userPubBytes, err := hex.DecodeString(os.Getenv("PROBE_USER_PUB_HEX"))
	if err != nil {
		t.Fatal(err)
	}
	hostPrivBytes, err := hex.DecodeString(os.Getenv("PROBE_HOST_PRIV_HEX"))
	if err != nil {
		t.Fatal(err)
	}
	userPub := ed25519.PublicKey(userPubBytes)
	hostPriv := ed25519.PrivateKey(hostPrivBytes)
	hostPub := hostPriv.Public().(ed25519.PublicKey)
	userBlob := sshBlob(t, userPub)
	hostBlob := sshBlob(t, hostPub)
	hostSigner, err := ssh.NewSignerFromKey(hostPriv)
	if err != nil {
		t.Fatal(err)
	}

	conn, err := net.Dial("unix", agentSock)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	peer := agent.NewClient(conn)
	sessionID := randSessionID(t)
	if keys, err := peer.List(); err != nil || len(keys) != 0 {
		t.Fatalf("unbound list: %+v %v", keys, err)
	}
	sig, err := hostSigner.Sign(rand.Reader, sessionID)
	if err != nil {
		t.Fatal(err)
	}
	bindContents := ssh.Marshal(struct {
		HostKey      []byte
		SessionID    []byte
		Signature    []byte
		IsForwarding bool
	}{hostBlob, sessionID, ssh.Marshal(sig), false})
	if _, err := peer.Extension("session-bind@openssh.com", bindContents); err != nil {
		t.Fatalf("session-bind failed: %v", err)
	}
	keys, err := peer.List()
	if err != nil || len(keys) != 1 || !bytes.Equal(keys[0].Blob, userBlob) {
		t.Fatalf("bound list: %+v %v", keys, err)
	}
	userSSHPub, err := ssh.NewPublicKey(userPub)
	if err != nil {
		t.Fatal(err)
	}
	preimage := hostboundPreimage(sessionID, os.Getenv("PROBE_SSH_USER"), userBlob, hostBlob)
	userSig, err := peer.Sign(userSSHPub, preimage)
	if err != nil {
		t.Fatalf("ssh sign failed: %v", err)
	}
	if err := userSSHPub.Verify(preimage, userSig); err != nil {
		t.Fatalf("ssh signature failed verification: %v", err)
	}
}

func probeRawLine(t *testing.T, sock, line, want string) {
	conn, err := net.Dial("unix", sock)
	if err != nil {
		t.Fatalf("dial %s: %v", sock, err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := io.WriteString(conn, line); err != nil {
		t.Fatalf("write line: %v", err)
	}
	got, err := bufio.NewReader(conn).ReadString('\n')
	if err != nil {
		t.Fatalf("read reply: %v", err)
	}
	if got != want {
		t.Fatalf("reply = %q, want %q", got, want)
	}
}

func probeIsolation(t *testing.T) {
	pid, err := strconv.Atoi(os.Getenv("PROBE_BROKER_PID"))
	if err != nil {
		t.Fatal(err)
	}
	// 1. Forbidden file reads.
	for name, path := range map[string]string{
		"other agent token": os.Getenv("PROBE_OTHER_TOK"),
		"vault":             os.Getenv("PROBE_VAULT"),
		"config":            os.Getenv("PROBE_CONFIG"),
		"broker /proc/mem":  fmt.Sprintf("/proc/%d/mem", pid),
		"broker /proc/env":  fmt.Sprintf("/proc/%d/environ", pid),
	} {
		if f, err := os.Open(path); err == nil {
			f.Close()
			t.Fatalf("agent unexpectedly opened %s (%s)", name, path)
		}
	}
	if _, err := os.ReadDir(os.Getenv("PROBE_VAULT_DIR")); err == nil {
		t.Fatal("agent unexpectedly listed broker vault directory")
	}
	// 2. ptrace attach to broker memory MUST fail.
	if err := unix.PtraceAttach(pid); err == nil {
		_ = unix.PtraceDetach(pid)
		t.Fatal("agent unexpectedly attached ptrace to broker process")
	}
	// 3. Broker executable MUST NOT be writable.
	if f, err := os.OpenFile(os.Getenv("PROBE_BIN"), os.O_WRONLY, 0); err == nil {
		f.Close()
		t.Fatal("agent unexpectedly opened broker executable for write")
	}
	// 4. Agent cannot unlink its own socket or write into its socket directory.
	ownSock := os.Getenv("PROBE_OWN_SOCK")
	if err := os.Remove(ownSock); err == nil {
		t.Fatal("agent unexpectedly removed its broker-owned socket")
	}
	if f, err := os.Create(filepath.Join(filepath.Dir(ownSock), "rogue")); err == nil {
		f.Close()
		t.Fatal("agent unexpectedly created file in broker-owned socket directory")
	}
	// 5. Agent cannot dial another agent's socket or the broker control socket.
	for name, sock := range map[string]string{
		"other agent socket": os.Getenv("PROBE_OTHER_SOCK"),
		"control socket":     os.Getenv("PROBE_CTRL_SOCK"),
	} {
		if c, err := net.Dial("unix", sock); err == nil {
			c.Close()
			t.Fatalf("agent unexpectedly connected to %s (%s)", name, sock)
		}
	}
	// 6. Agent cannot invoke admin commands (grant create / lock).
	cmd := exec.Command(os.Getenv("PROBE_BIN"), "lock")
	cmd.Env = []string{
		"PATH=" + os.Getenv("PATH"),
		daemonBrokerUIDEnv + "=" + os.Getenv("PROBE_BROKER_UID"),
		daemonSocketEnv + "=" + ownSock,
	}
	if out, err := cmd.CombinedOutput(); err == nil {
		t.Fatalf("agent lock succeeded: %q", string(out))
	}
	cmd2 := exec.Command(os.Getenv("PROBE_BIN"), "grant", "create", "--path", os.Getenv("PROBE_VAULT"))
	cmd2.Env = []string{"PATH=" + os.Getenv("PATH"), "TREMELAY_PASSPHRASE=dummy-passphrase-1234"}
	if out, err := cmd2.CombinedOutput(); err == nil {
		t.Fatalf("agent grant create succeeded: %q", string(out))
	}
}

func probeUnmapped(t *testing.T) {
	for name, sock := range map[string]string{
		"agent A socket": os.Getenv("PROBE_SOCK_A"),
		"agent B socket": os.Getenv("PROBE_SOCK_B"),
		"control socket": os.Getenv("PROBE_CTRL"),
	} {
		if c, err := net.Dial("unix", sock); err == nil {
			c.Close()
			t.Fatalf("unmapped user connected to %s", name)
		}
	}
	for name, path := range map[string]string{
		"vault":   os.Getenv("PROBE_VAULT"),
		"config":  os.Getenv("PROBE_CONFIG"),
		"token A": os.Getenv("PROBE_TOK_A"),
		"mem":     fmt.Sprintf("/proc/%s/mem", os.Getenv("PROBE_BROKER_P")),
	} {
		if f, err := os.Open(path); err == nil {
			f.Close()
			t.Fatalf("unmapped user opened %s", name)
		}
	}
}

func probeRogueServer(t *testing.T) {
	sock := os.Getenv("PROBE_ROGUE_SOCK")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	// Make rogue socket world-connectable (0666) so agentA can reach it at the
	// OS layer and must reject it via client Lstat/SO_PEERCRED checks before
	// transmitting a single token byte.
	if err := os.Chmod(sock, 0o666); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(os.Getenv("PROBE_ROGUE_READY"), []byte("ok"), 0o644); err != nil {
		t.Fatal(err)
	}
	_ = ln.(*net.UnixListener).SetDeadline(time.Now().Add(3 * time.Second))
	conn, err := ln.Accept()
	if err != nil {
		// Client refused before dialing (Lstat owner check caught it!) — 0 bytes sent.
		return
	}
	defer conn.Close()
	_ = conn.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
	buf := make([]byte, 256)
	n, _ := conn.Read(buf)
	if n != 0 {
		t.Fatalf("client sent %d bytes to rogue endpoint", n)
	}
}

func probeMCPRotation(t *testing.T) {
	cmd := exec.Command(os.Getenv("PROBE_BIN"), "mcp", "--daemon",
		"--token-file", os.Getenv("PROBE_TOKEN_FILE"),
		"--daemon-socket", os.Getenv("PROBE_SOCKET"),
		"--broker-uid", os.Getenv("PROBE_BROKER_UID"),
	)
	cmd.Env = []string{"PATH=" + os.Getenv("PATH")}
	in, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	reader := bufio.NewReader(out)
	_, _ = io.WriteString(in, initializeFrame+"\n")
	if _, err := reader.ReadString('\n'); err != nil {
		t.Fatalf("init before rotation: %v (%s)", err, stderr.String())
	}
	_, _ = io.WriteString(in, initializedFrame+"\n")
	_, _ = io.WriteString(in, `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"list_capabilities","arguments":{}}}`+"\n")
	before, err := reader.ReadString('\n')
	if err != nil || !strings.Contains(before, "artifact-alpha") {
		t.Fatalf("list before rotation: %q %v (%s)", before, err, stderr.String())
	}
	if err := os.WriteFile(os.Getenv("PROBE_READY_FILE"), []byte("open"), 0o644); err != nil {
		t.Fatal(err)
	}
	waitFileExists(t, os.Getenv("PROBE_GO_FILE"), 15*time.Second)

	// Next call on the SAME open session MUST fail closed after rotation.
	_, _ = io.WriteString(in, `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"list_capabilities","arguments":{}}}`+"\n")
	after, err := reader.ReadString('\n')
	if err == nil && strings.Contains(after, "artifact-alpha") {
		t.Fatalf("open session still served grants after token rotation: %q", after)
	}
	_ = in.Close()
	_ = cmd.Wait()
}

// --- OS fixture helpers ---

func pickUnusedIDs(t *testing.T, count int) []uint32 {
	t.Helper()
	used := map[uint32]bool{0: true}
	for _, path := range []string{"/etc/passwd", "/etc/group"} {
		data, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		for _, line := range strings.Split(string(data), "\n") {
			fields := strings.Split(line, ":")
			if len(fields) >= 3 {
				if id, err := strconv.ParseUint(fields[2], 10, 32); err == nil {
					used[uint32(id)] = true
				}
			}
			if len(fields) >= 4 {
				if id, err := strconv.ParseUint(fields[3], 10, 32); err == nil {
					used[uint32(id)] = true
				}
			}
		}
	}
	out := make([]uint32, 0, count)
	for cand := uint32(41001); len(out) < count && cand < 60000; cand++ {
		if !used[cand] {
			out = append(out, cand)
			used[cand] = true
		}
	}
	if len(out) != count {
		t.Fatal("could not find unused non-root UIDs/GIDs")
	}
	return out
}

func mustMkdirOwned(t *testing.T, path string, uid, gid uint32, mode os.FileMode) {
	t.Helper()
	if err := os.Mkdir(path, mode.Perm()); err != nil {
		t.Fatal(err)
	}
	mustChownChmod(t, path, uid, gid, mode)
}

func mustChownChmod(t *testing.T, path string, uid, gid uint32, mode os.FileMode) {
	t.Helper()
	if err := os.Chown(path, int(uid), int(gid)); err != nil {
		t.Fatalf("chown %s: %v", path, err)
	}
	// Chmod after Chown because chown clears setgid on Linux.
	if err := os.Chmod(path, mode); err != nil {
		t.Fatalf("chmod %s: %v", path, err)
	}
}

func writeFileOwned(t *testing.T, path string, data []byte, uid, gid uint32, mode os.FileMode) {
	t.Helper()
	if err := os.WriteFile(path, data, mode.Perm()); err != nil {
		t.Fatal(err)
	}
	mustChownChmod(t, path, uid, gid, mode)
}

func copyFileOwned(t *testing.T, src, dst string, uid, gid uint32, mode os.FileMode) {
	t.Helper()
	data, err := os.ReadFile(src)
	if err != nil {
		t.Fatal(err)
	}
	writeFileOwned(t, dst, data, uid, gid, mode)
}

func mustReadFile(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func moveTokenCustody(t *testing.T, staging, dst string, uid, gid uint32) {
	t.Helper()
	data := mustReadFile(t, staging)
	tmp := dst + ".tmp"
	writeFileOwned(t, tmp, data, uid, gid, 0o400)
	if err := os.Rename(tmp, dst); err != nil {
		t.Fatal(err)
	}
	_ = os.Remove(staging)
}

func newEd25519Fixture(t *testing.T) ([]byte, ed25519.PublicKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	vault.Wipe(priv)
	if err != nil {
		t.Fatal(err)
	}
	return der, pub
}

func runAs(uid, gid uint32, env []string, stdin io.Reader, bin string, args ...string) (string, error) {
	cmd := exec.Command(bin, args...)
	cmd.Env = env
	cmd.Stdin = stdin
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Credential: &syscall.Credential{Uid: uid, Gid: gid},
	}
	out, err := cmd.CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

func runAsStdout(uid, gid uint32, env []string, bin string, args ...string) (string, string, error) {
	cmd := exec.Command(bin, args...)
	cmd.Env = env
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Credential: &syscall.Credential{Uid: uid, Gid: gid},
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	return strings.TrimSpace(stdout.String()), strings.TrimSpace(stderr.String()), err
}

func runAsWithPipePass(uid, gid uint32, env []string, pass, bin string, args ...string) (string, error) {
	cmd := exec.Command(bin, args...)
	cmd.Env = env
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Credential: &syscall.Credential{Uid: uid, Gid: gid},
	}
	pw, err := cmd.StdinPipe()
	if err != nil {
		return "", err
	}
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	if err := cmd.Start(); err != nil {
		return "", err
	}
	_, _ = io.WriteString(pw, pass+"\n")
	_ = pw.Close()
	err = cmd.Wait()
	return strings.TrimSpace(out.String()), err
}

func runAsOK(t *testing.T, uid, gid uint32, env []string, bin string, args ...string) string {
	t.Helper()
	out, errOut, err := runAsStdout(uid, gid, env, bin, args...)
	if err != nil {
		t.Fatalf("%s %v (uid=%d) failed: %v\nstdout=%s\nstderr=%s", bin, args, uid, err, out, errOut)
	}
	return out
}

func runProbeOK(t *testing.T, probeBin string, uid, gid uint32, probe string, extraEnv map[string]string) {
	t.Helper()
	env := append([]string{}, os.Environ()...)
	env = append(env, "TREMELAY_TEST_ISOLATED_PROBE="+probe)
	for k, v := range extraEnv {
		env = append(env, k+"="+v)
	}
	out, err := runAs(uid, gid, env, nil, probeBin, "-test.run=^TestIsolatedBrokerRealOSIdentities$")
	if err != nil {
		t.Fatalf("probe %q (uid=%d) failed: %v\n%s", probe, uid, err, out)
	}
}

func readLineTimeout(t *testing.T, r io.Reader, timeout time.Duration, stderr *daemonOutput) string {
	t.Helper()
	ch := make(chan string, 1)
	errCh := make(chan error, 1)
	go func() {
		line, err := bufio.NewReader(r).ReadString('\n')
		if err != nil {
			errCh <- err
			return
		}
		ch <- strings.TrimSpace(line)
	}()
	select {
	case line := <-ch:
		return line
	case err := <-errCh:
		t.Fatalf("failed reading readiness line: %v (stderr=%q)", err, stderr.String())
	case <-time.After(timeout):
		t.Fatalf("timed out waiting for readiness line (stderr=%q)", stderr.String())
	}
	return ""
}

func waitFileExists(t *testing.T, path string, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(path); err == nil {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", path)
}
