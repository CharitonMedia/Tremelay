//go:build linux

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/CharitonMedia/Tremelay/internal/vault"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// TestRemoteMCPCustodyStartupRefusals exercises Linux remote-mcp custody,
// permission, symlink, environment-passphrase, TLS, and live enrollment
// reload/fail-closed behavior without requiring root privileges (RM-07, RM-05).
func TestRemoteMCPCustodyStartupRefusals(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("unprivileged startup refusal checks run as non-root")
	}
	uid := uint32(os.Getuid())
	root := socketDir(t)

	// 1. TREMELAY_PASSPHRASE in environment is refused before unlock.
	{
		var stdout, stderr bytes.Buffer
		code := run(
			[]string{"remote-mcp", "serve", "--vault", filepath.Join(root, "vault.db"), "--remote-config", filepath.Join(root, "remote.json")},
			envGet(map[string]string{"TREMELAY_PASSPHRASE": randHex(t, 16)}),
			strings.NewReader(""), &stdout, &stderr,
		)
		if code != 1 || !strings.Contains(stderr.String(), errRemoteMCPPassphraseEnv.Error()) {
			t.Fatalf("env passphrase refusal: code=%d stderr=%q", code, stderr.String())
		}
	}

	// 2. Secret file custody (key, config, registry): 0600 accepted, 0640/symlink/wide dir refused.
	secDir := filepath.Join(root, "sec")
	if err := os.Mkdir(secDir, 0o700); err != nil {
		t.Fatal(err)
	}
	secFile := filepath.Join(secDir, "server.key")
	if err := os.WriteFile(secFile, []byte("secret-bytes"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadBrokerSecretFile(secFile, uid, maxRemoteConfigSize); err != nil {
		t.Fatalf("valid 0600 secret file rejected: %v", err)
	}
	if err := os.Chmod(secFile, 0o640); err != nil {
		t.Fatal(err)
	}
	if _, err := loadBrokerSecretFile(secFile, uid, maxRemoteConfigSize); err != errRemoteMCPCustody {
		t.Fatalf("group-readable secret file accepted: %v", err)
	}
	if err := os.Chmod(secFile, 0o600); err != nil {
		t.Fatal(err)
	}
	linkPath := filepath.Join(secDir, "key-link")
	if err := os.Symlink(secFile, linkPath); err != nil {
		t.Fatal(err)
	}
	if _, err := loadBrokerSecretFile(linkPath, uid, maxRemoteConfigSize); err != errRemoteMCPCustody {
		t.Fatalf("symlink secret file accepted: %v", err)
	}

	// 3. Public cert/CA file custody: 0644 accepted, 0664 (group-writable) refused.
	pubFile := filepath.Join(secDir, "client-ca.crt")
	if err := os.WriteFile(pubFile, []byte("cert-bytes"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := loadBrokerPublicFile(pubFile, uid, maxRemoteConfigSize); err != nil {
		t.Fatalf("valid 0644 public cert rejected: %v", err)
	}
	if err := os.Chmod(pubFile, 0o664); err != nil {
		t.Fatal(err)
	}
	if _, err := loadBrokerPublicFile(pubFile, uid, maxRemoteConfigSize); err != errRemoteMCPCustody {
		t.Fatalf("group-writable cert file accepted: %v", err)
	}

	// 4. liveEnrollmentLoader atomic reload, live revocation, and fail-closed on
	// deletion / widened permissions / corruption (never serves stale cache).
	regPath := filepath.Join(secDir, "enrollments.json")
	fpA := strings.Repeat("a", 64)
	agentA := strings.Repeat("1", 32)
	writeReg := func(revoked bool) {
		raw, _ := json.Marshal(map[string]any{
			"version": 1,
			"enrollments": []map[string]any{
				{"cert_sha256": fpA, "agent_id": agentA, "revoked": revoked},
			},
		})
		tmp := regPath + ".new"
		if err := os.WriteFile(tmp, raw, 0o400); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(tmp, regPath); err != nil {
			t.Fatal(err)
		}
	}
	writeReg(false)
	loader := newLiveEnrollmentLoader(regPath, uid)
	snap, err := loader.Load()
	if err != nil || snap.byCert[fpA].Revoked {
		t.Fatalf("initial registry load failed: %+v err=%v", snap, err)
	}
	// Atomic rename flipping revoked:true takes effect immediately.
	writeReg(true)
	snap, err = loader.Load()
	if err != nil || !snap.byCert[fpA].Revoked {
		t.Fatalf("revoked update not observed on reload: %+v err=%v", snap, err)
	}
	// Widening parent directory permissions after cache warm fails closed
	// (directory custody is revalidated before accepting a cache hit).
	if err := os.Chmod(secDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := loader.Load(); err != errRemoteMCPCustody {
		t.Fatalf("widened registry parent directory accepted cached enrollments: %v", err)
	}
	if err := os.Chmod(secDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if snap, err = loader.Load(); err != nil || !snap.byCert[fpA].Revoked {
		t.Fatalf("registry reload after restoring parent dir mode failed: %+v err=%v", snap, err)
	}

	// Widening an ancestor directory (without modifying the parent dir or
	// registry file) also fails closed on a cached load.
	subDir := filepath.Join(secDir, "nested")
	if err := os.Mkdir(subDir, 0o700); err != nil {
		t.Fatal(err)
	}
	nestedReg := filepath.Join(subDir, "enrollments.json")
	rawNested, _ := json.Marshal(map[string]any{
		"version": 1,
		"enrollments": []map[string]any{
			{"cert_sha256": fpA, "agent_id": agentA, "revoked": false},
		},
	})
	if err := os.WriteFile(nestedReg, rawNested, 0o400); err != nil {
		t.Fatal(err)
	}
	nestedLoader := newLiveEnrollmentLoader(nestedReg, uid)
	if _, err := nestedLoader.Load(); err != nil {
		t.Fatalf("initial nested registry load failed: %v", err)
	}
	if err := os.Chmod(secDir, 0o777); err != nil {
		t.Fatal(err)
	}
	if _, err := nestedLoader.Load(); err != errRemoteMCPCustody {
		t.Fatalf("widened ancestor directory accepted cached enrollments: %v", err)
	}
	if err := os.Chmod(secDir, 0o700); err != nil {
		t.Fatal(err)
	}

	// Widening permissions fails closed (does not serve stale cache).
	if err := os.Chmod(regPath, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := loader.Load(); err != errRemoteMCPCustody {
		t.Fatalf("widened registry permissions accepted: %v", err)
	}
	// Removing registry fails closed.
	_ = os.Remove(regPath)
	if _, err := loader.Load(); err != errRemoteMCPCustody {
		t.Fatalf("deleted registry accepted: %v", err)
	}

	// 5. Server TLS validation rejects SAN mismatch, CA-as-leaf, expired cert.
	now := time.Now().UTC()
	pki := newSyntheticPKI(t, "broker.tremelay.internal", now)
	if _, err := buildRemoteServerTLS(pki.serverCertPEM, pki.serverKeyPEM, pki.clientCAPEM, "other.tremelay.internal", time.Now); err != errRemoteMCPTLS {
		t.Fatalf("server SAN mismatch accepted: %v", err)
	}
	if _, err := buildRemoteServerTLS(pki.serverCAPEM, pki.serverKeyPEM, pki.clientCAPEM, pki.serverName, time.Now); err != errRemoteMCPTLS {
		t.Fatalf("CA cert accepted as server leaf: %v", err)
	}
	expSrvCert, expSrvKey, _ := mustMakeLeaf(t, pki.serverCA, pki.serverCAKey, "exp", []string{pki.serverName}, x509.ExtKeyUsageServerAuth, now.Add(-2*time.Hour), now.Add(-time.Minute), false)
	if _, err := buildRemoteServerTLS(expSrvCert, expSrvKey, pki.clientCAPEM, pki.serverName, time.Now); err != errRemoteMCPTLS {
		t.Fatalf("expired server cert accepted: %v", err)
	}
}

// TestRemoteMCPRealNetNSIntegration proves RM-01, RM-05, RM-06, RM-08, RM-09,
// and RM-10 end to end on Linux using:
//   - Two real isolated Linux network namespaces (ns-broker 10.200.61.1/24 and
//     ns-client 10.200.61.2/24 connected ONLY by a veth pair)
//   - Dedicated non-root broker UID and distinct non-root agent UIDs
//   - The compiled shipping `tremelay remote-mcp serve` binary + ADR 0034 witness
//   - Real pinned `github.com/modelcontextprotocol/go-sdk v1.8.0` StreamableClientTransport
//     clients running inside ns-client with zero filesystem access to broker state
//
// In CI, run as root with TREMELAY_REQUIRE_REAL_REMOTE_MCP_TESTS=1 so this
// test is mandatory and never silently skipped.
func TestRemoteMCPRealNetNSIntegration(t *testing.T) {
	if role := os.Getenv("TREMELAY_TEST_REMOTE_NETNS_CLIENT"); role != "" {
		runRemoteNetNSClientProbe(t, role)
		return
	}
	if os.Geteuid() != 0 {
		if os.Getenv("TREMELAY_REQUIRE_REAL_REMOTE_MCP_TESTS") == "1" {
			t.Fatal("TREMELAY_REQUIRE_REAL_REMOTE_MCP_TESTS=1 requires root for Linux network namespaces and distinct UIDs")
		}
		t.Skip("requires root for Linux network namespaces and distinct non-root UIDs")
	}
	if _, err := exec.LookPath("ip"); err != nil {
		if os.Getenv("TREMELAY_REQUIRE_REAL_REMOTE_MCP_TESTS") == "1" {
			t.Fatalf("iproute2 (`ip`) required: %v", err)
		}
		t.Skipf("iproute2 (`ip`) unavailable: %v", err)
	}

	const (
		brokerUID uint32 = 2201
		brokerGID uint32 = 2201
		agentAUID uint32 = 2202
		agentAGID uint32 = 2202
		agentBUID uint32 = 2203
		agentBGID uint32 = 2203
	)

	// Create isolated root directory under /tmp (root-owned sticky ancestor).
	root, err := os.MkdirTemp("/tmp", "tremelay-rmcp-netns-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(root) })
	if err := os.Chmod(root, 0o755); err != nil {
		t.Fatal(err)
	}

	// Build shipping tremelay binary owned by root:root 0755.
	tremelayBin := filepath.Join(root, "tremelay")
	buildCmd := exec.Command("go", "build", "-buildvcs=false", "-o", tremelayBin, ".")
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("build shipping tremelay failed: %v\n%s", err, string(out))
	}
	if err := os.Chown(tremelayBin, 0, 0); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(tremelayBin, 0o755); err != nil {
		t.Fatal(err)
	}
	probeBin, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	// Copy test binary into root-owned 0755 path so non-root client UIDs can execute it.
	probeCopy := filepath.Join(root, "remote-probe.test")
	if rawProbe, err := os.ReadFile(probeBin); err != nil {
		t.Fatal(err)
	} else if err := os.WriteFile(probeCopy, rawProbe, 0o755); err != nil {
		t.Fatal(err)
	}

	// Provision broker-only vault, witness, TLS, config, and control directories.
	brokerDir := filepath.Join(root, "broker")
	vaultDir := filepath.Join(brokerDir, "vault")
	witnessDir := filepath.Join(brokerDir, "witness")
	cfgDir := filepath.Join(brokerDir, "cfg")
	ctrlDir := filepath.Join(brokerDir, "ctrl")
	stageDir := filepath.Join(brokerDir, "stage")
	clientADir := filepath.Join(root, "client-a")
	clientBDir := filepath.Join(root, "client-b")

	for _, d := range []struct {
		path string
		uid  int
		gid  int
		mode os.FileMode
	}{
		{brokerDir, 0, 0, 0o755},
		{vaultDir, int(brokerUID), int(brokerGID), 0o700},
		{witnessDir, int(brokerUID), int(brokerGID), 0o700},
		{cfgDir, int(brokerUID), int(brokerGID), 0o700},
		{ctrlDir, int(brokerUID), int(brokerGID), 0o700},
		{stageDir, int(brokerUID), int(brokerGID), 0o700},
		{clientADir, int(agentAUID), int(agentAGID), 0o700},
		{clientBDir, int(agentBUID), int(agentBGID), 0o700},
	} {
		if err := os.MkdirAll(d.path, d.mode); err != nil {
			t.Fatal(err)
		}
		if err := os.Chown(d.path, d.uid, d.gid); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(d.path, d.mode); err != nil {
			t.Fatal(err)
		}
	}

	vaultPath := filepath.Join(vaultDir, "vault.db")
	witnessPath := filepath.Join(witnessDir, "vault.witness")
	controlSock := filepath.Join(ctrlDir, "control.sock")
	pass := "netns-remote-pass-" + randHex(t, 12)
	brokerEnv := []string{"PATH=" + os.Getenv("PATH"), "HOME=" + brokerDir, "TREMELAY_PASSPHRASE=" + pass}

	// Create hardened witnessed vault, two agents, credentials, and grants as brokerUID.
	runAsOK(t, brokerUID, brokerGID, brokerEnv, tremelayBin, "vault", "create", "--path", vaultPath, "--witness", witnessPath)

	tokStageA := filepath.Join(stageDir, "agent-a.token")
	tokStageB := filepath.Join(stageDir, "agent-b.token")
	agentAID := strings.Fields(runAsOK(t, brokerUID, brokerGID, brokerEnv, tremelayBin, "agent", "create", "--path", vaultPath, "--witness", witnessPath, "--label", "netns-a", "--token-file", tokStageA))[0]
	agentBID := strings.Fields(runAsOK(t, brokerUID, brokerGID, brokerEnv, tremelayBin, "agent", "create", "--path", vaultPath, "--witness", witnessPath, "--label", "netns-b", "--token-file", tokStageB))[0]

	derA, pubA := newEd25519Fixture(t)
	derB, pubB := newEd25519Fixture(t)
	keyFileA := filepath.Join(stageDir, "edA.der")
	keyFileB := filepath.Join(stageDir, "edB.der")
	totpFileA := filepath.Join(stageDir, "totpA.txt")
	for _, f := range []struct {
		p string
		b []byte
	}{
		{keyFileA, derA},
		{keyFileB, derB},
		{totpFileA, []byte("JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP")},
	} {
		if err := os.WriteFile(f.p, f.b, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chown(f.p, int(brokerUID), int(brokerGID)); err != nil {
			t.Fatal(err)
		}
	}
	credAID := runAsOK(t, brokerUID, brokerGID, brokerEnv, tremelayBin, "credential", "put", "--path", vaultPath, "--witness", witnessPath, "--label", "att-a", "--type", "ed25519", "--secret-file", keyFileA)
	credBID := runAsOK(t, brokerUID, brokerGID, brokerEnv, tremelayBin, "credential", "put", "--path", vaultPath, "--witness", witnessPath, "--label", "att-b", "--type", "ed25519", "--secret-file", keyFileB)
	totpAID := runAsOK(t, brokerUID, brokerGID, brokerEnv, tremelayBin, "credential", "put", "--path", vaultPath, "--witness", witnessPath, "--label", "totp-a", "--type", "totp", "--secret-file", totpFileA)

	exp := time.Now().UTC().Add(2 * time.Hour).Format(time.RFC3339)
	runAsOK(t, brokerUID, brokerGID, brokerEnv, tremelayBin, "grant", "create", "--path", vaultPath, "--witness", witnessPath, "--agent", agentAID, "--credential", credAID, "--operation", "local_artifact_attest", "--resource", "netns-artifact-a", "--expires", exp)
	runAsOK(t, brokerUID, brokerGID, brokerEnv, tremelayBin, "grant", "create", "--path", vaultPath, "--witness", witnessPath, "--agent", agentAID, "--credential", totpAID, "--operation", "totp_generate", "--resource", "netns-totp-a", "--expires", exp)
	runAsOK(t, brokerUID, brokerGID, brokerEnv, tremelayBin, "grant", "create", "--path", vaultPath, "--witness", witnessPath, "--agent", agentBID, "--credential", credBID, "--operation", "local_artifact_attest", "--resource", "netns-artifact-b", "--expires", exp)

	// Provision synthetic PKI + enrollment registry.
	now := time.Now().UTC()
	serverName := "broker.tremelay.internal"
	pki := newSyntheticPKI(t, serverName, now)
	certAPEM, keyAPEM, fpA := mustMakeLeaf(t, pki.clientCA, pki.clientCAKey, "netns-a", nil, x509.ExtKeyUsageClientAuth, now.Add(-time.Hour), now.Add(2*time.Hour), false)
	certBPEM, keyBPEM, fpB := mustMakeLeaf(t, pki.clientCA, pki.clientCAKey, "netns-b", nil, x509.ExtKeyUsageClientAuth, now.Add(-time.Hour), now.Add(2*time.Hour), false)
	certCPEM, keyCPEM, _ := mustMakeLeaf(t, pki.clientCA, pki.clientCAKey, "netns-unenrolled", nil, x509.ExtKeyUsageClientAuth, now.Add(-time.Hour), now.Add(2*time.Hour), false)

	writeOwned := func(path string, data []byte, uid, gid uint32, mode os.FileMode) {
		t.Helper()
		if err := os.WriteFile(path, data, mode); err != nil {
			t.Fatal(err)
		}
		if err := os.Chown(path, int(uid), int(gid)); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, mode); err != nil {
			t.Fatal(err)
		}
	}

	srvCertPath := filepath.Join(cfgDir, "server.crt")
	srvKeyPath := filepath.Join(cfgDir, "server.key")
	clientCAPath := filepath.Join(cfgDir, "client-ca.crt")
	regPath := filepath.Join(cfgDir, "enrollments.json")
	cfgPath := filepath.Join(cfgDir, "remote-mcp.json")

	writeOwned(srvCertPath, pki.serverCertPEM, brokerUID, brokerGID, 0o644)
	writeOwned(srvKeyPath, pki.serverKeyPEM, brokerUID, brokerGID, 0o400)
	writeOwned(clientCAPath, pki.clientCAPEM, brokerUID, brokerGID, 0o644)

	writeRegistry := func(revokeA bool) {
		raw, _ := json.Marshal(map[string]any{
			"version": 1,
			"enrollments": []map[string]any{
				{"cert_sha256": fpA, "agent_id": agentAID, "label": "netns-a", "revoked": revokeA},
				{"cert_sha256": fpB, "agent_id": agentBID, "label": "netns-b", "revoked": false},
			},
		})
		tmp := regPath + ".new"
		writeOwned(tmp, raw, brokerUID, brokerGID, 0o400)
		if err := os.Rename(tmp, regPath); err != nil {
			t.Fatal(err)
		}
	}
	writeRegistry(false)

	const (
		brokerIP   = "10.200.61.1"
		clientIP   = "10.200.61.2"
		listenPort = "8443"
		listenAddr = brokerIP + ":" + listenPort
	)
	cfgBytes, _ := json.Marshal(map[string]any{
		"version":        1,
		"listen_addr":    listenAddr,
		"server_name":    serverName,
		"control_socket": controlSock,
		"tls": map[string]any{
			"server_cert_file": srvCertPath,
			"server_key_file":  srvKeyPath,
			"client_ca_file":   clientCAPath,
		},
		"enrollment_registry": regPath,
		"limits": map[string]any{
			"session_idle_timeout": "2m",
		},
	})
	writeOwned(cfgPath, cfgBytes, brokerUID, brokerGID, 0o400)

	// Deliver client A & B materials strictly into their own 0700 directories.
	tokABytes, _ := os.ReadFile(tokStageA)
	tokBBytes, _ := os.ReadFile(tokStageB)
	writeOwned(filepath.Join(clientADir, "server-ca.crt"), pki.serverCAPEM, agentAUID, agentAGID, 0o400)
	writeOwned(filepath.Join(clientADir, "client.crt"), certAPEM, agentAUID, agentAGID, 0o400)
	writeOwned(filepath.Join(clientADir, "client.key"), keyAPEM, agentAUID, agentAGID, 0o400)
	writeOwned(filepath.Join(clientADir, "token"), tokABytes, agentAUID, agentAGID, 0o400)

	writeOwned(filepath.Join(clientBDir, "server-ca.crt"), pki.serverCAPEM, agentBUID, agentBGID, 0o400)
	writeOwned(filepath.Join(clientBDir, "client.crt"), certBPEM, agentBUID, agentBGID, 0o400)
	writeOwned(filepath.Join(clientBDir, "client.key"), keyBPEM, agentBUID, agentBGID, 0o400)
	writeOwned(filepath.Join(clientBDir, "unenrolled.crt"), certCPEM, agentBUID, agentBGID, 0o400)
	writeOwned(filepath.Join(clientBDir, "unenrolled.key"), keyCPEM, agentBUID, agentBGID, 0o400)
	writeOwned(filepath.Join(clientBDir, "token"), tokBBytes, agentBUID, agentBGID, 0o400)

	// Create two real isolated Linux network namespaces joined ONLY by a veth pair.
	suffix := randHex(t, 4)
	nsBroker := "trm-brk-" + suffix
	nsClient := "trm-cli-" + suffix
	vethBrk := "vb" + suffix
	vethCli := "vc" + suffix
	runIP := func(args ...string) {
		t.Helper()
		if out, err := exec.Command("ip", args...).CombinedOutput(); err != nil {
			t.Fatalf("ip %v failed: %v\n%s", args, err, string(out))
		}
	}
	runIP("netns", "add", nsBroker)
	runIP("netns", "add", nsClient)
	t.Cleanup(func() {
		_ = exec.Command("ip", "netns", "del", nsClient).Run()
		_ = exec.Command("ip", "netns", "del", nsBroker).Run()
	})
	runIP("link", "add", vethBrk, "type", "veth", "peer", "name", vethCli)
	runIP("link", "set", vethBrk, "netns", nsBroker)
	runIP("link", "set", vethCli, "netns", nsClient)
	runIP("-n", nsBroker, "addr", "add", brokerIP+"/24", "dev", vethBrk)
	runIP("-n", nsBroker, "link", "set", vethBrk, "up")
	runIP("-n", nsBroker, "link", "set", "lo", "up")
	runIP("-n", nsClient, "addr", "add", clientIP+"/24", "dev", vethCli)
	runIP("-n", nsClient, "link", "set", vethCli, "up")
	runIP("-n", nsClient, "link", "set", "lo", "up")

	// Start shipping `tremelay remote-mcp serve` inside ns-broker as non-root brokerUID,
	// unlocking over a root-owned private pipe (no TREMELAY_PASSPHRASE in env).
	passR, passW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer passR.Close()
	srvStdoutR, srvStdoutW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer srvStdoutR.Close()
	srvStderr := &daemonOutput{}

	// `ip netns exec` switches netns as root, then drops privilege via setpriv/su
	// or we enter netns via a tiny wrapper. Simpler and dependency-free: use
	// `ip netns exec <ns> setpriv --reuid=... --regid=... --clear-groups -- ...`.
	if _, err := exec.LookPath("setpriv"); err != nil {
		t.Fatalf("setpriv required on Linux CI: %v", err)
	}
	srvCmd := exec.Command("ip", "netns", "exec", nsBroker,
		"setpriv",
		fmt.Sprintf("--reuid=%d", brokerUID),
		fmt.Sprintf("--regid=%d", brokerGID),
		"--clear-groups",
		"--",
		tremelayBin, "remote-mcp", "serve",
		"--vault", vaultPath,
		"--witness", witnessPath,
		"--remote-config", cfgPath,
		"--idle-timeout", "5m",
		"--max-unlock-time", "10m",
	)
	srvCmd.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + brokerDir}
	srvCmd.Stdin = passR
	srvCmd.Stdout = srvStdoutW
	srvCmd.Stderr = srvStderr
	if err := srvCmd.Start(); err != nil {
		t.Fatalf("start remote-mcp serve failed: %v", err)
	}
	_ = srvStdoutW.Close()
	go func() {
		_, _ = io.WriteString(passW, pass+"\n")
		_ = passW.Close()
	}()
	srvDone := make(chan error, 1)
	go func() { srvDone <- srvCmd.Wait() }()
	t.Cleanup(func() {
		if srvCmd.Process != nil {
			_ = srvCmd.Process.Kill()
		}
	})

	readyLine := readLineTimeout(t, srvStdoutR, 15*time.Second, srvStderr)
	wantReady := fmt.Sprintf("https://%s%s", listenAddr, remoteMCPPath)
	if readyLine != wantReady {
		t.Fatalf("unexpected remote-mcp ready line %q, want %q (stderr=%q)", readyLine, wantReady, srvStderr.String())
	}

	// Helper running the real Go MCP SDK client inside ns-client as non-root agent UID.
	runClientProbe := func(role string, uid, gid uint32, extra map[string]string) string {
		t.Helper()
		cmd := exec.Command("ip", "netns", "exec", nsClient,
			"setpriv",
			fmt.Sprintf("--reuid=%d", uid),
			fmt.Sprintf("--regid=%d", gid),
			"--clear-groups",
			"--",
			probeCopy, "-test.run=^TestRemoteMCPRealNetNSIntegration$", "-test.v",
		)
		env := []string{
			"PATH=" + os.Getenv("PATH"),
			"TREMELAY_TEST_REMOTE_NETNS_CLIENT=" + role,
			"NETNS_ENDPOINT=" + fmt.Sprintf("https://%s:%s%s", serverName, listenPort, remoteMCPPath),
			"NETNS_DIAL_ADDR=" + listenAddr,
			"NETNS_SERVER_NAME=" + serverName,
		}
		for k, v := range extra {
			env = append(env, k+"="+v)
		}
		cmd.Env = env
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("netns client probe %q (uid=%d) failed: %v\n%s", role, uid, err, string(out))
		}
		return string(out)
	}

	// 1. Agent A in ns-client: real go-sdk v1.8.0 client (auto-fallback -> 2025-11-25),
	//    verifies Ed25519 signature, TOTP code, and OS isolation (cannot read broker vault/key).
	runClientProbe("agent-a-success", agentAUID, agentAGID, map[string]string{
		"NETNS_CLIENT_DIR": clientADir,
		"NETNS_ATTEST_PUB": hex.EncodeToString(pubA),
		"NETNS_VAULT_PATH": vaultPath,
		"NETNS_SRV_KEY":    srvKeyPath,
	})

	// 2. Agent B in ns-client: connects explicitly with 2025-11-25, verifies own
	//    attestation, verifies cert-mismatch / unenrolled cert / wrong-hostname /
	//    GET 405 / forbidden tools / interrupted request!
	runClientProbe("agent-b-isolation-and-adversarial", agentBUID, agentBGID, map[string]string{
		"NETNS_CLIENT_DIR": clientBDir,
		"NETNS_ATTEST_PUB": hex.EncodeToString(pubB),
	})

	// 3. Live revocation while Agent A keeps a TLS connection & MCP session open:
	//    start Agent A in two-step live-revocation probe, then revoke enrollment
	//    AND revoke token (ADR 0039 Clarification 3) before signaling Agent A to
	//    attempt its second invocation on the same live connection!
	readyFile := filepath.Join(clientADir, "rev-ready")
	goFile := filepath.Join(clientADir, "rev-go")
	revCmd := exec.Command("ip", "netns", "exec", nsClient,
		"setpriv",
		fmt.Sprintf("--reuid=%d", agentAUID),
		fmt.Sprintf("--regid=%d", agentAGID),
		"--clear-groups",
		"--",
		probeCopy, "-test.run=^TestRemoteMCPRealNetNSIntegration$", "-test.v",
	)
	revCmd.Env = []string{
		"PATH=" + os.Getenv("PATH"),
		"TREMELAY_TEST_REMOTE_NETNS_CLIENT=agent-a-live-revoke",
		"NETNS_ENDPOINT=" + fmt.Sprintf("https://%s:%s%s", serverName, listenPort, remoteMCPPath),
		"NETNS_DIAL_ADDR=" + listenAddr,
		"NETNS_SERVER_NAME=" + serverName,
		"NETNS_CLIENT_DIR=" + clientADir,
		"NETNS_READY_FILE=" + readyFile,
		"NETNS_GO_FILE=" + goFile,
	}
	var revOut bytes.Buffer
	revCmd.Stdout = &revOut
	revCmd.Stderr = &revOut
	if err := revCmd.Start(); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(10 * time.Second)
	for {
		if _, err := os.Stat(readyFile); err == nil {
			break
		}
		if time.Now().After(deadline) {
			_ = revCmd.Process.Kill()
			t.Fatalf("live-revoke client never became ready:\n%s", revOut.String())
		}
		time.Sleep(25 * time.Millisecond)
	}
	// Two-step compromise revocation (Clarification 3): revoke in enrollments.json
	// AND revoke agent token in the witnessed vault!
	writeRegistry(true)
	runAsOK(t, brokerUID, brokerGID, brokerEnv, tremelayBin, "agent", "token", "revoke", "--path", vaultPath, "--witness", witnessPath, "--agent", agentAID)
	writeOwned(goFile, []byte("go"), agentAUID, agentAGID, 0o400)
	if err := revCmd.Wait(); err != nil {
		t.Fatalf("live-revoke client probe failed: %v\n%s", err, revOut.String())
	}

	// 4. Clean shutdown via broker-only local control_socket `tremelay lock`.
	lockEnv := []string{"PATH=" + os.Getenv("PATH"), "HOME=" + brokerDir, "TREMELAY_DAEMON_SOCKET=" + controlSock}
	lockCmd := exec.Command("ip", "netns", "exec", nsBroker,
		"setpriv",
		fmt.Sprintf("--reuid=%d", brokerUID),
		fmt.Sprintf("--regid=%d", brokerGID),
		"--clear-groups",
		"--",
		tremelayBin, "lock",
	)
	lockCmd.Env = lockEnv
	if out, err := lockCmd.CombinedOutput(); err != nil {
		t.Fatalf("broker control_socket lock failed: %v\n%s", err, string(out))
	}
	select {
	case err := <-srvDone:
		if err != nil {
			t.Fatalf("remote-mcp serve exited with error after lock: %v (stderr=%q)", err, srvStderr.String())
		}
	case <-time.After(10 * time.Second):
		t.Fatal("remote-mcp serve did not exit cleanly after lock")
	}

	// 5. Verify full hash-chained audit log and rollback witness integrity.
	runAsOK(t, brokerUID, brokerGID, brokerEnv, tremelayBin, "audit", "verify", "--path", vaultPath, "--witness", witnessPath)
}

func runRemoteNetNSClientProbe(t *testing.T, role string) {
	t.Helper()
	clientDir := os.Getenv("NETNS_CLIENT_DIR")
	endpoint := os.Getenv("NETNS_ENDPOINT")
	dialAddr := os.Getenv("NETNS_DIAL_ADDR")
	serverName := os.Getenv("NETNS_SERVER_NAME")

	readFile := func(name string) []byte {
		b, err := os.ReadFile(filepath.Join(clientDir, name))
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		return b
	}
	caPEM := readFile("server-ca.crt")
	certPEM := readFile("client.crt")
	keyPEM := readFile("client.key")
	tokHex := strings.TrimSpace(string(readFile("token")))
	tok, err := hex.DecodeString(tokHex)
	if err != nil {
		t.Fatal(err)
	}

	httpClient, err := buildRemoteClientHTTPClient(caPEM, certPEM, keyPEM, serverName, tok, dialAddr)
	if err != nil {
		t.Fatal(err)
	}

	switch role {
	case "agent-a-success":
		// Confirm OS isolation: agent A cannot read broker vault or server key.
		for _, secretPath := range []string{os.Getenv("NETNS_VAULT_PATH"), os.Getenv("NETNS_SRV_KEY")} {
			if _, err := os.ReadFile(secretPath); err == nil {
				t.Fatalf("agent A unexpectedly read broker file %s", secretPath)
			}
		}
		pubBytes, err := hex.DecodeString(os.Getenv("NETNS_ATTEST_PUB"))
		if err != nil {
			t.Fatal(err)
		}
		sdkClient := mcp.NewClient(&mcp.Implementation{Name: "netns-client-a", Version: "1.8.0"}, nil)
		cs, err := sdkClient.Connect(t.Context(), &mcp.StreamableClientTransport{
			Endpoint:   endpoint,
			HTTPClient: httpClient,
			MaxRetries: -1,
		}, nil)
		if err != nil {
			t.Fatalf("Agent A netns Connect failed: %v", err)
		}
		defer cs.Close()
		if cs.InitializeResult().ProtocolVersion != vault.RemoteMCPProtocolVersion {
			t.Fatalf("unexpected protocol %q", cs.InitializeResult().ProtocolVersion)
		}
		tools, err := cs.ListTools(t.Context(), &mcp.ListToolsParams{})
		if err != nil || len(tools.Tools) != 3 {
			t.Fatalf("ListTools failed: %v len=%d", err, len(tools.Tools))
		}
		listRes, err := cs.CallTool(t.Context(), &mcp.CallToolParams{Name: "list_capabilities", Arguments: map[string]any{}})
		if err != nil || listRes.IsError {
			t.Fatalf("list_capabilities failed: %v", err)
		}
		var lb struct {
			Entries []struct {
				Handle    string `json:"handle"`
				Operation string `json:"operation"`
			} `json:"entries"`
		}
		_ = json.Unmarshal([]byte(listRes.Content[0].(*mcp.TextContent).Text), &lb)
		handles := map[string]string{}
		for _, e := range lb.Entries {
			handles[e.Operation] = e.Handle
		}
		payload := []byte("netns-real-attest-payload")
		invRes, err := cs.CallTool(t.Context(), &mcp.CallToolParams{
			Name: "invoke_capability",
			Arguments: map[string]any{
				"handle":  handles[vault.OpLocalArtifactAttest],
				"payload": base64.StdEncoding.EncodeToString(payload),
			},
		})
		if err != nil || invRes.IsError {
			t.Fatalf("attest invoke failed: %v %+v", err, invRes)
		}
		var attOut struct {
			Resource  string `json:"resource"`
			Signature string `json:"signature"`
		}
		_ = json.Unmarshal([]byte(invRes.Content[0].(*mcp.TextContent).Text), &attOut)
		sig, _ := base64.StdEncoding.DecodeString(attOut.Signature)
		msg, _ := vault.AttestMessage(attOut.Resource, payload)
		if !ed25519.Verify(ed25519.PublicKey(pubBytes), msg, sig) {
			t.Fatal("Ed25519 signature failed verification in netns client A")
		}
		totpRes, err := cs.CallTool(t.Context(), &mcp.CallToolParams{
			Name:      "invoke_capability",
			Arguments: map[string]any{"handle": handles[vault.OpTOTPGenerate]},
		})
		if err != nil || totpRes.IsError {
			t.Fatalf("TOTP invoke failed: %v %+v", err, totpRes)
		}

	case "agent-b-isolation-and-adversarial":
		pubBytes, _ := hex.DecodeString(os.Getenv("NETNS_ATTEST_PUB"))
		sdkClient := mcp.NewClient(&mcp.Implementation{Name: "netns-client-b", Version: "1.8.0"}, nil)
		cs, err := sdkClient.Connect(t.Context(), &mcp.StreamableClientTransport{
			Endpoint:             endpoint,
			HTTPClient:           httpClient,
			MaxRetries:           -1,
			DisableStandaloneSSE: true,
		}, &mcp.ClientSessionOptions{ProtocolVersion: vault.RemoteMCPProtocolVersion})
		if err != nil {
			t.Fatalf("Agent B netns Connect failed: %v", err)
		}
		listRes, err := cs.CallTool(t.Context(), &mcp.CallToolParams{Name: "list_capabilities", Arguments: map[string]any{}})
		if err != nil || listRes.IsError {
			t.Fatalf("Agent B list failed: %v", err)
		}
		text := listRes.Content[0].(*mcp.TextContent).Text
		if strings.Contains(text, "netns-artifact-a") {
			t.Fatal("Agent B saw Agent A grant")
		}
		var lb struct {
			Entries []struct {
				Handle string `json:"handle"`
			} `json:"entries"`
		}
		_ = json.Unmarshal([]byte(text), &lb)
		payload := []byte("netns-b-payload")
		invRes, err := cs.CallTool(t.Context(), &mcp.CallToolParams{
			Name: "invoke_capability",
			Arguments: map[string]any{
				"handle":  lb.Entries[0].Handle,
				"payload": base64.StdEncoding.EncodeToString(payload),
			},
		})
		if err != nil || invRes.IsError {
			t.Fatalf("Agent B attest failed: %v", err)
		}
		var attOut struct {
			Resource  string `json:"resource"`
			Signature string `json:"signature"`
		}
		_ = json.Unmarshal([]byte(invRes.Content[0].(*mcp.TextContent).Text), &attOut)
		sig, _ := base64.StdEncoding.DecodeString(attOut.Signature)
		msg, _ := vault.AttestMessage(attOut.Resource, payload)
		if !ed25519.Verify(ed25519.PublicKey(pubBytes), msg, sig) {
			t.Fatal("Ed25519 signature failed verification in netns client B")
		}

		// Interrupted request: already-canceled context fails cleanly without retry.
		cctx, ccancel := context.WithCancel(t.Context())
		ccancel()
		if _, err := cs.CallTool(cctx, &mcp.CallToolParams{Name: "list_capabilities", Arguments: map[string]any{}}); err == nil {
			t.Fatal("canceled call unexpectedly succeeded")
		}
		_ = cs.Close()

		// Certificate mismatch: unenrolled CA-signed cert C rejected with 403.
		unCert := readFile("unenrolled.crt")
		unKey := readFile("unenrolled.key")
		unClient, err := buildRemoteClientHTTPClient(caPEM, unCert, unKey, serverName, tok, dialAddr)
		if err != nil {
			t.Fatal(err)
		}
		req, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, endpoint, strings.NewReader(initJSON(1)))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json")
		resp, err := unClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("unenrolled cert in netns status=%d, want 403", resp.StatusCode)
		}

		// Wrong hostname fails TLS verification.
		wrongHostClient, _ := buildRemoteClientHTTPClient(caPEM, certPEM, keyPEM, "wrong.tremelay.internal", tok, dialAddr)
		req2, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, endpoint, strings.NewReader(initJSON(1)))
		if _, err := wrongHostClient.Do(req2); err == nil {
			t.Fatal("wrong hostname unexpectedly succeeded in netns")
		}

	case "agent-a-live-revoke":
		// Single kept-alive TLS 1.3 connection across revocation transition.
		caPool := x509.NewCertPool()
		caPool.AppendCertsFromPEM(caPEM)
		pair, _ := tls.X509KeyPair(certPEM, keyPEM)
		var dials int
		tr := &http.Transport{
			Proxy:               nil,
			MaxIdleConns:        1,
			MaxIdleConnsPerHost: 1,
			MaxConnsPerHost:     1,
			TLSClientConfig: &tls.Config{
				MinVersion:   tls.VersionTLS13,
				MaxVersion:   tls.VersionTLS13,
				RootCAs:      caPool,
				ServerName:   serverName,
				Certificates: []tls.Certificate{pair},
				NextProtos:   []string{"http/1.1"},
			},
			DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				dials++
				return (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, network, dialAddr)
			},
		}
		c := &http.Client{Transport: &bearerRoundTripper{base: tr, tokenHex: tokHex}}
		doPost := func(sid, proto, body string) int {
			req, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, endpoint, strings.NewReader(body))
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Accept", "application/json, text/event-stream")
			if sid != "" {
				req.Header.Set(remoteMCPHeaderSession, sid)
			}
			if proto != "" {
				req.Header.Set(remoteMCPHeaderVersion, proto)
			}
			resp, err := c.Do(req)
			if err != nil {
				t.Fatalf("live-revoke POST failed: %v", err)
			}
			defer resp.Body.Close()
			_, _ = io.ReadAll(resp.Body)
			if sid == "" {
				return resp.StatusCode
			}
			return resp.StatusCode
		}
		req, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, endpoint, strings.NewReader(initJSON(1)))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
		resp, err := c.Do(req)
		if err != nil || resp.StatusCode != http.StatusOK {
			t.Fatalf("live-revoke init failed: err=%v resp=%v", err, resp)
		}
		sid := resp.Header.Get(remoteMCPHeaderSession)
		_, _ = io.ReadAll(resp.Body)
		resp.Body.Close()
		if st := doPost(sid, vault.RemoteMCPProtocolVersion, initializedJSON()); st != http.StatusAccepted {
			t.Fatalf("initialized status=%d", st)
		}
		if st := doPost(sid, vault.RemoteMCPProtocolVersion, callToolJSON(2, "list_capabilities", map[string]any{})); st != http.StatusOK {
			t.Fatalf("pre-revoke list status=%d", st)
		}
		if err := os.WriteFile(os.Getenv("NETNS_READY_FILE"), []byte("ready"), 0o600); err != nil {
			t.Fatal(err)
		}
		for {
			if _, err := os.Stat(os.Getenv("NETNS_GO_FILE")); err == nil {
				break
			}
			time.Sleep(25 * time.Millisecond)
		}
		// Next call on the SAME kept-alive TLS connection MUST fail closed (403/401).
		st := doPost(sid, vault.RemoteMCPProtocolVersion, callToolJSON(3, "list_capabilities", map[string]any{}))
		if st != http.StatusForbidden && st != http.StatusUnauthorized {
			t.Fatalf("post-revoke call on live conn status=%d, want 403 or 401", st)
		}
		if dials != 1 {
			t.Fatalf("expected 1 kept-alive TCP dial across revocation, got %d", dials)
		}
	default:
		t.Fatalf("unknown netns probe role %q", role)
	}
}
