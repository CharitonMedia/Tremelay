//go:build linux

package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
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

	"github.com/CharitonMedia/Tremelay/internal/vault"
)

// TestOrgRealOSIdentitiesEndToEnd runs a real multi-UID Linux integration
// fixture covering OR-01, OR-02, OR-03, OR-04, OR-05, and OR-07:
//   - Two independent isolated org brokers (Org A and Org B) under distinct
//     non-root broker UIDs with separate vaults, witnesses, configs, and socket trees.
//   - Real distinct non-root Linux UIDs/GIDs for owner, credential_manager,
//     grant_manager, auditor, agent-1, and agent-2.
//   - Start-locked broker + non-owner unlock refusal + owner unlock over peer-authenticated human socket.
//   - Full role matrix enforcement and agent isolation from human sockets.
//   - Cross-org isolation (forged IDs, token substitution, socket/file access denied).
//   - OS custody & /proc/PID/mem + ptrace denial for non-owner members and agents.
//   - Stale persistent open human socket AND persistent open agent MCP connection
//     refused on next call immediately after member removal and delegation revocation.
//   - Live backup (checkpoint v2), stale restore refusal via witness v2, and restart preservation.
func TestOrgRealOSIdentitiesEndToEnd(t *testing.T) {
	if probe := os.Getenv("TREMELAY_TEST_ORG_PROBE"); probe != "" {
		runOrgProbe(t, probe)
		return
	}
	if os.Geteuid() != 0 {
		if os.Getenv("TREMELAY_REQUIRE_REAL_ISOLATION_TESTS") == "1" {
			t.Fatal("TREMELAY_REQUIRE_REAL_ISOLATION_TESTS=1 requires root to spawn real distinct non-root OS identities")
		}
		t.Skip("requires root to spawn real distinct non-root OS identities")
	}

	// 17 distinct non-root Linux UID/GID pairs (including eight saturation peers):
	// Org A: brokerA, ownerA, cmA, gmA, audA, agentA1, agentA2
	// Org B: brokerB, ownerB
	ids := pickUnusedIDs(t, 17)
	brokerA, ownerA, cmA, gmA, audA, agentA1, agentA2, brokerB, ownerB := ids[0], ids[1], ids[2], ids[3], ids[4], ids[5], ids[6], ids[7], ids[8]

	baseDir, err := os.MkdirTemp("/tmp", "tr-org-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(baseDir) })
	mustChownChmod(t, baseDir, 0, 0, 0o755)

	binDir := filepath.Join(baseDir, "bin")
	mustMkdirOwned(t, binDir, 0, 0, 0o755)
	tremelayBin := filepath.Join(binDir, "tremelay")
	if out, err := exec.Command("go", "build", "-buildvcs=false", "-o", tremelayBin, ".").CombinedOutput(); err != nil {
		t.Fatalf("go build tremelay: %v\n%s", err, out)
	}
	mustChownChmod(t, tremelayBin, 0, 0, 0o755)

	probeBin := filepath.Join(binDir, "orgprobe.test")
	copyFileOwned(t, os.Args[0], probeBin, 0, 0, 0o755)

	type orgFixture struct {
		name        string
		brokerUID   uint32
		ownerUID    uint32
		vaultPath   string
		witnessPath string
		stagingDir  string
		cfgPath     string
		ctrlSock    string
		humanSocks  map[uint32]string
		agentSocks  map[uint32]string
		orgID       string
		vaultID     string
		ownerID     string
		pass        string
	}

	provisionOrg := func(name string, bUID, oUID uint32, humanUIDs, agentUIDs []uint32) *orgFixture {
		orgRoot := filepath.Join(baseDir, name)
		mustMkdirOwned(t, orgRoot, 0, 0, 0o755)
		vDir := filepath.Join(orgRoot, "vault")
		wDir := filepath.Join(orgRoot, "witness")
		stDir := filepath.Join(orgRoot, "staging")
		cfgDir := filepath.Join(orgRoot, "cfg")
		runDir := filepath.Join(orgRoot, "run")
		ctrlDir := filepath.Join(runDir, "ctrl")
		hBase := filepath.Join(runDir, "h")
		aBase := filepath.Join(runDir, "a")

		mustMkdirOwned(t, vDir, bUID, bUID, 0o700)
		mustMkdirOwned(t, wDir, bUID, bUID, 0o700)
		mustMkdirOwned(t, stDir, bUID, bUID, 0o700)
		mustMkdirOwned(t, cfgDir, bUID, bUID, 0o700)
		mustMkdirOwned(t, runDir, 0, 0, 0o755)
		mustMkdirOwned(t, ctrlDir, bUID, bUID, 0o700)
		mustMkdirOwned(t, hBase, 0, 0, 0o755)
		mustMkdirOwned(t, aBase, 0, 0, 0o755)

		vPath := filepath.Join(vDir, "vault.db")
		wPath := filepath.Join(wDir, "vault.witness")
		pass := "org-pass-" + randHex(t, 14)

		bEnv := []string{"PATH=" + os.Getenv("PATH"), "HOME=" + vDir}
		out, err := runAsWithPipePass(bUID, bUID, bEnv, pass, tremelayBin,
			"org", "create", "--path", vPath, "--witness", wPath,
			"--org-name", name, "--owner-uid", formatUint32(oUID), "--owner-gid", formatUint32(oUID), "--owner-label", "owner-"+name)
		if err != nil {
			t.Fatalf("org create %s failed: %v\n%s", name, err, out)
		}
		var created struct {
			OrgID   string `json:"org_id"`
			VaultID string `json:"vault_id"`
			OwnerID string `json:"owner_id"`
		}
		if err := json.Unmarshal([]byte(out), &created); err != nil {
			t.Fatalf("parse org create output %q: %v", out, err)
		}

		cfg := isolatedConfigV2{
			Version:       2,
			OrgID:         created.OrgID,
			VaultID:       created.VaultID,
			ControlSocket: filepath.Join(ctrlDir, "control.sock"),
		}
		hSocks := make(map[uint32]string)
		for i, u := range humanUIDs {
			d := filepath.Join(hBase, fmt.Sprintf("h%d", i))
			mustMkdirOwned(t, d, bUID, u, os.ModeSetgid|0o750)
			sock := filepath.Join(d, "h.sock")
			hSocks[u] = sock
			cfg.Humans = append(cfg.Humans, isolatedHumanBinding{UID: u, GID: u, Socket: sock})
		}
		aSocks := make(map[uint32]string)
		for i, u := range agentUIDs {
			d := filepath.Join(aBase, fmt.Sprintf("a%d", i))
			mustMkdirOwned(t, d, bUID, u, os.ModeSetgid|0o750)
			sock := filepath.Join(d, "a.sock")
			aSocks[u] = sock
			cfg.Agents = append(cfg.Agents, isolatedOrgAgentBinding{UID: u, GID: u, Socket: sock})
		}
		cfgBytes, err := json.Marshal(cfg)
		if err != nil {
			t.Fatal(err)
		}
		cfgPath := filepath.Join(cfgDir, "isolated.json")
		writeFileOwned(t, cfgPath, cfgBytes, bUID, bUID, 0o400)

		return &orgFixture{
			name: name, brokerUID: bUID, ownerUID: oUID,
			vaultPath: vPath, witnessPath: wPath, stagingDir: stDir, cfgPath: cfgPath,
			ctrlSock: cfg.ControlSocket, humanSocks: hSocks, agentSocks: aSocks,
			orgID: created.OrgID, vaultID: created.VaultID, ownerID: created.OwnerID, pass: pass,
		}
	}

	extraHumans := ids[9:]
	orgA := provisionOrg("org-a", brokerA, ownerA, append([]uint32{ownerA, cmA, gmA, audA}, extraHumans...), []uint32{agentA1, agentA2})
	orgB := provisionOrg("org-b", brokerB, ownerB, []uint32{ownerB}, nil)

	startOrgBroker := func(f *orgFixture, startLocked bool) (*exec.Cmd, *daemonOutput) {
		args := []string{
			"daemon", "--vault", f.vaultPath, "--witness", f.witnessPath,
			"--mode", "isolated", "--isolated-config", f.cfgPath, "--idle-timeout", "5m",
		}
		if startLocked {
			args = append(args, "--start-locked")
		}
		cmd := exec.Command(tremelayBin, args...)
		cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + filepath.Dir(f.vaultPath)}
		cmd.SysProcAttr = &syscall.SysProcAttr{
			Credential: &syscall.Credential{Uid: f.brokerUID, Gid: f.brokerUID},
		}
		var pw io.WriteCloser
		if !startLocked {
			var err error
			pw, err = cmd.StdinPipe()
			if err != nil {
				t.Fatal(err)
			}
		}
		stdout, err := cmd.StdoutPipe()
		if err != nil {
			t.Fatal(err)
		}
		stderr := &daemonOutput{}
		cmd.Stderr = stderr
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		if pw != nil {
			_, _ = io.WriteString(pw, f.pass+"\n")
			_ = pw.Close()
		}
		got := readLineTimeout(t, stdout, 15*time.Second, stderr)
		if got != f.ctrlSock {
			_ = cmd.Process.Kill()
			t.Fatalf("%s daemon stdout = %q, want %q (stderr=%q)", f.name, got, f.ctrlSock, stderr.String())
		}
		return cmd, stderr
	}

	// ADR 0040's prototype and ADR 0041 organizational mode are separate
	// custody slices. Refuse feature flags on v2 before asking for a secret.
	if _, errOut, err := runAsStdout(brokerA, brokerA, []string{"PATH=" + os.Getenv("PATH"), "HOME=/tmp"}, tremelayBin,
		"daemon", "--vault", orgA.vaultPath, "--witness", orgA.witnessPath, "--mode", "isolated",
		"--isolated-config", orgA.cfgPath, "--start-locked", "--enable-browser-login-prototype",
		"--browser-config", "/nonexistent/browser.json"); err == nil || !strings.Contains(errOut, vault.ErrBrowserUnsupported.Error()) {
		t.Fatalf("v2 browser prototype was not refused: %v %q", err, errOut)
	}

	// Start Org A in --start-locked mode and Org B unlocked.
	cmdA, _ := startOrgBroker(orgA, true)
	t.Cleanup(func() {
		if cmdA.Process != nil {
			_ = cmdA.Process.Signal(syscall.SIGTERM)
			_ = cmdA.Wait()
		}
	})
	cmdB, _ := startOrgBroker(orgB, false)
	t.Cleanup(func() {
		if cmdB.Process != nil {
			_ = cmdB.Process.Signal(syscall.SIGTERM)
			_ = cmdB.Wait()
		}
	})

	humanEnv := func(f *orgFixture, uid uint32) []string {
		return []string{
			"PATH=" + os.Getenv("PATH"),
			"HOME=/tmp",
			daemonBrokerUIDEnv + "=" + formatUint32(f.brokerUID),
			humanSocketEnv + "=" + f.humanSocks[uid],
		}
	}

	// Hold four real idle human sockets per configured OS identity. The
	// children verify the sockets are alive before reporting readiness.
	admissionDir := filepath.Join(baseDir, "admission")
	mustMkdirOwned(t, admissionDir, 0, 0, 0o777)
	fillHumanSockets := func(uids []uint32, label string) func() {
		goFile := filepath.Join(admissionDir, label+".go")
		var children []*exec.Cmd
		var outputs []*bytes.Buffer
		var readyFiles []string
		for _, uid := range uids {
			ready := filepath.Join(admissionDir, fmt.Sprintf("%s-%d.ready", label, uid))
			cmd := exec.Command(probeBin, "-test.run=^TestOrgRealOSIdentitiesEndToEnd$")
			cmd.Env = append(os.Environ(), "TREMELAY_TEST_ORG_PROBE=hold_human_sockets",
				"PROBE_HUMAN_SOCK="+orgA.humanSocks[uid], "PROBE_BROKER_UID="+formatUint32(brokerA),
				"PROBE_READY_FILE="+ready, "PROBE_GO_FILE="+goFile)
			cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uid, Gid: uid}}
			out := new(bytes.Buffer)
			cmd.Stdout, cmd.Stderr = out, out
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			children = append(children, cmd)
			outputs = append(outputs, out)
			readyFiles = append(readyFiles, ready)
		}
		t.Cleanup(func() {
			for _, cmd := range children {
				if cmd.ProcessState == nil {
					_ = cmd.Process.Kill()
					_ = cmd.Wait()
				}
			}
		})
		for _, ready := range readyFiles {
			waitFileExists(t, ready, 15*time.Second)
		}
		return func() {
			if err := os.WriteFile(goFile, []byte("go"), 0o644); err != nil {
				t.Fatal(err)
			}
			for i, cmd := range children {
				if err := cmd.Wait(); err != nil {
					t.Fatalf("saturation probe: %v: %s", err, outputs[i].String())
				}
			}
		}
	}

	// OR-01: Non-owner cannot unlock Org A; owner unlocks Org A over peer-authenticated human socket!
	if out, err := runAsWithPipePass(cmA, cmA, humanEnv(orgA, cmA), orgA.pass, tremelayBin, "org", "unlock"); err == nil {
		t.Fatalf("unenrolled/non-owner unlocked Org A: %s", out)
	}
	// The start-locked broker cannot know roles yet. All 32 idle sockets
	// are held by mapped, unenrolled UIDs; the real owner must still get a
	// chance to authenticate and unlock with the owner's passphrase.
	releaseLocked := fillHumanSockets(extraHumans, "locked")
	if out, err := runAsWithPipePass(ownerA, ownerA, humanEnv(orgA, ownerA), orgA.pass, tremelayBin, "org", "unlock"); err != nil {
		t.Fatalf("owner unlock Org A failed: %v\n%s", err, out)
	}
	releaseLocked()

	// OR-01: Owner enrolls CM, GM, Auditor, and creates two agents via the human control plane.
	enroll := func(uid uint32, label, role string) string {
		out := runAsOK(t, ownerA, ownerA, humanEnv(orgA, ownerA), tremelayBin,
			"org", "member", "enroll", "--uid", formatUint32(uid), "--gid", formatUint32(uid), "--label", label, "--role", role)
		var m vault.OrgMember
		if err := json.Unmarshal([]byte(out), &m); err != nil {
			t.Fatalf("unmarshal member %q: %v", out, err)
		}
		return m.HumanID
	}
	_ = enroll(cmA, "bob-cm", vault.RoleCredentialManager)
	gmID := enroll(gmA, "carol-gm", vault.RoleGrantManager)
	_ = enroll(audA, "dave-aud", vault.RoleAuditor)

	for _, uid := range extraHumans {
		_ = enroll(uid, fmt.Sprintf("saturation-%d", uid), vault.RoleAuditor)
	}
	releaseHuman := fillHumanSockets(extraHumans[:7], "unlocked")
	// 28 ordinary sockets are held; a further known auditor cannot occupy
	// the reserve, but an owner can still make an authenticated request.
	if _, _, err := runAsStdout(extraHumans[7], extraHumans[7], humanEnv(orgA, extraHumans[7]), tremelayBin, "org", "status"); err == nil {
		t.Fatal("non-owner used owner reserve")
	}
	_ = runAsOK(t, ownerA, ownerA, humanEnv(orgA, ownerA), tremelayBin, "org", "status")
	releaseHuman()

	ownerStageDir := filepath.Join(baseDir, "owner-a-stage")
	mustMkdirOwned(t, ownerStageDir, ownerA, ownerA, 0o700)
	tokDir1 := filepath.Join(baseDir, "tok-a1")
	tokDir2 := filepath.Join(baseDir, "tok-a2")
	mustMkdirOwned(t, tokDir1, agentA1, agentA1, 0o700)
	mustMkdirOwned(t, tokDir2, agentA2, agentA2, 0o700)

	stageTok1 := filepath.Join(ownerStageDir, "ag1.token")
	stageTok2 := filepath.Join(ownerStageDir, "ag2.token")
	ag1ID := runAsOK(t, ownerA, ownerA, humanEnv(orgA, ownerA), tremelayBin,
		"org", "agent", "create", "--label", "agent-1", "--os-uid", formatUint32(agentA1), "--os-gid", formatUint32(agentA1), "--token-file", stageTok1)
	ag2ID := runAsOK(t, ownerA, ownerA, humanEnv(orgA, ownerA), tremelayBin,
		"org", "agent", "create", "--label", "agent-2", "--os-uid", formatUint32(agentA2), "--os-gid", formatUint32(agentA2), "--token-file", stageTok2)
	tokFile1 := filepath.Join(tokDir1, "token")
	tokFile2 := filepath.Join(tokDir2, "token")
	moveTokenCustody(t, stageTok1, tokFile1, agentA1, agentA1)
	moveTokenCustody(t, stageTok2, tokFile2, agentA2, agentA2)

	// OR-02: CM puts a synthetic Ed25519 credential; CM cannot retrieve it; Owner can.
	cmDir := filepath.Join(baseDir, "cm-a-home")
	mustMkdirOwned(t, cmDir, cmA, cmA, 0o700)
	edKey, _ := newEd25519Fixture(t)
	keyFile := filepath.Join(cmDir, "key.der")
	writeFileOwned(t, keyFile, edKey, cmA, cmA, 0o600)
	vault.Wipe(edKey)
	credOut := runAsOK(t, cmA, cmA, humanEnv(orgA, cmA), tremelayBin,
		"org", "credential", "put", "--label", "sign-key", "--type", vault.CredTypeEd25519, "--secret-file", keyFile)
	_ = os.Remove(keyFile)
	var credObj struct {
		ID string `json:"ID"`
	}
	if err := json.Unmarshal([]byte(credOut), &credObj); err != nil || credObj.ID == "" {
		t.Fatalf("parse credential put %q: %v", credOut, err)
	}
	if _, _, err := runAsStdout(cmA, cmA, humanEnv(orgA, cmA), tremelayBin, "org", "credential", "get", "--id", credObj.ID); err == nil {
		t.Fatal("credential_manager retrieved raw secret")
	}
	if _, _, err := runAsStdout(audA, audA, humanEnv(orgA, audA), tremelayBin, "org", "credential", "get", "--id", credObj.ID); err == nil {
		t.Fatal("auditor retrieved raw secret")
	}
	if _, _, err := runAsStdout(ownerA, ownerA, humanEnv(orgA, ownerA), tremelayBin, "org", "credential", "get", "--id", credObj.ID); err != nil {
		t.Fatalf("owner credential get failed: %v", err)
	}

	// The actual human CLI reaches the organizational rotation dispatcher.
	for _, uid := range []uint32{ownerA, cmA} {
		out := runAsOK(t, uid, uid, humanEnv(orgA, uid), tremelayBin,
			"org", "credential", "rotate", "--id", credObj.ID, "--status")
		var info vault.RotationInfo
		if err := json.Unmarshal([]byte(out), &info); err != nil {
			t.Fatal("invalid rotation status response")
		}
	}
	for _, uid := range []uint32{gmA, audA} {
		if _, _, err := runAsStdout(uid, uid, humanEnv(orgA, uid), tremelayBin,
			"org", "credential", "rotate", "--id", credObj.ID, "--status"); err == nil {
			t.Fatal("unauthorized role obtained rotation status")
		}
	}

	// Owner delegates credObj to GM; GM issues a grant to agent-1; Auditor reads secret-free audit.
	exp := time.Now().Add(time.Hour).UTC().Format(time.RFC3339)
	delegOut := runAsOK(t, ownerA, ownerA, humanEnv(orgA, ownerA), tremelayBin,
		"org", "delegation", "create", "--member", gmID, "--credential", credObj.ID,
		"--operation", vault.OpLocalArtifactAttest, "--agent", ag1ID, "--max-ttl", "1h", "--expires", exp)
	var delegObj vault.OrgDelegation
	if err := json.Unmarshal([]byte(delegOut), &delegObj); err != nil {
		t.Fatalf("parse delegation: %v", err)
	}
	grantOut := runAsOK(t, gmA, gmA, humanEnv(orgA, gmA), tremelayBin,
		"org", "grant", "create", "--agent", ag1ID, "--credential", credObj.ID,
		"--operation", vault.OpLocalArtifactAttest, "--resource", "org-a:release",
		"--expires", time.Now().Add(30*time.Minute).UTC().Format(time.RFC3339), "--delegation", delegObj.ID)
	var grantObj struct {
		ID string `json:"ID"`
	}
	if err := json.Unmarshal([]byte(grantOut), &grantObj); err != nil || grantObj.ID == "" {
		t.Fatalf("parse grant create %q: %v", grantOut, err)
	}

	runOrgProbeOK := func(uid uint32, probe string, extra map[string]string) {
		env := append([]string{}, os.Environ()...)
		env = append(env, "TREMELAY_TEST_ORG_PROBE="+probe)
		for k, v := range extra {
			env = append(env, k+"="+v)
		}
		out, err := runAs(uid, uid, env, nil, probeBin, "-test.run=^TestOrgRealOSIdentitiesEndToEnd$")
		if err != nil {
			t.Fatalf("org probe %q (uid=%d) failed: %v\n%s", probe, uid, err, out)
		}
	}

	// OR-06 / AGENTS.md invariant 4: Recognized credential actions rejected during wire
	// parameter validation MUST still be audited with peer attribution and zero secret leakage.
	runOrgProbeOK(ownerA, "wire_validation_denials", map[string]string{
		"PROBE_HUMAN_SOCK": orgA.humanSocks[ownerA],
		"PROBE_BROKER_UID": formatUint32(brokerA),
		"PROBE_CRED_ID":    credObj.ID,
		"PROBE_ROLE":       vault.RoleOwner,
	})
	runOrgProbeOK(cmA, "wire_validation_denials", map[string]string{
		"PROBE_HUMAN_SOCK": orgA.humanSocks[cmA],
		"PROBE_BROKER_UID": formatUint32(brokerA),
		"PROBE_CRED_ID":    credObj.ID,
		"PROBE_ROLE":       vault.RoleCredentialManager,
	})

	// Auditor reads audit & verifies chain; CM & GM cannot read audit.
	auditOut := runAsOK(t, audA, audA, humanEnv(orgA, audA), tremelayBin, "org", "audit", "list", "--limit", "50")
	if !strings.Contains(auditOut, orgA.orgID) || !strings.Contains(auditOut, delegObj.ID) {
		t.Fatalf("auditor audit list missing org/delegation attribution: %s", auditOut)
	}
	if strings.Contains(auditOut, "wire-secret-sentinel") {
		t.Fatalf("wire-validation rejection leaked secret sentinel into audit: %s", auditOut)
	}
	var auditRows []vault.AuditRecord
	if err := json.Unmarshal([]byte(auditOut), &auditRows); err != nil {
		t.Fatalf("unmarshal audit list: %v", err)
	}
	var ownerWireGetDenied, cmWireGetRoleDenied, cmWirePutDenied int
	for _, r := range auditRows {
		switch {
		case r.Action == "credential_get" && r.ActorID == orgA.ownerID && r.ActorRole == vault.RoleOwner && r.Result == "denied":
			ownerWireGetDenied++
		case r.Action == "credential_get" && r.ActorRole == vault.RoleCredentialManager && r.Result == "denied_role":
			cmWireGetRoleDenied++
		case r.Action == "credential_put" && r.ActorRole == vault.RoleCredentialManager && r.Result == "denied":
			cmWirePutDenied++
		}
	}
	if ownerWireGetDenied < 2 || cmWireGetRoleDenied < 3 || cmWirePutDenied < 1 {
		t.Fatalf("missing audited wire-validation denials: ownerGet=%d (want>=2) cmGetRole=%d (want>=3) cmPut=%d (want>=1)",
			ownerWireGetDenied, cmWireGetRoleDenied, cmWirePutDenied)
	}
	runAsOK(t, audA, audA, humanEnv(orgA, audA), tremelayBin, "org", "audit", "verify")
	if _, _, err := runAsStdout(cmA, cmA, humanEnv(orgA, cmA), tremelayBin, "org", "audit", "list"); err == nil {
		t.Fatal("credential_manager read audit list")
	}

	// OR-02 & OR-03 & OR-04: Real OS probes for custody, memory isolation, cross-org isolation, and agent denial!
	custodyEnv := map[string]string{
		"PROBE_VAULT":      orgA.vaultPath,
		"PROBE_WITNESS":    orgA.witnessPath,
		"PROBE_CONFIG":     orgA.cfgPath,
		"PROBE_CTRL_SOCK":  orgA.ctrlSock,
		"PROBE_OWNER_SOCK": orgA.humanSocks[ownerA],
		"PROBE_ORGB_SOCK":  orgB.humanSocks[ownerB],
		"PROBE_BROKER_PID": strconv.Itoa(cmdA.Process.Pid),
	}
	// Non-owner member (cmA) and agent (agentA1) CANNOT read/write vault, witness, config, /proc/PID/mem, ptrace, or reach owner/OrgB sockets!
	runOrgProbeOK(cmA, "custody_and_cross_org", custodyEnv)
	runOrgProbeOK(agentA1, "custody_and_cross_org", custodyEnv)

	// OR-02: Agent cannot invoke the human control plane (neither via owner socket nor via its own agent socket).
	if _, _, err := runAsStdout(agentA1, agentA1, []string{
		"PATH=" + os.Getenv("PATH"), "HOME=/tmp",
		daemonBrokerUIDEnv + "=" + formatUint32(brokerA),
		humanSocketEnv + "=" + orgA.agentSocks[agentA1],
	}, tremelayBin, "org", "status"); err == nil {
		t.Fatal("agent invoked human control plane over agent socket")
	}

	// OR-03: Org B owner cannot reference Org A's credential ID or read Org A's audit.
	if _, _, err := runAsStdout(ownerB, ownerB, humanEnv(orgB, ownerB), tremelayBin, "org", "credential", "get", "--id", credObj.ID); err == nil {
		t.Fatal("Org B owner retrieved Org A credential")
	}
	auditB := runAsOK(t, ownerB, ownerB, humanEnv(orgB, ownerB), tremelayBin, "org", "audit", "list", "--limit", "50")
	if strings.Contains(auditB, orgA.orgID) || strings.Contains(auditB, credObj.ID) {
		t.Fatalf("Org B audit contains Org A data: %s", auditB)
	}

	// OR-05: Stale open human session AND stale open agent MCP session!
	syncDir := filepath.Join(baseDir, "sync")
	mustMkdirOwned(t, syncDir, 0, 0, 0o777)
	humanReady := filepath.Join(syncDir, "human.ready")
	humanGo := filepath.Join(syncDir, "human.go")
	agentReady := filepath.Join(syncDir, "agent.ready")
	agentGo := filepath.Join(syncDir, "agent.go")

	// Start persistent open GM human connection probe and persistent open agent-1 MCP connection probe.
	startAsyncProbe := func(uid uint32, probe string, extra map[string]string) (*exec.Cmd, *bytes.Buffer) {
		env := append([]string{}, os.Environ()...)
		env = append(env, "TREMELAY_TEST_ORG_PROBE="+probe)
		for k, v := range extra {
			env = append(env, k+"="+v)
		}
		cmd := exec.Command(probeBin, "-test.run=^TestOrgRealOSIdentitiesEndToEnd$")
		cmd.Env = env
		cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uid, Gid: uid}}
		var out bytes.Buffer
		cmd.Stdout = &out
		cmd.Stderr = &out
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		return cmd, &out
	}

	hProbeCmd, hProbeOut := startAsyncProbe(gmA, "stale_human_session", map[string]string{
		"PROBE_HUMAN_SOCK": orgA.humanSocks[gmA],
		"PROBE_BROKER_UID": formatUint32(brokerA),
		"PROBE_READY_FILE": humanReady,
		"PROBE_GO_FILE":    humanGo,
	})
	aProbeCmd, aProbeOut := startAsyncProbe(agentA1, "stale_agent_session", map[string]string{
		"PROBE_TREMELAY":   tremelayBin,
		"PROBE_TOKEN_FILE": tokFile1,
		"PROBE_AGENT_SOCK": orgA.agentSocks[agentA1],
		"PROBE_BROKER_UID": formatUint32(brokerA),
		"PROBE_GRANT_ID":   grantObj.ID,
		"PROBE_READY_FILE": agentReady,
		"PROBE_GO_FILE":    agentGo,
	})
	waitFileExists(t, humanReady, 15*time.Second)
	waitFileExists(t, agentReady, 15*time.Second)

	// Take backup BEFORE removing GM so we can test OR-07 stale restore refusal below!
	staleBackup := filepath.Join(orgA.stagingDir, "pre-offboard.backup")
	cpText := runAsOK(t, ownerA, ownerA, humanEnv(orgA, ownerA), tremelayBin, "org", "backup", "--output", staleBackup)
	cpFile := filepath.Join(orgA.stagingDir, "pre-offboard.cp")
	writeFileOwned(t, cpFile, []byte(cpText+"\n"), brokerA, brokerA, 0o600)

	// Owner removes GM! Both the open GM socket AND the open agent-1 MCP connection (backed by GM's grant) MUST fail closed on their next request!
	runAsOK(t, ownerA, ownerA, humanEnv(orgA, ownerA), tremelayBin, "org", "member", "remove", "--member", gmID)
	_ = os.WriteFile(humanGo, []byte("go"), 0o644)
	_ = os.WriteFile(agentGo, []byte("go"), 0o644)
	if err := hProbeCmd.Wait(); err != nil {
		t.Fatalf("stale human session probe failed: %v\n%s", err, hProbeOut.String())
	}
	if err := aProbeCmd.Wait(); err != nil {
		t.Fatalf("stale agent session probe failed: %v\n%s", err, aProbeOut.String())
	}

	// OR-07: Owner locks broker; stale restore fails closed against witness v2; restart preserves revoked GM!
	runAsOK(t, ownerA, ownerA, humanEnv(orgA, ownerA), tremelayBin, "org", "lock")
	_ = cmdA.Wait()

	restoreTarget := filepath.Join(orgA.stagingDir, "revived.db")
	bEnv := []string{"PATH=" + os.Getenv("PATH"), "HOME=" + filepath.Dir(orgA.vaultPath), "TREMELAY_PASSPHRASE=" + orgA.pass}
	out, err := runAs(brokerA, brokerA, bEnv, nil, tremelayBin,
		"vault", "restore", "--input", staleBackup, "--path", restoreTarget, "--checkpoint-file", cpFile, "--witness", orgA.witnessPath)
	if err == nil {
		t.Fatalf("stale restore unexpectedly succeeded: %s", out)
	}
	if !strings.Contains(out, vault.ErrWitness.Error()) {
		t.Fatalf("stale restore failed for unexpected reason: %v\n%s", err, out)
	}

	// Restart Org A broker and verify GM remains denied after restart.
	cmdA2, _ := startOrgBroker(orgA, false)
	t.Cleanup(func() {
		if cmdA2.Process != nil {
			_ = cmdA2.Process.Signal(syscall.SIGTERM)
			_ = cmdA2.Wait()
		}
	})
	if _, _, err := runAsStdout(gmA, gmA, humanEnv(orgA, gmA), tremelayBin, "org", "grant", "list"); err == nil {
		t.Fatal("removed GM succeeded after broker restart")
	}

	// ADR 0041 §6.1 regression: Explicit agent_id in isolated.json v2 whose stored
	// OS binding mismatches the socket UID MUST be rejected both at startup (!startLocked)
	// and on --start-locked owner unlock.
	runAsOK(t, ownerA, ownerA, humanEnv(orgA, ownerA), tremelayBin, "org", "lock")
	_ = cmdA2.Wait()
	badCfg := isolatedConfigV2{
		Version:       2,
		OrgID:         orgA.orgID,
		VaultID:       orgA.vaultID,
		ControlSocket: orgA.ctrlSock,
		Humans:        []isolatedHumanBinding{{UID: ownerA, GID: ownerA, Socket: orgA.humanSocks[ownerA]}},
		// ag1ID is bound to agentA1 in vault, NOT agentA2!
		Agents: []isolatedOrgAgentBinding{{AgentID: ag1ID, UID: agentA2, GID: agentA2, Socket: orgA.agentSocks[agentA2]}},
	}
	badCfgBytes, err := json.Marshal(badCfg)
	if err != nil {
		t.Fatal(err)
	}
	badCfgPath := filepath.Join(filepath.Dir(orgA.cfgPath), "isolated-mismatch.json")
	writeFileOwned(t, badCfgPath, badCfgBytes, brokerA, brokerA, 0o400)
	// Case A: unlocked startup refuses mismatched explicit agent_id.
	if out, err := runAsWithPipePass(brokerA, brokerA, []string{"PATH=" + os.Getenv("PATH"), "HOME=" + filepath.Dir(orgA.vaultPath)}, orgA.pass,
		tremelayBin, "daemon", "--vault", orgA.vaultPath, "--witness", orgA.witnessPath, "--mode", "isolated", "--isolated-config", badCfgPath, "--idle-timeout", "5m"); err == nil {
		t.Fatalf("daemon started with mismatched explicit agent_id OS binding: %s", out)
	} else if !strings.Contains(out, errIsolatedAgentUnknown.Error()) {
		t.Fatalf("daemon failed for unexpected reason: %v\n%s", err, out)
	}
	// Case B: --start-locked refuses owner unlock when explicit agent_id OS binding mismatches.
	badOrgA := *orgA
	badOrgA.cfgPath = badCfgPath
	cmdBad, _ := startOrgBroker(&badOrgA, true)
	t.Cleanup(func() {
		if cmdBad.Process != nil {
			_ = cmdBad.Process.Signal(syscall.SIGTERM)
			_ = cmdBad.Wait()
		}
	})
	if out, err := runAsWithPipePass(ownerA, ownerA, humanEnv(&badOrgA, ownerA), orgA.pass, tremelayBin, "org", "unlock"); err == nil {
		t.Fatalf("--start-locked unlock accepted mismatched explicit agent_id OS binding: %s", out)
	} else if !strings.Contains(out, errIsolatedAgentUnknown.Error()) {
		t.Fatalf("--start-locked unlock failed for unexpected reason: %v\n%s", err, out)
	}
	_ = ag2ID
	_ = tokFile2
}

func runOrgProbe(t *testing.T, probe string) {
	switch probe {
	case "hold_human_sockets":
		buid, _ := parseUint32Flag(os.Getenv("PROBE_BROKER_UID"))
		for i := 0; i < maxHumanPerUIDConns; i++ {
			client, err := dialHumanControlSocket(os.Getenv("PROBE_HUMAN_SOCK"), buid)
			if err != nil {
				t.Fatal(err)
			}
			defer client.Close()
			if err := client.conn.SetReadDeadline(time.Now().Add(40 * time.Millisecond)); err != nil {
				t.Fatal(err)
			}
			_, err = client.conn.Read(make([]byte, 1))
			if ne, ok := err.(net.Error); !ok || !ne.Timeout() {
				t.Fatalf("idle socket was not admitted: %v", err)
			}
			_ = client.conn.SetReadDeadline(time.Time{})
		}
		if err := os.WriteFile(os.Getenv("PROBE_READY_FILE"), []byte("ready"), 0o644); err != nil {
			t.Fatal(err)
		}
		waitFileExists(t, os.Getenv("PROBE_GO_FILE"), 15*time.Second)
	case "custody_and_cross_org":
		for _, p := range []string{os.Getenv("PROBE_VAULT"), os.Getenv("PROBE_WITNESS"), os.Getenv("PROBE_CONFIG")} {
			if _, err := os.ReadFile(p); err == nil {
				t.Fatalf("unprivileged user read protected file %s", p)
			}
			if f, err := os.OpenFile(p, os.O_WRONLY|os.O_APPEND, 0); err == nil {
				_ = f.Close()
				t.Fatalf("unprivileged user opened %s for write", p)
			}
		}
		for _, sock := range []string{os.Getenv("PROBE_CTRL_SOCK"), os.Getenv("PROBE_OWNER_SOCK"), os.Getenv("PROBE_ORGB_SOCK")} {
			if c, err := net.Dial("unix", sock); err == nil {
				_ = c.Close()
				t.Fatalf("unprivileged user connected to forbidden socket %s", sock)
			}
		}
		pid := os.Getenv("PROBE_BROKER_PID")
		if _, err := os.ReadFile("/proc/" + pid + "/mem"); err == nil {
			t.Fatal("unprivileged user read broker /proc/PID/mem")
		}
		pidNum, _ := strconv.Atoi(pid)
		if err := syscall.PtraceAttach(pidNum); err == nil {
			_ = syscall.PtraceDetach(pidNum)
			t.Fatal("unprivileged user ptrace-attached to broker")
		}
	case "wire_validation_denials":
		buid, _ := parseUint32Flag(os.Getenv("PROBE_BROKER_UID"))
		client, err := dialHumanControlSocket(os.Getenv("PROBE_HUMAN_SOCK"), buid)
		if err != nil {
			t.Fatalf("dial human socket: %v", err)
		}
		defer client.Close()
		// Wrong type for id + unknown field on credential_get.
		if _, err := client.Call("credential_get", map[string]any{"id": 12345}); err == nil {
			t.Fatal("malformed credential_get (wrong id type) succeeded")
		} else if os.Getenv("PROBE_ROLE") == vault.RoleCredentialManager && !strings.Contains(err.Error(), vault.ErrDeniedRole.Error()) {
			t.Fatalf("cm malformed credential_get = %v, want %v", err, vault.ErrDeniedRole)
		}
		if _, err := client.Call("credential_get", map[string]any{"id": os.Getenv("PROBE_CRED_ID"), "extra": "unknown"}); err == nil {
			t.Fatal("malformed credential_get (unknown field) succeeded")
		} else if os.Getenv("PROBE_ROLE") == vault.RoleCredentialManager && !strings.Contains(err.Error(), vault.ErrDeniedRole.Error()) {
			t.Fatalf("cm unknown-field credential_get = %v, want %v", err, vault.ErrDeniedRole)
		}
		if os.Getenv("PROBE_ROLE") == vault.RoleCredentialManager {
			// Invalid base64 on credential_put with secret sentinel must be audited secret-free.
			if _, err := client.Call("credential_put", map[string]any{
				"label": "bad-put", "type": "api_key", "secret_b64": "!!!wire-secret-sentinel!!!",
			}); err == nil {
				t.Fatal("malformed credential_put (invalid base64) succeeded")
			}
		}
	case "stale_human_session":
		buid, _ := parseUint32Flag(os.Getenv("PROBE_BROKER_UID"))
		client, err := dialHumanControlSocket(os.Getenv("PROBE_HUMAN_SOCK"), buid)
		if err != nil {
			t.Fatalf("dial human socket: %v", err)
		}
		defer client.Close()
		if _, err := client.Call("org_grant_list", wireListGrantsParams{}); err != nil {
			t.Fatalf("pre-removal org_grant_list failed: %v", err)
		}
		if err := os.WriteFile(os.Getenv("PROBE_READY_FILE"), []byte("ready"), 0o644); err != nil {
			t.Fatal(err)
		}
		waitFileExists(t, os.Getenv("PROBE_GO_FILE"), 15*time.Second)
		if _, err := client.Call("org_grant_list", wireListGrantsParams{}); err == nil {
			t.Fatal("stale open human session still succeeded after member removal")
		}
	case "stale_agent_session":
		cmd := exec.Command(os.Getenv("PROBE_TREMELAY"),
			"mcp", "--daemon",
			"--token-file", os.Getenv("PROBE_TOKEN_FILE"),
			"--daemon-socket", os.Getenv("PROBE_AGENT_SOCK"),
			"--broker-uid", os.Getenv("PROBE_BROKER_UID"),
		)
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
			t.Fatalf("mcp init: %v (%s)", err, stderr.String())
		}
		_, _ = io.WriteString(in, initializedFrame+"\n")
		_, _ = io.WriteString(in, `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"list_capabilities","arguments":{}}}`+"\n")
		beforeList, err := reader.ReadString('\n')
		if err != nil {
			t.Fatalf("list before GM removal: %v (%s)", err, stderr.String())
		}
		entries := capabilityEntries(t, beforeList)
		var handle string
		for _, e := range entries {
			if e.Resource == "org-a:release" {
				handle = e.Handle
			}
		}
		if handle == "" {
			t.Fatalf("missing delegated grant handle before GM removal: %q", beforeList)
		}
		payloadB64 := base64.StdEncoding.EncodeToString([]byte("org-a-release-artifact"))
		invokeFrame := func(id int) string {
			return fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"method":"tools/call","params":{"name":"invoke_capability","arguments":{"handle":%q,"payload":%q}}}`, id, handle, payloadB64)
		}
		_, _ = io.WriteString(in, invokeFrame(3)+"\n")
		beforeInvoke, err := reader.ReadString('\n')
		if err != nil || !strings.Contains(beforeInvoke, "signature") {
			t.Fatalf("invoke before GM removal = %q %v (%s)", beforeInvoke, err, stderr.String())
		}
		if err := os.WriteFile(os.Getenv("PROBE_READY_FILE"), []byte("ready"), 0o644); err != nil {
			t.Fatal(err)
		}
		waitFileExists(t, os.Getenv("PROBE_GO_FILE"), 15*time.Second)
		// Next invoke on the SAME persistent open MCP session MUST fail closed after GM removal!
		_, _ = io.WriteString(in, invokeFrame(4)+"\n")
		afterInvoke, err := reader.ReadString('\n')
		if err != nil {
			t.Fatalf("read invoke after GM removal: %v (%s)", err, stderr.String())
		}
		if strings.Contains(afterInvoke, "signature") || !strings.Contains(afterInvoke, `"isError":true`) {
			t.Fatalf("delegated grant invoke still succeeded on open agent session after GM removal: %q", afterInvoke)
		}
		_, _ = io.WriteString(in, `{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"list_capabilities","arguments":{}}}`+"\n")
		afterList, err := reader.ReadString('\n')
		if err != nil {
			t.Fatalf("read list after GM removal: %v (%s)", err, stderr.String())
		}
		var foundRevoked bool
		for _, e := range capabilityEntries(t, afterList) {
			if e.Resource == "org-a:release" {
				if e.Status != "revoked" {
					t.Fatalf("delegated grant status = %q on open agent session after GM removal, want revoked: %q", e.Status, afterList)
				}
				foundRevoked = true
			}
		}
		if !foundRevoked {
			t.Fatalf("expected revoked entry for org-a:release after GM removal: %q", afterList)
		}
		_ = in.Close()
		_ = cmd.Wait()
	default:
		t.Fatalf("unknown org probe %q", probe)
	}
}

// The human wire dispatcher must stay available even when every agent slot is
// occupied, and human requests must not expand the agent admission ceiling.
func TestOrgOwnerRequestsUnderAgentSaturation(t *testing.T) {
	root := t.TempDir()
	vaultDir := filepath.Join(root, "vault")
	witnessDir := filepath.Join(root, "witness")
	if err := os.Mkdir(vaultDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := vault.CreateWitnessDir(witnessDir); err != nil {
		t.Fatal(err)
	}
	pass := []byte("org-test-" + randHex(t, 14))
	defer vault.Wipe(pass)
	const ownerUID = 3001
	s, _, err := vault.CreateOrgWithWitness(filepath.Join(vaultDir, "org.db"), filepath.Join(witnessDir, "org.witness"), "test organization", ownerUID, ownerUID, "owner", pass, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Lock()
	d := &daemon{session: s, ctx: context.Background(), timer: time.NewTimer(time.Hour), idle: time.Hour, locked: make(chan struct{})}
	defer d.timer.Stop()
	b := &orgBrokerServer{session: s, d: d, pacer: newHumanDenialPacer()}
	for i := 0; i < maxDaemonConnections; i++ {
		if !d.enter() {
			t.Fatalf("agent slot %d refused", i)
		}
		defer d.leave()
	}
	if d.enter() {
		t.Fatal("agent ceiling exceeded")
	}
	for _, action := range []string{"org_status", "org_lock"} {
		resp, shouldLock := b.dispatchHumanRequest(ownerUID, []byte(`{"action":"`+action+`","params":{}}`))
		var result humanResponse
		if err := json.Unmarshal(resp, &result); err != nil || !result.OK || shouldLock != (action == "org_lock") {
			t.Fatalf("owner %s rejected at agent saturation: %s", action, resp)
		}
	}
	if d.enter() {
		t.Fatal("human request expanded agent ceiling")
	}
}

// All organizational rotation modes are routed through HumanPrincipal, with
// real encrypted test vault state and an entirely synthetic provider.
func TestOrgRotationWireModesAndRoleAudit(t *testing.T) {
	root := canonicalTestRoot(t)
	vDir, wDir := filepath.Join(root, "vault"), filepath.Join(root, "witness")
	if err := os.Mkdir(vDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := vault.CreateWitnessDir(wDir); err != nil {
		t.Fatal(err)
	}
	pass := []byte("org-rotation-test-" + randHex(t, 14))
	defer vault.Wipe(pass)
	const ownerUID, cmUID, gmUID, audUID = 3001, 3002, 3003, 3004
	s, _, err := vault.CreateOrgWithWitness(filepath.Join(vDir, "org.db"), filepath.Join(wDir, "org.witness"), "test organization", ownerUID, ownerUID, "owner", pass, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Lock()
	owner, err := s.HumanByOSUID(ownerUID)
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range []struct {
		uid  uint32
		role string
	}{{cmUID, vault.RoleCredentialManager}, {gmUID, vault.RoleGrantManager}, {audUID, vault.RoleAuditor}} {
		if _, err := owner.EnrollMember(vault.OrgMemberSpec{Label: m.role, OSUID: m.uid, OSGID: m.uid, Roles: []string{m.role}}); err != nil {
			t.Fatal(err)
		}
	}
	old, replacement := "old-synthetic-"+randHex(t, 12), "new-synthetic-"+randHex(t, 12)
	cred, err := owner.PutCredential("rotation fixture", "api_key", []byte(old), vault.PutOptions{})
	if err != nil {
		t.Fatal(err)
	}
	stub := &cliStubProvider{name: vault.ProviderCloudflareAPIToken, newSecret: []byte(replacement), candRef: "candidate-1", predRef: "old-1", failRevoke: true}
	origFactory := newCLIRotationProvider
	newCLIRotationProvider = func(_ *vault.Session, name string) (vault.RotationProvider, error) {
		if name != stub.name {
			return nil, vault.ErrInvalid
		}
		return stub, nil
	}
	defer func() { newCLIRotationProvider = origFactory }()
	d := &daemon{session: s, ctx: context.Background(), timer: time.NewTimer(time.Hour), idle: time.Hour, locked: make(chan struct{})}
	defer d.timer.Stop()
	b := &orgBrokerServer{session: s, d: d, pacer: newHumanDenialPacer()}
	call := func(uid uint32, p wireOrgRotateParams, wantOK bool) json.RawMessage {
		t.Helper()
		p.ID = cred.ID
		raw, err := json.Marshal(p)
		if err != nil {
			t.Fatal(err)
		}
		req, err := json.Marshal(humanRequest{Action: "credential_rotate", Params: raw})
		if err != nil {
			t.Fatal(err)
		}
		resp, _ := b.dispatchHumanRequest(uid, req)
		if bytes.Contains(resp, []byte(old)) || bytes.Contains(resp, []byte(replacement)) || bytes.Contains(resp, stub.newSecret) {
			t.Fatal("rotation response leaked credential material")
		}
		var result humanResponse
		if err := json.Unmarshal(resp, &result); err != nil || result.OK != wantOK {
			t.Fatalf("rotation mode %+v for UID %d failed expected OK=%v: %s", p, uid, wantOK, resp)
		}
		return result.Data
	}
	// Unauthorized roles cannot execute any mode or contact the provider.
	for _, uid := range []uint32{gmUID, audUID} {
		for _, p := range []wireOrgRotateParams{{Provider: stub.name}, {Resume: true}, {Abort: true}, {Abandon: true}, {Status: true}} {
			call(uid, p, false)
		}
	}
	if stub.mintCalls != 0 || len(stub.revokedRefs) != 0 {
		t.Fatal("unauthorized rotation contacted provider")
	}
	// Owner initiates rotation; manager sees status and resumes with provider
	// inferred from pending state, without minting a second replacement.
	call(ownerUID, wireOrgRotateParams{Provider: stub.name}, false)
	var info vault.RotationInfo
	if err := json.Unmarshal(call(cmUID, wireOrgRotateParams{Status: true}, true), &info); err != nil || info.PendingPhase != "revoking" {
		t.Fatalf("unexpected pending state: %+v", info)
	}
	call(cmUID, wireOrgRotateParams{Abort: true}, false)
	stub.failRevoke = false
	var out rotateOutput
	if err := json.Unmarshal(call(cmUID, wireOrgRotateParams{Resume: true}, true), &out); err != nil || out.SecretVersion != 2 || out.Rotation.PendingPhase != "" || stub.mintCalls != 1 {
		t.Fatalf("resume failed: %+v", out)
	}
	// A validation failure leaves cleanup pending if revoke failed.
	stub.newSecret, stub.candRef, stub.predRef = []byte("invalid-synthetic-"+randHex(t, 12)), "candidate-2", "candidate-1"
	stub.failVal, stub.failRevoke = true, true
	call(cmUID, wireOrgRotateParams{Provider: stub.name}, false)
	stub.failRevoke = false
	call(ownerUID, wireOrgRotateParams{Abort: true}, true)
	stub.candRef = "candidate-3"
	stub.failRevoke = true
	call(cmUID, wireOrgRotateParams{Provider: stub.name}, false)
	before := len(stub.revokedRefs)
	call(ownerUID, wireOrgRotateParams{Abandon: true}, true)
	if len(stub.revokedRefs) != before {
		t.Fatal("abandon contacted provider")
	}
	call(cmUID, wireOrgRotateParams{Status: true, Resume: true}, false)
	bad, _ := b.dispatchHumanRequest(cmUID, []byte(`{"action":"credential_rotate","params":{"id":17,"unexpected":true}}`))
	var result humanResponse
	if err := json.Unmarshal(bad, &result); err != nil || result.OK {
		t.Fatal("malformed rotation accepted")
	}
	rows, err := owner.AuditHistory(vault.AuditFilter{Action: "credential_rotate", Limit: 100})
	if err != nil {
		t.Fatal(err)
	}
	denied := map[string]int{}
	allowed := map[string]bool{}
	for _, row := range rows {
		if row.Result == "denied_role" {
			denied[row.ActorRole]++
		}
		if row.Result == "allowed" || row.Result == "rotated" || row.Result == "aborted" {
			allowed[row.ActorRole] = true
		}
		if row.Result == "denied" {
			denied[row.ActorRole]++
		}
	}
	if denied[vault.RoleGrantManager] < 5 || denied[vault.RoleAuditor] < 5 || denied[vault.RoleCredentialManager] < 2 || !allowed[vault.RoleOwner] || !allowed[vault.RoleCredentialManager] {
		t.Fatalf("missing actor-attributed rotation audit: denied=%v allowed=%v", denied, allowed)
	}
	if serialized, err := json.Marshal(rows); err != nil || bytes.Contains(serialized, []byte(old)) || bytes.Contains(serialized, []byte(replacement)) || bytes.Contains(serialized, stub.newSecret) {
		t.Fatal("rotation audit leaked secret")
	}
	if _, err := owner.VerifyAuditInSession(); err != nil {
		t.Fatal(err)
	}
}

func TestOrgHumanAdmissionReservesLiveOwners(t *testing.T) {
	root := canonicalTestRoot(t)
	vDir, wDir := filepath.Join(root, "vault"), filepath.Join(root, "witness")
	if err := os.Mkdir(vDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := vault.CreateWitnessDir(wDir); err != nil {
		t.Fatal(err)
	}
	pass := []byte("org-admission-test-" + randHex(t, 14))
	defer vault.Wipe(pass)
	const ownerUID, secondUID = 3001, 3002
	s, _, err := vault.CreateOrgWithWitness(filepath.Join(vDir, "org.db"), filepath.Join(wDir, "org.witness"), "test organization", ownerUID, ownerUID, "owner", pass, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Lock()
	owner, err := s.HumanByOSUID(ownerUID)
	if err != nil {
		t.Fatal(err)
	}
	second, err := owner.EnrollMember(vault.OrgMemberSpec{Label: "second owner", OSUID: secondUID, OSGID: secondUID, Roles: []string{vault.RoleOwner}})
	if err != nil {
		t.Fatal(err)
	}
	owners, err := s.ActiveOrgOwnerUIDs()
	if err != nil || !owners[ownerUID] || !owners[secondUID] {
		t.Fatalf("live owner lookup: %v %v", owners, err)
	}
	a := newOrgHumanAdmission()
	acquire := func(uid uint32, want bool) net.Conn {
		t.Helper()
		c, p := net.Pipe()
		t.Cleanup(func() { _ = c.Close(); _ = p.Close() })
		if got := a.acquire(c, uid, owners, false); got != want {
			t.Fatalf("UID %d admission = %v, want %v", uid, got, want)
		}
		return c
	}
	for i := 0; i < maxHumanGlobalConns-humanOwnerReserve; i++ {
		acquire(uint32(4000+i/maxHumanPerUIDConns), true)
	}
	acquire(4000, false) // per UID ceiling
	acquire(4999, false) // ordinary users cannot access reserve
	for i := 0; i < humanOwnerReserve; i++ {
		acquire(secondUID, true)
	}
	acquire(secondUID, false)
	if len(a.slots) != maxHumanGlobalConns {
		t.Fatal("global cap not saturated")
	}
	// Another owner never evicts ordinary peers when the reserved slots
	// are occupied by current owners; reclaim is only for stale capacity.
	acquire(ownerUID, false)

	// Revoking a previously admitted owner's role must not leave a stale
	// reserve claim. A current owner can reclaim capacity, but not the
	// demoted UID. Removing/re-enrolling is likewise resolved live.
	if _, err := owner.SetMemberRoles(second.HumanID, []string{vault.RoleAuditor}, vault.OwnerGrantsRevoke); err != nil {
		t.Fatal(err)
	}
	owners, err = s.ActiveOrgOwnerUIDs()
	if err != nil || owners[secondUID] || !owners[ownerUID] {
		t.Fatalf("demoted UID retained owner priority: %v %v", owners, err)
	}
	acquire(4999, false)
	for i := 0; i < humanOwnerReserve; i++ {
		acquire(ownerUID, true)
	}
	if len(a.slots) != maxHumanGlobalConns {
		t.Fatal("owner reclaimed without maintaining cap")
	}
	if err := owner.RemoveMember(second.HumanID, ""); err != nil {
		t.Fatal(err)
	}
	owners, err = s.ActiveOrgOwnerUIDs()
	if err != nil || owners[secondUID] {
		t.Fatalf("removed UID retained owner priority: %v %v", owners, err)
	}
	acquire(secondUID, false)
}

func TestOrgLockedAdmissionReclaimsOnlyIdle(t *testing.T) {
	a := newOrgHumanAdmission()
	acquire := func(uid uint32, want bool) net.Conn {
		t.Helper()
		c, p := net.Pipe()
		t.Cleanup(func() { _ = c.Close(); _ = p.Close() })
		if got := a.acquire(c, uid, nil, true); got != want {
			t.Fatalf("locked UID %d admission = %v, want %v", uid, got, want)
		}
		return c
	}
	var all []net.Conn
	for i := 0; i < maxHumanGlobalConns; i++ {
		all = append(all, acquire(uint32(4000+i/maxHumanPerUIDConns), true))
	}
	acquire(4000, false) // per-UID cap remains in force even before unlock
	if !a.request(all[0], true) {
		t.Fatal("could not mark active unlock request")
	}
	incoming := acquire(4999, true)
	if _, ok := a.slots[all[0]]; !ok {
		t.Fatal("evicted active unlock request")
	}
	if _, ok := a.slots[all[1]]; ok {
		t.Fatal("did not reclaim oldest idle connection")
	}
	if a.request(all[1], true) {
		t.Fatal("evicted socket still allowed a request")
	}
	a.release(all[1]) // stale handler exit must not decrement another slot
	if len(a.slots) != maxHumanGlobalConns {
		t.Fatal("global count changed after stale release")
	}
	for c := range a.slots {
		if !a.request(c, true) {
			t.Fatal("active slot lost")
		}
	}
	acquire(4998, false) // full active pool is never evicted
	if _, ok := a.slots[incoming]; !ok {
		t.Fatal("incoming active slot was evicted")
	}
}
