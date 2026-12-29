package vault

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"errors"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

type witnessEnv struct {
	root       string
	vaultDir   string
	witnessDir string
	backupDir  string
	vaultPath  string
	witness    string
	pass       []byte
}

func newWitnessEnv(t *testing.T) witnessEnv {
	t.Helper()
	raw := t.TempDir()
	root, err := filepath.EvalSymlinks(raw)
	if err != nil {
		root = raw
	}
	vaultDir := filepath.Join(root, "vault")
	witnessDir := filepath.Join(root, "witness")
	backupDir := filepath.Join(root, "backups")
	if err := os.Mkdir(vaultDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(backupDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := CreateWitnessDir(witnessDir); err != nil {
		t.Fatalf("CreateWitnessDir: %v", err)
	}
	pass := []byte("synthetic-witness-pass-" + randomHex(t, 12))
	return witnessEnv{
		root:       root,
		vaultDir:   vaultDir,
		witnessDir: witnessDir,
		backupDir:  backupDir,
		vaultPath:  filepath.Join(vaultDir, "vault.db"),
		witness:    filepath.Join(witnessDir, "vault.witness"),
		pass:       pass,
	}
}

func randomHex(t *testing.T, n int) string {
	t.Helper()
	id, err := newID()
	if err != nil {
		t.Fatal(err)
	}
	if n*2 <= len(id) {
		return id[:n*2]
	}
	return id
}

func syntheticEd25519Key(t *testing.T) []byte {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func copyOwnerOnlyBytes(t *testing.T, src, dst string) {
	t.Helper()
	b, err := os.ReadFile(src)
	if err != nil {
		t.Fatal(err)
	}
	f, err := openExclusiveOwnerOnly(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.Write(b); err != nil {
		f.Close()
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
}

// Acceptance 1: Authorized change, close, restart. Current vault opens and
// revoked token or grant remains refused. An authentic older vault paired with
// its valid historical checkpoint fails both RestoreWithWitness and fresh unlock.
func TestWitnessRevokeGrantAndTokenSurvivesRestartAndBlocksRollback(t *testing.T) {
	env := newWitnessEnv(t)
	var logBuf bytes.Buffer
	logger := log.New(&logBuf, "", 0)

	s, err := CreateWithWitness(env.vaultPath, env.witness, env.pass, logger)
	if err != nil {
		t.Fatalf("CreateWithWitness: %v", err)
	}
	sentinelSecret := []byte("SYNTHETIC_SECRET_SENTINEL_" + randomHex(t, 12))
	secretCred, err := s.Put("api-cred", "api_key", sentinelSecret, PutOptions{})
	if err != nil {
		t.Fatalf("Put secret: %v", err)
	}
	keyDER := syntheticEd25519Key(t)
	keyCred, err := s.Put("attest-key", CredTypeEd25519, keyDER, PutOptions{})
	if err != nil {
		t.Fatalf("Put ed25519: %v", err)
	}
	agent, err := s.CreateAgent("worker-1")
	if err != nil {
		t.Fatalf("CreateAgent: %v", err)
	}
	origToken := append([]byte(nil), agent.Token...)
	defer Wipe(origToken)

	grant, err := s.IssueGrant(GrantSpec{
		AgentID:      agent.ID,
		CredentialID: keyCred.ID,
		Operations:   []string{OpLocalArtifactAttest},
		Resource:     "build/artifact.tar.gz",
		ExpiresAt:    time.Now().UTC().Add(time.Hour),
	})
	if err != nil {
		t.Fatalf("IssueGrant: %v", err)
	}
	// Verify grant and token work before backup.
	principal, err := s.AuthenticateAgentToken(context.Background(), origToken)
	if err != nil {
		t.Fatalf("AuthenticateAgentToken before revoke: %v", err)
	}
	if _, err := principal.LocalAttest(LocalAttestRequest{
		CredentialID: keyCred.ID,
		Resource:     "build/artifact.tar.gz",
		Payload:      []byte("release-digest-1"),
	}); err != nil {
		t.Fatalf("LocalAttest before revoke: %v", err)
	}
	s.Lock()

	// Take an authentic backup snapshot + valid historical checkpoint while
	// both grant and token are active.
	oldSnap := filepath.Join(env.backupDir, "snap-active.db")
	oldCP, err := Backup(env.vaultPath, oldSnap, env.pass, logger)
	if err != nil {
		t.Fatalf("Backup: %v", err)
	}

	// Reopen in hardened mode, revoke grant and revoke agent token, close.
	s, err = UnlockWithWitness(env.vaultPath, env.witness, env.pass, logger)
	if err != nil {
		t.Fatalf("UnlockWithWitness before revoke: %v", err)
	}
	if err := s.RevokeGrant(grant.ID); err != nil {
		t.Fatalf("RevokeGrant: %v", err)
	}
	if err := s.RevokeAgentToken(agent.ID); err != nil {
		t.Fatalf("RevokeAgentToken: %v", err)
	}
	s.Lock()

	// Restart: current vault opens, revoked grant & revoked token stay refused.
	s, err = UnlockWithWitness(env.vaultPath, env.witness, env.pass, logger)
	if err != nil {
		t.Fatalf("UnlockWithWitness after restart: %v", err)
	}
	if _, err := s.AuthenticateAgentToken(context.Background(), origToken); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("revoked token after restart: got %v, want ErrUnauthenticated", err)
	}
	agentRef, err := s.Agent(agent.ID)
	if err != nil {
		t.Fatalf("Agent: %v", err)
	}
	if _, err := agentRef.LocalAttest(LocalAttestRequest{
		CredentialID: keyCred.ID,
		Resource:     "build/artifact.tar.gz",
		Payload:      []byte("release-digest-2"),
	}); !errors.Is(err, ErrDeniedRevoked) {
		t.Fatalf("revoked grant after restart: got %v, want ErrDeniedRevoked", err)
	}
	// Secret still readable by human control plane.
	gotCred, err := s.Get(secretCred.ID)
	if err != nil || !bytes.Equal(gotCred.Secret, sentinelSecret) {
		t.Fatalf("Get secret after restart failed: %v", err)
	}
	Wipe(gotCred.Secret)
	s.Lock()

	// Rollback attempt 1: RestoreWithWitness with older snapshot + its valid
	// historical checkpoint MUST fail closed and leave no destination.
	staleDest := filepath.Join(env.root, "stale-restored.db")
	if err := RestoreWithWitness(oldSnap, staleDest, env.witness, env.pass, oldCP, logger); !errors.Is(err, ErrWitness) {
		t.Fatalf("RestoreWithWitness stale snapshot: got %v, want ErrWitness", err)
	}
	if _, err := os.Lstat(staleDest); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("stale restore created destination: %v", err)
	}

	// Rollback attempt 2: Legacy Restore (omitting witness) MUST also fail
	// closed because witness_required is sealed inside the encrypted document.
	if err := Restore(oldSnap, staleDest, env.pass, oldCP, logger); !errors.Is(err, ErrWitness) {
		t.Fatalf("legacy Restore on hardened snapshot: got %v, want ErrWitness", err)
	}
	if _, err := os.Lstat(staleDest); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("legacy restore created destination: %v", err)
	}

	// Rollback attempt 3: Direct file substitution of older snapshot over vault
	// path -> fresh UnlockWithWitness MUST refuse.
	rolledPath := filepath.Join(env.vaultDir, "rolled.db")
	copyOwnerOnlyBytes(t, oldSnap, rolledPath)
	if _, err := UnlockWithWitness(rolledPath, env.witness, env.pass, logger); !errors.Is(err, ErrWitness) {
		t.Fatalf("UnlockWithWitness on older snapshot: got %v, want ErrWitness", err)
	}

	// Rollback attempt 4: Legacy Unlock on hardened vault or snapshot MUST fail.
	if _, err := Unlock(env.vaultPath, env.pass, logger); !errors.Is(err, ErrWitness) {
		t.Fatalf("legacy Unlock on hardened vault: got %v, want ErrWitness", err)
	}
	if _, err := Unlock(rolledPath, env.pass, logger); !errors.Is(err, ErrWitness) {
		t.Fatalf("legacy Unlock on hardened snapshot: got %v, want ErrWitness", err)
	}

	// Verify no secret or passphrase leaked into witness file or logs.
	wBytes, err := os.ReadFile(env.witness)
	if err != nil {
		t.Fatal(err)
	}
	for name, blob := range map[string]string{"witness": string(wBytes), "logs": logBuf.String()} {
		if strings.Contains(blob, string(sentinelSecret)) {
			t.Fatalf("%s leaked credential secret", name)
		}
		if strings.Contains(blob, string(env.pass)) {
			t.Fatalf("%s leaked passphrase", name)
		}
	}
}

// Pre-enrollment legacy snapshot (without witness_required sealed) MUST still
// be refused by UnlockWithWitness and RestoreWithWitness after InitWitness.
func TestWitnessBlocksPreEnrollmentLegacySnapshot(t *testing.T) {
	env := newWitnessEnv(t)
	s, err := Create(env.vaultPath, env.pass, nil)
	if err != nil {
		t.Fatalf("Create legacy: %v", err)
	}
	cred, err := s.Put("k", "api_key", []byte("synthetic-secret-legacy"), PutOptions{})
	if err != nil {
		t.Fatal(err)
	}
	ag, err := s.CreateAgent("a1")
	if err != nil {
		t.Fatal(err)
	}
	g, err := s.IssueGrant(GrantSpec{
		AgentID:      ag.ID,
		CredentialID: cred.ID,
		Operations:   []string{OpHTTPRequest},
		Resource:     "https://api.example.invalid/v1/items",
		ExpiresAt:    time.Now().UTC().Add(time.Hour),
	})
	if err != nil {
		t.Fatal(err)
	}
	s.Lock()

	preSnap := filepath.Join(env.backupDir, "pre-enroll.db")
	preCP, err := Backup(env.vaultPath, preSnap, env.pass, nil)
	if err != nil {
		t.Fatalf("Backup pre-enroll: %v", err)
	}

	// Keep a legacy session open to verify it retires after InitWitness.
	legacyOpen, err := Unlock(env.vaultPath, env.pass, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer legacyOpen.Lock()

	// Enroll into hardened witness mode.
	st, err := InitWitness(env.vaultPath, env.witness, env.pass, nil)
	if err != nil {
		t.Fatalf("InitWitness: %v", err)
	}
	if st.HasPending || st.AuditSeq == 0 {
		t.Fatalf("unexpected witness status: %+v", st)
	}
	// Second InitWitness MUST fail (cannot overwrite existing witness).
	if _, err := InitWitness(env.vaultPath, env.witness, env.pass, nil); !errors.Is(err, ErrWitness) {
		t.Fatalf("second InitWitness: got %v, want ErrWitness", err)
	}
	// Pre-enrollment legacy session MUST fail closed on next call.
	if _, err := legacyOpen.List(); !errors.Is(err, ErrWitness) {
		t.Fatalf("legacy session after InitWitness: got %v, want ErrWitness", err)
	}

	// Revoke grant under witness.
	hs, err := UnlockWithWitness(env.vaultPath, env.witness, env.pass, nil)
	if err != nil {
		t.Fatalf("UnlockWithWitness: %v", err)
	}
	if err := hs.RevokeGrant(g.ID); err != nil {
		t.Fatal(err)
	}
	hs.Lock()

	// Pre-enrollment snapshot + valid old checkpoint MUST be refused.
	dest := filepath.Join(env.root, "pre-restore.db")
	if err := RestoreWithWitness(preSnap, dest, env.witness, env.pass, preCP, nil); !errors.Is(err, ErrWitness) {
		t.Fatalf("RestoreWithWitness pre-enroll: got %v, want ErrWitness", err)
	}
	if _, err := UnlockWithWitness(preSnap, env.witness, env.pass, nil); !errors.Is(err, ErrWitness) {
		t.Fatalf("UnlockWithWitness pre-enroll: got %v, want ErrWitness", err)
	}
}

// Acceptance 2: Fresh unlock refuses equal-sequence divergent head, higher-
// sequence fork, wrong vault ID, missing witness, corrupt/malformed witness,
// and handles locked-denial suffixes safely.
func TestWitnessFreshUnlockRefusals(t *testing.T) {
	env := newWitnessEnv(t)

	// Missing witness on UnlockWithWitness fails closed and does not create one.
	sLegacy, err := Create(env.vaultPath, env.pass, nil)
	if err != nil {
		t.Fatal(err)
	}
	sLegacy.Lock()
	if _, err := UnlockWithWitness(env.vaultPath, env.witness, env.pass, nil); !errors.Is(err, ErrWitness) {
		t.Fatalf("missing witness: got %v, want ErrWitness", err)
	}
	if _, err := os.Lstat(env.witness); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing witness was auto-created: %v", err)
	}

	// Start fresh hardened vault for divergence tests.
	env2 := newWitnessEnv(t)
	s, err := CreateWithWitness(env2.vaultPath, env2.witness, env2.pass, nil)
	if err != nil {
		t.Fatal(err)
	}
	s.Lock()

	// Fork the vault from seq 1 into branch A (live) and branch B (divergent).
	forkPath := filepath.Join(env2.vaultDir, "fork.db")
	copyOwnerOnlyBytes(t, env2.vaultPath, forkPath)
	forkWitnessDir := filepath.Join(env2.root, "fork-witness")
	if err := CreateWitnessDir(forkWitnessDir); err != nil {
		t.Fatal(err)
	}
	forkWitness := filepath.Join(forkWitnessDir, "fork.witness")
	copyOwnerOnlyBytes(t, env2.witness, forkWitness)

	// Advance live branch to seq 2 (unlock) and seq 3 (credential put).
	sA, err := UnlockWithWitness(env2.vaultPath, env2.witness, env2.pass, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sA.Put("live-cred", "api_key", []byte("synthetic-live-a"), PutOptions{}); err != nil {
		t.Fatal(err)
	}
	liveSeq := sA.header.AuditSeq
	sA.Lock()

	// Advance fork branch to EXACT same sequence with different history.
	sB, err := UnlockWithWitness(forkPath, forkWitness, env2.pass, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sB.Put("fork-cred", "api_key", []byte("synthetic-fork-b"), PutOptions{}); err != nil {
		t.Fatal(err)
	}
	if sB.header.AuditSeq != liveSeq {
		t.Fatalf("expected equal seq %d, got %d", liveSeq, sB.header.AuditSeq)
	}
	sB.Lock()

	// Equal-sequence divergent head MUST fail closed.
	if _, err := UnlockWithWitness(forkPath, env2.witness, env2.pass, nil); !errors.Is(err, ErrWitness) {
		t.Fatalf("equal-sequence divergent head: got %v, want ErrWitness", err)
	}

	// Push fork PAST live sequence (higher-sequence divergent fork) -> MUST fail.
	sB, err = UnlockWithWitness(forkPath, forkWitness, env2.pass, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sB.List(); err != nil {
		t.Fatal(err)
	}
	sB.Lock()
	if _, err := UnlockWithWitness(forkPath, env2.witness, env2.pass, nil); !errors.Is(err, ErrWitness) {
		t.Fatalf("higher-sequence divergent fork: got %v, want ErrWitness", err)
	}

	// Wrong vault ID MUST fail closed.
	otherVault := filepath.Join(env2.vaultDir, "other.db")
	otherWitnessDir := filepath.Join(env2.root, "other-witness")
	if err := CreateWitnessDir(otherWitnessDir); err != nil {
		t.Fatal(err)
	}
	otherWitness := filepath.Join(otherWitnessDir, "other.witness")
	sOther, err := CreateWithWitness(otherVault, otherWitness, env2.pass, nil)
	if err != nil {
		t.Fatal(err)
	}
	sOther.Lock()
	if _, err := UnlockWithWitness(otherVault, env2.witness, env2.pass, nil); !errors.Is(err, ErrWitness) {
		t.Fatalf("wrong vault ID: got %v, want ErrWitness", err)
	}

	// Locked-denial suffix on current vault works; wrong passphrase on a
	// rolled-back/divergent vault returns ErrWitness without mutating it.
	if _, err := UnlockWithWitness(env2.vaultPath, env2.witness, []byte("wrong-passphrase-123"), nil); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("wrong passphrase on current vault: got %v, want ErrUnauthenticated", err)
	}
	if _, err := UnlockWithWitness(forkPath, env2.witness, []byte("wrong-passphrase-123"), nil); !errors.Is(err, ErrWitness) {
		t.Fatalf("wrong passphrase on divergent vault: got %v, want ErrWitness", err)
	}
	// Right passphrase now incorporates the locked-denial suffix and advances witness.
	sA, err = UnlockWithWitness(env2.vaultPath, env2.witness, env2.pass, nil)
	if err != nil {
		t.Fatalf("UnlockWithWitness after locked denial: %v", err)
	}
	if sA.header.AuditSeq != liveSeq+2 {
		t.Fatalf("expected denial + unlock seq %d, got %d", liveSeq+2, sA.header.AuditSeq)
	}
	sA.Lock()

	// Corrupt / malformed witness payloads MUST fail closed.
	validWitnessBytes, err := os.ReadFile(env2.witness)
	if err != nil {
		t.Fatal(err)
	}
	var good witnessState
	if err := json.Unmarshal(bytes.TrimSpace(validWitnessBytes), &good); err != nil {
		t.Fatal(err)
	}
	badPayloads := map[string][]byte{
		"empty":         []byte(""),
		"truncated":     validWitnessBytes[:len(validWitnessBytes)/2],
		"oversized":     bytes.Repeat([]byte("a"), maxWitnessBytes+10),
		"unknown-field": []byte(`{"version":1,"vault_id":"` + good.VaultID + `","committed":{"seq":1,"hash":"` + good.Committed.Hash + `"},"extra":1}` + "\n"),
		"bad-version":   []byte(`{"version":2,"vault_id":"` + good.VaultID + `","committed":{"seq":1,"hash":"` + good.Committed.Hash + `"}}` + "\n"),
		"bad-pending-prev": []byte(`{"version":1,"vault_id":"` + good.VaultID + `","committed":{"seq":` + "5" + `,"hash":"` + good.Committed.Hash + `"},"pending":{"prev":{"seq":4,"hash":"` + good.Committed.Hash + `"},"next":{"seq":6,"hash":"` + strings.Repeat("b", 64) + `"}}}` + "\n"),
		"non-monotonic-pending": []byte(`{"version":1,"vault_id":"` + good.VaultID + `","committed":{"seq":5,"hash":"` + good.Committed.Hash + `"},"pending":{"prev":{"seq":5,"hash":"` + good.Committed.Hash + `"},"next":{"seq":5,"hash":"` + strings.Repeat("b", 64) + `"}}}` + "\n"),
	}
	for name, payload := range badPayloads {
		if err := os.WriteFile(env2.witness, payload, 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := UnlockWithWitness(env2.vaultPath, env2.witness, env2.pass, nil); !errors.Is(err, ErrWitness) {
			t.Fatalf("corrupt witness %s: got %v, want ErrWitness", name, err)
		}
	}
	// Restore good witness and confirm vault still opens cleanly.
	if err := os.WriteFile(env2.witness, validWitnessBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	sA, err = UnlockWithWitness(env2.vaultPath, env2.witness, env2.pass, nil)
	if err != nil {
		t.Fatalf("UnlockWithWitness after restoring good witness: %v", err)
	}
	sA.Lock()
}

// Acceptance 3: Fault injection at EVERY vault/witness write, sync, rename,
// and commit boundary leaves an unambiguous recoverable state or a closed
// broker, withholds external operations, and never regresses authority.
func TestWitnessFaultInjectionEveryBoundary(t *testing.T) {
	boundaries := []struct {
		name         string
		faultStep    string
		useCommitFlt bool
		expectCommit bool
	}{
		{"prepare-write", "prepare-write", false, false},
		{"prepare-sync-file", "prepare-sync-file", false, false},
		{"prepare-rename", "prepare-rename", false, false},
		{"prepare-sync-dir", "prepare-sync-dir", false, false},
		{"vault-commit-rollback", "", true, false},
		{"after-vault-commit", "after-vault-commit", false, true},
		{"finalize-write", "finalize-write", false, true},
		{"finalize-sync-file", "finalize-sync-file", false, true},
		{"finalize-rename", "finalize-rename", false, true},
		{"finalize-sync-dir", "finalize-sync-dir", false, true},
	}

	for _, tc := range boundaries {
		t.Run("revoke/"+tc.name, func(t *testing.T) {
			env := newWitnessEnv(t)
			s, err := CreateWithWitness(env.vaultPath, env.witness, env.pass, nil)
			if err != nil {
				t.Fatal(err)
			}
			keyCred, err := s.Put("k", CredTypeEd25519, syntheticEd25519Key(t), PutOptions{})
			if err != nil {
				t.Fatal(err)
			}
			ag, err := s.CreateAgent("a")
			if err != nil {
				t.Fatal(err)
			}
			g, err := s.IssueGrant(GrantSpec{
				AgentID:      ag.ID,
				CredentialID: keyCred.ID,
				Operations:   []string{OpLocalArtifactAttest},
				Resource:     "build/app",
				ExpiresAt:    time.Now().UTC().Add(time.Hour),
			})
			if err != nil {
				t.Fatal(err)
			}
			s.Lock()

			// Backup older pre-revoke state.
			oldSnap := filepath.Join(env.backupDir, "pre-revoke.db")
			oldCP, err := Backup(env.vaultPath, oldSnap, env.pass, nil)
			if err != nil {
				t.Fatal(err)
			}

			s, err = UnlockWithWitness(env.vaultPath, env.witness, env.pass, nil)
			if err != nil {
				t.Fatal(err)
			}
			preRevokeSeq := s.header.AuditSeq

			if tc.useCommitFlt {
				s.commitFault = func() error { return errors.New("injected sqlite rollback") }
			}
			if tc.faultStep != "" {
				witnessFault = func(step string) error {
					if step == tc.faultStep {
						return errors.New("injected witness fault")
					}
					return nil
				}
			}
			err = s.RevokeGrant(g.ID)
			witnessFault = nil
			s.commitFault = nil
			if err == nil {
				t.Fatalf("expected fault at %s to fail RevokeGrant", tc.name)
			}
			s.Lock()

			// During an unfinalized pending window, an older snapshot (< Committed)
			// MUST still be refused and MUST NOT modify the witness.
			if tc.faultStep == "after-vault-commit" || tc.faultStep == "finalize-write" {
				stBefore, err := InspectWitness(env.witness)
				if err != nil || !stBefore.HasPending {
					t.Fatalf("expected pending witness after %s: %+v err=%v", tc.name, stBefore, err)
				}
				if _, err := UnlockWithWitness(oldSnap, env.witness, env.pass, nil); !errors.Is(err, ErrWitness) {
					t.Fatalf("older snapshot during pending window: got %v, want ErrWitness", err)
				}
				stAfter, err := InspectWitness(env.witness)
				if err != nil || stAfter != stBefore {
					t.Fatalf("failed unlock altered pending witness: before=%+v after=%+v", stBefore, stAfter)
				}
			}

			// Fresh unlock MUST unambiguously recover without regressing authority.
			rec, err := UnlockWithWitness(env.vaultPath, env.witness, env.pass, nil)
			if err != nil {
				t.Fatalf("recovery UnlockWithWitness after %s failed: %v", tc.name, err)
			}
			defer rec.Lock()
			agRef, err := rec.Agent(ag.ID)
			if err != nil {
				t.Fatal(err)
			}
			_, attestErr := agRef.LocalAttest(LocalAttestRequest{
				CredentialID: keyCred.ID,
				Resource:     "build/app",
				Payload:      []byte("check"),
			})
			if tc.expectCommit {
				if !errors.Is(attestErr, ErrDeniedRevoked) {
					t.Fatalf("after post-commit fault %s, expected grant to stay revoked, got %v", tc.name, attestErr)
				}
				if rec.header.AuditSeq <= preRevokeSeq+1 {
					t.Fatalf("expected monotonic advance past %d, got %d", preRevokeSeq+1, rec.header.AuditSeq)
				}
			} else {
				if attestErr != nil {
					t.Fatalf("after pre-commit fault %s, expected grant still active before retry, got %v", tc.name, attestErr)
				}
				// Retrying revocation now succeeds cleanly.
				if err := rec.RevokeGrant(g.ID); err != nil {
					t.Fatalf("retry RevokeGrant after %s: %v", tc.name, err)
				}
			}
			rec.Lock()

			// Finalized witness has no pending state and rejects old snapshot.
			st, err := InspectWitness(env.witness)
			if err != nil || st.HasPending {
				t.Fatalf("expected clean finalized witness: %+v err=%v", st, err)
			}
			if err := RestoreWithWitness(oldSnap, filepath.Join(env.root, "nope.db"), env.witness, env.pass, oldCP, nil); !errors.Is(err, ErrWitness) {
				t.Fatalf("old snapshot after recovery: got %v, want ErrWitness", err)
			}
		})

		t.Run("external-op-withheld/"+tc.name, func(t *testing.T) {
			env := newWitnessEnv(t)
			s, err := CreateWithWitness(env.vaultPath, env.witness, env.pass, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer s.Lock()
			keyCred, err := s.Put("k", CredTypeEd25519, syntheticEd25519Key(t), PutOptions{})
			if err != nil {
				t.Fatal(err)
			}
			ag, err := s.CreateAgent("a")
			if err != nil {
				t.Fatal(err)
			}
			if _, err := s.IssueGrant(GrantSpec{
				AgentID:      ag.ID,
				CredentialID: keyCred.ID,
				Operations:   []string{OpLocalArtifactAttest},
				Resource:     "build/app",
				ExpiresAt:    time.Now().UTC().Add(time.Hour),
			}); err != nil {
				t.Fatal(err)
			}
			p, err := s.Agent(ag.ID)
			if err != nil {
				t.Fatal(err)
			}
			if tc.useCommitFlt {
				s.commitFault = func() error { return errors.New("injected commit fault") }
			}
			if tc.faultStep != "" {
				witnessFault = func(step string) error {
					if step == tc.faultStep {
						return errors.New("injected witness fault")
					}
					return nil
				}
			}
			att, err := p.LocalAttest(LocalAttestRequest{
				CredentialID: keyCred.ID,
				Resource:     "build/app",
				Payload:      []byte("do-not-release"),
			})
			witnessFault = nil
			s.commitFault = nil
			if err == nil {
				t.Fatalf("expected LocalAttest to fail at %s", tc.name)
			}
			if att != (LocalAttestation{}) {
				t.Fatalf("external signature released despite fault at %s", tc.name)
			}
			s.Lock()
			// Vault must remain recoverable.
			rec, err := UnlockWithWitness(env.vaultPath, env.witness, env.pass, nil)
			if err != nil {
				t.Fatalf("recovery after external-op fault %s failed: %v", tc.name, err)
			}
			rec.Lock()
		})
	}
}

// Fault injection during CreateWithWitness covers initial witness creation and
// recovery when row 1 commits before finalize.
func TestWitnessFaultInjectionCreate(t *testing.T) {
	for _, step := range []string{"init-write", "init-sync-file", "init-rename"} {
		t.Run(step, func(t *testing.T) {
			env := newWitnessEnv(t)
			witnessFault = func(s string) error {
				if s == step {
					return errors.New("injected init fault")
				}
				return nil
			}
			_, err := CreateWithWitness(env.vaultPath, env.witness, env.pass, nil)
			witnessFault = nil
			if !errors.Is(err, ErrWitness) {
				t.Fatalf("%s: got %v, want ErrWitness", step, err)
			}
			if _, err := os.Lstat(env.vaultPath); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("%s left vault behind: %v", step, err)
			}
		})
	}

	// Crash after row 1 commits, before finalize: next UnlockWithWitness recovers.
	t.Run("after-vault-commit", func(t *testing.T) {
		env := newWitnessEnv(t)
		witnessFault = func(s string) error {
			if s == "after-vault-commit" {
				return errors.New("injected crash after create commit")
			}
			return nil
		}
		_, err := CreateWithWitness(env.vaultPath, env.witness, env.pass, nil)
		witnessFault = nil
		if !errors.Is(err, ErrWitness) {
			t.Fatalf("got %v, want ErrWitness", err)
		}
		st, err := InspectWitness(env.witness)
		if err != nil || !st.HasPending || st.PendingSeq != 1 {
			t.Fatalf("expected pending seq 1 witness: %+v err=%v", st, err)
		}
		rec, err := UnlockWithWitness(env.vaultPath, env.witness, env.pass, nil)
		if err != nil {
			t.Fatalf("recovery UnlockWithWitness after create finalize crash: %v", err)
		}
		rec.Lock()
		st, err = InspectWitness(env.witness)
		if err != nil || st.HasPending || st.AuditSeq != 2 {
			t.Fatalf("expected finalized seq 2 after recovery unlock: %+v err=%v", st, err)
		}
	})
}

// Acceptance 4: Concurrent sessions (simulating daemon + human CLI) cannot
// bypass or fork the witness.
func TestWitnessConcurrentSessionsCannotBypassOrFork(t *testing.T) {
	env := newWitnessEnv(t)
	s0, err := CreateWithWitness(env.vaultPath, env.witness, env.pass, nil)
	if err != nil {
		t.Fatal(err)
	}
	ag, err := s0.CreateAgent("concurrent-agent")
	if err != nil {
		t.Fatal(err)
	}
	s0.Lock()

	s1, err := UnlockWithWitness(env.vaultPath, env.witness, env.pass, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer s1.Lock()
	s2, err := UnlockWithWitness(env.vaultPath, env.witness, env.pass, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer s2.Lock()

	var wg sync.WaitGroup
	errCh := make(chan error, 4)

	runLoop := func(sess *Session, prefix string) {
		defer wg.Done()
		for i := 0; i < 12; i++ {
			for retry := 0; retry < 20; retry++ {
				_, err := sess.Put(prefix+"-"+randomHex(t, 4), "api_key", []byte("synthetic-concurrent-val"), PutOptions{})
				if errors.Is(err, ErrStale) {
					continue
				}
				if err != nil {
					errCh <- err
					return
				}
				break
			}
		}
	}

	wg.Add(3)
	go runLoop(s1, "cli")
	go runLoop(s2, "daemon")
	go func() {
		defer wg.Done()
		for i := 0; i < 6; i++ {
			for retry := 0; retry < 20; retry++ {
				minted, err := s1.RotateAgentToken(ag.ID)
				if errors.Is(err, ErrStale) {
					continue
				}
				if err != nil {
					errCh <- err
					return
				}
				Wipe(minted.Token)
				break
			}
		}
	}()
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("concurrent witness operation failed: %v", err)
	}
	s1.Lock()
	s2.Lock()

	if _, _, err := VerifyAuditWithWitness(env.vaultPath, env.witness, env.pass); err != nil {
		t.Fatalf("VerifyAuditWithWitness after concurrency: %v", err)
	}
	final, err := UnlockWithWitness(env.vaultPath, env.witness, env.pass, nil)
	if err != nil {
		t.Fatalf("UnlockWithWitness after concurrency: %v", err)
	}
	final.Lock()
}

// Acceptance 4: Archive, backup, legitimate restore, and rekey (passphrase
// change + resident daemon lock) all preserve witness verification.
func TestWitnessArchiveBackupRestoreRekey(t *testing.T) {
	env := newWitnessEnv(t)
	s, err := CreateWithWitness(env.vaultPath, env.witness, env.pass, nil)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 8; i++ {
		if _, err := s.Put("c-"+randomHex(t, 4), "api_key", []byte("synthetic-val"), PutOptions{}); err != nil {
			t.Fatal(err)
		}
	}

	// 1. Archive with crash after SQLite commit, before finalize: archive file
	// is preserved (ErrArchiveKept), fresh unlock recovers, and VerifyAuditWithWitness passes.
	arch1 := filepath.Join(env.root, "archive-1.jsonl")
	witnessFault = func(step string) error {
		if step == "after-vault-commit" {
			return errors.New("crash after archive commit")
		}
		return nil
	}
	_, err = s.ArchiveAudit(arch1, 4)
	witnessFault = nil
	if !errors.Is(err, ErrWitness) || !errors.Is(err, ErrArchiveKept) {
		t.Fatalf("archive post-commit crash: got %v, want ErrWitness+ErrArchiveKept", err)
	}
	s.Lock()

	// Fresh unlock recovers the post-archive head cleanly.
	s, err = UnlockWithWitness(env.vaultPath, env.witness, env.pass, nil)
	if err != nil {
		t.Fatalf("UnlockWithWitness after archive crash: %v", err)
	}
	s.Lock()
	if _, info, err := VerifyAuditWithWitness(env.vaultPath, env.witness, env.pass, arch1); err != nil || info.FirstSeq != 1 {
		t.Fatalf("VerifyAuditWithWitness with archive: info=%+v err=%v", info, err)
	}

	// 2. Legitimate backup + locked-denial suffix + RestoreWithWitness.
	if _, err := UnlockWithWitness(env.vaultPath, env.witness, []byte("wrong-pass-for-suffix"), nil); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("wrong pass for suffix: got %v", err)
	}
	snapPath := filepath.Join(env.backupDir, "current-with-suffix.db")
	cp, err := Backup(env.vaultPath, snapPath, env.pass, nil)
	if err != nil {
		t.Fatalf("Backup with suffix: %v", err)
	}
	restoredDir := filepath.Join(env.root, "restored")
	if err := os.Mkdir(restoredDir, 0o700); err != nil {
		t.Fatal(err)
	}
	restoredPath := filepath.Join(restoredDir, "restored-current.db")
	if err := RestoreWithWitness(snapPath, restoredPath, env.witness, env.pass, cp, nil); err != nil {
		t.Fatalf("RestoreWithWitness current snapshot with suffix: %v", err)
	}
	rs, err := UnlockWithWitness(restoredPath, env.witness, env.pass, nil)
	if err != nil {
		t.Fatalf("UnlockWithWitness restored vault: %v", err)
	}

	// 3. Rekey (ChangePassphrase) with a second resident session observing Rekeyed().
	resident, err := UnlockWithWitness(restoredPath, env.witness, env.pass, nil)
	if err != nil {
		t.Fatalf("UnlockWithWitness resident: %v", err)
	}
	defer resident.Lock()
	newPass := []byte("synthetic-new-pass-" + randomHex(t, 12))
	if err := rs.ChangePassphrase(env.pass, newPass); err != nil {
		t.Fatalf("ChangePassphrase: %v", err)
	}
	rs.Lock()

	// Resident session sees passphrase change, locks, and signals Rekeyed().
	if _, err := resident.List(); !errors.Is(err, ErrStale) {
		t.Fatalf("resident after rekey: got %v, want ErrStale", err)
	}
	select {
	case <-resident.Rekeyed():
	default:
		t.Fatal("resident.Rekeyed() was not closed")
	}

	// Fresh unlock with new passphrase + witness succeeds; old passphrase fails.
	if _, err := UnlockWithWitness(restoredPath, env.witness, env.pass, nil); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("old passphrase after rekey: got %v, want ErrUnauthenticated", err)
	}
	postRekey, err := UnlockWithWitness(restoredPath, env.witness, newPass, nil)
	if err != nil {
		t.Fatalf("UnlockWithWitness new passphrase: %v", err)
	}
	postRekey.Lock()
	if _, _, err := VerifyAuditWithWitness(restoredPath, env.witness, newPass, arch1); err != nil {
		t.Fatalf("VerifyAuditWithWitness after rekey+archive: %v", err)
	}
}

// Acceptance 6: Explicit emergency recovery requires owner authorization,
// records witness_reset in the audit chain, and never silently blesses older state.
func TestWitnessEmergencyRecoveryProcedure(t *testing.T) {
	env := newWitnessEnv(t)
	s, err := CreateWithWitness(env.vaultPath, env.witness, env.pass, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Put("c1", "api_key", []byte("synthetic-c1"), PutOptions{}); err != nil {
		t.Fatal(err)
	}
	s.Lock()

	oldSnap := filepath.Join(env.backupDir, "disaster-snap.db")
	oldCP, err := Backup(env.vaultPath, oldSnap, env.pass, nil)
	if err != nil {
		t.Fatal(err)
	}

	// Advance live vault past the snapshot.
	s, err = UnlockWithWitness(env.vaultPath, env.witness, env.pass, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Put("c2", "api_key", []byte("synthetic-c2"), PutOptions{}); err != nil {
		t.Fatal(err)
	}
	s.Lock()

	recDir := filepath.Join(env.root, "recovered")
	if err := os.Mkdir(recDir, 0o700); err != nil {
		t.Fatal(err)
	}
	// Emergency restore without confirm flag MUST fail.
	recPath := filepath.Join(recDir, "emergency-restored.db")
	if err := RestoreForEmergencyRecovery(oldSnap, recPath, env.pass, oldCP, false, nil); !errors.Is(err, ErrInvalid) {
		t.Fatalf("RestoreForEmergencyRecovery confirm=false: got %v, want ErrInvalid", err)
	}
	// Explicit emergency restore succeeds, but vault STILL refuses normal unlock.
	if err := RestoreForEmergencyRecovery(oldSnap, recPath, env.pass, oldCP, true, nil); err != nil {
		t.Fatalf("RestoreForEmergencyRecovery confirm=true: %v", err)
	}
	if _, err := Unlock(recPath, env.pass, nil); !errors.Is(err, ErrWitness) {
		t.Fatalf("legacy unlock after emergency restore: got %v, want ErrWitness", err)
	}
	if _, err := UnlockWithWitness(recPath, env.witness, env.pass, nil); !errors.Is(err, ErrWitness) {
		t.Fatalf("hardened unlock before witness reset: got %v, want ErrWitness", err)
	}

	// ResetWitness requires confirmRollback=true AND valid passphrase.
	if _, err := ResetWitness(recPath, env.witness, env.pass, false, nil); !errors.Is(err, ErrInvalid) {
		t.Fatalf("ResetWitness confirm=false: got %v, want ErrInvalid", err)
	}
	if _, err := ResetWitness(recPath, env.witness, []byte("wrong-passphrase-999"), true, nil); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("ResetWitness wrong passphrase: got %v, want ErrUnauthenticated", err)
	}
	st, err := ResetWitness(recPath, env.witness, env.pass, true, nil)
	if err != nil {
		t.Fatalf("ResetWitness: %v", err)
	}
	if st.HasPending || st.AuditSeq == 0 {
		t.Fatalf("unexpected reset status: %+v", st)
	}

	// Now hardened unlock succeeds and the audit log records witness_reset/allowed.
	rec, err := UnlockWithWitness(recPath, env.witness, env.pass, nil)
	if err != nil {
		t.Fatalf("UnlockWithWitness after ResetWitness: %v", err)
	}
	rows, err := rec.AuditHistory(AuditFilter{Action: actionWitnessReset})
	if err != nil {
		t.Fatalf("AuditHistory witness_reset: %v", err)
	}
	if len(rows) != 1 || rows[0].Result != resultAllowed {
		t.Fatalf("expected 1 witness_reset/allowed row, got %+v", rows)
	}
	rec.Lock()
	if _, _, err := VerifyAuditWithWitness(recPath, env.witness, env.pass); err != nil {
		t.Fatalf("VerifyAuditWithWitness after ResetWitness: %v", err)
	}
}

type witnessTestNotifier struct {
	mu     sync.Mutex
	alerts []Notification
}

func (n *witnessTestNotifier) Notify(a Notification) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.alerts = append(n.alerts, a)
	return nil
}

// Regression: delivering an alert on a witness-enabled session commits notice
// rows through commitBatchWrapInner and must not deadlock on the witness lock.
func TestWitnessNotifierDeliveryDoesNotDeadlock(t *testing.T) {
	env := newWitnessEnv(t)
	s, err := CreateWithWitness(env.vaultPath, env.witness, env.pass, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Lock()
	n := &witnessTestNotifier{}
	if err := s.SetNotifier(n); err != nil {
		t.Fatalf("SetNotifier: %v", err)
	}
	keyCred, err := s.Put("k", CredTypeEd25519, syntheticEd25519Key(t), PutOptions{})
	if err != nil {
		t.Fatal(err)
	}
	ag, err := s.CreateAgent("alert-agent")
	if err != nil {
		t.Fatal(err)
	}
	g, err := s.IssueGrant(GrantSpec{
		AgentID:      ag.ID,
		CredentialID: keyCred.ID,
		Operations:   []string{OpLocalArtifactAttest},
		Resource:     "build/alert",
		ExpiresAt:    time.Now().UTC().Add(time.Hour),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.RevokeGrant(g.ID); err != nil {
		t.Fatal(err)
	}
	p, err := s.Agent(ag.ID)
	if err != nil {
		t.Fatal(err)
	}
	// Using a revoked grant is a high-risk replay event that triggers
	// deliverCommitted -> writeNotice -> commitBatchWrapInner.
	done := make(chan error, 1)
	go func() {
		_, aerr := p.LocalAttest(LocalAttestRequest{
			CredentialID: keyCred.ID,
			Resource:     "build/alert",
			Payload:      []byte("revoked-call"),
		})
		done <- aerr
	}()
	select {
	case aerr := <-done:
		if !errors.Is(aerr, ErrDeniedRevoked) {
			t.Fatalf("revoked LocalAttest: got %v, want ErrDeniedRevoked", aerr)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("witness-enabled notifier delivery deadlocked")
	}
	n.mu.Lock()
	gotAlerts := len(n.alerts)
	n.mu.Unlock()
	if gotAlerts != 1 {
		t.Fatalf("expected 1 delivered alert, got %d", gotAlerts)
	}
	// Subsequent session operation proceeds normally and witness matches final tip.
	if _, err := s.List(); err != nil {
		t.Fatalf("List after alert delivery: %v", err)
	}
	s.Lock()
	if _, _, err := VerifyAuditWithWitness(env.vaultPath, env.witness, env.pass); err != nil {
		t.Fatalf("VerifyAuditWithWitness after alert delivery: %v", err)
	}
}
