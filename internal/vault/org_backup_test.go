package vault

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestOrgCrossVaultBackupRestoreRefused(t *testing.T) {
	orgA := newOrgTestEnv(t)
	orgB := newOrgTestEnv(t)

	bkA := filepath.Join(orgA.dir, "orgA.backup")
	cpA, err := orgA.human(orgA.ownerUID).Backup(bkA)
	if err != nil {
		t.Fatalf("orgA Backup: %v", err)
	}
	txt, err := cpA.MarshalText()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(string(txt), checkpointVersionOrg+"\n") || !strings.Contains(string(txt), "\norg "+orgA.orgID+"\n") {
		t.Fatalf("unexpected checkpoint v2 text:\n%s", string(txt))
	}
	var parsed Checkpoint
	if err := parsed.UnmarshalText(txt); err != nil || parsed != cpA {
		t.Fatalf("checkpoint v2 round-trip failed: %+v, %v", parsed, err)
	}
	// v1 checkpoint with org line stays rejected; v2 checkpoint without org line stays rejected.
	badV1 := strings.Replace(string(txt), checkpointVersionOrg, checkpointVersion, 1)
	if err := (&Checkpoint{}).UnmarshalText([]byte(badV1)); err == nil {
		t.Fatal("v1 checkpoint accepted org line")
	}

	// Restoring Org A backup against Org B's witness fails closed.
	dest := filepath.Join(orgB.dir, "cross-restore.db")
	if err := RestoreWithWitness(bkA, dest, orgB.witnessPath, orgA.pass, cpA, nil); !errors.Is(err, ErrWitness) {
		t.Fatalf("RestoreWithWitness Org A onto Org B witness = %v, want ErrWitness", err)
	}
	// Tampering checkpoint org_id fails with ErrCheckpoint.
	forgedCP := cpA
	forgedCP.OrgID = orgB.orgID
	if err := RestoreWithWitness(bkA, dest, orgA.witnessPath, orgA.pass, forgedCP, nil); !errors.Is(err, ErrCheckpoint) {
		t.Fatalf("RestoreWithWitness forged org_id = %v, want ErrCheckpoint", err)
	}
}

func TestOrgWitnessRollbackBlocksRevivedMemberAndAgent(t *testing.T) {
	env := newOrgTestEnv(t)
	owner := env.human(env.ownerUID)

	gmRec, err := owner.EnrollMember(OrgMemberSpec{Label: "gm", OSUID: 3003, OSGID: 3003, Roles: []string{RoleGrantManager}})
	if err != nil {
		t.Fatal(err)
	}
	ag, err := owner.CreateAgent("ag", 2002, 2002)
	if err != nil {
		t.Fatal(err)
	}
	defer Wipe(ag.Token)
	cred, err := owner.PutCredential("k", "api_key", []byte("rollback-secret-123456"), PutOptions{})
	if err != nil {
		t.Fatal(err)
	}
	_, err = owner.CreateDelegation(OrgDelegationSpec{
		MemberID: gmRec.HumanID, CredentialIDs: []string{cred.ID}, Operations: []string{OpHTTPRequest},
		AgentIDs: []string{ag.ID}, MaxGrantTTL: time.Hour, ExpiresAt: time.Now().UTC().Add(2 * time.Hour),
	})
	if err != nil {
		t.Fatal(err)
	}

	// Snapshot BEFORE revoking GM and agent token.
	staleArtifact := filepath.Join(env.dir, "stale.backup")
	staleCP, err := owner.Backup(staleArtifact)
	if err != nil {
		t.Fatal(err)
	}

	// Now revoke GM and agent token!
	if err := owner.RemoveMember(gmRec.HumanID, ""); err != nil {
		t.Fatal(err)
	}
	if err := owner.RevokeAgentToken(ag.ID); err != nil {
		t.Fatal(err)
	}
	env.s.Lock()

	// Attempting to restore the valid historical snapshot + its valid historical checkpoint MUST fail closed!
	restoreDir := filepath.Join(env.dir, "restored")
	if err := os.MkdirAll(restoreDir, 0o700); err != nil {
		t.Fatal(err)
	}
	staleRestore := filepath.Join(restoreDir, "revived.db")
	if err := RestoreWithWitness(staleArtifact, staleRestore, env.witnessPath, env.pass, staleCP, nil); !errors.Is(err, ErrWitness) {
		t.Fatalf("stale RestoreWithWitness = %v, want ErrWitness", err)
	}
	// Emergency unwitnessed restore publishes file, which STILL refuses normal unlock until explicit ResetWitness!
	if err := RestoreForEmergencyRecovery(staleArtifact, staleRestore, env.pass, staleCP, true, nil); err != nil {
		t.Fatalf("RestoreForEmergencyRecovery: %v", err)
	}
	if _, err := Unlock(staleRestore, env.pass, nil); !errors.Is(err, ErrWitness) {
		t.Fatalf("legacy Unlock of emergency-restored org vault = %v, want ErrWitness", err)
	}
	if _, err := UnlockWithWitness(staleRestore, env.witnessPath, env.pass, nil); !errors.Is(err, ErrWitness) {
		t.Fatalf("UnlockWithWitness before ResetWitness = %v, want ErrWitness", err)
	}
	// Explicit owner-authorized ResetWitness re-anchors witness v2 and commits v7 witness_reset.
	st, err := ResetWitness(staleRestore, env.witnessPath, env.pass, true, nil)
	if err != nil || st.OrgID != env.orgID {
		t.Fatalf("ResetWitness = %+v, %v", st, err)
	}
	if _, _, err := VerifyAuditWithWitness(staleRestore, env.witnessPath, env.pass); err != nil {
		t.Fatalf("VerifyAuditWithWitness after ResetWitness: %v", err)
	}
}
