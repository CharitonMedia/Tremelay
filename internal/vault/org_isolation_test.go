package vault

import (
	"context"
	"database/sql"
	"errors"
	"testing"
	"time"

	_ "modernc.org/sqlite"
)

func TestOrgCrossVaultCiphertextAndWitnessMismatch(t *testing.T) {
	orgA := newOrgTestEnv(t)
	orgB := newOrgTestEnv(t)

	ownerA := orgA.human(orgA.ownerUID)
	ownerB := orgB.human(orgB.ownerUID)

	credA, err := ownerA.PutCredential("a-secret", CredTypeEd25519, newSyntheticEd25519(t), PutOptions{})
	if err != nil {
		t.Fatal(err)
	}
	agA, err := ownerA.CreateAgent("a-agent", 2002, 2002)
	if err != nil {
		t.Fatal(err)
	}
	defer Wipe(agA.Token)
	grantA, err := ownerA.IssueGrant(GrantSpec{
		AgentID: agA.ID, CredentialID: credA.ID, Operations: []string{OpLocalArtifactAttest},
		Resource: "org-a:artifact", ExpiresAt: time.Now().UTC().Add(time.Hour),
	}, "")
	if err != nil {
		t.Fatal(err)
	}

	// Org B cannot reference Org A's credential, agent, or grant IDs.
	if _, err := ownerB.GetCredential(credA.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Org B GetCredential(credA) = %v, want ErrNotFound", err)
	}
	if err := ownerB.RevokeGrant(grantA.ID); !errors.Is(err, ErrGrantNotFound) {
		t.Fatalf("Org B RevokeGrant(grantA) = %v, want ErrGrantNotFound", err)
	}
	// Org A's agent token fails closed on Org B.
	if _, err := orgB.s.AuthenticateAgentToken(context.Background(), agA.Token); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("Org A token on Org B = %v, want ErrUnauthenticated", err)
	}
	if _, err := orgB.s.AuthenticateBoundAgentToken(context.Background(), agA.ID, agA.Token); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("Org A bound token on Org B = %v, want ErrUnauthenticated", err)
	}

	// Cross-org witness swap fails closed on unlock and verify.
	orgA.s.Lock()
	orgB.s.Lock()
	if _, err := UnlockWithWitness(orgA.vaultPath, orgB.witnessPath, orgA.pass, nil); !errors.Is(err, ErrWitness) {
		t.Fatalf("Org A vault with Org B witness = %v, want ErrWitness", err)
	}
	if _, _, err := VerifyAuditWithWitness(orgA.vaultPath, orgB.witnessPath, orgA.pass); !errors.Is(err, ErrWitness) {
		t.Fatalf("VerifyAuditWithWitness cross-org = %v, want ErrWitness", err)
	}

	// Cross-vault ciphertext swap: copy Org B's data_nonce + encrypted_document into Org A.
	rawA, err := sql.Open("sqlite", orgA.vaultPath)
	if err != nil {
		t.Fatal(err)
	}
	defer rawA.Close()
	rawB, err := sql.Open("sqlite", orgB.vaultPath)
	if err != nil {
		t.Fatal(err)
	}
	defer rawB.Close()
	var nonceB, dataB []byte
	if err := rawB.QueryRow(`SELECT data_nonce, encrypted_document FROM vault`).Scan(&nonceB, &dataB); err != nil {
		t.Fatal(err)
	}
	if _, err := rawA.Exec(`UPDATE vault SET data_nonce=?, encrypted_document=?`, nonceB, dataB); err != nil {
		t.Fatal(err)
	}
	if _, err := UnlockWithWitness(orgA.vaultPath, orgA.witnessPath, orgA.pass, nil); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("cross-vault ciphertext swap = %v, want ErrCorrupt", err)
	}
}
