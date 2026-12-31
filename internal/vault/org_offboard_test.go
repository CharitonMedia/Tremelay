package vault

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"
)

func TestOrgOffboardingStaleSessionAndProvenance(t *testing.T) {
	env := newOrgTestEnv(t)
	owner1 := env.human(env.ownerUID)

	// Enroll a second owner, a grant_manager, and an agent.
	owner2Rec, err := owner1.EnrollMember(OrgMemberSpec{Label: "owner2", OSUID: 3010, OSGID: 3010, Roles: []string{RoleOwner}})
	if err != nil {
		t.Fatal(err)
	}
	owner2 := env.human(owner2Rec.OSUID)

	gmRec, err := owner1.EnrollMember(OrgMemberSpec{Label: "gm", OSUID: 3003, OSGID: 3003, Roles: []string{RoleGrantManager}})
	if err != nil {
		t.Fatal(err)
	}
	gm := env.human(gmRec.OSUID) // "Previously open" HumanPrincipal handle!

	ag, err := owner1.CreateAgent("agent-1", 2002, 2002)
	if err != nil {
		t.Fatal(err)
	}
	defer Wipe(ag.Token)
	cred, err := owner1.PutCredential("sign-key", CredTypeEd25519, newSyntheticEd25519(t), PutOptions{})
	if err != nil {
		t.Fatal(err)
	}
	deleg, err := owner1.CreateDelegation(OrgDelegationSpec{
		MemberID: gmRec.HumanID, CredentialIDs: []string{cred.ID}, Operations: []string{OpLocalArtifactAttest},
		AgentIDs: []string{ag.ID}, MaxGrantTTL: 2 * time.Hour, ExpiresAt: time.Now().UTC().Add(24 * time.Hour),
	})
	if err != nil {
		t.Fatal(err)
	}

	// GM issues delegated grant; owner2 issues two owner grants.
	gmGrant, err := gm.IssueGrant(GrantSpec{
		AgentID: ag.ID, CredentialID: cred.ID, Operations: []string{OpLocalArtifactAttest},
		Resource: "release:gm", ExpiresAt: time.Now().UTC().Add(time.Hour),
	}, deleg.ID)
	if err != nil {
		t.Fatal(err)
	}
	o2GrantRetain, err := owner2.IssueGrant(GrantSpec{
		AgentID: ag.ID, CredentialID: cred.ID, Operations: []string{OpLocalArtifactAttest},
		Resource: "release:o2-retain", ExpiresAt: time.Now().UTC().Add(time.Hour),
	}, "")
	if err != nil {
		t.Fatal(err)
	}

	// Open an authenticated agent principal BEFORE offboarding.
	ap, err := env.s.AuthenticateBoundAgentToken(context.Background(), ag.ID, ag.Token)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ap.LocalAttest(LocalAttestRequest{CredentialID: cred.ID, Resource: "release:gm", Payload: []byte("ok")}); err != nil {
		t.Fatalf("pre-offboard gm grant attest: %v", err)
	}

	// 1. Remove GM -> stale HumanPrincipal refuses next call AND delegated grant immediately fails closed on open AgentPrincipal!
	if err := owner1.RemoveMember(gmRec.HumanID, ""); err != nil {
		t.Fatalf("RemoveMember(gm): %v", err)
	}
	if _, err := gm.IssueGrant(GrantSpec{
		AgentID: ag.ID, CredentialID: cred.ID, Operations: []string{OpLocalArtifactAttest},
		Resource: "release:gm-after", ExpiresAt: time.Now().UTC().Add(time.Hour),
	}, deleg.ID); !errors.Is(err, ErrDeniedMember) {
		t.Fatalf("removed gm stale session = %v, want ErrDeniedMember", err)
	}
	if _, err := ap.LocalAttest(LocalAttestRequest{CredentialID: cred.ID, Resource: "release:gm", Payload: []byte("blocked")}); !errors.Is(err, ErrDeniedAuthority) {
		t.Fatalf("agent call on removed gm's delegated grant = %v, want ErrDeniedAuthority", err)
	}

	// Re-enrolling the same OS UID as a fresh grant_manager does NOT revive the old grant!
	reEnrolled, err := owner1.EnrollMember(OrgMemberSpec{Label: "gm-re", OSUID: 3003, OSGID: 3003, Roles: []string{RoleGrantManager}})
	if err != nil {
		t.Fatalf("re-enroll gm UID: %v", err)
	}
	if reEnrolled.HumanID == gmRec.HumanID {
		t.Fatal("re-enrolled member reused old human_id")
	}
	if _, err := ap.LocalAttest(LocalAttestRequest{CredentialID: cred.ID, Resource: "release:gm", Payload: []byte("still-blocked")}); !errors.Is(err, ErrDeniedAuthority) {
		t.Fatalf("old delegated grant revived after re-enrollment: %v", err)
	}
	_ = gmGrant

	// 2. Owner offboarding: requires explicit --owner-grants=revoke|retain; last-owner protection enforced.
	if err := owner1.RemoveMember(owner2Rec.HumanID, ""); !errors.Is(err, ErrInvalid) {
		t.Fatalf("remove owner without policy = %v, want ErrInvalid", err)
	}
	if err := owner1.RemoveMember(owner2Rec.HumanID, OwnerGrantsRetain); err != nil {
		t.Fatalf("remove owner2 with retain: %v", err)
	}
	// Retained owner2 grant is explicitly stamped with owner1 as RetainedByOwnerID and still works!
	grants, err := owner1.ListGrants(ag.ID)
	if err != nil {
		t.Fatal(err)
	}
	foundRetained := false
	for _, g := range grants {
		if g.ID == o2GrantRetain.ID && g.Authority != nil && g.Authority.RetainedByOwnerID == env.owner.HumanID && g.Authority.RetainedAt != nil {
			foundRetained = true
		}
	}
	if !foundRetained {
		t.Fatal("retained owner grant missing RetainedByOwnerID / RetainedAt provenance")
	}
	if _, err := ap.LocalAttest(LocalAttestRequest{CredentialID: cred.ID, Resource: "release:o2-retain", Payload: []byte("retained")}); err != nil {
		t.Fatalf("retained owner grant failed: %v", err)
	}

	// Removing last remaining owner fails closed!
	if err := owner1.RemoveMember(env.owner.HumanID, OwnerGrantsRevoke); !errors.Is(err, ErrDenied) {
		t.Fatalf("removing last owner = %v, want ErrDenied", err)
	}
	// Demoting last remaining owner fails closed!
	if _, err := owner1.SetMemberRoles(env.owner.HumanID, []string{RoleAuditor}, OwnerGrantsRevoke); !errors.Is(err, ErrDenied) {
		t.Fatalf("demoting last owner = %v, want ErrDenied", err)
	}

	// 3. Agent token rotation/revocation immediately refuses open AgentPrincipal!
	if err := owner1.RevokeAgentToken(ag.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := ap.LocalAttest(LocalAttestRequest{CredentialID: cred.ID, Resource: "release:o2-retain", Payload: []byte("revoked-tok")}); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("open agent session after token revoke = %v, want ErrUnauthenticated", err)
	}
}

func TestOrgConcurrentGrantAndRevocationRace(t *testing.T) {
	env := newOrgTestEnv(t)
	owner := env.human(env.ownerUID)
	gmRec, err := owner.EnrollMember(OrgMemberSpec{Label: "gm", OSUID: 3003, OSGID: 3003, Roles: []string{RoleGrantManager}})
	if err != nil {
		t.Fatal(err)
	}
	gm := env.human(gmRec.OSUID)
	ag, err := owner.CreateAgent("ag", 2002, 2002)
	if err != nil {
		t.Fatal(err)
	}
	defer Wipe(ag.Token)
	cred, err := owner.PutCredential("k", "api_key", []byte("race-secret-1234567890"), PutOptions{})
	if err != nil {
		t.Fatal(err)
	}
	deleg, err := owner.CreateDelegation(OrgDelegationSpec{
		MemberID: gmRec.HumanID, CredentialIDs: []string{cred.ID}, Operations: []string{OpHTTPRequest},
		AgentIDs: []string{ag.ID}, MaxGrantTTL: time.Hour, ExpiresAt: time.Now().UTC().Add(2 * time.Hour),
	})
	if err != nil {
		t.Fatal(err)
	}
	ap, err := env.s.AuthenticateBoundAgentToken(context.Background(), ag.ID, ag.Token)
	if err != nil {
		t.Fatal(err)
	}

	var wg sync.WaitGroup
	var mu sync.Mutex
	var issued []string
	wg.Add(3)
	go func() {
		defer wg.Done()
		for i := 0; i < 6; i++ {
			g, err := gm.IssueGrant(GrantSpec{
				AgentID: ag.ID, CredentialID: cred.ID, Operations: []string{OpHTTPRequest},
				Resource: "https://example.com/race", ExpiresAt: time.Now().UTC().Add(30 * time.Minute),
			}, deleg.ID)
			if err == nil {
				mu.Lock()
				issued = append(issued, g.ID)
				mu.Unlock()
			}
		}
	}()
	go func() {
		defer wg.Done()
		time.Sleep(2 * time.Millisecond)
		_ = owner.RemoveMember(gmRec.HumanID, "")
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < 8; i++ {
			_, _ = ap.Authorize(cred.ID, OpHTTPRequest, "https://example.com/race")
		}
	}()
	wg.Wait()

	// After both goroutines settle, regardless of interleaving, NO grant issued by gm can authorize!
	if _, err := ap.Authorize(cred.ID, OpHTTPRequest, "https://example.com/race"); err == nil {
		t.Fatalf("delegated grant still authorized after concurrent RemoveMember (issued=%d)", len(issued))
	}
	if v, err := owner.VerifyAuditInSession(); err != nil || !v.Verified {
		t.Fatalf("audit verification failed after concurrency race: %v", err)
	}
}
