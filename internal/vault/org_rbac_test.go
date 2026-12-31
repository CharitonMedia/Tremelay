package vault

import (
	"bytes"
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestOrgRoleActionResourceMatrix(t *testing.T) {
	env := newOrgTestEnv(t)
	owner := env.human(env.ownerUID)

	cmRec, err := owner.EnrollMember(OrgMemberSpec{Label: "cm", OSUID: 3002, OSGID: 3002, Roles: []string{RoleCredentialManager}})
	if err != nil {
		t.Fatal(err)
	}
	gmRec, err := owner.EnrollMember(OrgMemberSpec{Label: "gm", OSUID: 3003, OSGID: 3003, Roles: []string{RoleGrantManager}})
	if err != nil {
		t.Fatal(err)
	}
	audRec, err := owner.EnrollMember(OrgMemberSpec{Label: "aud", OSUID: 3004, OSGID: 3004, Roles: []string{RoleAuditor}})
	if err != nil {
		t.Fatal(err)
	}
	comboRec, err := owner.EnrollMember(OrgMemberSpec{Label: "combo", OSUID: 3005, OSGID: 3005, Roles: []string{RoleCredentialManager, RoleAuditor}})
	if err != nil {
		t.Fatal(err)
	}

	cm := env.human(cmRec.OSUID)
	gm := env.human(gmRec.OSUID)
	aud := env.human(audRec.OSUID)
	combo := env.human(comboRec.OSUID)

	// Unbound Session methods fail closed on an org vault (no RBAC bypass).
	if _, err := env.s.Put("bypass", "api_key", []byte("secret-bypass-1234"), PutOptions{}); !errors.Is(err, ErrDenied) {
		t.Fatalf("unbound Session.Put = %v, want ErrDenied", err)
	}
	if _, err := env.s.List(); !errors.Is(err, ErrDenied) {
		t.Fatalf("unbound Session.List = %v, want ErrDenied", err)
	}
	if _, err := env.s.CreateAgent("bypass-agent"); !errors.Is(err, ErrDenied) {
		t.Fatalf("unbound Session.CreateAgent = %v, want ErrDenied", err)
	}

	// Owner creates an agent and a credential; CM also adds and replaces a credential.
	ag, err := owner.CreateAgent("worker-1", 2002, 2002)
	if err != nil {
		t.Fatal(err)
	}
	defer Wipe(ag.Token)
	edKey := newSyntheticEd25519(t)
	credOwner, err := owner.PutCredential("owner-key", CredTypeEd25519, edKey, PutOptions{})
	if err != nil {
		t.Fatal(err)
	}
	credCM, err := cm.PutCredential("cm-api", "api_key", []byte("cm-secret-alpha-123456"), PutOptions{})
	if err != nil {
		t.Fatalf("cm PutCredential: %v", err)
	}
	if _, err := cm.ReplaceCredential(credCM.ID, []byte("cm-secret-beta-123456"), LifecycleOptions{}); err != nil {
		t.Fatalf("cm ReplaceCredential: %v", err)
	}
	exp := time.Now().UTC().Add(48 * time.Hour)
	if _, err := cm.SetCredentialLifecycle(credCM.ID, LifecycleOptions{ExpiresAt: &exp}); err != nil {
		t.Fatalf("cm SetCredentialLifecycle: %v", err)
	}
	if _, err := cm.Health(credCM.ID); err != nil {
		t.Fatalf("cm Health: %v", err)
	}
	if _, _, err := cm.ListHealth(); err != nil {
		t.Fatalf("cm ListHealth: %v", err)
	}
	if err := cm.RefreshHealth(credCM.ID); err != nil {
		t.Fatalf("cm RefreshHealth: %v", err)
	}
	rotProv := &stubRotationProvider{
		mintFn: func(ctx context.Context, authSecret, currentSecret []byte, target RotationTarget) (MintedCredential, error) {
			return MintedCredential{Secret: []byte("cm-rotated-secret-123456"), ProviderRef: "ref-2", PredecessorRef: "ref-1"}, nil
		},
	}
	if _, err := cm.RotateCredential(context.Background(), credCM.ID, rotProv, RotateOptions{}); err != nil {
		t.Fatalf("cm RotateCredential: %v", err)
	}
	if _, err := cm.RotationStatus(credCM.ID); err != nil {
		t.Fatalf("cm RotationStatus: %v", err)
	}
	if list, err := cm.ListCredentials(); err != nil || len(list) != 2 {
		t.Fatalf("cm ListCredentials = %d, %v", len(list), err)
	}

	// Owner-only credential_get: allowed for owner, denied for CM/GM/Auditor/Combo.
	got, err := owner.GetCredential(credCM.ID)
	if err != nil || !bytes.Equal(got.Secret, []byte("cm-rotated-secret-123456")) {
		t.Fatalf("owner GetCredential: %v", err)
	}
	Wipe(got.Secret)
	for name, h := range map[string]*HumanPrincipal{"cm": cm, "gm": gm, "aud": aud, "combo": combo} {
		if _, err := h.GetCredential(credCM.ID); !errors.Is(err, ErrDeniedRole) {
			t.Fatalf("%s GetCredential = %v, want ErrDeniedRole", name, err)
		}
	}

	// Owner-only mutations denied for CM, GM, Auditor, Combo:
	for name, h := range map[string]*HumanPrincipal{"cm": cm, "gm": gm, "aud": aud, "combo": combo} {
		if _, err := h.EnrollMember(OrgMemberSpec{Label: "x", OSUID: 3099, OSGID: 3099, Roles: []string{RoleOwner}}); !errors.Is(err, ErrDeniedRole) {
			t.Fatalf("%s EnrollMember = %v, want ErrDeniedRole", name, err)
		}
		if _, err := h.ListMembers(); !errors.Is(err, ErrDeniedRole) {
			t.Fatalf("%s ListMembers = %v, want ErrDeniedRole", name, err)
		}
		if _, err := h.SetMemberRoles(cmRec.HumanID, []string{RoleOwner}, ""); !errors.Is(err, ErrDeniedRole) {
			t.Fatalf("%s SetMemberRoles = %v, want ErrDeniedRole", name, err)
		}
		if err := h.RemoveMember(cmRec.HumanID, ""); !errors.Is(err, ErrDeniedRole) {
			t.Fatalf("%s RemoveMember = %v, want ErrDeniedRole", name, err)
		}
		if _, err := h.CreateAgent("rogue", 2099, 2099); !errors.Is(err, ErrDeniedRole) {
			t.Fatalf("%s CreateAgent = %v, want ErrDeniedRole", name, err)
		}
		if _, err := h.RotateAgentToken(ag.ID); !errors.Is(err, ErrDeniedRole) {
			t.Fatalf("%s RotateAgentToken = %v, want ErrDeniedRole", name, err)
		}
		if err := h.RevokeAgentToken(ag.ID); !errors.Is(err, ErrDeniedRole) {
			t.Fatalf("%s RevokeAgentToken = %v, want ErrDeniedRole", name, err)
		}
		if err := h.SetHealthPolicy(HealthPolicy{MinPasswordLength: 14}); !errors.Is(err, ErrDeniedRole) {
			t.Fatalf("%s SetHealthPolicy = %v, want ErrDeniedRole", name, err)
		}
		if _, err := h.Backup(filepath.Join(env.dir, name+".bk")); !errors.Is(err, ErrDeniedRole) {
			t.Fatalf("%s Backup = %v, want ErrDeniedRole", name, err)
		}
		if err := h.AuthorizeLock(); !errors.Is(err, ErrDeniedRole) {
			t.Fatalf("%s AuthorizeLock = %v, want ErrDeniedRole", name, err)
		}
		if _, err := h.ArchiveAudit(filepath.Join(env.dir, name+".arch"), 1); !errors.Is(err, ErrDeniedRole) {
			t.Fatalf("%s ArchiveAudit = %v, want ErrDeniedRole", name, err)
		}
	}

	// GM & Auditor cannot add/replace/rotate/lifecycle credentials.
	for name, h := range map[string]*HumanPrincipal{"gm": gm, "aud": aud} {
		if _, err := h.PutCredential("bad", "api_key", []byte("secret-0123456789"), PutOptions{}); !errors.Is(err, ErrDeniedRole) {
			t.Fatalf("%s PutCredential = %v, want ErrDeniedRole", name, err)
		}
		if _, err := h.ReplaceCredential(credCM.ID, []byte("secret-0123456789"), LifecycleOptions{}); !errors.Is(err, ErrDeniedRole) {
			t.Fatalf("%s ReplaceCredential = %v, want ErrDeniedRole", name, err)
		}
		if _, err := h.RotateCredential(context.Background(), credCM.ID, rotProv, RotateOptions{}); !errors.Is(err, ErrDeniedRole) {
			t.Fatalf("%s RotateCredential = %v, want ErrDeniedRole", name, err)
		}
		if _, err := h.AbortRotation(context.Background(), credCM.ID, rotProv); !errors.Is(err, ErrDeniedRole) {
			t.Fatalf("%s AbortRotation = %v, want ErrDeniedRole", name, err)
		}
		if _, err := h.AbandonRotation(credCM.ID); !errors.Is(err, ErrDeniedRole) {
			t.Fatalf("%s AbandonRotation = %v, want ErrDeniedRole", name, err)
		}
		if _, err := h.RotationStatus(credCM.ID); !errors.Is(err, ErrDeniedRole) {
			t.Fatalf("%s RotationStatus = %v, want ErrDeniedRole", name, err)
		}
	}

	// CM & GM cannot read audit logs; Auditor, Combo (cm+auditor), and Owner can.
	for name, h := range map[string]*HumanPrincipal{"cm": cm, "gm": gm} {
		if _, err := h.AuditHistory(AuditFilter{Limit: 10}); !errors.Is(err, ErrDeniedRole) {
			t.Fatalf("%s AuditHistory = %v, want ErrDeniedRole", name, err)
		}
		if _, err := h.AuditBySeq(1, ""); !errors.Is(err, ErrDeniedRole) {
			t.Fatalf("%s AuditBySeq = %v, want ErrDeniedRole", name, err)
		}
		if _, err := h.VerifyAuditInSession(); !errors.Is(err, ErrDeniedRole) {
			t.Fatalf("%s VerifyAuditInSession = %v, want ErrDeniedRole", name, err)
		}
		if _, err := h.Status(); !errors.Is(err, ErrDeniedRole) {
			t.Fatalf("%s Status = %v, want ErrDeniedRole", name, err)
		}
	}
	for name, h := range map[string]*HumanPrincipal{"owner": owner, "aud": aud, "combo": combo} {
		if rows, err := h.AuditHistory(AuditFilter{Limit: 10}); err != nil || len(rows) == 0 {
			t.Fatalf("%s AuditHistory = %d, %v", name, len(rows), err)
		}
		if v, err := h.VerifyAuditInSession(); err != nil || !v.Verified {
			t.Fatalf("%s VerifyAuditInSession = %+v, %v", name, v, err)
		}
		if st, err := h.Status(); err != nil || st.OrgID != env.orgID {
			t.Fatalf("%s Status = %+v, %v", name, st, err)
		}
	}
	// Combo (cm+auditor) can put credentials AND read audit, still cannot issue grants or read secrets.
	if _, err := combo.PutCredential("combo-cred", "api_key", []byte("combo-secret-123456"), PutOptions{}); err != nil {
		t.Fatalf("combo PutCredential: %v", err)
	}
	if _, err := combo.IssueGrant(GrantSpec{
		AgentID: ag.ID, CredentialID: credOwner.ID, Operations: []string{OpLocalArtifactAttest},
		Resource: "r", ExpiresAt: time.Now().UTC().Add(time.Hour),
	}, ""); !errors.Is(err, ErrDeniedRole) {
		t.Fatalf("combo IssueGrant = %v, want ErrDeniedRole", err)
	}

	// Auditor cannot list credentials, agents, or grants.
	if _, err := aud.ListCredentials(); !errors.Is(err, ErrDeniedRole) {
		t.Fatalf("aud ListCredentials = %v, want ErrDeniedRole", err)
	}
	if _, err := aud.ListAgents(); !errors.Is(err, ErrDeniedRole) {
		t.Fatalf("aud ListAgents = %v, want ErrDeniedRole", err)
	}
	if _, err := aud.ListGrants(""); !errors.Is(err, ErrDeniedRole) {
		t.Fatalf("aud ListGrants = %v, want ErrDeniedRole", err)
	}

	// Owner-issued grant cannot be revoked by GM even when in GM's delegated scope.
	ownerGrant, err := owner.IssueGrant(GrantSpec{
		AgentID: ag.ID, CredentialID: credOwner.ID, Operations: []string{OpLocalArtifactAttest},
		Resource: "build:owner", ExpiresAt: time.Now().UTC().Add(time.Hour),
	}, "")
	if err != nil {
		t.Fatal(err)
	}
	deleg, err := owner.CreateDelegation(OrgDelegationSpec{
		MemberID: gmRec.HumanID, CredentialIDs: []string{credOwner.ID},
		Operations: []string{OpLocalArtifactAttest}, AgentIDs: []string{ag.ID},
		MaxGrantTTL: 2 * time.Hour, ExpiresAt: time.Now().UTC().Add(24 * time.Hour),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := gm.RevokeGrant(ownerGrant.ID); !errors.Is(err, ErrDeniedDelegation) {
		t.Fatalf("gm revoking owner-issued grant = %v, want ErrDeniedDelegation", err)
	}
	// GM CAN issue and revoke a grant within delegation scope.
	gmGrant, err := gm.IssueGrant(GrantSpec{
		AgentID: ag.ID, CredentialID: credOwner.ID, Operations: []string{OpLocalArtifactAttest},
		Resource: "build:gm", ExpiresAt: time.Now().UTC().Add(time.Hour),
	}, deleg.ID)
	if err != nil {
		t.Fatalf("gm IssueGrant in scope: %v", err)
	}
	if gmGrant.Authority == nil || gmGrant.Authority.IssuerRole != RoleGrantManager || gmGrant.Authority.DelegationID != deleg.ID {
		t.Fatalf("unexpected gm grant authority: %+v", gmGrant.Authority)
	}
	// GM sees ONLY delegated credentials (credOwner, NOT credCM).
	gmCreds, err := gm.ListCredentials()
	if err != nil || len(gmCreds) != 1 || gmCreds[0].ID != credOwner.ID {
		t.Fatalf("gm scoped ListCredentials = %+v, %v", gmCreds, err)
	}
	if err := gm.RevokeGrant(gmGrant.ID); err != nil {
		t.Fatalf("gm RevokeGrant own grant: %v", err)
	}
	// CM cannot issue or revoke grants.
	if _, err := cm.IssueGrant(GrantSpec{
		AgentID: ag.ID, CredentialID: credOwner.ID, Operations: []string{OpLocalArtifactAttest},
		Resource: "build:cm", ExpiresAt: time.Now().UTC().Add(time.Hour),
	}, ""); !errors.Is(err, ErrDeniedRole) {
		t.Fatalf("cm IssueGrant = %v, want ErrDeniedRole", err)
	}
}

func TestOrgDelegationScopeAndLimits(t *testing.T) {
	env := newOrgTestEnv(t)
	owner := env.human(env.ownerUID)

	gmRec, err := owner.EnrollMember(OrgMemberSpec{Label: "gm", OSUID: 3003, OSGID: 3003, Roles: []string{RoleGrantManager}})
	if err != nil {
		t.Fatal(err)
	}
	gm := env.human(gmRec.OSUID)
	ag1, err := owner.CreateAgent("ag1", 2002, 2002)
	if err != nil {
		t.Fatal(err)
	}
	defer Wipe(ag1.Token)
	ag2, err := owner.CreateAgent("ag2", 2003, 2003)
	if err != nil {
		t.Fatal(err)
	}
	defer Wipe(ag2.Token)
	c1, err := owner.PutCredential("c1", "api_key", []byte("secret-c1-1234567890"), PutOptions{})
	if err != nil {
		t.Fatal(err)
	}
	c2, err := owner.PutCredential("c2", "api_key", []byte("secret-c2-1234567890"), PutOptions{})
	if err != nil {
		t.Fatal(err)
	}

	// Zero delegations -> GM cannot issue anything.
	if _, err := gm.IssueGrant(GrantSpec{
		AgentID: ag1.ID, CredentialID: c1.ID, Operations: []string{OpHTTPRequest},
		Resource: "https://example.com/a", ExpiresAt: time.Now().UTC().Add(30 * time.Minute),
	}, ""); !errors.Is(err, ErrDeniedDelegation) {
		t.Fatalf("gm with no delegation = %v, want ErrDeniedDelegation", err)
	}

	// Two separate delegations with disjoint operations cannot be combined (no union-splitting).
	d1, err := owner.CreateDelegation(OrgDelegationSpec{
		MemberID: gmRec.HumanID, CredentialIDs: []string{c1.ID}, Operations: []string{OpHTTPRequest},
		AgentIDs: []string{ag1.ID}, MaxGrantTTL: time.Hour, ExpiresAt: time.Now().UTC().Add(2 * time.Hour),
	})
	if err != nil {
		t.Fatal(err)
	}
	_, err = owner.CreateDelegation(OrgDelegationSpec{
		MemberID: gmRec.HumanID, CredentialIDs: []string{c1.ID}, Operations: []string{OpSign},
		AgentIDs: []string{ag1.ID}, MaxGrantTTL: time.Hour, ExpiresAt: time.Now().UTC().Add(2 * time.Hour),
	})
	if err != nil {
		t.Fatal(err)
	}
	// Combined ops {http_request, sign} must fail because neither single delegation allows both.
	if _, err := gm.IssueGrant(GrantSpec{
		AgentID: ag1.ID, CredentialID: c1.ID, Operations: []string{OpHTTPRequest, OpSign},
		Resource: "https://example.com/a", ExpiresAt: time.Now().UTC().Add(30 * time.Minute),
	}, ""); !errors.Is(err, ErrDeniedDelegation) {
		t.Fatalf("union-split ops = %v, want ErrDeniedDelegation", err)
	}
	// Out-of-scope credential (c2), agent (ag2), TTL (>1h), or past delegation expiry fails.
	if _, err := gm.IssueGrant(GrantSpec{
		AgentID: ag1.ID, CredentialID: c2.ID, Operations: []string{OpHTTPRequest},
		Resource: "https://example.com/a", ExpiresAt: time.Now().UTC().Add(30 * time.Minute),
	}, d1.ID); !errors.Is(err, ErrDeniedDelegation) {
		t.Fatalf("out-of-scope cred = %v, want ErrDeniedDelegation", err)
	}
	if _, err := gm.IssueGrant(GrantSpec{
		AgentID: ag2.ID, CredentialID: c1.ID, Operations: []string{OpHTTPRequest},
		Resource: "https://example.com/a", ExpiresAt: time.Now().UTC().Add(30 * time.Minute),
	}, d1.ID); !errors.Is(err, ErrDeniedDelegation) {
		t.Fatalf("out-of-scope agent = %v, want ErrDeniedDelegation", err)
	}
	if _, err := gm.IssueGrant(GrantSpec{
		AgentID: ag1.ID, CredentialID: c1.ID, Operations: []string{OpHTTPRequest},
		Resource: "https://example.com/a", ExpiresAt: time.Now().UTC().Add(90 * time.Minute),
	}, d1.ID); !errors.Is(err, ErrDeniedDelegation) {
		t.Fatalf("exceeded max_grant_ttl = %v, want ErrDeniedDelegation", err)
	}

	// Exact numerical limit boundaries (ADR 0041 §6.3):
	// Org name: 256 passes, 257 fails.
	if err := validateOrgName(strings.Repeat("a", MaxOrgNameLen)); err != nil {
		t.Fatalf("MaxOrgNameLen failed: %v", err)
	}
	if err := validateOrgName(strings.Repeat("a", MaxOrgNameLen+1)); !errors.Is(err, ErrInvalid) {
		t.Fatalf("MaxOrgNameLen+1 = %v, want ErrInvalid", err)
	}
	// TTL bounds: 59s fails, 60s passes, 365d passes, 365d+1s fails.
	for _, tc := range []struct {
		ttl  time.Duration
		want bool
	}{
		{MinDelegationGrantTTL - time.Second, false},
		{MinDelegationGrantTTL, true},
		{MaxDelegationGrantTTL, true},
		{MaxDelegationGrantTTL + time.Second, false},
	} {
		_, err := owner.CreateDelegation(OrgDelegationSpec{
			MemberID: gmRec.HumanID, CredentialClasses: []string{"api_key"}, Operations: []string{OpHTTPRequest},
			MaxGrantTTL: tc.ttl, ExpiresAt: time.Now().UTC().Add(48 * time.Hour),
		})
		if tc.want && err != nil {
			t.Fatalf("TTL %v failed unexpectedly: %v", tc.ttl, err)
		}
		if !tc.want && !errors.Is(err, ErrInvalid) {
			t.Fatalf("TTL %v = %v, want ErrInvalid", tc.ttl, err)
		}
	}
	// MaxDelegationCredIDs + 1 and MaxDelegationAgentIDs + 1 fail closed.
	tooManyCreds := make([]string, MaxDelegationCredIDs+1)
	for i := range tooManyCreds {
		tooManyCreds[i] = c1.ID
	}
	if _, err := owner.CreateDelegation(OrgDelegationSpec{
		MemberID: gmRec.HumanID, CredentialIDs: tooManyCreds, Operations: []string{OpHTTPRequest},
		MaxGrantTTL: time.Hour, ExpiresAt: time.Now().UTC().Add(2 * time.Hour),
	}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("MaxDelegationCredIDs+1 = %v, want ErrInvalid", err)
	}
	tooManyAgents := make([]string, MaxDelegationAgentIDs+1)
	for i := range tooManyAgents {
		tooManyAgents[i] = ag1.ID
	}
	if _, err := owner.CreateDelegation(OrgDelegationSpec{
		MemberID: gmRec.HumanID, CredentialIDs: []string{c1.ID}, AgentIDs: tooManyAgents,
		Operations: []string{OpHTTPRequest}, MaxGrantTTL: time.Hour, ExpiresAt: time.Now().UTC().Add(2 * time.Hour),
	}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("MaxDelegationAgentIDs+1 = %v, want ErrInvalid", err)
	}
	// MaxActiveDelegationsPerMember boundary (currently gm has 4 active delegations).
	for i := 4; i < MaxActiveDelegationsPerMember; i++ {
		if _, err := owner.CreateDelegation(OrgDelegationSpec{
			MemberID: gmRec.HumanID, CredentialClasses: []string{"api_key"}, Operations: []string{OpHTTPRequest},
			MaxGrantTTL: time.Hour, ExpiresAt: time.Now().UTC().Add(2 * time.Hour),
		}); err != nil {
			t.Fatalf("delegation %d failed: %v", i+1, err)
		}
	}
	// The 65th active delegation must fail closed.
	if _, err := owner.CreateDelegation(OrgDelegationSpec{
		MemberID: gmRec.HumanID, CredentialClasses: []string{"api_key"}, Operations: []string{OpHTTPRequest},
		MaxGrantTTL: time.Hour, ExpiresAt: time.Now().UTC().Add(2 * time.Hour),
	}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("MaxActiveDelegationsPerMember+1 = %v, want ErrInvalid", err)
	}
}
