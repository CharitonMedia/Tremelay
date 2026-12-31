package vault

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"
)

func TestOrgAuditV7AttributionAndRedaction(t *testing.T) {
	env := newOrgTestEnv(t)
	owner := env.human(env.ownerUID)
	cmRec, err := owner.EnrollMember(OrgMemberSpec{Label: "bob-cm", OSUID: 3002, OSGID: 3002, Roles: []string{RoleCredentialManager}})
	if err != nil {
		t.Fatal(err)
	}
	gmRec, err := owner.EnrollMember(OrgMemberSpec{Label: "carol-gm", OSUID: 3003, OSGID: 3003, Roles: []string{RoleGrantManager}})
	if err != nil {
		t.Fatal(err)
	}
	ag, err := owner.CreateAgent("ag-1", 2002, 2002)
	if err != nil {
		t.Fatal(err)
	}
	defer Wipe(ag.Token)
	cred, err := env.human(cmRec.OSUID).PutCredential("api", "api_key", []byte("audit-sentinel-secret-999"), PutOptions{})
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
	grant, err := env.human(gmRec.OSUID).IssueGrant(GrantSpec{
		AgentID: ag.ID, CredentialID: cred.ID, Operations: []string{OpHTTPRequest},
		Resource: "https://api.example.com/v1/items", ExpiresAt: time.Now().UTC().Add(30 * time.Minute),
	}, deleg.ID)
	if err != nil {
		t.Fatal(err)
	}
	// Trigger a role denial by cm trying credential_get.
	_, _ = env.human(cmRec.OSUID).GetCredential(cred.ID)
	// Trigger an agent authorize carrying org_id + grant_id + delegation_id!
	ap, err := env.s.AuthenticateBoundAgentToken(context.Background(), ag.ID, ag.Token)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ap.Authorize(cred.ID, OpHTTPRequest, "https://api.example.com/v1/items"); err != nil {
		t.Fatal(err)
	}

	rows, err := owner.AuditHistory(AuditFilter{Limit: 100})
	if err != nil {
		t.Fatal(err)
	}
	var sawCMPut, sawCMGetDenied, sawGMGrant, sawAgentAuth bool
	for _, r := range rows {
		if r.OrgID != env.orgID {
			t.Fatalf("row seq=%d missing org_id: %+v", r.Seq, r)
		}
		if r.Action == actionPut && r.ActorID == cmRec.HumanID && r.ActorRole == RoleCredentialManager && r.Result == resultAllowed {
			sawCMPut = true
		}
		if r.Action == actionGet && r.ActorID == cmRec.HumanID && r.Result == resultDeniedRole {
			sawCMGetDenied = true
		}
		if r.Action == actionGrantCreate && r.ActorID == gmRec.HumanID && r.DelegationID == deleg.ID && r.GrantID == grant.ID && r.Result == resultAllowed {
			sawGMGrant = true
		}
		if r.Action == actionAuthorize && r.ActorRole == actorRoleAgent && r.AgentID == ag.ID && r.GrantID == grant.ID && r.DelegationID == deleg.ID && r.Result == resultAllowed {
			sawAgentAuth = true
		}
	}
	if !sawCMPut || !sawCMGetDenied || !sawGMGrant || !sawAgentAuth {
		t.Fatalf("missing expected attribution rows: cmPut=%v cmGetDenied=%v gmGrant=%v agentAuth=%v", sawCMPut, sawCMGetDenied, sawGMGrant, sawAgentAuth)
	}
	// Filtering by ActorID works.
	cmRows, err := owner.AuditHistory(AuditFilter{ActorID: cmRec.HumanID, Limit: 50})
	if err != nil || len(cmRows) < 2 {
		t.Fatalf("ActorID filter failed: len=%d err=%v", len(cmRows), err)
	}

	// Retired M9a columns (request_id, decision) are still rejected on v7 rows.
	if err := validOrgAuditShape(auditEvent{
		V: auditOrgVersion, Action: actionOrgStatus, OrgID: env.orgID, Result: resultAllowed, RequestID: "ab",
	}); !errors.Is(err, ErrAudit) {
		t.Fatalf("expected ErrAudit for non-empty RequestID on v7, got %v", err)
	}
	if err := validOrgAuditShape(auditEvent{
		V: auditOrgVersion, Action: actionOrgStatus, OrgID: env.orgID, Result: resultAllowed, Decision: "approved",
	}); !errors.Is(err, ErrAudit) {
		t.Fatalf("expected ErrAudit for non-empty Decision on v7, got %v", err)
	}
}

func TestOrgCommitFaultInjectionAtomicity(t *testing.T) {
	env := newOrgTestEnv(t)
	owner := env.human(env.ownerUID)
	beforeSeq := env.s.header.AuditSeq

	// Inject SQLite commit fault during EnrollMember -> neither member nor audit persists!
	env.s.commitFault = func() error { return errors.New("injected-sqlite-fault") }
	if _, err := owner.EnrollMember(OrgMemberSpec{Label: "phantom", OSUID: 3090, OSGID: 3090, Roles: []string{RoleOwner}}); err == nil {
		t.Fatal("expected error under commitFault")
	}
	env.s.commitFault = nil
	if env.s.header.AuditSeq != beforeSeq {
		t.Fatalf("audit seq moved on failed commit: %d -> %d", beforeSeq, env.s.header.AuditSeq)
	}
	members, err := owner.ListMembers()
	if err != nil || len(members) != 1 {
		t.Fatalf("phantom member leaked after failed commit: len=%d err=%v", len(members), err)
	}
	// Witness and audit chain still verify cleanly.
	env.s.Lock()
	if _, _, err := VerifyAuditWithWitness(env.vaultPath, env.witnessPath, env.pass); err != nil {
		t.Fatalf("VerifyAuditWithWitness after rollback: %v", err)
	}
}

func TestOrgAuditVerifyAndArchive(t *testing.T) {
	env := newOrgTestEnv(t)
	owner := env.human(env.ownerUID)
	for i := 0; i < 4; i++ {
		if _, err := owner.PutCredential("k-"+randHex(t, 4), "api_key", []byte("arch-secret-"+randHex(t, 8)), PutOptions{}); err != nil {
			t.Fatal(err)
		}
	}
	archPath := filepath.Join(env.dir, "org.audit.jsonl")
	info, err := owner.ArchiveAudit(archPath, 2)
	if err != nil {
		t.Fatalf("ArchiveAudit: %v", err)
	}
	if info.FirstSeq != 1 || info.Rows == 0 {
		t.Fatalf("unexpected archive info: %+v", info)
	}
	env.s.Lock()
	if _, _, err := VerifyAuditWithWitness(env.vaultPath, env.witnessPath, env.pass, archPath); err != nil {
		t.Fatalf("VerifyAuditWithWitness with archive: %v", err)
	}
}

func TestOrgRejectActionAuditsWireValidationFailures(t *testing.T) {
	env := newOrgTestEnv(t)
	owner := env.human(env.ownerUID)
	cmRec, err := owner.EnrollMember(OrgMemberSpec{Label: "bob-cm", OSUID: 3002, OSGID: 3002, Roles: []string{RoleCredentialManager}})
	if err != nil {
		t.Fatal(err)
	}
	audRec, err := owner.EnrollMember(OrgMemberSpec{Label: "dave-aud", OSUID: 3004, OSGID: 3004, Roles: []string{RoleAuditor}})
	if err != nil {
		t.Fatal(err)
	}
	cm := env.human(cmRec.OSUID)
	aud := env.human(audRec.OSUID)

	// 1. Authorized owner sending malformed credential_get -> ErrInvalid + v7 denied row attributed to owner.
	if err := owner.RejectAction("credential_get", ErrInvalid); !errors.Is(err, ErrInvalid) {
		t.Fatalf("owner RejectAction(credential_get) = %v, want ErrInvalid", err)
	}
	// 2. Unauthorized credential_manager sending malformed credential_get -> ErrDeniedRole + denied_role row (NOT masked as ErrInvalid).
	if err := cm.RejectAction("credential_get", ErrInvalid); !errors.Is(err, ErrDeniedRole) {
		t.Fatalf("cm RejectAction(credential_get) = %v, want ErrDeniedRole", err)
	}
	// 3. Authorized credential_manager sending malformed credential_put -> ErrInvalid + denied row attributed to cm.
	if err := cm.RejectAction("credential_put", ErrInvalid); !errors.Is(err, ErrInvalid) {
		t.Fatalf("cm RejectAction(credential_put) = %v, want ErrInvalid", err)
	}
	// 4. Removed member sending malformed credential_replace -> ErrDeniedMember + denied_member row.
	if err := owner.RemoveMember(cmRec.HumanID, ""); err != nil {
		t.Fatal(err)
	}
	if err := cm.RejectAction("credential_replace", ErrInvalid); !errors.Is(err, ErrDeniedMember) {
		t.Fatalf("removed cm RejectAction(credential_replace) = %v, want ErrDeniedMember", err)
	}

	rows, err := aud.AuditHistory(AuditFilter{Limit: 50})
	if err != nil {
		t.Fatalf("aud AuditHistory: %v", err)
	}
	var sawOwnerGetDenied, sawCMGetRoleDenied, sawCMPutDenied, sawRemovedReplaceDenied bool
	for _, r := range rows {
		switch {
		case r.Action == actionGet && r.ActorID == env.owner.HumanID && r.ActorRole == RoleOwner && r.Result == resultDenied && r.TargetID == "":
			sawOwnerGetDenied = true
		case r.Action == actionGet && r.ActorID == cmRec.HumanID && r.ActorRole == RoleCredentialManager && r.Result == resultDeniedRole:
			sawCMGetRoleDenied = true
		case r.Action == actionPut && r.ActorID == cmRec.HumanID && r.ActorRole == RoleCredentialManager && r.Result == resultDenied:
			sawCMPutDenied = true
		case r.Action == actionReplace && r.ActorID == cmRec.HumanID && r.Result == resultDeniedMember:
			sawRemovedReplaceDenied = true
		}
	}
	if !sawOwnerGetDenied || !sawCMGetRoleDenied || !sawCMPutDenied || !sawRemovedReplaceDenied {
		t.Fatalf("missing wire-rejection audit rows: ownerGet=%v cmGetRole=%v cmPut=%v removedReplace=%v",
			sawOwnerGetDenied, sawCMGetRoleDenied, sawCMPutDenied, sawRemovedReplaceDenied)
	}
	if v, err := aud.VerifyAuditInSession(); err != nil || !v.Verified {
		t.Fatalf("VerifyAuditInSession: %+v, %v", v, err)
	}
}

// Organizational role/member denials are auditable low-severity results, not
// false tamper alerts. Legacy and unrelated attack classes stay unchanged.
func TestOrgCredentialDenialClassificationAndNotifications(t *testing.T) {
	low := Classification{ClassExpectedDenial, SeverityLow}
	for _, action := range []string{actionReplace, actionLifecycle, actionHealth, actionRefresh, actionHealthPolicy, actionRotate} {
		for _, result := range []string{resultDeniedRole, resultDeniedMember} {
			ev := auditEvent{V: auditOrgVersion, Action: action, Result: result}
			if got := baseClass(ev); got != low || got.alert() {
				t.Fatalf("%s/%s incorrectly classified as %+v", action, result, got)
			}
		}
	}
	for _, tc := range []struct {
		ev   auditEvent
		want Classification
	}{
		{auditEvent{V: auditOrgVersion, Action: actionRotate, Result: resultDeniedAuthority}, low},
		{auditEvent{V: auditOrgVersion, Action: actionRotate, Result: resultDeniedSSRF}, Classification{ClassSSRF, SeverityCritical}},
		{auditEvent{V: auditOrgVersion, Action: actionRotate, Result: resultDeniedRedirect}, Classification{ClassRedirectEscape, SeverityCritical}},
		{auditEvent{V: auditOrgVersion, Action: actionRotate, Result: resultDeniedOrigin}, Classification{ClassOriginMismatch, SeverityHigh}},
		{auditEvent{V: auditOrgVersion, Action: actionRotate, Result: "unexpected"}, Classification{ClassAuditTamper, SeverityCritical}},
		{auditEvent{V: auditHealthVersion, Action: actionReplace, Result: resultDeniedRole}, Classification{ClassAuditTamper, SeverityCritical}},
		{auditEvent{V: auditOrgVersion, Action: actionBroker, Result: resultDeniedAuthority}, Classification{ClassReplay, SeverityHigh}},
		{auditEvent{V: auditOrgVersion, Action: actionDBQuery, Result: resultDeniedAuthority}, Classification{ClassReplay, SeverityHigh}},
		{auditEvent{V: auditOrgVersion, Action: actionAuthorize, Result: resultDeniedSecret}, Classification{ClassSecretProbe, SeverityHigh}},
	} {
		if got := baseClass(tc.ev); got != tc.want {
			t.Fatalf("%s/%s got %+v want %+v", tc.ev.Action, tc.ev.Result, got, tc.want)
		}
	}

	env := newOrgTestEnv(t)
	owner := env.human(env.ownerUID)
	rec, err := owner.EnrollMember(OrgMemberSpec{Label: "auditor", OSUID: 3002, OSGID: 3002, Roles: []string{RoleAuditor}})
	if err != nil {
		t.Fatal(err)
	}
	aud := env.human(rec.OSUID)
	cred, err := owner.PutCredential("fixture", "api_key", []byte("synthetic-"+randHex(t, 16)), PutOptions{})
	if err != nil {
		t.Fatal(err)
	}
	// The actual HumanPrincipal operations produce valid v7 role denial rows.
	if _, err := aud.ReplaceCredential(cred.ID, []byte("synthetic replacement"), LifecycleOptions{}); !errors.Is(err, ErrDeniedRole) {
		t.Fatalf("replace denial: %v", err)
	}
	if _, err := aud.RotationStatus(cred.ID); !errors.Is(err, ErrDeniedRole) {
		t.Fatalf("rotate denial: %v", err)
	}
	if err := owner.RemoveMember(rec.HumanID, ""); err != nil {
		t.Fatal(err)
	}
	if _, err := aud.RotationStatus(cred.ID); !errors.Is(err, ErrDeniedMember) {
		t.Fatalf("removed rotate denial: %v", err)
	}
	rows, err := owner.AuditHistory(AuditFilter{ActorID: rec.HumanID, Limit: 100})
	if err != nil {
		t.Fatal(err)
	}
	denials := 0
	for _, row := range rows {
		if row.Result == resultDeniedRole || row.Result == resultDeniedMember {
			denials++
			if row.Class != ClassExpectedDenial || row.Severity != SeverityLow {
				t.Fatalf("stored denial mislabeled: %+v", row)
			}
		}
	}
	if denials != 3 {
		t.Fatalf("got %d denials, want 3", denials)
	}
	n, err := env.s.DeliverPendingBatch(func([]Notification) error {
		t.Fatal("ordinary RBAC denial produced a notification")
		return nil
	})
	if err != nil || n != 0 {
		t.Fatalf("unexpected notification batch: n=%d err=%v", n, err)
	}
	if _, err := owner.VerifyAuditInSession(); err != nil {
		t.Fatal(err)
	}
}
