package vault

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"testing"
	"time"
)

// Revoke authority while the provider is outside Session.mu. The interrupted
// human may not advance rotation; an authorized owner can recover its pending
// state, except pre-staging Mint compensation which only removes its candidate.
func TestOrgRotationRechecksHumanAfterProviderIO(t *testing.T) {
	for _, tc := range []struct {
		name, phase, mutation string
		wantError             error
		wantPhase             string
		wantCalls             []string
		invalidCandidate      bool
	}{
		{"remove_during_validate", "validate", "remove", ErrDeniedMember, "staged", []string{"mint", "validate:new-ref"}, false},
		{"demote_during_validate", "validate", "demote", ErrDeniedRole, "staged", []string{"mint", "validate:new-ref"}, false},
		{"remove_reenroll_during_validate", "validate", "reenroll", ErrDeniedMember, "staged", []string{"mint", "validate:new-ref"}, false},
		{"demote_restore_during_validate", "validate", "restore", ErrDeniedAuthority, "staged", []string{"mint", "validate:new-ref"}, false},
		{"remove_during_mint", "mint", "remove", ErrDeniedMember, "", []string{"mint", "revoke:new-ref"}, false},
		{"invalid_candidate_during_mint", "mint", "remove", ErrDeniedMember, "", []string{"mint"}, true},
		{"tracked_candidate_during_mint", "mint", "remove", ErrDeniedMember, "", []string{"mint"}, false},
		{"demote_during_predecessor_revoke", "revoke", "demote", ErrDeniedRole, "revoking", []string{"mint", "validate:new-ref", "revoke:old-ref"}, false},
		{"remove_during_candidate_cleanup", "cleanup", "remove", ErrDeniedMember, "cleanup", []string{"mint", "validate:new-ref", "revoke:new-ref"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env := newOrgTestEnv(t)
			owner := env.human(env.ownerUID)
			cmRecord, err := owner.EnrollMember(OrgMemberSpec{Label: "cm", OSUID: 3002, OSGID: 3002, Roles: []string{RoleCredentialManager}})
			if err != nil {
				t.Fatal(err)
			}
			cm := env.human(cmRecord.OSUID)
			oldSecret := []byte("old-synthetic-" + randHex(t, 16))
			newSecret := []byte("new-synthetic-" + randHex(t, 16))
			defer Wipe(oldSecret)
			defer Wipe(newSecret)
			cred, err := owner.PutCredential("rotation fixture", "api_key", oldSecret, PutOptions{})
			if err != nil {
				t.Fatal(err)
			}
			if tc.name == "tracked_candidate_during_mint" {
				other, err := owner.PutCredential("unrelated fixture", "api_key", []byte("other-old-"+randHex(t, 16)), PutOptions{})
				if err != nil {
					t.Fatal(err)
				}
				p := &stubRotationProvider{mintFn: func(_ context.Context, _, _ []byte, _ RotationTarget) (MintedCredential, error) {
					return MintedCredential{Secret: []byte("other-new-" + randHex(t, 16)), ProviderRef: "new-ref", PredecessorRef: "unrelated-ref"}, nil
				}}
				if _, err := owner.RotateCredential(context.Background(), other.ID, p, RotateOptions{}); err != nil {
					t.Fatal(err)
				}
			}
			started, resume := make(chan struct{}), make(chan struct{})
			released := false
			defer func() {
				if !released {
					close(resume)
				}
			}()
			block := func(phase string) {
				if phase == tc.phase {
					close(started)
					<-resume
				}
			}
			provider := &stubRotationProvider{
				mintFn: func(_ context.Context, _, _ []byte, _ RotationTarget) (MintedCredential, error) {
					block("mint")
					ref := "new-ref"
					if tc.invalidCandidate {
						ref = "old-ref"
					}
					return MintedCredential{Secret: append([]byte(nil), newSecret...), ProviderRef: ref, PredecessorRef: "old-ref"}, nil
				},
				validateFn: func(_ context.Context, _ []byte, _ string) error {
					block("validate")
					if tc.phase == "cleanup" {
						return ErrRotationValidationFailed
					}
					return nil
				},
				revokeFn: func(_ context.Context, _ []byte, ref string) error {
					if ref == "old-ref" {
						block("revoke")
					} else {
						block("cleanup")
					}
					return nil
				},
			}
			done := make(chan error, 1)
			go func() {
				_, err := cm.RotateCredential(context.Background(), cred.ID, provider, RotateOptions{ProviderRef: "old-ref"})
				done <- err
			}()
			select {
			case <-started:
			case err := <-done:
				t.Fatalf("rotation returned before callback: %v", err)
			case <-time.After(10 * time.Second):
				t.Fatal("provider did not enter callback")
			}
			switch tc.mutation {
			case "remove", "reenroll":
				if err := owner.RemoveMember(cmRecord.HumanID, ""); err != nil {
					t.Fatal(err)
				}
				if tc.mutation == "reenroll" {
					if _, err := owner.EnrollMember(OrgMemberSpec{Label: "new cm", OSUID: cmRecord.OSUID, OSGID: cmRecord.OSGID, Roles: []string{RoleCredentialManager}}); err != nil {
						t.Fatal(err)
					}
				}
			case "demote", "restore":
				if _, err := owner.SetMemberRoles(cmRecord.HumanID, []string{RoleAuditor}, ""); err != nil {
					t.Fatal(err)
				}
				if tc.mutation == "restore" {
					if _, err := owner.SetMemberRoles(cmRecord.HumanID, []string{RoleCredentialManager}, ""); err != nil {
						t.Fatal(err)
					}
				}
			}
			close(resume)
			released = true
			select {
			case err := <-done:
				if !errors.Is(err, tc.wantError) {
					t.Fatalf("rotation got %v, want %v", err, tc.wantError)
				}
			case <-time.After(10 * time.Second):
				t.Fatal("interrupted rotation did not return")
			}
			if !slices.Equal(provider.calls, tc.wantCalls) {
				t.Fatalf("callback calls = %v, want %v", provider.calls, tc.wantCalls)
			}
			info, err := owner.RotationStatus(cred.ID)
			if err != nil || info.PendingPhase != tc.wantPhase {
				t.Fatalf("pending phase = %q, err=%v, want %q", info.PendingPhase, err, tc.wantPhase)
			}
			got, err := owner.GetCredential(cred.ID)
			if err != nil {
				t.Fatal(err)
			}
			defer Wipe(got.Secret)
			wantSecret := oldSecret
			if tc.wantPhase == "revoking" {
				wantSecret = newSecret
			}
			if !bytes.Equal(got.Secret, wantSecret) {
				t.Fatal("unexpected active secret after authority loss")
			}
			rows, err := owner.AuditHistory(AuditFilter{Action: actionRotate, Limit: 100})
			if err != nil {
				t.Fatal(err)
			}
			wantDenial := tc.wantError.Error()
			denial, compensation := false, false
			for _, row := range rows {
				if row.ActorID == cmRecord.HumanID && row.Result == wantDenial {
					denial = true
				}
				if row.ActorRole == actorRoleSystem && row.Result == resultAborted {
					compensation = true
				}
			}
			if !denial {
				t.Fatal("original initiating member denial not audited")
			}
			if compensation != (tc.phase == "mint" && !tc.invalidCandidate && tc.name != "tracked_candidate_during_mint") {
				t.Fatal("incorrect system compensation audit")
			}
			if tc.wantPhase != "" {
				// A new authorized operation may explicitly recover retained state.
				provider.validateFn, provider.revokeFn = nil, nil
				res, err := owner.RotateCredential(context.Background(), cred.ID, provider, RotateOptions{Resume: true})
				if err != nil || res.Rotation.PendingPhase != "" {
					t.Fatalf("owner recovery failed: %v", err)
				}
			}
			if _, err := owner.VerifyAuditInSession(); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// A concurrent unrelated policy/audit action does not revoke authority. The
// selected initiator and normal overlap-safe rotation sequence stay intact.
func TestOrgRotationUnrelatedCallbackMutation(t *testing.T) {
	env := newOrgTestEnv(t)
	owner := env.human(env.ownerUID)
	cmRecord, err := owner.EnrollMember(OrgMemberSpec{Label: "cm", OSUID: 3002, OSGID: 3002, Roles: []string{RoleCredentialManager}})
	if err != nil {
		t.Fatal(err)
	}
	cm := env.human(cmRecord.OSUID)
	oldSecret := []byte("old-synthetic-" + randHex(t, 16))
	newSecret := []byte("new-synthetic-" + randHex(t, 16))
	defer Wipe(oldSecret)
	defer Wipe(newSecret)
	cred, err := owner.PutCredential("rotation fixture", "api_key", oldSecret, PutOptions{})
	if err != nil {
		t.Fatal(err)
	}
	provider := &stubRotationProvider{
		mintFn: func(_ context.Context, _, _ []byte, _ RotationTarget) (MintedCredential, error) {
			return MintedCredential{Secret: append([]byte(nil), newSecret...), ProviderRef: "new-ref", PredecessorRef: "old-ref"}, nil
		},
		validateFn: func(_ context.Context, _ []byte, _ string) error {
			_, err := owner.EnrollMember(OrgMemberSpec{Label: "auditor", OSUID: 3003, OSGID: 3003, Roles: []string{RoleAuditor}})
			return err
		},
	}
	res, err := cm.RotateCredential(context.Background(), cred.ID, provider, RotateOptions{})
	if err != nil || res.Rotation.PendingPhase != "" || !slices.Equal(provider.calls, []string{"mint", "validate:new-ref", "revoke:old-ref"}) {
		t.Fatalf("unrelated change interrupted authorized rotation: %v", err)
	}
	if _, err := owner.VerifyAuditInSession(); err != nil {
		t.Fatal(err)
	}
}
