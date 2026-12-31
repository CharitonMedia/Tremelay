package vault

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	_ "modernc.org/sqlite"
)

func TestOrgMigrationAtomicAndCrashRecovery(t *testing.T) {
	setupV1 := func(t *testing.T) (vPath, wPath string, pass []byte, ag Agent, cred Credential, grant Grant) {
		t.Helper()
		root := canonicalTemp(t)
		vDir := filepath.Join(root, "vault")
		wDir := filepath.Join(root, "witness")
		if err := os.MkdirAll(vDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := CreateWitnessDir(wDir); err != nil {
			t.Fatal(err)
		}
		vPath = filepath.Join(vDir, "v1.db")
		wPath = filepath.Join(wDir, "v1.witness")
		pass = []byte("v1-pass-" + randHex(t, 12))
		s, err := Create(vPath, pass, nil)
		if err != nil {
			t.Fatal(err)
		}
		cred, err = s.Put("existing-api", "api_key", []byte("v1-secret-1234567890"), PutOptions{})
		if err != nil {
			t.Fatal(err)
		}
		ag, err = s.CreateAgent("existing-agent")
		if err != nil {
			t.Fatal(err)
		}
		grant, err = s.IssueGrant(GrantSpec{
			AgentID: ag.ID, CredentialID: cred.ID, Operations: []string{OpHTTPRequest},
			Resource: "https://api.example.com/v1", ExpiresAt: time.Now().UTC().Add(time.Hour),
		})
		if err != nil {
			t.Fatal(err)
		}
		s.Lock()
		return vPath, wPath, pass, ag, cred, grant
	}

	// 1. Existing active grants require explicit --existing-grants policy.
	t.Run("requires explicit grant policy", func(t *testing.T) {
		vPath, wPath, pass, ag, _, _ := setupV1(t)
		defer Wipe(ag.Token)
		if _, err := MigrateToOrgWithWitness(vPath, wPath, "Migrated Org", 3001, 3001, "alice", "", pass, nil); !errors.Is(err, ErrInvalid) {
			t.Fatalf("migrate without grant policy = %v, want ErrInvalid", err)
		}
		// Vault remains an intact single-user v1 vault.
		s, err := Unlock(vPath, pass, nil)
		if err != nil {
			t.Fatalf("v1 vault broken after refused migrate: %v", err)
		}
		s.Lock()
	})

	// 2. Crash before SQLite commit leaves intact v1 vault.
	for _, step := range []string{"before-prepare", "after-prepare", "sqlite-commit"} {
		t.Run("crash_"+step, func(t *testing.T) {
			vPath, wPath, pass, ag, _, _ := setupV1(t)
			defer Wipe(ag.Token)
			_, err := migrateToOrgWithWitnessFault(vPath, wPath, "Migrated Org", 3001, 3001, "alice", MigrateGrantsAttributeOwner, pass, nil, func(s string) error {
				if s == step {
					return errors.New("injected-crash-" + step)
				}
				return nil
			})
			if err == nil {
				t.Fatalf("expected crash error at %s", step)
			}
			// Vault must still unlock cleanly as a single-user v1 vault!
			s, err := Unlock(vPath, pass, nil)
			if err != nil {
				t.Fatalf("v1 vault not intact after crash at %s: %v", step, err)
			}
			s.Lock()
		})
	}

	// 3. Crash after SQLite commit and before witness finalize recovers cleanly to v2!
	t.Run("crash_after_sqlite_before_finalize_recovers_to_v2", func(t *testing.T) {
		vPath, wPath, pass, ag, cred, _ := setupV1(t)
		defer Wipe(ag.Token)
		_, err := migrateToOrgWithWitnessFault(vPath, wPath, "Migrated Org", 3001, 3001, "alice", MigrateGrantsAttributeOwner, pass, nil, func(s string) error {
			if s == "after-sqlite-before-finalize" {
				return errors.New("injected-crash-finalize")
			}
			return nil
		})
		if err == nil {
			t.Fatal("expected crash error after sqlite commit")
		}
		// Next UnlockWithWitness reconciles pending witness v2 and opens cleanly as org vault!
		s, err := UnlockWithWitness(vPath, wPath, pass, nil)
		if err != nil {
			t.Fatalf("UnlockWithWitness recovery after migration finalize crash: %v", err)
		}
		defer s.Lock()
		if _, _, isOrg := s.OrgInfo(); !isOrg {
			t.Fatal("recovered vault is not org mode")
		}
		// Pre-existing agent and token STILL work without rebuilding the agent!
		ap, err := s.AuthenticateBoundAgentToken(context.Background(), ag.ID, ag.Token)
		if err != nil {
			t.Fatalf("existing agent token failed after migration: %v", err)
		}
		if _, err := ap.Authorize(cred.ID, OpHTTPRequest, "https://api.example.com/v1"); err != nil {
			t.Fatalf("attributed existing grant failed after migration: %v", err)
		}
	})

	// 4. Migrate with --existing-grants=revoke revokes all pre-existing grants.
	t.Run("migrate_revoke_existing_grants", func(t *testing.T) {
		vPath, wPath, pass, ag, cred, _ := setupV1(t)
		defer Wipe(ag.Token)
		st, err := MigrateToOrgWithWitness(vPath, wPath, "Migrated Org", 3001, 3001, "alice", MigrateGrantsRevoke, pass, nil)
		if err != nil || st.FormatVersion != formatVersionOrg {
			t.Fatalf("migrate revoke: %+v, %v", st, err)
		}
		s, err := UnlockWithWitness(vPath, wPath, pass, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer s.Lock()
		ap, err := s.AuthenticateBoundAgentToken(context.Background(), ag.ID, ag.Token)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := ap.Authorize(cred.ID, OpHTTPRequest, "https://api.example.com/v1"); !errors.Is(err, ErrDeniedRevoked) {
			t.Fatalf("revoked migrated grant = %v, want ErrDeniedRevoked", err)
		}
	})
}

func TestOrgDowngradeAndOldReaderRefusal(t *testing.T) {
	env := newOrgTestEnv(t)
	env.s.Lock()

	// Legacy unwitnessed Unlock refuses org vault.
	if _, err := Unlock(env.vaultPath, env.pass, nil); !errors.Is(err, ErrWitness) {
		t.Fatalf("legacy Unlock of org vault = %v, want ErrWitness", err)
	}
	// Old reader check: header format_version is 2 (pre-ADR-0041 readers strictly require format_version == 1).
	raw, err := sql.Open("sqlite", env.vaultPath)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	var ver int
	if err := raw.QueryRow(`SELECT format_version FROM vault`).Scan(&ver); err != nil || ver != formatVersionOrg {
		t.Fatalf("vault format_version = %d, err=%v, want %d", ver, err, formatVersionOrg)
	}
	// Tampering format_version back to 1 fails closed at header/AEAD verification.
	if _, err := raw.Exec(`UPDATE vault SET format_version=1, org_id=''`); err != nil {
		t.Fatal(err)
	}
	if _, err := Unlock(env.vaultPath, env.pass, nil); !errors.Is(err, ErrUnauthenticated) && !errors.Is(err, ErrCorrupt) && !errors.Is(err, ErrAudit) {
		t.Fatalf("downgraded format_version=1 opened: %v", err)
	}
}

// Preserve v1 browser data and history through the combined document commit,
// while refusing unintended browser authority in the organizational role matrix.
func TestOrgMigrationPreservesDormantBrowserMetadata(t *testing.T) {
	s, path, pass, ag, cred, tpl, grant, sentinel, _ := setupBrowserVault(t, true)
	defer Wipe(ag.Token)
	defer Wipe(sentinel)
	witness := s.witness
	s.Lock()
	if _, err := MigrateToOrgWithWitness(path, witness, "Migrated Org", 3001, 3001, "owner", MigrateGrantsAttributeOwner, pass, nil); !errors.Is(err, ErrBrowserUnsupported) {
		t.Fatalf("cannot retain unsupported browser authority: %v", err)
	}
	v1, err := UnlockWithWitness(path, witness, pass, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, isOrg := v1.OrgInfo(); isOrg {
		t.Fatal("refused migration changed v1")
	}
	if _, err := v1.Put("new single user credential", "api_key", []byte("synthetic-"+randHex(t, 16)), PutOptions{}); err != nil {
		t.Fatal(err)
	}
	data, err := v1.GetBrowserTemplate(tpl.ID)
	if err != nil || data.Revision != tpl.Revision || data.LoginURL != tpl.LoginURL {
		t.Fatalf("v1 template lost across ordinary commit: %v", err)
	}
	v1.Lock()

	if _, err := MigrateToOrgWithWitness(path, witness, "Migrated Org", 3001, 3001, "owner", MigrateGrantsRevoke, pass, nil); err != nil {
		t.Fatal(err)
	}
	org, ownerRec, err := UnlockOrgForOwnerWithWitness(path, witness, 3001, pass, nil)
	if err != nil {
		t.Fatal(err)
	}
	owner, err := org.HumanByOSUID(ownerRec.OSUID)
	if err != nil {
		t.Fatal(err)
	}
	if len(org.browserTemplates) != 1 || org.browserTemplates[0].ID != tpl.ID || org.browserTemplates[0].Revision != tpl.Revision {
		t.Fatal("browser template metadata lost on migration")
	}
	rows, err := owner.ListGrants(ag.ID)
	if err != nil || len(rows) != 1 || rows[0].ID != grant.ID || rows[0].TemplateID != tpl.ID || rows[0].TemplateRev != tpl.Revision || rows[0].RevokedAt == nil {
		t.Fatalf("browser grant history not preserved and revoked: %v", err)
	}
	c, err := owner.GetCredential(cred.ID)
	if err != nil || !sameSecret(c.Secret, sentinel) {
		t.Fatal("credential lost on migration")
	}
	Wipe(c.Secret)
	runner := &stubBrowserRunner{}
	if err := org.SetBrowserRunner(runner, 1); !errors.Is(err, ErrBrowserUnsupported) {
		t.Fatalf("org browser runner allowed: %v", err)
	}
	if _, err := org.CreateBrowserTemplate(sampleBrowserTemplate()); !errors.Is(err, ErrBrowserUnsupported) {
		t.Fatalf("org browser create allowed: %v", err)
	}
	if _, err := org.UpdateBrowserTemplate(tpl.ID, sampleBrowserTemplate()); !errors.Is(err, ErrBrowserUnsupported) {
		t.Fatalf("org browser update allowed: %v", err)
	}
	if err := org.DeleteBrowserTemplate(tpl.ID); !errors.Is(err, ErrBrowserUnsupported) {
		t.Fatalf("org browser delete allowed: %v", err)
	}
	if _, err := org.ListBrowserTemplates(); !errors.Is(err, ErrBrowserUnsupported) {
		t.Fatalf("org browser list allowed: %v", err)
	}
	if _, err := org.GetBrowserTemplate(tpl.ID); !errors.Is(err, ErrBrowserUnsupported) {
		t.Fatalf("org browser get allowed: %v", err)
	}
	newAgent, err := owner.CreateAgent("org-agent", 2002, 2002)
	if err != nil {
		t.Fatal(err)
	}
	defer Wipe(newAgent.Token)
	if _, err := owner.IssueGrant(GrantSpec{
		AgentID: newAgent.ID, CredentialID: cred.ID, Operations: []string{OpBrowserFormLogin},
		Resource: tpl.LoginURL, TemplateID: tpl.ID, ExpiresAt: time.Now().Add(time.Hour).UTC(),
	}, ""); !errors.Is(err, ErrBrowserUnsupported) {
		t.Fatalf("org browser grant allowed: %v", err)
	}
	principal, err := org.AuthenticateBoundAgentToken(context.Background(), newAgent.ID, newAgent.Token)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := principal.BrokerBrowserLogin(context.Background(), BrowserLoginRequest{CredentialID: cred.ID, Resource: tpl.LoginURL}); !errors.Is(err, ErrBrowserUnsupported) {
		t.Fatalf("org browser invocation allowed: %v", err)
	}
	if runner.calls.Load() != 0 {
		t.Fatal("unsupported org invocation reached runner")
	}
	gm, err := owner.EnrollMember(OrgMemberSpec{Label: "gm", OSUID: 3002, OSGID: 3002, Roles: []string{RoleGrantManager}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := owner.CreateDelegation(OrgDelegationSpec{MemberID: gm.HumanID, CredentialIDs: []string{cred.ID}, Operations: []string{OpBrowserFormLogin}, MaxGrantTTL: time.Hour, ExpiresAt: time.Now().Add(2 * time.Hour).UTC()}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("org browser delegation allowed: %v", err)
	}
	org.Lock()
	// Denied unlock must not drop the dormant metadata from its audit reseal.
	if _, _, err := UnlockOrgForOwnerWithWitness(path, witness, 3002, pass, nil); !errors.Is(err, ErrDeniedRole) {
		t.Fatalf("non-owner unlocked migrated vault: %v", err)
	}
	reopened, _, err := UnlockOrgForOwnerWithWitness(path, witness, 3001, pass, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Lock()
	if len(reopened.browserTemplates) != 1 || reopened.browserTemplates[0].ID != tpl.ID {
		t.Fatal("browser template metadata lost during org mutation or denied unlock")
	}
	finalOwner, err := reopened.HumanByOSUID(3001)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := finalOwner.VerifyAuditInSession(); err != nil {
		t.Fatal(err)
	}
}
