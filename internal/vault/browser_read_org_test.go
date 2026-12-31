package vault

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

func TestBrowserReadOrgGrantAndCapabilityRefusal(t *testing.T) {
	env := newOrgTestEnv(t)
	owner := env.human(env.ownerUID)
	agent, err := owner.CreateAgent("browser-agent", 2002, 2002)
	if err != nil {
		t.Fatal(err)
	}
	defer Wipe(agent.Token)
	secret := syntheticSentinel(t)
	defer Wipe(secret)
	cred, err := owner.PutCredential("synthetic-password", CredTypePassword, secret, PutOptions{})
	if err != nil {
		t.Fatal(err)
	}
	// A positive ordinary grant proves catalog functionality is not simply broken.
	ordinary, err := owner.IssueGrant(GrantSpec{AgentID: agent.ID, CredentialID: cred.ID, Operations: []string{OpHTTPRequest}, Resource: "GET https://login.trusted.example/result", ExpiresAt: time.Now().UTC().Add(time.Hour)}, "")
	if err != nil {
		t.Fatal(err)
	}
	workflowID, err := newID()
	if err != nil {
		t.Fatal(err)
	}
	templateID, err := newID()
	if err != nil {
		t.Fatal(err)
	}
	spec := GrantSpec{AgentID: agent.ID, CredentialID: cred.ID, Operations: []string{OpBrowserRead}, Resource: "https://login.trusted.example/signin", TemplateID: templateID, TemplateRev: 1, WorkflowID: workflowID, WorkflowRev: 1, ExpiresAt: time.Now().UTC().Add(time.Hour)}
	if _, err := owner.IssueGrant(spec, ""); !errors.Is(err, ErrBrowserUnsupported) {
		t.Fatalf("v2 owner issued read authority: %v", err)
	}
	grants, err := owner.ListGrants(agent.ID)
	if err != nil || len(grants) != 1 || grants[0].ID != ordinary.ID {
		t.Fatalf("unexpected persisted authority: %v", err)
	}
	// An active org grant manager cannot obtain a browser_read delegation.
	gm, err := owner.EnrollMember(OrgMemberSpec{Label: "manager", OSUID: 3002, OSGID: 3002, Roles: []string{RoleGrantManager}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = owner.CreateDelegation(OrgDelegationSpec{MemberID: gm.HumanID, CredentialIDs: []string{cred.ID}, AgentIDs: []string{agent.ID}, Operations: []string{OpBrowserRead}, MaxGrantTTL: time.Hour, ExpiresAt: time.Now().UTC().Add(2 * time.Hour)}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("v2 read delegation issued: %v", err)
	}
	runner := &stubReadRunner{}
	if err = env.s.SetBrowserRunner(runner, 1); !errors.Is(err, ErrBrowserUnsupported) {
		t.Fatalf("v2 runner enabled: %v", err)
	}
	if err = env.s.SetBrowserReadEnabled(true); !errors.Is(err, ErrBrowserUnsupported) {
		t.Fatalf("v2 read enabled: %v", err)
	}
	principal, err := env.s.AuthenticateBoundAgentToken(context.Background(), agent.ID, agent.Token)
	if err != nil {
		t.Fatal(err)
	}
	adapter, err := BindAgentCapability(principal)
	if err != nil {
		t.Fatal(err)
	}
	list, _ := encodeCapList()
	raw, err := adapter.Exchange(list)
	if err != nil {
		t.Fatal(err)
	}
	catalog, err := decodeCapResponse(raw)
	if err != nil || catalog.method != capMethodList || len(catalog.entries) != 1 || catalog.entries[0].operation != OpHTTPRequest {
		t.Fatalf("unexpected v2 catalog: %v", err)
	}
	// A forged unknown handle is rejected by the adapter before authority use.
	var handle [32]byte
	handle[0] = 77
	invoke, _ := encodeCapInvoke(handle, nil)
	raw, err = adapter.Exchange(invoke)
	if err != nil {
		t.Fatal(err)
	}
	denied, err := decodeCapResponse(raw)
	if err != nil || denied.method != capMethodError || denied.code != capUnknownHandle || denied.read != nil {
		t.Fatalf("forged handle not denied: %v", err)
	}
	// Replay a genuine handle issued by the enabled v1 broker against the v2
	// connection. The two independent principals and vaults must never share
	// handles, even if a known handle was copied by an agent.
	if runtime.GOOS == "linux" {
		v1, _, _, a, c, tpl, _, _, _ := setupBrowserVault(t, true)
		workflow := testReadWorkflow(t, v1, tpl)
		_, _, _, stale := testReadAdapter(t, v1, a, c, tpl, workflow)
		replay, _ := encodeCapInvoke(stale, nil)
		raw, err = adapter.Exchange(replay)
		if err != nil {
			t.Fatal(err)
		}
		denied, err = decodeCapResponse(raw)
		if err != nil || denied.method != capMethodError || denied.code != capUnknownHandle || denied.read != nil {
			t.Fatalf("cross-vault read handle accepted: %v", err)
		}
	}
	// Exercise the v2 Session boundary even if a stale adapter had retained an
	// exact previously-bound read handle. This synthetic host-only fixture is
	// not an agent API, and does not create or persist unsupported authority.
	adapter.byHandle[handle] = agentCapGrant{grantID: ordinary.ID, credID: cred.ID, credGen: 1, operation: OpBrowserRead, resource: spec.Resource, templateID: templateID, templateRev: 1, workflowID: workflowID, workflowRev: 1}
	raw, err = adapter.Exchange(invoke)
	if err != nil {
		t.Fatal(err)
	}
	denied, err = decodeCapResponse(raw)
	if err != nil || denied.method != capMethodError || denied.read != nil {
		t.Fatalf("stale v2 read handle was not denied: %v", err)
	}
	if runner.readCalls != 0 || runner.calls.Load() != 0 {
		t.Fatal("unsupported v2 invocation reached browser")
	}
	if _, err = owner.VerifyAuditInSession(); err != nil {
		t.Fatal(err)
	}
}

func TestBrowserReadOrgUnsupportedStateRestoreAndUnlock(t *testing.T) {
	for _, kind := range []string{"workflow_only", "grant_only", "revoked_grant_only"} {
		t.Run(kind, func(t *testing.T) {
			env := newOrgTestEnv(t)
			owner := env.human(env.ownerUID)
			agent, err := owner.CreateAgent("fixture", 2002, 2002)
			if err != nil {
				t.Fatal(err)
			}
			defer Wipe(agent.Token)
			secret := syntheticSentinel(t)
			defer Wipe(secret)
			cred, err := owner.PutCredential("fixture", CredTypePassword, secret, PutOptions{})
			if err != nil {
				t.Fatal(err)
			}
			g, err := owner.IssueGrant(GrantSpec{AgentID: agent.ID, CredentialID: cred.ID, Operations: []string{OpHTTPRequest}, Resource: "GET https://login.trusted.example/result", ExpiresAt: time.Now().UTC().Add(time.Hour)}, "")
			if err != nil {
				t.Fatal(err)
			}
			if kind == "revoked_grant_only" {
				if err = owner.RevokeGrant(g.ID); err != nil {
					t.Fatal(err)
				}
			}
			artifact := filepath.Join(env.dir, "incompatible.backup")
			cp, err := owner.Backup(artifact)
			if err != nil {
				t.Fatal(err)
			}
			template, err := normalizeBrowserTemplate(sampleBrowserTemplate())
			if err != nil {
				t.Fatal(err)
			}
			template.ID, err = newID()
			if err != nil {
				t.Fatal(err)
			}
			template.Revision = 1
			workflowID, err := newID()
			if err != nil {
				t.Fatal(err)
			}
			// Authenticated malformed fixture: retain actual v2 header, audit and
			// witness, and add only the unsupported state to the encrypted document.
			mutate := func(path string) {
				t.Helper()
				db, header, events, err := loadVault(path)
				if err != nil {
					t.Fatal(err)
				}
				defer db.Close()
				doc, _, err := openDocument(env.s.dek, header, events)
				if err != nil {
					t.Fatal(err)
				}
				defer wipeCredentials(doc.Credentials)
				doc.BrowserTemplates = []BrowserLoginTemplate{template}
				if kind == "workflow_only" {
					doc.BrowserWorkflows = []BrowserWorkflow{{ID: workflowID, Revision: 1, TemplateID: template.ID, TemplateRev: 1, ResultURL: "https://login.trusted.example/result", Fields: []BrowserReadField{{Key: "active", ElementID: "active", Kind: "boolean"}}}}
				} else {
					// A historical grant may safely outlive its workflow in v1, but even
					// a revoked browser_read grant is unsupported in v2.
					doc.Grants[0].Operations = []string{OpBrowserRead}
					doc.Grants[0].Resource = template.LoginURL
					doc.Grants[0].TemplateID = template.ID
					doc.Grants[0].TemplateRev = 1
					doc.Grants[0].WorkflowID = workflowID
					doc.Grants[0].WorkflowRev = 1
					doc.Grants[0].BrowserCredGen = doc.Credentials[0].Gen
				}
				plain, err := json.Marshal(doc)
				if err != nil {
					t.Fatal(err)
				}
				defer wipe(plain)
				nonce, ct, err := seal(env.s.dek, plain, dataAADFor(header.Version, header.ID, header.OrgID, header.AuditHead, header.AuditSeq))
				if err != nil {
					t.Fatal(err)
				}
				if _, err = db.Exec(`UPDATE vault SET data_nonce=?, encrypted_document=? WHERE id=?`, nonce, ct, header.ID); err != nil {
					t.Fatal(err)
				}
			}
			cleanDest := filepath.Join(canonicalTemp(t), "clean.db")
			if err = RestoreWithWitness(artifact, cleanDest, env.witnessPath, env.pass, cp, nil); err != nil {
				t.Fatalf("valid v2 restore control: %v", err)
			}
			mutate(artifact)
			cp.Digest, err = fileSHA256(artifact)
			if err != nil {
				t.Fatal(err)
			}
			// A matching external checkpoint alone cannot restore incompatible
			// authenticated state; neither emergency nor ordinary restore publishes it.
			dest := filepath.Join(canonicalTemp(t), "restore.db")
			if err = RestoreWithWitness(artifact, dest, env.witnessPath, env.pass, cp, nil); !errors.Is(err, ErrCorrupt) {
				t.Fatalf("witnessed restore accepted incompatible state: %v", err)
			}
			if _, err = os.Stat(dest); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("restore leaked destination: %v", err)
			}
			if err = RestoreForEmergencyRecovery(artifact, dest, env.pass, cp, true, nil); !errors.Is(err, ErrCorrupt) {
				t.Fatalf("emergency restore accepted incompatible state: %v", err)
			}
			if _, err = os.Stat(dest); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("emergency restore leaked destination: %v", err)
			}
			mutate(env.vaultPath)
			env.s.Lock()
			opened, _, err := UnlockOrgForOwnerWithWitness(env.vaultPath, env.witnessPath, env.ownerUID, env.pass, nil)
			if opened != nil {
				opened.Lock()
			}
			if !errors.Is(err, ErrCorrupt) {
				t.Fatalf("org unlock accepted incompatible state: %v", err)
			}
		})
	}
}

func TestBrowserReadMigrationRefusesHistoricalGrantWithoutWorkflow(t *testing.T) {
	s, path, pass, agent, cred, tpl, _, _, _ := setupBrowserVault(t, true)
	defer Wipe(agent.Token)
	w := testReadWorkflow(t, s, tpl)
	g, err := s.IssueGrant(GrantSpec{AgentID: agent.ID, CredentialID: cred.ID, Operations: []string{OpBrowserRead}, WorkflowID: w.ID, Resource: tpl.LoginURL, ExpiresAt: time.Now().UTC().Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	if err = s.RevokeGrant(g.ID); err != nil {
		t.Fatal(err)
	}
	if err = s.DeleteBrowserWorkflow(w.ID); err != nil {
		t.Fatal(err)
	}
	witness := s.witness
	s.Lock()
	for _, policy := range []string{MigrateGrantsRevoke, MigrateGrantsAttributeOwner} {
		if _, err = MigrateToOrgWithWitness(path, witness, "Org", 3001, 3001, "owner", policy, pass, nil); !errors.Is(err, ErrBrowserUnsupported) {
			t.Fatalf("historical read grant silently migrated under %s: %v", policy, err)
		}
	}
	reopened, err := UnlockWithWitness(path, witness, pass, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Lock()
	cap, err := reopened.HumanCapabilities(agent.ID)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, c := range cap {
		if c.GrantID == g.ID {
			found = c.Status == GrantRevoked && c.WorkflowID == w.ID
		}
	}
	if !found {
		t.Fatal("historical read grant lost")
	}
}
