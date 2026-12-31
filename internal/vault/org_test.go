package vault

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"log"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type orgTestEnv struct {
	t           *testing.T
	dir         string
	vaultPath   string
	witnessPath string
	pass        []byte
	s           *Session
	orgID       string
	vaultID     string
	ownerUID    uint32
	ownerGID    uint32
	owner       OrgMember
	logBuf      *bytes.Buffer
}

func newOrgTestEnv(t *testing.T) *orgTestEnv {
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
	vPath := filepath.Join(vDir, "org.db")
	wPath := filepath.Join(wDir, "org.witness")
	pass := []byte("org-pass-" + randHex(t, 12))
	var buf bytes.Buffer
	logger := log.New(&buf, "", 0)
	s, owner, err := CreateOrgWithWitness(vPath, wPath, "Acme Org", 3001, 3001, "alice-owner", pass, logger)
	if err != nil {
		t.Fatalf("CreateOrgWithWitness: %v", err)
	}
	orgID, vaultID, isOrg := s.OrgInfo()
	if !isOrg || !canonicalID(orgID) || !canonicalID(vaultID) {
		t.Fatalf("OrgInfo unexpected: org=%q vault=%q isOrg=%v", orgID, vaultID, isOrg)
	}
	env := &orgTestEnv{
		t: t, dir: root, vaultPath: vPath, witnessPath: wPath, pass: pass,
		s: s, orgID: orgID, vaultID: vaultID, ownerUID: 3001, ownerGID: 3001, owner: owner, logBuf: &buf,
	}
	t.Cleanup(func() {
		if env.s != nil {
			env.s.Lock()
		}
	})
	return env
}

func (e *orgTestEnv) human(uid uint32) *HumanPrincipal {
	e.t.Helper()
	h, err := e.s.HumanByOSUID(uid)
	if err != nil {
		e.t.Fatalf("HumanByOSUID(%d): %v", uid, err)
	}
	return h
}

func newSyntheticEd25519(t *testing.T) []byte {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return derPlaceholder(t, priv)
}

func TestOrgEnrollmentAndIdentityBinding(t *testing.T) {
	env := newOrgTestEnv(t)
	owner := env.human(env.ownerUID)

	// Enroll two additional distinct humans and two distinct agents.
	cm, err := owner.EnrollMember(OrgMemberSpec{
		Label: "bob-cm", OSUID: 3002, OSGID: 3002, Roles: []string{RoleCredentialManager},
	})
	if err != nil {
		t.Fatalf("enroll cm: %v", err)
	}
	gm, err := owner.EnrollMember(OrgMemberSpec{
		Label: "carol-gm", OSUID: 3003, OSGID: 3003, Roles: []string{RoleGrantManager},
	})
	if err != nil {
		t.Fatalf("enroll gm: %v", err)
	}
	ag1, err := owner.CreateAgent("agent-1", 2002, 2002)
	if err != nil {
		t.Fatalf("create agent-1: %v", err)
	}
	defer Wipe(ag1.Token)
	ag2, err := owner.CreateAgent("agent-2", 2003, 2003)
	if err != nil {
		t.Fatalf("create agent-2: %v", err)
	}
	defer Wipe(ag2.Token)

	// Agent UID resolution works and disjointness is enforced.
	gotAg1, ok, err := env.s.AgentIDForOSUID(2002)
	if err != nil || !ok || gotAg1 != ag1.ID {
		t.Fatalf("AgentIDForOSUID(2002) = %q, %v, %v", gotAg1, ok, err)
	}
	// Duplicate member UID, agent UID collision, and root UID fail closed.
	if _, err := owner.EnrollMember(OrgMemberSpec{Label: "dup-uid", OSUID: 3002, OSGID: 3010, Roles: []string{RoleAuditor}}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("expected ErrInvalid for duplicate member UID, got %v", err)
	}
	if _, err := owner.EnrollMember(OrgMemberSpec{Label: "agent-uid-clash", OSUID: 2002, OSGID: 3011, Roles: []string{RoleAuditor}}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("expected ErrInvalid for agent UID collision, got %v", err)
	}
	if _, err := owner.EnrollMember(OrgMemberSpec{Label: "root-uid", OSUID: 0, OSGID: 3012, Roles: []string{RoleAuditor}}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("expected ErrInvalid for root UID, got %v", err)
	}
	if _, err := env.s.HumanByOSUID(0); !errors.Is(err, ErrDeniedMember) {
		t.Fatalf("expected ErrDeniedMember for UID 0, got %v", err)
	}

	// Unenrolled UID fails closed and records denial.
	unenrolled := env.human(3999)
	if _, err := unenrolled.Status(); !errors.Is(err, ErrDeniedMember) {
		t.Fatalf("unenrolled Status = %v, want ErrDeniedMember", err)
	}

	// UnlockOrgForOwnerWithWitness accepts owner UID and refuses non-owner UIDs.
	env.s.Lock()
	if _, _, err := UnlockOrgForOwnerWithWitness(env.vaultPath, env.witnessPath, 3002, env.pass, nil); !errors.Is(err, ErrDeniedRole) {
		t.Fatalf("non-owner unlock = %v, want ErrDeniedRole", err)
	}
	if _, _, err := UnlockOrgForOwnerWithWitness(env.vaultPath, env.witnessPath, 3999, env.pass, nil); !errors.Is(err, ErrDeniedMember) {
		t.Fatalf("unenrolled unlock = %v, want ErrDeniedMember", err)
	}
	reopened, who, err := UnlockOrgForOwnerWithWitness(env.vaultPath, env.witnessPath, env.ownerUID, env.pass, nil)
	if err != nil {
		t.Fatalf("owner unlock failed: %v", err)
	}
	env.s = reopened
	if who.HumanID != env.owner.HumanID {
		t.Fatalf("unlocked owner mismatch: %q vs %q", who.HumanID, env.owner.HumanID)
	}
	members, err := env.human(env.ownerUID).ListMembers()
	if err != nil || len(members) != 3 {
		t.Fatalf("ListMembers after reopen = %d, %v", len(members), err)
	}
	_ = cm
	_ = gm
	_ = ag2
}

func TestOrgNoPassphraseOrDEKDisclosure(t *testing.T) {
	env := newOrgTestEnv(t)
	owner := env.human(env.ownerUID)
	cm, err := owner.EnrollMember(OrgMemberSpec{Label: "bob", OSUID: 3002, OSGID: 3002, Roles: []string{RoleCredentialManager}})
	if err != nil {
		t.Fatal(err)
	}
	aud, err := owner.EnrollMember(OrgMemberSpec{Label: "dave", OSUID: 3004, OSGID: 3004, Roles: []string{RoleAuditor}})
	if err != nil {
		t.Fatal(err)
	}
	sentinelSecret := []byte("SENTINEL-ORG-SECRET-" + randHex(t, 16))
	cred, err := env.human(cm.OSUID).PutCredential("prod-api", "api_key", sentinelSecret, PutOptions{})
	if err != nil {
		t.Fatalf("cm PutCredential: %v", err)
	}
	// Non-owners cannot read secret; owner can.
	if _, err := env.human(cm.OSUID).GetCredential(cred.ID); !errors.Is(err, ErrDeniedRole) {
		t.Fatalf("cm GetCredential = %v, want ErrDeniedRole", err)
	}
	if _, err := env.human(aud.OSUID).GetCredential(cred.ID); !errors.Is(err, ErrDeniedRole) {
		t.Fatalf("aud GetCredential = %v, want ErrDeniedRole", err)
	}
	got, err := owner.GetCredential(cred.ID)
	if err != nil || !bytes.Equal(got.Secret, sentinelSecret) {
		t.Fatalf("owner GetCredential failed: %v", err)
	}
	Wipe(got.Secret)

	// High-entropy sentinel secret and passphrase must not appear in vault DB,
	// witness file, audit rows, or logs.
	vaultBytes, err := os.ReadFile(env.vaultPath)
	if err != nil {
		t.Fatal(err)
	}
	witnessBytes, err := os.ReadFile(env.witnessPath)
	if err != nil {
		t.Fatal(err)
	}
	for name, blob := range map[string][]byte{
		"vault":   vaultBytes,
		"witness": witnessBytes,
		"logs":    env.logBuf.Bytes(),
	} {
		if bytes.Contains(blob, sentinelSecret) {
			t.Fatalf("sentinel secret leaked into %s", name)
		}
		if bytes.Contains(blob, env.pass) {
			t.Fatalf("passphrase leaked into %s", name)
		}
	}
	rows, err := env.human(aud.OSUID).AuditHistory(AuditFilter{Limit: 100})
	if err != nil {
		t.Fatal(err)
	}
	auditJSON, _ := json.Marshal(rows)
	if bytes.Contains(auditJSON, sentinelSecret) || bytes.Contains(auditJSON, env.pass) || strings.Contains(string(auditJSON), "bob") {
		t.Fatalf("secret or label leaked into audit JSON: %s", string(auditJSON))
	}
}

func TestOrgMalformedAndAmbiguousMembershipFailsClosed(t *testing.T) {
	mutateDoc := func(t *testing.T, mutate func(doc *document)) {
		t.Helper()
		env := newOrgTestEnv(t)
		owner := env.human(env.ownerUID)
		_, err := owner.EnrollMember(OrgMemberSpec{Label: "bob", OSUID: 3002, OSGID: 3002, Roles: []string{RoleGrantManager}})
		if err != nil {
			t.Fatal(err)
		}
		ag, err := owner.CreateAgent("ag", 2002, 2002)
		if err != nil {
			t.Fatal(err)
		}
		Wipe(ag.Token)
		cred, err := owner.PutCredential("k", CredTypeEd25519, newSyntheticEd25519(t), PutOptions{})
		if err != nil {
			t.Fatal(err)
		}
		_, err = owner.IssueGrant(GrantSpec{
			AgentID: ag.ID, CredentialID: cred.ID, Operations: []string{OpLocalArtifactAttest},
			Resource: "build:release", ExpiresAt: time.Now().UTC().Add(time.Hour),
		}, "")
		if err != nil {
			t.Fatal(err)
		}
		doc := document{
			Credentials:     env.s.creds,
			Agents:          env.s.agents,
			Grants:          env.s.grants,
			Detection:       env.s.detection,
			HealthPolicy:    env.s.hpolicy,
			AuditBase:       env.s.base,
			WitnessRequired: env.s.witnessRequired,
			OrgCustody:      cloneOrgCustody(env.s.org),
		}
		mutate(&doc)
		plain, err := json.Marshal(doc)
		if err != nil {
			t.Fatal(err)
		}
		nonce, ct, err := seal(env.s.dek, plain, dataAADFor(formatVersionOrg, env.s.id, env.orgID, env.s.header.AuditHead, env.s.header.AuditSeq))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := env.s.db.Exec(`UPDATE vault SET data_nonce=?, encrypted_document=? WHERE id=?`, nonce, ct, env.s.id); err != nil {
			t.Fatal(err)
		}
		env.s.Lock()
		opened, err := UnlockWithWitness(env.vaultPath, env.witnessPath, env.pass, nil)
		if !errors.Is(err, ErrCorrupt) {
			if opened != nil {
				opened.Lock()
			}
			t.Fatalf("expected ErrCorrupt, got %v", err)
		}
	}

	t.Run("zero owners", func(t *testing.T) {
		mutateDoc(t, func(doc *document) {
			doc.OrgCustody.Members[0].Roles = []string{RoleAuditor}
		})
	})
	t.Run("duplicate active os_uid", func(t *testing.T) {
		mutateDoc(t, func(doc *document) {
			doc.OrgCustody.Members[1].OSUID = doc.OrgCustody.Members[0].OSUID
		})
	})
	t.Run("human agent uid collision", func(t *testing.T) {
		mutateDoc(t, func(doc *document) {
			doc.OrgCustody.Members[1].OSUID = doc.Agents[0].OSUID
		})
	})
	t.Run("missing grant authority", func(t *testing.T) {
		mutateDoc(t, func(doc *document) {
			doc.Grants[0].Authority = nil
		})
	})
	t.Run("owner with subordinate role", func(t *testing.T) {
		mutateDoc(t, func(doc *document) {
			doc.OrgCustody.Members[0].Roles = []string{RoleAuditor, RoleOwner}
		})
	})
	t.Run("missing witness_required on v2", func(t *testing.T) {
		mutateDoc(t, func(doc *document) {
			doc.WitnessRequired = false
		})
	})
}

func TestOrgVerifyAgentOSBinding(t *testing.T) {
	env := newOrgTestEnv(t)
	owner := env.human(env.ownerUID)

	bound, err := owner.CreateAgent("bound-agent", 2010, 2010)
	if err != nil {
		t.Fatal(err)
	}
	defer Wipe(bound.Token)
	unbound, err := owner.CreateAgent("unbound-agent", 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer Wipe(unbound.Token)

	if ok, err := env.s.VerifyOrgAgentBinding(bound.ID, 2010, 2010); err != nil || !ok {
		t.Fatalf("matching binding = %v, %v; want true, nil", ok, err)
	}
	if ok, err := env.s.VerifyOrgAgentBinding(bound.ID, 2011, 2010); err != nil || ok {
		t.Fatalf("mismatched UID binding = %v, %v; want false, nil", ok, err)
	}
	if ok, err := env.s.VerifyOrgAgentBinding(bound.ID, 2010, 2011); err != nil || ok {
		t.Fatalf("mismatched GID binding = %v, %v; want false, nil", ok, err)
	}
	if ok, err := env.s.VerifyOrgAgentBinding(unbound.ID, 2011, 2011); err != nil || !ok {
		t.Fatalf("unbound agent = %v, %v; want true, nil", ok, err)
	}
	if ok, err := env.s.VerifyOrgAgentBinding(randHex(t, 16), 2010, 2010); err != nil || ok {
		t.Fatalf("unknown agent = %v, %v; want false, nil", ok, err)
	}
	if _, err := env.s.VerifyOrgAgentBinding(bound.ID, 0, 2010); !errors.Is(err, ErrInvalid) {
		t.Fatalf("root UID = %v, want ErrInvalid", err)
	}
}
