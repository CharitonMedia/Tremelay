package vault

import (
	"bytes"
	"context"
	"errors"
	"log"
	"net"
	"runtime"
	"testing"
	"time"
)

type stubReadRunner struct {
	stubBrowserRunner
	read      func(context.Context, BrowserRunRequest, func() error) (BrowserRunResult, error)
	readCalls int
}

func (r *stubReadRunner) RunRead(ctx context.Context, req BrowserRunRequest, check func() error) (BrowserRunResult, error) {
	r.readCalls++
	if r.read != nil {
		return r.read(ctx, req, check)
	}
	for i := 0; i < 4; i++ {
		if err := check(); err != nil {
			return BrowserRunResult{}, err
		}
	}
	return BrowserRunResult{Outcome: BrowserOutcomeSubmitted, StatusCode: 200, ReadFields: map[string]any{"active": true, "tier": "Gold"}}, nil
}
func testReadWorkflow(t *testing.T, s *Session, tpl BrowserLoginTemplate) BrowserWorkflow {
	t.Helper()
	w, e := s.SaveBrowserWorkflow("", BrowserWorkflow{TemplateID: tpl.ID, TemplateRev: tpl.Revision, ResultURL: "https://login.trusted.example/result", Fields: []BrowserReadField{{Key: "active", ElementID: "active", Kind: "boolean"}, {Key: "tier", ElementID: "tier", Kind: "enum", Enum: []string{"Gold", "Silver"}}}})
	if e != nil {
		t.Fatal(e)
	}
	return w
}
func readHandle(t *testing.T, a *AgentCapability) ([32]byte, bool) {
	t.Helper()
	req, _ := encodeCapList()
	raw, e := a.Exchange(req)
	if e != nil {
		t.Fatal(e)
	}
	v, e := decodeCapResponse(raw)
	if e != nil {
		t.Fatal(e)
	}
	for _, entry := range v.entries {
		if entry.operation == OpBrowserRead {
			return entry.handle, true
		}
	}
	return [32]byte{}, false
}
func TestBrowserReadHandleWitnessAndFinalRevocation(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("execution is Linux-only")
	}
	s, path, pass, agent, cred, tpl, _, sentinel, _ := setupBrowserVault(t, true)
	w := testReadWorkflow(t, s, tpl)
	g, e := s.IssueGrant(GrantSpec{AgentID: agent.ID, CredentialID: cred.ID, Operations: []string{OpBrowserRead}, WorkflowID: w.ID, Resource: tpl.LoginURL, ExpiresAt: time.Now().Add(time.Hour)})
	if e != nil {
		t.Fatal(e)
	}
	p, e := s.AuthenticateAgentToken(context.Background(), agent.Token)
	if e != nil {
		t.Fatal(e)
	}
	a, e := BindAgentCapability(p)
	if e != nil {
		t.Fatal(e)
	}
	r := &stubReadRunner{}
	if e = s.SetBrowserRunner(r, 1); e != nil {
		t.Fatal(e)
	}
	if _, ok := readHandle(t, a); ok {
		t.Fatal("disabled read discovered")
	}
	if e = s.SetBrowserReadEnabled(true); e != nil {
		t.Fatal(e)
	}
	h, ok := readHandle(t, a)
	if !ok {
		t.Fatal("read missing")
	}
	req, _ := encodeCapInvoke(h, nil)
	raw, e := a.Exchange(req)
	if e != nil {
		t.Fatal(e)
	}
	result, e := decodeCapResponse(raw)
	if e != nil || result.read == nil || result.read.Fields["active"] != true || result.read.Fields["tier"] != "Gold" || bytes.Contains(raw, sentinel) {
		t.Fatalf("unexpected read result %v %v", result.code, e)
	}
	r.read = func(_ context.Context, _ BrowserRunRequest, check func() error) (BrowserRunResult, error) {
		if e := check(); e != nil {
			return BrowserRunResult{}, e
		}
		if e := s.RevokeGrant(g.ID); e != nil {
			t.Fatal(e)
		}
		// Malicious/buggy runner reporting success after revocation must not return fields.
		return BrowserRunResult{Outcome: BrowserOutcomeSubmitted, StatusCode: 200, ReadFields: map[string]any{"active": true, "tier": "Gold"}}, nil
	}
	raw, e = a.Exchange(req)
	if e != nil {
		t.Fatal(e)
	}
	result, e = decodeCapResponse(raw)
	if e != nil || result.read != nil || result.code != capDeniedRevoked {
		t.Fatalf("expected revoked, got %s %v", result.code, e)
	}
	witness := s.witness
	s.Lock()
	if _, _, e = VerifyAuditWithWitness(path, witness, pass); e != nil {
		t.Fatal(e)
	}
}
func TestBrowserReadWorkflowStrictValidation(t *testing.T) {
	s, _, _, _, _, tpl, _, _, _ := setupBrowserVault(t, true)
	w := testReadWorkflow(t, s, tpl)
	if _, e := ParseBrowserWorkflowDefinition([]byte(`{"result_url":"https://login.trusted.example/result","unknown":true}`)); !errors.Is(e, ErrInvalid) {
		t.Fatal("unknown key accepted")
	}
	for _, value := range []any{"true", 1, nil} {
		if _, e := projectWorkflow(w, map[string]any{"active": value, "tier": "Gold"}, nil); e == nil {
			t.Fatal("bad boolean accepted")
		}
	}
	for _, value := range []any{"gold", " Gold", "Gold ", "other", 1, nil} {
		if _, e := projectWorkflow(w, map[string]any{"active": true, "tier": value}, nil); e == nil {
			t.Fatal("bad enum accepted")
		}
	}
	w.Fields[0].Key = "tamper"
	list, e := s.ListBrowserWorkflows()
	if e != nil || len(list) != 1 || list[0].Fields[0].Key != "active" {
		t.Fatal("mutable definition")
	}
}

func testReadAdapter(t *testing.T, s *Session, agent Agent, cred Credential, tpl BrowserLoginTemplate, w BrowserWorkflow) (*AgentCapability, *stubReadRunner, Grant, [32]byte) {
	if runtime.GOOS != "linux" {
		t.Skip("execution is Linux-only")
	}
	t.Helper()
	g, e := s.IssueGrant(GrantSpec{AgentID: agent.ID, CredentialID: cred.ID, Operations: []string{OpBrowserRead}, WorkflowID: w.ID, Resource: tpl.LoginURL, ExpiresAt: time.Now().Add(time.Hour)})
	if e != nil {
		t.Fatal(e)
	}
	p, e := s.AuthenticateAgentToken(context.Background(), agent.Token)
	if e != nil {
		t.Fatal(e)
	}
	a, e := BindAgentCapability(p)
	if e != nil {
		t.Fatal(e)
	}
	r := &stubReadRunner{}
	if e = s.SetBrowserRunner(r, 1); e != nil {
		t.Fatal(e)
	}
	if e = s.SetBrowserReadEnabled(true); e != nil {
		t.Fatal(e)
	}
	h, ok := readHandle(t, a)
	if !ok {
		t.Fatal("read missing")
	}
	return a, r, g, h
}

func TestBrowserReadAuthorityBoundaries(t *testing.T) {
	for _, stage := range []string{"pre_copy", "pre_post", "pre_get", "pre_extraction", "final_release"} {
		t.Run(stage, func(t *testing.T) {
			s, _, _, agent, cred, tpl, _, _, _ := setupBrowserVault(t, true)
			w := testReadWorkflow(t, s, tpl)
			a, r, g, h := testReadAdapter(t, s, agent, cred, tpl, w)
			delivered := 0
			if stage == "pre_copy" {
				original := s.resolve
				s.resolve = func(ctx context.Context, host string) ([]net.IP, error) {
					if e := s.RevokeGrant(g.ID); e != nil {
						t.Fatal(e)
					}
					return original(ctx, host)
				}
			} else {
				r.read = func(_ context.Context, _ BrowserRunRequest, check func() error) (BrowserRunResult, error) {
					for i, name := range []string{"prefill", "pre_post", "pre_get", "pre_extraction"} {
						if name == stage {
							if e := s.RevokeGrant(g.ID); e != nil {
								t.Fatal(e)
							}
						}
						if e := check(); e != nil {
							return BrowserRunResult{}, e
						}
						delivered = i + 1
					}
					if stage == "final_release" {
						if e := s.RevokeGrant(g.ID); e != nil {
							t.Fatal(e)
						}
					}
					return BrowserRunResult{Outcome: BrowserOutcomeSubmitted, StatusCode: 200, ReadFields: map[string]any{"active": true, "tier": "Gold"}}, nil
				}
			}
			req, _ := encodeCapInvoke(h, nil)
			raw, e := a.Exchange(req)
			if e != nil {
				t.Fatal(e)
			}
			out, e := decodeCapResponse(raw)
			if e != nil || out.read != nil || out.code != capDeniedRevoked {
				t.Fatalf("unauthorized disclosure at %s: %s %v", stage, out.code, e)
			}
			want := map[string]int{"pre_copy": 0, "pre_post": 1, "pre_get": 2, "pre_extraction": 3, "final_release": 4}[stage]
			if delivered != want || stage == "pre_copy" && r.readCalls != 0 {
				t.Fatalf("later stage reached: %d != %d", delivered, want)
			}
		})
	}
}
func TestBrowserReadStaleAndRemoteAuthority(t *testing.T) {
	for _, change := range []string{"workflow", "template", "credential", "token", "grant_expiry", "credential_expiry", "disabled", "lock", "remote", "foreign", "malformed"} {
		t.Run(change, func(t *testing.T) {
			s, _, _, agent, cred, tpl, _, _, _ := setupBrowserVault(t, true)
			w := testReadWorkflow(t, s, tpl)
			a, r, g, h := testReadAdapter(t, s, agent, cred, tpl, w)
			var e error
			switch change {
			case "workflow":
				id := w.ID
				w.ID = ""
				w.Revision = 0
				_, e = s.SaveBrowserWorkflow(id, w)
			case "template":
				_, e = s.UpdateBrowserTemplate(tpl.ID, sampleBrowserTemplate())
			case "credential":
				_, e = s.Replace(cred.ID, syntheticSentinel(t), LifecycleOptions{})
			case "token":
				_, e = s.RotateAgentToken(agent.ID)
			case "grant_expiry":
				s.clock = func() time.Time { return g.ExpiresAt }
			case "credential_expiry":
				expiry := time.Now().UTC().Add(time.Minute)
				_, e = s.SetLifecycle(cred.ID, LifecycleOptions{ExpiresAt: &expiry})
				s.clock = func() time.Time { return expiry }
			case "disabled":
				e = s.SetBrowserReadEnabled(false)
			case "lock":
				s.Lock()
			case "foreign":
				other, er := s.CreateAgent("other")
				if er != nil {
					t.Fatal(er)
				}
				p, er := s.AuthenticateAgentToken(context.Background(), other.Token)
				if er != nil {
					t.Fatal(er)
				}
				a, e = BindAgentCapability(p)
			}
			if e != nil {
				t.Fatal(e)
			}
			req, _ := encodeCapInvoke(h, nil)
			if change == "malformed" {
				req, _ = encodeCapInvoke(h, []byte("unapproved input"))
			}
			var raw []byte
			if change == "remote" {
				list, _ := encodeCapList()
				listRaw, err := a.exchangeScoped(context.Background(), list, nil, true)
				if err != nil {
					t.Fatal(err)
				}
				resp, err := decodeCapResponse(listRaw)
				if err != nil {
					t.Fatal(err)
				}
				for _, v := range resp.entries {
					if v.operation == OpBrowserRead {
						t.Fatal("remote discovered browser_read")
					}
				}
				raw, e = a.exchangeScoped(context.Background(), req, nil, true)
			} else {
				raw, e = a.Exchange(req)
			}
			if e == nil {
				out, er := decodeCapResponse(raw)
				if er != nil || out.read != nil || out.method != capMethodError {
					t.Fatalf("expected denial: %s %v", out.code, er)
				}
			}
			if r.readCalls != 0 {
				t.Fatal("runner started despite denial")
			}
		})
	}
}
func TestBrowserReadMigrationRefusesUnsupportedState(t *testing.T) {
	s, path, pass, _, _, tpl, _, _, _ := setupBrowserVault(t, true)
	w := testReadWorkflow(t, s, tpl)
	witness := s.witness
	s.Lock()
	for _, policy := range []string{MigrateGrantsRevoke, MigrateGrantsAttributeOwner} {
		if _, e := MigrateToOrgWithWitness(path, witness, "Org", 3001, 3001, "owner", policy, pass, nil); !errors.Is(e, ErrBrowserUnsupported) {
			t.Fatalf("migration %s: %v", policy, e)
		}
	}
	reopened, e := UnlockWithWitness(path, witness, pass, nil)
	if e != nil {
		t.Fatal(e)
	}
	defer reopened.Lock()
	workflows, e := reopened.ListBrowserWorkflows()
	if e != nil || len(workflows) != 1 || workflows[0].ID != w.ID {
		t.Fatal("workflow not preserved")
	}
	org := newOrgTestEnv(t)
	if _, e = org.s.SaveBrowserWorkflow("", BrowserWorkflow{}); !errors.Is(e, ErrBrowserUnsupported) {
		t.Fatalf("org enrollment: %v", e)
	}
}
func TestBrowserReadWitnessFailureWithholdsResult(t *testing.T) {
	for _, stage := range []string{"allowed", "completed"} {
		t.Run(stage, func(t *testing.T) {
			s, _, _, agent, cred, tpl, _, _, _ := setupBrowserVault(t, true)
			w := testReadWorkflow(t, s, tpl)
			a, r, _, h := testReadAdapter(t, s, agent, cred, tpl, w)
			fault := func() error { return errors.New("synthetic commit fault") }
			if stage == "allowed" {
				s.commitFault = fault
			} else {
				r.read = func(_ context.Context, _ BrowserRunRequest, check func() error) (BrowserRunResult, error) {
					if e := check(); e != nil {
						return BrowserRunResult{}, e
					}
					s.commitFault = fault
					return BrowserRunResult{Outcome: BrowserOutcomeSubmitted, StatusCode: 200, ReadFields: map[string]any{"active": true, "tier": "Gold"}}, nil
				}
			}
			req, _ := encodeCapInvoke(h, nil)
			raw, e := a.Exchange(req)
			if e == nil {
				t.Fatalf("durability fault yielded response (%d bytes)", len(raw))
			}
			if stage == "allowed" && r.readCalls != 0 {
				t.Fatal("started before witness finalization")
			}
			s.commitFault = nil
		})
	}
}

type readLogHook func([]byte) (int, error)

func (f readLogHook) Write(p []byte) (int, error) { return f(p) }

func TestBrowserReadRevokedAfterCompletionBeforeHandoff(t *testing.T) {
	s, path, pass, agent, cred, tpl, _, _, _ := setupBrowserVault(t, true)
	w := testReadWorkflow(t, s, tpl)
	a, _, g, h := testReadAdapter(t, s, agent, cred, tpl, w)
	other, e := UnlockWithWitness(path, s.witness, pass, nil)
	if e != nil {
		t.Fatal(e)
	}
	defer other.Lock()
	called := false
	s.logger = log.New(readLogHook(func(p []byte) (int, error) {
		if !called && bytes.Contains(p, []byte("browser_login")) && bytes.Contains(p, []byte("result=completed")) {
			called = true
			if e := other.RevokeGrant(g.ID); e != nil {
				t.Fatal(e)
			}
		}
		return len(p), nil
	}), "", 0)
	req, _ := encodeCapInvoke(h, nil)
	raw, e := a.Exchange(req)
	if e != nil {
		t.Fatal(e)
	}
	resp, e := decodeCapResponse(raw)
	if !called || e != nil || resp.read != nil || resp.code != capDeniedRevoked {
		t.Fatalf("final release not rechecked: %s %v", resp.code, e)
	}
}

func TestBrowserReadUnsupportedPlatform(t *testing.T) {
	if runtime.GOOS == "linux" {
		t.Skip("non-Linux platform gate")
	}
	s, _, _, _, _, _, _, _, _ := setupBrowserVault(t, true)
	if err := s.SetBrowserRunner(&stubReadRunner{}, 1); err != nil {
		t.Fatal(err)
	}
	if err := s.SetBrowserReadEnabled(true); !errors.Is(err, ErrBrowserUnsupported) {
		t.Fatalf("unsupported platform enabled: %v", err)
	}
}
