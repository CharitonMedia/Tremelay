package vault

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

type stubRotationProvider struct {
	name          string
	supportedType func(string) bool
	mintFn        func(ctx context.Context, authSecret, currentSecret []byte, target RotationTarget) (MintedCredential, error)
	validateFn    func(ctx context.Context, candidateSecret []byte, candidateRef string) error
	revokeFn      func(ctx context.Context, authSecret []byte, ref string) error

	mu            sync.Mutex
	calls         []string
	mintCalls     int
	validateCalls int
	revokeCalls   int
	revokedRefs   []string
}

func (p *stubRotationProvider) Name() string {
	if p.name != "" {
		return p.name
	}
	return "stub_provider"
}

func (p *stubRotationProvider) SupportsType(credType string) bool {
	if p.supportedType != nil {
		return p.supportedType(credType)
	}
	return credType == "api_key" || credType == "bearer_token"
}

func (p *stubRotationProvider) Mint(ctx context.Context, authSecret, currentSecret []byte, target RotationTarget) (MintedCredential, error) {
	p.mu.Lock()
	p.calls = append(p.calls, "mint")
	p.mintCalls++
	p.mu.Unlock()
	if p.mintFn != nil {
		return p.mintFn(ctx, authSecret, currentSecret, target)
	}
	return MintedCredential{}, errors.New("mint not configured")
}

func (p *stubRotationProvider) Validate(ctx context.Context, candidateSecret []byte, candidateRef string) error {
	p.mu.Lock()
	p.calls = append(p.calls, "validate:"+candidateRef)
	p.validateCalls++
	p.mu.Unlock()
	if p.validateFn != nil {
		return p.validateFn(ctx, candidateSecret, candidateRef)
	}
	return nil
}

func (p *stubRotationProvider) Revoke(ctx context.Context, authSecret []byte, ref string) error {
	p.mu.Lock()
	p.calls = append(p.calls, "revoke:"+ref)
	p.revokeCalls++
	p.revokedRefs = append(p.revokedRefs, ref)
	p.mu.Unlock()
	if p.revokeFn != nil {
		return p.revokeFn(ctx, authSecret, ref)
	}
	return nil
}

func TestRotateCredentialHappyPathAndStrictOrdering(t *testing.T) {
	var logs bytes.Buffer
	path, pass, s := mustCreate(t, log.New(&logs, "", 0))
	t0 := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	now := t0
	s.clock = func() time.Time { return now }

	oldSecret := []byte("old-synth-" + randHex(t, 16))
	newSecret := []byte("new-synth-" + randHex(t, 16))
	newExp := t0.Add(60 * 24 * time.Hour)

	cred, err := s.Put("cf-token", "api_key", oldSecret, PutOptions{
		RotationEvery: 7 * 24 * time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}
	// Advance clock past rotation_overdue so we verify rotation clears the health finding.
	now = t0.Add(10 * 24 * time.Hour)
	if err := s.RefreshHealth(cred.ID); err != nil {
		t.Fatal(err)
	}
	beforeHealth, err := s.Health(cred.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(beforeHealth.Findings, ReasonRotationOverdue) {
		t.Fatalf("expected rotation_overdue before rotate, got %v", beforeHealth.Findings)
	}

	var auditSnapshots []string
	lastRotateResult := func() string {
		for i := len(s.audit) - 1; i >= 0; i-- {
			if s.audit[i].Action == actionRotate {
				return s.audit[i].Result
			}
		}
		return ""
	}

	prov := &stubRotationProvider{
		mintFn: func(_ context.Context, authSecret, currentSecret []byte, target RotationTarget) (MintedCredential, error) {
			auditSnapshots = append(auditSnapshots, "mint:"+lastRotateResult())
			if !bytes.Equal(authSecret, oldSecret) || !bytes.Equal(currentSecret, oldSecret) {
				t.Errorf("mint did not receive old secret")
			}
			if target.CredentialType != "api_key" {
				t.Errorf("unexpected credential type %q", target.CredentialType)
			}
			return MintedCredential{
				Secret:         append([]byte(nil), newSecret...),
				ProviderRef:    "tok_new_002",
				PredecessorRef: "tok_old_001",
				ExpiresAt:      &newExp,
			}, nil
		},
		validateFn: func(_ context.Context, candidateSecret []byte, candidateRef string) error {
			auditSnapshots = append(auditSnapshots, "validate:"+lastRotateResult())
			// Invariant 9: candidate MUST be validated independently; active vault secret is still old.
			if !bytes.Equal(candidateSecret, newSecret) || candidateRef != "tok_new_002" {
				t.Errorf("validate got wrong candidate")
			}
			if bytes.Equal(candidateSecret, oldSecret) {
				t.Errorf("validate received old secret")
			}
			return nil
		},
		revokeFn: func(_ context.Context, authSecret []byte, ref string) error {
			auditSnapshots = append(auditSnapshots, "revoke:"+lastRotateResult())
			// Predecessor revocation runs AFTER promotion, using the validated new secret.
			if !bytes.Equal(authSecret, newSecret) || ref != "tok_old_001" {
				t.Errorf("revoke got wrong auth or ref=%q", ref)
			}
			return nil
		},
	}

	res, err := s.RotateCredential(context.Background(), cred.ID, prov, RotateOptions{})
	if err != nil {
		t.Fatalf("RotateCredential: %v", err)
	}
	if res.SecretVersion != 2 {
		t.Fatalf("SecretVersion = %d, want 2", res.SecretVersion)
	}
	if res.Rotation.Provider != "stub_provider" || res.Rotation.ProviderRef != "tok_new_002" || res.Rotation.PendingPhase != "" {
		t.Fatalf("unexpected rotation info: %+v", res.Rotation)
	}
	if res.Credential.Lifecycle.ExpiresAt == nil || !res.Credential.Lifecycle.ExpiresAt.Equal(newExp) {
		t.Fatalf("ExpiresAt = %v, want %v", res.Credential.Lifecycle.ExpiresAt, newExp)
	}
	if !res.Credential.Lifecycle.UpdatedAt.Equal(now) {
		t.Fatalf("UpdatedAt = %v, want %v", res.Credential.Lifecycle.UpdatedAt, now)
	}

	// Prove strict phase ordering across provider callbacks and durable audit commits.
	wantSnapshots := []string{"mint:allowed", "validate:staged", "revoke:promoted"}
	if !slices.Equal(auditSnapshots, wantSnapshots) {
		t.Fatalf("audit snapshots = %v, want %v", auditSnapshots, wantSnapshots)
	}
	wantCalls := []string{"mint", "validate:tok_new_002", "revoke:tok_old_001"}
	if !slices.Equal(prov.calls, wantCalls) {
		t.Fatalf("provider calls = %v, want %v", prov.calls, wantCalls)
	}

	got, err := s.Get(cred.ID)
	if err != nil {
		t.Fatal(err)
	}
	defer wipe(got.Secret)
	if !bytes.Equal(got.Secret, newSecret) {
		t.Fatal("active secret was not updated to new secret")
	}

	afterHealth, err := s.Health(cred.ID)
	if err != nil {
		t.Fatal(err)
	}
	if slices.Contains(afterHealth.Findings, ReasonRotationOverdue) {
		t.Fatalf("rotation_overdue not cleared after rotation: %v", afterHealth.Findings)
	}

	s.Lock()
	if _, err := VerifyAudit(path, pass); err != nil {
		t.Fatalf("VerifyAudit: %v", err)
	}
}

func TestRotateCredentialDelegatedAuthCredential(t *testing.T) {
	path, pass, s := mustCreate(t, nil)
	targetSecret := []byte("narrow-old-" + randHex(t, 16))
	newSecret := []byte("narrow-new-" + randHex(t, 16))
	mgmtSecret := []byte("mgmt-admin-" + randHex(t, 16))

	targetCred, err := s.Put("dns-token", "bearer_token", targetSecret, PutOptions{})
	if err != nil {
		t.Fatal(err)
	}
	mgmtCred, err := s.Put("cf-admin", "api_key", mgmtSecret, PutOptions{})
	if err != nil {
		t.Fatal(err)
	}

	prov := &stubRotationProvider{
		mintFn: func(_ context.Context, authSecret, currentSecret []byte, target RotationTarget) (MintedCredential, error) {
			if !bytes.Equal(authSecret, mgmtSecret) {
				t.Errorf("mint authSecret was not management credential")
			}
			if !bytes.Equal(currentSecret, targetSecret) {
				t.Errorf("mint currentSecret was not target credential")
			}
			return MintedCredential{
				Secret:         append([]byte(nil), newSecret...),
				ProviderRef:    "narrow_new",
				PredecessorRef: "narrow_old",
			}, nil
		},
		validateFn: func(_ context.Context, candidateSecret []byte, candidateRef string) error {
			// Validate MUST test candidateSecret itself, NEVER mgmtSecret!
			if !bytes.Equal(candidateSecret, newSecret) || bytes.Equal(candidateSecret, mgmtSecret) {
				t.Errorf("validate did not use candidateSecret")
			}
			return nil
		},
		revokeFn: func(_ context.Context, authSecret []byte, ref string) error {
			if !bytes.Equal(authSecret, mgmtSecret) || ref != "narrow_old" {
				t.Errorf("revoke did not use management credential or predecessor ref")
			}
			return nil
		},
	}

	res, err := s.RotateCredential(context.Background(), targetCred.ID, prov, RotateOptions{
		AuthCredentialID: mgmtCred.ID,
	})
	if err != nil {
		t.Fatalf("RotateCredential delegated: %v", err)
	}
	if res.SecretVersion != 2 || res.Rotation.ProviderRef != "narrow_new" {
		t.Fatalf("unexpected result: %+v", res)
	}
	got, err := s.Get(targetCred.ID)
	if err != nil {
		t.Fatal(err)
	}
	defer wipe(got.Secret)
	if !bytes.Equal(got.Secret, newSecret) {
		t.Fatal("target credential did not rotate")
	}
	// Management credential stayed untouched.
	gotMgmt, err := s.Get(mgmtCred.ID)
	if err != nil {
		t.Fatal(err)
	}
	defer wipe(gotMgmt.Secret)
	if !bytes.Equal(gotMgmt.Secret, mgmtSecret) {
		t.Fatal("management credential was mutated")
	}
	s.Lock()
	if _, err := VerifyAudit(path, pass); err != nil {
		t.Fatalf("VerifyAudit: %v", err)
	}
}

func TestRotateCredentialPreservesGrantsAndInvalidatesPinnedHandle(t *testing.T) {
	e := newHTTPBrokerEnv(t, InjectBearer, "", http.MethodGet)
	defer e.s.Lock()
	var seenAuth string
	e.handler = func(w http.ResponseWriter, r *http.Request) {
		seenAuth = r.Header.Get("Authorization")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}

	// Bind an AgentCapability adapter BEFORE rotation and discover handle.
	adapter := bindCap(t, e.s, e.agentID)
	listed := capCall(t, adapter, okBytes(t)(encodeCapList()))
	if len(listed.entries) != 1 {
		t.Fatalf("entries = %+v", listed.entries)
	}
	handle := listed.entries[0].handle

	newSecret := []byte("rotated-bearer-" + randHex(t, 16))
	prov := &stubRotationProvider{
		mintFn: func(_ context.Context, _, _ []byte, _ RotationTarget) (MintedCredential, error) {
			return MintedCredential{
				Secret:         append([]byte(nil), newSecret...),
				ProviderRef:    "ref_new",
				PredecessorRef: "ref_old",
			}, nil
		},
	}
	if _, err := e.s.RotateCredential(context.Background(), e.credID, prov, RotateOptions{}); err != nil {
		t.Fatalf("RotateCredential: %v", err)
	}

	// Pre-rotation pinned handle MUST refuse silent retargeting (credGen bumped).
	invReq := okBytes(t)(encodeCap(capMethodInvoke, []capWire{
		{id: capFieldHandle, typ: capTypeBytes, val: handle[:]},
		{id: capFieldHTTPMethod, typ: capTypeString, val: []byte(http.MethodGet)},
		{id: capFieldHTTPPath, typ: capTypeString, val: []byte(brokerTestPrefix)},
	}))
	invResp := capCall(t, adapter, invReq)
	if invResp.code != capDenied {
		t.Fatalf("stale pinned handle error = %q, want %q", invResp.code, capDenied)
	}

	// Direct AgentPrincipal.BrokerRequest and a fresh adapter use the rotated secret.
	if _, err := e.principal.BrokerRequest(e.request(brokerTestPrefix)); err != nil {
		t.Fatalf("BrokerRequest after rotation: %v", err)
	}
	if seenAuth != "Bearer "+string(newSecret) {
		t.Fatalf("upstream did not receive rotated secret")
	}
}

func TestRotateFailurePreMintCommitDoesNotCallProvider(t *testing.T) {
	_, _, s := mustCreate(t, nil)
	defer s.Lock()
	cred, err := s.Put("k", "api_key", []byte("old-"+randHex(t, 12)), PutOptions{})
	if err != nil {
		t.Fatal(err)
	}
	prov := &stubRotationProvider{
		mintFn: func(_ context.Context, _, _ []byte, _ RotationTarget) (MintedCredential, error) {
			t.Fatal("Mint was called despite pre-Mint audit failure")
			return MintedCredential{}, nil
		},
	}
	s.commitFault = func() error { return errors.New("disk full") }
	_, err = s.RotateCredential(context.Background(), cred.ID, prov, RotateOptions{})
	s.commitFault = nil
	if err == nil {
		t.Fatal("expected error on pre-Mint commit fault")
	}
	if prov.mintCalls != 0 {
		t.Fatalf("mintCalls = %d, want 0", prov.mintCalls)
	}
}

func TestRotateFailureMintAndAdversarialResponses(t *testing.T) {
	path, pass, s := mustCreate(t, nil)
	oldSecret := []byte("old-secret-" + randHex(t, 16))
	cred, err := s.Put("k", "api_key", oldSecret, PutOptions{})
	if err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name string
		fn   func() (MintedCredential, error)
		opt  RotateOptions
	}{
		{"provider error", func() (MintedCredential, error) {
			return MintedCredential{}, errors.New("boom " + string(oldSecret))
		}, RotateOptions{}},
		{"empty secret", func() (MintedCredential, error) {
			return MintedCredential{Secret: nil, ProviderRef: "new1", PredecessorRef: "old1"}, RotateOptions{}.ExpiresAtOrNil()
		}, RotateOptions{}},
		{"identical secret", func() (MintedCredential, error) {
			return MintedCredential{Secret: append([]byte(nil), oldSecret...), ProviderRef: "new1", PredecessorRef: "old1"}, nil
		}, RotateOptions{}},
		{"same provider and predecessor ref", func() (MintedCredential, error) {
			return MintedCredential{Secret: []byte("fresh-" + randHex(t, 12)), ProviderRef: "same1", PredecessorRef: "same1"}, nil
		}, RotateOptions{}},
		{"path traversal candidate ref", func() (MintedCredential, error) {
			return MintedCredential{Secret: []byte("fresh-" + randHex(t, 12)), ProviderRef: "../../evil", PredecessorRef: "old1"}, nil
		}, RotateOptions{}},
		{"query injection predecessor ref", func() (MintedCredential, error) {
			return MintedCredential{Secret: []byte("fresh-" + randHex(t, 12)), ProviderRef: "new1", PredecessorRef: "old1?x=1"}, nil
		}, RotateOptions{}},
		{"mismatched predecessor ref", func() (MintedCredential, error) {
			return MintedCredential{Secret: []byte("fresh-" + randHex(t, 12)), ProviderRef: "new1", PredecessorRef: "other_ref"}, nil
		}, RotateOptions{ProviderRef: "expected_ref"}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			prov := &stubRotationProvider{
				mintFn: func(_ context.Context, _, _ []byte, _ RotationTarget) (MintedCredential, error) {
					return tc.fn()
				},
			}
			_, err := s.RotateCredential(context.Background(), cred.ID, prov, tc.opt)
			if !errors.Is(err, ErrRotationFailed) {
				t.Fatalf("err = %v, want ErrRotationFailed", err)
			}
			if prov.validateCalls != 0 || prov.revokeCalls != 0 {
				t.Fatalf("validate=%d revoke=%d, want 0/0", prov.validateCalls, prov.revokeCalls)
			}
			got, gerr := s.Get(cred.ID)
			if gerr != nil {
				t.Fatal(gerr)
			}
			defer wipe(got.Secret)
			if !bytes.Equal(got.Secret, oldSecret) {
				t.Fatal("old secret was altered")
			}
			if got.Rotation != nil && got.Rotation.PendingPhase != "" {
				t.Fatalf("unexpected pending phase: %+v", got.Rotation)
			}
		})
	}
	s.Lock()
	if _, err := VerifyAudit(path, pass); err != nil {
		t.Fatalf("VerifyAudit: %v", err)
	}
}

func (RotateOptions) ExpiresAtOrNil() error { return nil }

func TestRotateFailureStageCommitCleansUpOrphan(t *testing.T) {
	path, pass, s := mustCreate(t, nil)
	oldSecret := []byte("old-stage-" + randHex(t, 16))
	newSecret := []byte("new-stage-" + randHex(t, 16))
	cred, err := s.Put("k", "api_key", oldSecret, PutOptions{})
	if err != nil {
		t.Fatal(err)
	}
	prov := &stubRotationProvider{
		mintFn: func(_ context.Context, _, _ []byte, _ RotationTarget) (MintedCredential, error) {
			// Inject commitFault right before the staged commit runs.
			s.commitFault = func() error { return errors.New("stage commit failed") }
			return MintedCredential{
				Secret:         append([]byte(nil), newSecret...),
				ProviderRef:    "orphan_cand_01",
				PredecessorRef: "pred_01",
			}, nil
		},
	}
	_, err = s.RotateCredential(context.Background(), cred.ID, prov, RotateOptions{})
	s.commitFault = nil
	if err == nil {
		t.Fatal("expected stage commit error")
	}
	// Best-effort cleanup MUST have attempted to revoke the unrecorded candidate.
	if !slices.Equal(prov.revokedRefs, []string{"orphan_cand_01"}) {
		t.Fatalf("revokedRefs = %v, want [orphan_cand_01]", prov.revokedRefs)
	}
	if prov.validateCalls != 0 {
		t.Fatalf("validateCalls = %d, want 0", prov.validateCalls)
	}
	s.Lock()
	// Reopen and confirm vault stayed clean with old secret active.
	s2, err := Unlock(path, pass, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer s2.Lock()
	got, err := s2.Get(cred.ID)
	if err != nil {
		t.Fatal(err)
	}
	defer wipe(got.Secret)
	if !bytes.Equal(got.Secret, oldSecret) {
		t.Fatal("old secret lost after stage commit fault")
	}
	if got.Rotation != nil && got.Rotation.PendingPhase != "" {
		t.Fatalf("unexpected pending rotation: %+v", got.Rotation)
	}
}

func TestRotateCrashAfterStageResumeAndAbort(t *testing.T) {
	for _, mode := range []string{"resume", "abort"} {
		t.Run(mode, func(t *testing.T) {
			path, pass, s := mustCreate(t, nil)
			oldSecret := []byte("old-crash-" + randHex(t, 16))
			newSecret := []byte("new-crash-" + randHex(t, 16))
			cred, err := s.Put("k", "api_key", oldSecret, PutOptions{})
			if err != nil {
				t.Fatal(err)
			}
			prov := &stubRotationProvider{
				mintFn: func(_ context.Context, _, _ []byte, _ RotationTarget) (MintedCredential, error) {
					return MintedCredential{
						Secret:         append([]byte(nil), newSecret...),
						ProviderRef:    "cand_crash_1",
						PredecessorRef: "pred_crash_1",
					}, nil
				},
			}
			crashErr := errors.New("simulated crash after stage")
			s.rotateStepFault = func(step string) error {
				if step == "after-stage" {
					return crashErr
				}
				return nil
			}
			_, err = s.RotateCredential(context.Background(), cred.ID, prov, RotateOptions{})
			if !errors.Is(err, crashErr) {
				t.Fatalf("err = %v, want crashErr", err)
			}
			// Simulate process exit & restart.
			s.Lock()

			s2, err := Unlock(path, pass, nil)
			if err != nil {
				t.Fatalf("Unlock after crash: %v", err)
			}
			defer s2.Lock()

			// Old secret MUST still be active!
			got, err := s2.Get(cred.ID)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got.Secret, oldSecret) {
				t.Fatal("active secret changed before validation")
			}
			wipe(got.Secret)

			status, err := s2.RotationStatus(cred.ID)
			if err != nil {
				t.Fatal(err)
			}
			if status.PendingPhase != rotationPhaseStaged || status.PendingRef != "cand_crash_1" {
				t.Fatalf("status = %+v, want staged/cand_crash_1", status)
			}

			// Manual Replace MUST fail closed while pending.
			if _, err := s2.Replace(cred.ID, []byte("manual-"+randHex(t, 12)), LifecycleOptions{}); !errors.Is(err, ErrRotationPending) {
				t.Fatalf("Replace while pending = %v, want ErrRotationPending", err)
			}
			// Fresh RotateCredential without Resume MUST fail closed.
			if _, err := s2.RotateCredential(context.Background(), cred.ID, prov, RotateOptions{}); !errors.Is(err, ErrRotationPending) {
				t.Fatalf("fresh rotate while pending = %v, want ErrRotationPending", err)
			}

			prov2 := &stubRotationProvider{
				mintFn: func(_ context.Context, _, _ []byte, _ RotationTarget) (MintedCredential, error) {
					t.Fatal("Mint MUST NOT run on resume or abort")
					return MintedCredential{}, nil
				},
				validateFn: func(_ context.Context, candidateSecret []byte, candidateRef string) error {
					if !bytes.Equal(candidateSecret, newSecret) || candidateRef != "cand_crash_1" {
						t.Errorf("resumed validate got wrong staged candidate")
					}
					return nil
				},
			}

			if mode == "resume" {
				res, err := s2.RotateCredential(context.Background(), cred.ID, prov2, RotateOptions{Resume: true})
				if err != nil {
					t.Fatalf("Resume: %v", err)
				}
				if res.SecretVersion != 2 || res.Rotation.PendingPhase != "" || res.Rotation.ProviderRef != "cand_crash_1" {
					t.Fatalf("unexpected resume result: %+v", res)
				}
				if prov2.mintCalls != 0 || prov2.validateCalls != 1 || !slices.Equal(prov2.revokedRefs, []string{"pred_crash_1"}) {
					t.Fatalf("prov2 calls=%v", prov2.calls)
				}
				after, err := s2.Get(cred.ID)
				if err != nil {
					t.Fatal(err)
				}
				defer wipe(after.Secret)
				if !bytes.Equal(after.Secret, newSecret) {
					t.Fatal("resumed rotation did not promote new secret")
				}
			} else {
				res, err := s2.AbortRotation(context.Background(), cred.ID, prov2)
				if err != nil {
					t.Fatalf("AbortRotation: %v", err)
				}
				if res.SecretVersion != 1 || res.Rotation.PendingPhase != "" {
					t.Fatalf("unexpected abort result: %+v", res)
				}
				if prov2.mintCalls != 0 || prov2.validateCalls != 0 || !slices.Equal(prov2.revokedRefs, []string{"cand_crash_1"}) {
					t.Fatalf("prov2 calls=%v", prov2.calls)
				}
				after, err := s2.Get(cred.ID)
				if err != nil {
					t.Fatal(err)
				}
				defer wipe(after.Secret)
				if !bytes.Equal(after.Secret, oldSecret) {
					t.Fatal("abort did not preserve old secret")
				}
			}
			s2.Lock()
			if _, err := VerifyAudit(path, pass); err != nil {
				t.Fatalf("VerifyAudit: %v", err)
			}
		})
	}
}

func TestRotateFailureValidateNeverPromotesOrRevokesPredecessor(t *testing.T) {
	for _, cleanupFailsFirst := range []bool{false, true} {
		name := "cleanup-succeeds"
		if cleanupFailsFirst {
			name = "cleanup-fails-then-retries"
		}
		t.Run(name, func(t *testing.T) {
			path, pass, s := mustCreate(t, nil)
			oldSecret := []byte("old-val-" + randHex(t, 16))
			badNewSecret := []byte("bad-val-" + randHex(t, 16))
			cred, err := s.Put("k", "api_key", oldSecret, PutOptions{})
			if err != nil {
				t.Fatal(err)
			}
			failRevoke := cleanupFailsFirst
			prov := &stubRotationProvider{
				mintFn: func(_ context.Context, _, _ []byte, _ RotationTarget) (MintedCredential, error) {
					return MintedCredential{
						Secret:         append([]byte(nil), badNewSecret...),
						ProviderRef:    "bad_cand_1",
						PredecessorRef: "good_pred_1",
					}, nil
				},
				validateFn: func(_ context.Context, _ []byte, _ string) error {
					return errors.New("401 unauthorized")
				},
				revokeFn: func(_ context.Context, authSecret []byte, ref string) error {
					if ref == "good_pred_1" {
						t.Fatal("INVARIANT 9 VIOLATION: predecessor revoked after validation failure")
					}
					if !bytes.Equal(authSecret, oldSecret) {
						t.Errorf("cleanup revoke did not use active old secret")
					}
					if failRevoke {
						return errors.New("transient 503")
					}
					return nil
				},
			}

			_, err = s.RotateCredential(context.Background(), cred.ID, prov, RotateOptions{})
			if !errors.Is(err, ErrRotationValidationFailed) {
				t.Fatalf("err = %v, want ErrRotationValidationFailed", err)
			}
			// Old secret MUST remain active.
			got, err := s.Get(cred.ID)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got.Secret, oldSecret) {
				t.Fatal("old secret was promoted over despite validation failure")
			}
			wipe(got.Secret)

			status, err := s.RotationStatus(cred.ID)
			if err != nil {
				t.Fatal(err)
			}
			if !cleanupFailsFirst {
				if status.PendingPhase != "" {
					t.Fatalf("expected clean state after cleanup, got %+v", status)
				}
			} else {
				if status.PendingPhase != rotationPhaseCleanup || status.PendingRef != "bad_cand_1" {
					t.Fatalf("expected cleanup pending, got %+v", status)
				}
				// Reopen vault and ensure CandidateSecret was wiped before sealing cleanup phase.
				s.Lock()
				s, err = Unlock(path, pass, nil)
				if err != nil {
					t.Fatal(err)
				}
				if len(s.creds[0].Rotation.Pending.CandidateSecret) != 0 {
					t.Fatal("CandidateSecret retained in cleanup phase")
				}
				// Now retry cleanup via Resume -> clears pending cleanly.
				failRevoke = false
				res, err := s.RotateCredential(context.Background(), cred.ID, prov, RotateOptions{Resume: true})
				if err != nil {
					t.Fatalf("cleanup resume: %v", err)
				}
				if res.Rotation.PendingPhase != "" {
					t.Fatalf("pending not cleared after cleanup resume: %+v", res.Rotation)
				}
			}
			s.Lock()
			if _, err := VerifyAudit(path, pass); err != nil {
				t.Fatalf("VerifyAudit: %v", err)
			}
		})
	}
}

func TestRotateFailurePromoteCommitLeavesStagedIntact(t *testing.T) {
	path, pass, s := mustCreate(t, nil)
	oldSecret := []byte("old-prom-" + randHex(t, 16))
	newSecret := []byte("new-prom-" + randHex(t, 16))
	cred, err := s.Put("k", "api_key", oldSecret, PutOptions{})
	if err != nil {
		t.Fatal(err)
	}
	prov := &stubRotationProvider{
		mintFn: func(_ context.Context, _, _ []byte, _ RotationTarget) (MintedCredential, error) {
			return MintedCredential{
				Secret:         append([]byte(nil), newSecret...),
				ProviderRef:    "cand_prom",
				PredecessorRef: "pred_prom",
			}, nil
		},
		validateFn: func(_ context.Context, _ []byte, _ string) error {
			// Fail the promotion commit right after validation passes.
			s.commitFault = func() error { return errors.New("promote write error") }
			return nil
		},
	}
	_, err = s.RotateCredential(context.Background(), cred.ID, prov, RotateOptions{})
	s.commitFault = nil
	if err == nil {
		t.Fatal("expected promote commit fault")
	}
	if prov.revokeCalls != 0 {
		t.Fatalf("revoke called despite failed promotion: %v", prov.revokedRefs)
	}
	s.Lock()

	// Reopen: old secret still active, staged candidate still durable; Resume completes!
	s2, err := Unlock(path, pass, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer s2.Lock()
	got, err := s2.Get(cred.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got.Secret, oldSecret) {
		t.Fatal("old secret not preserved after failed promote commit")
	}
	wipe(got.Secret)
	prov.validateFn = nil
	res, err := s2.RotateCredential(context.Background(), cred.ID, prov, RotateOptions{Resume: true})
	if err != nil {
		t.Fatalf("Resume after promote fault: %v", err)
	}
	if res.SecretVersion != 2 || res.Rotation.PendingPhase != "" {
		t.Fatalf("unexpected result: %+v", res)
	}
	s2.Lock()
	if _, err := VerifyAudit(path, pass); err != nil {
		t.Fatalf("VerifyAudit: %v", err)
	}
}

func TestRotateCrashAfterPromoteAndRevokeRetry(t *testing.T) {
	t.Run("crash-after-promote", func(t *testing.T) {
		path, pass, s := mustCreate(t, nil)
		oldSecret := []byte("old-p1-" + randHex(t, 16))
		newSecret := []byte("new-p1-" + randHex(t, 16))
		cred, err := s.Put("k", "api_key", oldSecret, PutOptions{})
		if err != nil {
			t.Fatal(err)
		}
		prov := &stubRotationProvider{
			mintFn: func(_ context.Context, _, _ []byte, _ RotationTarget) (MintedCredential, error) {
				return MintedCredential{
					Secret:         append([]byte(nil), newSecret...),
					ProviderRef:    "new_ref_p1",
					PredecessorRef: "old_ref_p1",
				}, nil
			},
		}
		crashErr := errors.New("crash after promote")
		s.rotateStepFault = func(step string) error {
			if step == "after-promote" {
				return crashErr
			}
			return nil
		}
		_, err = s.RotateCredential(context.Background(), cred.ID, prov, RotateOptions{})
		if !errors.Is(err, crashErr) {
			t.Fatalf("err = %v, want crashErr", err)
		}
		s.Lock()

		s2, err := Unlock(path, pass, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer s2.Lock()
		// New validated secret is ALREADY active!
		got, err := s2.Get(cred.ID)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got.Secret, newSecret) {
			t.Fatal("promoted secret not active after restart")
		}
		wipe(got.Secret)
		status, err := s2.RotationStatus(cred.ID)
		if err != nil {
			t.Fatal(err)
		}
		if status.PendingPhase != rotationPhaseRevoking || status.PendingRef != "old_ref_p1" {
			t.Fatalf("status = %+v, want revoking/old_ref_p1", status)
		}
		// AbortRotation MUST fail closed in revoking phase!
		if _, err := s2.AbortRotation(context.Background(), cred.ID, prov); !errors.Is(err, ErrRotationPending) {
			t.Fatalf("AbortRotation in revoking = %v, want ErrRotationPending", err)
		}

		prov2 := &stubRotationProvider{
			mintFn: func(_ context.Context, _, _ []byte, _ RotationTarget) (MintedCredential, error) {
				t.Fatal("Mint called during revoking resume")
				return MintedCredential{}, nil
			},
			validateFn: func(_ context.Context, _ []byte, _ string) error {
				t.Fatal("Validate called during revoking resume")
				return nil
			},
		}
		res, err := s2.RotateCredential(context.Background(), cred.ID, prov2, RotateOptions{Resume: true})
		if err != nil {
			t.Fatalf("Resume revoking: %v", err)
		}
		if res.Rotation.PendingPhase != "" || !slices.Equal(prov2.revokedRefs, []string{"old_ref_p1"}) {
			t.Fatalf("res=%+v revoked=%v", res.Rotation, prov2.revokedRefs)
		}
		s2.Lock()
		if _, err := VerifyAudit(path, pass); err != nil {
			t.Fatalf("VerifyAudit: %v", err)
		}
	})

	t.Run("revoke-fails-then-recovers-and-crash-before-complete", func(t *testing.T) {
		path, pass, s := mustCreate(t, nil)
		oldSecret := []byte("old-p2-" + randHex(t, 16))
		newSecret := []byte("new-p2-" + randHex(t, 16))
		cred, err := s.Put("k", "api_key", oldSecret, PutOptions{})
		if err != nil {
			t.Fatal(err)
		}
		revokeFail := true
		prov := &stubRotationProvider{
			mintFn: func(_ context.Context, _, _ []byte, _ RotationTarget) (MintedCredential, error) {
				return MintedCredential{
					Secret:         append([]byte(nil), newSecret...),
					ProviderRef:    "new_ref_p2",
					PredecessorRef: "old_ref_p2",
				}, nil
			},
			revokeFn: func(_ context.Context, _ []byte, _ string) error {
				if revokeFail {
					return errors.New("provider 503")
				}
				return nil
			},
		}
		_, err = s.RotateCredential(context.Background(), cred.ID, prov, RotateOptions{})
		if !errors.Is(err, ErrRotationRevokeFailed) {
			t.Fatalf("err = %v, want ErrRotationRevokeFailed", err)
		}
		// New secret stays active despite revoke failure.
		got, err := s.Get(cred.ID)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got.Secret, newSecret) {
			t.Fatal("new secret not active after revoke failure")
		}
		wipe(got.Secret)

		// Now let revoke succeed, but crash BEFORE final completion commit.
		revokeFail = false
		crashErr := errors.New("crash before complete")
		s.rotateStepFault = func(step string) error {
			if step == "before-complete" {
				return crashErr
			}
			return nil
		}
		_, err = s.RotateCredential(context.Background(), cred.ID, prov, RotateOptions{Resume: true})
		if !errors.Is(err, crashErr) {
			t.Fatalf("err = %v, want crashErr", err)
		}
		s.Lock()

		// Restart: still revoking; idempotent Revoke converges to completed!
		s2, err := Unlock(path, pass, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer s2.Lock()
		res, err := s2.RotateCredential(context.Background(), cred.ID, prov, RotateOptions{Resume: true})
		if err != nil {
			t.Fatalf("final resume: %v", err)
		}
		if res.Rotation.PendingPhase != "" {
			t.Fatalf("pending not cleared: %+v", res.Rotation)
		}
		s2.Lock()
		if _, err := VerifyAudit(path, pass); err != nil {
			t.Fatalf("VerifyAudit: %v", err)
		}
	})
}

func TestRotateConcurrentConflictAndUnrelatedTraffic(t *testing.T) {
	t.Run("conflict-during-mint-cleans-up-orphan", func(t *testing.T) {
		path, pass, s := mustCreate(t, nil)
		oldSecret := []byte("old-c1-" + randHex(t, 16))
		manualSecret := []byte("manual-c1-" + randHex(t, 16))
		newSecret := []byte("new-c1-" + randHex(t, 16))
		cred, err := s.Put("k", "api_key", oldSecret, PutOptions{})
		if err != nil {
			t.Fatal(err)
		}
		prov := &stubRotationProvider{
			mintFn: func(_ context.Context, _, _ []byte, _ RotationTarget) (MintedCredential, error) {
				// Simulate concurrent manual Replace while Mint is in flight.
				if _, rerr := s.Replace(cred.ID, manualSecret, LifecycleOptions{}); rerr != nil {
					t.Errorf("concurrent Replace: %v", rerr)
				}
				return MintedCredential{
					Secret:         append([]byte(nil), newSecret...),
					ProviderRef:    "orphan_conflict_1",
					PredecessorRef: "pred_conflict_1",
				}, nil
			},
		}
		_, err = s.RotateCredential(context.Background(), cred.ID, prov, RotateOptions{})
		if !errors.Is(err, ErrConflict) {
			t.Fatalf("err = %v, want ErrConflict", err)
		}
		if !slices.Equal(prov.revokedRefs, []string{"orphan_conflict_1"}) {
			t.Fatalf("expected orphan cleanup on conflict, got %v", prov.revokedRefs)
		}
		got, err := s.Get(cred.ID)
		if err != nil {
			t.Fatal(err)
		}
		defer wipe(got.Secret)
		if !bytes.Equal(got.Secret, manualSecret) {
			t.Fatal("manual replacement was overwritten by conflicting rotation")
		}
		s.Lock()
		if _, err := VerifyAudit(path, pass); err != nil {
			t.Fatalf("VerifyAudit: %v", err)
		}
	})

	t.Run("session-lock-during-mint-cleans-up-orphan", func(t *testing.T) {
		path, pass, s := mustCreate(t, nil)
		oldSecret := []byte("old-lock-" + randHex(t, 16))
		newSecret := []byte("new-lock-" + randHex(t, 16))
		cred, err := s.Put("k", "api_key", oldSecret, PutOptions{})
		if err != nil {
			t.Fatal(err)
		}
		prov := &stubRotationProvider{
			mintFn: func(_ context.Context, _, _ []byte, _ RotationTarget) (MintedCredential, error) {
				// Simulate another goroutine calling Session.Lock() while Mint runs unlocked.
				s.Lock()
				return MintedCredential{
					Secret:         append([]byte(nil), newSecret...),
					ProviderRef:    "orphan_lock_1",
					PredecessorRef: "pred_lock_1",
				}, nil
			},
			revokeFn: func(_ context.Context, authSecret []byte, ref string) error {
				if !bytes.Equal(authSecret, oldSecret) {
					t.Errorf("cleanup revoke after Lock did not receive retained authSecret")
				}
				return nil
			},
		}
		_, err = s.RotateCredential(context.Background(), cred.ID, prov, RotateOptions{})
		if !errors.Is(err, ErrUnauthenticated) {
			t.Fatalf("err = %v, want ErrUnauthenticated", err)
		}
		if !slices.Equal(prov.revokedRefs, []string{"orphan_lock_1"}) {
			t.Fatalf("expected best-effort revoke of orphan_lock_1 on Lock, got %v", prov.revokedRefs)
		}
		// Vault reopens cleanly with old secret active and no stale pending state.
		s2, err := Unlock(path, pass, nil)
		if err != nil {
			t.Fatalf("Unlock after Lock-during-Mint: %v", err)
		}
		defer s2.Lock()
		got, err := s2.Get(cred.ID)
		if err != nil {
			t.Fatal(err)
		}
		defer wipe(got.Secret)
		if !bytes.Equal(got.Secret, oldSecret) {
			t.Fatal("old secret not intact after Lock-during-Mint")
		}
		if got.Rotation != nil && got.Rotation.PendingPhase != "" {
			t.Fatalf("unexpected pending rotation: %+v", got.Rotation)
		}
		s2.Lock()
		if _, err := VerifyAudit(path, pass); err != nil {
			t.Fatalf("VerifyAudit: %v", err)
		}
	})

	t.Run("unrelated-concurrent-session-commit-succeeds", func(t *testing.T) {
		path, pass, s := mustCreate(t, nil)
		s2, err := Unlock(path, pass, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer s2.Lock()
		oldSecret := []byte("old-c2-" + randHex(t, 16))
		newSecret := []byte("new-c2-" + randHex(t, 16))
		cred, err := s.Put("k", "api_key", oldSecret, PutOptions{})
		if err != nil {
			t.Fatal(err)
		}
		prov := &stubRotationProvider{
			mintFn: func(_ context.Context, _, _ []byte, _ RotationTarget) (MintedCredential, error) {
				// Simulate live daemon committing an unrelated audit row while Mint is in flight.
				if _, lerr := s2.List(); lerr != nil {
					t.Errorf("concurrent List: %v", lerr)
				}
				return MintedCredential{
					Secret:         append([]byte(nil), newSecret...),
					ProviderRef:    "new_ref_c2",
					PredecessorRef: "old_ref_c2",
				}, nil
			},
			validateFn: func(_ context.Context, _ []byte, _ string) error {
				if _, lerr := s2.List(); lerr != nil {
					t.Errorf("concurrent List during validate: %v", lerr)
				}
				return nil
			},
			revokeFn: func(_ context.Context, _ []byte, _ string) error {
				if _, lerr := s2.List(); lerr != nil {
					t.Errorf("concurrent List during revoke: %v", lerr)
				}
				return nil
			},
		}
		res, err := s.RotateCredential(context.Background(), cred.ID, prov, RotateOptions{})
		if err != nil {
			t.Fatalf("rotation with concurrent unrelated traffic: %v", err)
		}
		if res.SecretVersion != 2 || res.Rotation.PendingPhase != "" {
			t.Fatalf("unexpected result: %+v", res)
		}
		s.Lock()
		s2.Lock()
		if _, err := VerifyAudit(path, pass); err != nil {
			t.Fatalf("VerifyAudit: %v", err)
		}
	})
}

func TestRotateAbandonEscapeHatch(t *testing.T) {
	path, pass, s := mustCreate(t, nil)
	oldSecret := []byte("old-ab-" + randHex(t, 16))
	newSecret := []byte("new-ab-" + randHex(t, 16))
	cred, err := s.Put("k", "api_key", oldSecret, PutOptions{})
	if err != nil {
		t.Fatal(err)
	}
	// Abandon when nothing pending -> denied.
	if _, err := s.AbandonRotation(cred.ID); !errors.Is(err, ErrInvalid) {
		t.Fatalf("abandon idle = %v, want ErrInvalid", err)
	}
	prov := &stubRotationProvider{
		mintFn: func(_ context.Context, _, _ []byte, _ RotationTarget) (MintedCredential, error) {
			return MintedCredential{
				Secret:         append([]byte(nil), newSecret...),
				ProviderRef:    "ab_new_1",
				PredecessorRef: "ab_old_1",
			}, nil
		},
	}
	// 1. Abandon from staged preserves old secret.
	s.rotateStepFault = func(step string) error {
		if step == "after-stage" {
			return errors.New("stop")
		}
		return nil
	}
	_, _ = s.RotateCredential(context.Background(), cred.ID, prov, RotateOptions{})
	s.rotateStepFault = nil
	res, err := s.AbandonRotation(cred.ID)
	if err != nil || res.Rotation.PendingPhase != "" {
		t.Fatalf("abandon staged: res=%+v err=%v", res, err)
	}
	got, err := s.Get(cred.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got.Secret, oldSecret) {
		t.Fatal("abandon staged did not preserve old secret")
	}
	wipe(got.Secret)

	// 2. Abandon from revoking preserves promoted new secret.
	s.rotateStepFault = func(step string) error {
		if step == "after-promote" {
			return errors.New("stop")
		}
		return nil
	}
	_, _ = s.RotateCredential(context.Background(), cred.ID, prov, RotateOptions{})
	s.rotateStepFault = nil
	res, err = s.AbandonRotation(cred.ID)
	if err != nil || res.Rotation.PendingPhase != "" {
		t.Fatalf("abandon revoking: res=%+v err=%v", res, err)
	}
	got, err = s.Get(cred.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got.Secret, newSecret) {
		t.Fatal("abandon revoking did not preserve promoted new secret")
	}
	wipe(got.Secret)
	s.Lock()
	if _, err := VerifyAudit(path, pass); err != nil {
		t.Fatalf("VerifyAudit: %v", err)
	}
}

func TestRotateInputValidationAndDenials(t *testing.T) {
	path, pass, s := mustCreate(t, nil)
	cred, err := s.Put("k", "api_key", []byte("sec-"+randHex(t, 12)), PutOptions{})
	if err != nil {
		t.Fatal(err)
	}
	totpCred, err := s.Put("t", CredTypeTOTP, []byte("JBSWY3DPEHPK3PXP"), PutOptions{})
	if err != nil {
		t.Fatal(err)
	}
	prov := &stubRotationProvider{}
	if _, err := s.RotateCredential(context.Background(), "bad-id", prov, RotateOptions{}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("bad id = %v", err)
	}
	if _, err := s.RotateCredential(context.Background(), randHex(t, 16), prov, RotateOptions{}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing cred = %v", err)
	}
	if _, err := s.RotateCredential(context.Background(), cred.ID, nil, RotateOptions{}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("nil provider = %v", err)
	}
	if _, err := s.RotateCredential(context.Background(), cred.ID, &stubRotationProvider{name: "Bad Name!"}, RotateOptions{}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("bad provider name = %v", err)
	}
	if _, err := s.RotateCredential(context.Background(), totpCred.ID, prov, RotateOptions{}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("unsupported type = %v", err)
	}
	if _, err := s.RotateCredential(context.Background(), cred.ID, prov, RotateOptions{ProviderRef: "../evil"}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("bad provider ref = %v", err)
	}
	if _, err := s.RotateCredential(context.Background(), cred.ID, prov, RotateOptions{AuthCredentialID: randHex(t, 16)}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing auth cred = %v", err)
	}
	if _, err := s.RotateCredential(context.Background(), cred.ID, prov, RotateOptions{Resume: true}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("resume idle = %v", err)
	}
	s.Lock()
	if _, err := VerifyAudit(path, pass); err != nil {
		t.Fatalf("VerifyAudit: %v", err)
	}
}

// syntheticCloudflareServer implements a local TLS mock of Cloudflare's v4 User
// API Token endpoints for deterministic, synthetic-only testing.
type syntheticCloudflareServer struct {
	mu              sync.Mutex
	tokens          map[string]*cfMockToken
	byValue         map[string]string
	seq             int
	verifyCalls     int
	getCalls        int
	createCalls     int
	deleteCalls     int
	forceCreateBody       []byte
	forceVerifyIDForNew   string
	forceVerifyStatForNew string
	redirectURL           string
	forceEncoding   string
	lastCreateReq   cfCreateRequest
	srv             *httptest.Server
}

type cfMockToken struct {
	ID        string
	Name      string
	Status    string
	Value     string
	Policies  json.RawMessage
	Condition json.RawMessage
	ExpiresOn string
	CanManage bool
}

func newSyntheticCloudflareServer(t *testing.T) *syntheticCloudflareServer {
	t.Helper()
	m := &syntheticCloudflareServer{
		tokens:  map[string]*cfMockToken{},
		byValue: map[string]string{},
	}
	m.srv = httptest.NewTLSServer(http.HandlerFunc(m.handle))
	t.Cleanup(m.srv.Close)
	return m
}

func (m *syntheticCloudflareServer) addToken(tok *cfMockToken) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.tokens[tok.ID] = tok
	m.byValue[tok.Value] = tok.ID
}

func (m *syntheticCloudflareServer) wireSession(t *testing.T, s *Session) {
	t.Helper()
	fixture, err := url.Parse(m.srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	s.resolve = func(_ context.Context, host string) ([]net.IP, error) {
		if host != "api.cloudflare.com" {
			return nil, errors.New("unexpected host")
		}
		return []net.IP{net.ParseIP("1.1.1.1")}, nil
	}
	client := m.srv.Client()
	client.Timeout = brokerTimeout
	client.CheckRedirect = refuseRedirect
	t.Cleanup(client.CloseIdleConnections)
	s.httpDo = func(req *http.Request) (*http.Response, error) {
		out := req.Clone(req.Context())
		out.URL.Scheme, out.URL.Host, out.Host = fixture.Scheme, fixture.Host, fixture.Host
		return client.Do(out)
	}
}

func (m *syntheticCloudflareServer) authToken(r *http.Request) *cfMockToken {
	hdr := r.Header.Get("Authorization")
	if !strings.HasPrefix(hdr, "Bearer ") {
		return nil
	}
	val := strings.TrimPrefix(hdr, "Bearer ")
	id, ok := m.byValue[val]
	if !ok {
		return nil
	}
	return m.tokens[id]
}

func (m *syntheticCloudflareServer) handle(w http.ResponseWriter, r *http.Request) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.redirectURL != "" {
		w.Header().Set("Location", m.redirectURL)
		w.WriteHeader(http.StatusFound)
		return
	}
	if m.forceEncoding != "" {
		w.Header().Set("Content-Encoding", m.forceEncoding)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"success":true}`))
		return
	}
	caller := m.authToken(r)
	if caller == nil {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"success":false,"errors":[{"code":1000,"message":"invalid token"}]}`))
		return
	}
	switch {
	case r.Method == http.MethodGet && r.URL.Path == cloudflareVerifyPath:
		m.verifyCalls++
		id := caller.ID
		stat := caller.Status
		if strings.HasPrefix(caller.ID, "cf_tok_gen_") {
			if m.forceVerifyIDForNew != "" {
				id = m.forceVerifyIDForNew
			}
			if m.forceVerifyStatForNew != "" {
				stat = m.forceVerifyStatForNew
			}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"success": true,
			"result":  map[string]any{"id": id, "status": stat, "expires_on": caller.ExpiresOn},
		})
	case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, cloudflareTokensPath+"/"):
		m.getCalls++
		if !caller.CanManage {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		ref := strings.TrimPrefix(r.URL.Path, cloudflareTokensPath+"/")
		tok, ok := m.tokens[ref]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"success": true,
			"result": map[string]any{
				"id":         tok.ID,
				"name":       tok.Name,
				"status":     tok.Status,
				"policies":   tok.Policies,
				"condition":  tok.Condition,
				"expires_on": tok.ExpiresOn,
			},
		})
	case r.Method == http.MethodPost && r.URL.Path == cloudflareTokensPath:
		m.createCalls++
		if !caller.CanManage {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		body, _ := io.ReadAll(r.Body)
		var req cfCreateRequest
		if err := json.Unmarshal(body, &req); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		m.lastCreateReq = req
		if len(m.forceCreateBody) > 0 {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(m.forceCreateBody)
			return
		}
		m.seq++
		newID := "cf_tok_gen_" + string(rune('a'+m.seq))
		newVal := "cf-synth-val-" + newID + "-9f8e7d6c5b4a"
		tok := &cfMockToken{
			ID:        newID,
			Name:      req.Name,
			Status:    "active",
			Value:     newVal,
			Policies:  req.Policies,
			Condition: req.Condition,
			ExpiresOn: req.ExpiresOn,
			CanManage: caller.CanManage,
		}
		m.tokens[newID] = tok
		m.byValue[newVal] = newID
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"success": true,
			"result": map[string]any{
				"id":         tok.ID,
				"status":     tok.Status,
				"value":      tok.Value,
				"expires_on": tok.ExpiresOn,
			},
		})
	case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, cloudflareTokensPath+"/"):
		m.deleteCalls++
		if !caller.CanManage {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		ref := strings.TrimPrefix(r.URL.Path, cloudflareTokensPath+"/")
		tok, ok := m.tokens[ref]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		delete(m.byValue, tok.Value)
		delete(m.tokens, ref)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"success": true,
			"result":  map[string]any{"id": ref},
		})
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

func TestCloudflareProviderSelfRotationAndDelegatedAuth(t *testing.T) {
	path, pass, s := mustCreate(t, nil)
	cf := newSyntheticCloudflareServer(t)
	cf.wireSession(t, s)

	policies := json.RawMessage(`[{"effect":"allow","resources":{"com.cloudflare.api.user.*":"*"},"permission_groups":[{"id":"pg-1"}]}]`)
	condition := json.RawMessage(`{"request.ip":{"in":["198.51.100.0/24"]}}`)
	oldVal := "cf-old-self-" + randHex(t, 12)
	cf.addToken(&cfMockToken{
		ID: "cf_old_001", Name: "prod-api", Status: "active", Value: oldVal,
		Policies: policies, Condition: condition, CanManage: true,
	})

	cred, err := s.Put("cloudflare", "api_key", []byte(oldVal), PutOptions{})
	if err != nil {
		t.Fatal(err)
	}
	prov, err := s.NewRotationProvider(ProviderCloudflareAPIToken)
	if err != nil {
		t.Fatal(err)
	}
	wantExp := time.Date(2027, 1, 15, 0, 0, 0, 0, time.UTC)
	res, err := s.RotateCredential(context.Background(), cred.ID, prov, RotateOptions{ExpiresAt: &wantExp})
	if err != nil {
		t.Fatalf("first cloudflare rotation: %v", err)
	}
	if res.Rotation.Provider != ProviderCloudflareAPIToken || res.Rotation.ProviderRef == "" || res.Rotation.PendingPhase != "" {
		t.Fatalf("unexpected rotation info: %+v", res.Rotation)
	}
	// Verify policies and condition were cloned verbatim!
	if string(cf.lastCreateReq.Policies) != string(policies) || string(cf.lastCreateReq.Condition) != string(condition) {
		t.Fatalf("policies/condition altered: policies=%s condition=%s", cf.lastCreateReq.Policies, cf.lastCreateReq.Condition)
	}
	if cf.lastCreateReq.ExpiresOn != wantExp.Format(time.RFC3339) {
		t.Fatalf("expires_on = %q, want %q", cf.lastCreateReq.ExpiresOn, wantExp.Format(time.RFC3339))
	}
	// Old token MUST be deleted at the mock provider.
	if _, stillThere := cf.tokens["cf_old_001"]; stillThere {
		t.Fatal("predecessor token was not deleted at Cloudflare")
	}

	// Second rotation verifies currentSecret matches stored ProviderRef AND
	// preserves the predecessor's provider-side expires_on when RotateOptions.ExpiresAt is omitted.
	verifyBefore := cf.verifyCalls
	res2, err := s.RotateCredential(context.Background(), cred.ID, prov, RotateOptions{})
	if err != nil {
		t.Fatalf("second cloudflare rotation: %v", err)
	}
	if res2.SecretVersion != 3 || res2.Rotation.ProviderRef == res.Rotation.ProviderRef {
		t.Fatalf("second rotation did not advance: %+v", res2)
	}
	if cf.verifyCalls-verifyBefore != 2 {
		t.Fatalf("second rotation verifyCalls = %d, want 2 (predecessor verify + candidate validate)", cf.verifyCalls-verifyBefore)
	}
	if cf.lastCreateReq.ExpiresOn != wantExp.Format(time.RFC3339) {
		t.Fatalf("second rotation dropped predecessor expires_on: got %q, want %q", cf.lastCreateReq.ExpiresOn, wantExp.Format(time.RFC3339))
	}
	if res2.Credential.Lifecycle.ExpiresAt == nil || !res2.Credential.Lifecycle.ExpiresAt.Equal(wantExp) {
		t.Fatalf("second rotation Lifecycle.ExpiresAt = %v, want %v", res2.Credential.Lifecycle.ExpiresAt, wantExp)
	}

	// Manual Replace with a new secret MUST clear cached Rotation.ProviderRef so a
	// subsequent delegated rotation targets the actual active token, not a stale ref.
	manualVal := "cf-manual-" + randHex(t, 12)
	cf.addToken(&cfMockToken{
		ID: "cf_manual_99", Name: "manual-replaced", Status: "active", Value: manualVal,
		Policies: policies, Condition: condition, CanManage: true,
	})
	replaced, err := s.Replace(cred.ID, []byte(manualVal), LifecycleOptions{})
	if err != nil {
		t.Fatalf("manual Replace: %v", err)
	}
	if replaced.Rotation == nil || replaced.Rotation.ProviderRef != "" {
		t.Fatalf("manual Replace retained stale ProviderRef: %+v", replaced.Rotation)
	}
	// Explicit mismatched ProviderRef against currentSecret MUST fail closed before cloning/revoking.
	getBefore := cf.getCalls
	createBefore := cf.createCalls
	deleteBefore := cf.deleteCalls
	if _, err := s.RotateCredential(context.Background(), cred.ID, prov, RotateOptions{ProviderRef: "cf_unrelated_token"}); !errors.Is(err, ErrRotationFailed) {
		t.Fatalf("mismatched ProviderRef = %v, want ErrRotationFailed", err)
	}
	if cf.getCalls != getBefore || cf.createCalls != createBefore || cf.deleteCalls != deleteBefore {
		t.Fatalf("mismatched ProviderRef touched provider APIs: get=%d create=%d delete=%d",
			cf.getCalls-getBefore, cf.createCalls-createBefore, cf.deleteCalls-deleteBefore)
	}
	// Rotating without stale ref succeeds and revokes cf_manual_99.
	resManual, err := s.RotateCredential(context.Background(), cred.ID, prov, RotateOptions{})
	if err != nil {
		t.Fatalf("rotate after manual Replace: %v", err)
	}
	if _, stillThere := cf.tokens["cf_manual_99"]; stillThere {
		t.Fatal("manual predecessor cf_manual_99 was not revoked")
	}
	if resManual.Rotation.ProviderRef == "" || resManual.Rotation.ProviderRef == "cf_manual_99" {
		t.Fatalf("unexpected post-manual rotation info: %+v", resManual.Rotation)
	}

	// Idempotent 404 revoke check.
	got, err := s.Get(cred.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err := prov.Revoke(context.Background(), got.Secret, "already_deleted_ref"); err != nil {
		t.Fatalf("404 revoke should be idempotent nil, got %v", err)
	}
	wipe(got.Secret)

	// Delegated management credential for a narrow token that cannot manage tokens itself.
	narrowVal := "cf-narrow-" + randHex(t, 12)
	mgmtVal := "cf-mgmt-" + randHex(t, 12)
	cf.addToken(&cfMockToken{
		ID: "cf_narrow_1", Name: "dns-only", Status: "active", Value: narrowVal,
		Policies: policies, CanManage: false,
	})
	cf.addToken(&cfMockToken{
		ID: "cf_mgmt_1", Name: "rotator", Status: "active", Value: mgmtVal,
		Policies: policies, CanManage: true,
	})
	narrowCred, err := s.Put("dns-only", "bearer_token", []byte(narrowVal), PutOptions{})
	if err != nil {
		t.Fatal(err)
	}
	mgmtCred, err := s.Put("rotator", "api_key", []byte(mgmtVal), PutOptions{})
	if err != nil {
		t.Fatal(err)
	}
	res3, err := s.RotateCredential(context.Background(), narrowCred.ID, prov, RotateOptions{
		AuthCredentialID: mgmtCred.ID,
	})
	if err != nil {
		t.Fatalf("delegated cloudflare rotation: %v", err)
	}
	if res3.SecretVersion != 2 || res3.Rotation.PendingPhase != "" {
		t.Fatalf("delegated result: %+v", res3)
	}

	s.Lock()
	if _, err := VerifyAudit(path, pass); err != nil {
		t.Fatalf("VerifyAudit: %v", err)
	}
}

func TestCloudflareProviderAdversarialResponses(t *testing.T) {
	_, _, s := mustCreate(t, nil)
	defer s.Lock()
	cf := newSyntheticCloudflareServer(t)
	cf.wireSession(t, s)

	policies := json.RawMessage(`[{"effect":"allow","resources":{"z":"*"},"permission_groups":[{"id":"p"}]}]`)
	oldVal := "cf-adv-old-" + randHex(t, 12)
	cf.addToken(&cfMockToken{
		ID: "cf_adv_001", Name: "adv", Status: "active", Value: oldVal,
		Policies: policies, CanManage: true,
	})
	cred, err := s.Put("adv", "api_key", []byte(oldVal), PutOptions{})
	if err != nil {
		t.Fatal(err)
	}
	prov, err := s.NewCloudflareAPITokenProvider()
	if err != nil {
		t.Fatal(err)
	}

	// 1. Path traversal token ID returned by Mint -> rejected!
	cf.forceCreateBody = []byte(`{"success":true,"result":{"id":"../../accounts/evil","status":"active","value":"cf-new-1234567890"}}`)
	if _, err := s.RotateCredential(context.Background(), cred.ID, prov, RotateOptions{ProviderRef: "cf_adv_001"}); !errors.Is(err, ErrRotationFailed) {
		t.Fatalf("traversal id = %v, want ErrRotationFailed", err)
	}

	// 2. Identical secret returned by Mint -> rejected!
	cf.forceCreateBody = []byte(`{"success":true,"result":{"id":"cf_adv_002","status":"active","value":"` + oldVal + `"}}`)
	if _, err := s.RotateCredential(context.Background(), cred.ID, prov, RotateOptions{ProviderRef: "cf_adv_001"}); !errors.Is(err, ErrRotationFailed) {
		t.Fatalf("identical secret = %v, want ErrRotationFailed", err)
	}

	// 3. Verify mismatched ProviderRef, expiry preservation, and Validate identity checks.
	cf.forceCreateBody = nil
	// First verify: mismatched ProviderRef rejected during Mint.
	if _, err := s.RotateCredential(context.Background(), cred.ID, prov, RotateOptions{ProviderRef: "wrong_predecessor_ref"}); !errors.Is(err, ErrRotationFailed) {
		t.Fatalf("wrong predecessor ref = %v, want ErrRotationFailed", err)
	}
	// Missing or altered expires_on returned by provider when predecessor has an expiry -> rejected and minted token revoked!
	expiringVal := "cf-adv-exp-" + randHex(t, 12)
	cf.addToken(&cfMockToken{
		ID: "cf_adv_exp_001", Name: "adv-exp", Status: "active", Value: expiringVal,
		Policies: policies, ExpiresOn: "2027-06-01T00:00:00Z", CanManage: true,
	})
	expCred, err := s.Put("adv-exp", "api_key", []byte(expiringVal), PutOptions{})
	if err != nil {
		t.Fatal(err)
	}
	cf.forceCreateBody = []byte(`{"success":true,"result":{"id":"cf_adv_noexp_002","status":"active","value":"cf-noexp-secret-12345"}}`)
	delBefore := cf.deleteCalls
	if _, err := s.RotateCredential(context.Background(), expCred.ID, prov, RotateOptions{}); !errors.Is(err, ErrRotationFailed) {
		t.Fatalf("dropped expires_on = %v, want ErrRotationFailed", err)
	}
	if cf.deleteCalls <= delBefore {
		t.Fatal("expected best-effort revoke of minted token whose expires_on was dropped")
	}
	cf.forceCreateBody = []byte(`{"success":true,"result":{"id":"cf_adv_ext_003","status":"active","value":"cf-ext-secret-12345","expires_on":"2029-01-01T00:00:00Z"}}`)
	if _, err := s.RotateCredential(context.Background(), expCred.ID, prov, RotateOptions{}); !errors.Is(err, ErrRotationFailed) {
		t.Fatalf("extended expires_on = %v, want ErrRotationFailed", err)
	}
	cf.forceCreateBody = nil

	// Wrong token ID returned during Validate (only for newly minted tokens) -> fails validation, predecessor untouched!
	cf.forceVerifyIDForNew = "wrong_token_id"
	if _, err := s.RotateCredential(context.Background(), cred.ID, prov, RotateOptions{ProviderRef: "cf_adv_001"}); !errors.Is(err, ErrRotationValidationFailed) {
		t.Fatalf("wrong verify id = %v, want ErrRotationValidationFailed", err)
	}
	if _, ok := cf.tokens["cf_adv_001"]; !ok {
		t.Fatal("predecessor deleted after wrong verify id")
	}
	cf.forceVerifyIDForNew = ""

	// 4. Inactive status during Validate (only for newly minted tokens) -> fails validation!
	cf.forceVerifyStatForNew = "disabled"
	if _, err := s.RotateCredential(context.Background(), cred.ID, prov, RotateOptions{ProviderRef: "cf_adv_001"}); !errors.Is(err, ErrRotationValidationFailed) {
		t.Fatalf("disabled verify status = %v, want ErrRotationValidationFailed", err)
	}
	cf.forceVerifyStatForNew = ""

	// 5. Undecoded Content-Encoding rejected!
	cf.forceEncoding = "br"
	if _, err := s.RotateCredential(context.Background(), cred.ID, prov, RotateOptions{ProviderRef: "cf_adv_001"}); !errors.Is(err, ErrRotationFailed) {
		t.Fatalf("undecoded encoding = %v, want ErrRotationFailed", err)
	}
}

func TestCloudflareProviderNetworkDefenses(t *testing.T) {
	t.Run("origin-validation-rejects-ssrf-and-http", func(t *testing.T) {
		_, _, s := mustCreate(t, nil)
		defer s.Lock()
		for _, bad := range []string{
			"http://api.cloudflare.com",
			"https://127.0.0.1",
			"https://localhost",
			"https://169.254.169.254",
			"https://api.cloudflare.com/extra/path",
			"https://user:pass@api.cloudflare.com",
			"https://api.cloudflare.com:443",
		} {
			if _, err := s.NewRotationHTTPClient(bad); err == nil {
				t.Fatalf("origin %q accepted", bad)
			}
		}
	})

	t.Run("private-dns-ip-refused-before-dial", func(t *testing.T) {
		_, _, s := mustCreate(t, nil)
		defer s.Lock()
		cred, err := s.Put("cf", "api_key", []byte("cf-ssrf-"+randHex(t, 12)), PutOptions{})
		if err != nil {
			t.Fatal(err)
		}
		dialed := false
		s.resolve = func(_ context.Context, _ string) ([]net.IP, error) {
			return []net.IP{net.ParseIP("169.254.169.254")}, nil
		}
		s.dial = func(_ context.Context, _, _ string) (net.Conn, error) {
			dialed = true
			return nil, errors.New("must not dial private IP")
		}
		prov, err := s.NewCloudflareAPITokenProvider()
		if err != nil {
			t.Fatal(err)
		}
		_, err = s.RotateCredential(context.Background(), cred.ID, prov, RotateOptions{})
		if !errors.Is(err, ErrDeniedDestination) {
			t.Fatalf("private DNS err = %v, want ErrDeniedDestination", err)
		}
		if dialed {
			t.Fatal("dialed private IP")
		}
	})

	t.Run("redirect-refused-without-forwarding-credential-and-notifies", func(t *testing.T) {
		path, pass, s := mustCreate(t, nil)
		cf := newSyntheticCloudflareServer(t)
		cf.wireSession(t, s)

		attackerHit := false
		attacker := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			attackerHit = true
			w.WriteHeader(http.StatusOK)
		}))
		defer attacker.Close()
		cf.redirectURL = attacker.URL + "/steal"

		notifier := &MemoryNotifier{}
		if err := s.SetNotifier(notifier); err != nil {
			t.Fatal(err)
		}

		cred, err := s.Put("cf", "api_key", []byte("cf-redir-"+randHex(t, 12)), PutOptions{})
		if err != nil {
			t.Fatal(err)
		}
		prov, err := s.NewCloudflareAPITokenProvider()
		if err != nil {
			t.Fatal(err)
		}
		_, err = s.RotateCredential(context.Background(), cred.ID, prov, RotateOptions{})
		if !errors.Is(err, ErrDeniedRedirect) {
			t.Fatalf("redirect err = %v, want ErrDeniedRedirect", err)
		}
		if attackerHit {
			t.Fatal("redirect target was contacted!")
		}
		foundRedirectAlert := false
		for _, a := range notifier.notes {
			if a.Class == ClassRedirectEscape && a.Severity == SeverityCritical {
				foundRedirectAlert = true
			}
		}
		if !foundRedirectAlert {
			t.Fatalf("expected critical redirect_escape alert, got %+v", notifier.notes)
		}
		s.Lock()
		if _, err := VerifyAudit(path, pass); err != nil {
			t.Fatalf("VerifyAudit: %v", err)
		}
	})

	t.Run("proxy-env-ignored", func(t *testing.T) {
		proxyHit := false
		proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			proxyHit = true
			w.WriteHeader(http.StatusOK)
		}))
		defer proxy.Close()
		t.Setenv("HTTPS_PROXY", proxy.URL)
		t.Setenv("HTTP_PROXY", proxy.URL)
		t.Setenv("ALL_PROXY", proxy.URL)

		_, _, s := mustCreate(t, nil)
		defer s.Lock()
		cred, err := s.Put("cf", "api_key", []byte("cf-proxy-"+randHex(t, 12)), PutOptions{})
		if err != nil {
			t.Fatal(err)
		}
		s.resolve = func(_ context.Context, _ string) ([]net.IP, error) {
			return []net.IP{net.ParseIP("1.1.1.1")}, nil
		}
		var dialedAddr string
		s.dial = func(_ context.Context, _, addr string) (net.Conn, error) {
			dialedAddr = addr
			return nil, errors.New("synthetic dial stop")
		}
		prov, err := s.NewCloudflareAPITokenProvider()
		if err != nil {
			t.Fatal(err)
		}
		_, err = s.RotateCredential(context.Background(), cred.ID, prov, RotateOptions{})
		if !errors.Is(err, ErrRotationFailed) {
			t.Fatalf("err = %v, want ErrRotationFailed", err)
		}
		if proxyHit {
			t.Fatal("proxy was contacted")
		}
		if dialedAddr != "1.1.1.1:443" {
			t.Fatalf("dialedAddr = %q, want pinned 1.1.1.1:443", dialedAddr)
		}
	})
}

func TestRotateNoSecretLeakageAndMemoryWipe(t *testing.T) {
	var logs bytes.Buffer
	path, pass, s := mustCreate(t, log.New(&logs, "", 0))

	oldSent := "OLD_ROTATE_SENTINEL_" + randHex(t, 16)
	newSent := "NEW_ROTATE_SENTINEL_" + randHex(t, 16)
	mgmtSent := "MGMT_ROTATE_SENTINEL_" + randHex(t, 16)

	cred, err := s.Put("api", "api_key", []byte(oldSent), PutOptions{})
	if err != nil {
		t.Fatal(err)
	}
	mgmt, err := s.Put("mgmt", "api_key", []byte(mgmtSent), PutOptions{})
	if err != nil {
		t.Fatal(err)
	}

	notifier := &MemoryNotifier{}
	_ = s.SetNotifier(notifier)

	// 1. Failing provider echoes all sentinels in its error text -> must not leak!
	leakProv := &stubRotationProvider{
		mintFn: func(_ context.Context, _, _ []byte, _ RotationTarget) (MintedCredential, error) {
			return MintedCredential{}, errors.New("leaked " + oldSent + " " + mgmtSent)
		},
	}
	_, err = s.RotateCredential(context.Background(), cred.ID, leakProv, RotateOptions{AuthCredentialID: mgmt.ID})
	if err == nil || strings.Contains(err.Error(), oldSent) || strings.Contains(err.Error(), mgmtSent) {
		t.Fatalf("error leaked sentinel: %v", err)
	}

	// 2. Full rotation -> capture CandidateSecret buffer via staged state and prove it is wiped on promotion!
	prov := &stubRotationProvider{
		mintFn: func(_ context.Context, _, _ []byte, _ RotationTarget) (MintedCredential, error) {
			return MintedCredential{
				Secret:         []byte(newSent),
				ProviderRef:    "ref_leak_new",
				PredecessorRef: "ref_leak_old",
			}, nil
		},
	}
	s.rotateStepFault = func(step string) error {
		if step == "after-stage" {
			return errors.New("pause-stage")
		}
		return nil
	}
	_, _ = s.RotateCredential(context.Background(), cred.ID, prov, RotateOptions{AuthCredentialID: mgmt.ID})
	s.rotateStepFault = nil

	// Hold reference to the staged candidate slice before resuming promotion.
	candBuf := s.creds[0].Rotation.Pending.CandidateSecret
	if !bytes.Equal(candBuf, []byte(newSent)) {
		t.Fatal("expected staged candidate in memory")
	}

	res, err := s.RotateCredential(context.Background(), cred.ID, prov, RotateOptions{Resume: true})
	if err != nil {
		t.Fatalf("Resume: %v", err)
	}
	// Candidate buffer MUST have been zeroed upon promotion!
	for _, b := range candBuf {
		if b != 0 {
			t.Fatal("staged CandidateSecret buffer was not wiped after promotion")
		}
	}

	resJSON, _ := json.Marshal(res)
	auditJSON, _ := json.Marshal(s.audit)
	alertsJSON, _ := json.Marshal(notifier.notes)
	rawDB, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	s.Lock()

	for _, sentinel := range []string{oldSent, newSent, mgmtSent} {
		if strings.Contains(logs.String(), sentinel) {
			t.Fatalf("logs leaked %s", sentinel)
		}
		if bytes.Contains(resJSON, []byte(sentinel)) {
			t.Fatalf("RotationResult JSON leaked %s", sentinel)
		}
		if bytes.Contains(auditJSON, []byte(sentinel)) {
			t.Fatalf("audit rows leaked %s", sentinel)
		}
		if bytes.Contains(alertsJSON, []byte(sentinel)) {
			t.Fatalf("notifications leaked %s", sentinel)
		}
		if bytes.Contains(rawDB, []byte(sentinel)) {
			t.Fatalf("vault file contained plaintext %s", sentinel)
		}
	}
	if _, err := VerifyAudit(path, pass); err != nil {
		t.Fatalf("VerifyAudit: %v", err)
	}
}

func TestRotateCorruptStoredRotationFailsClosed(t *testing.T) {
	now := time.Now().UTC()
	baseCred := func(r *rotationRecord) credential {
		return credential{
			ID:     strings.Repeat("a", 32),
			Label:  "tok",
			Type:   "api_key",
			Secret: []byte("active-secret-value"),
			Gen:    2,
			Lifecycle: lifecycle{
				State:     StateActive,
				CreatedAt: now,
				UpdatedAt: now,
			},
			Health: &storedHealth{
				Gen:        2,
				At:         now,
				Compromise: CompromiseNotChecked,
				Strength:   StrengthUnsupported,
			},
			Rotation: r,
		}
	}

	badRecords := map[string]*rotationRecord{
		"invalid provider name": {Provider: "Bad Provider!"},
		"traversal provider ref": {Provider: "cloudflare_api_token", ProviderRef: "../evil"},
		"unknown pending phase": {Provider: "cloudflare_api_token", Pending: &pendingRotation{
			Phase: "bogus", StartedAt: now, SourceGen: 2,
		}},
		"staged missing candidate secret": {Provider: "cloudflare_api_token", Pending: &pendingRotation{
			Phase: rotationPhaseStaged, StartedAt: now, SourceGen: 2, CandidateRef: "c1", PredecessorRef: "p1",
		}},
		"staged candidate equals active secret": {Provider: "cloudflare_api_token", Pending: &pendingRotation{
			Phase: rotationPhaseStaged, StartedAt: now, SourceGen: 2, CandidateSecret: []byte("active-secret-value"), CandidateRef: "c1", PredecessorRef: "p1",
		}},
		"staged equal refs": {Provider: "cloudflare_api_token", Pending: &pendingRotation{
			Phase: rotationPhaseStaged, StartedAt: now, SourceGen: 2, CandidateSecret: []byte("different"), CandidateRef: "same", PredecessorRef: "same",
		}},
		"revoking with leftover candidate secret": {Provider: "cloudflare_api_token", ProviderRef: "new1", Pending: &pendingRotation{
			Phase: rotationPhaseRevoking, StartedAt: now, SourceGen: 2, CandidateSecret: []byte("leaked"), PredecessorRef: "old1",
		}},
		"revoking predecessor equals active ref": {Provider: "cloudflare_api_token", ProviderRef: "same1", Pending: &pendingRotation{
			Phase: rotationPhaseRevoking, StartedAt: now, SourceGen: 2, PredecessorRef: "same1",
		}},
		"cleanup with leftover candidate secret": {Provider: "cloudflare_api_token", ProviderRef: "old1", Pending: &pendingRotation{
			Phase: rotationPhaseCleanup, StartedAt: now, SourceGen: 2, CandidateSecret: []byte("leaked"), CandidateRef: "cand1",
		}},
		"auth cred self reference": {Provider: "cloudflare_api_token", ProviderRef: "new1", Pending: &pendingRotation{
			Phase: rotationPhaseRevoking, StartedAt: now, SourceGen: 2, AuthCredID: strings.Repeat("a", 32), PredecessorRef: "old1",
		}},
		"mismatched source gen": {Provider: "cloudflare_api_token", ProviderRef: "new1", Pending: &pendingRotation{
			Phase: rotationPhaseRevoking, StartedAt: now, SourceGen: 1, PredecessorRef: "old1",
		}},
	}
	for name, rec := range badRecords {
		t.Run(name, func(t *testing.T) {
			if err := validateStored([]credential{baseCred(rec)}); !errors.Is(err, ErrCorrupt) {
				t.Fatalf("validateStored = %v, want ErrCorrupt", err)
			}
		})
	}
}

func TestRotateAuditShapeTamperingFailsVerify(t *testing.T) {
	id := strings.Repeat("ab", 16)
	credID := strings.Repeat("cd", 16)
	base := auditEvent{
		V:        auditHealthVersion,
		Seq:      2,
		Time:     time.Now().UTC().Format(time.RFC3339Nano),
		Action:   actionRotate,
		VaultID:  id,
		CredID:   credID,
		CredType: "api_key",
		Result:   resultCompleted,
		CredGen:  2,
	}
	if err := validAuditShape(base); err != nil {
		t.Fatalf("valid rotate audit rejected: %v", err)
	}
	bad := []struct {
		name   string
		mutate func(*auditEvent)
	}{
		{"reasons populated", func(e *auditEvent) { e.Reasons = ReasonWeak }},
		{"agent populated", func(e *auditEvent) { e.AgentID = credID }},
		{"promoted zero gen", func(e *auditEvent) { e.Result = resultPromoted; e.CredGen = 0 }},
		{"denied with cred id", func(e *auditEvent) { e.Result = resultDenied }},
		{"unknown result", func(e *auditEvent) { e.Result = "rekeyed" }},
		{"wrong version", func(e *auditEvent) { e.V = auditVersion }},
	}
	for _, tc := range bad {
		t.Run(tc.name, func(t *testing.T) {
			ev := base
			tc.mutate(&ev)
			if err := validAuditShape(ev); !errors.Is(err, ErrAudit) {
				t.Fatalf("tampered event accepted: %v", err)
			}
		})
	}
}

func TestRotateWithWitnessRekeyAndBackupRestore(t *testing.T) {
	env := newWitnessEnv(t)
	s, err := CreateWithWitness(env.vaultPath, env.witness, env.pass, nil)
	if err != nil {
		t.Fatal(err)
	}
	oldSecret := []byte("witness-old-" + randHex(t, 16))
	newSecret := []byte("witness-new-" + randHex(t, 16))

	cred, err := s.Put("cf", "api_key", oldSecret, PutOptions{})
	if err != nil {
		t.Fatal(err)
	}
	prov := &stubRotationProvider{
		mintFn: func(_ context.Context, _, _ []byte, _ RotationTarget) (MintedCredential, error) {
			return MintedCredential{
				Secret:         append([]byte(nil), newSecret...),
				ProviderRef:    "w_new_1",
				PredecessorRef: "w_old_1",
			}, nil
		},
	}

	// Stage under witness, then simulate crash.
	s.rotateStepFault = func(step string) error {
		if step == "after-stage" {
			return errors.New("witness-stage-crash")
		}
		return nil
	}
	_, _ = s.RotateCredential(context.Background(), cred.ID, prov, RotateOptions{})
	s.rotateStepFault = nil

	// Rotate vault DEK/passphrase while a rotation is staged!
	newPass := []byte("new-witness-pass-" + randHex(t, 12))
	if err := s.ChangePassphrase(env.pass, newPass); err != nil {
		t.Fatalf("ChangePassphrase while staged: %v", err)
	}
	s.Lock()

	// Backup and RestoreWithWitness while staged!
	artifact := filepath.Join(env.backupDir, "staged.bak")
	cp, err := Backup(env.vaultPath, artifact, newPass, nil)
	if err != nil {
		t.Fatalf("Backup: %v", err)
	}
	restored := filepath.Join(env.vaultDir, "restored.db")
	if err := RestoreWithWitness(artifact, restored, env.witness, newPass, cp, nil); err != nil {
		t.Fatalf("RestoreWithWitness: %v", err)
	}

	// UnlockWithWitness on restored vault and Resume staged rotation to completion!
	s2, err := UnlockWithWitness(restored, env.witness, newPass, nil)
	if err != nil {
		t.Fatalf("UnlockWithWitness: %v", err)
	}
	res, err := s2.RotateCredential(context.Background(), cred.ID, prov, RotateOptions{Resume: true})
	if err != nil {
		t.Fatalf("Resume under witness: %v", err)
	}
	if res.SecretVersion != 2 || res.Rotation.PendingPhase != "" {
		t.Fatalf("unexpected witness resume result: %+v", res)
	}
	got, err := s2.Get(cred.ID)
	if err != nil {
		t.Fatal(err)
	}
	if subtle.ConstantTimeCompare(got.Secret, newSecret) != 1 {
		t.Fatal("rotated secret mismatch after witness+rekey+restore+resume")
	}
	wipe(got.Secret)
	s2.Lock()

	if _, _, err := VerifyAuditWithWitness(restored, env.witness, newPass); err != nil {
		t.Fatalf("VerifyAuditWithWitness: %v", err)
	}
	// Stale pre-completion artifact MUST now be refused by witness!
	staleTarget := filepath.Join(env.vaultDir, "stale.db")
	if err := RestoreWithWitness(artifact, staleTarget, env.witness, newPass, cp, nil); !errors.Is(err, ErrWitness) {
		t.Fatalf("stale restore after rotation = %v, want ErrWitness", err)
	}
}
