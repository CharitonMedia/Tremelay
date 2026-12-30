package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/CharitonMedia/Tremelay/internal/vault"
)

type cliStubProvider struct {
	name        string
	newSecret   []byte
	candRef     string
	predRef     string
	failVal     bool
	failRevoke  bool
	mintCalls   int
	revokedRefs []string
}

func (p *cliStubProvider) Name() string { return p.name }
func (p *cliStubProvider) SupportsType(typ string) bool {
	return typ == "api_key" || typ == "bearer_token"
}
func (p *cliStubProvider) Mint(_ context.Context, _, _ []byte, _ vault.RotationTarget) (vault.MintedCredential, error) {
	p.mintCalls++
	return vault.MintedCredential{
		Secret:         append([]byte(nil), p.newSecret...),
		ProviderRef:    p.candRef,
		PredecessorRef: p.predRef,
	}, nil
}
func (p *cliStubProvider) Validate(_ context.Context, _ []byte, _ string) error {
	if p.failVal {
		return errors.New("synthetic validation fail")
	}
	return nil
}
func (p *cliStubProvider) Revoke(_ context.Context, _ []byte, ref string) error {
	p.revokedRefs = append(p.revokedRefs, ref)
	if p.failRevoke {
		return errors.New("synthetic revoke fail")
	}
	return nil
}

func TestCLICredentialRotateEndToEndAndRecovery(t *testing.T) {
	root := canonicalTestRoot(t)
	dir := filepath.Join(root, "vault")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	vaultPath := filepath.Join(dir, "vault.db")
	witnessDir := filepath.Join(root, "witness-custody")
	if err := vault.CreateWitnessDir(witnessDir); err != nil {
		t.Fatal(err)
	}
	witnessPath := filepath.Join(witnessDir, "vault.witness")
	pass := "cli-rotate-pass-" + randHex(t, 10)
	env := envGet(map[string]string{
		"TREMELAY_PASSPHRASE": pass,
		"TREMELAY_WITNESS":    witnessPath,
	})

	runCLI := func(args ...string) (int, string, string) {
		var stdout, stderr bytes.Buffer
		code := run(args, env, strings.NewReader(""), &stdout, &stderr)
		return code, stdout.String(), stderr.String()
	}

	if code, _, errOut := runCLI("vault", "create", "--path", vaultPath); code != 0 {
		t.Fatalf("vault create: code=%d stderr=%q", code, errOut)
	}

	oldSecret := "OLD_CLI_SECRET_" + randHex(t, 16)
	newSecret := "NEW_CLI_SECRET_" + randHex(t, 16)
	secFile := filepath.Join(dir, "secret.txt")
	if err := os.WriteFile(secFile, []byte(oldSecret), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, errOut := runCLI("credential", "put", "--path", vaultPath, "--label", "cf-api", "--type", "api_key", "--secret-file", secFile)
	if code != 0 {
		t.Fatalf("credential put: code=%d stderr=%q", code, errOut)
	}
	credID := strings.TrimSpace(out)

	stub := &cliStubProvider{
		name:       vault.ProviderCloudflareAPIToken,
		newSecret:  []byte(newSecret),
		candRef:    "cf_cli_new_1",
		predRef:    "cf_cli_old_1",
		failRevoke: true, // First run promotes new secret, fails predecessor revoke -> leaves revoking pending.
	}
	origFactory := newCLIRotationProvider
	newCLIRotationProvider = func(_ *vault.Session, name string) (vault.RotationProvider, error) {
		if name != stub.name {
			return nil, vault.ErrInvalid
		}
		return stub, nil
	}
	t.Cleanup(func() { newCLIRotationProvider = origFactory })

	// 1. Rotate: promotes validated secret, fails predecessor revoke.
	code, out, errOut = runCLI("credential", "rotate", "--path", vaultPath, "--id", credID, "--provider", vault.ProviderCloudflareAPIToken)
	if code == 0 {
		t.Fatalf("expected non-zero exit when revoke fails, stdout=%q", out)
	}
	if strings.Contains(out+errOut, oldSecret) || strings.Contains(out+errOut, newSecret) {
		t.Fatalf("rotate output leaked secret: stdout=%q stderr=%q", out, errOut)
	}

	// 2. --status shows revoking phase without leaking secrets.
	code, out, errOut = runCLI("credential", "rotate", "--path", vaultPath, "--id", credID, "--status")
	if code != 0 {
		t.Fatalf("rotate --status: code=%d stderr=%q", code, errOut)
	}
	var info vault.RotationInfo
	if err := json.Unmarshal([]byte(out), &info); err != nil {
		t.Fatalf("parse status JSON %q: %v", out, err)
	}
	if info.PendingPhase != "revoking" || info.PendingRef != "cf_cli_old_1" {
		t.Fatalf("unexpected status: %+v", info)
	}

	// 3. credential list includes secret-free rotation metadata.
	code, out, errOut = runCLI("credential", "list", "--path", vaultPath)
	if code != 0 {
		t.Fatalf("credential list: code=%d stderr=%q", code, errOut)
	}
	if strings.Contains(out, oldSecret) || strings.Contains(out, newSecret) {
		t.Fatalf("credential list leaked secret")
	}
	if !strings.Contains(out, `"pending_phase":"revoking"`) {
		t.Fatalf("credential list missing rotation metadata: %q", out)
	}

	// 4. --abort in revoking phase fails closed.
	code, _, _ = runCLI("credential", "rotate", "--path", vaultPath, "--id", credID, "--abort")
	if code == 0 {
		t.Fatal("expected --abort in revoking phase to fail")
	}

	// 5. --resume (with --provider omitted, auto-resolved from pending state!) finishes revocation.
	stub.failRevoke = false
	code, out, errOut = runCLI("credential", "rotate", "--path", vaultPath, "--id", credID, "--resume")
	if code != 0 {
		t.Fatalf("rotate --resume: code=%d stderr=%q", code, errOut)
	}
	if strings.Contains(out+errOut, oldSecret) || strings.Contains(out+errOut, newSecret) {
		t.Fatalf("resume output leaked secret")
	}
	var rotOut rotateOutput
	if err := json.Unmarshal([]byte(out), &rotOut); err != nil {
		t.Fatalf("parse rotateOutput %q: %v", out, err)
	}
	if rotOut.SecretVersion != 2 || rotOut.Rotation.PendingPhase != "" || rotOut.Rotation.ProviderRef != "cf_cli_new_1" {
		t.Fatalf("unexpected rotateOutput: %+v", rotOut)
	}
	if stub.mintCalls != 1 {
		t.Fatalf("mintCalls = %d, want 1 (resume must not re-mint)", stub.mintCalls)
	}

	// 6. credential get confirms new secret is active.
	code, out, errOut = runCLI("credential", "get", "--path", vaultPath, "--id", credID)
	if code != 0 || out != newSecret {
		t.Fatalf("credential get after rotate: code=%d match=%v stderr=%q", code, out == newSecret, errOut)
	}

	// 7. Validation failure + cleanup failure -> --abandon clears pending while preserving active secret.
	stub.newSecret = []byte("BAD_CLI_SECRET_" + randHex(t, 12))
	stub.candRef = "cf_cli_bad_2"
	stub.predRef = "cf_cli_new_1"
	stub.failVal = true
	stub.failRevoke = true
	code, _, _ = runCLI("credential", "rotate", "--path", vaultPath, "--id", credID, "--provider", vault.ProviderCloudflareAPIToken)
	if code == 0 {
		t.Fatal("expected validation failure exit")
	}
	code, out, errOut = runCLI("credential", "rotate", "--path", vaultPath, "--id", credID, "--abandon")
	if code != 0 {
		t.Fatalf("rotate --abandon: code=%d stderr=%q", code, errOut)
	}
	if strings.Contains(out+errOut, newSecret) || strings.Contains(out+errOut, string(stub.newSecret)) {
		t.Fatal("abandon leaked secret")
	}

	// 8. Mutually exclusive mode flags refused.
	code, _, _ = runCLI("credential", "rotate", "--path", vaultPath, "--id", credID, "--resume", "--abort")
	if code == 0 {
		t.Fatal("expected conflicting mode flags to fail")
	}

	// 9. audit verify passes with witness!
	code, _, errOut = runCLI("audit", "verify", "--path", vaultPath)
	if code != 0 {
		t.Fatalf("audit verify: code=%d stderr=%q", code, errOut)
	}
}
