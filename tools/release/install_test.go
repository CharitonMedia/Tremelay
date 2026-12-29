// Package release holds the check for `go install` of the published command.
package release

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// `go install github.com/CharitonMedia/Tremelay/cmd/tremelay@REF` resolves the
// module from its import path and fetches it from the proxy. It therefore fails
// if the module path stops matching the GitHub path, if go.mod carries a replace
// directive, or if the command package moves. None of that is caught by a local
// build, so assert it here.
func TestGoInstallPathPreconditions(t *testing.T) {
	const wantModule = "module github.com/CharitonMedia/Tremelay"

	root := filepath.Join("..", "..")
	data, err := os.ReadFile(filepath.Join(root, "go.mod"))
	if err != nil {
		t.Fatalf("read application go.mod: %v", err)
	}
	lines := strings.Split(string(data), "\n")
	if got := strings.TrimSpace(lines[0]); got != wantModule {
		t.Errorf("go.mod module path %q, want %q: go install resolves the module from its import path", got, wantModule)
	}
	for i, line := range lines {
		if f := strings.Fields(line); len(f) > 0 && f[0] == "replace" {
			t.Errorf("go.mod:%d has a replace directive (%q); go install ignores it and the install fails", i+1, strings.TrimSpace(line))
		}
	}
	if _, err := os.Stat(filepath.Join(root, "cmd", "tremelay", "main.go")); err != nil {
		t.Errorf("cmd/tremelay/main.go: %v", err)
	}
}

func TestREADMEChecksumVerifyOneLiner(t *testing.T) {
	root := filepath.Join("..", "..")
	data, err := os.ReadFile(filepath.Join(root, "README.md"))
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	for _, want := range []string{
		"SHA256SUMS | sha256sum -c -",
		"shasum -a 256 -c -",
		"gh attestation verify FILE --repo CharitonMedia/Tremelay --signer-workflow CharitonMedia/Tremelay/.github/workflows/release.yml",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("README.md missing release verification command %q (ADR 0027 / ADR 0031)", want)
		}
	}
}

func TestReleaseWorkflowGateAndProvenanceInvariants(t *testing.T) {
	root := filepath.Join("..", "..")
	ciBytes, err := os.ReadFile(filepath.Join(root, ".github", "workflows", "ci.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(ciBytes), "workflow_call:") {
		t.Errorf(".github/workflows/ci.yml must allow workflow_call so release.yml reuses complete CI")
	}

	relBytes, err := os.ReadFile(filepath.Join(root, ".github", "workflows", "release.yml"))
	if err != nil {
		t.Fatal(err)
	}
	rel := strings.ReplaceAll(string(relBytes), "\r\n", "\n")

	if strings.Contains(rel, "contents: write") {
		t.Errorf("release.yml must keep contents read-only (ADR 0027 / ADR 0031)")
	}
	beforeArtifacts, afterArtifacts, ok := strings.Cut(rel, "\n  artifacts:\n")
	if !ok {
		t.Fatalf("release.yml missing artifacts job")
	}
	for _, forbidden := range []string{"id-token: write", "attestations: write"} {
		if strings.Contains(beforeArtifacts, forbidden) {
			t.Errorf("release.yml must grant %q only to the artifacts job", forbidden)
		}
		if !strings.Contains(afterArtifacts, forbidden) {
			t.Errorf("release.yml artifacts job missing %q", forbidden)
		}
	}
	for _, want := range []string{
		"uses: ./.github/workflows/ci.yml",
		"needs: security-gate",
		"dist/release/*.tar.gz",
		"dist/release/*.zip",
		"dist/release/*.mcpb",
		"dist/release/*.cdx.json",
		"dist/release/SHA256SUMS",
	} {
		if !strings.Contains(rel, want) {
			t.Errorf("release.yml missing required gate/provenance line %q", want)
		}
	}
	pinRe := regexp.MustCompile(`uses:\s+actions/attest-build-provenance@[0-9a-f]{40}\b`)
	if !pinRe.MatchString(afterArtifacts) {
		t.Errorf("release.yml must pin actions/attest-build-provenance to a full 40-hex commit SHA")
	}
}
