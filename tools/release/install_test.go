// Package release holds release packaging, install-path, workflow, and
// provenance-bundle verification tests.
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

func TestREADMEAndSecurityDocsReleaseVerification(t *testing.T) {
	root := filepath.Join("..", "..")
	readmeBytes, err := os.ReadFile(filepath.Join(root, "README.md"))
	if err != nil {
		t.Fatal(err)
	}
	readme := string(readmeBytes)
	for _, want := range []string{
		"SHA256SUMS | sha256sum -c -",
		"shasum -a 256 -c -",
		"gh attestation verify FILE",
		"--repo CharitonMedia/Tremelay",
		"--signer-workflow CharitonMedia/Tremelay/.github/workflows/release.yml",
		"--source-ref refs/tags/<version>",
		"--deny-self-hosted-runners",
		"--bundle tremelay_<version>.sigstore.json",
		"cosign verify-blob-attestation FILE",
		"--new-bundle-format",
		"--certificate-identity \"https://github.com/CharitonMedia/Tremelay/.github/workflows/release.yml@refs/tags/<version>\"",
		"--certificate-oidc-issuer \"https://token.actions.githubusercontent.com\"",
	} {
		if !strings.Contains(readme, want) {
			t.Errorf("README.md missing release verification requirement %q (ADR 0027 / ADR 0031)", want)
		}
	}
	if strings.Contains(readme, "no signed releases") {
		t.Errorf("README.md still claims no signed releases")
	}

	secBytes, err := os.ReadFile(filepath.Join(root, "SECURITY.md"))
	if err != nil {
		t.Fatal(err)
	}
	sec := string(secBytes)
	if strings.Contains(sec, "checksummed but not signed") {
		t.Errorf("SECURITY.md still claims releases are checksummed but not signed")
	}
	if !strings.Contains(sec, "ADR 0031") {
		t.Errorf("SECURITY.md must reference ADR 0031 for signed release provenance")
	}

	tmBytes, err := os.ReadFile(filepath.Join(root, "THREAT_MODEL.md"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(tmBytes), "## Signed release provenance limits") {
		t.Errorf("THREAT_MODEL.md missing Signed release provenance limits section")
	}

	adrBytes, err := os.ReadFile(filepath.Join(root, "docs", "adr", "0031-release-provenance.md"))
	if err != nil {
		t.Fatal(err)
	}
	adr := string(adrBytes)
	for _, want := range []string{
		"Status: Accepted",
		"ADR 0027",
		"Alternatives considered",
		"tremelay_<version>.sigstore.json",
		"dist/release/server.json",
		"GHSA-fx35-mq7g-6g98",
	} {
		if !strings.Contains(adr, want) {
			t.Errorf("docs/adr/0031-release-provenance.md missing %q", want)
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

	for _, forbidden := range []string{"contents: write", "gh release create", "gh release upload", "git push"} {
		if strings.Contains(rel, forbidden) {
			t.Errorf("release.yml must not contain %q (ADR 0027 / ADR 0031)", forbidden)
		}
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
		"id: attest",
		"dist/release/*.tar.gz",
		"dist/release/*.zip",
		"dist/release/*.mcpb",
		"dist/release/*.cdx.json",
		"dist/release/SHA256SUMS",
		"dist/release/server.json",
		"steps.attest.outputs.bundle-path",
		"tremelay_${TREMELAY_VERSION}.sigstore.json",
		"./cmd/verify-release-bundle",
		"gh attestation verify",
		"--deny-self-hosted-runners",
		"refs/tags/v0.0.0-wrong",
		"example/unauthorized",
		"GITHUB_TOKEN: \"\"",
	} {
		if !strings.Contains(rel, want) {
			t.Errorf("release.yml missing required gate/provenance/verification line %q", want)
		}
	}

	// Self-verification must run before artifact upload so broken bundles are never uploaded.
	verifyIdx := strings.Index(afterArtifacts, "Self-verify Sigstore bundle")
	uploadIdx := strings.Index(afterArtifacts, "actions/upload-artifact@")
	if verifyIdx < 0 || uploadIdx < 0 || verifyIdx > uploadIdx {
		t.Errorf("release.yml must run Sigstore self-verification before upload-artifact (verifyIdx=%d uploadIdx=%d)", verifyIdx, uploadIdx)
	}

	// Every external GitHub Action in release.yml must be pinned to a full 40-hex commit SHA.
	usesRe := regexp.MustCompile(`(?m)^\s*-?\s*uses:\s+(\S+)`)
	shaPinRe := regexp.MustCompile(`@[0-9a-f]{40}$`)
	for _, m := range usesRe.FindAllStringSubmatch(rel, -1) {
		ref := m[1]
		if strings.HasPrefix(ref, "./") {
			continue
		}
		if !shaPinRe.MatchString(ref) {
			t.Errorf("release.yml external action %q must be pinned to a full 40-hex commit SHA", ref)
		}
	}
}
