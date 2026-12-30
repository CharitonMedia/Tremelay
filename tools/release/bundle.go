package release

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"
)

const (
	// SigstoreBundleV03MediaType is the standardized Sigstore v0.3 bundle media type
	// emitted by actions/attest-build-provenance. Legacy bundles are rejected.
	SigstoreBundleV03MediaType = "application/vnd.dev.sigstore.bundle.v0.3+json"
	inTotoPayloadType          = "application/vnd.in-toto+json"
	inTotoStatementV1Type      = "https://in-toto.io/Statement/v1"
	slsaProvenanceV1Type       = "https://slsa.dev/provenance/v1"
	githubOIDCIssuer           = "https://token.actions.githubusercontent.com"
	maxBundleBytes             = 1 << 20 // 1 MiB (real bundles are ~17 KiB)
)

// Fulcio X.509 v2 certificate extension OIDs (UTF8String encoded).
var (
	oidFulcioIssuerV2          = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 8}
	oidFulcioBuildSignerURI    = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 9}
	oidFulcioBuildSignerDigest = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 10}
	oidFulcioRunnerEnvironment = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 11}
	oidFulcioSourceRepoURI     = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 12}
	oidFulcioSourceRepoDigest  = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 13}
	oidFulcioSourceRepoRef     = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 14}
	validReleaseVersionRe      = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)
	validSHA256HexRe           = regexp.MustCompile(`^[0-9a-f]{64}$`)
	validGitCommitHexRe        = regexp.MustCompile(`^[0-9a-f]{40}$`)
)

// BundleExpectations defines policy assertions validated against a Sigstore v0.3
// provenance bundle. This validator checks bundle format, certificate identity
// claims, transparency-log presence, directory cleanliness, and exact 26-subject
// digest completeness; it complements (and never replaces) cryptographic
// verification via `gh attestation verify` or `cosign verify-blob-attestation`.
type BundleExpectations struct {
	Version        string
	Repo           string // e.g. "CharitonMedia/Tremelay"
	SignerWorkflow string // e.g. "CharitonMedia/Tremelay/.github/workflows/release.yml"
	SourceRef      string // e.g. "refs/tags/v1.3.0"
	SourceDigest   string // 40-hex git commit SHA
}

type sigstoreBundle struct {
	MediaType            string               `json:"mediaType"`
	VerificationMaterial verificationMaterial `json:"verificationMaterial"`
	DSSEEnvelope         dsseEnvelope         `json:"dsseEnvelope"`
}

type verificationMaterial struct {
	Certificate          *x509Certificate  `json:"certificate"`
	PublicKey            json.RawMessage   `json:"publicKey"`
	X509CertificateChain json.RawMessage   `json:"x509CertificateChain"`
	TlogEntries          []json.RawMessage `json:"tlogEntries"`
}

type tlogEntry struct {
	LogIndex string `json:"logIndex"`
	LogID    *struct {
		KeyID string `json:"keyId"`
	} `json:"logId"`
}

type x509Certificate struct {
	RawBytes string `json:"rawBytes"`
}

type dsseEnvelope struct {
	PayloadType string          `json:"payloadType"`
	Payload     string          `json:"payload"`
	Signatures  []dsseSignature `json:"signatures"`
}

type dsseSignature struct {
	Sig string `json:"sig"`
}

type inTotoStatement struct {
	Type          string          `json:"_type"`
	Subject       []inTotoSubject `json:"subject"`
	PredicateType string          `json:"predicateType"`
}

type inTotoSubject struct {
	Name   string            `json:"name"`
	Digest map[string]string `json:"digest"`
}

// ExpectedBundleFilename returns the canonical exported Sigstore bundle filename
// for a given release version.
func ExpectedBundleFilename(version string) (string, error) {
	if !validReleaseVersionRe.MatchString(version) {
		return "", fmt.Errorf("invalid release version %q", version)
	}
	return fmt.Sprintf("tremelay_%s.sigstore.json", version), nil
}

// ExpectedReleaseFiles returns the exact sorted list of 26 release files that
// must be attested for a given release version (ADR 0027 / ADR 0031).
func ExpectedReleaseFiles(version string) ([]string, error) {
	if !validReleaseVersionRe.MatchString(version) {
		return nil, fmt.Errorf("invalid release version %q", version)
	}
	targets := []struct {
		os   string
		arch string
		ext  string
	}{
		{"linux", "amd64", ".tar.gz"},
		{"linux", "arm64", ".tar.gz"},
		{"darwin", "amd64", ".tar.gz"},
		{"darwin", "arm64", ".tar.gz"},
		{"windows", "amd64", ".zip"},
		{"windows", "arm64", ".zip"},
	}
	files := make([]string, 0, len(targets)*4+2)
	for _, t := range targets {
		base := fmt.Sprintf("tremelay_%s_%s_%s", version, t.os, t.arch)
		mcpBase := fmt.Sprintf("tremelay-mcp_%s_%s_%s", version, t.os, t.arch)
		files = append(files,
			base+t.ext,
			base+".cdx.json",
			mcpBase+".mcpb",
			mcpBase+".cdx.json",
		)
	}
	files = append(files, "SHA256SUMS", "server.json")
	sort.Strings(files)
	return files, nil
}

// ValidateBundleFile reads bundlePath (must be a regular non-symlink file,
// bounded to 1 MiB) and runs ValidateBundle.
func ValidateBundleFile(bundlePath, releaseDir string, want BundleExpectations) error {
	info, err := os.Lstat(bundlePath)
	if err != nil {
		return fmt.Errorf("stat bundle: %w", err)
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("bundle %q must be a regular file (mode %s)", bundlePath, info.Mode())
	}

	f, err := os.Open(bundlePath)
	if err != nil {
		return fmt.Errorf("open bundle: %w", err)
	}
	defer f.Close()

	data, err := io.ReadAll(io.LimitReader(f, maxBundleBytes+1))
	if err != nil {
		return fmt.Errorf("read bundle: %w", err)
	}
	if len(data) > maxBundleBytes {
		return fmt.Errorf("bundle exceeds %d-byte limit", maxBundleBytes)
	}
	return ValidateBundle(data, releaseDir, want)
}

// ValidateBundle performs strict structural, Fulcio certificate-claim,
// directory cleanliness, and 26-subject digest completeness validation on a
// Sigstore v0.3 provenance bundle.
func ValidateBundle(bundleBytes []byte, releaseDir string, want BundleExpectations) error {
	if len(bundleBytes) == 0 {
		return errors.New("bundle is empty")
	}
	if len(bundleBytes) > maxBundleBytes {
		return fmt.Errorf("bundle exceeds %d-byte limit", maxBundleBytes)
	}
	if want.Repo == "" || want.SignerWorkflow == "" || want.SourceRef == "" {
		return errors.New("repo, signer-workflow, and source-ref expectations are required")
	}
	if !validGitCommitHexRe.MatchString(want.SourceDigest) {
		return fmt.Errorf("invalid expected source digest %q", want.SourceDigest)
	}
	expectedFiles, err := ExpectedReleaseFiles(want.Version)
	if err != nil {
		return err
	}
	bundleFilename, err := ExpectedBundleFilename(want.Version)
	if err != nil {
		return err
	}

	var b sigstoreBundle
	dec := json.NewDecoder(bytes.NewReader(bundleBytes))
	if err := dec.Decode(&b); err != nil {
		return fmt.Errorf("decode bundle JSON: %w", err)
	}
	if err := rejectTrailingJSON(dec); err != nil {
		return err
	}

	if b.MediaType != SigstoreBundleV03MediaType {
		return fmt.Errorf("unsupported bundle mediaType %q, want %q", b.MediaType, SigstoreBundleV03MediaType)
	}
	if isNonNullJSON(b.VerificationMaterial.PublicKey) {
		return errors.New("bundle must not use raw publicKey verificationMaterial")
	}
	if isNonNullJSON(b.VerificationMaterial.X509CertificateChain) {
		return errors.New("bundle must not include legacy x509CertificateChain verificationMaterial")
	}
	if b.VerificationMaterial.Certificate == nil || b.VerificationMaterial.Certificate.RawBytes == "" {
		return errors.New("bundle missing X.509 signing certificate")
	}
	if err := validateTlogEntries(b.VerificationMaterial.TlogEntries); err != nil {
		return err
	}

	certDER, err := base64.StdEncoding.DecodeString(b.VerificationMaterial.Certificate.RawBytes)
	if err != nil {
		return fmt.Errorf("decode signing certificate base64: %w", err)
	}
	cert, err := x509.ParseCertificate(certDER)
	if err != nil {
		return fmt.Errorf("parse signing certificate: %w", err)
	}
	if err := validateFulcioCertificateClaims(cert, want); err != nil {
		return err
	}

	if b.DSSEEnvelope.PayloadType != inTotoPayloadType {
		return fmt.Errorf("unexpected dsseEnvelope.payloadType %q, want %q", b.DSSEEnvelope.PayloadType, inTotoPayloadType)
	}
	if len(b.DSSEEnvelope.Signatures) == 0 {
		return errors.New("dsseEnvelope missing signatures")
	}
	for i, s := range b.DSSEEnvelope.Signatures {
		if s.Sig == "" {
			return fmt.Errorf("dsseEnvelope signature[%d] is empty", i)
		}
		sigBytes, err := base64.StdEncoding.DecodeString(s.Sig)
		if err != nil {
			return fmt.Errorf("dsseEnvelope signature[%d] invalid base64: %w", i, err)
		}
		if len(sigBytes) == 0 {
			return fmt.Errorf("dsseEnvelope signature[%d] decoded to empty bytes", i)
		}
	}

	payloadJSON, err := base64.StdEncoding.DecodeString(b.DSSEEnvelope.Payload)
	if err != nil {
		return fmt.Errorf("decode dsseEnvelope.payload base64: %w", err)
	}
	var stmt inTotoStatement
	stmtDec := json.NewDecoder(bytes.NewReader(payloadJSON))
	if err := stmtDec.Decode(&stmt); err != nil {
		return fmt.Errorf("decode in-toto statement: %w", err)
	}
	if err := rejectTrailingJSON(stmtDec); err != nil {
		return fmt.Errorf("in-toto statement: %w", err)
	}
	if stmt.Type != inTotoStatementV1Type {
		return fmt.Errorf("unexpected statement _type %q, want %q", stmt.Type, inTotoStatementV1Type)
	}
	if stmt.PredicateType != slsaProvenanceV1Type {
		return fmt.Errorf("unexpected statement predicateType %q, want %q", stmt.PredicateType, slsaProvenanceV1Type)
	}

	return validateSubjectsAgainstDir(stmt.Subject, expectedFiles, bundleFilename, releaseDir)
}

func isNonNullJSON(raw json.RawMessage) bool {
	trimmed := bytes.TrimSpace(raw)
	return len(trimmed) > 0 && !bytes.Equal(trimmed, []byte("null"))
}

func validateTlogEntries(entries []json.RawMessage) error {
	if len(entries) == 0 {
		return errors.New("bundle missing Rekor transparency log entries")
	}
	for i, raw := range entries {
		trimmed := bytes.TrimSpace(raw)
		if len(trimmed) == 0 || trimmed[0] != '{' {
			return fmt.Errorf("bundle transparency log entry[%d] must be a JSON object", i)
		}
		var e tlogEntry
		if err := json.Unmarshal(trimmed, &e); err != nil {
			return fmt.Errorf("bundle transparency log entry[%d]: %w", i, err)
		}
		if strings.TrimSpace(e.LogIndex) == "" {
			return fmt.Errorf("bundle transparency log entry[%d] missing logIndex", i)
		}
		if e.LogID == nil || strings.TrimSpace(e.LogID.KeyID) == "" {
			return fmt.Errorf("bundle transparency log entry[%d] missing logId.keyId", i)
		}
	}
	return nil
}

func validateFulcioCertificateClaims(cert *x509.Certificate, want BundleExpectations) error {
	wantSignerURI := "https://github.com/" + want.SignerWorkflow + "@" + want.SourceRef
	wantRepoURI := "https://github.com/" + want.Repo

	if len(cert.URIs) != 1 || cert.URIs[0].String() != wantSignerURI {
		return fmt.Errorf("certificate SAN URIs must contain only %q (got %d URI(s))", wantSignerURI, len(cert.URIs))
	}

	checks := []struct {
		name string
		oid  asn1.ObjectIdentifier
		want string
	}{
		{"OIDC issuer", oidFulcioIssuerV2, githubOIDCIssuer},
		{"build signer URI", oidFulcioBuildSignerURI, wantSignerURI},
		{"build signer digest", oidFulcioBuildSignerDigest, want.SourceDigest},
		{"runner environment", oidFulcioRunnerEnvironment, "github-hosted"},
		{"source repository URI", oidFulcioSourceRepoURI, wantRepoURI},
		{"source repository digest", oidFulcioSourceRepoDigest, want.SourceDigest},
		{"source repository ref", oidFulcioSourceRepoRef, want.SourceRef},
	}
	for _, c := range checks {
		got, err := fulcioUTF8Extension(cert, c.oid)
		if err != nil {
			return fmt.Errorf("certificate %s (%s): %w", c.name, c.oid.String(), err)
		}
		if got != c.want {
			return fmt.Errorf("certificate %s %q, want %q", c.name, got, c.want)
		}
	}
	return nil
}

func fulcioUTF8Extension(cert *x509.Certificate, oid asn1.ObjectIdentifier) (string, error) {
	for _, ext := range cert.Extensions {
		if !ext.Id.Equal(oid) {
			continue
		}
		var raw asn1.RawValue
		rest, err := asn1.Unmarshal(ext.Value, &raw)
		if err != nil {
			return "", fmt.Errorf("decode ASN.1 UTF8String: %w", err)
		}
		if len(rest) != 0 {
			return "", errors.New("trailing ASN.1 bytes in extension")
		}
		if raw.Class != asn1.ClassUniversal || raw.Tag != asn1.TagUTF8String || raw.IsCompound {
			return "", fmt.Errorf("expected primitive ASN.1 UTF8String (tag %d), got class=%d tag=%d compound=%v",
				asn1.TagUTF8String, raw.Class, raw.Tag, raw.IsCompound)
		}
		if !utf8.Valid(raw.Bytes) {
			return "", errors.New("extension bytes are not valid UTF-8")
		}
		return string(raw.Bytes), nil
	}
	return "", errors.New("extension missing")
}

func validateSubjectsAgainstDir(subjects []inTotoSubject, expectedFiles []string, bundleFilename, releaseDir string) error {
	expectedSet := make(map[string]struct{}, len(expectedFiles))
	for _, name := range expectedFiles {
		expectedSet[name] = struct{}{}
	}

	// Reject any unexpected/unattested files, subdirectories, or symlinks in releaseDir.
	dirInfo, err := os.Lstat(releaseDir)
	if err != nil {
		return fmt.Errorf("stat release dir: %w", err)
	}
	if !dirInfo.IsDir() {
		return fmt.Errorf("release dir %q must be a directory", releaseDir)
	}
	entries, err := os.ReadDir(releaseDir)
	if err != nil {
		return fmt.Errorf("read release dir: %w", err)
	}
	for _, ent := range entries {
		name := ent.Name()
		if _, ok := expectedSet[name]; !ok && name != bundleFilename {
			return fmt.Errorf("unattested unexpected entry %q in release dir", name)
		}
		entryInfo, err := os.Lstat(filepath.Join(releaseDir, name))
		if err != nil {
			return fmt.Errorf("stat %q: %w", name, err)
		}
		if !entryInfo.Mode().IsRegular() {
			return fmt.Errorf("release dir entry %q must be a regular file (mode %s)", name, entryInfo.Mode())
		}
	}

	seen := make(map[string]string, len(subjects))
	for _, subj := range subjects {
		if subj.Name == "" || subj.Name != filepath.Base(subj.Name) ||
			strings.ContainsAny(subj.Name, `/\`) || subj.Name == "." || subj.Name == ".." {
			return fmt.Errorf("invalid subject name %q", subj.Name)
		}
		if _, dup := seen[subj.Name]; dup {
			return fmt.Errorf("duplicate subject %q", subj.Name)
		}
		if _, ok := expectedSet[subj.Name]; !ok {
			return fmt.Errorf("unexpected subject %q", subj.Name)
		}
		digest := subj.Digest["sha256"]
		if !validSHA256HexRe.MatchString(digest) {
			return fmt.Errorf("subject %q has invalid sha256 digest %q", subj.Name, digest)
		}
		seen[subj.Name] = digest
	}

	for _, name := range expectedFiles {
		wantDigest, ok := seen[name]
		if !ok {
			return fmt.Errorf("missing expected subject %q", name)
		}
		gotDigest, err := sha256HexRegularFile(filepath.Join(releaseDir, name))
		if err != nil {
			return fmt.Errorf("hash %q: %w", name, err)
		}
		if gotDigest != wantDigest {
			return fmt.Errorf("subject %q sha256 mismatch: disk=%s bundle=%s", name, gotDigest, wantDigest)
		}
	}
	return nil
}

func sha256HexRegularFile(path string) (string, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return "", err
	}
	if !info.Mode().IsRegular() {
		return "", fmt.Errorf("must be a regular file (mode %s)", info.Mode())
	}
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func rejectTrailingJSON(dec *json.Decoder) error {
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		if err == nil {
			return errors.New("trailing JSON data after top-level object")
		}
		return fmt.Errorf("trailing JSON data: %w", err)
	}
	return nil
}
