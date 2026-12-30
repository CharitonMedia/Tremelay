package release

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"math/big"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const (
	testReleaseVersion = "v1.3.0"
	testRepo           = "CharitonMedia/Tremelay"
	testWorkflow       = "CharitonMedia/Tremelay/.github/workflows/release.yml"
	testSourceRef      = "refs/tags/v1.3.0"
	testSourceDigest   = "0123456789abcdef0123456789abcdef01234567"
)

type syntheticCertOpts struct {
	issuer        string
	signerURI     string
	signerDigest  string
	runnerEnv     string
	repoURI       string
	repoDigest    string
	repoRef       string
	sanURI        string
	omitRunnerOID bool
}

func defaultSyntheticCertOpts() syntheticCertOpts {
	signerURI := "https://github.com/" + testWorkflow + "@" + testSourceRef
	return syntheticCertOpts{
		issuer:       githubOIDCIssuer,
		signerURI:    signerURI,
		signerDigest: testSourceDigest,
		runnerEnv:    "github-hosted",
		repoURI:      "https://github.com/" + testRepo,
		repoDigest:   testSourceDigest,
		repoRef:      testSourceRef,
		sanURI:       signerURI,
	}
}

func makeSyntheticFulcioCertDER(t *testing.T, opts syntheticCertOpts) []byte {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sanURL, err := url.Parse(opts.sanURI)
	if err != nil {
		t.Fatal(err)
	}
	utf8Ext := func(oid asn1.ObjectIdentifier, val string) pkix.Extension {
		b, err := asn1.MarshalWithParams(val, "utf8")
		if err != nil {
			t.Fatal(err)
		}
		return pkix.Extension{Id: oid, Value: b}
	}
	exts := []pkix.Extension{
		utf8Ext(oidFulcioIssuerV2, opts.issuer),
		utf8Ext(oidFulcioBuildSignerURI, opts.signerURI),
		utf8Ext(oidFulcioBuildSignerDigest, opts.signerDigest),
		utf8Ext(oidFulcioSourceRepoURI, opts.repoURI),
		utf8Ext(oidFulcioSourceRepoDigest, opts.repoDigest),
		utf8Ext(oidFulcioSourceRepoRef, opts.repoRef),
	}
	if !opts.omitRunnerOID {
		exts = append(exts, utf8Ext(oidFulcioRunnerEnvironment, opts.runnerEnv))
	}
	tmpl := &x509.Certificate{
		SerialNumber:    big.NewInt(1),
		NotBefore:       time.Now().Add(-time.Minute),
		NotAfter:        time.Now().Add(10 * time.Minute),
		URIs:            []*url.URL{sanURL},
		ExtraExtensions: exts,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func writeSyntheticReleaseDir(t *testing.T, version string) (string, []inTotoSubject) {
	t.Helper()
	dir := t.TempDir()
	files, err := ExpectedReleaseFiles(version)
	if err != nil {
		t.Fatal(err)
	}
	subjects := make([]inTotoSubject, 0, len(files))
	for _, name := range files {
		content := []byte("synthetic release payload for " + name + "\n")
		if err := os.WriteFile(filepath.Join(dir, name), content, 0o644); err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(content)
		subjects = append(subjects, inTotoSubject{
			Name:   name,
			Digest: map[string]string{"sha256": hex.EncodeToString(sum[:])},
		})
	}
	return dir, subjects
}

func buildSyntheticBundleJSON(t *testing.T, certDER []byte, subjects []inTotoSubject, mutate func(doc map[string]any)) []byte {
	t.Helper()
	stmt := map[string]any{
		"_type":         inTotoStatementV1Type,
		"subject":       subjects,
		"predicateType": slsaProvenanceV1Type,
		"predicate":     map[string]any{},
	}
	stmtBytes, err := json.Marshal(stmt)
	if err != nil {
		t.Fatal(err)
	}
	doc := map[string]any{
		"mediaType": SigstoreBundleV03MediaType,
		"verificationMaterial": map[string]any{
			"certificate": map[string]any{
				"rawBytes": base64.StdEncoding.EncodeToString(certDER),
			},
			"tlogEntries": []any{
				map[string]any{
					"logIndex": "123456",
					"logId":    map[string]any{"keyId": "c0d23d6ad406973f9559f3ba2d1ca01f84147d8ffc5b8445c224f98b9591801d"},
				},
			},
		},
		"dsseEnvelope": map[string]any{
			"payloadType": inTotoPayloadType,
			"payload":     base64.StdEncoding.EncodeToString(stmtBytes),
			"signatures": []any{
				map[string]any{"sig": base64.StdEncoding.EncodeToString([]byte("synthetic-signature-bytes"))},
			},
		},
	}
	if mutate != nil {
		mutate(doc)
	}
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func defaultExpectations() BundleExpectations {
	return BundleExpectations{
		Version:        testReleaseVersion,
		Repo:           testRepo,
		SignerWorkflow: testWorkflow,
		SourceRef:      testSourceRef,
		SourceDigest:   testSourceDigest,
	}
}

func TestExpectedReleaseFilesCountAndCoverage(t *testing.T) {
	files, err := ExpectedReleaseFiles(testReleaseVersion)
	if err != nil {
		t.Fatal(err)
	}
	if len(files) != 26 {
		t.Fatalf("expected 26 release files, got %d", len(files))
	}
	for _, bad := range []string{"", "../v1.0.0", "v1.0.0/evil", "v1.0.0;rm"} {
		if _, err := ExpectedReleaseFiles(bad); err == nil {
			t.Errorf("ExpectedReleaseFiles(%q) unexpectedly succeeded", bad)
		}
	}
}

func TestValidateBundlePositive(t *testing.T) {
	dir, subjects := writeSyntheticReleaseDir(t, testReleaseVersion)
	certDER := makeSyntheticFulcioCertDER(t, defaultSyntheticCertOpts())
	raw := buildSyntheticBundleJSON(t, certDER, subjects, nil)

	bundlePath := filepath.Join(dir, "tremelay_v1.3.0.sigstore.json")
	if err := os.WriteFile(bundlePath, raw, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := ValidateBundleFile(bundlePath, dir, defaultExpectations()); err != nil {
		t.Fatalf("valid synthetic bundle inside release dir rejected: %v", err)
	}
}

func TestValidateBundleNegativeAndAdversarial(t *testing.T) {
	baseCert := func(t *testing.T) []byte {
		return makeSyntheticFulcioCertDER(t, defaultSyntheticCertOpts())
	}

	t.Run("tampered_cli_archive", func(t *testing.T) {
		dir, subjects := writeSyntheticReleaseDir(t, testReleaseVersion)
		raw := buildSyntheticBundleJSON(t, baseCert(t), subjects, nil)
		target := filepath.Join(dir, "tremelay_v1.3.0_linux_amd64.tar.gz")
		if err := os.WriteFile(target, []byte("tampered bytes"), 0o644); err != nil {
			t.Fatal(err)
		}
		err := ValidateBundle(raw, dir, defaultExpectations())
		if err == nil || !strings.Contains(err.Error(), "sha256 mismatch") {
			t.Fatalf("expected sha256 mismatch, got %v", err)
		}
	})

	t.Run("tampered_server_json", func(t *testing.T) {
		dir, subjects := writeSyntheticReleaseDir(t, testReleaseVersion)
		raw := buildSyntheticBundleJSON(t, baseCert(t), subjects, nil)
		if err := os.WriteFile(filepath.Join(dir, "server.json"), []byte(`{"tampered":true}`), 0o644); err != nil {
			t.Fatal(err)
		}
		err := ValidateBundle(raw, dir, defaultExpectations())
		if err == nil || !strings.Contains(err.Error(), "server.json") {
			t.Fatalf("expected server.json mismatch, got %v", err)
		}
	})

	t.Run("missing_server_json_subject", func(t *testing.T) {
		dir, subjects := writeSyntheticReleaseDir(t, testReleaseVersion)
		filtered := make([]inTotoSubject, 0, len(subjects)-1)
		for _, s := range subjects {
			if s.Name != "server.json" {
				filtered = append(filtered, s)
			}
		}
		raw := buildSyntheticBundleJSON(t, baseCert(t), filtered, nil)
		err := ValidateBundle(raw, dir, defaultExpectations())
		if err == nil || !strings.Contains(err.Error(), "missing expected subject") {
			t.Fatalf("expected missing subject error, got %v", err)
		}
	})

	t.Run("extra_unexpected_subject", func(t *testing.T) {
		dir, subjects := writeSyntheticReleaseDir(t, testReleaseVersion)
		subjects = append(subjects, inTotoSubject{
			Name:   "extra.bin",
			Digest: map[string]string{"sha256": strings.Repeat("a", 64)},
		})
		raw := buildSyntheticBundleJSON(t, baseCert(t), subjects, nil)
		err := ValidateBundle(raw, dir, defaultExpectations())
		if err == nil || !strings.Contains(err.Error(), "unexpected subject") {
			t.Fatalf("expected unexpected subject error, got %v", err)
		}
	})

	t.Run("duplicate_subject", func(t *testing.T) {
		dir, subjects := writeSyntheticReleaseDir(t, testReleaseVersion)
		subjects = append(subjects, subjects[0])
		raw := buildSyntheticBundleJSON(t, baseCert(t), subjects, nil)
		err := ValidateBundle(raw, dir, defaultExpectations())
		if err == nil || !strings.Contains(err.Error(), "duplicate subject") {
			t.Fatalf("expected duplicate subject error, got %v", err)
		}
	})

	t.Run("path_traversal_subject_name", func(t *testing.T) {
		dir, subjects := writeSyntheticReleaseDir(t, testReleaseVersion)
		subjects[0].Name = "../SHA256SUMS"
		raw := buildSyntheticBundleJSON(t, baseCert(t), subjects, nil)
		err := ValidateBundle(raw, dir, defaultExpectations())
		if err == nil || !strings.Contains(err.Error(), "invalid subject name") {
			t.Fatalf("expected invalid subject name error, got %v", err)
		}
	})

	t.Run("legacy_bundle_media_type_rejected", func(t *testing.T) {
		dir, subjects := writeSyntheticReleaseDir(t, testReleaseVersion)
		raw := buildSyntheticBundleJSON(t, baseCert(t), subjects, func(doc map[string]any) {
			doc["mediaType"] = "application/vnd.dev.sigstore.bundle+json;version=0.1"
		})
		err := ValidateBundle(raw, dir, defaultExpectations())
		if err == nil || !strings.Contains(err.Error(), "unsupported bundle mediaType") {
			t.Fatalf("expected unsupported mediaType error, got %v", err)
		}
	})

	t.Run("raw_public_key_rejected_ghsa_fx35_mq7g_6g98", func(t *testing.T) {
		dir, subjects := writeSyntheticReleaseDir(t, testReleaseVersion)
		raw := buildSyntheticBundleJSON(t, baseCert(t), subjects, func(doc map[string]any) {
			vm := doc["verificationMaterial"].(map[string]any)
			vm["publicKey"] = map[string]any{"hint": "attacker-key"}
		})
		err := ValidateBundle(raw, dir, defaultExpectations())
		if err == nil || !strings.Contains(err.Error(), "raw publicKey") {
			t.Fatalf("expected raw publicKey rejection, got %v", err)
		}
	})

	t.Run("missing_rekor_tlog_entries", func(t *testing.T) {
		dir, subjects := writeSyntheticReleaseDir(t, testReleaseVersion)
		raw := buildSyntheticBundleJSON(t, baseCert(t), subjects, func(doc map[string]any) {
			vm := doc["verificationMaterial"].(map[string]any)
			vm["tlogEntries"] = []any{}
		})
		err := ValidateBundle(raw, dir, defaultExpectations())
		if err == nil || !strings.Contains(err.Error(), "transparency log") {
			t.Fatalf("expected missing Rekor transparency log error, got %v", err)
		}
	})

	t.Run("branch_ref_cannot_verify_as_release_tag", func(t *testing.T) {
		dir, subjects := writeSyntheticReleaseDir(t, testReleaseVersion)
		opts := defaultSyntheticCertOpts()
		opts.repoRef = "refs/heads/main"
		opts.signerURI = "https://github.com/" + testWorkflow + "@refs/heads/main"
		opts.sanURI = opts.signerURI
		raw := buildSyntheticBundleJSON(t, makeSyntheticFulcioCertDER(t, opts), subjects, nil)
		err := ValidateBundle(raw, dir, defaultExpectations())
		if err == nil {
			t.Fatal("branch ref bundle unexpectedly passed tag expectation")
		}
	})

	t.Run("unauthorized_workflow_rejected", func(t *testing.T) {
		dir, subjects := writeSyntheticReleaseDir(t, testReleaseVersion)
		opts := defaultSyntheticCertOpts()
		opts.signerURI = "https://github.com/" + testRepo + "/.github/workflows/ci.yml@" + testSourceRef
		opts.sanURI = opts.signerURI
		raw := buildSyntheticBundleJSON(t, makeSyntheticFulcioCertDER(t, opts), subjects, nil)
		err := ValidateBundle(raw, dir, defaultExpectations())
		if err == nil {
			t.Fatal("unauthorized workflow bundle unexpectedly passed")
		}
	})

	t.Run("unauthorized_repository_rejected", func(t *testing.T) {
		dir, subjects := writeSyntheticReleaseDir(t, testReleaseVersion)
		opts := defaultSyntheticCertOpts()
		opts.repoURI = "https://github.com/attacker/Tremelay"
		raw := buildSyntheticBundleJSON(t, makeSyntheticFulcioCertDER(t, opts), subjects, nil)
		err := ValidateBundle(raw, dir, defaultExpectations())
		if err == nil || !strings.Contains(err.Error(), "source repository URI") {
			t.Fatalf("expected source repository URI mismatch, got %v", err)
		}
	})

	t.Run("self_hosted_runner_rejected", func(t *testing.T) {
		dir, subjects := writeSyntheticReleaseDir(t, testReleaseVersion)
		opts := defaultSyntheticCertOpts()
		opts.runnerEnv = "self-hosted"
		raw := buildSyntheticBundleJSON(t, makeSyntheticFulcioCertDER(t, opts), subjects, nil)
		err := ValidateBundle(raw, dir, defaultExpectations())
		if err == nil || !strings.Contains(err.Error(), "runner environment") {
			t.Fatalf("expected runner environment rejection, got %v", err)
		}
	})

	t.Run("wrong_oidc_issuer_rejected", func(t *testing.T) {
		dir, subjects := writeSyntheticReleaseDir(t, testReleaseVersion)
		opts := defaultSyntheticCertOpts()
		opts.issuer = "https://evil.example.com"
		raw := buildSyntheticBundleJSON(t, makeSyntheticFulcioCertDER(t, opts), subjects, nil)
		err := ValidateBundle(raw, dir, defaultExpectations())
		if err == nil || !strings.Contains(err.Error(), "OIDC issuer") {
			t.Fatalf("expected OIDC issuer rejection, got %v", err)
		}
	})

	t.Run("trailing_json_rejected", func(t *testing.T) {
		dir, subjects := writeSyntheticReleaseDir(t, testReleaseVersion)
		raw := append(buildSyntheticBundleJSON(t, baseCert(t), subjects, nil), []byte(`{"extra":true}`)...)
		err := ValidateBundle(raw, dir, defaultExpectations())
		if err == nil || !strings.Contains(err.Error(), "trailing JSON") {
			t.Fatalf("expected trailing JSON error, got %v", err)
		}
	})

	t.Run("oversized_bundle_rejected", func(t *testing.T) {
		dir, _ := writeSyntheticReleaseDir(t, testReleaseVersion)
		huge := make([]byte, maxBundleBytes+1)
		err := ValidateBundle(huge, dir, defaultExpectations())
		if err == nil || !strings.Contains(err.Error(), "limit") {
			t.Fatalf("expected size limit error, got %v", err)
		}
	})

	t.Run("missing_runner_environment_oid_rejected", func(t *testing.T) {
		dir, subjects := writeSyntheticReleaseDir(t, testReleaseVersion)
		opts := defaultSyntheticCertOpts()
		opts.omitRunnerOID = true
		raw := buildSyntheticBundleJSON(t, makeSyntheticFulcioCertDER(t, opts), subjects, nil)
		err := ValidateBundle(raw, dir, defaultExpectations())
		if err == nil || !strings.Contains(err.Error(), "runner environment") {
			t.Fatalf("expected runner environment missing error, got %v", err)
		}
	})

	t.Run("source_digest_mismatch_rejected", func(t *testing.T) {
		dir, subjects := writeSyntheticReleaseDir(t, testReleaseVersion)
		opts := defaultSyntheticCertOpts()
		opts.repoDigest = strings.Repeat("f", 40)
		raw := buildSyntheticBundleJSON(t, makeSyntheticFulcioCertDER(t, opts), subjects, nil)
		err := ValidateBundle(raw, dir, defaultExpectations())
		if err == nil || !strings.Contains(err.Error(), "source repository digest") {
			t.Fatalf("expected source repository digest mismatch, got %v", err)
		}
	})

	t.Run("wrong_predicate_type_rejected", func(t *testing.T) {
		dir, subjects := writeSyntheticReleaseDir(t, testReleaseVersion)
		raw := buildSyntheticBundleJSON(t, baseCert(t), subjects, func(doc map[string]any) {
			stmt := map[string]any{
				"_type":         inTotoStatementV1Type,
				"subject":       subjects,
				"predicateType": "https://example.com/custom/v1",
			}
			b, _ := json.Marshal(stmt)
			doc["dsseEnvelope"].(map[string]any)["payload"] = base64.StdEncoding.EncodeToString(b)
		})
		err := ValidateBundle(raw, dir, defaultExpectations())
		if err == nil || !strings.Contains(err.Error(), "predicateType") {
			t.Fatalf("expected predicateType error, got %v", err)
		}
	})

	t.Run("empty_dsse_signatures_rejected", func(t *testing.T) {
		dir, subjects := writeSyntheticReleaseDir(t, testReleaseVersion)
		raw := buildSyntheticBundleJSON(t, baseCert(t), subjects, func(doc map[string]any) {
			doc["dsseEnvelope"].(map[string]any)["signatures"] = []any{}
		})
		err := ValidateBundle(raw, dir, defaultExpectations())
		if err == nil || !strings.Contains(err.Error(), "missing signatures") {
			t.Fatalf("expected missing signatures error, got %v", err)
		}
	})

	t.Run("whitespace_only_base64_dsse_signature_rejected", func(t *testing.T) {
		dir, subjects := writeSyntheticReleaseDir(t, testReleaseVersion)
		raw := buildSyntheticBundleJSON(t, baseCert(t), subjects, func(doc map[string]any) {
			doc["dsseEnvelope"].(map[string]any)["signatures"] = []any{
				map[string]any{"sig": "\n"},
			}
		})
		err := ValidateBundle(raw, dir, defaultExpectations())
		if err == nil || !strings.Contains(err.Error(), "empty bytes") {
			t.Fatalf("expected empty decoded signature error, got %v", err)
		}
	})

	t.Run("legacy_x509_certificate_chain_rejected", func(t *testing.T) {
		dir, subjects := writeSyntheticReleaseDir(t, testReleaseVersion)
		raw := buildSyntheticBundleJSON(t, baseCert(t), subjects, func(doc map[string]any) {
			vm := doc["verificationMaterial"].(map[string]any)
			vm["x509CertificateChain"] = map[string]any{"certificates": []any{}}
		})
		err := ValidateBundle(raw, dir, defaultExpectations())
		if err == nil || !strings.Contains(err.Error(), "x509CertificateChain") {
			t.Fatalf("expected x509CertificateChain rejection, got %v", err)
		}
	})

	t.Run("null_or_empty_tlog_entry_rejected", func(t *testing.T) {
		for _, tc := range []struct {
			name    string
			entries []any
		}{
			{"null_entry", []any{nil}},
			{"empty_object", []any{map[string]any{}}},
			{"missing_log_id", []any{map[string]any{"logIndex": "1"}}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				dir, subjects := writeSyntheticReleaseDir(t, testReleaseVersion)
				raw := buildSyntheticBundleJSON(t, baseCert(t), subjects, func(doc map[string]any) {
					vm := doc["verificationMaterial"].(map[string]any)
					vm["tlogEntries"] = tc.entries
				})
				if err := ValidateBundle(raw, dir, defaultExpectations()); err == nil {
					t.Fatalf("expected tlog entry %s rejection", tc.name)
				}
			})
		}
	})

	t.Run("unattested_extra_file_in_release_dir_rejected", func(t *testing.T) {
		dir, subjects := writeSyntheticReleaseDir(t, testReleaseVersion)
		if err := os.WriteFile(filepath.Join(dir, "unattested-extra.bin"), []byte("sneaky"), 0o644); err != nil {
			t.Fatal(err)
		}
		raw := buildSyntheticBundleJSON(t, baseCert(t), subjects, nil)
		err := ValidateBundle(raw, dir, defaultExpectations())
		if err == nil || !strings.Contains(err.Error(), "unattested unexpected entry") {
			t.Fatalf("expected unattested entry rejection, got %v", err)
		}
	})

	t.Run("symlink_in_release_dir_rejected", func(t *testing.T) {
		dir, subjects := writeSyntheticReleaseDir(t, testReleaseVersion)
		raw := buildSyntheticBundleJSON(t, baseCert(t), subjects, nil)
		outside := filepath.Join(t.TempDir(), "outside.json")
		serverPath := filepath.Join(dir, "server.json")
		origBytes, err := os.ReadFile(serverPath)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(outside, origBytes, 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(serverPath); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(outside, serverPath); err != nil {
			t.Skipf("symlink creation unavailable on this host: %v", err)
		}
		err = ValidateBundle(raw, dir, defaultExpectations())
		if err == nil || !strings.Contains(err.Error(), "regular file") {
			t.Fatalf("expected symlink rejection, got %v", err)
		}
	})

	t.Run("build_signer_digest_mismatch_rejected", func(t *testing.T) {
		dir, subjects := writeSyntheticReleaseDir(t, testReleaseVersion)
		opts := defaultSyntheticCertOpts()
		opts.signerDigest = strings.Repeat("e", 40)
		raw := buildSyntheticBundleJSON(t, makeSyntheticFulcioCertDER(t, opts), subjects, nil)
		err := ValidateBundle(raw, dir, defaultExpectations())
		if err == nil || !strings.Contains(err.Error(), "build signer digest") {
			t.Fatalf("expected build signer digest mismatch, got %v", err)
		}
	})

	t.Run("multi_san_uri_certificate_rejected", func(t *testing.T) {
		dir, subjects := writeSyntheticReleaseDir(t, testReleaseVersion)
		opts := defaultSyntheticCertOpts()
		priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		u1, _ := url.Parse(opts.sanURI)
		u2, _ := url.Parse("https://github.com/attacker/repo/.github/workflows/evil.yml@refs/tags/v1.3.0")
		utf8Ext := func(oid asn1.ObjectIdentifier, val string) pkix.Extension {
			b, _ := asn1.MarshalWithParams(val, "utf8")
			return pkix.Extension{Id: oid, Value: b}
		}
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(2),
			NotBefore:    time.Now().Add(-time.Minute),
			NotAfter:     time.Now().Add(10 * time.Minute),
			URIs:         []*url.URL{u1, u2},
			ExtraExtensions: []pkix.Extension{
				utf8Ext(oidFulcioIssuerV2, opts.issuer),
				utf8Ext(oidFulcioBuildSignerURI, opts.signerURI),
				utf8Ext(oidFulcioBuildSignerDigest, opts.signerDigest),
				utf8Ext(oidFulcioRunnerEnvironment, opts.runnerEnv),
				utf8Ext(oidFulcioSourceRepoURI, opts.repoURI),
				utf8Ext(oidFulcioSourceRepoDigest, opts.repoDigest),
				utf8Ext(oidFulcioSourceRepoRef, opts.repoRef),
			},
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
		if err != nil {
			t.Fatal(err)
		}
		raw := buildSyntheticBundleJSON(t, der, subjects, nil)
		err = ValidateBundle(raw, dir, defaultExpectations())
		if err == nil || !strings.Contains(err.Error(), "SAN URIs") {
			t.Fatalf("expected multi-SAN URI rejection, got %v", err)
		}
	})

	t.Run("non_utf8string_asn1_extension_rejected", func(t *testing.T) {
		dir, subjects := writeSyntheticReleaseDir(t, testReleaseVersion)
		opts := defaultSyntheticCertOpts()
		priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		u1, _ := url.Parse(opts.sanURI)
		utf8Ext := func(oid asn1.ObjectIdentifier, val string) pkix.Extension {
			b, _ := asn1.MarshalWithParams(val, "utf8")
			return pkix.Extension{Id: oid, Value: b}
		}
		printableRunner, err := asn1.MarshalWithParams("github-hosted", "printable")
		if err != nil {
			t.Fatal(err)
		}
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(3),
			NotBefore:    time.Now().Add(-time.Minute),
			NotAfter:     time.Now().Add(10 * time.Minute),
			URIs:         []*url.URL{u1},
			ExtraExtensions: []pkix.Extension{
				utf8Ext(oidFulcioIssuerV2, opts.issuer),
				utf8Ext(oidFulcioBuildSignerURI, opts.signerURI),
				utf8Ext(oidFulcioBuildSignerDigest, opts.signerDigest),
				{Id: oidFulcioRunnerEnvironment, Value: printableRunner},
				utf8Ext(oidFulcioSourceRepoURI, opts.repoURI),
				utf8Ext(oidFulcioSourceRepoDigest, opts.repoDigest),
				utf8Ext(oidFulcioSourceRepoRef, opts.repoRef),
			},
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
		if err != nil {
			t.Fatal(err)
		}
		raw := buildSyntheticBundleJSON(t, der, subjects, nil)
		err = ValidateBundle(raw, dir, defaultExpectations())
		if err == nil || !strings.Contains(err.Error(), "UTF8String") {
			t.Fatalf("expected non-UTF8String ASN.1 rejection, got %v", err)
		}
	})
}
