# ADR 0031: Keyless signed release provenance and downloadable Sigstore bundles

Status: Accepted

Amends [ADR 0027](0027-release-artifacts.md) and completes Issue #62.

## Context and problem

[ADR 0027](0027-release-artifacts.md) builds six reproducible platform CLI
archives, six MCP Bundles (`.mcpb`), twelve CycloneDX 1.6 SBOMs, `server.json`,
and `SHA256SUMS`. A checksum file detects download corruption, not a
substituted release or a tampered release asset.

Tremelay needs signed release artifacts with:

1. A one-command verification path that users can run against a downloaded
   archive or MCP bundle.
2. Key custody that does not depend on one laptop or a long-lived static
   signing key.
3. Offline and GitHub-account-free verification support via a downloadable
   cryptographic bundle shipped alongside release artifacts.
4. No automatic release publication: `.github/workflows/release.yml` MUST keep
   `contents: read` and remain owner-gated for GitHub Release creation and
   asset publication.

## Decision

### 1. Mandatory security gate before artifact generation

`.github/workflows/release.yml` invokes `.github/workflows/ci.yml`
(`security-gate`, via `workflow_call`) on the exact source ref before running
the `artifacts` job (`needs: security-gate`). If any test, race, vulnerability
check, Linux candidate evidence build, or Ponytail rule check fails or is
canceled, no release artifacts or signatures are produced.

### 2. Single keyless Sigstore provenance signer (`actions/attest-build-provenance`)

- Repository permissions stay `contents: read` across the entire workflow.
- Only the `artifacts` job receives `id-token: write` and `attestations: write`.
- `actions/attest-build-provenance` (pinned to a full 40-hex commit SHA) mints
  a GitHub Actions OIDC token (`https://token.actions.githubusercontent.com`),
  obtains an ephemeral ~10-minute X.509 certificate from the Sigstore Public
  Good Fulcio CA, signs one in-toto DSSE SLSA Build Provenance v1.0 statement
  (`https://slsa.dev/provenance/v1`) covering all 26 release files:
  - `dist/release/*.tar.gz` (4 Linux/macOS CLI archives)
  - `dist/release/*.zip` (2 Windows CLI archives)
  - `dist/release/*.mcpb` (6 MCP Bundles)
  - `dist/release/*.cdx.json` (12 CycloneDX SBOMs)
  - `dist/release/SHA256SUMS` (1 checksum manifest)
  - `dist/release/server.json` (1 rendered MCP registry manifest)
- The signature is recorded in the public Rekor transparency log and persisted
  in GitHub's Artifact Attestations API.
- Zero additional signing tools or external cryptographic dependencies are
  added to the release workflow.

### 3. Downloadable Sigstore bundle (`tremelay_<version>.sigstore.json`)

The `artifacts` job exports `${{ steps.attest.outputs.bundle-path }}` into
`dist/release/tremelay_<version>.sigstore.json` (a single self-contained
Sigstore Bundle v0.3 JSON document, media type
`application/vnd.dev.sigstore.bundle.v0.3+json`).

Shipping the bundle directly with the workflow artifacts (and therefore with
owner-published GitHub Releases) removes GitHub-API and GitHub-account lock-in:
users can verify offline or with `cosign` without authenticating to GitHub.

### 4. Fail-closed CI self-verification before artifact upload

Before `actions/upload-artifact` uploads `dist/release`, the `artifacts` job
executes two complementary checks:

1. **Deterministic bundle completeness and policy validation**
   (`tools/cmd/verify-release-bundle`): parses
   `dist/release/tremelay_<version>.sigstore.json`, rejects legacy or non-v0.3
   media types, rejects raw-public-key verification material, requires an X.509
   Fulcio certificate with expected OIDC issuer, repository URI, signer workflow
   URI, source ref, commit SHA, and `github-hosted` runner environment OID,
   requires a Rekor transparency-log entry, and verifies that the in-toto SLSA
   v1 statement names the exact 26 expected release files (no missing, extra,
   or duplicate subjects) whose SHA-256 digests match the files on disk.
2. **Cryptographic verification via `gh attestation verify --bundle`** (positive
   and negative):
   - Verifies all 26 built release files individually (4 `.tar.gz`, 2 `.zip`,
     6 `.mcpb`, 12 `.cdx.json`, `SHA256SUMS`, and `server.json`) against the
     exported bundle with `--repo`, `--signer-workflow`, `--source-ref`,
     `--source-digest`, and `--deny-self-hosted-runners`.
   - Verifies that a 1-byte tampered copy fails verification, a mismatched
     `--source-ref` fails verification, a mismatched `--signer-workflow` fails
     verification, and an unauthorized `--repo` fails verification.

The Go validator is a structural/completeness complement and MUST NOT replace
full cryptographic Sigstore verification (`gh attestation verify` or `cosign`).

### 5. One-command user verification paths

Because `release.yml` supports `workflow_dispatch` dry runs on branches, users
MUST pin `--source-ref refs/tags/<version>` (or `@refs/tags/<version>` in
`--certificate-identity`) so a branch dry-run artifact can never verify as a
release tag.

**GitHub CLI (online, zero extra downloads):**

```sh
gh attestation verify tremelay_<version>_<os>_<arch>.tar.gz \
  --repo CharitonMedia/Tremelay \
  --signer-workflow CharitonMedia/Tremelay/.github/workflows/release.yml \
  --source-ref refs/tags/<version> \
  --deny-self-hosted-runners
```

**GitHub CLI (using the shipped bundle; add `--custom-trusted-root trusted_root.jsonl` for fully air-gapped verification):**

```sh
gh attestation verify tremelay_<version>_<os>_<arch>.tar.gz \
  --bundle tremelay_<version>.sigstore.json \
  --repo CharitonMedia/Tremelay \
  --signer-workflow CharitonMedia/Tremelay/.github/workflows/release.yml \
  --source-ref refs/tags/<version> \
  --deny-self-hosted-runners
```

**Cosign (no GitHub CLI or GitHub account required; requires Cosign `>= v3.1.3` or `>= v2.6.5` for `GHSA-fx35-mq7g-6g98`):**

```sh
cosign verify-blob-attestation tremelay_<version>_<os>_<arch>.tar.gz \
  --bundle tremelay_<version>.sigstore.json \
  --type https://slsa.dev/provenance/v1 \
  --certificate-identity "https://github.com/CharitonMedia/Tremelay/.github/workflows/release.yml@refs/tags/<version>" \
  --certificate-oidc-issuer "https://token.actions.githubusercontent.com"
```

(Cosign v2.6.5+ also passes `--new-bundle-format`; Cosign v3.1.3+ uses the
standard Sigstore bundle format by default.)

## Alternatives considered

| Option | Key custody | One-command UX | Provenance & offline support | Verdict |
| --- | --- | --- | --- | --- |
| **Unified keyless Sigstore provenance bundle (`actions/attest-build-provenance` + exported `.sigstore.json`)** | Ephemeral ~10-minute Fulcio cert via GitHub OIDC; zero static keys | Yes (`gh attestation verify` or `cosign verify-blob-attestation`) | Full SLSA v1 provenance + Rekor log + offline/unauthenticated verification via shipped bundle; zero extra CI signing deps | **Chosen** |
| **Standalone `cosign sign-blob` (or dual signing on `SHA256SUMS`)** | Same keyless OIDC/Fulcio/Rekor | Signing `SHA256SUMS` only requires two user commands (`cosign verify-blob` + `sha256sum -c`); dual signing adds a second tool, cert, and bundle | Standalone lacks SLSA provenance predicate; dual signing adds `sigstore/cosign-installer` without strengthening trust beyond the unified provenance bundle | **Rejected** |
| **Long-lived offline GPG / Minisign key** | Depends on maintainer laptop / hardware token | Requires out-of-band key distribution and trust management | Proves keyholder signed bytes, not CI build provenance; high loss/compromise and revocation burden | **Rejected** |
| **Cloud KMS / HSM signing key** | External cloud IAM/KMS account | Requires distributing public key and custom verification docs | Avoids laptop custody, but adds cloud account/billing/IAM operational surface and still lacks SLSA provenance unless paired with in-toto | **Rejected** |

## Security implications

- **Defends against:** substituted GitHub Release assets or mirror downloads,
  tampered archives/MCP bundles/SBOMs/`SHA256SUMS`/`server.json`, branch
  dry-run confusion (when tag ref is pinned), self-hosted runner spoofing (when
  `--deny-self-hosted-runners` is used), and single-laptop signing key theft or
  loss.
- **Trust assumptions and limits:**
  - Relies on GitHub repository/tag administration, GitHub Actions OIDC,
    GitHub-hosted runner integrity, and Sigstore Public Good infrastructure
    (Fulcio, Rekor, TUF root).
  - A compromised maintainer able to push a `v*` tag or alter `release.yml` on
    that tag can produce a validly signed build for that tag, but the event is
    publicly logged in Rekor and bound to the exact git commit digest.
  - Historical releases (`v1.0.0` through `v1.2.0`) predate provenance signing
    and do not acquire signatures retroactively; they remain checksum-only.
  - Local `make release-dry` runs remain unsigned and unpublished; signing
    occurs only inside `.github/workflows/release.yml`.
  - `cosign verify-blob-attestation` verifies the Fulcio SAN identity (repo,
    workflow, ref) and OIDC issuer, while `gh attestation verify
    --deny-self-hosted-runners` additionally enforces the GitHub-hosted runner
    OID (`1.3.6.1.4.1.57264.1.11`).
  - Verifiers using Cosign MUST use `>= v3.1.3` or `>= v2.6.5` to avoid
    `GHSA-fx35-mq7g-6g98` (legacy raw-public-key bundle identity bypass).

## Consequences

- Every release workflow run after this change produces all 26 release files
  plus `tremelay_<version>.sigstore.json` after full CI passes and after CI
  self-verification succeeds.
- Owner-gated publication is unchanged: the owner still reviews the verified
  dry-run artifacts, checks the source ref and commit digest against the
  approved tag, and publishes the GitHub Release (including
  `tremelay_<version>.sigstore.json`).
- No custom cryptography and no new third-party signing dependencies are added.

## Tests and verification required

- `tools/release/install_test.go`: workflow gate, least-privilege permissions,
  40-hex SHA action pinning, 26-subject coverage including `server.json`,
  bundle export, CI self-verification before upload, no auto-publish, and
  documentation consistency across `README.md`, `SECURITY.md`,
  `THREAT_MODEL.md`, and this ADR.
- `tools/release/bundle_test.go`: positive, negative, and adversarial tests for
  `ValidateBundle` covering tampered files, missing/extra/duplicate subjects,
  path-traversal names, legacy media types, raw-public-key substitution,
  missing Rekor entries, self-hosted runner OID, branch/tag ref confusion,
  wrong signer URI, and malformed/oversized bundles.
- Live `workflow_dispatch` dry run of `.github/workflows/release.yml` on the PR
  branch confirming CI gate, bundle export, CI self-verification, genuine
  verification, tampered/policy-mismatch rejection, and zero release/tag
  publication.
