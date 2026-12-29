# ADR 0031: Build provenance without automated publication

Status: Proposed

Amends ADR 0027. The dry-run release workflow calls the same complete CI
workflow on the exact source ref before building anything. Only the artifact
job receives OIDC and attestation-write permission; repository contents stay
read-only. It attests the exact CLI archives, MCP bundles, SBOMs and checksums,
then uploads the files as workflow artifacts. No tag, GitHub Release or release
asset is created automatically. The owner still approves publication.

Acceptance: no artifact job follows a failed or canceled security gate; each
CLI archive and MCP bundle verifies against this repository and release
workflow using GitHub CLI; an altered archive fails verification. Check the
source ref and digest against the exact approved release tag before distribution.
Legacy unsigned artifacts do not acquire provenance retroactively.
