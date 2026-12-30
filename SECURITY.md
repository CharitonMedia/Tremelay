# Security Policy

Tremelay is released security software (v1). Its limits are stated as facts in the README: no independent security audit yet, new releases built by the release workflow carry keyless Sigstore build provenance bundles ([ADR 0031](docs/adr/0031-release-provenance.md)) while historical releases (`v1.0.0`–`v1.2.0`) remain checksum-only, and brokered response content is not screened for prompt injection (H1).

## Reporting vulnerabilities

Report a vulnerability privately through GitHub: open the repository's **Security** tab and choose **Report a vulnerability**. Do not publish exploitable details in a public issue.

## Security posture

The project treats secret non-disclosure, authorization boundaries, audit integrity, and destination controls as core product requirements. See `SECURITY_INVARIANTS.md` and `THREAT_MODEL.md`.
