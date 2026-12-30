# ADR 0035: TOTP code generation (`totp_generate`)

Status: Accepted

## Context

`VISION.md` lists TOTP seeds as an intended credential type, and Tremelay already
accepts `--type totp` when storing credentials. Generating a time-based one-time
password (RFC 6238) from a vault-held seed without disclosing the seed to an
agent was not yet implemented (Issue #59).

This ADR defines the smallest complete slice: one new grant operation,
`totp_generate`, on one credential type (`totp`), returning the current 6-digit
code and its 30-second window expiry while keeping the seed inside the vault.

The threats in view are secret extraction (seed disclosure or parser echo),
scope escalation (using another credential, class, or operation), replay of a
revoked grant, excessive but nominally valid use, audit tampering, and
unintended response/log disclosure. No network destination is involved.

## Decision

### 1. Operation and grant shape

`totp_generate` (`OpTOTPGenerate`) is a closed-set grant operation distinct from
`http_request`, `http_broker`, `local_artifact_attest`, `ssh_userauth`, and
`sign`.

- Issuing `totp_generate` requires an exact credential ID (`--credential`),
  never a credential class (`--class`), and `totp_generate` as the sole
  operation on the grant.
- The referenced credential MUST have type `totp` (`CredTypeTOTP`).
- The resource uses the existing 256-byte exact-match rule (`validateResource`)
  and rejects `*`.
- SSH and HTTP broker grant fields are forbidden on `totp_generate` grants.
- No seed-derived digest is stored in `key_id` or exposed in capability
  discovery: TOTP uses a symmetric shared secret, so storing or advertising a
  digest would create an offline verifier without providing public-key
  authentication.
- At `IssueGrant`, the stored seed MUST parse as a valid Base32 TOTP seed. A
  stored document whose `totp_generate` grant violates any of these invariants
  fails closed on unlock (`ErrCorrupt`).

### 2. RFC 6238 library and dependency justification

RFC 6238 code generation uses `github.com/pquerna/otp v1.5.0` (importing only
`github.com/pquerna/otp` and `github.com/pquerna/otp/totp`), rather than
reimplementing HOTP/TOTP truncation.

Per `AGENTS.md`, adding a dependency affecting authentication/cryptographic
operations requires explicit justification:

- `github.com/pquerna/otp` is a mature, widely deployed Go RFC 4226 / RFC 6238
  implementation built on Go's standard library (`crypto/hmac`, `crypto/sha1`,
  `encoding/base32`).
- Tremelay imports only `otp` and `otp/totp`; it does not import QR/barcode
  rendering (`github.com/boombuler/barcode` appears only as an indirect module
  requirement in `go.mod` and is never linked into the binary).
- Parameters are fixed: SHA-1, 6 digits, 30-second period, evaluated strictly on
  the trusted session clock (`s.evaluationTime()`). Callers cannot supply a
  clock, skew, algorithm, digit count, or period.

### 3. Seed encoding and bounds

`parseTOTPSeed` accepts only RFC 4648 Base32 ASCII seeds:

- Raw secret length is bounded to `1..216` bytes before parsing.
- An optional single trailing `\n` or `\r\n` is stripped.
- Alphabet is restricted to ASCII `A-Z`, `a-z`, `2-7`, and trailing `=`.
  Internal whitespace, control bytes, NUL, `otpauth://` URIs, and raw binary
  are rejected.
- Canonical re-encoding is checked in constant time after decoding, rejecting
  non-zero unused trailing pad bits and malformed padding lengths.
- Decoded seed length MUST be `10..128` bytes (80–1024 bits), covering standard
  80-bit and 160-bit+ RFC 6238 seeds while rejecting trivial or oversized keys.
- Temporary seed buffers are wiped before returning. Failures return fixed
  `ErrTOTPFailed` with no seed bytes or parser text.

### 4. Redaction boundary: is a 6-digit code a secret?

Under [Invariant 5 and 5A](../../SECURITY_INVARIANTS.md):

- **The seed** is a long-term secret. It remains encrypted in the vault, is
  registered with `Session.redactor` on `Put`, `Replace`, and `Unlock`, is wiped
  from temporary buffers after use, and MUST NEVER appear in agent responses,
  audit rows, logs, errors, or notifications.
- **The 6-digit code** is a short-lived authentication credential intentionally
  released to the authorized agent. It is **NOT** added to `Session.redactor` or
  to `http_broker` response redaction:
  1. Adding every generated 6-digit string to a session-wide redactor would
     accumulate unbounded state over a long-lived daemon's lifetime.
  2. Matching arbitrary 6-digit substrings would corrupt unrelated logs,
     timestamps, numeric IDs, and HTTP responses without improving security.
- Instead, the code is protected by **secret-free dataflow by construction**:
  audit rows, logs, fixed errors, and notifications carry only fixed codes and
  identifiers and never receive the generated code.

### 5. Agent surfaces, handle pinning, and wire framing

- **Go API:** `AgentPrincipal.GenerateTOTP(TOTPGenerateRequest) (TOTPCode, error)`
  returns `Code` (6 ASCII decimal digits preserving leading zeros) and
  `ExpiresAt` (UTC end of the current 30-second window, `((unix/30)+1)*30`).
  Human `*Session` does not export this operation. `AgentPrincipal.Authorize`
  screens that the credential is `totp`, `active`, and parseable without
  generating a code.
- **AgentCapability (TLV v1, ADR 0017):**
  - `list_capabilities` and `describe_capability` emit the 5-field entry
    (`handle`, `operation`, `resource`, `status`, `expiry`) with no `key_id`,
    no credential ID, and no seed digest.
  - Each handle pins `credGen` (`c.Gen`), matching `http_request` and
    `http_broker` (ADR 0021). Replacing the credential bumps `Gen`, marks the
    old handle `revoked` on describe/re-list, and denies invoke on that handle
    with `denied_credential` rather than silently retargeting. A fresh adapter
    discovers the replacement generation.
  - `invoke_capability` accepts only `handle` (supplying `payload` or HTTP
    fields is denied as `malformed`).
  - Response uses new TLV field IDs `29` (`code`, string, 6 ASCII digits) and
    `30` (`expires_at`, canonical UTC RFC3339Nano string). Retired IDs `16–19`
    remain unused. Closed error code `totp_failed` maps `ErrTOTPFailed` to
    `"totp generation failed"`.
- **MCP (ADRs 0018, 0020, 0021, 0024):** Both `2026-07-28` and stdio
  `2025-06-18`/`2025-11-25` (including `tremelay daemon` / `tremelay mcp --daemon`)
  expose `totp_generate` through the existing three tools with JSON output
  `{"code":"123456","expires_at":"...Z"}`.
- **CLI:** `tremelay grant create --operation totp_generate ...` works with
  existing flags. There is no agent-facing CLI.

### 6. Audit, detection, and witness durability

- Action `totp_generate` uses existing audit hash version 2 (no hash-version
  change). The seed, code, and resource string are not audit fields.
- Two-phase durable audit matches ADR 0012:
  1. `allowed` commits before the seed is used to generate a code.
  2. An optional test fault hook runs unlocked, followed by `totpStillBound`
     rechecking session liveness, witness/reload adoption, agent state, grant
     revocation/expiry, credential lifecycle/generation, and seed identity.
  3. `completed` commits before the code is returned. If either write (or
     witness finalization under ADR 0034) fails, the code is withheld and a
     fixed error is returned.
- `denied_revoked` on `totp_generate` classifies as `replay` / `high`, engaging
  existing notification and containment policies. `failed` and ordinary denials
  classify as `expected_denial` / `low` and do not enter the `broker_http`
  repeated-denial lookback.

## Alternatives considered

- **Implement RFC 6238 directly in `internal/vault`.** Rejected: Issue #59 and
  Invariant 10 call for a mature library rather than hand-rolled OTP code.
- **Add generated 6-digit codes to `Session.redactor`.** Rejected: causes
  unbounded memory growth in resident daemons and false-positive redaction of
  unrelated 6-digit numbers while offering no protection beyond keeping the code
  out of audit/log/error dataflows by construction.
- **Accept `otpauth://totp/...` URIs and caller/seed-chosen parameters.**
  Rejected for this slice: URI parsing and variable algorithms/periods/digits
  widen parser surface beyond the 6-digit SHA-1 30s contract.
- **Store a SHA-256 hash of the seed in `grant.KeyID`.** Rejected: exposes a
  secret-derived digest for a symmetric secret; handle-level `credGen` pinning
  prevents silent retargeting without exposing any digest.

## Security implications and remaining limits

- The seed never leaves the vault and is never retrievable by an agent.
- A released 6-digit code remains valid for up to 30 seconds at the relying
  party; revoking or expiring the grant stops subsequent generations but cannot
  recall a code already returned.
- Repeated calls within the same 30-second step return the same code; each call
  produces its own `allowed`/`completed` audit pair.
- Code correctness depends on host clock accuracy; callers cannot supply time.
- Non-SHA-1 algorithms, 8-digit codes, non-30s periods, HOTP, and `otpauth://`
  URIs are outside this slice and fail closed.

## Consequences

- Operators store Base32 TOTP seeds with `tremelay credential put --type totp`
  and issue exact grants with `tremelay grant create --operation totp_generate`.
- Older binaries without `totp_generate` in their allowlists will reject vaults
  containing `totp_generate` grants or audit rows (fail-closed upgrade only).
- `go.mod` gains `github.com/pquerna/otp v1.5.0` (and unused indirect
  `github.com/boombuler/barcode`).

## Tests and verification

- `internal/vault/totp_test.go`:
  - RFC 6238 SHA-1 test vectors (including leading-zero codes) and 30-second
    window boundary `expires_at` verification across seed lengths (10–128 bytes).
  - Seed parser validation: uppercase/lowercase, canonical padding, trailing
    LF/CRLF, rejection of `otpauth://`, non-canonical pad bits, invalid lengths,
    internal whitespace, NUL/control bytes, oversized inputs, and no seed echo.
  - Deny-by-default authorization: class grants, combined operations, non-`totp`
    credentials, legacy/other grants, wrong principal/credential/resource,
    expiry, revocation, suspension, non-`active` lifecycle, locked/stale
    sessions, `get_secret` probe, and corrupted grant documents on unlock.
  - Two-phase audit durability & fault injection: `allowed` write failure,
    `completed` write failure, post-`allowed` fault, callback revocation/expiry/
    suspension/replacement recheck (`totpStillBound`), audit shape tampering,
    `replay`/`high` notification & containment, and non-interference with
    `broker_http` lookback.
  - Redaction & no-leakage (Invariants 1, 5, 5A): synthetic sentinel seed absent
    from responses, MCP frames, audit, logs, errors, notifications, and SQLite;
    generated 6-digit code absent from audit, logs, errors, notifications, and
    SQLite; unrelated 6-digit log lines are NOT falsely redacted by
    `Session.redactor`.
  - Exact `AgentCapability` & `MCPEndpoint` (both `2026-07-28` and stdio
    profiles): discovery, describe, invoke, malformed argument rejection,
    duplicate-grant non-retargeting, `Replace` (`credGen`) invalidation, and
    witness-backed durability.
- `internal/vault/logic_test.go`:
  - `TestNoGetSecretMethod` updated (per Invariant 13) to cover `GenerateTOTP`
    on `*AgentPrincipal` (exact 2-field request, exact 2-field response, no
    export on human `*Session`).
- `cmd/tremelay/totp_test.go`:
  - End-to-end CLI (`credential put --type totp`, `grant create --operation
    totp_generate`, `capability list/authorize`, `audit verify`) and live
    `tremelay daemon` + `tremelay mcp --daemon` invocation.
