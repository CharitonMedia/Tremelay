# ADR 0037: Provider-assisted credential rotation

Status: Accepted pending owner veto

## Context

[Invariant 9](../../SECURITY_INVARIANTS.md) requires that automated credential
rotation validate the new credential before revoking the old one whenever safe
overlap is possible. Prior to this ADR, Tremelay only tracks lifecycle
reminders (`tremelay credential lifecycle --rotation-every`) and supports manual
secret replacement (`tremelay credential replace`), never coordinating with an
external provider (Issue #60).

Provider-assisted rotation introduces a multi-step external workflow that can
fail or crash between any two network or storage boundaries:

1. Ask the provider to mint a replacement without revoking the predecessor.
2. Durably record the minted candidate in the encrypted vault.
3. Independently validate that the candidate credential works.
4. Durably promote the validated candidate to active and reassess health.
5. Revoke the predecessor at the provider.
6. Clear pending rotation state.

The failure modes—not the happy path—define the design. A crash or provider
fault at any step must never lock the vault out of a working credential, revoke
an unvalidated predecessor, silently orphan an active minted token, or leave
credential state and the audit hash chain disagreeing (Invariants 4, 5, 6A, 9,
and 11).

## Decision

### 1. Trust boundary and principal separation

Provider-assisted rotation is strictly a **human control-plane operation**
exposed on `*Session` and `tremelay credential rotate`. It is NOT exposed on
`AgentPrincipal`, `AgentCapability`, `MCPEndpoint`, `tremelay daemon` agent
sockets, or `tremelay ssh-agent`.

- Neither the active secret, the minted candidate secret, an optional
  management credential secret, nor raw provider HTTP responses or error text
  are ever emitted to CLI output, logs, returned errors, audit rows, or
  notifications.
- Both active and staged candidate secrets are registered with
  `Session.redactor` on unlock, reload, and mint, and wiped from memory when
  superseded, rejected, promoted, abandoned, or locked.

### 2. General `RotationProvider` interface

`internal/vault` defines one provider-agnostic interface for overlap-safe
rotation:

```go
type RotationTarget struct {
    CredentialType string
    ProviderRef    string
    ExpiresAt      *time.Time
}

type MintedCredential struct {
    Secret         []byte
    ProviderRef    string
    PredecessorRef string
    ExpiresAt      *time.Time
}

type RotationProvider interface {
    Name() string
    SupportsType(credType string) bool
    Mint(ctx context.Context, authSecret, currentSecret []byte, target RotationTarget) (MintedCredential, error)
    Validate(ctx context.Context, candidateSecret []byte, candidateRef string) error
    Revoke(ctx context.Context, authSecret []byte, ref string) error
}
```

Contract rules enforced by the engine:

- `Name()` MUST return a canonical lowercase provider identifier
  (`[a-z][a-z0-9_]{0,63}`).
- `Mint` creates an overlapping replacement without revoking the predecessor.
  `authSecret` is the management credential's secret when `AuthCredentialID` is
  configured, or `currentSecret` for self-rotation. The returned
  `MintedCredential` MUST carry a non-empty valid `Secret` distinct from
  `currentSecret`, a valid non-empty `ProviderRef`, and a valid non-empty
  `PredecessorRef` distinct from `ProviderRef` (and equal to
  `target.ProviderRef` when supplied). Provider refs are restricted to
  `[A-Za-z0-9_-]{1,128}` to prevent path traversal or query injection into
  provider URLs.
- `Validate` receives ONLY `candidateSecret` and `candidateRef`—never
  `currentSecret` or `authSecret`—proving the newly minted credential itself
  authenticates before promotion or predecessor revocation (Invariant 9).
- `Revoke` MUST be idempotent: if the provider reports the target reference is
  already revoked or not found (e.g., HTTP 404), `Revoke` returns `nil` so
  crash-recovery retries converge cleanly.
- Provider calls execute OUTSIDE `Session.mu` via `duringCallback`, passing
  short-lived wiped copies of secrets and re-checking session liveness, audit
  sequence, reload counter, and defunct state upon return (`ErrConflict` on
  concurrent mutation).

### 3. Crash-safe 3-phase rotation state machine

Durable rotation metadata lives inside the DEK-authenticated `credential`
record in the encrypted vault document (`credential.Rotation`), never in
plaintext SQLite columns:

- `provider`: canonical provider name.
- `provider_ref`: non-secret provider identifier of the currently active secret.
- `pending`: present only while a rotation is in flight or awaiting cleanup,
  with `phase` in `{staged, revoking, cleanup}`:

| Phase | Active `c.Secret` | Encrypted `candidate_secret` | Meaning & recovery |
| --- | --- | --- | --- |
| `nil` (idle) | Current secret | Absent | No rotation in flight. |
| `staged` | **Old secret** | Present | Provider minted replacement and vault durably sealed it before validation. `--resume` validates and continues without re-minting; `--abort` revokes the candidate. |
| `cleanup` | **Old secret** | Wiped / absent | Validation failed or operator aborted while staged, and candidate revocation has not yet succeeded. Old secret stayed active and predecessor was never revoked. `--resume` or `--abort` retries candidate revocation. |
| `revoking` | **New secret** (`Gen++`) | Wiped / absent | Candidate passed validation and was durably promoted (with `UpdatedAt` and health reassessed atomically). Only predecessor revocation remains. `--resume` retries predecessor revocation; `--abort` fails closed because the new secret is already active. |

Step ordering and failure handling:

1. **Pre-flight & start audit:** Validate credential, type, provider, optional
   `AuthCredentialID`, and absence of a conflicting pending rotation. Commit
   `credential_rotate / allowed` BEFORE calling `Mint`. If this commit (or
   rollback witness finalization under ADR 0034) fails, `Mint` is never called.
2. **Mint & durable staging:** Call `provider.Mint`. Immediately register the
   returned bytes with `Session.redactor` and validate all invariants (distinct
   secret, distinct valid refs). Commit `Pending{Phase: "staged"}` +
   `credential_rotate / staged` BEFORE calling `Validate`. If this commit fails,
   make a best-effort `provider.Revoke` on the just-minted candidate ref and
   return the storage/witness error with the vault unchanged.
3. **Validate:** Call `provider.Validate` with ONLY the staged candidate.
   - On failure: wipe `CandidateSecret`, commit `Pending{Phase: "cleanup"}` +
     `credential_rotate / failed` (preserving old `c.Secret` untouched!), then
     attempt `provider.Revoke` on `CandidateRef`. If cleanup succeeds, clear
     `Pending` and commit `credential_rotate / aborted`. If cleanup fails, leave
     `Pending{Phase: "cleanup"}` durable and return `ErrRotationValidationFailed`.
4. **Atomic promotion:** On `Validate` success, in ONE atomic SQLite + witness
   transaction: replace `c.Secret` with `CandidateSecret`, increment `c.Gen`,
   update `c.Lifecycle.UpdatedAt = s.now()`, update `c.Lifecycle.ExpiresAt` if
   the minted credential reported one, run `planAssess` to reassess credential
   health (clearing `rotation_due` / `rotation_overdue` and prior-gen
   compromise findings), wipe `CandidateSecret`, set `c.Rotation.ProviderRef =
   CandidateRef`, set `Pending{Phase: "revoking", PredecessorRef}`, and append
   `credential_rotate / promoted` + `health_assess` (and any health notice).
   If this commit fails, the vault stays in `staged` with the old secret active
   and the predecessor untouched.
5. **Predecessor revocation & completion:** Call `provider.Revoke` on
   `PredecessorRef` using the newly promoted secret (or `AuthCredentialID`).
   - On failure: leave the new validated secret active (zero downtime) and keep
     `Pending{Phase: "revoking"}` durable, auditing `credential_rotate / failed`
     and returning `ErrRotationRevokeFailed`. A later `--resume` retries
     revocation.
   - On success (including idempotent 404 after a crash between provider revoke
     and vault commit): clear `Pending = nil` and commit
     `credential_rotate / completed`.

Guards against silent orphaning and permanent lock-in:

- `Session.Replace` refuses with `ErrRotationPending` while `Pending != nil` so
  an operator cannot accidentally discard a tracked staged candidate or
  unrevoked predecessor. When a manual `Replace` changes the secret bytes while
  idle, it clears any cached `Rotation.ProviderRef` so a subsequent rotation
  cannot target a stale remote credential.
- `Session.AbortRotation` revokes the candidate in `staged`/`cleanup` and
  refuses `revoking` with `ErrRotationPending`.
- `Session.AbandonRotation` (`--abandon`) is an explicit local-only operator
  escape hatch for a permanently unreachable or decommissioned provider: it
  wipes any `CandidateSecret`, clears `Pending`, preserves the active
  `c.Secret` untouched, and records `credential_rotate / aborted`.

`validateStored` enforces all structural invariants on `credential.Rotation` on
every `Unlock`, `reloadLocked`, and `VerifyAudit`; corrupted or inconsistent
pending state fails closed (`ErrCorrupt`).

### 4. First concrete provider: Cloudflare API Tokens (`cloudflare_api_token`)

The first built-in provider rotates Cloudflare User API Tokens
(`api_key` and `bearer_token` credential types) against the pinned origin
`https://api.cloudflare.com` using Go's standard library (`net/http`,
`encoding/json`) with zero new dependencies:

- **Verify predecessor identity:** `GET /client/v4/user/tokens/verify`
  authenticated with `currentSecret` ALWAYS runs before cloning or revoking;
  requires HTTP 200, `success: true`, `status == "active"`, valid `result.id`,
  and constant-time equality against any supplied or cached `ProviderRef`.
- **Clone policy scope and expiry:** `GET /client/v4/user/tokens/{predecessorRef}`
  authenticated with `authSecret`; verifies `result.id == predecessorRef`,
  `status == "active"`, non-empty `name`, and non-empty `policies`. Copies
  `policies` and `condition` verbatim without widening scope, and preserves
  `detail.expires_on` by default when no explicit `ExpiresAt` is requested.
- **Mint overlapping token:** `POST /client/v4/user/tokens` authenticated with
  `authSecret`; requires HTTP 200/201, `success: true`, valid `result.id`
  distinct from `predecessorRef`, valid HTTP header-safe `result.value`
  distinct from `currentSecret`, and verified `result.expires_on` matching the
  requested or inherited expiry (attempting best-effort revocation and failing
  closed if the provider omits or alters the expiry).
- **Validate candidate:** `GET /client/v4/user/tokens/verify` authenticated
  with `candidateSecret`; requires HTTP 200, `success: true`,
  `status == "active"`, and constant-time equality of `result.id` against
  `candidateRef`.
- **Revoke token:** `DELETE /client/v4/user/tokens/{ref}` authenticated with
  `authSecret`; requires HTTP 200 with `success: true` or HTTP 404 (idempotent
  already-revoked).

### 5. Network destination controls (Invariant 11)

All provider HTTP calls pass through `RotationHTTPClient`, which reuses
Tremelay's ADR 0005 / 0006 / 0025 broker transport controls:

- Strict canonical HTTPS URL validation (`classifyTarget`) pinned to the
  provider's configured origin (fixed to `https://api.cloudflare.com` for
  `cloudflare_api_token`).
- Single DNS lookup via `Session.lookupBroker` refusing private, loopback,
  link-local, CGNAT, multicast, and special-use addresses (`publicIPs`).
- `pinnedTransportDial` ignoring `HTTP_PROXY`, `HTTPS_PROXY`, and `ALL_PROXY`
  and dialing only the validated pinned IP:port (preventing DNS rebinding).
- Total refusal of HTTP redirects (`refuseRedirect`), so `Authorization: Bearer`
  is never forwarded to another origin.
- Bounded response body reads (`readLimited`), undecoded-encoding refusal, and
  immediate wiping of response body buffers after parsing.
- Network defense violations during rotation are audited on `credential_rotate`
  with `denied_ssrf`, `denied_redirect`, `denied_origin`, or
  `denied_destination`, preserving existing severity classification (`critical`
  for SSRF/redirect, `high` for origin mismatch).

### 6. Audit schema, detection, and witness durability

- Action `credential_rotate` uses existing audit hash version 4
  (`auditHealthVersion`, binding `CredID`, `CredType`, `Result`, and `CredGen`
  into `eventHashV4`) with `Reasons` always empty. No new audit hash version or
  SQLite migration is required.
- Plaintext audit rows never contain secrets, provider names, provider token
  IDs, URLs, or provider error strings.
- Closed result set: `allowed`, `staged`, `promoted`, `completed`, `aborted`,
  `failed`, `denied`, `denied_ssrf`, `denied_redirect`, `denied_origin`,
  `denied_destination`.
- Routine transitions (`allowed`, `staged`, `promoted`, `completed`, `aborted`)
  classify as `routine / info`; `denied`, `failed`, and `denied_destination`
  classify as `expected_denial / low` (without entering `broker_http` denial
  lookback or agent containment); `denied_ssrf` / `denied_redirect` classify as
  `critical` and `denied_origin` as `high`, engaging owner notification.
- Every commit goes through `commitBatchWrap`, integrating atomically with
  ADR 0034 rollback witnesses, ADR 0019 DEK passphrase rotation, and ADR 0024
  resident daemon reloads.

### 7. CLI surface

`tremelay credential rotate --path PATH --id ID [--provider NAME] [--provider-ref REF] [--auth-credential ID] [--expires RFC3339] [--resume | --abort | --abandon | --status] [--witness PATH]`

Outputs secret-free JSON metadata only. Bad flags use `parseHumanFlags` and
record an unattributed `credential_rotate / denied` row without echoing caller
arguments. `tremelay credential list` includes optional secret-free `rotation`
metadata when present.

## Alternatives considered

- **In-place value roll (`PUT /client/v4/user/tokens/{id}/value`) or GitLab
  `/rotate`.** Rejected: both revoke the old secret immediately on the server
  with zero overlap window, violating Invariant 9 and causing lockout on crash
  between provider response and vault commit.
- **Unpersisted in-memory rotation without staging.** Rejected: a crash during
  `Validate` or `Revoke` permanently forgets the minted or predecessor token ID,
  leaving orphaned active credentials at the provider.
- **Revoke predecessor before promoting new secret.** Rejected: any local
  commit/witness failure leaves the vault holding only a revoked credential.
- **Expose rotation over MCP or `AgentPrincipal`.** Rejected: agents are
  untrusted in Tremelay's threat model and must not mutate vault custody or
  revoke upstream credentials.
- **Add third-party cloud SDKs.** Rejected: violates dependency minimalism;
  Cloudflare's v4 JSON API requires only Go's standard library.

## Security implications and remaining limits

- **Crash before staging commit:** If the process crashes (e.g. `SIGKILL` or
  power loss) *after* the provider creates a new token in `Mint` and *before*
  the vault commits `staged`, the vault has no record of the minted token; the
  old credential remains active and the operator must inspect provider audit
  logs for the unrecorded token. Best-effort `Revoke` runs on non-fatal commit
  errors.
- **Overlap window:** While a rotation is in `staged` or `revoking`, two valid
  credentials temporarily coexist at the provider by design (Invariant 9). If
  revocation fails persistently, the predecessor remains valid until `--resume`
  succeeds or the operator revokes it at the provider.
- **Self-rotation privileges:** Rotating a token with itself requires that token
  to hold Cloudflare `API Tokens: Edit` permission. Narrowly scoped tokens
  should be rotated via `--auth-credential` referencing a separate management
  credential in the vault.
- **Provider scope fidelity:** `cloudflare_api_token` clones the predecessor's
  `policies` and `condition` JSON verbatim; it does not interpret or audit
  provider-side IAM semantics.
- **Live provider evidence:** Automated tests exercise a synthetic local TLS
  provider implementing Cloudflare's v4 token API with disposable synthetic
  credentials; no live Cloudflare account is called by CI.

## Consequences

- Operators can execute overlap-safe rotations and recover cleanly from mid-way
  crashes or transient provider failures via `tremelay credential rotate`.
- Additional providers (e.g. AWS IAM, OpenBao, GitLab project tokens) can be
  added behind `RotationProvider` without changing the vault state machine,
  audit format, or failure-recovery semantics.
- Older binaries without `credential_rotate` in their allowlist fail closed on
  vaults containing rotation audit rows or `rotation` document metadata.

## Tests and verification

- `internal/vault/rotate_test.go`:
  - Happy-path overlap rotation (both self-rotation and delegated
    `AuthCredentialID`), strict call-order proof (`allowed` -> `Mint` ->
    `staged` -> `Validate` -> `promoted`+`health_assess` -> `Revoke` ->
    `completed`), `Gen`/`UpdatedAt`/`ExpiresAt` updates, health finding
    clearing (`rotation_overdue`, prior-gen `compromised`), and grant/daemon
    handle-pinning interaction.
  - Exhaustive failure-mode and crash-recovery matrix:
    - Pre-`Mint` audit/witness failure (provider `Mint` not called).
    - `Mint` error and adversarial `Mint` outputs (empty secret, identical
      secret, `ProviderRef == PredecessorRef`, path-traversal ref, mismatched
      `PredecessorRef`).
    - Staging commit fault (vault untouched, best-effort orphan cleanup).
    - Crash after staging -> reopen -> old secret active -> `Resume` completes
      without re-minting; and `AbortRotation` cleans up cleanly.
    - `Validate` failure -> Invariant 9 proof (never promoted, predecessor
      never revoked, `CandidateSecret` wiped, cleanup revoke succeeds or stays
      durable in `cleanup` phase for retry).
    - Promotion commit fault (stays `staged`, old secret active, predecessor
      never revoked).
    - Crash after promotion -> reopen -> new secret active -> `Resume` revokes
      predecessor and completes.
    - `Revoke` failure (new secret stays active, `revoking` persists, retry
      completes).
    - Crash after provider `Revoke` before completion commit -> idempotent 404
      retry converges to `completed`.
    - Concurrent vault modification (`ErrConflict`) during `Mint`, `Validate`,
      and `Revoke`.
    - `Session.Replace` refused while pending (`ErrRotationPending`);
      `AbortRotation` refused in `revoking`; `AbandonRotation` clears pending
      cleanly while preserving active secret.
    - Hardened rollback witness (ADR 0034), `ChangePassphrase` (DEK rotation),
      and `Backup`/`Restore` compatibility across in-flight rotations.
  - Cloudflare provider (`cloudflare_api_token`) against synthetic TLS server:
    - Self-rotation (including `/verify` ref discovery), delegated management
      credential, policy/condition preservation, expiry sync, idempotent 404
      revoke, wrong verify ID rejection, inactive token rejection, empty
      policies rejection, path-traversal ID rejection, and full network
      defenses (SSRF private IP, redirect 3xx without credential forwarding,
      proxy ignored, non-HTTPS rejected).
  - Secret custody & audit integrity:
    - Sentinel old secret, candidate secret, management secret, and provider
      error strings echoing them absent from logs, errors, audit rows,
      notifications, and plaintext SQLite.
    - Tampered/corrupt `rotation`/`pending` document fields fail closed on
      `Unlock` and `VerifyAudit`.
    - `TestNoGetSecretMethod` confirms `AgentPrincipal` gains no rotation or
      secret retrieval method.
- `cmd/tremelay/rotate_test.go` and `cmd/tremelay/human_flag_echo_test.go`:
  - End-to-end CLI rotation, `--status`, crash/resume, `--abort`, `--abandon`,
    witness mode, `audit verify`, `credential list` rotation metadata, no
    secret leakage on stdout/stderr, and flag parse error non-echo.
