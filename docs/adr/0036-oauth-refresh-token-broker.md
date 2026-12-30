# ADR 0036: OAuth 2.0 refresh-token brokering (`oauth_broker`)

Status: Accepted

## Context

`VISION.md` lists OAuth credentials (`oauth`) as an intended credential type and
an OAuth token broker as an intended mechanism. Tremelay already permits storing
`--type oauth` credentials, but no grant operation or broker exchanges a stored
refresh token for an access token and applies it to an authorized API call
(Issue #56).

The hard requirement is not HTTP mechanics: it is that the broker must possess
**both** the long-lived refresh token (plus optional client secret) and the
short-lived access token while strictly upholding Security Invariants 1, 5, 6A,
11, and 12:

- **Invariant 1:** Neither the refresh token, the client secret, nor the access
  token is ever retrievable by an agent.
- **Invariant 5 / 5A:** None of those secret values (nor raw provider error
  bodies, token URLs, or headers) may appear in audit records, logs, errors, or
  notifications.
- **Invariant 6A:** When the provider rotates the refresh token or revokes the
  grant (`invalid_grant`), the encrypted vault state mutation and its audit row
  must commit atomically (including rollback-witness finalization under ADR
  0034).
- **Invariant 11:** Both the provider's token endpoint (`token_url`) and the
  granted API resource server must obey public-HTTPS canonicalization, DNS
  public-IP pinning, proxy refusal, and redirect refusal.
- **Invariant 12:** API response bodies and allowlisted headers must be capped,
  UTF-8-validated, and redacted against **all** active secrets (the access
  token, current refresh token, any rotated-away refresh token from the same
  exchange, and optional client secret), failing closed if any spelling
  survives.

This ADR defines the smallest complete slice: one new grant operation,
`oauth_broker`, on one credential type (`oauth`), reusing the prefix-scoped
request/response projection and wire contract of ADR 0025 (`http_broker`).

## Decision

### 1. New closed-set operation (`oauth_broker`)

`oauth_broker` (`OpOAuthBroker`) is a distinct closed-set grant operation,
separate from `http_request`, `http_broker`, `local_artifact_attest`,
`ssh_userauth`, `totp_generate`, and `sign`.

- Widening `http_broker` implicitly when `credential.Type == "oauth"` is
  rejected: an `oauth_broker` grant authorizes outbound token-endpoint traffic
  (potentially to a separate issuer origin) and automated vault persistence of
  rotated refresh tokens / provider revocation state. Existing `http_broker`
  grants must never silently acquire that authority.
- Issuing `oauth_broker` requires:
  - an exact credential ID (`--credential`), never a credential class (`--class`),
  - `oauth_broker` as the sole operation on the grant,
  - the referenced credential to have type `oauth` (`CredTypeOAuth`), lifecycle
    state `active`, and a stored secret that parses strictly as a valid OAuth
    refresh-token credential,
  - a canonical `https://host[:port]/prefix` resource (ADR 0025 `brokerScope`
    and `brokerGrantResourcePolicy`),
  - an explicit non-empty sorted subset of `GET, HEAD, POST, PUT, PATCH, DELETE`
    (`HTTPMethods`),
  - Bearer injection only (`HTTPInject` omitted or `"bearer"`, normalized to
    `"bearer"` in the stored grant; `header`, `basic`, `query`, and any
    non-empty `HTTPInjectName` are refused, per RFC 6750 / OAuth 2.1),
  - no SSH fields and no `key_id`.
- Stored vaults whose `oauth_broker` grants violate any of these invariants
  fail closed on unlock (`ErrCorrupt`).

### 2. Stored `oauth` credential secret format

The encrypted credential payload for an `oauth_broker`-usable `oauth`
credential is a strict UTF-8 JSON object (maximum 32 KiB, no unknown fields, no
duplicate keys, no trailing data):

```json
{
  "token_url": "https://auth.example.com/oauth/token",
  "client_id": "client-123",
  "client_secret": "optional-secret",
  "client_auth": "basic | post | none",
  "refresh_token": "rt_...",
  "scope": "optional space-delimited scope"
}
```

- `token_url` (required): canonical public HTTPS URL (`https://host[:port]/path`,
  lowercase DNS host with at least two labels, no IP literal or obfuscated IP,
  no special-use/loopback/private host, no `:443`, no userinfo, no query, no
  fragment, no percent-encoding, no backslash, no `//`, no `.`/`..`, no control
  bytes, max 256 bytes, non-empty path). Binding `token_url` inside the
  encrypted credential prevents an agent—or a grant misconfiguration—from
  sending a refresh token to an unrelated token endpoint.
- `client_id` (required): 1..256 printable ASCII bytes (`0x20..0x7e`, no leading
  or trailing space, no control bytes).
- `client_secret` (optional): 1..4096 printable ASCII bytes (`0x21..0x7e`).
- `client_auth` (optional): closed set `""`, `"basic"`, `"post"`, `"none"`.
  - `""` defaults to `"basic"` when `client_secret` is present and `"none"`
    when absent.
  - `"basic"` requires `client_secret != ""` and sends RFC 6749 §2.3.1 HTTP
    Basic auth (`Authorization: Basic base64(url.QueryEscape(client_id)+":"+url.QueryEscape(client_secret))`),
    omitting client credentials from the form body.
  - `"post"` requires `client_secret != ""` and sends `client_id` and
    `client_secret` in the `application/x-www-form-urlencoded` body.
  - `"none"` requires `client_secret == ""` and sends `client_id` in the form
    body (public client).
- `refresh_token` (required): 1..8192 printable ASCII bytes (`0x21..0x7e`).
- `scope` (optional): 1..1024 bytes of single-space-delimited RFC 6749 §3.3
  scope tokens.

To satisfy Invariant 5 on logs and errors without unbounded memory growth,
`Session.redactor` stores each credential's secrets in a bounded per-credential
slot (`raw` JSON plus extracted `refresh_token` and `client_secret`) on `Put`,
`Replace`, `Unlock`, `UnlockWithWitness`, `reloadLocked`, and refresh-token
rotation; rotating replaces that credential's slot (retaining only the current
and immediately superseded in-flight refresh token and wiping older entries).

### 3. Access-token caching, clock skew, and singleflight serialization

- Access tokens are cached **in memory only** on `*Session`, never persisted to
  SQLite, backups, or witness files.
- Cache entries are keyed by credential ID and bound to `(credGen, sha256(refresh_token))`.
- All expiry calculations use the trusted session clock (`s.evaluationTime()`);
  callers cannot supply time or skew.
- `fetchedAt` is captured **before** sending the refresh HTTP request (so
  network latency errs conservatively toward earlier expiry).
- Fixed clock-skew margin `oauthClockSkew = 30s`:
  - `expires_in` must be a non-negative JSON integer when present; negative,
    fractional, non-numeric, or overflowing values fail closed as
    `ErrBrokerUpstream`.
  - If `expires_in` is absent, `0`, or `<= 30s`, the access token is used for
    that single call and **not** cached.
  - Cache TTL is capped at 24 hours (`maxOAuthCacheTTL`).
  - A cached entry is valid only while `!now.Before(fetchedAt - 30s)` and
    `now.Before(fetchedAt + ttl - 30s)`.
- **Singleflight refresh coordination:** A per-credential in-flight signal map
  on `*Session` serializes concurrent refreshes of the same credential while
  `Session.mu` is released for network I/O. Concurrent callers wait for the
  in-flight refresh rather than racing the same rotating refresh token (which
  triggers RFC 9700 reuse-detection revocation).
- **Zeroing and invalidation:** Cached access tokens are explicitly zeroed
  (`wipe`) and evicted on `Session.Lock()`, passphrase rekey, `Session.Replace`,
  provider revocation, `401 Unauthorized` from the resource server, and
  `reloadLocked()` whenever a credential is removed, its generation/state
  changes, or its refresh token changes.

### 4. Refresh-token rotation and provider-side revocation

Every refresh POSTs `grant_type=refresh_token` to `token_url` over the existing
hardened broker transport (`lookupBroker` -> `publicIPs` -> first public IP pin
-> `pinnedTransportDial`, ignoring `HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY`,
refusing all redirects, 10s timeout, 32 KiB response cap, rejecting undecoded
`Content-Encoding`, `206`/`Content-Range`, duplicate JSON keys, and non-Bearer
`token_type`). No new third-party dependency is added; Go's standard library
plus Tremelay's pinned transport handle RFC 6749 §6 directly.

- **Rotation on refresh:** When a `200 OK` response includes a non-empty
  `refresh_token` differing (in constant time) from the stored one, the broker
  re-marshals the credential JSON preserving all other fields, preserves
  `credential.Gen` and `credential.Health` (so live agent handles stay valid
  and `matchHealth` remains intact), updates `Lifecycle.UpdatedAt`, registers
  the new refresh token in `Session.redactor`, and atomically commits the
  updated encrypted document together with an `oauth_refresh` (`rotated`) audit
  row (including witness finalization under ADR 0034). If a human concurrently
  replaced the credential (`c.Gen` changed while the refresh was in flight), the
  broker refuses to overwrite the replacement and fails closed (`ErrConflict`).
  If the vault commit fails, the access token is wiped and never used.
- **Provider-side revocation (`invalid_grant`):** When `token_url` responds with
  HTTP `400` or `401` and JSON `{"error":"invalid_grant",...}`, the broker
  evicts and wipes any cached access token, atomically transitions the
  credential's `Lifecycle.State` from `active` to `revoked` (`StateRevoked`,
  valid only on `oauth` credentials) alongside an `oauth_refresh`
  (`provider_revoked`) audit row, and returns `ErrDeniedCredential`. Subsequent
  calls fail closed locally without contacting `token_url` or the API, and
  `list_capabilities` / `describe_capability` report `status: "revoked"`. The
  human owner recovers by running `tremelay credential replace` with a new
  valid OAuth credential (replacing with identical revoked bytes is refused; a
  new valid payload restores `StateActive` and bumps `c.Gen`).
- **Transient token-endpoint errors:** `5xx`, network/timeout errors,
  malformed JSON, or non-`invalid_grant` `4xx` responses record `oauth_refresh`
  (`upstream_error`) and fail closed with `ErrBrokerUpstream` without altering
  the stored refresh token or credential state. Provider `error_description` and
  `error_uri` are discarded unread and never logged, audited, or returned.
- **Resource-server `401 Unauthorized` handling:** Every `401` (whether from a
  cached token, a freshly fetched token, or a retry replacement) immediately
  evicts and wipes the cached access token so rejected tokens are never reused.
  For previously cached tokens on safe methods (`GET`, `HEAD`), the broker
  performs at most one forced refresh and retry (after discarding the 401 body
  and rechecking liveness, grant validity, and exact handle binding); if that
  refresh returns `invalid_grant`, the credential transitions to `StateRevoked`
  immediately. For non-idempotent methods (`POST`, `PUT`, `PATCH`, `DELETE`)
  and fresh-token `401`s, the broker evicts the cache and returns the redacted
  `401` without automatic replay.

### 5. Dual-token response redaction (Invariant 12)

API response projection generalizes ADR 0025's `projectResponse` to scan and
redact **every** secret in scope for the call:

1. the `access_token` sent on the API request (and any evicted cached access
   token if a safe-method 401 retry occurred),
2. the active `refresh_token`,
3. the previous `refresh_token` if rotation occurred during this call, and
4. `client_secret` if configured.

All spellings (`credentialForms` — raw, mixed percent-escapes, 4 base64
variants, upper/lower hex, JSON-escaped) and `shiftedBase64` runs for every
secret in that set are applied to both response headers and body, including
truncation-tail stripping, `body_base64` leak checks, and final MCP JSON
serialization leak checks. Any surviving form withholds the entire response as
`ErrBrokerUpstream`.

The token-endpoint response body never reaches the agent under any condition
and is wiped immediately after parsing.

### 6. Audit, risk classification, and witness durability

- API calls use existing `broker_http` (`actionBroker`, hash version 2) with
  `operation = "oauth_broker"`, preserving all ADR 0006/0025/0028 denials,
  two-phase `allowed` -> `completed` / `upstream_error` / `denied_redirect`
  durability, abuse-hook checks, destructive-method policy, and M5 repeated-
  denial lookback.
- Token refreshes add `oauth_refresh` (`actionOAuthRefresh`, hash version 2)
  with `agent_id`, `grant_id`, `credential_id`, `credential_type = "oauth"`,
  `operation = "oauth_broker"`, and closed result set:
  `allowed` (committed before transmitting `refresh_token`), `completed`,
  `rotated` (atomic with encrypted refresh-token update), `provider_revoked`
  (atomic with `StateRevoked` transition), `upstream_error`,
  `denied_destination`, and `denied_redirect`.
- Risk classification (`risk.go`):
  - `oauth_refresh` `denied_redirect` -> `redirect_escape` / `critical`
  - `oauth_refresh` `allowed`, `completed`, `rotated`, `upstream_error` ->
    `routine` / `info`
  - `oauth_refresh` `denied_destination`, `provider_revoked` ->
    `expected_denial` / `low` (does not falsely suspend the agent or enter the
    `broker_http` denial lookback)
- Neither `oauth_refresh` nor `broker_http` ever stores `token_url`, API URL,
  `client_id`, `client_secret`, `refresh_token`, `access_token`, `scope`, or
  provider error text.

### 7. Agent, capability, MCP, and CLI surfaces

- **Go API:** `AgentPrincipal.BrokerOAuth(HTTPRequest) (HTTPResponse, error)`
  (not exported on human `*Session`). Reuses `HTTPRequest` and `HTTPResponse`
  directly. `TestNoGetSecretMethod` is updated (per Invariant 13) to pin its
  exact signature and confirm human `*Session` does not export it.
- **AgentCapability (TLV v1) and MCP (all 3 protocol revisions + daemon):**
  - `list_capabilities` / `describe_capability` emit the same 7-field entry as
    `http_broker` (`handle`, `operation: "oauth_broker"`, `resource`, `status`,
    `expiry`, `methods`, `injection: "bearer"`), pinning `credGen`, `methods`,
    and `injection`. No `token_url`, `client_id`, `client_secret`, or token
    bytes are disclosed.
  - `invoke_capability` uses the exact same request arguments (`handle`,
    `method`, `path`, optional `query`, `headers`, `body_base64`) and response
    projection (`status_code`, `headers`, `body`/`body_base64`, `truncated`) as
    `http_broker`. Zero new TLV field IDs are allocated.
- **CLI:** Existing `tremelay credential put --type oauth` and
  `tremelay grant create --operation oauth_broker --method ... --resource ...`
  work without new flags (`--inject` may be omitted or `"bearer"`).

## Alternatives considered

- **Return short-lived access tokens to the agent.** Rejected: directly
  violates Issue #56's preference and Invariant 1; a compromised agent could
  exfiltrate or replay the bearer token against arbitrary provider endpoints
  outside the grant's origin/path/method scope.
- **Widen `http_broker` to auto-refresh `oauth` credentials.** Rejected:
  silently expands authority of existing `http_broker` grants to contact token
  endpoints and mutate vault state.
- **Depend on `golang.org/x/oauth2`.** Rejected: brings its own HTTP client,
  token source caching, and redirect/proxy behavior that bypass Tremelay's
  `pinnedTransportDial`, `Session.mu`, `s.evaluationTime()`, buffer wiping, and
  transactional rotation commits.
- **Increment `credential.Gen` on automatic refresh-token rotation.** Rejected:
  would invalidate live `AgentCapability` / MCP handles on every provider
  rotation and conflict with `health.go`'s `matchHealth` generation binding.
  `c.Gen` remains the human replacement generation; `Session.Replace` still
  bumps `c.Gen` and invalidates pre-existing handles.

## Security implications and remaining limits

- Neither the refresh token, client secret, nor access token ever leaves the
  broker to an agent, audit record, log, or error message.
- A provider that encodes an echoed access token with a custom cipher or splits
  it across fields remains the same ADR 0025 residual limit for literal
  redaction scans.
- Cross-process refresh coordination (two separate Tremelay processes holding
  unlocked sessions against the same vault file simultaneously) is bounded by
  optimistic compare-and-swap (`ErrStale`); deployments should run one resident
  `tremelay daemon` per vault.
- Access tokens are cached in process memory only; restarting the daemon
  triggers a fresh token exchange on the next authorized call.
- OAuth 2.0 interactive authorization-code flows (browser login/PKCE to obtain
  the initial refresh token) are out of scope; the human operator stores the
  initial refresh token credential via the control plane.

## Acceptance criteria

Synthetic credentials and local TLS test upstreams exclusively. No live OAuth
provider is contacted.

1. **Credential parsing & grant validation:** Strict JSON validation for
   `oauth` credentials (all three `client_auth` modes: `basic`, `post`, `none`,
   optional `scope`, duplicate-key/unknown-field/SSRF/non-HTTPS/query/fragment
   `token_url` rejection). `IssueGrant` and `Unlock` fail closed on non-`oauth`
   credentials, class grants, combined operations, non-bearer injection,
   `inject_name`, SSH fields, invalid `token_url`, or corrupted stored grants.
2. **End-to-end refresh & brokering:** Cold-cache call exchanges refresh token
   at `token_url` (verifying exact RFC 6749 §2.3.1 Basic, POST, and public
   client encodings) and calls the granted API with `Authorization: Bearer
   <access_token>`, returning redacted `HTTPResponse`.
3. **Access-token caching & clock skew:** Warm-cache calls reuse the cached
   access token without hitting `token_url` or appending `oauth_refresh` rows;
   advancing the session clock into the 30-second skew window (`ttl - 30s`)
   triggers a fresh refresh; missing/`0`/`<=30s` `expires_in` is never cached;
   oversized `expires_in` is clamped; backward clock jump invalidates cache;
   concurrent cold-cache calls singleflight into a single refresh request.
4. **Refresh-token rotation durability:** Provider returning a new
   `refresh_token` atomically updates encrypted vault state with an
   `oauth_refresh` (`rotated`) audit row; subsequent calls (and reopened
   sessions) use the rotated refresh token; failed vault commit or witness
   failure withholds the access token and rolls back cleanly; concurrent human
   `Replace` during refresh fails closed without overwriting the replacement.
5. **Provider-side revocation & 401 handling:**
   - `token_url` returning `400`/`401` `{"error":"invalid_grant"}` evicts cache,
     atomically sets credential `Lifecycle.State = "revoked"` with
     `oauth_refresh` (`provider_revoked`), denies the call (`ErrDeniedCredential`),
     causes subsequent calls to fail locally without hitting `token_url`, shows
     `status: "revoked"` in capability discovery, and recovers cleanly when
     replaced via `Session.Replace` with a new valid secret (refusing identical
     revoked bytes).
   - Resource-server `401` on a cached access token evicts cache; safe methods
     (`GET`/`HEAD`) refresh and retry once (or transition to `revoked` on
     `invalid_grant`); unsafe methods (`POST`/`DELETE`) evict cache and return
     the redacted `401` without replay; fresh-token `401` never retries.
6. **Network & policy hardening (Invariant 11):** Both `token_url` and API host
   enforce canonical HTTPS, public-IP-only DNS pinning, proxy refusal, redirect
   refusal (`denied_redirect` on cross-origin token-endpoint redirect), scope/
   origin/prefix/method/header/multipart/override/destructive/abuse denials
   before refresh, and `non-Bearer` / malformed / oversized token response
   rejection.
7. **No secret disclosure (Invariants 1, 5, 5A, 12):** Synthetic high-entropy
   sentinels for `access_token`, `refresh_token`, rotated `refresh_token`, and
   `client_secret` are redacted/withheld from API response bodies, allowlisted
   headers, shifted-base64 reflections, `body_base64`/MCP JSON projections,
   truncation tails, audit rows, logs, errors, notifications, and SQLite
   plaintext; `Session.Lock()` and reload wipe cached access tokens.
8. **Capability TLV, MCP, daemon, CLI & witness integration:** Works across
   `AgentPrincipal.BrokerOAuth`, `AgentCapability` TLV v1, `MCPEndpoint`
   (`2026-07-28`, `2025-11-25`, `2025-06-18`), `tremelay daemon` + `tremelay
   mcp --daemon`, `tremelay grant create` / `credential list` / `audit verify`,
   and hardened rollback witness (`CreateWithWitness` / `VerifyAuditWithWitness`).
