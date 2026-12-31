# Architecture

## Architectural rule

**The broker possesses secrets. Agents possess capabilities.**

## Initial logical components

### Control plane
Human-facing management plane for vaults, credentials, principals, policies, grants, credential health, lifecycle, alerts, and audit review.

### Secret store
Encrypted credential persistence behind a replaceable interface. The initial implementation should favor a simple local self-hosted backend. External backends can be added later.

### Identity
Humans, agents, services, and devices are distinct principal types. Agent identity must not be modeled as a human user with a different label.

### Capability service
Issues, validates, expires, and revokes narrowly scoped authority. Capabilities describe permitted operations; they do not grant generic secret-read authority.

### Policy engine
Makes explicit allow/deny decisions from principal, capability, credential, requested action, resource, context, and risk constraints.

### Credential broker
Performs authorized operations using protected credentials. Initial focus: HTTP/API requests.

### Audit subsystem
Creates append-oriented, tamper-evident records for every credential-backed operation attempt and security-relevant administrative change.

### Detection and notification
Classifies suspicious behavior, raises findings, notifies owners, and may invoke configured containment actions.

### Credential health/lifecycle
Evaluates password compromise/strength/reuse and machine-credential health, expiration, rotation schedules, and revocation state.

## Replaceable storage

The secret-store interface should permit future implementations such as local encrypted databases, OpenBao, Infisical, Bitwarden Secrets Manager, cloud KMS/secret services, and HSM/PKCS#11-backed stores.

The broker/capability model remains the product even when storage changes.

## Initial deployment shape

Early development may ship as one server binary plus a web UI and CLI. Logical boundaries should be represented by interfaces/packages so broker, audit, notification, or storage components can later be split into independent processes without redesigning the trust model.

## Initial data-store approach

M1 uses one local SQLite database as the transactional store for encrypted credential state and the audit chain ([ADR 0003](docs/adr/0003-custody-audit-hash-chain.md)). M2 stores agent principals and capability grants in that same encrypted document, so a grant change and its audit event commit together ([ADR 0004](docs/adr/0004-agent-capability-grants.md)). Agents are not human users, and a grant does not authorize raw-secret retrieval. M3 brokers one authorized `http_request` through that grant ([ADR 0005](docs/adr/0005-http-credential-broker.md)): the agent names the credential and the target, and the broker holds the secret. M4 checks that request against an explicit origin, method, path, and action policy and refuses destination confusion before the credential is sent ([ADR 0006](docs/adr/0006-http-request-policy.md)). M5 classifies those rows, verifies the chain from a human audit view, and can notify or contain from the class without putting a secret in the alert ([ADR 0007](docs/adr/0007-audit-detection-notification.md)). M6 stores credential health in that same document and appends version-4 health rows in the same transaction ([ADR 0010](docs/adr/0010-credential-health.md)). Health is advisory: it does not rotate, revoke, or enlarge a grant. M7 brokered one GitHub issue-state read on a separate `github_issue_state` grant; V1 item 4 removed that special case and replaced it with a prefix-scoped broker on a separate `http_broker` grant ([ADR 0025](docs/adr/0025-http-broker-v1.md), superseding [ADR 0011](docs/adr/0011-github-issue-state.md)). That grant names an origin, an allowed method set, a path prefix and one credential-injection style, and its response carries the status, an allowlisted set of response headers and a capped body with every spelling of the credential redacted. `BrokerHTTP` remains status-only. M8 signs one local artifact attestation with a vault-held Ed25519 key on a separate `local_artifact_attest` grant and returns a fixed signature plus public verification metadata ([ADR 0012](docs/adr/0012-local-ed25519-attestation.md)). The same milestone also serves a bounded SSH-agent subset on a separate `ssh_userauth` grant ([ADR 0013](docs/adr/0013-ssh-userauth.md)): one selected grant, one host-bound session, and one Ed25519 userauth signature. The private key stays in the vault. M9b copies that same file with the driver's online backup API and restores it only when the host supplies a matching checkpoint kept outside the artifact ([ADR 0016](docs/adr/0016-local-checkpoint-backup.md)). An old checkpoint is not detected as stale. M10a adds an in-process byte interface on an already-bound agent principal ([ADR 0017](docs/adr/0017-agent-capability-interface.md)). It discovers and invokes only that principal's `local_artifact_attest` grants by an exact handle. It is not a socket. M10b places that adapter behind one in-memory MCP peer for protocol `2026-07-28` ([ADR 0018](docs/adr/0018-local-mcp-capability.md)). That peer is not a network service, a distributed SDK, or remote authentication. M10 remains open. Multiple humans, organizations and approvals are out of v1; the M9a reference that explored them was removed and ADR 0015 is superseded. PostgreSQL support may follow for multi-user or clustered deployments.

## Cryptography

Use envelope encryption with authenticated encryption and mature libraries. Exact primitives and key-derivation choices require an ADR before implementation. The design must allow future external root protection through TPM, HSM, KMS, or OpenBao Transit-style services. Local artifact attestation and SSH userauth both use `crypto/ed25519` and the canonical PKCS#8 encoding from `crypto/x509`. Attestation bytes are specified in [ADR 0012](docs/adr/0012-local-ed25519-attestation.md). The SSH signature is the host-bound userauth preimage from [ADR 0013](docs/adr/0013-ssh-userauth.md), not the attestation domain.


## Local stdio process boundary

[ADR 0020](docs/adr/0020-local-stdio-mcp.md) adds a human-unlocked MCP subprocess
around the same bound capability adapter. A trusted host selects the vault,
agent and absolute pinentry executable; a private helper pipe obtains unlock
material without touching protocol stdin/stdout. The explicit initialize-based
profile supports `2025-06-18` and `2025-11-25`, while the modern reference remains
separate. Admission, exact-grant rechecks and fail-closed audit are shared.
A stdio-only 10ms response-write handoff deadline avoids spurious busy for normal
sequential clients without releasing admission early. Linux/macOS use owned,
close-interruptible inherited pipes or connected unnamed Unix stream pairs;
cleanup joins dispatch/output before locking the
session. No listener, callback, remote identity proof or new grant is added.
See [the client guide](docs/local-stdio-mcp.md) for measured runtime support.


## Exact network capabilities

[ADR 0021](docs/adr/0021-mcp-credential-brokers.md) extends the same capability
adapter and both MCP profiles to existing HTTP and GitHub issue brokers. Network
handles bind one agent, grant, operation, credential generation and canonical
resource. Invocation carries only the handle; the host-derived grant supplies
the request. Existing destination policy, fixed projections, audit and M5
response controls remain in force. SSH's
stateful host-proof contract is not represented by these one-shot invocations.

## Bounded SSH capability streams

[ADR 0023](docs/adr/0023-mcp-ssh-userauth.md) proposes carrying the existing
hostbound SSH authentication-signing broker through the same local MCP tools.
Exact private bindings include credential generation, username and host key;
public discovery omits SSH key identity. One private, bounded stream epoch belongs
to each Serve, with cancellation retirement and joined wiping. Raw Exchange cannot
borrow that state. This adds no listener, remote SSH connection or command runner.

## Headless unlock

[ADR 0024](docs/adr/0024-headless-unlock-daemon.md) adds `tremelay daemon`, the
one resident process that holds an unlocked session for unattended agents. The
human unlocks it once in a terminal; agents authenticate with per-agent bearer
tokens whose SHA-256 the vault seals, over a user-only local endpoint whose
peer is identified on every connection: a Unix socket with peer-uid enforcement
on Linux and macOS, an owner-only named pipe with a client-SID check on
Windows. It serves the same capability adapter and the same stdio MCP profile,
adds `daemon_auth` audit rows, and exposes no human operation and no raw
secret. The boundary becomes the owner's account rather than the owner's
presence at a prompt. While it runs,
the control plane stays usable: a commit from the human CLI is re-read and
re-verified by the resident session with the key it already holds, so new
grants and rotated or revoked agent tokens take effect on the next call, and
only a file that fails that verification locks the daemon.

## Isolated local broker service mode

[ADR 0033](docs/adr/0033-isolated-broker-mode.md) adds an opt-in Linux local
service mode (`tremelay daemon --mode isolated --isolated-config PATH`) for
deployments that separate the broker from agents across distinct
non-administrator OS accounts. The broker owns the vault, configuration,
`0700`/`0600` control socket, and per-agent `2750`/`0660` sockets, enforces
non-dumpable memory and rejects environment passphrases, and requires both
kernel `SO_PEERCRED` matching and bound bearer-token verification for every
agent connection. Agents verify the broker's UID before transmitting their
token (`--broker-uid` / `TREMELAY_BROKER_UID`). Desktop mode remains unchanged,
and isolated mode explicitly fails closed on Windows and macOS. See
[docs/isolated-broker-mode.md](docs/isolated-broker-mode.md) for provisioning
and recovery.

## SSH agent socket

[ADR 0026](docs/adr/0026-ssh-agent-socket.md) gives that daemon one more
handshake verb and `tremelay ssh-agent`, a relay that publishes an
ssh-agent-protocol socket under the same endpoint custody. The relay holds no
vault state. Inside the daemon, one conversation owns one ADR 0013 stream per
active `ssh_userauth` grant: identities are merged, a session binding is
offered to each grant that may pin a different host key, and any other message
stops at the first stream that does not refuse it. No grant check, audit row or
dependency changes. The signed message set is
`publickey-hostbound-v00@openssh.com` plus, since the ADR 0013 amendment of
2026-10-14, the ordinary `publickey` preimage whose session identifier is the
one a verified non-forwarded binding for that grant's pinned host key put on
the same connection ([V1 item 5b](V1.md)). Servers that do not implement the
host-bound method, github.com among them, therefore work; clients that send no
binding still get nothing.

## Independent rollback witness

[ADR 0034](docs/adr/0034-independent-rollback-witness.md) adds an opt-in
hardened mode that pairs a vault with an independently protected local witness
file recording the vault identity and authenticated audit sequence/hash, stored
outside the vault's directory under owner-only OS custody. Desktop/legacy mode
remains the default when no witness is configured. Hardened vaults seal
`witness_required` inside the encrypted document so legacy unlock and
unwitnessed restore fail closed rather than silently downgrading. Authenticated
commits synchronize vault and witness under an exclusive cross-process file lock
using a crash-recoverable prepare/commit/finalize state machine; external
operations are withheld until witness finalization completes. Fresh unlock,
daemon startup, pre-operation session adoption, and witness-checked restore all
refuse stale snapshots (even paired with their valid historical checkpoints),
equal- or higher-sequence forks, wrong vault IDs, and missing or tampered
witnesses. Emergency rollback recovery requires explicit owner passphrase
authentication and confirmation (`tremelay witness reset --confirm-rollback-reset`)
and writes a `witness_reset` audit row.

## TOTP code generation

[ADR 0035](docs/adr/0035-totp-generate.md) adds the `totp_generate` grant
operation for vault-held `totp` credentials. An exact credential-ID,
single-operation grant authorizes an agent to obtain the current 6-digit RFC
6238 (SHA-1, 30-second period) code and its window expiry evaluated on the
trusted session clock via `github.com/pquerna/otp`, while the Base32 seed stays
encrypted in the vault. The operation is exposed on `AgentPrincipal`, the
version-1 `AgentCapability` TLV interface (handle-only invoke with `credGen`
pinning), and both local MCP profiles including `tremelay daemon`. Two-phase
version-2 `totp_generate` audit rows commit `allowed` before code computation
and `completed` before release; neither the seed nor the 6-digit code enters
audit rows, logs, errors, or notifications.

## OAuth 2.0 refresh-token brokering

[ADR 0036](docs/adr/0036-oauth-refresh-token-broker.md) adds the
`oauth_broker` grant operation for vault-held `oauth` credentials. Each
encrypted `oauth` credential binds its canonical public HTTPS `token_url`,
`client_id`, optional `client_secret` / `client_auth` (`basic`, `post`, or
`none`), `refresh_token`, and optional `scope`. On an authorized prefix-scoped
API call, the broker exchanges the refresh token at `token_url` over the
existing public-IP-pinned, proxy-refusing, redirect-refusing transport, caches
the short-lived Bearer access token in process memory only (with a 30-second
clock-skew margin and singleflight refresh serialization), injects it as
`Authorization: Bearer`, and returns the ADR 0025 response projection redacted
against all active secrets (access token, current and rotated refresh tokens,
and client secret). Neither token is retrievable by agents. Provider refresh-
token rotation and `invalid_grant` provider-side revocation commit atomically
with version-2 `oauth_refresh` audit rows (including rollback-witness
finalization under ADR 0034). The operation reuses `HTTPRequest`/`HTTPResponse`
on `AgentPrincipal.BrokerOAuth` and the existing `http_broker` wire shape on
`AgentCapability`, local MCP profiles, and `tremelay daemon`.

## Database session brokering

[ADR 0038](docs/adr/0038-database-session-brokering.md) adds the `db_query`
grant operation for PostgreSQL-only, broker-executed read-only statements on
vault-held `database` credentials. Each encrypted credential binds one
PostgreSQL destination (`host`, `port`, `database`), dedicated least-privilege
`role`, `password`, mandatory `verify-full` TLS trust (system roots or pinned
CA PEM), `scram-sha-256` auth requirement, optional explicit private-network
`allowed_cidrs`, quantified limits, and an immutable catalog of human-defined
statements with typed parameters and fixed result-column allowlists. Existing
opaque `database` credentials remain compatible for non-`db_query` custody.
Each `db_query` grant pins the opaque 32-hex `DBStatementID`, revision, and
`DBBindingDigest` (SHA-256 over destination, role, TLS trust, CIDRs, limits,
and statement definition, excluding only password) so replacing a credential
cannot silently transfer grant authority to another destination or database
identity. Execution uses one fresh non-pooled `pgconn` connection per call over
a single-lookup pinned dialer with ambient `PG*`/proxy isolation, startup
`is_superuser == "off"` verification, explicit `BEGIN TRANSACTION READ ONLY` +
`ROLLBACK`, Extended Query Protocol driver parameter binding (`ExecParams`),
streaming row/field/byte/wire-frame caps, password-form reflection withholding,
and version-6 audit rows (`audit.statement_id`) synchronized with ADR 0034
rollback witness finalization before dialing and before releasing results. See
[docs/database-broker.md](docs/database-broker.md).

## Provider-assisted credential rotation

[ADR 0037](docs/adr/0037-provider-assisted-rotation.md) adds a human
control-plane `RotationProvider` interface and `tremelay credential rotate`
command implementing overlap-safe rotation (Invariant 9): mint replacement,
durably stage encrypted candidate before validation, independently validate
the candidate, atomically promote with `Gen`/`UpdatedAt`/health reassessment,
revoke predecessor, and clear pending state. Crash recovery across restarts is
backed by a 3-phase encrypted pending record (`staged`, `revoking`, `cleanup`)
with `--resume`, `--abort`, and `--abandon` controls. The first built-in
provider (`cloudflare_api_token`) rotates Cloudflare User API Tokens over
`https://api.cloudflare.com` using Tremelay's pinned HTTPS transport
(`RotationHTTPClient`) with SSRF, DNS-pinning, proxy-refusal, and
redirect-refusal controls and zero new dependencies. Rotation uses version-4
`credential_rotate` audit rows, integrates atomically with ADR 0034 rollback
witnesses, and is never exposed to agents, MCP, or daemon sockets.

## Remote MCP transport over mutual TLS

[ADR 0039](docs/adr/0039-remote-mcp-transport.md) adds an opt-in, Linux-only
remote MCP server (`tremelay remote-mcp serve`) while leaving `tremelay daemon`
(desktop and Linux isolated) strictly local-only with unchanged peer-UID/SID
checks and zero TCP listeners. The remote entry point terminates TLS 1.3 mTLS
inside the isolated broker process (0-RTT forbidden, TLS session tickets
disabled, HTTP/1.1-only ALPN, explicit non-wildcard `listen_addr`, spoofed
proxy/client-cert/identity headers rejected), serves the single stateful MCP
`2025-11-25` Streamable HTTP profile on `/mcp` (`POST`/`DELETE` only,
`application/json` responses, `GET` -> `405`, no standalone SSE or `EventStore`),
and binds each request and credential-release boundary to an operator-enrolled
leaf certificate DER SHA-256 fingerprint (`enrollments.json`, live-reloaded)
paired with that exact agent's vault bearer token (`remote_auth` version-2
audit rows). Only the existing three fixed agent capability tools
(`list_capabilities`, `describe_capability`, `invoke_capability`) are exposed;
non-Linux platforms fail closed. See [docs/remote-mcp.md](docs/remote-mcp.md)
for provisioning, rotation, revocation, and recovery.

## Controlled browser form credential submission (experimental prototype)

[ADR 0040](docs/adr/0040-browser-form-credential-submission.md) adds an opt-in,
feature-flagged Linux isolated prototype (`--enable-browser-login-prototype
--browser-config PATH` under [ADR 0033](docs/adr/0033-isolated-broker-mode.md))
for the `browser_form_login` grant operation (`internal/vault/browser.go`,
`internal/browsercdp`). Human operators enroll versioned login templates
(`tremelay browser template create|update|list|delete`) stored encrypted in the
vault and issue grants pinned to `(credential_id, credGen, template_id,
template_rev)`. Each invocation spawns a security-patched Chromium/Chrome
binary (`>= 158`, sandbox enabled, `--headless=new`) inside a fresh Linux
`CLONE_NEWUSER | CLONE_NEWNET` namespace with zero external network interfaces,
controlled exclusively over anonymous `--remote-debugging-pipe` FDs (zero TCP
or Unix debugging ports) and an independent broker-owned `AF_UNIX` CONNECT
egress proxy enforcing per-invocation 256-bit auth, single-origin allowlist,
TLS SNI checks, and pre-validated public-IP pinning with zero new Go
dependencies. Focus/DOM mutation races, overlays, iframes, `<base>` tags,
`3xx` redirects, `> 1 MiB` individual responses, and optional SPKI pin
mismatches fail closed, and grant/token authority is revalidated inside
`Fetch.requestPaused` before releasing the single `POST`. The agent receives
only a bounded receipt (`outcome`, `status_code`, `template_id`,
`template_rev`, `submitted_at`) over TLV fields `35`–`38` / MCP after
guaranteed browser teardown, orphan crash-recovery cleanup, and version-2
`browser_login` audit + ADR 0034 witness finalization. Receipt-only login is
separate from the independently granted ADR 0042 read operation. See
[docs/browser-form-login.md](docs/browser-form-login.md).

## Multi-user organizations and local role-based custody

[ADR 0041](docs/adr/0041-multi-user-organizations.md) adds opt-in Linux-only
organizational multi-user custody built on one isolated broker process, one
dedicated non-admin broker OS account, one `format_version = 2` encrypted
vault (`dekAADv2`/`dataAADv2` binding `vault_id` and `org_id`), and one
mandatory `version = 2` rollback witness per organization. Existing single-user
`format_version = 1` vaults, desktop mode, and ADR 0033 `isolated.json` v1
deployments remain unchanged; single-user vaults become organizational only via
explicit owner-authenticated `tremelay org migrate`. Enrolled non-admin human
OS users authenticate over per-human `2750` setgid Unix sockets using mutual
kernel `SO_PEERCRED` verification (`TREMELAY-HUMAN/1`, zero caller-supplied
identity parameters), and every request re-verifies live membership, roles
(`owner`, `credential_manager`, `grant_manager` with owner-bounded delegations,
and read-only `auditor`), and grant provenance (`grant.authority`) under
`Session.mu -> witnessLock -> vaultWriteMu -> SQLite BEGIN IMMEDIATE`.
Audit version 7 attributes human and agent principals, organization ID, and
delegation provenance atomically while keeping audit versions 1–6 frozen and
retired ADR 0015 (M9a) state rejected. Non-Linux platforms fail closed with no
silent fallback. See [docs/multi-user-organizations.md](docs/multi-user-organizations.md).


## Constrained browser read workflow

[ADR 0042](docs/adr/0042-browser-read-workflow.md) adds the separately opted-in
`browser_read` operation solely to witnessed schema-v1 Linux isolated local
brokers. The grant pins the credential generation, workflow revision and login
template revision. It reuses the existing browser semaphore, process/IPC
custody, network namespace, public-IP pinning and cleanup machinery; receipt-only
login remains distinct. A read invocation admits exactly one authenticated
CONNECT and verifies the initial TLS 1.3 connection and optional SPKI pin
before the credential-bearing POST. The proxy refuses every replacement tunnel,
PSK/early-data offer and new clear handshake after the connection is sealed.
Both the POST and one exact same-origin GET require live reauthorization and
the same sealed active transport; post-response connection IDs are corroborative,
not authorization. The complete bounded HTTP 200 response must bind to a new
top-level frame/loader before one fixed isolated-world projection. Only enrolled
boolean/enum values and fixed metadata cross the agent boundary (4 KiB total),
carried in capability TLV field 39 with a fixed JSON envelope. The existing
versioned audit hash grammar records `browser_login` with operation
`browser_read`, and separate `browser_workflow_create/update/delete` actions
attribute atomic owner workflow mutations without storing projected values.
Session cleanup, secret-free witnessed completion and final live authority check
precede result handoff; no general browser session is exported.
