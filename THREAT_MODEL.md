# Threat Model

## Security objective

Permit authorized humans and software agents to exercise narrowly scoped credential-backed authority while minimizing disclosure and limiting damage from a compromised or malicious caller.

## Trust boundaries

1. Human user / administrator
2. Agent or workload
3. Tremelay control plane
4. Tremelay credential broker
5. Encrypted credential store
6. Audit subsystem
7. Notification subsystem
8. External destination/service

These boundaries may share a process in early development, but the architecture MUST keep them conceptually separable.

## Adversary assumptions

Tremelay MUST assume an agent can be prompt-injected, maliciously instructed, compromised by dependency or tool behavior, induced to call unauthorized endpoints, induced to request destructive actions, induced to probe for secrets, or induced to redirect traffic to an attacker-controlled destination.

Tremelay MUST NOT rely on an agent following policy voluntarily.

## Primary threats

### Secret extraction
Attempts to obtain raw secrets through APIs, error messages, logs, environment variables, debug endpoints, process inspection, broker introspection, malformed requests, or response reflection.

### Scope escalation
Attempts to use a valid capability for another credential, account, resource, host, method, path, or action.

### Credential forwarding/exfiltration
Redirects, SSRF, DNS rebinding, alternate hostnames, proxy chains, or malicious service definitions that cause credentials to be presented to an unintended destination.

### Replay and stolen capabilities
Use of copied bearer capabilities outside their intended client, device, time window, or request context.

### Excessive but nominally valid use
High-volume enumeration, scraping, destructive loops, or unusual access patterns that remain technically within a broad capability.

### Audit tampering
Modification, deletion, truncation, backdating, or suppression of audit events.

### Notification suppression
Preventing or delaying alerts following high-risk events.

### Host compromise
Full host compromise may defeat software-only secrecy; the design SHOULD support external roots of trust and remote audit/checkpoint systems to reduce this risk.

## SSH userauth reference limits

The `ssh_userauth` adapter releases an Ed25519 signature for SSH account authentication. The trusted control plane pins one principal, one credential, that credential's public key, one opaque resource label, one username, and one Ed25519 server host public key. The resource label does not enforce a command, path, repository, SFTP session, shell, or forwarding channel. The enforceable destination is the host public key, not a DNS name, address, or port. Two destinations that share that host key and username are not distinguished. Pinning the host key is a control-plane action; the adapter does not discover hosts, trust on first use, edit known_hosts, or accept host certificates.

The caller is treated as adversarial, including on a first hop. Signing requires a host signature over the session identifier with `is_forwarding` false, verified under the pinned host key. The signed message is then either `publickey-hostbound-v00@openssh.com`, which names the pinned host key in its own bytes, or, since the ADR 0013 amendment of 2026-10-14, the ordinary `publickey` preimage whose session identifier is byte-equal to that of a binding the same stream already verified. An unbound plain request, a session identifier matching no verified binding, and a binding marked as forwarded are denied. Only OpenSSH 8.9 and later mark a forwarded agent channel. A user who forwards this agent from an older client, or through another implementation of agent forwarding, gives the far host a channel whose binding is indistinguishable from a first-hop one, and that host can obtain a login signature for the pinned host. The stream cannot detect it. The binding is checked cryptographically and can be replayed on a new in-memory stream. It is not evidence of a live local session, an honest forwarding path, server liveness, or global single use. A caller that relays bytes itself is outside what this stream can observe. Revocation and expiry stop later signatures. They do not invalidate a signature already released or close an SSH session that already authenticated. Each permitted request has its own audit rows.

Wire messages cannot choose the principal, grant, credential, clock, or host key. One stream is tied to the grant selected at construction and is not retargeted when the vault key changes or another grant would match. The private key does not leave the broker. Username, host key, session identifier, preimage, and signature stay out of plaintext audit, notifications, logs, and errors. This is synthetic in-memory compatibility with a protocol subset, not a deployable general SSH agent and not a completed login.

## SSH agent socket limits

[ADR 0026](docs/adr/0026-ssh-agent-socket.md) puts the ADR 0013 subset on a
local ssh-agent socket served by the ADR 0024 daemon. Reach widens, authority
does not: anything running as the owner that can reach the socket can ask, and
what it can obtain is still one authentication signature for the pinned
username on a connection whose session binding proves the grant's host key.
Other preimages, key insertion, removal, locking and other extensions stay
refused, and identities stay hidden until that binding. An ordinary `publickey`
request is signed only for the session identifier of a binding that connection
already verified, which is what lets servers without the host-bound method,
github.com among them, be used at all; the requirement moves to the client,
which must be OpenSSH 8.9 or later to send a binding.
The relay process holds only a bearer token and copies bytes; it parses
nothing and holds no vault state. A caller that replays a genuine binding on a
fresh connection is outside what this process can observe, as in ADR 0013. A
released signature cannot be recalled and an authenticated SSH session is not
closed by later revocation. Each connection adds `daemon_auth` and `cap_list`
rows beside the existing `ssh_userauth` rows. Real-client evidence is one
unprivileged OpenSSH server and one in-process server without the host-bound
method, both on Linux with a real `ssh` client, not a claim about any
particular hosted forge's deployment.

## Resident session reload limits

An unlocked session re-reads the vault file when another holder of the same
passphrase commits to it, so the daemon serves grant and token changes made
from the control plane without a restart
([ADR 0024](docs/adr/0024-headless-unlock-daemon.md), amendment of
2026-10-13). What it adopts is bounded by verification, not by trust in the
file: the header, the hash chain, the locked-denial suffix and the sealed
document are checked with the same code an unlock runs, under the key the
session already holds. An attacker who can write the file but does not hold that
key cannot make a resident session adopt a forged document, a broken chain, a
rolled-back audit head or another vault's identity; each of those locks the
session and the daemon exits. So does a different file renamed over the
vault's path, or the file's removal, once the session next writes. An attacker who does hold it — an old backup plus
the old passphrase, after a passphrase change — is the accepted ceiling in
[ADR 0019](docs/adr/0019-human-vault-lifecycle.md). A higher sequence is not taken for a continuation either: the
re-read chain must contain the event the session last served, so an older
authentic copy restored under the daemon and then pushed past that sequence
by the owner's own commands is refused rather than adopted, and the
revocations and retired tokens the session had already seen cannot be
reinstated that way. Rollback is detected only while a session is live and
remembers the tip it served — an older authentic copy opened fresh still
verifies on its own terms, as in the snapshot limits below. A token retired
while a connection is open is refused on that connection's next call, because
the authenticated principal is bound to the agent's token generation and not
only to its identity. A reload appends no audit
row; the commit it adopts is already in the chain under the identity that
wrote it. Commits remain optimistic, so a writer that loses the
compare-and-swap writes nothing and reports a stale session rather than
corruption.

## Single-human custody

One human holds the passphrase; many agents hold grants. Tremelay has no second
human principal, no organization, no role separation and no approval workflow.
Multi-user custody is out of v1 ([V1.md](V1.md)). The M9a reference that explored
it was removed and ADR 0015 is superseded.

A vault that still carries the retired M9a organization, membership, approval or
grant-provenance state fails closed: the encrypted document is decoded strictly,
and so is every audit row, so such a vault does not unlock and is not silently
downgraded to an unrestricted single-user vault.

Production enrollment, recovery, offboarding, and independent custody remain
undecided and out of scope.

## Local snapshot reference limits

M9b copies one local SQLite vault with the driver's online backup API and restores that copy only when the host presents the existing passphrase and a checkpoint kept outside the file. The checkpoint binds vault identity, the audit tip including a valid locked-denial suffix, and the artifact digest. A filename, a sibling manifest, or a successful decrypt does not establish that the snapshot is current.

The host is trusted to supply the current checkpoint, quiesce the source, and run one active instance. This reference does not enforce those duties across other processes or machines. In desktop/legacy mode (without a rollback witness), an old authentic snapshot and the checkpoint issued for it still match and are not detected as stale. In hardened witness mode ([ADR 0034](docs/adr/0034-independent-rollback-witness.md)), `RestoreWithWitness` and fresh unlock refuse any older or divergent snapshot even when paired with its valid historical checkpoint. A checkpoint the host treats as newer rejects every older artifact. Restore does not merge stale state, reissue authority, or fail over. It does not recover a lost passphrase or a compromised host. Backup and restore are not agent operations and do not append an audit row. A later unlock of a restored file remains an ordinary open.

## Independent rollback witness limits

[ADR 0034](docs/adr/0034-independent-rollback-witness.md) adds an opt-in
hardened mode backed by an independently protected persistent witness file
recording vault identity and authenticated audit sequence/hash, synchronized
with vault commits via an exclusive cross-process lock and a crash-recoverable
prepare/commit/finalize state machine. Hardened vaults seal `witness_required`
inside the DEK-authenticated document so legacy unlock and unwitnessed restore
cannot silently downgrade them. Fresh unlock, daemon startup, pre-operation
session checks, and `RestoreWithWitness` fail closed on missing, inaccessible,
improperly protected, corrupt, stale, or divergent witnesses (including
equal-sequence and higher-sequence forks and wrong vault IDs), preventing an
older vault plus its valid historical checkpoint from reinstating revoked
grants or tokens. External operations are withheld until witness finalization
succeeds.

Remaining limits: the witness is a local OS-protected file, not an external
remote service. A same-host OS administrator or a whole-host disk/VM snapshot
rollback that reverts both the vault and the protected witness directory
together defeats local rollback protection; defending against administrator or
whole-host rollback requires an off-host witness outside this design. On a
single-user desktop where agents run under the same OS account, the witness
prevents accidental stale restores and enforces separate-directory placement,
while cross-principal write isolation requires running the broker under a
separate OS account whose vault and witness directories agents cannot write.
Windows directory-entry fsync durability remains bounded by OS/filesystem
support (as in ADR 0016). Emergency recovery of an older backup requires
explicit owner authorization (`--allow-emergency-unwitnessed-restore` followed
by `tremelay witness reset --confirm-rollback-reset` with passphrase
authentication) and records an explicit `witness_reset` audit event; it is
never automatic and never exposed to agents.

## Passphrase-change limits

The human host can generate a fresh DEK, re-encrypt every stored credential under it, and rewrap under the new passphrase after reauthenticating the old one ([ADR 0019](docs/adr/0019-human-vault-lifecycle.md)). The new wrap and audit event commit together. Cached sessions cannot overwrite a newer wrap, but a process already holding the DEK still knows it. This is not key revocation against a compromised host. Existing snapshots and copies retain their original passphrase. Agents do not receive this operation.

## Audit archive limits

The human host can move the oldest audit rows to a file and leave the rest in the vault ([ADR 0029](docs/adr/0029-audit-archive.md)). The chain is not restarted: the rows that stay keep their sequence numbers, and the sequence and hash of the last archived row are sealed in the encrypted document in the transaction that deletes those rows. Without the DEK the front of the chain cannot be moved in either direction. The archive file is outside the vault: a changed or shortened file fails verification against the vault, and a lost file is not recoverable, so the host keeps it as it keeps a backup. Detection counts and pending notices are derived from the rows the vault still holds. A resident session whose last verified row was archived retires itself. Agents do not receive this operation.

## Agent capability interface limits

M10a is one in-process message boundary for `local_artifact_attest`. The trusted host constructs it from an already-bound agent principal. Messages cannot choose or replace that principal, a human identity, the session, the vault path, unlock material, the clock, or a host callback. A handle locates one exact grant inside that adapter. It is not a new authentication credential and it is not accepted by a different adapter. Discovery metadata is advisory. Invocation rechecks the selected grant and does not move the handle onto another grant or key.

The original M10a interface carried only attestation. ADR 0021 additionally
carries exact single-user HTTP/GitHub grants. ADR 0023 separately adds bounded SSH streams. Class-scoped and mixed-operation
grants, other principals, and `request_capability` remain excluded. M10a itself has no socket, network listener, or MCP transport. A compromised host still holds the unlocked vault. This does not complete M9 or M10.

## Local MCP reference limits

M10b puts that same bound adapter behind one in-memory MCP peer ([ADR 0018](docs/adr/0018-local-mcp-capability.md)). The trusted host constructs the peer from an already-bound `AgentCapability`. Client identity, protocol metadata, tool arguments, and handles cannot select the agent, a human, the session, the vault, unlock material, the clock, or a callback. `tools/list` describes three fixed tools. It is not the caller's grant catalogue. `request_capability` is not a tool and does not create a request, a grant, or a human assertion.

The peer speaks MCP `2026-07-28` on newline-delimited JSON through an in-memory pipe and the official Go SDK v1.8.0. It is not a socket, a listener, a process launch, or an account. Legacy initialize is rejected before the SDK can answer it with an older revision. One call is admitted at a time. A second call fails closed and does not wait. Cancellation and close do not recall a signature that was already released, and a missing response is not a signal to replay the call. The host must still coordinate its own session; this process does not enforce that duty for any other process. A compromised host still holds the unlocked vault. This does not complete M9 or M10.

## Out of scope for initial milestone

The first vertical slice does not promise protection against an attacker with arbitrary kernel/hypervisor access to the host containing decrypted secrets.

## Required adversarial tests before HTTP broker completion

- raw-secret retrieval attempts
- unauthorized host
- unauthorized HTTP method
- unauthorized resource/path
- redirect to unauthorized origin
- redirect chains
- localhost/private-address SSRF attempts
- DNS/destination validation strategy
- malformed capability
- expired capability
- revoked capability
- replay behavior according to chosen capability design
- error-path secret leakage
- audit logging for success and denial
- log redaction


## Human-unlocked local stdio process limits

The stdio process in [ADR 0020](docs/adr/0020-local-stdio-mcp.md) selects a separate
initialize-based compatibility profile before reading MCP input. It supports
only `2025-06-18` and `2025-11-25`. Host launch settings bind one agent and vault;
client identity and bounded advisory metadata never authenticate or retarget
that binding. No callbacks are enabled. The pinentry executable and its local
terminal/display stack join the trusted custody boundary. There is no cached or
unattended unlock. Passphrases flow only through private helper pipes and are
wiped after unlock, not through MCP, command arguments, config or logs.

One admitted call remains outstanding until response Write returns. The stdio
profile can wait on that exact response's completion with a 10ms deadline before
checking admission; it does not queue another operation or weaken the two-frame
output bound. Deadline expiry is busy, and transport ambiguity never authorizes
replay. Signals, EOF and broken output close owned interruptible inherited pipes
or connected unnamed Unix stream pairs. Sockets must be non-listening Unix
streams with both endpoints unnamed; this adds no listener or remote identity.
The classifier uses kernel address lengths on Linux, not lossy display names.
Read-half-close is detected without consuming protocol bytes. Helper
cleanup restores captured terminal state. The process joins work before locking
the session. It does not enforce exclusive ownership against another process or
protect secrets from a compromised host/helper. Linux runtime evidence does not
prove macOS display behavior; unsupported platforms fail closed. M9/M10 remain
open, and real production credentials are outside the demonstrated evidence.


## MCP network capability limits

[ADR 0021](docs/adr/0021-mcp-credential-brokers.md) exposes only grant-derived
HTTP requests. An `http_request` grant keeps the status-only projection. An
`http_broker` grant ([ADR 0025](docs/adr/0025-http-broker-v1.md)) returns the
status, a closed allowlist of response headers, and the body up to a fixed cap
with every spelling of the credential redacted and the call failed closed if any
spelling survives. Response content is not validated and may be hostile text;
only the credential's absence and the response shape are guaranteed. Handles are
not bearer authentication. Host identity,
credential custody and public destination controls remain unchanged. A handle
pins one grant and credential generation; an active duplicate cannot rescue a
revoked/expired/replaced binding.

Cancellation can interrupt DNS and network I/O but cannot recall an external
operation or invalidate a credential already used. No automatic replay is
permitted after an ambiguous transport result. Required audit failures override
cancellation and withhold output. Pre-handle denials are sparse
`agent_capability` events rather than guesses about the operation; resolved
network attempts use the existing `broker_http` audit and response controls.
The synthetic protected-upstream fixture proves actual MCP dispatch and broker
credential use, not live GitHub or stock-CLI/default-network interoperability.

## Isolated local broker service limits

[ADR 0033](docs/adr/0033-isolated-broker-mode.md) adds an opt-in Linux
isolated service mode (`tremelay daemon --mode isolated --isolated-config PATH`)
that separates the broker into a dedicated non-administrator OS identity from
per-agent non-administrator OS identities while keeping desktop mode unchanged.
Each agent receives its own broker-owned socket in a `2750` setgid directory
with a distinct per-agent GID, kernel `SO_PEERCRED` verification gates both
server acceptance and client dialing before any token byte is sent, and
`Session.AuthenticateBoundAgentToken` binds the bearer token to the statically
mapped agent ID so a stolen token presented by another OS identity fails closed
with an unattributed `daemon_auth` denial. Administrative verbs (`LOCK`) are
restricted to a separate `0700`/`0600` broker-only control socket, process
memory is enforced non-dumpable (`PR_SET_DUMPABLE=0`, `RLIMIT_CORE=0`), and
`TREMELAY_PASSPHRASE` in the environment is refused. Host administrator
(`root`), kernel compromise, or administrator misconfiguration that places
agents in shared or privileged groups remain outside this boundary. Isolated
mode fails closed on Windows and macOS until platform-specific peer-identity
and ACL controls are independently designed and verified.

## MCP SSH authentication-signing limits

[ADR 0023](docs/adr/0023-mcp-ssh-userauth.md) carries the existing hostbound SSH
subset through local MCP. An exact handle pins credential generation and all SSH
scope, and discovery withholds the SSH identity until host proof. Each Serve owns
at most 64 lazy retained stream slots, including retired tombstones. Cancellation
retires the resolved handle for that epoch and wipes its binding after active
work joins; a later Serve requires fresh binding. No automatic retry is permitted
after ambiguous output. Existing host-key/username enforcement and replay limits
remain unchanged. This proves neither remote login nor command/channel policy.
Remote principal authentication is not added.

## TOTP code generation limits

[ADR 0035](docs/adr/0035-totp-generate.md) adds `totp_generate` for vault-held
Base32 `totp` seeds. An exact single-operation credential-ID grant authorizes
generating the current 6-digit RFC 6238 (SHA-1, 30-second) code on the trusted
session clock; callers cannot supply a clock, algorithm, digit count, period,
or seed, and `otpauth://` URIs are rejected. The seed never leaves the vault
and remains registered in `Session.redactor`. The 6-digit code is intentionally
returned to the authorized agent and is not added to `Session.redactor` or
`http_broker` redaction (to prevent unbounded state growth and false-positive
redaction of arbitrary 6-digit numbers), while secret-free dataflow by
construction keeps it out of audit rows, logs, errors, notifications, and
storage. Revocation and expiry stop subsequent generations but cannot recall a
code already released within its 30-second window; repeated calls in the same
window return the same code with a separate `allowed`/`completed` audit pair.
Code accuracy depends on host clock accuracy.

## Provider-assisted credential rotation limits

[ADR 0037](docs/adr/0037-provider-assisted-rotation.md) adds human-only
provider-assisted rotation behind `RotationProvider` with
`cloudflare_api_token` as the first built-in provider. Rotation is never
exposed to agents, MCP, or daemon sockets. Every provider HTTP request runs
through `RotationHTTPClient` under the broker's HTTPS-only, public-DNS,
pinned-IP, no-proxy, and no-redirect controls, and secrets (old, candidate,
management) are redacted, wiped on transition/lock, and absent from plaintext
audit rows, logs, errors, and CLI output. Invariant 9 is enforced by staging
the minted candidate before validation, refusing to promote or revoke the
predecessor if validation fails, and promoting atomically before calling
`Revoke`.

Remaining limits: a hard process crash (`SIGKILL`/power loss) *after* the
provider mints a replacement and *before* the vault commits `staged` leaves an
unrecorded provider token that must be inspected out-of-band (the old
credential stays active; non-fatal staging commit errors attempt best-effort
candidate revocation). During `staged` and `revoking`, two valid credentials
coexist at the provider by design until completion or abort; persistent
revocation failure leaves the predecessor valid until `--resume` succeeds or
the owner revokes it at the provider. `cloudflare_api_token` clones existing
token `policies` and `condition` JSON verbatim and does not audit provider IAM
semantics; self-rotation requires token-edit permission, while narrow tokens
require `--auth-credential`. Automated verification uses synthetic local TLS
fixtures and disposable credentials, not live provider accounts.

## Signed release provenance limits

[ADR 0031](docs/adr/0031-release-provenance.md) amends
[ADR 0027](docs/adr/0027-release-artifacts.md) so `.github/workflows/release.yml`
gates builds on complete CI (`security-gate`), signs SLSA Build Provenance v1.0
via `actions/attest-build-provenance` (GitHub Actions OIDC + Sigstore Public
Good Fulcio + Rekor) over all 26 release files (CLI archives, MCP bundles,
SBOMs, `SHA256SUMS`, and `server.json`), and exports the self-contained Sigstore
v0.3 bundle as `tremelay_<version>.sigstore.json` after CI self-verification.
Repository `contents` remains read-only and publication remains owner-gated.

Verification MUST pin `--source-ref refs/tags/<version>` (or the matching
`@refs/tags/<version>` certificate identity) so `workflow_dispatch` dry runs on
non-tag branches cannot verify as an approved release tag, and SHOULD enforce
`--deny-self-hosted-runners` via `gh attestation verify`. Cosign verifiers MUST
use `>= v3.1.3` or `>= v2.6.5` (`GHSA-fx35-mq7g-6g98`).

Remaining limits: this model trusts GitHub repository/tag administration, GitHub
Actions OIDC, GitHub-hosted runners, and Sigstore Public Good roots (Fulcio,
Rekor, TUF). A compromised maintainer account able to push a `v*` tag can cause
a validly signed build for that tag, though every signing event is publicly
recorded in Rekor and cryptographically bound to the exact git commit digest.
Historical releases (`v1.0.0` through `v1.2.0`) predate provenance signing and
remain checksum-only; local `make release-dry` builds remain unsigned.

## OAuth refresh-token brokering limits

[ADR 0036](docs/adr/0036-oauth-refresh-token-broker.md) adds `oauth_broker` for
vault-held `oauth` credentials. Neither the stored refresh token, optional
client secret, nor the exchanged Bearer access token is returned to agents or
written to audit rows, logs, errors, or notifications. Both the credential's
bound `token_url` and the granted API origin enforce canonical public HTTPS,
public-IP-only DNS pinning, proxy refusal, and redirect refusal; cross-origin
redirects at `token_url` raise a `redirect_escape`/`critical` `oauth_refresh`
row without forwarding client credentials or the refresh token. Access tokens
are cached only in session memory with a 30-second clock-skew margin and
per-credential singleflight refresh serialization, and are zeroed on `Lock`,
rekey, replacement, revocation, `401` eviction, or vault reload divergence.
Provider refresh-token rotation and `invalid_grant` revocation commit
atomically with `oauth_refresh` audit rows; safe methods (`GET`, `HEAD`) retry
at most once after a cached-token `401`, while non-idempotent methods never
replay automatically. API response projection redacts and withholds across all
active secrets (access token, current/rotated refresh tokens, client secret)
under the same ADR 0025 literal-redaction residual limits (a hostile upstream
that intentionally re-encodes or splits a token can bypass literal scanning).
Cross-process concurrent refreshes against the same vault file remain bounded
by optimistic compare-and-swap (`ErrStale`); interactive browser login / PKCE
authorization-code flows are outside this boundary.

## Remote MCP transport over mTLS limits

[ADR 0039](docs/adr/0039-remote-mcp-transport.md) adds an opt-in Linux network
entry point (`tremelay remote-mcp serve`) serving the single stateful MCP
`2025-11-25` Streamable HTTP profile over TLS 1.3 mTLS while preserving
`tremelay daemon`'s local-only sockets and peer-UID/SID checks untouched.
Plaintext, TLS < 1.3, 0-RTT early data, TLS session tickets/resumption,
HTTP/2, standalone SSE (`GET` -> `405`), `EventStore` replay, spoofed proxy or
client-certificate headers, unknown paths/methods/protocol versions/tools,
bearer-only fallback, and cross-client token, `Mcp-Session-Id`, or handle
copying all fail closed. Both HTTP request admission and the credential-release
boundary (`attestStillBound`, `totpStillBound`, `checkExactNetwork`,
`sshReleaseUnlocked`, `recheckDBAuthorityLocked`, `browserLoginRevalidate`)
re-verify client certificate validity (`NotBefore <= now <= NotAfter`) and live
`enrollments.json` enrollment state alongside vault token generation, grant
state, and ADR 0034 rollback witness checks. Non-Linux platforms fail closed
rather than enabling a less isolated remote fallback.

Remaining limits:

- **Trusted CA and operator administration:** This model trusts the operator's
  offline Server CA, Client CA, and broker administrator. Compromising the
  Client CA private key together with write access to `enrollments.json` and
  vault token custody (or host `root`) can enroll a rogue client; keep CA
  private keys offline outside the broker and agent hosts.
- **Broker host compromise:** As in ADR 0033, host `root` or kernel compromise
  on the broker machine defeats software-only DEK secrecy while unlocked.
- **Enrollment registry rollback limitation:** `enrollments.json` is an
  external operator-managed file outside the encrypted vault and outside ADR
  0034's monotonic rollback witness. Rolling back `enrollments.json` alone is
  not detected by the witness. Responding to a compromised client certificate
  therefore **requires** both revoking/removing the certificate in
  `enrollments.json` **and** revoking or rotating the agent's bearer token in
  the vault (`tremelay agent token revoke`/`rotate`), which advances the
  witnessed vault chain so an older registry cannot reinstate authority.
- **Shared or copied client certificate private keys:** Possession of an
  enrolled client certificate private key alone cannot authenticate without
  that agent's bound vault bearer token. However, if an attacker compromises
  **both** an agent's client private key and its bearer token (for example full
  compromise of the agent host/container), that attacker can exercise the
  agent's active grants until revoked; they still cannot extract raw secrets,
  reach other agents' grants, or perform human control-plane operations. Never
  share one client certificate private key across multiple agents.
- **Replay limits and external-operation ambiguity:** Cross-client replay of a
  token, `Mcp-Session-Id`, or handle fails closed. Tremelay does not promise
  global exactly-once execution across network partitions and does not prevent
  a legitimately authorized (or fully compromised) client from intentionally
  repeating an allowed invocation (each invocation is independently authorized
  and audited). Once an external side effect has been released (upstream HTTP
  request transmitted, Ed25519/SSH signature released, or TOTP code generated),
  client disconnection, cancellation, or later revocation cannot recall it; no
  automatic retry is performed on ambiguous transport outcomes.

## Database session brokering limits

[ADR 0038](docs/adr/0038-database-session-brokering.md) adds `db_query` for
read-only PostgreSQL statements only. Agents never receive a database password,
DSN, SQL text, connection handle, or arbitrary SQL tool; they invoke one
human-defined immutable statement revision by exact capability handle with
strictly validated typed parameters bound via PostgreSQL Extended Query
Protocol (`ExecParams`) and receive only the approved typed column projection.
Grants pin `DBBindingDigest` over destination, database identity, role, TLS
trust, `allowed_cidrs`, effective limits, and immutable statement definition,
and agent token generation, grant authority, credential binding, and rollback
witness continuity are revalidated immediately before dialing and immediately
before releasing rows. Operational configuration enforces `verify-full` TLS
1.2+, `scram-sha-256`, single DNS lookup with pinned dialing, `PG*`/proxy
isolation (failing closed on `PGSERVICE`/`PGSERVICEFILE`), explicit private
CIDR allowlisting for RFC 1918/6598/4193 ranges, and unconditional refusal of
loopback, link-local/metadata, `localhost`, IP literals, obfuscated IPs, and
mixed DNS answers. Audit version 6 records the opaque 32-hex `statement_id`
without raw parameters, SQL, rows, or passwords; older binaries fail closed on
v6 rows rather than downgrading.

Remaining limits:
- **Read-only SQL is not a complete security sandbox:** PostgreSQL read-only
  transactions block table writes and DDL inside the transaction, but do not
  alone neutralize `SECURITY DEFINER` functions, extensions (`dblink`,
  `postgres_fdw`), privileged catalog/file functions, role switching
  (`SET ROLE`), or temporary objects (`TEMP`). Operators MUST provision a
  dedicated `NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION
  NOBYPASSRLS` role with zero parent/predefined role memberships, `REVOKE TEMP`
  and `REVOKE ALL ON DATABASE ... FROM PUBLIC`, and minimal object grants.
- **Authorized malicious database residual:** Literal scanning withholds
  recognized encodings (raw, percent-escaped, base64, shifted-base64, hex,
  JSON-escaped) of the database password across cells and MCP serialization,
  but an authorized malicious database can intentionally encode or split a
  secret or return sensitive data from granted tables. Only human-trusted
  destinations and projections are supported.
- **Non-recallable server-side work:** Cancellation, timeout, vault lock, grant
  revocation, or shutdown closes the connection, prevents new uses, and
  withholds unreleased results, but cannot undo server-side work already
  executed; ambiguous completion never retries automatically.

## Controlled browser form credential submission limits

[ADR 0040](docs/adr/0040-browser-form-credential-submission.md) adds an opt-in,
feature-flagged Linux isolated prototype (`browser_form_login`) that executes
one owner-enrolled top-level HTTPS `POST` (`application/x-www-form-urlencoded`)
login in a dedicated broker-owned headless Chromium (`>= 158`, native sandbox
enabled) running inside a fresh Linux `CLONE_NEWUSER | CLONE_NEWNET` namespace
(zero external network interfaces) bridged solely through an `AF_UNIX` broker
CONNECT proxy and controlled via anonymous `--remote-debugging-pipe` FDs.
Agents receive only a bounded 5-field receipt—never passwords, cookies, DOM,
storage, headers, screenshots, DevTools endpoints, or authenticated browser
contexts—and every attempt commits durable version-2 `browser_login` audit +
ADR 0034 witness finalization before launch (`allowed`) and before receipt
release (`completed`), with startup/pre-run/shutdown crash recovery killing
orphaned browser descendants and wiping leftover profiles.

Documented trust limits: an ordinary HTML `<input type="password">` is
architecturally readable by its own same-origin page JavaScript, so the
human-enrolled authorized destination and its approved same-origin page code
are explicitly inside the credential custody boundary during use. Hostile or
XSS-compromised same-origin page JavaScript can still read or alter the input
submitted to that authorized origin. Arbitrary covert channels, browser binary
0-day/sandbox escapes, host-root-forced extensions, and host `root`/kernel
compromise remain outside this boundary. Desktop mode, Windows, macOS, EOL
Chromium releases (`< 158`), frames, redirects (`3xx`), dynamic SPA forms,
CAPTCHAs, MFA automation, and general post-login agent browsing are excluded
and fail closed.

## Multi-user organizational custody limits

[ADR 0041](docs/adr/0041-multi-user-organizations.md) introduces opt-in,
Linux-only organizational vaults (`format_version = 2`) served by one isolated
broker process per organization (`isolated.json` version `2`) with independent
vault keys (`dekAADv2`/`dataAADv2`), mandatory `version = 2` rollback
witnesses, `tremelay-checkpoint-v2` backups, and version-7 audit attribution.
Each human member and agent runs under a pairwise-distinct non-root Linux OS
identity; human control-plane requests authenticate exclusively via per-human
`2750` setgid Unix sockets, mutual kernel `SO_PEERCRED`, and encrypted vault
`os_uid` bindings (`TREMELAY-HUMAN/1` rejects caller-supplied identity or
tenant fields). Only active `owner` members unlock/lock the broker, manage
members/roles/delegations/agents/tokens/backups, or invoke owner-only audited
`credential get`; ordinary members (`credential_manager`, `grant_manager`,
`auditor`) and agents never receive the passphrase, DEK, or direct file/memory
access. Removing a member or revoking a role/delegation immediately refuses
subsequent requests on already-open human sockets and invalidates all
`grant_manager`-delegated agent grants (`denied_authority`) on already-open
agent sessions without restarting the broker. Retired ADR 0015 (M9a) state and
pre-ADR-0041 downgrades remain rejected, and Windows/macOS fail closed.

Remaining limits:
- **Compromised owner or host administrator (`root`):** An active `owner`
  holds the vault passphrase and owner-only `credential get`, and host `root`
  or kernel compromise can inspect broker memory, impersonate any UID, or roll
  back both vault and local witness files together. Both are outside this
  slice's secrecy guarantees; see
  [docs/multi-user-organizations.md](docs/multi-user-organizations.md).
- **Non-recallable prior actions and copied secrets:** Offboarding stops all
  subsequent operations immediately, but cannot recall external API/SSH/DB/TOTP
  actions already released or secrets copied by an owner prior to departure.
  Departing-owner offboarding requires explicit `--owner-grants=revoke|retain`,
  immediate passphrase/DEK rotation, and upstream rotation of exposed secrets.


## Constrained browser read limits

[ADR 0042](docs/adr/0042-browser-read-workflow.md) permits one separately
granted post-login GET in witnessed schema-v1 Linux isolated local mode.
Desktop, remote MCP and organizational v2 fail closed. The browser remains
broker-owned; cookie/session data never leaves its isolated profile for agent
use, and all browser process/profile cleanup precedes result handoff.
Before credentials or authenticated read are transmitted, the broker requires
the sole verified TLS 1.3 connection (including the optional configured SPKI
pin). The independent proxy permanently denies replacement CONNECTs before
upstream dial, PSK/early-data offers and post-seal plaintext handshakes.
A connection loss before or during the workflow refuses further transmission
rather than reconnecting or relying on post-wire certificate checks.
Only human-enrolled exact same-origin GET and complete bounded HTTP 200
document are accepted. Fixed, visible, unique element IDs are projected in
an isolated world into closed booleans or enum constants; no raw text or partial
result crosses the release boundary. Exact live grant/token/workflow/template
authority is checked at each network/extraction boundary and immediately
after witnessed completion before handoff. Revocation cannot recall previously
transmitted network effects. Host/root, compromised browser, and hostile or
XSS-compromised enrolled same-origin server code remain explicit trust limits:
typed projection is not evidence the enrolled server is honest, nor a guarantee
against all covert channels or semantic side effects of GET.
