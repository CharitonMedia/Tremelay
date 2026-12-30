# ADR 0033: Isolated local broker service mode

Status: Accepted pending owner veto

## Context and problem

[ADR 0024](0024-headless-unlock-daemon.md) intentionally trusts one OS identity
(UID on Unix, SID on Windows). That desktop mode is convenient for a single
user running local clients, but any process executing under that same UID can
reach every agent's token file, exercise every granted capability, and request
`LOCK`. Simply changing filesystem permissions cannot isolate agents because
the desktop daemon refuses any peer whose UID differs from its own.

We need an opt-in local service mode on a single host where:

* The broker runs under a dedicated non-administrator OS identity that owns
  the vault, audit chain, configuration, and broker endpoints.
* Each agent runs under its own distinct non-administrator OS identity and can
  exercise only its own grants.
* An agent with arbitrary code execution under its OS identity cannot read
  another agent's token, impersonate another agent even with a stolen token,
  read the vault or broker process memory, modify broker binaries/config/policy
  or grants, or invoke administrative operations such as `LOCK`.
* Existing desktop mode remains unchanged and backward compatible with no
  agent deletion or recreation required.
* No remote transport, shared vault, multi-human custody, agent-facing
  raw-secret retrieval, or new cryptography is introduced.

## Decision

Add an opt-in `--mode isolated --isolated-config /absolute/path` mode to
`tremelay daemon`, implemented and verified on Linux first, with explicit
fail-closed refusal on Windows, macOS, and all other platforms until
platform-specific peer-credential and file-ACL controls are designed,
implemented, and verified natively.

### 1. Dedicated OS identities and process hardening

* The isolated broker MUST run as a dedicated non-administrator Linux user
  (`ruid == euid == suid > 0`, `rgid == egid == sgid > 0`, no root
  supplementary group, and no supplementary group shared with any mapped
  agent). Running isolated mode as `root` (UID 0) fails closed at startup.
* Startup sets `umask(0077)`, enforces `PR_SET_DUMPABLE=0` (verified via
  `PR_GET_DUMPABLE == 0`), and sets `RLIMIT_CORE = 0`, preventing non-admin
  ptrace attachment, `/proc/PID/mem` reads, and core dumps.
* Isolated mode refuses `TREMELAY_PASSPHRASE` in the process environment.
  Unlock material is accepted only from a no-echo terminal prompt or a private
  pipe (`0600` `ModeNamedPipe` owned by `root` or the broker UID).

### 2. Administrator-provisioned static peer mapping (`--isolated-config`)

A JSON configuration file (version `1`, decoded strictly with unknown fields
and trailing tokens rejected, bounded to 64 KiB) maps each agent 1-to-1:

```json
{
  "version": 1,
  "control_socket": "/run/tremelay/control/control.sock",
  "agents": [
    {
      "agent_id": "<32-hex-agent-id>",
      "uid": 2002,
      "gid": 2002,
      "socket": "/run/tremelay/agents/agent-a/daemon.sock"
    }
  ]
}
```

Validation fails closed on:

* Missing, empty, or unknown-version config, or unknown JSON fields.
* Any non-canonical or relative path, or path exceeding Unix `sun_path`.
* Wildcard or malformed `agent_id` (must be exact 32-char lowercase hex and
  must exist in the unlocked vault before any endpoint is served).
* Root (`0`) or `INVALID_UID` (`4294967295`) UIDs/GIDs, or any UID/GID equal
  to the broker's own UID/GID.
* Duplicate `agent_id`, duplicate `uid`, duplicate `gid`, duplicate `socket`,
  or any two endpoints sharing a parent directory (eliminating shared connect
  groups between agents).

### 3. File, binary, vault, and endpoint custody

Before requesting the passphrase, isolated startup verifies:

* **Broker binary** (and `--alert-command` if set): regular file (resolved),
  owned by `root` or the broker UID, not setuid/setgid, not writable by group
  or other (`mode & 0o022 == 0`), with trusted ancestor directories.
* **Vault file, parent directory, and any SQLite sidecars**: non-symlink,
  owned by the broker UID, `mode & 0o077 == 0` (`0600` file in `0700` dir),
  with trusted ancestor directories.
* **Config file**: non-symlink regular file opened with `O_NOFOLLOW`, owned by
  the broker UID with `mode & 0o077 == 0` (`0400`/`0600`), in a non-symlink
  parent directory owned by the broker UID (`0700`) or `root` (`mode & 0o022 == 0`),
  with trusted ancestors.
* **Broker-only control socket** (`control_socket`): `0700` directory and
  `0600` socket owned exclusively by the broker UID with exclusive `flock`
  custody (reusing ADR 0024's `listenUserSocket`) and trusted ancestors.
  Accepts connections only from the broker UID (`SO_PEERCRED`) and accepts
  ONLY the `LOCK` verb.
* **Per-agent endpoints** (`agents[i].socket`): parent directory MUST be
  pre-provisioned by an administrator as a non-symlink directory owned by
  `brokerUID:agentGID` with the setgid bit (`02750` or `02710`, strictly no
  group-write and no world bits) and trusted ancestors. Because the directory
  carries setgid, the unprivileged broker binds the Unix socket with inherited
  group `agentGID`, sets mode `0660`, and re-verifies ownership, GID, and mode
  before serving. No lock file is placed in an agent-traversable directory.

### 4. Mutual kernel peer-credential binding and token verification

* **Server side (per-agent listener):** Before reading a single byte, the
  broker checks Linux `SO_PEERCRED` on the accepted socket and requires
  `peerUID == binding.UID` (never `0`, never `brokerUID`). Foreign or unmapped
  peers are closed silently with no response and no audit attribution.
* **Control-plane separation:** The `LOCK` verb is unconditionally refused on
  every per-agent socket. `tremelay lock` also refuses `TREMELAY_BROKER_UID`
  on the client side.
* **Bound token authentication (`Session.AuthenticateBoundAgentToken`):**
  The handshake still requires the agent's 32-byte bearer token, hashed with
  SHA-256 and compared in constant time. The resolved agent MUST equal the
  endpoint's statically mapped `binding.AgentID`, and token generation checks
  (`requireAgentToken`) remain active on every subsequent MCP or SSH call so
  live rotation and revocation take effect immediately.
* **Cross-agent impersonation refusal and audit attribution:** If agent A
  presents agent B's valid token (or any unknown/stale/revoked token),
  authentication fails closed with `ErrUnauthenticated` and appends an
  unattributed `daemon_auth / denied` row (empty `agent_id`). No `allowed` row
  is written, agent B is never falsely attributed, and pacing charges the
  shared unknown-token budget rather than agent B's budget.
* **Pre-auth admission and idle-timeout bounds:** Isolated agent listeners
  enforce global (`64`) and per-UID (`8`) concurrent connection ceilings before
  spawning a handler goroutine, and idle-timeout accounting begins only after
  bound token authentication succeeds, so silent unauthenticated sockets cannot
  starve other agents or defeat `--idle-timeout`.
* **Client side (`tremelay mcp --daemon`, `tremelay ssh-agent`):**
  Agents opt in explicitly via `--broker-uid UID` (or `TREMELAY_BROKER_UID`)
  plus `--daemon-socket PATH` (or `TREMELAY_DAEMON_SOCKET`). Isolated clients
  never silently fall back to desktop paths or self-UID. Before transmitting
  any byte of the bearer token, the client verifies both `Lstat` on the socket
  (Unix socket owned by `brokerUID`, no world bits) and kernel `SO_PEERCRED`
  on the connected socket (`peerUID == brokerUID`). `tremelay ssh-agent`
  publishes its local `SSH_AUTH_SOCK` inside the agent's own runtime directory
  rather than the broker-owned daemon socket directory.

### 5. Platform scope and backward compatibility

* Desktop mode (`--mode desktop` or omitted, and clients without
  `--broker-uid` / `TREMELAY_BROKER_UID`) is completely unchanged across Linux,
  macOS, and Windows.
* Isolated mode (`--mode isolated` on the daemon; `--broker-uid` or
  `TREMELAY_BROKER_UID` on clients) explicitly fails closed on Windows, macOS,
  and all non-Linux platforms with a fixed diagnostic before reading any
  passphrase or token.

## Alternatives considered

* **Single shared socket with one common `tremelay-agents` group:** Rejected.
  Per-agent `2750` directories with distinct per-agent GIDs ensure agents share
  zero groups and cannot even `connect(2)` to another agent's socket, giving
  kernel filesystem isolation on top of `SO_PEERCRED` and bound token checks.
* **Trusted peer UID without bearer tokens:** Rejected. Keeping per-agent
  bearer tokens with generation tracking preserves revocation, rotation,
  identical audit semantics, and seamless compatibility with existing vaults
  and desktop mode without recreating agents.
* **Accepting `TREMELAY_PASSPHRASE` in isolated service mode:** Rejected.
  Service environments are frequently exposed in unit definitions, process
  supervisors, or diagnostic dumps. Reading only from a no-echo terminal or
  private anonymous pipe avoids placing unlock secrets in the environment.
* **Enabling Windows or macOS isolated mode with partial checks:** Rejected.
  Windows named-pipe DACLs/SIDs and macOS peer-credential/filesystem semantics
  require dedicated design review and native multi-principal OS tests before
  any isolation claim can be made.

## Security implications and limits

* **Protected boundary:** An unprivileged agent with arbitrary code execution
  under its assigned OS identity cannot read another agent's token, connect to
  another agent's or the broker's control socket, impersonate another agent
  even with a stolen token, inspect broker process memory or environment, read
  or modify the vault/audit chain/config/executable, or lock the daemon.
* **Outside this boundary:** Host administrator (`root`) compromise, kernel
  compromise, or granting agents supplementary membership in the broker's or
  another agent's group defeats OS-level isolation. Provisioning and recovery
  procedures are documented in [docs/isolated-broker-mode.md](../isolated-broker-mode.md).

## Consequences

* Operators on Linux can deploy Tremelay as a dedicated local broker service
  serving multiple mutually untrusted local agent OS accounts over MCP and SSH
  without changing vault format, audit format, or cryptography.
* Existing desktop deployments continue working unchanged on all platforms.
* Windows and macOS isolated mode remain explicitly closed pending future ADRs
  and native multi-principal verification.

## Tests and verification

* **`internal/vault` (`TestAuthenticateBoundAgentToken`):** Bound token
  matching, cross-agent token presentation refused without false attribution,
  wildcard/malformed expected IDs refused, mid-session token rotation and
  revocation enforced, suspended-agent handling, `HasAgent`, audit chain
  verification, and zero secret persistence.
* **`cmd/tremelay` cross-platform (`isolated_test.go`):** Strict config
  decoding (unknown fields, wildcards, root IDs, duplicate UID/GID/agent/dir),
  strict broker-UID parsing, flag conflict refusals, `lock` refusal with
  `TREMELAY_BROKER_UID`, and non-Linux fail-closed tests on Windows and macOS.
* **`cmd/tremelay` Linux (`isolated_linux_test.go`):**
  * Unprivileged custody, config, setgid directory, client verification, and
    private pipe passphrase tests.
  * Mandatory real multi-UID OS test (`TestIsolatedBrokerRealOSIdentities`,
    run in Linux CI as root spawning four distinct non-root Linux UID/GID
    identities with `TREMELAY_REQUIRE_REAL_ISOLATION_TESTS=1`): verifies real
    MCP attestation and SSH signing across two isolated agents, cross-agent
    stolen-token impersonation refusal and unattributed audit row, crafted
    `LOCK` refusal, OS-enforced denial of `/proc/PID/mem`, `ptrace`, vault,
    config, cross-agent tokens/sockets, executable writes, rogue-endpoint
    substitution with zero token bytes leaked, live token rotation on an open
    session, live token revocation, broker-only `control.sock` lock, desktop
    backward compatibility without recreating agents, and `audit verify`.
