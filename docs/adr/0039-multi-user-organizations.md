# ADR 0039: Multi-user organizations and local role-based custody

Status: Proposed (Phase A design and acceptance contract for Issue #55 — awaiting approval before Phase B implementation; provisional ADR number coordinated with concurrent Phase A PRs)

Baseline `main` SHA verified for this design: `7f4078982302e7428553fba767b412289a67175f`
Issue: [#55](https://github.com/CharitonMedia/Tremelay/issues/55)

## 1. Context and problem

Tremelay v1 deliberately implements single-human custody ([V1.md](../../V1.md), [ADR 0002](0002-single-user-vault-key-hierarchy.md)): one human holds the vault passphrase and direct vault access while many agents hold narrowly scoped capability grants ([ADR 0004](0004-agent-capability-grants.md)). Subsequent hardening added:

- a headless unlock daemon with per-agent bearer tokens, token generations, and live vault reload ([ADR 0024](0024-headless-unlock-daemon.md));
- Linux isolated local broker service mode separating the broker from per-agent OS identities via `2750` setgid socket directories, kernel `SO_PEERCRED` peer checks, and bound agent tokens ([ADR 0033](0033-isolated-broker-mode.md));
- an independent monotonic rollback witness with crash-recoverable Prepare/Commit/Finalize synchronization and AEAD-sealed `witness_required` downgrade defense ([ADR 0034](0034-independent-rollback-witness.md)); and
- TOTP generation, OAuth refresh brokering, and overlap-safe provider-assisted credential rotation ([ADR 0035](0035-totp-generate.md), [ADR 0036](0036-oauth-refresh-token-broker.md), [ADR 0037](0037-provider-assisted-rotation.md)).

Teams operating Tremelay on a shared Linux host now need **multi-user organizational custody**: multiple real humans with distinct identities and least-privilege roles managing credentials, delegating and issuing agent grants, and auditing operations against an organization's vault, **without** distributing a shared passphrase, exposing the DEK, granting direct vault-file access to ordinary members, weakening single-user vaults, or introducing multi-tenant server complexity.

### 1.1 Why ADR 0015 (M9a) was removed and how ADR 0039 avoids its defects (OR-D1)

Repository history ([ADR 0015](0015-local-shared-vault-authorization.md), removed in commit `daf059ecfbbd7b773c9b7ff91f98b495c92be0f8`, "Cut the shared vault (V1 item 2)") documents why the M9a local shared-vault reference was cut as an unsound authorization model:

1. **Synthetic identity assertions instead of real authentication.** `BootstrapShared` and `BindHuman` accepted arbitrary caller-chosen human IDs inside one process that already possessed the passphrase and DEK. As ADR 0015 itself conceded, *"Two synthetic records do not establish two real people and do not protect against that host."*
2. **No custody boundary separating members from the passphrase, DEK, or vault file.** Because M9a ran strictly in-process with no isolated broker, every participant needed the passphrase and filesystem access to the vault SQLite file, collapsing multi-user custody back into one shared secret.
3. **Incomplete and rigid authorization model.** M9a defined only `owner` and `member`, and wired authorization solely to a single-operation (`local_artifact_attest`-only) dual-control request/approval flow. It could not express credential managers, scoped grant managers, read-only auditors, or Tremelay's broader broker operations (`http_request`, `http_broker`, `oauth_broker`, `ssh_userauth`, `totp_generate`, `credential rotate`).
4. **No operational control plane, enrollment, offboarding, or recovery model.** M9a had no CLI, no human transport, no OS identity binding, no migration path for vaults that already held grants, and no key-custody story when a member or owner departed.
5. **Retired schema and post-cut audit version collision.** Commit `daf059e` removed `internal/vault/shared.go`, enforced strict JSON decoding (`unmarshalStrict` with `DisallowUnknownFields`, pinned by `TestRetiredSharedStateFailsClosed` in `internal/vault/attestenv_test.go`) to reject retired M9a document fields (`organization`, `memberships`, `requests`, and `grant.provenance`), and enforced `sharedColumnsClear` in `internal/vault/audit.go` to reject the five retired audit columns (`actor_id`, `org_id`, `target_id`, `request_id`, `decision`). Subsequently, **audit version 5** (`auditGrantDenialVersion = 5`, `eventHashV5` in `internal/vault/audit.go`) was assigned to `grant_create / denied` reason hashing.

**How ADR 0039 avoids every ADR 0015 failure without reviving retired state:**

- **Real OS-level authentication and process isolation:** Every human and agent runs under a distinct non-administrator Linux OS identity (`UID > 0`, `GID > 0`) separated from the dedicated per-organization broker account (`broker_uid`). Identity is derived exclusively from kernel `SO_PEERCRED` + `2750` setgid socket custody + administrator-provisioned static peer config + encrypted vault membership (`os_uid`), never from request parameters.
- **No shared passphrase or vault-file access for non-owners:** Only the broker holds the vault file (`0600`), rollback witness (`0600`), and in-memory DEK (`PR_SET_DUMPABLE=0`, `RLIMIT_CORE=0`). Only an enrolled `owner` unlocks the broker; ordinary members never receive the passphrase, DEK, or direct file access.
- **Deny-by-default four-role RBAC with owner-bounded delegation:** Explicit `owner`, `credential_manager`, `grant_manager` (bounded by owner-issued delegations), and `auditor` roles cover the complete Tremelay command surface.
- **Clean schema separation with zero M9a revival:** Organizational vaults use **`format_version = 2`**, new encrypted document fields (`org_custody`, `grant.authority`), **`witness` version 2**, **`tremelay-checkpoint-v2`**, and **audit version 6** (`auditOrgVersion = 6`). Audit versions 1–5 remain frozen with `sharedColumnsClear` enforced, `request_id` and `decision` stay permanently empty and rejected, and retired M9a `format_version = 1` documents (`organization`, `memberships`, `requests`, `provenance`) continue failing closed with `ErrCorrupt` (`TestRetiredSharedStateFailsClosed` stays intact and mandatory).

### 1.2 Explicit exclusions (out of scope for this slice)

The following are explicitly excluded from ADR 0039 and Phase B implementation:

- Remote human login or network/TCP listeners (deferred to future ADRs, including Issue #61).
- Distributing an organization-wide shared passphrase to staff.
- Web UI, SSO, OIDC, SAML, or SCIM directory sync.
- Multi-tenant single-broker servers hosting multiple organizations in one process.
- Cross-organization credential or grant sharing.
- Billing, clustered failover, Raft/consensus, managed KMS/HSM, or enterprise approval workflows.
- Windows or macOS multi-user isolated control plane (explicitly fails closed until native ACL/peer-credential ADRs exist).
- Reviving or auto-migrating retired M9a (`ADR 0015`) vault state.

---

## 2. Decision summary: minimum deployable slice

1. **One organization = one isolated Linux broker process = one `format_version = 2` encrypted vault = one independent `version = 2` rollback witness = one dedicated non-admin `broker_uid` OS account.** Two organizations on the same host run two completely separate broker processes under two distinct broker accounts, with distinct vault files, DEKs, witnesses, config files, and socket trees.
2. **Authenticated local human control plane (Linux only):** Extends [ADR 0033](0033-isolated-broker-mode.md) (`isolated.json` version `2`) with per-human `2750` setgid Unix socket directories (`broker_uid:human_gid`) and kernel `SO_PEERCRED` verification in both directions. Clients (`tremelay org ...`) require explicit `--human-socket` / `TREMELAY_HUMAN_SOCKET` and `--broker-uid` / `TREMELAY_BROKER_UID` and fail closed on Windows, macOS, or same-UID/desktop fallback.
3. **Owner-only unlock and key custody:** The owner unlocks the broker (either via interactive no-echo terminal / root-or-broker-owned `0600` pipe at startup, or via `tremelay org unlock` over an enrolled owner's peer-authenticated socket when launched with `--start-locked`, where the broker verifies active `owner` membership inside the decrypted vault before retaining the DEK). Ordinary members and agents never possess the passphrase, DEK, or vault/witness files.
4. **Administrator raw credential retrieval (`credential get`):** Retained **solely for an authenticated active `owner`** as Tremelay's already-supported human custody/break-glass operation, durably audited at version 6 before returning secret bytes (Invariant 6A). It is **unconditionally denied** to `credential_manager`, `grant_manager`, `auditor`, removed members, and all agents, and cannot be delegated. No member secret-retrieval shortcut is added.
5. **Single-user preservation & explicit migration:** Existing `format_version = 1` single-user vaults, desktop mode, and ADR 0033 single-user isolated mode (`isolated.json` version `1`) remain completely unchanged. A single-user vault becomes organizational only via explicit, owner-authenticated `tremelay org migrate`.
6. **Zero new Go dependencies:** Uses only Go standard library, `modernc.org/sqlite`, `golang.org/x/crypto`, `golang.org/x/sys/unix`, and `golang.org/x/term` already pinned in `go.mod`.

---

## 3. Trust boundaries, identities, and observability (OR-D2)

### 3.1 Authority separation: Host OS administrator (`root`) vs. App-level roles

| Authority layer | Identity | Capabilities & Custody | Outside app-level guarantee? |
| --- | --- | --- | --- |
| **Host OS Administrator** | `root` (UID 0) | Provisions Linux UIDs/GIDs, installs binary (`root:root 0755`), creates `/run/tremelay/<org>/{control,humans,agents}` `2750` setgid dirs, writes `isolated.json` (`0400 broker_uid`), manages systemd units and host backups. Cannot authenticate as a Tremelay app principal (`UID 0` is rejected on all broker sockets). | **Yes.** Full host/root or kernel compromise can read broker memory, replace binaries, or forge UIDs and is outside this slice's guarantees. |
| **Broker Service Account** | Dedicated non-root `broker_uid` (e.g., `tremelay-org-a`, UID 2001) | Exclusively owns vault (`0700`/`0600`), independent rollback witness (`0700`/`0600`), `isolated.json` (`0400`), `control.sock` (`0700`/`0600`), and broker process memory (`PR_SET_DUMPABLE=0`, `RLIMIT_CORE=0`). Runs offline custody commands (`org create`, `org migrate`, `vault restore`, `witness reset`) only with owner passphrase. | Compromised broker account or host defeats in-process custody; not shared with any member or agent. |
| **App-level Owner** | Enrolled non-root Linux user(s) (`owner_uid`, e.g., UID 3001) | Holds vault passphrase, unlocks/locks broker, enrolls/offboards members, assigns roles, creates/revokes delegations, manages agents/tokens/credentials/grants/audit/backup, and retains owner-only audited `credential get`. | **Compromised owner is outside this slice's secrecy guarantee** (owner holds passphrase and `owner` authority); actions remain attributed in the audit chain. |
| **App-level Non-owner Members** | Enrolled non-root Linux users (`credential_manager`, `grant_manager`, `auditor`, e.g., UIDs 3002–3004) | Authenticate exclusively over their per-UID `2750` Unix socket via `SO_PEERCRED` + vault `os_uid`. Never hold passphrase, DEK, vault/witness file access, or broker memory access. Restricted strictly to their assigned role(s) and active delegations. | **Protected boundary.** Compromise of a non-owner member account cannot escalate roles, read secrets, access other members' or agents' sockets, or tamper with vault/witness/audit files. |
| **Software Agents** | Dedicated non-root Linux users (`agent_uid`, e.g., UIDs 2002–2003) | Authenticate exclusively over per-agent `2750` Unix sockets via `SO_PEERCRED` + bound 32-byte bearer token (`token_gen` checked on every call). Can invoke only their own active, unexpired, unrevoked, provenance-valid capability grants. | **Protected boundary.** Compromised agent cannot reach any human socket, invoke human verbs, impersonate another agent, read secrets, or access vault/witness/broker memory. |

### 3.2 Trust-boundary architecture diagram

```mermaid
flowchart TD
    Root["OS Administrator (root, UID 0)\nProvisions UIDs/GIDs, 2750 dirs, isolated.json\n(Rejected as peer on all broker sockets)"]

    subgraph OrgA["Organization A Custody Boundary (Host Linux Kernel Enforced)"]
        Owner["Owner Human (UID 3001, GID 3001)\nHolds vault passphrase; NO direct vault file access"]
        CM["Credential Manager (UID 3002, GID 3002)\nNo passphrase; no vault/witness file access"]
        GM["Grant Manager (UID 3003, GID 3003)\nNo passphrase; bounded by owner delegations"]
        Aud["Auditor (UID 3004, GID 3004)\nNo passphrase; secret-free audit metadata only"]
        Ag1["Agent 1 (UID 2002, GID 2002)\nBearer token file 0400 in agent-1 0700 dir"]
        Ag2["Agent 2 (UID 2003, GID 2003)\nBearer token file 0400 in agent-2 0700 dir"]

        subgraph SocketsA["Broker-Owned Unix Sockets (2750 setgid dirs, 0660 sockets)"]
            HSockO["humans/owner/human.sock\nSO_PEERCRED == 3001"]
            HSockCM["humans/cm/human.sock\nSO_PEERCRED == 3002"]
            HSockGM["humans/gm/human.sock\nSO_PEERCRED == 3003"]
            HSockAud["humans/aud/human.sock\nSO_PEERCRED == 3004"]
            ASock1["agents/agent-1/daemon.sock\nSO_PEERCRED == 2002 + Bound Token"]
            ASock2["agents/agent-2/daemon.sock\nSO_PEERCRED == 2003 + Bound Token"]
            CSock["control/control.sock (0700/0600)\nSO_PEERCRED == broker_uid (LOCK only)"]
        end

        subgraph BrokerA["Org A Isolated Broker Process (UID 2001, non-dumpable, RLIMIT_CORE=0)"]
            AuthZ["Human Control Plane\nPer-request SO_PEERCRED -> os_uid -> Role/Delegation Policy"]
            CapBroker["Agent Capability & Network/SSH/TOTP/OAuth Broker\nPer-call token_gen + grant authority/provenance check"]
            DEK["In-Memory DEK A (wiped on lock/exit)"]
            Engine["Session.mu -> witnessLock -> vaultWriteMu -> SQLite TX"]
        end

        VaultA[("Org A Vault SQLite (0700/0600, UID 2001)\nformat_version=2, org_id=OrgA, AES-256-GCM + Audit v6")]
        WitnessA[("Org A Rollback Witness (0700/0600, separate dir, UID 2001)\nwitness v2: vault_id + org_id + committed/pending")]
    end

    subgraph OrgB["Organization B Custody Boundary (Independent Process & OS Account)"]
        BrokerB["Org B Isolated Broker (UID 2101)\nIndependent DEK B, Vault B, Witness B, Sockets B"]
    end

    Root -. "Provisions OS dirs & config (0400)" .-> BrokerA
    Owner -- "TREMELAY-HUMAN/1\n(client verifies peer==2001)" --> HSockO
    CM -- "TREMELAY-HUMAN/1\n(client verifies peer==2001)" --> HSockCM
    GM -- "TREMELAY-HUMAN/1\n(client verifies peer==2001)" --> HSockGM
    Aud -- "TREMELAY-HUMAN/1\n(client verifies peer==2001)" --> HSockAud
    Ag1 -- "TREMELAY/1 AUTH / SSHAGENT\n(client verifies peer==2001)" --> ASock1
    Ag2 -- "TREMELAY/1 AUTH / SSHAGENT\n(client verifies peer==2001)" --> ASock2

    HSockO --> AuthZ
    HSockCM --> AuthZ
    HSockGM --> AuthZ
    HSockAud --> AuthZ
    ASock1 --> CapBroker
    ASock2 --> CapBroker
    CSock --> BrokerA

    AuthZ --> Engine
    CapBroker --> Engine
    DEK --- Engine
    Engine <==> VaultA
    Engine <==> WitnessA
```

### 3.3 Human control-plane request authentication & re-verification flow

```mermaid
sequenceDiagram
    participant H as Human CLI (non-admin UID U)
    participant K as Linux Kernel (VFS + AF_UNIX)
    participant B as Org Broker (broker_uid)
    participant V as Vault SQLite + Witness v2

    H->>K: Lstat(human.sock): verify socket owned by broker_uid, mode & 0007 == 0
    H->>K: connect(human.sock) (gated by 2750 broker_uid:human_gid dir)
    K-->>H: Connected AF_UNIX fd
    H->>K: getsockopt(SO_PEERCRED)
    K-->>H: peer.uid == broker_uid (refuse & close if mismatch)
    B->>K: accept() + getsockopt(SO_PEERCRED)
    K-->>B: peer.uid == U (must match config binding.uid, != 0, != broker_uid)
    Note over B: Connection pinned to os_uid U and config binding (no request auth fields)
    H->>B: Framed TREMELAY-HUMAN/1 request (<= 2 MiB, strict JSON)
    B->>V: Session.mu -> witnessLock -> adoptWithWitnessLocked()
    V-->>B: Verified live doc (org_custody, members, delegations, grants)
    B->>B: Lookup active member with member.os_uid == U and check role/delegation scope
    alt Denied (removed, demoted, wrong role, out-of-scope)
        B->>V: Atomic commit v6 audit denial + witness Prepare/Commit/Finalize
        B-->>H: Fixed denial error (no secrets, no internal paths)
    else Allowed
        B->>V: Atomic commit state mutation + v6 audit row + witness Prepare/Commit/Finalize
        B-->>H: Role-filtered response (buffers wiped if secret-bearing)
    end
```

### 3.4 Principal observability and mutability matrix

| Principal | Can observe | Can modify | Explicitly forbidden from observing or modifying |
| --- | --- | --- | --- |
| **Owner** | Org status, member list, delegation list, credential metadata, credential plaintext (`credential get`, audited), health/rotation status, agent list, all grants, all audit rows, backup checkpoints. | Unlock/lock broker, members, roles, delegations, credentials, health policy, agents & agent tokens, all grants, audit archive, online backups, passphrase/DEK (offline/custody), restore/witness reset (offline). | Cannot authenticate as another enrolled member; cannot bypass audit or witness checks; cannot mutate another organization's broker/vault/witness. |
| **Credential Manager** | Credential non-secret metadata (`id`, `label`, `type`, `gen`, lifecycle, health, rotation status). | Add (`put`), replace (`replace`), rotate (`rotate`), update lifecycle (`lifecycle`), refresh health (`refresh`) on org credentials. | **Cannot** read/decrypt/export any credential secret (`credential get`), read/list agents or grants, read audit logs, change health policy, manage members/roles/delegations, unlock/lock, backup/restore, or access vault/witness/config files or broker memory. |
| **Grant Manager** | Non-secret metadata ONLY for credentials, agents, and grants inside their active owner delegation scope, plus their own active delegations. | Issue (`grant create`) grants strictly within one active delegation; revoke (`grant revoke`) non-owner grants inside their active delegation scope. | **Cannot** read/add/replace/rotate/modify credentials, list out-of-scope credentials/agents/grants, broaden delegations, sub-delegate, create/manage agents or tokens, revoke owner-issued grants, manage membership/roles, read audit logs, unlock/lock, backup/restore, or access vault/witness/broker files. |
| **Auditor** | Secret-free audit rows (`audit list`, `audit get`), in-broker read-only chain & witness verification status (`audit verify`, `org status`). | **Nothing** (strictly read-only; authorized audit reads do not append rows, matching `AuditHistory`/`AuditBySeq` and ADR 0003, while every denied action is durably audited). | **Cannot** read/list/modify credentials, agents, grants, memberships, roles, delegations, or secrets; cannot archive audit, unlock/lock, backup/restore, or access vault/witness/broker files. |
| **Agent** | Only its own grants' capability metadata (`list_capabilities`, `describe_capability`; SSH identities withheld until host-proof per ADR 0023) and permitted broker operation outputs (redacted per ADR 0025/0036). | **Nothing** in vault policy/membership/grants (only side effects of authorized operations, e.g., OAuth provider refresh-token rotation under ADR 0036). | **Cannot** reach any human socket, invoke any human control-plane verb, see raw credentials (Invariant 1), see other agents' grants or tokens, read audit logs, lock broker, or access vault/witness/config/broker memory. |
| **Unenrolled / Removed OS user** | **Nothing.** Kernel denies `2750` directory traversal; if socket was previously provisioned for a now-removed member, broker refuses every call with fixed denial. | **Nothing.** | Everything. |

---

## 4. Complete role / action / resource matrix and delegation model (OR-D3)

### 4.1 Role / action / resource matrix

Legend:
- **Allow** = Permitted for active principal; durably audited at audit v6.
- **Scoped** = Permitted ONLY within an active, unexpired, unrevoked owner delegation held by the caller (see Section 4.2); otherwise denied and audited.
- **Deny** = Unconditionally refused (`ErrDenied`) and durably audited (for authenticated/mapped humans) or refused at transport boundary (agents).
- **Offline (Broker+Owner)** = Offline host-custody CLI operation executed as `broker_uid` with owner passphrase authentication; never exposed on agent or non-owner sockets.

| Resource / Action | Plane | `owner` | `credential_manager` | `grant_manager` | `auditor` | `agent` | Unenrolled / Removed |
| --- | --- | --- | --- | --- | --- | --- | --- |
| **Broker & Vault Lifecycle** | | | | | | | |
| `org create` (create v2 org vault + witness v2) | Offline (Broker+Owner) | Allow (offline) | Deny | Deny | Deny | Deny | Deny |
| `org migrate` (v1 single-user -> v2 org vault) | Offline (Broker+Owner) | Allow (offline) | Deny | Deny | Deny | Deny | Deny |
| `org unlock` (unlock `--start-locked` broker) | Human socket | Allow (passphrase + verified active `owner` in doc) | Deny | Deny | Deny | Deny | Deny |
| `org lock` / `control.sock LOCK` | Human / Control socket | Allow | Deny | Deny | Deny | Deny | Deny |
| `org status` (non-secret org/vault/witness/tip summary) | Human socket | Allow | Deny | Deny | Allow | Deny | Deny |
| `vault change-passphrase` (DEK + wrap rotation) | Offline (Broker+Owner) | Allow (offline; running broker locks per ADR 0024 3g) | Deny | Deny | Deny | Deny | Deny |
| `org backup` / `vault backup` (checkpoint v2) | Human / Offline | Allow | Deny | Deny | Deny | Deny | Deny |
| `vault restore` (with witness v2 + checkpoint v2) | Offline (Broker+Owner) | Allow (offline) | Deny | Deny | Deny | Deny | Deny |
| `witness reset` (emergency rollback recovery) | Offline (Broker+Owner) | Allow (offline; passphrase + `--confirm-rollback-reset`) | Deny | Deny | Deny | Deny | Deny |
| **Membership, Roles & Delegations** | | | | | | | |
| `org member enroll` | Human socket | Allow | Deny | Deny | Deny | Deny | Deny |
| `org member list` | Human socket | Allow | Deny | Deny | Deny | Deny | Deny |
| `org member role set` (assign/change/demote roles; owner changes) | Human socket | Allow (last-owner guard + `--owner-grants` if demoting an owner) | Deny | Deny | Deny | Deny | Deny |
| `org member remove` (offboard member) | Human socket | Allow (last-owner guard + `--owner-grants` if removing an owner) | Deny | Deny | Deny | Deny | Deny |
| `org delegation create` | Human socket | Allow (target must hold `grant_manager`, non-owner) | Deny | Deny | Deny | Deny | Deny |
| `org delegation list` | Human socket | Allow (all) | Deny | Scoped (own delegations only) | Deny | Deny | Deny |
| `org delegation revoke` | Human socket | Allow | Deny | Deny | Deny | Deny | Deny |
| **Credentials** | | | | | | | |
| `org credential put` (create credential) | Human socket | Allow | Allow | Deny | Deny | Deny | Deny |
| `org credential list` (non-secret metadata) | Human socket | Allow (all) | Allow (all) | Scoped (metadata of delegated creds only) | Deny | Deny | Deny |
| `org credential get` (raw secret retrieval) | Human socket | **Allow (owner-only, audited before release)** | **Deny** | **Deny** | **Deny** | **Deny** | **Deny** |
| `org credential replace` (update secret) | Human socket | Allow | Allow | Deny | Deny | Deny | Deny |
| `org credential rotate` (`--resume`/`--abort`/`--abandon`/`--status`) | Human socket | Allow | Allow | Deny | Deny | Deny | Deny |
| `org credential lifecycle` (update expiry/review/rotation) | Human socket | Allow | Allow | Deny | Deny | Deny | Deny |
| `org credential health` / `refresh` | Human socket | Allow | Allow | Deny | Deny | Deny | Deny |
| `org credential policy` (org-wide health policy) | Human socket | Allow | Deny | Deny | Deny | Deny | Deny |
| **Agents & Agent Tokens** | | | | | | | |
| `org agent create` (bind optional `os_uid`/`os_gid` + mint token) | Human socket | Allow | Deny | Deny | Deny | Deny | Deny |
| `org agent list` (non-secret agent metadata) | Human socket | Allow (all) | Deny | Scoped (allowed agents in active delegation) | Deny | Deny | Deny |
| `org agent token issue` / `rotate` / `revoke` | Human socket | Allow | Deny | Deny | Deny | Deny | Deny |
| **Grants & Capabilities** | | | | | | | |
| `org grant create` | Human socket | Allow (any cred/class/op/agent; `issuer_role=owner`) | Deny | Scoped (single active delegation; `issuer_role=grant_manager`) | Deny | Deny | Deny |
| `org grant list` | Human socket | Allow (all) | Deny | Scoped (grants within active delegation scope) | Deny | Deny | Deny |
| `org grant revoke` | Human socket | Allow (any grant) | Deny | Scoped (in-scope grants with `issuer_role=grant_manager` ONLY; **never** owner-issued grants) | Deny | Deny | Deny |
| Agent capability ops (`list`/`describe`/`invoke` MCP, `ssh-agent`, `http_request`, `http_broker`, `oauth_broker`, `local_artifact_attest`, `ssh_userauth`, `totp_generate`) | Agent socket | Deny (agents only) | Deny | Deny | Deny | Allow (own active, provenance-valid grants only) | Deny |
| **Audit** | | | | | | | |
| `org audit list` / `org audit get` (secret-free metadata) | Human socket | Allow | Deny | Deny | Allow | Deny | Deny |
| `org audit verify` (in-broker chain + witness check) | Human socket | Allow | Deny | Deny | Allow | Deny | Deny |
| `audit verify` (offline passphrase + archive verification) | Offline (Broker+Owner) | Allow (offline) | Deny | Deny | Deny | Deny | Deny |
| `org audit archive` (move oldest rows to file) | Human / Offline | Allow | Deny | Deny | Deny | Deny | Deny |

### 4.2 Authority delegation model (`grant_manager`)

A `grant_manager` has **zero grant authority** until an active `owner` creates at least one explicit delegation record for them (`org delegation create`). Every delegation record binds:

- `member_id` and `member_gen` (pinned to the member's generation at delegation creation);
- `granted_by_id` and `granted_by_gen` (the active `owner` who created it);
- **Credential scope (mandatory, no wildcards):** non-empty `credential_ids` (exact 32-hex IDs existing in this vault) and/or non-empty `credential_classes` (subset of `vault.CredentialTypes()`). `*` or empty scope is rejected;
- **Operation scope (mandatory, closed allowlist):** non-empty sorted subset of `vault.GrantOperations()` (`http_request`, `sign`, `http_broker`, `oauth_broker`, `local_artifact_attest`, `ssh_userauth`, `totp_generate`). Secret retrieval is never an operation;
- **Agent scope (optional):** if `agent_ids` is non-empty, grants may only target those exact agents; if empty, any active agent in this organization;
- **Time bounds (mandatory):** `max_grant_ttl_sec` (`60s`..`365d`) and `expires_at` (future timestamp on the trusted session clock).

**Issuance rules enforced on every `org grant create` by a `grant_manager`:**

1. One **single** active, unrevoked, unexpired (`now < delegation.expires_at`) delegation whose `member_gen == member.generation` MUST wholly cover the requested grant:
   - If the grant specifies `credential_id`, the delegation MUST explicitly authorize that `credential_id` OR that credential's `type` in `credential_classes` (for `ssh_userauth`, `local_artifact_attest`, `totp_generate`, and `oauth_broker`, existing exact-credential-ID rules remain unchanged).
   - If the grant specifies `credential_class`, the delegation MUST include that class in `credential_classes`.
   - Every requested operation MUST appear in `delegation.operations` (no combining operations across two separate delegations).
   - If `delegation.agent_ids` is non-empty, `spec.AgentID` MUST be in `delegation.agent_ids`.
   - `spec.ExpiresAt` MUST satisfy `spec.ExpiresAt <= now + max_grant_ttl_sec` AND `spec.ExpiresAt <= delegation.expires_at`.
2. If multiple active delegations satisfy the request, the caller may specify `--delegation ID` (validated as belonging to the caller); otherwise the broker deterministically selects the lowest lexical `delegation.id` (matching ADR 0004's lowest-grant-id tie-breaker).
3. The created grant stamps immutable provenance: `authority = {issuer_id, issuer_gen, issuer_role: "grant_manager", delegation_id, delegation_gen}`.
4. **No sub-delegation or self-escalation:** A `grant_manager` can never create, modify, extend, or revoke delegations, assign roles, or grant capabilities to humans.

### 4.3 Role combinations, conflict resolution, and role revocation

- **Role combinations:**
  - Each active member holds a sorted unique non-empty set of roles from `{owner, credential_manager, grant_manager, auditor}` (or an empty set, which grants zero permissions).
  - Subordinate roles (`credential_manager`, `grant_manager`, `auditor`) MAY be combined on one human (for example, `credential_manager + auditor` or `grant_manager + auditor`); allowed actions compose **additively (union)**.
  - **`owner` exclusivity:** Assigning `owner` to a member replaces any subordinate roles and automatically revokes any active `grant_manager` delegations held by that member (so `owner`-issued grants unambiguously carry `issuer_role = "owner"`, never mixed with `delegation_id`). Conversely, demoting an `owner` to subordinate role(s) requires at least one other active `owner` to remain and an explicit `--owner-grants=revoke|retain` decision.
- **Conflict resolution precedence (evaluated in strict order):**
  1. **Transport & identity gate:** Foreign/root/unmapped peer or inactive/removed member -> **Deny**.
  2. **Hard boundary denies (override all roles):** Agents on human plane, non-owner `credential get`, non-owner membership/role/delegation/agent/policy/backup/unlock/lock mutations, removing/demoting the last active owner, sub-delegation, out-of-scope or expired delegation -> **Deny**.
  3. **Additive role allow:** If any currently active role (and matching active delegation for `grant_manager`) authorizes `(action, resource)` -> **Allow**.
  4. **Default fallback:** **Deny** (`ErrDenied`).
- **Role revocation & member removal:**
  - Any `member role set` that removes a role (including demoting `owner` or removing `grant_manager`) and any `member remove` increments `member.generation++` atomically with the audit commit.
  - Because every human connection re-evaluates live vault state under `Session.mu` on every request, open connections belonging to the revoked/removed member fail closed on the very next request without restarting the broker.
  - Re-enrolling a previously removed OS UID creates a strictly higher `generation` (and new `human_id` or incremented `generation` on the existing record; ADR 0039 mandates **new `human_id` with `generation = 1` while retaining the removed record for historical audit attribution**, and enforcing at most one `active` member record per `os_uid`!). Retaining the removed record guarantees that historical `actor_id` and `issuer_id` references remain permanently unambiguous and previously invalidated delegations/grants can NEVER be revived by re-enrollment!

---

## 5. Storage format, key hierarchy, audit, witness, migration, and concurrency (OR-D4)

### 5.1 Key hierarchy and AEAD domain separation

No new cryptographic primitive is introduced ([ADR 0002](0002-single-user-vault-key-hierarchy.md), [ADR 0019](0019-human-vault-lifecycle.md)):

1. **Passphrase:** Owner-only secret (8–1024 bytes), read only from a no-echo terminal or root/broker-owned `0600` pipe (never `TREMELAY_PASSPHRASE` in isolated org mode, never argv, never logs/audit/errors).
2. **KEK:** Argon2id (RFC 9106: 64 MiB memory, 3 iterations, 4 threads, 16-byte random salt, 32-byte output).
3. **DEK:** Independent 32-byte random key (`crypto/rand`) per organization vault.
4. **DEK wrap (AES-256-GCM, 12-byte random nonce):**
   - `format_version = 1` (unchanged): AAD = `"tremelay/v1/dek\x00" || vault_id`
   - `format_version = 2` (organization): AAD = `"tremelay/v2/dek\x00" || vault_id || "\x00" || org_id`
5. **Document encryption (AES-256-GCM, fresh 12-byte random nonce per seal):**
   - `format_version = 1` (unchanged): AAD = `"tremelay/v1/data\x00" || vault_id || "\x00" || audit_head || "\x00" || uint64be(audit_seq)`
   - `format_version = 2` (organization): AAD = `"tremelay/v2/data\x00" || vault_id || "\x00" || org_id || "\x00" || audit_head || "\x00" || uint64be(audit_seq)`

Binding `v2` + `vault_id` + `org_id` + `audit_head` + `audit_seq` into AEAD AAD cryptographically guarantees that:
- Org A's wrapped DEK or encrypted document cannot be substituted into Org B's vault (`ErrCorrupt`);
- Flipping `vault.format_version` from `2` to `1` or tampering with `vault.org_id` fails AEAD authentication (`ErrCorrupt`).

### 5.2 SQLite schema and encrypted document (`format_version = 2`)

**SQLite tables (additive, backward-compatible with `format_version = 1`):**

- `vault` table adds one column:
  - `org_id TEXT NOT NULL DEFAULT ''`
  - Validation invariants:
    - `format_version == 1`: `org_id` MUST be `""`, and decrypted `doc.OrgCustody` MUST be `nil`.
    - `format_version == 2`: `org_id` MUST be canonical 32-hex, MUST equal `doc.OrgCustody.OrgID`, `doc.OrgCustody.VaultID` MUST equal `vault.id`, and `doc.WitnessRequired` MUST be `true`.
    - Any other `format_version` fails closed (`ErrCorrupt`).
  - Read-only `verify` and `backup` on pre-ADR-0039 `vault` tables project `org_id = ''` without mutating the file (matching ADR 0003 read-only correction and `TestPre3eVaultUnlocksAndBacksUp`).
- `audit` table adds two columns (while preserving existing columns):
  - `actor_role TEXT NOT NULL DEFAULT ''`
  - `delegation_id TEXT NOT NULL DEFAULT ''`
  - Existing columns `actor_id`, `org_id`, `target_id` are used ONLY by **audit version 6** (`v == 6`) and remain strictly empty and rejected (`sharedColumnsClear`) on all `v <= 5` rows.
  - Retired M9a columns `request_id` and `decision` remain **permanently empty and rejected on ALL versions (`v == 1..6`)** so retired M9a approval rows can never validate.

**Encrypted document additions (strict `unmarshalStrict` / `DisallowUnknownFields`):**

```go
type orgCustodyState struct {
    OrgID           string                `json:"org_id"`
    VaultID         string                `json:"vault_id"`
    Name            string                `json:"name"`
    CreatedAt       time.Time             `json:"created_at"`
    MigratedFromSeq uint64                `json:"migrated_from_seq,omitempty"`
    Members         []orgMemberRecord     `json:"members"`
    Delegations     []orgDelegationRecord `json:"delegations,omitempty"`
}

type orgMemberRecord struct {
    HumanID    string     `json:"human_id"`
    Label      string     `json:"label"`
    OSUID      uint32     `json:"os_uid"`
    OSGID      uint32     `json:"os_gid"`
    Roles      []string   `json:"roles,omitempty"`
    State      string     `json:"state"` // "active" | "removed"
    Generation uint64     `json:"generation"`
    CreatedAt  time.Time  `json:"created_at"`
    UpdatedAt  time.Time  `json:"updated_at"`
    RemovedAt  *time.Time `json:"removed_at,omitempty"`
}

type orgDelegationRecord struct {
    ID                string     `json:"id"`
    MemberID          string     `json:"member_id"`
    MemberGen         uint64     `json:"member_gen"`
    GrantedByID       string     `json:"granted_by_id"`
    GrantedByGen      uint64     `json:"granted_by_gen"`
    CredentialIDs     []string   `json:"credential_ids,omitempty"`
    CredentialClasses []string   `json:"credential_classes,omitempty"`
    Operations        []string   `json:"operations"`
    AgentIDs          []string   `json:"agent_ids,omitempty"`
    MaxGrantTTLSec    int64      `json:"max_grant_ttl_sec"`
    ExpiresAt         time.Time  `json:"expires_at"`
    RevokedAt         *time.Time `json:"revoked_at,omitempty"`
    Generation        uint64     `json:"generation"`
    CreatedAt         time.Time  `json:"created_at"`
}

type grantAuthority struct {
    IssuerID          string     `json:"issuer_id"`
    IssuerGen         uint64     `json:"issuer_gen"`
    IssuerRole        string     `json:"issuer_role"` // "owner" | "grant_manager"
    DelegationID      string     `json:"delegation_id,omitempty"`
    DelegationGen     uint64     `json:"delegation_gen,omitempty"`
    RetainedByOwnerID string     `json:"retained_by_owner_id,omitempty"`
    RetainedAt        *time.Time `json:"retained_at,omitempty"`
}
```

- `document` gains `OrgCustody *orgCustodyState` (`json:"org_custody,omitempty"`).
- `agentRecord` gains `OSUID uint32` (`json:"os_uid,omitempty"`) and `OSGID uint32` (`json:"os_gid,omitempty"`), forbidden on `format_version = 1`.
- `grantRecord` gains `Authority *grantAuthority` (`json:"authority,omitempty"`), forbidden on `format_version = 1` and REQUIRED on every grant in `format_version = 2`.
- **Document integrity invariants validated on every unlock, reload, verify, backup, and restore (`validateOrgCustody`):**
  - At least one `active` member holds role `owner`.
  - All `human_id`, `delegation.id`, `agent.id` values are canonical 32-hex and pairwise distinct (humans and agents never collide).
  - All `active` members have non-zero, `< MaxUint32`, pairwise distinct `os_uid` and `os_gid`, completely disjoint from all `agent.os_uid` / `agent.os_gid`.
  - Every `owner` has no subordinate roles and no active delegations.
  - Every `grant.authority` references an existing `issuer_id` in `members`; if `issuer_role == "grant_manager"`, `delegation_id` MUST exist and belong to `issuer_id`; if `issuer_role == "owner"`, `delegation_id` MUST be empty and `delegation_gen == 0`.
  - Malformed, partial, or ambiguous membership/delegation/authority records fail closed (`ErrCorrupt`) — never downgraded or guessed (OR-09).

### 5.3 Audit version 6 (`auditOrgVersion = 6`) and transactional event attribution (OR-06)

Audit versions 1–5 are completely unchanged for `format_version = 1` vaults and for pre-migration rows (`seq < migrated_from_seq`). Every row appended to a `format_version = 2` vault (starting at row 1 for `org create`, or at `migrated_from_seq` for `org migrate`) uses **audit version 6**:

```
H_n(v=6) = SHA-256(
  H_{n-1} ||
  uint64be(seq) ||
  uint32be(6) ||
  lp(time) ||
  lp(action) ||
  lp(vault_id) ||
  lp(org_id) ||
  lp(actor_id) ||
  lp(actor_role) ||
  lp(target_id) ||
  lp(credential_id) ||
  lp(credential_type) ||
  lp(agent_id) ||
  lp(grant_id) ||
  lp(delegation_id) ||
  lp(operation) ||
  lp(result) ||
  lp(class) ||
  uint64be(ref_seq) ||
  lp(reasons) ||
  uint64be(cred_gen)
)
```

Where `lp(s)` is `uint32be(len(s)) || []byte(s)`.

**Attribution and secret-free rules:**
- `org_id` is ALWAYS the canonical 32-hex organization ID matching `vault.org_id`.
- `actor_id` and `actor_role`:
  - Human control-plane action (allowed or denied): `actor_id = member.human_id`, `actor_role` in `{"owner", "credential_manager", "grant_manager", "auditor", "multi"}` (or canonical effective role that authorized the action; on denial, the member's primary/sorted role or `"none"` if removed/unenrolled with `actor_id = ""` when no member record exists).
  - Agent capability action (`daemon_auth`, `capability_list`, `capability_authorize`, `broker_http`, `oauth_refresh`, `local_attest`, `ssh_userauth`, `totp_generate`, `agent_capability`): `actor_id = ""` (or grant `issuer_id` only via `grant_id` + `delegation_id` lookup, keeping `actor_id` strictly for human actors so human vs. agent attribution is never conflated!), `actor_role = "agent"`, `agent_id = <32-hex>`, `grant_id = <32-hex>`, `delegation_id = grant.authority.delegation_id` (when delegated; empty when owner-issued).
  - Unattributed locked-state unlock denial (without DEK): `action = "vault_unlock"`, `result = "denied"`, `org_id = header.OrgID`, `actor_id = ""`, `actor_role = ""`, all optional fields empty/zero, chronological UTC RFC3339Nano timestamp — preserving ADR 0003's tamper-proof suffix rule.
  - Notice/detection rows (`notify`, `contain`, `respond`) in org vaults: `v = 6`, `org_id = header.OrgID`, `actor_role = "system"`, `class`, `ref_seq` validated against existing rules.
- **Actions carried at v6:**
  - All existing Tremelay actions (`vault_unlock`, `vault_passphrase_change`, `credential_put`, `credential_get`, `credential_list`, `credential_replace`, `credential_rotate`, `credential_lifecycle`, `health_*`, `agent_create`, `agent_token_*`, `daemon_auth`, `grant_create`, `grant_revoke`, `capability_*`, `broker_http`, `oauth_refresh`, `local_attest`, `ssh_userauth`, `totp_generate`, `agent_capability`, `audit_archive`, `witness_reset`, `notify`, `contain`, `respond`) retain their canonical action names and execute at `v = 6` with `org_id` and principal attribution inside `format_version = 2` vaults.
  - New fixed organizational actions (v6 only): `org_create`, `org_migrate`, `org_unlock`, `org_lock`, `org_status`, `org_member_enroll`, `org_member_list`, `org_member_role_set`, `org_member_remove`, `org_delegation_create`, `org_delegation_list`, `org_delegation_revoke`, `org_grant_list`, `org_agent_list`, `org_audit_list`, `org_audit_get`, `org_audit_verify`, `org_backup`. Authorized read-only audit queries (`org_audit_list`, `org_audit_get`, `org_audit_verify`, `org_status`) do not append rows (preventing audit-read amplification, matching `AuditHistory`/`AuditBySeq` and ADR 0003); every denied attempt on those actions IS durably appended.
- **New fixed denial result codes:** `denied_role` (authenticated member lacks required role), `denied_delegation` (request exceeds or lacks active delegation), `denied_authority` (agent grant's issuing `grant_manager` or backing delegation is revoked/expired/superseded), `denied_member` (member removed or unenrolled).
- **Zero secrets in audit:** Org names, member labels, agent labels, credential labels, resource strings, passphrases, tokens, token digests, secrets, HTTP headers/bodies, and caller error text NEVER enter audit rows, logs, errors, or notifications (Invariant 5 & 5A).
- **Atomicity (Invariant 6A):** Every state mutation and its v6 audit row(s) commit inside one SQLite `BEGIN IMMEDIATE` transaction synchronized with the rollback witness Prepare/Commit/Finalize protocol. An injected fault leaves neither the mutation nor an allowed audit row durable.

### 5.4 Grant provenance and member/role removal semantics (OR-05)

On **every** agent capability check (`list`, `describe`, `authorize`, `http_request`, `http_broker`, `oauth_broker`, `local_artifact_attest`, `ssh_userauth`, `totp_generate`, including open MCP and SSH streams):

1. Check existing invariants: session unlocked & witness-verified, agent active, `token_gen` current, grant unrevoked, `now < grant.expires_at`, scope/key/credential matches.
2. Check **grant authority provenance** (`requireGrantAuthority`):
   - **If `grant.authority.issuer_role == "grant_manager"` (delegated grant):**
     - Issuing member MUST exist, have `state == "active"`, `generation == authority.issuer_gen`, AND still hold role `grant_manager`.
     - Backing delegation `authority.delegation_id` MUST exist on that member, be unrevoked (`revoked_at == nil`), have `generation == authority.delegation_gen`, `member_gen == authority.issuer_gen`, AND `now < delegation.expires_at`.
     - If ANY check fails, the grant is **immediately refused** with `ErrDeniedAuthority` (`result = "denied_authority"` in audit v6 with `agent_id`, `grant_id`, `delegation_id`, `org_id`) and releases nothing!
   - **If `grant.authority.issuer_role == "owner"` (owner-issued grant):**
     - Active if unrevoked and unexpired AND either:
       - Issuing member is still an active `owner` at `generation == authority.issuer_gen`, OR
       - The grant was explicitly retained during owner offboarding/demotion (`authority.retained_by_owner_id != ""` and `authority.retained_at != nil`) via `--owner-grants=retain` by a remaining active owner.
     - If the issuing owner was removed/demoted with `--owner-grants=revoke`, the grant was atomically revoked (`revoked_at` set) in the same transaction and fails with `denied_revoked`.
3. **Consequences for offboarding:**
   - Removing a `grant_manager` or revoking their `grant_manager` role immediately invalidates every delegated grant they issued, even on already-open agent sessions and even if a concurrent `grant create` raced the removal.
   - Re-enrolling that person later never revives old delegated grants.
   - Owner-issued grants are cleanly separated by provenance and never silently dropped or silently retained when an owner departs.
   - Previously performed external actions (HTTP requests already sent, signatures or TOTP codes already released) cannot be recalled (explicitly documented limit, consistent with `THREAT_MODEL.md`).

### 5.5 Independent rollback witness v2, backup/restore, and recovery (OR-07)

- **Witness v2 (mandatory for all `format_version = 2` org vaults):**
  ```json
  {
    "version": 2,
    "vault_id": "<32 lowercase hex>",
    "org_id": "<32 lowercase hex>",
    "committed": {"seq": 12, "hash": "<64 lowercase hex>"},
    "pending": {
      "prev": {"seq": 12, "hash": "<64 lowercase hex>"},
      "next": {"seq": 13, "hash": "<64 lowercase hex>"}
    }
  }
  ```
  - Enforces all ADR 0034 custody rules: independent directory outside the vault directory, no symlinks, `0700`/`0600` owned exclusively by `broker_uid`, Prepare/Commit/Finalize state machine under `witnessLock`.
  - Additionally binds `org_id`: presenting Org A's witness with Org B's vault, or presenting a `version = 1` witness for a `format_version = 2` org vault, fails closed (`ErrWitness`).
- **Backup & Checkpoint v2 (`tremelay-checkpoint-v2`):**
  ```
  tremelay-checkpoint-v2
  vault <32 lowercase hex>
  org <32 lowercase hex>
  seq <decimal uint, no leading zero>
  tip <64 lowercase hex>
  sha256 <64 lowercase hex>
  ```
  - `tremelay-checkpoint-v1` stays untouched for `format_version = 1` vaults (and continues rejecting any `org` line).
  - `RestoreWithWitness` for a `format_version = 2` artifact verifies `checkpoint.VaultID == view.VaultID == witness.VaultID`, `checkpoint.OrgID == view.OrgID == witness.OrgID`, SHA-256 digest, and witness head agreement.
  - Restoring an older valid snapshot (even with its valid historical `tremelay-checkpoint-v2`) fails closed with `ErrWitness` — revoked members, revoked roles, revoked delegations, revoked grants, and revoked agent tokens cannot be revived.
- **Emergency rollback recovery:** Uses ADR 0034's two-step offline owner-authorized procedure (`--allow-emergency-unwitnessed-restore` + `tremelay witness reset --confirm-rollback-reset` with owner passphrase), commits a version-6 `witness_reset / allowed` row attributed to `actor_role = "owner"`, and re-anchors witness v2. Never exposed over any socket.

### 5.6 Migration from single-user (`v1`) to organizational (`v2`) and downgrade refusal (OR-08)

- Existing single-user vaults (`format_version = 1`) are **never** automatically upgraded or treated as organizational.
- Explicit migration command (offline, run as `broker_uid` with owner passphrase):
  ```
  tremelay org migrate \
    --path /var/lib/tremelay/org-a/vault.db \
    --witness /var/lib/tremelay-witness/org-a/witness.json \
    --org-name "Acme Engineering" \
    --owner-uid 3001 --owner-gid 3001 --owner-label "alice" \
    [--existing-grants=attribute-owner|revoke]
  ```
- Migration steps (atomic under `witnessLock -> vaultWriteMu -> SQLite BEGIN IMMEDIATE`):
  1. Authenticate owner passphrase against the `format_version = 1` vault (if already `witness_required: true`, verify existing witness v1 first; if retired M9a state or already `format_version = 2`, fail closed!).
  2. If the vault contains existing active grants and `--existing-grants` is omitted, fail closed (`ErrInvalid`). Otherwise either stamp `authority = {issuer_id: ownerID, issuer_gen: 1, issuer_role: "owner"}` (`attribute-owner`) or revoke them (`revoke`). Existing agents and agent tokens are preserved without rebuilding agents ([V1.md](../../V1.md) item 3c).
  3. Generate random 32-hex `org_id` and fresh 32-byte DEK; wrap new DEK under `dekAADv2(vault_id, org_id)`.
  4. Construct `org_custody` with initial active `owner` member (`os_uid`, `os_gid`, `generation = 1`) and `migrated_from_seq = nextSeq`; set `witness_required = true`; append version-6 `org_migrate / allowed` chaining onto the last v1–v5 audit row; reseal document under new DEK + `dataAADv2`.
  5. Prepare witness v2 (`pending: prev(C) -> next(N)`), commit SQLite transaction (`format_version = 2`, `vault.org_id = org_id`, new wrap, new document, v6 audit row), and Finalize witness v2 (`committed: N`).
- **Interruption / crash recovery:**
  - Fault before SQLite commit: vault remains an intact `format_version = 1` vault (and prior witness v1, if any, is restored to `committed: C`).
  - Fault after SQLite commit and before witness Finalize: witness v2 retains `pending: C -> N` and unambiguously reconciles to `N` on the next `UnlockWithWitness`.
- **Downgrade refusal (three independent layers):**
  1. Pre-ADR-0039 binaries reject `format_version = 2` in `validateHeader`, `v = 6` in `knownAuditVersion`, and `org_custody` in `unmarshalStrict`.
  2. Current binaries refuse `format_version = 1` if `vault.org_id != ""` or `doc.OrgCustody != nil` or any `v = 6` row exists.
  3. Retired M9a vaults (`format_version = 1` with `organization`/`memberships`/`requests`/`provenance` or non-empty M9a audit columns on `v <= 5`) remain unconditionally rejected (`ErrCorrupt` / `ErrAudit`).

### 5.7 Concurrency, locking, and session semantics

- **Lock ordering invariant (strict, deadlock-free, extending ADR 0034):**
  `Session.mu -> witnessLock (in-proc mutex + flock on <witness>.lock) -> vaultWriteMu -> SQLite BEGIN IMMEDIATE`
- **Single active broker per organization:** Enforced by exclusive `flock` on `<control_socket>.lock` (reusing ADR 0024 `listenUserSocket`) plus `witnessLock` for any offline custody command.
- **Per-request re-verification on open human connections:** Every human request re-enters `Session.begin()` -> `adoptWithWitnessLocked()`, re-resolves the pinned `SO_PEERCRED` UID against live `org_custody.members`, and re-checks role + delegation scope under `Session.mu`. A member removed or demoted by another owner (or offline custody commit) fails closed on their very next request even on a previously open socket.
- **Concurrent grant creation vs. revocation:** Serialized under `Session.mu -> witnessLock -> vaultWriteMu -> SQLite BEGIN IMMEDIATE`. If revocation commits first, `grant create` fails closed; if `grant create` commits first, the subsequent revocation bumps `member.generation` or revokes the delegation, immediately invalidating the new grant under `requireGrantAuthority`.
- **External I/O outside `Session.mu`:** Network operations (`broker_http`, `oauth_broker`, `credential rotate`) release `Session.mu` via `duringCallback` and re-verify `audit_seq`, `member.generation`, `delegation`, `grant.authority`, and `cred.Gen` upon reacquisition (`ErrConflict` on concurrent mutation).
- **Separate admission & pacing pools:** Human connections (`max 32` global, `max 4` per UID) are isolated from agent connections (`max 64` global, `max 8` per UID), and non-owner human denials are paced per human UID (`10 / 10s`) while `owner` calls are never starved by a noisy agent or non-owner member.
- **Passphrase change while broker runs:** Triggers `Session.Rekeyed()` -> broker zeroises DEK, cancels all human and agent connections, joins them, locks, and exits (ADR 0024 item 3g).

---

## 6. Control-plane wire protocol, config schema, and numerical limits

### 6.1 Isolated broker configuration v2 (`isolated.json`)

Single-user isolated deployments (`"version": 1`, ADR 0033) remain untouched. Organizational isolated deployments use `"version": 2`:

```json
{
  "version": 2,
  "org_id": "<32-hex>",
  "vault_id": "<32-hex>",
  "control_socket": "/run/tremelay/org-a/control/control.sock",
  "humans": [
    {
      "uid": 3001,
      "gid": 3001,
      "socket": "/run/tremelay/org-a/humans/alice/human.sock"
    },
    {
      "uid": 3002,
      "gid": 3002,
      "socket": "/run/tremelay/org-a/humans/bob/human.sock"
    }
  ],
  "agents": [
    {
      "agent_id": "<optional-32-hex>",
      "uid": 2002,
      "gid": 2002,
      "socket": "/run/tremelay/org-a/agents/agent-1/daemon.sock"
    }
  ]
}
```

Strict validation rules (all fail closed before reading any passphrase):
- Owned by `broker_uid`, mode `0400`/`0600` (`mode & 0o077 == 0`), non-symlink opened with `O_NOFOLLOW`, trusted `root`/`broker_uid` ancestors, size <= `128 KiB`, `DisallowUnknownFields`, no trailing tokens.
- `org_id` and `vault_id` are canonical 32-hex and MUST match the unlocked vault's `vault.org_id`, `doc.OrgCustody.OrgID`, `vault.id`, and witness v2 before serving any endpoint (when started with `--start-locked`, `org_id` and `vault_id` are checked against the vault SQLite header and witness v2 at startup, and verified again against the decrypted document on unlock!).
- Every `uid` and `gid` across `humans` and `agents` MUST be `> 0`, `< 4294967295`, distinct from `broker_uid`/`broker_gid`/broker supplementary groups, and **pairwise distinct across ALL humans AND agents** (no UID or GID may appear in both `humans` and `agents` or twice in either list).
- Every socket path AND every socket parent directory MUST be pairwise distinct, canonical absolute POSIX paths within `sun_path`, with `2750` or `2710` setgid directories owned by `broker_uid:<entry.gid>` and trusted ancestors.
- If an `agents` entry includes `agent_id`, it MUST match an existing vault agent whose `os_uid` (if set) equals `entry.uid`; if omitted, connections resolve to the unique active vault agent with `agent.os_uid == entry.uid` (and fail closed if none is enrolled) and still require bound bearer-token authentication (`AuthenticateBoundAgentToken`).

### 6.2 Human control-plane wire protocol (`TREMELAY-HUMAN/1`)

- Transport: Per-human Unix stream socket (`AF_UNIX`, `SOCK_STREAM`).
- Client verification before writing any byte: `Lstat` verifies Unix socket owned by `broker_uid` with `mode & 0o007 == 0`; `SO_PEERCRED` verifies `peer.uid == broker_uid`.
- Server verification before reading any byte: `SO_PEERCRED` verifies `peer.uid == binding.uid` (never `0`, never `broker_uid`).
- Framing: Fixed greeting line `"TREMELAY-HUMAN/1\n"` (read byte-by-byte with `10s` deadline), followed by one or more length-prefixed JSON frames: `uint32be(len)` (`1 <= len <= 2 MiB`) + strict JSON body (`DisallowUnknownFields`).
- Request envelope: `{"action": "<canonical-action>", "params": { ... }}`. **No `org_id`, `vault_id`, `human_id`, `uid`, `gid`, or `role` authentication field is accepted**; passing unknown fields fails strict JSON decoding and returns a fixed denial error.
- Secret hygiene: Secret-bearing fields (`secret_b64` in `credential put`/`replace`, `passphrase_b64` in `org unlock`, returned `secret_b64` in owner-only `credential get`, one-time `token_hex` in owner-only `agent create`/`token issue`/`rotate`) are decoded into mutable `[]byte` buffers, never logged, and zeroed immediately after use.
- Platform gate: Client (`tremelay org ...`) and server (`isolated.json` v2) explicitly fail closed on Windows, macOS, and all non-Linux platforms with a fixed diagnostic — never silently falling back to desktop mode or same-UID access (OR-10).

### 6.3 Proposed design numerical limits (locked with ADR, boundary-tested in Phase B)

| Limit constant | Proposed value | Enforcement boundary (tested at `N` and `N+1`) |
| --- | --- | --- |
| `maxOrgMembers` | `256` | Total member records (active + removed) per org vault |
| `maxOrgDelegations` | `1024` | Total delegation records per org vault |
| `maxActiveDelegationsPerMember` | `64` | Active unrevoked delegations per `grant_manager` |
| `maxDelegationCredIDs` | `64` | Exact credential IDs in one delegation |
| `maxDelegationAgentIDs` | `64` | Exact agent IDs in one delegation |
| `minDelegationGrantTTL` | `60s` | Minimum `max_grant_ttl_sec` on a delegation |
| `maxDelegationGrantTTL` | `365d` (`31536000s`) | Maximum `max_grant_ttl_sec` on a delegation |
| `maxOrgNameLen` | `256` bytes | UTF-8 org name length (no NUL/CR/LF) |
| `maxIsolatedHumans` | `256` | Human entries in `isolated.json` v2 |
| `maxIsolatedAgents` | `256` | Agent entries in `isolated.json` v2 (existing ADR 0033 limit) |
| `maxIsolatedConfigV2Size` | `128 KiB` (`131072` B) | Maximum `isolated.json` v2 file size |
| `maxHumanGlobalConns` | `32` | Concurrent human control-plane connections per broker |
| `maxHumanPerUIDConns` | `4` | Concurrent connections per human UID |
| `maxHumanFrameBytes` | `2 MiB` (`2097152` B) | Maximum length-prefixed JSON frame on human socket |
| `humanHandshakeWait` | `10s` | Read deadline on `TREMELAY-HUMAN/1` greeting & frame |
| `humanDenialPaceBudget` | `10` per `10s` | Per-UID denial pacing budget for non-owner humans |
| `maxWitnessV2Bytes` | `2048` bytes | Maximum witness v2 file size (existing ADR 0034 limit) |
| `maxCheckpointV2Bytes` | `512` bytes | Maximum `tremelay-checkpoint-v2` text size |

---

## 7. Threat analysis and security implications

| Threat | Attack vector | Mitigation in ADR 0039 | Residual / out-of-scope ceiling |
| --- | --- | --- | --- |
| **Caller identity / tenant spoofing** | Supplying forged `human_id`, `uid`, `role`, or `org_id` in CLI flags, env vars, or wire JSON. | Wire protocol rejects unknown identity fields; principal and org are derived solely from per-org broker + `2750` socket + kernel `SO_PEERCRED` + encrypted `member.os_uid`. | Host `root` or kernel compromise can forge any UID. |
| **Non-owner secret extraction** | `credential_manager`, `grant_manager`, `auditor`, or agent calling `credential get`, reading vault/witness files, or reading `/proc/PID/mem` / ptrace / core dumps. | Role matrix denies `credential get` to all non-owners and agents; vault/witness are `0700`/`0600 broker_uid`; broker enforces `PR_SET_DUMPABLE=0`, `RLIMIT_CORE=0`, `umask(0077)`, rejects `TREMELAY_PASSPHRASE`. | Compromised `owner` (who legitimately holds passphrase & `credential get`) or host `root` can extract secrets; previously copied secrets must be rotated at upstream providers. |
| **Privilege & scope escalation** | `grant_manager` issuing out-of-scope grants, combining two delegations, sub-delegating, revoking owner grants, or promoting self; `credential_manager` issuing grants or creating agents. | Single-delegation whole-scope validation, hard deny overrides, `owner`-only membership/role/delegation/agent mutations, provenance check blocking revocation of `issuer_role=owner` grants. | Compromised `owner` has full org authority. |
| **Cross-organization leakage / substitution** | Org A user/agent forging Org B IDs, substituting Org A tokens/ciphertexts/backups/witnesses into Org B. | Independent broker process, OS account, DEK, vault, witness, and socket tree per org; `org_id` + `vault_id` bound in `dekAADv2`, `dataAADv2`, `witness v2`, `checkpoint v2`, and `isolated.json` v2. | Shared host `root`/kernel compromise defeats OS isolation between co-located org brokers. |
| **Stale session & zombie delegated authority** | Removed member or revoked `grant_manager` reusing an already-open socket; agent reusing an open MCP/SSH stream backed by a grant from a removed `grant_manager`. | Per-request re-verification under `Session.mu` against live `org_custody`; `requireGrantAuthority` re-checks `issuer_gen`, active `grant_manager` role, and active `delegation` on every agent call. | External operations already sent/released prior to revocation cannot be recalled. |
| **Rollback & stale restore revival** | Restoring a valid older backup + historical `checkpoint v2` to revive a removed member, demoted role, revoked delegation, or revoked agent token. | Mandatory `witness_required: true` + `witness v2` (`org_id` + `vault_id` + monotonic head); `UnlockWithWitness`, `adoptWithWitnessLocked`, and `RestoreWithWitness` fail closed (`ErrWitness`). | Same-host `root` or full-disk/VM snapshot reverting both vault and independent witness directory together (requires future off-host witness). |
| **Retired M9a or v2->v1 downgrade** | Opening a retired ADR 0015 vault as single-user, or stripping `format_version=2` / `org_custody` / `witness_required`. | `format_version=2` + `org_id` bound in `dataAADv2`/`dekAADv2`; old readers reject `format_version=2`, `v=6`, `org_custody`; retired M9a fields & audit columns remain rejected. | None within host trust boundary. |
| **Audit suppression / tampering / flooding** | Inducing commit failure to leave unaudited authority; non-owner flooding denials to starve owner offboarding. | Atomic SQLite TX + witness Prepare/Commit/Finalize (Invariant 6A); separate human/agent connection pools + per-UID non-owner denial pacing (`10/10s`). | Compromised `broker_uid` / `root` can deny availability. |
| **Silent platform downgrade** | Running `tremelay org ...` or `isolated` v2 on Windows/macOS and falling back to desktop same-UID mode. | Compile-time and runtime platform gates fail closed on all non-Linux OSes before reading passphrases or tokens. | Native Windows/macOS isolated multi-user support requires a future dedicated ADR. |

---

## 8. Dependencies, coordination with #61 and other roadmap work (OR-D5)

- **Unmerged PR dependencies:** None. This branch is rooted strictly on merged `main` (`7f4078982302e7428553fba767b412289a67175f`) and builds exclusively on merged ADRs (0002, 0003, 0004, 0016, 0019, 0024, 0029, 0033, 0034, 0035, 0036, 0037).
- **ADR numbering coordination:** At PR creation time, concurrent Wave-2 Phase A draft PRs are open against `main` using provisional `ADR 0038`: PR #177 (`#57`, database session brokering) and PR #178 (`#61`, remote MCP transport over mTLS). This PR uses provisional `ADR 0039` to avoid colliding with PR #177 while neither reserving nor renumbering any other worker's ADR; final numbering follows merge order.
- **Third-party Go dependencies:** Zero new dependencies added.
- **Coordination with Issue #61 (Remote and network MCP transport):**
  - ADR 0039 is strictly local same-host Linux (`AF_UNIX` + `SO_PEERCRED`) and opens **no** TCP/network listener.
  - To prevent architectural conflict with #61, all organizational authorization, role/delegation evaluation, grant provenance, and v6 audit attribution live inside `internal/vault` behind a transport-agnostic `HumanPrincipal` / `OrgSession` boundary bound from verified transport credentials—never coupled to Linux `SO_PEERCRED` inside `internal/vault`. A future #61 ADR can bind remote authenticated principals (e.g., mTLS) into the same `internal/vault` enforcement engine without changing vault format, role matrix, or audit v6.
- **Coordination with Issues #57 (Database session brokering) and #58 (Browser form credential submission):**
  - Both add new operations to `vault.GrantOperations()`. Because ADR 0039 validates delegation operation allowlists dynamically against `vault.GrantOperations()`, future grant operations integrate cleanly with zero schema changes.
- **Implementation details flagged for Patrick's contract review before Phase B lock:**
  1. **Audit version 6 (not 5):** Version 5 is already allocated to `auditGrantDenialVersion` (`eventHashV5`) on `main`; ADR 0039 assigns **version 6** for organizational audit attribution.
  2. **Vault `format_version = 2`, `witness v2`, and `tremelay-checkpoint-v2`:** Cleanly isolates org vaults from single-user v1 vaults and guarantees old-reader refusal and cross-org restore refusal.
  3. **Mandatory rollback witness on org vaults:** All `format_version = 2` org vaults seal `witness_required: true`.
  4. **Owner-only `credential get`:** Explicitly retained for active `owner` (audited before release), unconditionally denied to all non-owners and agents.
  5. **Explicit `--owner-grants=revoke|retain` on owner offboarding/demotion:** Delegated `grant_manager` grants automatically fail closed on member/role/delegation removal; owner-issued grants require explicit disposition on owner departure with `retained_by_owner_id` recorded if retained.

---

## 9. Proposed implementation acceptance contract and test matrix (OR-D5 -> OR-01..OR-10)

All tests below use **runtime-generated synthetic credentials and keys only** (never live services or real customer data) and run under the repository CI matrix (`.github/workflows/ci.yml`: `ubuntu-latest`, `windows-latest`, `macos-latest`, `go test -timeout 20m ./...`, `go test -race ./...`, `go vet ./...`, `govulncheck ./...`, `make candidate`, `verify_ponytail.py`, plus Linux root-spawned multi-UID real OS-identity tests gated by `TREMELAY_REQUIRE_REAL_ISOLATION_TESTS=1`).

| Contract ID | Required behavior summary | Proposed verification & test names | Fixture / environment |
| --- | --- | --- | --- |
| **OR-01** | Owner provisions org with >=2 distinct humans and >=2 distinct agents via local human control plane; each human authenticates as enrolled OS principal; caller-supplied names/UIDs/roles/org IDs rejected. | `TestOrgRealOSProvisioningAndPeerAuth` (`cmd/tremelay/org_linux_test.go`), `TestOrgWireRejectsCallerIdentityFields` (`cmd/tremelay/org_test.go`), `TestOrgEnrollmentAndIdentityBinding` (`internal/vault/org_test.go`) | Real Linux root-spawned distinct non-admin UIDs/GIDs (`broker`, `owner`, `cm`, `gm`, `auditor`, `agent-1`, `agent-2`) with `TREMELAY_REQUIRE_REAL_ISOLATION_TESTS=1`. |
| **OR-02** | Every action in role matrix tested for both allowed and denied roles; no self-escalation, scope broadening, member `credential get`, owner-grant revocation by `grant_manager`, or agent access to human plane; boundary tests for all Section 6.3 numerical limits. | `TestOrgRoleActionResourceMatrix` (`internal/vault/org_rbac_test.go`), `TestOrgDelegationScopeAndLimits` (`internal/vault/org_delegation_test.go`), `TestOrgRealOSRoleMatrixAndAgentDenial` (`cmd/tremelay/org_linux_test.go`) | Unit + in-process matrix covering all 4 roles + combinations + agents + exact `N`/`N+1` limit boundaries + real multi-UID Linux fixture. |
| **OR-03** | Org A cannot enumerate, reference, administer, decrypt, invoke grants, restore backups, or read audit of Org B; forged IDs, token substitution, socket/file access, and cross-vault ciphertext/witness swaps all fail closed. | `TestOrgTwoVaultIsolationRealOS` (`cmd/tremelay/org_linux_test.go`), `TestOrgCrossVaultCiphertextAndWitnessMismatch` (`internal/vault/org_isolation_test.go`), `TestOrgCrossVaultBackupRestoreRefused` (`internal/vault/org_backup_test.go`) | Two independent live org brokers (`OrgA`, `OrgB`) on the same Linux host under distinct broker/human/agent UIDs + unit ciphertext/witness/checkpoint swap tests. |
| **OR-04** | Independent root/DEK and protected files/witness per vault; non-admin members and agents cannot read/write vault/witness/config/broker files or inspect broker memory (`/proc/PID/mem`, `ptrace`); no member receives passphrase or DEK; host/admin compromise limits documented. | `TestOrgRealOSCustodyAndMemoryIsolation` (`cmd/tremelay/org_linux_test.go`), `TestOrgNoPassphraseOrDEKDisclosure` (`internal/vault/org_test.go`) | Real multi-UID Linux fixture attempting file read/write, `/proc/PID/mem`, `ptrace`, symlink swap, and sentinel-secret scanning across wire, audit, logs, errors, and non-owner dirs. |
| **OR-05** | Removing a member or revoking a role refuses the next privileged request including on previously open sessions; delegated grants fail closed immediately; concurrent grant/revocation races, stale state, agent token gen, and owner-grant `--owner-grants=revoke|retain` verified. | `TestOrgOffboardingStaleSessionAndProvenance` (`internal/vault/org_offboard_test.go`), `TestOrgConcurrentGrantAndRevocationRace` (`internal/vault/org_offboard_test.go`, under `-race`), `TestOrgRealOSStaleHumanAndAgentSessions` (`cmd/tremelay/org_linux_test.go`) | Persistent open human socket + persistent open MCP/SSH agent session across member removal, role revocation, delegation revocation, and agent token rotation/revocation; `-race` concurrency stress. |
| **OR-06** | Distinct human/agent principals, org/vault ID, and grant provenance attributable in allowed and denied v6 audit rows; no secret/payload leakage; atomic state+audit commit under fault injection; witness and chain verification pass. | `TestOrgAuditV6AttributionAndRedaction` (`internal/vault/org_audit_test.go`), `TestOrgCommitFaultInjectionAtomicity` (`internal/vault/org_audit_test.go`), `TestOrgAuditVerifyAndArchive` (`internal/vault/org_audit_test.go`) | High-entropy sentinel secrets + `commitFault` / `witnessFault` / `postCommitFault` injection at every write boundary + full `VerifyAuditWithWitness` and `VerifyAuditArchive`. |
| **OR-07** | Membership change, concurrent human/agent ops, backup, restore, rollback, restart, and emergency recovery preserve authority or fail closed; stale snapshot + valid historical `checkpoint v2` refused by witness v2. | `TestOrgWitnessRollbackBlocksRevivedMemberAndAgent` (`internal/vault/org_backup_test.go`), `TestOrgRealOSBackupRestoreRestartRecovery` (`cmd/tremelay/org_linux_test.go`) | Stale snapshot taken before member/role/delegation/token revocation paired with valid historical `checkpoint v2` tested against fresh unlock, daemon restart, and `RestoreWithWitness`; explicit emergency reset tested. |
| **OR-08** | Single-user v1 vaults/interfaces unchanged; explicit `org migrate` is authenticated, atomic/recoverable under injected crash at every step; old-reader checks refuse `format_version=2`; retired M9a state remains rejected. | `TestOrgMigrationAtomicAndCrashRecovery` (`internal/vault/org_migrate_test.go`), `TestOrgDowngradeAndOldReaderRefusal` (`internal/vault/org_migrate_test.go`), `TestRetiredSharedStateFailsClosed` (existing regression in `internal/vault/attestenv_test.go`) | Pre-migration v1 vaults with existing agents/grants + fault injection before SQLite commit and between SQLite commit & witness finalize + retired M9a fixtures. |
| **OR-09** | Operational guide documents role/custody boundaries, enrollment, multi-owner recovery, offboarding, grant review, backup/restore, and risks from compromised owners, OS admins, or copied secrets; malformed/ambiguous org membership fails closed. | `TestOrgMalformedAndAmbiguousMembershipFailsClosed` (`internal/vault/org_test.go`) + new operational guide `docs/multi-user-organizations.md` + `ARCHITECTURE.md` & `THREAT_MODEL.md` updates in Phase B | Corrupt/ambiguous document fixtures (zero owners, duplicate active `os_uid`, human/agent UID collision, missing/orphaned authority, mixed `owner`+delegation) + doc review. |
| **OR-10** | Existing isolated broker (ADR 0033 v1 config), desktop daemon, token rotation, credential ops, audit, witness, and full CI pass; human control plane fails closed on Windows/macOS with no silent fallback. | Existing full test suite (`go test -timeout 20m ./...`, `go test -race ./...`, `TestIsolatedBrokerRealOSIdentities`), `TestOrgControlPlaneNonLinuxFailsClosed` (`cmd/tremelay/org_other_test.go`, runs on `windows-latest` & `macos-latest`) | Full cross-platform CI matrix (`ubuntu-latest`, `windows-latest`, `macos-latest`), `go vet`, `govulncheck`, `make candidate`, `verify_ponytail.py`. |

---

## 10. Alternatives considered

- **Multi-tenant single broker serving multiple organizations in one process:** Rejected for v1. Sharing one process address space and DEK cache across organizations dramatically enlarges the blast radius of any memory, routing, or policy bug. One broker process per organization achieves OS-enforced process, memory, key, file, and witness isolation with minimal code.
- **Shared group (`tremelay-humans`) for all human members on one socket:** Rejected. Per-human `2750` setgid directories (matching ADR 0033's per-agent pattern) eliminate shared groups between humans and provide kernel VFS isolation on top of `SO_PEERCRED` and vault `os_uid` verification.
- **Reusing audit version 5 or ADR 0015 JSON field names:** Rejected. Audit version 5 is already assigned to `auditGrantDenialVersion` (`eventHashV5`), and ADR 0015's field names (`organization`, `memberships`, `requests`, `provenance`) are explicitly pinned to fail closed by `TestRetiredSharedStateFailsClosed`. Fresh version 6 audit + `format_version = 2` + `org_custody` / `authority` prevents any accidental M9a revival or downgrade.
- **Per-member KEK wrapping (distributing DEK wraps to every member):** Rejected for this slice. Distributing wrapped DEKs to non-owner members would give them direct ciphertext access and make offboarding impossible without rotating the DEK and assuming they never copied the DEK while active. Holding the DEK strictly in the isolated broker keeps non-owner offboarding instant and secret-free.
- **Allowing `credential_manager` to call `credential get`:** Rejected. Separating write/rotate custody from raw secret disclosure prevents a compromised `credential_manager` from exfiltrating existing secrets across the organization.

---

## 11. Consequences

- **Phase A (this PR):** Design and acceptance contract only. No Go implementation code is modified; Issue #55 remains open until Phase B implementation is explicitly approved, implemented, verified in CI, and independently accepted against OR-01 through OR-10.
- **Phase B (upon Patrick's explicit approval):** Rebase onto `main`, implement the locked `format_version = 2` schema, `audit v6`, `witness v2`, `checkpoint v2`, `isolated.json` v2, `TREMELAY-HUMAN/1` broker & CLI, operational guide `docs/multi-user-organizations.md`, `ARCHITECTURE.md` and `THREAT_MODEL.md` updates, and every test in Section 9.
