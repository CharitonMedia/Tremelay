# Multi-User Organizations and Local Role-Based Custody (Linux)

This guide covers provisioning, operating, migrating, offboarding, and
recovering Tremelay in **organizational multi-user mode**
([ADR 0041](adr/0041-multi-user-organizations.md)).

> **Platform scope:** Organizational multi-user mode is supported on **Linux
> only**. On Windows and macOS, single-user desktop mode remains unchanged and
> `tremelay org ...` / `isolated.json` version `2` explicitly fail closed.

## 1. Custody boundaries and authority separation

One organization equals **one isolated Linux broker process**, **one dedicated
non-admin broker OS account** (for example `tremelay-org-a`), **one
`format_version = 2` encrypted vault**, and **one independent `version = 2`
rollback witness**. Multiple organizations on the same host run completely
independent broker processes, keys, vaults, witnesses, and socket trees.

| Layer | Identity | Authority & Custody |
| --- | --- | --- |
| **Host OS administrator** | `root` (UID 0) | Creates Linux accounts/groups, installs `tremelay` (`root:root 0755`), provisions `2750` setgid socket dirs and `isolated.json` (`0400 broker_uid`), manages host services. Rejected as a peer on every Tremelay socket (`UID 0` refused). |
| **Broker service account** | Dedicated non-root `broker_uid` (e.g. `2001`) | Exclusively owns vault (`0700`/`0600`), witness (`0700`/`0600` in an independent directory), `isolated.json` (`0400`), `control.sock` (`0700`/`0600`), and non-dumpable memory (`PR_SET_DUMPABLE=0`, `RLIMIT_CORE=0`). |
| **Owner (`owner`)** | Enrolled non-root human OS user(s) | Holds vault passphrase, unlocks/locks broker, enrolls/offboards members, assigns roles, creates/revokes delegations, manages agents/tokens/credentials/grants/audit/backup, and retains owner-only audited `credential get`. |
| **Credential Manager (`credential_manager`)** | Enrolled non-root human OS user | May add (`put`), replace, rotate, update lifecycle, and inspect/refresh health of credentials. **Cannot** read/decrypt secrets (`credential get`), create/manage agents or grants, read audit logs, manage members, or unlock/lock. |
| **Grant Manager (`grant_manager`)** | Enrolled non-root human OS user | May issue (`grant create`) and revoke (`grant revoke`) non-owner grants **strictly within active owner-created delegations**, and inspect only delegated non-secret metadata. **Cannot** read/modify credentials, revoke owner-issued grants, broaden delegations, sub-delegate, or manage members/agents/audit. |
| **Auditor (`auditor`)** | Enrolled non-root human OS user | May read secret-free audit rows (`org audit list`, `org audit get`), verify chain/witness status (`org audit verify`), and view `org status`. Strictly read-only. |
| **Agents (`kind = agent`)** | Dedicated non-root OS accounts | Connect only to per-agent `2750` sockets with `SO_PEERCRED` + bound bearer token. Never reach any human socket or human control-plane action. |

Non-owner members and agents **never** receive the vault passphrase, DEK, or
read/write access to vault, witness, or broker configuration files.

### Browser prototype boundary

The separate ADR 0040 browser-form prototype remains available only in
single-user Linux isolated mode. Organizational brokers reject the browser
prototype flags and template/agent operations rather than implicitly granting
new human roles. Migration preserves existing encrypted browser template
metadata. If a single-user vault has an active browser-form grant, migration
rejects `--existing-grants=attribute-owner`; explicitly choosing `revoke`
allows migration without carrying unsupported active browser authority into v2.

### Bounded admission

Human connections remain capped at 32 globally and four per kernel-verified UID.
Four slots are reserved from non-owner saturation while the vault is unlocked,
using live verified owner membership rather than any caller-provided role. If a
former owner's idle or active connection occupies capacity, new owner admission
can close that connection; each operation still rechecks live membership and
authority.

Before an initially locked vault is unlocked, owner roles are encrypted and no
peer is privileged based on the static socket map. Locked peers have one
deadline-bounded request, and a new verified peer can reclaim the oldest idle
connection at saturation (never an active unlock attempt). The passphrase and
live owner membership must both verify; pacing and serialized unlock attempts
remain in force.

## 2. Provisioning a new organization

Run host provisioning as `root`:

```bash
# Dedicated non-login broker account, human accounts, and agent accounts
# (every UID and primary GID must be pairwise distinct and non-root).
useradd --system --user-group --no-create-home --shell /usr/sbin/nologin tremelay-org-a
useradd --user-group alice-owner
useradd --user-group bob-cm
useradd --user-group carol-gm
useradd --user-group dave-aud
useradd --system --user-group --no-create-home --shell /usr/sbin/nologin org-a-agent-1
useradd --system --user-group --no-create-home --shell /usr/sbin/nologin org-a-agent-2

# Broker-only vault, independent witness, staging, and config directories
install -d -o tremelay-org-a -g tremelay-org-a -m 0700 /var/lib/tremelay/org-a
install -d -o tremelay-org-a -g tremelay-org-a -m 0700 /var/lib/tremelay-witness/org-a
install -d -o tremelay-org-a -g tremelay-org-a -m 0700 /var/lib/tremelay/org-a/staging
install -d -o root           -g root           -m 0755 /etc/tremelay/org-a

# Control socket dir (0700 broker:broker) and per-principal 2750 setgid socket dirs
install -d -o root           -g root           -m 0755 /run/tremelay/org-a
install -d -o tremelay-org-a -g tremelay-org-a -m 0700 /run/tremelay/org-a/control
install -d -o root           -g root           -m 0755 /run/tremelay/org-a/humans
install -d -o tremelay-org-a -g alice-owner    -m 2750 /run/tremelay/org-a/humans/alice
install -d -o tremelay-org-a -g bob-cm         -m 2750 /run/tremelay/org-a/humans/bob
install -d -o tremelay-org-a -g carol-gm       -m 2750 /run/tremelay/org-a/humans/carol
install -d -o tremelay-org-a -g dave-aud       -m 2750 /run/tremelay/org-a/humans/dave
install -d -o root           -g root           -m 0755 /run/tremelay/org-a/agents
install -d -o tremelay-org-a -g org-a-agent-1  -m 2750 /run/tremelay/org-a/agents/agent-1
install -d -o tremelay-org-a -g org-a-agent-2  -m 2750 /run/tremelay/org-a/agents/agent-2
```

Create the `format_version = 2` vault and `witness v2` as `tremelay-org-a`
(never using `TREMELAY_PASSPHRASE` in the environment):

```bash
sudo -u tremelay-org-a /usr/local/bin/tremelay org create \
  --path /var/lib/tremelay/org-a/vault.db \
  --witness /var/lib/tremelay-witness/org-a/vault.witness \
  --org-name "Acme Engineering" \
  --owner-uid "$(id -u alice-owner)" \
  --owner-gid "$(id -g alice-owner)" \
  --owner-label "alice"
```

Record the printed `org_id` and `vault_id` into
`/etc/tremelay/org-a/isolated.json` (`version: 2`, owned `tremelay-org-a`,
mode `0400`):

```json
{
  "version": 2,
  "org_id": "<32-hex-org-id>",
  "vault_id": "<32-hex-vault-id>",
  "control_socket": "/run/tremelay/org-a/control/control.sock",
  "humans": [
    {"uid": 3001, "gid": 3001, "socket": "/run/tremelay/org-a/humans/alice/human.sock"},
    {"uid": 3002, "gid": 3002, "socket": "/run/tremelay/org-a/humans/bob/human.sock"},
    {"uid": 3003, "gid": 3003, "socket": "/run/tremelay/org-a/humans/carol/human.sock"},
    {"uid": 3004, "gid": 3004, "socket": "/run/tremelay/org-a/humans/dave/human.sock"}
  ],
  "agents": [
    {"uid": 2002, "gid": 2002, "socket": "/run/tremelay/org-a/agents/agent-1/daemon.sock"},
    {"uid": 2003, "gid": 2003, "socket": "/run/tremelay/org-a/agents/agent-2/daemon.sock"}
  ]
}
```

Start the broker locked (`--start-locked`) so an enrolled owner unlocks it from
their own non-admin account over their peer-authenticated socket:

```bash
sudo -u tremelay-org-a /usr/local/bin/tremelay daemon \
  --vault /var/lib/tremelay/org-a/vault.db \
  --witness /var/lib/tremelay-witness/org-a/vault.witness \
  --mode isolated \
  --isolated-config /etc/tremelay/org-a/isolated.json \
  --start-locked \
  --idle-timeout 8h
```

Unlock as `alice-owner`:

```bash
export TREMELAY_BROKER_UID="$(id -u tremelay-org-a)"
export TREMELAY_HUMAN_SOCKET="/run/tremelay/org-a/humans/alice/human.sock"
tremelay org unlock
```

## 3. Enrollment, delegations, and grant review

As `alice-owner`:

```bash
# Enroll members (roles: owner, credential_manager, grant_manager, auditor)
tremelay org member enroll --uid 3002 --gid 3002 --label bob --role credential_manager
tremelay org member enroll --uid 3003 --gid 3003 --label carol --role grant_manager
tremelay org member enroll --uid 3004 --gid 3004 --label dave --role auditor

# Create bounded delegation for carol (grant_manager)
tremelay org delegation create \
  --member <carol-human-id> \
  --credential <cred-id> \
  --operation http_broker \
  --agent <agent-1-id> \
  --max-ttl 2h \
  --expires 2027-01-15T00:00:00Z

# Review active delegations, grants, and audit attribution
tremelay org delegation list
tremelay org grant list
tremelay org audit list --limit 100
```

## 4. Migrating an existing single-user vault

Existing `format_version = 1` single-user vaults stay single-user until an owner
explicitly migrates them offline as `broker_uid`:

```bash
sudo -u tremelay-org-a /usr/local/bin/tremelay org migrate \
  --path /var/lib/tremelay/org-a/vault.db \
  --witness /var/lib/tremelay-witness/org-a/vault.witness \
  --org-name "Acme Engineering" \
  --owner-uid 3001 --owner-gid 3001 --owner-label "alice" \
  --existing-grants=attribute-owner
```

- If active grants exist in the v1 vault, `--existing-grants` is mandatory:
  `attribute-owner` preserves existing agents, tokens, and grants under the
  initial owner's provenance (zero agent rebuilds); `revoke` revokes all
  pre-existing grants atomically.
- Migration rotates the DEK (`dekAADv2` / `dataAADv2`), upgrades to
  `format_version = 2` and `witness v2`, and appends an audit v7 `org_migrate`
  row preserving pre-migration chain integrity.
- Retired ADR 0015 (M9a) vaults remain unconditionally rejected.

### Provider-assisted credential rotation

An owner or credential manager can rotate supported credentials through their
authenticated human socket with `tremelay org credential rotate --id ID --provider NAME`.
Use `--status` for non-secret progress, `--resume` or `--abort` to recover a pending
rotation with its stored provider, and `--abandon` to clear pending local state
without contacting the provider. The existing provider restrictions apply; other
roles are denied, and operations are audited under the human principal.

## 5. Offboarding and owner recovery

### Offboarding a non-owner member (`credential_manager`, `grant_manager`, `auditor`)

1. Run `tremelay org member remove --member <id>` as an `owner`.
2. Effect is **immediate** (no broker restart):
   - Any already-open human control-plane socket for that member fails closed on
     the very next request.
   - All delegations held by that member are revoked, and **every agent grant
     issued under their `grant_manager` authority fails closed immediately**
     (`denied_authority`), including on already-open MCP and SSH sessions.
   - No vault passphrase change or DEK rotation is required because non-owner
     members never held the passphrase, DEK, or vault file.
3. Inspect `tremelay org audit list --actor <id>` for credentials added/rotated
   or grants issued prior to removal. Rotate upstream credentials if a
   compromised `credential_manager` may have injected an attacker-controlled
   value. Remember that external actions already executed before removal cannot
   be recalled.
4. Have the host OS administrator remove the departing user's Linux account and
   socket entry from `isolated.json`.

### Multi-owner resilience and offboarding a departing `owner`

Enroll at least two `owner` humans so loss of one owner's OS account does not
block daily governance. Tremelay forbids removing or demoting the last active
`owner`.

When removing or demoting a departing `owner`:

1. Explicit disposition of the departing owner's grants is required:
   - `--owner-grants=revoke`: atomically revokes every active grant issued by
     that departing owner.
   - `--owner-grants=retain`: keeps those owner-issued grants active and stamps
     `retained_by_owner_id` and `retained_at` onto their provenance records.
2. Immediately run `tremelay vault change-passphrase` as `broker_uid` (rotates
   both passphrase and DEK; running broker locks and exits per ADR 0024 3g).
3. Rotate upstream provider secrets for any credential the departing owner may
   have viewed (`credential get`) or copied while active.
4. Remove the departing owner's OS account and `isolated.json` entry.

### Backup, restore, and lost-vault recovery

- Online owner backup (`tremelay org backup --output /var/lib/tremelay/org-a/staging/org.backup`)
  emits a `tremelay-checkpoint-v2` binding `vault`, `org`, `seq`, `tip`, and
  `sha256`. Store backups and checkpoints outside `/var/lib/tremelay` under
  offline/administrator custody.
- `tremelay vault restore --witness ...` verifies checkpoint v2 AND witness v2
  (`org_id`, `vault_id`, and monotonic head). Restoring a stale backup paired
  with its historical checkpoint fails closed (`ErrWitness`) and cannot revive
  a removed member, revoked role, revoked delegation, or revoked agent token.
- If the live vault is irrecoverably lost and only an older backup survives,
  follow ADR 0034's explicit two-step emergency recovery
  (`--allow-emergency-unwitnessed-restore` followed by
  `tremelay witness reset --confirm-rollback-reset`), then immediately audit
  and re-apply any membership/role/delegation/token revocations that occurred
  after that backup.
- A lost vault passphrase cannot be recovered from the vault file; organizations
  must maintain an out-of-band break-glass custody procedure for the owner
  passphrase.

## 6. Security risks and operational limits

- **Compromised owner:** An active `owner` holds the vault passphrase, full
  role-assignment authority, and audited `credential get`. A compromised owner
  is outside this slice's confidentiality guarantees; audit attribution records
  all actions for post-incident response.
- **Compromised OS administrator (`root`) or broker host:** Root can read broker
  memory, replace binaries, impersonate any UID, or roll back both the vault
  and local witness directory simultaneously. Defending against host/root
  compromise requires hardware roots of trust and off-host witnesses outside
  this slice.
- **Previously copied secrets & completed external actions:** Revoking a member,
  role, delegation, grant, or agent token stops future broker operations
  immediately, but cannot recall external HTTP/SSH/DB/TOTP actions already
  released or secrets already copied by an authorized owner prior to offboarding.
- **Group hygiene:** Never place any human member or agent user into the
  broker's group, another member's or agent's group, or host admin groups
  (`sudo`, `wheel`, `docker`, etc.).
