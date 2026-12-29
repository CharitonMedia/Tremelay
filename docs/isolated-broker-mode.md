# Isolated Local Broker Service Mode (Linux)

This guide covers deploying, provisioning, operating, and recovering Tremelay
in **isolated local broker service mode** ([ADR 0033](adr/0033-isolated-broker-mode.md)).

> **Platform scope:** Isolated mode is supported on **Linux only**. On Windows
> and macOS, desktop mode continues to work unchanged and isolated mode
> explicitly fails closed.

## Security boundary

In desktop mode ([ADR 0024](adr/0024-headless-unlock-daemon.md)), the broker
and all agents share one OS user account. In isolated mode:

* The broker runs as a dedicated non-root service account (for example
  `tremelay`, UID `2001`, GID `2001`) that exclusively owns the vault, audit
  chain, broker configuration, and control socket.
* Each agent runs as its own distinct non-root OS user and dedicated primary
  group (for example `agent-a` `2002:2002`, `agent-b` `2003:2003`) with no
  shared group between agents or with the broker.
* Each agent connects only to its own broker-owned Unix socket in a
  `2750 tremelay:<agent-gid>` setgid directory, verifies the broker's UID via
  kernel `SO_PEERCRED` before sending its bearer token, and authenticates with
  a token that must bind to the exact agent ID mapped to its kernel peer UID.
* Administrative verbs (`LOCK`, vault/grant/token changes, audit inspection)
  are restricted to the broker/administrator custody path and are never
  reachable from an agent socket.

### Limits of this boundary

* **Host administrator (`root`) or kernel compromise is outside this boundary.**
  Root can read process memory, replace binaries, impersonate any UID, and
  access any file on the host.
* **Group hygiene is an administrator duty.** Never add any agent user to the
  broker's group, to another agent's group, or to administrative groups
  (`sudo`, `wheel`, `adm`, `docker`, etc.).
* **Unlocked key lifetime:** While unlocked, the broker holds the DEK in
  non-dumpable process memory (`PR_SET_DUMPABLE=0`, `RLIMIT_CORE=0`). Locking
  or stopping the service zeroises the key.

## 1. Provisioning OS identities and directories

Run provisioning commands as `root`:

```bash
# 1. Create dedicated non-login broker and per-agent OS identities
#    (each agent gets its own unique UID and unique primary GID).
useradd --system --user-group --no-create-home --shell /usr/sbin/nologin tremelay
useradd --system --user-group --no-create-home --shell /usr/sbin/nologin agent-a
useradd --system --user-group --no-create-home --shell /usr/sbin/nologin agent-b

# Record exact numeric IDs for configuration:
id -u tremelay   # e.g. 2001 (BROKER_UID)
id -u agent-a    # e.g. 2002
id -g agent-a    # e.g. 2002
id -u agent-b    # e.g. 2003
id -g agent-b    # e.g. 2003

# 2. Install the tremelay binary owned by root, non-writable by group/other.
install -o root -g root -m 0755 ./tremelay /usr/local/bin/tremelay

# 3. Broker-only state, staging, and config directories.
install -d -o tremelay -g tremelay -m 0700 /var/lib/tremelay
install -d -o tremelay -g tremelay -m 0700 /var/lib/tremelay/staging
install -d -o root     -g root     -m 0755 /etc/tremelay

# 4. Per-agent token directories (each readable ONLY by its own agent).
install -d -o root    -g root    -m 0755 /etc/tremelay/tokens
install -d -o agent-a -g agent-a -m 0700 /etc/tremelay/tokens/agent-a
install -d -o agent-b -g agent-b -m 0700 /etc/tremelay/tokens/agent-b

# 5. Runtime endpoint directories:
#    - control dir: 0700 broker:broker
#    - each agent dir: 2750 broker:<agent-gid> (setgid, NO group write, NO world bits)
install -d -o root     -g root     -m 0755 /run/tremelay
install -d -o tremelay -g tremelay -m 0700 /run/tremelay/control
install -d -o root     -g root     -m 0755 /run/tremelay/agents
install -d -o tremelay -g agent-a  -m 2750 /run/tremelay/agents/agent-a
install -d -o tremelay -g agent-b  -m 2750 /run/tremelay/agents/agent-b
```

Verify setgid and permissions (`chown` clears setgid if run after `chmod`, so
always apply `chmod 2750` after `chown`):

```bash
stat -c '%a %U:%G %n' \
  /var/lib/tremelay \
  /run/tremelay/control \
  /run/tremelay/agents/agent-a \
  /run/tremelay/agents/agent-b
```

Expected: `700 tremelay:tremelay`, `700 tremelay:tremelay`,
`2750 tremelay:agent-a`, `2750 tremelay:agent-b`.

## 2. Creating the vault, agents, grants, and tokens

Run all control-plane commands as `tremelay` (with interactive no-echo prompt):

```bash
# Create vault (owned by tremelay:tremelay, mode 0600 inside 0700 dir).
sudo -u tremelay /usr/local/bin/tremelay vault create \
  --path /var/lib/tremelay/vault.db

# Create agents, staging tokens in tremelay's 0700 staging directory.
sudo -u tremelay /usr/local/bin/tremelay agent create \
  --path /var/lib/tremelay/vault.db \
  --label agent-a \
  --token-file /var/lib/tremelay/staging/agent-a.token

sudo -u tremelay /usr/local/bin/tremelay agent create \
  --path /var/lib/tremelay/vault.db \
  --label agent-b \
  --token-file /var/lib/tremelay/staging/agent-b.token
```

Transfer each token atomically to its agent's `0700` directory and remove the
staging copy:

```bash
install -o agent-a -g agent-a -m 0400 \
  /var/lib/tremelay/staging/agent-a.token \
  /etc/tremelay/tokens/agent-a/token.new
mv -f /etc/tremelay/tokens/agent-a/token.new /etc/tremelay/tokens/agent-a/token
rm -f /var/lib/tremelay/staging/agent-a.token

install -o agent-b -g agent-b -m 0400 \
  /var/lib/tremelay/staging/agent-b.token \
  /etc/tremelay/tokens/agent-b/token.new
mv -f /etc/tremelay/tokens/agent-b/token.new /etc/tremelay/tokens/agent-b/token
rm -f /var/lib/tremelay/staging/agent-b.token
```

Store credentials and issue grants as `tremelay` using the existing `credential
put` and `grant create` commands.

## 3. Writing the isolated broker configuration

Create `/etc/tremelay/isolated.json` owned by `tremelay:tremelay` with mode
`0400` (readable by the broker, writable only by `root`, unreadable by all
agents):

```json
{
  "version": 1,
  "control_socket": "/run/tremelay/control/control.sock",
  "agents": [
    {
      "agent_id": "<32-hex-id-for-agent-a>",
      "uid": 2002,
      "gid": 2002,
      "socket": "/run/tremelay/agents/agent-a/daemon.sock"
    },
    {
      "agent_id": "<32-hex-id-for-agent-b>",
      "uid": 2003,
      "gid": 2003,
      "socket": "/run/tremelay/agents/agent-b/daemon.sock"
    }
  ]
}
```

Apply strict custody:

```bash
chown tremelay:tremelay /etc/tremelay/isolated.json
chmod 0400 /etc/tremelay/isolated.json
```

## 4. Starting the isolated broker

### Interactive administrator unlock

Never put `TREMELAY_PASSPHRASE` in the environment (isolated mode refuses it).
Unlock directly on a terminal:

```bash
sudo -u tremelay /usr/local/bin/tremelay daemon \
  --vault /var/lib/tremelay/vault.db \
  --mode isolated \
  --isolated-config /etc/tremelay/isolated.json \
  --idle-timeout 8h
```

Or supply the passphrase over a root-owned private anonymous pipe (for example
from `systemd-ask-password` run under `sudo`):

```bash
sudo sh -c 'systemd-ask-password "Tremelay vault passphrase:" | \
  sudo -u tremelay /usr/local/bin/tremelay daemon \
    --vault /var/lib/tremelay/vault.db \
    --mode isolated \
    --isolated-config /etc/tremelay/isolated.json'
```

### Hardened `systemd` service template

Because `/run` is a `tmpfs` cleared on reboot, use `tmpfiles.d` to recreate
the `0700` control directory, a `0600` broker-owned unlock FIFO inside it, and
the `2750` per-agent directories on boot:

```ini
# /etc/tmpfiles.d/tremelay.conf
d /run/tremelay                    0755 root     root     -
d /run/tremelay/control            0700 tremelay tremelay -
p /run/tremelay/control/unlock.fifo 0600 tremelay tremelay -
d /run/tremelay/agents             0755 root     root     -
d /run/tremelay/agents/agent-a     2750 tremelay agent-a  -
d /run/tremelay/agents/agent-b     2750 tremelay agent-b  -
```

Example unit (reads unlock input from the broker-only `0600` FIFO inside
`/run/tremelay/control`, which `isolatedPassphrase` accepts as a private
broker-owned pipe; never uses `Environment=TREMELAY_PASSPHRASE=...` or
systemd's default `/dev/null` stdin):

```ini
# /etc/systemd/system/tremelay-broker.service
[Unit]
Description=Tremelay Isolated Local Credential Broker
After=local-fs.target systemd-tmpfiles-setup.service

[Service]
Type=simple
User=tremelay
Group=tremelay
ExecStart=/bin/sh -c 'exec /usr/local/bin/tremelay daemon \
  --vault /var/lib/tremelay/vault.db \
  --mode isolated \
  --isolated-config /etc/tremelay/isolated.json \
  --idle-timeout 8h < /run/tremelay/control/unlock.fifo'
NoNewPrivileges=yes
PrivateTmp=yes
ProtectSystem=strict
ProtectHome=yes
ProtectProc=invisible
ProcSubset=pid
ReadWritePaths=/var/lib/tremelay /run/tremelay/control /run/tremelay/agents
ReadOnlyPaths=/etc/tremelay/isolated.json
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6
LimitCORE=0
UMask=0077
```

Start and unlock the service as an administrator without placing the
passphrase in environment variables, argv, or a regular file:

```bash
sudo systemctl start --no-block tremelay-broker.service
sudo sh -c 'systemd-ask-password "Tremelay vault passphrase:" > /run/tremelay/control/unlock.fifo'
```

## 5. Connecting isolated agents (MCP and SSH)

Each agent process runs under its own OS identity (`agent-a`, `agent-b`) and
passes the expected broker UID and its per-agent socket path (via flags or
`TREMELAY_BROKER_UID` + `TREMELAY_DAEMON_SOCKET`):

```bash
# Agent A MCP relay (run as agent-a):
tremelay mcp --daemon \
  --token-file /etc/tremelay/tokens/agent-a/token \
  --daemon-socket /run/tremelay/agents/agent-a/daemon.sock \
  --broker-uid 2001

# Agent A SSH agent relay (run as agent-a):
# Local SSH_AUTH_SOCK is created inside agent-a's own runtime dir (0700).
tremelay ssh-agent \
  --token-file /etc/tremelay/tokens/agent-a/token \
  --daemon-socket /run/tremelay/agents/agent-a/daemon.sock \
  --broker-uid 2001
```

## 6. Routine operations

### Locking the broker

Only the broker identity (via `root`/`sudo -u tremelay`) can lock the daemon
over the `0700`/`0600` control socket:

```bash
sudo -u tremelay env TREMELAY_DAEMON_SOCKET=/run/tremelay/control/control.sock \
  /usr/local/bin/tremelay lock
```

### Rotating an agent token (without recreating the agent or grants)

The running isolated daemon automatically reloads the vault on the next call,
immediately invalidating both new handshakes and already-open connections using
the previous token generation:

```bash
# 1. Mint rotated token into broker's 0700 staging directory.
sudo -u tremelay /usr/local/bin/tremelay agent token rotate \
  --path /var/lib/tremelay/vault.db \
  --agent <agent-a-id> \
  --token-file /var/lib/tremelay/staging/agent-a.token

# 2. Atomically replace agent-a's token file and delete staging copy.
install -o agent-a -g agent-a -m 0400 \
  /var/lib/tremelay/staging/agent-a.token \
  /etc/tremelay/tokens/agent-a/token.new
mv -f /etc/tremelay/tokens/agent-a/token.new /etc/tremelay/tokens/agent-a/token
rm -f /var/lib/tremelay/staging/agent-a.token
```

### Revoking an agent token

```bash
sudo -u tremelay /usr/local/bin/tremelay agent token revoke \
  --path /var/lib/tremelay/vault.db \
  --agent <agent-b-id>
rm -f /etc/tremelay/tokens/agent-b/token
```

## 7. Recovery procedures

### Broker crash or host reboot

* **Key custody:** The DEK exists only in broker memory; a crash or reboot
  locks the vault automatically.
* **Runtime directories:** Ensure `systemd-tmpfiles --create /etc/tmpfiles.d/tremelay.conf`
  has recreated `/run/tremelay/control` (`0700`) and each `/run/tremelay/agents/<name>`
  (`2750` with setgid).
* **Stale sockets:** Startup automatically verifies ownership/mode of any
  dead socket owned by `tremelay:<agent-gid>` and replaces it while refusing
  to overwrite a live socket or any foreign/tampered path.
* **Audit verification before restart:**
  ```bash
  sudo -u tremelay /usr/local/bin/tremelay audit verify \
    --path /var/lib/tremelay/vault.db
  ```

### Passphrase change

Changing the vault passphrase (`sudo -u tremelay tremelay vault
change-passphrase --path /var/lib/tremelay/vault.db`) causes a running isolated
daemon to zeroise its DEK and exit cleanly (ADR 0024 item 3g). Restart the
isolated daemon and unlock with the new passphrase; agent IDs, grants, and
tokens remain intact.

### Lost or suspected-compromised agent token

1. Immediately run `tremelay agent token revoke` (or `rotate`) for that agent
   as `tremelay`. Existing connections from that token fail closed on their
   next call.
2. Inspect the audit chain for unauthorized attempts:
   ```bash
   sudo -u tremelay /usr/local/bin/tremelay audit list \
     --path /var/lib/tremelay/vault.db --agent <agent-id>
   ```
3. Note that another agent OS identity presenting a stolen token is rejected at
   authentication and logged as an unattributed `daemon_auth / denied` row.
4. Once the agent's OS account is remediated, issue a new token with
   `tremelay agent token issue` (if revoked) and transfer custody atomically.

### Vault backup and restore

Take backups and keep checkpoints outside `/var/lib/tremelay` under
administrator custody (`root` or offline storage):

```bash
sudo -u tremelay /usr/local/bin/tremelay vault backup \
  --path /var/lib/tremelay/vault.db \
  --output /var/lib/tremelay/staging/vault.backup
```

Restore to a new broker-owned `0600` file inside `/var/lib/tremelay` (`0700`)
using `tremelay vault restore --input ... --path ... --checkpoint-file ...` as
`tremelay`, verify with `tremelay audit verify`, and restart the isolated
broker.

### Returning to desktop mode

Vaults, agents, tokens, and grants are identical between desktop and isolated
mode. No agent needs to be deleted or recreated to switch modes; ensure file
ownership matches the desktop user if migrating a vault back to a personal
desktop session.
