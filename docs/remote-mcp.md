# Remote MCP Transport over Mutual TLS (Linux)

This guide covers deploying, enrolling, operating, and recovering Tremelay's
opt-in remote MCP service ([ADR 0039](adr/0039-remote-mcp-transport.md)).

> **Platform scope:** `tremelay remote-mcp serve` is supported on **Linux
> isolated broker deployments only**. On Windows and macOS, local desktop mode
> continues working unchanged and `tremelay remote-mcp serve` explicitly fails
> closed before reading any passphrase, config, or opening a socket.
>
> **Existing daemon preserved:** `tremelay daemon` (desktop and `--mode
> isolated`) remains strictly local-only and never binds TCP.

---

## Verified protocol profile and client versions

- **Wire transport:** MCP Streamable HTTP over HTTPS (TLS 1.3 only, HTTP/1.1
  ALPN only, mTLS terminated inside the Tremelay broker).
- **Single supported MCP revision:** `2025-11-25` (stateful `initialize` ->
  `Mcp-Session-Id` -> `notifications/initialized` -> `tools/list` /
  `tools/call` / `ping` / `notifications/cancelled` -> `DELETE`).
- **Endpoint & methods:** Exact path `/mcp`, methods `POST` and `DELETE` only
  (`GET` returns `405 Method Not Allowed` with `Allow: POST, DELETE`; no
  standalone SSE stream and no `EventStore`/`Last-Event-ID` replay).
- **Response encoding:** `application/json` (`200 OK`) for JSON-RPC calls,
  `202 Accepted` for notifications, `204 No Content` for `DELETE`.
- **Exposed MCP tools:** Exactly `list_capabilities`, `describe_capability`,
  and `invoke_capability` over the agent's existing capability grants
  (`local_artifact_attest`, `http_request`, `http_broker`, `oauth_broker`,
  `ssh_userauth`, `totp_generate`). No human admin actions, no remote `LOCK`,
  no raw secret retrieval, and no arbitrary HTTP/SSH proxying are reachable.
- **Verified real client:** `github.com/modelcontextprotocol/go-sdk v1.8.0`
  (`mcp.Client` + `mcp.StreamableClientTransport`, tested with both explicit
  `ProtocolVersion: "2025-11-25"` and default `opts == nil` auto-fallback from
  `server/discover` `-32022` in `TestRemoteMCPRealGoSDKClientEndToEnd` and the
  real Linux `ip netns` fixture `TestRemoteMCPRealNetNSIntegration`).

---

## 1. Provisioning CA, certificates, and broker custody

Run PKI generation on an offline/operator administration host (never keep the
Client CA private key on the broker or on agent hosts).

```bash
# 1. Generate dedicated Server CA and Client CA (Ed25519 example).
openssl genpkey -algorithm ED25519 -out server-ca.key
openssl req -new -x509 -key server-ca.key -out server-ca.crt -days 365 \
  -subj "/CN=Tremelay-Server-CA" \
  -addext "basicConstraints=critical,CA:TRUE" \
  -addext "keyUsage=critical,keyCertSign,cRLSign"

openssl genpkey -algorithm ED25519 -out client-ca.key
openssl req -new -x509 -key client-ca.key -out client-ca.crt -days 365 \
  -subj "/CN=Tremelay-Client-CA" \
  -addext "basicConstraints=critical,CA:TRUE" \
  -addext "keyUsage=critical,keyCertSign,cRLSign"

# 2. Issue server certificate with explicit DNS SAN matching server_name.
openssl genpkey -algorithm ED25519 -out server.key
openssl req -new -key server.key -out server.csr -subj "/CN=broker.tremelay.internal"
openssl x509 -req -in server.csr -CA server-ca.crt -CAkey server-ca.key \
  -CAcreateserial -out server.crt -days 90 \
  -extfile <(printf "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:broker.tremelay.internal\n")

# 3. Issue unique per-agent client certificate (NEVER share a private key across agents).
openssl genpkey -algorithm ED25519 -out agent-a.key
openssl req -new -key agent-a.key -out agent-a.csr -subj "/CN=agent-a"
openssl x509 -req -in agent-a.csr -CA client-ca.crt -CAkey client-ca.key \
  -CAcreateserial -out agent-a.crt -days 30 \
  -extfile <(printf "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=clientAuth\n")

# 4. Extract canonical leaf DER SHA-256 fingerprint for enrollments.json.
openssl x509 -in agent-a.crt -outform DER | sha256sum
```

Provision the Linux broker account and directories as `root` (following ADR
0033's isolated broker layout, paired with an ADR 0034 rollback witness in a
separate directory):

```bash
useradd --system --user-group --no-create-home --shell /usr/sbin/nologin tremelay
install -o root -g root -m 0755 ./tremelay /usr/local/bin/tremelay

install -d -o tremelay -g tremelay -m 0700 /var/lib/tremelay/vault
install -d -o tremelay -g tremelay -m 0700 /var/lib/tremelay/witness
install -d -o tremelay -g tremelay -m 0700 /var/lib/tremelay/staging
install -d -o root     -g root     -m 0755 /etc/tremelay
install -d -o tremelay -g tremelay -m 0700 /etc/tremelay/remote
install -d -o root     -g root     -m 0755 /run/tremelay
install -d -o tremelay -g tremelay -m 0700 /run/tremelay/remote-control

install -o tremelay -g tremelay -m 0644 server.crt    /etc/tremelay/remote/server.crt
install -o tremelay -g tremelay -m 0400 server.key    /etc/tremelay/remote/server.key
install -o tremelay -g tremelay -m 0644 client-ca.crt /etc/tremelay/remote/client-ca.crt
```

Create the witnessed vault, agent, token, and grants as `tremelay`:

```bash
sudo -u tremelay /usr/local/bin/tremelay vault create \
  --path /var/lib/tremelay/vault/vault.db \
  --witness /var/lib/tremelay/witness/vault.witness

sudo -u tremelay /usr/local/bin/tremelay agent create \
  --path /var/lib/tremelay/vault/vault.db \
  --witness /var/lib/tremelay/witness/vault.witness \
  --label agent-a \
  --token-file /var/lib/tremelay/staging/agent-a.token
```

Deliver `server-ca.crt`, `agent-a.crt`, `agent-a.key` (`0400`), and
`agent-a.token` (`0400`) out-of-band to the remote agent host, then delete the
staging copy on the broker.

---

## 2. Writing configuration and enrollment registry

`/etc/tremelay/remote/enrollments.json` (owned by `tremelay:tremelay`, mode `0400`):

```json
{
  "version": 1,
  "enrollments": [
    {
      "cert_sha256": "<64-lowercase-hex-sha256-of-agent-a-cert-der>",
      "agent_id": "<32-lowercase-hex-agent-a-id>",
      "label": "agent-a-runner-01",
      "revoked": false
    }
  ]
}
```

`/etc/tremelay/remote/remote-mcp.json` (owned by `tremelay:tremelay`, mode `0400`):

```json
{
  "version": 1,
  "listen_addr": "10.200.61.1:8443",
  "server_name": "broker.tremelay.internal",
  "control_socket": "/run/tremelay/remote-control/control.sock",
  "tls": {
    "server_cert_file": "/etc/tremelay/remote/server.crt",
    "server_key_file": "/etc/tremelay/remote/server.key",
    "client_ca_file": "/etc/tremelay/remote/client-ca.crt"
  },
  "enrollment_registry": "/etc/tremelay/remote/enrollments.json"
}
```

> Never bind `0.0.0.0` or `::` (startup refuses wildcard/unspecified listen
> addresses). Never place a TLS-terminating reverse proxy in front of
> `remote-mcp serve` (spoofed `X-Forwarded-*` / `X-Client-Cert` / `Client-Cert`
> headers are explicitly rejected).

---

## 3. Network and firewall setup

Deploy `remote-mcp serve` on a private interface (WireGuard, private VLAN, or
isolated container network) and restrict inbound TCP to known agent hosts:

```nft
# /etc/nftables.d/tremelay-remote-mcp.nft
table inet tremelay_remote {
  chain input {
    type filter hook input priority 0; policy accept;
    iifname "wg0" ip saddr { 10.200.61.2, 10.200.61.3 } tcp dport 8443 accept
    tcp dport 8443 drop
  }
}
```

---

## 4. Starting and locking the remote broker

`TREMELAY_PASSPHRASE` in the environment is refused. Unlock interactively on a
terminal or via a root/broker-owned `0600` private pipe:

```bash
sudo -u tremelay /usr/local/bin/tremelay remote-mcp serve \
  --vault /var/lib/tremelay/vault/vault.db \
  --witness /var/lib/tremelay/witness/vault.witness \
  --remote-config /etc/tremelay/remote/remote-mcp.json \
  --idle-timeout 1h \
  --max-unlock-time 24h
```

Lock cleanly from the local broker host (never reachable over TCP):

```bash
sudo -u tremelay env TREMELAY_DAEMON_SOCKET=/run/tremelay/remote-control/control.sock \
  /usr/local/bin/tremelay lock
```

---

## 5. Connecting a remote MCP client

### Official Go MCP SDK (`github.com/modelcontextprotocol/go-sdk v1.8.0`)

Pin `server-ca.crt` (never `InsecureSkipVerify`), set `MinVersion:
tls.VersionTLS13`, set `ServerName: "broker.tremelay.internal"`, refuse
redirects, disable proxy env vars, set `MaxRetries: -1` (never auto-retry
ambiguous brokered operations), and attach `Authorization: Bearer <64-hex-token>`:

```go
transport := &mcp.StreamableClientTransport{
    Endpoint:             "https://broker.tremelay.internal:8443/mcp",
    HTTPClient:           hardenedMTLSClient, // TLS 1.3 + RootCAs + client cert + Bearer token + no redirects
    MaxRetries:           -1,
    DisableStandaloneSSE: true,
}
session, err := client.Connect(ctx, transport, &mcp.ClientSessionOptions{
    ProtocolVersion: "2025-11-25",
})
```

### Python MCP SDK (`mcp` + `httpx`)

```python
import ssl, httpx
from mcp import ClientSession
from mcp.client.streamable_http import streamablehttp_client

ssl_ctx = ssl.create_default_context(cafile="/etc/agent-a/server-ca.crt")
ssl_ctx.minimum_version = ssl.TLSVersion.TLSv1_3
ssl_ctx.load_cert_chain("/etc/agent-a/client.crt", "/etc/agent-a/client.key")

token = open("/etc/agent-a/token").read().strip()
async with streamablehttp_client(
    url="https://broker.tremelay.internal:8443/mcp",
    headers={"Authorization": f"Bearer {token}"},
    httpx_client_factory=lambda **kw: httpx.AsyncClient(
        verify=ssl_ctx, trust_env=False, follow_redirects=False, **kw
    ),
) as (read, write, _):
    async with ClientSession(read, write) as session:
        await session.initialize()
```

---

## 6. Rotation, revocation, and compromise recovery

### Routine zero-downtime certificate rotation

1. Issue replacement client certificate `A2` for `agent-a`.
2. Atomically replace `/etc/tremelay/remote/enrollments.json` (`write .new` at
   `0400 tremelay:tremelay`, `fsync`, `mv`) listing both `A1` and `A2` (at most
   2 active certs per agent are permitted simultaneously).
3. Deploy `A2` to the agent host and verify connectivity.
4. Atomically update `enrollments.json` to set `A1` `"revoked": true` (or
   remove `A1`). Lingering connections using `A1` fail closed immediately on
   the next request and at the credential-release boundary.

### Routine token rotation

```bash
sudo -u tremelay /usr/local/bin/tremelay agent token rotate \
  --path /var/lib/tremelay/vault/vault.db \
  --witness /var/lib/tremelay/witness/vault.witness \
  --agent <agent-a-id> \
  --token-file /var/lib/tremelay/staging/agent-a.token
```

Deliver the new token out-of-band. Existing sessions using the previous token
generation fail closed on the next request without restarting the broker.

### Mandatory two-step response to certificate compromise

> **Enrollment registry rollback limitation:** `enrollments.json` is an
> external operator-managed file outside the encrypted vault and outside ADR
> 0034's monotonic rollback witness. Restoring an older backup of
> `enrollments.json` alone would not be detected by the vault witness.

Therefore, whenever responding to a suspected or confirmed client certificate
compromise (or permanently de-enrolling a host), you **MUST** perform **both**
steps:

1. **Immediate certificate cutoff:** Atomically update `enrollments.json` to
   mark the compromised `cert_sha256` `"revoked": true` (or remove it).
2. **Mandatory witnessed token revocation:** Run:
   ```bash
   sudo -u tremelay /usr/local/bin/tremelay agent token revoke \
     --path /var/lib/tremelay/vault/vault.db \
     --witness /var/lib/tremelay/witness/vault.witness \
     --agent <agent-id>
   ```
   (or `token rotate` when re-provisioning on a clean host). Because token
   revocation commits into the DEK-authenticated vault and advances the ADR
   0034 rollback witness, a later rollback of `enrollments.json` or an older
   vault backup cannot reinstate the compromised client's authority.

### Recovery after crash, reboot, or audit inspection

- The DEK exists only in broker memory; crash or reboot locks the vault.
- Before restarting, verify the vault and witness chain:
  ```bash
  sudo -u tremelay /usr/local/bin/tremelay audit verify \
    --path /var/lib/tremelay/vault/vault.db \
    --witness /var/lib/tremelay/witness/vault.witness
  ```
- Inspect remote authentication and capability events:
  ```bash
  sudo -u tremelay /usr/local/bin/tremelay audit list \
    --path /var/lib/tremelay/vault/vault.db \
    --witness /var/lib/tremelay/witness/vault.witness \
    --action remote_auth
  ```
