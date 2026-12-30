# ADR 0039: Opt-in remote MCP transport over mutual TLS

Status: Accepted (Phase B implementation locked — owner approved 2026-12-30)

Issue: [#61](https://github.com/CharitonMedia/Tremelay/issues/61)

Verified baseline:
- Repository `main` HEAD: `7f4078982302e7428553fba767b412289a67175f`
- Go toolchain: `go 1.26.12` (`go.mod`, `.github/workflows/ci.yml`, `.github/workflows/test-linux.yml`, `.github/workflows/test-windows.yml`)
- Pinned MCP Go SDK: `github.com/modelcontextprotocol/go-sdk v1.8.0`
- Required Cursor rule: `.cursor/rules/ponytail.mdc` (verified by `scripts/verify_ponytail.py`)

---

## 1. Context and problem

Today every Tremelay agent transport is local to one host:

- `tremelay mcp serve` ([ADR 0020](0020-local-stdio-mcp.md), [ADR 0022](0022-windows-mcp-custody.md)): inherited stdio pipes unlocked via a local pinentry helper.
- `tremelay daemon` desktop mode ([ADR 0024](0024-headless-unlock-daemon.md)): user-only Unix socket (`SO_PEERCRED` / `LOCAL_PEERCRED`) or owner-only Windows named pipe (`PIPE_REJECT_REMOTE_CLIENTS` + peer SID) speaking the `TREMELAY/1` line handshake.
- `tremelay daemon --mode isolated` ([ADR 0033](0033-isolated-broker-mode.md)): Linux-only dedicated non-root broker with per-agent `2750`/`0660` Unix sockets, kernel `SO_PEERCRED` peer-UID verification, and bound bearer-token authentication (`Session.AuthenticateBoundAgentToken`).

Agents running in separate containers, VMs, or servers cannot reach a local
Unix socket or named pipe. Issue #61 requests an opt-in remote network MCP
transport with mutual authentication, explicit principal binding equivalent in
role to ADR 0033's peer-UID binding, defense against stolen token/session
replay from another host, and strict preservation of the existing local daemon
security boundary (never exposing `tremelay daemon`'s `TREMELAY/1` handshake
over TCP).

### Security invariants and threat-model sections touched

- **Security Invariants (`SECURITY_INVARIANTS.md`):**
  - Invariant 1 (No agent-facing raw-secret retrieval)
  - Invariant 2 (Explicit capability grants)
  - Invariant 3 (Deny by default)
  - Invariant 4 (Every attempt is auditable)
  - Invariant 5 & 5A (Audit records must not contain secrets; secret-free dataflow)
  - Invariant 6 & 6A (Audit integrity; transactional audit/state durability and ADR 0034 rollback witness)
  - Invariant 7 (Detection and notification)
  - Invariant 10 (No custom cryptography)
  - Invariant 11 (Network destination controls preserved unchanged for outbound brokered calls)
  - Invariant 12 (Least disclosure in responses)
  - Invariant 13 (Tests are security controls)
- **Threat Model (`THREAT_MODEL.md`):**
  - Trust boundaries 1–8 (adds a network mTLS transport boundary between Boundary 2 "Agent or workload" and Boundary 4 "Tremelay credential broker")
  - Primary threats: Secret extraction, Scope escalation, Credential forwarding/exfiltration, Replay and stolen capabilities, Excessive but nominally valid use, Audit tampering, Host compromise
  - Existing limits extended (not weakened): Local MCP reference limits (ADR 0018), Local stdio MCP limits (ADR 0020), MCP network capability limits (ADR 0021, 0025, 0036), Isolated local broker limits (ADR 0033), Independent rollback witness limits (ADR 0034)

---

## 2. Decision summary

Add a distinct, opt-in network server entry point — `tremelay remote-mcp serve`
— implemented for **Linux isolated broker deployment first** (explicitly
failing closed on Windows, macOS, and all other platforms), with zero changes
to `tremelay daemon` or its local transports:

1. **Distinct entry point, off by default:** `tremelay daemon` (desktop and
   isolated) remains local-only and never binds TCP. Remote access exists only
   when a human operator explicitly launches `tremelay remote-mcp serve` with
   an explicit non-wildcard listen address, operator-provisioned TLS material,
   and an explicit certificate-to-agent enrollment registry.
2. **Single explicitly supported MCP Streamable HTTP profile (`2025-11-25`):**
   Stateful Streamable HTTP at exact path `/mcp`, methods `POST` and `DELETE`
   only, `application/json` responses only (`GET` returns `405 Method Not
   Allowed`, no standalone SSE, no `EventStore` / `Last-Event-ID` replay),
   strictly pinned to MCP revision `2025-11-25`, verified against the pinned
   `github.com/modelcontextprotocol/go-sdk v1.8.0`.
3. **mTLS terminated inside the trusted broker boundary:** Mandatory TLS 1.3
   (`MinVersion: tls.VersionTLS13`), 0-RTT early data forbidden, TLS session
   tickets/resumption disabled (`SessionTicketsDisabled: true`), HTTP/1.1-only
   ALPN (`NextProtos: []string{"http/1.1"}`), `ClientAuth:
   tls.RequireAndVerifyClientCert` against an operator-pinned `client_ca_file`
   (never system roots). Proxy and client-certificate forwarding headers are
   explicitly rejected, never trusted.
4. **Two-factor bound principal identity at HTTP admission AND at the
   credential-release boundary:**
   - Factor 1 (possession of enrolled client certificate): verified X.509 leaf
     signed by `client_ca_file`, non-CA, `ExtKeyUsageClientAuth`, approved key
     algorithm/size, valid on the trusted server clock (`NotBefore <= now <=
     NotAfter`), whose canonical DER SHA-256 fingerprint (`cert_sha256`, 64
     lowercase hex) is actively enrolled in the live-reloaded enrollment
     registry and bound to **exactly one** `agent_id`.
   - Factor 2 (bound vault agent token): `Authorization: Bearer <64-hex>`
     verified in constant time against that exact `agent_id`'s current active
     token digest and `token_gen` in the unlocked vault (`Session`). No
     bearer-only fallback exists.
   - **Credential-release boundary enforcement:** Both certificate validity
     (`NotBefore <= now <= NotAfter`) and live enrollment registry status
     (`cert_sha256` present and `revoked == false`) are re-verified not only
     at HTTP request admission, but ALSO immediately before releasing any
     credential-backed side effect (`attestStillBound`, `totpStillBound`,
     `checkExactNetwork`, `sshReleaseUnlocked`), closing the TOCTOU window
     between request admission / DNS / `allowed` commit and credential use.
5. **Existing agent capability surface only:** Only the three existing fixed
   MCP tools (`list_capabilities`, `describe_capability`, `invoke_capability`)
   covering the six existing agent capability operations
   (`local_artifact_attest`, `http_request`, `http_broker`, `oauth_broker`,
   `ssh_userauth`, `totp_generate`). No human unlock, no remote `LOCK`, no
   credential/grant/agent/audit administration, no raw secret retrieval, no
   arbitrary HTTP proxy, and no raw `ssh-agent` TCP forwarding.
6. **Zero new external Go dependencies:** Uses only Go `1.26.12` standard
   library (`crypto/tls`, `crypto/x509`, `crypto/sha256`, `crypto/subtle`,
   `crypto/rand`, `net/http`, `net`), existing `golang.org/x/sys/unix`, and
   already-pinned `github.com/modelcontextprotocol/go-sdk v1.8.0`.

---

## 3. Protocol compatibility evidence (verified against pinned SDK v1.8.0)

Before locking the wire profile, the pinned module
`github.com/modelcontextprotocol/go-sdk v1.8.0` was audited directly in the
local module cache (`mcp/shared.go`, `mcp/client.go`, `mcp/streamable.go`,
`mcp/streamable_server.go`, `mcp/streamable_client.go`,
`mcp/streamable_headers.go`).

### 3.1 Why `2025-11-25` (stateful, JSON responses) is the sole supported revision

In `go-sdk v1.8.0` (`mcp/shared.go:47-61`), the SDK defines five protocol
revisions: `2026-07-28`, `2025-11-25`, `2025-06-18`, `2025-03-26`, and
`2024-11-05`.

1. **`2026-07-28` is incompatible with stateful MCP sessions in `go-sdk v1.8.0`:**
   - In `mcp/streamable.go:880-885` (`StreamableServerTransport.SupportsProtocolVersion`):
     `version >= "2026-07-28"` is accepted **only when `Stateless == true`**.
   - In `mcp/streamable.go:1556-1589`: a stateful server explicitly rejects
     `2026-07-28` requests with JSON-RPC `-32022` (`CodeUnsupportedProtocolVersion`).
   - In `mcp/streamable.go:2182-2185` and `mcp/client.go:319-384`: under
     `2026-07-28` (SEP-2575), the client does not run `initialize`, does not
     obtain or transmit `Mcp-Session-Id`, and does not send `DELETE`.
2. **Tremelay's capability architecture requires stateful MCP sessions:**
   - `AgentCapability` (`internal/vault/agentcap.go`) maps each grant to a
     session-local opaque 32-byte random handle (`byGrant` / `byHandle`).
     Handles returned by `list_capabilities` in HTTP `POST` #1 must resolve in
     `describe_capability` and `invoke_capability` in HTTP `POST` #2.
   - `ssh_userauth` over MCP ([ADR 0023](0023-mcp-ssh-userauth.md)) retains
     bounded per-session `capSSHEpoch` state inside `MCPEndpoint` so a verified
     `session-bind@openssh.com` precedes signing within that session.
   - Acceptance contract criteria `RM-01`, `RM-03`, `RM-05`, and `RM-07`
     explicitly specify MCP initialization, `Mcp-Session-Id` cross-client
     hijack resistance, open-session revocation cleanup, and active session
     count ceilings.
3. **Therefore `2025-11-25` is the latest, single stateful Streamable HTTP
   revision supported by `go-sdk v1.8.0`:**
   - Rejects JSON-RPC batching (dropped in `2025-06-18` and later;
     `mcp/streamable.go:1487`).
   - Uses explicit `initialize` -> `Mcp-Session-Id` -> `notifications/initialized`
     -> `tools/list` / `tools/call` / `ping` / `notifications/cancelled` ->
     `DELETE` lifecycle.
   - Supports `Content-Type: application/json` single responses to `POST`
     (`mcp/streamable.go:2405`, `handleJSON`) and `202 Accepted` for
     notifications (`mcp/streamable.go:2394`).
   - Supports server refusal of standalone SSE `GET` via `405 Method Not
     Allowed` (`Allow: POST, DELETE`): verified in `mcp/streamable.go:2204-2208`,
     where `StreamableClientTransport.connectStandaloneSSE` treats HTTP `405`
     as a clean, non-fatal indication that no standalone SSE stream is offered
     (MCP `2025-11-25` §2.2.3).
   - Interoperates cleanly with **both** explicit and default `go-sdk v1.8.0`
     clients:
     - Explicit `ClientSessionOptions{ProtocolVersion: "2025-11-25"}` sends
       `POST /mcp` `initialize` directly (without `Mcp-Protocol-Version`
       header on the initial `initialize`, per `mcp/streamable.go:2462-2468`,
       and with `Mcp-Protocol-Version: 2025-11-25` + `Mcp-Session-Id` on all
       subsequent `POST` and `DELETE` requests).
     - Default `opts == nil` probes `POST /mcp` `server/discover` with
       `Mcp-Protocol-Version: 2026-07-28`. When our authenticated HTTP gate
       answers HTTP `400 Bad Request` + `Content-Type: application/json` +
       JSON-RPC `-32022` with `data: {"supported":["2025-11-25"],"requested":"2026-07-28"}`,
       `streamableClientConn.checkResponse` (`mcp/streamable.go:2560-2566`)
       decodes the JSON-RPC error as `ErrRejected`, and `Client.Connect`
       (`mcp/client.go:365-384`) automatically falls back to `initialize` with
       `"2025-11-25"`.
   - Older revisions (`2025-06-18`, `2025-03-26`, `2024-11-05`), unknown
     revisions, and any non-discover `2026-07-28` request are rejected
     fail-closed with `-32022` advertising only `["2025-11-25"]`.

### 3.2 SDK security gaps requiring Tremelay's HTTP/admission gate

Auditing `go-sdk v1.8.0`'s `mcp.StreamableHTTPHandler` revealed concrete gaps
that forbid exposing `mcp.NewStreamableHTTPHandler` directly to network peers:

| Gap observed in `go-sdk v1.8.0` (`mcp/streamable.go`) | Impact if exposed directly | Tremelay remote gate mitigation |
| --- | --- | --- |
| Reflects caller input in plain-text HTTP/JSON-RPC errors (`Host` at L310, `Last-Event-ID` at L1435, `malformed payload: %v` at L1479, duplicate request ID at L1689) | Violates fixed-error / non-reflection contract | All HTTP and JSON-RPC rejections emit closed-set fixed messages only; raw bodies/headers/parser errors are never reflected |
| Unbounded `h.sessions` map (L674) | Authenticated client can exhaust memory/goroutines via repeated `initialize` | Explicit `max_sessions` and `max_sessions_per_principal` ceilings enforced before session creation |
| Uses `segmentio/encoding` (`internaljson`) which collapses duplicate JSON keys | Request-smuggling / argument ambiguity across parsers (ADR 0018) | Every POST body passes Tremelay's strict duplicate-key-rejecting raw scanner (`parseJSONValue`) before SDK dispatch |
| Unbounded `jsonrpc2` handler queue + 10-slot `incoming` channel (L867) | Single session can queue concurrent tool calls | Each session wraps `vault.BindRemoteMCPEndpoint` (reusing `MCPEndpoint` / `admitConn`), enforcing 1 in-flight call per session (`-31010` busy) plus per-principal concurrency cap |
| `lookupSession` (L530-546) checks only `tokenInfo.UserID` | No check for leaf cert SHA-256 binding, cert expiry on keep-alive TCP, live enrollment revocation, or vault `token_gen` | Per-request gate AND credential-release boundary verify `(cert_sha256, agent_id, token_gen, cert_validity, live_enrollment)` |
| `serveStateful` allows `GET` SSE and `EventStore` replay | Long-lived idle HTTP connections and response replay surface | `GET` returns `405 Method Not Allowed` (`Allow: POST, DELETE`); `Last-Event-ID` rejected; no `EventStore` |
| `negotiatedVersion` silently downgrades unsupported `initialize` versions (`mcp/shared.go:75-100`) | Permits protocol downgrade outside approved profile | Remote admission gate accepts strictly `protocolVersion == "2025-11-25"` and rejects all others with `-32022` |
| `checkResponse` treats HTTP `429`/`500`/`502`/`503`/`504` as transient `ErrRejected` without decoding JSON-RPC body (L2553) | Application JSON-RPC errors sent on `429`/`500` would be obscured | Protocol/application JSON-RPC errors (`-31010`, `-32600`, `-32601`, `-32602`, `-32800`) return HTTP `200 OK` (or `400` for `-32022` on `server/discover`); HTTP `429`/`503` are reserved for HTTP-layer rate/capacity/lock rejections |

**Architecture chosen:** Each authenticated remote MCP session instantiates
`vault.BindAgentCapability(principal)` -> `vault.BindRemoteMCPEndpoint(cap)`
(backed by the pinned `go-sdk v1.8.0` `mcp.Server` with
`SupportedProtocolVersions: []string{"2025-11-25"}` and Tremelay's existing
`admitConn` / raw JSON scanner / 3 low-level tool handlers / bounded output /
`capSSHEpoch`), fronted by Tremelay's dedicated HTTP/TLS/mTLS admission and
session manager.

---

## 4. Architecture and wire contract

### 4.1 Distinct CLI entry point and local preservation

Existing commands are untouched:
- `tremelay daemon` (desktop & `--mode isolated`) keeps its exact existing
  flags, local Unix socket / Windows named pipe, `TREMELAY/1` line handshake,
  and peer-UID/SID checks. It binds zero TCP sockets.
- `tremelay mcp serve` (pinentry) and `tremelay mcp --daemon` remain local-only.
- `tremelay ssh-agent` remains local-only.

New opt-in subcommand:

```text
tremelay remote-mcp serve \
  --vault /absolute/path/vault.db \
  --remote-config /absolute/path/remote-mcp.json \
  [--witness /absolute/path/vault.witness] \
  [--idle-timeout 1h] \
  [--max-unlock-time 24h] \
  [--alert-command /absolute/path/alert-helper]
```

Platform support:
- **Linux:** Supported under the full ADR 0033 isolated broker
  process/filesystem custody model (`isolatedRuntimeCheck`: dedicated non-root
  `ruid == euid == suid > 0`, `rgid == egid == sgid > 0`, no root supplementary
  group, `umask(0077)`, `PR_SET_DUMPABLE=0`, `RLIMIT_CORE=0`,
  `TREMELAY_PASSPHRASE` refused in environment, unlock only via no-echo
  terminal or broker/root-owned `0600` private pipe, binary/vault/witness/
  config/registry/key custody verified with `O_NOFOLLOW` and trusted
  ancestors).
- **Windows, macOS, and all other platforms:** Explicitly fail closed with a
  fixed diagnostic before reading any passphrase, reading config, or opening
  any socket. No insecure fallback mode exists.

Local operator lock path:
- `remote-config` requires a broker-only local Unix `control_socket` (`0700`
  directory, `0600` socket owned by `brokerUID`, `SO_PEERCRED == brokerUID`,
  `LOCK` verb only — reusing ADR 0033's `listenUserSocket` + `handleControl`).
- Local operator locks via `SIGTERM`/`SIGINT` or:
  `sudo -u tremelay env TREMELAY_DAEMON_SOCKET=/run/tremelay/remote-control/control.sock tremelay lock`.
- `LOCK` is never reachable over TCP/HTTPS.

### 4.2 HTTP endpoint and method contract

- **Exact path:** `/mcp` only. Any other path (`/`, `/mcp/`, `/mcp/foo`,
  `/health`, `/metrics`, `/debug/pprof`, `/.well-known/*`, `/lock`, `/ssh`,
  `/admin`, etc.) returns HTTP `404 Not Found` with fixed plain-text body
  `"not found"` (no redirects, no path cleaning/normalization that aliases
  another path, no directory listing).
- **Exact HTTP header size and count enforcement:**
  - Go's `net/http.Server.MaxHeaderBytes` adds a `4096`-byte slop allowance in
    `net/http/server.go` (`maxHeaderBytes + 4096`), so setting `MaxHeaderBytes`
    alone does not enforce an exact `8192`-byte boundary.
  - Tremelay enforces BOTH:
    1. `http.Server.MaxHeaderBytes = 8192` as the outer parser-layer DoS cap
       (rejects massive `> 12288`-byte headers inside `net/http` with HTTP
       `431` before reaching the handler), AND
    2. An exact deterministic header-size check inside the HTTP admission gate
       before authentication or body read:
       `remoteHeaderBytes(r) = (len(r.Method) + 1 + len(r.RequestURI) + 1 + len(r.Proto) + 2) + (len("Host: ") + len(r.Host) + 2) + sum_{k,v}(len(k) + 2 + len(v) + 2) + 2`.
       Requests with `remoteHeaderBytes(r) <= 8192` are admitted; `>= 8193`
       are rejected with HTTP `431 Request Header Fields Too Large` (fixed
       body).
    3. Exact header count (`1` for `Host` plus total header value lines across
       `r.Header`) `<= 32`; `>= 33` returns HTTP `431 Request Header Fields Too
       Large`.
- **Allowed methods on `/mcp`:**
  - `POST`: JSON-RPC 2.0 single request or notification.
    - Requires `Content-Type` base media type `application/json` (charset
      omitted or `utf-8`; anything else returns `415 Unsupported Media Type`).
    - Requires `Accept` header accepting `application/json` (e.g.,
      `application/json, text/event-stream` sent by `go-sdk v1.8.0` and Python
      MCP SDK; otherwise `406 Not Acceptable`).
    - Rejects `Last-Event-ID` header (`400 Bad Request`).
    - Rejects `Origin` header if present (`403 Forbidden` — remote mTLS agents
      are non-browser workloads; rejecting `Origin` eliminates browser
      cross-origin/DNS-rebinding vectors outright).
    - Validates `Host` header equals configured `server_name` or
      `server_name:<listen_port>` (case-insensitive hostname match; mismatch
      returns `403 Forbidden` with fixed body, never reflecting `Host`).
    - Rejects `Expect` header (`400 Bad Request`) and enforces `131072`-byte
      exact request body limit via `http.MaxBytesReader`.
    - `Mcp-Protocol-Version` header:
      - Absent `Mcp-Session-Id` (session bootstrap): header may be absent (for
        `initialize`) or `"2025-11-25"`. If `"2026-07-28"` with a valid
        `server/discover` body, returns HTTP `400 Bad Request` with JSON-RPC
        `-32022` and `data: {"supported":["2025-11-25"],"requested":"2026-07-28"}`
        (enabling unmodified `go-sdk v1.8.0` auto-fallback). Any other value
        returns HTTP `400 Bad Request` with `-32022` (validated `YYYY-MM-DD` or
        `"invalid"`).
      - Present `Mcp-Session-Id`: header MUST be present and MUST equal
        `"2025-11-25"`; missing or mismatched value fails closed (`400 Bad
        Request`).
    - Response:
      - JSON-RPC calls: HTTP `200 OK`, `Content-Type: application/json`,
        `Cache-Control: no-store`, `X-Content-Type-Options: nosniff`; on
        successful `initialize`, also sets `Mcp-Session-Id: <64-hex>`.
      - Valid JSON-RPC notifications (`notifications/initialized`,
        `notifications/cancelled`): HTTP `202 Accepted` with empty body.
  - `DELETE`: Explicit session termination.
    - Requires `Mcp-Session-Id` and `Mcp-Protocol-Version: 2025-11-25`.
    - Verifies session ownership (`cert_sha256`, `agent_id`, `token_gen`);
      closes and cleans up the session, returning `204 No Content`. Unknown or
      foreign-owned session returns uniform `404 Not Found`.
  - `GET`: Returns `405 Method Not Allowed` with `Allow: POST, DELETE` (exact
    MCP `2025-11-25` §2.2.3 refusal of standalone SSE).
  - All other methods (`PUT`, `PATCH`, `HEAD`, `OPTIONS`, `CONNECT`, `TRACE`,
    custom verbs): `405 Method Not Allowed` with `Allow: POST, DELETE`.

### 4.3 Explicit rejection of spoofed proxy and identity headers

mTLS terminates strictly inside the Tremelay broker process. Any request
carrying any of the following headers (case-insensitive) is **explicitly
rejected** with HTTP `400 Bad Request` (fixed body) and an audited denial
before session lookup or MCP dispatch — never silently ignored:

- Client-certificate / TLS proxy headers: `Client-Cert`, `Client-Cert-Chain`
  (RFC 9440), `X-Client-Cert`, `X-Forwarded-Client-Cert`, `X-SSL-*` (any
  header with prefix `X-Ssl-`), `SSL-Client-*` (prefix `Ssl-Client-`).
- Reverse-proxy / rewrite headers: `Forwarded`, `X-Forwarded-*` (prefix
  `X-Forwarded-`), `X-Real-IP`, `X-Original-URL`, `X-Original-URI`,
  `X-Rewrite-URL`.
- Caller-asserted identity / override headers: `X-Remote-User`,
  `X-Authenticated-User`, `X-Auth-User`, `X-User`, `X-Agent-Id`, `X-Principal`,
  `X-Vault`, `X-Grant-Namespace`, `X-Clock`, `X-Tremelay-*` (prefix
  `X-Tremelay-`), `X-HTTP-Method-Override`, `X-HTTP-Method`,
  `X-Method-Override`.

### 4.4 Supported MCP methods and tools (2025-11-25 profile)

Inside the authenticated session, the allowlisted MCP methods match ADR 0020's
initialize-based profile restricted strictly to `"2025-11-25"`:

- `initialize` (only to create a new session without `Mcp-Session-Id`; requires
  `protocolVersion == "2025-11-25"`, bounded `capabilities` & `clientInfo`
  objects `<= 4 KiB` that confer zero authority; rejects legacy/other versions
  with `-32022` listing `["2025-11-25"]`).
- `notifications/initialized` (once per session, transitions session to ready).
- `ping` (requires valid session; empty/advisory `_meta` params only).
- `tools/list` (requires ready session; returns exactly the three fixed tools
  `list_capabilities`, `describe_capability`, `invoke_capability` with
  `listChanged: false`).
- `tools/call` (requires ready session; dispatches strictly to
  `list_capabilities`, `describe_capability`, or `invoke_capability` over the
  bound `AgentCapability`, covering existing `local_artifact_attest`,
  `http_request`, `http_broker`, `oauth_broker`, `ssh_userauth`, and
  `totp_generate` grants only; `request_capability` and unknown tools are
  denied and audited).
- `notifications/cancelled` (matching the session's single in-flight request
  ID; cancels the handler context without blocking on the active POST).

Rejected before dispatch (audited as sparse `agent_capability` / `denied`):
`resources/*`, `prompts/*`, `sampling/*`, `elicitation/*`, `logging/*`,
`roots/*`, `subscriptions/*`, `completion/*`, `request_capability`, JSON-RPC
batches/arrays, duplicate keys (including `\uXXXX`-escaped aliases), depth > 8,
> 32 keys per object, non-integer numbers, unknown argument fields, and
SEP-2575 stateless `_meta` keys (`io.modelcontextprotocol/protocolVersion`,
`io.modelcontextprotocol/clientInfo`, `io.modelcontextprotocol/clientCapabilities`)
which cannot bypass initialization.

---

## 5. TLS, PKI, identity proof, and replay model

### 5.1 Transport encryption, TLS 1.3, early data, and resumption

Server `tls.Config`:
- `MinVersion: tls.VersionTLS13` (and `MaxVersion: tls.VersionTLS13`). TLS 1.0,
  1.1, and 1.2 are refused at handshake.
- Standard Go `crypto/tls` TLS 1.3 AEAD suites with ephemeral key exchange only
  (`TLS_AES_128_GCM_SHA256`, `TLS_AES_256_GCM_SHA384`,
  `TLS_CHACHA20_POLY1305_SHA256`). No custom cryptography (Invariant 10).
- **0-RTT / Early data: FORBIDDEN.** Go `crypto/tls` does not enable TLS 1.3
  0-RTT early data, and Tremelay explicitly forbids enabling it in any future
  runtime upgrade so non-idempotent brokered operations can never be replayed
  in 0-RTT.
- **TLS session resumption: DISABLED (`SessionTicketsDisabled: true`).** Every
  new TCP connection executes a full TLS 1.3 mTLS handshake verifying the
  client certificate chain, fresh `CertificateVerify` signature (proof of
  private-key possession), and current validity window against the trusted
  server clock.
- **ALPN / HTTP version: HTTP/1.1 only** (`NextProtos: []string{"http/1.1"}`,
  `http.Server.TLSNextProto = make(map[string]func(*http.Server, *tls.Conn, http.Handler))`).
  Eliminates HTTP/2 stream-multiplexing / rapid-reset / HPACK amplification
  surfaces and guarantees deterministic per-connection read/write/idle
  deadlines.
- **Mutual authentication:** `ClientAuth: tls.RequireAndVerifyClientCert`,
  `ClientCAs: pinnedClientCAPool` (loaded strictly from operator-supplied
  `client_ca_file`, never OS system roots).
- **`VerifyPeerCertificate` & `VerifyConnection` constraints:**
  - Must present a verified chain (`len(verifiedChains) > 0`, `len(rawCerts) >= 1`).
  - Leaf certificate MUST NOT have `IsCA == true`.
  - Leaf certificate MUST include `x509.ExtKeyUsageClientAuth` in `ExtKeyUsage`
    (explicitly present, not empty/wildcard).
  - Leaf public key MUST be an approved modern algorithm and strength:
    Ed25519, ECDSA P-256 or P-384, or RSA >= 2048 bits (and <= 8192 bits).
    DSA, RSA < 2048, and unknown key types are rejected.
  - Leaf `NotBefore <= now <= NotAfter` verified on the trusted server clock.

### 5.2 Server certificate validation (startup & client side)

At `remote-mcp serve` startup (before reading passphrase or binding TCP):
- Server certificate and private key (`server_cert_file`, `server_key_file`)
  are loaded and validated:
  - Leaf cert MUST NOT be a CA (`!leaf.IsCA`), MUST carry
    `x509.ExtKeyUsageServerAuth`, MUST have a DNS SAN matching `server_name`
    (`leaf.VerifyHostname(cfg.ServerName) == nil`), MUST use an approved key
    algorithm/size (Ed25519, ECDSA P-256/P-384, or RSA 2048–8192), and MUST be
    currently valid (`NotBefore <= now <= NotAfter`).
  - `server_key_file` MUST be a regular non-symlink file owned by `brokerUID`
    with mode `mode & 0o077 == 0` (`0400`/`0600`) in a trusted directory.

Client-side TLS contract (enforced by Tremelay's client helper/tests and
documented for third-party MCP clients):
- `MinVersion: tls.VersionTLS13`, `InsecureSkipVerify: false` (never disabled).
- `RootCAs` pinned strictly to the operator-provisioned Server CA (`ca_file`),
  never system roots.
- `ServerName` explicitly set to the expected server DNS name matching the
  endpoint URL host; hostname mismatch and invalid/untrusted/expired server
  certificates fail closed before any HTTP request or bearer token is sent.
- Client HTTP transport sets `Proxy: nil` (ignores `HTTP_PROXY`/`HTTPS_PROXY`/
  `ALL_PROXY`), `CheckRedirect` returning an error (never follows 3xx), and
  `MaxRetries: -1` on `mcp.StreamableClientTransport` (no automatic retries of
  ambiguous invocations).

### 5.3 Exact identity proof, per-request verification, and credential-release boundary check

Certificate identity is matched strictly by **canonical leaf X.509 DER SHA-256
fingerprint** (`cert_sha256` = lowercase 64-char hex of `sha256(leaf.Raw)`),
NOT by Subject CN or SAN alone:

- Prevents CN/SAN collisions, DN normalization bugs, wildcard SAN abuse, and
  ambiguity across reissued certificates.
- Enables deterministic, instantaneous per-certificate revocation in the
  enrollment registry without external OCSP/CRL network dependencies.

Every HTTP request (`POST` and `DELETE`) executes the following ordered
authentication pipeline **before** reading the full MCP body or touching
session handlers:

1. Check exact HTTP header size (`<= 8192` bytes, §4.2) and header count
   (`<= 32`). Violations return HTTP `431 Request Header Fields Too Large`.
2. Confirm `r.TLS != nil && r.TLS.Version == tls.VersionTLS13 && len(r.TLS.VerifiedChains) > 0 && len(r.TLS.PeerCertificates) > 0`.
3. Re-check leaf certificate validity on the trusted server clock
   (`!now.Before(leaf.NotBefore) && !now.After(leaf.NotAfter)`). If expired on
   an open keep-alive connection: close session if present, pace under unknown
   budget, audit unattributed `remote_auth / denied`, return `403 Forbidden`
   with `Connection: close`.
4. Check for any forbidden proxy/client-cert/identity header (§4.3). If
   present: pace, audit unattributed `remote_auth / denied`, return `400 Bad
   Request`.
5. Compute `certSHA256 := sha256(leaf.Raw)`.
6. Atomically check/reload `enrollment_registry` (re-verifying file custody,
   `O_NOFOLLOW`, size <= 64 KiB, strict schema whenever `(dev, ino, mtime, size)`
   changes; fail closed with `503` on missing/corrupt/widened registry — never
   serve from a stale cache after a custody or parse error).
7. Look up `certSHA256` in the active enrollment map:
   - Not found or `revoked == true`: evict any open session for `certSHA256`,
     pace, audit `remote_auth / denied` (unattributed if never enrolled, or
     `denied_agent` with `agent_id` if explicitly marked `revoked: true` for a
     known vault agent), return `403 Forbidden` with `Connection: close`.
   - Found and active -> yields exact `enrolledAgentID` (32-hex).
8. Extract `Authorization` header (must appear exactly once, exact prefix
   `"Bearer "`, exact 64 hex chars decoding to `vault.AgentTokenLen` = 32
   bytes; copy into wipeable buffer and `defer vault.Wipe(token)`). Missing,
   duplicate, non-Bearer, or malformed token -> pace, audit unattributed
   `remote_auth / denied`, return `401 Unauthorized` (with fixed
   `WWW-Authenticate: Bearer` and no detail).
9. Bind-verify `(enrolledAgentID, token)` against the unlocked vault:
   - **New session (`POST /mcp` without `Mcp-Session-Id`):** calls
     `Session.AuthenticateRemoteAgentToken(ctx, enrolledAgentID, token, releaseCheck)`
     (same constant-time digest + `expectedAgentID` check as ADR 0033's
     `AuthenticateBoundAgentToken`, emitting `remote_auth` instead of
     `daemon_auth`, and attaching the session's `releaseCheck` callback). If
     `token` is wrong or belongs to a *different* agent, it fails closed with
     `ErrUnauthenticated` and an **unattributed** `remote_auth / denied` row
     (never attributing to the victim agent and charging the shared
     unknown-auth budget). If `enrolledAgentID` is suspended/inactive, emits
     `remote_auth / denied_agent` (`agent_id` set) and returns `403 Forbidden`.
   - **Existing session (`POST` or `DELETE` with `Mcp-Session-Id`):**
     1. Calls `Session.VerifyRemoteAgentToken(ctx, enrolledAgentID, token)`
        (reloads vault/witness via `s.begin()`, checks `enrolledAgentID` is
        active and its current `TokenHash` matches `sha256(token)` in constant
        time, returning the current `tokenGen`). On failure: audits
        `remote_auth / denied` (or `denied_agent` if `enrolledAgentID` is
        inactive or token was rotated/revoked while session was open), evicts
        any session owned by `certSHA256`, returns `401`/`403` with
        `Connection: close`. (On success, no redundant `remote_auth / allowed`
        row is appended per request — the MCP operation itself audits the call,
        avoiding double-row bloat while preserving full revocation and
        wrong-token enforcement on every HTTP request.)
     2. Looks up `Mcp-Session-Id` in the session table (strictly 64 lowercase
        hex chars; malformed IDs fail closed without lookup).
     3. Verifies `sess.certSHA256 == certSHA256 && sess.agentID == enrolledAgentID && sess.tokenGen == currentTokenGen`:
        - If session does not exist OR belongs to a different `(certSHA256,
          agentID)`: records `agent_capability / denied` attributed to
          `enrolledAgentID` (the authenticated caller, **never** the victim
          session owner), and returns uniform HTTP `404 Not Found` (`"session
          not found"`) so an authenticated attacker cannot probe whether a
          guessed session ID exists.
        - If `sess.tokenGen != currentTokenGen` (token was rotated while
          session remained open and client switched to the new token without
          re-initializing): closes and evicts the old session, audits
          `remote_auth / denied_agent` (`enrolledAgentID`), and returns `404
          Not Found` forcing a clean new `initialize` under the new token
          generation.

10. **Credential-release boundary re-verification (`releaseCheck`):**
    HTTP request admission alone is insufficient when an operation performs
    unlocked work (e.g., DNS resolution, abuse hook, OAuth refresh, or fault
    callback) before using a secret. Therefore the `releaseCheck` closure bound
    to `(certSHA256, leaf.NotBefore, leaf.NotAfter, enrolledAgentID)` is
    invoked by `internal/vault` BOTH at every capability entry (`agentBinder.bound`)
    AND immediately before credential release (with `Session.mu` released via
    `duringCallback` for filesystem stat/reload, followed by an in-memory clock
    validity check under `Session.mu`):
    - **`local_artifact_attest`:** inside `releaseAttestation` /
      `attestStillBound` right before `ed25519.Sign`.
    - **`totp_generate`:** inside `releaseTOTP` / `totpStillBound` right
      before `generateTOTPCode`.
    - **`http_request`, `http_broker`, `oauth_broker`:** inside
      `checkExactNetwork` after DNS lookup / abuse hook / token refresh and
      right before `injectCredential` (and before releasing the response).
    - **`ssh_userauth`:** inside `sshReleaseUnlocked` right before
      `ed25519.Sign`.
    If the certificate has expired, its enrollment was revoked/removed, or the
    enrollment registry failed custody/parse checks, the broker aborts
    **before** releasing any signature, TOTP code, or credentialed upstream
    request, commits the denial audit row, returns `ErrUnauthenticated`, and
    the remote HTTP layer evicts/closes the session with `Connection: close`.

### 5.4 Replay limits and external-operation ambiguity (RM-04)

- Plaintext connections, unauthenticated requests, TLS 1.2 downgrades, and
  0-RTT early data are rejected.
- Replaying a stolen bearer token, a copied `Mcp-Session-Id`, or a copied
  capability handle from another enrolled client certificate fails closed
  (bound to `cert_sha256`, `agent_id`, `token_gen`, and per-session handle
  map).
- **Explicit non-guarantees (stated plainly in ADR and `THREAT_MODEL.md`):**
  - Tremelay does **not** promise global exactly-once execution across network
    interruptions or transport timeouts.
  - Tremelay does **not** prevent a legitimately authorized client (or an
    attacker who has compromised *both* a client's certificate private key and
    its bearer token) from intentionally repeating an allowed invocation; each
    invocation is independently authorized and audited.
  - An interrupted POST request, dropped TCP connection, write timeout, or
    missing HTTP response is **ambiguous**: if the broker already committed
    `allowed` and sent the upstream HTTP request or released a signature/TOTP
    code, cancelling/closing the client connection cannot recall that external
    side effect. Neither Tremelay nor the documented client configuration
    performs automatic retries of ambiguously completed operations.

---

## 6. Data schemas, custody, and live enrollment lifecycle

### 6.1 Remote broker configuration (`--remote-config`, version 1)

Strict JSON file, max `64 KiB`, decoded with `DisallowUnknownFields()` and
single-document trailing-token rejection. Owned by `brokerUID`, mode
`mode & 0o077 == 0` (`0400`/`0600`), non-symlink opened with `O_NOFOLLOW`, in
a `brokerUID` (`0700`) or `root` (`mode & 0o022 == 0`) directory with trusted
ancestors (identical custody checks to ADR 0033's `loadIsolatedConfig`).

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
  "enrollment_registry": "/etc/tremelay/remote/enrollments.json",
  "limits": {
    "max_connections": 64,
    "max_conns_per_principal": 4,
    "max_sessions": 32,
    "max_sessions_per_principal": 4,
    "max_inflight_per_principal": 2,
    "rate_limit_burst": 40,
    "rate_limit_window": "2s",
    "tls_handshake_timeout": "5s",
    "read_header_timeout": "5s",
    "read_timeout": "15s",
    "write_timeout": "30s",
    "conn_idle_timeout": "60s",
    "session_idle_timeout": "15m",
    "shutdown_timeout": "10s"
  }
}
```

Validation rules (startup fails closed on any violation):
- `version` MUST equal `1`.
- `listen_addr` MUST be an explicit `IP:port` with a valid parsed IP address
  and port `1..65535`. Empty host (`:8443`), wildcard addresses (`0.0.0.0`,
  `::`), multicast/broadcast addresses, and port `0` are rejected (no public
  default binding).
- `server_name` MUST be a valid lowercase DNS hostname (no IP literal, no
  wildcard `*`, no whitespace/control bytes, <= 253 chars) and MUST match a DNS
  SAN on `server_cert_file`.
- `control_socket`, `tls.server_cert_file`, `tls.server_key_file`,
  `tls.client_ca_file`, and `enrollment_registry` MUST be canonical absolute
  POSIX paths (`validIsolatedAbsPath`) with trusted ancestors.
- `server_key_file` and `enrollment_registry` MUST be non-symlink regular files
  owned by `brokerUID` with `mode & 0o077 == 0`. `server_cert_file` and
  `client_ca_file` MUST be non-symlink regular files owned by `root` or
  `brokerUID` with `mode & 0o022 == 0` (non-writable by group/other).
- `limits` is optional; omitted fields take the defaults in §7. Any specified
  field outside its allowed `[min, max]` range fails startup.

### 6.2 Enrollment registry schema (`enrollment_registry`, version 1) and rollback limitation

Separate operator-managed strict JSON file (max `64 KiB`, `DisallowUnknownFields`,
no trailing tokens, owned by `brokerUID`, mode `0400`/`0600`, `O_NOFOLLOW`,
atomically replaced via temp-file + `fsync` + `rename` during rotation or
revocation):

```json
{
  "version": 1,
  "enrollments": [
    {
      "cert_sha256": "a1b2c3...64 lowercase hex chars...",
      "agent_id": "0123456789abcdef0123456789abcdef",
      "label": "build-runner-west-01",
      "revoked": false
    }
  ]
}
```

Validation rules:
- `version` MUST equal `1`.
- `enrollments` MUST contain `1..256` entries (empty registry fails closed).
- `cert_sha256` MUST be exact 64 lowercase hex characters and MUST be globally
  unique across the registry (one certificate fingerprint can NEVER bind to two
  agents).
- `agent_id` MUST be exact 32 lowercase hex characters (`validIsolatedAgentID`);
  at startup every non-revoked `agent_id` MUST exist in the unlocked vault
  (`Session.HasAgent`).
- At most **2** non-revoked (`revoked == false`) certificates may be enrolled
  for the same `agent_id` simultaneously (strictly bounded overlap for
  zero-downtime certificate rotation). Each MCP session still pins the single
  exact `cert_sha256` that initialized it.
- `label` is an optional human-readable identifier (1..64 printable ASCII chars,
  advisory only — never used for authorization, never written to audit rows).
- `revoked` defaults to `false`; setting `revoked: true` (or removing the
  entry) takes effect immediately on the next HTTP request and at the
  credential-release boundary.

**Enrollment registry rollback limitation (mandatory security notice):**
- `enrollments.json` is an operator-managed plaintext configuration file
  stored **outside** the encrypted vault and **outside** ADR 0034's
  independent monotonic rollback witness hash chain.
- Therefore, rolling back `enrollments.json` to an older copy (e.g., via
  configuration-management drift or filesystem backup restore) is **not**
  detected by the vault's rollback witness and would re-allow a previously
  de-enrolled `cert_sha256` if that agent's bearer token were still valid.
- **Mandatory requirement on certificate compromise:** When responding to a
  suspected or confirmed client certificate compromise (or permanent client
  offboarding), operators MUST execute **both** (1) revoking/removing the
  certificate in `enrollments.json` **and** (2) revoking or rotating the
  agent's bearer token in the vault (`tremelay agent token revoke` or
  `rotate`). Because token revocation/rotation commits into the
  DEK-authenticated vault and advances the ADR 0034 rollback witness, a later
  rollback of `enrollments.json` (or restoration of an older vault snapshot)
  cannot reinstate the compromised client's authority.

### 6.3 Enrollment, certificate/token rotation, and revocation workflow

Human operator responsibilities (never automated over the network, never
self-enrolled by agents):

1. **PKI provisioning (offline / operator CA):**
   - Generate separate operator-controlled Server CA (or internal PKI) and
     dedicated Client CA (`client-ca.crt`, `BasicConstraints: CA:TRUE`,
     `KeyUsage: keyCertSign`). Never reuse a public WebPKI trust bundle for
     `client_ca_file`.
   - Issue server leaf certificate with DNS SAN = `server_name` and
     `ExtKeyUsageServerAuth`; place `server.key` (`0400 tremelay:tremelay`) in
     `/etc/tremelay/remote/`.
   - For each agent principal, create the agent in the vault (`tremelay agent
     create` or existing agent + `tremelay agent token issue`), issue a unique
     per-agent client certificate signed by Client CA (`CA:FALSE`,
     `ExtKeyUsageClientAuth`, short operational lifetime e.g. 30–90 days),
     compute its exact DER SHA-256 fingerprint:
     ```bash
     openssl x509 -in agent-a.crt -outform DER | sha256sum
     ```
     and record `{"cert_sha256": "...", "agent_id": "...", "revoked": false}`
     in `/etc/tremelay/remote/enrollments.json`.
   - Deliver the agent's client private key (`0400`), client cert, Server CA
     cert, and agent token file (`0400`) out-of-band to the agent's host/
     container (never over Tremelay).
2. **Routine certificate rotation (zero-downtime, without recreating the agent):**
   - Issue replacement client cert `A2` for `agent-a`.
   - Atomically update `enrollments.json` (write `.new` with `0400` + `fsync` +
     `rename`) to include both `A1` and `A2` (within the max-2 overlap bound).
   - Roll out `A2` to the agent host and verify connectivity.
   - Atomically update `enrollments.json` to mark `A1` `"revoked": true` (or
     remove `A1`). Any lingering connection/session holding `A1` fails closed
     on its next request and at the credential-release boundary.
3. **Token rotation / revocation (existing ADR 0024 / V1 item 3c workflow):**
   - Run `sudo -u tremelay tremelay agent token rotate --path ... --agent ID --token-file ...`
     (or `revoke`), then deliver the new token file to the remote agent host.
   - The running remote broker reloads the vault on the next call, sees
     `token_gen` advanced (or digest cleared), immediately denies the old token
     and evicts any open session bound to the old generation.
4. **Mandatory certificate-compromise response (required two-step revocation):**
   - **Step 1 (immediate certificate cutoff):** Atomically mark `"revoked": true`
     (or remove the entry) in `enrollments.json`.
   - **Step 2 (witnessed cryptographic revocation — REQUIRED):** Immediately
     run `sudo -u tremelay tremelay agent token revoke --path ... --agent ID`
     (or `rotate` when re-provisioning on a clean host). Do **not** rely on
     editing `enrollments.json` alone, because `enrollments.json` is not
     protected by the ADR 0034 rollback witness.

---

## 7. Numerical limits and deadlines (RM-07)

All values below are locked design limits for Phase B implementation and exact
boundary testing (`N` accepted, `N + 1` rejected fail-closed):

| Resource / Limit | Default | Allowed Config Range | Enforcement & `N + 1` Behavior |
| --- | --- | --- | --- |
| Max HTTP request body (`maxMCPFrame`) | `131072` bytes (128 KiB) | Fixed | `http.MaxBytesReader`; `131073` bytes -> HTTP `413 Payload Too Large` before JSON parse |
| Max HTTP response body (`maxMCPFrame`) | `131072` bytes (128 KiB) | Fixed | Oversized success replaced with fixed JSON-RPC `-32603` internal error (secret/signature withheld) |
| Max HTTP request headers size | `8192` bytes (8 KiB) | Fixed | Exact handler byte-sum (`remoteHeaderBytes(r) <= 8192`, `8193` -> HTTP `431`) plus `http.Server.MaxHeaderBytes = 8192` outer parser cap (`> 12288` -> HTTP `431` in `net/http`) |
| Max HTTP request header count | `32` headers (incl. `Host`) | Fixed | `33rd` header -> HTTP `431` before auth/body |
| Max MCP `_meta` & `initialize` params | `4096` bytes (4 KiB) | Fixed | `4097` bytes -> JSON-RPC `-32602` + sparse audit denial |
| Max JSON nesting depth / keys per object | Depth `8`, Keys `32` | Fixed | Enforced by raw `parseJSONValue` scanner |
| Max total concurrent TCP/TLS connections | `64` | `1..64` (`max_connections`) | Enforced at wrapping `net.Listener.Accept` BEFORE TLS handshake; `N+1` closed immediately |
| Max concurrent pre-auth TLS handshakes | `16` global, `2` per remote IP | Fixed (capped by `max_connections`) | Prevents unauthenticated TLS handshake flood from starving enrolled principals |
| Max concurrent connections per principal | `4` | `1..8` (`max_conns_per_principal`) | Tracked by verified `cert_sha256`/`agent_id` post-handshake; `N+1` -> HTTP `429` + `Connection: close` |
| Max total active MCP sessions | `32` | `1..64` (`max_sessions`) | Enforced before creating `MCPEndpoint`; `N+1` `initialize` -> HTTP `503 Service Unavailable` + audited denial |
| Max active MCP sessions per principal | `4` | `1..8` (`max_sessions_per_principal`) | `N+1` `initialize` -> HTTP `429 Too Many Requests` + audited denial |
| Max concurrent in-flight calls per session | `1` | Fixed | Enforced by `MCPEndpoint` single admission slot; 2nd call -> JSON-RPC `-31010` (`endpoint busy`) + audited denial; matching `notifications/cancelled` still admitted |
| Max concurrent in-flight calls per principal | `2` | `1..4` (`max_inflight_per_principal`) | `N+1` across principal's sessions -> JSON-RPC `-31010` (`endpoint busy`) + audited denial |
| Per-principal request rate limit | `40` requests / `2s` window | `rate_limit_burst`: `1..40`; `rate_limit_window`: `100ms..10s` | `N+1` in window -> HTTP `429 Too Many Requests` (non-blocking fail-closed, no unbounded queue); existing `vault.paceAgent` also remains active inside the session |
| Shared failed-auth pacing budget | `10` attempts / `10s` window | Fixed (ADR 0024 `loginPaceBurst`/`loginPaceWindow`) | Applies to failed HTTP auth attempts (wrong/mismatched token, unenrolled cert, spoofed header) so failed-auth storms cannot starve human CLI commits |
| TLS handshake deadline | `5s` | `1s..15s` (`tls_handshake_timeout`) | Applied via `conn.SetDeadline` around `tlsConn.HandshakeContext`; expired client closed and slot freed |
| HTTP header read deadline | `5s` | `1s..15s` (`read_header_timeout`) | `http.Server.ReadHeaderTimeout`; defeats Slowloris header drip |
| HTTP full request read deadline | `15s` | `1s..30s` (`read_timeout`) | `http.Server.ReadTimeout`; defeats slow body drip |
| HTTP response write deadline | `30s` | `1s..60s` (`write_timeout`) | `http.Server.WriteTimeout`; must cover 10s upstream broker timeout + SQLite/witness commit; defeats slow response readers |
| HTTP keep-alive idle deadline | `60s` | `1s..5m` (`conn_idle_timeout`) | `http.Server.IdleTimeout`; closes idle keep-alive sockets |
| MCP session idle timeout | `15m` | `1s..1h` (`session_idle_timeout`, must be `<= idle-timeout`) | Sweeps idle MCP sessions, wiping handles and `capSSHEpoch` |
| Broker idle unlock timeout (`--idle-timeout`) | `1h` | `1s..24h` | Resets ONLY on active authenticated MCP requests (never suppressed by silent TCP connections, slow garbage, or idle sessions); expiry drains, joins, and locks |
| Absolute unlock lifetime (`--max-unlock-time`) | `24h` | `1s..24h` | Starts at unlock; NEVER renewed by any client traffic (ADR 0030); expiry drains, joins, and locks |
| Shutdown drain deadline | `10s` | `1s..30s` (`shutdown_timeout`) | Bounds `http.Server.Shutdown` + session cancellation/join before `Session.Lock()` |
| Max enrolled certs / overlap per agent | `256` total, `2` active per agent | Fixed | Registry validation fails closed above ceiling |
| Max config / registry file size | `64 KiB` each | Fixed | Enforced via `io.LimitReader(f, 64*1024+1)` |

---

## 8. Audit schema, revocation transitions, and failure ordering (RM-05, RM-08)

### 8.1 Audit event schema (`remote_auth`)

Add one closed-set version-2 (`auditCapabilityVersion`) audit action
`remote_auth` in `internal/vault/audit.go`, keeping the exact non-secret column
set and hash preimage of `daemon_auth` (zero SQLite schema migration, zero
audit hash-version bump, 100% backward compatible for vaults that never use
remote MCP):

| Action | Result | `agent_id` | Other fields | When recorded |
| --- | --- | --- | --- | --- |
| `remote_auth` | `allowed` | Verified `agent_id` | Empty | New remote MCP session authenticated (valid enrolled cert + matching active token) |
| `remote_auth` | `denied_agent` | Known `agent_id` | Empty | Enrolled cert for known `agent_id` denied because agent is inactive/suspended, enrollment marked `revoked: true`, cert expired/revoked at credential-release boundary, or token rotated/revoked while session was open |
| `remote_auth` | `denied` | Empty (required) | Empty | Unattributed auth denial: unenrolled CA-signed cert, expired cert on open conn, missing/malformed Bearer token, wrong token, cross-agent token mismatch (cert A + token B), or spoofed proxy/identity header |

Risk classification (`internal/vault/risk.go`):
- `remote_auth / allowed` -> `ClassRoutine` / `SeverityInfo`
- `remote_auth / denied`, `remote_auth / denied_agent` -> `ClassExpectedDenial` / `SeverityLow` (does not pollute `broker_http` lookback or falsely suspend an unauthenticated victim)

Every admitted or denied MCP / capability operation continues using Tremelay's
existing audited actions (`capability_list`, `agent_capability`, `broker_http`,
`oauth_refresh`, `local_attest`, `ssh_userauth`, `totp_generate`) with their
existing risk/notification/containment rules (`denied_revoked` -> `replay` /
`high`, `denied_ssrf` -> `ssrf` / `critical`, etc.).

**Secret-free dataflow guarantee (Invariants 5 & 5A):**
- Audit rows, stderr diagnostics, HTTP error responses, and `http.Server.ErrorLog`
  (wired to a discarding/fixed-token logger) NEVER contain bearer tokens, token
  hashes, token generations, private keys, raw HTTP headers, `Authorization`
  headers, `Mcp-Session-Id`, client certificate bytes/subjects, request bodies,
  or response bodies.

### 8.2 Failure and audit ordering

1. **TLS handshake layer (`crypto/tls`):** Plaintext, TLS < 1.3, missing client
   cert, untrusted Client CA, invalid/expired cert at handshake, or global
   connection cap overflow are rejected at TCP/TLS before entering HTTP or
   SQLite. (Prevents unauthenticated network port scanners from exhausting
   SQLite audit write capacity.)
2. **HTTP admission & authentication layer:** Every request completing mTLS
   against the operator's Client CA undergoes exact header-size/count,
   header/path/method, enrollment, token, and session verification. Auth
   failures commit `remote_auth` BEFORE sending HTTP `400`/`401`/`403`.
3. **MCP admission & capability layer:** Malformed JSON, oversized `_meta`,
   unsupported protocol versions, unknown tools/handles, and busy rejections
   commit sparse `agent_capability` (or `local_attest` for recognized
   `invoke_capability`) denials BEFORE returning the JSON-RPC error.
4. **Two-phase credential operation durability + release-boundary check
   (Invariant 6A & ADR 0034):**
   `allowed` + rollback-witness finalize commit BEFORE any secret is copied,
   signed, or sent upstream; immediately prior to credential release,
   `releaseCheck` re-verifies leaf cert validity and live enrollment status
   alongside vault/grant/token/witness checks; `completed` (or
   `upstream_error`) + witness finalize commit BEFORE the HTTP response is
   written.
5. **Audit or witness failure precedence:** If any required audit commit or
   rollback-witness operation returns `ErrAudit`, `ErrCorrupt`, or
   `ErrWitness`:
   - No credential-backed action runs (or its result is withheld if `completed`
     fails).
   - Client receives fixed HTTP `503 Service Unavailable`.
   - The server immediately triggers `checkTerminal(err)`: stops accepting,
     cancels all in-flight contexts, closes all sessions and connections, joins
     handlers, stops alerts, calls `Session.Lock()` (zeroising DEK), and exits
     with status `1`.

### 8.3 Live revocation, in-flight operations, and session cleanup (RM-05)

| Transition while TLS connection & MCP session stay open | Effect on next request | Effect at credential-release boundary (in-flight) | Session / connection cleanup |
| --- | --- | --- | --- |
| **Agent token rotated or revoked** | `VerifyRemoteAgentToken` reloads vault, detects digest/gen mismatch -> `401 Unauthorized` + `remote_auth / denied_agent` | Pre-release checks (`requireAgentToken`, `attestStillBound`, `totpStillBound`, `checkExactNetwork`, `sshReleaseUnlocked`) abort before side effect; already-released external effect cannot be recalled and finishes audit | Session evicted, `MCPEndpoint` closed/joined, handles & `capSSHEpoch` wiped, `Connection: close` |
| **Enrollment removed or `revoked: true`** | Live registry reload detects removal/revocation -> `403 Forbidden` + `remote_auth` denial | `releaseCheck` re-verifies live registry immediately before signing/TOTP/HTTP injection/SSH sign and aborts before release; already-released external effect cannot be recalled | Session evicted and cleaned up, `Connection: close` |
| **Grant revoked or expired** | Vault reload adopts revocation / clock expiry -> tool returns `IsError` (`denied_revoked` / `denied_expired`), `replay`/`high` alert on revoked invoke | Pre-release recheck aborts before side effect; already-released external effect cannot be recalled | Session remains valid for other active grants of that agent (or closes if agent suspended) |
| **Client certificate expires** | Per-request `now.After(leaf.NotAfter)` fails -> `403 Forbidden` + `remote_auth / denied` | `releaseCheck` re-verifies `NotBefore <= now <= NotAfter` immediately before release and aborts before side effect; already-released external effect cannot be recalled | Session evicted and cleaned up, `Connection: close` |
| **Vault locked / rekeyed (`control_socket`, signal, idle/absolute timer, `change-passphrase`)** | Listener closed; racing request sees `ErrLocked` -> `503 Service Unavailable` | Root `connCtx` cancelled; in-flight handlers drained/joined up to `shutdown_timeout` before `Session.Lock()` | All sessions closed, handles & `capSSHEpoch` wiped, DEK zeroised, process exits (`0` normal / `1` fault) |
| **Rollback witness deleted / tampered / forked** | `s.begin()` returns `ErrWitness` BEFORE any credential operation -> `503 Service Unavailable` | Operation refused; no side effect released | Terminal fault: all sessions/conns closed, joined, DEK zeroised, exit `1` |

---

## 9. Affected trust boundaries and threat analysis

### 9.1 Trust boundary change

Adding `tremelay remote-mcp serve` moves agent communication across a **network
boundary** (Boundary 2 "Agent or workload" <-> Boundary 4 "Tremelay credential
broker"):

- **Local modes (unchanged):** Boundary 2 -> Boundary 4 is guarded by kernel
  OS identity (`SO_PEERCRED` / Windows pipe SID) + local filesystem ACLs +
  bearer token.
- **Remote mode (new, opt-in):** Boundary 2 -> Boundary 4 is guarded by
  operator-provisioned TLS 1.3 mTLS (pinned Client CA + leaf `cert_sha256`
  enrollment registry) + bound bearer token + private/firewalled network
  deployment.

What does **not** change: raw secrets never leave Boundary 4/5; human control
plane (Boundary 3) is never reachable over the network; every credential
operation remains explicitly grant-scoped, audited (Boundary 6), and
witness-protected (ADR 0034).

### 9.2 Threat analysis and residual limits

| Threat | Mitigation in ADR 0039 | Residual limit (documented in `THREAT_MODEL.md`) |
| --- | --- | --- |
| **Trusted CA or operator/admin compromise** | Operator pins dedicated `client_ca_file` (not WebPKI) and `enrollments.json` (`0400` broker-owned) | A compromised Client CA key + write access to `enrollments.json` + vault/token access (or host `root`) can enroll a rogue client. CA private keys MUST be kept offline outside the broker and agent hosts. |
| **Enrollment registry rollback** | Mandatory two-step compromise response: `tremelay agent token revoke`/`rotate` commits to the witnessed vault | `enrollments.json` is an external file outside the vault/witness hash chain; rolling back `enrollments.json` alone is not detected by ADR 0034's witness. Token revocation/rotation is therefore **mandatory** when responding to certificate compromise so an older registry cannot reinstate authority. |
| **Broker host compromise** | Dedicated non-root Linux account, `PR_SET_DUMPABLE=0`, `RLIMIT_CORE=0`, no `TREMELAY_PASSPHRASE`, `--max-unlock-time`, ADR 0034 witness | Host `root` or kernel compromise on the broker host defeats software-only DEK secrecy while unlocked (same ceiling as ADR 0033). |
| **Shared or copied client cert private key** | Two-factor requirement: private key alone cannot authenticate without that exact agent's vault bearer token; `cert_sha256` maps to one agent only | If an attacker compromises **both** an agent's client private key **and** its bearer token (e.g., full compromise of the agent host/container), the attacker can exercise that agent's active grants until revoked. They still cannot retrieve raw secrets, reach other agents' grants, or perform human admin actions. Never share one client keypair across multiple agents. |
| **Stolen bearer token / copied `Mcp-Session-Id` / copied handle** | Token is bound to `cert_sha256` -> `agent_id`; `Mcp-Session-Id` is bound to `(cert_sha256, agent_id, token_gen)`; handles are per-session | Defeated for any peer holding a different certificate or no certificate. |
| **Spoofed TLS/proxy headers** | mTLS terminated inside broker; explicit rejection of `X-Client-Cert`, `X-SSL-*`, `X-Forwarded-*`, `Forwarded`, `Client-Cert*`, `X-Remote-User`, `X-Tremelay-*` | Operators MUST NOT place TLS-terminating reverse proxies in front of `remote-mcp serve`. |
| **MITM / rogue broker server** | Client pins operator `ca_file` + expected DNS `server_name`, TLS 1.3 only, no `InsecureSkipVerify`, redirects refused | Requires operator to distribute the Server CA cert securely to agent hosts out-of-band. |
| **Slowloris / connection & session exhaustion / vault hold-open** | Accept-level `max_connections`, pre-auth handshake cap, exact `8192`-byte header cap, per-principal conn/session/in-flight/rate caps, strict TLS/read-header/read/write/idle/session timeouts, `--idle-timeout` not held by idle sockets, absolute `--max-unlock-time` | Network-layer SYN floods / L3 volumetric DDoS must be mitigated by host/network firewalling (private VLAN, WireGuard, nftables allowlist). |
| **Replay & external-operation ambiguity** | TLS 1.3 only, 0-RTT forbidden, TLS tickets disabled, SSE `EventStore` disabled, no automatic client retries | No global exactly-once guarantee; an interrupted POST after upstream dispatch or signature release cannot be recalled. An authorized (or fully compromised) client can intentionally repeat an allowed call (each audited). |
| **Vault rollback after revocation** | Full ADR 0034 rollback witness support (`--witness`); witness failure locks and exits `1` before any side effect | Same ADR 0034 ceiling: same-host `root` rolling back both vault and witness directory together requires an off-host witness (out of scope). |

---

## 10. Dependencies

**Zero new Go module dependencies are introduced.**

Verified against `go.mod` at `7f4078982302e7428553fba767b412289a67175f`:
- Standard library (`go 1.26.12`): `crypto/tls`, `crypto/x509`, `crypto/sha256`,
  `crypto/subtle`, `crypto/rand`, `net`, `net/http`, `encoding/json`,
  `encoding/hex`, `encoding/pem`, `context`, `sync`, `time`.
- Already-pinned direct dependencies:
  - `github.com/modelcontextprotocol/go-sdk v1.8.0` (existing MCP server/client
    SDK; `StreamableClientTransport` used in client tests/integration fixture)
  - `golang.org/x/sys v0.48.0` (existing Linux process/custody hardening from
    ADR 0033)
  - `golang.org/x/term v0.45.0` (existing no-echo passphrase prompt)

No new cryptographic primitives, OAuth/OIDC libraries, HTTP frameworks, or CA
libraries are added.

---

## 11. Locked contract clarifications (owner approved 2026-12-30)

1. **Single approved protocol revision (`2025-11-25`):** Locked to stateful
   Streamable HTTP (JSON responses only, `GET` -> `405`, `DELETE` supported,
   auto-fallback from `2026-07-28` `server/discover` `-32022`).
2. **Credential-release boundary enforcement:** Certificate expiry and live
   enrollment revocation are enforced both at HTTP admission AND immediately
   before credential release across all agent operations (`attestStillBound`,
   `totpStillBound`, `checkExactNetwork`, `sshReleaseUnlocked`).
3. **Exact HTTP header-size enforcement:** `http.Server.MaxHeaderBytes = 8192`
   (outer parser cap) PLUS exact handler-level `8192`-byte deterministic header
   section check (`8192` accepted, `8193` -> HTTP `431`, `> 12288` -> parser
   HTTP `431`, `32` headers accepted, `33` -> HTTP `431`).
4. **Enrollment registry rollback limitation & mandatory token revocation:**
   Documented in §6.2, §6.3, §9.2, `THREAT_MODEL.md`, and `docs/remote-mcp.md`;
   token revocation/rotation is required alongside registry revocation when
   responding to certificate compromise.
5. **Matching test server for `RM-01` & `RM-09` under Invariant 11:**
   Shipping `tremelay remote-mcp serve` runs across real Linux `ip netns` +
   `veth` + distinct non-root UIDs for `local_artifact_attest` and
   `totp_generate`, paired with a test-only synthetic TLS upstream fixture
   (never compiled into shipping `tremelay`) verifying end-to-end `http_broker`
   through the full remote mTLS Streamable HTTP stack.
6. **New version-2 audit action `remote_auth`, uniform `404` on unknown/foreign
   `Mcp-Session-Id`, non-wildcard `listen_addr`, HTTP/1.1-only ALPN, and
   disabled TLS resumption:** Locked as specified in §§4–8.

---

## 12. Locked acceptance contract and test map (RM-01 through RM-10)

All tests use runtime-generated synthetic keys, certificates, tokens, and
vaults exclusively (never live services or customer data).

| ID | Acceptance requirement | Phase B test(s) & package |
| --- | --- | --- |
| **RM-01** | Real client in an isolated network namespace/container uses mTLS + own agent token to initialize `2025-11-25` MCP and make authorized discovery/invocation; matching test server confirms permitted operation; off by default and existing `tremelay daemon` binds no TCP socket. | `cmd/tremelay/remote_mcp_linux_test.go`: `TestRemoteMCPRealNetNSIntegration` (sudo + Linux `ip netns` + `veth` + distinct non-root broker/agent UIDs + real `go-sdk v1.8.0` `StreamableClientTransport` against shipping `tremelay remote-mcp serve`) + `TestRemoteMCPHTTPBrokerMatchingUpstream` (synthetic TLS upstream confirming permitted credentialed request); `cmd/tremelay/remote_mcp_test.go`: `TestDaemonNeverBindsTCPByDefault` |
| **RM-02** | Reject plaintext, TLS without client cert, untrusted/expired client cert, invalid server cert, hostname mismatch, wrong agent token, valid cert belonging to a different agent, and unenrolled CA-signed cert; no bearer-only fallback. | `cmd/tremelay/remote_mcp_linux_test.go`: `TestRemoteMCPAuthAndTLSRejections` (all 9 rejection cases + TLS 1.2 downgrade + weak RSA-1024 / CA-as-leaf certs + no bearer-only config knob) |
| **RM-03** | Copied token or `Mcp-Session-Id` on another enrolled cert cannot authenticate, access prior session, invoke handle, or inherit authorization; reject spoofed client-cert/identity headers and caller-selected identity/grant/vault/clock; bind subsequent requests to `(cert_sha256, agent_id, token_gen, session)`. | `cmd/tremelay/remote_mcp_linux_test.go`: `TestRemoteMCPCrossClientHijackAndSpoofedHeaders` (copied token, copied `Mcp-Session-Id`, copied capability handle, every spoofed header class in §4.3, caller-injected identity/vault/clock JSON fields, mid-session token-gen binding); `internal/vault/mcpremote_test.go`: `TestRemoteMCPBoundIdentityAndHandles` |
| **RM-04** | TLS 1.3 minimum, 0-RTT early data forbidden, TLS resumption disabled (`SessionTicketsDisabled: true`), plaintext and replayed cross-client auth/session material rejected; no automatic retry on ambiguous operations; non-guarantees documented. | `cmd/tremelay/remote_mcp_linux_test.go`: `TestRemoteMCPTLS13ResumptionDisabledAndReplay` (verifies `tls.VersionTLS13`, `DidResume == false` across sequential connections with client session cache enabled, TLS 1.2 rejection, plaintext rejection, cross-client replay rejection, interrupted-POST ambiguity without retry) |
| **RM-05** | Revocation/rotation of agent token, enrollment, or grant, certificate expiry, vault lock, or witness failure denies the next invocation even on an open TLS keep-alive connection and open MCP session — including at the credential-release boundary; zero unauthorized side effects; defined in-flight & cleanup behavior. | `cmd/tremelay/remote_mcp_linux_test.go`: `TestRemoteMCPRevocationAndExpiryOnLiveConnection` (live keep-alive TLS + open MCP session across token rotate, token revoke, enrollment `revoked: true` + removal, grant revoke, client cert expiry via controlled clock, `control_socket` `LOCK`, rollback witness tamper/delete); `internal/vault/mcpremote_test.go`: `TestRemoteMCPReleaseBoundaryCertRevocationAndExpiry` (mid-operation cert expiry & enrollment revocation right before signing/TOTP/HTTP injection withholds credential release) |
| **RM-06** | No human unlock, credential admin, audit export, raw secret retrieval, arbitrary HTTP proxy, SSH forwarding, or unsupported protocol endpoint reachable; local peer-UID/SID checks unchanged; unknown paths, methods, protocol versions, and tools denied. | `cmd/tremelay/remote_mcp_linux_test.go`: `TestRemoteMCPClosedSurfaceProbes` (unknown paths `/`, `/mcp/`, `/admin`, `/lock`, `/health`, `/debug/pprof`, `/.well-known/*`; methods `GET`->405, `PUT`, `PATCH`, `OPTIONS`, `CONNECT`, `TRACE`; protocol versions `2024-11-05`, `2025-03-26`, `2025-06-18`, `2026-07-28` non-discover; tools `request_capability`, `get_secret`, `credential_get`, `vault_unlock`; methods `resources/list`, `prompts/list`, `sampling/createMessage`) |
| **RM-07** | Explicit bind address and operator TLS config required (missing/insecure fails startup); exact bounds and `N+1` tests for request size, exact header size (`8192` vs `8193` and `> 12288`), header count (`32` vs `33`), metadata size, session count, connection count, per-principal concurrency/rate, handshake/read/write/idle deadlines, and absolute unlock lifetime; slow/malformed clients cannot hold vault unlocked or starve others. | `cmd/tremelay/remote_mcp_test.go`: `TestRemoteMCPConfigValidation`; `cmd/tremelay/remote_mcp_linux_test.go`: `TestRemoteMCPCustodyStartupRefusals` + `TestRemoteMCPExactBoundsAndSlowClients` (`131072` vs `131073` body, `8192` vs `8193` & `> 12288` headers, `32` vs `33` header count, `4096` vs `4097` `_meta`, `max_sessions` vs `+1`, `max_sessions_per_principal` vs `+1`, `max_connections` vs `+1`, `max_conns_per_principal` vs `+1`, `max_inflight_per_principal` vs `+1`, rate burst `N` vs `N+1`, slow TLS/header/body/writer deadlines, idle keep-alive does NOT defeat `--idle-timeout`, continuous traffic does NOT defeat `--max-unlock-time`, healthy principal unaffected by misbehaving principal) |
| **RM-08** | Audit auth attempts and every admitted/denied credential operation with non-secret fields; never log token, private key, headers, sensitive body, or full responses; test synthetic sentinels, audit/witness failure, denied ops, chain integrity, and no action on failed admission. | `internal/vault/mcpremote_test.go`: `TestRemoteAuthAuditShapeAndVerify`; `cmd/tremelay/remote_mcp_linux_test.go`: `TestRemoteMCPAuditOrderingAndNoSecretLeak` (high-entropy sentinels absent from audit DB, witness, stdout, stderr, and error responses; injected audit/witness failure withholds operation and triggers terminal lock) |
| **RM-09** | Real supported MCP client, >= 2 client identities, certificate mismatch, revocation, interrupted requests, and shutdown in isolated integration environment using synthetic credentials; operational documentation complete. | `cmd/tremelay/remote_mcp_linux_test.go`: `TestRemoteMCPRealNetNSIntegration` (2 non-root agent identities `agent-a` & `agent-b` in separate `ip netns`, real `go-sdk v1.8.0` `mcp.Client` + `StreamableClientTransport` with default auto-fallback and explicit `2025-11-25`, cross-cert mismatch, live revocation, mid-flight client disconnect/cancel, clean `control_socket` `LOCK` + `SIGTERM` shutdown, verified audit chain); `docs/remote-mcp.md` |
| **RM-10** | Local stdio, local daemon, local isolated socket, audit/restore, and token-custody regression tests pass; unsupported platforms fail closed; `ARCHITECTURE.md` and `THREAT_MODEL.md` updated. | `cmd/tremelay/remote_mcp_other_test.go`: `TestRemoteMCPFailsClosedOnUnsupportedPlatforms` (runs on `windows-latest` and `macos-latest` CI verifying refusal before passphrase/config/socket); full existing CI matrix (`ci.yml`, `test-linux.yml`, `test-windows.yml`); updates to `ARCHITECTURE.md` and `THREAT_MODEL.md` |

---

## 13. Alternatives considered

1. **Expose `tremelay daemon`'s `TREMELAY/1` line handshake over TCP + TLS:**
   Rejected (explicitly forbidden by Issue #61 and work order). Keeps local
   daemon boundary strictly local-only and avoids inventing a custom remote
   framing protocol instead of standard MCP Streamable HTTP.
2. **Use `2026-07-28` stateless Streamable HTTP:** Rejected after verifying
   `go-sdk v1.8.0`. Stateless mode removes `Mcp-Session-Id` and cannot preserve
   Tremelay's session-scoped capability handles (`AgentCapability`) or SSH
   stream epochs (`capSSHEpoch`).
3. **Mount `mcp.NewStreamableHTTPHandler` directly:** Rejected after code audit
   of `go-sdk v1.8.0/mcp/streamable.go` (§3.2): input-reflecting errors,
   unbounded session map, duplicate-key-collapsing JSON codec, unbounded call
   queue, missing per-request cert-expiry/enrollment/token-gen checks, and
   enabled `GET` SSE.
4. **Match client identity by X.509 Subject CN or SAN instead of leaf DER
   SHA-256 fingerprint:** Rejected. CN/SAN matching introduces normalization
   ambiguity and makes revoking one issued certificate without revoking the
   principal or running OCSP/CRL infrastructure brittle.
5. **Allow TLS-terminating reverse proxies via `X-Forwarded-Client-Cert` /
   `Client-Cert`:** Rejected. Moves mTLS verification outside Tremelay's trusted
   boundary and introduces classic proxy-header spoofing risks.
6. **Allow HTTP/2 or TLS session resumption:** Rejected. HTTP/2 widens DoS
   surface (rapid reset, multiplexing) with no benefit for single-in-flight
   MCP sessions; disabling TLS tickets guarantees fresh proof-of-possession and
   cert validation on every new TCP connection.
7. **Support Windows/macOS remote broker in the first slice:** Rejected.
   Without ADR 0033-equivalent OS identity isolation on Windows/macOS, remote
   broker custody would weaken process/file isolation; non-Linux platforms fail
   closed until independently designed and verified.

---

## 14. Explicit exclusions

Out of scope for Issue #61 and explicitly excluded from Phase B:

- Unauthenticated listeners or bearer-only authentication fallback
- Public default binding (`0.0.0.0`, `::`, empty host) or Internet-wide discovery
- Arbitrary HTTP proxying or raw TCP SSH-agent forwarding
- Remote human administration, remote unlock, remote `LOCK`, or remote audit export
- Automatic public certificate enrollment (ACME/SCEP/EST), SSO/OIDC/OAuth login,
  or managed CA services
- Cross-organization or multi-human access
- Any change to existing local stdio, local desktop daemon, or local Linux
  isolated socket transport security models
- Any guarantee of global exactly-once execution across network partitions
