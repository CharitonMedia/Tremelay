# ADR 0038: Database session brokering (`db_query`, PostgreSQL read-only)

Status: Accepted (contract locked with owner clarifications, 2026-12-30; Phase B implementation)

Issue: [#57](https://github.com/CharitonMedia/Tremelay/issues/57)

Base `main` SHA verified for this design: `7f4078982302e7428553fba767b412289a67175f` (PR #175 `feat(rotation)` / PR #176 `feat(oauth)`; ADR `0038` is the next unused number after `0037-provider-assisted-rotation.md`, with zero open PRs reserving `0038` at drafting time).

## 1. Context and problem

`VISION.md` lists `database` credentials and database/session brokering as an intended Tremelay mechanism, and `internal/vault/vault.go` already includes `"database"` in `credentialTypes`. No grant operation or broker currently executes a database operation while keeping database credentials inside the broker (Issue #57).

Exposing a database connection, DSN, TCP tunnel, or arbitrary SQL console to an autonomous agent would violate Tremelay's security model (`SECURITY_INVARIANTS.md` Invariants 1, 2, 3, 11, and 12; `THREAT_MODEL.md`): a prompt-injected or compromised agent could exfiltrate tables, probe system catalogs, pivot to internal networks, trigger server-side side effects, or extract the database password.

This ADR proposes the smallest coherent, fail-closed vertical slice:

- One new closed-set grant operation: **`db_query`** (`OpDBQuery`) on **`database`** (`CredTypeDatabase`) credentials.
- **PostgreSQL only** (`engine: "postgres"`).
- **One human-defined PostgreSQL destination per credential**, with mandatory TLS (`verify-full`) and strict DNS/IP pinning.
- **Exact grant for one named, immutable statement revision**, parameterized via typed driver binding only (`$1..$N`), returning only a **fixed allowlist of typed result columns**.
- **No pooled session in v1**: one fresh TLS connection per authorized invocation, unconditionally closed on completion, error, limit breach, cancellation, or shutdown.
- **Disabled by default**: no database capability exists until the human control plane explicitly creates a `database` credential with approved statement definitions and issues an exact `db_query` grant.

### Explicit exclusions (require separate ADR and approval)

Other database engines (MySQL, SQLite, MSSQL, Oracle, etc.); arbitrary SQL or caller-supplied SQL fragments/identifiers; transaction or session handoff; connection pooling; writes (`INSERT`/`UPDATE`/`DELETE`/`MERGE`), DDL, stored-procedure `CALL`, replication, administrative privileges; database password rotation; generic SQL regex/AST filtering; and off-host MCP transport changes.

## 2. Verified codebase and CI baseline (`7f4078982302e7428553fba767b412289a67175f`)

Every file path, type, constant, and CI job referenced in this ADR was verified directly against `main` at `7f4078982302e7428553fba767b412289a67175f`:

| Component | Verified file(s) | Current facts at `7f40789` |
| --- | --- | --- |
| Toolchain & modules | `go.mod`, `.github/workflows/ci.yml`, `test-linux.yml`, `test-windows.yml`, `Makefile` | Go `1.26.12` (`GOTOOLCHAIN=go1.26.12`); direct deps: `filippo.io/edwards25519 v1.2.0`, `github.com/modelcontextprotocol/go-sdk v1.8.0`, `github.com/pquerna/otp v1.5.0`, `golang.org/x/crypto v0.56.0`, `golang.org/x/sys v0.48.0`, `golang.org/x/term v0.45.0`, `modernc.org/sqlite v1.60.1`. CI runs `test` (`ubuntu-latest`, `windows-latest`, `macos-latest`), `race` (`ubuntu-latest`), `vuln` (`govulncheck ./...`), `candidate` (`make candidate`), `ponytail` (`scripts/verify_ponytail.py`), Linux real-isolation tests, and Windows named-client/daemon tests. |
| Vault & credential custody | `internal/vault/vault.go`, `internal/vault/store.go`, `internal/vault/redact.go` | `credentialTypes` already contains `"database"`. `Session` seals `document{Credentials, Agents, Grants, Detection, HealthPolicy, AuditBase, WitnessRequired}` with AES-256-GCM under the DEK; `commitBatchWrap` commits document + audit atomically with SQLite `synchronous=FULL` + `vaultWriteMu`; `Session.redactor` tracks per-credential slots (`SetSlot`/`RetainSlots`/`Wipe`). |
| Rollback witness | `internal/vault/witness.go`, `witness_unix.go`, `witness_windows.go` | ADR 0034 Prepare/Commit/Finalize under exclusive cross-process `witnessLock` (`Session.mu -> witnessLock -> vaultWriteMu -> SQLite BEGIN IMMEDIATE`); `adoptWithWitnessLocked` runs at every `Session.begin()`. |
| Agents, grants & token binding | `internal/vault/grant.go`, `internal/vault/grant_create_input.go`, `internal/vault/logic_test.go` | 7 operations in `grantOperations`: `http_request`, `sign`, `http_broker`, `oauth_broker`, `local_artifact_attest`, `ssh_userauth`, `totp_generate`. `agentBinder.bound` enforces live `requireAgentToken` on every call. `TestNoGetSecretMethod` pins `AgentPrincipal`'s exact method count (`9`) and request/response structs and verifies `*Session` exports none of them. |
| Destination controls & redaction | `internal/vault/policy.go`, `internal/vault/broker.go`, `internal/vault/httpbroker.go` | `ipv4Special`, `ipv6Global`, `ipv6Special`, `isPublicIP`, `specialDestination`, `dnsNameOK`, `lookupBroker`, `pinnedTransportDial`, `AbuseDecision`/`SetAbuseGuard`; `credentialForms`, `shiftedBase64`, `containsAnyForm` for multi-spelling literal leak detection. |
| Audit & risk classification | `internal/vault/audit.go`, `internal/vault/risk.go`, `internal/vault/archive.go` | Audit hash versions `1..5` (`auditVersion=1`, `auditCapabilityVersion=2`, `auditNoticeVersion=3`, `auditHealthVersion=4`, `auditGrantDenialVersion=5`). SQLite `audit` table has additive `migrateAudit` and read-only `legacyAudit` projection (`store.go`, `legacy_columns_test.go`). No `statement_id` column exists yet. |
| AgentCapability TLV v1 | `internal/vault/agentcap.go`, `internal/vault/agentcap_network.go` | `AgentCapVersion = 1`, `MaxAgentCapMessage = 66048` (`64 KiB + 512`), `maxCapFields = 8`, `maxAgentCapEntries = 64`. Field IDs `1..15` used, `16..19` retired, `20` SSH, `21..28` HTTP/OAuth, `29..30` TOTP. Next free IDs start at `31`. |
| Local MCP & daemon | `internal/vault/mcp.go`, `internal/vault/mcpjson.go`, `internal/vault/mcpstdio.go`, `cmd/tremelay/daemon.go`, `cmd/tremelay/isolated.go` | `MCPEndpoint` serves `2026-07-28`, `2025-11-25`, `2025-06-18` (including `tremelay daemon` desktop and Linux isolated modes). `maxMCPFrame = 128 KiB`, `mcpEnvelopeRoom = 2 KiB`, `mcpJSONDepth = 8`, `mcpJSONKeys = 32`. `mcpjson.go` currently rejects JSON arrays (`[...]`) and negative numbers (`-`). |

### Implementation details affecting the proposed contract

Inspection of `7f4078982302e7428553fba767b412289a67175f` identified five concrete design constraints that must be locked before Phase B:

1. **Audit schema extension for opaque `statement_id` (DB-08):** Existing audit versions `1..5` have no `statement_id` column, and Tremelay never writes human-typed free text into plaintext SQLite audit rows (ADR 0004). Satisfying DB-08 requires adding a vault-validated **opaque 32-char lowercase hex `statement_id`**, an additive SQLite column `audit.statement_id TEXT NOT NULL DEFAULT ''`, and **audit hash version 6** (`auditDBQueryVersion = 6`, `eventHashV6`) with tested migration, read-only legacy verification, archive compatibility, and fail-closed downgrade refusal (Section 8).
2. **Strict MCP JSON parser (`mcpjson.go`) & signed integers (DB-01, DB-03):** `mcpjson.go` intentionally rejects JSON arrays (`[...]`) to block JSON-RPC batching and currently rejects `-` (negative integers). Passing query parameters as a JSON **object** `"params": { "<name>": <value> }` preserves complete array/batch refusal while extending `parseJV`/`parseNumber` strictly for signed `int64` (`math.MinInt64..math.MaxInt64`, still rejecting floats `.`/`e`/`E` and keeping JSON-RPC `correlationID` strictly non-negative `0..2^53-1`).
3. **MCP double-serialization frame budget (DB-06):** `toolValue` in `internal/vault/mcp.go` writes every tool result twice inside one `128 KiB` frame (`Content[0].Text` as an escaped JSON string and `StructuredContent` as structured JSON). Therefore the total projected result cap is `32 KiB` (`32,768` bytes) **and** a `dbResultFits` check verifies the exact encoded MCP frame fits `maxMCPFrame - mcpEnvelopeRoom` (`126 KiB`) before committing `completed`, failing closed (`ErrDBLimit`) on overflow.
4. **`pgconn.ParseConfig` environment/file ingestion (`jackc/pgx/v5 v5.11.0`):** Direct inspection of `pgconn/config.go` at `v5.11.0` shows `ParseConfig`/`ParseConfigWithOptions` unconditionally reads `PG*` environment variables (`PGHOST`, `PGSERVICE`, `PGSERVICEFILE`, `PGPASSFILE`, `PGSSLMODE`, `PGOPTIONS`, etc.) before returning `*pgconn.Config`. Phase B eliminates unauthorized environment and configuration-file ingestion **without** unsafe process-wide `os.Setenv`/`os.Unsetenv` mutation: `PGSERVICE` and `PGSERVICEFILE` in the process environment fail closed before `ParseConfig` is ever invoked (zero service-file read), all remaining 22 `PG*` keys are shadowed by a fixed static baseline string (`sslmode=disable`, non-empty placeholder `user`/`password` so `.pgpass` and `ssl*` files are never read), and every field of the returned `*pgconn.Config` (including `RuntimeParams`, `TLSConfig`, `Fallbacks=nil`, `LookupFunc`, `DialFunc`) is replaced wholesale before dialing. Verified against `govulncheck` (0 vulnerabilities in `pgx/v5 v5.11.0` and `golang.org/x/text v0.41.0`).
5. **Backward compatibility with existing opaque `database` credentials:** Existing vaults may already store opaque non-JSON secrets with `type = "database"`. `Put`, `Replace`, `Get`, `List`, `Unlock`, and `reloadLocked` MUST continue accepting arbitrary opaque `database` credentials without migration; ADR 0038 JSON parsing is enforced strictly when issuing, authorizing, discovering, or invoking `db_query` grants.
6. **Private-network DNS names under DB-05 vs ADR 0006:** ADR 0006's `specialUseName` denies `.internal`, `.local`, and `.localdomain` globally because `http_broker` is public-internet-only. Under DB-05, `http_request`/`http_broker`/`oauth_broker` remain unchanged, while `db_query` keeps `.internal`/`.local`/`.localdomain` denied by default (when `allowed_cidrs` is empty) and allows them **only** when the human explicitly configures `allowed_cidrs` and every resolved IP falls inside those private CIDRs. `localhost`, `.localhost`, `.arpa`, `.onion`, `.invalid`, IP literals, obfuscated IPs, loopback IPs, and link-local/metadata IPs remain unconditionally denied in operational configuration.

## 3. Trust boundaries and threat analysis

This design touches all eight trust boundaries defined in `THREAT_MODEL.md`:

| Trust boundary | Role in `db_query` | Threats & controls |
| --- | --- | --- |
| 1. Human administrator | Authors `database` credential JSON (destination, TLS trust, role, password, private CIDR allowlist, immutable statement definitions) and issues exact `db_query` grants; provisions least-privilege PostgreSQL role and object grants. | Misconfigured role privileges or over-broad SQL/columns expand blast radius. Controlled via mandatory `verify-full` TLS, non-superuser startup check (`is_superuser == "off"`), read-only transaction enforcement, and documented role-provisioning requirements (Section 5). |
| 2. Agent / workload (adversarial) | Receives opaque handle + discovery schema (statement ID, rev, param schema, column allowlist). Supplies handle + typed parameter values only. | Prompt-injected SQL injection, identifier smuggling, parameter stuffing, handle probing, cross-agent replay, DSN/host override, secret extraction. Controlled by zero caller SQL/DSN/host input, strict parameter schema validation, Extended Query Protocol binding, exact handle/grant/token pinning, and fail-closed errors. |
| 3. Tremelay control plane | Validates credential JSON, CA PEM, CIDR allowlists, statement schemas, and grant invariants at `IssueGrant` and on every `Unlock`/`reloadLocked` (while keeping opaque non-`db_query` `database` credentials compatible). | Tampered vault documents, silent privilege widening, unapproved SQL/destination/role edits without rev bump or new grant. Controlled by strict JSON decode (no unknown fields/duplicate keys), `DBBindingDigest` SHA-256 pinning of destination+role+TLS+CIDRs+limits+statement on grants, and `credGen` pinning on handles. |
| 4. Tremelay credential broker | Enforces authz, concurrency caps, DNS resolution + IP pinning, TLS `verify-full`, non-pooled connection, read-only tx, timeouts, projection, redaction, and cleanup. | DNS rebinding, SSRF to loopback/metadata/private nets, proxy/env hijacking, slowloris/OOM from rogue server, secret reflection, race on revocation/lock. Controlled by single DNS lookup + pinned `DialFunc`, disabled `LookupFunc`, `MaxProtocolMessageBodyLen`, `statement_timeout`, bounded streaming reader, literal redaction/withholding, and post-I/O recheck. |
| 5. Encrypted credential store | Seals `database` credential JSON (password, host, port, DB, role, CA, CIDRs, SQL statements) and grants under vault DEK. | Plaintext leakage of password, SQL, DSN, or host into SQLite metadata or logs. Controlled by storing entire DB config inside AEAD-encrypted `document.Credentials`; `Session.redactor` slot registers password and full JSON payload. |
| 6. Audit subsystem & rollback witness (ADR 0034) | Records hash-chained v6 `db_query` rows with opaque `statement_id`; coordinates Prepare/Commit/Finalize witness on every commit. | Unaudited DB execution, suppressed completion audit, rollback reinstating revoked grants/tokens. Controlled by durable `allowed` + witness finalization **before** dialing DB and durable `completed` + witness finalization **before** releasing rows. |
| 7. Detection & notification (ADR 0007/0028/0032) | Classifies `db_query` denials and delivers secret-free owner alerts. | Revoked-grant replay, SSRF attempts, abuse-hook vetoes, secret leakage into alerts. Controlled by fixed risk classifications and zero raw params/SQL/rows/passwords in audit or notice payloads. |
| 8. External PostgreSQL destination | Treated as trusted for read-only data integrity of human-approved objects, **untrusted** for wire-protocol DoS, TLS spoofing, unsolicited notices, error reflection, or unexpected columns. | Rogue server sending huge frames, stalling, echoing password in errors/rows, or claiming wrong cert. Controlled by `verify-full`, `MaxProtocolMessageBodyLen`, client+server timeouts, discarding `OnNotice`/`OnNotification`/raw `PgError`, strict column allowlist, and password-form withholding. |

### Documented security limits (read-only SQL is not a complete sandbox)

1. **Database-layer trust boundary (DB-04):** PostgreSQL `BEGIN TRANSACTION READ ONLY` and `default_transaction_read_only = on` prevent data-modifying statements (`INSERT`, `UPDATE`, `DELETE`, `CREATE`, `ALTER`, `DROP`, `TRUNCATE`, `COPY ... TO/FROM` on tables) inside the transaction. They do **not** alone neutralize:
   - `SECURITY DEFINER` functions or extensions (`dblink`, `postgres_fdw`, `plpythonu`, etc.) callable by the role that perform side effects or outbound connections;
   - privileged catalog/filesystem functions (`pg_read_file`, `pg_ls_dir`, `pg_stat_file`, `lo_import`/`lo_export`) or predefined role memberships (`pg_read_all_data`, `pg_read_all_settings`, `pg_read_server_files`, `pg_execute_server_program`, `pg_monitor`, `pg_stat_scan_tables`);
   - role switching (`SET ROLE` / `SET SESSION AUTHORIZATION`) if the login role holds membership in any broader role;
   - temporary object creation (`CREATE TEMP TABLE` / `pg_temp` function/view shadowing via `search_path`) if `TEMP` privilege remains granted to `PUBLIC` or the role;
   - resource exhaustion (expensive joins, recursive CTEs, `pg_sleep`, `generate_series`) — bounded only by `statement_timeout`, `lock_timeout`, client deadline, and concurrency caps;
   - advisory locks (`pg_advisory_lock`) or sequence reads if exposed in a human-approved query.
   Operators MUST provision a dedicated `NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS LOGIN` role with zero parent/predefined role memberships, `REVOKE ALL ON DATABASE ... FROM PUBLIC`, `REVOKE TEMP ON DATABASE ... FROM PUBLIC`, `REVOKE CREATE, USAGE ON SCHEMA public FROM PUBLIC`, explicit `CONNECT` + `USAGE` on target schema(s) + column-level `SELECT` on approved relations only, and explicit `EXECUTE` revocation on untrusted/`SECURITY DEFINER` functions.
2. **Malicious database / covert-channel residual (DB-07):** Literal password-form scanning and withholding prevent accidental reflection of the password in recognized encodings (raw, percent-escaped, base64/shifted-base64, hex, JSON-escaped) across result cells and serialized MCP output. An authorized malicious PostgreSQL server can intentionally encode, split, or transform the password—or return sensitive data from tables the role can read—in ways literal scanning cannot detect. Only human-trusted destinations, human-reviewed queries, and fixed column projections are supported.
3. **Non-recallable server-side execution (DB-09):** Vault lock, grant revocation, cancellation, timeout, or process shutdown prevents new invocations, closes the TCP connection, sends a best-effort PostgreSQL `CancelRequest` when feasible, and withholds unreleased results, but cannot undo work the database server already executed. Ambiguous completion never triggers automatic retry.

## 4. Credential, statement, and grant schemas

### 4.1 Encrypted `database` credential payload (`type = "database"`)

Stored inside `credential.Secret` (AEAD-encrypted under the vault DEK), strict UTF-8 JSON bounded to `128 KiB` (`MaxDBCredBytes`), decoded with duplicate-key, unknown-field, and trailing-data refusal:

```json
{
  "version": 1,
  "engine": "postgres",
  "host": "orders-ro.db.example.com",
  "port": 5432,
  "database": "orders",
  "role": "tremelay_orders_ro",
  "password": "<synthetic-high-entropy-password>",
  "tls": {
    "mode": "verify-full",
    "ca_pem": "-----BEGIN CERTIFICATE-----\n...\n-----END CERTIFICATE-----\n"
  },
  "auth_mode": "scram-sha-256",
  "allowed_cidrs": ["10.24.0.0/16"],
  "limits": {
    "max_rows": 100,
    "max_field_bytes": 4096,
    "max_total_bytes": 32768,
    "statement_timeout_ms": 5000,
    "max_concurrency": 4
  },
  "statements": [
    {
      "statement_id": "a1b2c3d4e5f60718293a4b5c6d7e8f90",
      "name": "list_open_orders",
      "rev": 1,
      "sql": "SELECT order_id, status, amount_cents, created_at FROM app.orders WHERE customer_id = $1 AND status = $2 ORDER BY order_id ASC LIMIT 100",
      "params": [
        {"name": "customer_id", "type": "int64", "nullable": false},
        {"name": "status", "type": "text", "nullable": false, "max_bytes": 32}
      ],
      "columns": [
        {"name": "order_id", "type": "int64", "nullable": false},
        {"name": "status", "type": "text", "nullable": false, "max_bytes": 32},
        {"name": "amount_cents", "type": "int64", "nullable": false},
        {"name": "created_at", "type": "timestamptz", "nullable": false}
      ]
    }
  ]
}
```

#### Field validation rules (enforced at `Put`/`Replace` for `db_query` readiness, at `IssueGrant`, and at `Unlock`/`reloadLocked` for stored grants):

- `version`: MUST be `1`.
- `engine`: MUST be `"postgres"`.
- `host`: canonical lowercase DNS hostname (`1..253` bytes, `>= 2` labels, RFC 1123 lowercase `[a-z0-9-]`, no trailing dot, no IP literal, no obfuscated IP, no control bytes, no port/userinfo/path).
  - Unconditionally refused: `localhost`, `.localhost`, `.arpa`, `.onion`, `.invalid`, `.test` (except in unexported test-only fixture seams; see Section 10).
  - `.internal`, `.local`, `.localdomain`: refused when `allowed_cidrs` is empty; permitted only when `allowed_cidrs` is explicitly configured and non-empty.
- `port`: integer `1..65535`.
- `database`, `role`: `1..63` printable ASCII bytes (`0x21..0x7e`, no whitespace/control/NUL).
- `password`: `1..4096` printable ASCII bytes (`0x21..0x7e`, no control/NUL/CR/LF). Registered in `Session.redactor.SetSlot(credID, rawJSON, password)` on `Put`, `Replace`, `Unlock`, `UnlockWithWitness`, and `reloadLocked` (retiring old copies on `Replace` or lock).
- `tls`: required object.
  - `mode`: MUST be `"verify-full"` (any other mode—`disable`, `allow`, `prefer`, `require`, `verify-ca`—fails closed).
  - `ca_pem`: optional PEM bundle (`<= 64 KiB`); when present, MUST parse as one or more valid X.509 certificates (`x509.CertPool.AppendCertsFromPEM` succeeds with zero garbage/non-cert blocks) and replaces system roots for this credential. When omitted, system root CAs are used.
- `auth_mode`: optional, closed set `""` (defaults to `"scram-sha-256"`) or `"scram-sha-256"`. Plaintext `password` and `md5` auth are refused (`RequireAuth = "scram-sha-256"`, `ChannelBinding = "prefer"`).
- `allowed_cidrs`: optional array of `0..16` canonical CIDR strings (`netip.ParsePrefix`, normalized with host bits zeroed, no duplicates). Every prefix MUST lie strictly inside RFC 1918 (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), RFC 6598 (`100.64.0.0/10`), or RFC 4193 (`fc00::/7`). Any prefix overlapping loopback (`127.0.0.0/8`, `::1/128`), link-local/metadata (`169.254.0.0/16`, `fe80::/10`), unspecified (`0.0.0.0/8`, `::/128`), multicast, documentation, benchmarking, or global `0.0.0.0/0`/`::/0` fails closed.
- `limits`: optional object; any omitted field uses the default; any value `<= 0` or exceeding the global hard ceiling fails closed (Section 7).
- `statements`: required array of `1..32` entries:
  - `statement_id`: required exact 32-char lowercase hex (`safeID`, unique within the credential).
  - `name`: required `^[a-z][a-z0-9_-]{0,63}$` (unique per `(name, rev)` within the credential).
  - `rev`: required integer `>= 1`.
  - `sql`: required valid UTF-8, `1..16384` bytes, non-empty after trim, no NUL byte. Never returned to agents, audit, logs, or errors.
  - `params`: required array (`0..16`, may be `[]`) of `{name, type, nullable, max_bytes}`:
    - `name`: `^[a-z][a-z0-9_]{0,63}$`, unique within `params`.
    - `type`: closed set (`text`, `int64`, `bool`, `uuid`, `date`, `timestamptz`, `numeric`, `bytea`).
    - `nullable`: boolean.
    - `max_bytes`: optional for `text`/`bytea` (`1..4096`, default `1024`); forbidden (`0`/omitted) on fixed-width types (`int64`, `bool`, `uuid`, `date`, `timestamptz`) and bounded (`1..64`, default `64`) on `numeric`.
  - `columns`: required non-empty array (`1..32`) of `{name, type, nullable, max_bytes}` with the same closed type set, unique column `name` (`^[a-zA-Z_][a-zA-Z0-9_]{0,62}$`), and `max_bytes` capped at `min(cred.limits.max_field_bytes, 4096)`.

### 4.2 Grant shape (`operation = "db_query"`)

`OpDBQuery = "db_query"` is added to `grantOperations`.

- Issuing `db_query` requires:
  - Exact credential ID (`--credential`), never `--class`.
  - `db_query` as the sole operation on the grant.
  - Referenced credential has `Type == "database"`, `Lifecycle.State == StateActive`, and parses strictly under Section 4.1.
  - Canonical `Resource`: `"db:<statement_name>@<rev>"` (e.g., `"db:list_open_orders@1"`, `<= 256` bytes, no `*`), matching an existing statement `(name, rev)` in the credential.
  - New fields on `grantRecord`, `Grant`, and `Capability` (required for `db_query`, forbidden on every other operation, validated at `IssueGrant` and `Unlock`):
    - `DBStatementID string` (`json:"db_statement_id,omitempty"`): exact 32-char lowercase hex copied from the referenced statement.
    - `DBStatementRev uint64` (`json:"db_statement_rev,omitempty"`): positive integer revision copied from the referenced statement.
    - `DBBindingDigest string` (`json:"db_binding_digest,omitempty"`): 64-char lowercase hex SHA-256 over the canonical JSON of the full security-relevant binding tuple: destination & identity (`engine`, `host`, `port`, `database`, `role`), TLS trust (`tls.mode`, normalized `tls.ca_pem`), `auth_mode`, sorted canonical `allowed_cidrs`, resolved effective `limits`, and immutable statement (`statement_id`, `name`, `rev`, `sql`, `params`, `columns`). Only `password` is excluded so password-only rotation does not require re-issuing grants, while **any** change to destination, role, TLS trust, CIDRs, limits, or statement invalidates existing grants.
  - SSH (`SSHUsername`, `SSHHostKey`), HTTP (`HTTPMethods`, `HTTPInject`, `HTTPInjectName`), and `KeyID` fields MUST be empty.
- **Immutability and destination-binding enforcement:** If the human replaces the `database` credential (`credential replace`):
  - `c.Gen` increments, immediately invalidating all live `AgentCapability` handles (`credGen` mismatch -> `denied_credential` before DB dial).
  - If **any** of `host`, `port`, `database`, `role`, `tls.mode`, `tls.ca_pem`, `auth_mode`, `allowed_cidrs`, `limits`, `statement_id`, `name`, `rev`, `sql`, `params`, or `columns` changed, `DBBindingDigest` mismatches -> fail closed (`denied_scope` / `ErrDeniedScope`, and discovery marks the grant `revoked`) before any DNS lookup or DB dial. Existing grant authority never silently transfers to another destination, database identity, role, trust root, or statement.
  - If the human bumped `rev` to `2`, the `rev=1` grant fails closed (`denied_scope`) until a new grant is explicitly issued for `rev=2`.
  - Existing opaque `type = "database"` credentials (non-JSON secrets stored prior to ADR 0038 or used outside `db_query`) remain 100% compatible with `Put`, `Replace`, `Get`, `List`, `Unlock`, and `reloadLocked`; they simply cannot be granted or invoked for `db_query`.
- **CLI surface (human control plane only, no agent CLI):**
  - `tremelay credential put --path PATH --label LABEL --type database --secret-file cred.json` (reuses existing command).
  - `tremelay grant create --path PATH --agent ID --credential ID --operation db_query --resource db:list_open_orders@1 --expires RFC3339` (resolves `(name, rev)` directly from `--resource` and the encrypted credential, auto-populating `DBStatementID`, `DBStatementRev`, and `DBBindingDigest` — zero extra required flags, zero SQL on the command line!).
  - `tremelay capability authorize --path PATH --agent ID --credential ID --operation db_query --resource db:list_open_orders@1` screens credential validity, statement existence, revision, and digest without connecting to PostgreSQL.

## 5. Statement, parameter, execution, and projection model

### 5.1 Parameter binding (DB-03)

- Agents supply parameters by declared name in a strict map (`DBQueryRequest.Params` / MCP `arguments.params`).
- Broker checks **before any DNS lookup or DB dial**:
  1. `len(provided) == len(stmt.Params)` (no missing, no extra, no unknown names).
  2. Duplicate keys rejected by `mcpjson.go` (`parseObject`).
  3. Each value matches the declared `type`, `nullable`, and `max_bytes`:
     - `text`: UTF-8 string, no NUL byte (`0x00`), `len(s) <= max_bytes`.
     - `int64`: signed 64-bit integer (`-9223372036854775808 .. 9223372036854775807`), no decimal/exponent.
     - `bool`: JSON boolean (`true` / `false`).
     - `uuid`: exact 36-char lowercase canonical RFC 4122 (`8-4-4-4-12` hex).
     - `date`: exact `YYYY-MM-DD`, valid calendar date (`time.DateOnly`).
     - `timestamptz`: canonical UTC RFC3339/RFC3339Nano (`...Z`).
     - `numeric`: canonical decimal string matching `^-?(0|[1-9][0-9]{0,37})(\.[0-9]{1,18})?$` and `len <= max_bytes` (rejects `NaN`, `Infinity`, scientific notation, whitespace).
     - `bytea`: canonical padded standard base64 string whose decoded length is `<= max_bytes`.
     - `null`: accepted **only** when `param.Nullable == true`, bound as SQL `NULL` with explicit PostgreSQL type OID.
  4. Cumulative serialized parameter payload `<= MaxDBTotalParamBytes` (`16 KiB`).
- Broker binds parameters positionally (`$1..$N`) in `stmt.Params` order using PostgreSQL **Extended Query Protocol** (`pgconn.ExecParams` -> `Parse` + `Bind` + `Execute`) with explicit PostgreSQL parameter OIDs (`INT8OID`, `TEXTOID`, `BOOLOID`, `UUIDOID`, `DATEOID`, `TIMESTAMPTZOID`, `NUMERICOID`, `BYTEAOID`).
- **Why this defeats injection & stacked statements:** Parameters are never interpolated into SQL text; PostgreSQL's Extended Query Protocol rejects multi-statement (`; SELECT ...`) SQL strings in `Parse` at the protocol level and treats every bound parameter strictly as a typed scalar value, never as an identifier, keyword, operator, or SQL fragment.

### 5.2 Read-only transaction and role enforcement (DB-04)

1. Startup `RuntimeParams` sets `"default_transaction_read_only": "on"`, `"statement_timeout": strconv.Itoa(timeoutMs)`, and `"application_name": "tremelay-db-broker"`.
2. Immediately after TLS + SCRAM-SHA-256 authentication, the broker checks the server-reported startup parameter `conn.ParameterStatus("is_superuser")`. If it is not `"off"`, the broker closes the connection immediately and fails closed (`ErrDBUpstream`) **before executing any statement**.
3. Every query runs inside an explicit read-only transaction:
   - `BEGIN TRANSACTION ISOLATION LEVEL READ COMMITTED READ ONLY`
   - Execute `stmt.SQL` via `ExecParams` with bound typed parameters.
   - Unconditional `ROLLBACK` (followed by `conn.Close`) in `defer` — never `COMMIT`.
4. Any write (`INSERT`, `UPDATE`, `DELETE`), DDL (`CREATE`, `DROP`, `ALTER`), `SET ROLE` to unauthorized role, or read of an ungranted table fails at PostgreSQL; raw PostgreSQL error details (`PgError.Message`, `Detail`, `Hint`, `Where`, `Query`) are discarded and mapped to fixed `ErrDBUpstream`.

### 5.3 Fixed column allowlist projection and password redaction (DB-01, DB-06, DB-07)

- After `Parse`/`Describe`/`RowDescription`:
  - Map returned column names (case-sensitive exact match) to their column index. Reject duplicate column names in the result set that match an allowlisted column (prevents column-shadowing ambiguity).
  - Every declared column in `stmt.Columns` MUST be present in `RowDescription`; if any declared column is missing, close connection and fail closed (`ErrDBUpstream`).
  - Any extra columns returned by the query that are **not** in `stmt.Columns` are ignored and never decoded into the response.
- While streaming `DataRow`s:
  - Read at most `max_rows + 1` rows. If row `max_rows + 1` arrives, immediately abort, close connection, and fail closed (`ErrDBLimit`).
  - For each projected cell:
    - If `NULL`: allowed only if `col.Nullable == true`; otherwise abort & fail closed (`ErrDBUpstream`).
    - Decode and validate value against declared `col.Type` (accepting safe PostgreSQL OID family match, e.g., `int2`/`int4`/`int8` -> `int64`, `text`/`varchar`/`bpchar`/`name` -> `text`, `bool` -> `bool`, `uuid` -> `uuid`, `date` -> `date`, `timestamptz` -> `timestamptz`, `numeric` -> `numeric`, `bytea` -> `bytea`; type mismatch fails closed).
    - Enforce valid UTF-8 with no NUL byte for `text` and `len(cellBytes) <= col.MaxBytes` (abort & close immediately on `max_bytes + 1` with `ErrDBLimit`).
    - Track incremental JSON size; abort & close immediately if cumulative projected JSON exceeds `max_total_bytes` (`32 KiB`) with `ErrDBLimit`.
- **Password reflection withholding (DB-07):**
  - Build `credentialForms(password)` and `shiftedBase64(password)` (reusing `internal/vault/httpbroker.go`'s proven multi-spelling scanner: raw, case-insensitive mixed percent-escape, 4 base64 variants, shifted-base64 alignments, upper/lower hex, JSON-escaped).
  - Scan every projected string/base64 cell AND the final canonical JSON **and** MCP `toolValue` serialization. If any spelling of `password` appears, wipe the result buffers, record `db_query / upstream_error`, and fail closed with `ErrDBUpstream`.
- **Frame-fit check (DB-06):** Verify encoded TLV response fits `MaxAgentCapMessage` (`66,048` bytes) and encoded MCP `CallToolResult` fits `maxMCPFrame - mcpEnvelopeRoom` (`126 KiB`); overflow wipes buffers and fails closed with `ErrDBLimit`.

## 6. Destination dial policy and TLS hardening (DB-05)

1. **Zero caller destination input:** Host, port, database, role, TLS roots, and `allowed_cidrs` come exclusively from the encrypted `database` credential. Agents cannot supply a host, port, database, proxy, DSN, or TLS option.
2. **Environment & file isolation (zero process-wide env mutation):**
   - Ignore `HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY`, `NO_PROXY` (never consulted).
   - Never call `os.Setenv`/`os.Unsetenv`. Before invoking `pgconn.ParseConfig`, reject `PGSERVICE` or `PGSERVICEFILE` if non-empty in the process environment (fail closed with `ErrDeniedDestination`, zero file reads). Pass a fixed static baseline connection string overriding all remaining 22 `PG*` keys (`host=placeholder.invalid port=5432 database=x user=x password=x passfile='' application_name=tremelay-db-broker connect_timeout=5 sslmode=disable sslkey='' sslcert='' sslsni=1 sslrootcert='' sslpassword='' sslnegotiation=postgres target_session_attrs=any timezone=UTC options='' min_protocol_version=3.0 max_protocol_version=3.0 channel_binding=prefer require_auth=scram-sha-256`), then overwrite every field on `*pgconn.Config` wholesale (`Host`, `Port`, `Database`, `User`, `Password`, `TLSConfig`, `Fallbacks = nil`, `LookupFunc`, `DialFunc`, `ConnectTimeout`, `MaxProtocolMessageBodyLen`, fresh `RuntimeParams`, `ValidateConnect = nil`, `AfterConnect = nil`, `KerberosSrvName = ""`, `KerberosSpn = ""`, `OnNotice`, `OnNotification`, `RequireAuth`, `ChannelBinding`, `MinProtocolVersion`, `MaxProtocolVersion`, `SSLNegotiation`).
   - Set `config.Fallbacks = nil` (no plaintext downgrade, no multi-host failover).
   - Set `config.LookupFunc` to unconditionally return `errDestination` so `pgconn` can **never** perform a second DNS lookup.
3. **Single DNS lookup + IP validation + pinned dial:**
   - Outside `Session.mu` (via `duringCallback`, bounded by `DBConnectTimeout = 5s`), resolve `cred.Host` once via `s.lookupBroker(dnsCtx, cred.Host)`.
   - Empty answer or lookup error -> `denied_destination` (`ErrDeniedDestination`).
   - Validate **every** IP in the answer (`normalizeIP`, unmapping IPv4-mapped IPv6):
     - **Unconditionally denied in operational configuration:** loopback (`127.0.0.0/8`, `::1/128`), link-local / cloud metadata (`169.254.0.0/16`, `fe80::/10`), unspecified (`0.0.0.0/8`, `::/128`), multicast (`224.0.0.0/4`, `ff00::/8`), broadcast/reserved (`240.0.0.0/4`), documentation/benchmarking/6to4/NAT64/TEREDO ranges.
     - If `len(cred.AllowedCIDRs) == 0`: **every** IP MUST satisfy `isPublicIP(ip)`.
     - If `len(cred.AllowedCIDRs) > 0`: **every** IP MUST match at least one prefix in `cred.AllowedCIDRs`. A mixed answer (e.g., one allowed private IP + one disallowed IP, or one allowed IP + loopback/metadata) fails closed as a whole with `denied_destination` before any dial.
   - Pin `pin := normalizeIP(ips[0])` and `pinnedAddr := net.JoinHostPort(pin.String(), strconv.Itoa(cred.Port))`.
   - `config.DialFunc` ignores the `addr` argument supplied by `pgconn`, verifies `network` is `"tcp"`/`"tcp4"`/`"tcp6"` and re-verifies `pin` against the destination policy, and dials **only** `pinnedAddr` via `s.dial` (production: `net.Dialer{Timeout: DBConnectTimeout}`).
4. **Mandatory TLS `verify-full`:**
   - `TLSConfig = &tls.Config{MinVersion: tls.VersionTLS12, ServerName: cred.Host, RootCAs: rootPool, InsecureSkipVerify: false}`.
   - Go's `crypto/tls` validates both certificate chain against `RootCAs` and hostname against `cred.Host`. Untrusted CA, expired cert, wrong hostname, or plaintext-only server fails the handshake before any authentication message (`StartupMessage`/SCRAM password proof) is transmitted.

## 7. Quantified limits (proposed design limits)

All limits below are **proposed design limits** for ADR 0038. In Phase B, each boundary will be tested at exact `max` (passes) and `max + 1` (fails closed):

| Limit | Default | Hard maximum | Enforcement point | Overflow error |
| --- | --- | --- | --- | --- |
| Credential JSON size (`MaxDBCredBytes`) | — | `131,072` B (128 KiB) | `Put`/`Replace`/`Unlock` | `ErrInvalid` / `ErrCorrupt` |
| Custom CA PEM size (`MaxDBCAPEMBytes`) | — | `65,536` B (64 KiB) | `Put`/`Replace`/`Unlock` | `ErrInvalid` / `ErrCorrupt` |
| Allowed private CIDRs (`MaxDBAllowedCIDRs`) | `0` | `16` | `Put`/`Replace`/`Unlock` | `ErrInvalid` / `ErrCorrupt` |
| Statements per credential (`MaxDBStatementsPerCred`) | — | `32` | `Put`/`Replace`/`Unlock` | `ErrInvalid` / `ErrCorrupt` |
| SQL length (`MaxDBSQLBytes`) | — | `16,384` B (16 KiB) | `Put`/`Replace`/`Unlock` | `ErrInvalid` / `ErrCorrupt` |
| Password length (`MaxDBPasswordBytes`) | — | `4,096` B | `Put`/`Replace`/`Unlock` | `ErrInvalid` / `ErrCorrupt` |
| Parameters per statement (`MaxDBParams`) | — | `16` | Schema & invoke validation | `ErrInvalid` / `ErrDeniedMalformed` |
| Parameter size (`text`/`bytea`, `MaxDBParamBytes`) | `1,024` B | `4,096` B | Invoke validation (pre-dial) | `ErrDeniedMalformed` |
| Total parameter payload (`MaxDBTotalParamBytes`) | — | `16,384` B (16 KiB) | TLV/MCP & invoke validation | `ErrDeniedMalformed` |
| Result columns allowlist (`MaxDBColumns`) | — | `32` | Schema & `RowDescription` | `ErrInvalid` / `ErrDBUpstream` |
| Result rows (`MaxDBRows`) | `100` | `500` | Streaming row reader (`max+1` aborts & closes conn) | `ErrDBLimit` |
| Result field size (`MaxDBFieldBytes`) | `4,096` B | `4,096` B | Streaming cell reader (`max+1` aborts & closes conn) | `ErrDBLimit` |
| Total projected JSON bytes (`MaxDBTotalResultBytes`) | `32,768` B (32 KiB) | `32,768` B (32 KiB) + MCP frame fit (`126 KiB`) | Incremental accumulator + `dbResultFits` | `ErrDBLimit` |
| PG wire message body (`MaxDBWireMessageBytes`) | — | `65,536` B (64 KiB) | `pgconn.Config.MaxProtocolMessageBodyLen` | `ErrDBLimit` / `ErrDBUpstream` |
| Connect + DNS + TLS timeout (`DBConnectTimeout`) | `5s` | `5s` | DNS ctx + dialer + TLS handshake | `ErrDeniedDestination` / `ErrDBUpstream` |
| Statement timeout (`DBStatementTimeout`) | `5s` | `30s` | Client `context.WithTimeout` + PG `statement_timeout` | `ErrDBTimeout` |
| Concurrency per credential (`DBMaxConcurrencyPerCred`) | `4` | `8` | Non-blocking session slot semaphore (pre-DNS) | `ErrDBConcurrency` |
| Concurrency per session (`DBMaxConcurrencyPerSession`) | `16` | `16` | Non-blocking session semaphore (pre-DNS) | `ErrDBConcurrency` |

## 8. Exact authorization, witness, and audit ordering (DB-08, DB-09)

### 8.1 Audit version 6 (`db_query`), migration, and downgrade refusal

- New audit action: `actionDBQuery = "db_query"`.
- New SQLite column on `audit`: `statement_id TEXT NOT NULL DEFAULT ''`.
- New field on `auditEvent` & `AuditRecord`: `StatementID string` (`json:"statement_id,omitempty"`).
- New audit hash version: **`auditDBQueryVersion = 6`** (`eventHashV6`), extending `eventHashV2` with length-prefixed `statement_id`:
  ```
  prev || seq || time || action || vault_id || cred_id || cred_type || result || agent_id || grant_id || operation || statement_id
  ```
- **Invariants:**
  - `v = 6` is valid **only** when `action == "db_query"`; `statement_id` MUST be either empty (only for pre-grant-resolution denials) or an exact 32-char lowercase hex `safeID`.
  - Versions `1..5` MUST have `statement_id == ""` (any non-empty value fails `validAuditShape` with `ErrAudit`).
  - Raw SQL, statement names, parameters, result rows, hosts, ports, database names, roles, passwords, and raw PostgreSQL errors are **never** audit fields.
- **Additive migration & compatibility:**
  - `migrateAudit` in `internal/vault/store.go` adds `ALTER TABLE audit ADD COLUMN statement_id TEXT NOT NULL DEFAULT ''` inside `vaultWriteRun` on read-write unlock, leaving existing rows' hashes untouched.
  - Read-only paths (`VerifyAudit`, `VerifyAuditArchive`, `VerifyAuditWithWitness`, `Backup`) project `''` for missing `statement_id` on pre-upgrade vaults without modifying the file (tested via `legacy_columns_test.go` regression).
  - `archive.go` serializes/verifies `v = 6` rows seamlessly (`StatementID` included in NDJSON and `verifyLinked`).
  - **Downgrade refusal:** Older Tremelay binaries do not recognize `v = 6`, `action = "db_query"`, or `operation = "db_query"` in `knownAuditVersion`/`knownAction`/`grantOperations` and fail closed (`ErrAudit`/`ErrCorrupt`) rather than discarding `statement_id` or weakening audit verification.
  - **Recovery path:** Vaults that never used `db_query` can be restored from pre-upgrade backups normally (respecting ADR 0034 witness rules). Once `db_query` rows exist, verification and unlock require a `db_query`-capable binary; emergency backup rollback under hardened witness mode continues to use ADR 0034's explicit `--allow-emergency-unwitnessed-restore` + `tremelay witness reset --confirm-rollback-reset`.

### 8.2 Closed audit result codes and risk classification

| Audit result (`action="db_query"`) | Risk class | Severity | Notes |
| --- | --- | --- | --- |
| `allowed`, `completed`, `upstream_error`, `limit_exceeded`, `timeout` | `routine` | `info` | `allowed` is durable before dial; `completed`/`upstream_error`/`limit_exceeded`/`timeout` follow `allowed`. |
| `denied_revoked` | `replay` | `high` | Triggers owner notification & optional containment (ADR 0007/0028/0032). |
| `denied_ssrf` | `ssrf` | `critical` | Reserved for forbidden destination classification (e.g., loopback/metadata). |
| `denied_abuse` | `rate` | `high` | Process-local `SetAbuseGuard` veto before dial. |
| `denied`, `denied_agent`, `denied_credential`, `denied_operation`, `denied_scope`, `denied_expired`, `denied_missing`, `denied_malformed`, `denied_destination`, `denied_concurrency` | `expected_denial` | `low` | Fail closed before any DB dial; does not enter `broker_http` lookback. |

### 8.3 Step-by-step execution and durability ordering

Every `db_query` invocation follows this exact sequence:

1. **Transport & wire admission:** `MCPEndpoint` enforces single in-flight call (`mcpCodeBusy`), `128 KiB` frame cap, strict `mcpjson.go` decode; `AgentCapability` validates TLV v1 framing and resolves opaque 32-byte handle. Unknown handle or wrong argument shape commits sparse `agent_capability / denied` and stops (0 DB dials).
2. **Session lock, witness sync, & token binding:** `agentBinder.bound` -> `Session.begin()` acquires `Session.mu`, checks `!defunct` and `live()`, runs `adoptLocked()` (for hardened vaults: `adoptWithWitnessLocked()` under exclusive `witnessLock`), and verifies live `agent.TokenHash` + `tokenGen` (`requireAgentToken`). Any lock, token rotation/revocation, or witness divergence fails closed immediately (0 DB dials).
3. **Authority, generation, & statement revision check:** Verifies agent is `active`, exact grant matches agent/credential/sole `db_query`/exact `resource`, grant unrevoked and `now < ExpiresAt` on trusted session clock, credential exists with `Type == "database"`, `StateActive`, and matching `c.Gen == bound.credGen` (when invoked via handle), stored credential JSON parses strictly, and destination/role/TLS/CIDRs/limits/statement match exact `(DBStatementID, DBStatementRev)` and `DBBindingDigest`. Failure commits `db_query / denied_*` and stops (0 DB dials).
4. **Typed parameter validation:** Checks exact parameter count, names, types, nullability, UTF-8/no-NUL, per-param `max_bytes`, and `MaxDBTotalParamBytes`. Failure commits `db_query / denied_malformed` (zero raw param bytes) and stops (0 DB dials).
5. **Abuse guard & concurrency admission:** Runs `Session.abuseHook` (unlocked via `duringCallback`, followed by liveness/grant recheck); veto commits `db_query / denied_abuse` and stops. Acquires non-blocking per-credential & per-session concurrency slots (`defer` release); saturation commits `db_query / denied_concurrency` and stops (0 DB dials).
6. **DNS lookup, destination pinning, & pre-connect revalidation:** Releases `Session.mu` via `duringCallback`, resolves `cred.Host` once within `DBConnectTimeout`, validates **all** returned IPs against Section 6 policy (no loopback/link-local/metadata; all public or all in `allowed_cidrs`), copies `pin := normalizeIP(ips[0])`. Reacquires `Session.mu` and **revalidates agent token generation (`tokenGen`), session liveness, `adoptLocked()`/`witness`, agent active, grant authority (unrevoked/unexpired), credential binding (`c.Gen`, `StateActive`, `DBBindingDigest`), and `ctx.Err() == nil` immediately before committing `allowed` and dialing PostgreSQL**. Failure commits the corresponding denial (`daemon_auth / denied_agent` for retired token, `db_query / denied_*` otherwise) and stops (0 DB dials).
7. **Durable pre-connect authorization commit:** Copies password (`defer wipe`), commits `db_query / allowed` (v6, with `agent_id`, `grant_id`, `cred_id`, `cred_type="database"`, `operation="db_query"`, `statement_id`) via `commitBatchWrap` — including **ADR 0034 Prepare -> SQLite Commit -> Witness Finalize**. If commit or witness finalization fails, aborts immediately (`ErrAudit`/`ErrWitness`, **0 DB dials**).
8. **External PostgreSQL execution (unlocked, non-pooled):** Releases `Session.mu` via `duringCallback`, connects with `pgconn.ConnectConfig` (pinned `DialFunc`, disabled `LookupFunc`, TLS `verify-full`, `Fallbacks=nil`, `RequireAuth="scram-sha-256"`, `MaxProtocolMessageBodyLen=65536`, `RuntimeParams` setting `default_transaction_read_only=on`, `statement_timeout`, `lock_timeout`, `application_name`), checks `is_superuser == "off"`, executes `BEGIN TRANSACTION ISOLATION LEVEL READ COMMITTED READ ONLY`, runs `ExecParams` with typed driver bindings, streams and projects allowlisted columns with strict `max_rows`/`max_field_bytes`/`max_total_bytes` bounds, executes `ROLLBACK`, and closes the connection unconditionally in `defer`. Password buffer wiped immediately after connect.
9. **Password reflection scan & frame-fit check:** Scans all projected cells, canonical JSON, and MCP `toolValue` serialization against `credentialForms(password)` + `shiftedBase64(password)` (withholding on any match as `upstream_error`), and verifies TLV + MCP frame fit (`ErrDBLimit` on overflow).
10. **Pre-release revalidation & durable completion commit:** Reacquires `Session.mu`, **revalidates agent token generation (`tokenGen`), session liveness, `adoptLocked()`/`witness`, agent active, grant authority (unrevoked/unexpired), credential binding (`c.Gen`, `StateActive`, `DBBindingDigest`), and `ctx.Err() == nil` immediately before committing `completed` and releasing rows** (if the agent token was revoked/rotated, grant revoked/expired, or credential replaced mid-query, withholds result and commits the denial; if vault locked or witness failed, withholds result and returns host error). Commits `db_query / completed` (or `upstream_error` / `limit_exceeded` / `timeout`) via `commitBatchWrap` including ADR 0034 witness finalization. Releases `DBQueryResponse` **only** after commit + witness finalization succeed. No automatic retry ever occurs after step 7.

## 9. Wire surfaces, Go API, and error mapping

### 9.1 Go API (`internal/vault`)

- Added on `*AgentPrincipal` ONLY (never on human `*Session`; `TestNoGetSecretMethod` updated from 9 to 10 methods per Invariant 13):
  ```go
  func (a *AgentPrincipal) QueryDatabase(ctx context.Context, req DBQueryRequest) (DBQueryResponse, error)
  ```
- `DBQueryRequest`: `{ CredentialID string, Resource string, Params map[string]DBParamValue }` (zero SQL, host, port, DSN, password, or override fields).
- `DBQueryResponse`: `{ StatementID string, Columns []DBColumnMeta, Rows [][]any }` (closed projected columns + typed cells only).
- Fixed sentinel errors (no raw SQL, parameters, rows, passwords, or upstream `PgError` text):
  - `ErrDBUpstream = errors.New("database query failed")`
  - `ErrDBLimit = errors.New("database result limit exceeded")`
  - `ErrDBTimeout = errors.New("database query timed out")`
  - `ErrDBConcurrency = errors.New("database concurrency limit exceeded")`

### 9.2 `AgentCapability` (TLV v1, `internal/vault/agentcap.go`)

- Preserves `AgentCapVersion = 1`, `MaxAgentCapMessage = 66048`, `maxCapFields = 8`, `maxAgentCapEntries = 64`, and retired IDs `16..19`.
- Allocates four new TLV field IDs:
  - `31` (`capFieldDBParams`, bytes): canonical JSON encoding of `params` object (`<= 16 KiB`) on `invoke_capability`.
  - `32` (`capFieldDBResult`, bytes): canonical JSON encoding of `{statement_id, columns, rows}` (`<= 32 KiB`) on `invoke_capability` response.
  - `33` (`capFieldDBSchema`, bytes): canonical JSON discovery metadata `{rev, params, columns}` on `list_capabilities`/`describe_capability` (discloses parameter names/types/nullability/max_bytes and column names/types/nullability ONLY; never SQL, host, port, database, role, password, CA, or CIDRs).
  - `34` (`capFieldDBStatementID`, string): 32-char lowercase hex opaque statement ID on `list_capabilities`/`describe_capability`.
- Entry field count for `db_query`: `handle(1)`, `operation(3)`, `resource(4)`, `status(6)`, `expiry(7)`, `db_schema(33)`, `db_statement_id(34)` = **7 fields** (`<= maxCapFields` of 8).
- Handle binding (`agentCapGrant`): pins `grantID`, `credID`, `credGen`, `operation: "db_query"`, `resource`, `dbStatementID`, `dbStatementRev`, `dbBindingDigest`, and `dbSchemaHash`.
- Closed TLV error code mappings: `db_failed` (`"database query failed"`), `db_limit` (`"database result limit exceeded"`), `db_timeout` (`"database query timed out"`), `db_busy` (`"database concurrency limit exceeded"`), alongside existing `malformed`, `unknown_handle`, `denied`, `denied_agent`, `denied_revoked`, `denied_expired`.

### 9.3 Local MCP profiles (`2026-07-28`, `2025-11-25`, `2025-06-18`, & `tremelay daemon`)

- Reuses the exact three existing tools (`list_capabilities`, `describe_capability`, `invoke_capability`). No `sql`, `query`, `dsn`, or `connect` tool is added.
- `list_capabilities` / `describe_capability` entries for `db_query` include `statement_id` and `db_schema` (`rev`, `params`, `columns`).
- `invoke_capability` adds optional `"params": { "<name>": <string|integer|boolean|null> }` mutually exclusive with `payload` and with HTTP fields (`method`/`path`/`query`/`headers`/`body_base64`). For 0-parameter statements, the caller passes `"params": {}`. Passing `params` to a non-`db_query` handle, or omitting `params` / passing `payload` or `method` to a `db_query` handle, fails closed as `malformed` before any DB dial.
- `invoke_capability` output schema adds one closed `oneOf` branch:
  ```json
  {"statement_id": "<32-hex>", "columns": [{"name": "...", "type": "..."}], "rows": [[...]]}
  ```
- Works identically through `BindMCPEndpoint` (`2026-07-28`), `BindStdioMCPEndpoint` (`2025-11-25`/`2025-06-18`), `tremelay daemon` (desktop mode on Linux/macOS/Windows), and Linux isolated broker mode (`tremelay daemon --mode isolated`, ADR 0033).

## 10. Dependency enumeration and justification (`AGENTS.md`)

| Module | Version | Direct/Indirect | Purpose & Security Justification |
| --- | --- | --- | --- |
| `github.com/jackc/pgx/v5` | `v5.11.0` (verified latest release, published `2026-09-07`) | Direct | Pure-Go, mature, actively maintained PostgreSQL wire-protocol v3 client. Tremelay will import **only** `pgx/v5/pgconn`, `pgx/v5/pgtype`, and `pgx/v5/pgproto3` (NOT `pgxpool` or `stdlib`). Provides native SCRAM-SHA-256 + channel binding, `RequireAuth`, `MaxProtocolMessageBodyLen`, custom `DialFunc`/`LookupFunc`/`TLSConfig`, and direct Extended Query Protocol (`ExecParams`) without `cgo`/`libpq` or custom crypto. |
| `github.com/jackc/pgpassfile` | `v1.0.0` | Indirect (from `pgx/v5`) | Required by `pgconn`'s `go.mod`; passfile reading is suppressed at runtime and verified by test. |
| `github.com/jackc/pgservicefile` | `v0.0.0-20240606120523-5a60cdf6a761` | Indirect (from `pgx/v5`) | Required by `pgconn`'s `go.mod`; service-file reading is suppressed at runtime and verified by test. |
| `github.com/jackc/puddle/v2` | `v2.2.2` | Indirect (from `pgx/v5`) | Required by `pgx/v5`'s `go.mod`; `pgxpool` is never imported or linked into the Tremelay binary. |
| `golang.org/x/sync` | Already in `go.mod` (`v0.23.0`) | Existing indirect | Already present in Tremelay's module graph. |
| `golang.org/x/text` | `v0.41.0` | Indirect (from `pgx/v5`) | Standard Go extended module; verified against `govulncheck ./...` (0 vulnerabilities). |

**Alternatives rejected:**
- `github.com/lib/pq`: maintenance mode, lacks `MaxProtocolMessageBodyLen`, `RequireAuth`, and SCRAM channel binding, and forces `database/sql` pooling.
- Hand-written PostgreSQL v3 protocol & SCRAM-SHA-256: violates `AGENTS.md` rule 6 ("Do not invent cryptography") and introduces bespoke wire-parser risk.

## 11. Proposed real disposable PostgreSQL integration fixture

Phase B will NOT substitute unit mocks for required end-to-end evidence. The integration suite runs against a **real disposable PostgreSQL server** started per test run:

1. **Server provisioning:**
   - Ephemeral data directory initialized via `initdb --auth=scram-sha-256` and launched with `postgres` (or isolated disposable PostgreSQL container on Linux CI) with TLS enabled (`ssl = on`, runtime-generated CA + server leaf cert for synthetic DNS name `pg-fixture.tremelay.test`, `ssl_min_protocol_version = 'TLSv1.2'`, `pg_hba.conf` requiring `hostssl ... scram-sha-256`).
   - Synthetic high-entropy password sentinel generated at runtime (`randHex`); zero committed credentials or live services.
   - Two database roles created during fixture bootstrap:
     - `fixture_admin` (bootstrap-only superuser; never stored in Tremelay).
     - `fixture_reader` (`NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS LOGIN`), granted **only** `USAGE ON SCHEMA app` and `SELECT` on `app.orders` and `app.echo_probe`; explicitly denied `app.protected_secrets` and all write/DDL privileges.
2. **Test-only network & connection-counting relay (zero protocol mocking):**
   - A lightweight test-only TCP proxy sits in front of the real PostgreSQL TLS listener, counting accepted TCP connections and forwarding raw TLS bytes verbatim.
   - Unexported test-only `Session` hooks (`s.resolve`, `s.dial`, plus an unexported test-only CIDR seam compiled only for tests—zero shipping CLI flags or env vars, matching ADR 0021) route the synthetic hostname `pg-fixture.tremelay.test` to a synthetic private test IP (`10.250.0.10` in `allowed_cidrs`) dialed into the counting relay -> real PostgreSQL server.
   - This proves **real DNS pinning**, **real TLS `verify-full`**, **real SCRAM-SHA-256**, **real Extended Query Protocol**, and **exact zero-connection counts** on every pre-connect denial, while operational config validation continues to reject loopback (`127.0.0.0/8`, `::1/128`), metadata (`169.254.0.0/16`, `fe80::/10`), and `localhost` unconditionally.
3. **Adversarial rogue TLS PostgreSQL server (DB-06 / DB-07):**
   - Alongside the real PostgreSQL server, a minimal test-only raw TLS server speaking minimal PostgreSQL startup/error/row frames tests malicious-server edge cases that a healthy PostgreSQL server will not produce: oversized `DataRow` wire frames (`MaxProtocolMessageBodyLen + 1`), infinite stalling mid-row, password reflection inside `ErrorResponse`/`NoticeResponse`/`DataRow`, and unexpected `is_superuser=on` startup status.
4. **CI enforcement (Phase B):**
   - `ubuntu-latest` CI installs/runs real PostgreSQL and sets `TREMELAY_REQUIRE_REAL_PG_TESTS=1` (mirroring `TREMELAY_REQUIRE_REAL_ISOLATION_TESTS=1` in `.github/workflows/ci.yml`) so CI fails rather than silently skipping real PostgreSQL integration tests. macOS and Windows CI also run full unit, adversarial, rogue-TLS, daemon, and witness tests (plus real PostgreSQL where available).

## 12. Acceptance contract to proposed test map (`DB-01` – `DB-10`)

All criteria below are **proposed for Patrick's explicit approval** before Phase B begins:

| ID | Proposed acceptance requirement | Proposed test(s) & package | Fixture / observable evidence |
| --- | --- | --- | --- |
| **DB-01** | Authorized agent invokes configured statement by exact handle and receives only approved typed columns from real disposable PostgreSQL; works across `AgentPrincipal`, `AgentCapability` TLV, MCP (`2026-07-28`, `2025-11-25`, `2025-06-18`), and `tremelay daemon` + `tremelay mcp --daemon`; no session or DSN exposed. | `internal/vault`: `TestDBQueryRealPostgresEndToEnd`, `TestDBQueryCapabilityAndAllMCPProfiles`, `TestNoGetSecretMethod`; `cmd/tremelay`: `TestCLIDaemonMCPDatabaseQueryEndToEnd` | Real disposable PostgreSQL + TLS `verify-full`; verifies all 8 parameter/column types (`text`, `int64`, `bool`, `uuid`, `date`, `timestamptz`, `numeric`, `bytea`) + `null`, extra SQL columns omitted, discovery omits SQL/host/port/DB/role/password/DSN, and `AgentPrincipal` / `*Session` reflection checks pass. |
| **DB-02** | Wrong agent, grant, `credGen`, statement revision/digest, resource, expired/revoked grant, revoked/rotated agent token (including on open MCP connection), and unknown/foreign handle fail closed before any DB auth or query. | `internal/vault`: `TestDBQueryAuthzDenialsZeroConnections`, `TestDBQueryCredentialReplaceAndRevBumpFailClosed`, `TestDBQueryMCPHandleIsolationAndTokenRevocation`; `cmd/tremelay`: `TestCLIDaemonDBQueryRevocationOnOpenConnection` | Real PG behind connection-counting relay: asserts `relay.Connections() == 0` and DB executed-statement count `== 0` for every refusal, including live token revoke/rotate on an already-authenticated MCP daemon stream. |
| **DB-03** | Typed parameter count, type, nullability, and configured size validated; driver binding via Extended Query Protocol; SQL metacharacters, stacked statements, malformed encodings/NUL/bad UTF-8, missing/extra/duplicate params, and parameter-as-identifier attempts prove no injected statement runs; no arbitrary SQL MCP input exists. | `internal/vault`: `TestDBQueryParameterValidationPreDial`, `TestDBQueryInjectionAndStackedStatementsRealPG`, `TestDBQueryNoArbitrarySQLMCPSchema` | Real PG + relay: verifies pre-dial `Connections() == 0` on missing/extra/duplicate/wrong-type/oversized/NUL/invalid-UTF-8/null-on-nonnull params; verifies `'; DROP TABLE app.orders; --`, `' OR '1'='1`, `order_id` identifier-as-param strings execute safely as literal values with table intact; verifies MCP `tools/list` schema rejects `sql`/`query`/`dsn`. |
| **DB-04** | Dedicated non-superuser, non-privileged read role + `READ ONLY` tx + `is_superuser == "off"` check; attempted writes, DDL, role changes, protected-object reads, and unapproved statements fail; document trusted-function/admin-query limits. | `internal/vault`: `TestDBQueryReadOnlyRoleAndTransactionRealPG`, `TestDBQueryRejectsSuperuserConnection` | Real PG: human-configured negative test statements attempting `INSERT`, `UPDATE`, `DELETE`, `CREATE TABLE`, `SET ROLE fixture_admin`, `SELECT * FROM app.protected_secrets`, and stacked statements all fail cleanly (`ErrDBUpstream`) with DB state unchanged; superuser role rejected before query execution. |
| **DB-05** | Dial exact host/port/DB over TLS `verify-full` with single DNS resolve + pinned address; no caller proxy/DSN/host override; `PG*` env vars neutralized; private networks require explicit human CIDR allowlist; loopback & link-local/metadata denied in operational config; test untrusted CA, wrong hostname, DNS rebinding, mixed allowed/disallowed answers, unexpected address/port without unauthorized connections. | `internal/vault`: `TestDBQueryDestinationPolicyAndCIDRs`, `TestDBQueryTLSVerifyFullUntrustedCAAndWrongHost`, `TestDBQueryDNSRebindingAndMixedAnswers`, `TestDBQueryIgnoresPGEnvAndProxies` | Real PG TLS + counting relay + custom `resolve`/`dial` spy: proves `0` connections opened on loopback (`127.0.0.1`, `::1`), metadata (`169.254.169.254`, `fe80::1`), unlisted private IPs, mixed valid+invalid DNS answers, DNS rebinding mutation after lookup, `PGHOST`/`PGSERVICE`/`PGSSLMODE=disable`/`HTTP_PROXY`; proves untrusted CA and wrong hostname fail before SCRAM auth. |
| **DB-06** | Fixed column allowlist + explicit row, field, total-byte, wire-frame, statement-time, concurrency, and parameter limits tested at `max` and `max + 1`; cancellation, oversized data, slow and malicious server responses close connection, bound work, and return fixed safe error with no raw upstream errors or unrestricted rows. | `internal/vault`: `TestDBQueryBoundaryLimitsExactMaxAndMaxPlusOne`, `TestDBQueryStatementTimeoutAndSlowServer`, `TestDBQueryConcurrencyLimits`, `TestDBQueryMaliciousServerWireFrameAndErrorSanitization`, `TestDBQueryMCPFrameFitBoundary` | Real PG + rogue TLS PG server: exact `max` succeeds and `max + 1` fails closed (`ErrDBLimit`/`ErrDBTimeout`/`ErrDBConcurrency`) for rows, field bytes, total JSON bytes, MCP frame fit, parameter bytes, parameter count, wire frame bytes, statement timeout (`pg_sleep`), and concurrency; verifies active TCP connections drop to `0` after every error and zero raw `PgError` text escapes. |
| **DB-07** | High-entropy runtime password sentinel never enters responses, logs, audit records, errors, notification payloads, traces, arguments, agent memory, or plaintext vault artifacts; test recognized forms & upstream reflection; document malicious-DB residual. | `internal/vault`: `TestDBQueryNoSecretLeakAcrossAllSurfaces`, `TestDBQueryUpstreamPasswordReflectionWithheld`; `cmd/tremelay`: `TestCLIDBQueryFlagParseErrorsOmitSentinel` | Real PG (`SELECT` returning raw, percent-escaped, base64, shifted-base64, hex, JSON-escaped password sentinel) + rogue PG echoing password in `ErrorResponse`/`NoticeResponse`: verifies full response withholding (`ErrDBUpstream`) and scans response, MCP wire, audit table, host log, notifier payload, errors, and raw SQLite file bytes for sentinel absence. |
| **DB-08** | Every attempted operation audited (v6) with principal, cred/grant IDs, opaque `statement_id`, and outcome — zero raw params/queries/rows/credentials; durable `allowed` + witness finalization precedes dial; durable `completed` + witness finalization precedes result release; fault injection before & after execution; verify chain & archives. | `internal/vault`: `TestDBQueryAuditV6ChainAndWitnessDurability`, `TestDBQueryAuditFaultInjectionBeforeAndAfterExec`, `TestDBQueryAuditArchiveAndVerify`, `TestDBQueryPreUpgradeVaultMigrationAndDowngrade` | Real PG + ADR 0034 hardened witness + `commitFault`/witness faults: verifies `0` DB connections when `allowed` commit or witness finalize fails; verifies result withheld when `completed` commit or witness finalize fails; verifies `VerifyAudit`, `VerifyAuditWithWitness`, and `VerifyAuditArchive`; verifies pre-upgrade vault read-only verify + migrate. |
| **DB-09** | Vault lock, expiry, cancellation, connection cleanup, credential rotation/replace, and process shutdown prevent new uses and release resources; no automatic retry after ambiguous completion; grant retired during in-flight request cannot release result or authorize another request; document non-recallability. | `internal/vault`: `TestDBQueryLockExpiryCancelAndShutdownCleanup`, `TestDBQueryGrantRevokedMidFlightNoReleaseNoRetry`, `TestDBQueryCredentialReplaceRetiresHandles` | Real PG + blocking `pg_sleep` / relay hook: revoking grant or locking vault during in-flight query withholds result, closes TCP connection, prevents subsequent invocation, asserts execution count `== 1` (zero automatic retry). |
| **DB-10** | Existing credential types, local transport profiles, hardened witness/restore, legacy vault behavior, CLI and agent authorization tests pass; docs and `THREAT_MODEL.md` updated for PostgreSQL-only operation, setup, synthetic example query, restrictions, and recovery. | Full existing repository CI suite (`go test -timeout 20m ./...`, `go test -race ./...`, `go vet ./...`, `cd tools && go test ./... && go vet ./...`, `govulncheck ./...`, `python3 scripts/verify_ponytail.py`, `make candidate`, Linux real-isolation, Windows named-client/daemon) + doc updates (`ARCHITECTURE.md`, `THREAT_MODEL.md`, `README.md`, `docs/database-broker.md`). | All CI workflows green across Linux, macOS, and Windows with zero skipped mandatory tests; docs accurately reflect shipped PostgreSQL-only scope, least-privilege role setup, synthetic example, limits, and witness/migration recovery. |

## 13. Alternatives considered

- **Caller-driven PostgreSQL session proxy or TCP tunnel:** Rejected. Hands the agent arbitrary SQL execution, multi-statement queries, session state manipulation, and unrestricted row disclosure, directly violating Invariants 2, 11, and 12.
- **SQL AST/regex allowlist filter over agent-supplied SQL:** Rejected. SQL grammars (CTEs, casts, operator overloading, function calls, dialect quirks, comments) are notoriously bypassable as a security boundary; human-defined immutable statements with typed driver binding eliminate caller SQL altogether.
- **Connection pooling (`pgxpool`) in v1:** Rejected for v1. Pooled connections carry residual session state (temp tables, GUCs, `search_path`, prepared statements, role state) across calls and complicate lock/revocation/shutdown cleanup. Opening one fresh TLS connection per call is simpler, stateless, and easier to audit and tear down cleanly.
- **Reusing audit version 2 without `statement_id`:** Rejected. DB-08 explicitly requires the opaque statement ID in every audit record; adding an authenticated `statement_id` field via version 6 preserves all v1–v5 hash vectors and ensures tamper-evident statement attribution without leaking free-form names or SQL.
- **Silent truncation of oversized query results:** Rejected for tabular SQL results. Dropping rows or truncating cells mid-value can corrupt agent reasoning; failing closed with `ErrDBLimit` at `max + 1` is deterministic, unambiguous, and stops reading from the socket immediately.

## 14. Approval record

Approved by Patrick on `2026-12-30` with five clarifications incorporated above (full destination/role/config/statement binding digest `DBBindingDigest`, pre-connect and pre-release token-generation + grant + credential revalidation, expanded least-privilege role & `TEMP`/membership provisioning rules, zero-env-mutation `pgx` config isolation + `govulncheck` verification of `pgx/v5 v5.11.0`, and full compatibility for existing opaque `database` credentials alongside audit migration/archive/downgrade tests). Acceptance contract `DB-01`–`DB-10` is locked for Phase B.
