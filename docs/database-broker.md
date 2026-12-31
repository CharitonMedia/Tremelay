# Database session brokering (`db_query`, PostgreSQL read-only)

[ADR 0038](adr/0038-database-session-brokering.md) adds `db_query`, a broker-executed, read-only PostgreSQL query operation. Agents invoke one human-defined, immutable statement revision by opaque capability handle with typed parameters and receive only an approved result-column projection. The database password, SQL text, host, port, role, and TLS CA bundle remain inside Tremelay.

There is no arbitrary SQL console, caller-driven database connection, general TCP tunnel, or connection string exposed to agents.

## Scope and exclusions

- **Supported engine:** PostgreSQL only (`"engine": "postgres"`), using TLS (`verify-full`, TLS 1.2+) and `scram-sha-256` authentication.
- **No pooled sessions in v1:** Each authorized invocation opens one fresh TLS connection to the pinned IP:port and closes it unconditionally on completion, error, limit breach, timeout, cancellation, or shutdown.
- **Excluded (fail closed):** Other database engines, caller-supplied SQL/fragments/identifiers/DSNs, writes/DDL/stored-procedure `CALL`, replication, administrative privileges, database password rotation, generic SQL filtering, and off-host MCP transport changes.

## Step 1: Provision a dedicated least-privilege PostgreSQL role

PostgreSQL read-only transactions (`BEGIN TRANSACTION ISOLATION LEVEL READ COMMITTED READ ONLY` plus `default_transaction_read_only = on`) block data-modifying SQL inside the transaction, **but read-only SQL is not a complete security sandbox**. A misconfigured role can still invoke `SECURITY DEFINER` functions, extensions (`dblink`, `postgres_fdw`), privileged catalog/file functions (`pg_read_file`, `pg_ls_dir`), role switches (`SET ROLE`), or temporary objects.

Always provision a dedicated non-superuser role with zero parent/predefined role memberships and minimal object grants:

```sql
-- Run as database administrator (never store this admin role in Tremelay)
CREATE ROLE tremelay_orders_ro
  LOGIN
  PASSWORD 'replace-with-runtime-generated-high-entropy-password'
  NOSUPERUSER
  NOCREATEDB
  NOCREATEROLE
  NOINHERIT
  NOREPLICATION
  NOBYPASSRLS;

-- Lock down database and public schema defaults
REVOKE ALL ON DATABASE orders FROM PUBLIC;
REVOKE TEMP ON DATABASE orders FROM PUBLIC;
REVOKE CREATE, USAGE ON SCHEMA public FROM PUBLIC;

-- Grant only CONNECT + USAGE + explicit column-level SELECT on approved objects
GRANT CONNECT ON DATABASE orders TO tremelay_orders_ro;
GRANT USAGE ON SCHEMA app TO tremelay_orders_ro;
GRANT SELECT (order_id, customer_id, status, amount_cents, created_at)
  ON app.orders TO tremelay_orders_ro;

-- Optional hardening: clear search_path and revoke execute on untrusted functions
ALTER ROLE tremelay_orders_ro SET search_path = '';
```

Verify the role has no membership in `pg_read_all_data`, `pg_read_all_settings`, `pg_read_server_files`, `pg_execute_server_program`, `pg_monitor`, or any broader role.

## Step 2: Store the synthetic `database` credential and issue an exact grant

Create a strict JSON credential file (mode `0600`) defining the single PostgreSQL destination, TLS trust, optional private-network CIDR allowlist, limits, and immutable statements:

```json
{
  "version": 1,
  "engine": "postgres",
  "host": "orders-ro.db.internal",
  "port": 5432,
  "database": "orders",
  "role": "tremelay_orders_ro",
  "password": "replace-with-runtime-generated-high-entropy-password",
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

Store the credential and issue an exact grant for `db:list_open_orders@1`:

```sh
CRED=$(tremelay credential put --path vault.db --label pg-orders-ro --type database --secret-file ./pg-orders.json)
AGENT=$(tremelay agent create --path vault.db --label order-agent --token-file ./order-agent.token)
GRANT=$(tremelay grant create --path vault.db --agent "$AGENT" --credential "$CRED" \
  --operation db_query --resource db:list_open_orders@1 --expires 2027-01-01T00:00:00Z)
```

Existing opaque `type="database"` credentials stored prior to ADR 0038 remain compatible with `put`, `get`, `list`, `replace`, and `unlock`; they simply cannot be used for `db_query` grants.

## Step 3: Agent invocation over local MCP

Over `tremelay daemon` + `tremelay mcp --daemon` (or `tremelay mcp serve`), the agent discovers capabilities with `list_capabilities` (receiving the handle, `statement_id`, and `db_schema` — never SQL, host, port, role, password, or DSN) and calls `invoke_capability`:

```json
{
  "handle": "<base64-32-byte-handle>",
  "params": {
    "customer_id": 42,
    "status": "open"
  }
}
```

Supported parameter and result column types: `text`, `int64`, `bool`, `uuid`, `date`, `timestamptz`, `numeric`, `bytea` (canonical base64), plus `null` when declared `"nullable": true`.

## Destination policy and limits

- **Public by default:** When `allowed_cidrs` is omitted, only public DNS names resolving solely to public unicast IPs are permitted.
- **Private networks:** Set `allowed_cidrs` explicitly (up to 16 canonical prefixes strictly inside RFC 1918, RFC 6598 `100.64.0.0/10`, or RFC 4193 `fc00::/7`). `.internal`, `.local`, and `.localdomain` hostnames are permitted only when `allowed_cidrs` is configured and every resolved IP falls inside those CIDRs.
- **Always denied in operational configuration:** `localhost`, `.localhost`, `.arpa`, `.onion`, `.invalid`, IP literals, obfuscated IPs, loopback (`127.0.0.0/8`, `::1/128`), and link-local/metadata (`169.254.0.0/16`, `fe80::/10`). Mixed allowed/disallowed DNS answers fail closed before dialing.
- **Environment isolation:** `HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY` and ambient `PG*` variables are ignored; `PGSERVICE`/`PGSERVICEFILE` fail closed before parsing or dialing.
- **Hard ceilings:** `max_rows <= 500` (default `100`), `max_field_bytes <= 4096`, `max_total_bytes <= 32768` (plus MCP `126 KiB` frame-fit check), `MaxDBWireMessageBytes = 65536`, `statement_timeout_ms <= 30000` (default `5000`), `max_concurrency <= 8` per credential (default `4`) and `16` per session. Exceeding any ceiling closes the connection and returns a fixed error.

## Credential replacement, audit v6, and recovery

- **Grant binding (`DBBindingDigest`):** Every `db_query` grant binds destination (`host`, `port`, `database`), `role`, TLS trust (`mode`, `ca_pem`), `auth_mode`, `allowed_cidrs`, effective limits, and the immutable statement (`statement_id`, `name`, `rev`, `sql`, `params`, `columns`). Replacing the credential with a new password invalidates active handles (`credGen` bump) until re-discovered; changing destination, role, TLS trust, CIDRs, limits, or statement invalidates existing grants completely until the owner issues a new grant.
- **Audit v6 and migration:** `db_query` writes hash-version-6 audit rows authenticating the opaque 32-hex `statement_id` without raw parameters, SQL, rows, or passwords. Pre-ADR-0038 vaults remain read-only verifiable and backup/restorable without modifying the file; unlocking read-write adds `audit.statement_id` additively. Older binaries reject v6 rows and `db_query` grants fail-closed.
- **Rollback witness & recovery:** Under hardened witness mode ([ADR 0034](adr/0034-independent-rollback-witness.md)), `allowed` commits and finalizes the witness before dialing PostgreSQL, and `completed` commits and finalizes before releasing rows. Emergency backup recovery continues to require explicit `--allow-emergency-unwitnessed-restore` followed by `tremelay witness reset --confirm-rollback-reset`.
