# Controlled Browser Form Credential Submission (Experimental Prototype)

This guide covers provisioning, configuring, operating, and disabling
Tremelay's feature-flagged Linux isolated browser form credential submission
prototype ([ADR 0040](adr/0040-browser-form-credential-submission.md),
Issue [#58](https://github.com/CharitonMedia/Tremelay/issues/58)).

> **Status:** Experimental login receipt and separately gated constrained read
> workflow ([ADR 0042](adr/0042-browser-read-workflow.md)), both **off by default**.
> Issue `#58` remains open until independent implementation acceptance.

## Supported platform and browser baseline

- **Operating system:** **Linux (`amd64`, `arm64`) only**, running inside
  [isolated local broker service mode](isolated-broker-mode.md) (ADR 0033).
  Desktop mode, Windows, macOS, and all other platforms fail closed.
- **Browser:** Security-patched **Google Chrome or Chromium `>= 158.0.0.0`**
  running in `--headless=new` mode with its native Linux sandbox enabled
  (`--no-sandbox` is forbidden). EOL releases (such as Chromium 120) fail
  closed at config validation and again via CDP `Browser.getVersion`.
- **Kernel requirement:** Unprivileged Linux user and network namespaces
  (`CLONE_NEWUSER | CLONE_NEWNET`) so every browser invocation runs inside a
  dedicated network namespace with zero external network interfaces. On Ubuntu
  24.04+ with `kernel.apparmor_restrict_unprivileged_userns=1`, provision an
  AppArmor profile allowing user namespaces for the pinned `tremelay` and
  Chromium binaries rather than disabling Chromium's sandbox.

## Provisioning

Starting from an [isolated broker deployment](isolated-broker-mode.md) with
dedicated non-administrator OS accounts (`tremelay` broker UID, distinct
per-agent UIDs/GIDs):

1. **Create a broker-only profile root** outside the vault directory and
   outside all agent-traversable directories:
   ```bash
   install -d -o tremelay -g tremelay -m 0700 /run/tremelay/browser-profiles
   ```
2. **Pin the approved Chromium binary SHA-256:**
   ```bash
   sha256sum /opt/google/chrome/chrome
   ```
3. **Create `/etc/tremelay/browser.json`** owned by `tremelay:tremelay` (`0400`):
   ```json
   {
     "version": 1,
     "binary": "/opt/google/chrome/chrome",
     "binary_sha256": "<64-char lowercase sha256 hex>",
     "min_chromium_major": 158,
     "profile_root": "/run/tremelay/browser-profiles",
     "max_concurrent": 1
   }
   ```
   Operators should raise `min_chromium_major` and update `binary_sha256` with
   each Chromium security release. `profile_root` must be at most 40 bytes long
   (for example `/run/tremelay/browser-profiles`) so Chromium's per-run
   `$TMPDIR/*/SingletonSocket` stays within Linux's 108-byte `AF_UNIX`
   `sun_path` limit.

## Permitted template types and synthetic example

Only static, top-level HTTPS HTML `<form>` logins using `POST` and
`application/x-www-form-urlencoded` on a single canonical origin (`login_url`
and `action_url` must share the exact same origin) are permitted. Frames,
`<base>` tags, redirects (`301`/`302`/`303`/`307`/`308`), overlays, dynamic
SPA/JS-only forms, multi-step wizards, CAPTCHAs, and third-party IdP logins
fail closed.

```bash
# 1. Store a synthetic password credential (human control plane, as tremelay).
sudo -u tremelay tremelay credential put \
  --path /var/lib/tremelay/vault.db \
  --label synthetic-portal \
  --type password \
  --secret-file /var/lib/tremelay/staging/synthetic.pw

# 2. Enroll an immutable versioned login template (optional --tls-pin-sha256).
sudo -u tremelay tremelay browser template create \
  --path /var/lib/tremelay/vault.db \
  --label synthetic-portal-login \
  --login-url https://login.example.com/signin \
  --action-url https://login.example.com/session \
  --form-id login-form \
  --username svc-bot \
  --username-field-id user \
  --password-field-id pass \
  --submit-id submit-btn \
  --success-status 200 \
  --success-element-id logged-in-banner

# 3. Issue a pinned browser_form_login grant to an existing agent.
sudo -u tremelay tremelay grant create \
  --path /var/lib/tremelay/vault.db \
  --agent <AGENT_ID> \
  --credential <CRED_ID> \
  --operation browser_form_login \
  --resource https://login.example.com/signin \
  --template <TEMPLATE_ID> \
  --expires 2026-12-31T23:59:59Z

# 4. Start the isolated daemon with the prototype explicitly enabled.
sudo -u tremelay tremelay daemon \
  --vault /var/lib/tremelay/vault.db \
  --witness /var/lib/tremelay-witness/vault.witness \
  --mode isolated \
  --isolated-config /etc/tremelay/isolated.json \
  --enable-browser-login-prototype \
  --browser-config /etc/tremelay/browser.json
```

When an authorized agent invokes its handle through `tremelay mcp --daemon`,
it supplies **only the opaque handle** and receives **only a bounded receipt**:

```json
{
  "outcome": "submitted",
  "status_code": 200,
  "template_id": "<32-hex>",
  "template_rev": 1,
  "submitted_at": "2026-12-30T14:00:00Z"
}
```

## Security boundary and documented trust limits

- **Protected from:** the invoking agent, sibling local agent OS accounts,
  third-party origins, SSRF/DNS rebinding/redirects, iframes/overlays/focus
  races, automation transcripts, logs, errors, screenshots, crash dumps, and
  retained browser profiles or service workers (including after unexpected
  broker `SIGKILL` crashes via startup/pre-run orphan recovery).
- **Trusted during use:** the broker process, the administrator-pinned
  Chromium binary, and the human-enrolled authorized HTTPS destination and its
  approved same-origin page code.
- **Explicitly outside the guarantee:** hostile or XSS-compromised same-origin
  JavaScript on the enrolled login page (an ordinary HTML password input is
  inherently readable by same-origin page JS), arbitrary covert channels,
  browser binary 0-day compromise, host-root-forced extensions, and host
  `root`/kernel compromise.

## Disabling or removing the feature

1. Restart `tremelay daemon` without `--enable-browser-login-prototype` and
   `--browser-config` (all `browser_form_login` invocations immediately fail
   closed with `browser_disabled`).
2. Revoke any `browser_form_login` grants (`tremelay grant revoke`) and delete
   enrolled templates (`tremelay browser template delete`).
3. Remove `/etc/tremelay/browser.json` and `/run/tremelay/browser-profiles`.
   All other Tremelay capabilities, vaults, and rollback witnesses continue
   unchanged.


Organizational custody (ADR 0041, isolated config v2) deliberately does not
enable this prototype. The v1 browser configuration, encrypted template
metadata and grant history are preserved by migration, but active browser grants
must be explicitly revoked rather than attributed to an organizational owner.

## Optional constrained post-login read (ADR 0042)

The read workflow is a second, separately granted operation, not an expansion
of a login-only grant. It is supported only in a witnessed schema-v1 Linux
isolated local broker. Desktop, remote MCP, organizational v2 custody and
unsupported platforms reject it. Organizational migration refuses a vault with
workflow definitions or any historical `browser_read` grant records, including
revoked ones; revocation does not make those records migratable. Incompatible
workflow/grant state is never silently dropped or activated in v2.

Use a patched browser and the broker-only private directories above. This
workflow conservatively requires an origin that permits **one TLS 1.3
connection** to carry the login GET, credential POST, and exact result GET.
The initial TLS connection is CA-validated and checked against the optional
SPKI pin before sending credentials. An authenticated CONNECT tunnel is
admitted once; any speculative second CONNECT is refused before upstream dial.
The verified connection rejects later cleartext TLS handshake records, PSK or
early-data offers, reconnects, resumption, fallback and TLS 1.2. A server that
closes the login connection or redirects will fail closed. No TLS interception
or certificate-ignore flags are used. The login-only operation keeps its
existing compatibility and grant semantics.

Enroll only the exact same-origin read URL and reviewed visible text elements.
Each field has a unique key and unique element ID matching
`[A-Za-z][A-Za-z0-9_]{0,31}`; token text must be exactly lowercase `true` or
`false` for booleans, or one of up to 16 enrolled ASCII enum constants matching
`[A-Za-z][A-Za-z0-9_-]{0,31}`. No case/whitespace normalization, raw text,
numbers, arbitrary attributes, nested/hidden text, form inputs or general DOM
extraction are supported. The authenticated GET must load a new full HTTP 200
document and return all enrolled fields; any mismatch withholds the entire
result. Review the origin's GET semantics: HTTP GET alone does not prove a
server has no side effects.

Example with synthetic metadata and existing owner-enrolled login template:

```bash
sudo -u tremelay tremelay browser workflow create   --path /var/lib/tremelay/vault.db   --witness /var/lib/tremelay-witness/vault.witness   --definition '{
    "template_id":"<TEMPLATE_ID>",
    "template_rev":1,
    "result_url":"https://login.example.com/account",
    "fields":[
      {"key":"active","element_id":"active","kind":"boolean"},
      {"key":"state","element_id":"state","kind":"enum","enum":["ready","pending"]}
    ]
  }'

sudo -u tremelay tremelay grant create   --path /var/lib/tremelay/vault.db   --witness /var/lib/tremelay-witness/vault.witness   --agent <AGENT_ID> --credential <CRED_ID>   --operation browser_read   --resource https://login.example.com/signin   --workflow <WORKFLOW_ID>   --expires <UTC_EXPIRY>
```

The workflow definition is revisioned separately from its pinned login template.
Use `browser workflow update --id ID --definition JSON`, `list`, or
`delete --id ID` with the same vault and witness paths. Updating either template
or workflow invalidates old grant authority. Issue a new exact grant only after
reviewing both revisions. Start the local isolated daemon with the existing
browser flags **and** `--enable-browser-read` and the mandatory witness; an
agent invokes only the opaque handle using the existing MCP tool. The output
contains fixed workflow metadata and a closed typed field object, never cookies,
browser session handles, raw page content, headers or credentials.

The whole operation shares one 30-second lifetime, 10-second navigation/submit
stage limits, a 1 MiB individual response ceiling and 4 MiB total tunnel budget.
It never implicitly retries a POST or GET. Browser and profile are destroyed
before witnessed completion and final live-authority handoff. An incomplete
process sweep or profile/manifest removal withholds the entire result and
blocks new invocations until scoped orphan recovery succeeds. The broker
retains failed-run metadata and pinned process identities rather than
discarding recovery evidence. Do not manually erase a failed manifest or
profile to bypass the custody check. All later
unauthorized steps and results are withheld. Already-sent external acts cannot
be recalled. Remove only `--enable-browser-read` to disable the read operation
while retaining explicitly enabled receipt-only login. Revoke read grants and
delete workflow definitions when no longer needed.
