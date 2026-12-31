# Controlled Browser Form Credential Submission (Experimental Prototype)

This guide covers provisioning, configuring, operating, and disabling
Tremelay's feature-flagged Linux isolated browser form credential submission
prototype ([ADR 0040](adr/0040-browser-form-credential-submission.md),
Issue [#58](https://github.com/CharitonMedia/Tremelay/issues/58)).

> **Status:** Experimental receipt-only prototype (**off by default**).
> Issue `#58` remains open; constrained post-login browsing requires a separate
> approved ADR.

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
   sha256sum "$(readlink -f /usr/bin/google-chrome)"
   ```
3. **Create `/etc/tremelay/browser.json`** owned by `tremelay:tremelay` (`0400`):
   ```json
   {
     "version": 1,
     "binary": "/usr/bin/google-chrome",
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
