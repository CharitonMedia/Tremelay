# ADR 0040: Controlled browser form credential submission (`browser_form_login`)

Status: Accepted (Phase A locked with owner corrections; Phase B experimental prototype)

- **Issue:** [#58](https://github.com/CharitonMedia/Tremelay/issues/58) (`Browser form credential submission`) — **remains open** after this prototype is accepted; constrained post-login operations require a separate approved ADR.
- **Base `main` SHA verified:** `7f4078982302e7428553fba767b412289a67175f`
- **Toolchain verified:** Go `1.26.12` (`go.mod`, `.github/workflows/ci.yml`, `.github/workflows/test-linux.yml`, `.github/workflows/test-windows.yml`)
- **ADR number & TLV coordination:** Assigned **ADR `0040`**; TLV field IDs **`35`–`38`** (coordinated around `#57` which allocates `31`–`34`).

---

## Context

`VISION.md` lists controlled browser/form credential submission as an intended
credential-use mechanism for services that offer no supported API. Tremelay
currently ships agent identity and exact capability grants ([ADR 0004](0004-agent-capability-grants.md)),
HTTP/API brokering ([ADR 0005](0005-http-credential-broker.md),
[ADR 0006](0006-http-request-policy.md), [ADR 0025](0025-http-broker-v1.md)),
bound local capability TLV and stdio MCP transports ([ADR 0017](0017-agent-capability-interface.md),
[ADR 0020](0020-local-stdio-mcp.md)),
OAuth 2.0 refresh-token brokering ([ADR 0036](0036-oauth-refresh-token-broker.md)),
SSH authentication signing ([ADR 0013](0013-ssh-userauth.md),
[ADR 0023](0023-mcp-ssh-userauth.md), [ADR 0026](0026-ssh-agent-socket.md)),
local artifact attestation ([ADR 0012](0012-local-ed25519-attestation.md)),
TOTP generation ([ADR 0035](0035-totp-generate.md)), Linux isolated broker mode
([ADR 0033](0033-isolated-broker-mode.md)), and an independent monotonic
rollback witness ([ADR 0034](0034-independent-rollback-witness.md)). It has no
controlled browser credential submission mechanism.

Browser form login is the hardest destination-control problem in Tremelay:

1. **The destination is a live rendered DOM inside a complex engine, not just an
   origin and path.** Same-origin checks alone fail against iframes, deceptive
   overlays, `<base>`-tag hijacking, DOM/action/focus mutations between
   inspection, fill, and submission, competing navigations, and redirects.
2. **Browser automation surfaces are secret-leak multipliers.** Remote debugging
   ports (`--remote-debugging-port`), shared browser profiles, screenshots,
   DevTools transcripts, crash dumps, cookies, storage, and service workers can
   all expose raw credentials or authenticated session material to an agent.
3. **Issue #58's original wording stated an impossible guarantee for ordinary
   HTML forms** that is formally clarified and locked below.

---

## 1. Approved Scope Clarification and Trust Model (BR-D1)

### 1.1 Resolution of Issue #58's impossible ordinary-HTML guarantee

Issue #58 originally stated:

> *"The shape: an agent drives a browser, reaches a login form on a granted
> origin, and Tremelay types the credential into that form without the agent,
> the page, or the automation transcript ever holding it."*

**Architectural impossibility:** For an ordinary HTML `<input type="password">`
element rendered in a browser, the authorized page's own same-origin JavaScript
and DOM APIs can read `input.value`, intercept `input`/`change`/`keydown`/`submit`
events, inspect `FormData`, or observe the submitted request payload as soon as
the credential is entered. No normal browser automation technique — including
trusted browser-process text injection (`Input.insertText`) — can hide a
password entered into an ordinary HTML form from the page's own same-origin
code.

### 1.2 Approved security contract

Tremelay formally clarifies *"without the page ever holding it"* as follows:

- **Trusted inside the credential custody boundary during a login operation:**
  1. **Tremelay broker process** (`tremelay daemon --mode isolated` under a
     dedicated non-administrator Linux OS identity, `PR_SET_DUMPABLE=0`,
     `RLIMIT_CORE=0`).
  2. **The dedicated, broker-owned, security-patched Chromium/Chrome binary**
     and its ephemeral per-invocation child processes and `0700` temporary
     profile running under the broker's OS identity inside a dedicated Linux
     network namespace (never the user's normal browser, zero extensions, no
     agent-accessible debugging or IPC endpoint).
  3. **The human-enrolled authorized HTTPS destination server and its approved
     same-origin page code.** The vault owner explicitly enrolls that origin,
     path, and form template and trusts that destination and its same-origin
     page code to handle the password it is authenticating with.
- **Protected against (what this design DOES guarantee):**
  - **The calling agent and sibling local agents:** Neither the invoking agent
    nor any other non-administrator OS identity on the host ever receives the
    password, a browser control channel, DevTools access, browser IPC/profile
    files, cookies, storage, screenshots, DOM dumps, or authenticated session
    state.
  - **Untrusted origins and network egress:** Third-party origins, alternate
    hosts/ports/schemes, private/loopback/SSRF destinations, DNS rebinding,
    environment proxies, redirect targets, alternate protocols, downloads, new
    tabs/windows, and unauthorized subresources during credential handling are
    blocked by **three independent layers**: Linux OS network namespace
    isolation (`CLONE_NEWUSER | CLONE_NEWNET` with zero external interfaces),
    an independent broker-owned egress CONNECT proxy outside the namespace, and
    browser-native CDP `Fetch`/`Target` controls.
  - **Document/form/frame/focus confusion:** Foreign and same-origin iframes,
    ambiguous or changed form/field identities, `<base>`-tag rewriting,
    deceptive overlays, focus hijacking, DOM/action mutation between validation,
    fill, and submission, certificate/pin failures, and unsupported dynamic/SPA
    forms fail closed before credential injection or network transmission.
  - **Automation transcripts and persistence:** Password sentinels and page
    content never enter agent responses, MCP frames, capability TLV messages,
    audit rows, logs, errors, notifications, command arguments, environment
    variables, screenshots, trace recordings, crash artifacts, or retained
    browser profiles/service workers — including after unexpected broker crash.
- **Explicitly NOT protected against (documented trust limits):**
  1. **Hostile or compromised authorized same-origin page code:** If the
     enrolled origin itself serves malicious JavaScript (e.g., XSS on the login
     page, compromised same-origin script, or malicious site operator), that
     code can read or alter the password entered into its own `<input>` and
     transmit it to the authorized origin. (Third-party egress during credential
     handling is blocked by OS netns + broker proxy + CDP Fetch, but the
     authorized origin already receives the password on submission.)
  2. **Arbitrary covert channels** between the authorized destination and the
     agent (e.g., timing side channels or out-of-band state published by the
     authorized server).
  3. **Browser binary compromise or renderer/sandbox 0-day** in the trusted
     Chromium binary.
  4. **Browser extensions:** Explicitly excluded and disabled
     (`--disable-extensions`, `--disable-component-extensions-with-background-pages`,
     `--disable-default-apps`, plus pre-injection `Target.getTargets` check for
     zero extension/background targets). Host-root policy injection forcing
     extensions violates host integrity.
  5. **Host `root`, kernel, or hypervisor compromise** (consistent with
     [THREAT_MODEL.md](../../THREAT_MODEL.md), [ADR 0033](0033-isolated-broker-mode.md),
     and [ADR 0034](0034-independent-rollback-witness.md)).
  6. **CAPTCHA bypass, MFA browser automation, arbitrary websites/forms,
     third-party embedded/IdP login, and general browser automation proxies:**
     Explicitly excluded.

---

## 2. Partial Milestone Decision and Follow-On Path (BR-D5)

This receipt-only experimental prototype is a **partial milestone**
(`Wave 2a: Controlled Login Submission with Bounded Receipt`). **Issue `#58`
remains open** after this prototype is accepted.

- An authorized invocation performs a single enrolled login submission in an
  isolated ephemeral browser, terminates all browser processes and wipes all
  session/profile state, and returns **only a bounded fixed login receipt**
  (`outcome`, `status_code`, `template_id`, `template_rev`, `submitted_at`).
- Constrained post-login broker operations (e.g., human-enrolled finite
  declarative workflows extracting allowlisted schema-validated redacted fields
  without ever exposing cookies, DOM dumps, DevTools, or free-form navigation)
  require a **separate approved ADR** and separate acceptance criteria.

---

## 3. Affected Trust Boundaries

Mapping against [THREAT_MODEL.md](../../THREAT_MODEL.md):

| Trust boundary | Change introduced by this ADR |
| --- | --- |
| **1. Human user / administrator** | Enrolls versioned `browser_login_template` definitions in the encrypted vault, issues `browser_form_login` grants pinning `(credential_id, template_id, template_rev)`, and provisions the Linux isolated broker + explicitly approved security-patched Chromium binary (`--enable-browser-login-prototype`, `--browser-config`). |
| **2. Agent or workload** | Runs under its own distinct non-admin Linux OS identity (ADR 0033). Discovers and invokes a pinned `browser_form_login` handle via `AgentCapability` / MCP (handle-only invoke). Receives only the bounded receipt; cannot supply URLs, selectors, scripts, or reach the browser process/IPC/profile/netns/proxy. |
| **3. Tremelay control plane** | Gains `browser template create|update|list|delete` and `grant create --operation browser_form_login --template ID`. No raw-secret agent path added. |
| **4. Tremelay credential broker** | Expands to spawn and supervise an ephemeral broker-owned headless Chromium process inside a dedicated Linux `CLONE_NEWUSER \| CLONE_NEWNET` namespace over anonymous `--remote-debugging-pipe` FDs, bridging egress exclusively via an `AF_UNIX` broker CONNECT proxy outside the namespace, with crash-recovery orphan cleanup. |
| **5. Encrypted credential store** | Adds encrypted `browser_templates` slice and optional `template_id`/`template_rev` fields on `grantRecord` inside the existing DEK-authenticated vault document (`validateStored` enforces strict decoding; older binaries fail closed). |
| **6. Audit subsystem** | Adds version-2 `browser_login` action and version-1 `browser_template_*` actions using existing hash preimages (`eventHash` / `eventHashV2`). Integrates atomically with ADR 0034 rollback witnesses via `commitBatchWrap`. |
| **7. Notification subsystem** | Classifies `browser_login` high/critical events (`denied_ssrf`, `denied_redirect`, `denied_origin`, `denied_revoked`, `denied_abuse`) using existing `risk.go` classes without adding secrets or page content to alerts. |
| **8. External destination/service** | Authorized HTTPS login origin and its approved same-origin page code are explicitly trusted to receive the password during the single bound `POST` submission (Section 1.2). All other origins are untrusted and blocked. |

---

## 4. Supported Browser, API, Platform, and Dependencies

### 4.1 Platform and feature-flag gating

- **Supported platform:** **Linux (`amd64`, `arm64`) only**, running inside
  **isolated local broker service mode ([ADR 0033](0033-isolated-broker-mode.md))**.
- **Unsupported platforms & modes:** Windows, macOS, other Unixes, and desktop
  mode (`--mode desktop`) **fail closed** with fixed diagnostic
  `ErrBrowserUnsupported` before reading any credential or launching any
  process.
- **Off by default:** Requires all three explicit human opt-ins:
  1. Daemon flags `--mode isolated --isolated-config PATH --enable-browser-login-prototype --browser-config PATH`.
  2. Enrolled `browser_login_template` in the vault.
  3. Active `browser_form_login` grant for the requesting agent.
- **Disable / removal:** Omitting `--enable-browser-login-prototype` (or
  revoking grants / deleting templates) immediately disables the feature;
  existing vault operations, HTTP/OAuth/SSH/TOTP/attestation capabilities, and
  witness checks continue unaffected.

### 4.2 Supported browser security baseline and version verification

- **Security-patched Chromium baseline:** An EOL milestone such as Chromium 120
  is **refused**. Tremelay enforces a hard compiled security floor of
  **Chromium / Google Chrome `>= 158.0.0.0`** (`MinSupportedChromiumMajor = 158`,
  reflecting the currently supported Dec 2026 Stable/Extended Stable security-patched
  release line and `ubuntu-24.04` runner image), **and** requires explicit
  operator approval in `--browser-config`:
  ```json
  {
    "version": 1,
    "binary": "/usr/bin/google-chrome",
    "binary_sha256": "<required or explicitly approved 64-hex pin>",
    "min_chromium_major": 158,
    "profile_root": "/run/tremelay/browser-profiles",
    "max_concurrent": 1
  }
  ```
  - `min_chromium_major` MUST be `>= MinSupportedChromiumMajor` (`158`); any
    config setting a lower floor fails closed at startup. Operators SHOULD raise
    `min_chromium_major` and update `binary_sha256` with each Chromium security
    release.
  - `binary_sha256` (64 lowercase hex) pins the exact approved binary digest and
    is verified before every launch (and re-verified at startup); omitting it is
    refused unless `allow_unpinned_binary: true` is explicitly set (intended
    only for managed runner CI where the distro package is upgraded in-place,
    still subject to the `>= 158` version gate and root/broker ownership checks).
- **Binary and directory custody checks (matching ADR 0033):**
  - `--browser-config PATH` is a strict JSON file (`version: 1`, max 16 KiB,
    no unknown fields, `0400`/`0600` owned by `brokerUID`, no symlinks, trusted
    ancestors).
  - Before launch, broker verifies `binary` is a regular file (resolved), owned
    by `root` or `brokerUID`, not setuid/setgid, not group/world-writable
    (`mode & 0o022 == 0`), trusted ancestors, and matches `binary_sha256` when
    pinned.
  - `profile_root` MUST be a non-symlink `0700` directory owned exclusively by
    `brokerUID:brokerGID`, at most 40 bytes long (so Chromium's per-run
    `$TMPDIR/*/SingletonSocket` fits within Linux's 108-byte `AF_UNIX`
    `sun_path` limit), outside the vault directory and outside all
    agent-traversable directories, with trusted ancestors.
  - After spawn, broker calls CDP `Browser.getVersion` over the private pipe
    and verifies product prefix (`Chrome/`, `HeadlessChrome/`, or `Chromium/`)
    and parsed `major >= effectiveMinMajor` (`>= 158`). Any older, unparseable,
    or unrecognized binary fails closed immediately.
- **Sandbox requirement:** `--no-sandbox` is **forbidden** in production.
  Chromium MUST launch with its native Linux sandbox enabled. On Ubuntu 24.04+
  with `kernel.apparmor_restrict_unprivileged_userns=1`, operators provision an
  AppArmor profile permitting user namespaces for the pinned Chromium binary
  and broker helper (ephemeral Linux CI runners configure `sysctl
  kernel.apparmor_restrict_unprivileged_userns=0` rather than weakening
  Chromium's sandbox). Failure to launch sandboxed fails closed.

### 4.3 Browser API and Go dependencies

- **Chosen API:** **Direct minimal Chrome DevTools Protocol (CDP v1.3) over
  anonymous pipes (`--remote-debugging-pipe`, FDs 3 and 4, NUL-delimited
  JSON-RPC 2.0)** implemented in `internal/browsercdp` using **Go 1.26.12
  standard library + existing `golang.org/x/sys/unix` only**.
- **New third-party Go dependencies:** **Zero.** `go.mod` stays identical to
  `7f4078982302e7428553fba767b412289a67175f`.
- **Exact CDP command subset used (closed list):**
  - `Browser.getVersion`, `Browser.setDownloadBehavior`, `Browser.close`
  - `Security.setIgnoreCertificateErrors` (always `false`)
  - `Target.setDiscoverTargets`, `Target.setAutoAttach`, `Target.getTargets`,
    `Target.attachToTarget`, `Target.closeTarget`
  - `Page.enable`, `Page.navigate`, `Page.createIsolatedWorld`,
    `Page.stopLoading`, `Page.handleJavaScriptDialog` (dismiss + abort)
  - `Network.enable`, `Network.setCacheDisabled`, `Network.getCertificate`
  - `Fetch.enable`, `Fetch.continueRequest`, `Fetch.continueResponse`,
    `Fetch.continueWithAuth`, `Fetch.failRequest`
  - `DOM.enable`, `DOM.focus`
  - `Runtime.enable`, `Runtime.callFunctionOn`, `Runtime.evaluate` (isolated
    world only, never carrying password bytes)
  - `Input.insertText` (password injection only, from wipeable buffer)
  - `Storage.clearDataForOrigin`
- **Explicitly never invoked:** `Page.captureScreenshot`, `Tracing.start`,
  `Debugger.enable`, `Log.enable`, `Network.getResponseBody`,
  `Network.getRequestPostData`, `Network.getCookies`, `Storage.getCookies`.

---

## 5. Exact Document/Form Binding, Race Handling, and Three-Layer Egress Policy (BR-D2)

### 5.1 Owner-enrolled login template schema (`browserLoginTemplate`)

Stored encrypted inside the DEK-authenticated vault document (`document.BrowserTemplates`,
max `64` templates). Every mutation via `tremelay browser template update`
increments `Revision` monotonically (`rev++`), leaving prior grants pinned to
their original `(TemplateID, TemplateRev)` so an edit never silently retargets
an existing grant.

```json
{
  "id": "<32 lowercase hex>",
  "revision": 1,
  "label": "internal-portal-login",
  "login_url": "https://login.example.com/signin",
  "action_url": "https://login.example.com/session",
  "method": "POST",
  "enctype": "application/x-www-form-urlencoded",
  "form_id": "login-form",
  "form_name": "",
  "username": "service-bot",
  "username_field_id": "username",
  "username_field_name": "user",
  "password_field_id": "password",
  "password_field_name": "pass",
  "submit_control_id": "submit-btn",
  "submit_control_name": "",
  "tls_pin_sha256": "<optional 64 lowercase hex SPKI SHA-256>",
  "allow_same_origin_subresources": false,
  "success_status": [200],
  "success_element_id": ""
}
```

Strict validation rules (enforced at enrollment AND on `Unlock`/`reloadLocked`;
violations fail closed with `ErrInvalid` / `ErrCorrupt`):

- **`login_url` and `action_url`:** Canonical public HTTPS URLs reusing
  [ADR 0006](0006-http-request-policy.md) / [ADR 0025](0025-http-broker-v1.md)
  `classifyTarget` / `brokerScope`: `https` only, lowercase DNS host (`>= 2`
  labels), no IP literal or obfuscated IP, no special-use/loopback/private
  names, no `:443`, no userinfo, no query, no fragment, no `%`, no `\`, no `//`,
  no `.`/`..`, no `*`, no control bytes, max 256 bytes, non-empty path.
- **Same-origin binding:** `action_url` MUST share the **exact same canonical
  origin** (`scheme`, `host`, `port`) as `login_url`. Cross-origin form
  submission is forbidden in v1.
- **`method`:** Exact `"POST"` only.
- **`enctype`:** Exact `"application/x-www-form-urlencoded"` only.
- **Structured exact identifiers:** At least one of `*_id` or `*_name` required
  for `form`, `password_field`, and `submit_control` (and for `username_field`
  iff `username != ""`). Every non-empty identifier MUST match
  `^[A-Za-z0-9_.:-]{1,128}$`. Matching is exact DOM attribute equality.
- **`username`:** Optional non-secret string (`<= 256` printable ASCII bytes, no
  CR/LF/NUL) stored inside the encrypted document only; never written to
  plaintext audit rows, logs, errors, or agent capability discovery.
- **`tls_pin_sha256`:** Optional 64 lowercase hex SHA-256 digest of the leaf
  certificate's SubjectPublicKeyInfo (SPKI), verified via CDP
  `Network.getCertificate` + `crypto/x509.ParseCertificate` BEFORE credential
  injection, in addition to system CA chain + hostname verification.
- **`success_status`:** Non-empty sorted unique subset of `{200, 201, 204}`. Any
  `3xx` status is rejected at enrollment.
- **`success_element_id`:** Optional exact element `id` (`^[A-Za-z0-9_.:-]{1,128}$`)
  checked for presence on the post-submit document without reading or returning
  its text.

### 5.2 Three-layer network egress controls (OS netns + Broker Proxy + CDP Fetch)

A DOM check alone — and even Chromium's own proxy flags alone — cannot guarantee
that a browser process has no direct external network access. Tremelay enforces
**three independent network control layers**:

#### Layer 1 — Operating-System Network Namespace Isolation (`CLONE_NEWUSER | CLONE_NEWNET`)

Every browser invocation is launched inside a **fresh Linux unprivileged user
and network namespace** (`CLONE_NEWUSER | CLONE_NEWNET`) via Tremelay's
internal netns bridge helper. The nondumpable isolated broker uses a fresh,
exec-clean same-UID launcher to write the namespace UID/GID maps without ever
relaxing its own dumpability. The launcher inherits only anonymous CDP and
non-secret startup/control descriptors, closes redundant copies, and hardens
itself before relaying readiness. The bridge also closes its CDP copies and
hardens before sending readiness; only then may the broker send credentials.
The launcher, bridge and browser are in the invocation process group with
parent-death cleanup. This is a Linux launch compatibility detail, not a
change to the privilege or acceptance boundary:


1. **Zero external interfaces or routes:** Inside the new `CLONE_NEWNET`, only
   the namespace-private loopback interface `lo` (`127.0.0.1/8`, brought up via
   pure-Go `AF_NETLINK` `RTM_NEWLINK` using `CAP_NET_ADMIN` scoped strictly to
   the child namespace) exists. There is no `eth0`, no default route, no
   external DNS socket, and no access to the host's loopback ports. Any direct
   TCP, UDP, QUIC, WebRTC, or raw DNS `connect()`/`sendto()` attempt by
   Chromium or any renderer/utility child fails at the **Linux kernel boundary**
   with `ENETUNREACH` / `ECONNREFUSED`.
2. **Sole egress channel (`AF_UNIX` bridge):** The broker binds a `0600`
   `AF_UNIX` socket `<ephemeral_profile_dir>/egress.sock` in the host network
   namespace (reachable across network namespaces via the `0700` broker-owned
   profile directory, unreachable by any agent UID). Inside the isolated
   `CLONE_NEWNET`, the bridge listens on private-netns `127.0.0.1:0` and relays
   connections strictly to `<ephemeral_profile_dir>/egress.sock`. No other host
   process can even reach that private-netns `127.0.0.1:<port>`.
3. **Fail-closed requirement:** If the host kernel/AppArmor forbids creating the
   isolated network namespace, launch **fails closed** (`ErrBrowserUnsupported`);
   the broker NEVER silently falls back to launching Chromium in the host
   network namespace.

#### Layer 2 — Independent Broker-Owned Egress Proxy (host network namespace)

Outside the browser's network namespace, the Go broker serves the `AF_UNIX`
egress CONNECT proxy:

1. **Per-invocation authentication:** Generates a fresh 256-bit `crypto/rand`
   proxy credential kept only in broker memory and answered exclusively via CDP
   `Fetch.authRequired` -> `Fetch.continueWithAuth(ProvideCredentials)` over
   private pipe FD 3 ONLY when `authChallenge.source === "Proxy"` and
   `authChallenge.origin` matches the exact netns loopback proxy port. Any
   `authChallenge.source === "Server"` challenge is immediately rejected via
   `CancelAuth` and fails closed. Any unauthenticated proxy connection gets `407`
   and is closed immediately.
2. **Single-origin CONNECT allowlist:** Accepts ONLY
   `CONNECT <approved_host>:<approved_port>` matching the template's exact
   canonical origin. Plain HTTP (`GET http://...`), IP literals, alternate
   hosts, alternate ports, and non-CONNECT methods are dropped before any
   outbound socket is dialed.
3. **Pre-validated pinned public IP dial:** Reuses Tremelay's exact ADR 0005 /
   ADR 0006 `lookupBroker` -> `publicIPs` check ONCE before launch. Every DNS
   answer must be a public unicast IP. The proxy dials ONLY the copied
   `pinnedIP:approved_port`, never resolves DNS a second time, and ignores
   `HTTP_PROXY`, `HTTPS_PROXY`, and `ALL_PROXY`.
4. **TLS ClientHello SNI verification (no TLS MITM):** End-to-end TLS stays
   between Chromium and the authorized origin (`ignoreCertificateErrors: false`).
   On each accepted `CONNECT` tunnel, the proxy parses the initial TLS
   `ClientHello` record bytes before relaying, requiring TLS 1.2+ with exact
   SNI == `approved_host` (blocking non-TLS protocol smuggling or mismatched SNI
   on the tunnel).
5. **Independent connection & total byte budgets:** Caps total CONNECT tunnels
   (`4`) and total encrypted relayed bytes (`4 MiB`) per invocation.
6. **Defense-in-depth Chromium flags:** `--proxy-server=http://127.0.0.1:<netns_port>`,
   `--proxy-bypass-list=<-loopback>`,
   `--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1`,
   `--disable-quic`,
   `--force-webrtc-ip-handling-policy=disable_non_proxied_udp`.

#### Layer 3 — Browser-Native CDP Request/Response, Size, & TLS Pin Gate

Inside Chromium over private anonymous pipe FDs 3 & 4:

1. **All-target auto-attach:** `Target.setAutoAttach(autoAttach:true,
   waitForDebuggerOnStart:true, flatten:true)`. Any popup/new tab/window,
   `worker`, `shared_worker`, `service_worker`, or out-of-process iframe is
   immediately terminated (`Target.closeTarget`) and aborts fail-closed. The
   top-page service-worker registration API also refuses registration before
   site scripts can initiate an asynchronous worker fetch; the browser Fetch
   and target gates remain independent mandatory controls.
2. **Download & dialog refusal:** `Browser.setDownloadBehavior(deny)`; any
   `Browser.downloadWillBegin` or `Page.javascriptDialogOpening` aborts.
3. **Scheme & origin allowlist (`Fetch.enable` on `Request` + `Response`):**
   Only `https:` to exact canonical `template.login_url` origin is permitted.
4. **Individual response-size enforcement (`1 MiB` per decrypted HTTP response):**
   Enforced independently of the `4 MiB` encrypted proxy cap at the HTTP/CDP
   layer:
   - At `Fetch.requestPaused` (`Response` stage): if `Content-Length` header is
     present and `> 1 MiB` (`1 << 20`), immediately `Fetch.failRequest(BlockedByClient)`
     and abort.
   - Across `Network.dataReceived` events keyed by `requestId`: accumulate
     decrypted `dataLength` (and `encodedDataLength`) per individual request; if
     either exceeds `1 MiB` (catching chunked responses without `Content-Length`
     and compressed bombs), immediately abort (`Page.stopLoading` + `SIGKILL`).
5. **TLS certificate & optional SPKI pin enforcement (before credential fill):**
   - `Security.setIgnoreCertificateErrors(false)` and `securityState === "secure"`
     verified on `Network.responseReceived`.
   - When `template.tls_pin_sha256` is configured: call `Network.getCertificate`
     for the exact canonical origin BEFORE entering `CREDENTIAL_LOCK` /
     credential fill, parse the leaf DER cert with `crypto/x509.ParseCertificate`,
     compute `sha256.Sum256(cert.RawSubjectPublicKeyInfo)`, and constant-time
     compare against `template.tls_pin_sha256`. Any mismatch fails closed
     (`denied_destination` / TLS failure) with zero credential submission.
6. **Two-phase Fetch policy + pre-wire authority revalidation:**
   - **Phase `NAVIGATE`:** Permits `GET` to exact `template.login_url`
     (`resourceType == "Document"`, `frameId == topFrameID`). If
     `allow_same_origin_subresources == false` (default), all subresources are
     blocked. If `true`, only same-origin `GET` `Stylesheet`/`Script` up to `16`
     requests and `1 MiB` each are allowed. Any `3xx` at `Response` stage is
     aborted (`Fetch.failRequest(Aborted)`) as `denied_redirect`.
   - **Phase `CREDENTIAL_LOCK` (entered BEFORE validation/fill):** Blocks every
     outbound request EXCEPT **at most one (`1`)** top-level `Document` request
     matching `frameId == topFrameID`, `method == "POST"`, exact canonical URL
     `== template.action_url`, and `Content-Type` starting with
     `application/x-www-form-urlencoded`.
   - **Pre-wire authority revalidation inside `Fetch.requestPaused` (`Request`):**
     BEFORE calling `Fetch.continueRequest` on that single credential-bearing
     `POST`, the broker invokes `revalidate()` (`s.browserStillBound` under
     `Session.mu`) verifying session liveness, witness/reload adoption,
     `requireAgentToken`, agent active, grant unrevoked/unexpired, `credGen`,
     `template_rev`, and credential active. If ANY check fails, the broker calls
     `Fetch.failRequest(BlockedByClient)` and kills Chromium — **zero
     credential-bearing bytes ever reach the network**.
   - **Zero-redirect rule at `Response` stage:** Any `3xx` (`301`, `302`, `303`,
     `307`, `308`) is aborted immediately with `Fetch.failRequest(Aborted)`
     (`denied_redirect`, zero second hops).

### 5.3 Lockstep document/form/focus binding and race resolution

All DOM inspection runs inside a dedicated **isolated execution world**
(`Page.createIsolatedWorld(frameId: topFrameID, worldName: "tremelay_bind")`).

1. **Navigation identity & TLS pin:** Capture `(topFrameID, boundLoaderID)` on
   `Page.loadEventFired`. Verify `securityState === "secure"` and optional
   `tls_pin_sha256` via `Network.getCertificate`. Any unexpected
   `Page.frameStartedNavigating`, `Page.frameNavigated`, or `Page.frameAttached`
   taints the document and aborts immediately.
2. **Enter `CREDENTIAL_LOCK`** before touching any secret.
3. **Strict DOM, frame, `<base>`, overlay, & unsupported-dynamic-form check:**
   - Assert `window.top === window`, `window.frameElement === null`,
     `document.baseURI === template.login_url`, `window.location.href === template.login_url`,
     and `document.querySelectorAll('iframe, frame, object, embed, portal, base').length === 0`.
   - Exact `id`/`name` attribute match (`count === 1`) for `<form>`, password
     `<input type="password">`, optional username `<input type="text|email">`,
     and `<button|input type="submit">`; all inputs/submit bound to `el.form === form`,
     enabled, editable, connected, no conflicting `formaction`/`formmethod`/`formenctype`,
     and `target`/`formtarget` empty or `"_self"`.
   - **Unsupported dynamic forms denied:** Forms absent at `load`, multi-step
     wizards, Shadow DOM inputs, and `preventDefault()` + XHR/`fetch` submits
     fail closed.
   - **Deceptive overlay check:** Non-zero visible bounding box (`opacity > 0`,
     `visibility === "visible"`, `display !== "none"`) and 5-point
     `document.elementFromPoint(x, y)` hit-test verifying the exact bound
     element is topmost.
   - **Strong JS reference pin + `MutationObserver` + capture-phase focus lock:**
     Pin `pinned = { form, userEl, passEl, submitEl }` in the isolated world,
     attach a synchronous `MutationObserver` (`childList`, `subtree`,
     `attributes` on `document`), AND install capture-phase `focusin`/`focusout`/
     `blur` listeners tracking any unexpected focus transition off the target
     input. Also record initial value lengths of all other `<input>`/`<textarea>`
     elements in the document.
4. **First vault recheck (`browserStillBound`) before secret copy.**
5. **Race-hardened focus + injection + post-fill verification:**
   - In the isolated world, atomically re-assert `MutationObserver` clean,
     `pinned.passEl.form === pinned.form`, `pinned.form.action === template.action_url`,
     arm the focus-lock expecting `pinned.passEl`, focus `pinned.passEl` (and
     call `DOM.focus`), and assert `document.activeElement === pinned.passEl`
     with zero focus-escape events.
   - Inject password bytes via `Input.insertText` from a wipeable buffer (never
     interpolated into JS source); immediately wipe `secret` and command buffer.
   - **Immediate post-fill race check (before submit):** In the isolated world,
     assert zero focus-escape events occurred during injection,
     `document.activeElement === pinned.passEl`, `MutationObserver` clean,
     `pinned.passEl.value.length > 0` (length-only check, never returning
     characters!), and **no other input/textarea in the document changed length**
     (catching any focus-steal race into a non-password input!). Any violation
     aborts immediately and kills Chromium without submitting.
6. **Pre-submit revalidation & reference-bound submission:**
   - Re-verify `boundLoaderID` unchanged, `MutationObserver` clean, exact
     `pinned.form.action`/`method`/`enctype`/`target`, `pinned.passEl.form === pinned.form`,
     zero frames/`<base>`, and 5-point overlay hit-test on `pinned.submitEl`.
   - Call `HTMLFormElement.prototype.requestSubmit.call(pinned.form, pinned.submitEl)`
     from the isolated world.
   - Inside `Fetch.requestPaused` (`Request` stage), execute final
     `browserStillBound` revalidation BEFORE `Fetch.continueRequest` releases
     the `POST`.
   - At `Fetch.requestPaused` (`Response` stage), reject any `3xx` as
     `denied_redirect`, enforce `<= 1 MiB` response size, and check
     `status_code` against `template.success_status` (plus `success_element_id`
     if configured).
   - **Zero implicit retries** once `Fetch.continueRequest` releases the `POST`.

---

## 6. Process Isolation, Crash Recovery, Secret Flow, and Artifact Hygiene (BR-D3)

### 6.1 Process identity and OS isolation

- Runs strictly under **ADR 0033 Linux isolated mode** (`brokerUID:brokerGID`,
  `umask 0077`, `PR_SET_DUMPABLE=0`, `RLIMIT_CORE=0`, `TREMELAY_PASSPHRASE`
  refused; each agent under distinct `agentUID:agentGID`).
- Browser netns bridge and Chromium child run under `brokerUID:brokerGID` inside
  `CLONE_NEWUSER | CLONE_NEWNET` with `SysProcAttr{Setpgid: true, Pdeathsig: unix.SIGKILL}`,
  `RLIMIT_CORE = 0`, minimal sanitized environment (`HOME`/`XDG_*`/`TMPDIR` all
  inside ephemeral `0700` profile dir; `DISPLAY`/`WAYLAND_DISPLAY`/`DBUS_*`/
  `*_PROXY`/`TREMELAY_*` stripped), and `--remote-debugging-pipe` (FDs 3 & 4,
  zero TCP/Unix debugging sockets).
- Zero secrets ever appear in `argv`, `environ`, `/proc/<pid>/cmdline`, logs,
  errors, audit rows, notifications, screenshots, or traces.

### 6.2 Crash-recoverable process-tree and orphaned-profile cleanup

Normal `defer` cleanup and `Pdeathsig` alone are insufficient if the broker
process is killed abruptly (`SIGKILL`, OOM, power loss) or if Chromium spawns
subprocesses that detach or reparent:

1. **Subreaper + process-group tracking:** On Linux, the broker sets
   `PR_SET_CHILD_SUBREAPER` so orphaned browser descendants reparent to the
   broker while it lives, and launches every browser tree in its own process
   group (`Setpgid: true`).
2. **Durable run manifest (`<profile_dir>.meta`):** Before spawning the netns
   bridge/Chromium, the broker atomically creates `run-<rand>.meta` (`0600`,
   inside `profile_root`) recording `profile_dir`, `owner_uid`, `pgid`, `pid`,
   and `/proc/<pid>/stat` process `starttime` (updated immediately after spawn).
3. **Normal & error teardown:** Best-effort `Storage.clearDataForOrigin("all")`
   + `Browser.close` (2s cap) -> `SIGKILL` to the verified invocation group ->
   `/proc` sweep of broker-owned processes whose group is verified or whose
   argv contains the exact `--user-data-dir=<ephemeral_profile_dir>` -> reap
   only identified adopted descendants with PID-bound waits -> close `AF_UNIX` egress proxy -> `os.RemoveAll(ephemeral_profile_dir)`
   + remove `.meta` -> assert directory no longer exists.
4. **Unexpected-broker-crash orphan sweeper (`RecoverOrphanedBrowserProfiles`):**
   Runs automatically at:
   - **isolated daemon startup** (before accepting any agent connection),
   - **before every new browser invocation** (for stale/orphaned runs not in the
     broker's active run map), and
   - **daemon shutdown / `LOCK`**.
   For every leftover `run-*` directory or `run-*.meta` file in `profile_root`:
   - Reads `.meta` (if present), verifies `owner_uid == brokerUID`, checks
     `/proc` for processes owned by `brokerUID`. Trust a group only while its
     recorded leader matches `(pid, starttime, pgid)`; otherwise match only
     the exact `--user-data-dir=<profile_dir>` argument. Signal and reap
     individually identified descendants with PID-bound handles to prevent
     PID-reuse false kills or consuming another invocation’s children.
   - Sends `SIGKILL` to every matched process and process group, waits briefly
     for exit, and recursively deletes the orphaned profile directory, sockets,
     and `.meta` file.

---

## 7. Grants, Wire Surfaces, Audit/Witness Ordering, and Locked Limits (BR-D4)

### 7.1 Grant, TLV v1 (`35`–`38`), and MCP bindings

- **Operation:** `browser_form_login` (`OpBrowserFormLogin`) in `internal/vault/grant.go`.
  - Sole operation on the grant, exact `CredentialID` (`Type == "password"`,
    `State == "active"`), exact `TemplateID` + `TemplateRev`, `Resource == template.LoginURL`.
  - Forbidden: `CredentialClass`, SSH fields, HTTP broker fields, `KeyID`.
  - Updating a template increments `Revision++`; existing grants pinned to an
    older revision remain loadable on unlock (so vaults never corrupt) and fail
    closed on invocation (`denied_scope`).
- **Handle pinning (`internal/vault/agentcap.go`):**
  - `agentCapGrant` pins `grantID`, `credID`, `credGen`, `operation`, `resource`,
    `templateID`, `templateRev`.
  - **TLV v1 field IDs (coordinated after `#57`'s `31`–`34`, retired `16`–`19` untouched, `maxCapFields = 8` preserved):**
    - `35`: `capFieldTemplateID` (string, 32 lowercase hex)
    - `36`: `capFieldTemplateRev` (string, base-10 uint64)
    - `37`: `capFieldLoginOutcome` (string, `"submitted"` or `"rejected"`)
    - `38`: `capFieldSubmittedAt` (string, canonical UTC `RFC3339Nano`)
    - Reuses `15` (`capFieldHTTPStatus`) for `status_code`.
  - `list_capabilities` / `describe_capability` entry (7 fields): `handle`,
    `operation`, `resource`, `status`, `expiry`, `template_id`, `template_rev`.
  - `invoke_capability` input: **only `handle`**.
  - `invoke_capability` output (5 fields): `outcome`, `status_code`,
    `template_id`, `template_rev`, `submitted_at`.
  - Closed error codes: `browser_disabled`, `browser_busy`, `browser_failed`.
- **Go API & MCP (`internal/vault/mcp.go`):**
  - `AgentPrincipal.BrokerBrowserLogin(ctx context.Context, req BrowserLoginRequest) (BrowserLoginReceipt, error)`
    (not exported on `*Session`; `TestNoGetSecretMethod` updated per Invariant 13).
  - Exposed on `list_capabilities`, `describe_capability`, `invoke_capability`
    across `2026-07-28`, `2025-11-25`, and `2025-06-18`.
- **Session cancellation on vault lock:** `*Session` adds `sessionCtx` /
  `sessionCancel` canceled on `Session.Lock()` and `retireLocked()`, immediately
  killing any in-flight browser process group (`BR-08`).

### 7.2 Audit, risk classification, and rollback witness ordering

- **Audit actions (existing hash versions, no SQLite migration):**
  - `browser_login` (hash version 2: `agent_id`, `grant_id`, `credential_id`,
    `credential_type = "password"`, `operation = "browser_form_login"`, `result`).
  - `browser_template_create`, `browser_template_update`,
    `browser_template_delete` (hash version 1, secret-free and URL-free).
- **Risk classification (`internal/vault/risk.go`):**
  - `denied_ssrf` -> `ssrf` / `critical`; `denied_redirect` -> `redirect_escape` / `critical`;
    `denied_origin` -> `origin_mismatch` / `high`; `denied_revoked` -> `replay` / `high`;
    `denied_abuse` -> `rate` / `high`; `allowed`/`completed`/`upstream_error` -> `routine` / `info`;
    other denials & `failed` -> `expected_denial` / `low`.
- **Durability ordering:**
  1. `browser_login / allowed` commits + ADR 0034 witness finalizes BEFORE
     launching Chromium or copying password bytes.
  2. `browserStillBound` revalidates before password copy AND inside
     `Fetch.requestPaused` BEFORE `Fetch.continueRequest` releases the `POST`.
  3. Browser terminates and ephemeral profile is wiped.
  4. `browser_login / completed` (or failure/denial result) commits + ADR 0034
     witness finalizes BEFORE returning the receipt; failure withholds receipt.

### 7.3 Locked resource and concurrency limits

| Limit | Locked value | Behavior on breach |
| --- | --- | --- |
| Concurrent browser invocations per daemon | `1` default (config hard max `2`) | Immediate fail-closed `ErrBrowserBusy`; no queue |
| Total invocation wall-clock lifetime | `30s` | Cancel `ctx`, kill process group + `/proc` sweep, wipe profile, audit `upstream_error` |
| Navigation timeout (`Page.navigate` -> load) | `10s` | Abort before credential injection, wipe profile, audit `upstream_error` |
| Form submit timeout (`requestSubmit` -> response) | `10s` | No retry, kill process tree, wipe profile, audit `upstream_error` |
| Graceful close timeout before `SIGKILL` | `2s` | Unconditional `SIGKILL` `-pgid` + `/proc` sweep |
| Max HTTP requests in `NAVIGATE` stage | `1` (`allow_same_origin_subresources=false`); `16` (`true`) | Block extra request, abort before credential injection |
| Max HTTP requests in `CREDENTIAL_LOCK` / `SUBMIT` stage | `1` (exact bound `POST action_url`) | Block extra request, abort |
| Max CONNECT tunnels per invocation | `4` | Egress proxy refuses tunnel, aborts |
| Max single HTTP response/resource size | `1 MiB` (`1 << 20` bytes) | Enforced via CDP `Fetch` `Content-Length` + `Network.dataReceived` per-`requestId` |
| Max total proxy bytes transferred per invocation | `4 MiB` (`4 << 20` bytes) | Egress proxy terminates tunnel, aborts |
| Max incoming CDP pipe message size | `1 MiB` (`1 << 20` bytes) | Close pipe, kill process tree, abort |
| Max templates per vault | `64` | Reject enrollment (`ErrInvalid`) |
| Max implicit retries after ambiguous submission | `0` | Never retry |

---

## 8. Locked Acceptance Contract Mapping (`BR-01` – `BR-10`)

| ID | Required behavior and observable evidence | Implemented test(s) |
| --- | --- | --- |
| **BR-01** | Off by default; feature enabled + enrolled template + valid grant -> permitted agent invokes bound login against disposable trusted HTTPS fixture; fixture verifies synthetic login succeeded; agent receives only bounded fixed receipt. | `internal/vault`: `TestBrowserLoginDisabledByDefault`, `TestBrowserLoginHappyPathAndReceipt`; `cmd/tremelay`: `TestBrowserLoginHappyPathRealChromium` |
| **BR-02** | Wrong agent, `credGen`, handle, `template_rev`, expired/revoked grant, or rotated/revoked token fails before credential injection and before releasing the POST; existing authenticated connections tested; zero submissions on fixture. | `internal/vault`: `TestBrowserLoginAuthzBindingAndRevalidation`; `cmd/tremelay`: `TestBrowserLoginLiveRevocationAndTokenRotationOnOpenConn` |
| **BR-03** | Reject wrong origin/path, TLS errors, TLS SPKI pin mismatch, unapproved form action/method, foreign and same-origin iframes, changed/multiple matching fields, `<base>` tags, unexpected navigation; attacker fixture records zero credential-bearing requests. | `cmd/tremelay`: `TestBrowserLoginRejectsInvalidPageFormAndTLSPin` |
| **BR-04** | Document replacement, action mutation, deceptive overlay, focus-steal & DOM mutation races between validation/fill/submit, redirects (`301`/`302`/`303`/`307`/`308`), submission to alternate address/port, bad DNS/server identity, competing navigation, and OS netns direct-egress block. | `internal/browsercdp`: `TestNetnsBlocksDirectExternalEgress`, `TestEgressProxyBlocksNonApprovedOriginPortSNIAndRebinding`; `cmd/tremelay`: `TestBrowserLoginAdversarialRacesOverlaysAndRedirects` |
| **BR-05** | Isolated broker-owned browser context with no agent-readable profile, IPC, screen capture, debugging socket, DevTools, or automation trace; non-admin agent probes interfaces; user's normal browser untouched. | `cmd/tremelay`: `TestBrowserLoginRealOSIsolationAndAgentProbeRefusal` |
| **BR-06** | High-entropy synthetic password sentinels absent from agent results, audit/log/error output, notifications, screenshots, traces, argv, crash artifacts, and retained profiles; no cookies/headers/DOM/storage/raw response returned; tested across success, denial, crash, and timeout. | `internal/vault`: `TestBrowserLoginSentinelZeroLeakage`; `cmd/tremelay`: `TestBrowserLoginSentinelAbsentAcrossSuccessDenialCrashTimeout` |
| **BR-07** | Blocks unapproved third-party connections, alternate protocols, downloads, new tabs/windows, unauthorized subresources during credential-handling step; real hostile fixtures; cleanup handles service workers and persistent data. | `cmd/tremelay`: `TestBrowserLoginBlocksThirdPartyEgressPopupsDownloadsAndServiceWorkers` |
| **BR-08** | Enforce and test navigation timeout, submit timeout, request counts, individual `1 MiB` response size (declared & chunked), total `4 MiB` proxy cap, concurrency, browser lifetime, cancellation, shutdown, vault lock, zero implicit retry, AND orphan crash recovery after broker `SIGKILL`. | `internal/browsercdp`: `TestBrowserLimitsAndOrphanCrashRecovery`; `cmd/tremelay`: `TestBrowserLoginLifecycleLimitsLockNoRetryAndCrashRecovery` |
| **BR-09** | Every attempt attributable in audit without secrets or page content; durable `allowed` + witness precedes browser launch/credential use; durable completion + witness precedes receipt release; injected audit/witness failures withhold receipt; chain integrity & next-request revocation verified. | `internal/vault`: `TestBrowserLoginAuditWitnessOrderingAndFaultInjection` |
| **BR-10** | Full regressions on existing capabilities/vault/transport/isolation/witness; docs (`docs/browser-form-login.md`, `ARCHITECTURE.md`, `THREAT_MODEL.md`); unsupported platform, desktop mode, unpatched Chromium `< 158`, binary digest mismatch, writable binary, or missing sandbox fail closed. | `cmd/tremelay`: `TestBrowserLoginFailsClosedOnUnsupportedPlatform`, `TestBrowserLoginFailsClosedOnUnsupportedBrowserOrMode`; full CI (`ci.yml`, `test-linux.yml`, `test-windows.yml`) |
