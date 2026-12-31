# ADR 0042: Constrained browser read workflow after login

Status: **Proposed — Phase A design and acceptance contract only.** No product implementation is authorized by this draft. Acceptance requires independent review of this ADR before Phase B.

Issue: [#58](https://github.com/CharitonMedia/Tremelay/issues/58), Wave 2b (BR-D5 follow-on).  
Baseline: main `d15f013ff08211223ccca61edd142cac0bbb50a5` (includes merged PR #179 / ADR 0040). ADR 0041 is reserved by PR #180. [Prior planning note](https://github.com/CharitonMedia/Tremelay/issues/58#issuecomment-8262846444).

## Context and scope

[ADR 0040](0040-browser-form-credential-submission.md) provides an isolated Linux browser login receipt, then terminates the browser and destroys its ephemeral profile. BR-D5 deliberately leaves #58 open until a separately approved constrained post-login operation exists. This proposal adds one useful read-only vertical slice, not a general-purpose automation agent.

An agent can request one enrolled operation on a service with no API; the broker performs login and reads a fixed, approved result without exporting the browser session. The existing receipt-only operation must retain its current semantics. An ordinary HTML login cannot hide a form password from its authorized page. ADR 0040's owner-enrolled destination and same-origin page-code trust limits remain unchanged; this design is not a claim that a hostile or compromised authorized destination cannot communicate through its own content, timing, or state. The operator must review both the login form and enrolled data-bearing page. Typed projection minimizes disclosure but is not a general data-classification or covert-channel guarantee.

## Decision

### Separate, narrowly granted operation

Introduce a distinct `browser_read` operation (proposed name), disabled by default and supported only in ADR 0033 Linux isolated local broker mode, with a separate explicit human opt-in and an active exact-operation grant. Do not turn an existing login grant into permission to read. Authenticated MCP/agent capability discovery and invocation can use existing fixed tools with opaque handle-only invocation. No URL, selector, code, variable, credential, input parameters, or arbitrary output may be supplied by the caller. Exact wire field allocations must be coordinated against actual merged main before Phase B; this ADR allocates none.

The human control plane enrolls immutable versioned workflow definitions in encrypted vault state. A definition names one existing login template ID and revision, one exact canonical same-origin HTTPS result URL, and one to eight output fields, each bound to an exact unique ID on the target document. Output field keys must be human-chosen, bounded fixed identifiers; initial supported values are boolean or exact membership in a closed finite enum (at most 16 explicitly enrolled values per field, each at most 32 ASCII characters). No free text, numbers, attributes carrying arbitrary text, partial document, or unconstrained matches are permitted. Missing, duplicate, invalid, ambiguous, or oversized values fail the entire operation; no partial success. Enroll only fields whose meaning and permitted disclosure the human has reviewed. Return only typed projected values and fixed status/ID/revision metadata; cap complete serialized result at 4 KiB. No raw page-derived diagnostic, raw HTTP status body or dynamic metadata. Do not include secrets or session values in workflow definitions.

A grant pins the principal, operation, exact credential ID, current credential generation, workflow ID/revision, and login template ID/revision. Validate definitions and grants strictly at enrollment and invocation. Updating either definition invalidates old authority; stored old grants remain safely loadable under existing vault semantics and fail scope checks when invoked. Revocation, expiry, token rotation, lock, and credential replacement revoke live authority without automatic re-enrollment. No agent-facing management surface.

### One browser, one operation, no returned session

1. Verify actual enabled state, exact authenticated identity/grant/credential/revisions, and live witnessed vault state. Persist and finalize the allowed audit record before browser startup or credential use.
2. Start a fresh broker-owned, patched, pinned Chromium instance under ADR 0040's existing process isolation, sandbox, private IPC, and per-invocation ephemeral profile constraints. Reuse the reviewed login policy, document binding and credential submission checks within this single new operation; the login-only entry point remains unchanged.
3. Submit once, require the enrolled login success condition, and fail closed on any unsupported flow, including redirects. Keep any resulting authenticated cookies exclusively in this browser's isolated state. They are never obtained from, handed to, or transferred between agents or processes outside the broker boundary.
4. Execute exactly one top-level GET at the enrolled result URL with the same HTTPS origin, using this browser only. Allow no other post-login network requests, scripts loaded as subresources, frame attachments, arbitrary navigation or side effects initiated through broker actions. The browser's policy and independent egress controls still apply. An enrolled GET is an operator-reviewed read; neither HTTP method nor this design establishes that a dishonest server has no side effects.
5. Validate destination TLS and configured SPKI pin, exact document and loader identity, unambiguous field identity, and output schema. Extract only approved fixed predicates in the existing isolated-world model. Do not return raw strings, content, or diagnostic evidence on mismatch. If sensitive material is detected, withhold the result; treat this as defense in depth, not proof of absence of every possible encoding.
6. Kill/reap the browser tree, clear and remove its private profile and sockets, and enforce the existing orphan-recovery and lockdown controls. Finalize the secret-free witnessed completion audit and revalidate live authority before releasing the bounded result. On failure, cancel and clean up, emit only fixed outcome codes, and never auto-retry after an ambiguous submission. A completed external act cannot be recalled after transmission.

Recheck authority at the pre-copy, credential-bearing login release, post-login GET release, extraction, and result release boundaries. All checks use adopted current witnessed vault state; work that has already crossed the external boundary cannot be undone. Revocation must block later steps or disclosure, not be represented as retroactive cancellation of an earlier network effect.

### Custody and resource bounds

Preserve ADR 0040's current supported Chromium security floor and operator pinning, independent OS namespace/egress/CDP policy, explicit TLS verification, no redirects, distinct non-admin broker identity, process and IPC custody, trusted-ancestor file policy, cancellation, lock, and cleanup requirements. Existing aggregate limits apply to the whole workflow: maximum 30 seconds total, 10-second navigation and submission stages, 1 MiB per decrypted HTTP response, 4 MiB total proxy bytes, 4 CONNECT tunnels, existing 1/default (2 hard cap) concurrency, and zero implicit retries. The already permitted enrolled login navigation/subresource budget is unchanged; exactly one additional read request is allowed only after successful login and reauthorization. No extension of the aggregate time or size budget merely to accommodate the extra stage.

Use existing mature dependencies and security primitives, and existing capability, witness, audit and risk mechanisms. No new dependency or custom cryptography is proposed. Record an attributable secret-free allowed/completed/denied event using the existing audit grammar where compatible; if any new action or hash version is needed, Phase B must specify compatibility explicitly and test historical audit verification. Human workflow changes and their audit events must be atomic.

## Explicit non-goals

- General browser automation; unbounded navigation; arbitrary scripts, selectors or URLs from callers; arbitrary form submission after login; any post-login write operation.
- Third-party/IdP login, MFA or CAPTCHA automation, remote MCP exposure, desktop fallback, unsupported platforms, persistent sessions, reusable session handles, or sharing the user's browser.
- Raw credentials, cookies, session storage, request/response headers, HTML, DOM dumps, screenshots, traces, debug interfaces, or unrestricted page text in agent-facing output, diagnostics, logs, notifications or retained artifacts.
- Claiming protection from hostile enrolled destinations, compromised browser binaries, host root/kernel/hypervisor, or all covert channels. No deployment, real service integration, or live credentials during testing.

## Security and threat-model mapping

Invariants 1, 2, 3, 4, 5/5A, 6/6A, 7, 10, 11, 12, and 13 remain in force. Trust boundaries: the administrator enrolls the workflow/grant (1); the agent can request only the exact operation (2); the existing control plane manages encrypted definitions (3/5); the isolated broker retains browser custody (4); audit/witness and risk notification are secret-free (6/7); only the explicitly enrolled destination receives authorized network effects (8). Threats addressed include scope escalation, secret extraction and reflection, replay, destination confusion, abusive repetition, audit tampering, and unauthorized disclosure. Existing threat model limits are not weakened.

## Proposed acceptance contract (WF-01 through WF-07)

All fixtures are disposable and use unique high-entropy **synthetic** sentinels. No real credentials, external production account, or production deployment. Tests must exercise the shipping isolated broker/capability entry point, not merely a mock evaluator.

| ID | Required acceptance evidence |
| --- | --- |
| WF-01 | Disabled mode, missing workflow grant, and unsupported platform refuse before browser startup. Positive real Chromium + disposable HTTPS fixture demonstrates exactly one approved login and one enrolled GET, returns only approved boolean/enum fields within the 4 KiB result cap, and terminates the browser/profile before release. Existing receipt-only login still works unchanged. |
| WF-02 | Wrong principal/handle/credential generation, stale workflow or template revision, revoked/expired grant or credential, rotated/revoked token, and lock fail closed. Synchronize tests at pre-copy, pre-login transmission, between login and read, pre-extraction, and pre-result release; observe no later unauthorized network request or returned result. Revoke while existing client connection is open, not merely on reconnect. |
| WF-03 | Adversarial real browser fixtures and network observations verify exact destination/method/document identity, TLS/pin, zero redirects, no alternate origins, unexpected frames/navigations, unapproved background requests, or post-login writes. Existing ADR 0040 OS network isolation and independent proxy checks continue to pass. |
| WF-04 | Reject absent, duplicated, ambiguous, changed, invalid, oversized or non-schema-approved fields; reject unknown enrollment keys and unapproved caller input. Test numeric/free-text and extra-field rejection and full-result withholding on any invalid field. Demonstrate password, synthetic session/cookie, and CSRF sentinels absent from agent output, audit/notifications/errors and retained artifacts under success, denial, failure and timeout; inspect process/IPC/profile custody with distinct OS identity. No raw response or partial projection on failure. |
| WF-05 | Real browser tests demonstrate timeout, cancellation, vault lock, process/sibling isolation, concurrency, per-response and aggregate bytes, exact read count, no implicit retry, and orphan/profile cleanup after broker crash; no surviving browser/egress process or retained profile after recovery. Enforce the existing aggregate limits over login plus read. |
| WF-06 | Every attempted workflow attributed in secret-free audit. Witness finalized before launch/network authority and before result release. Fault injection before and after network transitions/result finalization verifies no unauthorized later steps or output if durability/revalidation fails; chain integrity and historical row compatibility verified. Audit must not imply already-sent network effects were reversed. |
| WF-07 | Preserve BR-01–10, including actual patched Chromium and real isolated OS tests, plus existing vault, grant, HTTP/OAuth/SSH/TOTP/DB, remote MCP and witness regression coverage. Full repository test matrix, race, vet, vulnerability and required rule checks pass. Updating operator guide, architecture and threat-model documentation is mandatory in Phase B; include clear scope, limits and operational custody instructions. No completion claim until independent acceptance evidence. |

## Review gate

Phase A review checks this proposed trust boundary, scope, and test contract. Phase B must implement only the accepted contract, coordinate ADR/wire IDs against current main, follow AGENTS.md's three-cycle supervisor rule, and produce exact-head independent review and CI evidence. Issue #58 stays open pending implementation and acceptance. This design does not alter ADR 0040 or authorize product implementation.
