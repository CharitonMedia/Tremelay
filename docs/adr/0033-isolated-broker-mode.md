# ADR 0033: Isolated local broker service mode

Status: Proposed; implementation and adversarial evidence required

## Context and security contract

ADR 0024 intentionally trusts one UID or SID. The existing daemon rejects
foreign peers before authentication, so changing filesystem permissions alone
cannot isolate agents. The documented desktop mode remains compatible but is
not a boundary between processes running under that same identity.

Provide an opt-in local service mode. No remote transport, shared vault,
multi-human model, agent-facing secret retrieval or new cryptography.

## Proposed design

* A dedicated non-administrator OS service identity owns the daemon, its
  executable/configuration, vault and audit state. Agents run under separate
  non-administrator identities or equivalent OS-enforced sandboxes. Never
  accept a caller-supplied identity as proof of identity.
* A trusted administrator provisions an exact mapping between the OS peer
  identity and one existing agent ID. Token verification is still required
  and must bind to the mapped agent, including its current generation.
  Refuse mismatches before any credential-backed call. Do not accept a
  wildcard identity or permit one agent to impersonate another.
* Use a broker-owned local endpoint with narrowly granted connect rights,
  kernel peer identity verification and fail-closed creation and ownership
  checks; clients independently verify the broker endpoint before sending the
  token. Token files remain readable only by their intended agent; broker
  and administrator have explicit custody roles.
* Retain owner-only control-plane authorization, including lock and vault
  modification. Agent permissions may never expose an administrative verb.
  No shared group grants that allow agent writes to another agent's files,
  the broker executable, endpoint parent, configuration, or vault.
* The existing desktop path remains unchanged; no mode silently falls
  back to it. Implement and verify Linux first; isolated mode on Windows
  and macOS must explicitly fail closed until platform-specific peer and
  file ACL evidence is available. Windows named pipe SID checks and macOS
  peer credentials require separate design review and tests.
* Avoid secrets in service environment, arguments, diagnostics and core
  dumps. Process inspection from non-admin agent identities must fail.
  Root/admin or kernel compromise is outside this boundary.

## Locked acceptance before implementation

1. Two real unprivileged OS identities can use only their own grants via
   the existing MCP relay and SSH signing path; existing desktop clients
   still work without deleting/recreating any agent.
2. A valid token for B presented by A cannot authenticate as B; neither can
   A read B's token, vault, broker process memory, or change its executable,
   endpoint, policy, grants, checkpoint, or audit files.
3. Incorrect peer, stale/revoked token, endpoint substitution, and crafted
   lock/control-plane requests fail closed, with attribution only where
   authenticated; no trust in presented identity metadata.
4. Startup refuses unsuitable ownership/permissions and unspecified modes,
   including an unsupported isolated platform. Test on actual platform OS,
   not just mocked UID/SID. Preserve all prior security tests.
5. Document provisioning, recovery, token rotation, and the limits on host
   administrator compromise. Production credentials stay out of test fixtures.

This PR is the architecture proposal only. It does not implement or certify
isolated service mode.
