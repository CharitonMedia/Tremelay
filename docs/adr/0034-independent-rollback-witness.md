# ADR 0034: Independent rollback witness

Status: Proposed; implementation and adversarial evidence required

## Context

ADR 0016 verifies an artifact and a supplied checkpoint. ADR 0024 verifies
continuity while a session is resident. Neither proves an authentic historical
snapshot is current after restart. Revoked grants and tokens may reappear if
both the vault and its historical checkpoint are restored.

## Proposed design

Maintain a trusted, independently protected monotonic witness of the most
recent accepted vault identity and authenticated audit sequence/hash. A witness
is not merely a sibling file the same agent or vault-directory writer can
replace. For isolated service mode, provision witness custody outside agent-
writable locations. A same-host OS administrator remains trusted; resisting
administrator or whole-host rollback requires an external witness outside
that host, not an implied guarantee.

The witness must advance for authority-changing commits (including grant and
token lifecycle and rekey) and retain sufficient chain information to detect
forks, not only a sequence number. Verify it on fresh unlock, before serving
any credential-backed operation, and at snapshot restore. An unknown vault,
older or divergent state, missing required witness, or witness I/O failure
must fail closed in hardened mode. Preserve an explicitly named legacy mode
with documented limits; never downgrade automatically.

Design the mutation/witness protocol as an explicit crash-recoverable
prepare/commit/finalize state machine before coding. The prepared record must
bind the previous and expected next authenticated heads, with atomic durable
witness writes and exclusive writer serialization; permit recovery only from
an unambiguous matching state. An external operation may not be released until
the needed authority state is witnessed. Integrate archives and backup/
restore with the retained anchor, locked-denial suffix, rekey, and legitimate
recovery. No new cryptography; use existing authenticated audit and identity.

## Locked acceptance before implementation

1. Authorized change, close, restart: current vault opens and revoked token
   or grant remains refused. Older vault plus its valid old checkpoint fails.
2. Fresh unlock refuses equal-sequence divergent head, wrong vault ID,
   missing/wrong witness, inaccessible witness and stale restore.
3. Fault injection at every vault/witness write and fsync boundary leaves a
   recoverable matching state or a closed broker; never regresses authority.
4. Concurrent human CLI and daemon lifecycle changes cannot bypass or fork
   the witness. Archive, backup, restore and rekey preserve verification.
5. Agents cannot write witness or vault state. Prove the actual OS custody
   boundary; no promise against full administrator or whole-machine rollback.
6. Recovery procedures explicitly identify any emergency reset that would
   weaken guarantees, require owner authorization, and never silently bless
   older state. Tests use synthetic credentials.

This PR is the architecture proposal only. Production rollback protection is
not implemented until the acceptance tests pass.
