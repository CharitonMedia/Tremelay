# ADR 0032: Durable alert acknowledgement

Status: Proposed

Amends ADR 0028. Use committed notification decisions as the durable queue;
reserve attempts in the audit chain before invoking a secret-free batch.
The external helper acknowledges the entire batch by successful exit. Only
then record delivered. A failed or ambiguous run stays eligible under the
existing two-attempt cap. This is bounded at-least-once attempt semantics,
not guaranteed human receipt. Receivers should deduplicate sequence/hash.
The daemon polls in a separate goroutine; it maintains the 100-alert batch
and 30-second rate limits without making agent requests wait on the helper.
A final bounded attempt occurs before locking. Pending rows are recoverable
on restart while retained in audit history; archival and retry exhaustion
remain explicit operational limits.

Acceptance: fail, timeout, partial write, process termination and restart
must never produce false successful delivery. Successful helper exits produce
durable delivery outcomes; no duplicate attempts surpass the cap. Verify
agent calls remain responsive and helper stderr/credentials stay out of audit.
