# ADR 0032: Durable alert acknowledgement

Status: Accepted pending owner veto

Amends ADR 0028. Use committed notification decisions as the durable queue;
reserve all attempts for a bounded batch atomically in one audit transaction
before invoking a secret-free helper. The external helper acknowledges the
entire batch by successful exit (status 0). Only then record delivered in one
atomic outcome transaction, after re-verifying and adopting any concurrent
control-plane commits or audit archives that landed while the helper ran. A
failed or ambiguous run stays eligible under the existing two-attempt cap.
This is bounded at-least-once attempt semantics, not guaranteed human receipt.
Receivers should deduplicate sequence/hash. The daemon polls in a separate
goroutine; it maintains the 100-alert batch and 30-second rate limits without
making agent requests wait on the helper, and locks and exits non-zero if
polling observes an unverifiable vault. A final bounded attempt occurs before
locking on normal shutdown. Pending rows are recoverable on restart while
retained in audit history; archival and retry exhaustion remain explicit
operational limits.

Acceptance: fail, timeout, partial write, process termination and restart
must never produce false successful delivery. Successful helper exits produce
durable delivery outcomes; no duplicate attempts surpass the cap. Verify
agent calls remain responsive and helper stderr/credentials stay out of audit.

## Tests

`TestDeliverPendingBatchRetryAndCap`,
`TestDeliverPendingBatchCrashMidFlightAndRestart`,
`TestDeliverPendingBatchAtomicReservationAndOutcomeFault`,
`TestDeliverPendingBatchBound100AndIndexOnly`,
`TestDeliverPendingBatchConcurrentAgentAndControlPlaneCommit`,
`TestDeliverPendingBatchArchiveDuringCallback`,
`TestDeliverPendingBatchAuditIntegrityTamperDetection`,
`TestAlertSinkFailurePartialWriteTimeoutAndPassphraseStrip`,
`TestAlertSinkRunRetriesWithinCapAndRateLimits`,
`TestDaemonAlertPartialFailureAndRestartRecovery`,
`TestDaemonAlertHardCrashAndRestartRecovery`,
`TestDaemonAlertSlowHelperDoesNotBlockAgentsOrControlPlane`,
`TestDaemonAlertPollerLocksOnTamperedVault`,
`TestAlertCommandValidationAndEnvCrossPlatform`,
`TestDaemonAlertCommandReceivesHighRiskEvents`, and
`TestAlertSinkAcknowledgesHelperExit`.
