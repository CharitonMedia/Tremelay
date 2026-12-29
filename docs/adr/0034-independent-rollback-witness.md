# ADR 0034: Independent rollback witness

Status: Accepted pending owner veto

## Context

[ADR 0016](0016-local-checkpoint-backup.md) verifies a backup artifact against
a host-supplied checkpoint. [ADR 0024](0024-headless-unlock-daemon.md) verifies
audit-chain continuity while a daemon session stays resident. Neither proves
that an authentic historical snapshot is current after restart: if an older
vault copy and its matching historical checkpoint are restored after a grant or
agent token was revoked, the old pair still verifies and revoked authority
returns.

This ADR specifies an independently protected, persistent monotonic rollback
witness using only Tremelay's existing authenticated audit chain, vault
identity, and OS file/ACL primitives. No external database, remote service, or
new cryptographic primitive is added.

## Decision

### 1. Modes: hardened witness mode vs. desktop legacy mode

- **Desktop / legacy mode** (default when no witness is configured): preserves
  existing `Create`, `Unlock`, `Restore`, `daemon`, and CLI behavior with its
  documented limit (no cross-restart rollback protection).
- **Hardened witness mode** (explicitly opted into via `vault create --witness
  PATH`, `witness init --path PATH --witness PATH`, `--witness PATH`, or
  `TREMELAY_WITNESS`):
  - Seals `"witness_required": true` inside the DEK-authenticated encrypted
    document (`document.WitnessRequired`). Because this flag is AEAD-protected
    under the DEK, an unprivileged writer cannot strip it.
  - Legacy `Unlock` and legacy `Restore` (without `--witness`) fail closed with
    `ErrWitness` on any vault whose encrypted document has
    `witness_required: true`, preventing accidental downgrade or CLI bypass.
  - Even for a pre-enrollment legacy snapshot (taken before `witness init`,
    where `witness_required` is absent), hardened `UnlockWithWitness`,
    `RestoreWithWitness`, and `daemon --witness` always verify the witness
    before trusting the document and refuse the stale snapshot.
  - Missing, inaccessible, improperly permissioned, corrupt, stale, or
    divergent witnesses fail closed (`ErrWitness`). Normal unlock and restore
    never auto-create a missing witness.

### 2. Witness record format

The witness is a strict, canonical JSON file bounded to 2048 bytes carrying no
secrets, passphrases, or filesystem paths:

```json
{
  "version": 1,
  "vault_id": "<32 lowercase hex>",
  "committed": {"seq": 12, "hash": "<64 lowercase hex>"},
  "pending": {
    "prev": {"seq": 12, "hash": "<64 lowercase hex>"},
    "next": {"seq": 13, "hash": "<64 lowercase hex>"}
  }
}
```

- `version` is `1`.
- `vault_id` pins one vault; any other vault fails closed.
- `committed` records the latest finalized authenticated audit head
  (`vault.audit_seq`, `vault.audit_head`). Because each audit hash commits via
  SHA-256 to the entire preceding chain, matching `(seq, hash)` detects both
  older snapshots and equal-sequence or higher-sequence forks.
- `pending` is omitted when idle and present only between `Prepare` and
  `Finalize`. When present, `pending.prev` MUST equal `committed` and
  `pending.next.seq` MUST be strictly greater than `pending.prev.seq` with a
  distinct 64-hex hash. During initial creation (`CreateWithWitness`),
  `committed` may be `{0, ""}` solely while `pending` binds `{0, ""} -> {1, H1}`.
- Parsing rejects unknown fields, non-canonical JSON, truncated/empty/oversized
  files, and broken state invariants.

### 3. OS custody boundary and path independence

A witness MUST NOT be a sibling file that a vault-directory writer can replace:

- **Path hygiene:** Symlinks are rejected in every component (file and all
  ancestors). SQLite sidecar names (`-journal`, `-wal`, `-shm`) are refused.
- **Directory independence:** The witness file MUST NOT sit in the vault's
  directory or in any subdirectory of the vault's directory.
- **Unix custody:** The witness directory MUST be owned by the current effective
  UID with mode `& 0o077 == 0` (`0700`). The witness file and `<witness>.lock`
  file MUST be regular files owned by the current effective UID with mode
  `& 0o077 == 0` (`0600`). In isolated service deployments, provision the
  witness directory outside agent-writable locations under the broker's own
  service account.
- **Windows custody:** The witness directory, witness file, and lock file MUST
  have a protected owner-only DACL naming only the current user's SID
  (`O:<SID>G:<SID>D:P(A;;GA;;;<SID>)`), verified by reading the security
  descriptor back from the path/handle. Default inherited directory ACLs (which
  include `SYSTEM`/`Administrators`) are refused. `tremelay witness mkdir --dir
  PATH` (`vault.CreateWitnessDir`) provisions an owner-only directory portably.

### 4. Crash-recoverable Prepare / Commit / Finalize protocol

All witness-verified reads and all authenticated vault commits serialize under
one exclusive cross-process lock: an in-process per-path mutex plus an OS file
lock on `<witness>.lock` (`flock(LOCK_EX)` on Unix, `LockFileEx` on Windows).
Strict lock ordering is always:

`Session.mu -> witnessLock -> vaultWriteMu -> SQLite BEGIN IMMEDIATE`

Every authenticated commit (`Session.commitBatchWrap`, covering vault creation,
unlock, credential mutations, agent/token/grant lifecycle, broker/attest/SSH
operations, audit archive, and passphrase/DEK rekey) executes under
`witnessLock`:

1. **Verify / Reconcile:** Read witness and verify `vault_id`. If `pending` is
   set (a previous process crashed mid-commit), reconcile unambiguously against
   SQLite (see below). If another process legitimately advanced `committed`
   ahead of the session's cached sequence, return `ErrStale` without writing.
   Any mismatch, rollback, or fork retires the session (`s.defunct = true`) and
   returns `ErrWitness`.
2. **Prepare:** Atomically write `{committed: C, pending: {prev: C, next: N}}`
   to an owner-only temporary file in the witness directory, `fsync` the file,
   `rename` (or `link` for `init` to enforce `O_EXCL`) onto the witness path,
   and `fsync` the witness directory.
3. **Commit:** Execute the existing `synchronous=FULL` SQLite transaction
   (`writeTx`) committing the resealed document and audit row(s) through `N`.
   If SQLite fails before committing, best-effort restore `{committed: C}` while
   holding the lock and return the error.
4. **Finalize:** Atomically write `{committed: N}` (clearing `pending`), `fsync`
   the file, `rename` onto the witness path, and `fsync` the witness directory.
   If Finalize fails, retire the session and return `ErrWitness`: no external
   operation (credential read, Ed25519 signature, SSH signature, or HTTP
   request) is released until Finalize succeeds.

**Unambiguous crash recovery (`reconcileWitnessLocked`):**

| Crash boundary | Vault head on disk | Witness on disk | Recovery action |
| --- | --- | --- | --- |
| Before Prepare rename | `C` | `committed: C` | Matches `C`; proceed |
| After Prepare, before SQLite commit (or SQLite rollback) | `C` | `committed: C, pending: C->N` | Vault equals `C` (`C.seq > 0`): clear `pending`, keep `C` |
| After SQLite commit, before Finalize | `N` | `committed: C, pending: C->N` | Vault equals `N` AND chain contains `C` (or row 1 `vault_create` for `C.seq == 0`): promote `N` to `committed`, clear `pending` |
| Older snapshot `< C` or forked head `!= C, N` | `Old` or `N'` | `committed: C` (with or without `pending`) | Fail closed (`ErrWitness`); witness untouched |

### 5. Verification points and lifecycle integration

- **Fresh unlock & daemon startup:** `UnlockWithWitness` pre-checks witness
  custody and state before KDF/denial append, then acquires `witnessLock`,
  re-reads the vault snapshot, reconciles any unambiguous `pending` state,
  verifies the document, and commits `vault_unlock / allowed` via
  Prepare/Commit/Finalize.
- **Pre-operation verification (resident daemon):** Every `Session.begin()`
  calls `adoptWithWitnessLocked` under `witnessLock`, checking witness custody,
  reconciling any crashed sibling process's `pending` state, adopting newer
  witness-verified commits from the human CLI without restarting the daemon,
  and retiring the session with `ErrWitness` (causing `tremelay daemon` to lock,
  zeroise, and exit 1) on any missing, tampered, or mismatched witness.
- **Locked-denial suffixes:** Wrong passphrases on a current vault append a
  canonical locked-state `vault_unlock / denied` row without mutating the
  authenticated head or the witness. Wrong passphrases on a rolled-back or
  foreign vault fail immediately with `ErrWitness` without mutating that file.
  The next valid unlock incorporates the denial suffix and advances the witness
  from `C` to `N` (`N.seq > C.seq`).
- **Backup & Restore:** `Backup` stays read-only and emits a `Checkpoint` as in
  ADR 0016. `RestoreWithWitness` verifies checkpoint digest/tip, passphrase,
  AND witness agreement before staging and again after linking; a stale snapshot
  with its valid historical checkpoint is refused with `ErrWitness`.
- **Audit Archive:** `ArchiveAudit` commits through `commitBatchWrap` (keeping
  at least the newest pre-archive row `C` in the vault while appending
  `audit_archive / allowed` as `N`), so both normal advance and post-commit
  crash recovery preserve chain continuity. `VerifyAuditWithWitness` verifies
  the vault, any archive files back to row 1, and finalized witness agreement.
- **Rekey (`ChangePassphrase`):** Commits the new wrap, fresh DEK ciphertext,
  and `vault_passphrase_change / allowed` through `commitBatchWrap`, preserving
  `witness_required: true`. A running daemon observes `passphraseChangedAfter`,
  zeroises its key, signals `Rekeyed()`, and exits; restarting with the new
  passphrase and `--witness` unlocks cleanly.

### 6. Explicit owner-authorized emergency recovery

Normal operations never silently bless older state. If the live vault is
irrecoverably lost and only an older backup exists:

1. `tremelay vault restore --input OLD.db --path NEW.db --checkpoint-file OLD.cp --allow-emergency-unwitnessed-restore`
   publishes the older snapshot while printing a warning; `witness_required`
   remains sealed, so normal `Unlock`, `UnlockWithWitness`, and `daemon` still
   refuse it.
2. `tremelay witness reset --path NEW.db --witness WITNESS --confirm-rollback-reset`
   requires both owner passphrase authentication of `NEW.db` and the explicit
   `--confirm-rollback-reset` flag. It commits a version-1 `witness_reset /
   allowed` row into the audit chain first and then re-anchors the witness. A
   crash between the two still fails closed until the owner re-runs reset.
3. This command is human-CLI / host-only and is never exposed over the daemon
   socket, MCP, or agent APIs.

## Alternatives considered

- **Advancing the witness only on grant/token mutations (skipping ordinary
  unlocks and broker rows).** Rejected. Every Tremelay session operation
  already commits through `commitBatchWrap`, including containment suspensions
  inside broker responses and archive cuts. Advancing on every authenticated
  commit gives one choke point, eliminates unwitnessed-mutation gaps, and keeps
  crash recovery strictly exact-head without scanning divergent histories.
- **Sibling witness file in the vault directory.** Rejected. Anything with write
  access to the vault directory could swap both files together.
- **Auto-creating a missing witness on unlock.** Rejected. Deleting the witness
  file would silently disable rollback protection.
- **External database or remote timestamp service.** Rejected by scope: Tremelay
  stays self-contained with zero new dependencies or cryptographic schemes.

## Security implications and remaining limitations

- **What this closes:** An authentic older vault paired with its valid
  historical checkpoint cannot reinstate revoked grants or tokens across
  restarts, restores, or daemon launches. Equal-sequence and higher-sequence
  forks, wrong vault IDs, missing/inaccessible/corrupt witnesses, and accidental
  legacy-mode bypasses all fail closed.
- **What remains outside this boundary:**
  - A same-host OS administrator (or whole-host VM/disk snapshot rollback that
    reverts both the vault and the protected witness directory together) can
    still roll back both files. Defending against administrator or whole-host
    rollback requires an external off-host witness, which is out of scope here.
  - On single-user desktop machines where all processes share one OS account,
    the witness prevents accidental stale restores and enforces separate-path
    hygiene, while cross-principal OS enforcement requires running the broker
    under a distinct OS account whose witness and vault directories agents
    cannot write.
  - On Windows, directory `fsync` is bounded by OS/filesystem support (same
    limit as ADR 0016); file-level `FlushFileBuffers` runs on every write.
  - Between SQLite commit and witness Finalize, a hard crash leaves `pending`
    allowing unambiguous recovery to either `C` or `N`; once Finalize
    completes (before any external operation is released), `C` is permanently
    rejected.

## Consequences

- Desktop legacy mode remains 100% compatible when `--witness` /
  `TREMELAY_WITNESS` is not used.
- Hardened vaults carry `witness_required: true` and version-1 `witness_init` /
  `witness_reset` audit actions; older binaries lacking those actions fail
  closed on verification (upgrade only, same as ADR 0029).
- Hardened commits pay two small atomic witness writes plus exclusive witness
  locking per commit.

## Tests and verification

- `internal/vault/witness_test.go`:
  - `TestWitnessRevokeGrantAndTokenSurvivesRestartAndBlocksRollback` (acceptance 1)
  - `TestWitnessBlocksPreEnrollmentLegacySnapshot` (pre-enrollment rollback + legacy session retirement)
  - `TestWitnessFreshUnlockRefusals` (acceptance 2: missing witness, equal-sequence fork, higher-sequence fork, wrong vault ID, locked-denial suffix, corrupt/malformed payloads)
  - `TestWitnessFaultInjectionEveryBoundary` and `TestWitnessFaultInjectionCreate` (acceptance 3: injected faults at every prepare/commit/finalize write, fsync, rename, and post-commit boundary; verifies external signatures are withheld and authority never regresses)
  - `TestWitnessConcurrentSessionsCannotBypassOrFork` (acceptance 4: concurrent sessions under `-race`)
  - `TestWitnessArchiveBackupRestoreRekey` (acceptance 4: archive + crash recovery, backup/restore with suffix, passphrase/DEK rekey + resident `Rekeyed()`)
  - `TestWitnessEmergencyRecoveryProcedure` (acceptance 6: explicit emergency restore + `ResetWitness` authorization and audit row)
- `internal/vault/witness_unix_test.go` and `internal/vault/witness_windows_test.go`:
  - `TestWitnessUnixOSCustodyBoundary` and `TestWitnessWindowsOSCustodyBoundary` (acceptance 5: sibling/child refusal, symlinks, sidecar names, Unix modes / Windows protected DACLs, inaccessible witness)
- `cmd/tremelay/witness_test.go`:
  - `TestCLIAndDaemonRollbackWitnessEndToEnd` (full CLI + live daemon lifecycle, live revocation, bypass refusal, stale restore/daemon refusal, deleted-witness daemon lock/exit 1, explicit emergency recovery)
  - `TestCLIWitnessFlagParseErrorsOmitSentinel` (flag parse error safety)
