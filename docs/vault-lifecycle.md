# Human vault lifecycle commands

These commands are human host-custody
operations. They do not add agent raw-secret access or lost-passphrase recovery.

## Change a passphrase

```sh
tremelay vault change-passphrase --path /canonical/path/vault.db
```

Use a terminal. Enter the old passphrase, then the new value twice; none is echoed.
This command ignores `TREMELAY_PASSPHRASE` and refuses piped input. The replacement
must differ and must contain 8–1024 bytes. This length check is not a guarantee of
strength or a compromised-password check. No passphrase belongs on the command line. Ctrl-C or a caught SIGINT/SIGTERM
during a prompt restores the terminal; after authentication it records a fixed
change denial. Uncatchable termination, power loss, and OS restore failures cannot
guarantee terminal cleanup. The process/PTY regression tests exercise Linux;
Windows/macOS terminal and signal behavior has not been directly tested.

A fresh data-encryption key is generated, every credential is re-encrypted under
it, and the new wrap and the audit change commit together, so an old backup plus
the old passphrase cannot read what the vault holds now. A running `tremelay daemon`
locks and exits on its next agent call; start it again and unlock with the new
passphrase. Agents, grants and tokens are unchanged. Wrong old input, rejected replacement, mismatched
confirmation or a failed transaction leave the original passphrase in authority.
Denials may append audit rows. A stale session cannot overwrite the new wrap.
Stop other instances first. A change cannot revoke a key already held in another
process or protect against a compromised host. Existing snapshots and copies still
require the passphrase they had when made. Keep that information securely.

After success, `audit verify` can authenticate the current vault with the new
passphrase without writing it. Older binaries lacking the new audit action fail
closed after a change; use the current build for changed vaults.

## Archive old audit rows

The audit log grows with every attempt, and every unlock reads and checks all
of it. When unlocking gets slow, move the old rows to a file:

```sh
umask 077
tremelay audit archive --path /canonical/vault.db --out /canonical/archives/audit-001.jsonl
```

The command writes the oldest rows to the new file. It removes them from the
vault only if the file reads back as exactly those rows at the moment they are
deleted. It keeps the newest 1000 rows; `--keep N` changes that. It prints one
JSON line: the first and last sequence archived, the last row's hash, how many
rows went, and how many the vault holds now. The output file must not exist,
and its path must contain no symlink. Its name cannot contain `-journal`,
`-wal` or `-shm`: SQLite keeps files with those endings beside a database and
deletes them when it likes.

The log is still one chain. The rows that stay keep their numbers, and the
vault records, inside its encrypted part, which row its log now follows.
Nobody without the passphrase can move that point: removing more rows, or
putting old ones back, fails verification. See
[ADR 0029](adr/0029-audit-archive.md).

Check a vault against all of its archive files, oldest first:

```sh
tremelay audit verify --path /canonical/vault.db --archive /canonical/archives/audit-001.jsonl --archive /canonical/archives/audit-002.jsonl
```

The first line is the chain tip, as before. The second says which rows the
files hold. Passing means the files and the vault together are the whole
history, from row 1. A changed line, files out of order, another vault's file,
or a file that does not end where this vault's log begins all fail as an audit
failure. Files that are right but do not reach back to row 1 fail with
"archive files do not reach back to row 1": an older file is missing from the
command, or the front of one was removed.

What to know before you run it:

- **The file is the only copy of those rows.** It holds no secret, but it
  names your agents, credentials and grants and everything they did. Keep it
  the way you keep a backup. A changed or shortened file is caught when you
  verify it against the vault. A lost one is gone.
- **Read the file only after it verifies.** It is one JSON object per line.
- **`audit list` and `audit get` cover the rows in the vault.** An archived
  row is in its file.
- **A running daemon may lock.** A daemon accepts another process's changes
  only while the last row it checked is still in the vault. That row is
  among the newest, so the default of 1000 kept rows leaves it there. With a
  small `--keep` the daemon locks and exits 1 on its next call; start it
  again.
- **Repeated-denial counting starts from the kept rows.** An alert that was
  decided but never delivered, and whose rows were archived, is not retried.
- **A failed archive cleans up after itself.** If the rows are still in the
  vault it removes its file, and you can run it again under the same name.
  Only when it cannot tell does it leave the file and say so. Do not delete
  that file on a guess. Run `tremelay audit list --path VAULT --limit 1`: if
  the first `seq` is 1, or no higher than the first row in the file, the
  vault still holds those rows and the file is a spare. If it is higher, the
  file is the only copy: keep it, and check it with `audit verify --archive`.
  If the vault no longer opens at all, keep the file. The same check sorts
  out a file left behind by a crash or an interrupted run, which leaves it
  without saying anything.
- **The command can report a stale session.** Other writers got in first
  five times running, or another archive ran at the same moment. It cut
  nothing and left no file. Run it again.
- **Older builds refuse a vault once this command has run on it,** even if
  it refused. Upgrade only.
- **The vault file does not get smaller.** The freed space is reused by new
  rows.

## Back up and keep the checkpoint independently

Quiesce writers first if the snapshot must represent the newest source state.
Choose a new artifact name and an independently retained checkpoint destination.
The following paths are examples to replace with canonical paths on your machine:

```sh
umask 077
tremelay vault backup --path /canonical/vault.db --output /canonical/backups/snapshot-001.db > /independent/checkpoints/snapshot-001.txt
```

The command emits the checkpoint only on stdout; prompts and diagnostic text use
stderr. Preserve the entire checkpoint exactly. The backup is an encrypted SQLite
snapshot. Its checkpoint binds its digest, vault identity, and
audit tip. There is no automatic sibling manifest and no backup audit event. The
source is read-only, including if authentication fails.

Choose a new checkpoint filename too: shell redirection can overwrite a file before
the command starts. Independently retaining and choosing a current checkpoint is
your responsibility. A checkpoint stored only beside the artifact supplies no
independent freshness. If checkpoint output fails, the artifact may already exist;
the CLI says so. Keep it and make a fresh backup to a different new artifact name
with a working checkpoint destination. Do not blindly rerun against the same name.

## Restore to a new path

```sh
tremelay vault restore --input /canonical/backups/snapshot-001.db --path /canonical/restored/vault.db --checkpoint-file /independent/checkpoints/snapshot-001.txt
tremelay audit verify --path /canonical/restored/vault.db
```

Supply the passphrase from when that snapshot was made, even if the live vault's
passphrase has since changed. Backup and restore accept the existing
`TREMELAY_PASSPHRASE` source or a no-echo terminal prompt. Prefer the prompt; an
environment variable has the same-user exposure described in ADR 0002.

The target and its `-journal`, `-wal`, and `-shm` names must not exist. Files and
sidecars already there are not overwritten or removed. The artifact remains
read-only. Both artifact and destination paths must contain no symlink components;
resolve parent directories yourself first. On macOS, `/var` is normally an alias
of `/private/var`, so use the canonical path.

Exit status:

- 0: the operation and output completed
- 1: ordinary failure; read the fixed diagnostic, including any output-failure warning
- 2: invalid command usage
- 3 on restore: the destination remains; inspect it and reconcile active instances before retry or cutover
- 4 on restore: publication rollback durability is uncertain; the target may reappear after a crash, so inspect and reconcile before any retry or cutover

No command automatically activates the restored vault. Run only one active instance.
In legacy mode (without a rollback witness), a successful restore is not proof of
freshness: an old snapshot with its original old checkpoint still restores. A newer
checkpoint rejects an older artifact. In hardened witness mode below, an older
snapshot paired with its valid historical checkpoint is refused on both restore and
fresh unlock. This cannot recover a lost passphrase, lost checkpoint, lost owner, or
compromised host. Windows directory-entry durability remains bounded by OS/filesystem
support. See [ADR 0019](adr/0019-human-vault-lifecycle.md),
[the backup design](m9b-local-backup.md), and
[ADR 0034](adr/0034-independent-rollback-witness.md) for exact limits.

## Independent rollback witness (hardened mode)

Without a rollback witness (desktop/legacy mode), restoring an authentic older
vault copy together with its historical checkpoint can reinstate grants or
agent tokens that were revoked later. Hardened mode pairs a vault with an
independently protected monotonic witness file recording the vault identity and
latest authenticated audit sequence and hash ([ADR 0034](adr/0034-independent-rollback-witness.md)).

### Provision and enroll

Place the witness directory outside the vault directory (not a sibling file and
not a subdirectory of the vault directory) with owner-only permissions (`0700`
on Unix; a protected owner-only DACL on Windows). In isolated service mode,
provision the witness directory under the broker account outside any
agent-writable location.

```sh
tremelay witness mkdir --dir /canonical/protected-witness

# Create a new hardened vault bound to the witness:
tremelay vault create --path /canonical/vaults/vault.db --witness /canonical/protected-witness/vault.witness

# Or enroll an existing legacy vault:
tremelay witness init --path /canonical/vaults/vault.db --witness /canonical/protected-witness/vault.witness
```

Once enrolled, the vault seals `witness_required` inside its encrypted document.
Pass `--witness /canonical/protected-witness/vault.witness` (or set
`TREMELAY_WITNESS`) on `tremelay daemon`, human CLI commands, `vault
change-passphrase`, `audit archive`, `audit verify`, and `vault restore`.
Omitting `--witness` on a hardened vault fails closed rather than silently
downgrading to legacy mode.

Inspect witness status without unlocking:

```sh
tremelay witness status --witness /canonical/protected-witness/vault.witness
```

### Backup, restore, archive, and rekey with a witness

- `vault backup` remains read-only and produces a `Checkpoint` as usual.
- `vault restore --input SNAP.db --path /canonical/restored/vault.db --checkpoint-file SNAP.cp --witness /canonical/protected-witness/vault.witness`
  verifies the checkpoint, passphrase, and witness before publishing. An older
  snapshot paired with its valid historical checkpoint is refused.
- `audit archive --witness ...`, `audit verify --witness ... --archive ...`, and
  `vault change-passphrase --witness ...` all keep the witness synchronized
  through the crash-recoverable prepare/commit/finalize protocol.

### Emergency recovery when only an older backup survives

Normal restore and unlock never silently bless an older backup. If the live
vault is permanently lost and you knowingly choose to recover from an older
snapshot (accepting that revocations or rotations performed after that snapshot
must be re-applied before agents resume):

```sh
# 1. Restore the older snapshot explicitly without witness verification.
#    The vault remains witness-required and still refuses normal unlock.
tremelay vault restore \
  --input /canonical/backups/old.db \
  --path /canonical/restored/vault.db \
  --checkpoint-file /independent/checkpoints/old.cp \
  --allow-emergency-unwitnessed-restore

# 2. Explicitly authorize resetting the witness (authenticates passphrase and
#    appends a witness_reset audit row).
tremelay witness reset \
  --path /canonical/restored/vault.db \
  --witness /canonical/protected-witness/vault.witness \
  --confirm-rollback-reset

# 3. Verify, then re-apply any revocations/rotations before starting the daemon.
tremelay audit verify \
  --path /canonical/restored/vault.db \
  --witness /canonical/protected-witness/vault.witness
```

### Remaining security limitations

- The witness is a local OS-protected file. A same-host OS administrator or a
  whole-machine/VM snapshot rollback that reverts both the vault and witness
  together is outside this local boundary; resisting full-host rollback requires
  an off-host witness.
- On a single-user desktop where agents run under your own OS account, the
  witness stops accidental stale restores and enforces separate-directory
  custody; preventing an agent process from writing the witness requires OS
  account isolation.
- On Windows, directory-entry crash durability depends on OS/filesystem support
  (file buffers are flushed on every write).
