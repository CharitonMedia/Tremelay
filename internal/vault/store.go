package vault

import (
	"database/sql"
	"errors"
	"math"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"modernc.org/sqlite" // pure-Go SQLite; no cgo so Windows CI matches Linux.
	sqlite3 "modernc.org/sqlite/lib"
)

// vaultWriteMu serializes every write transaction in this process so one
// goroutine cannot commit back to back and starve peers on the same file past
// busy_timeout. Cross-process contention still hits SQLite; vaultWriteRun
// retries that case with a bounded backoff.
var vaultWriteMu sync.Mutex

var errSQLiteBusy = errors.New("sqlite busy")

const sqliteWriteMaxAttempts = 12

func sqliteWriteBackoff(attempt int) time.Duration {
	d := time.Duration(10*(1<<attempt)) * time.Millisecond
	const cap = 250 * time.Millisecond
	if d > cap {
		return cap
	}
	return d
}

func sqliteBusy(err error) bool {
	var driverErr *sqlite.Error
	if !errors.As(err, &driverErr) {
		return false
	}
	return driverErr.Code()&0xff == sqlite3.SQLITE_BUSY
}

func vaultWriteRun(fn func() error) error {
	vaultWriteMu.Lock()
	defer vaultWriteMu.Unlock()
	for attempt := 0; attempt < sqliteWriteMaxAttempts; attempt++ {
		err := fn()
		if err == nil {
			return nil
		}
		if errors.Is(err, errSQLiteBusy) {
			if attempt+1 < sqliteWriteMaxAttempts {
				time.Sleep(sqliteWriteBackoff(attempt))
				continue
			}
			return ErrIO
		}
		return err
	}
	return ErrIO
}

func beginWriteTx(db *sql.DB) (*sql.Tx, error) {
	tx, err := db.Begin()
	if err != nil {
		if sqliteBusy(err) {
			return nil, errSQLiteBusy
		}
		return nil, ErrIO
	}
	return tx, nil
}

func commitWriteTx(tx *sql.Tx) error {
	if err := tx.Commit(); err != nil {
		if sqliteBusy(err) {
			return errSQLiteBusy
		}
		return ErrIO
	}
	return nil
}

const schemaSQL = `
CREATE TABLE vault (
  id TEXT PRIMARY KEY,
  format_version INTEGER NOT NULL,
  root TEXT NOT NULL,
  kdf_algorithm TEXT NOT NULL,
  kdf_salt BLOB NOT NULL,
  kdf_time INTEGER NOT NULL,
  kdf_memory INTEGER NOT NULL,
  kdf_threads INTEGER NOT NULL,
  kdf_key_len INTEGER NOT NULL,
  wrap_nonce BLOB NOT NULL,
  wrapped_dek BLOB NOT NULL,
  data_nonce BLOB NOT NULL,
  encrypted_document BLOB NOT NULL,
  audit_head TEXT NOT NULL,
  audit_seq INTEGER NOT NULL,
  dek_reload_pubkey BLOB,
  dek_handoff_nonce BLOB NOT NULL DEFAULT '',
  dek_handoff BLOB NOT NULL DEFAULT '',
  org_id TEXT NOT NULL DEFAULT ''
);
CREATE TABLE audit (
  seq INTEGER PRIMARY KEY,
  time TEXT NOT NULL,
  action TEXT NOT NULL,
  vault_id TEXT NOT NULL,
  credential_id TEXT NOT NULL,
  credential_type TEXT NOT NULL,
  result TEXT NOT NULL,
  prev_hash TEXT NOT NULL,
  hash TEXT NOT NULL,
  agent_id TEXT NOT NULL,
  grant_id TEXT NOT NULL,
  operation TEXT NOT NULL,
  v INTEGER NOT NULL,
  class TEXT NOT NULL,
  ref_seq INTEGER NOT NULL,
  reasons TEXT NOT NULL DEFAULT '',
  cred_gen INTEGER NOT NULL DEFAULT 0,
  actor_id TEXT NOT NULL DEFAULT '',
  org_id TEXT NOT NULL DEFAULT '',
  target_id TEXT NOT NULL DEFAULT '',
  request_id TEXT NOT NULL DEFAULT '',
  decision TEXT NOT NULL DEFAULT '',
  statement_id TEXT NOT NULL DEFAULT '',
  actor_role TEXT NOT NULL DEFAULT '',
  delegation_id TEXT NOT NULL DEFAULT '',
  FOREIGN KEY (vault_id) REFERENCES vault(id)
);`

func sqliteDSN(path string) (string, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return "", ErrInvalid
	}
	slash := filepath.ToSlash(abs)
	if !strings.HasPrefix(slash, "/") {
		slash = "/" + slash
	}
	q := url.Values{}
	q.Set("mode", "rw")
	q.Set("_defensive", "1")
	q.Set("_txlock", "immediate")
	// modernc.org/sqlite runs each repeated _pragma value as one PRAGMA.
	// foreign_keys(ON) is the function-call form that driver accepts.
	for _, pragma := range []string{
		"busy_timeout(5000)",
		"foreign_keys(ON)",
		"journal_mode(DELETE)",
		"synchronous(FULL)",
	} {
		q.Add("_pragma", pragma)
	}
	return (&url.URL{Scheme: "file", Path: slash, RawQuery: q.Encode()}).String(), nil
}

func createDB(path string) (*sql.DB, error) {
	if path == "" {
		return nil, ErrInvalid
	}
	f, err := openExclusiveOwnerOnly(path, os.O_RDWR|os.O_CREATE|os.O_EXCL)
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			return nil, ErrInvalid
		}
		return nil, ErrIO
	}
	if err := f.Close(); err != nil {
		os.Remove(path)
		return nil, ErrIO
	}
	db, err := openDB(path)
	if err != nil {
		os.Remove(path)
		return nil, err
	}
	if _, err := db.Exec(schemaSQL); err != nil {
		db.Close()
		os.Remove(path)
		return nil, ErrIO
	}
	if err := os.Chmod(path, 0o600); err != nil {
		db.Close()
		os.Remove(path)
		return nil, ErrIO
	}
	return db, nil
}

func openDB(path string) (*sql.DB, error) {
	return openSQLite(path, false)
}

func openDBRead(path string) (*sql.DB, error) {
	return openSQLite(path, true)
}

func openSQLite(path string, readonly bool) (*sql.DB, error) {
	if path == "" {
		return nil, ErrInvalid
	}
	if _, err := os.Stat(path); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, ErrInvalid
		}
		return nil, ErrIO
	}
	var dsn string
	var err error
	if readonly {
		dsn, err = sqliteReadDSN(path)
	} else {
		dsn, err = sqliteDSN(path)
	}
	if err != nil {
		return nil, err
	}
	// Another process holding the file's lock (a daemon committing audit
	// rows) is contention, not damage. It is retried like a write and ends as
	// an IO failure, never as a verdict that the vault was tampered with.
	for attempt := 0; ; attempt++ {
		db, err := openSQLiteOnce(dsn)
		if !errors.Is(err, errSQLiteBusy) {
			return db, err
		}
		if attempt+1 == sqliteWriteMaxAttempts {
			return nil, ErrIO
		}
		time.Sleep(sqliteWriteBackoff(attempt))
	}
}

func openSQLiteOnce(dsn string) (*sql.DB, error) {
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, ErrIO
	}
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	if err := db.Ping(); err != nil {
		db.Close()
		return nil, openFailure(err)
	}
	if err := assertDurable(db); err != nil {
		db.Close()
		return nil, err
	}
	return db, nil
}

// openFailure separates a file SQLite could not lock from one it could not
// read as a vault.
func openFailure(err error) error {
	if sqliteBusy(err) {
		return errSQLiteBusy
	}
	return ErrCorrupt
}

func sqliteReadDSN(path string) (string, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return "", ErrInvalid
	}
	slash := filepath.ToSlash(abs)
	if !strings.HasPrefix(slash, "/") {
		slash = "/" + slash
	}
	q := url.Values{}
	q.Set("mode", "ro")
	q.Set("_defensive", "1")
	// No journal_mode or txlock setter. Those can write, and this connection
	// must not change the file. synchronous is read back by assertDurable.
	for _, pragma := range []string{
		"busy_timeout(5000)",
		"foreign_keys(ON)",
		"query_only(ON)",
	} {
		q.Add("_pragma", pragma)
	}
	return (&url.URL{Scheme: "file", Path: slash, RawQuery: q.Encode()}).String(), nil
}

func assertDurable(db *sql.DB) error {
	var mode string
	if err := db.QueryRow(`PRAGMA journal_mode`).Scan(&mode); err != nil {
		return openFailure(err)
	}
	if !strings.EqualFold(mode, "delete") {
		return ErrIO
	}
	var syncMode int
	if err := db.QueryRow(`PRAGMA synchronous`).Scan(&syncMode); err != nil {
		return openFailure(err)
	}
	if syncMode != 2 {
		return ErrIO
	}
	var fk int
	if err := db.QueryRow(`PRAGMA foreign_keys`).Scan(&fk); err != nil {
		return openFailure(err)
	}
	if fk != 1 {
		return ErrIO
	}
	var busy int
	if err := db.QueryRow(`PRAGMA busy_timeout`).Scan(&busy); err != nil {
		return openFailure(err)
	}
	if busy != 5000 {
		return ErrIO
	}
	var check string
	if err := db.QueryRow(`PRAGMA quick_check`).Scan(&check); err != nil {
		return openFailure(err)
	}
	if check != "ok" {
		return ErrCorrupt
	}
	return nil
}

// queryer is the read subset of *sql.DB and *sql.Tx. A reload takes its header
// and its chain from one transaction so both describe the same commit.
type queryer interface {
	Query(query string, args ...any) (*sql.Rows, error)
	QueryRow(query string, args ...any) *sql.Row
}

func loadVault(path string) (*sql.DB, fileHeader, []auditEvent, error) {
	return loadVaultMode(path, false, false)
}

func loadVaultRead(path string) (*sql.DB, fileHeader, []auditEvent, error) {
	return loadVaultMode(path, true, false)
}

func loadVaultForVerify(path string) (*sql.DB, fileHeader, []auditEvent, error) {
	return loadVaultMode(path, true, true)
}

func loadVaultMode(path string, readonly, legacyAudit bool) (*sql.DB, fileHeader, []auditEvent, error) {
	var db *sql.DB
	var err error
	if readonly {
		db, err = openDBRead(path)
	} else {
		db, err = openDB(path)
	}
	if err != nil {
		return nil, fileHeader{}, nil, err
	}
	fail := func(err error) (*sql.DB, fileHeader, []auditEvent, error) {
		db.Close()
		return nil, fileHeader{}, nil, err
	}
	// Gate migration on a header that is a vault at all: a file this package
	// will reject must not have its audit schema altered on the way out.
	header, err := readVaultRow(db)
	if err == nil {
		err = validateHeader(header)
	}
	if err != nil {
		return fail(err)
	}
	// Verification projects legacy columns without migrating. Backup artifact
	// reads remain strict; ordinary unlock still performs its existing migration.
	if readonly {
		if !legacyAudit {
			err = auditSchemaReady(db)
		}
	} else {
		err = migrateAudit(db)
	}
	if err != nil {
		return fail(err)
	}
	if !readonly {
		if err = migrateVault(db); err != nil {
			return fail(err)
		}
	}
	header, events, err := readVaultSnapshot(db, legacyAudit)
	if err != nil {
		return fail(err)
	}
	return db, header, events, nil
}

// readVaultSnapshot reads the state inside one transaction. Another process
// may commit between any two statements now that the daemon and the human
// control plane share a live vault, and a header taken on one side of such a
// commit with a chain taken on the other describes no state that ever
// existed. That must not be reported as tampering.
//
// _txlock=immediate makes this BEGIN take the reserved lock like a writer, so
// it queues with the writers; outside the queue a back-to-back writer starves it.
func readVaultSnapshot(db *sql.DB, legacyAudit bool) (header fileHeader, events []auditEvent, err error) {
	err = vaultWriteRun(func() error {
		tx, err := beginWriteTx(db)
		if err != nil {
			return err
		}
		header, events, err = readVaultState(tx, legacyAudit)
		if rollback := tx.Rollback(); rollback != nil && err == nil {
			return ErrIO
		}
		return err
	})
	if err != nil {
		return fileHeader{}, nil, err
	}
	return header, events, nil
}

// readVaultState reads and verifies the durable state of an open vault: the
// header shape, the hash chain from its first row, and the locked-denial
// suffix the header's audit head must sit on. Unlock reaches it through
// loadVaultMode; Session.reloadLocked calls it on a snapshot of the handle it
// already holds. There is one verifier, not one per caller.
func readVaultState(q queryer, legacyAudit bool) (fileHeader, []auditEvent, error) {
	header, err := readVaultRow(q)
	if err != nil {
		return fileHeader{}, nil, err
	}
	if err := validateHeader(header); err != nil {
		return fileHeader{}, nil, err
	}
	events, err := readAuditRowsMode(q, legacyAudit)
	if err != nil {
		return fileHeader{}, nil, err
	}
	if len(events) == 0 || verifyChain(events) != nil || suffixAllows(events, header) != nil {
		return fileHeader{}, nil, ErrAudit
	}
	return header, events, nil
}

func readVaultRow(db queryer) (fileHeader, error) {
	var n int
	if err := db.QueryRow(`SELECT COUNT(*) FROM vault`).Scan(&n); err != nil {
		return fileHeader{}, ErrCorrupt
	}
	if n != 1 {
		return fileHeader{}, ErrCorrupt
	}
	// Vaults written before V1 item 3e have no handoff columns. They read as
	// empty (no handoff pending); Unlock adds them, read-only paths never do.
	cols, err := vaultColumnSet(db)
	if err != nil {
		return fileHeader{}, err
	}
	handoff := make([]string, 0, 4)
	for _, name := range []string{"dek_reload_pubkey", "dek_handoff_nonce", "dek_handoff"} {
		if cols[name] {
			handoff = append(handoff, name)
		} else {
			handoff = append(handoff, "X''")
		}
	}
	if cols["org_id"] {
		handoff = append(handoff, "org_id")
	} else {
		handoff = append(handoff, "''")
	}
	var h fileHeader
	var timeCost, memory, threads, keyLen, seq int64
	err = db.QueryRow(`SELECT id, format_version, root, kdf_algorithm, kdf_salt, kdf_time, kdf_memory, kdf_threads, kdf_key_len, wrap_nonce, wrapped_dek, data_nonce, encrypted_document, audit_head, audit_seq, `+strings.Join(handoff, ", ")+` FROM vault`).Scan(
		&h.ID, &h.Version, &h.Root, &h.KDF.Algorithm, &h.KDF.Salt, &timeCost, &memory, &threads, &keyLen,
		&h.WrapNonce, &h.WrappedDEK, &h.DataNonce, &h.Data, &h.AuditHead, &seq, &h.DEKReloadPubKey, &h.DEKHandoffNonce, &h.DEKHandoff, &h.OrgID,
	)
	if err != nil {
		return fileHeader{}, ErrCorrupt
	}
	if timeCost < 0 || timeCost > math.MaxUint32 || memory < 0 || memory > math.MaxUint32 || threads < 0 || threads > math.MaxUint8 || keyLen < 0 || keyLen > math.MaxUint32 || seq < 0 {
		return fileHeader{}, ErrCorrupt
	}
	h.KDF.Time = uint32(timeCost)
	h.KDF.Memory = uint32(memory)
	h.KDF.Threads = uint8(threads)
	h.KDF.KeyLen = uint32(keyLen)
	h.AuditSeq = uint64(seq)
	return h, nil
}

func auditColumnSet(db queryer) (map[string]bool, error) {
	rows, err := db.Query(`PRAGMA table_info(audit)`)
	if err != nil {
		return nil, ErrCorrupt
	}
	defer rows.Close()
	cols := map[string]bool{}
	for rows.Next() {
		var cid, notnull, pk int
		var name, typ string
		var dflt sql.NullString
		if err := rows.Scan(&cid, &name, &typ, &notnull, &dflt, &pk); err != nil {
			return nil, ErrCorrupt
		}
		cols[name] = true
	}
	if err := rows.Err(); err != nil {
		return nil, ErrCorrupt
	}
	return cols, nil
}

func auditSchemaReady(db *sql.DB) error {
	cols, err := auditColumnSet(db)
	if err != nil {
		return err
	}
	for _, name := range []string{
		"seq", "time", "action", "vault_id", "credential_id", "credential_type", "result", "prev_hash", "hash",
		"agent_id", "grant_id", "operation", "v", "class", "ref_seq", "reasons", "cred_gen",
		"actor_id", "org_id", "target_id", "request_id", "decision", "statement_id", "actor_role", "delegation_id",
	} {
		if !cols[name] {
			return ErrCorrupt
		}
	}
	return nil
}

// migrateAudit adds audit columns introduced after M1. Existing rows keep
// their hash preimage. v is derived from the action. class and ref_seq
// stay empty on rows that did not have those columns.
func migrateAudit(db *sql.DB) error {
	cols, err := auditColumnSet(db)
	if err != nil {
		return err
	}
	if len(cols) == 0 || !cols["seq"] || !cols["hash"] {
		return ErrCorrupt
	}
	type addCol struct {
		name string
		ddl  string
	}
	adds := []addCol{
		{"agent_id", `ALTER TABLE audit ADD COLUMN agent_id TEXT NOT NULL DEFAULT ''`},
		{"grant_id", `ALTER TABLE audit ADD COLUMN grant_id TEXT NOT NULL DEFAULT ''`},
		{"operation", `ALTER TABLE audit ADD COLUMN operation TEXT NOT NULL DEFAULT ''`},
		{"v", `ALTER TABLE audit ADD COLUMN v INTEGER NOT NULL DEFAULT 1`},
		{"class", `ALTER TABLE audit ADD COLUMN class TEXT NOT NULL DEFAULT ''`},
		{"ref_seq", `ALTER TABLE audit ADD COLUMN ref_seq INTEGER NOT NULL DEFAULT 0`},
		{"reasons", `ALTER TABLE audit ADD COLUMN reasons TEXT NOT NULL DEFAULT ''`},
		{"cred_gen", `ALTER TABLE audit ADD COLUMN cred_gen INTEGER NOT NULL DEFAULT 0`},
		{"actor_id", `ALTER TABLE audit ADD COLUMN actor_id TEXT NOT NULL DEFAULT ''`},
		{"org_id", `ALTER TABLE audit ADD COLUMN org_id TEXT NOT NULL DEFAULT ''`},
		{"target_id", `ALTER TABLE audit ADD COLUMN target_id TEXT NOT NULL DEFAULT ''`},
		{"request_id", `ALTER TABLE audit ADD COLUMN request_id TEXT NOT NULL DEFAULT ''`},
		{"decision", `ALTER TABLE audit ADD COLUMN decision TEXT NOT NULL DEFAULT ''`},
		{"statement_id", `ALTER TABLE audit ADD COLUMN statement_id TEXT NOT NULL DEFAULT ''`},
		{"actor_role", `ALTER TABLE audit ADD COLUMN actor_role TEXT NOT NULL DEFAULT ''`},
		{"delegation_id", `ALTER TABLE audit ADD COLUMN delegation_id TEXT NOT NULL DEFAULT ''`},
	}
	missing := false
	for _, col := range adds {
		if !cols[col.name] {
			missing = true
			break
		}
	}
	if !missing {
		return nil
	}
	return vaultWriteRun(func() error {
		tx, err := beginWriteTx(db)
		if err != nil {
			return err
		}
		committed := false
		defer func() {
			if !committed {
				_ = tx.Rollback()
			}
		}()
		for _, col := range adds {
			if cols[col.name] {
				continue
			}
			if _, err := tx.Exec(col.ddl); err != nil {
				return ErrCorrupt
			}
		}
		if !cols["v"] {
			if err := backfillAuditVersion(tx); err != nil {
				return err
			}
		}
		if err := commitWriteTx(tx); err != nil {
			return err
		}
		committed = true
		return nil
	})
}

func vaultColumnSet(db queryer) (map[string]bool, error) {
	rows, err := db.Query(`PRAGMA table_info(vault)`)
	if err != nil {
		return nil, ErrCorrupt
	}
	defer rows.Close()
	cols := map[string]bool{}
	for rows.Next() {
		var cid, notnull, pk int
		var name, typ string
		var dflt sql.NullString
		if err := rows.Scan(&cid, &name, &typ, &notnull, &dflt, &pk); err != nil {
			return nil, ErrCorrupt
		}
		cols[name] = true
	}
	if err := rows.Err(); err != nil {
		return nil, ErrCorrupt
	}
	return cols, nil
}

func vaultHandoffReady(db *sql.DB) error {
	cols, err := vaultColumnSet(db)
	if err != nil {
		return err
	}
	for _, name := range []string{"dek_reload_pubkey", "dek_handoff_nonce", "dek_handoff"} {
		if !cols[name] {
			return ErrCorrupt
		}
	}
	return nil
}

// migrateVault adds DEK-rotation handoff columns for resident sessions that
// reload after a passphrase change committed elsewhere.
func migrateVault(db *sql.DB) error {
	cols, err := vaultColumnSet(db)
	if err != nil {
		return err
	}
	adds := []struct {
		name string
		ddl  string
	}{
		{"dek_reload_pubkey", `ALTER TABLE vault ADD COLUMN dek_reload_pubkey BLOB`},
		{"dek_handoff_nonce", `ALTER TABLE vault ADD COLUMN dek_handoff_nonce BLOB NOT NULL DEFAULT ''`},
		{"dek_handoff", `ALTER TABLE vault ADD COLUMN dek_handoff BLOB NOT NULL DEFAULT ''`},
		{"org_id", `ALTER TABLE vault ADD COLUMN org_id TEXT NOT NULL DEFAULT ''`},
	}
	missing := false
	for _, col := range adds {
		if !cols[col.name] {
			missing = true
			break
		}
	}
	if !missing {
		return nil
	}
	return vaultWriteRun(func() error {
		tx, err := beginWriteTx(db)
		if err != nil {
			return err
		}
		committed := false
		defer func() {
			if !committed {
				_ = tx.Rollback()
			}
		}()
		for _, col := range adds {
			if cols[col.name] {
				continue
			}
			if _, err := tx.Exec(col.ddl); err != nil {
				return ErrCorrupt
			}
		}
		if err := commitWriteTx(tx); err != nil {
			return err
		}
		committed = true
		return nil
	})
}

func backfillAuditVersion(tx *sql.Tx) error {
	rows, err := tx.Query(`SELECT seq, action FROM audit`)
	if err != nil {
		return ErrCorrupt
	}
	type versioned struct {
		seq int64
		v   int
	}
	var updates []versioned
	for rows.Next() {
		var seq int64
		var action string
		if err := rows.Scan(&seq, &action); err != nil {
			rows.Close()
			return ErrCorrupt
		}
		updates = append(updates, versioned{seq: seq, v: auditVersionFor(action)})
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return ErrCorrupt
	}
	if err := rows.Close(); err != nil {
		return ErrCorrupt
	}
	for _, row := range updates {
		if _, err := tx.Exec(`UPDATE audit SET v=? WHERE seq=?`, row.v, row.seq); err != nil {
			return ErrCorrupt
		}
	}
	return nil
}

func readAuditRows(db queryer) ([]auditEvent, error) {
	return readAuditRowsMode(db, false)
}

func readAuditRowsMode(db queryer, legacy bool) ([]auditEvent, error) {
	columns := strings.Split("seq,time,action,vault_id,credential_id,credential_type,result,prev_hash,hash,agent_id,grant_id,operation,v,class,ref_seq,reasons,cred_gen,actor_id,org_id,target_id,request_id,decision,statement_id,actor_role,delegation_id", ",")
	inferVersion := false
	if legacy {
		present, err := auditColumnSet(db)
		if err != nil {
			return nil, err
		}
		// Only post-M1 columns have defaults. Required original columns must
		// exist. Identifiers and replacement literals are all fixed here.
		for i := 9; i < len(columns); i++ {
			name := columns[i]
			if present[name] {
				continue
			}
			columns[i] = "''"
			switch name {
			case "v", "ref_seq", "cred_gen":
				columns[i] = "0"
			}
		}
		inferVersion = !present["v"]
	}
	rows, err := db.Query(`SELECT ` + strings.Join(columns, ",") + ` FROM audit ORDER BY seq`)
	if err != nil {
		return nil, ErrCorrupt
	}
	defer rows.Close()
	var out []auditEvent
	var prev uint64
	for rows.Next() {
		var ev auditEvent
		var seq, ref, gen int64
		if err := rows.Scan(&seq, &ev.Time, &ev.Action, &ev.VaultID, &ev.CredID, &ev.CredType, &ev.Result, &ev.Prev, &ev.Hash, &ev.AgentID, &ev.GrantID, &ev.Operation, &ev.V, &ev.Class, &ref, &ev.Reasons, &gen, &ev.ActorID, &ev.OrgID, &ev.TargetID, &ev.RequestID, &ev.Decision, &ev.StatementID, &ev.ActorRole, &ev.DelegationID); err != nil {
			return nil, ErrCorrupt
		}
		if inferVersion {
			ev.V = auditVersionForEvent(ev)
		}
		if seq <= 0 || ref < 0 || gen < 0 || !knownAuditVersion(ev.V) {
			return nil, ErrAudit
		}
		ev.Seq = uint64(seq)
		ev.RefSeq = uint64(ref)
		ev.CredGen = uint64(gen)
		if prev != 0 && ev.Seq != prev+1 {
			return nil, ErrAudit
		}
		prev = ev.Seq
		out = append(out, ev)
	}
	if err := rows.Err(); err != nil {
		return nil, ErrCorrupt
	}
	return out, nil
}

// writeTx commits the encrypted vault row and the audit events together.
// fresh inserts the vault row; later calls update it. fault, when set, fails
// the transaction after the statements so tests can observe rollback.
// A failure rolls every event in the call back; callers put a security
// event, its response decision, and its containment row in one call.
// trim, when non-zero, deletes the audit rows through that sequence in the
// same transaction: an archive. The rows go only if onFile then says the
// caller's file holds them.
func writeTx(db *sql.DB, h fileHeader, prevSeq uint64, events []auditEvent, fresh bool, trim uint64, onFile func() bool, fault func() error) error {
	if len(events) == 0 {
		return ErrAudit
	}
	return vaultWriteRun(func() error {
		tx, err := beginWriteTx(db)
		if err != nil {
			return err
		}
		committed := false
		defer func() {
			if !committed {
				_ = tx.Rollback()
			}
		}()
		if fresh {
			if err := insertVault(tx, h); err != nil {
				return err
			}
		} else if err := updateVault(tx, h, prevSeq); err != nil {
			return err
		}
		for _, ev := range events {
			if err := insertAudit(tx, ev); err != nil {
				return err
			}
		}
		if trim != 0 {
			// ponytail: the pages are freed for reuse and the file does not
			// shrink. VACUUM if the size on disk ever matters.
			if _, err := tx.Exec(`DELETE FROM audit WHERE seq <= ?`, int64(trim)); err != nil {
				return ErrIO
			}
			// The file is asked about here, not before the transaction,
			// because SQLite owns some file names beside the vault and by now
			// has done what it does to them: it has deleted a rollback journal
			// it found and written its own, which it deletes at commit. A
			// file that still reads back as the rows is therefore not that
			// journal under any name or link. That reasoning needs the
			// rollback journal. A write-ahead log, which SQLite switches to
			// when it finds one beside the vault, is first written at commit,
			// after this.
			var mode string
			if err := tx.QueryRow(`PRAGMA journal_mode`).Scan(&mode); err != nil || !strings.EqualFold(mode, "delete") {
				return ErrIO
			}
			if onFile == nil || !onFile() {
				return ErrIO
			}
		}
		if fault != nil {
			if err := fault(); err != nil {
				return ErrAudit
			}
		}
		if err := commitWriteTx(tx); err != nil {
			return err
		}
		committed = true
		return nil
	})
}

func blobOrEmpty(b []byte) []byte {
	if b == nil {
		return []byte{}
	}
	return b
}

func blobOrNil(b []byte) interface{} {
	if len(b) == 0 {
		return nil
	}
	return b
}

func insertVault(tx *sql.Tx, h fileHeader) error {
	_, err := tx.Exec(`INSERT INTO vault (
		id, format_version, root, kdf_algorithm, kdf_salt, kdf_time, kdf_memory, kdf_threads, kdf_key_len,
		wrap_nonce, wrapped_dek, data_nonce, encrypted_document, audit_head, audit_seq, dek_reload_pubkey, dek_handoff_nonce, dek_handoff, org_id
	) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		h.ID, h.Version, h.Root, h.KDF.Algorithm, h.KDF.Salt, h.KDF.Time, h.KDF.Memory, h.KDF.Threads, h.KDF.KeyLen,
		h.WrapNonce, h.WrappedDEK, h.DataNonce, h.Data, h.AuditHead, int64(h.AuditSeq), blobOrNil(h.DEKReloadPubKey), blobOrEmpty(h.DEKHandoffNonce), blobOrEmpty(h.DEKHandoff), h.OrgID,
	)
	if err != nil {
		return ErrIO
	}
	return nil
}

func updateVault(tx *sql.Tx, h fileHeader, prevSeq uint64) error {
	res, err := tx.Exec(`UPDATE vault SET format_version=?, org_id=?, kdf_algorithm=?, kdf_salt=?, kdf_time=?, kdf_memory=?, kdf_threads=?, kdf_key_len=?, wrap_nonce=?, wrapped_dek=?, data_nonce=?, encrypted_document=?, audit_head=?, audit_seq=?, dek_reload_pubkey=?, dek_handoff_nonce=?, dek_handoff=? WHERE id=? AND audit_seq=?`,
		h.Version, h.OrgID, h.KDF.Algorithm, h.KDF.Salt, h.KDF.Time, h.KDF.Memory, h.KDF.Threads, h.KDF.KeyLen, h.WrapNonce, h.WrappedDEK,
		h.DataNonce, h.Data, h.AuditHead, int64(h.AuditSeq), blobOrNil(h.DEKReloadPubKey), blobOrEmpty(h.DEKHandoffNonce), blobOrEmpty(h.DEKHandoff), h.ID, int64(prevSeq))
	if err != nil {
		return ErrIO
	}
	n, err := res.RowsAffected()
	if err != nil {
		return ErrCorrupt
	}
	if n != 1 {
		// A compare-and-swap miss, including a trigger that ignores the
		// update, leaves the previous document in place. Another writer
		// moving the sequence forward is the ordinary case now that the
		// daemon and the human control plane share a live vault, and the
		// read below is inside this transaction, so it cannot race the
		// verdict: that writer is stale, not corrupt, and the caller may
		// reopen and repeat the command. Anything else is a vault row this
		// session can no longer account for.
		//
		// ponytail: optimistic concurrency, so a caller under sustained
		// competing writes can lose repeatedly. The whole call, not only
		// this statement, sits outside the write transaction, and SQLite's
		// busy backoff makes a writer that commits every few milliseconds
		// win most races. Measured ceiling: a human command loses outright
		// against roughly a hundred agent calls per second, and is
		// unaffected at a working agent's rate. Upgrade path: take the
		// write transaction first and re-run the caller's mutation against
		// the state read inside it, which needs every mutating method
		// expressed as a redoable closure.
		var seq int64
		if err := tx.QueryRow(`SELECT audit_seq FROM vault WHERE id=?`, h.ID).Scan(&seq); err != nil {
			return ErrCorrupt
		}
		if seq >= 0 && uint64(seq) > prevSeq {
			return ErrStale
		}
		return ErrCorrupt
	}
	return nil
}

func insertAudit(tx *sql.Tx, ev auditEvent) error {
	_, err := tx.Exec(`INSERT INTO audit (
		seq, time, action, vault_id, credential_id, credential_type, result, prev_hash, hash, agent_id, grant_id, operation, v, class, ref_seq, reasons, cred_gen,
		actor_id, org_id, target_id, request_id, decision, statement_id, actor_role, delegation_id
	) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		int64(ev.Seq), ev.Time, ev.Action, ev.VaultID, ev.CredID, ev.CredType, ev.Result, ev.Prev, ev.Hash, ev.AgentID, ev.GrantID, ev.Operation, ev.V, ev.Class, int64(ev.RefSeq), ev.Reasons, int64(ev.CredGen),
		ev.ActorID, ev.OrgID, ev.TargetID, ev.RequestID, ev.Decision, ev.StatementID, ev.ActorRole, ev.DelegationID)
	if err != nil {
		var sqliteErr *sqlite.Error
		if errors.As(err, &sqliteErr) && sqliteErr.Code() == sqlite3.SQLITE_CONSTRAINT_PRIMARYKEY {
			return ErrAudit
		}
		return ErrIO
	}
	return nil
}

// appendDenial records a locked-state unlock failure without the DEK.
// It does not update encrypted credential state. The next valid unlock
// checks this suffix and links the successful unlock after it.
//
// The sequence is allocated inside the write transaction. The DSN starts
// that transaction with BEGIN IMMEDIATE, so the reserved lock covers the
// tip read and the insert. A concurrent denial waits, then observes the
// committed sequence instead of reusing it.
func appendDenial(db *sql.DB, vaultID string) error {
	return appendDenialOrg(db, vaultID, "")
}

func appendDenialOrg(db *sql.DB, vaultID, orgID string) error {
	return vaultWriteRun(func() error {
		tx, err := beginWriteTx(db)
		if err != nil {
			return err
		}
		committed := false
		defer func() {
			if !committed {
				_ = tx.Rollback()
			}
		}()
		tip, err := readAuditTip(tx)
		if err != nil {
			return err
		}
		if tip.VaultID != vaultID {
			return ErrAudit
		}
		var ev auditEvent
		if orgID != "" {
			ev, err = nextAudit([]auditEvent{tip}, vaultID, auditEvent{
				Action: actionUnlock,
				OrgID:  orgID,
				Result: resultDenied,
			})
		} else {
			ev, err = nextEvent([]auditEvent{tip}, actionUnlock, vaultID, "", "", resultDenied)
		}
		if err != nil {
			return err
		}
		if err := insertAudit(tx, ev); err != nil {
			return err
		}
		if err := commitWriteTx(tx); err != nil {
			return err
		}
		committed = true
		return nil
	})
}

func readAuditTip(tx *sql.Tx) (auditEvent, error) {
	var ev auditEvent
	var seq, ref, gen int64
	err := tx.QueryRow(`SELECT seq, time, action, vault_id, credential_id, credential_type, result, prev_hash, hash, agent_id, grant_id, operation, v, class, ref_seq, reasons, cred_gen, actor_id, org_id, target_id, request_id, decision, statement_id, actor_role, delegation_id FROM audit ORDER BY seq DESC LIMIT 1`).Scan(
		&seq, &ev.Time, &ev.Action, &ev.VaultID, &ev.CredID, &ev.CredType, &ev.Result, &ev.Prev, &ev.Hash, &ev.AgentID, &ev.GrantID, &ev.Operation, &ev.V, &ev.Class, &ref, &ev.Reasons, &gen, &ev.ActorID, &ev.OrgID, &ev.TargetID, &ev.RequestID, &ev.Decision, &ev.StatementID, &ev.ActorRole, &ev.DelegationID,
	)
	if err != nil || seq <= 0 || ref < 0 || gen < 0 || ev.V != auditVersionForEvent(ev) {
		return auditEvent{}, ErrAudit
	}
	ev.Seq = uint64(seq)
	ev.RefSeq = uint64(ref)
	ev.CredGen = uint64(gen)
	return ev, nil
}
