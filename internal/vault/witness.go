package vault

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"log"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
)

const (
	witnessFormatVersion    = 1
	witnessFormatVersionOrg = 2
	maxWitnessBytes         = 2048
)

// ErrWitness means the independent rollback witness is missing, inaccessible,
// improperly protected, corrupt, or disagrees with the vault's authenticated
// history. Hardened mode fails closed on this error.
var ErrWitness = errors.New("rollback witness verification failed")

// witnessFault, when set, fails one named witness write/sync/commit boundary.
// Tests use it for crash/fault injection. Production leaves it nil.
var witnessFault func(step string) error

func witnessFaultStep(step string) error {
	if witnessFault == nil {
		return nil
	}
	return witnessFault(step)
}

// WitnessStatus describes the non-secret state recorded in a rollback witness.
type WitnessStatus struct {
	VaultID     string `json:"vault_id"`
	OrgID       string `json:"org_id,omitempty"`
	AuditSeq    uint64 `json:"audit_seq"`
	AuditHead   string `json:"audit_head"`
	HasPending  bool   `json:"has_pending"`
	PendingSeq  uint64 `json:"pending_seq,omitempty"`
	PendingHead string `json:"pending_head,omitempty"`
}

type witnessHead struct {
	Seq  uint64 `json:"seq"`
	Hash string `json:"hash"`
}

type witnessPending struct {
	Prev witnessHead `json:"prev"`
	Next witnessHead `json:"next"`
}

type witnessState struct {
	Version   int             `json:"version"`
	VaultID   string          `json:"vault_id"`
	OrgID     string          `json:"org_id,omitempty"`
	Committed witnessHead     `json:"committed"`
	Pending   *witnessPending `json:"pending,omitempty"`
}

func (w witnessState) validate() error {
	if !canonicalID(w.VaultID) {
		return ErrWitness
	}
	switch w.Version {
	case witnessFormatVersion:
		if w.OrgID != "" {
			return ErrWitness
		}
	case witnessFormatVersionOrg:
		if !canonicalID(w.OrgID) {
			return ErrWitness
		}
	default:
		return ErrWitness
	}
	if w.Committed.Seq == 0 {
		// Committed may be zero only during initial vault creation before
		// row 1 is finalized.
		if w.Committed.Hash != "" || w.Pending == nil {
			return ErrWitness
		}
		if w.Pending.Prev.Seq != 0 || w.Pending.Prev.Hash != "" || w.Pending.Next.Seq != 1 || !canonicalHexN(w.Pending.Next.Hash, 64) {
			return ErrWitness
		}
		return nil
	}
	if !canonicalHexN(w.Committed.Hash, 64) {
		return ErrWitness
	}
	if w.Pending != nil {
		if w.Pending.Prev != w.Committed {
			return ErrWitness
		}
		if w.Pending.Next.Seq <= w.Pending.Prev.Seq || !canonicalHexN(w.Pending.Next.Hash, 64) {
			return ErrWitness
		}
		if w.Pending.Next.Hash == w.Pending.Prev.Hash {
			return ErrWitness
		}
	}
	return nil
}

func (w witnessState) status() WitnessStatus {
	st := WitnessStatus{
		VaultID:   w.VaultID,
		OrgID:     w.OrgID,
		AuditSeq:  w.Committed.Seq,
		AuditHead: w.Committed.Hash,
	}
	if w.Pending != nil {
		st.HasPending = true
		st.PendingSeq = w.Pending.Next.Seq
		st.PendingHead = w.Pending.Next.Hash
	}
	return st
}

// witnessProcLocks serializes goroutines in the same process before taking the
// OS file lock on <witness>.lock. Lock ordering is always:
// Session.mu -> witnessLock -> vaultWriteMu -> SQLite BEGIN IMMEDIATE.
var (
	witnessProcLocksMu sync.Mutex
	witnessProcLocks   = map[string]*sync.Mutex{}
)

func witnessProcessMutex(absWitness string) *sync.Mutex {
	key := absWitness
	if runtime.GOOS == "windows" {
		key = strings.ToLower(key)
	}
	witnessProcLocksMu.Lock()
	defer witnessProcLocksMu.Unlock()
	m := witnessProcLocks[key]
	if m == nil {
		m = &sync.Mutex{}
		witnessProcLocks[key] = m
	}
	return m
}

func lockWitness(absWitness string) (func(), error) {
	dir := filepath.Dir(absWitness)
	if err := checkWitnessDirCustody(dir); err != nil {
		return nil, ErrWitness
	}
	mu := witnessProcessMutex(absWitness)
	mu.Lock()
	lockFile, err := acquireWitnessOSLock(absWitness + ".lock")
	if err != nil {
		mu.Unlock()
		return nil, ErrWitness
	}
	return func() {
		releaseWitnessOSLock(lockFile)
		mu.Unlock()
	}, nil
}

// validateWitnessLocation checks path hygiene, custody, and independence from
// the vault directory. A witness cannot sit in or under the vault's directory
// (so a vault-directory writer cannot simply replace a sibling file), cannot
// traverse symlinks, and cannot carry a SQLite sidecar name.
func validateWitnessLocation(vaultPath, witnessPath string, mustExist, mustNotExist bool) (string, error) {
	if witnessPath == "" || strings.ContainsRune(witnessPath, 0) {
		return "", ErrInvalid
	}
	if sidecarName(filepath.Base(witnessPath)) {
		return "", ErrWitness
	}
	absWitness, err := cleanWitnessPath(witnessPath, mustExist, mustNotExist)
	if err != nil {
		return "", err
	}
	if err := checkWitnessDirCustody(filepath.Dir(absWitness)); err != nil {
		return "", ErrWitness
	}
	if mustExist {
		if err := checkWitnessFileCustody(absWitness); err != nil {
			return "", ErrWitness
		}
	} else if !mustNotExist {
		if _, err := os.Lstat(absWitness); err == nil {
			if err := checkWitnessFileCustody(absWitness); err != nil {
				return "", ErrWitness
			}
		} else if !errors.Is(err, os.ErrNotExist) {
			return "", ErrWitness
		}
	}
	if vaultPath != "" {
		if err := requireIndependentWitnessDir(vaultPath, absWitness); err != nil {
			return "", err
		}
	}
	return absWitness, nil
}

func cleanWitnessPath(path string, mustExist, mustNotExist bool) (string, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return "", ErrInvalid
	}
	abs = filepath.Clean(abs)
	var chain []string
	cur := abs
	for {
		chain = append(chain, cur)
		parent := filepath.Dir(cur)
		if parent == cur {
			break
		}
		cur = parent
	}
	for i := len(chain) - 1; i >= 0; i-- {
		p := chain[i]
		leaf := i == 0
		fi, err := os.Lstat(p)
		if err != nil {
			if leaf && errors.Is(err, os.ErrNotExist) && !mustExist {
				return abs, nil
			}
			return "", ErrWitness
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			return "", ErrWitness
		}
		if leaf {
			if mustNotExist || !fi.Mode().IsRegular() {
				return "", ErrWitness
			}
			return abs, nil
		}
		if !fi.IsDir() {
			return "", ErrWitness
		}
	}
	return "", ErrWitness
}

func requireIndependentWitnessDir(vaultPath, absWitness string) error {
	absVault, err := filepath.Abs(vaultPath)
	if err != nil {
		return ErrInvalid
	}
	absVault = filepath.Clean(absVault)
	vaultDir := filepath.Dir(absVault)
	if resolved, err := filepath.EvalSymlinks(vaultDir); err == nil {
		vaultDir = filepath.Clean(resolved)
	}
	witnessDir := filepath.Dir(absWitness)
	if resolved, err := filepath.EvalSymlinks(witnessDir); err == nil {
		witnessDir = filepath.Clean(resolved)
	}
	if samePathOrSubdir(vaultDir, witnessDir) {
		return ErrWitness
	}
	return nil
}

func samePathOrSubdir(parent, child string) bool {
	p := filepath.Clean(parent)
	c := filepath.Clean(child)
	if runtime.GOOS == "windows" {
		p = strings.ToLower(p)
		c = strings.ToLower(c)
	}
	if p == c {
		return true
	}
	if !strings.HasSuffix(p, string(filepath.Separator)) {
		p += string(filepath.Separator)
	}
	if strings.HasPrefix(c, p) {
		return true
	}
	// Handle same underlying directory even if spelled differently (e.g. mount/short name).
	pInfo, pErr := os.Stat(parent)
	cInfo, cErr := os.Stat(child)
	if pErr == nil && cErr == nil && os.SameFile(pInfo, cInfo) {
		return true
	}
	return false
}

func readWitnessState(absWitness string) (witnessState, error) {
	if err := checkWitnessDirCustody(filepath.Dir(absWitness)); err != nil {
		return witnessState{}, ErrWitness
	}
	if err := checkWitnessFileCustody(absWitness); err != nil {
		return witnessState{}, ErrWitness
	}
	fi, err := os.Lstat(absWitness)
	if err != nil || fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
		return witnessState{}, ErrWitness
	}
	f, err := os.Open(absWitness)
	if err != nil {
		return witnessState{}, ErrWitness
	}
	defer f.Close()
	if err := verifyWitnessHandleCustody(f); err != nil {
		return witnessState{}, ErrWitness
	}
	st, err := f.Stat()
	if err != nil || !os.SameFile(fi, st) {
		return witnessState{}, ErrWitness
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxWitnessBytes+1))
	if err != nil || len(raw) == 0 || len(raw) > maxWitnessBytes {
		return witnessState{}, ErrWitness
	}
	trimmed := bytes.TrimSuffix(raw, []byte("\n"))
	var w witnessState
	if err := unmarshalStrict(trimmed, &w); err != nil {
		return witnessState{}, ErrWitness
	}
	if err := w.validate(); err != nil {
		return witnessState{}, ErrWitness
	}
	canon, err := json.Marshal(w)
	if err != nil || !bytes.Equal(canon, trimmed) {
		return witnessState{}, ErrWitness
	}
	return w, nil
}

// writeWitnessAtomic persists st durably under the exclusive witness lock.
// phase == "init" uses os.Link so an existing witness file is never overwritten;
// all other phases atomically replace the witness via os.Rename after fsync.
func writeWitnessAtomic(absWitness string, st witnessState, phase string) error {
	if err := st.validate(); err != nil {
		return ErrWitness
	}
	dir := filepath.Dir(absWitness)
	if err := checkWitnessDirCustody(dir); err != nil {
		return ErrWitness
	}
	encoded, err := json.Marshal(st)
	if err != nil {
		return ErrWitness
	}
	encoded = append(encoded, '\n')
	if witnessFaultStep(phase+"-write") != nil {
		return ErrWitness
	}
	id, err := newID()
	if err != nil {
		return ErrWitness
	}
	tmp := filepath.Join(dir, "."+id+".witness-tmp")
	f, err := openExclusiveOwnerOnly(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL)
	if err != nil {
		return ErrWitness
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmp)
		}
	}()
	if _, err := f.Write(encoded); err != nil {
		_ = f.Close()
		return ErrWitness
	}
	if witnessFaultStep(phase+"-sync-file") != nil || f.Sync() != nil {
		_ = f.Close()
		return ErrWitness
	}
	if err := f.Close(); err != nil {
		return ErrWitness
	}
	if witnessFaultStep(phase+"-rename") != nil {
		return ErrWitness
	}
	if phase == "init" {
		if err := os.Link(tmp, absWitness); err != nil {
			return ErrWitness
		}
		// Target is linked; drop the temporary name even if dir sync fails.
		_ = os.Remove(tmp)
		cleanup = false
	} else {
		if err := os.Rename(tmp, absWitness); err != nil {
			return ErrWitness
		}
		cleanup = false
	}
	if witnessFaultStep(phase+"-sync-dir") != nil || syncDir(dir) != nil {
		return ErrWitness
	}
	return nil
}

func witnessHeaderMatchesIdentity(w witnessState, header fileHeader) bool {
	if header.ID != w.VaultID {
		return false
	}
	if w.Version == witnessFormatVersionOrg {
		return header.Version == formatVersionOrg && header.OrgID == w.OrgID
	}
	return header.Version == formatVersion && header.OrgID == "" && w.OrgID == ""
}

// reconcileWitnessLocked resolves an unambiguous in-flight witness state
// against the vault's verified authenticated head and chain. The caller MUST
// hold the exclusive witness lock. Any mismatch or fork fails closed without
// modifying the witness.
func reconcileWitnessLocked(absWitness string, w witnessState, header fileHeader, events []auditEvent) (witnessState, error) {
	if header.ID != w.VaultID {
		return witnessState{}, ErrWitness
	}
	if w.Pending == nil {
		if !witnessHeaderMatchesIdentity(w, header) {
			return witnessState{}, ErrWitness
		}
		if header.AuditSeq != w.Committed.Seq || header.AuditHead != w.Committed.Hash {
			return witnessState{}, ErrWitness
		}
		if !containsEvent(events, w.Committed.Seq, w.Committed.Hash) {
			return witnessState{}, ErrWitness
		}
		return w, nil
	}
	// Crash after SQLite commit and before witness finalize: vault must match
	// Pending.Next, identity/version, and retain continuity from Pending.Prev.
	if witnessHeaderMatchesIdentity(w, header) && matchesPendingNext(w, header, events) {
		next := witnessState{
			Version:   w.Version,
			VaultID:   w.VaultID,
			OrgID:     w.OrgID,
			Committed: w.Pending.Next,
		}
		if err := writeWitnessAtomic(absWitness, next, "recover"); err != nil {
			return witnessState{}, ErrWitness
		}
		return next, nil
	}
	// Crash after witness prepare and before SQLite commit (or SQLite rolled
	// back): vault must still sit at Committed (non-zero). During v1 -> v2 org
	// migration, w.Version is 2 while the uncommitted vault is still v1.
	if w.Committed.Seq > 0 && header.AuditSeq == w.Committed.Seq && header.AuditHead == w.Committed.Hash && containsEvent(events, w.Committed.Seq, w.Committed.Hash) {
		if witnessHeaderMatchesIdentity(w, header) {
			next := witnessState{
				Version:   w.Version,
				VaultID:   w.VaultID,
				OrgID:     w.OrgID,
				Committed: w.Committed,
			}
			if err := writeWitnessAtomic(absWitness, next, "recover"); err != nil {
				return witnessState{}, ErrWitness
			}
			return next, nil
		}
		if w.Version == witnessFormatVersionOrg && header.Version == formatVersion && header.OrgID == "" {
			next := witnessState{
				Version:   witnessFormatVersion,
				VaultID:   w.VaultID,
				Committed: w.Committed,
			}
			if err := writeWitnessAtomic(absWitness, next, "recover"); err != nil {
				return witnessState{}, ErrWitness
			}
			return next, nil
		}
	}
	return witnessState{}, ErrWitness
}

func matchesPendingNext(w witnessState, header fileHeader, events []auditEvent) bool {
	if w.Pending == nil {
		return false
	}
	if header.AuditSeq != w.Pending.Next.Seq || header.AuditHead != w.Pending.Next.Hash {
		return false
	}
	if !containsEvent(events, w.Pending.Next.Seq, w.Pending.Next.Hash) {
		return false
	}
	if w.Pending.Prev.Seq == 0 {
		if w.Version == witnessFormatVersionOrg {
			return w.Pending.Next.Seq == 1 && len(events) == 1 && events[0].Action == actionOrgCreate && events[0].OrgID == w.OrgID && events[0].Result == resultAllowed
		}
		return w.Pending.Next.Seq == 1 && len(events) == 1 && events[0].Action == actionCreate && events[0].Result == resultAllowed
	}
	return containsEvent(events, w.Pending.Prev.Seq, w.Pending.Prev.Hash)
}

// witnessMatchesSnapshot checks a read-only vault snapshot against the witness
// without mutating the witness.
func witnessMatchesSnapshot(w witnessState, header fileHeader, events []auditEvent) error {
	if header.ID != w.VaultID {
		return ErrWitness
	}
	if w.Pending == nil {
		if !witnessHeaderMatchesIdentity(w, header) {
			return ErrWitness
		}
		if header.AuditSeq != w.Committed.Seq || header.AuditHead != w.Committed.Hash {
			return ErrWitness
		}
		if !containsEvent(events, w.Committed.Seq, w.Committed.Hash) {
			return ErrWitness
		}
		return nil
	}
	if witnessHeaderMatchesIdentity(w, header) && matchesPendingNext(w, header, events) {
		return nil
	}
	if w.Committed.Seq > 0 && header.AuditSeq == w.Committed.Seq && header.AuditHead == w.Committed.Hash && containsEvent(events, w.Committed.Seq, w.Committed.Hash) {
		if witnessHeaderMatchesIdentity(w, header) || (w.Version == witnessFormatVersionOrg && header.Version == formatVersion && header.OrgID == "") {
			return nil
		}
	}
	return ErrWitness
}

// InspectWitness verifies witness path hygiene, OS custody, and record format
// and returns its non-secret state. It does not require the vault passphrase.
func InspectWitness(witnessPath string) (WitnessStatus, error) {
	absWitness, err := validateWitnessLocation("", witnessPath, true, false)
	if err != nil {
		return WitnessStatus{}, err
	}
	unlock, err := lockWitness(absWitness)
	if err != nil {
		return WitnessStatus{}, err
	}
	defer unlock()
	w, err := readWitnessState(absWitness)
	if err != nil {
		return WitnessStatus{}, err
	}
	return w.status(), nil
}

// CreateWithWitness creates a new hardened vault at path bound to a new
// independent rollback witness at witnessPath. The witness file must not exist,
// must reside in an existing owner-only directory outside the vault's directory,
// and is initialized atomically via prepare/commit/finalize.
func CreateWithWitness(path, witnessPath string, passphrase []byte, logger *log.Logger) (*Session, error) {
	if err := validatePassphrase(passphrase); err != nil {
		return nil, err
	}
	if path == "" {
		return nil, ErrInvalid
	}
	absWitness, err := validateWitnessLocation(path, witnessPath, false, true)
	if err != nil {
		return nil, err
	}
	if _, err := os.Stat(path); err == nil {
		return nil, ErrInvalid
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, ErrIO
	}
	id, err := newID()
	if err != nil {
		return nil, err
	}
	kdf, err := newKDF()
	if err != nil {
		return nil, err
	}
	kek := deriveKEK(passphrase, kdf)
	defer wipe(kek)
	dek, err := randBytes(keyLen)
	if err != nil {
		return nil, err
	}
	wrapNonce, wrapped, err := seal(kek, dek, dekAAD(id))
	if err != nil {
		wipe(dek)
		return nil, err
	}
	db, err := createDB(path)
	if err != nil {
		wipe(dek)
		return nil, err
	}
	red := &Redactor{}
	red.Add(passphrase)
	s := &Session{
		path:            path,
		file:            fileIdentity(path),
		id:              id,
		dek:             dek,
		witness:         absWitness,
		witnessRequired: true,
		header: fileHeader{
			Version:    formatVersion,
			ID:         id,
			Root:       rootPassphrase,
			KDF:        kdf,
			WrapNonce:  wrapNonce,
			WrappedDEK: wrapped,
		},
		creds:       []credential{},
		notices:     map[uint64]noticeSrc{},
		suspensions: newSuspensionIndex(),
		redactor:    red,
		logger:      logger,
		db:          db,
	}
	if err := s.persistEvent(actionCreate, "", "", resultAllowed); err != nil {
		// If SQLite did not commit row 1, clean up the empty vault file. If
		// row 1 DID commit (finalize failure), keep both vault and pending
		// witness so the next UnlockWithWitness recovers cleanly.
		if _, checkErr := readVaultRow(db); checkErr != nil {
			s.Lock()
			_ = os.Remove(path)
		} else {
			s.Lock()
		}
		return nil, err
	}
	s.logf("vault_create id=%s result=allowed", id)
	return s, nil
}

// UnlockWithWitness opens path with passphrase and enforces rollback-witness
// verification against witnessPath before returning a session or committing
// the unlock event. Missing, inaccessible, corrupt, stale, or divergent
// witnesses fail closed. Unambiguous crash-interrupted pending states are
// recovered atomically under the exclusive witness lock.
func UnlockWithWitness(path, witnessPath string, passphrase []byte, logger *log.Logger) (*Session, error) {
	absWitness, err := validateWitnessLocation(path, witnessPath, true, false)
	if err != nil {
		return nil, err
	}
	// Acquire witnessLock while reading both witness and initial vault state so
	// concurrent commits cannot create a false mismatch between the two reads.
	// Release before Argon2id KDF so KDF never holds the cross-process lock.
	unlockPre, err := lockWitness(absWitness)
	if err != nil {
		return nil, err
	}
	preWitness, err := readWitnessState(absWitness)
	if err != nil {
		unlockPre()
		return nil, err
	}
	db, header, events, err := loadVault(path)
	if err != nil {
		unlockPre()
		return nil, err
	}
	// Refuse a foreign or mismatched vault before releasing the lock or
	// appending a locked-state denial to it.
	if err := witnessMatchesSnapshot(preWitness, header, events); err != nil {
		unlockPre()
		db.Close()
		return nil, ErrWitness
	}
	unlockPre()
	preWrappedDEK := append([]byte(nil), header.WrappedDEK...)
	closeDB := true
	defer func() {
		if closeDB {
			db.Close()
		}
	}()
	deny := func(cause error) error {
		if aerr := appendDenialOrg(db, header.ID, header.OrgID); aerr != nil {
			logLine(logger, "vault_unlock result=denied")
			return ErrAudit
		}
		logLine(logger, "vault_unlock result=denied")
		return cause
	}
	if err := validatePassphrase(passphrase); err != nil {
		return nil, deny(err)
	}
	kek := deriveKEK(passphrase, header.KDF)
	defer wipe(kek)
	dek, err := openAEAD(kek, header.WrapNonce, header.WrappedDEK, dekAADFor(header.Version, header.ID, header.OrgID))
	if err != nil {
		return nil, deny(ErrUnauthenticated)
	}

	// Acquire the exclusive witness lock and re-read the authoritative vault
	// snapshot so witness verification, crash recovery, and the unlock commit
	// execute as one serialized critical section.
	unlockW, err := lockWitness(absWitness)
	if err != nil {
		wipe(dek)
		return nil, err
	}
	defer unlockW()

	w, err := readWitnessState(absWitness)
	if err != nil {
		wipe(dek)
		return nil, err
	}
	header, events, err = readVaultSnapshot(db, false)
	if err != nil {
		wipe(dek)
		return nil, err
	}
	if _, err := reconcileWitnessLocked(absWitness, w, header, events); err != nil {
		wipe(dek)
		return nil, err
	}
	if !bytes.Equal(header.WrappedDEK, preWrappedDEK) {
		// Vault was rekeyed while Argon2id KDF ran; fail closed as
		// unauthenticated so caller retries with the current passphrase.
		wipe(dek)
		return nil, deny(ErrUnauthenticated)
	}
	doc, idx, err := openDocument(dek, header, events)
	if err != nil {
		wipe(dek)
		return nil, deny(err)
	}
	retained := false
	defer func() {
		if !retained {
			wipeCredentials(doc.Credentials)
		}
	}()
	red := &Redactor{}
	if logger != nil {
		red.Add(passphrase)
	}
	registerCredentialSecrets(red, doc.Credentials, false)
	s := &Session{
		path:             path,
		file:             fileIdentity(path),
		id:               header.ID,
		dek:              dek,
		witness:          absWitness,
		witnessRequired:  true,
		header:           header,
		creds:            doc.Credentials,
		agents:           doc.Agents,
		grants:           doc.Grants,
		browserTemplates: doc.BrowserTemplates, browserWorkflows: doc.BrowserWorkflows,
		audit:           events,
		base:            doc.AuditBase,
		detection:       doc.Detection,
		denials:         idx,
		notices:         noticeIndex(events),
		suspensions:     suspensionFromAudit(events),
		redactor:        red,
		logger:          logger,
		db:              db,
		hpolicy:         doc.HealthPolicy,
		dekReloadPubKey: append([]byte(nil), doc.DEKReloadPubKey...),
		org:             cloneOrgCustody(doc.OrgCustody),
	}
	if err := s.commitUnlockWithWitnessLocked(); err != nil {
		s.Lock()
		closeDB = false
		return nil, err
	}
	closeDB = false
	s.logf("vault_unlock id=%s result=allowed", s.id)
	retained = true
	return s, nil
}

// commitUnlockWithWitnessLocked runs the unlock commit while the caller
// already holds the exclusive witness lock.
func (s *Session) commitUnlockWithWitnessLocked() error {
	var ev auditEvent
	var err error
	if s.org != nil {
		ev, err = nextAudit(s.audit, s.id, auditEvent{
			Action:    actionUnlock,
			OrgID:     s.org.OrgID,
			ActorRole: actorRoleSystem,
			Result:    resultAllowed,
		})
	} else {
		ev, err = nextEvent(s.audit, actionUnlock, s.id, "", "", resultAllowed)
	}
	if err != nil {
		return err
	}
	return s.commitBatchWrapInner([]auditEvent{ev}, s.creds, s.agents, s.grants, true, nil, nil, nil, nil, nil, true)
}

// InitWitness enrolls an existing legacy vault into hardened rollback-witness
// mode. It authenticates path with passphrase, refuses if witnessPath already
// exists or if the vault is already witness-required, seals witness_required
// and a witness_init/allowed audit row, and initializes witnessPath atomically.
func InitWitness(path, witnessPath string, passphrase []byte, logger *log.Logger) (WitnessStatus, error) {
	if err := validatePassphrase(passphrase); err != nil {
		return WitnessStatus{}, err
	}
	if path == "" {
		return WitnessStatus{}, ErrInvalid
	}
	absWitness, err := validateWitnessLocation(path, witnessPath, false, true)
	if err != nil {
		return WitnessStatus{}, err
	}
	db, header, events, err := loadVault(path)
	if err != nil {
		return WitnessStatus{}, err
	}
	defer db.Close()
	deny := func(cause error) error {
		if aerr := appendDenial(db, header.ID); aerr != nil {
			logLine(logger, "vault_unlock result=denied")
			return ErrAudit
		}
		logLine(logger, "vault_unlock result=denied")
		return cause
	}
	kek := deriveKEK(passphrase, header.KDF)
	defer wipe(kek)
	dek, err := openAEAD(kek, header.WrapNonce, header.WrappedDEK, dekAAD(header.ID))
	if err != nil {
		return WitnessStatus{}, deny(ErrUnauthenticated)
	}
	defer wipe(dek)

	unlockW, err := lockWitness(absWitness)
	if err != nil {
		return WitnessStatus{}, err
	}
	defer unlockW()

	if _, err := os.Lstat(absWitness); !errors.Is(err, os.ErrNotExist) {
		return WitnessStatus{}, ErrWitness
	}
	header, events, err = readVaultSnapshot(db, false)
	if err != nil {
		return WitnessStatus{}, err
	}
	doc, idx, err := openDocument(dek, header, events)
	if err != nil {
		return WitnessStatus{}, deny(err)
	}
	defer wipeCredentials(doc.Credentials)
	if doc.WitnessRequired {
		return WitnessStatus{}, ErrWitness
	}
	red := &Redactor{}
	if logger != nil {
		red.Add(passphrase)
	}
	s := &Session{
		path:             path,
		file:             fileIdentity(path),
		id:               header.ID,
		dek:              append([]byte(nil), dek...),
		witness:          absWitness,
		witnessRequired:  true,
		header:           header,
		creds:            doc.Credentials,
		agents:           doc.Agents,
		grants:           doc.Grants,
		browserTemplates: doc.BrowserTemplates, browserWorkflows: doc.BrowserWorkflows,
		audit:           events,
		base:            doc.AuditBase,
		detection:       doc.Detection,
		denials:         idx,
		notices:         noticeIndex(events),
		suspensions:     suspensionFromAudit(events),
		redactor:        red,
		logger:          logger,
		db:              db,
		hpolicy:         doc.HealthPolicy,
		dekReloadPubKey: append([]byte(nil), doc.DEKReloadPubKey...),
	}
	defer func() {
		wipe(s.dek)
		s.dek = nil
		s.db = nil
	}()
	ev, err := nextEvent(s.audit, actionWitnessInit, s.id, "", "", resultAllowed)
	if err != nil {
		return WitnessStatus{}, err
	}
	// Prepare the brand-new witness binding the pre-enrollment head to the
	// witness_init head, commit SQLite, then finalize.
	prev := witnessHead{Seq: header.AuditSeq, Hash: header.AuditHead}
	next := witnessHead{Seq: ev.Seq, Hash: ev.Hash}
	prepared := witnessState{
		Version:   witnessFormatVersion,
		VaultID:   s.id,
		Committed: prev,
		Pending:   &witnessPending{Prev: prev, Next: next},
	}
	if err := writeWitnessAtomic(absWitness, prepared, "init"); err != nil {
		return WitnessStatus{}, ErrWitness
	}
	if err := s.commitBatchWrapNoWitness([]auditEvent{ev}, s.creds, s.agents, s.grants, false, nil, nil, nil, nil, nil); err != nil {
		// If SQLite did not commit, remove the newly initialized witness.
		if cur, rerr := readVaultRow(db); rerr == nil && cur.AuditSeq == prev.Seq && cur.AuditHead == prev.Hash {
			_ = os.Remove(absWitness)
		}
		return WitnessStatus{}, err
	}
	finalized := witnessState{
		Version:   witnessFormatVersion,
		VaultID:   s.id,
		Committed: next,
	}
	if err := writeWitnessAtomic(absWitness, finalized, "finalize"); err != nil {
		return WitnessStatus{}, ErrWitness
	}
	s.logf("witness_init id=%s result=allowed", s.id)
	return finalized.status(), nil
}

// ResetWitness is the explicit, owner-authorized emergency recovery operation.
// It re-anchors witnessPath to path after authenticating path with passphrase
// and committing a witness_reset/allowed audit row. It refuses unless
// confirmRollback is true and never runs automatically.
func ResetWitness(path, witnessPath string, passphrase []byte, confirmRollback bool, logger *log.Logger) (WitnessStatus, error) {
	if !confirmRollback {
		return WitnessStatus{}, ErrInvalid
	}
	if err := validatePassphrase(passphrase); err != nil {
		return WitnessStatus{}, err
	}
	if path == "" {
		return WitnessStatus{}, ErrInvalid
	}
	absWitness, err := validateWitnessLocation(path, witnessPath, false, false)
	if err != nil {
		return WitnessStatus{}, err
	}
	db, header, events, err := loadVault(path)
	if err != nil {
		return WitnessStatus{}, err
	}
	defer db.Close()
	deny := func(cause error) error {
		if aerr := appendDenialOrg(db, header.ID, header.OrgID); aerr != nil {
			logLine(logger, "vault_unlock result=denied")
			return ErrAudit
		}
		logLine(logger, "vault_unlock result=denied")
		return cause
	}
	kek := deriveKEK(passphrase, header.KDF)
	defer wipe(kek)
	dek, err := openAEAD(kek, header.WrapNonce, header.WrappedDEK, dekAADFor(header.Version, header.ID, header.OrgID))
	if err != nil {
		return WitnessStatus{}, deny(ErrUnauthenticated)
	}
	defer wipe(dek)

	unlockW, err := lockWitness(absWitness)
	if err != nil {
		return WitnessStatus{}, err
	}
	defer unlockW()

	header, events, err = readVaultSnapshot(db, false)
	if err != nil {
		return WitnessStatus{}, err
	}
	doc, idx, err := openDocument(dek, header, events)
	if err != nil {
		return WitnessStatus{}, deny(err)
	}
	defer wipeCredentials(doc.Credentials)
	red := &Redactor{}
	if logger != nil {
		red.Add(passphrase)
	}
	s := &Session{
		path:             path,
		file:             fileIdentity(path),
		id:               header.ID,
		dek:              append([]byte(nil), dek...),
		witness:          absWitness,
		witnessRequired:  true,
		header:           header,
		creds:            doc.Credentials,
		agents:           doc.Agents,
		grants:           doc.Grants,
		browserTemplates: doc.BrowserTemplates, browserWorkflows: doc.BrowserWorkflows,
		audit:           events,
		base:            doc.AuditBase,
		detection:       doc.Detection,
		denials:         idx,
		notices:         noticeIndex(events),
		suspensions:     suspensionFromAudit(events),
		redactor:        red,
		logger:          logger,
		db:              db,
		hpolicy:         doc.HealthPolicy,
		dekReloadPubKey: append([]byte(nil), doc.DEKReloadPubKey...),
		org:             cloneOrgCustody(doc.OrgCustody),
	}
	defer func() {
		wipe(s.dek)
		s.dek = nil
		s.db = nil
	}()
	var ev auditEvent
	if s.org != nil {
		ev, err = nextAudit(s.audit, s.id, auditEvent{
			Action:    actionWitnessReset,
			OrgID:     s.org.OrgID,
			ActorRole: RoleOwner,
			Result:    resultAllowed,
		})
	} else {
		ev, err = nextEvent(s.audit, actionWitnessReset, s.id, "", "", resultAllowed)
	}
	if err != nil {
		return WitnessStatus{}, err
	}
	// Commit the audited witness_reset row to the vault FIRST; if this crashes
	// before updating the witness, the old witness still refuses normal unlock
	// (never silently blesses older state) and the owner re-runs ResetWitness.
	if err := s.commitBatchWrapNoWitness([]auditEvent{ev}, s.creds, s.agents, s.grants, false, nil, nil, nil, nil, nil); err != nil {
		return WitnessStatus{}, err
	}
	wVer := witnessFormatVersion
	wOrg := ""
	if s.org != nil {
		wVer = witnessFormatVersionOrg
		wOrg = s.org.OrgID
	}
	next := witnessState{
		Version:   wVer,
		VaultID:   s.id,
		OrgID:     wOrg,
		Committed: witnessHead{Seq: ev.Seq, Hash: ev.Hash},
	}
	phase := "reset"
	if _, err := os.Lstat(absWitness); errors.Is(err, os.ErrNotExist) {
		phase = "init"
	}
	if err := writeWitnessAtomic(absWitness, next, phase); err != nil {
		return WitnessStatus{}, ErrWitness
	}
	s.logf("witness_reset id=%s result=allowed", s.id)
	return next.status(), nil
}

// RestoreWithWitness publishes artifactPath at destPath only when passphrase,
// checkpoint want, AND the independent rollback witness at witnessPath all
// authenticate and agree with the snapshot. A stale snapshot paired with its
// valid historical checkpoint is refused with ErrWitness.
func RestoreWithWitness(artifactPath, destPath, witnessPath string, passphrase []byte, want Checkpoint, logger *log.Logger) error {
	absWitness, err := validateWitnessLocation(destPath, witnessPath, true, false)
	if err != nil {
		logLine(logger, resultLine("vault_restore", err))
		return err
	}
	unlockW, err := lockWitness(absWitness)
	if err != nil {
		logLine(logger, resultLine("vault_restore", err))
		return err
	}
	defer unlockW()
	w, err := readWitnessState(absWitness)
	if err != nil {
		logLine(logger, resultLine("vault_restore", err))
		return err
	}
	return restoreWithPolicy(artifactPath, destPath, passphrase, want, logger, func(view snapshotView) error {
		return witnessMatchesSnapshot(w, view.header, view.events)
	}, false)
}

// RestoreForEmergencyRecovery publishes a witness-required backup artifact
// without witness verification during explicit owner disaster recovery. The
// restored vault keeps witness_required sealed and still refuses normal Unlock
// and UnlockWithWitness until the owner runs ResetWitness.
func RestoreForEmergencyRecovery(artifactPath, destPath string, passphrase []byte, want Checkpoint, confirmEmergency bool, logger *log.Logger) error {
	if !confirmEmergency {
		logLine(logger, resultLine("vault_restore", ErrInvalid))
		return ErrInvalid
	}
	return restoreWithPolicy(artifactPath, destPath, passphrase, want, logger, nil, true)
}

// VerifyAuditWithWitness performs read-only audit verification (including any
// archive files) and additionally verifies that the vault's authenticated head
// matches the finalized rollback witness at witnessPath.
func VerifyAuditWithWitness(vaultPath, witnessPath string, passphrase []byte, archives ...string) (string, AuditArchive, error) {
	absWitness, err := validateWitnessLocation(vaultPath, witnessPath, true, false)
	if err != nil {
		return "", AuditArchive{}, err
	}
	unlockW, err := lockWitness(absWitness)
	if err != nil {
		return "", AuditArchive{}, err
	}
	defer unlockW()
	w, err := readWitnessState(absWitness)
	if err != nil {
		return "", AuditArchive{}, err
	}
	if w.Pending != nil {
		// An unfinalized witness means an interrupted commit has not been
		// recovered yet. Read-only verification does not mutate the witness.
		return "", AuditArchive{}, ErrWitness
	}
	tip, header, events, base, err := verifyAuditFull(vaultPath, passphrase)
	if err != nil {
		return "", AuditArchive{}, err
	}
	if !witnessHeaderMatchesIdentity(w, header) || header.AuditSeq != w.Committed.Seq || header.AuditHead != w.Committed.Hash || !containsEvent(events, w.Committed.Seq, w.Committed.Hash) {
		return "", AuditArchive{}, ErrWitness
	}
	if len(archives) == 0 {
		return tip, AuditArchive{}, nil
	}
	info, vaultID, err := verifyArchive(archives)
	if err != nil {
		return "", AuditArchive{}, err
	}
	if base == nil || vaultID != header.ID || info.LastSeq != base.Seq || info.LastHash != base.Hash {
		return "", AuditArchive{}, ErrAudit
	}
	if info.FirstSeq != 1 {
		return "", AuditArchive{}, ErrArchiveIncomplete
	}
	return tip, info, nil
}
