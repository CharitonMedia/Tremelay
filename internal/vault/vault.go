// Package vault is the human control plane for a local encrypted credential store.
//
// Retrieval requires an unlocked session, which requires the vault passphrase.
// Agent principals and capability grants are a separate authority from that
// human session. One human holds the passphrase; many agents hold grants.
// AgentPrincipal can list capabilities, authorize them, invoke
// the HTTP broker, request one local Ed25519 attestation, and open one
// session-bound SSH userauth stream for one identity.
// BindAgentCapability is a separate in-process byte interface for that
// principal's local attestation grants. BindMCPEndpoint is one in-memory MCP
// peer for an adapter the host already bound. Neither can retrieve credential
// plaintext, and neither is a network service. This package must not grow an
// agent-facing raw-secret retrieval API.
package vault

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"database/sql"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"golang.org/x/crypto/argon2"
)

const (
	formatVersion    = 1
	formatVersionOrg = 2
	rootPassphrase   = "passphrase"
	algoArgon2id     = "argon2id"

	keyLen   = 32
	saltLen  = 16
	nonceLen = 12

	// RFC 9106 second recommended Argon2id parameter set.
	prodTime    = 3
	prodMemory  = 64 * 1024
	prodThreads = 4

	minPassphrase = 8
	maxPassphrase = 1024
	// MaxSecret is the largest credential payload accepted.
	MaxSecret = 1 << 20
	maxLabel  = 256

	minKDFMemory  = 8 * 1024
	maxKDFMemory  = 1024 * 1024
	maxKDFTime    = 10
	maxKDFThreads = 8

	// StateActive is the lifecycle state of a newly stored credential.
	StateActive = "active"
	// StateRevoked marks an OAuth credential whose refresh token was revoked
	// by the provider (RFC 6749 invalid_grant). See ADR 0036.
	StateRevoked = "revoked"
)

// credentialTypes is the allowlist stored with each credential.
// Other packages see only a copy so they cannot widen Put or store a type
// that validateStored later rejects as corrupt.
var credentialTypes = []string{
	"password",
	"api_key",
	"bearer_token",
	"oauth",
	"ssh_key",
	"certificate",
	CredTypeDatabase,
	CredTypeTOTP,
	"generic",
	CredTypeEd25519,
}

// CredentialTypes returns a copy of the credential-type allowlist.
func CredentialTypes() []string {
	return append([]string(nil), credentialTypes...)
}

var (
	// ErrUnauthenticated means the passphrase did not unwrap the master key.
	ErrUnauthenticated = errors.New("vault unlock failed")
	// ErrCorrupt means the vault file failed parsing or authentication.
	ErrCorrupt = errors.New("vault data is corrupt or tampered")
	// ErrNotFound means the credential id is not in the unlocked vault.
	ErrNotFound = errors.New("credential not found")
	// ErrInvalid means caller input was rejected.
	ErrInvalid = errors.New("invalid vault input")
	// ErrAudit means the audit chain could not be verified or extended.
	ErrAudit = errors.New("audit log failed verification")
	// ErrIO means a vault file could not be read or written.
	ErrIO = errors.New("vault file operation failed")
	// ErrPassphrase means the CLI has no passphrase source.
	ErrPassphrase = errors.New("passphrase required")
	// ErrAgentNotFound means the agent id is not a principal in this vault.
	ErrAgentNotFound = errors.New("agent not found")
	// ErrGrantNotFound means the grant id is not in this vault.
	ErrGrantNotFound = errors.New("grant not found")
	// ErrAgentTokenPresent means this agent already holds a token. Issuing a
	// second one would retire a working client silently; rotate instead.
	ErrAgentTokenPresent = errors.New("agent already holds a token; rotate it instead")
	// ErrAgentTokenAbsent means this agent holds no token to replace or
	// revoke. Issuing one gives it daemon access without touching its grants.
	ErrAgentTokenAbsent = errors.New("agent holds no token; issue one instead")
	// ErrDeniedAgent means authorization failed because the principal does not hold the grant.
	ErrDeniedAgent = errors.New("denied_agent")
	// ErrDeniedCredential means authorization failed because the credential does not match.
	ErrDeniedCredential = errors.New("denied_credential")
	// ErrDeniedOperation means authorization failed because the operation does not match.
	ErrDeniedOperation = errors.New("denied_operation")
	// ErrDeniedScope means authorization failed because the resource scope does not match.
	ErrDeniedScope = errors.New("denied_scope")
	// ErrDeniedExpired means the matching grant is past its expiration.
	ErrDeniedExpired = errors.New("denied_expired")
	// ErrDeniedRevoked means the matching grant has been revoked.
	ErrDeniedRevoked = errors.New("denied_revoked")
	// ErrDeniedMissing means the principal has no capability grant.
	ErrDeniedMissing = errors.New("denied_missing")
	// ErrDeniedDestination means the broker could not confirm a public origin.
	ErrDeniedDestination = errors.New("denied_destination")
	// ErrDeniedOrigin means the request origin is not the granted origin.
	ErrDeniedOrigin = errors.New("denied_origin")
	// ErrDeniedSSRF means the destination is a non-public or special-use address.
	ErrDeniedSSRF = errors.New("denied_ssrf")
	// ErrDeniedRedirect means a redirect was refused instead of forwarding the credential.
	ErrDeniedRedirect = errors.New("denied_redirect")
	// ErrDeniedMethod means the HTTP method is outside the granted method.
	ErrDeniedMethod = errors.New("denied_method")
	// ErrDeniedPath means the path or query is outside the granted resource.
	ErrDeniedPath = errors.New("denied_path")
	// ErrDeniedAction means the request action class is outside the grant.
	ErrDeniedAction = errors.New("denied_action")
	// ErrDeniedMalformed means the target authority is ambiguous or not canonical.
	ErrDeniedMalformed = errors.New("denied_malformed")
	// ErrDeniedAbuse means the abuse-control hook vetoed the call before the credential was sent.
	ErrDeniedAbuse = errors.New("denied_abuse")
	// ErrDeniedDestructive means a configured destructive-method rule refused the call before the credential was sent.
	ErrDeniedDestructive = errors.New("denied_destructive")
	// ErrAuditNotFound means the requested audit sequence is not in the verified chain.
	ErrAuditNotFound = errors.New("audit record not found")
	// ErrBrokerUpstream means the upstream call failed or could not be completed.
	// The error text is fixed and does not include the credential or the URL.
	ErrBrokerUpstream = errors.New("broker upstream failed")
	// ErrDeniedKey means the stored key is not the key identity named by the grant.
	ErrDeniedKey = errors.New("denied_key")
	// ErrSignFailed means a local attestation did not produce a signature.
	// The text is fixed. It does not include key bytes, payloads, or parser output.
	ErrSignFailed = errors.New("signing failed")
	// ErrTOTPFailed means TOTP generation could not produce a code.
	// The text is fixed. It does not include seed bytes, codes, or parser output.
	ErrTOTPFailed = errors.New("totp generation failed")
	// ErrDBUpstream means a brokered PostgreSQL query failed or could not be completed.
	// The text is fixed and never includes SQL, parameters, rows, passwords, or PgError text.
	ErrDBUpstream = errors.New("database query failed")
	// ErrDBLimit means a brokered PostgreSQL result exceeded a configured row, field,
	// wire-message, or total-byte ceiling.
	ErrDBLimit = errors.New("database result limit exceeded")
	// ErrDBTimeout means a brokered PostgreSQL query exceeded its deadline.
	ErrDBTimeout = errors.New("database query timed out")
	// ErrDBConcurrency means a brokered PostgreSQL concurrency ceiling was reached.
	ErrDBConcurrency = errors.New("database concurrency limit exceeded")
	// ErrConflict means a credential changed while it was being evaluated.
	// The in-flight evaluation is discarded. The text is fixed.
	ErrConflict = errors.New("credential changed during evaluation")
	// ErrDenied is a fixed authorization denial. The text is not caller input.
	ErrDenied = errors.New("denied")
	// ErrDeniedRole means an authenticated organizational member lacks the required role.
	ErrDeniedRole = errors.New("denied_role")
	// ErrDeniedDelegation means a grant_manager action exceeds or lacks active owner delegation.
	ErrDeniedDelegation = errors.New("denied_delegation")
	// ErrDeniedAuthority means a grant's issuing member or backing delegation is no longer active.
	ErrDeniedAuthority = errors.New("denied_authority")
	// ErrDeniedMember means the human OS principal is unenrolled or removed.
	ErrDeniedMember = errors.New("denied_member")
	// ErrStale means this unlocked session lost a race with a newer commit.
	// It will not apply cached authority or return a signature. Reopen to continue.
	ErrStale = errors.New("vault session is stale")
	// ErrCheckpoint means the host-supplied checkpoint does not describe the
	// artifact. The text is fixed. It is not an authentication success.
	ErrCheckpoint = errors.New("checkpoint rejected")
)

// Lifecycle is non-secret metadata stored with a credential.
// RotationEvery and ReviewEvery are zero when that interval is disabled.
// An explicit timestamp on the same field takes precedence over the interval.
type Lifecycle struct {
	State         string
	CreatedAt     time.Time
	UpdatedAt     time.Time
	ExpiresAt     *time.Time
	ReviewDueAt   *time.Time
	RotationDueAt *time.Time
	RotationEvery time.Duration
	ReviewEvery   time.Duration
}

// Credential is a human-visible credential record.
// Secret is set only by Get on an unlocked session.
type Credential struct {
	ID        string
	Label     string
	Type      string
	Secret    []byte
	Lifecycle Lifecycle
	Rotation  *RotationInfo
}

// PutOptions carries optional lifecycle times and interval policies.
// A nil time is unset. A zero duration disables that interval.
// Sub-second durations are rejected so a value is not silently truncated.
type PutOptions struct {
	ExpiresAt     *time.Time
	ReviewDueAt   *time.Time
	RotationDueAt *time.Time
	RotationEvery time.Duration
	ReviewEvery   time.Duration
}

type lifecycle struct {
	State         string     `json:"state"`
	CreatedAt     time.Time  `json:"created_at"`
	UpdatedAt     time.Time  `json:"updated_at"`
	ExpiresAt     *time.Time `json:"expires_at,omitempty"`
	ReviewDueAt   *time.Time `json:"review_due_at,omitempty"`
	RotationDueAt *time.Time `json:"rotation_due_at,omitempty"`
	// Seconds. Zero is disabled and omitted. Explicit timestamps win.
	RotationEvery int64 `json:"rotation_every,omitempty"`
	ReviewEvery   int64 `json:"review_every,omitempty"`
}

type credential struct {
	ID        string          `json:"id"`
	Label     string          `json:"label"`
	Type      string          `json:"type"`
	Secret    []byte          `json:"secret"`
	Gen       uint64          `json:"gen,omitempty"`
	Lifecycle lifecycle       `json:"lifecycle"`
	Health    *storedHealth   `json:"health,omitempty"`
	Rotation  *rotationRecord `json:"rotation,omitempty"`
}

type kdfParams struct {
	Algorithm string
	Salt      []byte
	Time      uint32
	Memory    uint32
	Threads   uint8
	KeyLen    uint32
}

type fileHeader struct {
	Version         int
	ID              string
	OrgID           string
	Root            string
	KDF             kdfParams
	WrapNonce       []byte
	WrappedDEK      []byte
	DataNonce       []byte
	Data            []byte
	AuditHead       string
	AuditSeq        uint64
	DEKReloadPubKey []byte
	DEKHandoffNonce []byte
	DEKHandoff      []byte
}

// document is the plaintext inside the encrypted blob. Audit history lives
// in the SQLite audit table, not in this document. Agents and grants are
// vault state, not an agent-facing secret channel.
type document struct {
	Credentials []credential  `json:"credentials"`
	Agents      []agentRecord `json:"agents,omitempty"`
	Grants      []grantRecord `json:"grants,omitempty"`
	// DEKReloadPubKey is an ephemeral X25519 public key for resident DEK handoff.
	// It is authenticated by the DEK; the plaintext dek_reload_pubkey column is not trusted.
	DEKReloadPubKey []byte `json:"dek_reload_pubkey,omitempty"`
	// Detection is always written, including when empty. A missing member
	// means the document was sealed before M5. See sealedDetection.
	Detection detectionState `json:"detection"`
	// HealthPolicy is absent on vaults sealed before M6. Absence means the
	// documented defaults, not a fabricated healthy assessment.
	HealthPolicy healthPolicy `json:"health_policy,omitempty"`
	// AuditBase is absent until the owner archives audit rows. It names the
	// last archived row, which the first row still in the vault must follow.
	AuditBase *auditBase `json:"audit_base,omitempty"`
	// WitnessRequired marks a hardened vault bound to an independent rollback
	// witness (ADR 0034). Legacy unlock and unwitnessed restore fail closed.
	WitnessRequired bool `json:"witness_required,omitempty"`
	// OrgCustody is absent on format_version=1 single-user vaults and required
	// on format_version=2 organizational vaults (ADR 0041).
	OrgCustody *orgCustodyState `json:"org_custody,omitempty"`
	// BrowserTemplates stores human-enrolled versioned login form templates
	// (ADR 0040). Older binaries fail closed on unknown fields.
	BrowserTemplates []BrowserLoginTemplate `json:"browser_templates,omitempty"`
	BrowserWorkflows []BrowserWorkflow      `json:"browser_workflows,omitempty"`
}

// Session is an unlocked vault. Lock zeroes the master key and cached secrets.
type Session struct {
	path string
	// file identifies the file opened at path, so a later replacement of
	// that path can be told from a transient read failure.
	file               os.FileInfo
	id                 string
	dek                []byte
	witness            string
	witnessRequired    bool
	header             fileHeader
	creds              []credential
	agents             []agentRecord
	grants             []grantRecord
	browserTemplates   []BrowserLoginTemplate
	browserWorkflows   []BrowserWorkflow
	browserReadEnabled bool
	audit              []auditEvent
	// base is the last archived audit row, nil until an archive. audit[0]
	// follows it.
	base     *auditBase
	redactor *Redactor
	logger   *log.Logger
	db       *sql.DB
	// commitFault, when set, fails a credential-state transaction before commit.
	// Tests use it to prove rollback. Production leaves it nil.
	commitFault func() error
	// rotateFault, when set, fails ChangePassphrase at named steps. Tests only.
	rotateFault func(step string) error
	// rotateStepFault, when set, fails RotateCredential at named steps. Tests only.
	rotateStepFault func(step string) error
	// postCommitFault, when set, fails after a successful durable commit before
	// the session cache is updated. Tests only.
	postCommitFault func() error
	// archiveAttempt, when set, runs once ArchiveAudit has its file on disk,
	// before each attempt at the commit that deletes those rows. Tests only.
	archiveAttempt func()
	// attestFault, when set, runs after the local-attestation allowed row
	// commits and before Ed25519 signing. A non-nil error withholds the
	// signature. Tests use it. Production leaves it nil.
	attestFault func() error
	// sshFault, when set, runs after the SSH userauth allowed row commits and
	// before Ed25519 signing. A non-nil error withholds the signature.
	// Tests use it. Production leaves it nil.
	sshFault func() error
	// totpFault, when set, runs after the TOTP allowed row commits and before
	// code generation. A non-nil error withholds the code. Tests use it.
	// Production leaves it nil.
	totpFault func() error
	// oauthFault, when set, runs unlocked after OAuth access-token resolution
	// and before API credential injection. Tests use it. Production leaves it nil.
	oauthFault func() error
	// oauthCache holds short-lived in-memory OAuth access tokens keyed by
	// credential ID. Never persisted to disk; wiped on Lock/rekey/eviction.
	oauthCache map[string]*oauthCacheEntry
	// oauthRefreshing serializes concurrent refreshes of the same OAuth
	// credential inside this session so a rotating refresh token is not raced.
	oauthRefreshing map[string]chan struct{}
	// oauthRefreshSeq counts completed refreshes per credential ID.
	oauthRefreshSeq map[string]uint64
	// dbSlotMu guards in-flight db_query concurrency counters and active
	// execution cancel hooks. Lock order is always s.mu -> s.dbSlotMu.
	dbSlotMu         sync.Mutex
	dbInFlightTotal  int
	dbInFlightByCred map[string]int
	dbActiveSeq      uint64
	dbActive         map[uint64]activeDBExec
	// dbFaultBeforeDial, dbFaultAfterExec, and dbTestHostAllowed are unexported
	// test-only seams for db_query fault injection and synthetic fixture hosts.
	// Production leaves them nil/false.
	dbFaultBeforeDial func() error
	dbFaultAfterExec  func() error
	dbTestHostAllowed bool
	// clock, when set, is the trusted time for grant expiry and capability
	// status. Production leaves it nil and uses time.Now. Agent-facing
	// methods cannot set it.
	clock func() time.Time
	// httpDo, when set, sends one already-authorized request. Destination
	// checks run before this hook. Production leaves it nil.
	httpDo func(*http.Request) (*http.Response, error)
	// resolve, when set, answers the broker DNS check. Production leaves it nil.
	resolve func(ctx context.Context, host string) ([]net.IP, error)
	// dial, when set, places the pinned broker connection. Production leaves
	// it nil and uses net.Dialer. The address it receives is the validated pin.
	dial func(ctx context.Context, network, addr string) (net.Conn, error)
	// abuseGuard, when set, can veto an allowed broker call before the
	// credential is copied. It cannot turn a denial into an allow.
	// Production leaves it nil. See ADR 0006.
	abuseGuard func(AbuseDecision) error
	// browserRunner and browserSem are process-local isolated browser login
	// hooks set only when --enable-browser-login-prototype is active (ADR 0040).
	browserRunner BrowserRunner
	browserSem    chan struct{}
	// sessionCtx / sessionCancel cancel long-running external broker operations
	// immediately on Session.Lock() or retirement (ADR 0040, BR-08).
	sessionCtx    context.Context
	sessionCancel context.CancelFunc
	// detection is the encrypted mirror of broker-denial counts. The audit
	// chain is authoritative; a mirror that disagrees fails closed.
	detection detectionState
	// denials is the derived lookback index for detection. Unlock builds it
	// once from the chain. A commit updates it only after that commit
	// succeeds, so a failed write leaves the previous mirror in place.
	denials *detectionIndex
	// notices is per-source response and delivery state. Unlock builds it
	// once from the chain. A commit applies its new rows only after that
	// commit succeeds. It is not part of the encrypted document.
	notices map[uint64]noticeSrc
	// suspensions contains durable containment and explicit-revocation facts.
	suspensions *suspensionIndex
	// notifier delivers high-risk alerts. Nil means delivery is not configured.
	notifier Notifier
	// policy chooses containment. The zero value notifies only and does not
	// mutate grants or agents. See ADR 0007.
	policy ResponsePolicy
	// responding stops a notification or containment row from raising another one.
	responding bool
	// hpolicy is the durable health configuration. The zero value is the
	// documented default. It is sealed with the credential document.
	hpolicy healthPolicy
	// checker is the process-local compromise lookup. Nil means no lookup.
	// It is not sealed, and a new process starts without one. See ADR 0010.
	checker CompromiseChecker
	// mu serializes authorization and document writes on this session.
	// Callbacks run outside it. A second unlocked session is not covered by
	// mu; its commit must match the durable audit sequence or it fails closed.
	mu     sync.Mutex
	locked atomic.Bool
	// defunct is set when a commit loses a race it cannot recover from.
	// Later calls return ErrStale.
	defunct bool
	// dekReloadPubKey is a 3e reload public key carried in the authenticated
	// document of older vaults. Nothing seals to it any more (item 3g).
	dekReloadPubKey []byte
	rekeyOnce       sync.Once
	rekeyed         chan struct{}
	// pace spaces out audited attempts per source. It has its own lock.
	pace pacer
	// reloads counts adoptions of the file's newer state. Each one replaces
	// creds and zeroes the superseded secrets, so a plan cloned before it
	// shares zeroed buffers and must not be committed.
	reloads uint64
	// org holds the authenticated organizational custody state for format_version=2
	// vaults (nil for single-user format_version=1 vaults).
	org *orgCustodyState
	// currentActor carries per-call human attribution inside Session.mu during
	// organizational control-plane operations; cleared across callbacks.
	currentActor *activeHumanActor
	// orgMigrateFault is a test-only seam for crash injection during org migration.
	orgMigrateFault func(step string) error
}

// Create makes a new vault at path and returns it unlocked.
func Create(path string, passphrase []byte, logger *log.Logger) (*Session, error) {
	if err := validatePassphrase(passphrase); err != nil {
		return nil, err
	}
	if path == "" {
		return nil, ErrInvalid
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
		path: path,
		file: fileIdentity(path),
		id:   id,
		dek:  dek,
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
		s.Lock()
		os.Remove(path)
		return nil, err
	}
	s.logf("vault_create id=%s result=allowed", id)
	return s, nil
}

// unlockDecoded, when set, sees credentials after Unlock decodes them and
// before a rejected document is wiped. Tests capture that buffer. Production
// leaves it nil.
var unlockDecoded func([]credential)

// wipedSecret, when set, sees each credential secret immediately before it
// is zeroed. Tests hold that buffer. Production leaves it nil.
var wipedSecret func([]byte)

// openDocument authenticates the sealed document under the plaintext audit
// head and checks every invariant that document must satisfy: strict decoding,
// the detection mirror against the chain, health against the chain, and the
// stored credential, agent and grant shapes. It is the whole verification
// Unlock performs once the DEK is in hand, and the whole verification
// Session.reloadLocked performs with the DEK it already holds. A rejected document
// is wiped here, so no caller receives decoded credential bytes to leak.
func openDocument(dek []byte, header fileHeader, events []auditEvent) (document, *detectionIndex, error) {
	plain, err := openAEAD(dek, header.DataNonce, header.Data, dataAADFor(header.Version, header.ID, header.OrgID, header.AuditHead, header.AuditSeq))
	if err != nil {
		return document{}, nil, ErrCorrupt
	}
	defer wipe(plain)
	var doc document
	// retained is set only when the caller keeps these buffers. Every
	// rejection, including a partial decode, zeroes them before returning.
	retained := false
	defer func() {
		if !retained {
			wipeCredentials(doc.Credentials)
		}
	}()
	if err := unmarshalStrict(plain, &doc); err != nil {
		return document{}, nil, ErrCorrupt
	}
	if unlockDecoded != nil {
		unlockDecoded(doc.Credentials)
	}
	doc.Detection, err = sealedDetection(plain, events, doc.Detection)
	if err != nil {
		return document{}, nil, err
	}
	if err := validateDocumentForHeader(doc, header, events); err != nil {
		return document{}, nil, err
	}
	// Before the mirror and health checks, which read the same rows: a chain
	// cut at the front is an audit failure, whatever else it also breaks.
	if err := checkBase(doc.AuditBase, events); err != nil {
		return document{}, nil, err
	}
	idx := indexFromAudit(events)
	if err := matchDetection(idx.state(), doc.Detection); err != nil {
		return document{}, nil, ErrCorrupt
	}
	if err := matchHealth(events, doc.Credentials); err != nil {
		return document{}, nil, ErrCorrupt
	}
	retained = true
	return doc, idx, nil
}

// Unlock opens path with passphrase. A rejected unlock appends a denial and
// does not update encrypted credential state. The denial has no passphrase
// bytes. A later valid unlock checks that denial suffix and links its own
// event after it.
func Unlock(path string, passphrase []byte, logger *log.Logger) (*Session, error) {
	db, header, events, err := loadVault(path)
	if err != nil {
		return nil, err
	}
	closeDB := true
	defer func() {
		if closeDB {
			db.Close()
		}
	}()
	if header.Version == formatVersionOrg {
		// Organizational vaults require rollback witness verification (ADR 0041).
		return nil, ErrWitness
	}
	deny := func(cause error) error {
		if aerr := appendDenial(db, header.ID); aerr != nil {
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
	dek, err := openAEAD(kek, header.WrapNonce, header.WrappedDEK, dekAAD(header.ID))
	if err != nil {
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
	if doc.WitnessRequired {
		// Hardened vaults never downgrade silently to legacy mode (ADR 0034).
		wipe(dek)
		return nil, ErrWitness
	}
	red := &Redactor{}
	// A logger cannot be attached later. A logger-free host (including stdio)
	// must not retain an unnecessary passphrase copy for the session lifetime.
	if logger != nil {
		red.Add(passphrase)
	}
	registerCredentialSecrets(red, doc.Credentials, false)
	s := &Session{
		path:             path,
		file:             fileIdentity(path),
		id:               header.ID,
		dek:              dek,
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
	if err := s.persistEvent(actionUnlock, "", "", resultAllowed); err != nil {
		s.Lock()
		closeDB = false
		return nil, err
	}
	closeDB = false
	s.logf("vault_unlock id=%s result=allowed", s.id)
	retained = true
	return s, nil
}

// Lock zeroes the master key and cached secrets. The session cannot be reused.
func (s *Session) Lock() {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.lockLocked()
}

func (s *Session) lifecycleContextLocked() context.Context {
	if s.sessionCtx == nil {
		s.sessionCtx, s.sessionCancel = context.WithCancel(context.Background())
	}
	return s.sessionCtx
}

func (s *Session) cancelLifecycleLocked() {
	if s.sessionCancel != nil {
		s.sessionCancel()
		s.sessionCancel = nil
		s.sessionCtx = nil
	}
}

func (s *Session) lockLocked() {
	s.cancelLifecycleLocked()
	wipe(s.dek)
	s.dek = nil
	for i := range s.creds {
		wipe(s.creds[i].Secret)
		s.creds[i].Secret = nil
		wipeRotation(s.creds[i].Rotation)
		s.creds[i].Rotation = nil
	}
	s.creds = nil
	s.agents = nil
	s.grants = nil
	s.browserTemplates = nil
	s.browserWorkflows = nil
	s.browserReadEnabled = false
	s.browserRunner = nil
	s.browserSem = nil
	s.audit = nil
	s.detection = detectionState{}
	s.denials = nil
	s.notices = nil
	s.suspensions = nil
	s.notifier = nil
	s.responding = false
	s.checker = nil
	s.hpolicy = healthPolicy{}
	s.dekReloadPubKey = nil
	s.wipeOAuthCacheLocked()
	s.oauthRefreshing = nil
	s.oauthRefreshSeq = nil
	s.cancelAllActiveDB()
	s.locked.Store(false)
	if s.redactor != nil {
		s.redactor.Wipe()
	}
	if s.db != nil {
		s.db.Close()
		s.db = nil
	}
}

// Put stores a new credential and returns its metadata. The secret is not echoed.
// Invalid input is denied and audited with no secret and no free-form metadata.
func (s *Session) Put(label, typ string, secret []byte, opt PutOptions) (Credential, error) {
	if err := s.begin(); err != nil {
		return Credential{}, err
	}
	defer s.end()
	if s.org != nil {
		return Credential{}, ErrDenied
	}
	return s.putLocked(label, typ, secret, opt)
}

func (s *Session) putLocked(label, typ string, secret []byte, opt PutOptions) (Credential, error) {
	if err := validateLabel(label); err != nil {
		return s.denyPut(err)
	}
	if err := validateType(typ); err != nil {
		return s.denyPut(err)
	}
	if err := validateSecret(secret); err != nil {
		return s.denyPut(err)
	}
	expires, err := optionalTime(opt.ExpiresAt)
	if err != nil {
		return s.denyPut(err)
	}
	review, err := optionalTime(opt.ReviewDueAt)
	if err != nil {
		return s.denyPut(err)
	}
	rotation, err := optionalTime(opt.RotationDueAt)
	if err != nil {
		return s.denyPut(err)
	}
	rotEvery, err := durationSeconds(opt.RotationEvery)
	if err != nil {
		return s.denyPut(err)
	}
	reviewEvery, err := durationSeconds(opt.ReviewEvery)
	if err != nil {
		return s.denyPut(err)
	}
	id, err := newID()
	if err != nil {
		return Credential{}, err
	}
	now := s.now()
	rec := credential{
		ID:     id,
		Label:  label,
		Type:   typ,
		Gen:    1,
		Secret: append([]byte(nil), secret...),
		Lifecycle: lifecycle{
			State:         StateActive,
			CreatedAt:     now,
			UpdatedAt:     now,
			ExpiresAt:     expires,
			ReviewDueAt:   review,
			RotationDueAt: rotation,
			RotationEvery: rotEvery,
			ReviewEvery:   reviewEvery,
		},
	}
	setCredentialSecrets(s.redactor, rec.ID, typ, secret)
	stored, err := s.storeNew(rec)
	if err != nil {
		s.redactor.SetSlot(rec.ID)
		wipe(rec.Secret)
		return Credential{}, err
	}
	return stored, nil
}

// Get returns one credential, including its secret, after committing an audit event.
// A failed audit transaction does not return the secret.
func (s *Session) Get(id string) (Credential, error) {
	if err := s.begin(); err != nil {
		return Credential{}, err
	}
	defer s.end()
	if s.org != nil {
		return Credential{}, ErrDenied
	}
	return s.getLocked(id)
}

func (s *Session) getLocked(id string) (Credential, error) {
	for i := range s.creds {
		c := &s.creds[i]
		if c.ID != id {
			continue
		}
		if err := s.persistEvent(actionGet, c.ID, c.Type, resultAllowed); err != nil {
			return Credential{}, err
		}
		s.logf("credential_get id=%s type=%s result=allowed", c.ID, c.Type)
		out := c.public()
		out.Secret = append([]byte(nil), c.Secret...)
		return out, nil
	}
	// An unmatched caller-supplied id is not a stored identifier. It may be
	// a foreign secret in credential-id shape, so the denial records none.
	if err := s.persistEvent(actionGet, "", "", resultDenied); err != nil {
		return Credential{}, err
	}
	s.logf("credential_get result=denied")
	return Credential{}, ErrNotFound
}

// List returns credential metadata. Secrets are omitted.
func (s *Session) List() ([]Credential, error) {
	if err := s.begin(); err != nil {
		return nil, err
	}
	defer s.end()
	if s.org != nil {
		return nil, ErrDenied
	}
	if err := s.persistEvent(actionList, "", "", resultAllowed); err != nil {
		return nil, err
	}
	s.logf("credential_list count=%d result=allowed", len(s.creds))
	out := make([]Credential, len(s.creds))
	for i := range s.creds {
		out[i] = s.creds[i].public()
	}
	return out, nil
}

func (c credential) public() Credential {
	return Credential{
		ID:    c.ID,
		Label: c.Label,
		Type:  c.Type,
		Lifecycle: Lifecycle{
			State:         c.Lifecycle.State,
			CreatedAt:     c.Lifecycle.CreatedAt,
			UpdatedAt:     c.Lifecycle.UpdatedAt,
			ExpiresAt:     cloneTime(c.Lifecycle.ExpiresAt),
			ReviewDueAt:   cloneTime(c.Lifecycle.ReviewDueAt),
			RotationDueAt: cloneTime(c.Lifecycle.RotationDueAt),
			RotationEvery: time.Duration(c.Lifecycle.RotationEvery) * time.Second,
			ReviewEvery:   time.Duration(c.Lifecycle.ReviewEvery) * time.Second,
		},
		Rotation: rotationInfoOf(c.Rotation),
	}
}

// adoptLocked brings this session up to the durable audit tip. The caller
// holds s.mu, so an in-flight call can never observe a half-swapped session.
// A sequence that has not moved needs no work; one that moved forward is
// re-read and re-verified; one that moved backwards is a vault file replaced
// by an older copy, which verifies on its own terms and can only be caught by
// this process's memory of the tip.
//
// Before item 3d a session that lost this race refused every later call, which
// cost `tremelay daemon` its vault on any control-plane command. Adopting is
// the stronger of the two: refusing leaves the caller with no current view,
// while this gives it the one the owner just committed, under the whole of
// Unlock's verification.
//
// ponytail: one indexed single-row read per session entry, and re-verification
// only when the authenticated head or audit tip moved. A document rewritten
// under an unchanged tip is not detected, which is the same reach this process
// had before reloading existed. Upgrade path: a cheap per-commit document tag
// to compare without decrypting.
func (s *Session) adoptLocked() error {
	if s == nil || s.defunct {
		return ErrStale
	}
	if s.witness != "" {
		return s.adoptWithWitnessLocked()
	}
	var seq, tip int64
	var head string
	if err := s.db.QueryRow(`SELECT audit_seq, audit_head, COALESCE((SELECT seq FROM audit ORDER BY seq DESC LIMIT 1), 0) FROM vault WHERE id=?`, s.id).Scan(&seq, &head, &tip); err != nil {
		// The file under this session is no longer this vault: another
		// vault's bytes were written in place, or the path now names a
		// different file and SQLite refuses the one it still holds. That
		// never heals, so the session is retired and a daemon locks and
		// exits. Before this it answered every call with an IO error forever.
		if errors.Is(err, sql.ErrNoRows) || s.fileReplaced() {
			s.wipeOAuthCacheLocked()
			s.cancelAllActiveDB()
			s.defunct = true
			return ErrCorrupt
		}
		// Any other read that cannot happen is an IO failure, not a verdict
		// about the chain, and it does not retire the session.
		return ErrIO
	}
	if seq < 0 || tip < 0 {
		s.wipeOAuthCacheLocked()
		s.cancelAllActiveDB()
		s.defunct = true
		return ErrAudit
	}
	switch {
	case uint64(seq) == s.header.AuditSeq && head == s.header.AuditHead && uint64(tip) == s.header.AuditSeq:
		return nil
	case uint64(seq) < s.header.AuditSeq || uint64(tip) < s.header.AuditSeq:
		s.wipeOAuthCacheLocked()
		s.cancelAllActiveDB()
		s.defunct = true
		return ErrCorrupt
	}
	return s.reloadLocked()
}

// adoptWithWitnessLocked enforces witness continuity before any operation on a
// hardened session, reconciling an unambiguous crash-interrupted pending state
// under the exclusive witness lock and retiring the session on any divergence,
// rollback, custody failure, or missing witness.
func (s *Session) adoptWithWitnessLocked() error {
	retire := func(err error) error {
		s.cancelLifecycleLocked()
		s.wipeOAuthCacheLocked()
		s.cancelAllActiveDB()
		s.defunct = true
		return err
	}
	unlockW, err := lockWitness(s.witness)
	if err != nil {
		return retire(ErrWitness)
	}
	defer unlockW()
	w, err := readWitnessState(s.witness)
	if err != nil || w.VaultID != s.id {
		return retire(ErrWitness)
	}
	var seq, tip int64
	var head string
	if err := s.db.QueryRow(`SELECT audit_seq, audit_head, COALESCE((SELECT seq FROM audit ORDER BY seq DESC LIMIT 1), 0) FROM vault WHERE id=?`, s.id).Scan(&seq, &head, &tip); err != nil {
		if errors.Is(err, sql.ErrNoRows) || s.fileReplaced() {
			return retire(ErrCorrupt)
		}
		return ErrIO
	}
	if seq < 0 || tip < 0 {
		return retire(ErrAudit)
	}
	if w.Pending != nil {
		snapH, snapEv, serr := readVaultSnapshot(s.db, false)
		if errors.Is(serr, ErrIO) {
			return serr
		}
		if serr != nil {
			return retire(serr)
		}
		w, err = reconcileWitnessLocked(s.witness, w, snapH, snapEv)
		if err != nil {
			return retire(ErrWitness)
		}
		seq = int64(snapH.AuditSeq)
		head = snapH.AuditHead
		tip = int64(snapEv[len(snapEv)-1].Seq)
	}
	if uint64(seq) != w.Committed.Seq || head != w.Committed.Hash {
		return retire(ErrWitness)
	}
	switch {
	case w.Committed.Seq == s.header.AuditSeq && w.Committed.Hash == s.header.AuditHead && uint64(tip) == s.header.AuditSeq:
		return nil
	case w.Committed.Seq < s.header.AuditSeq || uint64(tip) < s.header.AuditSeq:
		return retire(ErrWitness)
	}
	if err := s.reloadLocked(); err != nil {
		return err
	}
	if s.header.AuditSeq != w.Committed.Seq || s.header.AuditHead != w.Committed.Hash {
		return retire(ErrWitness)
	}
	return nil
}

func fileIdentity(path string) os.FileInfo {
	info, err := os.Stat(path)
	if err != nil {
		return nil
	}
	return info
}

// fileReplaced reports that path no longer names the file this session
// opened: it was renamed over, or removed. A path that cannot be examined for
// another reason is not a replacement.
func (s *Session) fileReplaced() bool {
	if s.file == nil {
		return false
	}
	now, err := os.Stat(s.path)
	if err != nil {
		return errors.Is(err, os.ErrNotExist)
	}
	return !os.SameFile(s.file, now)
}

// reloadLocked replaces this session's cached authority with the durable state
// under the DEK it already holds. No passphrase is involved: the KEK was
// consumed at unlock. A passphrase change rotates the DEK, and a resident
// session never adopts the new one (V1 item 3g): it zeroises, records the
// refused key as a vault_unlock denial, and signals Rekeyed so the daemon
// locks and the human unlocks again. Verification is Unlock's, through readVaultState
// and openDocument, so a tampered document, a broken chain, a forged denial
// suffix or a foreign vault id all fail here. Nothing is swapped until every
// check passes, and a failure makes the session permanently unusable rather
// than leaving it serving unverified state.
func (s *Session) reloadLocked() error {
	fail := func(err error) error {
		s.cancelLifecycleLocked()
		s.wipeOAuthCacheLocked()
		s.cancelAllActiveDB()
		s.defunct = true
		return err
	}
	header, events, err := readVaultSnapshot(s.db, false)
	// A failed verification is terminal; a database that is merely busy or
	// unwritable is not, so the transient error does not retire the session.
	if errors.Is(err, ErrIO) {
		return err
	}
	if err != nil {
		return fail(err)
	}
	if header.ID != s.id || header.Version != s.header.Version || header.OrgID != s.header.OrgID {
		// A different vault, format migration, or org mismatch at this handle
		// is not a compatible continuation for this resident session.
		return fail(ErrCorrupt)
	}
	if !containsEvent(events, s.header.AuditSeq, s.header.AuditHead) {
		// A higher sequence is not by itself a continuation. An older
		// authentic copy of this vault verifies on its own terms, so an
		// attacker who restores one and lets ordinary commands push it past
		// this session's tip would otherwise have the revocations, rotations
		// and suspensions this session already served quietly undone. The
		// chain being adopted must extend the history this session verified.
		return fail(ErrCorrupt)
	}
	if passphraseChangedAfter(events, s.header.AuditSeq) {
		// ponytail: the chain read here is not yet authenticated, so a forged
		// change row also locks; same-uid file write can deny service anyway.
		// The key this session holds no longer opens the vault: refuse it the
		// way a wrong passphrase is refused, then forget it.
		wipe(s.dek)
		s.dek = nil
		wipeCredentials(s.creds)
		s.creds = nil
		s.wipeOAuthCacheLocked()
		s.cancelAllActiveDB()
		s.defunct = true
		close(s.rekeyCh())
		if aerr := appendDenialOrg(s.db, s.id, s.header.OrgID); aerr != nil {
			return ErrAudit
		}
		s.logf("vault_unlock result=denied")
		return ErrStale
	}
	doc, idx, err := openDocument(s.dek, header, events)
	if err != nil {
		return fail(err)
	}
	if doc.WitnessRequired && s.witness == "" {
		// Vault was enrolled into hardened witness mode while this legacy
		// session was open; retire rather than bypass the witness.
		wipeCredentials(doc.Credentials)
		return fail(ErrWitness)
	}
	registerCredentialSecrets(s.redactor, doc.Credentials, true)
	// Zeroing the superseded secrets matches Lock, which an entrant holding
	// this mutex can already call between a callback and its continuation.
	wipeCredentials(s.creds)
	s.reloads++
	s.header = header
	s.creds = doc.Credentials
	s.reconcileOAuthCacheLocked()
	s.agents = doc.Agents
	s.grants = doc.Grants
	s.org = cloneOrgCustody(doc.OrgCustody)
	s.browserTemplates = doc.BrowserTemplates
	s.browserWorkflows = doc.BrowserWorkflows
	s.reconcileActiveDBLocked()
	s.audit = events
	s.base = doc.AuditBase
	s.witnessRequired = doc.WitnessRequired
	s.detection = doc.Detection
	s.denials = idx
	s.notices = noticeIndex(events)
	s.suspensions = suspensionFromAudit(events)
	s.hpolicy = doc.HealthPolicy
	s.dekReloadPubKey = append([]byte(nil), doc.DEKReloadPubKey...)
	return nil
}

// passphraseChangedAfter reports whether a passphrase change, and with it a
// fresh DEK, was committed after seq.
func passphraseChangedAfter(events []auditEvent, seq uint64) bool {
	for i := len(events) - 1; i >= 0 && events[i].Seq > seq; i-- {
		if events[i].Action == actionPassphrase && events[i].Result == resultAllowed {
			return true
		}
	}
	return false
}

// Rekeyed is closed when this session saw a passphrase change and zeroised
// itself. A resident daemon locks on it; the human unlocks again.
func (s *Session) Rekeyed() <-chan struct{} {
	return s.rekeyCh()
}

func (s *Session) rekeyCh() chan struct{} {
	s.rekeyOnce.Do(func() { s.rekeyed = make(chan struct{}) })
	return s.rekeyed
}

// containsEvent reports whether a verified chain holds exactly this event at
// this sequence. The chain is ordered, and the sequence looked for is the old
// tip, so the scan starts at the end.
func containsEvent(events []auditEvent, seq uint64, hash string) bool {
	for i := len(events) - 1; i >= 0; i-- {
		if events[i].Seq == seq {
			return events[i].Hash == hash
		}
		if events[i].Seq < seq {
			return false
		}
	}
	return false
}

func (s *Session) live() error {
	if s == nil || s.db == nil || len(s.dek) != keyLen {
		return ErrUnauthenticated
	}
	return nil
}

// Locked reports whether this session has been locked and zeroised.
func (s *Session) Locked() bool {
	if s == nil {
		return true
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.live() != nil
}

// begin serializes use of this session. Callbacks must use duringCallback so
// a notifier or health checker can reenter without deadlocking. Overlapping
// calls on one session wait. A second unlocked session is rejected at commit
// when its cached audit sequence is no longer current.
func (s *Session) begin() error {
	if s == nil {
		return ErrUnauthenticated
	}
	s.mu.Lock()
	if s.defunct {
		s.mu.Unlock()
		return ErrStale
	}
	if s.db == nil || len(s.dek) != keyLen {
		s.mu.Unlock()
		return ErrUnauthenticated
	}
	// One guard for every entry point, so a new grant is usable and a revoked
	// grant, agent or token is refused on the next call, without a restart and
	// without any caller having to know a reload happened. See ADR 0024.
	if err := s.adoptLocked(); err != nil {
		s.mu.Unlock()
		return err
	}
	s.locked.Store(true)
	return nil
}

func (s *Session) end() {
	s.locked.Store(false)
	s.mu.Unlock()
}

// duringCallback runs fn without the session lock. The caller holds the lock,
// except during vault creation before any other goroutine can enter.
func (s *Session) duringCallback(fn func()) {
	if s == nil || fn == nil {
		return
	}
	if !s.locked.CompareAndSwap(true, false) {
		fn()
		return
	}
	savedActor := s.currentActor
	s.currentActor = nil
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		s.locked.Store(true)
		s.currentActor = savedActor
	}()
	fn()
}

// RejectPut records a secret-free credential_put denial for a write rejected
// before a secret was accepted, such as a secret file that cannot be read.
// Caller input is not stored. A durable denial returns cause; a nil cause is
// treated as ErrInvalid. A failed audit returns that error instead.
func (s *Session) RejectPut(cause error) error {
	if err := s.begin(); err != nil {
		return err
	}
	defer s.end()
	return s.denyAction(actionPut, cause)
}

// RejectGet records a metadata-free credential_get denial for a retrieval
// rejected before lookup, such as a malformed invocation. Caller input is
// not stored.
func (s *Session) RejectGet(cause error) error {
	if err := s.begin(); err != nil {
		return err
	}
	defer s.end()
	return s.denyAction(actionGet, cause)
}

// RejectList records a metadata-free credential_list denial for a listing
// rejected before it runs. Caller input is not stored.
func (s *Session) RejectList(cause error) error {
	if err := s.begin(); err != nil {
		return err
	}
	defer s.end()
	return s.denyAction(actionList, cause)
}

func (s *Session) denyPut(cause error) (Credential, error) {
	return Credential{}, s.denyAction(actionPut, cause)
}

func (s *Session) denyAction(action string, cause error) error {
	if cause == nil {
		cause = ErrInvalid
	}
	if err := s.persistEvent(action, "", "", resultDenied); err != nil {
		return err
	}
	s.logf("%s result=denied", action)
	return cause
}

// failConflict records a fixed denial when a checker commits during evaluation.
// Planned credential state is not written. The checker error is not stored.
func (s *Session) failConflict(action string, err error) error {
	if err == nil || !errors.Is(err, ErrConflict) {
		return err
	}
	if auditErr := s.persistEvent(action, "", "", resultDenied); auditErr != nil {
		return auditErr
	}
	s.logf("%s result=denied", action)
	return ErrConflict
}

func (s *Session) persistEvent(action, credID, credType, result string) error {
	ev, err := s.nextAuditRow(s.audit, auditEvent{
		Action:   action,
		CredID:   credID,
		CredType: credType,
		Result:   result,
	})
	if err != nil {
		return err
	}
	return s.commit(ev, s.creds)
}

// commit encrypts credential state under the new audit head and writes that
// ciphertext plus the audit row in one transaction. Agent and grant rows
// already on the session are sealed in the same document. A high-risk row
// also carries its response decision and any configured suspension in that
// same transaction.
func (s *Session) commit(ev auditEvent, creds []credential) error {
	return s.commitState(ev, creds, s.agents, s.grants)
}

func (s *Session) commitState(ev auditEvent, creds []credential, agents []agentRecord, grants []grantRecord) error {
	return s.commitBatch([]auditEvent{ev}, creds, agents, grants, true, nil)
}

// commitBatch seals creds and events in one transaction.
// withResp lets one ordinary security event pick up its M5 response.
// policy, when non-nil, becomes the durable health policy only after commit.
func (s *Session) commitBatch(events []auditEvent, creds []credential, agents []agentRecord, grants []grantRecord, withResp bool, policy *healthPolicy) error {
	return s.commitBatchWrap(events, creds, agents, grants, withResp, policy, nil, nil, nil, nil)
}

type dekRotation struct {
	newDEK []byte
}

// commitBatchWrap optionally replaces the passphrase wrap and/or rotates the DEK
// in the same transaction. Neither the session header nor its audit cache
// changes before commit succeeds.
//
// cut, when set, is an archive: the rows through it leave the audit table in
// this same transaction, and the document sealed here names it as the row the
// chain now follows. The caller has those rows on file, and onFile is asked
// inside the transaction whether it still does.
func (s *Session) commitBatchWrap(events []auditEvent, creds []credential, agents []agentRecord, grants []grantRecord, withResp bool, policy *healthPolicy, wrap *passphraseWrap, rot *dekRotation, cut *auditBase, onFile func() bool) error {
	return s.commitBatchWrapInner(events, creds, agents, grants, withResp, policy, wrap, rot, cut, onFile, false)
}

// commitBatchWrapNoWitness commits to SQLite without running the automatic
// prepare/finalize witness protocol. Used only by InitWitness and ResetWitness,
// which manage the witness file explicitly under the exclusive witness lock.
func (s *Session) commitBatchWrapNoWitness(events []auditEvent, creds []credential, agents []agentRecord, grants []grantRecord, withResp bool, policy *healthPolicy, wrap *passphraseWrap, rot *dekRotation, cut *auditBase, onFile func() bool) error {
	saved := s.witness
	s.witness = ""
	defer func() { s.witness = saved }()
	return s.commitBatchWrapInner(events, creds, agents, grants, withResp, policy, wrap, rot, cut, onFile, false)
}

func (s *Session) commitTemplates(ev auditEvent, templates []BrowserLoginTemplate) error {
	return s.commitBatchWrapTemplates([]auditEvent{ev}, s.creds, s.agents, s.grants, templates, true, nil, nil, nil, nil, nil, false)
}

func (s *Session) commitBatchWrapInner(events []auditEvent, creds []credential, agents []agentRecord, grants []grantRecord, withResp bool, policy *healthPolicy, wrap *passphraseWrap, rot *dekRotation, cut *auditBase, onFile func() bool, witnessHeld bool) error {
	return s.commitBatchOrgInner(events, creds, agents, grants, s.org, withResp, policy, wrap, rot, cut, onFile, witnessHeld)
}

func (s *Session) commitBatchOrgInner(events []auditEvent, creds []credential, agents []agentRecord, grants []grantRecord, orgNext *orgCustodyState, withResp bool, policy *healthPolicy, wrap *passphraseWrap, rot *dekRotation, cut *auditBase, onFile func() bool, witnessHeld bool) error {
	return s.commitBatchOrgTemplatesInner(events, creds, agents, grants, orgNext, s.browserTemplates, s.browserWorkflows, withResp, policy, wrap, rot, cut, onFile, witnessHeld)
}

func (s *Session) commitBatchWrapTemplates(events []auditEvent, creds []credential, agents []agentRecord, grants []grantRecord, templates []BrowserLoginTemplate, withResp bool, policy *healthPolicy, wrap *passphraseWrap, rot *dekRotation, cut *auditBase, onFile func() bool, witnessHeld bool) error {
	return s.commitBatchOrgTemplatesInner(events, creds, agents, grants, s.org, templates, s.browserWorkflows, withResp, policy, wrap, rot, cut, onFile, witnessHeld)
}

func (s *Session) commitBatchOrgTemplatesInner(events []auditEvent, creds []credential, agents []agentRecord, grants []grantRecord, orgNext *orgCustodyState, templates []BrowserLoginTemplate, workflows []BrowserWorkflow, withResp bool, policy *healthPolicy, wrap *passphraseWrap, rot *dekRotation, cut *auditBase, onFile func() bool, witnessHeld bool) error {
	if s == nil || s.db == nil || len(s.dek) != keyLen {
		return ErrUnauthenticated
	}
	if len(events) == 0 {
		return ErrAudit
	}
	pol := s.hpolicy
	if policy != nil {
		pol = *policy
	}
	if withResp {
		if len(events) != 1 || noticeAction(events[0].Action) {
			if len(events) != 1 {
				return ErrAudit
			}
		} else {
			var err error
			events, creds, agents, grants, err = s.withResponse(events[0], creds, agents, grants)
			if err != nil {
				return err
			}
		}
	}
	base := s.denials
	if base == nil {
		base = indexFromAudit(s.audit)
	}
	kept, docBase, trim := s.audit, s.base, uint64(0)
	if cut != nil {
		last, ok := rowAt(s.audit, cut.Seq)
		if !ok || last.Hash != cut.Hash || cut.Seq == s.audit[len(s.audit)-1].Seq {
			return ErrAudit
		}
		// The mirror is checked against the rows the vault holds, so it is
		// sealed from the rows that stay.
		kept, docBase, trim = s.audit[cut.Seq-s.audit[0].Seq+1:], cut, cut.Seq
		base = indexFromAudit(kept)
	}
	nextDenials := base.clone()
	for _, ev := range events {
		// Every unlock checks a notice row against its source row. A notice
		// about a row that has left the vault, written by a caller that chose
		// its source before an archive, would leave a chain no unlock accepts.
		if noticeAction(ev.Action) && len(kept) > 0 && ev.RefSeq < kept[0].Seq {
			return ErrStale
		}
		nextDenials.apply(ev)
	}
	det := nextDenials.state()
	if err := validateDetection(det); err != nil {
		return err
	}
	tip := events[len(events)-1]
	targetVer := formatVersion
	targetOrgID := ""
	targetWitnessVer := witnessFormatVersion
	witnessReq := s.witnessRequired
	if orgNext != nil {
		targetVer = formatVersionOrg
		targetOrgID = orgNext.OrgID
		targetWitnessVer = witnessFormatVersionOrg
		witnessReq = true
	}
	plain, err := json.Marshal(document{
		Credentials: creds, Agents: agents, Grants: grants, BrowserTemplates: templates, BrowserWorkflows: workflows, Detection: det, HealthPolicy: pol,
		DEKReloadPubKey: s.dekReloadPubKey, AuditBase: docBase, WitnessRequired: witnessReq,
		OrgCustody: orgNext,
	})
	if err != nil {
		return ErrIO
	}
	defer wipe(plain)
	dekSeal := s.dek
	if rot != nil {
		dekSeal = rot.newDEK
	}
	nonce, ct, err := seal(dekSeal, plain, dataAADFor(targetVer, s.id, targetOrgID, tip.Hash, tip.Seq))
	if err != nil {
		return err
	}
	h := s.header
	if wrap != nil {
		h.KDF, h.WrapNonce, h.WrappedDEK = wrap.kdf, wrap.nonce, wrap.ciphertext
	}
	h.DEKReloadPubKey = nil
	h.DEKHandoffNonce, h.DEKHandoff = nil, nil
	h.Version = targetVer
	h.ID = s.id
	h.OrgID = targetOrgID
	h.Root = rootPassphrase
	h.DataNonce = nonce
	h.Data = ct
	h.AuditHead = tip.Hash
	h.AuditSeq = tip.Seq
	fresh := len(s.audit) == 0
	var prevWitness witnessState
	var unlockW func()
	releaseWitness := func() {
		if unlockW != nil {
			fn := unlockW
			unlockW = nil
			fn()
		}
	}
	defer releaseWitness()
	if s.witness != "" {
		if !witnessHeld {
			var werr error
			unlockW, werr = lockWitness(s.witness)
			if werr != nil {
				s.defunct = true
				return ErrWitness
			}
		}
		if fresh {
			prepared := witnessState{
				Version:   targetWitnessVer,
				VaultID:   s.id,
				OrgID:     targetOrgID,
				Committed: witnessHead{},
				Pending: &witnessPending{
					Prev: witnessHead{},
					Next: witnessHead{Seq: tip.Seq, Hash: tip.Hash},
				},
			}
			if err := writeWitnessAtomic(s.witness, prepared, "init"); err != nil {
				return ErrWitness
			}
		} else {
			w, werr := readWitnessState(s.witness)
			if werr != nil || w.VaultID != s.id {
				s.defunct = true
				return ErrWitness
			}
			if w.Pending != nil {
				snapH, snapEv, serr := readVaultSnapshot(s.db, false)
				if errors.Is(serr, ErrIO) {
					return serr
				}
				if serr != nil {
					s.defunct = true
					return serr
				}
				w, werr = reconcileWitnessLocked(s.witness, w, snapH, snapEv)
				if werr != nil {
					s.defunct = true
					return ErrWitness
				}
			}
			if w.Committed.Seq > s.header.AuditSeq {
				return ErrStale
			}
			if w.Committed.Seq != s.header.AuditSeq || w.Committed.Hash != s.header.AuditHead {
				s.defunct = true
				return ErrWitness
			}
			prevWitness = w
			prepared := witnessState{
				Version:   targetWitnessVer,
				VaultID:   s.id,
				OrgID:     targetOrgID,
				Committed: w.Committed,
				Pending: &witnessPending{
					Prev: w.Committed,
					Next: witnessHead{Seq: tip.Seq, Hash: tip.Hash},
				},
			}
			if err := writeWitnessAtomic(s.witness, prepared, "prepare"); err != nil {
				return ErrWitness
			}
		}
	}
	if err := writeTx(s.db, h, s.header.AuditSeq, events, fresh, trim, onFile, s.commitFault); err != nil {
		if s.witness != "" {
			if fresh {
				if _, rerr := readVaultRow(s.db); rerr != nil {
					_ = os.Remove(s.witness)
				}
			} else if cur, rerr := readVaultRow(s.db); rerr == nil {
				switch {
				case cur.AuditSeq == prevWitness.Committed.Seq && cur.AuditHead == prevWitness.Committed.Hash:
					_ = writeWitnessAtomic(s.witness, prevWitness, "recover")
				case cur.AuditSeq == tip.Seq && cur.AuditHead == tip.Hash:
					_ = writeWitnessAtomic(s.witness, witnessState{
						Version:   targetWitnessVer,
						VaultID:   s.id,
						OrgID:     targetOrgID,
						Committed: witnessHead{Seq: tip.Seq, Hash: tip.Hash},
					}, "finalize")
				}
			}
		}
		if errors.Is(err, ErrCorrupt) {
			s.defunct = true
		}
		if errors.Is(err, ErrIO) {
			s.logf("vault_write result=error")
			if s.fileReplaced() {
				s.defunct = true
				return ErrCorrupt
			}
		}
		return err
	}
	if s.witness != "" {
		if witnessFaultStep("after-vault-commit") != nil {
			s.defunct = true
			return ErrWitness
		}
		finalized := witnessState{
			Version:   targetWitnessVer,
			VaultID:   s.id,
			OrgID:     targetOrgID,
			Committed: witnessHead{Seq: tip.Seq, Hash: tip.Hash},
		}
		if err := writeWitnessAtomic(s.witness, finalized, "finalize"); err != nil {
			s.defunct = true
			return ErrWitness
		}
	}
	if s.postCommitFault != nil {
		if err := s.postCommitFault(); err != nil {
			return ErrAudit
		}
	}
	s.header = h
	s.witnessRequired = witnessReq
	s.org = cloneOrgCustody(orgNext)
	if rot != nil {
		wipe(s.dek)
		s.dek = append([]byte(nil), rot.newDEK...)
		s.wipeOAuthCacheLocked()
	}
	// Append only after the transaction succeeds. A failed commit leaves the
	// prefix in place, and append grows the backing array instead of copying
	// it on every row. The notice index follows the same commit: a failed
	// write does not publish the rows that were not stored.
	if cut != nil {
		// A copy, not a re-slice, so the archived rows are released. Both
		// indexes are keyed to rows that are gone; rebuild them just below.
		s.base = docBase
		s.audit = append(make([]auditEvent, 0, len(kept)+len(events)), kept...)
		s.notices, s.suspensions = nil, nil
	}
	if s.notices == nil {
		s.notices = noticeIndex(s.audit)
	}
	if s.suspensions == nil {
		s.suspensions = suspensionFromAudit(s.audit)
	}
	s.audit = append(s.audit, events...)
	s.creds = creds
	s.agents = agents
	s.grants = grants
	s.browserTemplates = templates
	s.browserWorkflows = workflows
	s.reconcileActiveDBLocked()
	s.detection = det
	s.denials = nextDenials
	s.hpolicy = pol
	for _, row := range events {
		applyNotice(s.notices, row)
		s.suspensions.apply(s.audit, row)
	}
	// Release the exclusive witness lock before delivering notifications:
	// deliverCommitted persists notice-delivery audit rows through
	// commitBatchWrapInner and would deadlock if this non-reentrant lock stayed held.
	releaseWitness()
	s.deliverCommitted(events)
	return nil
}

func wipeCredentials(creds []credential) {
	for i := range creds {
		if wipedSecret != nil {
			wipedSecret(creds[i].Secret)
		}
		wipe(creds[i].Secret)
		wipeRotation(creds[i].Rotation)
	}
}

func (s *Session) logf(format string, args ...any) {
	if s == nil || s.logger == nil {
		return
	}
	msg := s.redactor.Redact(fmt.Sprintf(format, args...))
	s.logger.Print(msg)
}

func logLine(logger *log.Logger, msg string) {
	if logger != nil {
		logger.Print(msg)
	}
}

func newKDF() (kdfParams, error) {
	salt, err := randBytes(saltLen)
	if err != nil {
		return kdfParams{}, err
	}
	return kdfParams{
		Algorithm: algoArgon2id,
		Salt:      salt,
		Time:      prodTime,
		Memory:    prodMemory,
		Threads:   prodThreads,
		KeyLen:    keyLen,
	}, nil
}

func deriveKEK(passphrase []byte, p kdfParams) []byte {
	return argon2.IDKey(passphrase, p.Salt, p.Time, p.Memory, p.Threads, p.KeyLen)
}

func dekAAD(vaultID string) []byte {
	return []byte("tremelay/v1/dek\x00" + vaultID)
}

func dekAADFor(version int, vaultID, orgID string) []byte {
	if version == formatVersionOrg {
		return []byte("tremelay/v2/dek\x00" + vaultID + "\x00" + orgID)
	}
	return dekAAD(vaultID)
}

func dataAAD(vaultID, auditHead string, auditSeq uint64) []byte {
	var seq [8]byte
	binary.BigEndian.PutUint64(seq[:], auditSeq)
	return append([]byte("tremelay/v1/data\x00"+vaultID+"\x00"+auditHead+"\x00"), seq[:]...)
}

func dataAADFor(version int, vaultID, orgID, auditHead string, auditSeq uint64) []byte {
	if version == formatVersionOrg {
		var seq [8]byte
		binary.BigEndian.PutUint64(seq[:], auditSeq)
		return append([]byte("tremelay/v2/data\x00"+vaultID+"\x00"+orgID+"\x00"+auditHead+"\x00"), seq[:]...)
	}
	return dataAAD(vaultID, auditHead, auditSeq)
}

// seal encrypts with AES-256-GCM.
// ponytail: random 96-bit nonces. Upgrade path: a counter nonce before a vault
// approaches 2^32 seals under one DEK.
func seal(key, plaintext, aad []byte) (nonce, ciphertext []byte, err error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, nil, ErrInvalid
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, nil, ErrInvalid
	}
	nonce = make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, nil, ErrIO
	}
	return nonce, gcm.Seal(nil, nonce, plaintext, aad), nil
}

func openAEAD(key, nonce, ciphertext, aad []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, ErrCorrupt
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, ErrCorrupt
	}
	plain, err := gcm.Open(nil, nonce, ciphertext, aad)
	if err != nil {
		return nil, ErrCorrupt
	}
	return plain, nil
}

func wipe(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

// Wipe zeroes b. Go may retain other copies.
func Wipe(b []byte) { wipe(b) }

func randBytes(n int) ([]byte, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return nil, ErrIO
	}
	return b, nil
}

func newID() (string, error) {
	b, err := randBytes(16)
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func safeID(id string) string {
	if len(id) != 32 {
		return ""
	}
	if _, err := hex.DecodeString(id); err != nil {
		return ""
	}
	return id
}

func validatePassphrase(p []byte) error {
	if len(p) < minPassphrase || len(p) > maxPassphrase {
		return ErrInvalid
	}
	return nil
}

func validateSecret(s []byte) error {
	if len(s) == 0 || len(s) > MaxSecret {
		return ErrInvalid
	}
	return nil
}

func validateLabel(label string) error {
	if label == "" || len(label) > maxLabel || strings.ContainsAny(label, "\x00\r\n") || !utf8.ValidString(label) {
		return ErrInvalid
	}
	return nil
}

func validateType(typ string) error {
	for _, allowed := range credentialTypes {
		if typ == allowed {
			return nil
		}
	}
	return ErrInvalid
}

func optionalTime(t *time.Time) (*time.Time, error) {
	if t == nil {
		return nil, nil
	}
	if t.IsZero() {
		return nil, ErrInvalid
	}
	u := t.UTC()
	// encoding/json rejects years outside [0,9999]. That failure happens in
	// commit, after validation, and returns ErrIO with no audit event.
	if _, err := u.MarshalJSON(); err != nil {
		return nil, ErrInvalid
	}
	return &u, nil
}

func cloneTime(t *time.Time) *time.Time {
	if t == nil || t.IsZero() {
		return nil
	}
	u := t.UTC()
	return &u
}

func validateDocument(doc document) error {
	if err := validateStored(doc.Credentials); err != nil {
		return err
	}
	if err := validateWorkflowsStored(doc); err != nil {
		return err
	}
	if err := validateBrowserTemplatesStored(doc.BrowserTemplates); err != nil {
		return err
	}
	if err := validateAgentsAndGrants(doc); err != nil {
		return err
	}
	if err := validateHealthPolicyStored(doc.HealthPolicy); err != nil {
		return err
	}
	if len(doc.DEKReloadPubKey) != 0 && len(doc.DEKReloadPubKey) != 32 {
		return ErrCorrupt
	}
	return validateDetection(doc.Detection)
}

func validateStored(creds []credential) error {
	seen := make(map[string]struct{}, len(creds))
	for _, c := range creds {
		if validateLabel(c.Label) != nil || validateType(c.Type) != nil || validateSecret(c.Secret) != nil {
			return ErrCorrupt
		}
		if safeID(c.ID) == "" {
			return ErrCorrupt
		}
		if _, ok := seen[c.ID]; ok {
			return ErrCorrupt
		}
		seen[c.ID] = struct{}{}
		stateOK := c.Lifecycle.State == StateActive || (c.Type == CredTypeOAuth && c.Lifecycle.State == StateRevoked)
		if !stateOK || c.Lifecycle.CreatedAt.IsZero() || c.Lifecycle.UpdatedAt.IsZero() {
			return ErrCorrupt
		}
		if c.Lifecycle.RotationEvery < 0 || c.Lifecycle.ReviewEvery < 0 || c.Lifecycle.RotationEvery > maxPolicySeconds || c.Lifecycle.ReviewEvery > maxPolicySeconds {
			return ErrCorrupt
		}
		if err := validateCredentialHealth(c); err != nil {
			return err
		}
		if err := validateCredentialRotation(c); err != nil {
			return err
		}
	}
	return nil
}

func validateHeader(h fileHeader) error {
	if h.Root != rootPassphrase || safeID(h.ID) == "" {
		return ErrCorrupt
	}
	switch h.Version {
	case formatVersion:
		if h.OrgID != "" {
			return ErrCorrupt
		}
	case formatVersionOrg:
		if !canonicalID(h.OrgID) {
			return ErrCorrupt
		}
	default:
		return ErrCorrupt
	}
	if h.KDF.Algorithm != algoArgon2id {
		return ErrCorrupt
	}
	if len(h.KDF.Salt) < saltLen || len(h.KDF.Salt) > 64 {
		return ErrCorrupt
	}
	if h.KDF.Time < 1 || h.KDF.Time > maxKDFTime {
		return ErrCorrupt
	}
	if h.KDF.Memory < minKDFMemory || h.KDF.Memory > maxKDFMemory {
		return ErrCorrupt
	}
	if h.KDF.Threads < 1 || h.KDF.Threads > maxKDFThreads {
		return ErrCorrupt
	}
	if h.KDF.KeyLen != keyLen {
		return ErrCorrupt
	}
	if len(h.WrapNonce) != nonceLen || len(h.DataNonce) != nonceLen {
		return ErrCorrupt
	}
	if len(h.WrappedDEK) < keyLen+16 || len(h.Data) < 16 {
		return ErrCorrupt
	}
	if len(h.AuditHead) != 64 || h.AuditSeq == 0 {
		return ErrCorrupt
	}
	if _, err := hex.DecodeString(h.AuditHead); err != nil {
		return ErrCorrupt
	}
	if len(h.DEKHandoffNonce) != 0 {
		return ErrCorrupt
	}
	if len(h.DEKReloadPubKey) != 0 && len(h.DEKReloadPubKey) != 32 {
		return ErrCorrupt
	}
	if len(h.DEKHandoff) != 0 && len(h.DEKHandoff) < minDEKHandoffLen() {
		return ErrCorrupt
	}
	return nil
}

func unmarshalStrict(data []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return ErrCorrupt
	}
	return nil
}

func (s *Session) commitWorkflows(ev auditEvent, workflows []BrowserWorkflow) error {
	return s.commitBatchOrgTemplatesInner([]auditEvent{ev}, s.creds, s.agents, s.grants, s.org, s.browserTemplates, workflows, true, nil, nil, nil, nil, nil, false)
}
