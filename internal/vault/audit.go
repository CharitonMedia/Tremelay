package vault

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"time"
)

const (
	auditVersion            = 1
	auditCapabilityVersion  = 2
	auditNoticeVersion      = 3
	auditHealthVersion      = 4
	auditGrantDenialVersion = 5
	auditDBQueryVersion     = 6
	auditOrgVersion         = 7

	actionCreate      = "vault_create"
	actionUnlock      = "vault_unlock"
	actionPassphrase  = "vault_passphrase_change"
	actionPut         = "credential_put"
	actionGet         = "credential_get"
	actionList        = "credential_list"
	actionAgentCreate = "agent_create"
	// The three token actions record custody of an agent's bearer token.
	// They never carry the token, its digest, its length or its generation:
	// an audit row is readable by anyone who can read the chain, and any of
	// those is a verifier for a guessed token.
	actionAgentTokenIssue       = "agent_token_issue"
	actionAgentTokenRotate      = "agent_token_rotate"
	actionAgentTokenRevoke      = "agent_token_revoke"
	actionDaemonAuth            = "daemon_auth"
	actionRemoteAuth            = "remote_auth"
	actionDaemonReloadPubkey    = "daemon_reload_pubkey"
	actionGrantCreate           = "grant_create"
	actionGrantRevoke           = "grant_revoke"
	actionAuthorize             = "capability_authorize"
	actionCapList               = "capability_list"
	actionBroker                = "broker_http"
	actionOAuthRefresh          = "oauth_refresh"
	actionLocalAttest           = "local_attest"
	actionSSHUserAuth           = "ssh_userauth"
	actionTOTPGenerate          = "totp_generate"
	actionDBQuery               = "db_query"
	actionBrowserLogin          = "browser_login"
	actionBrowserTemplateCreate = "browser_template_create"
	actionBrowserTemplateUpdate = "browser_template_update"
	actionBrowserTemplateDelete = "browser_template_delete"
	actionBrowserWorkflowCreate = "browser_workflow_create"
	actionBrowserWorkflowUpdate = "browser_workflow_update"
	actionBrowserWorkflowDelete = "browser_workflow_delete"
	actionAgentCap              = "agent_capability"
	actionNotify                = "notify"
	actionContain               = "contain"
	actionRespond               = "respond"
	actionReplace               = "credential_replace"
	actionRotate                = "credential_rotate"
	actionLifecycle             = "credential_lifecycle"
	actionHealth                = "health_assess"
	actionRefresh               = "health_refresh"
	actionHealthPolicy          = "health_policy"
	actionHealthGet             = "health_get"
	actionHealthList            = "health_list"
	// actionArchive records the owner moving the oldest rows to a file. It is
	// a version-1 row: no field of it names what was archived. The cut is in
	// the sealed document. See ADR 0029.
	actionArchive = "audit_archive"
	// actionWitnessInit and actionWitnessReset record hardened rollback-witness
	// enrollment and explicit owner-authorized emergency reset. Both are
	// version-1 rows carrying no filesystem paths or secrets. See ADR 0034.
	actionWitnessInit  = "witness_init"
	actionWitnessReset = "witness_reset"
	// Organizational custody actions (audit version 7 only, ADR 0041).
	actionOrgCreate           = "org_create"
	actionOrgMigrate          = "org_migrate"
	actionOrgUnlock           = "org_unlock"
	actionOrgLock             = "org_lock"
	actionOrgStatus           = "org_status"
	actionOrgMemberEnroll     = "org_member_enroll"
	actionOrgMemberList       = "org_member_list"
	actionOrgMemberRoleSet    = "org_member_role_set"
	actionOrgMemberRemove     = "org_member_remove"
	actionOrgDelegationCreate = "org_delegation_create"
	actionOrgDelegationList   = "org_delegation_list"
	actionOrgDelegationRevoke = "org_delegation_revoke"
	actionOrgGrantList        = "org_grant_list"
	actionOrgAgentList        = "org_agent_list"
	actionOrgAuditList        = "org_audit_list"
	actionOrgAuditGet         = "org_audit_get"
	actionOrgAuditVerify      = "org_audit_verify"
	actionOrgBackup           = "org_backup"

	resultAllowed           = "allowed"
	resultDenied            = "denied"
	resultDeniedAgent       = "denied_agent"
	resultDeniedCredential  = "denied_credential"
	resultDeniedOperation   = "denied_operation"
	resultDeniedScope       = "denied_scope"
	resultDeniedExpired     = "denied_expired"
	resultDeniedRevoked     = "denied_revoked"
	resultDeniedMissing     = "denied_missing"
	resultDeniedRole        = "denied_role"
	resultDeniedDelegation  = "denied_delegation"
	resultDeniedAuthority   = "denied_authority"
	resultDeniedMember      = "denied_member"
	resultDeniedDestination = "denied_destination"
	resultDeniedOrigin      = "denied_origin"
	resultDeniedSSRF        = "denied_ssrf"
	resultDeniedRedirect    = "denied_redirect"
	resultDeniedMethod      = "denied_method"
	resultDeniedPath        = "denied_path"
	resultDeniedAction      = "denied_action"
	resultDeniedMalformed   = "denied_malformed"
	resultDeniedAbuse       = "denied_abuse"
	resultDeniedConcurrency = "denied_concurrency"
	resultDeniedSecret      = "denied_secret"
	resultDeniedDestructive = "denied_destructive"
	resultUpstreamError     = "upstream_error"
	resultLimitExceeded     = "limit_exceeded"
	resultTimeout           = "timeout"
	resultCompleted         = "completed"
	resultRotated           = "rotated"
	resultProviderRevoked   = "provider_revoked"
	resultDeniedKey         = "denied_key"
	resultDelivered         = "delivered"
	resultFailed            = "failed"
	resultAttempted         = "attempted"
	resultFlagged           = "flagged"
	resultSuspended         = "suspended"
	resultAgentSuspended    = "agent_suspended"
	resultUnchanged         = "unchanged"
	resultStaged            = "staged"
	resultPromoted          = "promoted"
	resultAborted           = "aborted"
	// Response decisions are fixed codes on a respond row. They are not
	// inferred from the process-local policy at delivery time.
	resultDecisionNotify = "notify"
	resultDecisionFlag   = "flag"
)

type auditEvent struct {
	V           int    `json:"v"`
	Seq         uint64 `json:"seq"`
	Time        string `json:"time"`
	Action      string `json:"action"`
	VaultID     string `json:"vault_id"`
	CredID      string `json:"credential_id,omitempty"`
	CredType    string `json:"credential_type,omitempty"`
	Result      string `json:"result"`
	AgentID     string `json:"agent_id,omitempty"`
	GrantID     string `json:"grant_id,omitempty"`
	Operation   string `json:"operation,omitempty"`
	Class       string `json:"class,omitempty"`
	RefSeq      uint64 `json:"ref_seq,omitempty"`
	Reasons     string `json:"reasons,omitempty"`
	CredGen     uint64 `json:"cred_gen,omitempty"`
	StatementID string `json:"statement_id,omitempty"`
	// ActorID, OrgID, TargetID, ActorRole, and DelegationID are authenticated
	// solely by audit version 7 (ADR 0041). Older versions (1..6) must leave
	// them empty. RequestID and Decision are retired ADR 0015 columns and must
	// remain empty on ALL audit versions (1..7).
	ActorID      string `json:"actor_id,omitempty"`
	OrgID        string `json:"org_id,omitempty"`
	TargetID     string `json:"target_id,omitempty"`
	RequestID    string `json:"request_id,omitempty"`
	Decision     string `json:"decision,omitempty"`
	ActorRole    string `json:"actor_role,omitempty"`
	DelegationID string `json:"delegation_id,omitempty"`
	Prev         string `json:"prev"`
	Hash         string `json:"hash"`
}

// VerifyAudit checks the hash chain, then authenticates the encrypted
// document under the plaintext audit head. That head is associated data
// on the credential ciphertext, so rewriting it to match a truncated chain
// fails here. The passphrase unwraps the DEK for that check and is not
// retained. Rows after the head are accepted only when they are canonical
// locked-state unlock denials with a chronological timestamp. The returned
// hash is the chain tip, for a later external checkpoint. This read does not
// append an audit event or migrate the file, including before authentication.
//
// After an archive the vault holds only the rows that were kept. The check
// then covers those rows and that the first of them follows the archived row
// sealed in the document. VerifyAuditArchive also checks the archive files.
func VerifyAudit(vaultPath string, passphrase []byte) (string, error) {
	tip, _, _, err := verifyAudit(vaultPath, passphrase)
	return tip, err
}

// VerifyAuditArchive verifies the vault as VerifyAudit does and the archive
// files as VerifyArchive does, then requires the files to be this vault's
// rows, to start at row 1 and to end at the row its chain follows. Passing
// means the files and the vault together are the whole history. Files that
// are this vault's but start later are ErrArchiveIncomplete.
func VerifyAuditArchive(vaultPath string, passphrase []byte, archives ...string) (string, AuditArchive, error) {
	tip, base, id, err := verifyAudit(vaultPath, passphrase)
	if err != nil {
		return "", AuditArchive{}, err
	}
	info, vaultID, err := verifyArchive(archives)
	if err != nil {
		return "", AuditArchive{}, err
	}
	if base == nil || vaultID != id || info.LastSeq != base.Seq || info.LastHash != base.Hash {
		return "", AuditArchive{}, ErrAudit
	}
	if info.FirstSeq != 1 {
		return "", AuditArchive{}, ErrArchiveIncomplete
	}
	return tip, info, nil
}

func verifyAudit(vaultPath string, passphrase []byte) (string, *auditBase, string, error) {
	tip, header, _, base, err := verifyAuditFull(vaultPath, passphrase)
	if err != nil {
		return "", nil, "", err
	}
	return tip, base, header.ID, nil
}

func verifyAuditFull(vaultPath string, passphrase []byte) (string, fileHeader, []auditEvent, *auditBase, error) {
	db, header, events, err := loadVaultForVerify(vaultPath)
	if err != nil {
		return "", fileHeader{}, nil, nil, err
	}
	defer db.Close()
	if err := validatePassphrase(passphrase); err != nil {
		return "", fileHeader{}, nil, nil, err
	}
	kek := deriveKEK(passphrase, header.KDF)
	defer wipe(kek)
	dek, err := openAEAD(kek, header.WrapNonce, header.WrappedDEK, dekAADFor(header.Version, header.ID, header.OrgID))
	if err != nil {
		return "", fileHeader{}, nil, nil, ErrUnauthenticated
	}
	defer wipe(dek)
	// openDocument authenticates the sealed document under the plaintext audit
	// head, checks the detection mirror and health against the chain, and
	// wipes anything it rejects. Every one of those failures is a failed
	// verification here, not a clean tip.
	doc, _, err := openDocument(dek, header, events)
	if err != nil {
		return "", fileHeader{}, nil, nil, ErrAudit
	}
	defer wipeCredentials(doc.Credentials)
	return events[len(events)-1].Hash, header, events, doc.AuditBase, nil
}

func eventHash(prev []byte, seq uint64, timeStr, action, vaultID, credID, credType, result string) []byte {
	return hashParts(prev, seq, timeStr, action, vaultID, credID, credType, result)
}

// eventHashV2 extends the version-1 preimage with the capability fields.
// Resource strings are not part of the preimage; they stay in the encrypted document.
func eventHashV2(prev []byte, seq uint64, timeStr, action, vaultID, credID, credType, result, agentID, grantID, operation string) []byte {
	return hashParts(prev, seq, timeStr, action, vaultID, credID, credType, result, agentID, grantID, operation)
}

func eventHashV3(prev []byte, seq uint64, timeStr, action, vaultID, credID, credType, result, agentID, grantID, operation, class string, refSeq uint64) []byte {
	var ref [8]byte
	binary.BigEndian.PutUint64(ref[:], refSeq)
	return hashPartsTail(prev, seq, []string{timeStr, action, vaultID, credID, credType, result, agentID, grantID, operation, class}, ref[:])
}

// eventHashV4 extends the version-1 preimage with the canonical reason list
// and the credential generation the assessment is bound to. Version-1, 2, and
// 3 preimages do not include these fields.
func eventHashV4(prev []byte, seq uint64, timeStr, action, vaultID, credID, credType, result, reasons string, credGen uint64) []byte {
	var gen [8]byte
	binary.BigEndian.PutUint64(gen[:], credGen)
	return hashPartsTail(prev, seq, []string{timeStr, action, vaultID, credID, credType, result, reasons}, gen[:])
}

// eventHashV5 extends the version-2 preimage with a fixed grant_create denial
// reason. Version-1 through 4 preimages do not include it.
func eventHashV5(prev []byte, seq uint64, timeStr, action, vaultID, credID, credType, result, agentID, grantID, operation, reasons string) []byte {
	return hashParts(prev, seq, timeStr, action, vaultID, credID, credType, result, agentID, grantID, operation, reasons)
}

// eventHashV6 extends the version-2 preimage with the opaque 32-hex database
// statement identifier for db_query audit rows (ADR 0038).
func eventHashV6(prev []byte, seq uint64, timeStr, action, vaultID, credID, credType, result, agentID, grantID, operation, statementID string) []byte {
	return hashParts(prev, seq, timeStr, action, vaultID, credID, credType, result, agentID, grantID, operation, statementID)
}

// eventHashV7 authenticates organizational audit attribution (ADR 0041) with
// an explicit version-7 domain tag and all organizational attribution columns.
// Retired M9a columns (request_id, decision) are never part of the preimage
// and must remain empty on every row.
func eventHashV7(prev []byte, ev auditEvent) []byte {
	h := sha256.New()
	h.Write(prev)
	var seqb [8]byte
	binary.BigEndian.PutUint64(seqb[:], ev.Seq)
	h.Write(seqb[:])
	var vb [4]byte
	binary.BigEndian.PutUint32(vb[:], uint32(auditOrgVersion))
	h.Write(vb[:])
	writeLP := func(s string) {
		b := []byte(s)
		var n [4]byte
		binary.BigEndian.PutUint32(n[:], uint32(len(b)))
		h.Write(n[:])
		h.Write(b)
	}
	writeLP(ev.Time)
	writeLP(ev.Action)
	writeLP(ev.VaultID)
	writeLP(ev.OrgID)
	writeLP(ev.ActorID)
	writeLP(ev.ActorRole)
	writeLP(ev.TargetID)
	writeLP(ev.CredID)
	writeLP(ev.CredType)
	writeLP(ev.AgentID)
	writeLP(ev.GrantID)
	writeLP(ev.DelegationID)
	writeLP(ev.Operation)
	writeLP(ev.Result)
	writeLP(ev.Class)
	var refb [8]byte
	binary.BigEndian.PutUint64(refb[:], ev.RefSeq)
	h.Write(refb[:])
	writeLP(ev.Reasons)
	var genb [8]byte
	binary.BigEndian.PutUint64(genb[:], ev.CredGen)
	h.Write(genb[:])
	writeLP(ev.StatementID)
	return h.Sum(nil)
}

func hashParts(prev []byte, seq uint64, parts ...string) []byte {
	return hashPartsTail(prev, seq, parts, nil)
}

func hashPartsTail(prev []byte, seq uint64, parts []string, tail []byte) []byte {
	h := sha256.New()
	h.Write(prev)
	var seqb [8]byte
	binary.BigEndian.PutUint64(seqb[:], seq)
	h.Write(seqb[:])
	for _, part := range parts {
		b := []byte(part)
		var n [4]byte
		binary.BigEndian.PutUint32(n[:], uint32(len(b)))
		h.Write(n[:])
		h.Write(b)
	}
	h.Write(tail)
	return h.Sum(nil)
}

func nextEvent(chain []auditEvent, action, vaultID, credID, credType, result string) (auditEvent, error) {
	return nextAudit(chain, vaultID, auditEvent{
		Action:   action,
		CredID:   credID,
		CredType: credType,
		Result:   result,
	})
}

// auditNow is the clock audit rows are stamped with. Tests hold it still.
var auditNow = time.Now

func nextAudit(chain []auditEvent, vaultID string, partial auditEvent) (auditEvent, error) {
	prev := make([]byte, 32)
	seq := uint64(1)
	if len(chain) > 0 {
		last := chain[len(chain)-1]
		decoded, err := hex.DecodeString(last.Hash)
		if err != nil || len(decoded) != 32 {
			return auditEvent{}, ErrAudit
		}
		prev = decoded
		seq = last.Seq + 1
	}
	ev := partial
	ev.V = auditVersionForEvent(ev)
	ev.Seq = seq
	ev.Time = auditNow().UTC().Format(time.RFC3339Nano)
	ev.VaultID = vaultID
	ev.Prev = hex.EncodeToString(prev)
	var sum []byte
	switch ev.V {
	case auditHealthVersion:
		if ev.AgentID != "" || ev.GrantID != "" || ev.Operation != "" || ev.Class != "" || ev.RefSeq != 0 || !canonicalReasons(ev.Reasons) || ev.StatementID != "" || !sharedColumnsClear(ev) {
			return auditEvent{}, ErrAudit
		}
		sum = eventHashV4(prev, ev.Seq, ev.Time, ev.Action, ev.VaultID, ev.CredID, ev.CredType, ev.Result, ev.Reasons, ev.CredGen)
	case auditNoticeVersion:
		if ev.Class == "" || ev.RefSeq == 0 || ev.RefSeq >= ev.Seq || ev.Reasons != "" || ev.CredGen != 0 || ev.StatementID != "" || !sharedColumnsClear(ev) {
			return auditEvent{}, ErrAudit
		}
		sum = eventHashV3(prev, ev.Seq, ev.Time, ev.Action, ev.VaultID, ev.CredID, ev.CredType, ev.Result, ev.AgentID, ev.GrantID, ev.Operation, ev.Class, ev.RefSeq)
	case auditCapabilityVersion:
		if ev.Class != "" || ev.RefSeq != 0 || ev.Reasons != "" || ev.CredGen != 0 || ev.StatementID != "" || !sharedColumnsClear(ev) {
			return auditEvent{}, ErrAudit
		}
		sum = eventHashV2(prev, ev.Seq, ev.Time, ev.Action, ev.VaultID, ev.CredID, ev.CredType, ev.Result, ev.AgentID, ev.GrantID, ev.Operation)
	case auditGrantDenialVersion:
		if ev.Action != actionGrantCreate || ev.Result != resultDenied || !knownGrantCreateReason(ev.Reasons) ||
			ev.Class != "" || ev.RefSeq != 0 || ev.CredGen != 0 || ev.StatementID != "" || !sharedColumnsClear(ev) {
			return auditEvent{}, ErrAudit
		}
		sum = eventHashV5(prev, ev.Seq, ev.Time, ev.Action, ev.VaultID, ev.CredID, ev.CredType, ev.Result, ev.AgentID, ev.GrantID, ev.Operation, ev.Reasons)
	case auditDBQueryVersion:
		if err := validDBQueryAudit(ev); err != nil {
			return auditEvent{}, ErrAudit
		}
		sum = eventHashV6(prev, ev.Seq, ev.Time, ev.Action, ev.VaultID, ev.CredID, ev.CredType, ev.Result, ev.AgentID, ev.GrantID, ev.Operation, ev.StatementID)
	case auditOrgVersion:
		if err := validOrgAuditShape(ev); err != nil {
			return auditEvent{}, ErrAudit
		}
		sum = eventHashV7(prev, ev)
	default:
		if ev.AgentID != "" || ev.GrantID != "" || ev.Operation != "" || ev.Class != "" || ev.RefSeq != 0 || ev.Reasons != "" || ev.CredGen != 0 || ev.StatementID != "" || !sharedColumnsClear(ev) {
			return auditEvent{}, ErrAudit
		}
		sum = eventHash(prev, ev.Seq, ev.Time, ev.Action, ev.VaultID, ev.CredID, ev.CredType, ev.Result)
	}
	ev.Hash = hex.EncodeToString(sum)
	return ev, nil
}

func auditVersionForEvent(ev auditEvent) int {
	if ev.OrgID != "" || orgOnlyAction(ev.Action) {
		return auditOrgVersion
	}
	if ev.Action == actionGrantCreate && ev.Reasons != "" {
		return auditGrantDenialVersion
	}
	return auditVersionFor(ev.Action)
}

func auditVersionFor(action string) int {
	switch {
	case orgOnlyAction(action):
		return auditOrgVersion
	case action == actionDBQuery:
		return auditDBQueryVersion
	case healthAction(action) || action == actionRotate:
		return auditHealthVersion
	case noticeAction(action):
		return auditNoticeVersion
	case capabilityAction(action):
		return auditCapabilityVersion
	default:
		return auditVersion
	}
}

func knownAuditVersion(v int) bool {
	return v == auditVersion || v == auditCapabilityVersion || v == auditNoticeVersion || v == auditHealthVersion || v == auditGrantDenialVersion || v == auditDBQueryVersion || v == auditOrgVersion
}

func sharedColumnsClear(ev auditEvent) bool {
	return ev.ActorID == "" && ev.OrgID == "" && ev.TargetID == "" && ev.RequestID == "" && ev.Decision == "" && ev.ActorRole == "" && ev.DelegationID == ""
}

func retiredM9aColumnsClear(ev auditEvent) bool {
	return ev.RequestID == "" && ev.Decision == ""
}

func orgOnlyAction(action string) bool {
	switch action {
	case actionOrgCreate, actionOrgMigrate, actionOrgUnlock, actionOrgLock, actionOrgStatus,
		actionOrgMemberEnroll, actionOrgMemberList, actionOrgMemberRoleSet, actionOrgMemberRemove,
		actionOrgDelegationCreate, actionOrgDelegationList, actionOrgDelegationRevoke,
		actionOrgGrantList, actionOrgAgentList, actionOrgAuditList, actionOrgAuditGet, actionOrgAuditVerify,
		actionOrgBackup:
		return true
	default:
		return false
	}
}

func healthAction(action string) bool {
	switch action {
	case actionReplace, actionLifecycle, actionHealth, actionRefresh, actionHealthPolicy:
		return true
	default:
		return false
	}
}

func hashEvent(prev []byte, ev auditEvent) []byte {
	switch ev.V {
	case auditHealthVersion:
		return eventHashV4(prev, ev.Seq, ev.Time, ev.Action, ev.VaultID, ev.CredID, ev.CredType, ev.Result, ev.Reasons, ev.CredGen)
	case auditNoticeVersion:
		return eventHashV3(prev, ev.Seq, ev.Time, ev.Action, ev.VaultID, ev.CredID, ev.CredType, ev.Result, ev.AgentID, ev.GrantID, ev.Operation, ev.Class, ev.RefSeq)
	case auditCapabilityVersion:
		return eventHashV2(prev, ev.Seq, ev.Time, ev.Action, ev.VaultID, ev.CredID, ev.CredType, ev.Result, ev.AgentID, ev.GrantID, ev.Operation)
	case auditGrantDenialVersion:
		return eventHashV5(prev, ev.Seq, ev.Time, ev.Action, ev.VaultID, ev.CredID, ev.CredType, ev.Result, ev.AgentID, ev.GrantID, ev.Operation, ev.Reasons)
	case auditDBQueryVersion:
		return eventHashV6(prev, ev.Seq, ev.Time, ev.Action, ev.VaultID, ev.CredID, ev.CredType, ev.Result, ev.AgentID, ev.GrantID, ev.Operation, ev.StatementID)
	case auditOrgVersion:
		return eventHashV7(prev, ev)
	default:
		return eventHash(prev, ev.Seq, ev.Time, ev.Action, ev.VaultID, ev.CredID, ev.CredType, ev.Result)
	}
}

// verifyChain checks the rows a vault holds. A chain that starts at row 1
// starts with the vault's creation. One that starts later is what an archive
// left behind: its rows must link to each other here, and checkBase holds the
// first of them to the row the sealed document says it follows. No caller
// trusts a chain on this check alone.
func verifyChain(events []auditEvent) error {
	if len(events) == 0 {
		return nil
	}
	if err := verifyLinked(events); err != nil {
		return err
	}
	if events[0].Seq == 1 {
		startOK := (events[0].Action == actionCreate && events[0].V == auditVersion) ||
			(events[0].Action == actionOrgCreate && events[0].V == auditOrgVersion)
		if !startOK || events[0].Result != resultAllowed {
			return ErrAudit
		}
	}
	return nil
}

// auditBase is the last archived row: its sequence and its hash. It lives in
// the encrypted document, so only someone holding the DEK can move it.
type auditBase struct {
	Seq  uint64 `json:"seq"`
	Hash string `json:"hash"`
}

// checkBase holds the front of the chain to the authenticated document, the
// way the audit head holds its end. With no base the chain must start at row
// 1, so rows deleted from the front of a vault that was never archived fail
// here. With a base the first row must be the one after it and must name its
// hash, so neither more rows removed nor archived rows put back verify.
func checkBase(base *auditBase, events []auditEvent) error {
	if len(events) == 0 {
		return ErrAudit
	}
	first := events[0]
	if base == nil {
		if first.Seq != 1 {
			return ErrAudit
		}
		return nil
	}
	if base.Seq == 0 || !canonicalHexN(base.Hash, 64) || first.Seq != base.Seq+1 || first.Prev != base.Hash {
		return ErrAudit
	}
	return nil
}

func verifyLinked(events []auditEvent) error {
	if len(events) == 0 {
		return nil
	}
	first := events[0]
	prev, err := hex.DecodeString(first.Prev)
	if err != nil || len(prev) != 32 || first.Seq == 0 || first.VaultID == "" {
		return ErrAudit
	}
	if first.Seq == 1 && !bytes.Equal(prev, make([]byte, 32)) {
		return ErrAudit
	}
	seenOrg := ""
	for i, ev := range events {
		if !knownAuditVersion(ev.V) {
			return ErrAudit
		}
		if ev.V != auditVersionForEvent(ev) || ev.Seq != first.Seq+uint64(i) {
			return ErrAudit
		}
		if seenOrg != "" {
			if ev.V != auditOrgVersion || ev.OrgID != seenOrg {
				return ErrAudit
			}
			if ev.Action == actionOrgCreate || ev.Action == actionOrgMigrate {
				return ErrAudit
			}
		} else if ev.V == auditOrgVersion {
			if !canonicalID(ev.OrgID) {
				return ErrAudit
			}
			// A chain starting at seq 1 in org mode begins with org_create.
			// A single-user chain transitioning to org mode must transition
			// explicitly via org_migrate/allowed. Archived chains starting
			// after migration may start on any valid v7 row.
			if i > 0 && (ev.Action != actionOrgMigrate || ev.Result != resultAllowed) {
				return ErrAudit
			}
			seenOrg = ev.OrgID
		}
		// events[:i] are already contiguous from first.Seq, so the referenced
		// row exists exactly when RefSeq falls in that prefix.
		if noticeAction(ev.Action) && (ev.RefSeq < first.Seq || ev.RefSeq >= ev.Seq) {
			return ErrAudit
		}
		if ev.VaultID != first.VaultID || !knownAction(ev.Action) {
			return ErrAudit
		}
		if err := validAuditShape(ev); err != nil {
			return err
		}
		gotPrev, err := hex.DecodeString(ev.Prev)
		if err != nil || !bytes.Equal(gotPrev, prev) {
			return ErrAudit
		}
		sum := hashEvent(prev, ev)
		if hex.EncodeToString(sum) != ev.Hash {
			return ErrAudit
		}
		prev = sum
	}
	return nil
}

func knownAction(action string) bool {
	if orgOnlyAction(action) {
		return true
	}
	switch action {
	case actionCreate, actionUnlock, actionPassphrase, actionPut, actionGet, actionList,
		actionAgentCreate, actionAgentTokenIssue, actionAgentTokenRotate, actionAgentTokenRevoke,
		actionDaemonAuth, actionRemoteAuth, actionDaemonReloadPubkey, actionGrantCreate, actionGrantRevoke, actionAuthorize, actionCapList,
		actionBroker, actionOAuthRefresh, actionLocalAttest, actionSSHUserAuth, actionTOTPGenerate, actionDBQuery, actionBrowserLogin,
		actionBrowserTemplateCreate, actionBrowserTemplateUpdate, actionBrowserTemplateDelete, actionBrowserWorkflowCreate, actionBrowserWorkflowUpdate, actionBrowserWorkflowDelete, actionAgentCap, actionNotify, actionContain, actionRespond,
		actionReplace, actionRotate, actionLifecycle, actionHealth, actionRefresh, actionHealthPolicy,
		actionHealthGet, actionHealthList, actionArchive, actionWitnessInit, actionWitnessReset:
		return true
	default:
		return false
	}
}

func noticeAction(action string) bool {
	return action == actionNotify || action == actionContain || action == actionRespond
}

func capabilityAction(action string) bool {
	switch action {
	case actionAgentCreate, actionAgentTokenIssue, actionAgentTokenRotate, actionAgentTokenRevoke,
		actionDaemonAuth, actionRemoteAuth, actionGrantCreate, actionGrantRevoke, actionAuthorize, actionCapList, actionBroker, actionOAuthRefresh, actionLocalAttest, actionSSHUserAuth, actionTOTPGenerate, actionBrowserLogin, actionAgentCap:
		return true
	default:
		return false
	}
}

func validAuditShape(ev auditEvent) error {
	if !retiredM9aColumnsClear(ev) {
		return ErrAudit
	}
	if ev.V == auditOrgVersion {
		return validOrgAuditShape(ev)
	}
	if ev.Action == actionDBQuery {
		return validDBQueryAudit(ev)
	}
	if ev.StatementID != "" {
		return ErrAudit
	}
	if noticeAction(ev.Action) {
		return validNoticeAudit(ev)
	}
	if healthAction(ev.Action) {
		return validHealthAudit(ev)
	}
	if ev.Action == actionRotate {
		return validRotateAudit(ev)
	}
	if !sharedColumnsClear(ev) {
		return ErrAudit
	}
	if ev.Class != "" || ev.RefSeq != 0 || ev.CredGen != 0 {
		return ErrAudit
	}
	if ev.Reasons != "" {
		if ev.V != auditGrantDenialVersion || ev.Action != actionGrantCreate || ev.Result != resultDenied || !knownGrantCreateReason(ev.Reasons) {
			return ErrAudit
		}
	}
	if ev.Result == resultDeniedSecret && ev.Operation != "" {
		return ErrAudit
	}
	if !capabilityAction(ev.Action) {
		if ev.Result != resultAllowed && ev.Result != resultDenied {
			return ErrAudit
		}
		if ev.AgentID != "" || ev.GrantID != "" || ev.Operation != "" {
			return ErrAudit
		}
		if (ev.Action == actionWitnessInit || ev.Action == actionWitnessReset || browserTemplateAction(ev.Action)) && (ev.CredID != "" || ev.CredType != "") {
			return ErrAudit
		}
		return nil
	}
	if ev.AgentID != "" && safeID(ev.AgentID) == "" {
		return ErrAudit
	}
	if ev.GrantID != "" && safeID(ev.GrantID) == "" {
		return ErrAudit
	}
	if ev.CredID != "" && safeID(ev.CredID) == "" {
		return ErrAudit
	}
	if ev.CredType != "" && validateType(ev.CredType) != nil {
		return ErrAudit
	}
	if !validAuditOperation(ev.Operation) {
		return ErrAudit
	}
	switch ev.Result {
	case resultAllowed, resultDenied, resultDeniedAgent, resultDeniedCredential, resultDeniedOperation,
		resultDeniedScope, resultDeniedExpired, resultDeniedRevoked, resultDeniedMissing, resultDeniedSecret:
	default:
		switch {
		case ev.Action == actionLocalAttest && localAttestResult(ev.Result):
		case ev.Action == actionSSHUserAuth && sshUserAuthResult(ev.Result):
		case ev.Action == actionTOTPGenerate && totpGenerateResult(ev.Result):
		case ev.Action == actionBrowserLogin && browserLoginResult(ev.Result):
		case ev.Action == actionAuthorize && (ev.Result == resultFailed || ev.Result == resultDeniedKey):
		case ev.Action == actionBroker && brokerOnlyResult(ev.Result):
		case ev.Action == actionOAuthRefresh && oauthRefreshResult(ev.Result):
		default:
			return ErrAudit
		}
	}
	switch ev.Action {
	case actionAgentCreate:
		if ev.GrantID != "" || ev.Operation != "" || ev.CredID != "" || ev.CredType != "" {
			return ErrAudit
		}
		if ev.Result == resultAllowed && ev.AgentID == "" {
			return ErrAudit
		}
		if ev.Result != resultAllowed && ev.Result != resultDenied {
			return ErrAudit
		}
	case actionAgentTokenIssue, actionAgentTokenRotate, actionAgentTokenRevoke:
		// Token custody names the agent and nothing else. No credential, no
		// grant, no operation, and nothing derived from the token: not the
		// digest, not the generation, not a length.
		if ev.GrantID != "" || ev.Operation != "" || ev.CredID != "" || ev.CredType != "" {
			return ErrAudit
		}
		switch ev.Result {
		case resultAllowed, resultDeniedAgent:
			// A refusal that names the agent is one the caller identified:
			// a token already held, or none to replace.
			if ev.AgentID == "" {
				return ErrAudit
			}
		case resultDenied:
			// An unknown or malformed agent id has nothing to attribute.
			if ev.AgentID != "" {
				return ErrAudit
			}
		default:
			return ErrAudit
		}
	case actionGrantCreate:
		if ev.Result == resultAllowed && (ev.AgentID == "" || ev.GrantID == "" || ev.CredType == "" || ev.Operation == "") {
			return ErrAudit
		}
		if ev.Result == resultDenied && ev.Reasons != "" {
			if ev.GrantID != "" || ev.Operation != "" || ev.CredID != "" || ev.CredType != "" {
				return ErrAudit
			}
		}
	case actionGrantRevoke:
		if ev.Result == resultAllowed && (ev.AgentID == "" || ev.GrantID == "" || ev.Operation == "") {
			return ErrAudit
		}
	case actionAuthorize:
		if stringsContainComma(ev.Operation) {
			return ErrAudit
		}
		switch ev.Result {
		case resultDeniedKey, resultFailed:
			ed25519OK := (ev.Operation == OpLocalArtifactAttest || ev.Operation == OpSSHUserAuth) && ev.CredType == CredTypeEd25519
			totpOK := ev.Result == resultFailed && ev.Operation == OpTOTPGenerate && ev.CredType == CredTypeTOTP
			oauthOK := ev.Result == resultFailed && ev.Operation == OpOAuthBroker && ev.CredType == CredTypeOAuth
			dbOK := ev.Result == resultFailed && ev.Operation == OpDBQuery && ev.CredType == CredTypeDatabase
			browserOK := ev.Result == resultFailed && browserOperation(ev.Operation) && ev.CredType == CredTypePassword
			if (!ed25519OK && !totpOK && !oauthOK && !dbOK && !browserOK) || ev.AgentID == "" || ev.GrantID == "" || ev.CredID == "" {
				return ErrAudit
			}
		default:
			if ev.Result == resultAllowed && (ev.AgentID == "" || ev.GrantID == "" || ev.CredID == "" || ev.CredType == "" || ev.Operation == "") {
				return ErrAudit
			}
		}
	case actionDaemonAuth, actionRemoteAuth:
		// Token authentication names only the agent the token resolved to.
		// An unknown token has no attribution; the token is never a field.
		if ev.GrantID != "" || ev.Operation != "" || ev.CredID != "" || ev.CredType != "" {
			return ErrAudit
		}
		switch ev.Result {
		case resultAllowed, resultDeniedAgent:
			if ev.AgentID == "" {
				return ErrAudit
			}
		case resultDenied:
			if ev.AgentID != "" {
				return ErrAudit
			}
		default:
			return ErrAudit
		}
	case actionCapList:
		if ev.GrantID != "" || ev.Operation != "" || ev.CredID != "" || ev.CredType != "" {
			return ErrAudit
		}
		if ev.Result == resultAllowed && ev.AgentID == "" {
			return ErrAudit
		}
		if ev.Result != resultAllowed && ev.Result != resultDenied && ev.Result != resultDeniedAgent {
			return ErrAudit
		}
	case actionBroker:
		if err := validBrokerAudit(ev); err != nil {
			return err
		}
	case actionOAuthRefresh:
		if err := validOAuthRefreshAudit(ev); err != nil {
			return err
		}
	case actionLocalAttest:
		if err := validLocalAttestAudit(ev); err != nil {
			return err
		}
	case actionSSHUserAuth:
		if err := validSSHUserAuthAudit(ev); err != nil {
			return err
		}
	case actionTOTPGenerate:
		if err := validTOTPGenerateAudit(ev); err != nil {
			return err
		}
	case actionBrowserLogin:
		if err := validBrowserLoginAudit(ev); err != nil {
			return err
		}
	case actionAgentCap:
		if err := validAgentCapAudit(ev); err != nil {
			return err
		}
	default:
		return ErrAudit
	}
	return nil
}

func validNoticeAudit(ev auditEvent) error {
	// reasons and cred_gen are outside the version-3 preimage. A notice row
	// that carries either one is forged even when its hash still matches.
	// Shared columns are outside versions 1–4.
	if ev.V != auditNoticeVersion || !knownClass(ev.Class) || ev.RefSeq == 0 || ev.RefSeq >= ev.Seq || ev.Operation != "" || ev.Reasons != "" || ev.CredGen != 0 || !sharedColumnsClear(ev) {
		return ErrAudit
	}
	if ev.AgentID != "" && safeID(ev.AgentID) == "" {
		return ErrAudit
	}
	if ev.GrantID != "" && safeID(ev.GrantID) == "" {
		return ErrAudit
	}
	if ev.CredID != "" && safeID(ev.CredID) == "" {
		return ErrAudit
	}
	if ev.CredType != "" && validateType(ev.CredType) != nil {
		return ErrAudit
	}
	switch ev.Action {
	case actionNotify:
		if ev.Result != resultDelivered && ev.Result != resultFailed && ev.Result != resultAttempted {
			return ErrAudit
		}
	case actionContain:
		switch ev.Result {
		case resultFlagged, resultSuspended, resultAgentSuspended, resultUnchanged:
		default:
			return ErrAudit
		}
	case actionRespond:
		if ev.Result != resultDecisionNotify && ev.Result != resultDecisionFlag {
			return ErrAudit
		}
	default:
		return ErrAudit
	}
	return nil
}

func validHealthAudit(ev auditEvent) error {
	if ev.V != auditHealthVersion || ev.AgentID != "" || ev.GrantID != "" || ev.Operation != "" || ev.Class != "" || ev.RefSeq != 0 || !canonicalReasons(ev.Reasons) || !sharedColumnsClear(ev) {
		return ErrAudit
	}
	switch ev.Result {
	case resultAllowed, resultUnchanged, resultDenied:
	default:
		return ErrAudit
	}
	if ev.Result == resultDenied {
		if ev.CredID != "" || ev.CredType != "" || ev.Reasons != "" || ev.CredGen != 0 {
			return ErrAudit
		}
		return nil
	}
	switch ev.Action {
	case actionHealthPolicy:
		if ev.CredID != "" || ev.CredType != "" || ev.Reasons != "" || ev.CredGen != 0 {
			return ErrAudit
		}
		return nil
	case actionRefresh:
		if ev.CredID == "" {
			if ev.CredType != "" || ev.Reasons != "" || ev.CredGen != 0 || ev.Result != resultUnchanged {
				return ErrAudit
			}
			return nil
		}
		fallthrough
	case actionHealth, actionReplace, actionLifecycle:
		if safeID(ev.CredID) == "" || validateType(ev.CredType) != nil || ev.CredGen == 0 {
			return ErrAudit
		}
	default:
		return ErrAudit
	}
	return nil
}

// validRotateAudit keeps credential_rotate rows on version 4 with fixed result
// codes. Provider names, refs, URLs, secrets, and provider error text are never
// audit fields.
func validRotateAudit(ev auditEvent) error {
	if ev.V != auditHealthVersion || ev.AgentID != "" || ev.GrantID != "" || ev.Operation != "" || ev.Class != "" || ev.RefSeq != 0 || ev.Reasons != "" || !sharedColumnsClear(ev) {
		return ErrAudit
	}
	switch ev.Result {
	case resultDenied:
		if ev.CredID != "" || ev.CredType != "" || ev.CredGen != 0 {
			return ErrAudit
		}
		return nil
	case resultPromoted:
		if safeID(ev.CredID) == "" || validateType(ev.CredType) != nil || ev.CredGen == 0 {
			return ErrAudit
		}
		return nil
	case resultAllowed, resultStaged, resultCompleted, resultAborted, resultFailed,
		resultDeniedSSRF, resultDeniedRedirect, resultDeniedOrigin, resultDeniedDestination:
		if safeID(ev.CredID) == "" || validateType(ev.CredType) != nil {
			return ErrAudit
		}
		return nil
	default:
		return ErrAudit
	}
}

func brokerOnlyResult(result string) bool {
	switch result {
	case resultDeniedDestination, resultDeniedOrigin, resultDeniedSSRF, resultDeniedRedirect,
		resultDeniedMethod, resultDeniedPath, resultDeniedAction, resultDeniedMalformed,
		resultDeniedAbuse, resultDeniedDestructive, resultUpstreamError, resultCompleted:
		return true
	default:
		return false
	}
}

func brokerOp(op string) bool {
	return op == OpHTTPRequest || op == OpHTTPBroker || op == OpOAuthBroker
}

func oauthRefreshResult(result string) bool {
	switch result {
	case resultAllowed, resultCompleted, resultRotated, resultProviderRevoked,
		resultUpstreamError, resultDeniedDestination, resultDeniedRedirect:
		return true
	default:
		return false
	}
}

// validOAuthRefreshAudit keeps OAuth refresh-token exchange rows on fixed
// codes. Token URLs, refresh tokens, access tokens, client secrets, and
// provider error descriptions are never audit fields.
func validOAuthRefreshAudit(ev auditEvent) error {
	if ev.V != auditCapabilityVersion || ev.Operation != OpOAuthBroker ||
		ev.AgentID == "" || ev.GrantID == "" || ev.CredID == "" || ev.CredType != CredTypeOAuth {
		return ErrAudit
	}
	if !oauthRefreshResult(ev.Result) {
		return ErrAudit
	}
	return nil
}

func localAttestResult(result string) bool {
	switch result {
	case resultCompleted, resultFailed, resultDeniedKey:
		return true
	default:
		return false
	}
}

func totpGenerateResult(result string) bool {
	return result == resultCompleted || result == resultFailed
}

func sshUserAuthResult(result string) bool {
	switch result {
	case resultAllowed, resultCompleted, resultFailed, resultDeniedKey, resultDenied,
		resultDeniedAgent, resultDeniedExpired, resultDeniedRevoked:
		return true
	default:
		return false
	}
}

// validSSHUserAuthAudit keeps SSH userauth rows on fixed codes.
// Username, host key, session id, preimage, and signature are not fields.
func validSSHUserAuthAudit(ev auditEvent) error {
	// Constructor denials have no target attribution. Only version 2 binds
	// the optional verified actor and fixed operation into the audit hash.
	if ev.V == auditCapabilityVersion && ev.Action == actionSSHUserAuth && ev.Operation == OpSSHUserAuth && ev.Result == resultDenied && ev.GrantID == "" && ev.CredID == "" && ev.CredType == "" {
		return nil
	}
	if ev.Operation != OpSSHUserAuth || ev.AgentID == "" || ev.GrantID == "" || ev.CredID == "" || ev.CredType != CredTypeEd25519 {
		return ErrAudit
	}
	if !sshUserAuthResult(ev.Result) {
		return ErrAudit
	}
	return nil
}

// validAgentCapAudit keeps adapter discovery and protocol denials on fixed codes.
// Handles, payloads, and caller method text are not fields.
func validAgentCapAudit(ev auditEvent) error {
	if ev.Result == resultAllowed {
		if ev.AgentID == "" || ev.GrantID == "" || ev.CredID == "" {
			return ErrAudit
		}
		switch ev.Operation {
		case OpLocalArtifactAttest, OpSSHUserAuth:
			if ev.CredType != CredTypeEd25519 {
				return ErrAudit
			}
		case OpTOTPGenerate:
			if ev.CredType != CredTypeTOTP {
				return ErrAudit
			}
		case OpOAuthBroker:
			if ev.CredType != CredTypeOAuth {
				return ErrAudit
			}
		case OpDBQuery:
			if ev.CredType != CredTypeDatabase {
				return ErrAudit
			}
		case OpBrowserFormLogin, OpBrowserRead:
			if ev.CredType != CredTypePassword {
				return ErrAudit
			}
		default:
			if !networkOperation(ev.Operation) || ev.CredType == "" {
				return ErrAudit
			}
		}
		return nil
	}
	if ev.Result != resultDenied || ev.GrantID != "" || ev.Operation != "" || ev.CredID != "" || ev.CredType != "" {
		return ErrAudit
	}
	return nil
}

// validTOTPGenerateAudit keeps TOTP generation rows on fixed codes.
// The seed, generated 6-digit code, and resource string are never fields.
func validTOTPGenerateAudit(ev auditEvent) error {
	if stringsContainComma(ev.Operation) || (ev.Operation != "" && ev.Operation != OpTOTPGenerate) {
		return ErrAudit
	}
	switch ev.Result {
	case resultAllowed, resultCompleted, resultFailed:
		if ev.AgentID == "" || ev.GrantID == "" || ev.CredID == "" || ev.CredType != CredTypeTOTP || ev.Operation != OpTOTPGenerate {
			return ErrAudit
		}
	case resultDenied:
		if ev.GrantID != "" || ev.Operation != "" || ev.CredID != "" || ev.CredType != "" {
			return ErrAudit
		}
	case resultDeniedAgent, resultDeniedCredential, resultDeniedOperation,
		resultDeniedScope, resultDeniedExpired, resultDeniedRevoked, resultDeniedMissing:
	default:
		return ErrAudit
	}
	return nil
}

// validBrowserLoginAudit keeps browser_login rows on fixed codes. URLs,
// usernames, passwords, selectors, cookies, and page content are never fields.
func validBrowserLoginAudit(ev auditEvent) error {
	if stringsContainComma(ev.Operation) || (ev.Operation != "" && !browserOperation(ev.Operation)) {
		return ErrAudit
	}
	switch ev.Result {
	case resultAllowed, resultCompleted, resultUpstreamError, resultFailed, resultDeniedAbuse:
		if ev.AgentID == "" || ev.GrantID == "" || ev.CredID == "" || ev.CredType != CredTypePassword || !browserOperation(ev.Operation) {
			return ErrAudit
		}
	case resultDenied:
		if ev.GrantID != "" || ev.Operation != "" || ev.CredID != "" || ev.CredType != "" {
			return ErrAudit
		}
	case resultDeniedAgent, resultDeniedCredential, resultDeniedOperation,
		resultDeniedScope, resultDeniedExpired, resultDeniedRevoked, resultDeniedMissing,
		resultDeniedDestination, resultDeniedOrigin, resultDeniedSSRF, resultDeniedRedirect,
		resultDeniedMalformed:
	default:
		return ErrAudit
	}
	return nil
}

// validLocalAttestAudit keeps attestation rows on fixed codes.
// The operation is only local_artifact_attest. Caller payload is not a field.
func validLocalAttestAudit(ev auditEvent) error {
	if stringsContainComma(ev.Operation) || (ev.Operation != "" && ev.Operation != OpLocalArtifactAttest) {
		return ErrAudit
	}
	switch ev.Result {
	case resultAllowed, resultCompleted, resultFailed, resultDeniedKey:
		if ev.AgentID == "" || ev.GrantID == "" || ev.CredID == "" || ev.CredType != CredTypeEd25519 || ev.Operation != OpLocalArtifactAttest {
			return ErrAudit
		}
	case resultDenied:
		// A malformed attestation input stays unattributed. An adapter denial
		// may name only the already-bound agent. Grant, credential, operation,
		// and caller bytes stay empty.
		if ev.GrantID != "" || ev.Operation != "" || ev.CredID != "" || ev.CredType != "" {
			return ErrAudit
		}
	case resultDeniedAgent, resultDeniedCredential, resultDeniedOperation,
		resultDeniedScope, resultDeniedExpired, resultDeniedRevoked, resultDeniedMissing:
	default:
		return ErrAudit
	}
	return nil
}

// validBrokerAudit keeps broker rows on the closed result set. Free-form
// caller text is not a legal result or operation.
func validBrokerAudit(ev auditEvent) error {
	if stringsContainComma(ev.Operation) || (ev.Operation != "" && !brokerOp(ev.Operation)) {
		return ErrAudit
	}
	switch ev.Result {
	case resultAllowed, resultCompleted, resultUpstreamError, resultDeniedAbuse, resultDeniedDestructive:
		if ev.AgentID == "" || ev.GrantID == "" || ev.CredID == "" || ev.CredType == "" || !brokerOp(ev.Operation) {
			return ErrAudit
		}
	case resultDenied:
		if ev.AgentID != "" || ev.GrantID != "" || ev.Operation != "" || ev.CredID != "" || ev.CredType != "" {
			return ErrAudit
		}
	case resultDeniedDestination, resultDeniedOrigin, resultDeniedSSRF, resultDeniedRedirect,
		resultDeniedMethod, resultDeniedPath, resultDeniedAction, resultDeniedMalformed,
		resultDeniedAgent, resultDeniedCredential, resultDeniedOperation,
		resultDeniedScope, resultDeniedExpired, resultDeniedRevoked, resultDeniedMissing:
	default:
		return ErrAudit
	}
	return nil
}

func stringsContainComma(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] == ',' {
			return true
		}
	}
	return false
}

func suffixAllows(events []auditEvent, header fileHeader) error {
	idx := -1
	for i, ev := range events {
		if ev.Hash == header.AuditHead && ev.Seq == header.AuditSeq && ev.VaultID == header.ID {
			idx = i
			break
		}
	}
	if idx < 0 {
		return ErrAudit
	}
	if idx == len(events)-1 {
		return nil
	}
	// ponytail: wall-clock order only. A step backward can make a real denial
	// look forged and block unlock until that row is removed. Upgrade path: a trusted time source.
	prevTime, ok := canonicalAuditTime(events[idx].Time)
	if !ok {
		return ErrAudit
	}
	now := time.Now()
	for _, ev := range events[idx+1:] {
		// appendDenial leaves credential fields empty and stamps Time with
		// time.Now().UTC().Format(time.RFC3339Nano). Any other metadata, a
		// noncanonical timestamp, or a time outside [previous, now] is a
		// forged suffix and must not be incorporated.
		if ev.Action != actionUnlock || ev.Result != resultDenied || ev.VaultID != header.ID || ev.CredID != "" || ev.CredType != "" || ev.AgentID != "" || ev.GrantID != "" || ev.Operation != "" || ev.Class != "" || ev.RefSeq != 0 || ev.Reasons != "" || ev.CredGen != 0 || ev.StatementID != "" || !retiredM9aColumnsClear(ev) {
			return ErrAudit
		}
		if header.Version == formatVersionOrg {
			if ev.V != auditOrgVersion || ev.OrgID != header.OrgID || ev.ActorID != "" || ev.ActorRole != "" || ev.TargetID != "" || ev.DelegationID != "" {
				return ErrAudit
			}
		} else {
			if ev.V != auditVersion || !sharedColumnsClear(ev) {
				return ErrAudit
			}
		}
		ts, ok := canonicalAuditTime(ev.Time)
		if !ok || ts.Before(prevTime) || ts.After(now) {
			return ErrAudit
		}
		prevTime = ts
	}
	return nil
}

// canonicalAuditTime accepts only the UTC RFC3339Nano text nextEvent writes.
func canonicalAuditTime(s string) (time.Time, bool) {
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil || t.Location() != time.UTC || t.Format(time.RFC3339Nano) != s {
		return time.Time{}, false
	}
	return t, true
}
