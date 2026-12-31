package vault

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"log"
	"math"
	"os"
	"slices"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	// Canonical organizational human roles (ADR 0041).
	RoleOwner             = "owner"
	RoleCredentialManager = "credential_manager"
	RoleGrantManager      = "grant_manager"
	RoleAuditor           = "auditor"

	actorRoleAgent  = "agent"
	actorRoleSystem = "system"
	actorRoleMulti  = "multi"
	actorRoleNone   = "none"

	// Member lifecycle states.
	MemberStateActive  = "active"
	MemberStateRemoved = "removed"

	// Explicit disposition choices when offboarding/demoting an owner.
	OwnerGrantsRevoke = "revoke"
	OwnerGrantsRetain = "retain"

	// Explicit disposition choices for pre-existing grants during v1 -> v2 migration.
	MigrateGrantsAttributeOwner = "attribute-owner"
	MigrateGrantsRevoke         = "revoke"

	// Locked design numerical limits (ADR 0041 §6.3).
	MaxOrgMembers                 = 256
	MaxOrgDelegations             = 1024
	MaxActiveDelegationsPerMember = 64
	MaxDelegationCredIDs          = 64
	MaxDelegationAgentIDs         = 64
	MinDelegationGrantTTL         = 60 * time.Second
	MaxDelegationGrantTTL         = 365 * 24 * time.Hour
	MaxOrgNameLen                 = 256
)

var validOrgRoles = []string{
	RoleAuditor,
	RoleCredentialManager,
	RoleGrantManager,
	RoleOwner,
}

// OrgRoles returns a copy of the closed organizational human role allowlist.
func OrgRoles() []string {
	return append([]string(nil), validOrgRoles...)
}

type orgCustodyState struct {
	OrgID           string                `json:"org_id"`
	VaultID         string                `json:"vault_id"`
	Name            string                `json:"name"`
	CreatedAt       time.Time             `json:"created_at"`
	MigratedFromSeq uint64                `json:"migrated_from_seq,omitempty"`
	Members         []orgMemberRecord     `json:"members"`
	Delegations     []orgDelegationRecord `json:"delegations,omitempty"`
}

type orgMemberRecord struct {
	HumanID    string     `json:"human_id"`
	Label      string     `json:"label"`
	OSUID      uint32     `json:"os_uid"`
	OSGID      uint32     `json:"os_gid"`
	Roles      []string   `json:"roles,omitempty"`
	State      string     `json:"state"`
	Generation uint64     `json:"generation"`
	CreatedAt  time.Time  `json:"created_at"`
	UpdatedAt  time.Time  `json:"updated_at"`
	RemovedAt  *time.Time `json:"removed_at,omitempty"`
}

type orgDelegationRecord struct {
	ID                string     `json:"id"`
	MemberID          string     `json:"member_id"`
	MemberGen         uint64     `json:"member_gen"`
	GrantedByID       string     `json:"granted_by_id"`
	GrantedByGen      uint64     `json:"granted_by_gen"`
	CredentialIDs     []string   `json:"credential_ids,omitempty"`
	CredentialClasses []string   `json:"credential_classes,omitempty"`
	Operations        []string   `json:"operations"`
	AgentIDs          []string   `json:"agent_ids,omitempty"`
	MaxGrantTTLSec    int64      `json:"max_grant_ttl_sec"`
	ExpiresAt         time.Time  `json:"expires_at"`
	RevokedAt         *time.Time `json:"revoked_at,omitempty"`
	Generation        uint64     `json:"generation"`
	CreatedAt         time.Time  `json:"created_at"`
}

type grantAuthority struct {
	IssuerID          string     `json:"issuer_id"`
	IssuerGen         uint64     `json:"issuer_gen"`
	IssuerRole        string     `json:"issuer_role"`
	DelegationID      string     `json:"delegation_id,omitempty"`
	DelegationGen     uint64     `json:"delegation_gen,omitempty"`
	RetainedByOwnerID string     `json:"retained_by_owner_id,omitempty"`
	RetainedAt        *time.Time `json:"retained_at,omitempty"`
}

func (a grantAuthority) public() GrantAuthority {
	return GrantAuthority{
		IssuerID:          a.IssuerID,
		IssuerGen:         a.IssuerGen,
		IssuerRole:        a.IssuerRole,
		DelegationID:      a.DelegationID,
		DelegationGen:     a.DelegationGen,
		RetainedByOwnerID: a.RetainedByOwnerID,
		RetainedAt:        cloneTime(a.RetainedAt),
	}
}

func cloneGrantAuthority(a *grantAuthority) *grantAuthority {
	if a == nil {
		return nil
	}
	cp := *a
	cp.RetainedAt = cloneTime(a.RetainedAt)
	return &cp
}

func cloneOrgCustody(src *orgCustodyState) *orgCustodyState {
	if src == nil {
		return nil
	}
	cp := &orgCustodyState{
		OrgID:           src.OrgID,
		VaultID:         src.VaultID,
		Name:            src.Name,
		CreatedAt:       src.CreatedAt.UTC(),
		MigratedFromSeq: src.MigratedFromSeq,
		Members:         make([]orgMemberRecord, len(src.Members)),
	}
	for i, m := range src.Members {
		mc := m
		mc.Roles = append([]string(nil), m.Roles...)
		mc.RemovedAt = cloneTime(m.RemovedAt)
		cp.Members[i] = mc
	}
	if len(src.Delegations) > 0 {
		cp.Delegations = make([]orgDelegationRecord, len(src.Delegations))
		for i, d := range src.Delegations {
			dc := d
			dc.CredentialIDs = append([]string(nil), d.CredentialIDs...)
			dc.CredentialClasses = append([]string(nil), d.CredentialClasses...)
			dc.Operations = append([]string(nil), d.Operations...)
			dc.AgentIDs = append([]string(nil), d.AgentIDs...)
			dc.RevokedAt = cloneTime(d.RevokedAt)
			cp.Delegations[i] = dc
		}
	}
	return cp
}

// OrgMemberSpec is an owner request to enroll one human OS principal.
type OrgMemberSpec struct {
	Label string   `json:"label"`
	OSUID uint32   `json:"os_uid"`
	OSGID uint32   `json:"os_gid"`
	Roles []string `json:"roles"`
}

// OrgMember is the public non-secret view of an enrolled human member.
type OrgMember struct {
	HumanID    string     `json:"human_id"`
	Label      string     `json:"label"`
	OSUID      uint32     `json:"os_uid"`
	OSGID      uint32     `json:"os_gid"`
	Roles      []string   `json:"roles"`
	State      string     `json:"state"`
	Generation uint64     `json:"generation"`
	CreatedAt  time.Time  `json:"created_at"`
	UpdatedAt  time.Time  `json:"updated_at"`
	RemovedAt  *time.Time `json:"removed_at,omitempty"`
}

func (m orgMemberRecord) public() OrgMember {
	return OrgMember{
		HumanID:    m.HumanID,
		Label:      m.Label,
		OSUID:      m.OSUID,
		OSGID:      m.OSGID,
		Roles:      append([]string(nil), m.Roles...),
		State:      m.State,
		Generation: m.Generation,
		CreatedAt:  m.CreatedAt.UTC(),
		UpdatedAt:  m.UpdatedAt.UTC(),
		RemovedAt:  cloneTime(m.RemovedAt),
	}
}

// OrgDelegationSpec is an owner request to delegate bounded grant authority to
// an active grant_manager member.
type OrgDelegationSpec struct {
	MemberID          string        `json:"member_id"`
	CredentialIDs     []string      `json:"credential_ids,omitempty"`
	CredentialClasses []string      `json:"credential_classes,omitempty"`
	Operations        []string      `json:"operations"`
	AgentIDs          []string      `json:"agent_ids,omitempty"`
	MaxGrantTTL       time.Duration `json:"max_grant_ttl"`
	ExpiresAt         time.Time     `json:"expires_at"`
}

// OrgDelegation is the public non-secret view of one owner delegation record.
type OrgDelegation struct {
	ID                string        `json:"id"`
	MemberID          string        `json:"member_id"`
	MemberGen         uint64        `json:"member_gen"`
	GrantedByID       string        `json:"granted_by_id"`
	GrantedByGen      uint64        `json:"granted_by_gen"`
	CredentialIDs     []string      `json:"credential_ids,omitempty"`
	CredentialClasses []string      `json:"credential_classes,omitempty"`
	Operations        []string      `json:"operations"`
	AgentIDs          []string      `json:"agent_ids,omitempty"`
	MaxGrantTTL       time.Duration `json:"max_grant_ttl"`
	ExpiresAt         time.Time     `json:"expires_at"`
	RevokedAt         *time.Time    `json:"revoked_at,omitempty"`
	Generation        uint64        `json:"generation"`
	CreatedAt         time.Time     `json:"created_at"`
	Active            bool          `json:"active"`
}

func (d orgDelegationRecord) public(org *orgCustodyState, now time.Time) OrgDelegation {
	return OrgDelegation{
		ID:                d.ID,
		MemberID:          d.MemberID,
		MemberGen:         d.MemberGen,
		GrantedByID:       d.GrantedByID,
		GrantedByGen:      d.GrantedByGen,
		CredentialIDs:     append([]string(nil), d.CredentialIDs...),
		CredentialClasses: append([]string(nil), d.CredentialClasses...),
		Operations:        append([]string(nil), d.Operations...),
		AgentIDs:          append([]string(nil), d.AgentIDs...),
		MaxGrantTTL:       time.Duration(d.MaxGrantTTLSec) * time.Second,
		ExpiresAt:         d.ExpiresAt.UTC(),
		RevokedAt:         cloneTime(d.RevokedAt),
		Generation:        d.Generation,
		CreatedAt:         d.CreatedAt.UTC(),
		Active:            delegationActive(org, d, now),
	}
}

// OrgStatus summarizes non-secret organization custody and witness state.
type OrgStatus struct {
	OrgID           string `json:"org_id"`
	VaultID         string `json:"vault_id"`
	Name            string `json:"name"`
	FormatVersion   int    `json:"format_version"`
	ActiveMembers   int    `json:"active_members"`
	ActiveOwners    int    `json:"active_owners"`
	AgentCount      int    `json:"agent_count"`
	AuditSeq        uint64 `json:"audit_seq"`
	AuditHead       string `json:"audit_head"`
	AuditBaseSeq    uint64 `json:"audit_base_seq,omitempty"`
	WitnessRequired bool   `json:"witness_required"`
}

// OrgAuditVerification is the read-only in-broker verification summary for
// owners and auditors (never exposes DEK or passphrase).
type OrgAuditVerification struct {
	OrgID        string `json:"org_id"`
	VaultID      string `json:"vault_id"`
	Verified     bool   `json:"verified"`
	AuditSeq     uint64 `json:"audit_seq"`
	AuditTip     string `json:"audit_tip"`
	AuditBaseSeq uint64 `json:"audit_base_seq,omitempty"`
	WitnessSeq   uint64 `json:"witness_seq,omitempty"`
	WitnessHead  string `json:"witness_head,omitempty"`
}

type activeHumanActor struct {
	humanID      string
	generation   uint64
	role         string
	targetID     string
	delegationID string
}

// HumanPrincipal is an OS-authenticated human view bound to one unlocked
// organizational Session. It caches no roles or permissions; every call
// re-verifies live membership, generation, role, and delegation scope under
// Session.mu after adopting any newer witness-verified commit.
type HumanPrincipal struct {
	s     *Session
	osUID uint32
}

// HumanByOSUID binds a kernel-verified non-root Linux UID to a human control-plane
// principal on an organizational vault session. Caller-supplied names, roles,
// or org IDs are never accepted here.
func (s *Session) HumanByOSUID(osUID uint32) (*HumanPrincipal, error) {
	if s == nil {
		return nil, ErrUnauthenticated
	}
	if !validOrgOSID(osUID) {
		return nil, ErrDeniedMember
	}
	if err := s.begin(); err != nil {
		return nil, err
	}
	defer s.end()
	if s.org == nil {
		return nil, ErrDenied
	}
	return &HumanPrincipal{s: s, osUID: osUID}, nil
}

// OrgInfo reports whether s is an organizational vault and returns its IDs.
func (s *Session) OrgInfo() (orgID, vaultID string, isOrg bool) {
	if s == nil {
		return "", "", false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.org == nil {
		return "", s.id, false
	}
	return s.org.OrgID, s.id, true
}

// ActiveOrgOwnerUIDs returns a live, witness-verified owner set for broker
// admission only. It is not exposed through the human wire protocol and never
// substitutes for authorization in the HumanPrincipal operations.
func (s *Session) ActiveOrgOwnerUIDs() (map[uint32]bool, error) {
	if err := s.begin(); err != nil {
		return nil, err
	}
	defer s.end()
	if s.org == nil {
		return nil, ErrDenied
	}
	owners := make(map[uint32]bool)
	for _, member := range s.org.Members {
		if memberHasRole(member, RoleOwner) {
			owners[member.OSUID] = true
		}
	}
	return owners, nil
}

// AgentIDForOSUID resolves an active agent bound to osUID in an organizational
// vault. Returns ("", false, nil) if no active agent carries that OS UID.
func (s *Session) AgentIDForOSUID(osUID uint32) (string, bool, error) {
	if !validOrgOSID(osUID) {
		return "", false, ErrInvalid
	}
	if err := s.begin(); err != nil {
		return "", false, err
	}
	defer s.end()
	if s.org == nil {
		return "", false, nil
	}
	for _, a := range s.agents {
		if a.OSUID == osUID && a.State == agentStateActive {
			return a.ID, true, nil
		}
	}
	return "", false, nil
}

// VerifyOrgAgentBinding reports whether agentID names an active agent in this
// session whose stored OS binding (when set) matches osUID and osGID (ADR 0041 §6.1).
func (s *Session) VerifyOrgAgentBinding(agentID string, osUID, osGID uint32) (bool, error) {
	if !validOrgOSID(osUID) || !validOrgOSID(osGID) {
		return false, ErrInvalid
	}
	if err := s.begin(); err != nil {
		return false, err
	}
	defer s.end()
	if safeID(agentID) == "" {
		return false, nil
	}
	idx := s.agentIndex(agentID)
	if idx < 0 {
		return false, nil
	}
	a := s.agents[idx]
	if a.State != agentStateActive {
		return false, nil
	}
	if a.OSUID != 0 && a.OSUID != osUID {
		return false, nil
	}
	if a.OSGID != 0 && a.OSGID != osGID {
		return false, nil
	}
	return true, nil
}

// InspectOrgHeader reads vault metadata read-only without unlocking or writing.
func InspectOrgHeader(path string) (vaultID, orgID string, isOrg bool, err error) {
	db, header, _, err := loadVaultForVerify(path)
	if err != nil {
		return "", "", false, err
	}
	defer db.Close()
	return header.ID, header.OrgID, header.Version == formatVersionOrg, nil
}

func validOrgOSID(id uint32) bool {
	return id > 0 && id < math.MaxUint32
}

func validateOrgName(name string) error {
	if name == "" || len(name) > MaxOrgNameLen || strings.ContainsAny(name, "\x00\r\n") || !utf8.ValidString(name) {
		return ErrInvalid
	}
	return nil
}

func normalizeOrgRoles(roles []string) ([]string, error) {
	if len(roles) == 0 {
		return nil, ErrInvalid
	}
	cp := make([]string, 0, len(roles))
	for _, r := range roles {
		if !slices.Contains(validOrgRoles, r) {
			return nil, ErrInvalid
		}
		cp = append(cp, r)
	}
	slices.Sort(cp)
	cp = slices.Compact(cp)
	if slices.Contains(cp, RoleOwner) && len(cp) > 1 {
		// Owner role is exclusive (ADR 0041 §4.3).
		return nil, ErrInvalid
	}
	return cp, nil
}

func memberHasRole(m orgMemberRecord, role string) bool {
	return m.State == MemberStateActive && slices.Contains(m.Roles, role)
}

func memberAuditRole(m orgMemberRecord) string {
	if m.State != MemberStateActive || len(m.Roles) == 0 {
		return actorRoleNone
	}
	if len(m.Roles) == 1 {
		return m.Roles[0]
	}
	return actorRoleMulti
}

func (o *orgCustodyState) memberByID(id string) (orgMemberRecord, int) {
	if o == nil {
		return orgMemberRecord{}, -1
	}
	for i := range o.Members {
		if o.Members[i].HumanID == id {
			return o.Members[i], i
		}
	}
	return orgMemberRecord{}, -1
}

func (o *orgCustodyState) activeMemberByOSUID(uid uint32) (orgMemberRecord, int) {
	if o == nil || !validOrgOSID(uid) {
		return orgMemberRecord{}, -1
	}
	for i := range o.Members {
		if o.Members[i].State == MemberStateActive && o.Members[i].OSUID == uid {
			return o.Members[i], i
		}
	}
	return orgMemberRecord{}, -1
}

func (o *orgCustodyState) activeOwnerCount() int {
	if o == nil {
		return 0
	}
	n := 0
	for i := range o.Members {
		if memberHasRole(o.Members[i], RoleOwner) {
			n++
		}
	}
	return n
}

func (o *orgCustodyState) delegationByID(id string) (orgDelegationRecord, int) {
	if o == nil {
		return orgDelegationRecord{}, -1
	}
	for i := range o.Delegations {
		if o.Delegations[i].ID == id {
			return o.Delegations[i], i
		}
	}
	return orgDelegationRecord{}, -1
}

func delegationActive(org *orgCustodyState, d orgDelegationRecord, now time.Time) bool {
	if org == nil || d.RevokedAt != nil || !now.Before(d.ExpiresAt) {
		return false
	}
	m, idx := org.memberByID(d.MemberID)
	if idx < 0 || !memberHasRole(m, RoleGrantManager) || m.Generation != d.MemberGen {
		return false
	}
	return true
}

// grantAuthorityActive enforces ADR 0041 §5.4 grant provenance on every agent
// capability check and release boundary.
func grantAuthorityActive(org *orgCustodyState, g grantRecord, now time.Time) bool {
	if org == nil {
		return true
	}
	if g.Authority == nil {
		return false
	}
	auth := g.Authority
	m, idx := org.memberByID(auth.IssuerID)
	if idx < 0 {
		return false
	}
	switch auth.IssuerRole {
	case RoleOwner:
		if auth.DelegationID != "" || auth.DelegationGen != 0 {
			return false
		}
		if memberHasRole(m, RoleOwner) && m.Generation == auth.IssuerGen {
			return true
		}
		// Explicitly retained owner-issued grant after owner departure/demotion.
		return canonicalID(auth.RetainedByOwnerID) && auth.RetainedAt != nil && !auth.RetainedAt.IsZero()
	case RoleGrantManager:
		if !memberHasRole(m, RoleGrantManager) || m.Generation != auth.IssuerGen {
			return false
		}
		if !canonicalID(auth.DelegationID) || auth.DelegationGen == 0 {
			return false
		}
		d, didx := org.delegationByID(auth.DelegationID)
		if didx < 0 || d.MemberID != auth.IssuerID || d.MemberGen != auth.IssuerGen || d.Generation != auth.DelegationGen {
			return false
		}
		return delegationActive(org, d, now)
	default:
		return false
	}
}

// validateDocumentForHeader validates both standard document invariants and
// format_version-specific organizational custody invariants.
func validateDocumentForHeader(doc document, header fileHeader, events []auditEvent) error {
	if err := validateDocument(doc); err != nil {
		return err
	}
	switch header.Version {
	case formatVersion:
		if header.OrgID != "" || doc.OrgCustody != nil {
			return ErrCorrupt
		}
		for _, a := range doc.Agents {
			if a.OSUID != 0 || a.OSGID != 0 {
				return ErrCorrupt
			}
		}
		for _, g := range doc.Grants {
			if g.Authority != nil {
				return ErrCorrupt
			}
		}
		for _, ev := range events {
			if ev.V == auditOrgVersion || ev.OrgID != "" {
				return ErrCorrupt
			}
		}
		return nil
	case formatVersionOrg:
		if !canonicalID(header.OrgID) || !doc.WitnessRequired || doc.OrgCustody == nil {
			return ErrCorrupt
		}
		return validateOrgCustody(doc, header, events)
	default:
		return ErrCorrupt
	}
}

func validateOrgCustody(doc document, header fileHeader, events []auditEvent) error {
	o := doc.OrgCustody
	if o == nil || o.OrgID != header.OrgID || o.VaultID != header.ID {
		return ErrCorrupt
	}
	if validateOrgName(o.Name) != nil || o.CreatedAt.IsZero() {
		return ErrCorrupt
	}
	if len(o.Members) == 0 || len(o.Members) > MaxOrgMembers {
		return ErrCorrupt
	}
	if len(o.Delegations) > MaxOrgDelegations {
		return ErrCorrupt
	}
	agentIDs := make(map[string]struct{}, len(doc.Agents))
	agentUIDs := make(map[uint32]struct{}, len(doc.Agents))
	agentGIDs := make(map[uint32]struct{}, len(doc.Agents))
	for _, a := range doc.Agents {
		agentIDs[a.ID] = struct{}{}
		if a.OSUID != 0 || a.OSGID != 0 {
			if !validOrgOSID(a.OSUID) || !validOrgOSID(a.OSGID) {
				return ErrCorrupt
			}
			if _, dup := agentUIDs[a.OSUID]; dup {
				return ErrCorrupt
			}
			if _, dup := agentGIDs[a.OSGID]; dup {
				return ErrCorrupt
			}
			agentUIDs[a.OSUID] = struct{}{}
			agentGIDs[a.OSGID] = struct{}{}
		}
	}
	credIDs := make(map[string]struct{}, len(doc.Credentials))
	for _, c := range doc.Credentials {
		credIDs[c.ID] = struct{}{}
	}
	seenMembers := make(map[string]orgMemberRecord, len(o.Members))
	activeUIDs := make(map[uint32]struct{}, len(o.Members))
	activeGIDs := make(map[uint32]struct{}, len(o.Members))
	activeOwners := 0
	for _, m := range o.Members {
		if !canonicalID(m.HumanID) || validateLabel(m.Label) != nil || !validOrgOSID(m.OSUID) || !validOrgOSID(m.OSGID) {
			return ErrCorrupt
		}
		if _, dup := seenMembers[m.HumanID]; dup {
			return ErrCorrupt
		}
		if _, clash := agentIDs[m.HumanID]; clash {
			return ErrCorrupt
		}
		if m.Generation == 0 || m.CreatedAt.IsZero() || m.UpdatedAt.IsZero() {
			return ErrCorrupt
		}
		switch m.State {
		case MemberStateActive:
			if m.RemovedAt != nil {
				return ErrCorrupt
			}
			norm, err := normalizeOrgRoles(m.Roles)
			if err != nil || !slices.Equal(norm, m.Roles) {
				return ErrCorrupt
			}
			if _, dup := activeUIDs[m.OSUID]; dup {
				return ErrCorrupt
			}
			if _, dup := activeGIDs[m.OSGID]; dup {
				return ErrCorrupt
			}
			if _, clash := agentUIDs[m.OSUID]; clash {
				return ErrCorrupt
			}
			if _, clash := agentGIDs[m.OSGID]; clash {
				return ErrCorrupt
			}
			activeUIDs[m.OSUID] = struct{}{}
			activeGIDs[m.OSGID] = struct{}{}
			if slices.Contains(m.Roles, RoleOwner) {
				activeOwners++
			}
		case MemberStateRemoved:
			if m.RemovedAt == nil || m.RemovedAt.IsZero() || len(m.Roles) != 0 {
				return ErrCorrupt
			}
		default:
			return ErrCorrupt
		}
		seenMembers[m.HumanID] = m
	}
	if activeOwners == 0 {
		return ErrCorrupt
	}
	seenDelegations := make(map[string]orgDelegationRecord, len(o.Delegations))
	activeDelegByMember := make(map[string]int)
	for _, d := range o.Delegations {
		if !canonicalID(d.ID) || !canonicalID(d.MemberID) || !canonicalID(d.GrantedByID) {
			return ErrCorrupt
		}
		if _, dup := seenDelegations[d.ID]; dup {
			return ErrCorrupt
		}
		if d.MemberGen == 0 || d.GrantedByGen == 0 || d.Generation == 0 || d.CreatedAt.IsZero() || d.ExpiresAt.IsZero() {
			return ErrCorrupt
		}
		if d.MaxGrantTTLSec < int64(MinDelegationGrantTTL/time.Second) || d.MaxGrantTTLSec > int64(MaxDelegationGrantTTL/time.Second) {
			return ErrCorrupt
		}
		target, ok := seenMembers[d.MemberID]
		if !ok {
			return ErrCorrupt
		}
		if _, ok := seenMembers[d.GrantedByID]; !ok {
			return ErrCorrupt
		}
		if len(d.CredentialIDs) == 0 && len(d.CredentialClasses) == 0 {
			return ErrCorrupt
		}
		if len(d.CredentialIDs) > MaxDelegationCredIDs || len(d.AgentIDs) > MaxDelegationAgentIDs {
			return ErrCorrupt
		}
		for _, cid := range d.CredentialIDs {
			if !canonicalID(cid) {
				return ErrCorrupt
			}
		}
		for _, cls := range d.CredentialClasses {
			if validateType(cls) != nil {
				return ErrCorrupt
			}
		}
		if len(d.Operations) == 0 {
			return ErrCorrupt
		}
		normOps, _, err := normalizeOps(d.Operations)
		if err != nil || !slices.Equal(normOps, d.Operations) || (slices.Contains(normOps, OpBrowserFormLogin) || slices.Contains(normOps, OpBrowserRead)) {
			return ErrCorrupt
		}
		for _, aid := range d.AgentIDs {
			if !canonicalID(aid) {
				return ErrCorrupt
			}
		}
		if d.RevokedAt != nil && d.RevokedAt.IsZero() {
			return ErrCorrupt
		}
		if d.RevokedAt == nil && memberHasRole(target, RoleOwner) {
			return ErrCorrupt
		}
		if d.RevokedAt == nil {
			activeDelegByMember[d.MemberID]++
			if activeDelegByMember[d.MemberID] > MaxActiveDelegationsPerMember {
				return ErrCorrupt
			}
		}
		seenDelegations[d.ID] = d
	}
	for _, g := range doc.Grants {
		if g.Authority == nil {
			return ErrCorrupt
		}
		a := g.Authority
		if !canonicalID(a.IssuerID) || a.IssuerGen == 0 {
			return ErrCorrupt
		}
		if _, ok := seenMembers[a.IssuerID]; !ok {
			return ErrCorrupt
		}
		switch a.IssuerRole {
		case RoleOwner:
			if a.DelegationID != "" || a.DelegationGen != 0 {
				return ErrCorrupt
			}
			if a.RetainedByOwnerID != "" || a.RetainedAt != nil {
				if !canonicalID(a.RetainedByOwnerID) || a.RetainedAt == nil || a.RetainedAt.IsZero() {
					return ErrCorrupt
				}
				if _, ok := seenMembers[a.RetainedByOwnerID]; !ok {
					return ErrCorrupt
				}
			}
		case RoleGrantManager:
			if !canonicalID(a.DelegationID) || a.DelegationGen == 0 || a.RetainedByOwnerID != "" || a.RetainedAt != nil {
				return ErrCorrupt
			}
			d, ok := seenDelegations[a.DelegationID]
			if !ok || d.MemberID != a.IssuerID {
				return ErrCorrupt
			}
		default:
			return ErrCorrupt
		}
		if g.CredentialID != "" {
			if _, ok := credIDs[g.CredentialID]; !ok {
				return ErrCorrupt
			}
		}
	}
	// Verify audit chain consistency with org identity and migration point.
	if len(events) == 0 {
		return ErrCorrupt
	}
	last := events[len(events)-1]
	if last.V != auditOrgVersion || last.OrgID != o.OrgID {
		return ErrCorrupt
	}
	if o.MigratedFromSeq == 0 {
		for _, ev := range events {
			if ev.V != auditOrgVersion || ev.OrgID != o.OrgID {
				return ErrCorrupt
			}
		}
	} else {
		for _, ev := range events {
			if ev.Seq < o.MigratedFromSeq {
				if ev.V == auditOrgVersion || ev.OrgID != "" {
					return ErrCorrupt
				}
			} else {
				if ev.V != auditOrgVersion || ev.OrgID != o.OrgID {
					return ErrCorrupt
				}
				if ev.Seq == o.MigratedFromSeq && (ev.Action != actionOrgMigrate || ev.Result != resultAllowed) {
					return ErrCorrupt
				}
			}
		}
	}
	return nil
}

// validOrgAuditShape validates audit version 7 rows (ADR 0041 §5.3).
func validOrgAuditShape(ev auditEvent) error {
	if ev.V != auditOrgVersion || !retiredM9aColumnsClear(ev) {
		return ErrAudit
	}
	if !canonicalID(ev.OrgID) || !knownAction(ev.Action) {
		return ErrAudit
	}
	switch ev.ActorRole {
	case "", RoleOwner, RoleCredentialManager, RoleGrantManager, RoleAuditor,
		actorRoleMulti, actorRoleAgent, actorRoleSystem, actorRoleNone:
	default:
		return ErrAudit
	}
	if ev.ActorID != "" && safeID(ev.ActorID) == "" {
		return ErrAudit
	}
	if ev.TargetID != "" && safeID(ev.TargetID) == "" {
		return ErrAudit
	}
	if ev.CredID != "" && safeID(ev.CredID) == "" {
		return ErrAudit
	}
	if ev.AgentID != "" && safeID(ev.AgentID) == "" {
		return ErrAudit
	}
	if ev.GrantID != "" && safeID(ev.GrantID) == "" {
		return ErrAudit
	}
	if ev.DelegationID != "" && safeID(ev.DelegationID) == "" {
		return ErrAudit
	}
	if ev.StatementID != "" && safeID(ev.StatementID) == "" {
		return ErrAudit
	}
	if ev.CredType != "" && validateType(ev.CredType) != nil {
		return ErrAudit
	}
	if ev.Operation != "" && !validAuditOperation(ev.Operation) {
		return ErrAudit
	}
	if ev.Class != "" && !knownClass(ev.Class) {
		return ErrAudit
	}
	if noticeAction(ev.Action) {
		if !knownClass(ev.Class) || ev.RefSeq == 0 || ev.RefSeq >= ev.Seq || ev.Operation != "" || ev.Reasons != "" || ev.CredGen != 0 {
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
		}
		return nil
	}
	if ev.Class != "" || ev.RefSeq != 0 {
		return ErrAudit
	}
	if !knownOrgAuditResult(ev.Result) {
		return ErrAudit
	}
	if ev.Reasons != "" {
		if !canonicalReasons(ev.Reasons) && !knownGrantCreateReason(ev.Reasons) {
			return ErrAudit
		}
	}
	return nil
}

func knownOrgAuditResult(result string) bool {
	switch result {
	case resultAllowed, resultDenied, resultDeniedAgent, resultDeniedCredential,
		resultDeniedOperation, resultDeniedScope, resultDeniedExpired, resultDeniedRevoked,
		resultDeniedMissing, resultDeniedDestination, resultDeniedOrigin, resultDeniedSSRF,
		resultDeniedRedirect, resultDeniedMethod, resultDeniedPath, resultDeniedAction,
		resultDeniedMalformed, resultDeniedAbuse, resultDeniedConcurrency, resultDeniedSecret,
		resultDeniedDestructive, resultUpstreamError, resultLimitExceeded, resultTimeout,
		resultCompleted, resultRotated, resultProviderRevoked, resultDeniedKey,
		resultFailed, resultUnchanged, resultStaged, resultPromoted, resultAborted,
		resultDeniedRole, resultDeniedDelegation, resultDeniedAuthority, resultDeniedMember:
		return true
	default:
		return false
	}
}

func (s *Session) nextAuditRow(chain []auditEvent, partial auditEvent) (auditEvent, error) {
	if s != nil && s.org != nil && partial.OrgID == "" {
		partial = s.enrichOrgAudit(partial)
	}
	return nextAudit(chain, s.id, partial)
}

func (s *Session) enrichOrgAudit(partial auditEvent) auditEvent {
	partial.OrgID = s.org.OrgID
	if s.currentActor != nil {
		if partial.ActorID == "" {
			partial.ActorID = s.currentActor.humanID
		}
		if partial.ActorRole == "" {
			partial.ActorRole = s.currentActor.role
		}
		if partial.TargetID == "" {
			partial.TargetID = s.currentActor.targetID
		}
		if partial.DelegationID == "" {
			partial.DelegationID = s.currentActor.delegationID
		}
		return partial
	}
	if noticeAction(partial.Action) {
		if partial.ActorRole == "" {
			partial.ActorRole = actorRoleSystem
		}
		return partial
	}
	if capabilityAction(partial.Action) || partial.Action == actionDBQuery {
		if partial.ActorRole == "" {
			partial.ActorRole = actorRoleAgent
		}
		if partial.GrantID != "" && partial.DelegationID == "" {
			if g, ok := s.grantByID(partial.GrantID); ok && g.Authority != nil {
				partial.DelegationID = g.Authority.DelegationID
			}
		}
		return partial
	}
	if partial.ActorRole == "" {
		partial.ActorRole = actorRoleSystem
	}
	return partial
}

// CreateOrgWithWitness creates a new format_version=2 organizational vault at
// path bound to a new witness v2 at witnessPath with one initial active owner.
func CreateOrgWithWitness(path, witnessPath, orgName string, ownerUID, ownerGID uint32, ownerLabel string, passphrase []byte, logger *log.Logger) (*Session, OrgMember, error) {
	if err := validatePassphrase(passphrase); err != nil {
		return nil, OrgMember{}, err
	}
	if path == "" || validateOrgName(orgName) != nil || validateLabel(ownerLabel) != nil || !validOrgOSID(ownerUID) || !validOrgOSID(ownerGID) {
		return nil, OrgMember{}, ErrInvalid
	}
	absWitness, err := validateWitnessLocation(path, witnessPath, false, true)
	if err != nil {
		return nil, OrgMember{}, err
	}
	if _, err := os.Stat(path); err == nil {
		return nil, OrgMember{}, ErrInvalid
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, OrgMember{}, ErrIO
	}
	vaultID, err := newID()
	if err != nil {
		return nil, OrgMember{}, err
	}
	orgID, err := newID()
	if err != nil {
		return nil, OrgMember{}, err
	}
	ownerID, err := newID()
	if err != nil {
		return nil, OrgMember{}, err
	}
	kdf, err := newKDF()
	if err != nil {
		return nil, OrgMember{}, err
	}
	kek := deriveKEK(passphrase, kdf)
	defer wipe(kek)
	dek, err := randBytes(keyLen)
	if err != nil {
		return nil, OrgMember{}, err
	}
	wrapNonce, wrapped, err := seal(kek, dek, dekAADFor(formatVersionOrg, vaultID, orgID))
	if err != nil {
		wipe(dek)
		return nil, OrgMember{}, err
	}
	db, err := createDB(path)
	if err != nil {
		wipe(dek)
		return nil, OrgMember{}, err
	}
	now := time.Now().UTC()
	ownerRec := orgMemberRecord{
		HumanID:    ownerID,
		Label:      ownerLabel,
		OSUID:      ownerUID,
		OSGID:      ownerGID,
		Roles:      []string{RoleOwner},
		State:      MemberStateActive,
		Generation: 1,
		CreatedAt:  now,
		UpdatedAt:  now,
	}
	orgState := &orgCustodyState{
		OrgID:     orgID,
		VaultID:   vaultID,
		Name:      orgName,
		CreatedAt: now,
		Members:   []orgMemberRecord{ownerRec},
	}
	red := &Redactor{}
	red.Add(passphrase)
	s := &Session{
		path:            path,
		file:            fileIdentity(path),
		id:              vaultID,
		dek:             dek,
		witness:         absWitness,
		witnessRequired: true,
		header: fileHeader{
			Version:    formatVersionOrg,
			ID:         vaultID,
			OrgID:      orgID,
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
		org:         orgState,
	}
	ev, err := nextAudit(nil, vaultID, auditEvent{
		Action:    actionOrgCreate,
		OrgID:     orgID,
		ActorID:   ownerID,
		ActorRole: RoleOwner,
		TargetID:  ownerID,
		Result:    resultAllowed,
	})
	if err != nil {
		s.Lock()
		_ = os.Remove(path)
		return nil, OrgMember{}, err
	}
	if err := s.commitBatchOrgInner([]auditEvent{ev}, s.creds, s.agents, s.grants, orgState, false, nil, nil, nil, nil, nil, false); err != nil {
		if _, checkErr := readVaultRow(db); checkErr != nil {
			s.Lock()
			_ = os.Remove(path)
		} else {
			s.Lock()
		}
		return nil, OrgMember{}, err
	}
	s.logf("org_create id=%s org=%s result=allowed", vaultID, orgID)
	return s, ownerRec.public(), nil
}

// UnlockOrgForOwnerWithWitness unlocks a format_version=2 organizational vault
// and requires ownerUID to match an active owner member inside the decrypted
// vault document before retaining the DEK. Non-owners, removed owners, and
// single-user vaults fail closed.
func UnlockOrgForOwnerWithWitness(path, witnessPath string, ownerUID uint32, passphrase []byte, logger *log.Logger) (*Session, OrgMember, error) {
	if !validOrgOSID(ownerUID) {
		return nil, OrgMember{}, ErrDeniedMember
	}
	absWitness, err := validateWitnessLocation(path, witnessPath, true, false)
	if err != nil {
		return nil, OrgMember{}, err
	}
	unlockPre, err := lockWitness(absWitness)
	if err != nil {
		return nil, OrgMember{}, err
	}
	preWitness, err := readWitnessState(absWitness)
	if err != nil {
		unlockPre()
		return nil, OrgMember{}, err
	}
	db, header, events, err := loadVault(path)
	if err != nil {
		unlockPre()
		return nil, OrgMember{}, err
	}
	if header.Version != formatVersionOrg || witnessMatchesSnapshot(preWitness, header, events) != nil {
		unlockPre()
		db.Close()
		if header.Version != formatVersionOrg {
			return nil, OrgMember{}, ErrDenied
		}
		return nil, OrgMember{}, ErrWitness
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
		return nil, OrgMember{}, deny(err)
	}
	kek := deriveKEK(passphrase, header.KDF)
	defer wipe(kek)
	dek, err := openAEAD(kek, header.WrapNonce, header.WrappedDEK, dekAADFor(header.Version, header.ID, header.OrgID))
	if err != nil {
		return nil, OrgMember{}, deny(ErrUnauthenticated)
	}
	unlockW, err := lockWitness(absWitness)
	if err != nil {
		wipe(dek)
		return nil, OrgMember{}, err
	}
	defer unlockW()

	w, err := readWitnessState(absWitness)
	if err != nil {
		wipe(dek)
		return nil, OrgMember{}, err
	}
	header, events, err = readVaultSnapshot(db, false)
	if err != nil {
		wipe(dek)
		return nil, OrgMember{}, err
	}
	if _, err := reconcileWitnessLocked(absWitness, w, header, events); err != nil {
		wipe(dek)
		return nil, OrgMember{}, err
	}
	if !bytes.Equal(header.WrappedDEK, preWrappedDEK) {
		wipe(dek)
		return nil, OrgMember{}, deny(ErrUnauthenticated)
	}
	doc, idx, err := openDocument(dek, header, events)
	if err != nil {
		wipe(dek)
		return nil, OrgMember{}, deny(err)
	}
	retained := false
	defer func() {
		if !retained {
			wipeCredentials(doc.Credentials)
		}
	}()
	if doc.OrgCustody == nil {
		wipe(dek)
		return nil, OrgMember{}, ErrCorrupt
	}
	member, mIdx := doc.OrgCustody.activeMemberByOSUID(ownerUID)
	if mIdx < 0 || !memberHasRole(member, RoleOwner) {
		// Peer is not an active owner inside the authenticated document: wipe
		// DEK and record an attributed/unattributed denial before refusing.
		sTmp := &Session{
			path: path, file: fileIdentity(path), id: header.ID, dek: dek,
			witness: absWitness, witnessRequired: true, header: header,
			creds: doc.Credentials, agents: doc.Agents, grants: doc.Grants, browserTemplates: doc.BrowserTemplates, browserWorkflows: doc.BrowserWorkflows,
			audit: events, base: doc.AuditBase, detection: doc.Detection, denials: idx,
			notices: noticeIndex(events), suspensions: suspensionFromAudit(events),
			redactor: &Redactor{}, logger: logger, db: db, hpolicy: doc.HealthPolicy,
			org: cloneOrgCustody(doc.OrgCustody),
		}
		actorID, actorRole, res, retErr := "", actorRoleNone, resultDeniedMember, ErrDeniedMember
		if mIdx >= 0 {
			actorID, actorRole, res, retErr = member.HumanID, memberAuditRole(member), resultDeniedRole, ErrDeniedRole
		}
		if ev, aerr := nextAudit(sTmp.audit, sTmp.id, auditEvent{
			Action: actionOrgUnlock, OrgID: doc.OrgCustody.OrgID,
			ActorID: actorID, ActorRole: actorRole, Result: res,
		}); aerr == nil {
			_ = sTmp.commitBatchOrgInner([]auditEvent{ev}, sTmp.creds, sTmp.agents, sTmp.grants, sTmp.org, false, nil, nil, nil, nil, nil, true)
		}
		wipe(dek)
		return nil, OrgMember{}, retErr
	}
	red := &Redactor{}
	if logger != nil {
		red.Add(passphrase)
	}
	registerCredentialSecrets(red, doc.Credentials, false)
	s := &Session{
		path: path, file: fileIdentity(path), id: header.ID, dek: dek,
		witness: absWitness, witnessRequired: true, header: header,
		creds: doc.Credentials, agents: doc.Agents, grants: doc.Grants, browserTemplates: doc.BrowserTemplates, browserWorkflows: doc.BrowserWorkflows,
		audit: events, base: doc.AuditBase, detection: doc.Detection, denials: idx,
		notices: noticeIndex(events), suspensions: suspensionFromAudit(events),
		redactor: red, logger: logger, db: db, hpolicy: doc.HealthPolicy,
		dekReloadPubKey: append([]byte(nil), doc.DEKReloadPubKey...),
		org:             cloneOrgCustody(doc.OrgCustody),
	}
	ev, err := nextAudit(s.audit, s.id, auditEvent{
		Action:    actionOrgUnlock,
		OrgID:     s.org.OrgID,
		ActorID:   member.HumanID,
		ActorRole: RoleOwner,
		Result:    resultAllowed,
	})
	if err != nil {
		s.Lock()
		closeDB = false
		return nil, OrgMember{}, err
	}
	if err := s.commitBatchOrgInner([]auditEvent{ev}, s.creds, s.agents, s.grants, s.org, true, nil, nil, nil, nil, nil, true); err != nil {
		s.Lock()
		closeDB = false
		return nil, OrgMember{}, err
	}
	closeDB = false
	s.logf("org_unlock id=%s org=%s actor=%s result=allowed", s.id, s.org.OrgID, member.HumanID)
	retained = true
	return s, member.public(), nil
}

// MigrateToOrgWithWitness explicitly migrates a format_version=1 single-user
// vault at path into a format_version=2 organizational vault with witness v2.
// Existing grants require an explicit policy ("attribute-owner" or "revoke").
// Retired M9a state fails closed. Migration is atomic/crash-recoverable.
func MigrateToOrgWithWitness(path, witnessPath, orgName string, ownerUID, ownerGID uint32, ownerLabel, existingGrantsPolicy string, passphrase []byte, logger *log.Logger) (OrgStatus, error) {
	return migrateToOrgWithWitnessFault(path, witnessPath, orgName, ownerUID, ownerGID, ownerLabel, existingGrantsPolicy, passphrase, logger, nil)
}

func migrateToOrgWithWitnessFault(path, witnessPath, orgName string, ownerUID, ownerGID uint32, ownerLabel, existingGrantsPolicy string, passphrase []byte, logger *log.Logger, fault func(step string) error) (OrgStatus, error) {
	if err := validatePassphrase(passphrase); err != nil {
		return OrgStatus{}, err
	}
	if path == "" || validateOrgName(orgName) != nil || validateLabel(ownerLabel) != nil || !validOrgOSID(ownerUID) || !validOrgOSID(ownerGID) {
		return OrgStatus{}, ErrInvalid
	}
	if existingGrantsPolicy != "" && existingGrantsPolicy != MigrateGrantsAttributeOwner && existingGrantsPolicy != MigrateGrantsRevoke {
		return OrgStatus{}, ErrInvalid
	}
	absWitness, err := validateWitnessLocation(path, witnessPath, false, false)
	if err != nil {
		return OrgStatus{}, err
	}
	db, header, events, err := loadVault(path)
	if err != nil {
		return OrgStatus{}, err
	}
	defer db.Close()
	if header.Version != formatVersion || header.OrgID != "" {
		return OrgStatus{}, ErrInvalid
	}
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
		return OrgStatus{}, deny(ErrUnauthenticated)
	}
	defer wipe(dek)

	unlockW, err := lockWitness(absWitness)
	if err != nil {
		return OrgStatus{}, err
	}
	defer unlockW()

	_, wStatErr := os.Lstat(absWitness)
	witnessExisted := wStatErr == nil
	if wStatErr != nil && !errors.Is(wStatErr, os.ErrNotExist) {
		return OrgStatus{}, ErrWitness
	}
	header, events, err = readVaultSnapshot(db, false)
	if err != nil {
		return OrgStatus{}, err
	}
	if header.Version != formatVersion || header.OrgID != "" {
		return OrgStatus{}, ErrInvalid
	}
	var priorWitness witnessState
	if witnessExisted {
		w, err := readWitnessState(absWitness)
		if err != nil {
			return OrgStatus{}, ErrWitness
		}
		w, err = reconcileWitnessLocked(absWitness, w, header, events)
		if err != nil {
			return OrgStatus{}, ErrWitness
		}
		priorWitness = w
	}
	doc, idx, err := openDocument(dek, header, events)
	if err != nil {
		return OrgStatus{}, deny(err)
	}
	defer wipeCredentials(doc.Credentials)
	if doc.WitnessRequired && !witnessExisted {
		return OrgStatus{}, ErrWitness
	}

	now := time.Now().UTC()
	orgID, err := newID()
	if err != nil {
		return OrgStatus{}, err
	}
	ownerID, err := newID()
	if err != nil {
		return OrgStatus{}, err
	}
	if len(doc.BrowserWorkflows) != 0 {
		return OrgStatus{}, ErrBrowserUnsupported
	}
	for _, g := range doc.Grants {
		if slices.Contains(g.Operations, OpBrowserRead) {
			return OrgStatus{}, ErrBrowserUnsupported
		}
	}
	hasActiveGrant := false
	for _, g := range doc.Grants {
		if g.RevokedAt == nil && now.Before(g.ExpiresAt) {
			hasActiveGrant = true
			if slices.Contains(g.Operations, OpBrowserFormLogin) && existingGrantsPolicy == MigrateGrantsAttributeOwner {
				return OrgStatus{}, ErrBrowserUnsupported
			}
		}
	}
	if hasActiveGrant && existingGrantsPolicy == "" {
		return OrgStatus{}, ErrInvalid
	}
	nextGrants := make([]grantRecord, len(doc.Grants))
	for i, g := range doc.Grants {
		gc := g
		gc.Operations = append([]string(nil), g.Operations...)
		gc.HTTPMethods = append([]string(nil), g.HTTPMethods...)
		gc.SSHHostKey = dup(g.SSHHostKey)
		gc.RevokedAt = cloneTime(g.RevokedAt)
		gc.Authority = &grantAuthority{
			IssuerID:   ownerID,
			IssuerGen:  1,
			IssuerRole: RoleOwner,
		}
		if existingGrantsPolicy == MigrateGrantsRevoke && gc.RevokedAt == nil {
			rev := now
			gc.RevokedAt = &rev
		}
		nextGrants[i] = gc
	}

	newDEK, err := randBytes(keyLen)
	if err != nil {
		return OrgStatus{}, err
	}
	defer wipe(newDEK)
	newKDF, err := newKDF()
	if err != nil {
		return OrgStatus{}, err
	}
	newKEK := deriveKEK(passphrase, newKDF)
	defer wipe(newKEK)
	wrapNonce, wrapped, err := seal(newKEK, newDEK, dekAADFor(formatVersionOrg, header.ID, orgID))
	if err != nil {
		return OrgStatus{}, err
	}

	ev, err := nextAudit(events, header.ID, auditEvent{
		Action:    actionOrgMigrate,
		OrgID:     orgID,
		ActorID:   ownerID,
		ActorRole: RoleOwner,
		TargetID:  ownerID,
		Result:    resultAllowed,
	})
	if err != nil {
		return OrgStatus{}, err
	}
	orgState := &orgCustodyState{
		OrgID:           orgID,
		VaultID:         header.ID,
		Name:            orgName,
		CreatedAt:       now,
		MigratedFromSeq: ev.Seq,
		Members: []orgMemberRecord{{
			HumanID:    ownerID,
			Label:      ownerLabel,
			OSUID:      ownerUID,
			OSGID:      ownerGID,
			Roles:      []string{RoleOwner},
			State:      MemberStateActive,
			Generation: 1,
			CreatedAt:  now,
			UpdatedAt:  now,
		}},
	}
	if fault != nil {
		if err := fault("before-prepare"); err != nil {
			return OrgStatus{}, err
		}
	}
	prevHead := witnessHead{Seq: header.AuditSeq, Hash: header.AuditHead}
	nextHead := witnessHead{Seq: ev.Seq, Hash: ev.Hash}
	prepared := witnessState{
		Version:   witnessFormatVersionOrg,
		VaultID:   header.ID,
		OrgID:     orgID,
		Committed: prevHead,
		Pending:   &witnessPending{Prev: prevHead, Next: nextHead},
	}
	phase := "prepare"
	if !witnessExisted {
		phase = "init"
	}
	if err := writeWitnessAtomic(absWitness, prepared, phase); err != nil {
		return OrgStatus{}, ErrWitness
	}
	if fault != nil {
		if err := fault("after-prepare"); err != nil {
			if !witnessExisted {
				_ = os.Remove(absWitness)
			} else {
				_ = writeWitnessAtomic(absWitness, priorWitness, "recover")
			}
			return OrgStatus{}, err
		}
	}
	s := &Session{
		path: path, file: fileIdentity(path), id: header.ID,
		dek: append([]byte(nil), dek...), witness: "", witnessRequired: true,
		header: header, creds: doc.Credentials, agents: doc.Agents, grants: doc.Grants, browserTemplates: doc.BrowserTemplates, browserWorkflows: doc.BrowserWorkflows,
		audit: events, base: doc.AuditBase, detection: doc.Detection, denials: idx,
		notices: noticeIndex(events), suspensions: suspensionFromAudit(events),
		redactor: &Redactor{}, logger: logger, db: db, hpolicy: doc.HealthPolicy,
		dekReloadPubKey: append([]byte(nil), doc.DEKReloadPubKey...),
	}
	defer func() {
		wipe(s.dek)
		s.dek = nil
		s.db = nil
	}()
	if fault != nil {
		s.commitFault = func() error { return fault("sqlite-commit") }
	}
	rot := &dekRotation{newDEK: append([]byte(nil), newDEK...)}
	defer wipe(rot.newDEK)
	if err := s.commitBatchOrgInner([]auditEvent{ev}, doc.Credentials, doc.Agents, nextGrants, orgState, false, nil,
		&passphraseWrap{kdf: newKDF, nonce: wrapNonce, ciphertext: wrapped}, rot, nil, nil, false); err != nil {
		if cur, rerr := readVaultRow(db); rerr == nil && cur.AuditSeq == prevHead.Seq && cur.AuditHead == prevHead.Hash {
			if !witnessExisted {
				_ = os.Remove(absWitness)
			} else {
				_ = writeWitnessAtomic(absWitness, priorWitness, "recover")
			}
		}
		return OrgStatus{}, err
	}
	if fault != nil {
		if err := fault("after-sqlite-before-finalize"); err != nil {
			return OrgStatus{}, err
		}
	}
	finalized := witnessState{
		Version:   witnessFormatVersionOrg,
		VaultID:   header.ID,
		OrgID:     orgID,
		Committed: nextHead,
	}
	if err := writeWitnessAtomic(absWitness, finalized, "finalize"); err != nil {
		return OrgStatus{}, ErrWitness
	}
	s.logf("org_migrate id=%s org=%s result=allowed", header.ID, orgID)
	return s.orgStatusLocked(), nil
}

// --- HumanPrincipal RBAC enforcement helpers ---

func (h *HumanPrincipal) authorizeLocked(action string, allowedRoles ...string) (orgMemberRecord, error) {
	if h == nil || h.s == nil || h.s.org == nil {
		return orgMemberRecord{}, ErrDenied
	}
	m, idx := h.s.org.activeMemberByOSUID(h.osUID)
	if idx < 0 {
		// Check if there is a removed record for this UID to attribute clearly
		// when possible without leaking unrelated members.
		var removedID string
		for i := len(h.s.org.Members) - 1; i >= 0; i-- {
			if h.s.org.Members[i].OSUID == h.osUID {
				removedID = h.s.org.Members[i].HumanID
				break
			}
		}
		if err := h.s.commitOrgDenialLocked(action, removedID, actorRoleNone, "", "", "", resultDeniedMember); err != nil {
			return orgMemberRecord{}, err
		}
		return orgMemberRecord{}, ErrDeniedMember
	}
	for _, role := range allowedRoles {
		if memberHasRole(m, role) {
			return m, nil
		}
	}
	if err := h.s.commitOrgDenialLocked(action, m.HumanID, memberAuditRole(m), "", "", "", resultDeniedRole); err != nil {
		return orgMemberRecord{}, err
	}
	return orgMemberRecord{}, ErrDeniedRole
}

func (s *Session) commitOrgDenialLocked(action, actorID, actorRole, targetID, credID, delegationID, result string) error {
	ev, err := nextAudit(s.audit, s.id, auditEvent{
		Action:       action,
		OrgID:        s.org.OrgID,
		ActorID:      actorID,
		ActorRole:    actorRole,
		TargetID:     targetID,
		CredID:       credID,
		DelegationID: delegationID,
		Result:       result,
	})
	if err != nil {
		return err
	}
	return s.commitBatchOrgInner([]auditEvent{ev}, s.creds, s.agents, s.grants, s.org, true, nil, nil, nil, nil, nil, false)
}

var orgWireActionPolicy = map[string]struct {
	auditAction  string
	allowedRoles []string
}{
	"org_lock":              {actionOrgLock, []string{RoleOwner}},
	"org_status":            {actionOrgStatus, []string{RoleOwner, RoleAuditor}},
	"org_member_enroll":     {actionOrgMemberEnroll, []string{RoleOwner}},
	"org_member_list":       {actionOrgMemberList, []string{RoleOwner}},
	"org_member_role_set":   {actionOrgMemberRoleSet, []string{RoleOwner}},
	"org_member_remove":     {actionOrgMemberRemove, []string{RoleOwner}},
	"org_delegation_create": {actionOrgDelegationCreate, []string{RoleOwner}},
	"org_delegation_list":   {actionOrgDelegationList, []string{RoleOwner, RoleGrantManager}},
	"org_delegation_revoke": {actionOrgDelegationRevoke, []string{RoleOwner}},
	"credential_put":        {actionPut, []string{RoleOwner, RoleCredentialManager}},
	"credential_list":       {actionList, []string{RoleOwner, RoleCredentialManager, RoleGrantManager}},
	"credential_get":        {actionGet, []string{RoleOwner}},
	"credential_replace":    {actionReplace, []string{RoleOwner, RoleCredentialManager}},
	"credential_rotate":     {actionRotate, []string{RoleOwner, RoleCredentialManager}},
	"credential_lifecycle":  {actionLifecycle, []string{RoleOwner, RoleCredentialManager}},
	"health_get":            {actionHealthGet, []string{RoleOwner, RoleCredentialManager}},
	"health_list":           {actionHealthList, []string{RoleOwner, RoleCredentialManager}},
	"health_refresh":        {actionRefresh, []string{RoleOwner, RoleCredentialManager}},
	"health_policy":         {actionHealthPolicy, []string{RoleOwner}},
	"agent_create":          {actionAgentCreate, []string{RoleOwner}},
	"org_agent_list":        {actionOrgAgentList, []string{RoleOwner, RoleGrantManager}},
	"agent_token_issue":     {actionAgentTokenIssue, []string{RoleOwner}},
	"agent_token_rotate":    {actionAgentTokenRotate, []string{RoleOwner}},
	"agent_token_revoke":    {actionAgentTokenRevoke, []string{RoleOwner}},
	"grant_create":          {actionGrantCreate, []string{RoleOwner, RoleGrantManager}},
	"org_grant_list":        {actionOrgGrantList, []string{RoleOwner, RoleGrantManager}},
	"grant_revoke":          {actionGrantRevoke, []string{RoleOwner, RoleGrantManager}},
	"org_audit_list":        {actionOrgAuditList, []string{RoleOwner, RoleAuditor}},
	"org_audit_get":         {actionOrgAuditGet, []string{RoleOwner, RoleAuditor}},
	"org_audit_verify":      {actionOrgAuditVerify, []string{RoleOwner, RoleAuditor}},
	"audit_archive":         {actionArchive, []string{RoleOwner}},
	"org_backup":            {actionOrgBackup, []string{RoleOwner}},
}

// RejectAction records a fixed, secret-free, peer-attributed denial when a
// recognized human control-plane action fails parameter validation before
// reaching its handler (AGENTS.md invariant 4, OR-06). Authorization runs
// first so an unauthorized role records denied_role rather than masking a
// role violation as an input error.
func (h *HumanPrincipal) RejectAction(wireAction string, cause error) error {
	if cause == nil {
		cause = ErrInvalid
	}
	policy, ok := orgWireActionPolicy[wireAction]
	if !ok {
		return cause
	}
	if h == nil || h.s == nil {
		return ErrUnauthenticated
	}
	if err := h.s.begin(); err != nil {
		return err
	}
	defer h.s.end()
	actor, err := h.authorizeLocked(policy.auditAction, policy.allowedRoles...)
	if err != nil {
		return err
	}
	role := memberAuditRole(actor)
	for _, r := range policy.allowedRoles {
		if memberHasRole(actor, r) {
			role = r
			break
		}
	}
	if aerr := h.s.commitOrgDenialLocked(policy.auditAction, actor.HumanID, role, "", "", "", resultDenied); aerr != nil {
		return aerr
	}
	return cause
}

func (s *Session) orgStatusLocked() OrgStatus {
	st := OrgStatus{
		OrgID:           s.org.OrgID,
		VaultID:         s.id,
		Name:            s.org.Name,
		FormatVersion:   s.header.Version,
		ActiveOwners:    s.org.activeOwnerCount(),
		AgentCount:      len(s.agents),
		AuditSeq:        s.header.AuditSeq,
		AuditHead:       s.header.AuditHead,
		WitnessRequired: s.witnessRequired,
	}
	if s.base != nil {
		st.AuditBaseSeq = s.base.Seq
	}
	for _, m := range s.org.Members {
		if m.State == MemberStateActive {
			st.ActiveMembers++
		}
	}
	return st
}

// Status returns non-secret organization status (owner, auditor).
func (h *HumanPrincipal) Status() (OrgStatus, error) {
	if h == nil || h.s == nil {
		return OrgStatus{}, ErrUnauthenticated
	}
	if err := h.s.begin(); err != nil {
		return OrgStatus{}, err
	}
	defer h.s.end()
	if _, err := h.authorizeLocked(actionOrgStatus, RoleOwner, RoleAuditor); err != nil {
		return OrgStatus{}, err
	}
	return h.s.orgStatusLocked(), nil
}

// AuthorizeLock verifies the caller is an active owner and commits an
// attributed org_lock/allowed row before the broker locks and shuts down.
func (h *HumanPrincipal) AuthorizeLock() error {
	if h == nil || h.s == nil {
		return ErrUnauthenticated
	}
	if err := h.s.begin(); err != nil {
		return err
	}
	defer h.s.end()
	m, err := h.authorizeLocked(actionOrgLock, RoleOwner)
	if err != nil {
		return err
	}
	ev, err := nextAudit(h.s.audit, h.s.id, auditEvent{
		Action:    actionOrgLock,
		OrgID:     h.s.org.OrgID,
		ActorID:   m.HumanID,
		ActorRole: RoleOwner,
		Result:    resultAllowed,
	})
	if err != nil {
		return err
	}
	return h.s.commitBatchOrgInner([]auditEvent{ev}, h.s.creds, h.s.agents, h.s.grants, h.s.org, false, nil, nil, nil, nil, nil, false)
}

// EnrollMember enrolls a new human OS principal (owner only).
func (h *HumanPrincipal) EnrollMember(spec OrgMemberSpec) (OrgMember, error) {
	if h == nil || h.s == nil {
		return OrgMember{}, ErrUnauthenticated
	}
	if err := h.s.begin(); err != nil {
		return OrgMember{}, err
	}
	defer h.s.end()
	actor, err := h.authorizeLocked(actionOrgMemberEnroll, RoleOwner)
	if err != nil {
		return OrgMember{}, err
	}
	failInvalid := func() (OrgMember, error) {
		if aerr := h.s.commitOrgDenialLocked(actionOrgMemberEnroll, actor.HumanID, RoleOwner, "", "", "", resultDenied); aerr != nil {
			return OrgMember{}, aerr
		}
		return OrgMember{}, ErrInvalid
	}
	if validateLabel(spec.Label) != nil || !validOrgOSID(spec.OSUID) || !validOrgOSID(spec.OSGID) {
		return failInvalid()
	}
	roles, err := normalizeOrgRoles(spec.Roles)
	if err != nil {
		return failInvalid()
	}
	if len(h.s.org.Members) >= MaxOrgMembers {
		return failInvalid()
	}
	// Reject OS UID/GID collisions with any active member or any agent.
	for _, existing := range h.s.org.Members {
		if existing.State == MemberStateActive && (existing.OSUID == spec.OSUID || existing.OSGID == spec.OSGID) {
			return failInvalid()
		}
	}
	for _, a := range h.s.agents {
		if (a.OSUID != 0 && a.OSUID == spec.OSUID) || (a.OSGID != 0 && a.OSGID == spec.OSGID) {
			return failInvalid()
		}
	}
	humanID, err := newID()
	if err != nil {
		return OrgMember{}, err
	}
	now := time.Now().UTC()
	rec := orgMemberRecord{
		HumanID:    humanID,
		Label:      spec.Label,
		OSUID:      spec.OSUID,
		OSGID:      spec.OSGID,
		Roles:      roles,
		State:      MemberStateActive,
		Generation: 1,
		CreatedAt:  now,
		UpdatedAt:  now,
	}
	nextOrg := cloneOrgCustody(h.s.org)
	nextOrg.Members = append(nextOrg.Members, rec)
	ev, err := nextAudit(h.s.audit, h.s.id, auditEvent{
		Action:    actionOrgMemberEnroll,
		OrgID:     h.s.org.OrgID,
		ActorID:   actor.HumanID,
		ActorRole: RoleOwner,
		TargetID:  humanID,
		Result:    resultAllowed,
	})
	if err != nil {
		return OrgMember{}, err
	}
	if err := h.s.commitBatchOrgInner([]auditEvent{ev}, h.s.creds, h.s.agents, h.s.grants, nextOrg, false, nil, nil, nil, nil, nil, false); err != nil {
		return OrgMember{}, err
	}
	return rec.public(), nil
}

// ListMembers lists all organization member records (owner only).
func (h *HumanPrincipal) ListMembers() ([]OrgMember, error) {
	if h == nil || h.s == nil {
		return nil, ErrUnauthenticated
	}
	if err := h.s.begin(); err != nil {
		return nil, err
	}
	defer h.s.end()
	actor, err := h.authorizeLocked(actionOrgMemberList, RoleOwner)
	if err != nil {
		return nil, err
	}
	ev, err := nextAudit(h.s.audit, h.s.id, auditEvent{
		Action:    actionOrgMemberList,
		OrgID:     h.s.org.OrgID,
		ActorID:   actor.HumanID,
		ActorRole: RoleOwner,
		Result:    resultAllowed,
	})
	if err != nil {
		return nil, err
	}
	if err := h.s.commitBatchOrgInner([]auditEvent{ev}, h.s.creds, h.s.agents, h.s.grants, h.s.org, false, nil, nil, nil, nil, nil, false); err != nil {
		return nil, err
	}
	out := make([]OrgMember, len(h.s.org.Members))
	for i, m := range h.s.org.Members {
		out[i] = m.public()
	}
	return out, nil
}

// SetMemberRoles replaces an active member's roles (owner only).
// Removing or demoting an owner enforces the last-owner invariant and requires
// an explicit ownerGrantsPolicy ("revoke" or "retain").
func (h *HumanPrincipal) SetMemberRoles(memberID string, roles []string, ownerGrantsPolicy string) (OrgMember, error) {
	if h == nil || h.s == nil {
		return OrgMember{}, ErrUnauthenticated
	}
	if err := h.s.begin(); err != nil {
		return OrgMember{}, err
	}
	defer h.s.end()
	actor, err := h.authorizeLocked(actionOrgMemberRoleSet, RoleOwner)
	if err != nil {
		return OrgMember{}, err
	}
	fail := func(targetID string, cause error) (OrgMember, error) {
		if aerr := h.s.commitOrgDenialLocked(actionOrgMemberRoleSet, actor.HumanID, RoleOwner, safeID(targetID), "", "", resultDenied); aerr != nil {
			return OrgMember{}, aerr
		}
		return OrgMember{}, cause
	}
	if !canonicalID(memberID) {
		return fail("", ErrInvalid)
	}
	normRoles, err := normalizeOrgRoles(roles)
	if err != nil {
		return fail(memberID, ErrInvalid)
	}
	target, idx := h.s.org.memberByID(memberID)
	if idx < 0 || target.State != MemberStateActive {
		return fail(memberID, ErrNotFound)
	}
	wasOwner := memberHasRole(target, RoleOwner)
	willBeOwner := slices.Contains(normRoles, RoleOwner)
	demotingOwner := wasOwner && !willBeOwner
	promotingToOwner := !wasOwner && willBeOwner
	if demotingOwner {
		if h.s.org.activeOwnerCount() <= 1 {
			return fail(memberID, ErrDenied)
		}
		if ownerGrantsPolicy != OwnerGrantsRevoke && ownerGrantsPolicy != OwnerGrantsRetain {
			return fail(memberID, ErrInvalid)
		}
	} else if ownerGrantsPolicy != "" {
		return fail(memberID, ErrInvalid)
	}

	now := time.Now().UTC()
	nextOrg := cloneOrgCustody(h.s.org)
	nextGrants := cloneGrants(h.s.grants)
	roleRemoved := false
	for _, oldRole := range target.Roles {
		if !slices.Contains(normRoles, oldRole) {
			roleRemoved = true
			break
		}
	}
	nextOrg.Members[idx].Roles = normRoles
	nextOrg.Members[idx].UpdatedAt = now
	if roleRemoved || demotingOwner || promotingToOwner {
		nextOrg.Members[idx].Generation++
	}
	// Promoting to owner or removing grant_manager revokes active delegations on target.
	if promotingToOwner || (memberHasRole(target, RoleGrantManager) && !slices.Contains(normRoles, RoleGrantManager)) {
		for i := range nextOrg.Delegations {
			if nextOrg.Delegations[i].MemberID == memberID && nextOrg.Delegations[i].RevokedAt == nil {
				rev := now
				nextOrg.Delegations[i].RevokedAt = &rev
			}
		}
	}
	if demotingOwner {
		applyOwnerGrantDisposition(nextGrants, memberID, actor.HumanID, ownerGrantsPolicy, now)
	}
	ev, err := nextAudit(h.s.audit, h.s.id, auditEvent{
		Action:    actionOrgMemberRoleSet,
		OrgID:     h.s.org.OrgID,
		ActorID:   actor.HumanID,
		ActorRole: RoleOwner,
		TargetID:  memberID,
		Result:    resultAllowed,
	})
	if err != nil {
		return OrgMember{}, err
	}
	if err := h.s.commitBatchOrgInner([]auditEvent{ev}, h.s.creds, h.s.agents, nextGrants, nextOrg, false, nil, nil, nil, nil, nil, false); err != nil {
		return OrgMember{}, err
	}
	return nextOrg.Members[idx].public(), nil
}

// RemoveMember offboards an active member (owner only). All delegated grants
// issued by that member fail closed immediately; removing an owner enforces
// last-owner protection and requires explicit ownerGrantsPolicy ("revoke"|"retain").
func (h *HumanPrincipal) RemoveMember(memberID, ownerGrantsPolicy string) error {
	if h == nil || h.s == nil {
		return ErrUnauthenticated
	}
	if err := h.s.begin(); err != nil {
		return err
	}
	defer h.s.end()
	actor, err := h.authorizeLocked(actionOrgMemberRemove, RoleOwner)
	if err != nil {
		return err
	}
	fail := func(targetID string, cause error) error {
		if aerr := h.s.commitOrgDenialLocked(actionOrgMemberRemove, actor.HumanID, RoleOwner, safeID(targetID), "", "", resultDenied); aerr != nil {
			return aerr
		}
		return cause
	}
	if !canonicalID(memberID) {
		return fail("", ErrInvalid)
	}
	target, idx := h.s.org.memberByID(memberID)
	if idx < 0 || target.State != MemberStateActive {
		return fail(memberID, ErrNotFound)
	}
	wasOwner := memberHasRole(target, RoleOwner)
	if wasOwner {
		if h.s.org.activeOwnerCount() <= 1 {
			return fail(memberID, ErrDenied)
		}
		if ownerGrantsPolicy != OwnerGrantsRevoke && ownerGrantsPolicy != OwnerGrantsRetain {
			return fail(memberID, ErrInvalid)
		}
	} else if ownerGrantsPolicy != "" {
		return fail(memberID, ErrInvalid)
	}
	now := time.Now().UTC()
	nextOrg := cloneOrgCustody(h.s.org)
	nextGrants := cloneGrants(h.s.grants)
	rev := now
	nextOrg.Members[idx].State = MemberStateRemoved
	nextOrg.Members[idx].Roles = nil
	nextOrg.Members[idx].Generation++
	nextOrg.Members[idx].UpdatedAt = now
	nextOrg.Members[idx].RemovedAt = &rev
	for i := range nextOrg.Delegations {
		if nextOrg.Delegations[i].MemberID == memberID && nextOrg.Delegations[i].RevokedAt == nil {
			drev := now
			nextOrg.Delegations[i].RevokedAt = &drev
		}
	}
	if wasOwner {
		applyOwnerGrantDisposition(nextGrants, memberID, actor.HumanID, ownerGrantsPolicy, now)
	}
	ev, err := nextAudit(h.s.audit, h.s.id, auditEvent{
		Action:    actionOrgMemberRemove,
		OrgID:     h.s.org.OrgID,
		ActorID:   actor.HumanID,
		ActorRole: RoleOwner,
		TargetID:  memberID,
		Result:    resultAllowed,
	})
	if err != nil {
		return err
	}
	return h.s.commitBatchOrgInner([]auditEvent{ev}, h.s.creds, h.s.agents, nextGrants, nextOrg, false, nil, nil, nil, nil, nil, false)
}

func applyOwnerGrantDisposition(grants []grantRecord, departingOwnerID, actingOwnerID, policy string, now time.Time) {
	for i := range grants {
		g := &grants[i]
		if g.RevokedAt != nil || g.Authority == nil || g.Authority.IssuerRole != RoleOwner || g.Authority.IssuerID != departingOwnerID {
			continue
		}
		if policy == OwnerGrantsRevoke {
			rev := now
			g.RevokedAt = &rev
		} else if policy == OwnerGrantsRetain {
			ret := now
			g.Authority = cloneGrantAuthority(g.Authority)
			g.Authority.RetainedByOwnerID = actingOwnerID
			g.Authority.RetainedAt = &ret
		}
	}
}

func cloneGrants(src []grantRecord) []grantRecord {
	out := make([]grantRecord, len(src))
	for i, g := range src {
		cp := g
		cp.Operations = append([]string(nil), g.Operations...)
		cp.HTTPMethods = append([]string(nil), g.HTTPMethods...)
		cp.SSHHostKey = dup(g.SSHHostKey)
		cp.RevokedAt = cloneTime(g.RevokedAt)
		cp.Authority = cloneGrantAuthority(g.Authority)
		out[i] = cp
	}
	return out
}

// CreateDelegation creates a bounded grant delegation for an active grant_manager (owner only).
func (h *HumanPrincipal) CreateDelegation(spec OrgDelegationSpec) (OrgDelegation, error) {
	if h == nil || h.s == nil {
		return OrgDelegation{}, ErrUnauthenticated
	}
	if err := h.s.begin(); err != nil {
		return OrgDelegation{}, err
	}
	defer h.s.end()
	actor, err := h.authorizeLocked(actionOrgDelegationCreate, RoleOwner)
	if err != nil {
		return OrgDelegation{}, err
	}
	fail := func(targetID string, cause error) (OrgDelegation, error) {
		if aerr := h.s.commitOrgDenialLocked(actionOrgDelegationCreate, actor.HumanID, RoleOwner, safeID(targetID), "", "", resultDenied); aerr != nil {
			return OrgDelegation{}, aerr
		}
		return OrgDelegation{}, cause
	}
	if !canonicalID(spec.MemberID) {
		return fail("", ErrInvalid)
	}
	target, idx := h.s.org.memberByID(spec.MemberID)
	if idx < 0 || !memberHasRole(target, RoleGrantManager) || memberHasRole(target, RoleOwner) {
		return fail(spec.MemberID, ErrInvalid)
	}
	if len(h.s.org.Delegations) >= MaxOrgDelegations {
		return fail(spec.MemberID, ErrInvalid)
	}
	activeCount := 0
	for _, d := range h.s.org.Delegations {
		if d.MemberID == spec.MemberID && d.RevokedAt == nil {
			activeCount++
		}
	}
	if activeCount >= MaxActiveDelegationsPerMember {
		return fail(spec.MemberID, ErrInvalid)
	}
	if len(spec.CredentialIDs) == 0 && len(spec.CredentialClasses) == 0 {
		return fail(spec.MemberID, ErrInvalid)
	}
	if len(spec.CredentialIDs) > MaxDelegationCredIDs || len(spec.AgentIDs) > MaxDelegationAgentIDs {
		return fail(spec.MemberID, ErrInvalid)
	}
	var credIDs []string
	if len(spec.CredentialIDs) > 0 {
		credIDs = append([]string(nil), spec.CredentialIDs...)
		slices.Sort(credIDs)
		credIDs = slices.Compact(credIDs)
		for _, cid := range credIDs {
			if !canonicalID(cid) {
				return fail(spec.MemberID, ErrInvalid)
			}
			if _, ok := h.s.credByID(cid); !ok {
				return fail(spec.MemberID, ErrNotFound)
			}
		}
	}
	var credClasses []string
	if len(spec.CredentialClasses) > 0 {
		credClasses = append([]string(nil), spec.CredentialClasses...)
		slices.Sort(credClasses)
		credClasses = slices.Compact(credClasses)
		for _, cls := range credClasses {
			if validateType(cls) != nil {
				return fail(spec.MemberID, ErrInvalid)
			}
		}
	}
	ops, _, err := normalizeOps(spec.Operations)
	if err != nil || (slices.Contains(ops, OpBrowserFormLogin) || slices.Contains(ops, OpBrowserRead)) {
		return fail(spec.MemberID, ErrInvalid)
	}
	var agentIDs []string
	if len(spec.AgentIDs) > 0 {
		agentIDs = append([]string(nil), spec.AgentIDs...)
		slices.Sort(agentIDs)
		agentIDs = slices.Compact(agentIDs)
		for _, aid := range agentIDs {
			if !canonicalID(aid) || !h.s.agentExists(aid) {
				return fail(spec.MemberID, ErrAgentNotFound)
			}
		}
	}
	if spec.MaxGrantTTL < MinDelegationGrantTTL || spec.MaxGrantTTL > MaxDelegationGrantTTL || spec.MaxGrantTTL%time.Second != 0 {
		return fail(spec.MemberID, ErrInvalid)
	}
	now, err := h.s.evaluationTime()
	if err != nil {
		return OrgDelegation{}, err
	}
	exp, err := requireTime(spec.ExpiresAt)
	if err != nil || !exp.After(now) {
		return fail(spec.MemberID, ErrInvalid)
	}
	id, err := newID()
	if err != nil {
		return OrgDelegation{}, err
	}
	rec := orgDelegationRecord{
		ID:                id,
		MemberID:          target.HumanID,
		MemberGen:         target.Generation,
		GrantedByID:       actor.HumanID,
		GrantedByGen:      actor.Generation,
		CredentialIDs:     credIDs,
		CredentialClasses: credClasses,
		Operations:        ops,
		AgentIDs:          agentIDs,
		MaxGrantTTLSec:    int64(spec.MaxGrantTTL / time.Second),
		ExpiresAt:         exp,
		Generation:        1,
		CreatedAt:         now,
	}
	nextOrg := cloneOrgCustody(h.s.org)
	nextOrg.Delegations = append(nextOrg.Delegations, rec)
	ev, err := nextAudit(h.s.audit, h.s.id, auditEvent{
		Action:       actionOrgDelegationCreate,
		OrgID:        h.s.org.OrgID,
		ActorID:      actor.HumanID,
		ActorRole:    RoleOwner,
		TargetID:     target.HumanID,
		DelegationID: id,
		Operation:    strings.Join(ops, ","),
		Result:       resultAllowed,
	})
	if err != nil {
		return OrgDelegation{}, err
	}
	if err := h.s.commitBatchOrgInner([]auditEvent{ev}, h.s.creds, h.s.agents, h.s.grants, nextOrg, false, nil, nil, nil, nil, nil, false); err != nil {
		return OrgDelegation{}, err
	}
	return rec.public(nextOrg, now), nil
}

// ListDelegations returns delegations visible to the caller (owner: all or
// filtered by memberID; grant_manager: own delegations only).
func (h *HumanPrincipal) ListDelegations(memberID string) ([]OrgDelegation, error) {
	if h == nil || h.s == nil {
		return nil, ErrUnauthenticated
	}
	if err := h.s.begin(); err != nil {
		return nil, err
	}
	defer h.s.end()
	actor, err := h.authorizeLocked(actionOrgDelegationList, RoleOwner, RoleGrantManager)
	if err != nil {
		return nil, err
	}
	isOwner := memberHasRole(actor, RoleOwner)
	if !isOwner {
		if memberID != "" && memberID != actor.HumanID {
			if aerr := h.s.commitOrgDenialLocked(actionOrgDelegationList, actor.HumanID, memberAuditRole(actor), safeID(memberID), "", "", resultDeniedRole); aerr != nil {
				return nil, aerr
			}
			return nil, ErrDeniedRole
		}
		memberID = actor.HumanID
	} else if memberID != "" && !canonicalID(memberID) {
		if aerr := h.s.commitOrgDenialLocked(actionOrgDelegationList, actor.HumanID, RoleOwner, "", "", "", resultDenied); aerr != nil {
			return nil, aerr
		}
		return nil, ErrInvalid
	}
	now, err := h.s.evaluationTime()
	if err != nil {
		return nil, err
	}
	ev, err := nextAudit(h.s.audit, h.s.id, auditEvent{
		Action:    actionOrgDelegationList,
		OrgID:     h.s.org.OrgID,
		ActorID:   actor.HumanID,
		ActorRole: memberAuditRole(actor),
		TargetID:  memberID,
		Result:    resultAllowed,
	})
	if err != nil {
		return nil, err
	}
	if err := h.s.commitBatchOrgInner([]auditEvent{ev}, h.s.creds, h.s.agents, h.s.grants, h.s.org, false, nil, nil, nil, nil, nil, false); err != nil {
		return nil, err
	}
	var out []OrgDelegation
	for _, d := range h.s.org.Delegations {
		if memberID != "" && d.MemberID != memberID {
			continue
		}
		out = append(out, d.public(h.s.org, now))
	}
	return out, nil
}

// RevokeDelegation revokes a delegation immediately (owner only). All grants
// issued under that delegation fail closed on the next agent call.
func (h *HumanPrincipal) RevokeDelegation(delegationID string) error {
	if h == nil || h.s == nil {
		return ErrUnauthenticated
	}
	if err := h.s.begin(); err != nil {
		return err
	}
	defer h.s.end()
	actor, err := h.authorizeLocked(actionOrgDelegationRevoke, RoleOwner)
	if err != nil {
		return err
	}
	if !canonicalID(delegationID) {
		if aerr := h.s.commitOrgDenialLocked(actionOrgDelegationRevoke, actor.HumanID, RoleOwner, "", "", "", resultDenied); aerr != nil {
			return aerr
		}
		return ErrInvalid
	}
	d, idx := h.s.org.delegationByID(delegationID)
	if idx < 0 {
		if aerr := h.s.commitOrgDenialLocked(actionOrgDelegationRevoke, actor.HumanID, RoleOwner, "", "", delegationID, resultDenied); aerr != nil {
			return aerr
		}
		return ErrNotFound
	}
	if d.RevokedAt != nil {
		return nil
	}
	now := time.Now().UTC()
	nextOrg := cloneOrgCustody(h.s.org)
	rev := now
	nextOrg.Delegations[idx].RevokedAt = &rev
	nextOrg.Delegations[idx].Generation++
	ev, err := nextAudit(h.s.audit, h.s.id, auditEvent{
		Action:       actionOrgDelegationRevoke,
		OrgID:        h.s.org.OrgID,
		ActorID:      actor.HumanID,
		ActorRole:    RoleOwner,
		TargetID:     d.MemberID,
		DelegationID: delegationID,
		Result:       resultAllowed,
	})
	if err != nil {
		return err
	}
	return h.s.commitBatchOrgInner([]auditEvent{ev}, h.s.creds, h.s.agents, h.s.grants, nextOrg, false, nil, nil, nil, nil, nil, false)
}

func (s *Session) withActor(actor orgMemberRecord, role, targetID, delegationID string, fn func() error) error {
	prev := s.currentActor
	s.currentActor = &activeHumanActor{
		humanID:      actor.HumanID,
		generation:   actor.Generation,
		role:         role,
		targetID:     targetID,
		delegationID: delegationID,
	}
	defer func() { s.currentActor = prev }()
	return fn()
}

// recheckRotationHumanAuthorityLocked verifies the exact actor snapshot after
// provider I/O releases Session.mu. Do not rebind a removed/re-enrolled UID
// or inherit a newly assigned role; the caller must start a fresh operation.
func (s *Session) recheckRotationHumanAuthorityLocked(credID string) error {
	if s.org == nil {
		return nil
	}
	a := s.currentActor
	if a == nil {
		return ErrDenied
	}
	member, idx := s.org.memberByID(a.humanID)
	var cause error
	var result, role string
	switch {
	case idx < 0 || member.State != MemberStateActive:
		cause, result, role = ErrDeniedMember, resultDeniedMember, actorRoleNone
	case !memberHasRole(member, a.role):
		cause, result, role = ErrDeniedRole, resultDeniedRole, memberAuditRole(member)
	case member.Generation != a.generation:
		cause, result, role = ErrDeniedAuthority, resultDeniedAuthority, memberAuditRole(member)
	default:
		return nil
	}
	if err := s.commitOrgDenialLocked(actionRotate, a.humanID, role, "", safeID(credID), "", result); err != nil {
		return err
	}
	return cause
}

// --- Credential operations on HumanPrincipal ---

func (h *HumanPrincipal) PutCredential(label, typ string, secret []byte, opt PutOptions) (Credential, error) {
	if h == nil || h.s == nil {
		return Credential{}, ErrUnauthenticated
	}
	if err := h.s.begin(); err != nil {
		return Credential{}, err
	}
	defer h.s.end()
	actor, err := h.authorizeLocked(actionPut, RoleOwner, RoleCredentialManager)
	if err != nil {
		return Credential{}, err
	}
	role := RoleCredentialManager
	if memberHasRole(actor, RoleOwner) {
		role = RoleOwner
	}
	var out Credential
	err = h.s.withActor(actor, role, "", "", func() error {
		var cerr error
		out, cerr = h.s.putLocked(label, typ, secret, opt)
		return cerr
	})
	return out, err
}

func (h *HumanPrincipal) GetCredential(id string) (Credential, error) {
	if h == nil || h.s == nil {
		return Credential{}, ErrUnauthenticated
	}
	if err := h.s.begin(); err != nil {
		return Credential{}, err
	}
	defer h.s.end()
	actor, err := h.authorizeLocked(actionGet, RoleOwner)
	if err != nil {
		return Credential{}, err
	}
	var out Credential
	err = h.s.withActor(actor, RoleOwner, "", "", func() error {
		var cerr error
		out, cerr = h.s.getLocked(id)
		return cerr
	})
	return out, err
}

func (h *HumanPrincipal) ListCredentials() ([]Credential, error) {
	if h == nil || h.s == nil {
		return nil, ErrUnauthenticated
	}
	if err := h.s.begin(); err != nil {
		return nil, err
	}
	defer h.s.end()
	actor, err := h.authorizeLocked(actionList, RoleOwner, RoleCredentialManager, RoleGrantManager)
	if err != nil {
		return nil, err
	}
	full := memberHasRole(actor, RoleOwner) || memberHasRole(actor, RoleCredentialManager)
	role := memberAuditRole(actor)
	if memberHasRole(actor, RoleOwner) {
		role = RoleOwner
	} else if memberHasRole(actor, RoleCredentialManager) {
		role = RoleCredentialManager
	}
	now, err := h.s.evaluationTime()
	if err != nil {
		return nil, err
	}
	ev, err := nextAudit(h.s.audit, h.s.id, auditEvent{
		Action:    actionList,
		OrgID:     h.s.org.OrgID,
		ActorID:   actor.HumanID,
		ActorRole: role,
		Result:    resultAllowed,
	})
	if err != nil {
		return nil, err
	}
	if err := h.s.commitBatchOrgInner([]auditEvent{ev}, h.s.creds, h.s.agents, h.s.grants, h.s.org, false, nil, nil, nil, nil, nil, false); err != nil {
		return nil, err
	}
	var out []Credential
	for _, c := range h.s.creds {
		if !full && !h.s.credInGrantManagerScopeLocked(actor, c, now) {
			continue
		}
		out = append(out, c.public())
	}
	return out, nil
}

func (s *Session) credInGrantManagerScopeLocked(actor orgMemberRecord, c credential, now time.Time) bool {
	for _, d := range s.org.Delegations {
		if d.MemberID != actor.HumanID || !delegationActive(s.org, d, now) {
			continue
		}
		if slices.Contains(d.CredentialIDs, c.ID) || slices.Contains(d.CredentialClasses, c.Type) {
			return true
		}
	}
	return false
}

func (h *HumanPrincipal) ReplaceCredential(id string, secret []byte, opt LifecycleOptions) (Credential, error) {
	if h == nil || h.s == nil {
		return Credential{}, ErrUnauthenticated
	}
	if err := h.s.begin(); err != nil {
		return Credential{}, err
	}
	defer h.s.end()
	actor, err := h.authorizeLocked(actionReplace, RoleOwner, RoleCredentialManager)
	if err != nil {
		return Credential{}, err
	}
	role := RoleCredentialManager
	if memberHasRole(actor, RoleOwner) {
		role = RoleOwner
	}
	var out Credential
	err = h.s.withActor(actor, role, "", "", func() error {
		var cerr error
		out, cerr = h.s.replaceLocked(id, secret, opt)
		return cerr
	})
	return out, err
}

func (h *HumanPrincipal) SetCredentialLifecycle(id string, opt LifecycleOptions) (Credential, error) {
	if h == nil || h.s == nil {
		return Credential{}, ErrUnauthenticated
	}
	if err := h.s.begin(); err != nil {
		return Credential{}, err
	}
	defer h.s.end()
	actor, err := h.authorizeLocked(actionLifecycle, RoleOwner, RoleCredentialManager)
	if err != nil {
		return Credential{}, err
	}
	role := RoleCredentialManager
	if memberHasRole(actor, RoleOwner) {
		role = RoleOwner
	}
	var out Credential
	err = h.s.withActor(actor, role, "", "", func() error {
		var cerr error
		out, cerr = h.s.setLifecycleLocked(id, opt)
		return cerr
	})
	return out, err
}

func (h *HumanPrincipal) RotateCredential(ctx context.Context, credID string, provider RotationProvider, opt RotateOptions) (RotationResult, error) {
	if h == nil || h.s == nil {
		return RotationResult{}, ErrUnauthenticated
	}
	if err := h.s.begin(); err != nil {
		return RotationResult{}, err
	}
	defer h.s.end()
	actor, err := h.authorizeLocked(actionRotate, RoleOwner, RoleCredentialManager)
	if err != nil {
		return RotationResult{}, err
	}
	role := RoleCredentialManager
	if memberHasRole(actor, RoleOwner) {
		role = RoleOwner
	}
	var out RotationResult
	err = h.s.withActor(actor, role, "", "", func() error {
		var cerr error
		out, cerr = h.s.rotateCredentialLocked(ctx, credID, provider, opt)
		return cerr
	})
	return out, err
}

func (h *HumanPrincipal) AbortRotation(ctx context.Context, credID string, provider RotationProvider) (RotationResult, error) {
	if h == nil || h.s == nil {
		return RotationResult{}, ErrUnauthenticated
	}
	if err := h.s.begin(); err != nil {
		return RotationResult{}, err
	}
	defer h.s.end()
	actor, err := h.authorizeLocked(actionRotate, RoleOwner, RoleCredentialManager)
	if err != nil {
		return RotationResult{}, err
	}
	role := RoleCredentialManager
	if memberHasRole(actor, RoleOwner) {
		role = RoleOwner
	}
	var out RotationResult
	err = h.s.withActor(actor, role, "", "", func() error {
		var cerr error
		out, cerr = h.s.abortRotationLocked(ctx, credID, provider)
		return cerr
	})
	return out, err
}

func (h *HumanPrincipal) AbandonRotation(credID string) (RotationResult, error) {
	if h == nil || h.s == nil {
		return RotationResult{}, ErrUnauthenticated
	}
	if err := h.s.begin(); err != nil {
		return RotationResult{}, err
	}
	defer h.s.end()
	actor, err := h.authorizeLocked(actionRotate, RoleOwner, RoleCredentialManager)
	if err != nil {
		return RotationResult{}, err
	}
	role := RoleCredentialManager
	if memberHasRole(actor, RoleOwner) {
		role = RoleOwner
	}
	var out RotationResult
	err = h.s.withActor(actor, role, "", "", func() error {
		var cerr error
		out, cerr = h.s.abandonRotationLocked(credID)
		return cerr
	})
	return out, err
}

func (h *HumanPrincipal) RotationStatus(credID string) (RotationInfo, error) {
	if h == nil || h.s == nil {
		return RotationInfo{}, ErrUnauthenticated
	}
	if err := h.s.begin(); err != nil {
		return RotationInfo{}, err
	}
	defer h.s.end()
	actor, err := h.authorizeLocked(actionRotate, RoleOwner, RoleCredentialManager)
	if err != nil {
		return RotationInfo{}, err
	}
	role := RoleCredentialManager
	if memberHasRole(actor, RoleOwner) {
		role = RoleOwner
	}
	var out RotationInfo
	err = h.s.withActor(actor, role, "", "", func() error {
		var cerr error
		out, cerr = h.s.rotationStatusLocked(credID)
		return cerr
	})
	return out, err
}

func (h *HumanPrincipal) Health(id string) (Health, error) {
	if h == nil || h.s == nil {
		return Health{}, ErrUnauthenticated
	}
	if err := h.s.begin(); err != nil {
		return Health{}, err
	}
	defer h.s.end()
	actor, err := h.authorizeLocked(actionHealthGet, RoleOwner, RoleCredentialManager)
	if err != nil {
		return Health{}, err
	}
	role := RoleCredentialManager
	if memberHasRole(actor, RoleOwner) {
		role = RoleOwner
	}
	var out Health
	err = h.s.withActor(actor, role, "", "", func() error {
		var cerr error
		out, cerr = h.s.healthLocked(id)
		return cerr
	})
	return out, err
}

func (h *HumanPrincipal) ListHealth() ([]Health, HealthPolicy, error) {
	if h == nil || h.s == nil {
		return nil, HealthPolicy{}, ErrUnauthenticated
	}
	if err := h.s.begin(); err != nil {
		return nil, HealthPolicy{}, err
	}
	defer h.s.end()
	actor, err := h.authorizeLocked(actionHealthList, RoleOwner, RoleCredentialManager)
	if err != nil {
		return nil, HealthPolicy{}, err
	}
	role := RoleCredentialManager
	if memberHasRole(actor, RoleOwner) {
		role = RoleOwner
	}
	var out []Health
	var pol HealthPolicy
	err = h.s.withActor(actor, role, "", "", func() error {
		var cerr error
		out, pol, cerr = h.s.listHealthLocked()
		return cerr
	})
	return out, pol, err
}

func (h *HumanPrincipal) RefreshHealth(id string) error {
	if h == nil || h.s == nil {
		return ErrUnauthenticated
	}
	if err := h.s.begin(); err != nil {
		return err
	}
	defer h.s.end()
	actor, err := h.authorizeLocked(actionRefresh, RoleOwner, RoleCredentialManager)
	if err != nil {
		return err
	}
	role := RoleCredentialManager
	if memberHasRole(actor, RoleOwner) {
		role = RoleOwner
	}
	return h.s.withActor(actor, role, "", "", func() error {
		return h.s.refreshHealthLocked(id)
	})
}

func (h *HumanPrincipal) SetHealthPolicy(p HealthPolicy) error {
	if h == nil || h.s == nil {
		return ErrUnauthenticated
	}
	if err := h.s.begin(); err != nil {
		return err
	}
	defer h.s.end()
	actor, err := h.authorizeLocked(actionHealthPolicy, RoleOwner)
	if err != nil {
		return err
	}
	return h.s.withActor(actor, RoleOwner, "", "", func() error {
		return h.s.setHealthPolicyLocked(p)
	})
}

// --- Agent & Token custody on HumanPrincipal ---

func (h *HumanPrincipal) CreateAgent(label string, osUID, osGID uint32) (Agent, error) {
	if h == nil || h.s == nil {
		return Agent{}, ErrUnauthenticated
	}
	if err := h.s.begin(); err != nil {
		return Agent{}, err
	}
	defer h.s.end()
	actor, err := h.authorizeLocked(actionAgentCreate, RoleOwner)
	if err != nil {
		return Agent{}, err
	}
	fail := func(cause error) (Agent, error) {
		if aerr := h.s.commitOrgDenialLocked(actionAgentCreate, actor.HumanID, RoleOwner, "", "", "", resultDenied); aerr != nil {
			return Agent{}, aerr
		}
		return Agent{}, cause
	}
	if validateLabel(label) != nil {
		return fail(ErrInvalid)
	}
	if osUID != 0 || osGID != 0 {
		if !validOrgOSID(osUID) || !validOrgOSID(osGID) {
			return fail(ErrInvalid)
		}
		for _, m := range h.s.org.Members {
			if m.State == MemberStateActive && (m.OSUID == osUID || m.OSGID == osGID) {
				return fail(ErrInvalid)
			}
		}
		for _, a := range h.s.agents {
			if (a.OSUID != 0 && a.OSUID == osUID) || (a.OSGID != 0 && a.OSGID == osGID) {
				return fail(ErrInvalid)
			}
		}
	}
	id, err := newID()
	if err != nil {
		return Agent{}, err
	}
	token, err := randBytes(AgentTokenLen)
	if err != nil {
		return Agent{}, err
	}
	digest := sha256.Sum256(token)
	rec := agentRecord{
		ID:        id,
		Label:     label,
		Kind:      principalAgent,
		CreatedAt: time.Now().UTC(),
		State:     agentStateActive,
		TokenHash: digest[:],
		TokenGen:  1,
		OSUID:     osUID,
		OSGID:     osGID,
	}
	next := append(append([]agentRecord(nil), h.s.agents...), rec)
	ev, err := nextAudit(h.s.audit, h.s.id, auditEvent{
		Action:    actionAgentCreate,
		OrgID:     h.s.org.OrgID,
		ActorID:   actor.HumanID,
		ActorRole: RoleOwner,
		AgentID:   rec.ID,
		Result:    resultAllowed,
	})
	if err != nil {
		wipe(token)
		return Agent{}, err
	}
	if err := h.s.commitBatchOrgInner([]auditEvent{ev}, h.s.creds, next, h.s.grants, h.s.org, false, nil, nil, nil, nil, nil, false); err != nil {
		wipe(token)
		return Agent{}, err
	}
	out := rec.public()
	out.Token = token
	return out, nil
}

func (h *HumanPrincipal) ListAgents() ([]Agent, error) {
	if h == nil || h.s == nil {
		return nil, ErrUnauthenticated
	}
	if err := h.s.begin(); err != nil {
		return nil, err
	}
	defer h.s.end()
	actor, err := h.authorizeLocked(actionOrgAgentList, RoleOwner, RoleGrantManager)
	if err != nil {
		return nil, err
	}
	isOwner := memberHasRole(actor, RoleOwner)
	now, err := h.s.evaluationTime()
	if err != nil {
		return nil, err
	}
	ev, err := nextAudit(h.s.audit, h.s.id, auditEvent{
		Action:    actionOrgAgentList,
		OrgID:     h.s.org.OrgID,
		ActorID:   actor.HumanID,
		ActorRole: memberAuditRole(actor),
		Result:    resultAllowed,
	})
	if err != nil {
		return nil, err
	}
	if err := h.s.commitBatchOrgInner([]auditEvent{ev}, h.s.creds, h.s.agents, h.s.grants, h.s.org, false, nil, nil, nil, nil, nil, false); err != nil {
		return nil, err
	}
	var out []Agent
	for _, a := range h.s.agents {
		if !isOwner && !h.s.agentInGrantManagerScopeLocked(actor, a.ID, now) {
			continue
		}
		out = append(out, a.public())
	}
	return out, nil
}

func (s *Session) agentInGrantManagerScopeLocked(actor orgMemberRecord, agentID string, now time.Time) bool {
	for _, d := range s.org.Delegations {
		if d.MemberID != actor.HumanID || !delegationActive(s.org, d, now) {
			continue
		}
		if len(d.AgentIDs) == 0 || slices.Contains(d.AgentIDs, agentID) {
			return true
		}
	}
	return false
}

func (h *HumanPrincipal) IssueAgentToken(agentID string) (Agent, error) {
	if h == nil || h.s == nil {
		return Agent{}, ErrUnauthenticated
	}
	if err := h.s.begin(); err != nil {
		return Agent{}, err
	}
	defer h.s.end()
	actor, err := h.authorizeLocked(actionAgentTokenIssue, RoleOwner)
	if err != nil {
		return Agent{}, err
	}
	var out Agent
	err = h.s.withActor(actor, RoleOwner, "", "", func() error {
		var cerr error
		out, cerr = h.s.mintAgentTokenLocked(actionAgentTokenIssue, agentID)
		return cerr
	})
	return out, err
}

func (h *HumanPrincipal) RotateAgentToken(agentID string) (Agent, error) {
	if h == nil || h.s == nil {
		return Agent{}, ErrUnauthenticated
	}
	if err := h.s.begin(); err != nil {
		return Agent{}, err
	}
	defer h.s.end()
	actor, err := h.authorizeLocked(actionAgentTokenRotate, RoleOwner)
	if err != nil {
		return Agent{}, err
	}
	var out Agent
	err = h.s.withActor(actor, RoleOwner, "", "", func() error {
		var cerr error
		out, cerr = h.s.mintAgentTokenLocked(actionAgentTokenRotate, agentID)
		return cerr
	})
	return out, err
}

func (h *HumanPrincipal) RevokeAgentToken(agentID string) error {
	if h == nil || h.s == nil {
		return ErrUnauthenticated
	}
	if err := h.s.begin(); err != nil {
		return err
	}
	defer h.s.end()
	actor, err := h.authorizeLocked(actionAgentTokenRevoke, RoleOwner)
	if err != nil {
		return err
	}
	return h.s.withActor(actor, RoleOwner, "", "", func() error {
		return h.s.revokeAgentTokenLocked(agentID)
	})
}

// --- Grants on HumanPrincipal ---

func (h *HumanPrincipal) IssueGrant(spec GrantSpec, delegationID string) (Grant, error) {
	if h == nil || h.s == nil {
		return Grant{}, ErrUnauthenticated
	}
	if err := h.s.begin(); err != nil {
		return Grant{}, err
	}
	defer h.s.end()
	actor, err := h.authorizeLocked(actionGrantCreate, RoleOwner, RoleGrantManager)
	if err != nil {
		return Grant{}, err
	}
	isOwner := memberHasRole(actor, RoleOwner)
	var auth *grantAuthority
	var auditRole, auditDelegID string
	if isOwner {
		if delegationID != "" {
			if aerr := h.s.commitOrgDenialLocked(actionGrantCreate, actor.HumanID, RoleOwner, "", "", "", resultDenied); aerr != nil {
				return Grant{}, aerr
			}
			return Grant{}, ErrInvalid
		}
		auditRole = RoleOwner
		auth = &grantAuthority{
			IssuerID:   actor.HumanID,
			IssuerGen:  actor.Generation,
			IssuerRole: RoleOwner,
		}
	} else {
		auditRole = RoleGrantManager
		now, err := h.s.evaluationTime()
		if err != nil {
			return Grant{}, err
		}
		d, err := h.s.selectDelegationLocked(actor, spec, delegationID, now)
		if err != nil {
			if aerr := h.s.commitOrgDenialLocked(actionGrantCreate, actor.HumanID, RoleGrantManager, "", safeID(spec.CredentialID), safeID(delegationID), resultDeniedDelegation); aerr != nil {
				return Grant{}, aerr
			}
			return Grant{}, ErrDeniedDelegation
		}
		auditDelegID = d.ID
		auth = &grantAuthority{
			IssuerID:      actor.HumanID,
			IssuerGen:     actor.Generation,
			IssuerRole:    RoleGrantManager,
			DelegationID:  d.ID,
			DelegationGen: d.Generation,
		}
	}
	var out Grant
	err = h.s.withActor(actor, auditRole, "", auditDelegID, func() error {
		var gerr error
		out, gerr = h.s.issueGrantLocked(spec, auth)
		return gerr
	})
	return out, err
}

func (s *Session) selectDelegationLocked(actor orgMemberRecord, spec GrantSpec, wantedID string, now time.Time) (orgDelegationRecord, error) {
	ops, _, err := normalizeOps(spec.Operations)
	if err != nil {
		return orgDelegationRecord{}, ErrDeniedDelegation
	}
	exp, err := requireTime(spec.ExpiresAt)
	if err != nil || !exp.After(now) {
		return orgDelegationRecord{}, ErrDeniedDelegation
	}
	var credType string
	if spec.CredentialID != "" {
		_, typ, ok := s.lookupCred(spec.CredentialID)
		if !ok {
			return orgDelegationRecord{}, ErrDeniedDelegation
		}
		credType = typ
	}
	var best *orgDelegationRecord
	for i := range s.org.Delegations {
		d := s.org.Delegations[i]
		if d.MemberID != actor.HumanID || !delegationActive(s.org, d, now) {
			continue
		}
		if wantedID != "" && d.ID != wantedID {
			continue
		}
		if !delegationCoversSpec(d, spec, credType, ops, now, exp) {
			continue
		}
		if best == nil || d.ID < best.ID {
			cp := d
			best = &cp
		}
	}
	if best == nil {
		return orgDelegationRecord{}, ErrDeniedDelegation
	}
	return *best, nil
}

func delegationCoversSpec(d orgDelegationRecord, spec GrantSpec, credType string, ops []string, now, exp time.Time) bool {
	if spec.CredentialID != "" {
		if !slices.Contains(d.CredentialIDs, spec.CredentialID) && !slices.Contains(d.CredentialClasses, credType) {
			return false
		}
	} else if spec.CredentialClass != "" {
		if !slices.Contains(d.CredentialClasses, spec.CredentialClass) {
			return false
		}
	} else {
		return false
	}
	for _, op := range ops {
		if !slices.Contains(d.Operations, op) {
			return false
		}
	}
	if len(d.AgentIDs) > 0 && !slices.Contains(d.AgentIDs, spec.AgentID) {
		return false
	}
	maxExp := now.Add(time.Duration(d.MaxGrantTTLSec) * time.Second)
	if exp.After(maxExp) || exp.After(d.ExpiresAt) {
		return false
	}
	return true
}

func (h *HumanPrincipal) ListGrants(agentID string) ([]Grant, error) {
	if h == nil || h.s == nil {
		return nil, ErrUnauthenticated
	}
	if err := h.s.begin(); err != nil {
		return nil, err
	}
	defer h.s.end()
	actor, err := h.authorizeLocked(actionOrgGrantList, RoleOwner, RoleGrantManager)
	if err != nil {
		return nil, err
	}
	if agentID != "" && !canonicalID(agentID) {
		if aerr := h.s.commitOrgDenialLocked(actionOrgGrantList, actor.HumanID, memberAuditRole(actor), "", "", "", resultDenied); aerr != nil {
			return nil, aerr
		}
		return nil, ErrInvalid
	}
	isOwner := memberHasRole(actor, RoleOwner)
	now, err := h.s.evaluationTime()
	if err != nil {
		return nil, err
	}
	ev, err := nextAudit(h.s.audit, h.s.id, auditEvent{
		Action:    actionOrgGrantList,
		OrgID:     h.s.org.OrgID,
		ActorID:   actor.HumanID,
		ActorRole: memberAuditRole(actor),
		AgentID:   agentID,
		Result:    resultAllowed,
	})
	if err != nil {
		return nil, err
	}
	if err := h.s.commitBatchOrgInner([]auditEvent{ev}, h.s.creds, h.s.agents, h.s.grants, h.s.org, false, nil, nil, nil, nil, nil, false); err != nil {
		return nil, err
	}
	var out []Grant
	for _, g := range h.s.grants {
		if agentID != "" && g.AgentID != agentID {
			continue
		}
		if !isOwner && !h.s.grantInGrantManagerScopeLocked(actor, g, now) {
			continue
		}
		out = append(out, g.public())
	}
	return out, nil
}

func (s *Session) grantInGrantManagerScopeLocked(actor orgMemberRecord, g grantRecord, now time.Time) bool {
	var credType string
	if g.CredentialID != "" {
		_, credType, _ = s.lookupCred(g.CredentialID)
	}
	for _, d := range s.org.Delegations {
		if d.MemberID != actor.HumanID || !delegationActive(s.org, d, now) {
			continue
		}
		credOK := (g.CredentialID != "" && (slices.Contains(d.CredentialIDs, g.CredentialID) || slices.Contains(d.CredentialClasses, credType))) ||
			(g.CredentialClass != "" && slices.Contains(d.CredentialClasses, g.CredentialClass))
		if !credOK {
			continue
		}
		opsOK := true
		for _, op := range g.Operations {
			if !slices.Contains(d.Operations, op) {
				opsOK = false
				break
			}
		}
		if !opsOK {
			continue
		}
		if len(d.AgentIDs) > 0 && !slices.Contains(d.AgentIDs, g.AgentID) {
			continue
		}
		return true
	}
	return false
}

func (h *HumanPrincipal) RevokeGrant(grantID string) error {
	if h == nil || h.s == nil {
		return ErrUnauthenticated
	}
	if err := h.s.begin(); err != nil {
		return err
	}
	defer h.s.end()
	actor, err := h.authorizeLocked(actionGrantRevoke, RoleOwner, RoleGrantManager)
	if err != nil {
		return err
	}
	isOwner := memberHasRole(actor, RoleOwner)
	auditRole := RoleGrantManager
	if isOwner {
		auditRole = RoleOwner
	}
	if !isOwner {
		if !canonicalID(grantID) {
			if aerr := h.s.commitOrgDenialLocked(actionGrantRevoke, actor.HumanID, RoleGrantManager, "", "", "", resultDenied); aerr != nil {
				return aerr
			}
			return ErrInvalid
		}
		g, ok := h.s.grantByID(grantID)
		if !ok {
			if aerr := h.s.commitOrgDenialLocked(actionGrantRevoke, actor.HumanID, RoleGrantManager, "", "", "", resultDenied); aerr != nil {
				return aerr
			}
			return ErrGrantNotFound
		}
		now, err := h.s.evaluationTime()
		if err != nil {
			return err
		}
		// Grant managers can ONLY revoke non-owner grants inside their active delegation scope.
		if g.Authority == nil || g.Authority.IssuerRole != RoleGrantManager || !h.s.grantInGrantManagerScopeLocked(actor, g, now) {
			if aerr := h.s.commitOrgDenialLocked(actionGrantRevoke, actor.HumanID, RoleGrantManager, "", "", "", resultDeniedDelegation); aerr != nil {
				return aerr
			}
			return ErrDeniedDelegation
		}
	}
	return h.s.withActor(actor, auditRole, "", "", func() error {
		return h.s.revokeGrantLocked(grantID)
	})
}

// --- Audit & Backup on HumanPrincipal ---

func (h *HumanPrincipal) AuditHistory(f AuditFilter) ([]AuditRecord, error) {
	if h == nil || h.s == nil {
		return nil, ErrUnauthenticated
	}
	if err := h.s.begin(); err != nil {
		return nil, err
	}
	defer h.s.end()
	if _, err := h.authorizeLocked(actionOrgAuditList, RoleOwner, RoleAuditor); err != nil {
		return nil, err
	}
	return h.s.auditHistoryLocked(f)
}

func (h *HumanPrincipal) AuditBySeq(seq uint64, hash string) (AuditRecord, error) {
	if h == nil || h.s == nil {
		return AuditRecord{}, ErrUnauthenticated
	}
	if err := h.s.begin(); err != nil {
		return AuditRecord{}, err
	}
	defer h.s.end()
	if _, err := h.authorizeLocked(actionOrgAuditGet, RoleOwner, RoleAuditor); err != nil {
		return AuditRecord{}, err
	}
	return h.s.auditBySeqLocked(seq, hash)
}

func (h *HumanPrincipal) VerifyAuditInSession() (OrgAuditVerification, error) {
	if h == nil || h.s == nil {
		return OrgAuditVerification{}, ErrUnauthenticated
	}
	if err := h.s.begin(); err != nil {
		return OrgAuditVerification{}, err
	}
	defer h.s.end()
	if _, err := h.authorizeLocked(actionOrgAuditVerify, RoleOwner, RoleAuditor); err != nil {
		return OrgAuditVerification{}, err
	}
	if err := h.s.verified(); err != nil {
		return OrgAuditVerification{}, err
	}
	out := OrgAuditVerification{
		OrgID:    h.s.org.OrgID,
		VaultID:  h.s.id,
		Verified: true,
		AuditSeq: h.s.header.AuditSeq,
		AuditTip: h.s.header.AuditHead,
	}
	if h.s.base != nil {
		out.AuditBaseSeq = h.s.base.Seq
	}
	if h.s.witness != "" {
		w, err := readWitnessState(h.s.witness)
		if err != nil || !witnessHeaderMatchesIdentity(w, h.s.header) || w.Committed.Seq != h.s.header.AuditSeq || w.Committed.Hash != h.s.header.AuditHead {
			return OrgAuditVerification{}, ErrWitness
		}
		out.WitnessSeq = w.Committed.Seq
		out.WitnessHead = w.Committed.Hash
	}
	return out, nil
}

func (h *HumanPrincipal) ArchiveAudit(outPath string, keep int) (AuditArchive, error) {
	if h == nil || h.s == nil {
		return AuditArchive{}, ErrUnauthenticated
	}
	if err := h.s.begin(); err != nil {
		return AuditArchive{}, err
	}
	defer h.s.end()
	actor, err := h.authorizeLocked(actionArchive, RoleOwner)
	if err != nil {
		return AuditArchive{}, err
	}
	var out AuditArchive
	err = h.s.withActor(actor, RoleOwner, "", "", func() error {
		var cerr error
		out, cerr = h.s.archiveAuditLocked(outPath, keep)
		return cerr
	})
	return out, err
}

// Backup performs an online owner-authenticated backup of this organization's
// vault using the broker's already-held DEK and returns a tremelay-checkpoint-v2.
func (h *HumanPrincipal) Backup(artifactPath string) (Checkpoint, error) {
	if h == nil || h.s == nil {
		return Checkpoint{}, ErrUnauthenticated
	}
	if err := h.s.begin(); err != nil {
		return Checkpoint{}, err
	}
	defer h.s.end()
	actor, err := h.authorizeLocked(actionOrgBackup, RoleOwner)
	if err != nil {
		return Checkpoint{}, err
	}
	ev, err := nextAudit(h.s.audit, h.s.id, auditEvent{
		Action:    actionOrgBackup,
		OrgID:     h.s.org.OrgID,
		ActorID:   actor.HumanID,
		ActorRole: RoleOwner,
		Result:    resultAllowed,
	})
	if err != nil {
		return Checkpoint{}, err
	}
	if err := h.s.commitBatchOrgInner([]auditEvent{ev}, h.s.creds, h.s.agents, h.s.grants, h.s.org, false, nil, nil, nil, nil, nil, false); err != nil {
		return Checkpoint{}, err
	}
	return h.s.backupWithDEKLocked(artifactPath)
}

func (s *Session) backupWithDEKLocked(artifactPath string) (cp Checkpoint, err error) {
	var created string
	var ownSidecars bool
	defer func() {
		if err != nil && created != "" {
			os.Remove(created)
			if ownSidecars {
				removeSidecars(created)
			}
		}
	}()
	src, err := cleanPath(s.path, false)
	if err != nil {
		return Checkpoint{}, err
	}
	dst, err := cleanPath(artifactPath, true)
	if err != nil {
		return Checkpoint{}, err
	}
	if src == dst {
		return Checkpoint{}, ErrInvalid
	}
	if err = requireFreshSQLiteName(dst); err != nil {
		return Checkpoint{}, err
	}
	f, err := openExclusiveOwnerOnly(dst, os.O_RDWR|os.O_CREATE|os.O_EXCL)
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			return Checkpoint{}, ErrInvalid
		}
		return Checkpoint{}, ErrIO
	}
	if err = f.Close(); err != nil {
		os.Remove(dst)
		return Checkpoint{}, ErrIO
	}
	created = dst
	opened, err := snapshotDB(src, dst)
	if opened {
		ownSidecars = true
	}
	if err != nil {
		return Checkpoint{}, err
	}
	if err = os.Chmod(dst, 0o600); err != nil {
		return Checkpoint{}, ErrIO
	}
	sum, err := fileSHA256(dst)
	if err != nil {
		return Checkpoint{}, err
	}
	db, header, events, err := loadVaultRead(dst)
	if err != nil {
		return Checkpoint{}, err
	}
	defer db.Close()
	doc, _, err := openDocument(s.dek, header, events)
	if err != nil {
		return Checkpoint{}, err
	}
	wipeCredentials(doc.Credentials)
	tip := events[len(events)-1]
	again, err := fileSHA256(dst)
	if err != nil || again != sum {
		return Checkpoint{}, ErrIO
	}
	cp = Checkpoint{VaultID: header.ID, OrgID: header.OrgID, AuditSeq: tip.Seq, AuditTip: tip.Hash, Digest: sum}
	if err = cp.canonical(); err != nil {
		return Checkpoint{}, ErrCorrupt
	}
	if err = syncFile(dst); err != nil {
		return Checkpoint{}, ErrIO
	}
	if err = syncDir(dirOf(dst)); err != nil {
		return Checkpoint{}, ErrIO
	}
	created = ""
	return cp, nil
}

func dirOf(p string) string {
	i := strings.LastIndexAny(p, `/\`)
	if i <= 0 {
		return "."
	}
	return p[:i]
}
