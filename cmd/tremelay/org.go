package main

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/CharitonMedia/Tremelay/internal/vault"
)

const (
	isolatedConfigV2Version = 2
	maxIsolatedConfigV2Size = 128 * 1024
	maxIsolatedHumans       = 256

	humanSocketEnv       = "TREMELAY_HUMAN_SOCKET"
	humanProtocolHello   = "TREMELAY-HUMAN/1\n"
	maxHumanFrameBytes   = 2 * 1024 * 1024 // 2 MiB (ADR 0041 §6.3)
	humanHandshakeWait   = 10 * time.Second
	maxHumanGlobalConns  = 32
	maxHumanPerUIDConns  = 4
	humanDenialPaceLimit = 10
	humanDenialPaceWin   = 10 * time.Second
)

var (
	errOrgUnsupported       = errors.New("organizational multi-user control plane is not supported on this platform; Linux is required")
	errOrgHumanSocketNeeded = errors.New("organizational human control plane requires an explicit absolute --human-socket or TREMELAY_HUMAN_SOCKET")
	errOrgFrameInvalid      = errors.New("invalid human control-plane frame")
	errOrgLocked            = errors.New("organization broker is locked; an enrolled owner must unlock it")
)

type isolatedHumanBinding struct {
	UID    uint32 `json:"uid"`
	GID    uint32 `json:"gid"`
	Socket string `json:"socket"`
}

type isolatedOrgAgentBinding struct {
	AgentID string `json:"agent_id,omitempty"`
	UID     uint32 `json:"uid"`
	GID     uint32 `json:"gid"`
	Socket  string `json:"socket"`
}

// isolatedConfigV2 is the administrator-provisioned static mapping for a
// format_version=2 organizational isolated broker (ADR 0041 §6.1).
type isolatedConfigV2 struct {
	Version       int                       `json:"version"`
	OrgID         string                    `json:"org_id"`
	VaultID       string                    `json:"vault_id"`
	ControlSocket string                    `json:"control_socket"`
	Humans        []isolatedHumanBinding    `json:"humans"`
	Agents        []isolatedOrgAgentBinding `json:"agents,omitempty"`
}

// decodeIsolatedConfigV2 strictly validates an organizational isolated broker
// configuration (version 2). Unknown fields, trailing tokens, root/invalid IDs,
// and any UID, GID, socket, or parent-directory collision across humans,
// agents, and control fail closed.
func decodeIsolatedConfigV2(raw []byte) (isolatedConfigV2, error) {
	if len(raw) == 0 || len(raw) > maxIsolatedConfigV2Size {
		return isolatedConfigV2{}, errIsolatedConfig
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var cfg isolatedConfigV2
	if err := dec.Decode(&cfg); err != nil {
		return isolatedConfigV2{}, errIsolatedConfig
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return isolatedConfigV2{}, errIsolatedConfig
	}
	if cfg.Version != isolatedConfigV2Version {
		return isolatedConfigV2{}, errIsolatedConfig
	}
	if !validIsolatedAgentID(cfg.OrgID) || !validIsolatedAgentID(cfg.VaultID) {
		return isolatedConfigV2{}, errIsolatedConfig
	}
	if !validIsolatedAbsPath(cfg.ControlSocket) {
		return isolatedConfigV2{}, errIsolatedConfig
	}
	if len(cfg.Humans) == 0 || len(cfg.Humans) > maxIsolatedHumans {
		return isolatedConfigV2{}, errIsolatedConfig
	}
	if len(cfg.Agents) > maxIsolatedAgents {
		return isolatedConfigV2{}, errIsolatedConfig
	}
	controlDir := filepath.ToSlash(filepath.Dir(cfg.ControlSocket))
	seenUIDs := make(map[uint32]struct{}, len(cfg.Humans)+len(cfg.Agents))
	seenGIDs := make(map[uint32]struct{}, len(cfg.Humans)+len(cfg.Agents))
	seenAgents := make(map[string]struct{}, len(cfg.Agents))
	seenSockets := map[string]struct{}{cfg.ControlSocket: {}}
	seenDirs := map[string]struct{}{controlDir: {}}

	for _, h := range cfg.Humans {
		if h.UID == 0 || h.UID == math.MaxUint32 || h.GID == 0 || h.GID == math.MaxUint32 {
			return isolatedConfigV2{}, errIsolatedConfig
		}
		if !validIsolatedAbsPath(h.Socket) {
			return isolatedConfigV2{}, errIsolatedConfig
		}
		dir := filepath.ToSlash(filepath.Dir(h.Socket))
		if _, dup := seenUIDs[h.UID]; dup {
			return isolatedConfigV2{}, errIsolatedConfig
		}
		if _, dup := seenGIDs[h.GID]; dup {
			return isolatedConfigV2{}, errIsolatedConfig
		}
		if _, dup := seenSockets[h.Socket]; dup {
			return isolatedConfigV2{}, errIsolatedConfig
		}
		if _, dup := seenDirs[dir]; dup {
			return isolatedConfigV2{}, errIsolatedConfig
		}
		seenUIDs[h.UID] = struct{}{}
		seenGIDs[h.GID] = struct{}{}
		seenSockets[h.Socket] = struct{}{}
		seenDirs[dir] = struct{}{}
	}
	for _, a := range cfg.Agents {
		if a.AgentID != "" {
			if !validIsolatedAgentID(a.AgentID) {
				return isolatedConfigV2{}, errIsolatedConfig
			}
			if _, dup := seenAgents[a.AgentID]; dup {
				return isolatedConfigV2{}, errIsolatedConfig
			}
			seenAgents[a.AgentID] = struct{}{}
		}
		if a.UID == 0 || a.UID == math.MaxUint32 || a.GID == 0 || a.GID == math.MaxUint32 {
			return isolatedConfigV2{}, errIsolatedConfig
		}
		if !validIsolatedAbsPath(a.Socket) {
			return isolatedConfigV2{}, errIsolatedConfig
		}
		dir := filepath.ToSlash(filepath.Dir(a.Socket))
		if _, dup := seenUIDs[a.UID]; dup {
			return isolatedConfigV2{}, errIsolatedConfig
		}
		if _, dup := seenGIDs[a.GID]; dup {
			return isolatedConfigV2{}, errIsolatedConfig
		}
		if _, dup := seenSockets[a.Socket]; dup {
			return isolatedConfigV2{}, errIsolatedConfig
		}
		if _, dup := seenDirs[dir]; dup {
			return isolatedConfigV2{}, errIsolatedConfig
		}
		seenUIDs[a.UID] = struct{}{}
		seenGIDs[a.GID] = struct{}{}
		seenSockets[a.Socket] = struct{}{}
		seenDirs[dir] = struct{}{}
	}
	return cfg, nil
}

func peekIsolatedConfigVersion(raw []byte) (int, error) {
	var probe struct {
		Version int `json:"version"`
	}
	if err := json.Unmarshal(raw, &probe); err != nil {
		return 0, errIsolatedConfig
	}
	return probe.Version, nil
}

// --- Wire protocol TREMELAY-HUMAN/1 ---
// Notice: humanRequest contains NO org_id, vault_id, human_id, uid, gid, or
// role authentication fields. Unknown fields are rejected by strict decoding.

type humanRequest struct {
	Action string          `json:"action"`
	Params json.RawMessage `json:"params,omitempty"`
}

type humanResponse struct {
	OK    bool            `json:"ok"`
	Error string          `json:"error,omitempty"`
	Data  json.RawMessage `json:"data,omitempty"`
}

func decodeStrictJSON(raw []byte, dst any) error {
	if len(raw) == 0 {
		return errOrgFrameInvalid
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return errOrgFrameInvalid
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return errOrgFrameInvalid
	}
	return nil
}

func writeHumanFrame(w io.Writer, payload []byte) error {
	if len(payload) == 0 || len(payload) > maxHumanFrameBytes {
		return errOrgFrameInvalid
	}
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(len(payload)))
	if _, err := w.Write(hdr[:]); err != nil {
		return err
	}
	_, err := w.Write(payload)
	return err
}

func readHumanFrame(r io.Reader) ([]byte, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(hdr[:])
	if n == 0 || n > maxHumanFrameBytes {
		return nil, errOrgFrameInvalid
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(r, buf); err != nil {
		vault.Wipe(buf)
		return nil, err
	}
	return buf, nil
}

// Wire parameter structs (strictly no caller authentication fields).
type wireUnlockParams struct {
	PassphraseB64 string `json:"passphrase_b64"`
}

type wireEnrollMemberParams struct {
	Label string   `json:"label"`
	OSUID uint32   `json:"os_uid"`
	OSGID uint32   `json:"os_gid"`
	Roles []string `json:"roles"`
}

type wireSetMemberRolesParams struct {
	MemberID          string   `json:"member_id"`
	Roles             []string `json:"roles"`
	OwnerGrantsPolicy string   `json:"owner_grants,omitempty"`
}

type wireRemoveMemberParams struct {
	MemberID          string `json:"member_id"`
	OwnerGrantsPolicy string `json:"owner_grants,omitempty"`
}

type wireCreateDelegationParams struct {
	MemberID          string   `json:"member_id"`
	CredentialIDs     []string `json:"credential_ids,omitempty"`
	CredentialClasses []string `json:"credential_classes,omitempty"`
	Operations        []string `json:"operations"`
	AgentIDs          []string `json:"agent_ids,omitempty"`
	MaxGrantTTLSec    int64    `json:"max_grant_ttl_sec"`
	ExpiresAt         string   `json:"expires_at"`
}

type wireListDelegationsParams struct {
	MemberID string `json:"member_id,omitempty"`
}

type wireIDParams struct {
	ID string `json:"id"`
}

type wirePutCredParams struct {
	Label         string `json:"label"`
	Type          string `json:"type"`
	SecretB64     string `json:"secret_b64"`
	ExpiresAt     string `json:"expires_at,omitempty"`
	ReviewDueAt   string `json:"review_due_at,omitempty"`
	RotationDueAt string `json:"rotation_due_at,omitempty"`
	RotationEvery int64  `json:"rotation_every_sec,omitempty"`
	ReviewEvery   int64  `json:"review_every_sec,omitempty"`
}

type wireGetCredResponse struct {
	ID        string `json:"id"`
	Label     string `json:"label"`
	Type      string `json:"type"`
	SecretB64 string `json:"secret_b64"`
}

type wireReplaceCredParams struct {
	ID            string `json:"id"`
	SecretB64     string `json:"secret_b64"`
	ExpiresAt     string `json:"expires_at,omitempty"`
	ReviewDueAt   string `json:"review_due_at,omitempty"`
	RotationDueAt string `json:"rotation_due_at,omitempty"`
	RotationEvery *int64 `json:"rotation_every_sec,omitempty"`
	ReviewEvery   *int64 `json:"review_every_sec,omitempty"`
}

type wireLifecycleCredParams struct {
	ID            string `json:"id"`
	ExpiresAt     string `json:"expires_at,omitempty"`
	ReviewDueAt   string `json:"review_due_at,omitempty"`
	RotationDueAt string `json:"rotation_due_at,omitempty"`
	RotationEvery *int64 `json:"rotation_every_sec,omitempty"`
	ReviewEvery   *int64 `json:"review_every_sec,omitempty"`
}

type wireCreateAgentParams struct {
	Label string `json:"label"`
	OSUID uint32 `json:"os_uid,omitempty"`
	OSGID uint32 `json:"os_gid,omitempty"`
}

type wireAgentTokenResp struct {
	ID       string `json:"id"`
	Label    string `json:"label"`
	OSUID    uint32 `json:"os_uid,omitempty"`
	OSGID    uint32 `json:"os_gid,omitempty"`
	TokenHex string `json:"token_hex,omitempty"`
}

type wireIssueGrantParams struct {
	AgentID         string   `json:"agent_id"`
	CredentialID    string   `json:"credential_id,omitempty"`
	CredentialClass string   `json:"credential_class,omitempty"`
	Operations      []string `json:"operations"`
	Resource        string   `json:"resource"`
	ExpiresAt       string   `json:"expires_at"`
	DelegationID    string   `json:"delegation_id,omitempty"`
	SSHUsername     string   `json:"ssh_username,omitempty"`
	SSHHostKeyHex   string   `json:"ssh_host_key_hex,omitempty"`
	HTTPMethods     []string `json:"http_methods,omitempty"`
	HTTPInject      string   `json:"http_inject,omitempty"`
	HTTPInjectName  string   `json:"http_inject_name,omitempty"`
}

type wireListGrantsParams struct {
	AgentID string `json:"agent_id,omitempty"`
}

type wireAuditListParams struct {
	ActorID      string `json:"actor_id,omitempty"`
	CredentialID string `json:"credential_id,omitempty"`
	AgentID      string `json:"agent_id,omitempty"`
	Action       string `json:"action,omitempty"`
	Class        string `json:"class,omitempty"`
	Since        string `json:"since,omitempty"`
	Until        string `json:"until,omitempty"`
	AfterSeq     uint64 `json:"after_seq,omitempty"`
	Limit        int    `json:"limit,omitempty"`
}

type wireAuditGetParams struct {
	Seq  uint64 `json:"seq"`
	Hash string `json:"hash,omitempty"`
}

type wireArchiveParams struct {
	OutPath string `json:"out_path"`
	Keep    int    `json:"keep"`
}

type wireBackupParams struct {
	OutputPath string `json:"output_path"`
}

type wireBackupResp struct {
	Checkpoint string `json:"checkpoint"`
}

type wireHealthPolicyParams struct {
	MinPasswordLength int   `json:"min_password_length"`
	PatternRunLimit   int   `json:"pattern_run_limit"`
	FreshnessSec      int64 `json:"freshness_sec"`
	ReminderLeadSec   int64 `json:"reminder_lead_sec"`
	CompromiseOptIn   bool  `json:"compromise_opt_in"`
}

type wireOrgRotateParams struct {
	ID               string `json:"id"`
	Provider         string `json:"provider,omitempty"`
	ProviderRef      string `json:"provider_ref,omitempty"`
	AuthCredentialID string `json:"auth_credential_id,omitempty"`
	Expires          string `json:"expires,omitempty"`
	Resume           bool   `json:"resume,omitempty"`
	Abort            bool   `json:"abort,omitempty"`
	Abandon          bool   `json:"abandon,omitempty"`
	Status           bool   `json:"status,omitempty"`
}

// parseOrgClientTarget validates explicit human-socket and broker-UID settings.
// It fails closed on non-Linux platforms and never falls back to desktop mode.
func parseOrgClientTarget(socketFlag, brokerUIDFlag string, getenv func(string) string) (string, uint32, error) {
	if !orgControlPlaneSupported {
		return "", 0, errOrgUnsupported
	}
	brokerUID, isolated, err := parseIsolatedBrokerUID(brokerUIDFlag, getenv)
	if !isolated {
		return "", 0, errIsolatedBrokerUID
	}
	if err != nil {
		return "", 0, err
	}
	sock := socketFlag
	if sock == "" && getenv != nil {
		sock = getenv(humanSocketEnv)
	}
	if sock == "" {
		return "", 0, errOrgHumanSocketNeeded
	}
	if err := validateOrgClientTargetPlatform(sock, brokerUID); err != nil {
		return "", 0, err
	}
	return sock, brokerUID, nil
}

func cmdOrg(args []string, getenv func(string) string, stdin io.Reader, stdout, stderr io.Writer) int {
	if !orgControlPlaneSupported {
		fmt.Fprintln(stderr, errOrgUnsupported.Error())
		return 1
	}
	if len(args) == 0 {
		orgUsage(stderr)
		return 2
	}
	switch args[0] {
	case "create":
		return cmdOrgCreate(args[1:], getenv, stdin, stdout, stderr)
	case "migrate":
		return cmdOrgMigrate(args[1:], getenv, stdin, stdout, stderr)
	case "unlock":
		return cmdOrgUnlock(args[1:], getenv, stdin, stdout, stderr)
	case "lock":
		return cmdOrgSimple(args[1:], "org_lock", getenv, stdout, stderr)
	case "status":
		return cmdOrgSimple(args[1:], "org_status", getenv, stdout, stderr)
	case "member":
		return cmdOrgMember(args[1:], getenv, stdout, stderr)
	case "delegation":
		return cmdOrgDelegation(args[1:], getenv, stdout, stderr)
	case "credential":
		return cmdOrgCredential(args[1:], getenv, stdout, stderr)
	case "agent":
		return cmdOrgAgent(args[1:], getenv, stdout, stderr)
	case "grant":
		return cmdOrgGrant(args[1:], getenv, stdout, stderr)
	case "audit":
		return cmdOrgAudit(args[1:], getenv, stdout, stderr)
	case "backup":
		return cmdOrgBackup(args[1:], getenv, stdout, stderr)
	default:
		orgUsage(stderr)
		return 2
	}
}

func orgUsage(w io.Writer) {
	fmt.Fprintln(w, `usage: tremelay org <subcommand> [flags]
  offline custody (Linux, run as broker account):
    tremelay org create --path PATH --witness PATH --org-name NAME --owner-uid UID --owner-gid GID --owner-label LABEL
    tremelay org migrate --path PATH --witness PATH --org-name NAME --owner-uid UID --owner-gid GID --owner-label LABEL [--existing-grants=attribute-owner|revoke]
  human control plane (Linux, requires --human-socket/TREMELAY_HUMAN_SOCKET and --broker-uid/TREMELAY_BROKER_UID):
    tremelay org unlock|lock|status
    tremelay org member enroll|list|role|remove
    tremelay org delegation create|list|revoke
    tremelay org credential put|list|get|replace|rotate|lifecycle|health|refresh|policy
    tremelay org agent create|list|token
    tremelay org grant create|list|revoke
    tremelay org audit list|get|verify|archive
    tremelay org backup --output PATH`)
}

type multiStringFlag []string

func (m *multiStringFlag) String() string { return strings.Join(*m, ",") }
func (m *multiStringFlag) Set(v string) error {
	if v == "" {
		return errors.New("empty value")
	}
	*m = append(*m, v)
	return nil
}

func parseUint32Flag(raw string) (uint32, error) {
	v, ok := parseNonRootID(raw)
	if !ok {
		return 0, vault.ErrInvalid
	}
	return v, nil
}

func cmdOrgSimple(args []string, action string, getenv func(string) string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("org "+action, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	sock := fs.String("human-socket", "", "human control-plane socket")
	brokerUID := fs.String("broker-uid", "", "broker OS UID")
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 {
		orgUsage(stderr)
		return 2
	}
	sp, uid, err := parseOrgClientTarget(*sock, *brokerUID, getenv)
	if err != nil {
		fmt.Fprintln(stderr, err.Error())
		return 1
	}
	resp, err := callOrgBroker(sp, uid, action, nil)
	if err != nil {
		fmt.Fprintln(stderr, err.Error())
		return 1
	}
	if len(resp) > 0 {
		fmt.Fprintln(stdout, string(resp))
	} else {
		fmt.Fprintln(stdout, "ok")
	}
	return 0
}

func cmdOrgMember(args []string, getenv func(string) string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		orgUsage(stderr)
		return 2
	}
	switch args[0] {
	case "enroll":
		fs := flag.NewFlagSet("org member enroll", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		sock := fs.String("human-socket", "", "")
		brokerUID := fs.String("broker-uid", "", "")
		uidStr := fs.String("uid", "", "")
		gidStr := fs.String("gid", "", "")
		label := fs.String("label", "", "")
		var roles multiStringFlag
		fs.Var(&roles, "role", "")
		if err := fs.Parse(args[1:]); err != nil || fs.NArg() != 0 || *label == "" || len(roles) == 0 {
			orgUsage(stderr)
			return 2
		}
		u, err := parseUint32Flag(*uidStr)
		if err != nil {
			fmt.Fprintln(stderr, vault.ErrInvalid.Error())
			return 2
		}
		g, err := parseUint32Flag(*gidStr)
		if err != nil {
			fmt.Fprintln(stderr, vault.ErrInvalid.Error())
			return 2
		}
		sp, buid, err := parseOrgClientTarget(*sock, *brokerUID, getenv)
		if err != nil {
			fmt.Fprintln(stderr, err.Error())
			return 1
		}
		resp, err := callOrgBroker(sp, buid, "org_member_enroll", wireEnrollMemberParams{
			Label: *label, OSUID: u, OSGID: g, Roles: roles,
		})
		if err != nil {
			fmt.Fprintln(stderr, err.Error())
			return 1
		}
		fmt.Fprintln(stdout, string(resp))
		return 0
	case "list":
		return cmdOrgSimple(args[1:], "org_member_list", getenv, stdout, stderr)
	case "role":
		if len(args) < 2 || args[1] != "set" {
			orgUsage(stderr)
			return 2
		}
		fs := flag.NewFlagSet("org member role set", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		sock := fs.String("human-socket", "", "")
		brokerUID := fs.String("broker-uid", "", "")
		member := fs.String("member", "", "")
		ownerGrants := fs.String("owner-grants", "", "")
		var roles multiStringFlag
		fs.Var(&roles, "role", "")
		if err := fs.Parse(args[2:]); err != nil || fs.NArg() != 0 || *member == "" || len(roles) == 0 {
			orgUsage(stderr)
			return 2
		}
		sp, buid, err := parseOrgClientTarget(*sock, *brokerUID, getenv)
		if err != nil {
			fmt.Fprintln(stderr, err.Error())
			return 1
		}
		resp, err := callOrgBroker(sp, buid, "org_member_role_set", wireSetMemberRolesParams{
			MemberID: *member, Roles: roles, OwnerGrantsPolicy: *ownerGrants,
		})
		if err != nil {
			fmt.Fprintln(stderr, err.Error())
			return 1
		}
		fmt.Fprintln(stdout, string(resp))
		return 0
	case "remove":
		fs := flag.NewFlagSet("org member remove", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		sock := fs.String("human-socket", "", "")
		brokerUID := fs.String("broker-uid", "", "")
		member := fs.String("member", "", "")
		ownerGrants := fs.String("owner-grants", "", "")
		if err := fs.Parse(args[1:]); err != nil || fs.NArg() != 0 || *member == "" {
			orgUsage(stderr)
			return 2
		}
		sp, buid, err := parseOrgClientTarget(*sock, *brokerUID, getenv)
		if err != nil {
			fmt.Fprintln(stderr, err.Error())
			return 1
		}
		if _, err := callOrgBroker(sp, buid, "org_member_remove", wireRemoveMemberParams{
			MemberID: *member, OwnerGrantsPolicy: *ownerGrants,
		}); err != nil {
			fmt.Fprintln(stderr, err.Error())
			return 1
		}
		fmt.Fprintln(stdout, "member removed")
		return 0
	default:
		orgUsage(stderr)
		return 2
	}
}

func cmdOrgDelegation(args []string, getenv func(string) string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		orgUsage(stderr)
		return 2
	}
	switch args[0] {
	case "create":
		fs := flag.NewFlagSet("org delegation create", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		sock := fs.String("human-socket", "", "")
		brokerUID := fs.String("broker-uid", "", "")
		member := fs.String("member", "", "")
		var creds, classes, ops, agents multiStringFlag
		fs.Var(&creds, "credential", "")
		fs.Var(&classes, "class", "")
		fs.Var(&ops, "operation", "")
		fs.Var(&agents, "agent", "")
		maxTTL := fs.Duration("max-ttl", time.Hour, "")
		expires := fs.String("expires", "", "")
		if err := fs.Parse(args[1:]); err != nil || fs.NArg() != 0 || *member == "" || len(ops) == 0 || *expires == "" {
			orgUsage(stderr)
			return 2
		}
		sp, buid, err := parseOrgClientTarget(*sock, *brokerUID, getenv)
		if err != nil {
			fmt.Fprintln(stderr, err.Error())
			return 1
		}
		resp, err := callOrgBroker(sp, buid, "org_delegation_create", wireCreateDelegationParams{
			MemberID:          *member,
			CredentialIDs:     creds,
			CredentialClasses: classes,
			Operations:        ops,
			AgentIDs:          agents,
			MaxGrantTTLSec:    int64(*maxTTL / time.Second),
			ExpiresAt:         *expires,
		})
		if err != nil {
			fmt.Fprintln(stderr, err.Error())
			return 1
		}
		fmt.Fprintln(stdout, string(resp))
		return 0
	case "list":
		fs := flag.NewFlagSet("org delegation list", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		sock := fs.String("human-socket", "", "")
		brokerUID := fs.String("broker-uid", "", "")
		member := fs.String("member", "", "")
		if err := fs.Parse(args[1:]); err != nil || fs.NArg() != 0 {
			orgUsage(stderr)
			return 2
		}
		sp, buid, err := parseOrgClientTarget(*sock, *brokerUID, getenv)
		if err != nil {
			fmt.Fprintln(stderr, err.Error())
			return 1
		}
		resp, err := callOrgBroker(sp, buid, "org_delegation_list", wireListDelegationsParams{MemberID: *member})
		if err != nil {
			fmt.Fprintln(stderr, err.Error())
			return 1
		}
		fmt.Fprintln(stdout, string(resp))
		return 0
	case "revoke":
		fs := flag.NewFlagSet("org delegation revoke", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		sock := fs.String("human-socket", "", "")
		brokerUID := fs.String("broker-uid", "", "")
		id := fs.String("id", "", "")
		if err := fs.Parse(args[1:]); err != nil || fs.NArg() != 0 || *id == "" {
			orgUsage(stderr)
			return 2
		}
		sp, buid, err := parseOrgClientTarget(*sock, *brokerUID, getenv)
		if err != nil {
			fmt.Fprintln(stderr, err.Error())
			return 1
		}
		if _, err := callOrgBroker(sp, buid, "org_delegation_revoke", wireIDParams{ID: *id}); err != nil {
			fmt.Fprintln(stderr, err.Error())
			return 1
		}
		fmt.Fprintln(stdout, "delegation revoked")
		return 0
	default:
		orgUsage(stderr)
		return 2
	}
}

func cmdOrgRotate(args []string, getenv func(string) string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("org credential rotate", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	sock := fs.String("human-socket", "", "")
	brokerUID := fs.String("broker-uid", "", "")
	var p wireOrgRotateParams
	fs.StringVar(&p.ID, "id", "", "")
	fs.StringVar(&p.Provider, "provider", "", "")
	fs.StringVar(&p.ProviderRef, "provider-ref", "", "")
	fs.StringVar(&p.AuthCredentialID, "auth-credential", "", "")
	fs.StringVar(&p.Expires, "expires", "", "")
	fs.BoolVar(&p.Resume, "resume", false, "")
	fs.BoolVar(&p.Abort, "abort", false, "")
	fs.BoolVar(&p.Abandon, "abandon", false, "")
	fs.BoolVar(&p.Status, "status", false, "")
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 {
		orgUsage(stderr)
		return 2
	}
	sp, buid, err := parseOrgClientTarget(*sock, *brokerUID, getenv)
	if err != nil {
		fmt.Fprintln(stderr, err.Error())
		return 1
	}
	resp, err := callOrgBroker(sp, buid, "credential_rotate", p)
	if err != nil {
		fmt.Fprintln(stderr, err.Error())
		return 1
	}
	fmt.Fprintln(stdout, string(resp))
	return 0
}

func cmdOrgCredential(args []string, getenv func(string) string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		orgUsage(stderr)
		return 2
	}
	switch args[0] {
	case "put":
		fs := flag.NewFlagSet("org credential put", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		sock := fs.String("human-socket", "", "")
		brokerUID := fs.String("broker-uid", "", "")
		label := fs.String("label", "", "")
		typ := fs.String("type", "", "")
		secretFile := fs.String("secret-file", "", "")
		if err := fs.Parse(args[1:]); err != nil || fs.NArg() != 0 || *label == "" || *typ == "" || *secretFile == "" {
			orgUsage(stderr)
			return 2
		}
		sp, buid, err := parseOrgClientTarget(*sock, *brokerUID, getenv)
		if err != nil {
			fmt.Fprintln(stderr, err.Error())
			return 1
		}
		secret, err := readSecretFile(*secretFile)
		if err != nil {
			fmt.Fprintln(stderr, err.Error())
			return 1
		}
		defer vault.Wipe(secret)
		b64 := base64.StdEncoding.EncodeToString(secret)
		resp, err := callOrgBroker(sp, buid, "credential_put", wirePutCredParams{
			Label: *label, Type: *typ, SecretB64: b64,
		})
		if err != nil {
			fmt.Fprintln(stderr, err.Error())
			return 1
		}
		fmt.Fprintln(stdout, string(resp))
		return 0
	case "list":
		return cmdOrgSimple(args[1:], "credential_list", getenv, stdout, stderr)
	case "get":
		fs := flag.NewFlagSet("org credential get", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		sock := fs.String("human-socket", "", "")
		brokerUID := fs.String("broker-uid", "", "")
		id := fs.String("id", "", "")
		if err := fs.Parse(args[1:]); err != nil || fs.NArg() != 0 || *id == "" {
			orgUsage(stderr)
			return 2
		}
		sp, buid, err := parseOrgClientTarget(*sock, *brokerUID, getenv)
		if err != nil {
			fmt.Fprintln(stderr, err.Error())
			return 1
		}
		resp, err := callOrgBroker(sp, buid, "credential_get", wireIDParams{ID: *id})
		if err != nil {
			fmt.Fprintln(stderr, err.Error())
			return 1
		}
		defer vault.Wipe(resp)
		var out wireGetCredResponse
		if err := decodeStrictJSON(resp, &out); err != nil {
			fmt.Fprintln(stderr, vault.ErrCorrupt.Error())
			return 1
		}
		rawSecret, err := base64.StdEncoding.DecodeString(out.SecretB64)
		if err != nil {
			fmt.Fprintln(stderr, vault.ErrCorrupt.Error())
			return 1
		}
		defer vault.Wipe(rawSecret)
		if _, err := stdout.Write(rawSecret); err != nil {
			fmt.Fprintln(stderr, vault.ErrIO.Error())
			return 1
		}
		return 0
	case "replace":
		fs := flag.NewFlagSet("org credential replace", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		sock := fs.String("human-socket", "", "")
		brokerUID := fs.String("broker-uid", "", "")
		id := fs.String("id", "", "")
		secretFile := fs.String("secret-file", "", "")
		if err := fs.Parse(args[1:]); err != nil || fs.NArg() != 0 || *id == "" || *secretFile == "" {
			orgUsage(stderr)
			return 2
		}
		sp, buid, err := parseOrgClientTarget(*sock, *brokerUID, getenv)
		if err != nil {
			fmt.Fprintln(stderr, err.Error())
			return 1
		}
		secret, err := readSecretFile(*secretFile)
		if err != nil {
			fmt.Fprintln(stderr, err.Error())
			return 1
		}
		defer vault.Wipe(secret)
		resp, err := callOrgBroker(sp, buid, "credential_replace", wireReplaceCredParams{
			ID: *id, SecretB64: base64.StdEncoding.EncodeToString(secret),
		})
		if err != nil {
			fmt.Fprintln(stderr, err.Error())
			return 1
		}
		fmt.Fprintln(stdout, string(resp))
		return 0
	case "rotate":
		return cmdOrgRotate(args[1:], getenv, stdout, stderr)
	case "lifecycle":
		fs := flag.NewFlagSet("org credential lifecycle", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		sock := fs.String("human-socket", "", "")
		brokerUID := fs.String("broker-uid", "", "")
		id := fs.String("id", "", "")
		expires := fs.String("expires", "", "")
		review := fs.String("review", "", "")
		rotation := fs.String("rotation", "", "")
		if err := fs.Parse(args[1:]); err != nil || fs.NArg() != 0 || *id == "" {
			orgUsage(stderr)
			return 2
		}
		sp, buid, err := parseOrgClientTarget(*sock, *brokerUID, getenv)
		if err != nil {
			fmt.Fprintln(stderr, err.Error())
			return 1
		}
		resp, err := callOrgBroker(sp, buid, "credential_lifecycle", wireLifecycleCredParams{
			ID: *id, ExpiresAt: *expires, ReviewDueAt: *review, RotationDueAt: *rotation,
		})
		if err != nil {
			fmt.Fprintln(stderr, err.Error())
			return 1
		}
		fmt.Fprintln(stdout, string(resp))
		return 0
	case "health":
		fs := flag.NewFlagSet("org credential health", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		sock := fs.String("human-socket", "", "")
		brokerUID := fs.String("broker-uid", "", "")
		id := fs.String("id", "", "")
		if err := fs.Parse(args[1:]); err != nil || fs.NArg() != 0 {
			orgUsage(stderr)
			return 2
		}
		sp, buid, err := parseOrgClientTarget(*sock, *brokerUID, getenv)
		if err != nil {
			fmt.Fprintln(stderr, err.Error())
			return 1
		}
		action := "health_list"
		var params any
		if *id != "" {
			action = "health_get"
			params = wireIDParams{ID: *id}
		}
		resp, err := callOrgBroker(sp, buid, action, params)
		if err != nil {
			fmt.Fprintln(stderr, err.Error())
			return 1
		}
		fmt.Fprintln(stdout, string(resp))
		return 0
	case "refresh":
		fs := flag.NewFlagSet("org credential refresh", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		sock := fs.String("human-socket", "", "")
		brokerUID := fs.String("broker-uid", "", "")
		id := fs.String("id", "", "")
		if err := fs.Parse(args[1:]); err != nil || fs.NArg() != 0 {
			orgUsage(stderr)
			return 2
		}
		sp, buid, err := parseOrgClientTarget(*sock, *brokerUID, getenv)
		if err != nil {
			fmt.Fprintln(stderr, err.Error())
			return 1
		}
		if _, err := callOrgBroker(sp, buid, "health_refresh", wireIDParams{ID: *id}); err != nil {
			fmt.Fprintln(stderr, err.Error())
			return 1
		}
		fmt.Fprintln(stdout, "refreshed")
		return 0
	case "policy":
		fs := flag.NewFlagSet("org credential policy", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		sock := fs.String("human-socket", "", "")
		brokerUID := fs.String("broker-uid", "", "")
		minLen := fs.Int("min-length", 12, "")
		patRun := fs.Int("pattern-run", 4, "")
		fresh := fs.Duration("freshness", 30*24*time.Hour, "")
		lead := fs.Duration("reminder-lead", 7*24*time.Hour, "")
		comp := fs.Bool("compromise-opt-in", false, "")
		if err := fs.Parse(args[1:]); err != nil || fs.NArg() != 0 {
			orgUsage(stderr)
			return 2
		}
		sp, buid, err := parseOrgClientTarget(*sock, *brokerUID, getenv)
		if err != nil {
			fmt.Fprintln(stderr, err.Error())
			return 1
		}
		if _, err := callOrgBroker(sp, buid, "health_policy", wireHealthPolicyParams{
			MinPasswordLength: *minLen,
			PatternRunLimit:   *patRun,
			FreshnessSec:      int64(*fresh / time.Second),
			ReminderLeadSec:   int64(*lead / time.Second),
			CompromiseOptIn:   *comp,
		}); err != nil {
			fmt.Fprintln(stderr, err.Error())
			return 1
		}
		fmt.Fprintln(stdout, "policy updated")
		return 0
	default:
		orgUsage(stderr)
		return 2
	}
}

func cmdOrgAgent(args []string, getenv func(string) string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		orgUsage(stderr)
		return 2
	}
	switch args[0] {
	case "create":
		fs := flag.NewFlagSet("org agent create", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		sock := fs.String("human-socket", "", "")
		brokerUID := fs.String("broker-uid", "", "")
		label := fs.String("label", "", "")
		uidStr := fs.String("os-uid", "", "")
		gidStr := fs.String("os-gid", "", "")
		tokenFile := fs.String("token-file", "", "")
		if err := fs.Parse(args[1:]); err != nil || fs.NArg() != 0 || *label == "" {
			orgUsage(stderr)
			return 2
		}
		var u, g uint32
		if *uidStr != "" || *gidStr != "" {
			var err error
			if u, err = parseUint32Flag(*uidStr); err != nil {
				fmt.Fprintln(stderr, vault.ErrInvalid.Error())
				return 2
			}
			if g, err = parseUint32Flag(*gidStr); err != nil {
				fmt.Fprintln(stderr, vault.ErrInvalid.Error())
				return 2
			}
		}
		sp, buid, err := parseOrgClientTarget(*sock, *brokerUID, getenv)
		if err != nil {
			fmt.Fprintln(stderr, err.Error())
			return 1
		}
		resp, err := callOrgBroker(sp, buid, "agent_create", wireCreateAgentParams{
			Label: *label, OSUID: u, OSGID: g,
		})
		if err != nil {
			fmt.Fprintln(stderr, err.Error())
			return 1
		}
		defer vault.Wipe(resp)
		var out wireAgentTokenResp
		if err := decodeStrictJSON(resp, &out); err != nil {
			fmt.Fprintln(stderr, vault.ErrCorrupt.Error())
			return 1
		}
		if *tokenFile != "" && out.TokenHex != "" {
			rawTok, err := hex.DecodeString(out.TokenHex)
			if err != nil {
				fmt.Fprintln(stderr, vault.ErrCorrupt.Error())
				return 1
			}
			defer vault.Wipe(rawTok)
			if err := writeAgentToken(*tokenFile, rawTok); err != nil {
				fmt.Fprintln(stderr, err.Error())
				return 1
			}
		}
		fmt.Fprintln(stdout, out.ID)
		return 0
	case "list":
		return cmdOrgSimple(args[1:], "org_agent_list", getenv, stdout, stderr)
	case "token":
		if len(args) < 2 {
			orgUsage(stderr)
			return 2
		}
		sub := args[1]
		fs := flag.NewFlagSet("org agent token "+sub, flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		sock := fs.String("human-socket", "", "")
		brokerUID := fs.String("broker-uid", "", "")
		agentID := fs.String("agent", "", "")
		tokenFile := fs.String("token-file", "", "")
		if err := fs.Parse(args[2:]); err != nil || fs.NArg() != 0 || *agentID == "" {
			orgUsage(stderr)
			return 2
		}
		sp, buid, err := parseOrgClientTarget(*sock, *brokerUID, getenv)
		if err != nil {
			fmt.Fprintln(stderr, err.Error())
			return 1
		}
		switch sub {
		case "issue", "rotate":
			if *tokenFile == "" {
				orgUsage(stderr)
				return 2
			}
			action := "agent_token_" + sub
			resp, err := callOrgBroker(sp, buid, action, wireIDParams{ID: *agentID})
			if err != nil {
				fmt.Fprintln(stderr, err.Error())
				return 1
			}
			defer vault.Wipe(resp)
			var out wireAgentTokenResp
			if err := decodeStrictJSON(resp, &out); err != nil {
				fmt.Fprintln(stderr, vault.ErrCorrupt.Error())
				return 1
			}
			rawTok, err := hex.DecodeString(out.TokenHex)
			if err != nil {
				fmt.Fprintln(stderr, vault.ErrCorrupt.Error())
				return 1
			}
			defer vault.Wipe(rawTok)
			if sub == "issue" {
				err = writeAgentToken(*tokenFile, rawTok)
			} else {
				err = replaceAgentToken(*tokenFile, rawTok)
			}
			if err != nil {
				fmt.Fprintln(stderr, err.Error())
				return 1
			}
			fmt.Fprintln(stdout, *tokenFile)
			return 0
		case "revoke":
			if _, err := callOrgBroker(sp, buid, "agent_token_revoke", wireIDParams{ID: *agentID}); err != nil {
				fmt.Fprintln(stderr, err.Error())
				return 1
			}
			fmt.Fprintln(stdout, "token revoked")
			return 0
		default:
			orgUsage(stderr)
			return 2
		}
	default:
		orgUsage(stderr)
		return 2
	}
}

func cmdOrgGrant(args []string, getenv func(string) string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		orgUsage(stderr)
		return 2
	}
	switch args[0] {
	case "create":
		fs := flag.NewFlagSet("org grant create", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		sock := fs.String("human-socket", "", "")
		brokerUID := fs.String("broker-uid", "", "")
		agentID := fs.String("agent", "", "")
		credID := fs.String("credential", "", "")
		class := fs.String("class", "", "")
		resource := fs.String("resource", "", "")
		expires := fs.String("expires", "", "")
		delegation := fs.String("delegation", "", "")
		sshUser := fs.String("ssh-user", "", "")
		sshHost := fs.String("ssh-host-key", "", "")
		inject := fs.String("inject", "", "")
		injectName := fs.String("inject-name", "", "")
		var ops, methods multiStringFlag
		fs.Var(&ops, "operation", "")
		fs.Var(&methods, "method", "")
		if err := fs.Parse(args[1:]); err != nil || fs.NArg() != 0 || *agentID == "" || len(ops) == 0 || *resource == "" || *expires == "" {
			orgUsage(stderr)
			return 2
		}
		sp, buid, err := parseOrgClientTarget(*sock, *brokerUID, getenv)
		if err != nil {
			fmt.Fprintln(stderr, err.Error())
			return 1
		}
		resp, err := callOrgBroker(sp, buid, "grant_create", wireIssueGrantParams{
			AgentID:         *agentID,
			CredentialID:    *credID,
			CredentialClass: *class,
			Operations:      ops,
			Resource:        *resource,
			ExpiresAt:       *expires,
			DelegationID:    *delegation,
			SSHUsername:     *sshUser,
			SSHHostKeyHex:   *sshHost,
			HTTPMethods:     methods,
			HTTPInject:      *inject,
			HTTPInjectName:  *injectName,
		})
		if err != nil {
			fmt.Fprintln(stderr, err.Error())
			return 1
		}
		fmt.Fprintln(stdout, string(resp))
		return 0
	case "list":
		fs := flag.NewFlagSet("org grant list", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		sock := fs.String("human-socket", "", "")
		brokerUID := fs.String("broker-uid", "", "")
		agentID := fs.String("agent", "", "")
		if err := fs.Parse(args[1:]); err != nil || fs.NArg() != 0 {
			orgUsage(stderr)
			return 2
		}
		sp, buid, err := parseOrgClientTarget(*sock, *brokerUID, getenv)
		if err != nil {
			fmt.Fprintln(stderr, err.Error())
			return 1
		}
		resp, err := callOrgBroker(sp, buid, "org_grant_list", wireListGrantsParams{AgentID: *agentID})
		if err != nil {
			fmt.Fprintln(stderr, err.Error())
			return 1
		}
		fmt.Fprintln(stdout, string(resp))
		return 0
	case "revoke":
		fs := flag.NewFlagSet("org grant revoke", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		sock := fs.String("human-socket", "", "")
		brokerUID := fs.String("broker-uid", "", "")
		id := fs.String("id", "", "")
		if err := fs.Parse(args[1:]); err != nil || fs.NArg() != 0 || *id == "" {
			orgUsage(stderr)
			return 2
		}
		sp, buid, err := parseOrgClientTarget(*sock, *brokerUID, getenv)
		if err != nil {
			fmt.Fprintln(stderr, err.Error())
			return 1
		}
		if _, err := callOrgBroker(sp, buid, "grant_revoke", wireIDParams{ID: *id}); err != nil {
			fmt.Fprintln(stderr, err.Error())
			return 1
		}
		fmt.Fprintln(stdout, "grant revoked")
		return 0
	default:
		orgUsage(stderr)
		return 2
	}
}

func cmdOrgAudit(args []string, getenv func(string) string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		orgUsage(stderr)
		return 2
	}
	switch args[0] {
	case "list":
		fs := flag.NewFlagSet("org audit list", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		sock := fs.String("human-socket", "", "")
		brokerUID := fs.String("broker-uid", "", "")
		actor := fs.String("actor", "", "")
		cred := fs.String("credential", "", "")
		agent := fs.String("agent", "", "")
		action := fs.String("action", "", "")
		class := fs.String("class", "", "")
		since := fs.String("since", "", "")
		until := fs.String("until", "", "")
		after := fs.Uint64("after", 0, "")
		limit := fs.Int("limit", 0, "")
		if err := fs.Parse(args[1:]); err != nil || fs.NArg() != 0 {
			orgUsage(stderr)
			return 2
		}
		sp, buid, err := parseOrgClientTarget(*sock, *brokerUID, getenv)
		if err != nil {
			fmt.Fprintln(stderr, err.Error())
			return 1
		}
		resp, err := callOrgBroker(sp, buid, "org_audit_list", wireAuditListParams{
			ActorID: *actor, CredentialID: *cred, AgentID: *agent, Action: *action,
			Class: *class, Since: *since, Until: *until, AfterSeq: *after, Limit: *limit,
		})
		if err != nil {
			fmt.Fprintln(stderr, err.Error())
			return 1
		}
		fmt.Fprintln(stdout, string(resp))
		return 0
	case "get":
		fs := flag.NewFlagSet("org audit get", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		sock := fs.String("human-socket", "", "")
		brokerUID := fs.String("broker-uid", "", "")
		seq := fs.Uint64("seq", 0, "")
		if err := fs.Parse(args[1:]); err != nil || fs.NArg() != 0 || *seq == 0 {
			orgUsage(stderr)
			return 2
		}
		sp, buid, err := parseOrgClientTarget(*sock, *brokerUID, getenv)
		if err != nil {
			fmt.Fprintln(stderr, err.Error())
			return 1
		}
		resp, err := callOrgBroker(sp, buid, "org_audit_get", wireAuditGetParams{Seq: *seq})
		if err != nil {
			fmt.Fprintln(stderr, err.Error())
			return 1
		}
		fmt.Fprintln(stdout, string(resp))
		return 0
	case "verify":
		return cmdOrgSimple(args[1:], "org_audit_verify", getenv, stdout, stderr)
	case "archive":
		fs := flag.NewFlagSet("org audit archive", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		sock := fs.String("human-socket", "", "")
		brokerUID := fs.String("broker-uid", "", "")
		out := fs.String("out", "", "")
		keep := fs.Int("keep", 1000, "")
		if err := fs.Parse(args[1:]); err != nil || fs.NArg() != 0 || *out == "" {
			orgUsage(stderr)
			return 2
		}
		sp, buid, err := parseOrgClientTarget(*sock, *brokerUID, getenv)
		if err != nil {
			fmt.Fprintln(stderr, err.Error())
			return 1
		}
		resp, err := callOrgBroker(sp, buid, "audit_archive", wireArchiveParams{OutPath: *out, Keep: *keep})
		if err != nil {
			fmt.Fprintln(stderr, err.Error())
			return 1
		}
		fmt.Fprintln(stdout, string(resp))
		return 0
	default:
		orgUsage(stderr)
		return 2
	}
}

func cmdOrgBackup(args []string, getenv func(string) string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("org backup", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	sock := fs.String("human-socket", "", "")
	brokerUID := fs.String("broker-uid", "", "")
	output := fs.String("output", "", "")
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 || *output == "" {
		orgUsage(stderr)
		return 2
	}
	sp, buid, err := parseOrgClientTarget(*sock, *brokerUID, getenv)
	if err != nil {
		fmt.Fprintln(stderr, err.Error())
		return 1
	}
	resp, err := callOrgBroker(sp, buid, "org_backup", wireBackupParams{OutputPath: *output})
	if err != nil {
		fmt.Fprintln(stderr, err.Error())
		return 1
	}
	var out wireBackupResp
	if err := decodeStrictJSON(resp, &out); err != nil {
		fmt.Fprintln(stderr, vault.ErrCorrupt.Error())
		return 1
	}
	fmt.Fprintln(stdout, out.Checkpoint)
	return 0
}

func parseOptionalRFC3339(raw string) (*time.Time, error) {
	if raw == "" {
		return nil, nil
	}
	t, err := time.Parse(time.RFC3339, raw)
	if err != nil {
		return nil, vault.ErrInvalid
	}
	u := t.UTC()
	return &u, nil
}

func formatUint32(v uint32) string {
	return strconv.FormatUint(uint64(v), 10)
}
