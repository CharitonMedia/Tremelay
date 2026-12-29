package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"math"
	"path/filepath"
	"strconv"
	"strings"
)

const (
	daemonModeDesktop  = "desktop"
	daemonModeIsolated = "isolated"
	daemonBrokerUIDEnv = "TREMELAY_BROKER_UID"

	isolatedConfigVersion = 1
	maxIsolatedConfigSize = 64 * 1024
	maxIsolatedAgents     = 256
)

var (
	errIsolatedUnsupported    = errors.New("isolated broker mode is not supported on this platform; Linux is required")
	errIsolatedConfig         = errors.New("isolated broker configuration is invalid or insecure")
	errIsolatedIdentity       = errors.New("isolated broker mode requires a dedicated non-administrator OS identity and non-dumpable process")
	errIsolatedCustody        = errors.New("isolated broker files and endpoints do not meet ownership and permission requirements")
	errIsolatedPassphraseEnv  = errors.New("isolated broker mode does not accept TREMELAY_PASSPHRASE in the environment; supply the passphrase on a terminal or private stdin pipe")
	errIsolatedBrokerUID      = errors.New("isolated broker mode requires a valid non-root broker UID distinct from the caller")
	errIsolatedSocketRequired = errors.New("isolated broker mode requires an explicit absolute daemon socket path")
	errIsolatedLockRefused    = errors.New("tremelay lock cannot target an isolated broker as an agent; run lock as the broker identity against the control socket")
	errIsolatedAgentUnknown   = errors.New("isolated broker configuration names an agent that does not exist in the vault")
)

// daemonTarget carries optional isolated-mode client overrides. An empty target
// with no TREMELAY_BROKER_UID uses desktop mode unchanged.
type daemonTarget struct {
	socket    string
	brokerUID string
}

// isolatedConfig is the administrator-provisioned static mapping between
// unprivileged OS identities, per-agent sockets, and existing vault agent IDs.
type isolatedConfig struct {
	Version       int                    `json:"version"`
	ControlSocket string                 `json:"control_socket"`
	Agents        []isolatedAgentBinding `json:"agents"`
}

type isolatedAgentBinding struct {
	AgentID string `json:"agent_id"`
	UID     uint32 `json:"uid"`
	GID     uint32 `json:"gid"`
	Socket  string `json:"socket"`
}

// parseIsolatedBrokerUID resolves whether a client explicitly requested
// isolated mode via --broker-uid or TREMELAY_BROKER_UID. Neither set means
// desktop mode. Any conflicting or malformed value fails closed.
func parseIsolatedBrokerUID(flagVal string, getenv func(string) string) (uint32, bool, error) {
	envVal := ""
	if getenv != nil {
		envVal = getenv(daemonBrokerUIDEnv)
	}
	if flagVal == "" && envVal == "" {
		return 0, false, nil
	}
	if flagVal != "" && envVal != "" && flagVal != envVal {
		return 0, true, errIsolatedBrokerUID
	}
	raw := flagVal
	if raw == "" {
		raw = envVal
	}
	uid, ok := parseNonRootID(raw)
	if !ok {
		return 0, true, errIsolatedBrokerUID
	}
	return uid, true, nil
}

// parseNonRootID parses a canonical base-10 positive uint32 (< MaxUint32).
// Rejects 0 (root), leading zeros, signs, whitespace, and INVALID_UID.
func parseNonRootID(raw string) (uint32, bool) {
	if len(raw) == 0 || raw[0] == '0' {
		return 0, false
	}
	for i := 0; i < len(raw); i++ {
		if raw[i] < '0' || raw[i] > '9' {
			return 0, false
		}
	}
	v, err := strconv.ParseUint(raw, 10, 32)
	if err != nil || v == 0 || v >= math.MaxUint32 {
		return 0, false
	}
	return uint32(v), true
}

func validIsolatedAgentID(id string) bool {
	if len(id) != 32 {
		return false
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func validIsolatedAbsPath(p string) bool {
	if p == "" || !strings.HasPrefix(p, "/") || strings.ContainsRune(p, 0) {
		return false
	}
	// Require canonical absolute POSIX path with no traversal or trailing slash.
	return filepath.ToSlash(filepath.Clean(p)) == p && p != "/"
}

// validateDaemonTarget checks platform support and isolated-mode client
// configuration before any agent token file is read from disk (ADR 0033).
func validateDaemonTarget(getenv func(string) string, target daemonTarget) error {
	brokerUID, isolated, err := parseIsolatedBrokerUID(target.brokerUID, getenv)
	if !isolated {
		return nil
	}
	if !isolatedModeSupported {
		return errIsolatedUnsupported
	}
	if err != nil {
		return err
	}
	return validateIsolatedTargetPlatform(getenv, target.socket, brokerUID)
}

// decodeIsolatedConfig strictly parses and validates the static peer map.
// Wildcards, root IDs, duplicate agents/UIDs/GIDs/sockets, and shared socket
// directories are all rejected before any endpoint is opened.
func decodeIsolatedConfig(raw []byte) (isolatedConfig, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var cfg isolatedConfig
	if err := dec.Decode(&cfg); err != nil {
		return isolatedConfig{}, errIsolatedConfig
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return isolatedConfig{}, errIsolatedConfig
	}
	if cfg.Version != isolatedConfigVersion {
		return isolatedConfig{}, errIsolatedConfig
	}
	if !validIsolatedAbsPath(cfg.ControlSocket) {
		return isolatedConfig{}, errIsolatedConfig
	}
	if len(cfg.Agents) == 0 || len(cfg.Agents) > maxIsolatedAgents {
		return isolatedConfig{}, errIsolatedConfig
	}
	controlDir := filepath.ToSlash(filepath.Dir(cfg.ControlSocket))
	seenAgents := make(map[string]struct{}, len(cfg.Agents))
	seenUIDs := make(map[uint32]struct{}, len(cfg.Agents))
	seenGIDs := make(map[uint32]struct{}, len(cfg.Agents))
	seenSockets := map[string]struct{}{cfg.ControlSocket: {}}
	seenDirs := map[string]struct{}{controlDir: {}}
	for _, a := range cfg.Agents {
		if !validIsolatedAgentID(a.AgentID) {
			return isolatedConfig{}, errIsolatedConfig
		}
		if a.UID == 0 || a.UID == math.MaxUint32 || a.GID == 0 || a.GID == math.MaxUint32 {
			return isolatedConfig{}, errIsolatedConfig
		}
		if !validIsolatedAbsPath(a.Socket) {
			return isolatedConfig{}, errIsolatedConfig
		}
		dir := filepath.ToSlash(filepath.Dir(a.Socket))
		if _, dup := seenAgents[a.AgentID]; dup {
			return isolatedConfig{}, errIsolatedConfig
		}
		if _, dup := seenUIDs[a.UID]; dup {
			return isolatedConfig{}, errIsolatedConfig
		}
		if _, dup := seenGIDs[a.GID]; dup {
			return isolatedConfig{}, errIsolatedConfig
		}
		if _, dup := seenSockets[a.Socket]; dup {
			return isolatedConfig{}, errIsolatedConfig
		}
		if _, dup := seenDirs[dir]; dup {
			return isolatedConfig{}, errIsolatedConfig
		}
		seenAgents[a.AgentID] = struct{}{}
		seenUIDs[a.UID] = struct{}{}
		seenGIDs[a.GID] = struct{}{}
		seenSockets[a.Socket] = struct{}{}
		seenDirs[dir] = struct{}{}
	}
	return cfg, nil
}
