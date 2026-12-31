//go:build linux

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/CharitonMedia/Tremelay/internal/browsercdp"
	"github.com/CharitonMedia/Tremelay/internal/vault"
	"golang.org/x/sys/unix"
	"golang.org/x/term"
)

const (
	isolatedModeSupported     = true
	maxIsolatedPassphraseLine = 4096
	maxSymlinkHops            = 16

	// Admission bounds for isolated mode so a single mapped agent UID cannot
	// exhaust broker file descriptors or starve other agents before or after
	// token authentication.
	isolatedMaxGlobalConns   = 64
	isolatedMaxPerAgentConns = 8
	isolatedMaxControlConns  = 4
)

// isolatedAdmission enforces global and per-UID connection ceilings before any
// goroutine is spawned or handshake bytes are read.
type isolatedAdmission struct {
	globalCap int
	perUIDCap int
	mu        sync.Mutex
	total     int
	perUID    map[uint32]int
}

func newIsolatedAdmission(globalCap, perUIDCap int) *isolatedAdmission {
	return &isolatedAdmission{
		globalCap: globalCap,
		perUIDCap: perUIDCap,
		perUID:    make(map[uint32]int),
	}
}

func (a *isolatedAdmission) tryAcquire(uid uint32) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.total >= a.globalCap || a.perUID[uid] >= a.perUIDCap {
		return false
	}
	a.total++
	a.perUID[uid]++
	return true
}

func (a *isolatedAdmission) release(uid uint32) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.total > 0 {
		a.total--
	}
	if n := a.perUID[uid]; n <= 1 {
		delete(a.perUID, uid)
	} else {
		a.perUID[uid] = n - 1
	}
}

func validateIsolatedTargetPlatform(getenv func(string) string, socketFlag string, brokerUID uint32) error {
	if brokerUID == 0 || brokerUID == uint32(os.Getuid()) {
		return errIsolatedBrokerUID
	}
	socketPath := socketFlag
	if socketPath == "" && getenv != nil {
		socketPath = getenv(daemonSocketEnv)
	}
	if socketPath == "" {
		return errIsolatedSocketRequired
	}
	if !filepath.IsAbs(socketPath) {
		return errDaemonSocketRelative
	}
	return checkUnixSocketPathLen(socketPath)
}

type isolatedAgentEndpoint struct {
	binding  isolatedAgentBinding
	listener net.Listener
}

type isolatedEndpoints struct {
	control net.Listener
	agents  []isolatedAgentEndpoint
}

func (e *isolatedEndpoints) Close() {
	if e == nil {
		return
	}
	for _, a := range e.agents {
		if a.listener != nil {
			_ = a.listener.Close()
		}
	}
	if e.control != nil {
		_ = e.control.Close()
	}
}

// isolatedRuntimeCheck enforces that the isolated broker runs under a
// dedicated non-administrator OS identity (real, effective, and saved IDs all
// equal and non-root, no root supplementary group), with restrictive umask,
// non-dumpable process memory, and core dumps disabled.
func isolatedRuntimeCheck() (uint32, uint32, []uint32, error) {
	ruid, euid, suid := unix.Getresuid()
	rgid, egid, sgid := unix.Getresgid()
	if ruid <= 0 || euid <= 0 || suid <= 0 || ruid != euid || euid != suid {
		return 0, 0, nil, errIsolatedIdentity
	}
	if rgid <= 0 || egid <= 0 || sgid <= 0 || rgid != egid || egid != sgid {
		return 0, 0, nil, errIsolatedIdentity
	}
	rawGroups, err := os.Getgroups()
	if err != nil {
		return 0, 0, nil, errIsolatedIdentity
	}
	groups := make([]uint32, 0, len(rawGroups))
	for _, g := range rawGroups {
		if g <= 0 {
			return 0, 0, nil, errIsolatedIdentity
		}
		groups = append(groups, uint32(g))
	}
	unix.Umask(0o077)
	if err := hardenProcess(); err != nil {
		return 0, 0, nil, errIsolatedIdentity
	}
	dumpable, err := unix.PrctlRetInt(unix.PR_GET_DUMPABLE, 0, 0, 0, 0)
	if err != nil || dumpable != 0 {
		return 0, 0, nil, errIsolatedIdentity
	}
	if err := unix.Setrlimit(unix.RLIMIT_CORE, &unix.Rlimit{Cur: 0, Max: 0}); err != nil {
		return 0, 0, nil, errIsolatedIdentity
	}
	return uint32(ruid), uint32(rgid), groups, nil
}

// checkTrustedAncestors verifies that every strict ancestor directory of path
// (including across every hop of any root/broker-owned symlinks such as
// /var/run -> /run) is owned by root or brokerUID and is not writable by
// unprivileged users (unless it is a root-owned sticky directory like /tmp).
func checkTrustedAncestors(path string, brokerUID uint32) error {
	if !filepath.IsAbs(path) {
		return errIsolatedCustody
	}
	parent := filepath.Dir(filepath.Clean(path))
	_, err := resolveTrustedDir(parent, brokerUID, 0)
	return err
}

// resolveTrustedDir walks every component of dir from / downwards, verifying
// each directory and symlink hop is owned by root or brokerUID and safe from
// unprivileged writes. Returns the canonical resolved directory path.
func resolveTrustedDir(dir string, brokerUID uint32, depth int) (string, error) {
	if depth > maxSymlinkHops || !filepath.IsAbs(dir) {
		return "", errIsolatedCustody
	}
	clean := filepath.Clean(dir)
	if err := checkTrustedDirInfo("/", brokerUID); err != nil {
		return "", err
	}
	if clean == "/" {
		return "/", nil
	}
	parts := strings.Split(strings.TrimPrefix(clean, "/"), "/")
	cur := "/"
	for i := 0; i < len(parts); i++ {
		if parts[i] == "" {
			continue
		}
		next := filepath.Join(cur, parts[i])
		info, err := os.Lstat(next)
		if err != nil {
			return "", errIsolatedCustody
		}
		stat, ok := info.Sys().(*syscall.Stat_t)
		if !ok || (stat.Uid != 0 && stat.Uid != brokerUID) {
			return "", errIsolatedCustody
		}
		if info.Mode()&os.ModeSymlink != 0 {
			target, err := os.Readlink(next)
			if err != nil {
				return "", errIsolatedCustody
			}
			if !filepath.IsAbs(target) {
				target = filepath.Join(cur, target)
			}
			// Continue resolving remaining components after the symlink target.
			rest := filepath.Join(append([]string{target}, parts[i+1:]...)...)
			return resolveTrustedDir(rest, brokerUID, depth+1)
		}
		if !info.IsDir() || !trustedDirMode(stat.Uid, info.Mode()) {
			return "", errIsolatedCustody
		}
		cur = next
	}
	return cur, nil
}

func checkTrustedDirInfo(path string, brokerUID uint32) error {
	info, err := os.Lstat(path)
	if err != nil || !info.IsDir() {
		return errIsolatedCustody
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || (stat.Uid != 0 && stat.Uid != brokerUID) {
		return errIsolatedCustody
	}
	if !trustedDirMode(stat.Uid, info.Mode()) {
		return errIsolatedCustody
	}
	return nil
}

func trustedDirMode(uid uint32, mode os.FileMode) bool {
	if mode.Perm()&0o022 == 0 {
		return true
	}
	// Root-owned sticky directories (e.g. /tmp) prevent unprivileged users
	// from renaming or removing entries they do not own.
	return uid == 0 && mode&os.ModeSticky != 0
}

// checkBinaryCustody verifies an executable used by the broker cannot be
// replaced or modified by any unprivileged agent identity, returning its
// verified canonical path. When allowSymlink is false (e.g. --alert-command),
// the binary itself must be a regular non-symlink file in a trusted directory.
func checkBinaryCustody(path string, brokerUID uint32, allowSymlink bool) (string, error) {
	if !filepath.IsAbs(path) {
		return "", errIsolatedCustody
	}
	clean := filepath.Clean(path)
	resolvedDir, err := resolveTrustedDir(filepath.Dir(clean), brokerUID, 0)
	if err != nil {
		return "", err
	}
	linfo, err := os.Lstat(clean)
	if err != nil {
		return "", errIsolatedCustody
	}
	lstat, ok := linfo.Sys().(*syscall.Stat_t)
	if !ok || (lstat.Uid != 0 && lstat.Uid != brokerUID) {
		return "", errIsolatedCustody
	}
	resolved := filepath.Join(resolvedDir, filepath.Base(clean))
	if linfo.Mode()&os.ModeSymlink != 0 {
		if !allowSymlink {
			return "", errIsolatedCustody
		}
		target, err := os.Readlink(clean)
		if err != nil {
			return "", errIsolatedCustody
		}
		if !filepath.IsAbs(target) {
			target = filepath.Join(resolvedDir, target)
		}
		return checkBinaryCustodyTarget(target, brokerUID, 1)
	}
	if err := checkRegularBinaryInfo(linfo, brokerUID); err != nil {
		return "", err
	}
	return resolved, nil
}

func checkBinaryCustodyTarget(path string, brokerUID uint32, depth int) (string, error) {
	if depth > maxSymlinkHops || !filepath.IsAbs(path) {
		return "", errIsolatedCustody
	}
	clean := filepath.Clean(path)
	resolvedDir, err := resolveTrustedDir(filepath.Dir(clean), brokerUID, depth)
	if err != nil {
		return "", err
	}
	linfo, err := os.Lstat(clean)
	if err != nil {
		return "", errIsolatedCustody
	}
	lstat, ok := linfo.Sys().(*syscall.Stat_t)
	if !ok || (lstat.Uid != 0 && lstat.Uid != brokerUID) {
		return "", errIsolatedCustody
	}
	if linfo.Mode()&os.ModeSymlink != 0 {
		target, err := os.Readlink(clean)
		if err != nil {
			return "", errIsolatedCustody
		}
		if !filepath.IsAbs(target) {
			target = filepath.Join(resolvedDir, target)
		}
		return checkBinaryCustodyTarget(target, brokerUID, depth+1)
	}
	if err := checkRegularBinaryInfo(linfo, brokerUID); err != nil {
		return "", err
	}
	return filepath.Join(resolvedDir, filepath.Base(clean)), nil
}

func checkRegularBinaryInfo(info os.FileInfo, brokerUID uint32) error {
	if !info.Mode().IsRegular() {
		return errIsolatedCustody
	}
	if info.Mode()&(os.ModeSetuid|os.ModeSetgid) != 0 {
		return errIsolatedCustody
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || (stat.Uid != 0 && stat.Uid != brokerUID) {
		return errIsolatedCustody
	}
	if info.Mode().Perm()&0o022 != 0 {
		return errIsolatedCustody
	}
	return nil
}

// checkVaultCustody requires the vault file, its parent directory, and any
// SQLite sidecars to be real (non-symlink) files owned exclusively by the
// broker with no group or other permissions.
func checkVaultCustody(vaultPath string, brokerUID uint32) error {
	if !validIsolatedAbsPath(vaultPath) {
		return errIsolatedCustody
	}
	dir := filepath.Dir(vaultPath)
	if err := checkOwnedBrokerOnly(dir, os.ModeDir, brokerUID); err != nil {
		return err
	}
	if err := checkTrustedAncestors(dir, brokerUID); err != nil {
		return err
	}
	if err := checkOwnedBrokerOnly(vaultPath, 0, brokerUID); err != nil {
		return err
	}
	for _, suffix := range []string{"-journal", "-wal", "-shm"} {
		sidecar := vaultPath + suffix
		if _, err := os.Lstat(sidecar); err == nil {
			if err := checkOwnedBrokerOnly(sidecar, 0, brokerUID); err != nil {
				return err
			}
		} else if !errors.Is(err, os.ErrNotExist) {
			return errIsolatedCustody
		}
	}
	return nil
}

func checkOwnedBrokerOnly(path string, kind os.FileMode, brokerUID uint32) error {
	info, err := os.Lstat(path)
	if err != nil {
		return errIsolatedCustody
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat.Uid != brokerUID {
		return errIsolatedCustody
	}
	if info.Mode()&os.ModeType != kind || info.Mode().Perm()&0o077 != 0 {
		return errIsolatedCustody
	}
	return nil
}

// loadIsolatedConfig verifies custody of the configuration file and its
// directory, opens it without following symlinks, and strictly validates every
// peer-to-agent binding against the broker's own UID, primary GID, and
// supplementary groups.
func loadIsolatedConfig(path string, brokerUID, brokerGID uint32, brokerGroups []uint32) (isolatedConfig, error) {
	if !validIsolatedAbsPath(path) {
		return isolatedConfig{}, errIsolatedConfig
	}
	dir := filepath.Dir(path)
	dirInfo, err := os.Lstat(dir)
	if err != nil || !dirInfo.IsDir() {
		return isolatedConfig{}, errIsolatedCustody
	}
	dirStat, ok := dirInfo.Sys().(*syscall.Stat_t)
	if !ok {
		return isolatedConfig{}, errIsolatedCustody
	}
	// Parent directory must be broker-only (0700) or root-owned non-writable
	// by group/other (e.g. /etc/tremelay 0755 or 0750).
	switch dirStat.Uid {
	case brokerUID:
		if dirInfo.Mode().Perm()&0o077 != 0 {
			return isolatedConfig{}, errIsolatedCustody
		}
	case 0:
		if dirInfo.Mode().Perm()&0o022 != 0 {
			return isolatedConfig{}, errIsolatedCustody
		}
	default:
		return isolatedConfig{}, errIsolatedCustody
	}
	if err := checkTrustedAncestors(dir, brokerUID); err != nil {
		return isolatedConfig{}, err
	}
	linfo, err := os.Lstat(path)
	if err != nil || !linfo.Mode().IsRegular() {
		return isolatedConfig{}, errIsolatedCustody
	}
	lstat, ok := linfo.Sys().(*syscall.Stat_t)
	if !ok || lstat.Uid != brokerUID || linfo.Mode().Perm()&0o077 != 0 {
		return isolatedConfig{}, errIsolatedCustody
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return isolatedConfig{}, errIsolatedCustody
	}
	defer f.Close()
	finfo, err := f.Stat()
	if err != nil || !os.SameFile(linfo, finfo) {
		return isolatedConfig{}, errIsolatedCustody
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxIsolatedConfigSize+1))
	if err != nil || len(raw) > maxIsolatedConfigSize {
		return isolatedConfig{}, errIsolatedConfig
	}
	cfg, err := decodeIsolatedConfig(raw)
	if err != nil {
		return isolatedConfig{}, err
	}
	if err := checkUnixSocketPathLen(cfg.ControlSocket); err != nil {
		return isolatedConfig{}, err
	}
	brokerGroupSet := make(map[uint32]struct{}, len(brokerGroups)+1)
	brokerGroupSet[brokerGID] = struct{}{}
	for _, g := range brokerGroups {
		brokerGroupSet[g] = struct{}{}
	}
	for _, a := range cfg.Agents {
		if a.UID == brokerUID {
			return isolatedConfig{}, errIsolatedConfig
		}
		if _, shared := brokerGroupSet[a.GID]; shared {
			return isolatedConfig{}, errIsolatedConfig
		}
		if err := checkUnixSocketPathLen(a.Socket); err != nil {
			return isolatedConfig{}, err
		}
	}
	return cfg, nil
}

// listenIsolatedEndpoints binds the broker-only control socket and each
// per-agent Unix socket inside its administrator-provisioned setgid directory.
func listenIsolatedEndpoints(cfg isolatedConfig, brokerUID uint32) (*isolatedEndpoints, error) {
	controlDir := filepath.Dir(cfg.ControlSocket)
	if err := checkTrustedAncestors(controlDir, brokerUID); err != nil {
		return nil, err
	}
	if info, err := os.Lstat(controlDir); err == nil {
		if !info.IsDir() {
			return nil, errIsolatedCustody
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, errIsolatedCustody
	}
	control, err := listenUserSocket(cfg.ControlSocket)
	if err != nil {
		return nil, err
	}
	if err := checkTrustedAncestors(controlDir, brokerUID); err != nil {
		control.Close()
		return nil, err
	}
	ep := &isolatedEndpoints{
		control: control,
		agents:  make([]isolatedAgentEndpoint, 0, len(cfg.Agents)),
	}
	for _, binding := range cfg.Agents {
		listener, err := listenIsolatedAgentSocket(binding, brokerUID)
		if err != nil {
			ep.Close()
			return nil, err
		}
		ep.agents = append(ep.agents, isolatedAgentEndpoint{
			binding:  binding,
			listener: listener,
		})
	}
	return ep, nil
}

// listenIsolatedAgentSocket binds one per-agent socket inside a broker-owned,
// agent-group-traversable setgid directory (mode 2750 or 2710) and chmods the
// socket to 0660 so only the broker and that agent's dedicated group can reach
// it. Kernel SO_PEERCRED UID verification still gates every accepted peer.
func listenIsolatedAgentSocket(binding isolatedAgentBinding, brokerUID uint32) (net.Listener, error) {
	if err := checkUnixSocketPathLen(binding.Socket); err != nil {
		return nil, err
	}
	dir := filepath.Dir(binding.Socket)
	dirInfo, err := os.Lstat(dir)
	if err != nil || !dirInfo.IsDir() {
		return nil, errIsolatedCustody
	}
	dirStat, ok := dirInfo.Sys().(*syscall.Stat_t)
	if !ok || dirStat.Uid != brokerUID || dirStat.Gid != binding.GID {
		return nil, errIsolatedCustody
	}
	perm := dirInfo.Mode().Perm()
	if dirInfo.Mode()&os.ModeSetgid == 0 || (perm != 0o750 && perm != 0o710) {
		return nil, errIsolatedCustody
	}
	if err := checkTrustedAncestors(dir, brokerUID); err != nil {
		return nil, err
	}
	if existing, err := os.Lstat(binding.Socket); err == nil {
		exStat, ok := existing.Sys().(*syscall.Stat_t)
		if !ok || existing.Mode()&os.ModeType != os.ModeSocket ||
			exStat.Uid != brokerUID || exStat.Gid != binding.GID ||
			existing.Mode().Perm()&0o007 != 0 {
			return nil, errIsolatedCustody
		}
		if conn, err := net.Dial("unix", binding.Socket); err == nil {
			conn.Close()
			return nil, errDaemonRunning
		}
		if err := os.Remove(binding.Socket); err != nil {
			return nil, errIsolatedCustody
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, errIsolatedCustody
	}
	listener, err := net.Listen("unix", binding.Socket)
	if err != nil {
		return nil, errIsolatedCustody
	}
	if err := os.Chmod(binding.Socket, 0o660); err != nil {
		listener.Close()
		return nil, errIsolatedCustody
	}
	bound, err := os.Lstat(binding.Socket)
	if err != nil {
		listener.Close()
		return nil, errIsolatedCustody
	}
	bStat, ok := bound.Sys().(*syscall.Stat_t)
	if !ok || bound.Mode()&os.ModeType != os.ModeSocket ||
		bStat.Uid != brokerUID || bStat.Gid != binding.GID ||
		bound.Mode().Perm() != 0o660 {
		listener.Close()
		return nil, errIsolatedCustody
	}
	return listener, nil
}

// isolatedPassphrase refuses TREMELAY_PASSPHRASE in the environment and reads
// unlock material only from a no-echo terminal or a private pipe owned by
// root (0) or brokerUID (deny by default).
func isolatedPassphrase(ctx context.Context, brokerUID uint32, getenv func(string) string, stdin io.Reader, stderr io.Writer) ([]byte, error) {
	if getenv != nil && getenv("TREMELAY_PASSPHRASE") != "" {
		return nil, errIsolatedPassphraseEnv
	}
	f, ok := stdin.(*os.File)
	if !ok || ctx.Err() != nil {
		return nil, vault.ErrPassphrase
	}
	if term.IsTerminal(int(f.Fd())) {
		terminal := term.NewTerminal(struct {
			io.Reader
			io.Writer
		}{stdin, io.Discard}, "")
		return readChangePassphrase(ctx, stdin, stderr, terminal, "passphrase: ")
	}
	info, err := f.Stat()
	if err != nil || info.Mode()&os.ModeNamedPipe == 0 || info.Mode().Perm()&0o077 != 0 {
		return nil, vault.ErrPassphrase
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || (stat.Uid != 0 && stat.Uid != brokerUID) {
		return nil, vault.ErrPassphrase
	}
	return readPipePassphrase(ctx, f)
}

func readPipePassphrase(ctx context.Context, r io.Reader) ([]byte, error) {
	type answer struct {
		pass []byte
		err  error
	}
	// Unbuffered channel (matching passphrase.go) so cancellation always takes
	// the <-done branch and wipes any late buffer.
	result := make(chan answer)
	done := make(chan struct{})
	defer close(done)
	go func() {
		buf := make([]byte, 0, 128)
		var one [1]byte
		for len(buf) <= maxIsolatedPassphraseLine {
			n, err := r.Read(one[:])
			if n == 1 {
				if one[0] == '\n' {
					break
				}
				buf = append(buf, one[0])
			}
			if err != nil {
				if errors.Is(err, io.EOF) {
					break
				}
				vault.Wipe(buf)
				select {
				case result <- answer{nil, vault.ErrPassphrase}:
				case <-done:
				}
				return
			}
		}
		if len(buf) > maxIsolatedPassphraseLine {
			vault.Wipe(buf)
			select {
			case result <- answer{nil, vault.ErrPassphrase}:
			case <-done:
			}
			return
		}
		if len(buf) > 0 && buf[len(buf)-1] == '\r' {
			buf[len(buf)-1] = 0
			buf = buf[:len(buf)-1]
		}
		if len(buf) == 0 {
			vault.Wipe(buf)
			select {
			case result <- answer{nil, vault.ErrPassphrase}:
			case <-done:
			}
			return
		}
		select {
		case result <- answer{buf, nil}:
		case <-done:
			vault.Wipe(buf)
		}
	}()
	select {
	case <-ctx.Done():
		return nil, vault.ErrPassphrase
	case got := <-result:
		if got.err != nil {
			vault.Wipe(got.pass)
			return nil, got.err
		}
		return got.pass, nil
	}
}

func loadBrowserConfig(path string, brokerUID uint32, vaultPath string, isoCfg isolatedConfig) (browsercdp.Config, error) {
	if !validIsolatedAbsPath(path) {
		return browsercdp.Config{}, browsercdp.ErrConfig
	}
	dir := filepath.Dir(path)
	dirInfo, err := os.Lstat(dir)
	if err != nil || !dirInfo.IsDir() {
		return browsercdp.Config{}, browsercdp.ErrCustody
	}
	dirStat, ok := dirInfo.Sys().(*syscall.Stat_t)
	if !ok {
		return browsercdp.Config{}, browsercdp.ErrCustody
	}
	switch dirStat.Uid {
	case brokerUID:
		if dirInfo.Mode().Perm()&0o077 != 0 {
			return browsercdp.Config{}, browsercdp.ErrCustody
		}
	case 0:
		if dirInfo.Mode().Perm()&0o022 != 0 {
			return browsercdp.Config{}, browsercdp.ErrCustody
		}
	default:
		return browsercdp.Config{}, browsercdp.ErrCustody
	}
	if err := checkTrustedAncestors(dir, brokerUID); err != nil {
		return browsercdp.Config{}, browsercdp.ErrCustody
	}
	linfo, err := os.Lstat(path)
	if err != nil || !linfo.Mode().IsRegular() {
		return browsercdp.Config{}, browsercdp.ErrCustody
	}
	lstat, ok := linfo.Sys().(*syscall.Stat_t)
	if !ok || lstat.Uid != brokerUID || linfo.Mode().Perm()&0o077 != 0 {
		return browsercdp.Config{}, browsercdp.ErrCustody
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return browsercdp.Config{}, browsercdp.ErrCustody
	}
	defer f.Close()
	finfo, err := f.Stat()
	if err != nil || !os.SameFile(linfo, finfo) {
		return browsercdp.Config{}, browsercdp.ErrCustody
	}
	raw, err := io.ReadAll(io.LimitReader(f, browsercdp.MaxConfigSize+1))
	if err != nil || len(raw) > browsercdp.MaxConfigSize {
		return browsercdp.Config{}, browsercdp.ErrConfig
	}
	bcfg, err := browsercdp.DecodeConfig(raw)
	if err != nil {
		return browsercdp.Config{}, err
	}
	// Ensure profile_root does not overlap the vault directory or any agent socket directory.
	vaultDir := filepath.Clean(filepath.Dir(vaultPath))
	profRoot := filepath.Clean(bcfg.ProfileRoot)
	if profRoot == vaultDir || strings.HasPrefix(profRoot, vaultDir+"/") || strings.HasPrefix(vaultDir, profRoot+"/") {
		return browsercdp.Config{}, browsercdp.ErrCustody
	}
	for _, a := range isoCfg.Agents {
		adir := filepath.Clean(filepath.Dir(a.Socket))
		if profRoot == adir || strings.HasPrefix(profRoot, adir+"/") || strings.HasPrefix(adir, profRoot+"/") {
			return browsercdp.Config{}, browsercdp.ErrCustody
		}
	}
	return bcfg, nil
}

func serveIsolatedDaemon(ctx context.Context, vaultPath, witnessPath string, idle, lifetime time.Duration, alertCommand, configPath, browserConfigPath string, startLocked, enableBrowserRead bool, getenv func(string) string, stdin io.Reader, stdout, stderr io.Writer) int {
	fail := func(message string) int {
		fmt.Fprintln(stderr, message)
		return 1
	}
	if getenv != nil && getenv("TREMELAY_PASSPHRASE") != "" {
		return fail(errIsolatedPassphraseEnv.Error())
	}
	brokerUID, brokerGID, brokerGroups, err := isolatedRuntimeCheck()
	if err != nil {
		return fail(err.Error())
	}
	exe, err := os.Executable()
	if err != nil {
		return fail(errIsolatedCustody.Error())
	}
	if _, err := checkBinaryCustody(exe, brokerUID, true); err != nil {
		return fail(errIsolatedCustody.Error())
	}
	resolvedAlert := ""
	if alertCommand != "" {
		resolvedAlert, err = checkBinaryCustody(alertCommand, brokerUID, false)
		if err != nil {
			return fail(errIsolatedCustody.Error())
		}
	}
	if err := checkVaultCustody(vaultPath, brokerUID); err != nil {
		return fail(err.Error())
	}
	if witnessPath != "" {
		if err := checkVaultCustody(witnessPath, brokerUID); err != nil {
			return fail(err.Error())
		}
	}
	rawCfg, err := loadIsolatedConfigRaw(configPath, brokerUID)
	if err != nil {
		return fail(err.Error())
	}
	cfgVer, err := peekIsolatedConfigVersion(rawCfg)
	if err != nil {
		return fail(err.Error())
	}
	if cfgVer == isolatedConfigV2Version {
		if browserConfigPath != "" {
			return fail(vault.ErrBrowserUnsupported.Error())
		}
		return serveIsolatedOrgDaemon(ctx, vaultPath, witnessPath, idle, lifetime, resolvedAlert, rawCfg, startLocked, brokerUID, brokerGID, brokerGroups, getenv, stdin, stdout, stderr)
	}
	if startLocked {
		return fail(errIsolatedConfig.Error())
	}
	cfg, err := loadIsolatedConfig(configPath, brokerUID, brokerGID, brokerGroups)
	if err != nil {
		return fail(err.Error())
	}
	var browserRunner *browsercdp.Runner
	var browserMaxConcurrent int
	if browserConfigPath != "" {
		bcfg, berr := loadBrowserConfig(browserConfigPath, brokerUID, vaultPath, cfg)
		if berr != nil {
			return fail(berr.Error())
		}
		browserRunner, berr = browsercdp.NewRunner(bcfg)
		if berr != nil {
			return fail(berr.Error())
		}
		browserMaxConcurrent = bcfg.MaxConcurrent
		defer func() { _ = browserRunner.CleanupOrphans() }()
	}
	endpoints, err := listenIsolatedEndpoints(cfg, brokerUID)
	if err != nil {
		return fail(err.Error())
	}
	defer endpoints.Close()
	pass, err := isolatedPassphrase(ctx, brokerUID, getenv, stdin, stderr)
	if err != nil {
		return fail(err.Error())
	}
	var session *vault.Session
	if witnessPath != "" {
		session, err = vault.UnlockWithWitness(vaultPath, witnessPath, pass, nil)
	} else {
		session, err = vault.Unlock(vaultPath, pass, nil)
	}
	vault.Wipe(pass)
	if err != nil {
		if errors.Is(err, vault.ErrWitness) {
			return fail(vault.ErrWitness.Error())
		}
		return fail("vault unlock failed")
	}
	if _, _, isOrg := session.OrgInfo(); isOrg {
		session.Lock()
		return fail(errIsolatedConfig.Error())
	}
	for _, binding := range cfg.Agents {
		ok, err := session.HasAgent(binding.AgentID)
		if err != nil || !ok {
			session.Lock()
			return fail(errIsolatedAgentUnknown.Error())
		}
	}
	if browserRunner != nil {
		if err := session.SetBrowserRunner(browserRunner, browserMaxConcurrent); err != nil {
			session.Lock()
			return fail(err.Error())
		}
	}
	if enableBrowserRead {
		if err := session.SetBrowserReadEnabled(true); err != nil {
			session.Lock()
			return fail(err.Error())
		}
	}
	absolute := time.NewTimer(lifetime)
	defer absolute.Stop()
	connCtx, cancelConns := context.WithCancel(ctx)
	d := &daemon{
		session: session,
		stderr:  stderr,
		ctx:     connCtx,
		idle:    idle,
		timer:   time.NewTimer(idle),
		locked:  make(chan struct{}),
	}
	defer d.timer.Stop()
	stopAlerts := startDaemonAlerts(resolvedAlert, session, d, stderr)
	defer stopAlerts()
	agentSlots := newIsolatedAdmission(isolatedMaxGlobalConns, isolatedMaxPerAgentConns)
	controlSlots := newIsolatedAdmission(isolatedMaxControlConns, isolatedMaxControlConns)
	d.conns.Go(func() {
		d.acceptIsolated(endpoints.control, controlSlots, brokerUID, d.handleControl)
	})
	for _, ep := range endpoints.agents {
		ep := ep
		d.conns.Go(func() {
			d.acceptIsolated(ep.listener, agentSlots, ep.binding.UID, func(conn net.Conn) {
				d.handleIsolatedAgent(conn, ep.binding)
			})
		})
	}
	if _, err := fmt.Fprintln(stdout, cfg.ControlSocket); err != nil {
		cancelConns()
		endpoints.Close()
		d.conns.Wait()
		stopAlerts()
		session.Lock()
		return fail("daemon endpoint could not be reported")
	}
	select {
	case <-ctx.Done():
	case <-d.locked:
	case <-d.timer.C:
	case <-absolute.C:
	case <-session.Rekeyed():
		fmt.Fprintln(stderr, errDaemonRekeyed.Error())
	}
	cancelConns()
	endpoints.Close()
	d.conns.Wait()
	stopAlerts()
	session.Lock()
	if d.fault.Load() {
		return 1
	}
	return 0
}

// acceptIsolated bounds concurrent connections globally and per UID before
// allocating a handler goroutine, and does not touch idle-timeout accounting
// until a connection actually authenticates (stopping silent pre-auth sockets
// from defeating --idle-timeout or exhausting broker FDs).
func (d *daemon) acceptIsolated(listener net.Listener, slots *isolatedAdmission, bucketUID uint32, handler func(net.Conn)) {
	err := acceptLoop(d.ctx, listener, acceptRetryLimit, func(conn net.Conn) {
		if !slots.tryAcquire(bucketUID) {
			_ = conn.Close()
			return
		}
		d.conns.Add(1)
		go func() {
			defer d.conns.Done()
			defer slots.release(bucketUID)
			handler(conn)
		}()
	})
	if err != nil {
		fmt.Fprintln(d.stderr, err.Error())
		d.fault.Store(true)
		d.requestLock()
	}
}

// handleControl serves the broker-only control socket in isolated mode. Only
// the broker's own UID may connect, and LOCK is the sole accepted verb.
func (d *daemon) handleControl(conn net.Conn) {
	defer conn.Close()
	if !daemonPeerAllowed(conn) {
		return
	}
	stopHandshake := context.AfterFunc(d.ctx, func() { conn.Close() })
	defer func() { stopHandshake() }()
	if conn.SetDeadline(time.Now().Add(daemonHelloReadWait)) != nil {
		return
	}
	verb, token, err := readDaemonHello(conn)
	defer vault.Wipe(token)
	if err != nil || verb != daemonVerbLock {
		_, _ = io.WriteString(conn, daemonErr)
		return
	}
	_, _ = io.WriteString(conn, daemonOK)
	d.requestLock()
}

// handleIsolatedAgent serves one per-agent socket. Every accepted connection
// must carry the exact kernel-verified UID provisioned for this endpoint, LOCK
// is unconditionally refused, and the bearer token must resolve to the exact
// mapped agent ID. Idle accounting begins only after authentication succeeds.
func (d *daemon) handleIsolatedAgent(conn net.Conn, binding isolatedAgentBinding) {
	defer conn.Close()
	if binding.UID == 0 || binding.UID == uint32(os.Getuid()) || !peerHasUID(conn, binding.UID) {
		return // Unmapped or foreign peer gets no answer and no audit attribution.
	}
	stopHandshake := context.AfterFunc(d.ctx, func() { conn.Close() })
	defer func() { stopHandshake() }()
	if conn.SetDeadline(time.Now().Add(daemonHelloReadWait)) != nil {
		return
	}
	verb, token, err := readDaemonHello(conn)
	defer vault.Wipe(token)
	if err != nil || verb == daemonVerbLock {
		_, _ = io.WriteString(conn, daemonErr)
		return
	}
	if conn.SetDeadline(time.Time{}) != nil {
		return
	}
	principal, err := d.session.AuthenticateBoundAgentToken(d.ctx, binding.AgentID, token)
	vault.Wipe(token)
	if err != nil {
		d.checkTerminal(err)
		_, _ = io.WriteString(conn, daemonErr)
		return
	}
	if !d.enter() {
		_, _ = io.WriteString(conn, daemonErr)
		return
	}
	defer d.leave()
	d.serveAuthenticated(conn, verb, principal, stopHandshake)
}

// daemonDialIsolated connects an agent client to an isolated broker socket and
// verifies both the socket's ownership/permissions and the kernel-reported
// peer UID before returning the connection (before any token byte is sent).
func daemonDialIsolated(socketPath string, brokerUID uint32) (net.Conn, error) {
	if brokerUID == 0 || brokerUID == uint32(os.Getuid()) {
		return nil, errIsolatedBrokerUID
	}
	if socketPath == "" {
		return nil, errIsolatedSocketRequired
	}
	if !filepath.IsAbs(socketPath) {
		return nil, errDaemonSocketRelative
	}
	if err := checkUnixSocketPathLen(socketPath); err != nil {
		return nil, err
	}
	info, err := os.Lstat(socketPath)
	if err != nil || info.Mode()&os.ModeType != os.ModeSocket {
		return nil, errDaemonEndpoint
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat.Uid != brokerUID || info.Mode().Perm()&0o007 != 0 {
		return nil, errDaemonEndpoint
	}
	conn, err := net.Dial("unix", socketPath)
	if err != nil {
		return nil, err
	}
	if !peerHasUID(conn, brokerUID) {
		conn.Close()
		return nil, errDaemonEndpoint
	}
	return conn, nil
}
