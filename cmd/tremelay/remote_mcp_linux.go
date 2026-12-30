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
	"sync"
	"syscall"
	"time"

	"github.com/CharitonMedia/Tremelay/internal/vault"
)

const remoteMCPModeSupported = true

// loadBrokerSecretFile reads a non-symlink regular file owned exclusively by
// brokerUID with mode & 0o077 == 0 (0400/0600) in a broker-only (0700) or
// root-owned non-writable (mode & 0o022 == 0) directory with trusted ancestors.
func loadBrokerSecretFile(path string, brokerUID uint32, maxBytes int64) ([]byte, error) {
	raw, _, err := loadBrokerSecretFileWithStat(path, brokerUID, maxBytes)
	return raw, err
}

func loadBrokerSecretFileWithStat(path string, brokerUID uint32, maxBytes int64) ([]byte, os.FileInfo, error) {
	if !validIsolatedAbsPath(path) {
		return nil, nil, errRemoteMCPCustody
	}
	dir := filepath.Dir(path)
	if err := checkConfigParentDir(dir, brokerUID); err != nil {
		return nil, nil, err
	}
	linfo, err := os.Lstat(path)
	if err != nil || !linfo.Mode().IsRegular() {
		return nil, nil, errRemoteMCPCustody
	}
	lstat, ok := linfo.Sys().(*syscall.Stat_t)
	if !ok || lstat.Uid != brokerUID || linfo.Mode().Perm()&0o077 != 0 {
		return nil, nil, errRemoteMCPCustody
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, nil, errRemoteMCPCustody
	}
	defer f.Close()
	finfo, err := f.Stat()
	if err != nil || !os.SameFile(linfo, finfo) {
		return nil, nil, errRemoteMCPCustody
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil || int64(len(raw)) > maxBytes {
		vault.Wipe(raw)
		return nil, nil, errRemoteMCPCustody
	}
	return raw, finfo, nil
}

// loadBrokerPublicFile reads a non-symlink regular certificate/CA file owned
// by root or brokerUID and not writable by group or other (mode & 0o022 == 0).
func loadBrokerPublicFile(path string, brokerUID uint32, maxBytes int64) ([]byte, error) {
	if !validIsolatedAbsPath(path) {
		return nil, errRemoteMCPCustody
	}
	dir := filepath.Dir(path)
	if err := checkConfigParentDir(dir, brokerUID); err != nil {
		return nil, err
	}
	linfo, err := os.Lstat(path)
	if err != nil || !linfo.Mode().IsRegular() {
		return nil, errRemoteMCPCustody
	}
	lstat, ok := linfo.Sys().(*syscall.Stat_t)
	if !ok || (lstat.Uid != 0 && lstat.Uid != brokerUID) || linfo.Mode().Perm()&0o022 != 0 {
		return nil, errRemoteMCPCustody
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, errRemoteMCPCustody
	}
	defer f.Close()
	finfo, err := f.Stat()
	if err != nil || !os.SameFile(linfo, finfo) {
		return nil, errRemoteMCPCustody
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil || int64(len(raw)) > maxBytes {
		return nil, errRemoteMCPCustody
	}
	return raw, nil
}

func checkConfigParentDir(dir string, brokerUID uint32) error {
	dirInfo, err := os.Lstat(dir)
	if err != nil || !dirInfo.IsDir() {
		return errRemoteMCPCustody
	}
	dirStat, ok := dirInfo.Sys().(*syscall.Stat_t)
	if !ok {
		return errRemoteMCPCustody
	}
	switch dirStat.Uid {
	case brokerUID:
		if dirInfo.Mode().Perm()&0o077 != 0 {
			return errRemoteMCPCustody
		}
	case 0:
		if dirInfo.Mode().Perm()&0o022 != 0 {
			return errRemoteMCPCustody
		}
	default:
		return errRemoteMCPCustody
	}
	if err := checkTrustedAncestors(dir, brokerUID); err != nil {
		return errRemoteMCPCustody
	}
	return nil
}

// liveEnrollmentLoader reloads enrollments.json whenever its stat identity
// (dev, ino, size, mtime, mode, uid) changes, always re-verifying custody and
// failing closed if the file disappears, widens, or becomes corrupt.
type liveEnrollmentLoader struct {
	path      string
	brokerUID uint32

	mu      sync.Mutex
	loaded  bool
	dev     uint64
	ino     uint64
	size    int64
	mtimeNS int64
	snap    enrollmentSnapshot
}

func newLiveEnrollmentLoader(path string, brokerUID uint32) *liveEnrollmentLoader {
	return &liveEnrollmentLoader{path: path, brokerUID: brokerUID}
}

func (l *liveEnrollmentLoader) Load() (enrollmentSnapshot, error) {
	if !validIsolatedAbsPath(l.path) {
		l.invalidate()
		return enrollmentSnapshot{}, errRemoteMCPCustody
	}
	if err := checkConfigParentDir(filepath.Dir(l.path), l.brokerUID); err != nil {
		l.invalidate()
		return enrollmentSnapshot{}, err
	}
	info, err := os.Lstat(l.path)
	if err != nil || !info.Mode().IsRegular() {
		l.invalidate()
		return enrollmentSnapshot{}, errRemoteMCPCustody
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || st.Uid != l.brokerUID || info.Mode().Perm()&0o077 != 0 {
		l.invalidate()
		return enrollmentSnapshot{}, errRemoteMCPCustody
	}
	mtime := info.ModTime().UnixNano()
	l.mu.Lock()
	if l.loaded && uint64(st.Dev) == l.dev && uint64(st.Ino) == l.ino && info.Size() == l.size && mtime == l.mtimeNS {
		snap := l.snap
		l.mu.Unlock()
		return snap, nil
	}
	l.mu.Unlock()

	raw, finfo, err := loadBrokerSecretFileWithStat(l.path, l.brokerUID, maxRemoteConfigSize)
	if err != nil {
		l.invalidate()
		return enrollmentSnapshot{}, err
	}
	fst, ok := finfo.Sys().(*syscall.Stat_t)
	if !ok {
		l.invalidate()
		return enrollmentSnapshot{}, errRemoteMCPCustody
	}
	snap, err := decodeEnrollmentRegistry(raw)
	if err != nil {
		l.invalidate()
		return enrollmentSnapshot{}, err
	}
	l.mu.Lock()
	l.loaded = true
	l.dev = uint64(fst.Dev)
	l.ino = uint64(fst.Ino)
	l.size = finfo.Size()
	l.mtimeNS = finfo.ModTime().UnixNano()
	l.snap = snap
	l.mu.Unlock()
	return snap, nil
}

func (l *liveEnrollmentLoader) invalidate() {
	l.mu.Lock()
	l.loaded = false
	l.snap = enrollmentSnapshot{}
	l.mu.Unlock()
}

func loadRemoteConfigLinux(path string, brokerUID uint32) (remoteConfig, error) {
	raw, err := loadBrokerSecretFile(path, brokerUID, maxRemoteConfigSize)
	if err != nil {
		return remoteConfig{}, err
	}
	cfg, err := decodeRemoteConfig(raw)
	if err != nil {
		return remoteConfig{}, err
	}
	if err := checkUnixSocketPathLen(cfg.ControlSocket); err != nil {
		return remoteConfig{}, errRemoteMCPConfig
	}
	return cfg, nil
}

func serveRemoteMCP(ctx context.Context, vaultPath, witnessPath string, idle, lifetime time.Duration, alertCommand, configPath string, getenv func(string) string, stdin io.Reader, stdout, stderr io.Writer) int {
	fail := func(message string) int {
		fmt.Fprintln(stderr, message)
		return 1
	}
	if getenv != nil && getenv("TREMELAY_PASSPHRASE") != "" {
		return fail(errRemoteMCPPassphraseEnv.Error())
	}
	brokerUID, _, _, err := isolatedRuntimeCheck()
	if err != nil {
		return fail(err.Error())
	}
	exe, err := os.Executable()
	if err != nil {
		return fail(errRemoteMCPCustody.Error())
	}
	if _, err := checkBinaryCustody(exe, brokerUID, true); err != nil {
		return fail(errRemoteMCPCustody.Error())
	}
	resolvedAlert := ""
	if alertCommand != "" {
		resolvedAlert, err = checkBinaryCustody(alertCommand, brokerUID, false)
		if err != nil {
			return fail(errRemoteMCPCustody.Error())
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
	cfg, err := loadRemoteConfigLinux(configPath, brokerUID)
	if err != nil {
		return fail(err.Error())
	}
	if cfg.limits.SessionIdleTimeout > idle {
		return fail(errRemoteMCPConfig.Error())
	}

	// Validate and load TLS material and enrollment registry BEFORE requesting
	// the vault passphrase.
	certPEM, err := loadBrokerPublicFile(cfg.TLS.ServerCertFile, brokerUID, maxRemoteConfigSize)
	if err != nil {
		return fail(err.Error())
	}
	keyPEM, err := loadBrokerSecretFile(cfg.TLS.ServerKeyFile, brokerUID, maxRemoteConfigSize)
	if err != nil {
		return fail(err.Error())
	}
	clientCAPEM, err := loadBrokerPublicFile(cfg.TLS.ClientCAFile, brokerUID, maxRemoteConfigSize)
	if err != nil {
		vault.Wipe(keyPEM)
		return fail(err.Error())
	}
	tlsCfg, err := buildRemoteServerTLS(certPEM, keyPEM, clientCAPEM, cfg.ServerName, time.Now)
	vault.Wipe(keyPEM)
	if err != nil {
		return fail(err.Error())
	}
	loader := newLiveEnrollmentLoader(cfg.EnrollmentRegistry, brokerUID)
	initialReg, err := loader.Load()
	if err != nil {
		return fail(err.Error())
	}

	// Bind local broker-only control socket (ADR 0033 custody, LOCK verb only).
	controlDir := filepath.Dir(cfg.ControlSocket)
	if err := checkTrustedAncestors(controlDir, brokerUID); err != nil {
		return fail(errRemoteMCPCustody.Error())
	}
	if info, err := os.Lstat(controlDir); err == nil {
		if !info.IsDir() {
			return fail(errRemoteMCPCustody.Error())
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return fail(errRemoteMCPCustody.Error())
	}
	controlLis, err := listenUserSocket(cfg.ControlSocket)
	if err != nil {
		return fail(err.Error())
	}
	defer controlLis.Close()
	if err := checkTrustedAncestors(controlDir, brokerUID); err != nil {
		return fail(errRemoteMCPCustody.Error())
	}

	// Bind explicit TCP listener before asking for passphrase so address/port
	// errors fail immediately.
	tcpLis, err := net.Listen("tcp", cfg.ListenAddr)
	if err != nil {
		return fail("remote MCP listener failed to bind")
	}
	defer tcpLis.Close()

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
	for _, entry := range initialReg.byCert {
		if entry.Revoked {
			continue
		}
		ok, err := session.HasAgent(entry.AgentID)
		if err != nil || !ok {
			session.Lock()
			return fail(errRemoteMCPAgentUnknown.Error())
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

	// Broker idle timer resets ONLY on active authenticated MCP requests,
	// never on idle keep-alive sockets or slow garbage (RM-07).
	var idleMu sync.Mutex
	activeReqs := 0
	onBeginActive := func() {
		idleMu.Lock()
		activeReqs++
		if activeReqs == 1 {
			d.timer.Stop()
		}
		idleMu.Unlock()
	}
	onEndActive := func() {
		idleMu.Lock()
		if activeReqs > 0 {
			activeReqs--
			if activeReqs == 0 {
				d.timer.Reset(idle)
			}
		}
		idleMu.Unlock()
	}

	srv, err := newRemoteMCPServer(connCtx, remoteServerOptions{
		Session:       session,
		ServerName:    cfg.ServerName,
		ListenPort:    cfg.listenPort,
		Limits:        cfg.limits,
		TLSConfig:     tlsCfg,
		LoadRegistry:  loader.Load,
		Now:           time.Now,
		OnTerminal:    d.checkTerminal,
		OnBeginActive: onBeginActive,
		OnEndActive:   onEndActive,
	})
	if err != nil {
		cancelConns()
		stopAlerts()
		session.Lock()
		return fail(err.Error())
	}

	controlSlots := newIsolatedAdmission(isolatedMaxControlConns, isolatedMaxControlConns)
	d.conns.Go(func() {
		d.acceptIsolated(controlLis, controlSlots, brokerUID, d.handleControl)
	})
	srv.Start(tcpLis, tlsCfg)

	if _, err := fmt.Fprintf(stdout, "https://%s%s\n", tcpLis.Addr().String(), remoteMCPPath); err != nil {
		cancelConns()
		srv.Shutdown()
		controlLis.Close()
		d.conns.Wait()
		stopAlerts()
		session.Lock()
		return fail("remote MCP endpoint could not be reported")
	}

	select {
	case <-ctx.Done():
	case <-d.locked:
	case <-d.timer.C:
	case <-absolute.C:
	case <-session.Rekeyed():
		fmt.Fprintln(stderr, errDaemonRekeyed.Error())
	}

	// Drain and join all remote MCP sessions/HTTP handlers and local control
	// connections before locking and zeroising the vault session.
	cancelConns()
	srv.Shutdown()
	controlLis.Close()
	d.conns.Wait()
	stopAlerts()
	session.Lock()
	if d.fault.Load() {
		return 1
	}
	return 0
}
