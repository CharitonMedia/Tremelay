//go:build linux || darwin

package main

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"syscall"
)

const (
	daemonSocketName   = "daemon.sock"
	sshAgentSocketName = "ssh-agent.sock"
)

// checkUnixSocketPathLen applies the kernel's sun_path limit, NUL included.
func checkUnixSocketPathLen(path string) error {
	max := len(syscall.RawSockaddrUnix{}.Path) - 1
	if n := len(path); n > max {
		return &daemonSocketTooLongError{n: n, limit: max}
	}
	return nil
}

// daemonDir is the user-only directory that holds the endpoint. XDG_RUNTIME_DIR
// is already a per-user directory the OS clears on logout; the fallback is a
// uid-named directory this process creates and checks itself.
func daemonDir(getenv func(string) string) string {
	if getenv != nil {
		if run := getenv("XDG_RUNTIME_DIR"); filepath.IsAbs(run) {
			return filepath.Join(run, "tremelay")
		}
	}
	return filepath.Join(os.TempDir(), fmt.Sprintf("tremelay-%d", os.Getuid()))
}

// daemonEndpoint is the Unix domain socket both daemon and clients use.
func daemonEndpoint(getenv func(string) string) (string, error) {
	if getenv != nil {
		if override := getenv(daemonSocketEnv); override != "" {
			if !filepath.IsAbs(override) {
				return "", errDaemonSocketRelative
			}
			if err := checkUnixSocketPathLen(override); err != nil {
				return "", err
			}
			return override, nil
		}
	}
	path := filepath.Join(daemonDir(getenv), daemonSocketName)
	if err := checkUnixSocketPathLen(path); err != nil {
		return "", err
	}
	return path, nil
}

// sshAgentDefaultSocket sits beside the daemon endpoint, in the same
// already-verified user-only directory, including a TREMELAY_DAEMON_SOCKET one.
func sshAgentDefaultSocket(getenv func(string) string) string {
	return sshAgentDefaultSocketFor(getenv, daemonTarget{})
}

// sshAgentDefaultSocketFor keeps desktop ssh-agent beside the daemon socket,
// while isolated mode places the agent's local ssh-agent socket inside the
// agent's own runtime directory rather than the broker-owned endpoint dir.
func sshAgentDefaultSocketFor(getenv func(string) string, target daemonTarget) string {
	if _, isolated, _ := parseIsolatedBrokerUID(target.brokerUID, getenv); isolated {
		return filepath.Join(daemonDir(getenv), sshAgentSocketName)
	}
	if target.socket != "" && filepath.IsAbs(target.socket) {
		return filepath.Join(filepath.Dir(target.socket), sshAgentSocketName)
	}
	if path, err := daemonEndpoint(getenv); err == nil {
		return filepath.Join(filepath.Dir(path), sshAgentSocketName)
	}
	return filepath.Join(daemonDir(getenv), sshAgentSocketName)
}

func daemonListen(getenv func(string) string) (net.Listener, string, error) {
	path, err := daemonEndpoint(getenv)
	if err != nil {
		return nil, "", err
	}
	listener, err := listenUserSocket(path)
	if err != nil {
		return nil, "", err
	}
	return listener, path, nil
}

// listenUserSocket refuses to serve on anything but a directory and socket
// this uid owns with no group or other access. An existing socket that still
// answers is a running endpoint, not a stale file to replace.
func listenUserSocket(path string) (net.Listener, error) {
	if !filepath.IsAbs(path) {
		return nil, errDaemonEndpoint
	}
	if err := checkUnixSocketPathLen(path); err != nil {
		return nil, err
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, errDaemonEndpoint
	}
	if err := ownedExclusively(dir, os.ModeDir); err != nil {
		return nil, err
	}
	// Checking for a live socket, removing a stale one and binding are three
	// steps. Two daemons started together against one stale socket could both
	// pass them: one ended up unlocked behind an unlinked socket nobody could
	// reach to lock it, and when it exited it removed the other's socket. An
	// exclusive lock on a file beside the socket, held for the life of the
	// listener, lets one in. The kernel drops it when the process dies.
	lock, err := os.OpenFile(path+".lock", os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return nil, errDaemonEndpoint
	}
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		lock.Close()
		return nil, errDaemonRunning
	}
	if _, err := os.Lstat(path); err == nil {
		if err := ownedExclusively(path, os.ModeSocket); err != nil {
			lock.Close()
			return nil, err
		}
		if conn, err := net.Dial("unix", path); err == nil {
			conn.Close()
			lock.Close()
			return nil, errDaemonRunning
		}
		if err := os.Remove(path); err != nil {
			lock.Close()
			return nil, errDaemonEndpoint
		}
	}
	listener, err := net.Listen("unix", path)
	if err != nil {
		lock.Close()
		return nil, errDaemonEndpoint
	}
	// Bind inherits the process umask. The 0700 parent already excludes other
	// users during that window; this makes the socket itself user-only too.
	if err := os.Chmod(path, 0o600); err != nil {
		listener.Close()
		lock.Close()
		return nil, errDaemonEndpoint
	}
	return lockedListener{listener, lock}, nil
}

// lockedListener releases the endpoint's lock after its socket is closed.
type lockedListener struct {
	net.Listener
	lock *os.File
}

func (l lockedListener) Close() error {
	err := l.Listener.Close()
	l.lock.Close()
	return err
}

// daemonDial sends the agent token only to a daemon the kernel reports as
// this uid. Without XDG_RUNTIME_DIR the endpoint is under the shared temp dir,
// where another user can create the path first.
func daemonDial(getenv func(string) string) (net.Conn, error) {
	return daemonDialTarget(getenv, daemonTarget{})
}

func daemonDialTarget(getenv func(string) string, target daemonTarget) (net.Conn, error) {
	brokerUID, isolated, err := parseIsolatedBrokerUID(target.brokerUID, getenv)
	if isolated {
		if !isolatedModeSupported {
			return nil, errIsolatedUnsupported
		}
		if err != nil {
			return nil, err
		}
		socketPath := target.socket
		if socketPath == "" && getenv != nil {
			socketPath = getenv(daemonSocketEnv)
		}
		return daemonDialIsolated(socketPath, brokerUID)
	}
	if target.socket != "" {
		if !filepath.IsAbs(target.socket) {
			return nil, errDaemonSocketRelative
		}
		return dialSelf(target.socket, os.Getuid())
	}
	path, err := daemonEndpoint(getenv)
	if err != nil {
		return nil, err
	}
	return dialSelf(path, os.Getuid())
}

func dialSelf(path string, self int) (net.Conn, error) {
	if err := checkUnixSocketPathLen(path); err != nil {
		return nil, err
	}
	conn, err := net.Dial("unix", path)
	if err != nil {
		return nil, err
	}
	if !peerIsSelf(conn, self) {
		conn.Close()
		return nil, errDaemonEndpoint
	}
	return conn, nil
}

// userOnlyFile refuses a token file any other user can read. Mode 0 is the
// regular-file case of the same ownership and permission rule the endpoint
// directory and socket are held to.
func userOnlyFile(path string) error {
	if ownedExclusively(path, 0) != nil {
		return errAgentToken
	}
	return nil
}

// createUserOnlyFile writes a new token file nothing but this user can read.
func createUserOnlyFile(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
}

// ownedExclusively requires the exact file type, this uid as owner, and no
// group or other permission bits.
func ownedExclusively(path string, kind os.FileMode) error {
	info, err := os.Lstat(path)
	if err != nil {
		return errDaemonEndpoint
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || int(stat.Uid) != os.Getuid() {
		return errDaemonEndpoint
	}
	if info.Mode()&os.ModeType != kind || info.Mode().Perm()&0o077 != 0 {
		return errDaemonEndpoint
	}
	return nil
}

// daemonPeerAllowed requires the connected peer to run as self. A Unix socket
// inside a 0700 directory already restricts who can reach it; this is the
// independent kernel-reported check that does not depend on path permissions.
func daemonPeerAllowed(conn net.Conn) bool { return peerIsSelf(conn, os.Getuid()) }

func peerIsSelf(conn net.Conn, self int) bool {
	if self < 0 {
		return false
	}
	return peerHasUID(conn, uint32(self))
}

func peerHasUID(conn net.Conn, want uint32) bool {
	unixConn, ok := conn.(*net.UnixConn)
	if !ok {
		return false
	}
	raw, err := unixConn.SyscallConn()
	if err != nil {
		return false
	}
	var uid uint32
	var valid bool
	if err := raw.Control(func(fd uintptr) { uid, valid = peerUID(int(fd)) }); err != nil {
		return false
	}
	return valid && uid == want
}
