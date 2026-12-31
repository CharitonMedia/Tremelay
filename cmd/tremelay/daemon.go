package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/CharitonMedia/Tremelay/internal/vault"
	"golang.org/x/term"
)

const (
	daemonUsage = "usage: tremelay daemon --vault PATH [--witness PATH] [--idle-timeout 1h] [--max-unlock-time 24h] [--alert-command /absolute/path] [--mode desktop|isolated] [--isolated-config /absolute/path] [--enable-browser-login-prototype --browser-config /absolute/path [--enable-browser-read]] [--start-locked]"
	lockUsage   = "usage: tremelay lock"

	// The handshake is one bounded line. Its only verbs are agent token
	// authentication, the same authentication for one ssh-agent conversation,
	// and the owner's lock-and-exit request. There is no human control-plane
	// operation and no raw-secret retrieval path on this wire.
	daemonHello        = "TREMELAY/1 "
	daemonVerbAuth     = "AUTH "
	daemonVerbSSHAgent = "SSHAGENT "
	daemonVerbLock     = "LOCK"
	daemonOK           = "OK\n"
	daemonErr          = "ERR\n"
	maxDaemonHello     = 96
	maxDaemonAnswer    = 8
	// Bounds only the first handshake line (slowloris defence).
	daemonHelloReadWait = 10 * time.Second

	minIdleTimeout = time.Second
	// A failed Accept is retried from floor to cap for at most limit.
	acceptRetryFloor      = 5 * time.Millisecond
	acceptRetryCap        = time.Second
	acceptRetryLimit      = 30 * time.Second
	maxIdleTimeout        = 24 * time.Hour
	maxDaemonConnections  = 64
	defaultUnlockLifetime = 24 * time.Hour
)

// Client wait for daemon OK after sending the hello. Must cover one
// AuthenticateAgentToken audit commit under SQLite busy_timeout (5s) and
// heavy CPU contention; issue #110 saw multi-second handshakes on a loaded host.
var daemonHandshakeWait = 90 * time.Second

// daemonAuthenticate is a seam so tests can make authentication slow.
var daemonAuthenticate = (*vault.Session).AuthenticateAgentToken

var (
	errDaemonEndpoint         = errors.New("daemon endpoint must be a user-only directory and socket this user owns")
	errAcceptDead             = errors.New("endpoint stopped accepting connections")
	errDaemonRunning          = errors.New("a daemon is already serving this endpoint")
	errDaemonReach            = errors.New("no unlocked daemon is reachable")
	errDaemonRefused          = errors.New("daemon refused the agent token")
	errDaemonHandshakeTimeout = errors.New("daemon handshake timed out")
	errDaemonHandshakeIO      = errors.New("daemon handshake failed")
	errDaemonEnded            = errors.New("the daemon ended this session; it has locked or stopped")
	errDaemonSession          = errors.New("daemon agent session failed; inspect the vault audit before retrying an operation")
	errDaemonTerminal         = errors.New("daemon can no longer serve this vault and has locked; inspect the vault audit, then restart it")
	errDaemonRekeyed          = errors.New("vault passphrase changed; daemon locked. Run tremelay daemon again and unlock with the new passphrase")
	errAgentToken             = errors.New("agent token file must be a regular user-only file holding one hex token")
	errTokenFileACL           = errors.New("agent token file needs a filesystem that supports ACLs; the owner-only security descriptor was not applied")
	errDaemonSocketRelative   = errors.New("TREMELAY_DAEMON_SOCKET must be an absolute path")

	// Unix-only; ignored on Windows named pipes.
	daemonSocketEnv = "TREMELAY_DAEMON_SOCKET"
)

type daemonSocketTooLongError struct {
	n, limit int
}

func (e *daemonSocketTooLongError) Error() string {
	return fmt.Sprintf(
		"daemon socket path is too long (%d bytes, limit %d); set %s to a shorter absolute path",
		e.n, e.limit, daemonSocketEnv,
	)
}

// daemonDialDiagnostic keeps configuration refusals visible; reachability
// failures stay generic so callers cannot probe endpoint custody remotely.
func daemonDialDiagnostic(err error) string {
	if err == nil {
		return ""
	}
	var tooLong *daemonSocketTooLongError
	if errors.As(err, &tooLong) ||
		errors.Is(err, errDaemonSocketRelative) ||
		errors.Is(err, errIsolatedUnsupported) ||
		errors.Is(err, errIsolatedBrokerUID) ||
		errors.Is(err, errIsolatedSocketRequired) {
		return err.Error()
	}
	return errDaemonReach.Error()
}

func cmdDaemon(args []string, getenv func(string) string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("daemon", flag.ContinueOnError)
	fs.SetOutput(io.Discard) // Never reflect flag values into diagnostics.
	path := fs.String("vault", "", "vault file")
	witness := fs.String("witness", "", "independent rollback witness file")
	idle := fs.Duration("idle-timeout", time.Hour, "lock and exit after this much idle time")
	lifetime := fs.Duration("max-unlock-time", defaultUnlockLifetime, "absolute unlock lifetime")
	alert := fs.String("alert-command", "", "executable run with high-risk alerts on stdin")
	mode := fs.String("mode", daemonModeDesktop, "daemon mode: desktop or isolated")
	isolatedCfg := fs.String("isolated-config", "", "absolute path to isolated broker peer-mapping config")
	startLocked := fs.Bool("start-locked", false, "start organizational isolated broker locked until an enrolled owner unlocks it")
	enableBrowser := fs.Bool("enable-browser-login-prototype", false, "enable experimental Linux isolated browser_form_login prototype")
	enableBrowserRead := fs.Bool("enable-browser-read", false, "enable constrained isolated browser read workflows")
	browserCfg := fs.String("browser-config", "", "absolute path to isolated browser login config")
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 || *path == "" ||
		*idle < minIdleTimeout || *idle > maxIdleTimeout || *lifetime < minIdleTimeout || *lifetime > defaultUnlockLifetime {
		fmt.Fprintln(stderr, daemonUsage)
		return 2
	}
	if (*enableBrowser || *enableBrowserRead) != (*browserCfg != "") || *enableBrowserRead && !*enableBrowser {
		fmt.Fprintln(stderr, daemonUsage)
		return 2
	}
	switch *mode {
	case daemonModeDesktop:
		if *isolatedCfg != "" || *startLocked {
			fmt.Fprintln(stderr, daemonUsage)
			return 2
		}
		if *enableBrowser || *enableBrowserRead {
			fmt.Fprintln(stderr, vault.ErrBrowserUnsupported.Error())
			return 1
		}
	case daemonModeIsolated:
		if *isolatedCfg == "" {
			fmt.Fprintln(stderr, daemonUsage)
			return 2
		}
	default:
		fmt.Fprintln(stderr, daemonUsage)
		return 2
	}
	if *alert != "" {
		if err := checkAlertCommand(*alert); err != nil {
			fmt.Fprintln(stderr, err.Error())
			return 2
		}
	}
	stopPipe := lifecyclePipeErrors()
	defer stopPipe()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	witnessPath := resolveWitness(*witness, getenv)
	if *mode == daemonModeIsolated {
		return serveIsolatedDaemon(ctx, *path, witnessPath, *idle, *lifetime, *alert, *isolatedCfg, *browserCfg, *startLocked, *enableBrowserRead, getenv, stdin, stdout, stderr)
	}
	return serveDaemonWithOptions(ctx, *path, witnessPath, *idle, *lifetime, *alert, getenv, stdin, stdout, stderr)
}

func serveDaemon(ctx context.Context, path string, idle time.Duration, alertCommand string, getenv func(string) string, stdin io.Reader, stdout, stderr io.Writer) int {
	return serveDaemonWithOptions(ctx, path, resolveWitness("", getenv), idle, defaultUnlockLifetime, alertCommand, getenv, stdin, stdout, stderr)
}

func serveDaemonWithLifetime(ctx context.Context, path string, idle, lifetime time.Duration, alertCommand string, getenv func(string) string, stdin io.Reader, stdout, stderr io.Writer) int {
	return serveDaemonWithOptions(ctx, path, resolveWitness("", getenv), idle, lifetime, alertCommand, getenv, stdin, stdout, stderr)
}

func serveDaemonWithWitness(ctx context.Context, path, witness string, idle time.Duration, alertCommand string, getenv func(string) string, stdin io.Reader, stdout, stderr io.Writer) int {
	return serveDaemonWithOptions(ctx, path, witness, idle, defaultUnlockLifetime, alertCommand, getenv, stdin, stdout, stderr)
}

// serveDaemonWithOptions unlocks once from the human's terminal and then holds
// that Session in memory only. Nothing writes the passphrase or the unlocked
// state to disk, so losing the process (including a reboot) locks the vault.
func serveDaemonWithOptions(ctx context.Context, path, witness string, idle, lifetime time.Duration, alertCommand string, getenv func(string) string, stdin io.Reader, stdout, stderr io.Writer) int {
	fail := func(message string) int {
		fmt.Fprintln(stderr, message)
		return 1
	}
	// A refused endpoint must be known before a passphrase is requested.
	listener, endpoint, err := daemonListen(getenv)
	if err != nil {
		return fail(err.Error())
	}
	defer listener.Close()
	pass, err := daemonPassphrase(ctx, getenv, stdin, stderr)
	if err != nil {
		return fail(err.Error())
	}
	// No logger: passphrase bytes must not become a retained redactor copy,
	// and this process outlives every other CLI command.
	var session *vault.Session
	if witness != "" {
		session, err = vault.UnlockWithWitness(path, witness, pass, nil)
	} else {
		session, err = vault.Unlock(path, pass, nil)
	}
	vault.Wipe(pass)
	if err != nil {
		if errors.Is(err, vault.ErrWitness) {
			return fail(vault.ErrWitness.Error())
		}
		return fail("vault unlock failed")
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
	// The owner's alert command, when one is named. Without it high-risk
	// events are audited and nobody is told. One final bounded attempt runs
	// before the session locks below.
	stopAlerts := startDaemonAlerts(alertCommand, session, d, stderr)
	defer stopAlerts()
	d.conns.Go(func() { d.accept(listener) })
	if _, err := fmt.Fprintln(stdout, endpoint); err != nil {
		cancelConns()
		listener.Close()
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
	// Stop new work, interrupt every served connection, join dispatch and
	// output, and only then zeroise. A client call after this fails closed.
	cancelConns()
	listener.Close()
	d.conns.Wait()
	stopAlerts()
	session.Lock()
	if d.fault.Load() {
		return 1
	}
	return 0
}

// startDaemonAlerts runs durable alert batch delivery for alertCommand and
// returns an idempotent stop function that performs one final bounded flush
// before the daemon locks its session.
func startDaemonAlerts(alertCommand string, session *vault.Session, d *daemon, stderr io.Writer) func() {
	if alertCommand == "" {
		return func() {}
	}
	sink := newAlertSink(alertCommand, stderr)
	alertCtx, cancelAlerts := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		sink.run(alertCtx, session, d.checkTerminal)
	}()
	return sync.OnceFunc(func() {
		cancelAlerts()
		<-done
		if d.fault.Load() {
			return
		}
		select {
		case <-session.Rekeyed():
			return
		default:
		}
		if _, err := session.DeliverPendingBatch(func(notes []vault.Notification) error {
			return sink.deliver(context.Background(), notes, alertFinalTimeout)
		}); err != nil {
			d.checkTerminal(err)
			if !d.fault.Load() {
				select {
				case <-session.Rekeyed():
				default:
					fmt.Fprintln(stderr, "alert audit update failed")
				}
			}
		}
	})
}

// daemonPassphrase is readPassphrase with a prompt that a signal ends. The
// daemon catches SIGINT and SIGTERM for an orderly lock, so the plain prompt
// swallowed Ctrl-C and the next line typed still unlocked the vault.
func daemonPassphrase(ctx context.Context, getenv func(string) string, stdin io.Reader, stderr io.Writer) ([]byte, error) {
	if getenv != nil {
		if v := getenv("TREMELAY_PASSPHRASE"); v != "" {
			return []byte(v), nil
		}
	}
	terminal := term.NewTerminal(struct {
		io.Reader
		io.Writer
	}{stdin, io.Discard}, "")
	return readChangePassphrase(ctx, stdin, stderr, terminal, "passphrase: ")
}

// daemon serves one unlocked Session to many agents. Every vault entry point
// serializes on that session; the daemon itself calls only the public
// authentication and lock operations. Production configures no vault callback.
type daemon struct {
	session *vault.Session
	stderr  io.Writer
	ctx     context.Context
	idle    time.Duration
	timer   *time.Timer
	locked  chan struct{}
	once    sync.Once
	conns   sync.WaitGroup
	// fault records a lock the daemon forced on itself: a dead endpoint, or a
	// vault that failed verification. The process then exits non-zero, so a
	// supervisor or script does not read it as an ordinary lock.
	fault atomic.Bool

	mu        sync.Mutex
	live      int
	humanLive int
}

// accept serves until shutdown. An endpoint that stays dead locks the daemon:
// an unlocked vault nobody can reach could not be locked either.
func (d *daemon) accept(listener net.Listener) {
	d.acceptWith(listener, d.handle)
}

func (d *daemon) acceptWith(listener net.Listener, handler func(net.Conn)) {
	err := acceptLoop(d.ctx, listener, acceptRetryLimit, func(conn net.Conn) {
		if !d.enter() {
			conn.Close()
			return
		}
		d.conns.Add(1)
		go func() {
			defer d.conns.Done()
			defer d.leave()
			handler(conn)
		}()
	})
	if err != nil {
		fmt.Fprintln(d.stderr, err.Error())
		d.fault.Store(true)
		d.requestLock()
	}
}

// acceptLoop hands each connection to serve until the listener closes or ctx
// ends. A failed Accept is retried with a doubling delay, because running out
// of file descriptors passes. errAcceptDead reports an endpoint that kept
// failing for limit, so the caller can fail closed.
func acceptLoop(ctx context.Context, listener net.Listener, limit time.Duration, serve func(net.Conn)) error {
	var delay, waited time.Duration
	for {
		conn, err := listener.Accept()
		if err == nil {
			delay, waited = 0, 0
			serve(conn)
			continue
		}
		if errors.Is(err, net.ErrClosed) || ctx.Err() != nil {
			return nil
		}
		if waited >= limit {
			return errAcceptDead
		}
		delay = min(max(2*delay, acceptRetryFloor), acceptRetryCap)
		waited += delay
		select {
		case <-time.After(delay):
		case <-ctx.Done():
			return nil
		}
	}
}

// enter and leave keep the idle deadline running only while no agent is
// connected. A connection arriving exactly at expiry may still lose the race
// and find a locked session, which is the fail-closed direction.
func (d *daemon) enter() bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.live >= maxDaemonConnections {
		return false
	}
	d.live++
	if d.live+d.humanLive == 1 {
		d.timer.Stop()
	}
	return true
}

func (d *daemon) leave() {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.live--
	if d.live+d.humanLive == 0 {
		d.timer.Reset(d.idle)
	}
}

// The organizational human socket already has its own bounded admission pool.
// Account for its active requests separately so saturated agents cannot block
// owner revocation or locking, without losing shared idle-timer accounting.
func (d *daemon) enterHuman() {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.humanLive++
	if d.live+d.humanLive == 1 {
		d.timer.Stop()
	}
}

func (d *daemon) leaveHuman() {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.humanLive--
	if d.live+d.humanLive == 0 {
		d.timer.Reset(d.idle)
	}
}

func (d *daemon) requestLock() {
	d.once.Do(func() { close(d.locked) })
}

// handle answers one connection. The agent principal is derived only from the
// token. No frame, argument, or caller-supplied identifier can select it.
func (d *daemon) handle(conn net.Conn) {
	defer conn.Close()
	if !daemonPeerAllowed(conn) {
		return // A foreign peer gets no answer and no audit attribution.
	}
	stopHandshake := context.AfterFunc(d.ctx, func() { conn.Close() })
	defer func() { stopHandshake() }()
	if conn.SetDeadline(time.Now().Add(daemonHelloReadWait)) != nil {
		return
	}
	verb, token, err := readDaemonHello(conn)
	defer vault.Wipe(token)
	if err != nil {
		_, _ = io.WriteString(conn, daemonErr)
		return
	}
	// Post-hello authentication and audit must not inherit the hello read deadline.
	if conn.SetDeadline(time.Time{}) != nil {
		return
	}
	if verb == daemonVerbLock {
		// The owner's uid is the only authority this verb needs: it destroys
		// authority and can neither read nor change vault state.
		_, _ = io.WriteString(conn, daemonOK)
		d.requestLock()
		return
	}
	principal, err := daemonAuthenticate(d.session, d.ctx, token)
	vault.Wipe(token)
	if err != nil {
		// Accepted, wrong-token, and inactive-agent attempts are all audited
		// inside the session. Only an unusable session needs a diagnostic.
		d.checkTerminal(err)
		_, _ = io.WriteString(conn, daemonErr)
		return
	}
	d.serveAuthenticated(conn, verb, principal, stopHandshake)
}

func (d *daemon) serveAuthenticated(conn net.Conn, verb string, principal *vault.AgentPrincipal, stopHandshake func() bool) {
	if verb == daemonVerbSSHAgent {
		if !stopHandshake() {
			return
		}
		d.serveSSHAgent(conn, principal)
		return
	}
	capability, err := vault.BindAgentCapability(principal)
	if err != nil {
		_, _ = io.WriteString(conn, daemonErr)
		return
	}
	endpoint, err := vault.BindStdioMCPEndpoint(capability)
	if err != nil {
		_, _ = io.WriteString(conn, daemonErr)
		return
	}
	if _, err := io.WriteString(conn, daemonOK); err != nil {
		return
	}
	// The handshake deadline must not expire under a long-lived MCP session.
	if conn.SetDeadline(time.Time{}) != nil {
		return
	}
	if !stopHandshake() {
		return
	}
	bounded := &idleConn{Conn: conn, idle: d.idle}
	if err := endpoint.Serve(d.ctx, bounded, bounded); err != nil && !errors.Is(err, context.Canceled) {
		fmt.Fprintln(d.stderr, errDaemonSession.Error())
		d.checkTerminal(err)
	}
}

// serveSSHAgent answers ssh-agent protocol frames for the authenticated
// principal's own ssh_userauth grants. The vault, the private key and every
// grant check stay in this process; the relay that forwarded these bytes
// holds nothing. Serve has no context, so shutdown closes the connection and
// then waits for it, which is the ordering the SSH stream requires before a
// lock.
func (d *daemon) serveSSHAgent(conn net.Conn, principal *vault.AgentPrincipal) {
	agent, err := principal.SSHAgent()
	if err != nil {
		d.checkTerminal(err)
		_, _ = io.WriteString(conn, daemonErr)
		return
	}
	defer agent.Close()
	if _, err := io.WriteString(conn, daemonOK); err != nil {
		return
	}
	if conn.SetDeadline(time.Time{}) != nil {
		return
	}
	stop := context.AfterFunc(d.ctx, func() { conn.Close() })
	defer stop()
	if err := agent.Serve(&idleConn{Conn: conn, idle: d.idle}); err != nil && d.ctx.Err() == nil {
		fmt.Fprintln(d.stderr, errDaemonSession.Error())
		d.checkTerminal(err)
	}
}

// idleConn bounds each blocked read or write once authentication completes.
type idleConn struct {
	net.Conn
	idle time.Duration
}

func (c *idleConn) Read(p []byte) (int, error) {
	if err := c.Conn.SetReadDeadline(time.Now().Add(c.idle)); err != nil {
		return 0, err
	}
	return c.Conn.Read(p)
}

func (c *idleConn) Write(p []byte) (int, error) {
	if err := c.Conn.SetWriteDeadline(time.Now().Add(c.idle)); err != nil {
		return 0, err
	}
	return c.Conn.Write(p)
}

// checkTerminal locks and exits when this session can never serve again.
// Neither an ordinary control-plane commit nor a write that lost the race to
// one is such a case any more: the session re-reads and re-verifies the vault
// and keeps serving, so a human can create and revoke grants while agents
// work. What reaches here is a failed verification — a tampered document, a
// broken chain, or a rolled-back audit head. Holding a DEK that can never be
// trusted again serves nobody, so the daemon zeroises it and says so instead
// of refusing calls indefinitely.
func (d *daemon) checkTerminal(err error) {
	if errors.Is(err, vault.ErrCorrupt) || errors.Is(err, vault.ErrAudit) || errors.Is(err, vault.ErrWitness) {
		fmt.Fprintln(d.stderr, errDaemonTerminal.Error())
		d.fault.Store(true)
		d.requestLock()
	}
}

// readDaemonHello reads exactly one bounded handshake line. It never buffers
// past the delimiter, so the MCP stream that follows stays intact.
func readDaemonHello(conn net.Conn) (string, []byte, error) {
	line, err := readDaemonLine(conn, maxDaemonHello)
	if err != nil {
		return "", nil, errDaemonRefused
	}
	rest, ok := strings.CutPrefix(line, daemonHello)
	if !ok {
		return "", nil, errDaemonRefused
	}
	if rest == daemonVerbLock {
		return daemonVerbLock, nil, nil
	}
	for _, verb := range []string{daemonVerbAuth, daemonVerbSSHAgent} {
		encoded, ok := strings.CutPrefix(rest, verb)
		if !ok || len(encoded) != hex.EncodedLen(vault.AgentTokenLen) {
			continue
		}
		token, err := hex.DecodeString(encoded)
		if err != nil {
			return "", nil, errDaemonRefused
		}
		return verb, token, nil
	}
	return "", nil, errDaemonRefused
}

// daemonHelloLine is the one bounded handshake line a client sends. The token
// is hex only so the line stays delimiter-safe; it is never logged or printed.
func daemonHelloLine(verb string, token []byte) []byte {
	line := make([]byte, 0, len(daemonHello)+len(verb)+hex.EncodedLen(len(token))+1)
	line = append(line, daemonHello+verb...)
	line = hex.AppendEncode(line, token)
	return append(line, '\n')
}

func readDaemonLine(conn net.Conn, limit int) (string, error) {
	buf := make([]byte, 0, limit)
	var one [1]byte
	for len(buf) < limit {
		if _, err := io.ReadFull(conn, one[:]); err != nil {
			return "", err
		}
		if one[0] == '\n' {
			return string(buf), nil
		}
		buf = append(buf, one[0])
	}
	return "", errDaemonLineTooLong
}

var errDaemonLineTooLong = errors.New("daemon handshake line too long")

func cmdLock(args []string, getenv func(string) string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("lock", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 {
		fmt.Fprintln(stderr, lockUsage)
		return 2
	}
	if _, isolated, _ := parseIsolatedBrokerUID("", getenv); isolated {
		fmt.Fprintln(stderr, errIsolatedLockRefused.Error())
		return 1
	}
	conn, err := daemonDial(getenv)
	if err != nil {
		fmt.Fprintln(stderr, daemonDialDiagnostic(err))
		return 1
	}
	defer conn.Close()
	if err := daemonRequest(conn, daemonHello+daemonVerbLock+"\n"); err != nil {
		fmt.Fprintln(stderr, daemonHandshakeDiagnostic(err))
		return 1
	}
	if _, err := fmt.Fprintln(stdout, "locked"); err != nil {
		fmt.Fprintln(stderr, "lock requested but confirmation output failed")
		return 1
	}
	return 0
}

// relayDaemonMCP is the stdio command an MCP client launches. It authenticates
// with the agent's own token and then relays protocol bytes; it holds no vault
// state, derives no identity, and cannot name an agent.
func relayDaemonMCP(getenv func(string) string, tokenFile string, target daemonTarget, stdin io.Reader, stdout, stderr io.Writer) int {
	if err := validateDaemonTarget(getenv, target); err != nil {
		fmt.Fprintln(stderr, daemonDialDiagnostic(err))
		return 1
	}
	token, err := readAgentToken(tokenFile)
	if err != nil {
		fmt.Fprintln(stderr, err.Error())
		return 1
	}
	defer vault.Wipe(token)
	conn, err := daemonDialTarget(getenv, target)
	if err != nil {
		fmt.Fprintln(stderr, daemonDialDiagnostic(err))
		return 1
	}
	defer conn.Close()
	hello := daemonHelloLine(daemonVerbAuth, token)
	err = daemonRequest(conn, string(hello))
	vault.Wipe(hello)
	vault.Wipe(token)
	if err != nil {
		fmt.Fprintln(stderr, daemonHandshakeDiagnostic(err))
		return 1
	}
	// Protocol bytes only. Nothing here inspects, logs, or rewrites them.
	done := make(chan struct{})
	var ended, clientDone atomic.Bool
	go func() {
		defer close(done)
		_, err := io.Copy(conn, stdin)
		clientDone.Store(err == nil)
		if half, ok := conn.(interface{ CloseWrite() error }); ok && half.CloseWrite() == nil {
			return
		}
		// A named pipe has no half-close. The client's stdin ending ends the
		// session, so the whole connection goes and the read below stops.
		ended.Store(true)
		conn.Close()
	}()
	_, copyErr := io.Copy(stdout, conn)
	conn.Close()
	if !clientDone.Load() {
		// The daemon closed the stream while the client still holds stdin
		// open: a lock, the idle timeout, or a stop. Waiting for that stdin
		// would hang until the client's next write and then report success.
		fmt.Fprintln(stderr, errDaemonEnded.Error())
		return 1
	}
	<-done
	if copyErr != nil && !ended.Load() {
		fmt.Fprintln(stderr, errDaemonReach.Error())
		return 1
	}
	return 0
}

// daemonRequest writes one handshake line and requires the fixed acceptance.
// errDaemonRefused means the daemon answered ERR or rejected the hello; its
// audit chain holds the reason. Timeouts and transport errors are distinct.
func daemonRequest(conn net.Conn, line string) error {
	wait := daemonHandshakeWait
	if conn.SetDeadline(time.Now().Add(wait)) != nil {
		return errDaemonHandshakeIO
	}
	if _, err := io.WriteString(conn, line); err != nil {
		return errDaemonHandshakeIO
	}
	answer, err := readDaemonLine(conn, maxDaemonAnswer)
	if err != nil {
		if ne, ok := err.(net.Error); ok && ne.Timeout() {
			return fmt.Errorf("%w (%s)", errDaemonHandshakeTimeout, wait)
		}
		return errDaemonHandshakeIO
	}
	if answer+"\n" != daemonOK {
		return errDaemonRefused
	}
	return conn.SetDeadline(time.Time{})
}

// daemonHandshakeDiagnostic maps handshake errors to operator-facing text.
func daemonHandshakeDiagnostic(err error) string {
	if errors.Is(err, errDaemonRefused) {
		return errDaemonRefused.Error() + "; the audit chain holds the reason"
	}
	return err.Error()
}

// readAgentToken reads one user-only token file. A file any other principal
// can read is refused rather than used.
func readAgentToken(path string) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() {
		return nil, errAgentToken
	}
	if err := userOnlyFile(path); err != nil {
		return nil, errAgentToken
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, errAgentToken
	}
	defer f.Close()
	limit := hex.EncodedLen(vault.AgentTokenLen) + 2
	raw, err := io.ReadAll(io.LimitReader(f, int64(limit)))
	defer vault.Wipe(raw)
	if err != nil {
		return nil, errAgentToken
	}
	encoded := string(raw)
	for len(encoded) > 0 && (encoded[len(encoded)-1] == '\n' || encoded[len(encoded)-1] == '\r') {
		encoded = encoded[:len(encoded)-1]
	}
	if len(encoded) != hex.EncodedLen(vault.AgentTokenLen) {
		return nil, errAgentToken
	}
	token, err := hex.DecodeString(encoded)
	if err != nil {
		return nil, errAgentToken
	}
	return token, nil
}

// writeAgentToken stores one new user-only token and refuses to replace a
// file that already exists. The token is never printed.
func writeAgentToken(path string, token []byte) error {
	f, err := createUserOnlyFile(path)
	if err != nil {
		// A volume that cannot carry the descriptor is the one failure the
		// generic diagnostic cannot be acted on, so it keeps its own.
		if errors.Is(err, errTokenFileACL) {
			return err
		}
		return errAgentToken
	}
	encoded := encodeAgentToken(token)
	defer vault.Wipe(encoded)
	_, err = f.Write(encoded)
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		os.Remove(path)
		return errAgentToken
	}
	return nil
}

// replaceAgentToken puts a rotated token at the path the client is already
// configured with. The new token is written and flushed to a user-only
// temporary file beside it and then renamed over it, so a reader either gets
// the whole old token or the whole new one, never a truncated file and never
// a file the daemon has already stopped accepting while the old one is gone.
func replaceAgentToken(path string, token []byte) error {
	// os.CreateTemp is not the creator here: its 0600 is a Unix mode, and on
	// Windows the file would keep the directory's inherited ACL, which
	// readAgentToken then refuses after the vault has already committed. The
	// platform creator is the same one agent create uses, so the temporary
	// file and the final file have one custody rule.
	f, err := createUserOnlyFile(filepath.Join(filepath.Dir(path), tempTokenName()))
	if err != nil {
		if errors.Is(err, errTokenFileACL) {
			return err
		}
		return errAgentToken
	}
	encoded := encodeAgentToken(token)
	defer vault.Wipe(encoded)
	fail := func() error {
		f.Close()
		os.Remove(f.Name())
		return errAgentToken
	}
	if _, err := f.Write(encoded); err != nil {
		return fail()
	}
	// ponytail: the file is flushed, the directory entry is not, so a crash
	// between the rename and the directory's own writeback can leave the old
	// token in place. That is the recoverable direction — the operator sees
	// the old token still working and rotates again — and os.File cannot
	// fsync a directory portably. Upgrade path: a build-tagged directory
	// sync on Unix.
	if err := f.Sync(); err != nil {
		return fail()
	}
	if err := f.Close(); err != nil {
		os.Remove(f.Name())
		return errAgentToken
	}
	// os.Rename replaces an existing target on both platforms: rename(2) on
	// Unix, MoveFileEx with MOVEFILE_REPLACE_EXISTING on Windows.
	if err := os.Rename(f.Name(), path); err != nil {
		os.Remove(f.Name())
		return errAgentToken
	}
	return nil
}

// tempTokenName is a name nothing else holds, because the owner-only creator
// refuses an existing file on both platforms. A collision is not retried: the
// vault has already committed, so the operator rotates again.
func tempTokenName() string {
	return ".tremelay-token-" + rand.Text()
}

func encodeAgentToken(token []byte) []byte {
	encoded := hex.AppendEncode(make([]byte, 0, hex.EncodedLen(len(token))+1), token)
	return append(encoded, '\n')
}
