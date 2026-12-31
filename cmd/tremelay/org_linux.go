//go:build linux

package main

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/CharitonMedia/Tremelay/internal/vault"
)

const orgControlPlaneSupported = true

func validateOrgClientTargetPlatform(socketPath string, brokerUID uint32) error {
	if brokerUID == 0 || brokerUID == uint32(os.Getuid()) {
		return errIsolatedBrokerUID
	}
	if !filepath.IsAbs(socketPath) {
		return errDaemonSocketRelative
	}
	return checkUnixSocketPathLen(socketPath)
}

type humanClient struct {
	conn net.Conn
}

func dialHumanControlSocket(socketPath string, brokerUID uint32) (*humanClient, error) {
	if err := validateOrgClientTargetPlatform(socketPath, brokerUID); err != nil {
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
		return nil, errDaemonReach
	}
	if !peerHasUID(conn, brokerUID) {
		conn.Close()
		return nil, errDaemonEndpoint
	}
	if err := conn.SetDeadline(time.Now().Add(humanHandshakeWait)); err != nil {
		conn.Close()
		return nil, err
	}
	if _, err := io.WriteString(conn, humanProtocolHello); err != nil {
		conn.Close()
		return nil, err
	}
	if err := conn.SetDeadline(time.Time{}); err != nil {
		conn.Close()
		return nil, err
	}
	return &humanClient{conn: conn}, nil
}

func (c *humanClient) Close() error {
	if c == nil || c.conn == nil {
		return nil
	}
	return c.conn.Close()
}

func (c *humanClient) Call(action string, params any) (json.RawMessage, error) {
	if c == nil || c.conn == nil {
		return nil, errDaemonReach
	}
	var rawParams json.RawMessage
	if params != nil {
		b, err := json.Marshal(params)
		if err != nil {
			return nil, vault.ErrInvalid
		}
		defer vault.Wipe(b)
		rawParams = b
	}
	reqBytes, err := json.Marshal(humanRequest{Action: action, Params: rawParams})
	if err != nil {
		return nil, vault.ErrInvalid
	}
	defer vault.Wipe(reqBytes)
	if err := c.conn.SetWriteDeadline(time.Now().Add(humanHandshakeWait)); err != nil {
		return nil, err
	}
	if err := writeHumanFrame(c.conn, reqBytes); err != nil {
		return nil, err
	}
	if err := c.conn.SetWriteDeadline(time.Time{}); err != nil {
		return nil, err
	}
	if err := c.conn.SetReadDeadline(time.Now().Add(daemonHandshakeWait)); err != nil {
		return nil, err
	}
	respBytes, err := readHumanFrame(c.conn)
	if err != nil {
		return nil, err
	}
	defer vault.Wipe(respBytes)
	if err := c.conn.SetReadDeadline(time.Time{}); err != nil {
		return nil, err
	}
	var resp humanResponse
	if err := decodeStrictJSON(respBytes, &resp); err != nil {
		return nil, vault.ErrCorrupt
	}
	if !resp.OK {
		if resp.Error == "" {
			return nil, vault.ErrDenied
		}
		return nil, errors.New(resp.Error)
	}
	out := append([]byte(nil), resp.Data...)
	return out, nil
}

func callOrgBroker(socketPath string, brokerUID uint32, action string, params any) (json.RawMessage, error) {
	client, err := dialHumanControlSocket(socketPath, brokerUID)
	if err != nil {
		return nil, err
	}
	defer client.Close()
	return client.Call(action, params)
}

func cmdOrgCreate(args []string, getenv func(string) string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("org create", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	path := fs.String("path", "", "")
	witness := fs.String("witness", "", "")
	orgName := fs.String("org-name", "", "")
	ownerUIDStr := fs.String("owner-uid", "", "")
	ownerGIDStr := fs.String("owner-gid", "", "")
	ownerLabel := fs.String("owner-label", "", "")
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 || *path == "" || *witness == "" || *orgName == "" || *ownerLabel == "" {
		orgUsage(stderr)
		return 2
	}
	ownerUID, err := parseUint32Flag(*ownerUIDStr)
	if err != nil {
		fmt.Fprintln(stderr, vault.ErrInvalid.Error())
		return 2
	}
	ownerGID, err := parseUint32Flag(*ownerGIDStr)
	if err != nil {
		fmt.Fprintln(stderr, vault.ErrInvalid.Error())
		return 2
	}
	brokerUID := uint32(os.Getuid())
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	pass, err := isolatedPassphrase(ctx, brokerUID, getenv, stdin, stderr)
	if err != nil {
		fmt.Fprintln(stderr, err.Error())
		return 1
	}
	defer vault.Wipe(pass)
	session, owner, err := vault.CreateOrgWithWitness(*path, *witness, *orgName, ownerUID, ownerGID, *ownerLabel, pass, nil)
	if err != nil {
		fmt.Fprintln(stderr, err.Error())
		return 1
	}
	orgID, vaultID, _ := session.OrgInfo()
	session.Lock()
	b, _ := json.Marshal(map[string]any{
		"org_id":   orgID,
		"vault_id": vaultID,
		"owner_id": owner.HumanID,
	})
	fmt.Fprintln(stdout, string(b))
	return 0
}

func cmdOrgMigrate(args []string, getenv func(string) string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("org migrate", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	path := fs.String("path", "", "")
	witness := fs.String("witness", "", "")
	orgName := fs.String("org-name", "", "")
	ownerUIDStr := fs.String("owner-uid", "", "")
	ownerGIDStr := fs.String("owner-gid", "", "")
	ownerLabel := fs.String("owner-label", "", "")
	existingGrants := fs.String("existing-grants", "", "")
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 || *path == "" || *witness == "" || *orgName == "" || *ownerLabel == "" {
		orgUsage(stderr)
		return 2
	}
	ownerUID, err := parseUint32Flag(*ownerUIDStr)
	if err != nil {
		fmt.Fprintln(stderr, vault.ErrInvalid.Error())
		return 2
	}
	ownerGID, err := parseUint32Flag(*ownerGIDStr)
	if err != nil {
		fmt.Fprintln(stderr, vault.ErrInvalid.Error())
		return 2
	}
	brokerUID := uint32(os.Getuid())
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	pass, err := isolatedPassphrase(ctx, brokerUID, getenv, stdin, stderr)
	if err != nil {
		fmt.Fprintln(stderr, err.Error())
		return 1
	}
	defer vault.Wipe(pass)
	st, err := vault.MigrateToOrgWithWitness(*path, *witness, *orgName, ownerUID, ownerGID, *ownerLabel, *existingGrants, pass, nil)
	if err != nil {
		fmt.Fprintln(stderr, err.Error())
		return 1
	}
	b, _ := json.Marshal(st)
	fmt.Fprintln(stdout, string(b))
	return 0
}

func cmdOrgUnlock(args []string, getenv func(string) string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("org unlock", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	sock := fs.String("human-socket", "", "")
	brokerUID := fs.String("broker-uid", "", "")
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 {
		orgUsage(stderr)
		return 2
	}
	sp, buid, err := parseOrgClientTarget(*sock, *brokerUID, getenv)
	if err != nil {
		fmt.Fprintln(stderr, err.Error())
		return 1
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	pass, err := isolatedPassphrase(ctx, uint32(os.Getuid()), getenv, stdin, stderr)
	if err != nil {
		fmt.Fprintln(stderr, err.Error())
		return 1
	}
	defer vault.Wipe(pass)
	b64 := base64.StdEncoding.EncodeToString(pass)
	resp, err := callOrgBroker(sp, buid, "org_unlock", wireUnlockParams{PassphraseB64: b64})
	if err != nil {
		fmt.Fprintln(stderr, err.Error())
		return 1
	}
	fmt.Fprintln(stdout, string(resp))
	return 0
}

// --- Isolated Organizational Broker (Linux, isolated.json version 2) ---

type isolatedHumanEndpoint struct {
	binding  isolatedHumanBinding
	listener net.Listener
}

type isolatedOrgAgentEndpoint struct {
	binding  isolatedOrgAgentBinding
	listener net.Listener
}

type isolatedOrgEndpoints struct {
	control net.Listener
	humans  []isolatedHumanEndpoint
	agents  []isolatedOrgAgentEndpoint
}

func (e *isolatedOrgEndpoints) Close() {
	if e == nil {
		return
	}
	for _, h := range e.humans {
		if h.listener != nil {
			_ = h.listener.Close()
		}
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

func loadIsolatedConfigRaw(path string, brokerUID uint32) ([]byte, error) {
	if !validIsolatedAbsPath(path) {
		return nil, errIsolatedConfig
	}
	dir := filepath.Dir(path)
	dirInfo, err := os.Lstat(dir)
	if err != nil || !dirInfo.IsDir() {
		return nil, errIsolatedCustody
	}
	dirStat, ok := dirInfo.Sys().(*syscall.Stat_t)
	if !ok {
		return nil, errIsolatedCustody
	}
	switch dirStat.Uid {
	case brokerUID:
		if dirInfo.Mode().Perm()&0o077 != 0 {
			return nil, errIsolatedCustody
		}
	case 0:
		if dirInfo.Mode().Perm()&0o022 != 0 {
			return nil, errIsolatedCustody
		}
	default:
		return nil, errIsolatedCustody
	}
	if err := checkTrustedAncestors(dir, brokerUID); err != nil {
		return nil, err
	}
	linfo, err := os.Lstat(path)
	if err != nil || !linfo.Mode().IsRegular() {
		return nil, errIsolatedCustody
	}
	lstat, ok := linfo.Sys().(*syscall.Stat_t)
	if !ok || lstat.Uid != brokerUID || linfo.Mode().Perm()&0o077 != 0 {
		return nil, errIsolatedCustody
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, errIsolatedCustody
	}
	defer f.Close()
	finfo, err := f.Stat()
	if err != nil || !os.SameFile(linfo, finfo) {
		return nil, errIsolatedCustody
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxIsolatedConfigV2Size+1))
	if err != nil || len(raw) > maxIsolatedConfigV2Size {
		return nil, errIsolatedConfig
	}
	return raw, nil
}

func validateIsolatedConfigV2Runtime(raw []byte, brokerUID, brokerGID uint32, brokerGroups []uint32) (isolatedConfigV2, error) {
	cfg, err := decodeIsolatedConfigV2(raw)
	if err != nil {
		return isolatedConfigV2{}, err
	}
	if err := checkUnixSocketPathLen(cfg.ControlSocket); err != nil {
		return isolatedConfigV2{}, err
	}
	brokerGroupSet := make(map[uint32]struct{}, len(brokerGroups)+1)
	brokerGroupSet[brokerGID] = struct{}{}
	for _, g := range brokerGroups {
		brokerGroupSet[g] = struct{}{}
	}
	for _, h := range cfg.Humans {
		if h.UID == brokerUID {
			return isolatedConfigV2{}, errIsolatedConfig
		}
		if _, shared := brokerGroupSet[h.GID]; shared {
			return isolatedConfigV2{}, errIsolatedConfig
		}
		if err := checkUnixSocketPathLen(h.Socket); err != nil {
			return isolatedConfigV2{}, err
		}
	}
	for _, a := range cfg.Agents {
		if a.UID == brokerUID {
			return isolatedConfigV2{}, errIsolatedConfig
		}
		if _, shared := brokerGroupSet[a.GID]; shared {
			return isolatedConfigV2{}, errIsolatedConfig
		}
		if err := checkUnixSocketPathLen(a.Socket); err != nil {
			return isolatedConfigV2{}, err
		}
	}
	return cfg, nil
}

func listenSetgidSocket(socketPath string, brokerUID, peerGID uint32) (net.Listener, error) {
	return listenIsolatedAgentSocket(isolatedAgentBinding{
		GID:    peerGID,
		Socket: socketPath,
	}, brokerUID)
}

func listenIsolatedOrgEndpoints(cfg isolatedConfigV2, brokerUID uint32) (*isolatedOrgEndpoints, error) {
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
	ep := &isolatedOrgEndpoints{
		control: control,
		humans:  make([]isolatedHumanEndpoint, 0, len(cfg.Humans)),
		agents:  make([]isolatedOrgAgentEndpoint, 0, len(cfg.Agents)),
	}
	for _, h := range cfg.Humans {
		ln, err := listenSetgidSocket(h.Socket, brokerUID, h.GID)
		if err != nil {
			ep.Close()
			return nil, err
		}
		ep.humans = append(ep.humans, isolatedHumanEndpoint{binding: h, listener: ln})
	}
	for _, a := range cfg.Agents {
		ln, err := listenSetgidSocket(a.Socket, brokerUID, a.GID)
		if err != nil {
			ep.Close()
			return nil, err
		}
		ep.agents = append(ep.agents, isolatedOrgAgentEndpoint{binding: a, listener: ln})
	}
	return ep, nil
}

// humanDenialPacer enforces per-UID denial pacing for non-owner humans
// (10 denials per 10s window, ADR 0041 §6.3) without throttling owners.
type humanDenialPacer struct {
	mu      sync.Mutex
	windows map[uint32][]time.Time
}

func newHumanDenialPacer() *humanDenialPacer {
	return &humanDenialPacer{windows: make(map[uint32][]time.Time)}
}

func (p *humanDenialPacer) pace(ctx context.Context, uid uint32) {
	for {
		p.mu.Lock()
		now := time.Now()
		cutoff := now.Add(-humanDenialPaceWin)
		prev := p.windows[uid]
		kept := prev[:0]
		for _, ts := range prev {
			if ts.After(cutoff) {
				kept = append(kept, ts)
			}
		}
		if len(kept) < humanDenialPaceLimit {
			p.windows[uid] = append(kept, now)
			p.mu.Unlock()
			return
		}
		wait := kept[0].Add(humanDenialPaceWin).Sub(now)
		p.windows[uid] = kept
		p.mu.Unlock()
		if wait <= 0 {
			continue
		}
		t := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-t.C:
		}
	}
}

// Reserve a full per-UID allotment inside the existing 32-slot human
// ceiling. Roles come from the live vault, never from connection frames.
const humanOwnerReserve = maxHumanPerUIDConns

type orgHumanSlot struct {
	uid      uint32
	sequence uint64
	busy     bool
}

type orgHumanAdmission struct {
	mu       sync.Mutex
	sequence uint64
	slots    map[net.Conn]orgHumanSlot
}

func newOrgHumanAdmission() *orgHumanAdmission {
	return &orgHumanAdmission{slots: make(map[net.Conn]orgHumanSlot)}
}

func (a *orgHumanAdmission) acquire(conn net.Conn, uid uint32, owners map[uint32]bool, locked bool) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	perUID, nonOwners := 0, 0
	for _, slot := range a.slots {
		if slot.uid == uid {
			perUID++
		}
		if !owners[slot.uid] {
			nonOwners++
		}
	}
	if perUID >= maxHumanPerUIDConns {
		return false
	}
	if !locked && !owners[uid] && nonOwners >= maxHumanGlobalConns-humanOwnerReserve {
		return false
	}
	if len(a.slots) >= maxHumanGlobalConns {
		if !locked && (!owners[uid] || nonOwners <= maxHumanGlobalConns-humanOwnerReserve) {
			return false
		}
		// A formerly privileged but demoted/removed UID may occupy a slot
		// that is now reserved for owners. Reclaim one without trusting a
		// stale admission decision. Before unlock roles are encrypted: a
		// new kernel-verified peer may replace only the oldest idle socket,
		// enabling an owner to submit the passphrase despite idle peers.
		var victim net.Conn
		var oldest uint64
		var victimBusy bool
		for c, slot := range a.slots {
			if locked {
				if slot.busy {
					continue
				}
			} else if !owners[uid] || owners[slot.uid] {
				continue
			}
			if victim == nil || (victimBusy && !slot.busy) || (victimBusy == slot.busy && slot.sequence < oldest) {
				victim, oldest, victimBusy = c, slot.sequence, slot.busy
			}
		}
		if victim == nil {
			return false
		}
		_ = victim.Close()
		delete(a.slots, victim)
	}
	a.sequence++
	a.slots[conn] = orgHumanSlot{uid: uid, sequence: a.sequence}
	return true
}

func (a *orgHumanAdmission) request(conn net.Conn, busy bool) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	slot, ok := a.slots[conn]
	if !ok {
		return false
	}
	slot.busy = busy
	a.slots[conn] = slot
	return true
}

func (a *orgHumanAdmission) release(conn net.Conn) {
	a.mu.Lock()
	defer a.mu.Unlock()
	delete(a.slots, conn)
}

type orgBrokerServer struct {
	vaultPath      string
	witnessPath    string
	cfg            isolatedConfigV2
	brokerUID      uint32
	alertCmd       string
	d              *daemon
	sessMu         sync.RWMutex
	session        *vault.Session
	unlocked       chan struct{}
	unlockOnce     sync.Once
	unlockInFlight atomic.Bool
	rekeyed        chan struct{}
	rekeyOnce      sync.Once
	pacer          *humanDenialPacer
	stopAlerts     func()
}

func (b *orgBrokerServer) getSession() *vault.Session {
	b.sessMu.RLock()
	defer b.sessMu.RUnlock()
	return b.session
}

func (b *orgBrokerServer) installSession(s *vault.Session) bool {
	b.sessMu.Lock()
	defer b.sessMu.Unlock()
	if b.session != nil {
		return false
	}
	b.session = s
	b.d.session = s
	if b.alertCmd != "" {
		b.stopAlerts = startDaemonAlerts(b.alertCmd, s, b.d, b.d.stderr)
	}
	b.unlockOnce.Do(func() { close(b.unlocked) })
	go func() {
		select {
		case <-s.Rekeyed():
			b.rekeyOnce.Do(func() { close(b.rekeyed) })
		case <-b.d.ctx.Done():
		}
	}()
	return true
}

func validateOrgAgentBindings(s *vault.Session, agents []isolatedOrgAgentBinding) error {
	for _, a := range agents {
		if a.AgentID != "" {
			ok, err := s.VerifyOrgAgentBinding(a.AgentID, a.UID, a.GID)
			if err != nil || !ok {
				return errIsolatedAgentUnknown
			}
		}
	}
	return nil
}

func serveIsolatedOrgDaemon(ctx context.Context, vaultPath, witnessPath string, idle, lifetime time.Duration, alertCommand string, rawCfg []byte, startLocked bool, brokerUID, brokerGID uint32, brokerGroups []uint32, getenv func(string) string, stdin io.Reader, stdout, stderr io.Writer) int {
	fail := func(message string) int {
		fmt.Fprintln(stderr, message)
		return 1
	}
	if witnessPath == "" {
		return fail(vault.ErrWitness.Error())
	}
	cfg, err := validateIsolatedConfigV2Runtime(rawCfg, brokerUID, brokerGID, brokerGroups)
	if err != nil {
		return fail(err.Error())
	}
	// Pre-verify vault SQLite header and witness v2 match isolated.json v2.
	hdrVaultID, hdrOrgID, isOrg, err := vault.InspectOrgHeader(vaultPath)
	if err != nil || !isOrg || hdrVaultID != cfg.VaultID || hdrOrgID != cfg.OrgID {
		return fail(errIsolatedConfig.Error())
	}
	wst, err := vault.InspectWitness(witnessPath)
	if err != nil || wst.VaultID != cfg.VaultID || wst.OrgID != cfg.OrgID {
		return fail(vault.ErrWitness.Error())
	}
	endpoints, err := listenIsolatedOrgEndpoints(cfg, brokerUID)
	if err != nil {
		return fail(err.Error())
	}
	defer endpoints.Close()

	var initialSession *vault.Session
	if !startLocked {
		pass, err := isolatedPassphrase(ctx, brokerUID, getenv, stdin, stderr)
		if err != nil {
			return fail(err.Error())
		}
		initialSession, err = vault.UnlockWithWitness(vaultPath, witnessPath, pass, nil)
		vault.Wipe(pass)
		if err != nil {
			if errors.Is(err, vault.ErrWitness) {
				return fail(vault.ErrWitness.Error())
			}
			return fail("vault unlock failed")
		}
		orgID, vaultID, ok := initialSession.OrgInfo()
		if !ok || orgID != cfg.OrgID || vaultID != cfg.VaultID {
			initialSession.Lock()
			return fail(errIsolatedConfig.Error())
		}
		if err := validateOrgAgentBindings(initialSession, cfg.Agents); err != nil {
			initialSession.Lock()
			return fail(err.Error())
		}
	}

	absolute := time.NewTimer(lifetime)
	defer absolute.Stop()
	connCtx, cancelConns := context.WithCancel(ctx)
	d := &daemon{
		session: initialSession,
		stderr:  stderr,
		ctx:     connCtx,
		idle:    idle,
		timer:   time.NewTimer(idle),
		locked:  make(chan struct{}),
	}
	defer d.timer.Stop()

	srv := &orgBrokerServer{
		vaultPath:   vaultPath,
		witnessPath: witnessPath,
		cfg:         cfg,
		brokerUID:   brokerUID,
		alertCmd:    alertCommand,
		d:           d,
		unlocked:    make(chan struct{}),
		rekeyed:     make(chan struct{}),
		pacer:       newHumanDenialPacer(),
	}
	if initialSession != nil {
		srv.installSession(initialSession)
	}
	defer func() {
		if srv.stopAlerts != nil {
			srv.stopAlerts()
		}
	}()

	controlSlots := newIsolatedAdmission(isolatedMaxControlConns, isolatedMaxControlConns)
	humanSlots := newOrgHumanAdmission()
	agentSlots := newIsolatedAdmission(isolatedMaxGlobalConns, isolatedMaxPerAgentConns)

	d.conns.Go(func() {
		d.acceptIsolated(endpoints.control, controlSlots, brokerUID, d.handleControl)
	})
	for _, ep := range endpoints.humans {
		ep := ep
		d.conns.Go(func() {
			srv.acceptHuman(ep.listener, humanSlots, ep.binding)
		})
	}
	for _, ep := range endpoints.agents {
		ep := ep
		d.conns.Go(func() {
			d.acceptIsolated(ep.listener, agentSlots, ep.binding.UID, func(conn net.Conn) {
				srv.handleIsolatedOrgAgent(conn, ep.binding)
			})
		})
	}

	if _, err := fmt.Fprintln(stdout, cfg.ControlSocket); err != nil {
		cancelConns()
		endpoints.Close()
		d.conns.Wait()
		if s := srv.getSession(); s != nil {
			s.Lock()
		}
		return fail("daemon endpoint could not be reported")
	}

	select {
	case <-ctx.Done():
	case <-d.locked:
	case <-d.timer.C:
	case <-absolute.C:
	case <-srv.rekeyed:
		fmt.Fprintln(stderr, errDaemonRekeyed.Error())
	}

	cancelConns()
	endpoints.Close()
	d.conns.Wait()
	if srv.stopAlerts != nil {
		srv.stopAlerts()
	}
	if s := srv.getSession(); s != nil {
		s.Lock()
	}
	if d.fault.Load() {
		return 1
	}
	return 0
}

func readHumanHello(conn net.Conn) error {
	want := []byte(humanProtocolHello)
	got := make([]byte, len(want))
	if _, err := io.ReadFull(conn, got); err != nil {
		return err
	}
	for i := range want {
		if got[i] != want[i] {
			return errOrgFrameInvalid
		}
	}
	return nil
}

func (b *orgBrokerServer) acceptHuman(listener net.Listener, slots *orgHumanAdmission, binding isolatedHumanBinding) {
	err := acceptLoop(b.d.ctx, listener, acceptRetryLimit, func(conn net.Conn) {
		if binding.UID == 0 || binding.UID == b.brokerUID || !peerHasUID(conn, binding.UID) {
			_ = conn.Close()
			return
		}
		// Keep locked/unlocked classification consistent with admission. The
		// per-request checks still re-resolve live authority after admission.
		b.sessMu.RLock()
		s := b.session
		var owners map[uint32]bool
		if s != nil {
			var err error
			owners, err = s.ActiveOrgOwnerUIDs()
			if err != nil {
				b.sessMu.RUnlock()
				b.d.checkTerminal(err)
				_ = conn.Close()
				return
			}
		}
		locked := s == nil
		admitted := slots.acquire(conn, binding.UID, owners, locked)
		b.sessMu.RUnlock()
		if !admitted {
			_ = conn.Close()
			return
		}
		b.d.conns.Go(func() {
			defer slots.release(conn)
			b.handleIsolatedHuman(conn, binding, slots, locked)
		})
	})
	if err != nil {
		fmt.Fprintln(b.d.stderr, err.Error())
		b.d.fault.Store(true)
		b.d.requestLock()
	}
}

func (b *orgBrokerServer) handleIsolatedHuman(conn net.Conn, binding isolatedHumanBinding, slots *orgHumanAdmission, lockedAtAdmission bool) {
	defer conn.Close()
	if binding.UID == 0 || binding.UID == b.brokerUID || !peerHasUID(conn, binding.UID) {
		return
	}
	stopConn := context.AfterFunc(b.d.ctx, func() { conn.Close() })
	defer func() { stopConn() }()
	if conn.SetDeadline(time.Now().Add(humanHandshakeWait)) != nil {
		return
	}
	if err := readHumanHello(conn); err != nil {
		return
	}
	// While the vault is encrypted, do not allow unknown principals to hold
	// a connection indefinitely. One bounded request (including unlock)
	// is permitted; the live owner role is verified by the unlock path.
	if !lockedAtAdmission && conn.SetDeadline(time.Time{}) != nil {
		return
	}
	for {
		if b.d.ctx.Err() != nil {
			return
		}
		rawReq, err := readHumanFrame(conn)
		if err != nil {
			return
		}
		if !slots.request(conn, true) {
			vault.Wipe(rawReq)
			return
		}
		respBytes, shouldLock := b.dispatchHumanRequest(binding.UID, rawReq)
		vault.Wipe(rawReq)
		if err := conn.SetWriteDeadline(time.Now().Add(humanHandshakeWait)); err != nil {
			vault.Wipe(respBytes)
			return
		}
		werr := writeHumanFrame(conn, respBytes)
		vault.Wipe(respBytes)
		_ = conn.SetWriteDeadline(time.Time{})
		if shouldLock {
			b.d.requestLock()
			return
		}
		if werr != nil || lockedAtAdmission || !slots.request(conn, false) {
			return
		}
	}
}

func (b *orgBrokerServer) handleIsolatedOrgAgent(conn net.Conn, binding isolatedOrgAgentBinding) {
	defer conn.Close()
	if binding.UID == 0 || binding.UID == b.brokerUID || !peerHasUID(conn, binding.UID) {
		return
	}
	s := b.getSession()
	if s == nil {
		_, _ = io.WriteString(conn, daemonErr)
		return
	}
	expectedAgentID := binding.AgentID
	if expectedAgentID == "" {
		resolved, ok, err := s.AgentIDForOSUID(binding.UID)
		if err != nil || !ok {
			_, _ = io.WriteString(conn, daemonErr)
			return
		}
		expectedAgentID = resolved
	}
	if ok, err := s.VerifyOrgAgentBinding(expectedAgentID, binding.UID, binding.GID); err != nil || !ok {
		_, _ = io.WriteString(conn, daemonErr)
		return
	}
	b.d.handleIsolatedAgent(conn, isolatedAgentBinding{
		AgentID: expectedAgentID,
		UID:     binding.UID,
		GID:     binding.GID,
		Socket:  binding.Socket,
	})
}

func encodeHumanResp(ok bool, errMsg string, data any) []byte {
	var raw json.RawMessage
	if data != nil {
		b, err := json.Marshal(data)
		if err != nil {
			ok = false
			errMsg = vault.ErrIO.Error()
		} else {
			raw = b
		}
	}
	out, _ := json.Marshal(humanResponse{OK: ok, Error: errMsg, Data: raw})
	vault.Wipe(raw)
	return out
}

func (b *orgBrokerServer) dispatchHumanRequest(peerUID uint32, rawReq []byte) ([]byte, bool) {
	var req humanRequest
	if err := decodeStrictJSON(rawReq, &req); err != nil {
		b.pacer.pace(b.d.ctx, peerUID)
		return encodeHumanResp(false, vault.ErrInvalid.Error(), nil), false
	}
	if req.Action == "org_unlock" {
		return b.handleHumanUnlock(peerUID, req.Params), false
	}
	s := b.getSession()
	if s == nil {
		b.pacer.pace(b.d.ctx, peerUID)
		return encodeHumanResp(false, errOrgLocked.Error(), nil), false
	}
	b.d.enterHuman()
	defer b.d.leaveHuman()

	human, err := s.HumanByOSUID(peerUID)
	if err != nil {
		b.pacer.pace(b.d.ctx, peerUID)
		return encodeHumanResp(false, err.Error(), nil), false
	}

	var data any
	var shouldLock bool
	var dispatched bool
	switch req.Action {
	case "org_lock":
		dispatched = true
		err = human.AuthorizeLock()
		if err == nil {
			shouldLock = true
			data = map[string]string{"status": "locking"}
		}
	case "org_status":
		dispatched = true
		data, err = human.Status()
	case "org_member_enroll":
		var p wireEnrollMemberParams
		if err = decodeStrictJSON(req.Params, &p); err == nil {
			dispatched = true
			data, err = human.EnrollMember(vault.OrgMemberSpec{
				Label: p.Label, OSUID: p.OSUID, OSGID: p.OSGID, Roles: p.Roles,
			})
		}
	case "org_member_list":
		dispatched = true
		data, err = human.ListMembers()
	case "org_member_role_set":
		var p wireSetMemberRolesParams
		if err = decodeStrictJSON(req.Params, &p); err == nil {
			dispatched = true
			data, err = human.SetMemberRoles(p.MemberID, p.Roles, p.OwnerGrantsPolicy)
		}
	case "org_member_remove":
		var p wireRemoveMemberParams
		if err = decodeStrictJSON(req.Params, &p); err == nil {
			dispatched = true
			err = human.RemoveMember(p.MemberID, p.OwnerGrantsPolicy)
		}
	case "org_delegation_create":
		var p wireCreateDelegationParams
		if err = decodeStrictJSON(req.Params, &p); err == nil {
			exp, perr := time.Parse(time.RFC3339, p.ExpiresAt)
			if perr != nil {
				err = vault.ErrInvalid
			} else {
				dispatched = true
				data, err = human.CreateDelegation(vault.OrgDelegationSpec{
					MemberID:          p.MemberID,
					CredentialIDs:     p.CredentialIDs,
					CredentialClasses: p.CredentialClasses,
					Operations:        p.Operations,
					AgentIDs:          p.AgentIDs,
					MaxGrantTTL:       time.Duration(p.MaxGrantTTLSec) * time.Second,
					ExpiresAt:         exp.UTC(),
				})
			}
		}
	case "org_delegation_list":
		var p wireListDelegationsParams
		if len(req.Params) > 0 {
			err = decodeStrictJSON(req.Params, &p)
		}
		if err == nil {
			dispatched = true
			data, err = human.ListDelegations(p.MemberID)
		}
	case "org_delegation_revoke":
		var p wireIDParams
		if err = decodeStrictJSON(req.Params, &p); err == nil {
			dispatched = true
			err = human.RevokeDelegation(p.ID)
		}
	case "credential_put":
		var p wirePutCredParams
		if err = decodeStrictJSON(req.Params, &p); err == nil {
			sec, derr := base64.StdEncoding.DecodeString(p.SecretB64)
			if derr != nil {
				err = vault.ErrInvalid
			} else {
				defer vault.Wipe(sec)
				exp, e1 := parseOptionalRFC3339(p.ExpiresAt)
				rev, e2 := parseOptionalRFC3339(p.ReviewDueAt)
				rot, e3 := parseOptionalRFC3339(p.RotationDueAt)
				if e1 != nil || e2 != nil || e3 != nil {
					err = vault.ErrInvalid
				} else {
					dispatched = true
					data, err = human.PutCredential(p.Label, p.Type, sec, vault.PutOptions{
						ExpiresAt:     exp,
						ReviewDueAt:   rev,
						RotationDueAt: rot,
						RotationEvery: time.Duration(p.RotationEvery) * time.Second,
						ReviewEvery:   time.Duration(p.ReviewEvery) * time.Second,
					})
				}
			}
		}
	case "credential_list":
		dispatched = true
		data, err = human.ListCredentials()
	case "credential_get":
		var p wireIDParams
		if err = decodeStrictJSON(req.Params, &p); err == nil {
			dispatched = true
			var cred vault.Credential
			cred, err = human.GetCredential(p.ID)
			if err == nil {
				defer vault.Wipe(cred.Secret)
				data = wireGetCredResponse{
					ID:        cred.ID,
					Label:     cred.Label,
					Type:      cred.Type,
					SecretB64: base64.StdEncoding.EncodeToString(cred.Secret),
				}
			}
		}
	case "credential_replace":
		var p wireReplaceCredParams
		if err = decodeStrictJSON(req.Params, &p); err == nil {
			sec, derr := base64.StdEncoding.DecodeString(p.SecretB64)
			if derr != nil {
				err = vault.ErrInvalid
			} else {
				defer vault.Wipe(sec)
				opt, lerr := parseWireLifecycle(p.ExpiresAt, p.ReviewDueAt, p.RotationDueAt, p.RotationEvery, p.ReviewEvery)
				if lerr != nil {
					err = lerr
				} else {
					dispatched = true
					data, err = human.ReplaceCredential(p.ID, sec, opt)
				}
			}
		}
	case "credential_rotate":
		var p wireOrgRotateParams
		if err = decodeStrictJSON(req.Params, &p); err == nil {
			dispatched = true
			data, err = dispatchOrgRotation(b.d.ctx, s, human, p)
		}
	case "credential_lifecycle":
		var p wireLifecycleCredParams
		if err = decodeStrictJSON(req.Params, &p); err == nil {
			opt, lerr := parseWireLifecycle(p.ExpiresAt, p.ReviewDueAt, p.RotationDueAt, p.RotationEvery, p.ReviewEvery)
			if lerr != nil {
				err = lerr
			} else {
				dispatched = true
				data, err = human.SetCredentialLifecycle(p.ID, opt)
			}
		}
	case "health_get":
		var p wireIDParams
		if err = decodeStrictJSON(req.Params, &p); err == nil {
			dispatched = true
			data, err = human.Health(p.ID)
		}
	case "health_list":
		dispatched = true
		var hs []vault.Health
		var pol vault.HealthPolicy
		hs, pol, err = human.ListHealth()
		if err == nil {
			data = map[string]any{"health": hs, "policy": pol}
		}
	case "health_refresh":
		var p wireIDParams
		if len(req.Params) > 0 {
			err = decodeStrictJSON(req.Params, &p)
		}
		if err == nil {
			dispatched = true
			err = human.RefreshHealth(p.ID)
		}
	case "health_policy":
		var p wireHealthPolicyParams
		if err = decodeStrictJSON(req.Params, &p); err == nil {
			dispatched = true
			err = human.SetHealthPolicy(vault.HealthPolicy{
				MinPasswordLength: p.MinPasswordLength,
				PatternRun:        p.PatternRunLimit,
				Freshness:         time.Duration(p.FreshnessSec) * time.Second,
				ReminderLead:      time.Duration(p.ReminderLeadSec) * time.Second,
				CompromiseOptIn:   p.CompromiseOptIn,
			})
		}
	case "agent_create":
		var p wireCreateAgentParams
		if err = decodeStrictJSON(req.Params, &p); err == nil {
			dispatched = true
			var ag vault.Agent
			ag, err = human.CreateAgent(p.Label, p.OSUID, p.OSGID)
			if err == nil {
				defer vault.Wipe(ag.Token)
				data = wireAgentTokenResp{
					ID: ag.ID, Label: ag.Label, OSUID: ag.OSUID, OSGID: ag.OSGID,
					TokenHex: hex.EncodeToString(ag.Token),
				}
			}
		}
	case "org_agent_list":
		dispatched = true
		data, err = human.ListAgents()
	case "agent_token_issue":
		var p wireIDParams
		if err = decodeStrictJSON(req.Params, &p); err == nil {
			dispatched = true
			var ag vault.Agent
			ag, err = human.IssueAgentToken(p.ID)
			if err == nil {
				defer vault.Wipe(ag.Token)
				data = wireAgentTokenResp{ID: ag.ID, Label: ag.Label, TokenHex: hex.EncodeToString(ag.Token)}
			}
		}
	case "agent_token_rotate":
		var p wireIDParams
		if err = decodeStrictJSON(req.Params, &p); err == nil {
			dispatched = true
			var ag vault.Agent
			ag, err = human.RotateAgentToken(p.ID)
			if err == nil {
				defer vault.Wipe(ag.Token)
				data = wireAgentTokenResp{ID: ag.ID, Label: ag.Label, TokenHex: hex.EncodeToString(ag.Token)}
			}
		}
	case "agent_token_revoke":
		var p wireIDParams
		if err = decodeStrictJSON(req.Params, &p); err == nil {
			dispatched = true
			err = human.RevokeAgentToken(p.ID)
		}
	case "grant_create":
		var p wireIssueGrantParams
		if err = decodeStrictJSON(req.Params, &p); err == nil {
			exp, perr := time.Parse(time.RFC3339, p.ExpiresAt)
			if perr != nil {
				err = vault.ErrInvalid
			} else {
				var hostKey []byte
				if p.SSHHostKeyHex != "" {
					hostKey, err = hex.DecodeString(p.SSHHostKeyHex)
				}
				if err == nil {
					dispatched = true
					data, err = human.IssueGrant(vault.GrantSpec{
						AgentID:         p.AgentID,
						CredentialID:    p.CredentialID,
						CredentialClass: p.CredentialClass,
						Operations:      p.Operations,
						Resource:        p.Resource,
						ExpiresAt:       exp.UTC(),
						SSHUsername:     p.SSHUsername,
						SSHHostKey:      hostKey,
						HTTPMethods:     p.HTTPMethods,
						HTTPInject:      p.HTTPInject,
						HTTPInjectName:  p.HTTPInjectName,
					}, p.DelegationID)
				}
			}
		}
	case "org_grant_list":
		var p wireListGrantsParams
		if len(req.Params) > 0 {
			err = decodeStrictJSON(req.Params, &p)
		}
		if err == nil {
			dispatched = true
			data, err = human.ListGrants(p.AgentID)
		}
	case "grant_revoke":
		var p wireIDParams
		if err = decodeStrictJSON(req.Params, &p); err == nil {
			dispatched = true
			err = human.RevokeGrant(p.ID)
		}
	case "org_audit_list":
		var p wireAuditListParams
		if len(req.Params) > 0 {
			err = decodeStrictJSON(req.Params, &p)
		}
		if err == nil {
			var since, until time.Time
			if p.Since != "" {
				since, err = time.Parse(time.RFC3339, p.Since)
			}
			if err == nil && p.Until != "" {
				until, err = time.Parse(time.RFC3339, p.Until)
			}
			if err == nil {
				dispatched = true
				data, err = human.AuditHistory(vault.AuditFilter{
					ActorID:      p.ActorID,
					CredentialID: p.CredentialID,
					AgentID:      p.AgentID,
					Action:       p.Action,
					Class:        p.Class,
					Since:        since,
					Until:        until,
					AfterSeq:     p.AfterSeq,
					Limit:        p.Limit,
				})
			}
		}
	case "org_audit_get":
		var p wireAuditGetParams
		if err = decodeStrictJSON(req.Params, &p); err == nil {
			dispatched = true
			data, err = human.AuditBySeq(p.Seq, p.Hash)
		}
	case "org_audit_verify":
		dispatched = true
		data, err = human.VerifyAuditInSession()
	case "audit_archive":
		var p wireArchiveParams
		if err = decodeStrictJSON(req.Params, &p); err == nil {
			dispatched = true
			data, err = human.ArchiveAudit(p.OutPath, p.Keep)
		}
	case "org_backup":
		var p wireBackupParams
		if err = decodeStrictJSON(req.Params, &p); err == nil {
			dispatched = true
			var cp vault.Checkpoint
			cp, err = human.Backup(p.OutputPath)
			if err == nil {
				txt, merr := cp.MarshalText()
				if merr != nil {
					err = merr
				} else {
					data = wireBackupResp{Checkpoint: string(txt)}
				}
			}
		}
	default:
		err = vault.ErrDenied
	}

	if err != nil {
		if !dispatched {
			err = human.RejectAction(req.Action, err)
		}
		b.d.checkTerminal(err)
		if errors.Is(err, vault.ErrDeniedRole) || errors.Is(err, vault.ErrDeniedMember) || errors.Is(err, vault.ErrDeniedDelegation) || errors.Is(err, vault.ErrDenied) || errors.Is(err, vault.ErrInvalid) || errors.Is(err, errOrgFrameInvalid) {
			b.pacer.pace(b.d.ctx, peerUID)
		}
		return encodeHumanResp(false, err.Error(), nil), false
	}
	return encodeHumanResp(true, "", data), shouldLock
}

// dispatchOrgRotation applies the existing rotation CLI modes in the authenticated
// organizational dispatcher. Provider construction is local; only the authorized
// HumanPrincipal operation can make a provider call.
func dispatchOrgRotation(ctx context.Context, s *vault.Session, human *vault.HumanPrincipal, p wireOrgRotateParams) (any, error) {
	deny := func() (any, error) { return nil, human.RejectAction("credential_rotate", vault.ErrInvalid) }
	modes := 0
	for _, mode := range []bool{p.Resume, p.Abort, p.Abandon, p.Status} {
		if mode {
			modes++
		}
	}
	if p.ID == "" || modes > 1 {
		return deny()
	}
	if p.Status || p.Abandon {
		if p.Provider != "" || p.ProviderRef != "" || p.AuthCredentialID != "" || p.Expires != "" {
			return deny()
		}
		if p.Status {
			return human.RotationStatus(p.ID)
		}
		res, err := human.AbandonRotation(p.ID)
		return orgRotateOutput(res), err
	}
	if p.Abort && (p.ProviderRef != "" || p.AuthCredentialID != "" || p.Expires != "") {
		return deny()
	}
	exp, err := parseOptionalTime(p.Expires)
	if err != nil {
		return deny()
	}
	if p.Provider == "" && (p.Resume || p.Abort) {
		info, err := human.RotationStatus(p.ID)
		if err != nil {
			return nil, err
		}
		p.Provider = info.Provider
	}
	provider, err := newCLIRotationProvider(s, p.Provider)
	if err != nil {
		return deny()
	}
	if p.Abort {
		res, err := human.AbortRotation(ctx, p.ID, provider)
		return orgRotateOutput(res), err
	}
	res, err := human.RotateCredential(ctx, p.ID, provider, vault.RotateOptions{
		ProviderRef: p.ProviderRef, AuthCredentialID: p.AuthCredentialID, ExpiresAt: exp, Resume: p.Resume,
	})
	return orgRotateOutput(res), err
}

func orgRotateOutput(res vault.RotationResult) rotateOutput {
	return rotateOutput{CredentialID: res.Credential.ID, SecretVersion: res.SecretVersion, Rotation: res.Rotation}
}

func (b *orgBrokerServer) handleHumanUnlock(peerUID uint32, rawParams json.RawMessage) []byte {
	if b.getSession() != nil {
		return encodeHumanResp(false, "organization broker is already unlocked", nil)
	}
	var p wireUnlockParams
	if err := decodeStrictJSON(rawParams, &p); err != nil {
		b.pacer.pace(b.d.ctx, peerUID)
		return encodeHumanResp(false, vault.ErrInvalid.Error(), nil)
	}
	pass, err := base64.StdEncoding.DecodeString(p.PassphraseB64)
	if err != nil {
		b.pacer.pace(b.d.ctx, peerUID)
		return encodeHumanResp(false, vault.ErrInvalid.Error(), nil)
	}
	defer vault.Wipe(pass)

	// Serialize concurrent unlock attempts so two owners cannot open two
	// sessions simultaneously against the same vault.
	if !b.unlockInFlight.CompareAndSwap(false, true) {
		return encodeHumanResp(false, "unlock already in progress", nil)
	}
	defer b.unlockInFlight.Store(false)

	if b.getSession() != nil {
		return encodeHumanResp(false, "organization broker is already unlocked", nil)
	}
	s, owner, err := vault.UnlockOrgForOwnerWithWitness(b.vaultPath, b.witnessPath, peerUID, pass, nil)
	if err != nil {
		b.pacer.pace(b.d.ctx, peerUID)
		return encodeHumanResp(false, err.Error(), nil)
	}
	orgID, vaultID, ok := s.OrgInfo()
	if !ok || orgID != b.cfg.OrgID || vaultID != b.cfg.VaultID {
		s.Lock()
		return encodeHumanResp(false, errIsolatedConfig.Error(), nil)
	}
	if err := validateOrgAgentBindings(s, b.cfg.Agents); err != nil {
		s.Lock()
		return encodeHumanResp(false, err.Error(), nil)
	}
	if !b.installSession(s) {
		s.Lock()
		return encodeHumanResp(false, "organization broker is already unlocked", nil)
	}
	return encodeHumanResp(true, "", map[string]string{
		"org_id":   orgID,
		"vault_id": vaultID,
		"owner_id": owner.HumanID,
	})
}

func parseWireLifecycle(expStr, revStr, rotStr string, rotEvery, revEvery *int64) (vault.LifecycleOptions, error) {
	var opt vault.LifecycleOptions
	if expStr != "" {
		t, err := parseOptionalRFC3339(expStr)
		if err != nil {
			return opt, err
		}
		opt.ExpiresAt = t
	}
	if revStr != "" {
		t, err := parseOptionalRFC3339(revStr)
		if err != nil {
			return opt, err
		}
		opt.ReviewDueAt = t
	}
	if rotStr != "" {
		t, err := parseOptionalRFC3339(rotStr)
		if err != nil {
			return opt, err
		}
		opt.RotationDueAt = t
	}
	if rotEvery != nil {
		d := time.Duration(*rotEvery) * time.Second
		opt.RotationEvery = &d
	}
	if revEvery != nil {
		d := time.Duration(*revEvery) * time.Second
		opt.ReviewEvery = &d
	}
	return opt, nil
}
