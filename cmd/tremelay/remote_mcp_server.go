package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log"
	"mime"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/CharitonMedia/Tremelay/internal/vault"
)

const (
	remoteMCPHeaderVersion = "Mcp-Protocol-Version"
	remoteMCPHeaderSession = "Mcp-Session-Id"
	remoteMCPHeaderLastEvt = "Last-Event-ID"
)

type remoteServerOptions struct {
	Session        *vault.Session
	ServerName     string
	ListenPort     string
	Limits         remoteLimits
	TLSConfig      *tls.Config
	LoadRegistry   func() (enrollmentSnapshot, error)
	Now            func() time.Time
	OnTerminal     func(error)
	OnBeginActive  func()
	OnEndActive    func()
	SessionIDGen   func() (string, error)
}

type remoteMCPServer struct {
	session       *vault.Session
	serverName    string
	listenPort    string
	limits        remoteLimits
	loadRegistry  func() (enrollmentSnapshot, error)
	now           func() time.Time
	onTerminal    func(error)
	onBeginActive func()
	onEndActive   func()
	genSessionID  func() (string, error)

	rootCtx    context.Context
	rootCancel context.CancelFunc
	httpSrv    *http.Server
	acceptLis  *remoteAcceptListener

	mu               sync.Mutex
	closed           bool
	sessions         map[string]*remoteMCPSession
	pendingSessions  int
	sessPerPrincipal map[string]int
	inflightPerPrin  map[string]int
	connPerPrincipal map[string]int
	rates            map[string]remoteRateWindow

	// Test-only hooks for deterministic lifecycle testing.
	beforeNewSession    func()
	cancelSettleTimeout time.Duration

	sweeperDone chan struct{}
	serveDone   chan struct{}
}

type remoteRateWindow struct {
	start time.Time
	count int
}

type remoteConnCtxKey struct{}

type remoteConnState struct {
	mu           sync.Mutex
	principalID  string
	claimed      bool
	overLimit    bool
	released     bool
	releaseFn    func()
}

func newRemoteMCPServer(parentCtx context.Context, opts remoteServerOptions) (*remoteMCPServer, error) {
	if opts.Session == nil || opts.TLSConfig == nil || opts.LoadRegistry == nil {
		return nil, errRemoteMCPConfig
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	if opts.SessionIDGen == nil {
		opts.SessionIDGen = randomRemoteSessionID
	}
	ctx, cancel := context.WithCancel(parentCtx)
	s := &remoteMCPServer{
		session:          opts.Session,
		serverName:       opts.ServerName,
		listenPort:       opts.ListenPort,
		limits:           opts.Limits,
		loadRegistry:     opts.LoadRegistry,
		now:              opts.Now,
		onTerminal:       opts.OnTerminal,
		onBeginActive:    opts.OnBeginActive,
		onEndActive:      opts.OnEndActive,
		genSessionID:     opts.SessionIDGen,
		rootCtx:          ctx,
		rootCancel:       cancel,
		sessions:         make(map[string]*remoteMCPSession),
		sessPerPrincipal: make(map[string]int),
		inflightPerPrin:  make(map[string]int),
		connPerPrincipal: make(map[string]int),
		rates:            make(map[string]remoteRateWindow),
		sweeperDone:      make(chan struct{}),
		serveDone:        make(chan struct{}),
	}

	s.httpSrv = &http.Server{
		Handler:           s,
		MaxHeaderBytes:    maxRemoteHeaderBytes,
		ReadHeaderTimeout: opts.Limits.ReadHeaderTimeout,
		ReadTimeout:       opts.Limits.ReadTimeout,
		WriteTimeout:      opts.Limits.WriteTimeout,
		IdleTimeout:       opts.Limits.ConnIdleTimeout,
		// Disable HTTP/2 entirely (ADR 0039 §5.1).
		TLSNextProto: make(map[string]func(*http.Server, *tls.Conn, http.Handler)),
		// Never reflect raw headers, bearer tokens, or untrusted URLs in logs.
		ErrorLog: log.New(io.Discard, "", 0),
		BaseContext: func(net.Listener) context.Context {
			return ctx
		},
		ConnContext: func(cctx context.Context, c net.Conn) context.Context {
			cctx = context.WithValue(cctx, remoteConnCtxKey{}, &remoteConnState{})
			if tlsConn, ok := c.(*tls.Conn); ok {
				if raw, ok := tlsConn.NetConn().(*trackedRawConn); ok {
					cctx = context.WithValue(cctx, trackedConnKey{}, raw)
				}
			}
			return cctx
		},
		ConnState: func(c net.Conn, state http.ConnState) {
			if state == http.StateClosed {
				s.releaseConnOnClose(c)
			}
		},
	}
	return s, nil
}

func randomRemoteSessionID() (string, error) {
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(raw[:]), nil
}

func (s *remoteMCPServer) Start(tcpListener net.Listener, baseTLS *tls.Config) {
	al := newRemoteAcceptListener(tcpListener, baseTLS, s.limits, s.now)
	s.acceptLis = al
	go s.sweepLoop()
	go func() {
		defer close(s.serveDone)
		_ = s.httpSrv.Serve(al)
	}()
}

// Shutdown stops accepting, cancels and closes every active MCP session, joins
// all session dispatch/writer goroutines and HTTP handlers within
// ShutdownTimeout, and ensures no request can run after return.
func (s *remoteMCPServer) Shutdown() {
	s.mu.Lock()
	s.closed = true
	sessions := make([]*remoteMCPSession, 0, len(s.sessions))
	for _, sess := range s.sessions {
		sessions = append(sessions, sess)
	}
	s.sessions = make(map[string]*remoteMCPSession)
	s.sessPerPrincipal = make(map[string]int)
	s.mu.Unlock()

	s.rootCancel()
	if s.acceptLis != nil {
		_ = s.acceptLis.Close()
	}
	for _, sess := range sessions {
		sess.Close()
	}
	drainCtx, cancel := context.WithTimeout(context.Background(), s.limits.ShutdownTimeout)
	defer cancel()
	_ = s.httpSrv.Shutdown(drainCtx)
	_ = s.httpSrv.Close()
	for _, sess := range sessions {
		<-sess.done
	}
	<-s.sweeperDone
	<-s.serveDone
}

func (s *remoteMCPServer) sweepLoop() {
	defer close(s.sweeperDone)
	interval := s.limits.SessionIdleTimeout / 2
	if interval > 5*time.Second {
		interval = 5 * time.Second
	}
	if interval < 50*time.Millisecond {
		interval = 50 * time.Millisecond
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-s.rootCtx.Done():
			return
		case <-ticker.C:
			s.evictIdleSessions()
		}
	}
}

func (s *remoteMCPServer) evictIdleSessions() {
	now := s.now().UTC()
	var stale []*remoteMCPSession
	s.mu.Lock()
	for id, sess := range s.sessions {
		if sess.isIdleExpired(now, s.limits.SessionIdleTimeout) {
			delete(s.sessions, id)
			s.decPrincipalSessLocked(sess.agentID)
			stale = append(stale, sess)
		}
	}
	s.mu.Unlock()
	for _, sess := range stale {
		sess.Close()
	}
}

func (s *remoteMCPServer) decPrincipalSessLocked(agentID string) {
	if n := s.sessPerPrincipal[agentID]; n <= 1 {
		delete(s.sessPerPrincipal, agentID)
	} else {
		s.sessPerPrincipal[agentID] = n - 1
	}
}

func (s *remoteMCPServer) evictSessionByID(id string) {
	s.mu.Lock()
	sess, ok := s.sessions[id]
	if ok {
		delete(s.sessions, id)
		s.decPrincipalSessLocked(sess.agentID)
	}
	s.mu.Unlock()
	if ok {
		sess.Close()
	}
}

func (s *remoteMCPServer) evictSessionsForCert(certSHA256 string) {
	var victims []*remoteMCPSession
	s.mu.Lock()
	for id, sess := range s.sessions {
		if sess.certSHA256 == certSHA256 {
			delete(s.sessions, id)
			s.decPrincipalSessLocked(sess.agentID)
			victims = append(victims, sess)
		}
	}
	s.mu.Unlock()
	for _, sess := range victims {
		sess.Close()
	}
}

func (s *remoteMCPServer) releaseConnOnClose(c net.Conn) {
	// Per-principal connection slots are released via connState tracked on
	// trackedRawConn when present.
	if tlsConn, ok := c.(*tls.Conn); ok {
		if raw, ok := tlsConn.NetConn().(*trackedRawConn); ok {
			raw.releasePrincipal()
		}
	}
}

func (s *remoteMCPServer) claimPrincipalConn(r *http.Request, agentID string) bool {
	cs, _ := r.Context().Value(remoteConnCtxKey{}).(*remoteConnState)
	if cs == nil {
		return true
	}
	cs.mu.Lock()
	defer cs.mu.Unlock()
	if cs.claimed {
		return !cs.overLimit && cs.principalID == agentID
	}
	s.mu.Lock()
	if s.connPerPrincipal[agentID] >= s.limits.MaxConnsPerPrincipal {
		s.mu.Unlock()
		cs.claimed = true
		cs.overLimit = true
		return false
	}
	s.connPerPrincipal[agentID]++
	s.mu.Unlock()
	cs.claimed = true
	cs.principalID = agentID
	release := func() {
		s.mu.Lock()
		if n := s.connPerPrincipal[agentID]; n <= 1 {
			delete(s.connPerPrincipal, agentID)
		} else {
			s.connPerPrincipal[agentID] = n - 1
		}
		s.mu.Unlock()
	}
	// Attach release to the underlying trackedRawConn if present.
	if raw := trackedConnFromRequest(r); raw != nil {
		raw.setPrincipalRelease(release)
	}
	return true
}

func (s *remoteMCPServer) allowPrincipalRate(agentID string) bool {
	now := s.now().UTC()
	s.mu.Lock()
	defer s.mu.Unlock()
	w := s.rates[agentID]
	if w.start.IsZero() || now.Sub(w.start) >= s.limits.RateLimitWindow {
		w = remoteRateWindow{start: now, count: 0}
	}
	if w.count >= s.limits.RateLimitBurst {
		s.rates[agentID] = w
		return false
	}
	w.count++
	s.rates[agentID] = w
	return true
}

func (s *remoteMCPServer) tryAcquireInFlight(agentID string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.inflightPerPrin[agentID] >= s.limits.MaxInFlightPerPrin {
		return false
	}
	s.inflightPerPrin[agentID]++
	return true
}

func (s *remoteMCPServer) releaseInFlight(agentID string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if n := s.inflightPerPrin[agentID]; n <= 1 {
		delete(s.inflightPerPrin, agentID)
	} else {
		s.inflightPerPrin[agentID] = n - 1
	}
}

func (s *remoteMCPServer) checkTerminal(err error) {
	if err == nil || s.onTerminal == nil {
		return
	}
	if errors.Is(err, vault.ErrCorrupt) || errors.Is(err, vault.ErrAudit) || errors.Is(err, vault.ErrWitness) {
		s.onTerminal(err)
	}
}

func (s *remoteMCPServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")

	// 1. Exact HTTP header size and count bounds (ADR 0039 §4.2, RM-07).
	if remoteHeaderBytes(r) > maxRemoteHeaderBytes || remoteHeaderCount(r) > maxRemoteHeaderCount {
		writeFixedHTTP(w, http.StatusRequestHeaderFieldsTooLarge, "request headers too large")
		return
	}

	// 2. Mandatory TLS 1.3 mTLS check.
	if r.TLS == nil || r.TLS.Version != tls.VersionTLS13 || len(r.TLS.VerifiedChains) == 0 || len(r.TLS.PeerCertificates) == 0 {
		writeFixedHTTP(w, http.StatusForbidden, "mutual tls required")
		return
	}

	// 3. Exact path check (no aliasing, no redirects, no hidden endpoints).
	if r.URL == nil || r.URL.Path != remoteMCPPath || r.URL.RawQuery != "" {
		writeFixedHTTP(w, http.StatusNotFound, "not found")
		return
	}

	// 4. Reject browser cross-origin requests and mismatched Host headers.
	if len(r.Header.Values("Origin")) > 0 {
		writeFixedHTTP(w, http.StatusForbidden, "origin header forbidden")
		return
	}
	if !hostMatchesServerName(r.Host, s.serverName, s.listenPort) {
		writeFixedHTTP(w, http.StatusForbidden, "invalid host header")
		return
	}

	// 5. Explicitly reject spoofed proxy / client-cert / identity headers (RM-03).
	if hasSpoofedRemoteHeader(r.Header) {
		if err := s.session.AuditRemoteAuthDeny(r.Context(), ""); err != nil {
			s.checkTerminal(err)
			writeFixedHTTPClose(w, http.StatusServiceUnavailable, "service unavailable")
			return
		}
		writeFixedHTTPClose(w, http.StatusBadRequest, "forbidden header")
		return
	}

	// 6. Strict HTTP method allowlist (POST and DELETE only; GET -> 405 per MCP 2025-11-25 §2.2.3).
	if r.Method != http.MethodPost && r.Method != http.MethodDelete {
		w.Header().Set("Allow", "POST, DELETE")
		writeFixedHTTP(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}

	// 7. Re-check leaf certificate validity on the trusted server clock (catches
	// expiry on already-open keep-alive connections, RM-05).
	leaf := r.TLS.PeerCertificates[0]
	certSHA256 := certFingerprintSHA256(leaf)
	if err := validateRemoteLeafCert(leaf, x509.ExtKeyUsageClientAuth, s.now().UTC()); err != nil {
		s.evictSessionsForCert(certSHA256)
		if aerr := s.session.AuditRemoteAuthDeny(r.Context(), ""); aerr != nil {
			s.checkTerminal(aerr)
			writeFixedHTTPClose(w, http.StatusServiceUnavailable, "service unavailable")
			return
		}
		writeFixedHTTPClose(w, http.StatusForbidden, "client certificate invalid or expired")
		return
	}

	// 8. Live-reloaded enrollment registry lookup (fail closed on custody/parse error).
	reg, err := s.loadRegistry()
	if err != nil {
		s.evictSessionsForCert(certSHA256)
		writeFixedHTTPClose(w, http.StatusServiceUnavailable, "enrollment registry unavailable")
		return
	}
	entry, enrolled := reg.byCert[certSHA256]
	if !enrolled || entry.Revoked {
		s.evictSessionsForCert(certSHA256)
		attrAgent := ""
		if enrolled && entry.Revoked {
			attrAgent = entry.AgentID
		}
		if aerr := s.session.AuditRemoteAuthDeny(r.Context(), attrAgent); aerr != nil {
			s.checkTerminal(aerr)
			writeFixedHTTPClose(w, http.StatusServiceUnavailable, "service unavailable")
			return
		}
		writeFixedHTTPClose(w, http.StatusForbidden, "client certificate not enrolled")
		return
	}
	enrolledAgentID := entry.AgentID

	// 9. Per-principal concurrent connection ceiling (RM-07).
	if !s.claimPrincipalConn(r, enrolledAgentID) {
		writeFixedHTTPClose(w, http.StatusTooManyRequests, "too many connections")
		return
	}

	// 10. Extract and validate Authorization: Bearer <64-hex-token> (no fallback).
	token, ok := extractBearerHexToken(r.Header)
	defer vault.Wipe(token)
	if !ok {
		if aerr := s.session.AuditRemoteAuthDeny(r.Context(), ""); aerr != nil {
			s.checkTerminal(aerr)
			writeFixedHTTPClose(w, http.StatusServiceUnavailable, "service unavailable")
			return
		}
		w.Header().Set("WWW-Authenticate", "Bearer")
		writeFixedHTTPClose(w, http.StatusUnauthorized, "authentication required")
		return
	}

	// 11. Per-principal request rate limit (RM-07).
	if !s.allowPrincipalRate(enrolledAgentID) {
		writeFixedHTTP(w, http.StatusTooManyRequests, "rate limit exceeded")
		return
	}

	// 12. Dispatch DELETE or POST.
	if r.Method == http.MethodDelete {
		s.handleDELETE(w, r, leaf, certSHA256, enrolledAgentID, token)
		return
	}
	s.handlePOST(w, r, leaf, certSHA256, enrolledAgentID, token)
}

func (s *remoteMCPServer) handleDELETE(w http.ResponseWriter, r *http.Request, leaf *x509.Certificate, certSHA256, enrolledAgentID string, token []byte) {
	if r.Header.Get(remoteMCPHeaderVersion) != vault.RemoteMCPProtocolVersion {
		writeFixedHTTP(w, http.StatusBadRequest, "unsupported protocol version")
		return
	}
	sessID := r.Header.Get(remoteMCPHeaderSession)
	if !validCertSHA256(sessID) {
		writeFixedHTTP(w, http.StatusBadRequest, "invalid session id")
		return
	}
	gen, err := s.session.VerifyRemoteAgentToken(r.Context(), enrolledAgentID, token)
	vault.Wipe(token)
	if err != nil {
		s.evictSessionsForCert(certSHA256)
		s.handleAuthErr(w, err)
		return
	}
	s.mu.Lock()
	sess, ok := s.sessions[sessID]
	if !ok || sess.certSHA256 != certSHA256 || sess.agentID != enrolledAgentID {
		s.mu.Unlock()
		if aerr := s.session.AuditRemoteCapDeny(r.Context(), enrolledAgentID); aerr != nil {
			s.checkTerminal(aerr)
			writeFixedHTTPClose(w, http.StatusServiceUnavailable, "service unavailable")
			return
		}
		writeFixedHTTP(w, http.StatusNotFound, "session not found")
		return
	}
	delete(s.sessions, sessID)
	s.decPrincipalSessLocked(sess.agentID)
	s.mu.Unlock()
	sess.Close()
	if sess.tokenGen != gen {
		if aerr := s.session.AuditRemoteAuthDeny(r.Context(), enrolledAgentID); aerr != nil {
			s.checkTerminal(aerr)
			writeFixedHTTPClose(w, http.StatusServiceUnavailable, "service unavailable")
			return
		}
		writeFixedHTTP(w, http.StatusNotFound, "session not found")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *remoteMCPServer) handlePOST(w http.ResponseWriter, r *http.Request, leaf *x509.Certificate, certSHA256, enrolledAgentID string, token []byte) {
	// Strict media-type, Accept, Expect, and Last-Event-ID checks.
	if !validJSONContentType(r.Header.Get("Content-Type")) {
		writeFixedHTTP(w, http.StatusUnsupportedMediaType, "content-type must be application/json")
		return
	}
	if !acceptsJSON(r.Header.Values("Accept")) {
		writeFixedHTTP(w, http.StatusNotAcceptable, "accept must include application/json")
		return
	}
	if len(r.Header.Values(remoteMCPHeaderLastEvt)) > 0 || len(r.Header.Values("Expect")) > 0 {
		writeFixedHTTP(w, http.StatusBadRequest, "unsupported header")
		return
	}

	// Enforce exact 128 KiB request body ceiling before reading/parsing.
	body, err := readBoundedBody(w, r.Body, vault.MaxRemoteMCPFrame)
	if err != nil {
		if errors.Is(err, errBodyTooLarge) {
			writeFixedHTTP(w, http.StatusRequestEntityTooLarge, "request body too large")
			return
		}
		writeFixedHTTP(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if len(bytes.TrimSpace(body)) == 0 {
		writeFixedHTTP(w, http.StatusBadRequest, "empty request body")
		return
	}

	sessID := r.Header.Get(remoteMCPHeaderSession)
	protoHdr := r.Header.Get(remoteMCPHeaderVersion)

	if sessID == "" {
		s.handleBootstrapPOST(w, r, leaf, certSHA256, enrolledAgentID, token, protoHdr, body)
		return
	}
	s.handleSessionPOST(w, r, leaf, certSHA256, enrolledAgentID, token, sessID, protoHdr, body)
}

func (s *remoteMCPServer) handleBootstrapPOST(w http.ResponseWriter, r *http.Request, leaf *x509.Certificate, certSHA256, enrolledAgentID string, token []byte, protoHdr string, body []byte) {
	info := vault.InspectRemoteMCPFrame(body)

	// Handle SEP-2575 server/discover probe from default go-sdk v1.8.0 clients
	// AFTER authenticating the caller (never leak protocol state unauthenticated).
	if info.Method == "server/discover" || (protoHdr != "" && protoHdr != vault.RemoteMCPProtocolVersion) {
		if _, err := s.session.VerifyRemoteAgentToken(r.Context(), enrolledAgentID, token); err != nil {
			s.evictSessionsForCert(certSHA256)
			s.handleAuthErr(w, err)
			return
		}
		vault.Wipe(token)
		if aerr := s.session.AuditRemoteCapDeny(r.Context(), enrolledAgentID); aerr != nil {
			s.checkTerminal(aerr)
			writeFixedHTTPClose(w, http.StatusServiceUnavailable, "service unavailable")
			return
		}
		requested := protoHdr
		if requested == "" {
			requested = info.DiscoverVer
		}
		writeJSONResponse(w, http.StatusBadRequest, vault.RemoteMCPErrorJSON(info.IDRaw, vault.RemoteMCPCodeUnsupportedVersion, requested))
		return
	}

	// Only initialize may create a new session without Mcp-Session-Id.
	if !info.ValidJSON || info.IsNotification || info.Method != "initialize" {
		if _, err := s.session.VerifyRemoteAgentToken(r.Context(), enrolledAgentID, token); err != nil {
			s.evictSessionsForCert(certSHA256)
			s.handleAuthErr(w, err)
			return
		}
		vault.Wipe(token)
		if aerr := s.session.AuditRemoteCapDeny(r.Context(), enrolledAgentID); aerr != nil {
			s.checkTerminal(aerr)
			writeFixedHTTPClose(w, http.StatusServiceUnavailable, "service unavailable")
			return
		}
		code := int64(vault.RemoteMCPCodeInvalidRequest)
		if !info.ValidJSON && !info.IsNotification {
			code = int64(vault.RemoteMCPCodeParseError)
		}
		writeJSONResponse(w, http.StatusBadRequest, vault.RemoteMCPErrorJSON(info.IDRaw, code, ""))
		return
	}

	// Build credential-release custody recheck bound to this exact certificate
	// and enrolled agent (ADR 0039 §5.3 clarification 1).
	releaseCheck := s.makeReleaseCheck(leaf, certSHA256, enrolledAgentID)

	principal, gen, err := s.session.AuthenticateRemoteAgentToken(r.Context(), enrolledAgentID, token, releaseCheck)
	vault.Wipe(token)
	if err != nil {
		s.evictSessionsForCert(certSHA256)
		s.handleAuthErr(w, err)
		return
	}

	// Enforce global and per-principal session ceilings before spawning Serve.
	newID, err := s.genSessionID()
	if err != nil {
		writeFixedHTTP(w, http.StatusInternalServerError, "internal error")
		return
	}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		writeFixedHTTPClose(w, http.StatusServiceUnavailable, "service shutting down")
		return
	}
	if len(s.sessions)+s.pendingSessions >= s.limits.MaxSessions {
		s.mu.Unlock()
		if aerr := s.session.AuditRemoteCapDeny(r.Context(), enrolledAgentID); aerr != nil {
			s.checkTerminal(aerr)
		}
		writeFixedHTTP(w, http.StatusServiceUnavailable, "too many sessions")
		return
	}
	if s.sessPerPrincipal[enrolledAgentID] >= s.limits.MaxSessionsPerPrin {
		s.mu.Unlock()
		if aerr := s.session.AuditRemoteCapDeny(r.Context(), enrolledAgentID); aerr != nil {
			s.checkTerminal(aerr)
		}
		writeFixedHTTP(w, http.StatusTooManyRequests, "too many sessions for principal")
		return
	}
	// Reserve capacity separately from s.sessions so concurrent lifecycle
	// iteration (idle sweep, cert eviction, shutdown) never sees a nil entry.
	s.pendingSessions++
	s.sessPerPrincipal[enrolledAgentID]++
	s.mu.Unlock()

	if s.beforeNewSession != nil {
		s.beforeNewSession()
	}

	sess, err := s.newSession(newID, certSHA256, enrolledAgentID, gen, principal)
	if err != nil {
		s.mu.Lock()
		s.pendingSessions--
		s.decPrincipalSessLocked(enrolledAgentID)
		s.mu.Unlock()
		writeFixedHTTP(w, http.StatusInternalServerError, "session initialization failed")
		return
	}
	s.mu.Lock()
	s.pendingSessions--
	if s.closed {
		s.decPrincipalSessLocked(enrolledAgentID)
		s.mu.Unlock()
		sess.Close()
		<-sess.done
		writeFixedHTTPClose(w, http.StatusServiceUnavailable, "service shutting down")
		return
	}
	if _, dup := s.sessions[newID]; dup {
		s.decPrincipalSessLocked(enrolledAgentID)
		s.mu.Unlock()
		sess.Close()
		<-sess.done
		writeFixedHTTP(w, http.StatusInternalServerError, "session initialization failed")
		return
	}
	s.sessions[newID] = sess
	s.mu.Unlock()

	if s.onBeginActive != nil {
		s.onBeginActive()
		defer s.onEndActive()
	}
	respLine, status, fatal := s.exchangeCall(r.Context(), sess, info, body)
	if fatal != nil {
		s.evictSessionByID(newID)
		s.handleFatalErr(w, fatal)
		return
	}
	if status != http.StatusOK || responseHasError(respLine) {
		s.evictSessionByID(newID)
		if status == 0 {
			status = http.StatusOK
		}
		if responseErrorCode(respLine) == vault.RemoteMCPCodeUnsupportedVersion {
			status = http.StatusBadRequest
		}
		writeJSONResponse(w, status, respLine)
		return
	}
	w.Header().Set(remoteMCPHeaderSession, newID)
	writeJSONResponse(w, http.StatusOK, respLine)
}

func (s *remoteMCPServer) handleSessionPOST(w http.ResponseWriter, r *http.Request, leaf *x509.Certificate, certSHA256, enrolledAgentID string, token []byte, sessID, protoHdr string, body []byte) {
	if protoHdr != vault.RemoteMCPProtocolVersion {
		writeFixedHTTP(w, http.StatusBadRequest, "unsupported protocol version")
		return
	}
	if !validCertSHA256(sessID) {
		if _, err := s.session.VerifyRemoteAgentToken(r.Context(), enrolledAgentID, token); err != nil {
			s.evictSessionsForCert(certSHA256)
			s.handleAuthErr(w, err)
			return
		}
		vault.Wipe(token)
		if aerr := s.session.AuditRemoteCapDeny(r.Context(), enrolledAgentID); aerr != nil {
			s.checkTerminal(aerr)
			writeFixedHTTPClose(w, http.StatusServiceUnavailable, "service unavailable")
			return
		}
		writeFixedHTTP(w, http.StatusNotFound, "session not found")
		return
	}

	gen, err := s.session.VerifyRemoteAgentToken(r.Context(), enrolledAgentID, token)
	vault.Wipe(token)
	if err != nil {
		s.evictSessionsForCert(certSHA256)
		s.handleAuthErr(w, err)
		return
	}

	s.mu.Lock()
	sess, ok := s.sessions[sessID]
	s.mu.Unlock()
	if !ok || sess == nil || sess.certSHA256 != certSHA256 || sess.agentID != enrolledAgentID {
		// Uniform 404 prevents cross-client session ID existence probing (RM-03).
		if aerr := s.session.AuditRemoteCapDeny(r.Context(), enrolledAgentID); aerr != nil {
			s.checkTerminal(aerr)
			writeFixedHTTPClose(w, http.StatusServiceUnavailable, "service unavailable")
			return
		}
		writeFixedHTTP(w, http.StatusNotFound, "session not found")
		return
	}
	if sess.tokenGen != gen {
		// Token was rotated while the session stayed open; force fresh initialize.
		s.evictSessionByID(sessID)
		if aerr := s.session.AuditRemoteAuthDeny(r.Context(), enrolledAgentID); aerr != nil {
			s.checkTerminal(aerr)
			writeFixedHTTPClose(w, http.StatusServiceUnavailable, "service unavailable")
			return
		}
		writeFixedHTTP(w, http.StatusNotFound, "session not found")
		return
	}

	info := vault.InspectRemoteMCPFrame(body)
	if info.IsNotification {
		if err := sess.sendNotification(body, s.now().UTC()); err != nil {
			if fatal := sess.endpoint.FatalErr(); fatal != nil {
				s.evictSessionByID(sessID)
				s.handleFatalErr(w, fatal)
				return
			}
			s.evictSessionByID(sessID)
			writeFixedHTTP(w, http.StatusNotFound, "session not found")
			return
		}
		w.WriteHeader(http.StatusAccepted)
		return
	}

	if s.onBeginActive != nil {
		s.onBeginActive()
		defer s.onEndActive()
	}
	respLine, status, fatal := s.exchangeCall(r.Context(), sess, info, body)
	if fatal != nil {
		s.evictSessionByID(sessID)
		s.handleFatalErr(w, fatal)
		return
	}
	if status == 0 {
		status = http.StatusOK
	}
	writeJSONResponse(w, status, respLine)
}

func (s *remoteMCPServer) makeReleaseCheck(leaf *x509.Certificate, certSHA256, enrolledAgentID string) *vault.RemoteReleaseCheck {
	return &vault.RemoteReleaseCheck{
		EnrollmentCheck: func() error {
			reg, err := s.loadRegistry()
			if err != nil {
				return err
			}
			entry, ok := reg.byCert[certSHA256]
			if !ok || entry.Revoked || entry.AgentID != enrolledAgentID {
				return errRemoteMCPCertRevoked
			}
			return nil
		},
		CertValidityCheck: func() error {
			return validateRemoteLeafCert(leaf, x509.ExtKeyUsageClientAuth, s.now().UTC())
		},
	}
}

func (s *remoteMCPServer) exchangeCall(ctx context.Context, sess *remoteMCPSession, info vault.RemoteMCPFrameInfo, body []byte) ([]byte, int, error) {
	if !sess.tryBeginCall(s.now().UTC()) {
		if aerr := s.session.AuditRemoteCapDeny(ctx, sess.agentID); aerr != nil {
			return nil, 0, aerr
		}
		return vault.RemoteMCPErrorJSON(info.IDRaw, vault.RemoteMCPBusyCode, ""), http.StatusOK, nil
	}
	if !s.tryAcquireInFlight(sess.agentID) {
		sess.endCall(s.now().UTC())
		if aerr := s.session.AuditRemoteCapDeny(ctx, sess.agentID); aerr != nil {
			return nil, 0, aerr
		}
		return vault.RemoteMCPErrorJSON(info.IDRaw, vault.RemoteMCPBusyCode, ""), http.StatusOK, nil
	}
	defer func() {
		s.releaseInFlight(sess.agentID)
		sess.endCall(s.now().UTC())
	}()

	line := compactNDJSON(body)
	if err := sess.writeFrame(line); err != nil {
		if fatal := sess.endpoint.FatalErr(); fatal != nil {
			return nil, 0, fatal
		}
		return nil, http.StatusNotFound, err
	}

	select {
	case resp, ok := <-sess.respCh:
		if !ok {
			if fatal := sess.endpoint.FatalErr(); fatal != nil {
				return nil, 0, fatal
			}
			return nil, http.StatusNotFound, io.EOF
		}
		if fatal := sess.endpoint.FatalErr(); fatal != nil {
			return nil, 0, fatal
		}
		return resp, http.StatusOK, nil
	case <-ctx.Done():
		// Client disconnected or timed out mid-request: forward cancellation
		// to the in-flight handler and wait for it to settle cleanly without
		// leaking the admission slot or session quota.
		if info.IDValid {
			_ = sess.writeFrame(vault.RemoteMCPCancelFrame(info.IDRaw))
		}
		settle := s.cancelSettleTimeout
		if settle <= 0 {
			settle = 2 * time.Second
		}
		select {
		case _, ok := <-sess.respCh:
			if !ok {
				s.evictSessionByID(sess.id)
			}
		case <-sess.done:
			s.evictSessionByID(sess.id)
		case <-time.After(settle):
			s.evictSessionByID(sess.id)
			sess.Close()
			<-sess.done
		}
		return nil, http.StatusRequestTimeout, nil
	case <-sess.done:
		if fatal := sess.endpoint.FatalErr(); fatal != nil {
			return nil, 0, fatal
		}
		return nil, http.StatusServiceUnavailable, io.EOF
	}
}

func (s *remoteMCPServer) handleAuthErr(w http.ResponseWriter, err error) {
	s.checkTerminal(err)
	if s.session.Locked() {
		writeFixedHTTPClose(w, http.StatusServiceUnavailable, "service unavailable")
		return
	}
	switch {
	case errors.Is(err, vault.ErrDeniedAgent):
		writeFixedHTTPClose(w, http.StatusForbidden, "agent is not active")
	case errors.Is(err, vault.ErrStale), errors.Is(err, vault.ErrWitness), errors.Is(err, vault.ErrAudit), errors.Is(err, vault.ErrCorrupt), errors.Is(err, vault.ErrIO):
		writeFixedHTTPClose(w, http.StatusServiceUnavailable, "service unavailable")
	default:
		w.Header().Set("WWW-Authenticate", "Bearer")
		writeFixedHTTPClose(w, http.StatusUnauthorized, "authentication failed")
	}
}

func (s *remoteMCPServer) handleFatalErr(w http.ResponseWriter, err error) {
	s.checkTerminal(err)
	switch {
	case errors.Is(err, vault.ErrUnauthenticated):
		writeFixedHTTPClose(w, http.StatusForbidden, "session authentication revoked")
	case errors.Is(err, vault.ErrDeniedAgent):
		writeFixedHTTPClose(w, http.StatusForbidden, "agent is not active")
	default:
		writeFixedHTTPClose(w, http.StatusServiceUnavailable, "service unavailable")
	}
}

type remoteMCPSession struct {
	id         string
	certSHA256 string
	agentID    string
	tokenGen   uint64
	endpoint   *vault.MCPEndpoint

	writeMu sync.Mutex
	reqW    *io.PipeWriter
	respCh  chan []byte
	cancel  context.CancelFunc
	done    chan struct{}

	mu           sync.Mutex
	inFlight     bool
	lastActivity time.Time
	closed       bool
}

func (s *remoteMCPServer) newSession(id, certSHA256, agentID string, tokenGen uint64, principal *vault.AgentPrincipal) (*remoteMCPSession, error) {
	capAdapter, err := vault.BindAgentCapability(principal)
	if err != nil {
		return nil, err
	}
	ep, err := vault.BindRemoteMCPEndpoint(capAdapter)
	if err != nil {
		return nil, err
	}
	reqR, reqW := io.Pipe()
	respR, respW := io.Pipe()
	sessCtx, cancel := context.WithCancel(s.rootCtx)
	sess := &remoteMCPSession{
		id:           id,
		certSHA256:   certSHA256,
		agentID:      agentID,
		tokenGen:     tokenGen,
		endpoint:     ep,
		reqW:         reqW,
		respCh:       make(chan []byte, 4),
		cancel:       cancel,
		done:         make(chan struct{}),
		lastActivity: s.now().UTC(),
	}
	readerDone := make(chan struct{})
	go func() {
		defer close(readerDone)
		defer close(sess.respCh)
		sc := bufio.NewReaderSize(respR, 4096)
		for {
			line, err := readNDJSONLine(sc, vault.MaxRemoteMCPFrame+2)
			if len(line) > 0 {
				select {
				case sess.respCh <- line:
				case <-sessCtx.Done():
					return
				}
			}
			if err != nil {
				return
			}
		}
	}()
	go func() {
		defer close(sess.done)
		_ = ep.Serve(sessCtx, reqR, respW)
		_ = reqW.Close()
		_ = respW.Close()
		_ = respR.Close()
		<-readerDone
	}()
	return sess, nil
}

func (sess *remoteMCPSession) tryBeginCall(now time.Time) bool {
	sess.mu.Lock()
	defer sess.mu.Unlock()
	if sess.closed || sess.inFlight {
		return false
	}
	sess.inFlight = true
	sess.lastActivity = now
	return true
}

func (sess *remoteMCPSession) endCall(now time.Time) {
	sess.mu.Lock()
	defer sess.mu.Unlock()
	sess.inFlight = false
	sess.lastActivity = now
}

func (sess *remoteMCPSession) isIdleExpired(now time.Time, limit time.Duration) bool {
	sess.mu.Lock()
	defer sess.mu.Unlock()
	return !sess.closed && !sess.inFlight && now.Sub(sess.lastActivity) >= limit
}

func (sess *remoteMCPSession) sendNotification(body []byte, now time.Time) error {
	sess.mu.Lock()
	if sess.closed {
		sess.mu.Unlock()
		return io.ErrClosedPipe
	}
	sess.lastActivity = now
	sess.mu.Unlock()
	return sess.writeFrame(compactNDJSON(body))
}

func (sess *remoteMCPSession) writeFrame(frame []byte) error {
	if len(frame) == 0 {
		return nil
	}
	sess.writeMu.Lock()
	defer sess.writeMu.Unlock()
	_, err := sess.reqW.Write(frame)
	return err
}

func (sess *remoteMCPSession) Close() {
	sess.mu.Lock()
	if sess.closed {
		sess.mu.Unlock()
		return
	}
	sess.closed = true
	sess.mu.Unlock()
	sess.cancel()
	sess.writeMu.Lock()
	_ = sess.reqW.Close()
	sess.writeMu.Unlock()
}

// compactNDJSON turns a JSON HTTP POST body into one NDJSON line without
// re-parsing or collapsing duplicate keys. Raw CR/LF inside JSON strings are
// illegal per RFC 8259 and already rejected by parseJSONValue.
func compactNDJSON(body []byte) []byte {
	out := make([]byte, len(body)+1)
	for i, b := range body {
		if b == '\r' || b == '\n' {
			out[i] = ' '
		} else {
			out[i] = b
		}
	}
	out[len(body)] = '\n'
	return out
}

func readNDJSONLine(r *bufio.Reader, limit int) ([]byte, error) {
	buf := make([]byte, 0, 256)
	for len(buf) < limit {
		b, err := r.ReadByte()
		if err != nil {
			return buf, err
		}
		if b == '\n' {
			if len(buf) > 0 && buf[len(buf)-1] == '\r' {
				buf = buf[:len(buf)-1]
			}
			return buf, nil
		}
		buf = append(buf, b)
	}
	return nil, io.ErrShortBuffer
}

var errBodyTooLarge = errors.New("request body exceeds limit")

func readBoundedBody(w http.ResponseWriter, body io.ReadCloser, limit int64) ([]byte, error) {
	if body == nil {
		return nil, nil
	}
	defer body.Close()
	lr := http.MaxBytesReader(w, body, limit)
	data, err := io.ReadAll(lr)
	if err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			return nil, errBodyTooLarge
		}
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, errBodyTooLarge
	}
	return data, nil
}

func validJSONContentType(value string) bool {
	mediaType, params, err := mime.ParseMediaType(value)
	if err != nil || mediaType != "application/json" {
		return false
	}
	if cs, ok := params["charset"]; ok && !strings.EqualFold(cs, "utf-8") {
		return false
	}
	return true
}

func acceptsJSON(values []string) bool {
	for _, val := range values {
		for _, part := range strings.Split(val, ",") {
			base, _, _ := strings.Cut(strings.TrimSpace(part), ";")
			switch strings.ToLower(strings.TrimSpace(base)) {
			case "application/json", "application/*", "*/*":
				return true
			}
		}
	}
	return false
}

func extractBearerHexToken(h http.Header) ([]byte, bool) {
	vals := h.Values("Authorization")
	if len(vals) != 1 {
		return nil, false
	}
	encoded, ok := strings.CutPrefix(vals[0], "Bearer ")
	if !ok || len(encoded) != hex.EncodedLen(vault.AgentTokenLen) {
		return nil, false
	}
	raw, err := hex.DecodeString(encoded)
	if err != nil || len(raw) != vault.AgentTokenLen {
		vault.Wipe(raw)
		return nil, false
	}
	return raw, true
}

func responseHasError(resp []byte) bool {
	var env struct {
		Error *struct {
			Code int64 `json:"code"`
		} `json:"error"`
	}
	return bytes.Contains(resp, []byte(`"error"`)) && jsonUnmarshalSafe(resp, &env) && env.Error != nil
}

func responseErrorCode(resp []byte) int64 {
	var env struct {
		Error *struct {
			Code int64 `json:"code"`
		} `json:"error"`
	}
	if jsonUnmarshalSafe(resp, &env) && env.Error != nil {
		return env.Error.Code
	}
	return 0
}

func jsonUnmarshalSafe(b []byte, v any) bool {
	return bytes.HasPrefix(bytes.TrimSpace(b), []byte("{")) && decodeJSONMinimal(b, v) == nil
}

func decodeJSONMinimal(b []byte, v any) error {
	return json.NewDecoder(bytes.NewReader(b)).Decode(v)
}

func writeFixedHTTP(w http.ResponseWriter, status int, msg string) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(status)
	_, _ = io.WriteString(w, msg+"\n")
}

func writeFixedHTTPClose(w http.ResponseWriter, status int, msg string) {
	w.Header().Set("Connection", "close")
	writeFixedHTTP(w, status, msg)
}

func writeJSONResponse(w http.ResponseWriter, status int, body []byte) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(body)
}

// remoteAcceptListener enforces global connection caps, pre-auth handshake
// caps (global and per-IP), and TLS handshake deadlines BEFORE net/http reads
// any HTTP bytes.
type remoteAcceptListener struct {
	inner     net.Listener
	baseTLS   *tls.Config
	limits    remoteLimits
	now       func() time.Time
	preCap    int
	mu        sync.Mutex
	total     int
	preTotal  int
	prePerIP  map[string]int
}

func newRemoteAcceptListener(inner net.Listener, baseTLS *tls.Config, limits remoteLimits, now func() time.Time) *remoteAcceptListener {
	preCap := remotePreAuthGlobalCap
	if limits.MaxConnections < preCap {
		preCap = limits.MaxConnections
	}
	return &remoteAcceptListener{
		inner:    inner,
		baseTLS:  baseTLS,
		limits:   limits,
		now:      now,
		preCap:   preCap,
		prePerIP: make(map[string]int),
	}
}

func (l *remoteAcceptListener) Accept() (net.Conn, error) {
	for {
		raw, err := l.inner.Accept()
		if err != nil {
			return nil, err
		}
		ip := remoteIPKey(raw.RemoteAddr())
		if !l.tryAcquire(ip) {
			_ = raw.Close()
			continue
		}
		tracked := &trackedRawConn{
			Conn: raw,
			lis:  l,
			ip:   ip,
		}
		// Enforce TLS handshake deadline starting at TCP accept (stops silent
		// pre-ClientHello sockets as well as slow mid-handshake clients).
		if err := tracked.SetDeadline(time.Now().Add(l.limits.TLSHandshakeTimeout)); err != nil {
			_ = tracked.Close()
			continue
		}
		cfg := l.baseTLS.Clone()
		baseVerify := l.baseTLS.VerifyConnection
		cfg.VerifyConnection = func(cs tls.ConnectionState) error {
			if baseVerify != nil {
				if err := baseVerify(cs); err != nil {
					return err
				}
			}
			// Handshake verified: release pre-auth slot and clear handshake
			// deadline so http.Server's ReadHeaderTimeout/ReadTimeout/WriteTimeout
			// govern HTTP traffic cleanly.
			tracked.releasePreAuth()
			_ = tracked.SetDeadline(time.Time{})
			return nil
		}
		return tls.Server(tracked, cfg), nil
	}
}

func (l *remoteAcceptListener) Close() error   { return l.inner.Close() }
func (l *remoteAcceptListener) Addr() net.Addr { return l.inner.Addr() }

func (l *remoteAcceptListener) tryAcquire(ip string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.total >= l.limits.MaxConnections || l.preTotal >= l.preCap || l.prePerIP[ip] >= remotePreAuthPerIPCap {
		return false
	}
	l.total++
	l.preTotal++
	l.prePerIP[ip]++
	return true
}

func (l *remoteAcceptListener) releasePreAuth(ip string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.preTotal > 0 {
		l.preTotal--
	}
	if n := l.prePerIP[ip]; n <= 1 {
		delete(l.prePerIP, ip)
	} else {
		l.prePerIP[ip] = n - 1
	}
}

func (l *remoteAcceptListener) releaseGlobal() {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.total > 0 {
		l.total--
	}
}

type trackedRawConn struct {
	net.Conn
	lis *remoteAcceptListener
	ip  string

	preReleased    atomic.Bool
	globalReleased atomic.Bool

	prinMu     sync.Mutex
	prinRel    func()
	prinDone   bool
}

func (c *trackedRawConn) releasePreAuth() {
	if c.preReleased.CompareAndSwap(false, true) {
		c.lis.releasePreAuth(c.ip)
	}
}

func (c *trackedRawConn) setPrincipalRelease(fn func()) {
	c.prinMu.Lock()
	defer c.prinMu.Unlock()
	if c.prinDone {
		if fn != nil {
			fn()
		}
		return
	}
	c.prinRel = fn
}

func (c *trackedRawConn) releasePrincipal() {
	c.prinMu.Lock()
	if c.prinDone {
		c.prinMu.Unlock()
		return
	}
	c.prinDone = true
	fn := c.prinRel
	c.prinRel = nil
	c.prinMu.Unlock()
	if fn != nil {
		fn()
	}
}

func (c *trackedRawConn) Close() error {
	c.releasePreAuth()
	c.releasePrincipal()
	if c.globalReleased.CompareAndSwap(false, true) {
		c.lis.releaseGlobal()
	}
	return c.Conn.Close()
}

func remoteIPKey(addr net.Addr) string {
	if addr == nil {
		return ""
	}
	h, _, err := net.SplitHostPort(addr.String())
	if err != nil {
		return addr.String()
	}
	return h
}

// trackedConnFromRequest locates the trackedRawConn attached via ConnContext.
type trackedConnKey struct{}

func trackedConnFromRequest(r *http.Request) *trackedRawConn {
	raw, _ := r.Context().Value(trackedConnKey{}).(*trackedRawConn)
	return raw
}
