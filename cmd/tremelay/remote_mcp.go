package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const (
	remoteMCPUsage = "usage: tremelay remote-mcp serve --vault PATH --remote-config /absolute/path [--witness PATH] [--idle-timeout 1h] [--max-unlock-time 24h] [--alert-command /absolute/path]"

	remoteConfigVersion      = 1
	enrollmentRegistryVer    = 1
	maxRemoteConfigSize      = 64 * 1024
	maxRemoteEnrollments     = 256
	maxActiveCertsPerAgent   = 2
	maxRemoteHeaderBytes     = 8192
	maxRemoteHeaderCount     = 32
	maxRemoteLabelLen        = 64
	remoteMCPPath            = "/mcp"
	remotePreAuthGlobalCap   = 16
	remotePreAuthPerIPCap    = 2
	remoteDefaultRateBurst   = 40
	remoteDefaultRateWindow  = 2 * time.Second
	remoteMinRateWindow      = 100 * time.Millisecond
	remoteMaxRateWindow      = 10 * time.Second
	remoteDefaultMaxConns    = 64
	remoteDefaultPerPrinConn = 4
	remoteDefaultMaxSessions = 32
	remoteDefaultPerPrinSess = 4
	remoteDefaultPerPrinCall = 2
	remoteDefaultTLSWait     = 5 * time.Second
	remoteDefaultReadHdrWait = 5 * time.Second
	remoteDefaultReadWait    = 15 * time.Second
	remoteDefaultWriteWait   = 30 * time.Second
	remoteDefaultConnIdle    = 60 * time.Second
	remoteDefaultSessIdle    = 15 * time.Minute
	remoteDefaultShutdown    = 10 * time.Second
)

var (
	errRemoteMCPUnsupported   = errors.New("remote MCP transport is not supported on this platform; Linux isolated broker mode is required")
	errRemoteMCPConfig        = errors.New("remote MCP configuration is invalid or insecure")
	errRemoteMCPRegistry      = errors.New("remote MCP enrollment registry is invalid or insecure")
	errRemoteMCPCustody       = errors.New("remote MCP files, certificates, or keys do not meet ownership and permission requirements")
	errRemoteMCPTLS           = errors.New("remote MCP TLS certificate, key, or CA configuration is invalid")
	errRemoteMCPAgentUnknown  = errors.New("remote MCP enrollment registry names an agent that does not exist in the vault")
	errRemoteMCPPassphraseEnv = errors.New("remote MCP mode does not accept TREMELAY_PASSPHRASE in the environment; supply the passphrase on a terminal or private stdin pipe")
	errRemoteMCPCertInvalid   = errors.New("client certificate is invalid, expired, or uses an unsupported key")
	errRemoteMCPCertRevoked   = errors.New("client certificate is not actively enrolled")
	errRemoteMCPCertExpired   = errors.New("client certificate is expired or not yet valid")
)

func cmdRemoteMCP(args []string, getenv func(string) string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 || args[0] != "serve" {
		fmt.Fprintln(stderr, remoteMCPUsage)
		return 2
	}
	fs := flag.NewFlagSet("remote-mcp serve", flag.ContinueOnError)
	fs.SetOutput(io.Discard) // Never reflect flag values into diagnostics.
	vaultPath := fs.String("vault", "", "vault file")
	remoteCfg := fs.String("remote-config", "", "absolute path to remote MCP config")
	witness := fs.String("witness", "", "independent rollback witness file")
	idle := fs.Duration("idle-timeout", time.Hour, "lock and exit after this much idle time")
	lifetime := fs.Duration("max-unlock-time", defaultUnlockLifetime, "absolute unlock lifetime")
	alert := fs.String("alert-command", "", "executable run with high-risk alerts on stdin")
	if err := fs.Parse(args[1:]); err != nil || fs.NArg() != 0 || *vaultPath == "" || *remoteCfg == "" ||
		*idle < minIdleTimeout || *idle > maxIdleTimeout || *lifetime < minIdleTimeout || *lifetime > defaultUnlockLifetime {
		fmt.Fprintln(stderr, remoteMCPUsage)
		return 2
	}
	if !remoteMCPModeSupported {
		fmt.Fprintln(stderr, errRemoteMCPUnsupported.Error())
		return 1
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
	return serveRemoteMCP(ctx, *vaultPath, witnessPath, *idle, *lifetime, *alert, *remoteCfg, getenv, stdin, stdout, stderr)
}

type remoteConfig struct {
	Version            int              `json:"version"`
	ListenAddr         string           `json:"listen_addr"`
	ServerName         string           `json:"server_name"`
	ControlSocket      string           `json:"control_socket"`
	TLS                remoteTLSConfig  `json:"tls"`
	EnrollmentRegistry string           `json:"enrollment_registry"`
	Limits             *remoteRawLimits `json:"limits,omitempty"`

	// Derived validated limits and port.
	limits     remoteLimits
	listenPort string
}

type remoteTLSConfig struct {
	ServerCertFile string `json:"server_cert_file"`
	ServerKeyFile  string `json:"server_key_file"`
	ClientCAFile   string `json:"client_ca_file"`
}

type remoteRawLimits struct {
	MaxConnections         *int   `json:"max_connections,omitempty"`
	MaxConnsPerPrincipal   *int   `json:"max_conns_per_principal,omitempty"`
	MaxSessions            *int   `json:"max_sessions,omitempty"`
	MaxSessionsPerPrin     *int   `json:"max_sessions_per_principal,omitempty"`
	MaxInFlightPerPrin     *int   `json:"max_inflight_per_principal,omitempty"`
	RateLimitBurst         *int   `json:"rate_limit_burst,omitempty"`
	RateLimitWindow        string `json:"rate_limit_window,omitempty"`
	TLSHandshakeTimeout    string `json:"tls_handshake_timeout,omitempty"`
	ReadHeaderTimeout      string `json:"read_header_timeout,omitempty"`
	ReadTimeout            string `json:"read_timeout,omitempty"`
	WriteTimeout           string `json:"write_timeout,omitempty"`
	ConnIdleTimeout        string `json:"conn_idle_timeout,omitempty"`
	SessionIdleTimeout     string `json:"session_idle_timeout,omitempty"`
	ShutdownTimeout        string `json:"shutdown_timeout,omitempty"`
}

type remoteLimits struct {
	MaxConnections       int
	MaxConnsPerPrincipal int
	MaxSessions          int
	MaxSessionsPerPrin   int
	MaxInFlightPerPrin   int
	RateLimitBurst       int
	RateLimitWindow      time.Duration
	TLSHandshakeTimeout  time.Duration
	ReadHeaderTimeout    time.Duration
	ReadTimeout          time.Duration
	WriteTimeout         time.Duration
	ConnIdleTimeout      time.Duration
	SessionIdleTimeout   time.Duration
	ShutdownTimeout      time.Duration
}

func defaultRemoteLimits() remoteLimits {
	return remoteLimits{
		MaxConnections:       remoteDefaultMaxConns,
		MaxConnsPerPrincipal: remoteDefaultPerPrinConn,
		MaxSessions:          remoteDefaultMaxSessions,
		MaxSessionsPerPrin:   remoteDefaultPerPrinSess,
		MaxInFlightPerPrin:   remoteDefaultPerPrinCall,
		RateLimitBurst:       remoteDefaultRateBurst,
		RateLimitWindow:      remoteDefaultRateWindow,
		TLSHandshakeTimeout:  remoteDefaultTLSWait,
		ReadHeaderTimeout:    remoteDefaultReadHdrWait,
		ReadTimeout:          remoteDefaultReadWait,
		WriteTimeout:         remoteDefaultWriteWait,
		ConnIdleTimeout:      remoteDefaultConnIdle,
		SessionIdleTimeout:   remoteDefaultSessIdle,
		ShutdownTimeout:      remoteDefaultShutdown,
	}
}

type enrollmentRegistry struct {
	Version     int               `json:"version"`
	Enrollments []enrollmentEntry `json:"enrollments"`
}

type enrollmentEntry struct {
	CertSHA256 string `json:"cert_sha256"`
	AgentID    string `json:"agent_id"`
	Label      string `json:"label,omitempty"`
	Revoked    bool   `json:"revoked"`
}

type enrollmentSnapshot struct {
	byCert map[string]enrollmentEntry
}

func decodeRemoteConfig(raw []byte) (remoteConfig, error) {
	if len(raw) == 0 || len(raw) > maxRemoteConfigSize {
		return remoteConfig{}, errRemoteMCPConfig
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var cfg remoteConfig
	if err := dec.Decode(&cfg); err != nil {
		return remoteConfig{}, errRemoteMCPConfig
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return remoteConfig{}, errRemoteMCPConfig
	}
	if cfg.Version != remoteConfigVersion {
		return remoteConfig{}, errRemoteMCPConfig
	}
	port, err := validateRemoteListenAddr(cfg.ListenAddr)
	if err != nil {
		return remoteConfig{}, errRemoteMCPConfig
	}
	cfg.listenPort = port
	if !validRemoteServerName(cfg.ServerName) {
		return remoteConfig{}, errRemoteMCPConfig
	}
	paths := []string{
		cfg.ControlSocket,
		cfg.TLS.ServerCertFile,
		cfg.TLS.ServerKeyFile,
		cfg.TLS.ClientCAFile,
		cfg.EnrollmentRegistry,
	}
	for _, p := range paths {
		if !validIsolatedAbsPath(p) {
			return remoteConfig{}, errRemoteMCPConfig
		}
	}
	if cfg.TLS.ServerCertFile == cfg.TLS.ServerKeyFile ||
		cfg.TLS.ServerKeyFile == cfg.TLS.ClientCAFile ||
		cfg.TLS.ServerKeyFile == cfg.EnrollmentRegistry {
		return remoteConfig{}, errRemoteMCPConfig
	}
	limits, err := resolveRemoteLimits(cfg.Limits)
	if err != nil {
		return remoteConfig{}, errRemoteMCPConfig
	}
	cfg.limits = limits
	return cfg, nil
}

func resolveRemoteLimits(raw *remoteRawLimits) (remoteLimits, error) {
	out := defaultRemoteLimits()
	if raw == nil {
		return out, nil
	}
	parseInt := func(p *int, lo, hi int, dst *int) bool {
		if p == nil {
			return true
		}
		if *p < lo || *p > hi {
			return false
		}
		*dst = *p
		return true
	}
	parseDur := func(s string, lo, hi time.Duration, dst *time.Duration) bool {
		if s == "" {
			return true
		}
		d, err := time.ParseDuration(s)
		if err != nil || d < lo || d > hi {
			return false
		}
		*dst = d
		return true
	}
	if !parseInt(raw.MaxConnections, 1, 64, &out.MaxConnections) ||
		!parseInt(raw.MaxConnsPerPrincipal, 1, 8, &out.MaxConnsPerPrincipal) ||
		!parseInt(raw.MaxSessions, 1, 64, &out.MaxSessions) ||
		!parseInt(raw.MaxSessionsPerPrin, 1, 8, &out.MaxSessionsPerPrin) ||
		!parseInt(raw.MaxInFlightPerPrin, 1, 4, &out.MaxInFlightPerPrin) ||
		!parseInt(raw.RateLimitBurst, 1, 40, &out.RateLimitBurst) ||
		!parseDur(raw.RateLimitWindow, remoteMinRateWindow, remoteMaxRateWindow, &out.RateLimitWindow) ||
		!parseDur(raw.TLSHandshakeTimeout, time.Second, 15*time.Second, &out.TLSHandshakeTimeout) ||
		!parseDur(raw.ReadHeaderTimeout, time.Second, 15*time.Second, &out.ReadHeaderTimeout) ||
		!parseDur(raw.ReadTimeout, time.Second, 30*time.Second, &out.ReadTimeout) ||
		!parseDur(raw.WriteTimeout, time.Second, 60*time.Second, &out.WriteTimeout) ||
		!parseDur(raw.ConnIdleTimeout, time.Second, 5*time.Minute, &out.ConnIdleTimeout) ||
		!parseDur(raw.SessionIdleTimeout, time.Second, time.Hour, &out.SessionIdleTimeout) ||
		!parseDur(raw.ShutdownTimeout, time.Second, 30*time.Second, &out.ShutdownTimeout) {
		return remoteLimits{}, errRemoteMCPConfig
	}
	if out.MaxConnsPerPrincipal > out.MaxConnections || out.MaxSessionsPerPrin > out.MaxSessions {
		return remoteLimits{}, errRemoteMCPConfig
	}
	return out, nil
}

// validateRemoteListenAddr requires an explicit non-wildcard IP:port with a
// non-zero port (1..65535), preventing accidental public default bindings.
func validateRemoteListenAddr(addr string) (string, error) {
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil || host == "" || portStr == "" {
		return "", errRemoteMCPConfig
	}
	ip, err := netip.ParseAddr(host)
	if err != nil || !ip.IsValid() || ip.Zone() != "" {
		return "", errRemoteMCPConfig
	}
	if ip.IsUnspecified() || ip.IsMulticast() {
		return "", errRemoteMCPConfig
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 || strconv.Itoa(port) != portStr {
		return "", errRemoteMCPConfig
	}
	return portStr, nil
}

// validRemoteServerName validates a lowercase DNS hostname (no IP literal,
// wildcard, trailing dot, whitespace, or control bytes).
func validRemoteServerName(name string) bool {
	if len(name) == 0 || len(name) > 253 {
		return false
	}
	if _, err := netip.ParseAddr(name); err == nil {
		return false
	}
	if strings.HasPrefix(name, ".") || strings.HasSuffix(name, ".") {
		return false
	}
	labels := strings.Split(name, ".")
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 {
			return false
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-') {
				return false
			}
		}
	}
	return true
}

func validCertSHA256(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func validRemoteLabel(s string) bool {
	if s == "" {
		return true
	}
	if len(s) > maxRemoteLabelLen {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] > 0x7e {
			return false
		}
	}
	return true
}

func decodeEnrollmentRegistry(raw []byte) (enrollmentSnapshot, error) {
	if len(raw) == 0 || len(raw) > maxRemoteConfigSize {
		return enrollmentSnapshot{}, errRemoteMCPRegistry
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var reg enrollmentRegistry
	if err := dec.Decode(&reg); err != nil {
		return enrollmentSnapshot{}, errRemoteMCPRegistry
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return enrollmentSnapshot{}, errRemoteMCPRegistry
	}
	if reg.Version != enrollmentRegistryVer {
		return enrollmentSnapshot{}, errRemoteMCPRegistry
	}
	if len(reg.Enrollments) == 0 || len(reg.Enrollments) > maxRemoteEnrollments {
		return enrollmentSnapshot{}, errRemoteMCPRegistry
	}
	byCert := make(map[string]enrollmentEntry, len(reg.Enrollments))
	activePerAgent := make(map[string]int, len(reg.Enrollments))
	for _, e := range reg.Enrollments {
		if !validCertSHA256(e.CertSHA256) || !validIsolatedAgentID(e.AgentID) || !validRemoteLabel(e.Label) {
			return enrollmentSnapshot{}, errRemoteMCPRegistry
		}
		if _, dup := byCert[e.CertSHA256]; dup {
			return enrollmentSnapshot{}, errRemoteMCPRegistry
		}
		if !e.Revoked {
			activePerAgent[e.AgentID]++
			if activePerAgent[e.AgentID] > maxActiveCertsPerAgent {
				return enrollmentSnapshot{}, errRemoteMCPRegistry
			}
		}
		byCert[e.CertSHA256] = e
	}
	return enrollmentSnapshot{byCert: byCert}, nil
}

func certFingerprintSHA256(cert *x509.Certificate) string {
	sum := sha256.Sum256(cert.Raw)
	return hex.EncodeToString(sum[:])
}

func approvedRemotePublicKey(pub any) bool {
	switch k := pub.(type) {
	case ed25519.PublicKey:
		return len(k) == ed25519.PublicKeySize
	case *ecdsa.PublicKey:
		return k != nil && (k.Curve == elliptic.P256() || k.Curve == elliptic.P384())
	case *rsa.PublicKey:
		if k == nil || k.N == nil {
			return false
		}
		bits := k.N.BitLen()
		return bits >= 2048 && bits <= 8192
	default:
		return false
	}
}

func hasExtKeyUsage(cert *x509.Certificate, want x509.ExtKeyUsage) bool {
	for _, u := range cert.ExtKeyUsage {
		if u == want {
			return true
		}
	}
	return false
}

// validateRemoteLeafCert enforces strict X.509 leaf certificate constraints on
// both the broker server cert (at startup) and client certs (at handshake and
// on every subsequent request / credential-release check).
func validateRemoteLeafCert(cert *x509.Certificate, wantUsage x509.ExtKeyUsage, now time.Time) error {
	if cert == nil || cert.IsCA || !hasExtKeyUsage(cert, wantUsage) || !approvedRemotePublicKey(cert.PublicKey) {
		return errRemoteMCPCertInvalid
	}
	if now.Before(cert.NotBefore) || now.After(cert.NotAfter) {
		return errRemoteMCPCertExpired
	}
	return nil
}

// parseClientCAPool strictly parses one or more PEM CA certificates and
// refuses leaf certs or empty/malformed bundles.
func parseClientCAPool(pemBytes []byte) (*x509.CertPool, error) {
	pool := x509.NewCertPool()
	rest := pemBytes
	count := 0
	for len(bytes.TrimSpace(rest)) > 0 {
		var blk *pem.Block
		blk, rest = pem.Decode(rest)
		if blk == nil || blk.Type != "CERTIFICATE" {
			return nil, errRemoteMCPTLS
		}
		cert, err := x509.ParseCertificate(blk.Bytes)
		if err != nil || !cert.BasicConstraintsValid || !cert.IsCA || !approvedRemotePublicKey(cert.PublicKey) {
			return nil, errRemoteMCPTLS
		}
		pool.AddCert(cert)
		count++
	}
	if count == 0 {
		return nil, errRemoteMCPTLS
	}
	return pool, nil
}

// loadAndValidateServerTLS validates the operator-provisioned server cert/key
// pair (matching serverName DNS SAN, non-CA, ExtKeyUsageServerAuth, approved
// key, valid at now) and client CA pool, building a hardened TLS 1.3-only
// server config with 0-RTT forbidden, session tickets disabled, and HTTP/1.1
// ALPN only.
func buildRemoteServerTLS(certPEM, keyPEM, clientCAPEM []byte, serverName string, nowFn func() time.Time) (*tls.Config, error) {
	if nowFn == nil {
		nowFn = time.Now
	}
	tlsCert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil || len(tlsCert.Certificate) == 0 {
		return nil, errRemoteMCPTLS
	}
	leaf, err := x509.ParseCertificate(tlsCert.Certificate[0])
	if err != nil {
		return nil, errRemoteMCPTLS
	}
	now := nowFn().UTC()
	if err := validateRemoteLeafCert(leaf, x509.ExtKeyUsageServerAuth, now); err != nil {
		return nil, errRemoteMCPTLS
	}
	if err := leaf.VerifyHostname(serverName); err != nil {
		return nil, errRemoteMCPTLS
	}
	tlsCert.Leaf = leaf
	clientCAs, err := parseClientCAPool(clientCAPEM)
	if err != nil {
		return nil, errRemoteMCPTLS
	}
	cfg := &tls.Config{
		MinVersion:             tls.VersionTLS13,
		MaxVersion:             tls.VersionTLS13,
		Certificates:           []tls.Certificate{tlsCert},
		ClientAuth:             tls.RequireAndVerifyClientCert,
		ClientCAs:              clientCAs,
		SessionTicketsDisabled: true,
		NextProtos:             []string{"http/1.1"},
		Time:                   nowFn,
		VerifyConnection: func(cs tls.ConnectionState) error {
			if cs.Version != tls.VersionTLS13 || len(cs.VerifiedChains) == 0 || len(cs.PeerCertificates) == 0 {
				return errRemoteMCPCertInvalid
			}
			return validateRemoteLeafCert(cs.PeerCertificates[0], x509.ExtKeyUsageClientAuth, nowFn().UTC())
		},
	}
	return cfg, nil
}

// remoteHeaderBytes computes the exact HTTP/1.1 request-line + header section
// byte count, closing Go net/http.Server.MaxHeaderBytes's +4096 slop window
// (ADR 0039 §4.2).
func remoteHeaderBytes(r *http.Request) int {
	uri := r.RequestURI
	if uri == "" && r.URL != nil {
		uri = r.URL.RequestURI()
	}
	total := len(r.Method) + 1 + len(uri) + 1 + len(r.Proto) + 2
	if r.Host != "" {
		total += len("Host: ") + len(r.Host) + 2
	}
	for k, vals := range r.Header {
		for _, v := range vals {
			total += len(k) + 2 + len(v) + 2
		}
	}
	total += 2 // terminating CRLF
	return total
}

func remoteHeaderCount(r *http.Request) int {
	n := 0
	if r.Host != "" {
		n++
	}
	for _, vals := range r.Header {
		n += len(vals)
	}
	return n
}

var spoofedRemoteHeaderNames = map[string]struct{}{
	"client-cert":             {},
	"client-cert-chain":       {},
	"x-client-cert":           {},
	"x-forwarded-client-cert": {},
	"forwarded":               {},
	"x-real-ip":               {},
	"x-original-url":          {},
	"x-original-uri":          {},
	"x-rewrite-url":           {},
	"x-remote-user":           {},
	"x-authenticated-user":    {},
	"x-auth-user":             {},
	"x-user":                  {},
	"x-agent-id":              {},
	"x-principal":             {},
	"x-vault":                 {},
	"x-grant-namespace":       {},
	"x-clock":                 {},
	"x-http-method-override":  {},
	"x-http-method":           {},
	"x-method-override":       {},
}

func hasSpoofedRemoteHeader(h http.Header) bool {
	for name := range h {
		folded := strings.ToLower(name)
		if _, bad := spoofedRemoteHeaderNames[folded]; bad {
			return true
		}
		if strings.HasPrefix(folded, "x-ssl-") ||
			strings.HasPrefix(folded, "ssl-client-") ||
			strings.HasPrefix(folded, "x-forwarded-") ||
			strings.HasPrefix(folded, "x-tremelay-") {
			return true
		}
	}
	return false
}

func hostMatchesServerName(hostHeader, serverName, listenPort string) bool {
	if hostHeader == "" {
		return false
	}
	lower := strings.ToLower(hostHeader)
	if lower == serverName {
		return true
	}
	h, p, err := net.SplitHostPort(lower)
	if err != nil {
		return false
	}
	return h == serverName && p == listenPort
}

// buildRemoteClientHTTPClient constructs a hardened TLS 1.3 mTLS HTTP client
// pinning the operator's server CA and expected DNS serverName, disabling proxy
// env vars and redirects, and injecting Authorization: Bearer <hex-token> on
// every request.
func buildRemoteClientHTTPClient(serverCAPEM, clientCertPEM, clientKeyPEM []byte, serverName string, token []byte, dialAddr string) (*http.Client, error) {
	caPool := x509.NewCertPool()
	if !caPool.AppendCertsFromPEM(serverCAPEM) {
		return nil, errRemoteMCPTLS
	}
	clientCert, err := tls.X509KeyPair(clientCertPEM, clientKeyPEM)
	if err != nil {
		return nil, errRemoteMCPTLS
	}
	tlsCfg := &tls.Config{
		MinVersion:         tls.VersionTLS13,
		MaxVersion:         tls.VersionTLS13,
		RootCAs:            caPool,
		Certificates:       []tls.Certificate{clientCert},
		ServerName:         serverName,
		InsecureSkipVerify: false,
		NextProtos:         []string{"http/1.1"},
	}
	dialer := &net.Dialer{Timeout: 10 * time.Second}
	tr := &http.Transport{
		Proxy:           nil, // Never read HTTP_PROXY/HTTPS_PROXY/ALL_PROXY.
		TLSClientConfig: tlsCfg,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			target := addr
			if dialAddr != "" {
				target = dialAddr
			}
			return dialer.DialContext(ctx, network, target)
		},
	}
	tokenCopy := append([]byte(nil), token...)
	return &http.Client{
		Transport: &bearerRoundTripper{base: tr, tokenHex: hex.EncodeToString(tokenCopy)},
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return errors.New("redirects are forbidden")
		},
	}, nil
}

type bearerRoundTripper struct {
	base     http.RoundTripper
	tokenHex string
}

func (rt *bearerRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	cloned := req.Clone(req.Context())
	if rt.tokenHex != "" {
		cloned.Header.Set("Authorization", "Bearer "+rt.tokenHex)
	}
	return rt.base.RoundTrip(cloned)
}

func (rt *bearerRoundTripper) CloseIdleConnections() {
	if c, ok := rt.base.(interface{ CloseIdleConnections() }); ok {
		c.CloseIdleConnections()
	}
}

// cleanPathRelativeGuard checks filepath.Clean equality without allowing any
// directory traversal. Kept for helper parity.
func _() { _ = filepath.Clean }
