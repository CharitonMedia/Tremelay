//go:build linux

package browsercdp

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// egressProxy is the independent broker-owned HTTP CONNECT proxy listening on
// an AF_UNIX socket inside the broker's 0700 ephemeral profile directory.
// It runs in the broker's host network namespace outside Chromium's isolated
// CLONE_NEWNET, enforcing:
//   - per-invocation 256-bit Proxy-Authorization (delivered only over CDP pipe)
//   - exact CONNECT <approved_host>:<approved_port> allowlist
//   - TLS 1.2+ ClientHello with exact SNI == approved_host (no MITM)
//   - single pre-validated pinned public IP dial (no second DNS lookup, no env proxy)
//   - strict tunnel count and total byte budgets
type egressProxy struct {
	sockPath      string
	approvedHost  string
	approvedPort  string
	pinnedIP      net.IP
	authExpected  string
	proxyUser     string
	proxyPass     string
	maxTunnels    int
	maxTotalBytes int64
	dialContext   func(ctx context.Context, network, addr string) (net.Conn, error)

	ln        net.Listener
	tunnels   atomic.Int64
	totalByte atomic.Int64
	denied    atomic.Int64

	// Workflow mode admits one TLS tunnel, sealed after verified TLS1.3.
	workflow       bool
	workflowActive atomic.Bool
	workflowSealed atomic.Bool
	sealMu         sync.Mutex

	mu        sync.Mutex
	closeOnce sync.Once
	closed    bool
	conns     map[net.Conn]struct{}
	wg        sync.WaitGroup
}

func startEgressProxy(sockPath, approvedHost, approvedPort string, pinnedIP net.IP, maxTunnels int, maxTotalBytes int64, dialFn func(ctx context.Context, network, addr string) (net.Conn, error)) (*egressProxy, error) {
	return startEgressProxyMode(sockPath, approvedHost, approvedPort, pinnedIP, maxTunnels, maxTotalBytes, dialFn, false)
}

func startEgressProxyMode(sockPath, approvedHost, approvedPort string, pinnedIP net.IP, maxTunnels int, maxTotalBytes int64, dialFn func(ctx context.Context, network, addr string) (net.Conn, error), workflow bool) (*egressProxy, error) {
	if workflow && maxTunnels != 1 {
		return nil, errors.New("invalid workflow tunnel cap")
	}
	if maxTunnels <= 0 {
		maxTunnels = MaxProxyTunnels
	}
	if maxTotalBytes <= 0 {
		maxTotalBytes = MaxTotalProxyBytes
	}
	var uRaw [16]byte
	var pRaw [32]byte
	if _, err := rand.Read(uRaw[:]); err != nil {
		return nil, err
	}
	if _, err := rand.Read(pRaw[:]); err != nil {
		return nil, err
	}
	user := hex.EncodeToString(uRaw[:])
	pass := hex.EncodeToString(pRaw[:])
	authExpected := "Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+pass))

	_ = os.Remove(sockPath)
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(sockPath, 0o600); err != nil {
		ln.Close()
		_ = os.Remove(sockPath)
		return nil, err
	}
	p := &egressProxy{
		sockPath:      sockPath,
		approvedHost:  approvedHost,
		approvedPort:  approvedPort,
		pinnedIP:      append(net.IP(nil), pinnedIP...),
		authExpected:  authExpected,
		proxyUser:     user,
		proxyPass:     pass,
		maxTunnels:    maxTunnels,
		workflow:      workflow,
		maxTotalBytes: maxTotalBytes,
		dialContext:   dialFn,
		ln:            ln,
		conns:         map[net.Conn]struct{}{},
	}
	p.wg.Add(1)
	go p.serve()
	return p, nil
}

func (p *egressProxy) close() {
	p.closeOnce.Do(func() {
		p.mu.Lock()
		p.closed = true
		_ = p.ln.Close()
		for c := range p.conns {
			_ = c.Close()
		}
		p.mu.Unlock()
		p.wg.Wait()
		_ = os.Remove(p.sockPath)
	})
}

func (p *egressProxy) track(c net.Conn) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return false
	}
	p.conns[c] = struct{}{}
	return true
}

func (p *egressProxy) untrack(c net.Conn) {
	p.mu.Lock()
	delete(p.conns, c)
	p.mu.Unlock()
}

func (p *egressProxy) serve() {
	defer p.wg.Done()
	for {
		c, err := p.ln.Accept()
		if err != nil {
			return
		}
		if !p.track(c) {
			_ = c.Close()
			return
		}
		p.wg.Add(1)
		go func(conn net.Conn) {
			defer p.wg.Done()
			defer func() {
				p.untrack(conn)
				_ = conn.Close()
			}()
			p.handleConn(conn)
		}(c)
	}
}

func (p *egressProxy) handleConn(client net.Conn) {
	_ = client.SetReadDeadline(time.Now().Add(5 * time.Second))
	br := bufio.NewReaderSize(io.LimitReader(client, 16*1024), 4096)
	req, err := http.ReadRequest(br)
	if err != nil {
		p.denied.Add(1)
		return
	}
	auth := req.Header.Get("Proxy-Authorization")
	if len(auth) != len(p.authExpected) || subtle.ConstantTimeCompare([]byte(auth), []byte(p.authExpected)) != 1 {
		p.denied.Add(1)
		_, _ = io.WriteString(client, "HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"tremelay\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
		return
	}
	wantTarget := net.JoinHostPort(p.approvedHost, p.approvedPort)
	if req.Method != http.MethodConnect || req.Host != wantTarget {
		p.denied.Add(1)
		_, _ = io.WriteString(client, "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
		return
	}
	if p.tunnels.Add(1) > int64(p.maxTunnels) {
		p.denied.Add(1)
		_, _ = io.WriteString(client, "HTTP/1.1 429 Too Many Requests\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
		return
	}
	if _, err := io.WriteString(client, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		return
	}
	// Verify TLS 1.2+ ClientHello + exact SNI BEFORE dialing the upstream pin.
	_ = client.SetReadDeadline(time.Now().Add(5 * time.Second))
	var clientReader io.Reader = client
	if n := br.Buffered(); n > 0 {
		peeked, _ := br.Peek(n)
		clientReader = io.MultiReader(bytes.NewReader(append([]byte(nil), peeked...)), client)
	}
	helloBytes, sni, err := readAndVerifyTLSClientHello(clientReader, p.approvedHost)
	if err != nil || !strings.EqualFold(sni, p.approvedHost) ||
		(p.workflow && !workflowClientHelloNoPSK(helloBytes[5:])) {
		p.denied.Add(1)
		return
	}
	_ = client.SetReadDeadline(time.Time{})

	dialAddr := net.JoinHostPort(p.pinnedIP.String(), p.approvedPort)
	dialCtx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	var upstream net.Conn
	if p.dialContext != nil {
		upstream, err = p.dialContext(dialCtx, "tcp", dialAddr)
	} else {
		d := &net.Dialer{Timeout: 8 * time.Second}
		upstream, err = d.DialContext(dialCtx, "tcp", dialAddr)
	}
	if err != nil {
		return
	}
	if !p.track(upstream) {
		_ = upstream.Close()
		return
	}
	defer func() {
		p.untrack(upstream)
		_ = upstream.Close()
	}()

	if !p.accountBytes(int64(len(helloBytes))) {
		return
	}
	if _, err := upstream.Write(helloBytes); err != nil {
		return
	}
	if p.workflow {
		p.workflowActive.Store(true)
		defer p.workflowActive.Store(false)
	}
	done := make(chan struct{}, 2)
	copyCapped := func(dst, src net.Conn, clientToServer bool) {
		defer func() { done <- struct{}{} }()
		if p.workflow {
			p.copyWorkflowRecords(dst, src, clientToServer)
			return
		}
		buf := make([]byte, 16*1024)
		for {
			n, rerr := src.Read(buf)
			if n > 0 {
				if !p.accountBytes(int64(n)) {
					_ = client.Close()
					_ = upstream.Close()
					return
				}
				if _, werr := dst.Write(buf[:n]); werr != nil {
					return
				}
			}
			if rerr != nil {
				return
			}
		}
	}
	go copyCapped(upstream, client, true)
	go copyCapped(client, upstream, false)
	<-done
	if p.workflow {
		p.workflowActive.Store(false)
	}
	_ = client.Close()
	_ = upstream.Close()
	<-done
}

// sealWorkflowTunnel requires the sole authenticated tunnel to be live. TLS1.3
// negotiation and the enrolled pin have already been checked by CDP.
func (p *egressProxy) sealWorkflowTunnel() bool {
	p.sealMu.Lock()
	defer p.sealMu.Unlock()
	if p.tunnels.Load() < 1 || !p.workflowActive.Load() {
		return false
	}
	p.workflowSealed.Store(true)
	return true
}

func (p *egressProxy) workflowBound() bool {
	return p.workflowSealed.Load() && p.workflowActive.Load() && p.workflow && p.tunnels.Load() >= 1
}

func (p *egressProxy) copyWorkflowRecords(dst, src net.Conn, clientToServer bool) {
	for {
		var hdr [5]byte
		if _, err := io.ReadFull(src, hdr[:]); err != nil {
			return
		}
		n := int(binary.BigEndian.Uint16(hdr[3:]))
		if hdr[1] != 3 || n == 0 || n > 18432 {
			return
		}
		body := make([]byte, n)
		if _, err := io.ReadFull(src, body); err != nil {
			return
		}
		if clientToServer && hdr[0] == 22 && body[0] == 1 && !workflowClientHelloNoPSK(body) {
			p.denied.Add(1)
			return
		}
		if !p.accountBytes(int64(5 + n)) {
			return
		}
		record := append(hdr[:], body...)
		if hdr[0] == 23 {
			// TLS1.3 encrypted application-data records (including
			// encrypted handshake/alert traffic) require no seal lock.
			if n, err := dst.Write(record); err != nil || n != len(record) {
				return
			}
			continue
		}
		// No new cleartext handshake or other plaintext TLS record may
		// cross after the verified TLS1.3 connection is sealed. Before
		// seal, bound the write while synchronized with seal acquisition.
		p.sealMu.Lock()
		if p.workflowSealed.Load() {
			p.sealMu.Unlock()
			p.denied.Add(1)
			return
		}
		_ = dst.SetWriteDeadline(time.Now().Add(2 * time.Second))
		written, err := dst.Write(record)
		_ = dst.SetWriteDeadline(time.Time{})
		p.sealMu.Unlock()
		if err != nil || written != len(record) {
			return
		}
	}
}

func (p *egressProxy) accountBytes(n int64) bool {
	return p.totalByte.Add(n) <= p.maxTotalBytes
}

// readAndVerifyTLSClientHello reads one TLS record containing a ClientHello,
// enforces TLS 1.2+ (via legacy version >= 0x0303 or supported_versions >= 0x0303)
// and extracts the exact SNI hostname. Non-TLS traffic fails closed before dial.
func readAndVerifyTLSClientHello(r io.Reader, expectedHost string) ([]byte, string, error) {
	var hdr [5]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, "", err
	}
	// ContentType Handshake = 0x16; TLS record major version = 0x03.
	if hdr[0] != 0x16 || hdr[1] != 0x03 {
		return nil, "", errors.New("non-tls clienthello")
	}
	recLen := int(binary.BigEndian.Uint16(hdr[3:5]))
	if recLen < 42 || recLen > 16384 {
		return nil, "", errors.New("invalid tls clienthello length")
	}
	raw := make([]byte, 5+recLen)
	copy(raw[:5], hdr[:])
	if _, err := io.ReadFull(r, raw[5:]); err != nil {
		return nil, "", err
	}
	sni, ok := parseClientHelloSNI(raw[5:])
	if !ok || sni != expectedHost {
		return nil, "", errors.New("tls sni mismatch")
	}
	return raw, sni, nil
}

func clientHelloExtensions(msg []byte) ([]byte, bool) {
	// Handshake header: 1 byte type (0x01 ClientHello) + 3 bytes length.
	if len(msg) < 4 || msg[0] != 0x01 {
		return nil, false
	}
	hsLen := int(msg[1])<<16 | int(msg[2])<<8 | int(msg[3])
	if hsLen+4 > len(msg) || hsLen < 38 {
		return nil, false
	}
	b := msg[4 : 4+hsLen]
	// ClientVersion (2 bytes) + Random (32 bytes)
	clientVer := binary.BigEndian.Uint16(b[0:2])
	if clientVer < 0x0303 {
		return nil, false
	}
	off := 34
	if off >= len(b) {
		return nil, false
	}
	sessLen := int(b[off])
	off += 1 + sessLen
	if off+2 > len(b) {
		return nil, false
	}
	csLen := int(binary.BigEndian.Uint16(b[off : off+2]))
	off += 2 + csLen
	if off+1 > len(b) {
		return nil, false
	}
	compLen := int(b[off])
	off += 1 + compLen
	if off+2 > len(b) {
		return nil, false
	}
	extTotal := int(binary.BigEndian.Uint16(b[off : off+2]))
	off += 2
	if off+extTotal > len(b) {
		return nil, false
	}
	return b[off : off+extTotal], true
}

// A fresh workflow must never present a prior TLS session's PSK or early-data
// offer. TLS1.3-only negotiation is verified separately by Chromium before seal.
func workflowClientHelloNoPSK(msg []byte) bool {
	if len(msg) < 4 || (int(msg[1])<<16|int(msg[2])<<8|int(msg[3]))+4 != len(msg) {
		return false
	}
	exts, ok := clientHelloExtensions(msg)
	if !ok {
		return false
	}
	for len(exts) != 0 {
		if len(exts) < 4 {
			return false
		}
		typ := binary.BigEndian.Uint16(exts[:2])
		n := int(binary.BigEndian.Uint16(exts[2:4]))
		exts = exts[4:]
		if n > len(exts) || typ == 0x0029 || typ == 0x002a {
			return false
		}
		exts = exts[n:]
	}
	return true
}

func parseClientHelloSNI(msg []byte) (string, bool) {
	exts, ok := clientHelloExtensions(msg)
	if !ok {
		return "", false
	}
	for len(exts) >= 4 {
		extType := binary.BigEndian.Uint16(exts[0:2])
		extLen := int(binary.BigEndian.Uint16(exts[2:4]))
		exts = exts[4:]
		if extLen > len(exts) {
			return "", false
		}
		data := exts[:extLen]
		exts = exts[extLen:]
		if extType != 0x0000 { // server_name
			continue
		}
		if len(data) < 5 {
			return "", false
		}
		listLen := int(binary.BigEndian.Uint16(data[0:2]))
		if listLen+2 > len(data) {
			return "", false
		}
		entry := data[2 : 2+listLen]
		if len(entry) < 3 || entry[0] != 0x00 { // host_name
			return "", false
		}
		nameLen := int(binary.BigEndian.Uint16(entry[1:3]))
		if nameLen == 0 || 3+nameLen > len(entry) {
			return "", false
		}
		return string(entry[3 : 3+nameLen]), true
	}
	return "", false
}
