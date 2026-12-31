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

	mu     sync.Mutex
	closed bool
	conns  map[net.Conn]struct{}
	wg     sync.WaitGroup
}

func startEgressProxy(sockPath, approvedHost, approvedPort string, pinnedIP net.IP, maxTunnels int, maxTotalBytes int64, dialFn func(ctx context.Context, network, addr string) (net.Conn, error)) (*egressProxy, error) {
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
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return
	}
	p.closed = true
	_ = p.ln.Close()
	for c := range p.conns {
		_ = c.Close()
	}
	p.mu.Unlock()
	p.wg.Wait()
	_ = os.Remove(p.sockPath)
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
	if err != nil || !strings.EqualFold(sni, p.approvedHost) {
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
	done := make(chan struct{}, 2)
	copyCapped := func(dst, src net.Conn) {
		defer func() { done <- struct{}{} }()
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
	go copyCapped(upstream, client)
	go copyCapped(client, upstream)
	<-done
	_ = client.Close()
	_ = upstream.Close()
	<-done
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

func parseClientHelloSNI(msg []byte) (string, bool) {
	// Handshake header: 1 byte type (0x01 ClientHello) + 3 bytes length.
	if len(msg) < 4 || msg[0] != 0x01 {
		return "", false
	}
	hsLen := int(msg[1])<<16 | int(msg[2])<<8 | int(msg[3])
	if hsLen+4 > len(msg) || hsLen < 38 {
		return "", false
	}
	b := msg[4 : 4+hsLen]
	// ClientVersion (2 bytes) + Random (32 bytes)
	clientVer := binary.BigEndian.Uint16(b[0:2])
	if clientVer < 0x0303 {
		return "", false
	}
	off := 34
	if off >= len(b) {
		return "", false
	}
	sessLen := int(b[off])
	off += 1 + sessLen
	if off+2 > len(b) {
		return "", false
	}
	csLen := int(binary.BigEndian.Uint16(b[off : off+2]))
	off += 2 + csLen
	if off+1 > len(b) {
		return "", false
	}
	compLen := int(b[off])
	off += 1 + compLen
	if off+2 > len(b) {
		return "", false
	}
	extTotal := int(binary.BigEndian.Uint16(b[off : off+2]))
	off += 2
	if off+extTotal > len(b) {
		return "", false
	}
	exts := b[off : off+extTotal]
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
