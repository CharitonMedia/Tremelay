//go:build linux

package browsercdp

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestMain(m *testing.M) {
	MaybeRunNetnsBridge()
	os.Exit(m.Run())
}

func TestCDPEventOverflowTerminatesPendingCalls(t *testing.T) {
	fromBrowser, browserWrite, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer browserWrite.Close()
	browserRead, toBrowser, err := os.Pipe()
	if err != nil {
		fromBrowser.Close()
		t.Fatal(err)
	}
	defer browserRead.Close()
	egressClosed := make(chan struct{})
	cdp := newCDPPipeClient(fromBrowser, toBrowser, func() {
		// The egress shutdown callback must happen before closing either
		// pipe, even on event overflow, which would detach Fetch.
		if _, err := fromBrowser.Stat(); err != nil {
			t.Error("CDP input closed before egress")
		}
		if _, err := toBrowser.Stat(); err != nil {
			t.Error("CDP output closed before egress")
		}
		close(egressClosed)
	})
	defer cdp.close()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	callDone := make(chan error, 1)
	go func() { callDone <- cdp.call(ctx, "", "Network.enable", nil, nil) }()
	// Observe the outbound request, ensuring a real command waits for a reply.
	if _, err := bufio.NewReader(browserRead).ReadString(0); err != nil {
		t.Fatal(err)
	}
	// Never drain events. The first event beyond capacity must terminate the
	// read loop instead of silently dropping a security-relevant event.
	for i := 0; i <= cap(cdp.events); i++ {
		if _, err := browserWrite.WriteString(`{"method":"Network.dataReceived","params":{"requestId":"fixture","dataLength":65536}}` + "\x00"); err != nil {
			t.Fatal(err)
		}
	}
	select {
	case <-cdp.done:
	case <-ctx.Done():
		t.Fatal("event overflow did not terminate CDP reader")
	}
	select {
	case <-egressClosed:
	default:
		t.Fatal("event overflow lost monitor before egress closed")
	}
	if !cdp.overflow.Load() {
		t.Fatal("terminal overflow cause was not recorded")
	}
	select {
	case err := <-callDone:
		if err == nil {
			t.Fatal("pending command succeeded after event loss")
		}
	case <-ctx.Done():
		t.Fatal("pending command was not released on overflow")
	}
	if err := cdp.call(ctx, "", "Fetch.continueRequest", nil, nil); err == nil {
		t.Fatal("terminal CDP client still accepts commands")
	}
}

func TestNetnsBlocksDirectExternalEgress(t *testing.T) {
	// Start a real TCP listener in the host network namespace AND an AF_UNIX socket.
	hostLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer hostLn.Close()
	go func() {
		for {
			c, err := hostLn.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()

	dir := t.TempDir()
	sock := filepath.Join(dir, "egress.sock")
	uLn, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer uLn.Close()
	go func() {
		for {
			c, err := uLn.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()

	for _, target := range []string{hostLn.Addr().String(), "93.184.216.34:443"} {
		cmd, msg, err := launchIsolatedNetns(netnsBridgeSpec{
			Mode:       netnsModeProbe,
			EgressSock: sock,
			ProbeAddr:  target,
		}, nil, nil, nil, nil)
		if err != nil {
			t.Fatalf("launchIsolatedNetns(%s) failed: %v", target, err)
		}
		_ = cmd.Wait()
		if msg.Interfaces != 1 {
			t.Fatalf("expected only lo interface in isolated netns, got %d", msg.Interfaces)
		}
		if msg.DirectErr == "" || msg.DirectErr == "UNEXPECTED_SUCCESS" {
			t.Fatalf("OS netns failed to block direct egress to %s: %+v", target, msg)
		}
		if !msg.ProxyOK {
			t.Fatalf("AF_UNIX bridge across netns failed: %+v", msg)
		}
	}
}

func generateTestTLSConfig(t *testing.T, host string) (*tls.Config, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: host},
		DNSNames:              []string{host},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IsCA:                  true,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
	pool := x509.NewCertPool()
	parsed, _ := x509.ParseCertificate(der)
	pool.AddCert(parsed)
	return &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}, pool
}

func TestEgressProxyBlocksNonApprovedOriginPortSNIAndRebinding(t *testing.T) {
	const host = "login.trusted.example"
	tlsCfg, pool := generateTestTLSConfig(t, host)
	upLn, err := tls.Listen("tcp4", "127.0.0.1:0", tlsCfg)
	if err != nil {
		t.Fatal(err)
	}
	defer upLn.Close()
	go func() {
		for {
			c, err := upLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				buf := make([]byte, 256)
				n, _ := conn.Read(buf)
				if n > 0 {
					_, _ = conn.Write([]byte("OK:" + string(buf[:n])))
				}
			}(c)
		}
	}()

	sock := filepath.Join(t.TempDir(), "egress.sock")
	pinned := net.ParseIP("93.184.216.34")
	var dialedAddr string
	proxy, err := startEgressProxy(sock, host, "443", pinned, 2, 16*1024, func(ctx context.Context, network, addr string) (net.Conn, error) {
		dialedAddr = addr
		return (&net.Dialer{}).DialContext(ctx, "tcp", upLn.Addr().String())
	})
	if err != nil {
		t.Fatal(err)
	}
	defer proxy.close()

	authHdr := "Basic " + base64.StdEncoding.EncodeToString([]byte(proxy.proxyUser+":"+proxy.proxyPass))
	sendRaw := func(rawReq string) string {
		c, err := net.Dial("unix", sock)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		_, _ = io.WriteString(c, rawReq)
		resp, _ := bufio.NewReader(c).ReadString('\n')
		return resp
	}

	// 1. Unauthenticated -> 407.
	if got := sendRaw(fmt.Sprintf("CONNECT %s:443 HTTP/1.1\r\nHost: %s:443\r\n\r\n", host, host)); !strings.Contains(got, "407") {
		t.Fatalf("expected 407, got %q", got)
	}
	// 2. Plain HTTP -> 403.
	if got := sendRaw(fmt.Sprintf("GET http://%s/ HTTP/1.1\r\nHost: %s\r\nProxy-Authorization: %s\r\n\r\n", host, host, authHdr)); !strings.Contains(got, "403") {
		t.Fatalf("expected 403 for plain HTTP, got %q", got)
	}
	// 3. Unapproved host -> 403.
	if got := sendRaw(fmt.Sprintf("CONNECT evil.thirdparty.example:443 HTTP/1.1\r\nHost: evil.thirdparty.example:443\r\nProxy-Authorization: %s\r\n\r\n", authHdr)); !strings.Contains(got, "403") {
		t.Fatalf("expected 403 for foreign host, got %q", got)
	}
	// 4. Alternate port -> 403.
	if got := sendRaw(fmt.Sprintf("CONNECT %s:8443 HTTP/1.1\r\nHost: %s:8443\r\nProxy-Authorization: %s\r\n\r\n", host, host, authHdr)); !strings.Contains(got, "403") {
		t.Fatalf("expected 403 for alternate port, got %q", got)
	}

	// 5. Authorized CONNECT with wrong SNI rejected BEFORE dialing upstream.
	dialedAddr = ""
	cBad, err := net.Dial("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = fmt.Fprintf(cBad, "CONNECT %s:443 HTTP/1.1\r\nHost: %s:443\r\nProxy-Authorization: %s\r\n\r\n", host, host, authHdr)
	brBad := bufio.NewReader(cBad)
	respBad, err := http.ReadResponse(brBad, &http.Request{Method: http.MethodConnect})
	if err != nil || respBad.StatusCode != 200 {
		t.Fatalf("expected 200, got %+v err=%v", respBad, err)
	}
	tlsBad := tls.Client(cBad, &tls.Config{ServerName: "evil.thirdparty.example", RootCAs: pool, MinVersion: tls.VersionTLS12})
	if err := tlsBad.Handshake(); err == nil {
		t.Fatal("expected SNI mismatch failure")
	}
	_ = cBad.Close()
	if dialedAddr != "" {
		t.Fatalf("upstream must not be dialed on SNI mismatch, got %s", dialedAddr)
	}

	// 6. Authorized CONNECT with exact SNI dials ONLY pinnedIP:443.
	cOK, err := net.Dial("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer cOK.Close()
	_, _ = fmt.Fprintf(cOK, "CONNECT %s:443 HTTP/1.1\r\nHost: %s:443\r\nProxy-Authorization: %s\r\n\r\n", host, host, authHdr)
	br := bufio.NewReader(cOK)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("expected 200 CONNECT, got %+v err=%v", resp, err)
	}
	tlsOK := tls.Client(cOK, &tls.Config{ServerName: host, RootCAs: pool, MinVersion: tls.VersionTLS12})
	if err := tlsOK.Handshake(); err != nil {
		t.Fatalf("valid TLS handshake failed: %v", err)
	}
	_, _ = io.WriteString(tlsOK, "hello")
	reply := make([]byte, 32)
	n, err := tlsOK.Read(reply)
	if err != nil || string(reply[:n]) != "OK:hello" {
		t.Fatalf("unexpected reply %q err=%v", string(reply[:n]), err)
	}
	if dialedAddr != "93.184.216.34:443" {
		t.Fatalf("expected pinned dial 93.184.216.34:443, got %s", dialedAddr)
	}

	// 7. Tunnel cap (maxTunnels = 2 already reached -> 3rd gets 429).
	if got := sendRaw(fmt.Sprintf("CONNECT %s:443 HTTP/1.1\r\nHost: %s:443\r\nProxy-Authorization: %s\r\n\r\n", host, host, authHdr)); !strings.Contains(got, "429") {
		t.Fatalf("expected 429 past tunnel cap, got %q", got)
	}
}

func TestBrowserLimitsAndOrphanCrashRecovery(t *testing.T) {
	profRoot := filepath.Join(t.TempDir(), "profiles")
	if err := os.Mkdir(profRoot, 0o700); err != nil {
		t.Fatal(err)
	}
	orphanDir := filepath.Join(profRoot, "run-deadbeef01")
	if err := os.Mkdir(orphanDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(orphanDir, "Cookies"), []byte("stale-cookie"), 0o600); err != nil {
		t.Fatal(err)
	}
	activeDir := filepath.Join(profRoot, "run-active0002")
	if err := os.Mkdir(activeDir, 0o700); err != nil {
		t.Fatal(err)
	}

	// Spawn a real lingering descendant process in its own process group whose
	// argv carries --user-data-dir=<orphanDir> (simulating Chromium surviving broker SIGKILL).
	cmd := exec.Command("/bin/sh", "-c", "sleep 60", "--", "--user-data-dir="+orphanDir)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	pid := cmd.Process.Pid
	st, ok := readProcStartTime(pid)
	if !ok {
		t.Fatal("failed reading proc starttime")
	}
	uid := uint32(os.Geteuid())
	if err := writeRunMeta(orphanDir+".meta", runMeta{
		ProfileDir: orphanDir,
		OwnerUID:   uid,
		PID:        pid,
		PGID:       pid,
		StartTime:  st,
		CreatedAt:  time.Now().UTC().Format(time.RFC3339Nano),
	}); err != nil {
		t.Fatal(err)
	}

	// Run crash recovery while keeping activeDir protected.
	if err := RecoverOrphanedProfiles(profRoot, uid, map[string]bool{activeDir: true}); err != nil {
		t.Fatalf("RecoverOrphanedProfiles failed: %v", err)
	}
	_ = cmd.Wait()
	if err := syscall.Kill(pid, 0); err == nil {
		t.Fatalf("orphaned process %d still alive after crash recovery", pid)
	}
	if _, err := os.Stat(orphanDir); !os.IsNotExist(err) {
		t.Fatalf("orphaned profile dir still exists: %v", err)
	}
	if _, err := os.Stat(orphanDir + ".meta"); !os.IsNotExist(err) {
		t.Fatalf("orphaned meta still exists: %v", err)
	}
	if _, err := os.Stat(activeDir); err != nil {
		t.Fatalf("active profile dir was erroneously removed: %v", err)
	}
}

func TestStaleOrphanManifestNeverKillsReusedGroup(t *testing.T) {
	root := t.TempDir()
	profile := filepath.Join(root, "run-stale0000000")
	if err := os.Mkdir(profile, 0o700); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("/bin/sleep", "60")
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cmd.Process.Kill(); _ = cmd.Wait() }()
	pid := cmd.Process.Pid
	start, ok := readProcStartTime(pid)
	if !ok {
		t.Fatal("cannot identify fixture process")
	}
	uid := uint32(os.Geteuid())
	if err := writeRunMeta(profile+".meta", runMeta{
		ProfileDir: profile, OwnerUID: uid, PID: pid, PGID: pid, StartTime: start + 1,
	}); err != nil {
		t.Fatal(err)
	}
	if err := RecoverOrphanedProfiles(root, uid, nil); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Kill(pid, 0); err != nil {
		t.Fatalf("stale manifest targeted unrelated process: %v", err)
	}
	// A killed-but-unreaped child still accepts kill(pid, 0); inspect state.
	raw, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil || strings.HasPrefix(string(raw[strings.LastIndex(string(raw), ")")+2:]), "Z ") {
		t.Fatal("stale manifest killed unrelated fixture")
	}
}

func TestTeardownReapsOnlyOwnAdoptedChildren(t *testing.T) {
	enableSubreaper()
	type tree struct {
		cmd   *exec.Cmd
		pid   int
		child int
		start uint64
	}
	startTree := func() tree {
		t.Helper()
		cmd := exec.Command("/bin/sh", "-c", "sleep 60 & echo $!; wait")
		cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
		out, err := cmd.StdoutPipe()
		if err != nil {
			t.Fatal(err)
		}
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if cmd.ProcessState == nil {
				st, _ := readProcStartTime(cmd.Process.Pid)
				killProcessTreeAndSweep(cmd.Process.Pid, cmd.Process.Pid, st, "", uint32(os.Geteuid()))
				_ = cmd.Process.Kill()
				_ = cmd.Wait()
			}
		})
		line, err := bufio.NewReader(out).ReadString('\n')
		if err != nil {
			t.Fatal(err)
		}
		child, err := strconv.Atoi(strings.TrimSpace(line))
		if err != nil {
			t.Fatal(err)
		}
		start, ok := readProcStartTime(cmd.Process.Pid)
		if !ok {
			t.Fatal("missing group leader identity")
		}
		return tree{cmd, cmd.Process.Pid, child, start}
	}
	a, b := startTree(), startTree()
	uid := uint32(os.Geteuid())
	killProcessTreeAndSweep(a.pid, a.pid, a.start, "", uid)
	_ = a.cmd.Wait()
	if _, err := os.Stat(fmt.Sprintf("/proc/%d", a.child)); !os.IsNotExist(err) {
		t.Fatalf("adopted child not reaped: %v", err)
	}
	if err := syscall.Kill(b.pid, 0); err != nil {
		t.Fatal("other invocation leader affected")
	}
	if err := syscall.Kill(b.child, 0); err != nil {
		t.Fatal("other invocation descendant affected")
	}
	killProcessTreeAndSweep(b.pid, b.pid, b.start, "", uid)
	_ = b.cmd.Wait()
	if _, err := os.Stat(fmt.Sprintf("/proc/%d", b.child)); !os.IsNotExist(err) {
		t.Fatalf("second adopted child not reaped: %v", err)
	}
}

func TestConcurrentProfileCreationSurvivesOrphanSweep(t *testing.T) {
	r := &Runner{cfg: Config{ProfileRoot: t.TempDir()}, brokerUID: uint32(os.Geteuid()), activeDirs: map[string]bool{}}
	for i := 0; i < 20; i++ {
		profile := filepath.Join(r.cfg.ProfileRoot, fmt.Sprintf("run-%012x", i))
		created := make(chan error, 1)
		swept := make(chan error, 1)
		go func() { created <- r.createProfile(profile) }()
		go func() { swept <- r.CleanupOrphans() }()
		if err := <-created; err != nil {
			t.Fatal(err)
		}
		if err := <-swept; err != nil {
			t.Fatal(err)
		}
		if _, err := os.Stat(filepath.Join(profile, "xdg-run")); err != nil {
			t.Fatalf("live profile removed by concurrent sweep: %v", err)
		}
	}
}

func TestCustodyRejectsWritableBinaryAndWrongDigest(t *testing.T) {
	dir := t.TempDir()
	bin := filepath.Join(dir, "fake-chrome")
	if err := os.WriteFile(bin, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	uid := uint32(os.Geteuid())
	// Wrong SHA-256 fails closed.
	if _, err := verifyBinaryCustody(bin, strings.Repeat("0", 64), uid); err == nil {
		t.Fatal("expected digest mismatch refusal")
	}
	// Group/world-writable binary fails closed.
	if err := os.Chmod(bin, 0o777); err != nil {
		t.Fatal(err)
	}
	if _, err := verifyBinaryCustody(bin, "", uid); err == nil {
		t.Fatal("expected writable binary refusal")
	}
	// Profile root with wider mode than 0700 fails closed.
	prof := filepath.Join(dir, "prof")
	if err := os.Mkdir(prof, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := verifyProfileRootCustody(prof, uid, uint32(os.Getegid())); err == nil {
		t.Fatal("expected 0755 profile_root refusal")
	}
}

func TestBinaryCustodyBindsTrustedResolvedPath(t *testing.T) {
	root, err := os.MkdirTemp("/tmp", "tremelay-binary-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(root) })
	bin := filepath.Join(root, "approved-chrome")
	if err := os.WriteFile(bin, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	uid := uint32(os.Geteuid())
	trustedLink := filepath.Join(root, "trusted-link")
	if err := os.Symlink("approved-chrome", trustedLink); err != nil {
		t.Fatal(err)
	}
	resolved, err := verifyBinaryCustody(trustedLink, "", uid)
	if err != nil || resolved != bin {
		t.Fatalf("trusted link did not bind to resolved executable: %q %v", resolved, err)
	}
	writable := filepath.Join(root, "untrusted")
	if err := os.Mkdir(writable, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(writable, 0o777); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(writable, "swappable-link")
	if err := os.Symlink(bin, link); err != nil {
		t.Fatal(err)
	}
	if _, err := verifyBinaryCustody(link, "", uid); err == nil {
		t.Fatal("untrusted configured link passed custody")
	}
	chain := filepath.Join(root, "indirect-link")
	if err := os.Symlink(link, chain); err != nil {
		t.Fatal(err)
	}
	if _, err := verifyBinaryCustody(chain, "", uid); err == nil {
		t.Fatal("trusted link through untrusted intermediate link passed custody")
	}
	dirLink := filepath.Join(root, "indirect-dir")
	if err := os.Symlink(writable, dirLink); err != nil {
		t.Fatal(err)
	}
	if _, err := verifyBinaryCustody(filepath.Join(dirLink, "swappable-link"), "", uid); err == nil {
		t.Fatal("untrusted configured ancestor passed custody")
	}
}

func TestNetnsBridgePassesFD3AndFD4ToNestedChild(t *testing.T) {
	dir := t.TempDir()
	sock := filepath.Join(dir, "egress.sock")
	uLn, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer uLn.Close()

	toChildR, toChildW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer toChildW.Close()
	fromChildR, fromChildW, err := os.Pipe()
	if err != nil {
		toChildR.Close()
		t.Fatal(err)
	}
	defer fromChildR.Close()

	diagBuf := newLimitedBuffer(4096)
	cmd, msg, err := launchIsolatedNetns(netnsBridgeSpec{
		Mode:       netnsModeExec,
		EgressSock: sock,
		Binary:     "/bin/sh",
		Args:       []string{"-c", "IFS= read -r line <&3; printf 'ACK:%s\\n' \"$line\" >&4"},
		Env:        []string{"LC_ALL=C.UTF-8"},
		TargetUID:  os.Geteuid(),
		TargetGID:  os.Getegid(),
		DiagStderr: true,
	}, toChildR, fromChildW, diagBuf, nil)
	toChildR.Close()
	fromChildW.Close()
	if err != nil {
		t.Fatalf("launchIsolatedNetns exec failed: %v stderr=%q", err, diagBuf.String())
	}
	defer cmd.Wait()
	if msg.ChromePID <= 0 || msg.ProxyPort <= 0 {
		t.Fatalf("unexpected ready msg: %+v", msg)
	}

	if _, err := io.WriteString(toChildW, "hello-cdp\n"); err != nil {
		time.Sleep(100 * time.Millisecond)
		t.Fatalf("write FD3 failed: %v stderr=%q", err, diagBuf.String())
	}
	_ = fromChildR.SetReadDeadline(time.Now().Add(3 * time.Second))
	got, err := bufio.NewReader(fromChildR).ReadString('\n')
	if err != nil {
		t.Fatalf("read FD4 failed: %v stderr=%q", err, diagBuf.String())
	}
	if got != "ACK:hello-cdp\n" {
		t.Fatalf("unexpected FD4 response %q stderr=%q", got, diagBuf.String())
	}
}
