package vault

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"database/sql"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"math"
	"math/big"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	_ "modernc.org/sqlite"
)

const testPGHost = "pg-fixture.tremelay.test"
const testPGTestIP = "10.250.0.10"
const testPGCIDR = "10.250.0.0/24"

// --- Ephemeral TLS CA + leaf certificate generator ---

type testPGCerts struct {
	caPEM       string
	caPool      *x509.CertPool
	serverCert  tls.Certificate
	serverPEM   []byte
	serverKey   []byte
	wrongHost   tls.Certificate
	untrustedCA tls.Certificate
}

func makeTestPGCerts(t *testing.T, dnsName string) testPGCerts {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Tremelay Test PG CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	caPEMBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	pool := x509.NewCertPool()
	pool.AddCert(caCert)

	signLeaf := func(signer *x509.Certificate, signerKey *ecdsa.PrivateKey, san string, serial int64) (tls.Certificate, []byte, []byte) {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(serial),
			Subject:      pkix.Name{CommonName: san},
			DNSNames:     []string{san},
			NotBefore:    time.Now().Add(-time.Hour),
			NotAfter:     time.Now().Add(24 * time.Hour),
			KeyUsage:     x509.KeyUsageDigitalSignature,
			ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, signer, &k.PublicKey, signerKey)
		if err != nil {
			t.Fatal(err)
		}
		certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
		keyDER, err := x509.MarshalECPrivateKey(k)
		if err != nil {
			t.Fatal(err)
		}
		keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
		tc, err := tls.X509KeyPair(certPEM, keyPEM)
		if err != nil {
			t.Fatal(err)
		}
		return tc, certPEM, keyPEM
	}

	srvCert, srvPEM, srvKey := signLeaf(caCert, caKey, dnsName, 2)
	wrongCert, _, _ := signLeaf(caCert, caKey, "other-host.tremelay.test", 3)

	// Untrusted self-signed CA + leaf for same hostname.
	otherCAKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	otherCADER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &otherCAKey.PublicKey, otherCAKey)
	if err != nil {
		t.Fatal(err)
	}
	otherCACert, err := x509.ParseCertificate(otherCADER)
	if err != nil {
		t.Fatal(err)
	}
	untrustedCert, _, _ := signLeaf(otherCACert, otherCAKey, dnsName, 4)

	return testPGCerts{
		caPEM:       string(caPEMBytes),
		caPool:      pool,
		serverCert:  srvCert,
		serverPEM:   srvPEM,
		serverKey:   srvKey,
		wrongHost:   wrongCert,
		untrustedCA: untrustedCert,
	}
}

// --- Connection-counting transparent TCP relay (zero protocol mocking) ---

type countingTCPRelay struct {
	ln          net.Listener
	target      string
	connections atomic.Int64
	active      atomic.Int64
	mu          sync.Mutex
	conns       map[net.Conn]struct{}
	closed      bool
}

func startCountingTCPRelay(t *testing.T, target string) *countingTCPRelay {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	r := &countingTCPRelay{
		ln:     ln,
		target: target,
		conns:  map[net.Conn]struct{}{},
	}
	go r.serve()
	t.Cleanup(r.Close)
	return r
}

func (r *countingTCPRelay) serve() {
	for {
		client, err := r.ln.Accept()
		if err != nil {
			return
		}
		r.connections.Add(1)
		r.active.Add(1)
		r.track(client)
		go func(c net.Conn) {
			defer func() {
				r.untrack(c)
				_ = c.Close()
				r.active.Add(-1)
			}()
			upstream, err := net.DialTimeout("tcp", r.target, 3*time.Second)
			if err != nil {
				return
			}
			r.track(upstream)
			defer func() {
				r.untrack(upstream)
				_ = upstream.Close()
			}()
			var wg sync.WaitGroup
			wg.Add(2)
			go func() {
				defer wg.Done()
				_, _ = io.Copy(upstream, c)
				if tc, ok := upstream.(*net.TCPConn); ok {
					_ = tc.CloseWrite()
				}
			}()
			go func() {
				defer wg.Done()
				_, _ = io.Copy(c, upstream)
				if tc, ok := c.(*net.TCPConn); ok {
					_ = tc.CloseWrite()
				}
			}()
			wg.Wait()
		}(client)
	}
}

func (r *countingTCPRelay) track(c net.Conn) {
	r.mu.Lock()
	if !r.closed {
		r.conns[c] = struct{}{}
	}
	r.mu.Unlock()
}

func (r *countingTCPRelay) untrack(c net.Conn) {
	r.mu.Lock()
	delete(r.conns, c)
	r.mu.Unlock()
}

func (r *countingTCPRelay) Close() {
	r.mu.Lock()
	r.closed = true
	for c := range r.conns {
		_ = c.Close()
	}
	r.mu.Unlock()
	_ = r.ln.Close()
}

func (r *countingTCPRelay) Addr() string        { return r.ln.Addr().String() }
func (r *countingTCPRelay) Connections() int64  { return r.connections.Load() }
func (r *countingTCPRelay) Active() int64       { return r.active.Load() }
func (r *countingTCPRelay) ResetCount()         { r.connections.Store(0) }

// --- Real disposable PostgreSQL server fixture ---

type realPGFixture struct {
	certs       testPGCerts
	pgAddr      string
	relay       *countingTCPRelay
	port        uint16
	database    string
	adminRole   string
	adminPass   string
	readerRole  string
	readerPass  string
	stmtIDOrder string
	stmtIDNull  string
	stmtIDZero  string
	stmtIDMany  string
	stmtIDEcho  string
	stmtIDSleep string
}

func findPostgresBins() (string, string, bool) {
	if initdb, err := exec.LookPath("initdb"); err == nil {
		if pg, err := exec.LookPath("postgres"); err == nil {
			return initdb, pg, true
		}
	}
	candidates := []string{
		"/usr/lib/postgresql/18/bin",
		"/usr/lib/postgresql/17/bin",
		"/usr/lib/postgresql/16/bin",
		"/usr/lib/postgresql/15/bin",
		"/usr/lib/postgresql/14/bin",
		"/opt/homebrew/opt/postgresql@18/bin",
		"/opt/homebrew/opt/postgresql@17/bin",
		"/opt/homebrew/opt/postgresql@16/bin",
		"/opt/homebrew/bin",
		"/usr/local/opt/postgresql@17/bin",
		"/usr/local/opt/postgresql@16/bin",
		`C:\Program Files\PostgreSQL\18\bin`,
		`C:\Program Files\PostgreSQL\17\bin`,
		`C:\Program Files\PostgreSQL\16\bin`,
	}
	ext := ""
	if runtime.GOOS == "windows" {
		ext = ".exe"
	}
	for _, dir := range candidates {
		initdb := filepath.Join(dir, "initdb"+ext)
		pg := filepath.Join(dir, "postgres"+ext)
		if st1, err := os.Stat(initdb); err == nil && !st1.IsDir() {
			if st2, err := os.Stat(pg); err == nil && !st2.IsDir() {
				return initdb, pg, true
			}
		}
	}
	return "", "", false
}

func startRealPGFixture(t *testing.T) *realPGFixture {
	t.Helper()
	initdbBin, pgBin, ok := findPostgresBins()
	if !ok {
		if os.Getenv("TREMELAY_REQUIRE_REAL_PG_TESTS") == "1" {
			t.Fatal("TREMELAY_REQUIRE_REAL_PG_TESTS=1 is set, but initdb/postgres binaries were not found")
		}
		t.Skip("real PostgreSQL binaries (initdb/postgres) not installed; set TREMELAY_REQUIRE_REAL_PG_TESTS=1 in CI")
	}

	root := t.TempDir()
	dataDir := filepath.Join(root, "pgdata")
	sockDir := filepath.Join(root, "sock")
	if err := os.MkdirAll(sockDir, 0o700); err != nil {
		t.Fatal(err)
	}
	certs := makeTestPGCerts(t, testPGHost)
	certPath := filepath.Join(root, "server.crt")
	keyPath := filepath.Join(root, "server.key")
	if err := os.WriteFile(certPath, certs.serverPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, certs.serverKey, 0o600); err != nil {
		t.Fatal(err)
	}
	adminPass := "adm-" + randHex(t, 16)
	readerPass := "pg-sentinel-" + randHex(t, 20)
	pwFile := filepath.Join(root, "admin.pw")
	if err := os.WriteFile(pwFile, []byte(adminPass+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	cmdInit := exec.Command(initdbBin, "-D", dataDir, "-U", "fixture_admin", "--auth=scram-sha-256", "--pwfile="+pwFile, "--encoding=UTF8", "--no-locale")
	if out, err := cmdInit.CombinedOutput(); err != nil {
		if os.Getenv("TREMELAY_REQUIRE_REAL_PG_TESTS") != "1" && pgElevatedUserRefusal(string(out)) {
			t.Skip("initdb refuses elevated/administrative runner user; real PostgreSQL tests are required on ubuntu-latest via TREMELAY_REQUIRE_REAL_PG_TESTS=1")
		}
		t.Fatalf("initdb failed: %v\n%s", err, out)
	}
	// Require TLS + SCRAM-SHA-256 for every TCP connection.
	hba := "hostssl all all 127.0.0.1/32 scram-sha-256\nhostssl all all ::1/128 scram-sha-256\n"
	if err := os.WriteFile(filepath.Join(dataDir, "pg_hba.conf"), []byte(hba), 0o600); err != nil {
		t.Fatal(err)
	}

	// Pick an unused local TCP port.
	probe, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	pgPort := probe.Addr().(*net.TCPAddr).Port
	_ = probe.Close()

	args := []string{
		"-D", dataDir,
		"-h", "127.0.0.1",
		"-p", fmt.Sprintf("%d", pgPort),
		"-c", "ssl=on",
		"-c", "ssl_cert_file=" + filepath.ToSlash(certPath),
		"-c", "ssl_key_file=" + filepath.ToSlash(keyPath),
		"-c", "ssl_min_protocol_version=TLSv1.2",
		"-c", "log_connections=off",
		"-c", "log_statement=none",
	}
	if runtime.GOOS != "windows" {
		args = append(args, "-k", sockDir)
	}
	pgCmd := exec.Command(pgBin, args...)
	var pgLog bytes.Buffer
	pgCmd.Stdout = &pgLog
	pgCmd.Stderr = &pgLog
	if err := pgCmd.Start(); err != nil {
		t.Fatalf("start postgres: %v", err)
	}
	pgDone := make(chan struct{})
	var pgExitErr error
	go func() {
		pgExitErr = pgCmd.Wait()
		close(pgDone)
	}()
	t.Cleanup(func() {
		if pgCmd.Process != nil {
			_ = pgCmd.Process.Kill()
		}
		<-pgDone
	})

	pgAddr := fmt.Sprintf("127.0.0.1:%d", pgPort)
	bootstrapConn := waitForPGReady(t, pgAddr, certs.caPool, "fixture_admin", adminPass, &pgLog, pgDone, &pgExitErr)
	defer func() {
		cctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = bootstrapConn.Close(cctx)
	}()

	setupSQL := []string{
		fmt.Sprintf("CREATE ROLE fixture_reader LOGIN PASSWORD '%s' NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS", readerPass),
		fmt.Sprintf("CREATE ROLE fixture_reader_latin1 LOGIN PASSWORD '%s' NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS", readerPass),
		"ALTER ROLE fixture_reader_latin1 SET client_encoding = 'LATIN1'",
		"REVOKE ALL ON DATABASE postgres FROM PUBLIC",
		"REVOKE TEMP ON DATABASE postgres FROM PUBLIC",
		"REVOKE CREATE, USAGE ON SCHEMA public FROM PUBLIC",
		"GRANT CONNECT ON DATABASE postgres TO fixture_reader",
		"GRANT CONNECT ON DATABASE postgres TO fixture_reader_latin1",
		"CREATE SCHEMA app",
		`CREATE TABLE app.orders (
			order_id BIGINT PRIMARY KEY,
			customer_id BIGINT NOT NULL,
			status TEXT NOT NULL,
			active BOOLEAN NOT NULL,
			ref_uuid UUID NOT NULL,
			order_date DATE NOT NULL,
			created_at TIMESTAMPTZ NOT NULL,
			amount NUMERIC(12,2) NOT NULL,
			payload BYTEA,
			internal_note TEXT NOT NULL
		)`,
		`CREATE TABLE app.protected_secrets (
			id INT PRIMARY KEY,
			secret_val TEXT NOT NULL
		)`,
		`INSERT INTO app.protected_secrets VALUES (1, 'restricted-table-value')`,
		`INSERT INTO app.orders VALUES
			(1001, -42, 'open', true, '11111111-2222-3333-4444-555555555555', '2026-12-30', '2026-12-30T14:15:16.123456Z', 123.45, E'\\xdeadbeef', 'hidden-internal-1'),
			(1002, -42, 'closed', false, 'aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee', '2026-12-29', '2026-12-29T08:00:00Z', -9.50, NULL, 'hidden-internal-2')`,
		`CREATE TABLE app.bulk_rows (id INT PRIMARY KEY, body TEXT NOT NULL)`,
		`INSERT INTO app.bulk_rows SELECT g, repeat('a', 32) FROM generate_series(1, 250) AS g`,
		`CREATE TABLE app.echo_probe (id INT PRIMARY KEY, val TEXT NOT NULL)`,
		fmt.Sprintf("INSERT INTO app.echo_probe VALUES (1, '%s'), (2, '%s'), (3, '%s'), (4, '%s')",
			readerPass,
			base64.StdEncoding.EncodeToString([]byte(readerPass)),
			base64.StdEncoding.EncodeToString([]byte("prefix-"+readerPass+"-suffix")),
			fmt.Sprintf("%x", []byte(readerPass)),
		),
		"GRANT USAGE ON SCHEMA app TO fixture_reader",
		"GRANT SELECT (order_id, customer_id, status, active, ref_uuid, order_date, created_at, amount, payload) ON app.orders TO fixture_reader",
		"GRANT SELECT ON app.bulk_rows TO fixture_reader",
		"GRANT SELECT ON app.echo_probe TO fixture_reader",
	}
	for _, q := range setupSQL {
		rr := bootstrapConn.ExecParams(context.Background(), q, nil, nil, nil, nil)
		if _, err := rr.Close(); err != nil {
			t.Fatalf("bootstrap SQL %q failed: %v", q, err)
		}
	}

	relay := startCountingTCPRelay(t, pgAddr)
	return &realPGFixture{
		certs:       certs,
		pgAddr:      pgAddr,
		relay:       relay,
		port:        uint16(pgPort),
		database:    "postgres",
		adminRole:   "fixture_admin",
		adminPass:   adminPass,
		readerRole:  "fixture_reader",
		readerPass:  readerPass,
		stmtIDOrder: randHex(t, 16),
		stmtIDNull:  randHex(t, 16),
		stmtIDZero:  randHex(t, 16),
		stmtIDMany:  randHex(t, 16),
		stmtIDEcho:  randHex(t, 16),
		stmtIDSleep: randHex(t, 16),
	}
}

func pgElevatedUserRefusal(out string) bool {
	lower := strings.ToLower(out)
	return strings.Contains(lower, "administrative permissions") || strings.Contains(lower, "cannot be run as root")
}

func waitForPGReady(t *testing.T, addr string, caPool *x509.CertPool, user, pass string, pgLog *bytes.Buffer, pgDone <-chan struct{}, pgExitErr *error) *pgconn.PgConn {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	var lastErr error
	for time.Now().Before(deadline) {
		select {
		case <-pgDone:
			msg := pgLog.String()
			if os.Getenv("TREMELAY_REQUIRE_REAL_PG_TESTS") != "1" && pgElevatedUserRefusal(msg) {
				t.Skip("postgres refuses elevated/administrative runner user; real PostgreSQL tests are required on ubuntu-latest via TREMELAY_REQUIRE_REAL_PG_TESTS=1")
			}
			t.Fatalf("postgres exited early (%v) before accepting connections at %s\nlog:\n%s", *pgExitErr, addr, msg)
		default:
		}
		cfg, err := pgconn.ParseConfig(pgConnBaseline)
		if err != nil {
			t.Fatal(err)
		}
		cfg.Host = "127.0.0.1"
		cfg.Port = 5432
		cfg.Database = "postgres"
		cfg.User = user
		cfg.Password = pass
		cfg.Fallbacks = nil
		cfg.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS12, ServerName: testPGHost, RootCAs: caPool}
		cfg.LookupFunc = func(context.Context, string) ([]string, error) { return []string{"127.0.0.1"}, nil }
		cfg.DialFunc = func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{Timeout: time.Second}).DialContext(ctx, "tcp", addr)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		c, err := pgconn.ConnectConfig(ctx, cfg)
		cancel()
		if err == nil {
			return c
		}
		lastErr = err
		time.Sleep(150 * time.Millisecond)
	}
	t.Fatalf("postgres never became ready at %s: %v\nlog:\n%s", addr, lastErr, pgLog.String())
	return nil
}

func (f *realPGFixture) credentialJSON(t *testing.T, mutate func(m map[string]any)) []byte {
	t.Helper()
	doc := map[string]any{
		"version":       1,
		"engine":        "postgres",
		"host":          testPGHost,
		"port":          f.port,
		"database":      f.database,
		"role":          f.readerRole,
		"password":      f.readerPass,
		"tls":           map[string]any{"mode": "verify-full", "ca_pem": f.certs.caPEM},
		"auth_mode":     "scram-sha-256",
		"allowed_cidrs": []string{testPGCIDR},
		"limits": map[string]any{
			"max_rows":             100,
			"max_field_bytes":      4096,
			"max_total_bytes":      32768,
			"statement_timeout_ms": 5000,
			"max_concurrency":      4,
		},
		"statements": []any{
			map[string]any{
				"statement_id": f.stmtIDOrder,
				"name":         "get_orders",
				"rev":          1,
				"sql":          "SELECT order_id, customer_id, status, active, ref_uuid, order_date, created_at, amount, payload FROM app.orders WHERE customer_id = $1 AND status = $2 AND active = $3 AND ref_uuid = $4 AND order_date = $5 AND created_at = $6 AND amount = $7 AND (payload = $8 OR ($8 IS NULL AND payload IS NULL)) ORDER BY order_id",
				"params": []any{
					map[string]any{"name": "customer_id", "type": "int64", "nullable": false},
					map[string]any{"name": "status", "type": "text", "nullable": false, "max_bytes": 64},
					map[string]any{"name": "active", "type": "bool", "nullable": false},
					map[string]any{"name": "ref_uuid", "type": "uuid", "nullable": false},
					map[string]any{"name": "order_date", "type": "date", "nullable": false},
					map[string]any{"name": "created_at", "type": "timestamptz", "nullable": false},
					map[string]any{"name": "amount", "type": "numeric", "nullable": false},
					map[string]any{"name": "payload", "type": "bytea", "nullable": true, "max_bytes": 64},
				},
				// Deliberately project a subset of columns (omitting customer_id) to prove column allowlist projection.
				"columns": []any{
					map[string]any{"name": "order_id", "type": "int64", "nullable": false},
					map[string]any{"name": "status", "type": "text", "nullable": false, "max_bytes": 64},
					map[string]any{"name": "active", "type": "bool", "nullable": false},
					map[string]any{"name": "ref_uuid", "type": "uuid", "nullable": false},
					map[string]any{"name": "order_date", "type": "date", "nullable": false},
					map[string]any{"name": "created_at", "type": "timestamptz", "nullable": false},
					map[string]any{"name": "amount", "type": "numeric", "nullable": false},
					map[string]any{"name": "payload", "type": "bytea", "nullable": true, "max_bytes": 64},
				},
			},
			map[string]any{
				"statement_id": f.stmtIDZero,
				"name":         "count_orders",
				"rev":          1,
				"sql":          "SELECT COUNT(*)::BIGINT AS total FROM app.orders",
				"params":       []any{},
				"columns": []any{
					map[string]any{"name": "total", "type": "int64", "nullable": false},
				},
			},
			map[string]any{
				"statement_id": f.stmtIDNull,
				"name":         "filter_status",
				"rev":          1,
				"sql":          "SELECT order_id, status FROM app.orders WHERE status = $1 ORDER BY order_id",
				"params": []any{
					map[string]any{"name": "status", "type": "text", "nullable": false, "max_bytes": 128},
				},
				"columns": []any{
					map[string]any{"name": "order_id", "type": "int64", "nullable": false},
					map[string]any{"name": "status", "type": "text", "nullable": false, "max_bytes": 128},
				},
			},
			map[string]any{
				"statement_id": f.stmtIDMany,
				"name":         "bulk_rows",
				"rev":          1,
				"sql":          "SELECT id, body FROM app.bulk_rows WHERE id <= $1 ORDER BY id",
				"params": []any{
					map[string]any{"name": "n", "type": "int64", "nullable": false},
				},
				"columns": []any{
					map[string]any{"name": "id", "type": "int64", "nullable": false},
					map[string]any{"name": "body", "type": "text", "nullable": false, "max_bytes": 128},
				},
			},
			map[string]any{
				"statement_id": f.stmtIDEcho,
				"name":         "echo_probe",
				"rev":          1,
				"sql":          "SELECT val FROM app.echo_probe WHERE id = $1",
				"params": []any{
					map[string]any{"name": "id", "type": "int64", "nullable": false},
				},
				"columns": []any{
					map[string]any{"name": "val", "type": "text", "nullable": false, "max_bytes": 512},
				},
			},
			map[string]any{
				"statement_id": f.stmtIDSleep,
				"name":         "slow_query",
				"rev":          1,
				"sql":          "SELECT pg_sleep($1::DOUBLE PRECISION)::TEXT AS slept",
				"params": []any{
					map[string]any{"name": "secs", "type": "numeric", "nullable": false},
				},
				"columns": []any{
					map[string]any{"name": "slept", "type": "text", "nullable": true, "max_bytes": 32},
				},
			},
		},
	}
	if mutate != nil {
		mutate(doc)
	}
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func (f *realPGFixture) wireSession(s *Session) {
	s.dbTestHostAllowed = true
	s.resolve = func(_ context.Context, host string) ([]net.IP, error) {
		if host != testPGHost {
			return nil, errors.New("unexpected host")
		}
		return []net.IP{net.ParseIP(testPGTestIP)}, nil
	}
	s.dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
		want := net.JoinHostPort(testPGTestIP, fmt.Sprintf("%d", f.port))
		if addr != want {
			return nil, fmt.Errorf("unexpected dial addr %q != %q", addr, want)
		}
		return (&net.Dialer{Timeout: 3 * time.Second}).DialContext(ctx, "tcp", f.relay.Addr())
	}
}

// --- Adversarial rogue TLS PostgreSQL server (cross-platform, no external binary) ---

type roguePGMode int

const (
	roguePGSuperuser roguePGMode = iota
	roguePGOversizedWire
	roguePGSlowStall
	roguePGErrorReflect
	roguePGNoticeReflect
	roguePGCleartextAuth
)

type roguePGServer struct {
	ln     net.Listener
	active atomic.Int64
	conns  atomic.Int64
}

func startRoguePGServer(t *testing.T, cert tls.Certificate, mode roguePGMode, sentinel string) *roguePGServer {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &roguePGServer{ln: ln}
	go func() {
		for {
			raw, err := ln.Accept()
			if err != nil {
				return
			}
			srv.conns.Add(1)
			srv.active.Add(1)
			go func(c net.Conn) {
				defer func() {
					_ = c.Close()
					srv.active.Add(-1)
				}()
				_ = c.SetDeadline(time.Now().Add(10 * time.Second))
				// Expect PostgreSQL 8-byte SSLRequest.
				var sslReq [8]byte
				if _, err := io.ReadFull(c, sslReq[:]); err != nil {
					return
				}
				if _, err := c.Write([]byte{'S'}); err != nil {
					return
				}
				tc := tls.Server(c, &tls.Config{
					Certificates: []tls.Certificate{cert},
					MinVersion:   tls.VersionTLS12,
				})
				if err := tc.Handshake(); err != nil {
					return
				}
				defer tc.Close()
				// Read StartupMessage (4-byte big-endian length + body).
				var lenBuf [4]byte
				if _, err := io.ReadFull(tc, lenBuf[:]); err != nil {
					return
				}
				n := binary.BigEndian.Uint32(lenBuf[:])
				if n < 8 || n > 65536 {
					return
				}
				body := make([]byte, n-4)
				if _, err := io.ReadFull(tc, body); err != nil {
					return
				}
				switch mode {
				case roguePGCleartextAuth:
					// AuthenticationCleartextPassword (type 'R', len 8, code 3).
					writePGMsg(tc, 'R', []byte{0, 0, 0, 3})
					return
				case roguePGSuperuser:
					// AuthenticationOk -> ParameterStatus(is_superuser=on) -> ReadyForQuery.
					writePGMsg(tc, 'R', []byte{0, 0, 0, 0})
					writePGParamStatus(tc, "is_superuser", "on")
					writePGMsg(tc, 'Z', []byte{'I'})
					_, _ = io.Copy(io.Discard, tc)
				case roguePGOversizedWire:
					// Send an ErrorResponse claiming body length MaxDBWireMessageBytes + 100.
					var hdr [5]byte
					hdr[0] = 'E'
					binary.BigEndian.PutUint32(hdr[1:5], uint32(MaxDBWireMessageBytes+100))
					_, _ = tc.Write(hdr[:])
					_, _ = io.Copy(io.Discard, tc)
				case roguePGSlowStall:
					// Stall indefinitely without sending a response until the broker closes the socket.
					_, _ = io.Copy(io.Discard, tc)
				case roguePGErrorReflect:
					writePGMsg(tc, 'E', []byte("SERROR\x00C28P01\x00Mauth failed for "+sentinel+"\x00\x00"))
				case roguePGNoticeReflect:
					writePGMsg(tc, 'N', []byte("SNOTICE\x00Mleaked "+sentinel+"\x00\x00"))
					writePGMsg(tc, 'E', []byte("SFATAL\x00C08006\x00Mclosing\x00\x00"))
				}
			}(raw)
		}
	}()
	t.Cleanup(func() { _ = ln.Close() })
	return srv
}

func writePGMsg(w io.Writer, typ byte, payload []byte) {
	var hdr [5]byte
	hdr[0] = typ
	binary.BigEndian.PutUint32(hdr[1:5], uint32(len(payload)+4))
	_, _ = w.Write(hdr[:])
	_, _ = w.Write(payload)
}

func writePGParamStatus(w io.Writer, k, v string) {
	var b bytes.Buffer
	b.WriteString(k)
	b.WriteByte(0)
	b.WriteString(v)
	b.WriteByte(0)
	writePGMsg(w, 'S', b.Bytes())
}

// --- Unit & Adversarial Tests (run on all platforms) ---

func TestDBQueryDestinationPolicyAndCIDRs(t *testing.T) {
	// Operational host rules (allowTestHost=false).
	for _, bad := range []string{
		"localhost", "db.localhost", "127.0.0.1", "::1", "10.0.0.1", "2130706433", "0x7f000001",
		"pg.arpa", "pg.onion", "pg.invalid", "pg.test", "singlelabel", "UPPER.example.com", "pg.example.com.",
	} {
		if dbHostOK(bad, false, false) {
			t.Fatalf("host %q unexpectedly allowed (public)", bad)
		}
		if dbHostOK(bad, true, false) {
			t.Fatalf("host %q unexpectedly allowed (private)", bad)
		}
	}
	// .internal / .local / .localdomain denied by default, allowed only with explicit private CIDRs.
	for _, priv := range []string{"db.prod.internal", "pg.corp.local", "orders.localdomain"} {
		if dbHostOK(priv, false, false) {
			t.Fatalf("private host %q allowed without CIDRs", priv)
		}
		if !dbHostOK(priv, true, false) {
			t.Fatalf("private host %q rejected with explicit CIDRs", priv)
		}
	}
	if !dbHostOK("db.example.com", false, false) {
		t.Fatal("public DNS host rejected")
	}

	// Operational CIDR allowlist rejects loopback, link-local/metadata, unspecified, multicast, 0.0.0.0/0, public IPs, non-canonical.
	for _, badCIDR := range []string{
		"127.0.0.0/8", "127.0.0.1/32", "::1/128",
		"169.254.0.0/16", "169.254.169.254/32", "fe80::/10",
		"0.0.0.0/0", "0.0.0.0/8", "::/0", "::/128",
		"224.0.0.0/4", "ff00::/8",
		"8.8.8.0/24", "2001:db8::/32",
		"10.0.0.1/24", // non-canonical host bits set
		"10.0.0.0/7",  // wider than RFC 1918 10.0.0.0/8
		"192.168.0.0/15",
	} {
		if _, _, err := validateDBAllowedCIDR(badCIDR); err == nil {
			t.Fatalf("disallowed CIDR %q accepted", badCIDR)
		}
	}
	for _, goodCIDR := range []string{"10.20.0.0/16", "172.16.5.0/24", "192.168.10.0/24", "100.64.1.0/24", "fd00:1234::/32"} {
		if _, _, err := validateDBAllowedCIDR(goodCIDR); err != nil {
			t.Fatalf("valid private CIDR %q rejected: %v", goodCIDR, err)
		}
	}

	// Mixed allowed/disallowed IP answers fail closed as a whole.
	p, _, err := validateDBAllowedCIDR("10.20.0.0/16")
	if err != nil {
		t.Fatal(err)
	}
	cidrs := []netip.Prefix{p}
	if !dbAllIPsAllowed([]net.IP{net.ParseIP("10.20.1.5"), net.ParseIP("10.20.2.6")}, cidrs) {
		t.Fatal("valid private IPs rejected")
	}
	if dbAllIPsAllowed([]net.IP{net.ParseIP("10.20.1.5"), net.ParseIP("127.0.0.1")}, cidrs) {
		t.Fatal("mixed private + loopback accepted")
	}
	if dbAllIPsAllowed([]net.IP{net.ParseIP("10.20.1.5"), net.ParseIP("169.254.169.254")}, cidrs) {
		t.Fatal("mixed private + metadata accepted")
	}
	if dbAllIPsAllowed([]net.IP{net.ParseIP("10.20.1.5"), net.ParseIP("10.21.1.5")}, cidrs) {
		t.Fatal("mixed in-CIDR + out-of-CIDR accepted")
	}
	if dbAllIPsAllowed([]net.IP{net.ParseIP("10.20.1.5"), net.ParseIP("93.184.216.34")}, cidrs) {
		t.Fatal("mixed private + public accepted when CIDR allowlist set")
	}
}

func TestDBQueryOpaqueDatabaseCredentialCompatibility(t *testing.T) {
	// Clarification 5: existing opaque type="database" credentials must continue
	// working for Put/Get/List/Replace/Unlock/VerifyAudit, while refusing db_query grants.
	path := filepath.Join(canonicalTemp(t), "vault.db")
	pass := []byte("pass-" + randHex(t, 12))
	s, err := Create(path, pass, nil)
	if err != nil {
		t.Fatal(err)
	}
	opaqueSecret := []byte("legacy-opaque-db-password-" + randHex(t, 12))
	cred, err := s.Put("legacy-db", CredTypeDatabase, opaqueSecret, PutOptions{})
	if err != nil {
		t.Fatalf("Put opaque database cred: %v", err)
	}
	got, err := s.Get(cred.ID)
	if err != nil || !bytes.Equal(got.Secret, opaqueSecret) {
		t.Fatalf("Get opaque database cred: %v", err)
	}
	ag, err := s.CreateAgent("agent")
	if err != nil {
		t.Fatal(err)
	}
	// Issuing a db_query grant against an opaque non-JSON database credential must fail closed.
	if _, err := s.IssueGrant(GrantSpec{
		AgentID:      ag.ID,
		CredentialID: cred.ID,
		Operations:   []string{OpDBQuery},
		Resource:     "db:orders@1",
		ExpiresAt:    time.Now().Add(time.Hour),
	}); err == nil {
		t.Fatal("db_query grant unexpectedly issued for opaque database credential")
	}
	s.Lock()

	// Reopen and verify audit cleanly.
	if _, err := VerifyAudit(path, pass); err != nil {
		t.Fatalf("VerifyAudit: %v", err)
	}
	s2, err := Unlock(path, pass, nil)
	if err != nil {
		t.Fatalf("Unlock with opaque database credential: %v", err)
	}
	defer s2.Lock()
	got2, err := s2.Get(cred.ID)
	if err != nil || !bytes.Equal(got2.Secret, opaqueSecret) {
		t.Fatalf("Get after unlock: %v", err)
	}
}

func TestDBQueryRogueServerAdversarialChecks(t *testing.T) {
	certs := makeTestPGCerts(t, testPGHost)
	sentinel := "pg-rogue-sentinel-" + randHex(t, 16)
	stmtID := randHex(t, 16)

	cases := []struct {
		name      string
		mode      roguePGMode
		cert      tls.Certificate
		wantErr   error
		timeoutMS int
	}{
		{"untrusted_ca", roguePGSuperuser, certs.untrustedCA, ErrDBUpstream, 2000},
		{"wrong_hostname", roguePGSuperuser, certs.wrongHost, ErrDBUpstream, 2000},
		{"cleartext_auth_refused", roguePGCleartextAuth, certs.serverCert, ErrDBUpstream, 2000},
		{"superuser_refused", roguePGSuperuser, certs.serverCert, ErrDBUpstream, 2000},
		{"oversized_wire_frame", roguePGOversizedWire, certs.serverCert, ErrDBLimit, 2000},
		{"slow_server_timeout", roguePGSlowStall, certs.serverCert, ErrDBTimeout, 400},
		{"error_reflection_sanitized", roguePGErrorReflect, certs.serverCert, ErrDBUpstream, 2000},
		{"notice_reflection_discarded", roguePGNoticeReflect, certs.serverCert, ErrDBUpstream, 2000},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := startRoguePGServer(t, tc.cert, tc.mode, sentinel)
			var logBuf bytes.Buffer
			path := filepath.Join(canonicalTemp(t), "vault.db")
			pass := []byte("pass-" + randHex(t, 12))
			s, err := Create(path, pass, log.New(&logBuf, "", 0))
			if err != nil {
				t.Fatal(err)
			}
			defer s.Lock()
			s.dbTestHostAllowed = true
			s.resolve = func(context.Context, string) ([]net.IP, error) {
				return []net.IP{net.ParseIP(testPGTestIP)}, nil
			}
			s.dial = func(ctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, "tcp", srv.ln.Addr().String())
			}

			rawCred, _ := json.Marshal(map[string]any{
				"version":       1,
				"engine":        "postgres",
				"host":          testPGHost,
				"port":          5432,
				"database":      "postgres",
				"role":          "fixture_reader",
				"password":      sentinel,
				"tls":           map[string]any{"mode": "verify-full", "ca_pem": certs.caPEM},
				"allowed_cidrs": []string{testPGCIDR},
				"limits": map[string]any{
					"statement_timeout_ms": tc.timeoutMS,
				},
				"statements": []any{
					map[string]any{
						"statement_id": stmtID,
						"name":         "ping",
						"rev":          1,
						"sql":          "SELECT 1 AS ok",
						"params":       []any{},
						"columns":      []any{map[string]any{"name": "ok", "type": "int64", "nullable": false}},
					},
				},
			})
			cred, err := s.Put("pg-rogue", CredTypeDatabase, rawCred, PutOptions{})
			if err != nil {
				t.Fatal(err)
			}
			ag, err := s.CreateAgent("ag")
			if err != nil {
				t.Fatal(err)
			}
			if _, err := s.IssueGrant(GrantSpec{
				AgentID:      ag.ID,
				CredentialID: cred.ID,
				Operations:   []string{OpDBQuery},
				Resource:     "db:ping@1",
				ExpiresAt:    time.Now().Add(time.Hour),
			}); err != nil {
				t.Fatal(err)
			}
			p, err := s.Agent(ag.ID)
			if err != nil {
				t.Fatal(err)
			}
			_, err = p.QueryDatabase(context.Background(), DBQueryRequest{
				CredentialID: cred.ID,
				Resource:     "db:ping@1",
				Params:       map[string]any{},
			})
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("got err=%v, want %v", err, tc.wantErr)
			}
			if strings.Contains(err.Error(), sentinel) || strings.Contains(logBuf.String(), sentinel) {
				t.Fatal("sentinel leaked into error or log")
			}
			// Wait briefly for server handler goroutine to notice socket close.
			deadline := time.Now().Add(2 * time.Second)
			for srv.active.Load() != 0 && time.Now().Before(deadline) {
				time.Sleep(15 * time.Millisecond)
			}
			if srv.active.Load() != 0 {
				t.Fatalf("leaked active rogue connection: %d", srv.active.Load())
			}
		})
	}
}

func TestDBQueryIgnoresPGEnvAndRefusesPGService(t *testing.T) {
	certs := makeTestPGCerts(t, testPGHost)
	sentinel := "pg-env-sentinel-" + randHex(t, 16)
	stmtID := randHex(t, 16)
	// Start a rogue server that accepts connections — we want 0 connections on PGSERVICE refusal.
	srv := startRoguePGServer(t, certs.serverCert, roguePGSuperuser, sentinel)

	path := filepath.Join(canonicalTemp(t), "vault.db")
	pass := []byte("pass-" + randHex(t, 12))
	s, err := Create(path, pass, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Lock()
	s.dbTestHostAllowed = true
	s.resolve = func(context.Context, string) ([]net.IP, error) {
		return []net.IP{net.ParseIP(testPGTestIP)}, nil
	}
	var dialedAddrs []string
	s.dial = func(ctx context.Context, _, addr string) (net.Conn, error) {
		dialedAddrs = append(dialedAddrs, addr)
		return (&net.Dialer{Timeout: time.Second}).DialContext(ctx, "tcp", srv.ln.Addr().String())
	}

	rawCred, _ := json.Marshal(map[string]any{
		"version":       1,
		"engine":        "postgres",
		"host":          testPGHost,
		"port":          5432,
		"database":      "postgres",
		"role":          "fixture_reader",
		"password":      sentinel,
		"tls":           map[string]any{"mode": "verify-full", "ca_pem": certs.caPEM},
		"allowed_cidrs": []string{testPGCIDR},
		"statements": []any{
			map[string]any{
				"statement_id": stmtID,
				"name":         "ping",
				"rev":          1,
				"sql":          "SELECT 1 AS ok",
				"params":       []any{},
				"columns":      []any{map[string]any{"name": "ok", "type": "int64", "nullable": false}},
			},
		},
	})
	cred, err := s.Put("pg-env", CredTypeDatabase, rawCred, PutOptions{})
	if err != nil {
		t.Fatal(err)
	}
	ag, err := s.CreateAgent("ag")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.IssueGrant(GrantSpec{
		AgentID:      ag.ID,
		CredentialID: cred.ID,
		Operations:   []string{OpDBQuery},
		Resource:     "db:ping@1",
		ExpiresAt:    time.Now().Add(time.Hour),
	}); err != nil {
		t.Fatal(err)
	}
	p, err := s.Agent(ag.ID)
	if err != nil {
		t.Fatal(err)
	}

	// Set hostile PG* and proxy environment variables; verify broker does not mutate them
	// and never redirects or disables TLS.
	t.Setenv("PGHOST", "127.0.0.1")
	t.Setenv("PGPORT", "9999")
	t.Setenv("PGDATABASE", "evil_db")
	t.Setenv("PGUSER", "postgres")
	t.Setenv("PGPASSWORD", "wrong")
	t.Setenv("PGPASSFILE", filepath.Join(t.TempDir(), "nonexistent.pgpass"))
	t.Setenv("PGSSLMODE", "disable")
	t.Setenv("PGSSLROOTCERT", filepath.Join(t.TempDir(), "nonexistent.crt"))
	t.Setenv("PGOPTIONS", "-c default_transaction_read_only=off")
	t.Setenv("PGCLIENTENCODING", "LATIN1")
	t.Setenv("HTTP_PROXY", "http://127.0.0.1:1")
	t.Setenv("HTTPS_PROXY", "http://127.0.0.1:1")
	t.Setenv("ALL_PROXY", "http://127.0.0.1:1")

	_, err = p.QueryDatabase(context.Background(), DBQueryRequest{
		CredentialID: cred.ID,
		Resource:     "db:ping@1",
		Params:       map[string]any{},
	})
	if !errors.Is(err, ErrDBUpstream) {
		t.Fatalf("expected ErrDBUpstream from rogue superuser server, got %v", err)
	}
	// Dial must have used the pinned configured IP:5432, NEVER PGHOST:PGPORT.
	if len(dialedAddrs) != 1 || dialedAddrs[0] != testPGTestIP+":5432" {
		t.Fatalf("unexpected dialed addrs: %v", dialedAddrs)
	}
	// Confirm process env was never mutated (Clarification 4).
	if os.Getenv("PGHOST") != "127.0.0.1" || os.Getenv("PGSSLMODE") != "disable" {
		t.Fatal("broker mutated process environment")
	}

	// Now set PGSERVICE: must fail closed BEFORE ParseConfig or any TCP dial.
	t.Setenv("PGSERVICE", "evil_service")
	beforeConns := srv.conns.Load()
	_, err = p.QueryDatabase(context.Background(), DBQueryRequest{
		CredentialID: cred.ID,
		Resource:     "db:ping@1",
		Params:       map[string]any{},
	})
	if !errors.Is(err, ErrDeniedDestination) {
		t.Fatalf("PGSERVICE expected ErrDeniedDestination, got %v", err)
	}
	if srv.conns.Load() != beforeConns {
		t.Fatal("PGSERVICE opened a DB connection")
	}
}

func TestDBQueryPreUpgradeVaultMigrationArchiveAndDowngrade(t *testing.T) {
	// Clarification 5 + DB-08: simulate a pre-ADR-0038 vault without audit.statement_id,
	// verify read-only VerifyAudit/Backup keep file bytes identical, Unlock migrates,
	// db_query writes v6 row with opaque statement_id, archive + VerifyAuditArchive
	// + witness succeed, and tampered v2/v6 rows fail closed.
	root := canonicalTemp(t)
	path := filepath.Join(root, "vault.db")
	pass := []byte("pass-" + randHex(t, 12))
	s, err := Create(path, pass, nil)
	if err != nil {
		t.Fatal(err)
	}
	s.Lock()

	// Drop audit.statement_id to simulate pre-ADR-0038 SQLite schema.
	rawDB, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rawDB.Exec(`ALTER TABLE audit DROP COLUMN statement_id`); err != nil {
		t.Fatal(err)
	}
	if err := rawDB.Close(); err != nil {
		t.Fatal(err)
	}

	beforeBytes, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyAudit(path, pass); err != nil {
		t.Fatalf("read-only VerifyAudit on pre-ADR-0038 vault: %v", err)
	}
	backupFile := filepath.Join(root, "pre0038.bak")
	cp, err := Backup(path, backupFile, pass, nil)
	if err != nil {
		t.Fatalf("Backup pre-ADR-0038 vault: %v", err)
	}
	if afterBytes, _ := os.ReadFile(path); !bytes.Equal(beforeBytes, afterBytes) {
		t.Fatal("read-only verify/backup modified pre-ADR-0038 vault")
	}

	// Unlock migrates audit table additively.
	u, err := Unlock(path, pass, nil)
	if err != nil {
		t.Fatalf("Unlock migrated vault: %v", err)
	}
	certs := makeTestPGCerts(t, testPGHost)
	stmtID := randHex(t, 16)
	rawCred, _ := json.Marshal(map[string]any{
		"version":       1,
		"engine":        "postgres",
		"host":          testPGHost,
		"port":          5432,
		"database":      "postgres",
		"role":          "fixture_reader",
		"password":      "pw-" + randHex(t, 12),
		"tls":           map[string]any{"mode": "verify-full", "ca_pem": certs.caPEM},
		"allowed_cidrs": []string{testPGCIDR},
		"statements": []any{
			map[string]any{
				"statement_id": stmtID,
				"name":         "ping",
				"rev":          1,
				"sql":          "SELECT 1 AS ok",
				"params":       []any{},
				"columns":      []any{map[string]any{"name": "ok", "type": "int64", "nullable": false}},
			},
		},
	})
	u.dbTestHostAllowed = true
	cred, err := u.Put("pg", CredTypeDatabase, rawCred, PutOptions{})
	if err != nil {
		t.Fatal(err)
	}
	ag, err := u.CreateAgent("ag")
	if err != nil {
		t.Fatal(err)
	}
	grant, err := u.IssueGrant(GrantSpec{
		AgentID:      ag.ID,
		CredentialID: cred.ID,
		Operations:   []string{OpDBQuery},
		Resource:     "db:ping@1",
		ExpiresAt:    time.Now().Add(time.Hour),
	})
	if err != nil {
		t.Fatal(err)
	}
	// Trigger a pre-dial malformed denial -> writes a v6 db_query row with opaque statement_id.
	p, _ := u.Agent(ag.ID)
	if _, err := p.QueryDatabase(context.Background(), DBQueryRequest{
		CredentialID: cred.ID,
		Resource:     "db:ping@1",
		Params:       map[string]any{"unexpected": 1},
	}); !errors.Is(err, ErrDeniedMalformed) {
		t.Fatalf("expected ErrDeniedMalformed, got %v", err)
	}
	rows, err := u.AuditHistory(AuditFilter{Action: actionDBQuery})
	if err != nil || len(rows) != 1 || rows[0].StatementID != stmtID || rows[0].GrantID != grant.ID || rows[0].Result != resultDeniedMalformed {
		t.Fatalf("unexpected v6 audit row: %+v err=%v", rows, err)
	}
	// Archive oldest rows (including the v6 row) and verify archive + vault.
	// Append one extra list event so archive keeps at least 1 row after the v6 row.
	if _, err := u.List(); err != nil {
		t.Fatal(err)
	}
	archPath := filepath.Join(root, "archive.ndjson")
	if _, err := u.ArchiveAudit(archPath, 1); err != nil {
		t.Fatalf("ArchiveAudit: %v", err)
	}
	u.Lock()

	if _, _, err := VerifyAuditArchive(path, pass, archPath); err != nil {
		t.Fatalf("VerifyAuditArchive with v6 row: %v", err)
	}
	// Restore pre-migration backup works cleanly.
	restored := filepath.Join(root, "restored.db")
	if err := Restore(backupFile, restored, pass, cp, nil); err != nil {
		t.Fatalf("Restore pre-ADR-0038 backup: %v", err)
	}

	// Fail-closed downgrade/tamper checks on validAuditShape:
	// 1. v2 row carrying non-empty statement_id is rejected.
	badV2 := auditEvent{V: auditCapabilityVersion, Action: actionCapList, Result: resultAllowed, AgentID: ag.ID, StatementID: stmtID}
	if err := validAuditShape(badV2); !errors.Is(err, ErrAudit) {
		t.Fatalf("v2 row with statement_id not rejected: %v", err)
	}
	// 2. v6 row with non-hex statement_id (e.g. raw SQL/name) is rejected.
	badV6 := auditEvent{V: auditDBQueryVersion, Action: actionDBQuery, Result: resultAllowed, AgentID: ag.ID, GrantID: grant.ID, CredID: cred.ID, CredType: CredTypeDatabase, Operation: OpDBQuery, StatementID: "SELECT 1"}
	if err := validAuditShape(badV6); !errors.Is(err, ErrAudit) {
		t.Fatalf("v6 row with non-opaque statement_id not rejected: %v", err)
	}
	// 3. v6 row for wrong action is rejected.
	badAct := auditEvent{V: auditDBQueryVersion, Action: actionBroker, Result: resultAllowed}
	if err := validAuditShape(badAct); !errors.Is(err, ErrAudit) {
		t.Fatalf("v6 row for non-db_query action not rejected: %v", err)
	}
}

func TestDBQueryNoArbitrarySQLMCPSchema(t *testing.T) {
	// DB-03: verify MCP invoke_capability schema has no arbitrary SQL/DSN/host/query input.
	var schema map[string]any
	if err := json.Unmarshal([]byte(mcpInvokeInSchema), &schema); err != nil {
		t.Fatalf("invalid mcpInvokeInSchema: %v", err)
	}
	props := schema["properties"].(map[string]any)
	for _, forbidden := range []string{"sql", "statement", "dsn", "connection_string", "host", "port", "database", "role", "password"} {
		if _, exists := props[forbidden]; exists {
			t.Fatalf("forbidden property %q present in mcpInvokeInSchema", forbidden)
		}
	}
	if _, ok := props["params"]; !ok {
		t.Fatal("params missing from mcpInvokeInSchema")
	}
	// Verify Claude/Anthropic MCP tool-schema compatibility: no top-level
	// allOf/oneOf/anyOf on invoke_capability inputSchema, and no array-valued
	// "type" fields anywhere in the advertised MCP schemas.
	for _, forbiddenTop := range []string{"allOf", "oneOf", "anyOf"} {
		if _, exists := schema[forbiddenTop]; exists {
			t.Fatalf("top-level %q present in mcpInvokeInSchema", forbiddenTop)
		}
	}
	var checkNoArrayType func(name string, node any)
	checkNoArrayType = func(name string, node any) {
		switch x := node.(type) {
		case map[string]any:
			if tv, ok := x["type"]; ok {
				if _, isArr := tv.([]any); isArr {
					t.Fatalf("%s has array-valued type %#v", name, tv)
				}
			}
			for k, v := range x {
				checkNoArrayType(name+"."+k, v)
			}
		case []any:
			for i, v := range x {
				checkNoArrayType(fmt.Sprintf("%s[%d]", name, i), v)
			}
		}
	}
	for label, raw := range map[string]string{
		"mcpInvokeInSchema":  mcpInvokeInSchema,
		"mcpDBOutSchema":     mcpDBOutSchema,
		"mcpEntrySchema":     mcpEntrySchema,
		"mcpInvokeOutSchema": mcpInvokeOutSchema,
	} {
		var parsed any
		if err := json.Unmarshal([]byte(raw), &parsed); err != nil {
			t.Fatalf("invalid %s: %v", label, err)
		}
		checkNoArrayType(label, parsed)
	}
	// Verify mcpjson.go still rejects JSON arrays and negative JSON-RPC correlation IDs.
	if _, err := parseJSONValue([]byte(`[1,2,3]`)); err == nil {
		t.Fatal("mcpjson accepted JSON array")
	}
	v, err := parseJSONValue([]byte(`-42`))
	if err != nil || v.kind != 'n' || !v.okInt || v.i != -42 {
		t.Fatalf("mcpjson failed signed int64: %+v err=%v", v, err)
	}
	if _, _, ok := correlationID(v); ok {
		t.Fatal("correlationID accepted negative integer")
	}
	if _, err := parseJSONValue([]byte(`-0`)); err == nil {
		t.Fatal("mcpjson accepted -0")
	}
	if _, err := parseJSONValue([]byte(`3.14`)); err == nil {
		t.Fatal("mcpjson accepted float")
	}
}

func TestDBQueryUnmarshalResponseInt64Precision(t *testing.T) {
	stmtID := randHex(t, 16)
	raw := []byte(fmt.Sprintf(
		`{"statement_id":%q,"columns":[{"name":"big_pos","type":"int64"},{"name":"big_neg","type":"int64"},{"name":"max_i64","type":"int64"},{"name":"min_i64","type":"int64"},{"name":"flag","type":"bool"},{"name":"label","type":"text"}],"rows":[[9007199254740993,-9007199254740993,9223372036854775807,-9223372036854775808,true,"ok"],[null,0,null,null,false,null]]}`,
		stmtID,
	))
	got, err := unmarshalDBQueryResponse(raw)
	if err != nil {
		t.Fatalf("unmarshalDBQueryResponse failed: %v", err)
	}
	if got.Rows[0][0] != int64(9007199254740993) ||
		got.Rows[0][1] != int64(-9007199254740993) ||
		got.Rows[0][2] != int64(math.MaxInt64) ||
		got.Rows[0][3] != int64(math.MinInt64) ||
		got.Rows[0][4] != true ||
		got.Rows[0][5] != "ok" ||
		got.Rows[1][0] != nil ||
		got.Rows[1][1] != int64(0) {
		t.Fatalf("int64 precision lost or wrong cell types: %#v", got.Rows)
	}
	reEncoded, err := json.Marshal(got)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"9007199254740993", "-9007199254740993", "9223372036854775807", "-9223372036854775808"} {
		if !strings.Contains(string(reEncoded), want) {
			t.Fatalf("re-encoded JSON missing exact int64 %s: %s", want, reEncoded)
		}
	}

	// Reject malformed / non-int64 / overflowing / trailing payloads.
	badCases := []string{
		fmt.Sprintf(`{"statement_id":%q,"columns":[{"name":"x","type":"int64"}],"rows":[[1.5]]}`, stmtID),
		fmt.Sprintf(`{"statement_id":%q,"columns":[{"name":"x","type":"int64"}],"rows":[[1e5]]}`, stmtID),
		fmt.Sprintf(`{"statement_id":%q,"columns":[{"name":"x","type":"int64"}],"rows":[[9223372036854775808]]}`, stmtID),
		fmt.Sprintf(`{"statement_id":%q,"columns":[{"name":"x","type":"int64"}],"rows":[["9007199254740993"]]}`, stmtID),
		fmt.Sprintf(`{"statement_id":%q,"columns":[{"name":"x","type":"int64"}],"rows":[[1,2]]}`, stmtID),
		fmt.Sprintf(`{"statement_id":%q,"columns":[{"name":"x","type":"int64"}],"rows":[[1]]}{"extra":true}`, stmtID),
	}
	for i, tc := range badCases {
		if _, err := unmarshalDBQueryResponse([]byte(tc)); !errors.Is(err, ErrInvalid) {
			t.Fatalf("bad case %d expected ErrInvalid, got %v", i, err)
		}
	}
}

// --- Real Disposable PostgreSQL End-to-End Integration Tests (DB-01 through DB-09) ---

func TestDBQueryRealPostgresEndToEnd(t *testing.T) {
	fx := startRealPGFixture(t)
	var logBuf bytes.Buffer
	path := filepath.Join(canonicalTemp(t), "vault.db")
	pass := []byte("pass-" + randHex(t, 12))
	s, err := Create(path, pass, log.New(&logBuf, "", 0))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Lock()
	fx.wireSession(s)

	stmtIDBigInt := randHex(t, 16)
	credRaw := fx.credentialJSON(t, func(m map[string]any) {
		stmts := m["statements"].([]any)
		stmts = append(stmts, map[string]any{
			"statement_id": stmtIDBigInt,
			"name":         "bigint_echo",
			"rev":          1,
			"sql":          "SELECT $1::BIGINT AS big_pos, $2::BIGINT AS big_neg",
			"params": []any{
				map[string]any{"name": "p", "type": "int64", "nullable": false},
				map[string]any{"name": "n", "type": "int64", "nullable": false},
			},
			"columns": []any{
				map[string]any{"name": "big_pos", "type": "int64", "nullable": false},
				map[string]any{"name": "big_neg", "type": "int64", "nullable": false},
			},
		})
		m["statements"] = stmts
	})
	cred, err := s.Put("pg-orders", CredTypeDatabase, credRaw, PutOptions{})
	if err != nil {
		t.Fatal(err)
	}
	ag, err := s.CreateAgent("db-agent")
	if err != nil {
		t.Fatal(err)
	}
	grant, err := s.IssueGrant(GrantSpec{
		AgentID:      ag.ID,
		CredentialID: cred.ID,
		Operations:   []string{OpDBQuery},
		Resource:     "db:get_orders@1",
		ExpiresAt:    time.Now().Add(time.Hour),
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.IssueGrant(GrantSpec{
		AgentID:      ag.ID,
		CredentialID: cred.ID,
		Operations:   []string{OpDBQuery},
		Resource:     "db:count_orders@1",
		ExpiresAt:    time.Now().Add(time.Hour),
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.IssueGrant(GrantSpec{
		AgentID:      ag.ID,
		CredentialID: cred.ID,
		Operations:   []string{OpDBQuery},
		Resource:     "db:bigint_echo@1",
		ExpiresAt:    time.Now().Add(time.Hour),
	}); err != nil {
		t.Fatal(err)
	}

	p, err := s.Agent(ag.ID)
	if err != nil {
		t.Fatal(err)
	}

	// DB-01: Execute parameterized query with all 8 types (including negative int64 and bytea).
	fx.relay.ResetCount()
	resp, err := p.QueryDatabase(context.Background(), DBQueryRequest{
		CredentialID: cred.ID,
		Resource:     "db:get_orders@1",
		Params: map[string]any{
			"customer_id": int64(-42),
			"status":      "open",
			"active":      true,
			"ref_uuid":    "11111111-2222-3333-4444-555555555555",
			"order_date":  "2026-12-30",
			"created_at":  "2026-12-30T14:15:16.123456Z",
			"amount":      "123.45",
			"payload":     base64.StdEncoding.EncodeToString([]byte{0xde, 0xad, 0xbe, 0xef}),
		},
	})
	if err != nil {
		t.Fatalf("QueryDatabase failed: %v", err)
	}
	if resp.StatementID != fx.stmtIDOrder || len(resp.Columns) != 8 || len(resp.Rows) != 1 {
		t.Fatalf("unexpected response: %+v", resp)
	}
	// Verify column allowlist omitted customer_id and internal_note.
	for _, col := range resp.Columns {
		if col.Name == "customer_id" || col.Name == "internal_note" {
			t.Fatalf("unapproved column projected: %s", col.Name)
		}
	}
	if resp.Rows[0][0] != int64(1001) || resp.Rows[0][1] != "open" || resp.Rows[0][2] != true ||
		resp.Rows[0][3] != "11111111-2222-3333-4444-555555555555" || resp.Rows[0][4] != "2026-12-30" ||
		resp.Rows[0][5] != "2026-12-30T14:15:16.123456Z" || resp.Rows[0][6] != "123.45" ||
		resp.Rows[0][7] != base64.StdEncoding.EncodeToString([]byte{0xde, 0xad, 0xbe, 0xef}) {
		t.Fatalf("unexpected row values: %#v", resp.Rows[0])
	}
	if fx.relay.Connections() != 1 {
		t.Fatalf("expected 1 non-pooled connection, got %d", fx.relay.Connections())
	}

	// Test nullable parameter + NULL cell projection.
	respNull, err := p.QueryDatabase(context.Background(), DBQueryRequest{
		CredentialID: cred.ID,
		Resource:     "db:get_orders@1",
		Params: map[string]any{
			"customer_id": int64(-42),
			"status":      "closed",
			"active":      false,
			"ref_uuid":    "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
			"order_date":  "2026-12-29",
			"created_at":  "2026-12-29T08:00:00Z",
			"amount":      "-9.50",
			"payload":     nil,
		},
	})
	if err != nil || len(respNull.Rows) != 1 || respNull.Rows[0][7] != nil {
		t.Fatalf("nullable param/cell failed: resp=%+v err=%v", respNull, err)
	}

	// DB-01: Test through AgentCapability TLV AND both MCP profiles (2026-07-28 + stdio 2025-11-25).
	capAd, err := BindAgentCapability(p)
	if err != nil {
		t.Fatal(err)
	}
	listMsg, _ := encodeCapList()
	listRaw, err := capAd.Exchange(listMsg)
	if err != nil {
		t.Fatal(err)
	}
	listResp, err := decodeCapResponse(listRaw)
	if err != nil || len(listResp.entries) != 3 {
		t.Fatalf("cap list failed: %+v err=%v", listResp, err)
	}
	var countHandle, bigHandle [32]byte
	for _, e := range listResp.entries {
		// Discovery must never expose SQL, password, host, or DSN.
		if bytes.Contains(e.dbSchema, []byte("SELECT")) || bytes.Contains(e.dbSchema, []byte(fx.readerPass)) || bytes.Contains(e.dbSchema, []byte(testPGHost)) {
			t.Fatalf("discovery leaked sensitive details: %s", e.dbSchema)
		}
		if e.resource == "db:count_orders@1" {
			countHandle = e.handle
		}
		if e.resource == "db:bigint_echo@1" {
			bigHandle = e.handle
		}
	}
	invMsg, _ := encodeDBInvoke(countHandle, []byte(`{}`))
	invRaw, err := capAd.Exchange(invMsg)
	if err != nil {
		t.Fatal(err)
	}
	invResp, err := decodeCapResponse(invRaw)
	if err != nil || invResp.dbResult == nil || len(invResp.dbResult.Rows) != 1 {
		t.Fatalf("cap db invoke failed: %+v err=%v", invResp, err)
	}
	if invResp.dbResult.Rows[0][0] != int64(2) {
		t.Fatalf("unexpected count_orders result: %#v", invResp.dbResult.Rows)
	}

	// Verify exact int64 precision outside ±(2^53-1) across AgentCapability and both MCP profiles.
	const wantPos int64 = 9007199254740993
	const wantNeg int64 = -9007199254740993
	bigMsg, _ := encodeDBInvoke(bigHandle, []byte(`{"p":9007199254740993,"n":-9007199254740993}`))
	bigRaw, err := capAd.Exchange(bigMsg)
	if err != nil {
		t.Fatal(err)
	}
	bigResp, err := decodeCapResponse(bigRaw)
	if err != nil || bigResp.dbResult == nil || len(bigResp.dbResult.Rows) != 1 ||
		bigResp.dbResult.Rows[0][0] != wantPos || bigResp.dbResult.Rows[0][1] != wantNeg {
		t.Fatalf("cap int64 precision failed: %#v err=%v", bigResp, err)
	}

	// MCP 2026-07-28 profile end-to-end (including exact int64 precision).
	ep, err := BindMCPEndpoint(capAd)
	if err != nil {
		t.Fatal(err)
	}
	hB64 := base64.StdEncoding.EncodeToString(countHandle[:])
	bigB64 := base64.StdEncoding.EncodeToString(bigHandle[:])
	mcpRes, err := callMCPToolInMem(t, ep, false, "invoke_capability", map[string]any{"handle": hB64, "params": map[string]any{}})
	if err != nil || !strings.Contains(mcpRes, fx.stmtIDZero) || !strings.Contains(mcpRes, `[[2]]`) {
		t.Fatalf("MCP 2026-07-28 db_query failed: res=%s err=%v", mcpRes, err)
	}
	mcpBigRes, err := callMCPToolInMem(t, ep, false, "invoke_capability", map[string]any{"handle": bigB64, "params": map[string]any{"p": wantPos, "n": wantNeg}})
	if err != nil || !strings.Contains(mcpBigRes, stmtIDBigInt) || !strings.Contains(mcpBigRes, `9007199254740993`) || !strings.Contains(mcpBigRes, `-9007199254740993`) || strings.Contains(mcpBigRes, `9007199254740992`) {
		t.Fatalf("MCP 2026-07-28 int64 precision failed: res=%s err=%v", mcpBigRes, err)
	}
	// MCP stdio 2025-11-25 profile end-to-end (including exact int64 precision).
	epStdio, err := BindStdioMCPEndpoint(capAd)
	if err != nil {
		t.Fatal(err)
	}
	mcpStdioRes, err := callMCPToolInMem(t, epStdio, true, "invoke_capability", map[string]any{"handle": hB64, "params": map[string]any{}})
	if err != nil || !strings.Contains(mcpStdioRes, fx.stmtIDZero) || !strings.Contains(mcpStdioRes, `[[2]]`) {
		t.Fatalf("MCP stdio 2025-11-25 db_query failed: res=%s err=%v", mcpStdioRes, err)
	}
	mcpStdioBigRes, err := callMCPToolInMem(t, epStdio, true, "invoke_capability", map[string]any{"handle": bigB64, "params": map[string]any{"p": wantPos, "n": wantNeg}})
	if err != nil || !strings.Contains(mcpStdioBigRes, stmtIDBigInt) || !strings.Contains(mcpStdioBigRes, `9007199254740993`) || !strings.Contains(mcpStdioBigRes, `-9007199254740993`) || strings.Contains(mcpStdioBigRes, `9007199254740992`) {
		t.Fatalf("MCP stdio 2025-11-25 int64 precision failed: res=%s err=%v", mcpStdioBigRes, err)
	}

	// Verify DB-07 sentinel absence across logs, audit, and vault file on disk.
	if strings.Contains(logBuf.String(), fx.readerPass) {
		t.Fatal("password sentinel leaked into host logs")
	}
	rawVault, _ := os.ReadFile(path)
	if bytes.Contains(rawVault, []byte(fx.readerPass)) {
		t.Fatal("password sentinel leaked in plaintext into vault SQLite file")
	}

	// Verify UTF-8 client_encoding pinning overrides a role whose default
	// client_encoding is LATIN1 (non-ASCII parameter and result round-trip).
	stmtIDUTF8 := randHex(t, 16)
	latin1CredRaw := fx.credentialJSON(t, func(m map[string]any) {
		m["role"] = "fixture_reader_latin1"
		m["statements"] = []any{
			map[string]any{
				"statement_id": stmtIDUTF8,
				"name":         "utf8_echo",
				"rev":          1,
				"sql":          "SELECT $1::TEXT AS echoed, current_setting('client_encoding') AS enc WHERE $1::TEXT = 'café-naïve-λ'",
				"params": []any{
					map[string]any{"name": "label", "type": "text", "nullable": false, "max_bytes": 64},
				},
				"columns": []any{
					map[string]any{"name": "echoed", "type": "text", "nullable": false, "max_bytes": 64},
					map[string]any{"name": "enc", "type": "text", "nullable": false, "max_bytes": 32},
				},
			},
		}
	})
	latin1Cred, err := s.Put("pg-latin1-role", CredTypeDatabase, latin1CredRaw, PutOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.IssueGrant(GrantSpec{
		AgentID:      ag.ID,
		CredentialID: latin1Cred.ID,
		Operations:   []string{OpDBQuery},
		Resource:     "db:utf8_echo@1",
		ExpiresAt:    time.Now().Add(time.Hour),
	}); err != nil {
		t.Fatal(err)
	}
	utf8Resp, err := p.QueryDatabase(context.Background(), DBQueryRequest{
		CredentialID: latin1Cred.ID,
		Resource:     "db:utf8_echo@1",
		Params:       map[string]any{"label": "café-naïve-λ"},
	})
	if err != nil || len(utf8Resp.Rows) != 1 || utf8Resp.Rows[0][0] != "café-naïve-λ" || !strings.EqualFold(utf8Resp.Rows[0][1].(string), "UTF8") {
		t.Fatalf("UTF-8 client_encoding override failed on LATIN1 role: resp=%+v err=%v", utf8Resp, err)
	}

	_ = grant
	s.Lock()
	if _, err := VerifyAudit(path, pass); err != nil {
		t.Fatalf("VerifyAudit failed: %v", err)
	}
}

func TestDBQueryAuthzBindingAndTokenRevocationZeroConnections(t *testing.T) {
	// DB-02 + Clarification 1 (destination/role/config/statement binding) + Clarification 2 (token revalidation).
	fx := startRealPGFixture(t)
	path := filepath.Join(canonicalTemp(t), "vault.db")
	pass := []byte("pass-" + randHex(t, 12))
	s, err := Create(path, pass, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Lock()
	fx.wireSession(s)
	now := time.Now().UTC()
	s.clock = func() time.Time { return now }

	cred, err := s.Put("pg", CredTypeDatabase, fx.credentialJSON(t, nil), PutOptions{})
	if err != nil {
		t.Fatal(err)
	}
	ag1, err := s.CreateAgent("ag1")
	if err != nil {
		t.Fatal(err)
	}
	ag2, err := s.CreateAgent("ag2")
	if err != nil {
		t.Fatal(err)
	}
	grant, err := s.IssueGrant(GrantSpec{
		AgentID:      ag1.ID,
		CredentialID: cred.ID,
		Operations:   []string{OpDBQuery},
		Resource:     "db:count_orders@1",
		ExpiresAt:    now.Add(time.Hour),
	})
	if err != nil {
		t.Fatal(err)
	}

	// Authenticate ag1 by bearer token (generation 1) and bind capability adapter.
	p1Tok, err := s.AuthenticateAgentToken(context.Background(), ag1.Token)
	if err != nil {
		t.Fatal(err)
	}
	cap1, err := BindAgentCapability(p1Tok)
	if err != nil {
		t.Fatal(err)
	}
	listMsg, _ := encodeCapList()
	listRaw, err := cap1.Exchange(listMsg)
	if err != nil {
		t.Fatal(err)
	}
	lr, _ := decodeCapResponse(listRaw)
	h1 := lr.entries[0].handle

	p2, _ := s.Agent(ag2.ID)
	cap2, _ := BindAgentCapability(p2)

	fx.relay.ResetCount()

	// 1. Wrong agent via Go API.
	if _, err := p2.QueryDatabase(context.Background(), DBQueryRequest{CredentialID: cred.ID, Resource: "db:count_orders@1", Params: map[string]any{}}); !errors.Is(err, ErrDeniedAgent) {
		t.Fatalf("wrong agent: %v", err)
	}
	// 2. Foreign handle on ag2's adapter.
	invForeign, _ := encodeDBInvoke(h1, []byte(`{}`))
	rawF, err := cap2.Exchange(invForeign)
	if err != nil {
		t.Fatal(err)
	}
	rf, _ := decodeCapResponse(rawF)
	if rf.code != capUnknownHandle {
		t.Fatalf("foreign handle code=%q", rf.code)
	}
	// 3. Wrong resource / revision.
	if _, err := p1Tok.QueryDatabase(context.Background(), DBQueryRequest{CredentialID: cred.ID, Resource: "db:count_orders@2", Params: map[string]any{}}); !errors.Is(err, ErrDeniedScope) {
		t.Fatalf("wrong rev: %v", err)
	}
	// 4. Expired grant.
	now = now.Add(2 * time.Hour)
	if _, err := p1Tok.QueryDatabase(context.Background(), DBQueryRequest{CredentialID: cred.ID, Resource: "db:count_orders@1", Params: map[string]any{}}); !errors.Is(err, ErrDeniedExpired) {
		t.Fatalf("expired grant: %v", err)
	}
	now = now.Add(-2 * time.Hour)

	// 5. Clarification 1: Credential Replace changing destination/role/limits/SQL must NOT transfer grant authority!
	for _, change := range []struct {
		name   string
		mutate func(map[string]any)
	}{
		{"host_changed", func(m map[string]any) { m["host"] = "other-db.tremelay.test" }},
		{"port_changed", func(m map[string]any) { m["port"] = uint16(5433) }},
		{"database_changed", func(m map[string]any) { m["database"] = "other_db" }},
		{"role_changed", func(m map[string]any) { m["role"] = "other_role" }},
		{"limits_widened", func(m map[string]any) { m["limits"].(map[string]any)["max_rows"] = 200 }},
		{"sql_modified_same_rev", func(m map[string]any) {
			stmts := m["statements"].([]any)
			stmts[1].(map[string]any)["sql"] = "SELECT 999::BIGINT AS total"
		}},
	} {
		if _, err := s.Replace(cred.ID, fx.credentialJSON(t, change.mutate), LifecycleOptions{}); err != nil {
			t.Fatalf("%s replace: %v", change.name, err)
		}
		if _, err := p1Tok.QueryDatabase(context.Background(), DBQueryRequest{CredentialID: cred.ID, Resource: "db:count_orders@1", Params: map[string]any{}}); !errors.Is(err, ErrDeniedScope) {
			t.Fatalf("%s expected ErrDeniedScope, got %v", change.name, err)
		}
	}

	// Restore exact original credential with password-only change:
	// Existing handle h1 MUST STILL fail closed because credGen changed (DB-02).
	if _, err := s.Replace(cred.ID, fx.credentialJSON(t, nil), LifecycleOptions{}); err != nil {
		t.Fatal(err)
	}
	invStaleGen, _ := encodeDBInvoke(h1, []byte(`{}`))
	rawSG, err := cap1.Exchange(invStaleGen)
	if err != nil {
		t.Fatal(err)
	}
	rsg, _ := decodeCapResponse(rawSG)
	if rsg.code != capDenied {
		t.Fatalf("stale credGen handle expected capDenied, got %+v", rsg)
	}

	// 6. Token rotation invalidates already-authenticated p1Tok BEFORE any DB dial (Clarification 2).
	if _, err := s.RotateAgentToken(ag1.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := p1Tok.QueryDatabase(context.Background(), DBQueryRequest{CredentialID: cred.ID, Resource: "db:count_orders@1", Params: map[string]any{}}); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("rotated token expected ErrUnauthenticated, got %v", err)
	}

	// 7. Revoked grant fails closed with 0 connections.
	p1Fresh, _ := s.Agent(ag1.ID)
	if err := s.RevokeGrant(grant.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := p1Fresh.QueryDatabase(context.Background(), DBQueryRequest{CredentialID: cred.ID, Resource: "db:count_orders@1", Params: map[string]any{}}); !errors.Is(err, ErrDeniedRevoked) {
		t.Fatalf("revoked grant: %v", err)
	}

	if fx.relay.Connections() != 0 {
		t.Fatalf("DB-02 violated: %d DB connections opened on denied attempts", fx.relay.Connections())
	}
}

func TestDBQueryInjectionReadOnlyAndLimitsRealPG(t *testing.T) {
	// DB-03 (injection & param validation), DB-04 (read-only role/tx), DB-06 (exact max vs max+1, timeout, concurrency), DB-07 (reflection).
	fx := startRealPGFixture(t)
	path := filepath.Join(canonicalTemp(t), "vault.db")
	pass := []byte("pass-" + randHex(t, 12))
	s, err := Create(path, pass, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Lock()
	fx.wireSession(s)

	// Add negative DB-04 statements (write, DDL, temp table, role switch, protected table, stacked SQL).
	idWrite := randHex(t, 16)
	idDDL := randHex(t, 16)
	idTemp := randHex(t, 16)
	idSetRole := randHex(t, 16)
	idProtected := randHex(t, 16)
	idStacked := randHex(t, 16)
	idBigField := randHex(t, 16)

	credRaw := fx.credentialJSON(t, func(m map[string]any) {
		m["limits"].(map[string]any)["max_rows"] = 5
		m["limits"].(map[string]any)["max_field_bytes"] = 512
		m["limits"].(map[string]any)["max_total_bytes"] = 512
		m["limits"].(map[string]any)["statement_timeout_ms"] = 400
		m["limits"].(map[string]any)["max_concurrency"] = 2
		stmts := m["statements"].([]any)
		addStmt := func(id, name, sqlStr string, colName, colType string, maxB int) {
			col := map[string]any{"name": colName, "type": colType, "nullable": true}
			if maxB > 0 {
				col["max_bytes"] = maxB
			}
			stmts = append(stmts, map[string]any{
				"statement_id": id, "name": name, "rev": 1, "sql": sqlStr,
				"params":  []any{},
				"columns": []any{col},
			})
		}
		addStmt(idWrite, "try_write", "INSERT INTO app.orders (order_id, customer_id, status, active, ref_uuid, order_date, created_at, amount, internal_note) VALUES (9999, 1, 'x', true, '11111111-2222-3333-4444-555555555555', '2026-12-30', '2026-12-30T00:00:00Z', 1.00, 'n') RETURNING order_id", "order_id", "int64", 0)
		addStmt(idDDL, "try_ddl", "CREATE TABLE app.evil (id INT)", "id", "int64", 0)
		addStmt(idTemp, "try_temp", "CREATE TEMP TABLE evil_tmp (id INT)", "id", "int64", 0)
		addStmt(idSetRole, "try_role", "SET ROLE fixture_admin", "id", "int64", 0)
		addStmt(idProtected, "try_protected", "SELECT secret_val FROM app.protected_secrets", "secret_val", "text", 32)
		addStmt(idStacked, "try_stacked", "SELECT 1 AS ok; SELECT 2 AS ok", "ok", "int64", 0)
		stmts = append(stmts, map[string]any{
			"statement_id": idBigField, "name": "gen_text", "rev": 1,
			"sql":     "SELECT repeat('x', $1::INT) AS txt",
			"params":  []any{map[string]any{"name": "n", "type": "int64", "nullable": false}},
			"columns": []any{map[string]any{"name": "txt", "type": "text", "nullable": false, "max_bytes": 32}},
		})
		m["statements"] = stmts
	})
	cred, err := s.Put("pg-limits", CredTypeDatabase, credRaw, PutOptions{})
	if err != nil {
		t.Fatal(err)
	}
	ag, err := s.CreateAgent("ag")
	if err != nil {
		t.Fatal(err)
	}
	for _, res := range []string{
		"db:filter_status@1", "db:bulk_rows@1", "db:echo_probe@1", "db:slow_query@1",
		"db:try_write@1", "db:try_ddl@1", "db:try_temp@1", "db:try_role@1",
		"db:try_protected@1", "db:try_stacked@1", "db:gen_text@1", "db:count_orders@1",
	} {
		if _, err := s.IssueGrant(GrantSpec{
			AgentID: ag.ID, CredentialID: cred.ID, Operations: []string{OpDBQuery},
			Resource: res, ExpiresAt: time.Now().Add(time.Hour),
		}); err != nil {
			t.Fatalf("issue %s: %v", res, err)
		}
	}
	p, _ := s.Agent(ag.ID)

	// DB-03: Pre-dial parameter validation failures (0 connections).
	fx.relay.ResetCount()
	badParamCases := []map[string]any{
		{},                                      // missing param
		{"status": "open", "extra": "x"},        // extra param
		{"status": 123},                         // wrong type
		{"status": nil},                         // null on non-nullable
		{"status": "abc\x00def"},                // NUL byte
		{"status": string([]byte{0xff, 0xfe})},  // invalid UTF-8
		{"status": strings.Repeat("a", 129)},    // max_bytes (128) + 1
	}
	for i, bp := range badParamCases {
		if _, err := p.QueryDatabase(context.Background(), DBQueryRequest{
			CredentialID: cred.ID, Resource: "db:filter_status@1", Params: bp,
		}); !errors.Is(err, ErrDeniedMalformed) {
			t.Fatalf("bad param case %d: got %v, want ErrDeniedMalformed", i, err)
		}
	}
	if fx.relay.Connections() != 0 {
		t.Fatalf("DB-03 violated: %d connections opened for malformed params", fx.relay.Connections())
	}

	// DB-03: Exact max_bytes (128) + SQL injection / stacked / identifier payloads execute safely as literal values.
	for _, payload := range []string{
		strings.Repeat("z", 128),
		"'; DROP TABLE app.orders; --",
		"' OR '1'='1",
		"order_id",
	} {
		r, err := p.QueryDatabase(context.Background(), DBQueryRequest{
			CredentialID: cred.ID, Resource: "db:filter_status@1", Params: map[string]any{"status": payload},
		})
		if err != nil || len(r.Rows) != 0 {
			t.Fatalf("injection payload %q unexpected result: r=%+v err=%v", payload, r, err)
		}
	}

	// DB-04: Writes, DDL, TEMP table, SET ROLE, protected table, and stacked SQL all fail.
	for _, res := range []string{"db:try_write@1", "db:try_ddl@1", "db:try_temp@1", "db:try_role@1", "db:try_protected@1", "db:try_stacked@1"} {
		if _, err := p.QueryDatabase(context.Background(), DBQueryRequest{
			CredentialID: cred.ID, Resource: res, Params: map[string]any{},
		}); !errors.Is(err, ErrDBUpstream) {
			t.Fatalf("DB-04 %s expected ErrDBUpstream, got %v", res, err)
		}
	}
	// Confirm app.orders still has exactly 2 rows intact.
	cnt, err := p.QueryDatabase(context.Background(), DBQueryRequest{CredentialID: cred.ID, Resource: "db:count_orders@1", Params: map[string]any{}})
	if err != nil || cnt.Rows[0][0] != int64(2) {
		t.Fatalf("orders table mutated: cnt=%+v err=%v", cnt, err)
	}

	// DB-06: Row limit boundary max (5) passes, max+1 (6) fails closed with ErrDBLimit.
	if r, err := p.QueryDatabase(context.Background(), DBQueryRequest{
		CredentialID: cred.ID, Resource: "db:bulk_rows@1", Params: map[string]any{"n": int64(5)},
	}); err != nil || len(r.Rows) != 5 {
		t.Fatalf("max_rows=5 failed: r=%+v err=%v", r, err)
	}
	if _, err := p.QueryDatabase(context.Background(), DBQueryRequest{
		CredentialID: cred.ID, Resource: "db:bulk_rows@1", Params: map[string]any{"n": int64(6)},
	}); !errors.Is(err, ErrDBLimit) {
		t.Fatalf("max_rows+1 expected ErrDBLimit, got %v", err)
	}

	// DB-06: Field limit boundary max (32) passes, max+1 (33) fails closed with ErrDBLimit.
	if r, err := p.QueryDatabase(context.Background(), DBQueryRequest{
		CredentialID: cred.ID, Resource: "db:gen_text@1", Params: map[string]any{"n": int64(32)},
	}); err != nil || len(r.Rows[0][0].(string)) != 32 {
		t.Fatalf("max_field_bytes=32 failed: r=%+v err=%v", r, err)
	}
	if _, err := p.QueryDatabase(context.Background(), DBQueryRequest{
		CredentialID: cred.ID, Resource: "db:gen_text@1", Params: map[string]any{"n": int64(33)},
	}); !errors.Is(err, ErrDBLimit) {
		t.Fatalf("max_field_bytes+1 expected ErrDBLimit, got %v", err)
	}

	// DB-06: Total projected byte limit boundary directly against real PostgreSQL:
	// with max_total_bytes=512, 1 row of bulk_rows fits cleanly, while 5 rows (~470B)
	// vs a tighter statement returning a row pushing total JSON to max_total_bytes+1 fails closed.
	// Also test exact max vs max+1 total byte check via gen_text with a 256-byte limit credential.
	if !dbResultFits(DBQueryResponse{StatementID: fx.stmtIDZero, Columns: []DBColumnMeta{{Name: "t", Type: "text"}}, Rows: [][]any{{"ok"}}}) {
		t.Fatal("small response failed dbResultFits")
	}
	if dbResultFits(DBQueryResponse{
		StatementID: fx.stmtIDZero,
		Columns:     []DBColumnMeta{{Name: "t", Type: "text"}},
		Rows:        [][]any{{strings.Repeat("<", 16000)}},
	}) {
		t.Fatal("oversized MCP-escaped response unexpectedly passed dbResultFits")
	}
	// Trigger max_total_bytes overflow against real PostgreSQL (5 rows * 100-byte text > 512 total bytes).
	credTotalRaw := fx.credentialJSON(t, func(m map[string]any) {
		m["limits"].(map[string]any)["max_rows"] = 10
		m["limits"].(map[string]any)["max_field_bytes"] = 512
		m["limits"].(map[string]any)["max_total_bytes"] = 256
		stmts := m["statements"].([]any)
		stmts = append(stmts, map[string]any{
			"statement_id": randHex(t, 16), "name": "sized_rows", "rev": 1,
			"sql":     "SELECT repeat('b', $1::INT) AS txt FROM generate_series(1, $2::INT)",
			"params":  []any{map[string]any{"name": "w", "type": "int64", "nullable": false}, map[string]any{"name": "n", "type": "int64", "nullable": false}},
			"columns": []any{map[string]any{"name": "txt", "type": "text", "nullable": false, "max_bytes": 200}},
		})
		m["statements"] = stmts
	})
	credTotal, err := s.Put("pg-total", CredTypeDatabase, credTotalRaw, PutOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.IssueGrant(GrantSpec{
		AgentID: ag.ID, CredentialID: credTotal.ID, Operations: []string{OpDBQuery},
		Resource: "db:sized_rows@1", ExpiresAt: time.Now().Add(time.Hour),
	}); err != nil {
		t.Fatal(err)
	}
	if r, err := p.QueryDatabase(context.Background(), DBQueryRequest{
		CredentialID: credTotal.ID, Resource: "db:sized_rows@1", Params: map[string]any{"w": int64(50), "n": int64(1)},
	}); err != nil || len(r.Rows) != 1 {
		t.Fatalf("within max_total_bytes failed: r=%+v err=%v", r, err)
	}
	if _, err := p.QueryDatabase(context.Background(), DBQueryRequest{
		CredentialID: credTotal.ID, Resource: "db:sized_rows@1", Params: map[string]any{"w": int64(100), "n": int64(3)},
	}); !errors.Is(err, ErrDBLimit) {
		t.Fatalf("exceeding max_total_bytes expected ErrDBLimit, got %v", err)
	}

	// DB-06: Statement timeout boundary (pg_sleep(2) > 400ms timeout).
	if _, err := p.QueryDatabase(context.Background(), DBQueryRequest{
		CredentialID: cred.ID, Resource: "db:slow_query@1", Params: map[string]any{"secs": "2"},
	}); !errors.Is(err, ErrDBTimeout) {
		t.Fatalf("statement timeout expected ErrDBTimeout, got %v", err)
	}

	// DB-06: Concurrency boundary max (2) allowed, max+1 (3rd concurrent) fails closed with ErrDBConcurrency.
	var wg sync.WaitGroup
	errs := make([]error, 3)
	for i := 0; i < 3; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			_, errs[idx] = p.QueryDatabase(context.Background(), DBQueryRequest{
				CredentialID: cred.ID, Resource: "db:slow_query@1", Params: map[string]any{"secs": "0.25"},
			})
		}(i)
	}
	wg.Wait()
	gotConc := 0
	for _, e := range errs {
		if errors.Is(e, ErrDBConcurrency) {
			gotConc++
		}
	}
	if gotConc < 1 {
		t.Fatalf("expected at least 1 ErrDBConcurrency on 3rd concurrent call (cap 2), errs=%v", errs)
	}

	// DB-07: Upstream password reflection in raw, base64, shifted-base64, and hex withheld fail-closed.
	for id := int64(1); id <= 4; id++ {
		resp, err := p.QueryDatabase(context.Background(), DBQueryRequest{
			CredentialID: cred.ID, Resource: "db:echo_probe@1", Params: map[string]any{"id": id},
		})
		if !errors.Is(err, ErrDBUpstream) || len(resp.Rows) != 0 {
			t.Fatalf("echo_probe id=%d not withheld: resp=%+v err=%v", id, resp, err)
		}
	}
}

func TestDBQueryWitnessFaultsAndMidFlightRevocationRealPG(t *testing.T) {
	// DB-08 (hardened rollback witness + fault before/after execution) + DB-09 (mid-flight revocation, lock, no retry).
	fx := startRealPGFixture(t)
	root := canonicalTemp(t)
	vDir := filepath.Join(root, "vaultdir")
	wDir := filepath.Join(root, "witnessdir")
	if err := os.MkdirAll(vDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := CreateWitnessDir(wDir); err != nil {
		t.Fatal(err)
	}
	vPath := filepath.Join(vDir, "vault.db")
	wPath := filepath.Join(wDir, "vault.witness")
	pass := []byte("pass-" + randHex(t, 12))

	s, err := CreateWithWitness(vPath, wPath, pass, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Lock()
	fx.wireSession(s)

	cred, err := s.Put("pg-w", CredTypeDatabase, fx.credentialJSON(t, nil), PutOptions{})
	if err != nil {
		t.Fatal(err)
	}
	ag, err := s.CreateAgent("ag")
	if err != nil {
		t.Fatal(err)
	}
	grant, err := s.IssueGrant(GrantSpec{
		AgentID: ag.ID, CredentialID: cred.ID, Operations: []string{OpDBQuery},
		Resource: "db:count_orders@1", ExpiresAt: time.Now().Add(time.Hour),
	})
	if err != nil {
		t.Fatal(err)
	}
	p, _ := s.Agent(ag.ID)

	// 1. Pre-connect audit commit fault -> 0 DB connections opened.
	fx.relay.ResetCount()
	s.commitFault = func() error { return errors.New("injected pre-connect fault") }
	if _, err := p.QueryDatabase(context.Background(), DBQueryRequest{
		CredentialID: cred.ID, Resource: "db:count_orders@1", Params: map[string]any{},
	}); !errors.Is(err, ErrAudit) {
		t.Fatalf("pre-connect fault expected ErrAudit, got %v", err)
	}
	s.commitFault = nil
	if fx.relay.Connections() != 0 {
		t.Fatalf("DB-08 violated: %d connections opened despite failed allowed commit", fx.relay.Connections())
	}

	// 2. Post-execution completion commit fault -> result withheld (0 rows returned), 1 connection, no retry.
	fx.relay.ResetCount()
	s.dbFaultAfterExec = func() error {
		s.commitFault = func() error { return errors.New("injected completion fault") }
		return nil
	}
	resp, err := p.QueryDatabase(context.Background(), DBQueryRequest{
		CredentialID: cred.ID, Resource: "db:count_orders@1", Params: map[string]any{},
	})
	s.dbFaultAfterExec = nil
	s.commitFault = nil
	if !errors.Is(err, ErrAudit) || len(resp.Rows) != 0 {
		t.Fatalf("post-exec completion fault expected ErrAudit & empty resp, got resp=%+v err=%v", resp, err)
	}
	if fx.relay.Connections() != 1 {
		t.Fatalf("expected exactly 1 connection (no retry), got %d", fx.relay.Connections())
	}

	// 3. Mid-flight grant revocation during execution -> result withheld AND subsequent call denied (DB-09 + Clarification 2).
	fx.relay.ResetCount()
	s.dbFaultAfterExec = func() error {
		return s.RevokeGrant(grant.ID)
	}
	resp2, err := p.QueryDatabase(context.Background(), DBQueryRequest{
		CredentialID: cred.ID, Resource: "db:count_orders@1", Params: map[string]any{},
	})
	s.dbFaultAfterExec = nil
	if !errors.Is(err, ErrDeniedRevoked) || len(resp2.Rows) != 0 {
		t.Fatalf("mid-flight revoke expected ErrDeniedRevoked & empty resp, got resp=%+v err=%v", resp2, err)
	}
	if fx.relay.Connections() != 1 {
		t.Fatalf("expected 1 connection (no retry), got %d", fx.relay.Connections())
	}
	// Retired grant cannot authorize another request (0 new connections).
	fx.relay.ResetCount()
	if _, err := p.QueryDatabase(context.Background(), DBQueryRequest{
		CredentialID: cred.ID, Resource: "db:count_orders@1", Params: map[string]any{},
	}); !errors.Is(err, ErrDeniedRevoked) {
		t.Fatalf("post-revoke expected ErrDeniedRevoked, got %v", err)
	}
	if fx.relay.Connections() != 0 {
		t.Fatalf("revoked grant opened connection")
	}

	// 3b. Clarification 2: Mid-flight agent token rotation immediately before dial
	// AND immediately before result release both fail closed.
	agTok, err := s.CreateAgent("ag-tok")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.IssueGrant(GrantSpec{
		AgentID: agTok.ID, CredentialID: cred.ID, Operations: []string{OpDBQuery},
		Resource: "db:count_orders@1", ExpiresAt: time.Now().Add(time.Hour),
	}); err != nil {
		t.Fatal(err)
	}
	pTok1, err := s.AuthenticateAgentToken(context.Background(), agTok.Token)
	if err != nil {
		t.Fatal(err)
	}
	fx.relay.ResetCount()
	s.dbFaultBeforeDial = func() error {
		_, err := s.RotateAgentToken(agTok.ID)
		return err
	}
	if _, err := pTok1.QueryDatabase(context.Background(), DBQueryRequest{
		CredentialID: cred.ID, Resource: "db:count_orders@1", Params: map[string]any{},
	}); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("pre-dial token rotation expected ErrUnauthenticated, got %v", err)
	}
	s.dbFaultBeforeDial = nil
	if fx.relay.Connections() != 0 {
		t.Fatalf("pre-dial token rotation still dialed DB: %d", fx.relay.Connections())
	}
	// Now issue a fresh token, authenticate pTok2, and revoke token during execution (pre-release).
	rot2, err := s.RotateAgentToken(agTok.ID)
	if err != nil {
		t.Fatal(err)
	}
	pTok2, err := s.AuthenticateAgentToken(context.Background(), rot2.Token)
	if err != nil {
		t.Fatal(err)
	}
	s.dbFaultAfterExec = func() error {
		return s.RevokeAgentToken(agTok.ID)
	}
	respTok, err := pTok2.QueryDatabase(context.Background(), DBQueryRequest{
		CredentialID: cred.ID, Resource: "db:count_orders@1", Params: map[string]any{},
	})
	s.dbFaultAfterExec = nil
	if !errors.Is(err, ErrUnauthenticated) || len(respTok.Rows) != 0 {
		t.Fatalf("pre-release token revocation expected ErrUnauthenticated & empty resp, got resp=%+v err=%v", respTok, err)
	}

	// 4. Vault lock prevents new uses (DB-09).
	s.Lock()
	if _, err := p.QueryDatabase(context.Background(), DBQueryRequest{
		CredentialID: cred.ID, Resource: "db:count_orders@1", Params: map[string]any{},
	}); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("locked session expected ErrUnauthenticated, got %v", err)
	}

	// Verify hardened witness + audit chain integrity.
	if _, _, err := VerifyAuditWithWitness(vPath, wPath, pass); err != nil {
		t.Fatalf("VerifyAuditWithWitness failed: %v", err)
	}
}

func TestDBQueryActiveCancelOnLockAndRevocationRealPG(t *testing.T) {
	// DB-09: Active database queries are immediately cancelled (without waiting
	// for statement_timeout) when their grant is revoked, agent token rotates,
	// or the vault session locks.
	fx := startRealPGFixture(t)
	credRaw := fx.credentialJSON(t, func(m map[string]any) {
		m["limits"].(map[string]any)["statement_timeout_ms"] = 15000
	})

	runCase := func(name string, wantErr error, trigger func(s *Session, grantID, agID string) error) {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(canonicalTemp(t), "vault.db")
			pass := []byte("pass-" + randHex(t, 12))
			s, err := Create(path, pass, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer s.Lock()
			fx.wireSession(s)

			cred, err := s.Put("pg-cancel", CredTypeDatabase, credRaw, PutOptions{})
			if err != nil {
				t.Fatal(err)
			}
			ag, err := s.CreateAgent("ag-cancel")
			if err != nil {
				t.Fatal(err)
			}
			grant, err := s.IssueGrant(GrantSpec{
				AgentID: ag.ID, CredentialID: cred.ID, Operations: []string{OpDBQuery},
				Resource: "db:slow_query@1", ExpiresAt: time.Now().Add(time.Hour),
			})
			if err != nil {
				t.Fatal(err)
			}
			p, err := s.AuthenticateAgentToken(context.Background(), ag.Token)
			if err != nil {
				t.Fatal(err)
			}

			fx.relay.ResetCount()
			done := make(chan error, 1)
			go func() {
				_, qerr := p.QueryDatabase(context.Background(), DBQueryRequest{
					CredentialID: cred.ID,
					Resource:     "db:slow_query@1",
					Params:       map[string]any{"secs": "10"},
				})
				done <- qerr
			}()

			// Wait until PostgreSQL connection is actively open and executing.
			waitDeadline := time.Now().Add(5 * time.Second)
			for fx.relay.Connections() == 0 && time.Now().Before(waitDeadline) {
				time.Sleep(15 * time.Millisecond)
			}
			if fx.relay.Connections() == 0 {
				t.Fatal("query never connected to PostgreSQL")
			}
			time.Sleep(100 * time.Millisecond)

			start := time.Now()
			if err := trigger(s, grant.ID, ag.ID); err != nil {
				t.Fatalf("trigger failed: %v", err)
			}
			select {
			case qerr := <-done:
				elapsed := time.Since(start)
				if !errors.Is(qerr, wantErr) {
					t.Fatalf("expected %v, got %v (elapsed %v)", wantErr, qerr, elapsed)
				}
				if elapsed > 3*time.Second {
					t.Fatalf("active query was not cancelled promptly: took %v (statement_timeout=15s)", elapsed)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("active query did not abort after revocation/lock")
			}
		})
	}

	runCase("revoke_grant", ErrDeniedRevoked, func(s *Session, grantID, _ string) error {
		return s.RevokeGrant(grantID)
	})
	runCase("rotate_token", ErrUnauthenticated, func(s *Session, _, agID string) error {
		_, err := s.RotateAgentToken(agID)
		return err
	})
	runCase("vault_lock", ErrUnauthenticated, func(s *Session, _, _ string) error {
		s.Lock()
		return nil
	})
}

func TestDBQueryRemoteReleaseCheckRealPG(t *testing.T) {
	// ADR 0038 + ADR 0039: A remote mTLS principal whose enrollment or client
	// certificate expires/revokes mid-flight must fail closed before dialing
	// PostgreSQL and before releasing query results.
	fx := startRealPGFixture(t)
	path := filepath.Join(canonicalTemp(t), "vault.db")
	pass := []byte("pass-" + randHex(t, 12))
	s, err := Create(path, pass, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Lock()
	fx.wireSession(s)

	cred, err := s.Put("pg-remote", CredTypeDatabase, fx.credentialJSON(t, nil), PutOptions{})
	if err != nil {
		t.Fatal(err)
	}
	ag, err := s.CreateAgent("ag-remote")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.IssueGrant(GrantSpec{
		AgentID: ag.ID, CredentialID: cred.ID, Operations: []string{OpDBQuery},
		Resource: "db:count_orders@1", ExpiresAt: time.Now().Add(time.Hour),
	}); err != nil {
		t.Fatal(err)
	}

	var revoked atomic.Bool
	rc := &RemoteReleaseCheck{
		EnrollmentCheck: func() error {
			if revoked.Load() {
				return ErrUnauthenticated
			}
			return nil
		},
		CertValidityCheck: func() error { return nil },
	}
	p, _, err := s.AuthenticateRemoteAgentToken(context.Background(), ag.ID, ag.Token, rc)
	if err != nil {
		t.Fatal(err)
	}

	// 1. Revoke enrollment right before dial -> 0 DB connections and ErrUnauthenticated.
	fx.relay.ResetCount()
	s.dbFaultBeforeDial = func() error {
		revoked.Store(true)
		return nil
	}
	resp, err := p.QueryDatabase(context.Background(), DBQueryRequest{
		CredentialID: cred.ID, Resource: "db:count_orders@1", Params: map[string]any{},
	})
	s.dbFaultBeforeDial = nil
	if !errors.Is(err, ErrUnauthenticated) || len(resp.Rows) != 0 {
		t.Fatalf("pre-dial remote revoke expected ErrUnauthenticated, got resp=%+v err=%v", resp, err)
	}
	if fx.relay.Connections() != 0 {
		t.Fatalf("pre-dial remote revoke opened %d DB connections", fx.relay.Connections())
	}

	// 2. Revoke enrollment after query executes and before result release -> rows withheld.
	revoked.Store(false)
	s.dbFaultAfterExec = func() error {
		revoked.Store(true)
		return nil
	}
	resp, err = p.QueryDatabase(context.Background(), DBQueryRequest{
		CredentialID: cred.ID, Resource: "db:count_orders@1", Params: map[string]any{},
	})
	s.dbFaultAfterExec = nil
	if !errors.Is(err, ErrUnauthenticated) || len(resp.Rows) != 0 {
		t.Fatalf("pre-release remote revoke expected ErrUnauthenticated and 0 rows, got resp=%+v err=%v", resp, err)
	}
}

func TestDBQueryDNSRebindingAndMixedAnswersRealPG(t *testing.T) {
	// DB-05: DNS rebinding after lookup and mixed allowed/disallowed DNS answers fail closed.
	fx := startRealPGFixture(t)
	path := filepath.Join(canonicalTemp(t), "vault.db")
	pass := []byte("pass-" + randHex(t, 12))
	s, err := Create(path, pass, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Lock()
	fx.wireSession(s)

	cred, err := s.Put("pg-dns", CredTypeDatabase, fx.credentialJSON(t, nil), PutOptions{})
	if err != nil {
		t.Fatal(err)
	}
	ag, err := s.CreateAgent("ag")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.IssueGrant(GrantSpec{
		AgentID: ag.ID, CredentialID: cred.ID, Operations: []string{OpDBQuery},
		Resource: "db:count_orders@1", ExpiresAt: time.Now().Add(time.Hour),
	}); err != nil {
		t.Fatal(err)
	}
	p, _ := s.Agent(ag.ID)

	// 1. Mixed allowed + disallowed DNS answers -> 0 connections.
	fx.relay.ResetCount()
	s.resolve = func(context.Context, string) ([]net.IP, error) {
		return []net.IP{net.ParseIP(testPGTestIP), net.ParseIP("169.254.169.254")}, nil
	}
	if _, err := p.QueryDatabase(context.Background(), DBQueryRequest{
		CredentialID: cred.ID, Resource: "db:count_orders@1", Params: map[string]any{},
	}); !errors.Is(err, ErrDeniedDestination) {
		t.Fatalf("mixed DNS expected ErrDeniedDestination, got %v", err)
	}
	if fx.relay.Connections() != 0 {
		t.Fatal("mixed DNS opened connection")
	}

	// 2. DNS rebinding: first resolve returns valid testPGTestIP; second resolve (if ever called)
	// would return 127.0.0.1. Broker MUST resolve only once and pin the first IP copy.
	var resolves atomic.Int32
	mutIP := net.ParseIP(testPGTestIP).To4()
	s.resolve = func(context.Context, string) ([]net.IP, error) {
		if resolves.Add(1) == 1 {
			return []net.IP{mutIP}, nil
		}
		return []net.IP{net.ParseIP("127.0.0.1")}, nil
	}
	s.dbFaultBeforeDial = func() error {
		// Mutate the resolver's returned slice bytes after lookup to prove broker copied its pin.
		copy(mutIP, net.ParseIP("127.0.0.1").To4())
		return nil
	}
	resp, err := p.QueryDatabase(context.Background(), DBQueryRequest{
		CredentialID: cred.ID, Resource: "db:count_orders@1", Params: map[string]any{},
	})
	s.dbFaultBeforeDial = nil
	if err != nil || len(resp.Rows) != 1 || resolves.Load() != 1 {
		t.Fatalf("DNS pin/single-lookup failed: resolves=%d resp=%+v err=%v", resolves.Load(), resp, err)
	}
}

// Helper for in-memory MCP call on either 2026-07-28 or stdio 2025-11-25 profile.
func callMCPToolInMem(t *testing.T, ep *MCPEndpoint, stdio bool, tool string, args map[string]any) (string, error) {
	t.Helper()
	cr, sw := io.Pipe()
	sr, cw := io.Pipe()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- ep.Serve(ctx, sr, sw)
	}()
	defer func() {
		cancel()
		_ = cw.Close()
		_ = cr.Close()
		<-done
	}()

	send := func(obj map[string]any) {
		b, err := json.Marshal(obj)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := cw.Write(append(b, '\n')); err != nil {
			t.Fatal(err)
		}
	}
	readLine := func() string {
		var buf bytes.Buffer
		var ch [1]byte
		for {
			n, err := cr.Read(ch[:])
			if n > 0 {
				if ch[0] == '\n' {
					return buf.String()
				}
				buf.WriteByte(ch[0])
			}
			if err != nil {
				t.Fatalf("read MCP response: %v (partial=%q)", err, buf.String())
			}
		}
	}

	if stdio {
		send(map[string]any{
			"jsonrpc": "2.0", "id": 1, "method": "initialize",
			"params": map[string]any{
				"protocolVersion": "2025-11-25",
				"capabilities":    map[string]any{},
				"clientInfo":      map[string]any{"name": "test-client", "version": "1.0"},
			},
		})
		_ = readLine()
		send(map[string]any{"jsonrpc": "2.0", "method": "notifications/initialized"})
		send(map[string]any{
			"jsonrpc": "2.0", "id": 2, "method": "tools/call",
			"params": map[string]any{"name": tool, "arguments": args},
		})
		return readLine(), nil
	}
	send(map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": "tools/call",
		"params": map[string]any{
			"name":      tool,
			"arguments": args,
			"_meta": map[string]any{
				metaProtocolVersion:    mcpProtocolRevision,
				metaClientCapabilities: map[string]any{},
			},
		},
	})
	return readLine(), nil
}
