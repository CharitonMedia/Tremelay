//go:build linux

package browsercdp

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/CharitonMedia/Tremelay/internal/vault"
)

func TestWorkflowTransportContinuityRealChromium(t *testing.T) {
	bin := findPatchedChromium(t)
	const host = "login.trusted.example"
	pki := buildTestPKI(t, host)
	type connKey struct{}
	for _, tc := range []struct {
		name, closeAt   string
		tls12, wrongPin bool
		wantPass        bool
	}{
		{"same_TLS13_connection", "", false, false, true},
		{"same_TLS13_unpinned_CA_verified", "", false, false, true},
		{"reconnect_after_login_post", "/session", false, false, false},
		{"disconnect_after_prewire_gate", "after_gate", false, false, false},
		{"reconnect_before_password_post", "/signin", false, false, false},
		{"unverified_initial_certificate", "", false, true, false},
		{"TLS12_not_acceptable_for_strict_continuity", "", true, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cookie := string(makeSentinel(t))
			password := makeSentinel(t)
			var accepts, handshakes, dials, nav, posts, reads atomic.Int32
			var validRead atomic.Bool
			var observedMu sync.Mutex
			ids := map[string]int32{}
			var transportMu sync.Mutex
			var firstTransport net.Conn
			srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				observedMu.Lock()
				ids[r.URL.Path] = r.Context().Value(connKey{}).(int32)
				observedMu.Unlock()
				if r.TLS == nil || r.TLS.DidResume {
					t.Error("unexpected non-TLS or resumed fixture connection")
				}
				if r.URL.Path == tc.closeAt {
					w.Header().Set("Connection", "close")
				}
				w.Header().Set("Content-Type", "text/html")
				switch r.URL.Path {
				case "/signin":
					nav.Add(1)
					_, _ = io.WriteString(w, standardLoginHTML("/session", "POST", ""))
				case "/session":
					posts.Add(1)
					_ = r.ParseForm()
					if r.FormValue("pass") != string(password) {
						t.Error("synthetic password mismatch")
					}
					http.SetCookie(w, &http.Cookie{Name: "sid", Value: cookie, Path: "/", HttpOnly: true, Secure: true})
					_, _ = io.WriteString(w, `<html><div id="ok-banner">Welcome</div></html>`)
				case "/result":
					reads.Add(1)
					c, e := r.Cookie("sid")
					validRead.Store(e == nil && c.Value == cookie)
					_, _ = io.WriteString(w, `<html><div id="state">ready</div><div id="flag">true</div></html>`)
				default:
					http.NotFound(w, r)
				}
			}))
			srv.Config.ConnContext = func(ctx context.Context, c net.Conn) context.Context {
				id := accepts.Add(1)
				if id == 1 {
					transportMu.Lock()
					firstTransport = c
					transportMu.Unlock()
				}
				return context.WithValue(ctx, connKey{}, id)
			}
			version := uint16(tls.VersionTLS13)
			if tc.tls12 {
				version = tls.VersionTLS12
			}
			srv.TLS = &tls.Config{MinVersion: version, MaxVersion: version, SessionTicketsDisabled: false, GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
				n := handshakes.Add(1)
				if n > 1 {
					return &pki.altCert, nil
				}
				return &pki.leafCert, nil
			}}
			srv.StartTLS()
			t.Cleanup(srv.Close)
			runner, profRoot := newRealRunner(t, bin, pki.nssDBDir)
			workflow := workflowFixture(host)
			if tc.closeAt == "after_gate" {
				runner.TestBeforeReadHook = func() {
					transportMu.Lock()
					c := firstTransport
					transportMu.Unlock()
					if c != nil {
						_ = c.Close()
					}
				}
			}
			tpl := baseTemplate(host)
			tpl.TLSPinSHA256 = pki.leafSPKI
			if tc.name == "same_TLS13_unpinned_CA_verified" {
				tpl.TLSPinSHA256 = ""
			}
			if tc.wrongPin {
				tpl.TLSPinSHA256 = pki.altSPKI
			}
			dial := dialServer(srv)
			res, err := runner.RunRead(context.Background(), vault.BrowserRunRequest{Template: tpl, Workflow: &workflow, ApprovedHost: host, ApprovedPort: "443", PinnedIP: net.ParseIP("93.184.216.34"), Password: password, DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				dials.Add(1)
				return dial(ctx, network, addr)
			}}, func() error { return nil })
			t.Logf("fixture evidence: nav=%d post=%d read=%d dials=%d accepts=%d handshakes=%d sameConnectionIDs=%v result=%s errCode=%v", nav.Load(), posts.Load(), reads.Load(), dials.Load(), accepts.Load(), handshakes.Load(), ids, res.Outcome, err)
			if tc.wantPass {
				if err != nil || res.ReadFields["state"] != "ready" || res.ReadFields["flag"] != true || res.Outcome != vault.BrowserOutcomeSubmitted || nav.Load() != 1 || posts.Load() != 1 || reads.Load() != 1 || !validRead.Load() || dials.Load() != 1 || accepts.Load() != 1 || handshakes.Load() != 1 {
					t.Fatal("strict same-connection positive failed")
				}
				if ids["/signin"] != ids["/session"] || ids["/session"] != ids["/result"] {
					t.Fatal("connection identity mismatch")
				}
			} else {
				if err == nil || len(res.ReadFields) != 0 || reads.Load() != 0 {
					t.Fatal("unsafe workflow was not refused before read")
				}
				if tc.closeAt == "/signin" || tc.wrongPin || tc.tls12 {
					if posts.Load() != 0 {
						t.Fatal("unverified credential POST crossed wire")
					}
				}
				if dials.Load() != 1 || accepts.Load() != 1 || handshakes.Load() != 1 {
					t.Fatalf("alternate TLS connection reached upstream (%d/%d/%d)", dials.Load(), accepts.Load(), handshakes.Load())
				}
			}
			assertProfileRootEmpty(t, profRoot)
		})
	}
}

func TestWorkflowSealedTunnelRefusesPlaintextHandshake(t *testing.T) {
	p := &egressProxy{maxTotalBytes: 1 << 20}
	p.workflowSealed.Store(true)
	src, client := net.Pipe()
	dst, upstream := net.Pipe()
	defer src.Close()
	defer client.Close()
	defer dst.Close()
	defer upstream.Close()
	finished := make(chan struct{})
	go func() { p.copyWorkflowRecords(dst, src, true); close(finished) }()
	// A hypothetical fresh clear handshake on the already sealed TCP stream.
	_ = client.SetWriteDeadline(time.Now().Add(time.Second))
	_, err := client.Write([]byte{22, 3, 3, 0, 4, 1, 0, 0, 0})
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-finished:
	case <-time.After(time.Second):
		t.Fatal("new handshake did not terminate")
	}
	if p.denied.Load() != 1 {
		t.Fatal("plain handshake record did not trigger denial")
	}
	_ = upstream.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
	buf := make([]byte, 1)
	if n, _ := upstream.Read(buf); n != 0 {
		t.Fatal("plaintext handshake crossed sealed tunnel")
	}
}

func workflowFixture(host string) vault.BrowserWorkflow {
	return vault.BrowserWorkflow{
		ID: strings.Repeat("b", 32), Revision: 1,
		TemplateID: strings.Repeat("a", 32), TemplateRev: 1,
		ResultURL: "https://" + host + "/result",
		Fields: []vault.BrowserReadField{
			{Key: "state", ElementID: "state", Kind: "enum", Enum: []string{"ready", "pending"}},
			{Key: "flag", ElementID: "flag", Kind: "boolean"},
		},
	}
}

func TestWorkflowProjectionAndNavigationRealChromium(t *testing.T) {
	bin := findPatchedChromium(t)
	const host = "login.trusted.example"
	pki := buildTestPKI(t, host)
	const good = `<div id="state">ready</div><div id="flag">false</div><div id="notEnrolled">notReturned</div>`
	for _, tc := range []struct {
		name                    string
		loginStatus, readStatus int
		marker                  string
		html                    string
		wantPass                bool
		wantReads               int32
	}{
		{"typed_boolean_and_enum", 200, 200, "ok-banner", good, true, 1},
		{"login_204_without_marker", 204, 200, "", good, true, 1},
		{"login_204_with_required_marker", 204, 200, "ok-banner", good, false, 0},
		{"login_failed", 401, 200, "ok-banner", good, false, 0},
		{"login_failed_late_browser_icon", 401, 200, "ok-banner", good, false, 0},
		{"read_204_no_document", 200, 204, "ok-banner", "", false, 1},
		{"read_redirect", 200, 302, "ok-banner", "", false, 1},
		{"missing_field", 200, 200, "ok-banner", `<div id="state">ready</div>`, false, 1},
		{"duplicate_field", 200, 200, "ok-banner", good + `<div id="state">ready</div>`, false, 1},
		{"hidden_field", 200, 200, "ok-banner", `<div style="display:none"><div id="state">ready</div></div><div id="flag">false</div>`, false, 1},
		{"hidden_descendant", 200, 200, "ok-banner", `<div id="state"><span style="display:none">ready</span></div><div id="flag">false</div>`, false, 1},
		{"transparent_text", 200, 200, "ok-banner", `<div id="state" style="color:transparent">ready</div><div id="flag">false</div>`, false, 1},
		{"form_input", 200, 200, "ok-banner", `<input id="state" value="ready"><div id="flag">false</div>`, false, 1},
		{"wrong_boolean", 200, 200, "ok-banner", `<div id="state">ready</div><div id="flag">False</div>`, false, 1},
		{"enum_whitespace", 200, 200, "ok-banner", `<div id="state"> ready </div><div id="flag">false</div>`, false, 1},
		{"enum_case", 200, 200, "ok-banner", `<div id="state">Ready</div><div id="flag">false</div>`, false, 1},
		{"enum_nonascii", 200, 200, "ok-banner", `<div id="state">réady</div><div id="flag">false</div>`, false, 1},
		{"enum_oversized", 200, 200, "ok-banner", `<div id="state">` + strings.Repeat("a", 33) + `</div><div id="flag">false</div>`, false, 1},
		{"type_number", 200, 200, "ok-banner", `<div id="state">ready</div><div id="flag">1</div>`, false, 1},
		{"unexpected_navigation", 200, 200, "ok-banner", good + `<script>history.replaceState(null,"","/unexpected")</script>`, false, 1},
		{"background_request", 200, 200, "ok-banner", good + `<script>fetch("/forbidden")</script>`, false, 1},
		{"foreign_frame", 200, 200, "ok-banner", good + `<iframe src="/forbidden"></iframe>`, false, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var posts, reads, forbidden atomic.Int32
			srv := startFixtureServer(t, pki.leafCert, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "text/html")
				switch r.URL.Path {
				case "/signin":
					_, _ = io.WriteString(w, standardLoginHTML("/session", "POST", ""))
				case "/session":
					posts.Add(1)
					http.SetCookie(w, &http.Cookie{Name: "sid", Value: "fixture", Secure: true, HttpOnly: true, Path: "/"})
					w.WriteHeader(tc.loginStatus)
					if tc.loginStatus != 204 {
						if tc.name == "login_failed_late_browser_icon" {
							_, _ = io.WriteString(w, `<html><div id="ok-banner">Welcome</div><script>setTimeout(()=>{let l=document.createElement("link");l.rel="icon";l.href="/forbidden";document.head.append(l);},0)</script></html>`)
						} else {
							_, _ = io.WriteString(w, `<html><div id="ok-banner">Welcome</div></html>`)
						}
					}
				case "/result":
					reads.Add(1)
					if tc.readStatus == 302 {
						w.Header().Set("Location", "/forbidden")
					}
					w.WriteHeader(tc.readStatus)
					if tc.readStatus == 200 {
						_, _ = io.WriteString(w, "<html><body>"+tc.html+"</body></html>")
					}
				default:
					forbidden.Add(1)
					t.Errorf("unexpected synthetic route %s %s", r.Method, r.URL.EscapedPath())
					http.NotFound(w, r)
				}
			}))
			runner, prof := newRealRunner(t, bin, pki.nssDBDir)
			tpl := baseTemplate(host)
			tpl.SuccessElementID = tc.marker
			if tc.loginStatus == 204 {
				tpl.SuccessStatus = []int{204}
			}
			workflow := workflowFixture(host)
			res, err := runner.RunRead(context.Background(), vault.BrowserRunRequest{Template: tpl, Workflow: &workflow, ApprovedHost: host, ApprovedPort: "443", PinnedIP: net.ParseIP("93.184.216.34"), Password: makeSentinel(t), DialContext: dialServer(srv)}, func() error { return nil })
			if tc.wantPass {
				if err != nil || res.ReadFields["state"] != "ready" || res.ReadFields["flag"] != false || len(res.ReadFields) != 2 {
					t.Fatalf("typed projection invalid: %v", err)
				}
			} else if err == nil || len(res.ReadFields) != 0 {
				t.Fatal("invalid workflow returned output")
			}
			if posts.Load() != 1 || reads.Load() != tc.wantReads || forbidden.Load() != 0 {
				t.Fatalf("unexpected network effects post=%d read=%d forbidden=%d", posts.Load(), reads.Load(), forbidden.Load())
			}
			assertProfileRootEmpty(t, prof)
		})
	}
}

func TestWorkflowRevocationBeforeReadRealChromium(t *testing.T) {
	bin := findPatchedChromium(t)
	const host = "login.trusted.example"
	pki := buildTestPKI(t, host)
	var revoked atomic.Bool
	var reads atomic.Int32
	srv := startFixtureServer(t, pki.leafCert, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		switch r.URL.Path {
		case "/signin":
			_, _ = io.WriteString(w, standardLoginHTML("/session", "POST", ""))
		case "/session":
			_, _ = io.WriteString(w, `<html><div id="ok-banner">Welcome</div></html>`)
		case "/result":
			reads.Add(1)
			_, _ = io.WriteString(w, `<div id="state">ready</div><div id="flag">true</div>`)
		}
	}))
	runner, prof := newRealRunner(t, bin, pki.nssDBDir)
	runner.TestBeforeReadHook = func() { revoked.Store(true) }
	tpl, workflow := baseTemplate(host), workflowFixture(host)
	res, err := runner.RunRead(context.Background(), vault.BrowserRunRequest{Template: tpl, Workflow: &workflow, ApprovedHost: host, ApprovedPort: "443", PinnedIP: net.ParseIP("93.184.216.34"), Password: makeSentinel(t), DialContext: dialServer(srv)}, func() error {
		if revoked.Load() {
			return vault.ErrDeniedRevoked
		}
		return nil
	})
	if err == nil || len(res.ReadFields) != 0 || reads.Load() != 0 {
		t.Fatal("revoked workflow emitted result or sent GET")
	}
	assertProfileRootEmpty(t, prof)
}

func TestWorkflowRejectsResumptionOffers(t *testing.T) {
	makeHello := func(exts []byte) []byte {
		body := make([]byte, 34)
		body[0], body[1] = 3, 3 // legacy TLS1.2 ClientHello version
		body = append(body, 0, 0, 2, 0x13, 1, 1, 0)
		body = append(body, byte(len(exts)>>8), byte(len(exts)))
		body = append(body, exts...)
		n := len(body)
		return append([]byte{1, byte(n >> 16), byte(n >> 8), byte(n)}, body...)
	}
	if !workflowClientHelloNoPSK(makeHello([]byte{0, 43, 0, 0})) {
		t.Fatal("fresh well-framed offer rejected")
	}
	for _, exts := range [][]byte{{0, 41, 0, 0}, {0, 42, 0, 0}, {0, 43, 0, 5, 1}} {
		if workflowClientHelloNoPSK(makeHello(exts)) {
			t.Fatal("PSK, early-data, or malformed offer accepted")
		}
	}
}

func TestWorkflowProjectionEnvelopeStrict(t *testing.T) {
	schema := workflowFixture("login.trusted.example").Fields
	for _, raw := range []string{
		`{"state":"ready","flag":true,"flag":false}`,
		`{"state":"ready","flag":true,"extra":false}`,
		`{"state":"ready"}`,
		`{"state":"unexpected","flag":true}`,
		`{"state":"ready","flag":1}`,
		`{"state":"ready","flag":"true"}`,
		`{"state":"ready","flag":true}{}`,
	} {
		if result, err := decodeWorkflowProjection(raw, schema); err == nil || result != nil {
			t.Fatal("malformed projection accepted")
		}
	}
	if fields, err := decodeWorkflowProjection(`{"state":"ready","flag":false}`, schema); err != nil || fields["state"] != "ready" || fields["flag"] != false {
		t.Fatal("valid typed projection rejected")
	}
}

func TestWorkflowResponseAndAggregateLimitsRealChromium(t *testing.T) {
	bin := findPatchedChromium(t)
	const host = "login.trusted.example"
	pki := buildTestPKI(t, host)
	for _, tc := range []struct {
		name        string
		total       int64
		padding     int
		readPadding int
	}{
		{"read_response_limit", MaxTotalProxyBytes, 0, MaxSingleResponseBytes + 4096},
		{"aggregate_login_and_read_limit", 100 * 1024, 40 * 1024, 40 * 1024},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var post, read atomic.Int32
			srv := startFixtureServer(t, pki.leafCert, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "text/html")
				switch r.URL.Path {
				case "/signin":
					_, _ = io.WriteString(w, standardLoginHTML("/session", "POST", "<!--"+strings.Repeat("n", tc.padding)+"-->"))
				case "/session":
					post.Add(1)
					_, _ = io.WriteString(w, `<div id="ok-banner">Welcome</div><!--`+strings.Repeat("s", tc.padding)+"-->")
				case "/result":
					read.Add(1)
					w.WriteHeader(200)
					w.(http.Flusher).Flush() // no Content-Length; body counter must enforce limit
					_, _ = io.WriteString(w, `<div id="state">ready</div><div id="flag">true</div><!--`)
					chunk := strings.Repeat("r", 4096)
					for remaining := tc.readPadding; remaining > 0; remaining -= 4096 {
						n := remaining
						if n > 4096 {
							n = 4096
						}
						if _, err := io.WriteString(w, chunk[:n]); err != nil {
							return
						}
						w.(http.Flusher).Flush()
					}
					_, _ = io.WriteString(w, "-->")
				}
			}))
			runner, prof := newRealRunner(t, bin, pki.nssDBDir)
			runner.MaxTotalProxyBytes = tc.total
			tpl, workflow := baseTemplate(host), workflowFixture(host)
			res, err := runner.RunRead(context.Background(), vault.BrowserRunRequest{Template: tpl, Workflow: &workflow, ApprovedHost: host, ApprovedPort: "443", PinnedIP: net.ParseIP("93.184.216.34"), Password: makeSentinel(t), DialContext: dialServer(srv)}, func() error { return nil })
			if err == nil || len(res.ReadFields) != 0 || post.Load() != 1 || read.Load() != 1 {
				t.Fatalf("limit not enforced after exact login/read: post=%d read=%d err=%v", post.Load(), read.Load(), err)
			}
			assertProfileRootEmpty(t, prof)
		})
	}
}

func TestWorkflowReadTimeoutAndCancellationRealChromium(t *testing.T) {
	bin := findPatchedChromium(t)
	const host = "login.trusted.example"
	pki := buildTestPKI(t, host)
	for _, tc := range []struct {
		name       string
		cancelRead bool
	}{{"read_timeout", false}, {"cancel_during_read", true}} {
		t.Run(tc.name, func(t *testing.T) {
			var posts, reads atomic.Int32
			readStarted := make(chan struct{})
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			srv := startFixtureServer(t, pki.leafCert, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "text/html")
				switch r.URL.Path {
				case "/signin":
					_, _ = io.WriteString(w, standardLoginHTML("/session", "POST", ""))
				case "/session":
					posts.Add(1)
					_, _ = io.WriteString(w, `<div id="ok-banner">Welcome</div>`)
				case "/result":
					if reads.Add(1) == 1 {
						close(readStarted)
					}
					w.WriteHeader(200)
					w.(http.Flusher).Flush()
					_, _ = io.WriteString(w, `<div id="state">ready</div>`)
					w.(http.Flusher).Flush()
					select {
					case <-r.Context().Done():
					case <-time.After(15 * time.Second):
					}
				}
			}))
			if tc.cancelRead {
				go func() {
					select {
					case <-readStarted:
						cancel()
					case <-ctx.Done():
					}
				}()
			}
			runner, prof := newRealRunner(t, bin, pki.nssDBDir)
			tpl, wf := baseTemplate(host), workflowFixture(host)
			runner.NavTimeout = 3 * time.Second
			res, err := runner.RunRead(ctx, vault.BrowserRunRequest{Template: tpl, Workflow: &wf, ApprovedHost: host, ApprovedPort: "443", PinnedIP: net.ParseIP("93.184.216.34"), Password: makeSentinel(t), DialContext: dialServer(srv)}, func() error { return nil })
			if err == nil || len(res.ReadFields) != 0 || posts.Load() != 1 || reads.Load() != 1 {
				t.Fatalf("incomplete read not denied exactly once: post=%d read=%d err=%v", posts.Load(), reads.Load(), err)
			}
			assertProfileRootEmpty(t, prof)
		})
	}
}

func TestWorkflowCleanupFailureWithholdsResultAndPreservesRecovery(t *testing.T) {
	bin := findPatchedChromium(t)
	const host = "login.trusted.example"
	pki := buildTestPKI(t, host)
	var posts, reads atomic.Int32
	srv := startFixtureServer(t, pki.leafCert, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		switch r.URL.Path {
		case "/signin":
			_, _ = io.WriteString(w, standardLoginHTML("/session", "POST", ""))
		case "/session":
			posts.Add(1)
			_, _ = io.WriteString(w, `<div id="ok-banner">Welcome</div>`)
		case "/result":
			reads.Add(1)
			_, _ = io.WriteString(w, `<div id="state">ready</div><div id="flag">true</div>`)
		}
	}))
	runner, prof := newRealRunner(t, bin, pki.nssDBDir)
	var blocked, runDir string
	t.Cleanup(func() {
		if blocked != "" {
			_ = os.Chmod(blocked, 0700)
		}
	})
	runner.TestBeforeCleanupHook = func(profile string) {
		runDir = profile
		blocked = filepath.Join(profile, "cleanup-denied")
		if err := os.Mkdir(blocked, 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(blocked, "fixture"), []byte("synthetic"), 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(blocked, 0500); err != nil {
			t.Fatal(err)
		}
	}
	tpl, wf := baseTemplate(host), workflowFixture(host)
	invoke := func() (vault.BrowserRunResult, error) {
		return runner.RunRead(context.Background(), vault.BrowserRunRequest{Template: tpl, Workflow: &wf, ApprovedHost: host, ApprovedPort: "443", PinnedIP: net.ParseIP("93.184.216.34"), Password: makeSentinel(t), DialContext: dialServer(srv)}, func() error { return nil })
	}
	res, err := invoke()
	if err == nil || len(res.ReadFields) != 0 || posts.Load() != 1 || reads.Load() != 1 {
		t.Fatal("cleanup failure released result or unexpected network effects")
	}
	if _, err := os.Stat(runDir + ".meta"); err != nil {
		t.Fatal("failed cleanup lost recovery manifest")
	}
	runner.TestBeforeCleanupHook = nil
	res, err = invoke()
	if err == nil || len(res.ReadFields) != 0 || posts.Load() != 1 || reads.Load() != 1 {
		t.Fatal("blocked orphan recovery admitted another workflow")
	}
	if _, err := os.Stat(runDir + ".meta"); err != nil {
		t.Fatal("failed orphan recovery lost manifest")
	}
	if err := os.Chmod(blocked, 0700); err != nil {
		t.Fatal(err)
	}
	res, err = invoke()
	if err != nil || res.ReadFields["state"] != "ready" || posts.Load() != 2 || reads.Load() != 2 {
		t.Fatalf("workflow failed after recoverable fault cleared: %v", err)
	}
	assertProfileRootEmpty(t, prof)
}

func TestWorkflowStaleLoginMarkerAndProjectionIdentityRealChromium(t *testing.T) {
	bin := findPatchedChromium(t)
	const host = "login.trusted.example"
	pki := buildTestPKI(t, host)
	for _, tc := range []string{"stale_login_page_success_marker", "mismatched_loader", "mutated_and_restored_during_projection", "document_replaced_during_projection"} {
		t.Run(tc, func(t *testing.T) {
			var posts, reads atomic.Int32
			srv := startFixtureServer(t, pki.leafCert, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "text/html")
				switch r.URL.Path {
				case "/signin":
					_, _ = io.WriteString(w, standardLoginHTML("/session", "POST", `<div id="ok-banner">stale marker</div>`))
				case "/session":
					posts.Add(1)
					if tc == "stale_login_page_success_marker" {
						_, _ = io.WriteString(w, "<div>No current marker</div>")
					} else {
						_, _ = io.WriteString(w, `<div id="ok-banner">Welcome</div>`)
					}
				case "/result":
					reads.Add(1)
					_, _ = io.WriteString(w, `<html><body><div id="state">ready</div><div id="flag">true</div></body></html>`)
				}
			}))
			runner, prof := newRealRunner(t, bin, pki.nssDBDir)
			tpl, wf := baseTemplate(host), workflowFixture(host)
			var hookCalled atomic.Bool
			if tc != "stale_login_page_success_marker" {
				runner.TestBeforeProjectionConfirm = func(cdp *cdpPipeClient, sid string) {
					hookCalled.Store(true)
					ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
					defer cancel()
					if tc == "mismatched_loader" {
						var tree struct {
							FrameTree struct {
								Frame struct {
									ID       string
									LoaderID string
								}
							}
						}
						if err := cdp.call(ctx, sid, "Page.getFrameTree", nil, &tree); err != nil || tree.FrameTree.Frame.LoaderID == "" {
							t.Error("missing real fixture loader")
							return
						}
						if _, err := extractWorkflowFields(ctx, cdp, sid, tree.FrameTree.Frame.ID, tree.FrameTree.Frame.LoaderID+"-mismatch", wf, nil); err == nil {
							t.Error("mismatched loader accepted")
						}
						return
					}
					expr := `document.getElementById("state").textContent="pending";document.getElementById("state").textContent="ready";true`
					if tc == "document_replaced_during_projection" {
						expr = `document.open();document.write('<div id="state">ready</div><div id="flag">true</div>');document.close();true`
					}
					if err := cdp.call(ctx, sid, "Runtime.evaluate", map[string]any{"expression": expr, "returnByValue": true}, nil); err != nil {
						t.Errorf("fixture mutation failed: %v", err)
					}
				}
			}
			res, err := runner.RunRead(context.Background(), vault.BrowserRunRequest{Template: tpl, Workflow: &wf, ApprovedHost: host, ApprovedPort: "443", PinnedIP: net.ParseIP("93.184.216.34"), Password: makeSentinel(t), DialContext: dialServer(srv)}, func() error { return nil })
			if posts.Load() != 1 {
				t.Fatal("unexpected POST count")
			}
			if tc == "stale_login_page_success_marker" {
				if err == nil || len(res.ReadFields) != 0 || reads.Load() != 0 {
					t.Fatal("stale login marker authorized read")
				}
			} else {
				if !hookCalled.Load() || reads.Load() != 1 {
					t.Fatal("fixture did not reach projection check")
				}
				if tc == "mismatched_loader" {
					if err != nil || res.ReadFields["state"] != "ready" {
						t.Fatalf("actual loader failed: %v", err)
					}
				} else if err == nil || len(res.ReadFields) != 0 {
					t.Fatal("changed document released projection")
				}
			}
			assertProfileRootEmpty(t, prof)
		})
	}
}
