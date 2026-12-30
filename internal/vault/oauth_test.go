package vault

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const (
	oauthTestTokenHost = "auth.example"
	oauthTestTokenURL  = "https://auth.example/oauth/token"
	oauthTestAPIHost   = "api.example"
	oauthTestAPIOrigin = "https://api.example"
	oauthTestAPIPrefix = "/v1/projects/alpha"
)

type oauthTestEnv struct {
	t            *testing.T
	s            *Session
	path         string
	pass         []byte
	logs         *bytes.Buffer
	principal    *AgentPrincipal
	agentID      string
	credID       string
	grant        Grant
	now          time.Time
	nowMu        sync.Mutex
	refreshToken string
	clientID     string
	clientSecret string
	clientAuth   string
	scope        string

	tokenServer *httptest.Server
	apiServer   *httptest.Server

	tokenMu      sync.Mutex
	tokenHandler func(http.ResponseWriter, *http.Request)
	tokenCalls   atomic.Int32
	lastTokenReq *http.Request
	lastTokenRaw string

	apiMu      sync.Mutex
	apiHandler func(http.ResponseWriter, *http.Request)
	apiCalls   atomic.Int32
	lastAPIReq *http.Request
	lastAPIBdy string

	resolveMu sync.Mutex
	resolveFn func(context.Context, string) ([]net.IP, error)
}

func makeOAuthSecretJSON(t *testing.T, cred oauthCredential) []byte {
	t.Helper()
	b, err := json.Marshal(cred)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func newOAuthTestEnv(t *testing.T, clientAuth, scope string, methods ...string) *oauthTestEnv {
	t.Helper()
	e := &oauthTestEnv{
		t:            t,
		logs:         &bytes.Buffer{},
		now:          time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC),
		refreshToken: "Rt" + randHex(t, 20) + `/\"&=`,
		clientID:     "client-" + randHex(t, 6),
		clientAuth:   clientAuth,
		scope:        scope,
	}
	if clientAuth != oauthAuthNone {
		e.clientSecret = "Cs" + randHex(t, 18) + `/\"&=`
	}
	e.path, e.pass, e.s = mustCreate(t, log.New(e.logs, "", 0))
	e.s.clock = func() time.Time {
		e.nowMu.Lock()
		defer e.nowMu.Unlock()
		return e.now
	}

	rawCred := makeOAuthSecretJSON(t, oauthCredential{
		TokenURL:     oauthTestTokenURL,
		ClientID:     e.clientID,
		ClientSecret: e.clientSecret,
		ClientAuth:   e.clientAuth,
		RefreshToken: e.refreshToken,
		Scope:        e.scope,
	})
	cred, err := e.s.Put("synth-oauth", CredTypeOAuth, rawCred, PutOptions{})
	if err != nil {
		t.Fatal(err)
	}
	e.credID = cred.ID
	agent, err := e.s.CreateAgent("oauth-worker")
	if err != nil {
		t.Fatal(err)
	}
	e.agentID = agent.ID
	if e.principal, err = e.s.Agent(agent.ID); err != nil {
		t.Fatal(err)
	}
	if len(methods) == 0 {
		methods = []string{http.MethodGet, http.MethodPost}
	}
	e.grant, err = e.s.IssueGrant(GrantSpec{
		AgentID:      agent.ID,
		CredentialID: cred.ID,
		Operations:   []string{OpOAuthBroker},
		Resource:     oauthTestAPIOrigin + oauthTestAPIPrefix,
		ExpiresAt:    time.Now().UTC().Add(2 * time.Hour),
		HTTPMethods:  methods,
	})
	if err != nil {
		t.Fatal(err)
	}

	e.tokenHandler = func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"access_token":"AtDefault`+randHex(t, 12)+`","token_type":"Bearer","expires_in":3600}`)
	}
	e.apiHandler = func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"ok":true}`)
	}

	e.tokenServer = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		e.tokenCalls.Add(1)
		e.tokenMu.Lock()
		e.lastTokenReq = r.Clone(context.Background())
		e.lastTokenRaw = string(body)
		h := e.tokenHandler
		e.tokenMu.Unlock()
		h(w, r)
	}))
	t.Cleanup(e.tokenServer.Close)

	e.apiServer = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		e.apiCalls.Add(1)
		e.apiMu.Lock()
		e.lastAPIReq = r.Clone(context.Background())
		e.lastAPIBdy = string(body)
		h := e.apiHandler
		e.apiMu.Unlock()
		h(w, r)
	}))
	t.Cleanup(e.apiServer.Close)

	tokenURLParsed, err := url.Parse(e.tokenServer.URL)
	if err != nil {
		t.Fatal(err)
	}
	apiURLParsed, err := url.Parse(e.apiServer.URL)
	if err != nil {
		t.Fatal(err)
	}

	e.resolveFn = func(_ context.Context, host string) ([]net.IP, error) {
		switch host {
		case oauthTestTokenHost:
			return []net.IP{net.ParseIP("1.1.1.1")}, nil
		case oauthTestAPIHost:
			return []net.IP{net.ParseIP("8.8.8.8")}, nil
		default:
			return nil, errors.New("unexpected destination")
		}
	}
	e.s.resolve = func(ctx context.Context, host string) ([]net.IP, error) {
		e.resolveMu.Lock()
		fn := e.resolveFn
		e.resolveMu.Unlock()
		return fn(ctx, host)
	}

	tokenClient := e.tokenServer.Client()
	tokenClient.Timeout = brokerTimeout
	tokenClient.CheckRedirect = refuseRedirect
	t.Cleanup(tokenClient.CloseIdleConnections)

	apiClient := e.apiServer.Client()
	apiClient.Timeout = brokerTimeout
	apiClient.CheckRedirect = refuseRedirect
	t.Cleanup(apiClient.CloseIdleConnections)

	e.s.httpDo = func(req *http.Request) (*http.Response, error) {
		out := req.Clone(req.Context())
		switch req.URL.Hostname() {
		case oauthTestTokenHost:
			out.URL.Scheme, out.URL.Host, out.Host = tokenURLParsed.Scheme, tokenURLParsed.Host, tokenURLParsed.Host
			return tokenClient.Do(out)
		case oauthTestAPIHost:
			out.URL.Scheme, out.URL.Host, out.Host = apiURLParsed.Scheme, apiURLParsed.Host, apiURLParsed.Host
			return apiClient.Do(out)
		default:
			return nil, errDestination
		}
	}
	return e
}

func (e *oauthTestEnv) advance(d time.Duration) {
	e.nowMu.Lock()
	e.now = e.now.Add(d)
	e.nowMu.Unlock()
}

func (e *oauthTestEnv) req(method, path string) HTTPRequest {
	return HTTPRequest{
		CredentialID: e.credID,
		Origin:       oauthTestAPIOrigin,
		Method:       method,
		Path:         path,
	}
}

func (e *oauthTestEnv) assertNoLeak(t *testing.T, secrets [][]byte, outputs ...string) {
	t.Helper()
	rows := append([]auditEvent(nil), e.s.audit...)
	if err := verifyChain(rows); err != nil {
		t.Fatalf("verifyChain: %v", err)
	}
	if _, err := VerifyAudit(e.path, e.pass); err != nil {
		t.Fatalf("VerifyAudit: %v", err)
	}
	db, err := os.ReadFile(e.path)
	if err != nil {
		t.Fatal(err)
	}
	surfaces := append(outputs, string(db), e.logs.String(), string(mustJSON(t, rows)), strings.Join(os.Environ(), "\n"))
	for _, row := range rows {
		surfaces = append(surfaces, row.Result+row.Operation+row.GrantID+row.CredID+row.CredType+row.Reasons)
	}
	for _, sec := range secrets {
		if len(sec) == 0 {
			continue
		}
		forms := secretForms(sec)
		for _, surface := range surfaces {
			if containsForm(surface, forms) {
				t.Fatalf("secret-derived bytes leaked into agent-visible or plaintext surface")
			}
		}
	}
}

func TestOAuthCredentialParsing(t *testing.T) {
	validCases := []struct {
		name     string
		raw      string
		wantAuth string
	}{
		{"default-basic", `{"token_url":"https://auth.example/oauth/token","client_id":"cid","client_secret":"csec","refresh_token":"rt_1"}`, oauthAuthBasic},
		{"explicit-basic", `{"token_url":"https://auth.example:8443/oauth/token/","client_id":"cid 1","client_secret":"csec","client_auth":"basic","refresh_token":"rt_1","scope":"read write"}`, oauthAuthBasic},
		{"explicit-post", `{"token_url":"https://auth.example/token","client_id":"cid","client_secret":"csec","client_auth":"post","refresh_token":"rt_1"}`, oauthAuthPost},
		{"default-none", `{"token_url":"https://auth.example/token","client_id":"cid","refresh_token":"rt_1"}`, oauthAuthNone},
		{"explicit-none", `{"token_url":"https://auth.example/token","client_id":"cid","client_auth":"none","refresh_token":"rt_1"}`, oauthAuthNone},
	}
	for _, tc := range validCases {
		t.Run("valid/"+tc.name, func(t *testing.T) {
			cred, err := parseOAuthCredential([]byte(tc.raw))
			if err != nil {
				t.Fatalf("parseOAuthCredential: %v", err)
			}
			if got := cred.resolvedClientAuth(); got != tc.wantAuth {
				t.Fatalf("resolvedClientAuth = %q, want %q", got, tc.wantAuth)
			}
		})
	}

	invalidCases := []struct {
		name string
		raw  string
	}{
		{"empty", ``},
		{"oversized", `{"token_url":"https://auth.example/t","client_id":"c","refresh_token":"` + strings.Repeat("a", maxOAuthCredBytes) + `"}`},
		{"not-json", `not json`},
		{"trailing", `{"token_url":"https://auth.example/t","client_id":"c","refresh_token":"r"} {}`},
		{"unknown-field", `{"token_url":"https://auth.example/t","client_id":"c","refresh_token":"r","extra":"x"}`},
		{"duplicate-token-url", `{"token_url":"https://auth.example/t","token_url":"https://evil.example/t","client_id":"c","refresh_token":"r"}`},
		{"case-folded-token-url", `{"token_url":"https://auth.example/t","TOKEN_URL":"https://evil.example/t","client_id":"c","refresh_token":"r"}`},
		{"null-client-secret", `{"token_url":"https://auth.example/t","client_id":"c","client_secret":null,"refresh_token":"r"}`},
		{"duplicate-refresh", `{"token_url":"https://auth.example/t","client_id":"c","refresh_token":"r1","refresh_token":"r2"}`},
		{"http-scheme", `{"token_url":"http://auth.example/t","client_id":"c","refresh_token":"r"}`},
		{"ip-loopback", `{"token_url":"https://127.0.0.1/t","client_id":"c","refresh_token":"r"}`},
		{"ip-public", `{"token_url":"https://1.1.1.1/t","client_id":"c","refresh_token":"r"}`},
		{"obfuscated-ip", `{"token_url":"https://2130706433/t","client_id":"c","refresh_token":"r"}`},
		{"localhost", `{"token_url":"https://localhost/t","client_id":"c","refresh_token":"r"}`},
		{"internal", `{"token_url":"https://auth.internal/t","client_id":"c","refresh_token":"r"}`},
		{"explicit-443", `{"token_url":"https://auth.example:443/t","client_id":"c","refresh_token":"r"}`},
		{"userinfo", `{"token_url":"https://u:p@auth.example/t","client_id":"c","refresh_token":"r"}`},
		{"query", `{"token_url":"https://auth.example/t?a=1","client_id":"c","refresh_token":"r"}`},
		{"fragment", `{"token_url":"https://auth.example/t#frag","client_id":"c","refresh_token":"r"}`},
		{"percent", `{"token_url":"https://auth.example/%74","client_id":"c","refresh_token":"r"}`},
		{"dotdot", `{"token_url":"https://auth.example/../t","client_id":"c","refresh_token":"r"}`},
		{"no-path", `{"token_url":"https://auth.example","client_id":"c","refresh_token":"r"}`},
		{"empty-client-id", `{"token_url":"https://auth.example/t","client_id":"","refresh_token":"r"}`},
		{"leading-space-client-id", `{"token_url":"https://auth.example/t","client_id":" cid","refresh_token":"r"}`},
		{"basic-no-secret", `{"token_url":"https://auth.example/t","client_id":"c","client_auth":"basic","refresh_token":"r"}`},
		{"post-no-secret", `{"token_url":"https://auth.example/t","client_id":"c","client_auth":"post","refresh_token":"r"}`},
		{"none-with-secret", `{"token_url":"https://auth.example/t","client_id":"c","client_secret":"s","client_auth":"none","refresh_token":"r"}`},
		{"unknown-auth", `{"token_url":"https://auth.example/t","client_id":"c","client_secret":"s","client_auth":"jwt","refresh_token":"r"}`},
		{"empty-refresh", `{"token_url":"https://auth.example/t","client_id":"c","refresh_token":""}`},
		{"crlf-refresh", `{"token_url":"https://auth.example/t","client_id":"c","refresh_token":"r\r\n"}`},
		{"space-refresh", `{"token_url":"https://auth.example/t","client_id":"c","refresh_token":"r 1"}`},
		{"double-space-scope", `{"token_url":"https://auth.example/t","client_id":"c","refresh_token":"r","scope":"a  b"}`},
		{"leading-space-scope", `{"token_url":"https://auth.example/t","client_id":"c","refresh_token":"r","scope":" a"}`},
	}
	for _, tc := range invalidCases {
		t.Run("invalid/"+tc.name, func(t *testing.T) {
			if _, err := parseOAuthCredential([]byte(tc.raw)); !errors.Is(err, ErrInvalid) {
				t.Fatalf("parseOAuthCredential(%s) = %v, want ErrInvalid", tc.name, err)
			}
		})
	}
}

func TestOAuthGrantValidationAndDocumentIntegrity(t *testing.T) {
	path, pass, s := mustCreate(t, nil)
	defer s.Lock()

	validJSON := makeOAuthSecretJSON(t, oauthCredential{
		TokenURL:     oauthTestTokenURL,
		ClientID:     "cid",
		ClientSecret: "csec",
		RefreshToken: "rt_" + randHex(t, 12),
	})
	oauthCred, err := s.Put("valid-oauth", CredTypeOAuth, validJSON, PutOptions{})
	if err != nil {
		t.Fatal(err)
	}
	badOAuthCred, err := s.Put("bad-oauth", CredTypeOAuth, []byte("not-oauth-json"), PutOptions{})
	if err != nil {
		t.Fatal(err)
	}
	apiCred, err := s.Put("api", "api_key", []byte("sk_"+randHex(t, 12)), PutOptions{})
	if err != nil {
		t.Fatal(err)
	}
	agent, err := s.CreateAgent("a1")
	if err != nil {
		t.Fatal(err)
	}
	exp := time.Now().UTC().Add(time.Hour)
	res := oauthTestAPIOrigin + oauthTestAPIPrefix

	badSpecs := []struct {
		name string
		spec GrantSpec
	}{
		{"class-grant", GrantSpec{AgentID: agent.ID, CredentialClass: CredTypeOAuth, Operations: []string{OpOAuthBroker}, Resource: res, ExpiresAt: exp, HTTPMethods: []string{"GET"}}},
		{"combined-ops", GrantSpec{AgentID: agent.ID, CredentialID: oauthCred.ID, Operations: []string{OpHTTPBroker, OpOAuthBroker}, Resource: res, ExpiresAt: exp, HTTPMethods: []string{"GET"}}},
		{"non-oauth-cred", GrantSpec{AgentID: agent.ID, CredentialID: apiCred.ID, Operations: []string{OpOAuthBroker}, Resource: res, ExpiresAt: exp, HTTPMethods: []string{"GET"}}},
		{"bad-oauth-secret", GrantSpec{AgentID: agent.ID, CredentialID: badOAuthCred.ID, Operations: []string{OpOAuthBroker}, Resource: res, ExpiresAt: exp, HTTPMethods: []string{"GET"}}},
		{"inject-header", GrantSpec{AgentID: agent.ID, CredentialID: oauthCred.ID, Operations: []string{OpOAuthBroker}, Resource: res, ExpiresAt: exp, HTTPMethods: []string{"GET"}, HTTPInject: InjectHeader, HTTPInjectName: "X-Token"}},
		{"inject-query", GrantSpec{AgentID: agent.ID, CredentialID: oauthCred.ID, Operations: []string{OpOAuthBroker}, Resource: res, ExpiresAt: exp, HTTPMethods: []string{"GET"}, HTTPInject: InjectQuery, HTTPInjectName: "tok"}},
		{"inject-basic", GrantSpec{AgentID: agent.ID, CredentialID: oauthCred.ID, Operations: []string{OpOAuthBroker}, Resource: res, ExpiresAt: exp, HTTPMethods: []string{"GET"}, HTTPInject: InjectBasic, HTTPInjectName: "u"}},
		{"inject-name-with-bearer", GrantSpec{AgentID: agent.ID, CredentialID: oauthCred.ID, Operations: []string{OpOAuthBroker}, Resource: res, ExpiresAt: exp, HTTPMethods: []string{"GET"}, HTTPInject: InjectBearer, HTTPInjectName: "X-Foo"}},
		{"no-methods", GrantSpec{AgentID: agent.ID, CredentialID: oauthCred.ID, Operations: []string{OpOAuthBroker}, Resource: res, ExpiresAt: exp}},
		{"http-resource", GrantSpec{AgentID: agent.ID, CredentialID: oauthCred.ID, Operations: []string{OpOAuthBroker}, Resource: "http://api.example/v1", ExpiresAt: exp, HTTPMethods: []string{"GET"}}},
		{"private-resource", GrantSpec{AgentID: agent.ID, CredentialID: oauthCred.ID, Operations: []string{OpOAuthBroker}, Resource: "https://localhost/v1", ExpiresAt: exp, HTTPMethods: []string{"GET"}}},
		{"ssh-fields", GrantSpec{AgentID: agent.ID, CredentialID: oauthCred.ID, Operations: []string{OpOAuthBroker}, Resource: res, ExpiresAt: exp, HTTPMethods: []string{"GET"}, SSHUsername: "git"}},
	}
	for _, tc := range badSpecs {
		if _, err := s.IssueGrant(tc.spec); !errors.Is(err, ErrInvalid) {
			t.Fatalf("%s: got %v, want ErrInvalid", tc.name, err)
		}
	}

	// Omitted HTTPInject normalizes to bearer; explicit bearer also accepted.
	g1, err := s.IssueGrant(GrantSpec{
		AgentID: agent.ID, CredentialID: oauthCred.ID, Operations: []string{OpOAuthBroker},
		Resource: res, ExpiresAt: exp, HTTPMethods: []string{"POST", "GET"},
	})
	if err != nil {
		t.Fatalf("IssueGrant omitted inject: %v", err)
	}
	if g1.HTTPInject != InjectBearer || g1.HTTPInjectName != "" || strings.Join(g1.HTTPMethods, ",") != "GET,POST" {
		t.Fatalf("normalized grant = %+v", g1)
	}
	g2, err := s.IssueGrant(GrantSpec{
		AgentID: agent.ID, CredentialID: oauthCred.ID, Operations: []string{OpOAuthBroker},
		Resource: res, ExpiresAt: exp, HTTPMethods: []string{"GET"}, HTTPInject: InjectBearer,
	})
	if err != nil || g2.HTTPInject != InjectBearer {
		t.Fatalf("IssueGrant explicit bearer: %v %+v", err, g2)
	}

	// Validate document-level corruption checks on unlock/validateAgentsAndGrants.
	baseDoc := document{
		Credentials: s.creds,
		Agents:      s.agents,
		Grants:      []grantRecord{s.grants[0]},
		Detection:   s.detection,
	}
	if err := validateDocument(baseDoc); err != nil {
		t.Fatalf("baseDoc: %v", err)
	}
	corruptCases := []struct {
		name   string
		mutate func(*document)
	}{
		{"empty-inject", func(d *document) { d.Grants[0].HTTPInject = "" }},
		{"query-inject", func(d *document) { d.Grants[0].HTTPInject = InjectQuery; d.Grants[0].HTTPInjectName = "k" }},
		{"non-oauth-cred-type", func(d *document) { d.Grants[0].CredentialID = apiCred.ID }},
		{"key-id-present", func(d *document) { d.Grants[0].KeyID = strings.Repeat("a", 64) }},
		{"revoked-non-oauth-cred", func(d *document) {
			creds := cloneCreds(d.Credentials)
			for i := range creds {
				if creds[i].ID == apiCred.ID {
					creds[i].Lifecycle.State = StateRevoked
				}
			}
			d.Credentials = creds
		}},
	}
	for _, tc := range corruptCases {
		cp := document{
			Credentials: cloneCreds(baseDoc.Credentials),
			Agents:      append([]agentRecord(nil), baseDoc.Agents...),
			Grants:      append([]grantRecord(nil), baseDoc.Grants...),
			Detection:   baseDoc.Detection,
		}
		tc.mutate(&cp)
		if err := validateDocument(cp); !errors.Is(err, ErrCorrupt) {
			t.Fatalf("corrupt %s: got %v, want ErrCorrupt", tc.name, err)
		}
	}

	if _, err := VerifyAudit(path, pass); err != nil {
		t.Fatalf("VerifyAudit: %v", err)
	}
}

func TestOAuthBrokerEndToEndAndClientAuth(t *testing.T) {
	modes := []struct {
		name  string
		auth  string
		scope string
	}{
		{"basic-default", "", "repo:read issues:write"},
		{"basic-explicit", oauthAuthBasic, ""},
		{"post", oauthAuthPost, "api"},
		{"none-public", oauthAuthNone, "openid profile"},
	}
	for _, tc := range modes {
		t.Run(tc.name, func(t *testing.T) {
			e := newOAuthTestEnv(t, tc.auth, tc.scope, http.MethodGet, http.MethodPost)
			defer e.s.Lock()
			accessTok := "At" + randHex(t, 20)
			e.tokenHandler = func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodPost {
					t.Errorf("token method %s", r.Method)
				}
				if r.Header.Get("Content-Type") != "application/x-www-form-urlencoded" {
					t.Errorf("token content-type %q", r.Header.Get("Content-Type"))
				}
				w.Header().Set("Content-Type", "application/json")
				// Include extra benign fields (array, nested object, bool) to verify
				// real-world provider responses are accepted cleanly.
				_, _ = fmt.Fprintf(w, `{"access_token":%q,"token_type":"bearer","expires_in":3600,"amr":["pwd"],"meta":{"k":true}}`, accessTok)
			}
			e.apiHandler = func(w http.ResponseWriter, r *http.Request) {
				if got := r.Header.Get("Authorization"); got != "Bearer "+accessTok {
					t.Errorf("api Authorization = %q, want Bearer", got)
					w.WriteHeader(http.StatusUnauthorized)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				w.Header().Set("Set-Cookie", "session=secret-cookie")
				w.Header().Set("X-RateLimit-Remaining", "42")
				_, _ = io.WriteString(w, `{"items":[1,2,3]}`)
			}

			resp, err := e.principal.BrokerOAuth(e.req(http.MethodGet, oauthTestAPIPrefix+"/items"))
			if err != nil {
				t.Fatalf("BrokerOAuth: %v", err)
			}
			if resp.StatusCode != http.StatusOK || string(resp.Body) != `{"items":[1,2,3]}` {
				t.Fatalf("unexpected response: %+v", resp)
			}
			if resp.Headers["X-Ratelimit-Remaining"] != "42" && resp.Headers["X-RateLimit-Remaining"] != "42" {
				t.Fatalf("missing allowlisted header: %+v", resp.Headers)
			}
			if _, hasCookie := resp.Headers["Set-Cookie"]; hasCookie {
				t.Fatalf("disallowed Set-Cookie leaked: %+v", resp.Headers)
			}

			// Verify exact RFC 6749 client authentication wire encoding.
			form, err := url.ParseQuery(e.lastTokenRaw)
			if err != nil {
				t.Fatal(err)
			}
			if form.Get("grant_type") != "refresh_token" || form.Get("refresh_token") != e.refreshToken {
				t.Fatalf("unexpected form grant/refresh: %v", form)
			}
			if form.Get("scope") != tc.scope {
				t.Fatalf("scope = %q, want %q", form.Get("scope"), tc.scope)
			}
			resolvedAuth := tc.auth
			if resolvedAuth == "" {
				resolvedAuth = oauthAuthBasic
			}
			authHdr := e.lastTokenReq.Header.Get("Authorization")
			switch resolvedAuth {
			case oauthAuthBasic:
				wantPair := url.QueryEscape(e.clientID) + ":" + url.QueryEscape(e.clientSecret)
				wantHdr := "Basic " + base64.StdEncoding.EncodeToString([]byte(wantPair))
				if authHdr != wantHdr {
					t.Fatalf("Basic header mismatch")
				}
				if form.Has("client_id") || form.Has("client_secret") {
					t.Fatalf("Basic auth duplicated client credentials in form body")
				}
			case oauthAuthPost:
				if authHdr != "" {
					t.Fatalf("post auth sent Authorization header")
				}
				if form.Get("client_id") != e.clientID || form.Get("client_secret") != e.clientSecret {
					t.Fatalf("post auth form credentials mismatch")
				}
			case oauthAuthNone:
				if authHdr != "" || form.Has("client_secret") || form.Get("client_id") != e.clientID {
					t.Fatalf("public client auth mismatch")
				}
			}

			// Audit chain must contain oauth_refresh(allowed, completed) and broker_http(allowed, completed).
			var refResults, brokerResults []string
			for _, ev := range e.s.audit {
				if ev.Action == actionOAuthRefresh {
					refResults = append(refResults, ev.Result)
				}
				if ev.Action == actionBroker {
					brokerResults = append(brokerResults, ev.Result)
				}
			}
			if strings.Join(refResults, ",") != "allowed,completed" {
				t.Fatalf("oauth_refresh audit = %v", refResults)
			}
			if strings.Join(brokerResults, ",") != "allowed,completed" {
				t.Fatalf("broker_http audit = %v", brokerResults)
			}

			e.assertNoLeak(t, [][]byte{[]byte(accessTok), []byte(e.refreshToken), []byte(e.clientSecret)}, string(resp.Body))
		})
	}
}

func TestOAuthAccessTokenCacheAndClockSkew(t *testing.T) {
	e := newOAuthTestEnv(t, oauthAuthBasic, "", http.MethodGet)
	defer e.s.Lock()

	var seq atomic.Int32
	var expSec atomic.Int64
	expSec.Store(300) // 5 minutes
	e.tokenHandler = func(w http.ResponseWriter, _ *http.Request) {
		n := seq.Add(1)
		w.Header().Set("Content-Type", "application/json")
		if v := expSec.Load(); v >= 0 {
			_, _ = fmt.Fprintf(w, `{"access_token":"AtTok%d_%s","token_type":"Bearer","expires_in":%d}`, n, randHex(t, 8), v)
		} else {
			_, _ = fmt.Fprintf(w, `{"access_token":"AtTok%d_%s","token_type":"Bearer"}`, n, randHex(t, 8))
		}
	}

	// 1. Cold call -> 1 refresh.
	if _, err := e.principal.BrokerOAuth(e.req(http.MethodGet, oauthTestAPIPrefix)); err != nil {
		t.Fatal(err)
	}
	if e.tokenCalls.Load() != 1 {
		t.Fatalf("cold tokenCalls = %d, want 1", e.tokenCalls.Load())
	}

	// 2. Warm call just before skew margin (ttl - 31s) -> cache hit, 0 extra refreshes.
	e.advance(300*time.Second - oauthClockSkew - time.Second)
	if _, err := e.principal.BrokerOAuth(e.req(http.MethodGet, oauthTestAPIPrefix)); err != nil {
		t.Fatal(err)
	}
	if e.tokenCalls.Load() != 1 {
		t.Fatalf("warm tokenCalls = %d, want 1", e.tokenCalls.Load())
	}

	// 3. Advance 1s into the 30s clock-skew margin (now == ttl - 30s) -> refresh!
	e.advance(time.Second)
	if _, err := e.principal.BrokerOAuth(e.req(http.MethodGet, oauthTestAPIPrefix)); err != nil {
		t.Fatal(err)
	}
	if e.tokenCalls.Load() != 2 {
		t.Fatalf("skew-boundary tokenCalls = %d, want 2", e.tokenCalls.Load())
	}

	// 4. Backward clock jump beyond 30s skew invalidates cache -> refresh!
	e.advance(-oauthClockSkew - time.Second)
	if _, err := e.principal.BrokerOAuth(e.req(http.MethodGet, oauthTestAPIPrefix)); err != nil {
		t.Fatal(err)
	}
	if e.tokenCalls.Load() != 3 {
		t.Fatalf("backward-jump tokenCalls = %d, want 3", e.tokenCalls.Load())
	}
	e.advance(oauthClockSkew + time.Second) // restore monotonic time

	// 5. Missing expires_in, expires_in=0, and expires_in<=30s are never cached.
	for _, uncached := range []int64{-1, 0, 25, 30} {
		expSec.Store(uncached)
		e.s.evictOAuthCacheLocked(e.credID)
		before := e.tokenCalls.Load()
		if _, err := e.principal.BrokerOAuth(e.req(http.MethodGet, oauthTestAPIPrefix)); err != nil {
			t.Fatalf("expires_in=%d call 1: %v", uncached, err)
		}
		if _, err := e.principal.BrokerOAuth(e.req(http.MethodGet, oauthTestAPIPrefix)); err != nil {
			t.Fatalf("expires_in=%d call 2: %v", uncached, err)
		}
		if e.tokenCalls.Load() != before+2 {
			t.Fatalf("expires_in=%d unexpectedly cached (calls=%d want %d)", uncached, e.tokenCalls.Load(), before+2)
		}
	}

	// 6. Oversized expires_in is clamped to maxOAuthCacheTTL (24h).
	expSec.Store(999999999)
	if _, err := e.principal.BrokerOAuth(e.req(http.MethodGet, oauthTestAPIPrefix)); err != nil {
		t.Fatal(err)
	}
	entry := e.s.oauthCache[e.credID]
	if entry == nil {
		t.Fatal("expected cached entry for clamped TTL")
	}
	if gotTTL := entry.usableUntil.Sub(entry.fetchedAt); gotTTL != maxOAuthCacheTTL-oauthClockSkew {
		t.Fatalf("clamped TTL = %v, want %v", gotTTL, maxOAuthCacheTTL-oauthClockSkew)
	}
}

func TestOAuthConcurrentRefreshSingleflight(t *testing.T) {
	e := newOAuthTestEnv(t, oauthAuthBasic, "", http.MethodGet)
	defer e.s.Lock()

	entered := make(chan struct{})
	release := make(chan struct{})
	rotTok := "RtRotated_" + randHex(t, 16)
	accTok := "AtSingle_" + randHex(t, 16)

	e.tokenHandler = func(w http.ResponseWriter, r *http.Request) {
		if e.tokenCalls.Load() == 1 {
			close(entered)
			<-release
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"access_token":%q,"token_type":"Bearer","expires_in":3600,"refresh_token":%q}`, accTok, rotTok)
	}

	var wg sync.WaitGroup
	errs := make([]error, 2)
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, errs[0] = e.principal.BrokerOAuth(e.req(http.MethodGet, oauthTestAPIPrefix+"/a"))
	}()
	<-entered
	go func() {
		defer wg.Done()
		_, errs[1] = e.principal.BrokerOAuth(e.req(http.MethodGet, oauthTestAPIPrefix+"/b"))
	}()
	// Give second goroutine time to enter singleflight wait.
	time.Sleep(50 * time.Millisecond)
	close(release)
	wg.Wait()

	for i, err := range errs {
		if err != nil {
			t.Fatalf("caller %d error: %v", i, err)
		}
	}
	if e.tokenCalls.Load() != 1 {
		t.Fatalf("concurrent calls triggered %d refreshes, want 1 (singleflight)", e.tokenCalls.Load())
	}
	if e.apiCalls.Load() != 2 {
		t.Fatalf("apiCalls = %d, want 2", e.apiCalls.Load())
	}
}

func TestOAuthRefreshTokenRotationAndDurability(t *testing.T) {
	e := newOAuthTestEnv(t, oauthAuthBasic, "", http.MethodGet)
	defer e.s.Lock()

	rt1 := e.refreshToken
	rt2 := "Rt2_" + randHex(t, 18)
	rt3 := "Rt3_" + randHex(t, 18)
	at1 := "At1_" + randHex(t, 18)
	at2 := "At2_" + randHex(t, 18)

	var seenRTs []string
	e.tokenHandler = func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		_ = body
		e.tokenMu.Lock()
		raw := e.lastTokenRaw
		e.tokenMu.Unlock()
		form, _ := url.ParseQuery(raw)
		gotRT := form.Get("refresh_token")
		seenRTs = append(seenRTs, gotRT)
		w.Header().Set("Content-Type", "application/json")
		switch gotRT {
		case rt1:
			_, _ = fmt.Fprintf(w, `{"access_token":%q,"token_type":"Bearer","expires_in":120,"refresh_token":%q}`, at1, rt2)
		case rt2:
			_, _ = fmt.Fprintf(w, `{"access_token":%q,"token_type":"Bearer","expires_in":120,"refresh_token":%q}`, at2, rt3)
		default:
			w.WriteHeader(http.StatusBadRequest)
			_, _ = io.WriteString(w, `{"error":"invalid_grant"}`)
		}
	}

	// 1. First call rotates rt1 -> rt2 atomically with oauth_refresh(rotated).
	origGen := e.s.creds[0].Gen
	if _, err := e.principal.BrokerOAuth(e.req(http.MethodGet, oauthTestAPIPrefix)); err != nil {
		t.Fatalf("call 1: %v", err)
	}
	if e.s.creds[0].Gen != origGen {
		t.Fatalf("automatic rotation bumped credential.Gen from %d to %d", origGen, e.s.creds[0].Gen)
	}
	if !e.s.redactor.Contains([]byte(rt2)) {
		t.Fatal("rotated refresh token not registered in Session.redactor")
	}

	// Verify rotated audit row exists.
	hasRotated := false
	for _, ev := range e.s.audit {
		if ev.Action == actionOAuthRefresh && ev.Result == resultRotated {
			hasRotated = true
		}
	}
	if !hasRotated {
		t.Fatal("missing oauth_refresh rotated audit row")
	}

	// 2. Expire cache and inject commitFault on rotation commit (rt2 -> rt3):
	// must fail closed, withhold access token, and keep rt2 intact on disk.
	e.advance(120 * time.Second)
	faultArmed := true
	e.s.commitFault = func() error {
		// Trigger on the rotated commit (the second commit in the refresh, after allowed).
		if faultArmed && len(e.s.audit) > 0 && e.s.audit[len(e.s.audit)-1].Action == actionOAuthRefresh && e.s.audit[len(e.s.audit)-1].Result == resultAllowed {
			faultArmed = false
			return ErrIO
		}
		return nil
	}
	callsBeforeFault := e.apiCalls.Load()
	if _, err := e.principal.BrokerOAuth(e.req(http.MethodGet, oauthTestAPIPrefix)); !errors.Is(err, ErrAudit) {
		t.Fatalf("commitFault rotation: got %v, want ErrAudit", err)
	}
	e.s.commitFault = nil
	if e.apiCalls.Load() != callsBeforeFault {
		t.Fatal("API was called despite failed rotation commit")
	}

	// 3. Reopen vault from disk: must still hold rt2 (not rt1 and not uncommitted rt3),
	// and VerifyAudit must succeed.
	e.s.Lock()
	reopened, err := Unlock(e.path, e.pass, nil)
	if err != nil {
		t.Fatalf("Unlock after rotation: %v", err)
	}
	defer reopened.Lock()
	stored, err := reopened.Get(e.credID)
	if err != nil {
		t.Fatal(err)
	}
	defer wipe(stored.Secret)
	parsed, err := parseOAuthCredential(stored.Secret)
	if err != nil || parsed.RefreshToken != rt2 {
		t.Fatalf("reopened refresh token mismatch (err=%v)", err)
	}
	if _, err := VerifyAudit(e.path, e.pass); err != nil {
		t.Fatalf("VerifyAudit: %v", err)
	}
}

func TestOAuthConcurrentReplaceDuringRefreshDoesNotOverwrite(t *testing.T) {
	e := newOAuthTestEnv(t, oauthAuthBasic, "", http.MethodGet)
	defer e.s.Lock()

	humanRT := "RtHumanReplaced_" + randHex(t, 16)
	humanJSON := makeOAuthSecretJSON(t, oauthCredential{
		TokenURL:     oauthTestTokenURL,
		ClientID:     e.clientID,
		ClientSecret: e.clientSecret,
		ClientAuth:   oauthAuthBasic,
		RefreshToken: humanRT,
	})
	staleRotRT := "RtStaleProvider_" + randHex(t, 16)

	replaced := false
	e.tokenHandler = func(w http.ResponseWriter, _ *http.Request) {
		if !replaced {
			replaced = true
			if _, err := e.s.Replace(e.credID, humanJSON, LifecycleOptions{}); err != nil {
				t.Errorf("concurrent Replace: %v", err)
			}
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"access_token":"AtStale_%s","token_type":"Bearer","expires_in":3600,"refresh_token":%q}`, randHex(t, 8), staleRotRT)
	}

	if _, err := e.principal.BrokerOAuth(e.req(http.MethodGet, oauthTestAPIPrefix)); !errors.Is(err, ErrConflict) {
		t.Fatalf("got %v, want ErrConflict", err)
	}
	stored, err := e.s.Get(e.credID)
	if err != nil {
		t.Fatal(err)
	}
	defer wipe(stored.Secret)
	parsed, err := parseOAuthCredential(stored.Secret)
	if err != nil || parsed.RefreshToken != humanRT {
		t.Fatal("stale provider rotation overwrote human Replace")
	}
}

func TestOAuthProviderRevocationInvalidGrant(t *testing.T) {
	e := newOAuthTestEnv(t, oauthAuthBasic, "", http.MethodGet)
	defer e.s.Lock()

	// Even with ContainSuspendAgent configured, provider_revoked must NOT suspend the agent.
	if err := e.s.SetResponsePolicy(ResponsePolicy{High: ContainSuspendAgent}); err != nil {
		t.Fatal(err)
	}

	secretDesc := "provider-revoked-secret-echo-" + e.refreshToken
	e.tokenHandler = func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_, _ = fmt.Fprintf(w, `{"error":"invalid_grant","error_description":%q}`, secretDesc)
	}

	// Bind capability adapter before revocation to verify describe flips to revoked.
	capAdapter := bindCap(t, e.s, e.agentID)
	client := mcpNetworkClient(t, capAdapter, mcpProtocolRevision)
	listRes := mustCall(t, client, toolList, map[string]any{})
	entries := entriesOf(t, listRes)
	handle := entries[0]["handle"].(string)

	// 1. First call discovers invalid_grant -> ErrDeniedCredential, marks cred StateRevoked.
	_, err := e.principal.BrokerOAuth(e.req(http.MethodGet, oauthTestAPIPrefix))
	if !errors.Is(err, ErrDeniedCredential) {
		t.Fatalf("invalid_grant call: got %v, want ErrDeniedCredential", err)
	}
	if strings.Contains(err.Error(), secretDesc) || strings.Contains(err.Error(), e.refreshToken) {
		t.Fatal("error leaked provider error_description or refresh token")
	}
	if e.apiCalls.Load() != 0 {
		t.Fatal("API called after invalid_grant")
	}
	if e.s.creds[0].Lifecycle.State != StateRevoked {
		t.Fatalf("credential state = %q, want %q", e.s.creds[0].Lifecycle.State, StateRevoked)
	}
	// Agent must remain active (not suspended by ContainSuspendAgent).
	if !e.s.agentActive(e.agentID) {
		t.Fatal("provider_revoked falsely suspended the agent")
	}

	// 2. Subsequent call & Authorize fail locally with ZERO network calls to token_url.
	callsBefore := e.tokenCalls.Load()
	if _, err := e.principal.BrokerOAuth(e.req(http.MethodGet, oauthTestAPIPrefix)); !errors.Is(err, ErrDeniedCredential) {
		t.Fatalf("second call after revoke: got %v, want ErrDeniedCredential", err)
	}
	if e.tokenCalls.Load() != callsBefore {
		t.Fatal("revoked credential still contacted token_url")
	}
	if _, err := e.principal.Authorize(e.credID, OpOAuthBroker, oauthTestAPIOrigin+oauthTestAPIPrefix); !errors.Is(err, ErrDeniedCredential) {
		t.Fatalf("Authorize after revoke: got %v, want ErrDeniedCredential", err)
	}

	// 3. Both list_capabilities and describe_capability report status="revoked".
	listAfterRevoke := entriesOf(t, mustCall(t, client, toolList, map[string]any{}))
	if len(listAfterRevoke) != 1 || listAfterRevoke[0]["status"] != GrantRevoked {
		t.Fatalf("list_capabilities status after provider revoke = %+v, want revoked", listAfterRevoke)
	}
	descRes := mustCall(t, client, toolDescribe, map[string]any{"handle": handle})
	descObj := toolObject(t, descRes)
	if descObj["status"] != GrantRevoked {
		t.Fatalf("describe status after provider revoke = %v, want revoked", descObj["status"])
	}

	// 4. Replacing with identical revoked refresh token (even reformatted JSON) is refused.
	reformattedSameRT := []byte("  " + string(makeOAuthSecretJSON(t, oauthCredential{
		TokenURL:     oauthTestTokenURL,
		ClientID:     e.clientID,
		ClientSecret: e.clientSecret,
		ClientAuth:   oauthAuthBasic,
		RefreshToken: e.refreshToken,
	})))
	if _, err := e.s.Replace(e.credID, reformattedSameRT, LifecycleOptions{}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("Replace with same revoked refresh_token: got %v, want ErrInvalid", err)
	}

	// 5. Replacing with a NEW valid refresh token restores StateActive and works.
	newRT := "RtRecovered_" + randHex(t, 16)
	newJSON := makeOAuthSecretJSON(t, oauthCredential{
		TokenURL:     oauthTestTokenURL,
		ClientID:     e.clientID,
		ClientSecret: e.clientSecret,
		ClientAuth:   oauthAuthBasic,
		RefreshToken: newRT,
	})
	replacedCred, err := e.s.Replace(e.credID, newJSON, LifecycleOptions{})
	if err != nil {
		t.Fatalf("Replace with new refresh token: %v", err)
	}
	if replacedCred.Lifecycle.State != StateActive {
		t.Fatalf("replaced state = %q, want active", replacedCred.Lifecycle.State)
	}

	freshAT := "AtRecovered_" + randHex(t, 16)
	e.tokenHandler = func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"access_token":%q,"token_type":"Bearer","expires_in":3600}`, freshAT)
	}
	if resp, err := e.principal.BrokerOAuth(e.req(http.MethodGet, oauthTestAPIPrefix)); err != nil || resp.StatusCode != 200 {
		t.Fatalf("call after recovery: resp=%+v err=%v", resp, err)
	}

	e.assertNoLeak(t, [][]byte{[]byte(e.refreshToken), []byte(newRT), []byte(freshAT), []byte(e.clientSecret)})
}

func TestOAuthResourceServer401Handling(t *testing.T) {
	t.Run("safe-GET-cached-401-refreshes-and-retries-once", func(t *testing.T) {
		e := newOAuthTestEnv(t, oauthAuthBasic, "", http.MethodGet, http.MethodPost)
		defer e.s.Lock()

		at1 := "AtOldCached_" + randHex(t, 16)
		at2 := "AtFreshRetry_" + randHex(t, 16)
		e.tokenHandler = func(w http.ResponseWriter, _ *http.Request) {
			tok := at1
			if e.tokenCalls.Load() > 1 {
				tok = at2
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = fmt.Fprintf(w, `{"access_token":%q,"token_type":"Bearer","expires_in":3600}`, tok)
		}

		// Warm the cache.
		if _, err := e.principal.BrokerOAuth(e.req(http.MethodGet, oauthTestAPIPrefix)); err != nil {
			t.Fatal(err)
		}
		if e.tokenCalls.Load() != 1 {
			t.Fatalf("expected 1 refresh")
		}

		// Now resource server rejects at1 with 401 and accepts at2 (echoing BOTH at1 and at2 to prove redaction).
		e.apiHandler = func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Authorization") == "Bearer "+at1 {
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = io.WriteString(w, `{"error":"expired"}`)
				return
			}
			if r.Header.Get("Authorization") == "Bearer "+at2 {
				w.Header().Set("Content-Type", "text/plain")
				_, _ = io.WriteString(w, "ok old="+at1+" new="+at2)
				return
			}
			w.WriteHeader(http.StatusForbidden)
		}

		resp, err := e.principal.BrokerOAuth(e.req(http.MethodGet, oauthTestAPIPrefix+"/doc"))
		if err != nil {
			t.Fatalf("401 retry GET: %v", err)
		}
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("status = %d, want 200", resp.StatusCode)
		}
		if e.tokenCalls.Load() != 2 {
			t.Fatalf("tokenCalls = %d, want 2", e.tokenCalls.Load())
		}
		if string(resp.Body) != "ok old=[redacted] new=[redacted]" {
			t.Fatalf("redaction failed on retry body: %q", string(resp.Body))
		}
		e.assertNoLeak(t, [][]byte{[]byte(at1), []byte(at2), []byte(e.refreshToken), []byte(e.clientSecret)}, string(resp.Body))
	})

	t.Run("unsafe-POST-cached-401-evicts-without-replay", func(t *testing.T) {
		e := newOAuthTestEnv(t, oauthAuthBasic, "", http.MethodGet, http.MethodPost)
		defer e.s.Lock()

		at1 := "AtPost1_" + randHex(t, 16)
		at2 := "AtPost2_" + randHex(t, 16)
		e.tokenHandler = func(w http.ResponseWriter, _ *http.Request) {
			tok := at1
			if e.tokenCalls.Load() > 1 {
				tok = at2
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = fmt.Fprintf(w, `{"access_token":%q,"token_type":"Bearer","expires_in":3600}`, tok)
		}
		// Warm cache.
		if _, err := e.principal.BrokerOAuth(e.req(http.MethodGet, oauthTestAPIPrefix)); err != nil {
			t.Fatal(err)
		}

		e.apiCalls.Store(0)
		e.apiHandler = func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Authorization") == "Bearer "+at1 {
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = io.WriteString(w, "unauthorized "+at1)
				return
			}
			w.WriteHeader(http.StatusCreated)
			_, _ = io.WriteString(w, "created")
		}

		postReq := e.req(http.MethodPost, oauthTestAPIPrefix+"/items")
		postReq.Body = []byte(`{"name":"x"}`)
		postReq.Headers = map[string]string{"Content-Type": "application/json"}
		resp, err := e.principal.BrokerOAuth(postReq)
		if err != nil {
			t.Fatalf("POST 401: %v", err)
		}
		if resp.StatusCode != http.StatusUnauthorized || e.apiCalls.Load() != 1 || e.tokenCalls.Load() != 1 {
			t.Fatalf("POST unexpectedly replayed: status=%d apiCalls=%d tokenCalls=%d", resp.StatusCode, e.apiCalls.Load(), e.tokenCalls.Load())
		}
		if strings.Contains(string(resp.Body), at1) {
			t.Fatal("401 body leaked access token")
		}
		// Cache was evicted, so the caller's next explicit POST refreshes and succeeds.
		resp2, err := e.principal.BrokerOAuth(postReq)
		if err != nil || resp2.StatusCode != http.StatusCreated || e.tokenCalls.Load() != 2 {
			t.Fatalf("second POST: resp=%+v err=%v tokenCalls=%d", resp2, err, e.tokenCalls.Load())
		}
	})

	t.Run("fresh-token-401-never-retries-and-evicts-cache", func(t *testing.T) {
		e := newOAuthTestEnv(t, oauthAuthBasic, "", http.MethodGet)
		defer e.s.Lock()
		e.apiHandler = func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = io.WriteString(w, "scope-denied")
		}
		resp, err := e.principal.BrokerOAuth(e.req(http.MethodGet, oauthTestAPIPrefix))
		if err != nil {
			t.Fatalf("fresh 401: %v", err)
		}
		if resp.StatusCode != http.StatusUnauthorized || e.apiCalls.Load() != 1 || e.tokenCalls.Load() != 1 {
			t.Fatalf("fresh 401 retried: status=%d apiCalls=%d tokenCalls=%d", resp.StatusCode, e.apiCalls.Load(), e.tokenCalls.Load())
		}
		if e.s.oauthCache[e.credID] != nil {
			t.Fatal("rejected fresh access token remained cached after 401")
		}
		// Next call must refresh instead of reusing the rejected token.
		if _, err := e.principal.BrokerOAuth(e.req(http.MethodGet, oauthTestAPIPrefix)); err != nil {
			t.Fatalf("call after evicted fresh 401: %v", err)
		}
		if e.tokenCalls.Load() != 2 {
			t.Fatalf("tokenCalls after fresh-401 eviction = %d, want 2", e.tokenCalls.Load())
		}
	})

	t.Run("cached-401-triggers-invalid-grant-revocation", func(t *testing.T) {
		e := newOAuthTestEnv(t, oauthAuthBasic, "", http.MethodGet)
		defer e.s.Lock()
		if _, err := e.principal.BrokerOAuth(e.req(http.MethodGet, oauthTestAPIPrefix)); err != nil {
			t.Fatal(err)
		}
		e.apiHandler = func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusUnauthorized)
		}
		e.tokenHandler = func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = io.WriteString(w, `{"error":"invalid_grant"}`)
		}
		if _, err := e.principal.BrokerOAuth(e.req(http.MethodGet, oauthTestAPIPrefix)); !errors.Is(err, ErrDeniedCredential) {
			t.Fatalf("cached 401 -> invalid_grant: got %v, want ErrDeniedCredential", err)
		}
		if e.s.creds[0].Lifecycle.State != StateRevoked {
			t.Fatalf("state = %q, want revoked", e.s.creds[0].Lifecycle.State)
		}
	})
}

func TestOAuthMultiSecretRedactionAndWipe(t *testing.T) {
	e := newOAuthTestEnv(t, oauthAuthBasic, "", http.MethodGet)
	defer e.s.Lock()

	oldRT := e.refreshToken
	rotRT := "RtRot" + randHex(t, 18) + `/\"&=`
	accTok := "AtAcc" + randHex(t, 18) + `/\"&=`
	csec := e.clientSecret

	e.tokenHandler = func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"access_token":%q,"token_type":"Bearer","expires_in":3600,"refresh_token":%q}`, accTok, rotRT)
	}

	// 1. Upstream echoes ALL FOUR secrets in raw, URL, base64, hex, JSON-escaped forms in body & Link header.
	e.apiHandler = func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		w.Header().Set("Link", "<https://api.example/next?a="+url.QueryEscape(accTok)+"&r="+url.QueryEscape(rotRT)+">; rel=\"next\"")
		parts := []string{
			"acc_raw=" + accTok,
			"acc_b64=" + base64.StdEncoding.EncodeToString([]byte(accTok)),
			"acc_hex=" + strings.ToUpper(hex.EncodeToString([]byte(accTok))),
			"old_rt=" + oldRT,
			"rot_rt=" + rotRT,
			"rot_url=" + url.QueryEscape(rotRT),
			"csec=" + csec,
		}
		_, _ = io.WriteString(w, strings.Join(parts, "\n"))
	}

	resp, err := e.principal.BrokerOAuth(e.req(http.MethodGet, oauthTestAPIPrefix+"/echo"))
	if err != nil {
		t.Fatalf("echo call: %v", err)
	}
	allSecrets := [][]byte{[]byte(accTok), []byte(oldRT), []byte(rotRT), []byte(csec)}
	e.assertNoLeak(t, allSecrets, string(resp.Body), resp.Headers["Link"])

	// 2. Shifted base64 of Authorization header containing access_token is withheld whole.
	e.apiHandler = func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = io.WriteString(w, base64.StdEncoding.EncodeToString([]byte("Authorization: Bearer "+accTok)))
	}
	if _, err := e.principal.BrokerOAuth(e.req(http.MethodGet, oauthTestAPIPrefix+"/shifted")); !errors.Is(err, ErrBrokerUpstream) {
		t.Fatalf("shifted base64 access token: got %v, want ErrBrokerUpstream", err)
	}

	// 3. Shifted base64 of refresh_token is also withheld whole.
	e.apiHandler = func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = io.WriteString(w, base64.StdEncoding.EncodeToString([]byte("prefix:"+rotRT+":suffix")))
	}
	if _, err := e.principal.BrokerOAuth(e.req(http.MethodGet, oauthTestAPIPrefix+"/shifted-rt")); !errors.Is(err, ErrBrokerUpstream) {
		t.Fatalf("shifted base64 refresh token: got %v, want ErrBrokerUpstream", err)
	}

	// 4. Truncation at 32 KiB strips trailing partial access token prefix.
	e.apiHandler = func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		pad := strings.Repeat("x", maxAgentBody-10)
		_, _ = io.WriteString(w, pad+accTok)
	}
	truncResp, err := e.principal.BrokerOAuth(e.req(http.MethodGet, oauthTestAPIPrefix+"/trunc"))
	if err != nil {
		t.Fatalf("trunc call: %v", err)
	}
	if !truncResp.Truncated || strings.Contains(string(truncResp.Body), accTok[:10]) {
		t.Fatalf("truncation leaked access token prefix")
	}

	// 5. Verify Session.Lock wipes the cached access token slice in memory.
	cachedBuf := e.s.oauthCache[e.credID].accessToken
	if len(cachedBuf) == 0 {
		t.Fatal("expected cached access token before Lock")
	}
	e.s.Lock()
	for i, b := range cachedBuf {
		if b != 0 {
			t.Fatalf("cached access token byte %d was not zeroed on Lock", i)
		}
	}
}

func TestOAuthNetworkAndPolicyHardening(t *testing.T) {
	e := newOAuthTestEnv(t, oauthAuthBasic, "", http.MethodGet, http.MethodDelete)
	defer e.s.Lock()

	// 1. Scope/policy/header/multipart/override/destructive/abuse denials happen BEFORE any token_url refresh.
	if err := e.s.SetResponsePolicy(ResponsePolicy{Destructive: DestructiveDeny}); err != nil {
		t.Fatal(err)
	}
	preRefreshDenials := []struct {
		name string
		req  HTTPRequest
		want error
	}{
		{"wrong-origin", HTTPRequest{CredentialID: e.credID, Origin: "https://other.example", Method: http.MethodGet, Path: oauthTestAPIPrefix}, ErrDeniedOrigin},
		{"sibling-prefix", e.req(http.MethodGet, oauthTestAPIPrefix+"2"), ErrDeniedPath},
		{"wrong-method", e.req(http.MethodPost, oauthTestAPIPrefix), ErrDeniedMethod},
		{"ssrf-origin", HTTPRequest{CredentialID: e.credID, Origin: "https://127.0.0.1", Method: http.MethodGet, Path: "/"}, ErrInvalid},
		{"refused-header", HTTPRequest{CredentialID: e.credID, Origin: oauthTestAPIOrigin, Method: http.MethodGet, Path: oauthTestAPIPrefix, Headers: map[string]string{"Authorization": "Bearer evil"}}, ErrInvalid},
		{"method-override-query", HTTPRequest{CredentialID: e.credID, Origin: oauthTestAPIOrigin, Method: http.MethodGet, Path: oauthTestAPIPrefix, Query: "_method=DELETE"}, ErrDeniedMalformed},
		{"destructive-delete", e.req(http.MethodDelete, oauthTestAPIPrefix+"/item"), ErrDeniedDestructive},
	}
	for _, tc := range preRefreshDenials {
		if _, err := e.principal.BrokerOAuth(tc.req); !errors.Is(err, tc.want) {
			t.Fatalf("%s: got %v, want %v", tc.name, err, tc.want)
		}
	}
	if e.tokenCalls.Load() != 0 {
		t.Fatalf("denied requests triggered %d token refreshes", e.tokenCalls.Load())
	}

	// Abuse guard veto runs before refresh.
	if err := e.s.SetAbuseGuard(func(AbuseDecision) error { return errors.New("rate limited") }); err != nil {
		t.Fatal(err)
	}
	if _, err := e.principal.BrokerOAuth(e.req(http.MethodGet, oauthTestAPIPrefix)); !errors.Is(err, ErrDeniedAbuse) {
		t.Fatalf("abuse veto: got %v, want ErrDeniedAbuse", err)
	}
	if e.tokenCalls.Load() != 0 {
		t.Fatalf("abuse veto triggered refresh")
	}
	_ = e.s.SetAbuseGuard(nil)

	// 2. Cross-operation isolation: oauth_broker grant does NOT authorize BrokerRequest or BrokerHTTP;
	// http_broker grant does NOT authorize BrokerOAuth; get_secret is denied_secret.
	if _, err := e.principal.BrokerRequest(e.req(http.MethodGet, oauthTestAPIPrefix)); !errors.Is(err, ErrDeniedMissing) {
		t.Fatalf("BrokerRequest with oauth grant: got %v, want ErrDeniedMissing", err)
	}
	if _, err := e.principal.BrokerHTTP(HTTPBrokerRequest{CredentialID: e.credID, Method: http.MethodGet, Target: oauthTestAPIOrigin + oauthTestAPIPrefix}); !errors.Is(err, ErrDeniedOperation) {
		t.Fatalf("BrokerHTTP with oauth grant: got %v, want ErrDeniedOperation", err)
	}
	if _, err := e.principal.Authorize(e.credID, "get_secret", oauthTestAPIOrigin+oauthTestAPIPrefix); !errors.Is(err, ErrInvalid) {
		t.Fatalf("get_secret probe: got %v", err)
	}

	// 3. Non-public DNS on API host fails BEFORE refreshing.
	e.resolveMu.Lock()
	e.resolveFn = func(_ context.Context, host string) ([]net.IP, error) {
		if host == oauthTestAPIHost {
			return []net.IP{net.ParseIP("127.0.0.1")}, nil
		}
		return []net.IP{net.ParseIP("1.1.1.1")}, nil
	}
	e.resolveMu.Unlock()
	if _, err := e.principal.BrokerOAuth(e.req(http.MethodGet, oauthTestAPIPrefix)); !errors.Is(err, ErrDeniedDestination) {
		t.Fatalf("private API DNS: got %v, want ErrDeniedDestination", err)
	}
	if e.tokenCalls.Load() != 0 {
		t.Fatal("private API DNS still triggered refresh")
	}

	// 4. Non-public DNS on token_url fails with oauth_refresh(denied_destination) before dialing.
	e.resolveMu.Lock()
	e.resolveFn = func(_ context.Context, host string) ([]net.IP, error) {
		if host == oauthTestTokenHost {
			return []net.IP{net.ParseIP("169.254.169.254")}, nil
		}
		return []net.IP{net.ParseIP("8.8.8.8")}, nil
	}
	e.resolveMu.Unlock()
	if _, err := e.principal.BrokerOAuth(e.req(http.MethodGet, oauthTestAPIPrefix)); !errors.Is(err, ErrDeniedDestination) {
		t.Fatalf("private token_url DNS: got %v, want ErrDeniedDestination", err)
	}
	if e.tokenCalls.Load() != 0 {
		t.Fatal("private token_url DNS still dialed token server")
	}
	// Restore public DNS.
	e.resolveMu.Lock()
	e.resolveFn = func(_ context.Context, host string) ([]net.IP, error) {
		return []net.IP{net.ParseIP("1.1.1.1")}, nil
	}
	e.resolveMu.Unlock()

	// 5. Cross-origin redirect on token_url -> ErrDeniedRedirect + critical redirect_escape alert!
	sink := &oauthTestNotifier{}
	if err := e.s.SetNotifier(sink); err != nil {
		t.Fatal(err)
	}
	e.tokenHandler = func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Location", "https://evil.example/steal")
		w.WriteHeader(http.StatusFound)
	}
	if _, err := e.principal.BrokerOAuth(e.req(http.MethodGet, oauthTestAPIPrefix)); !errors.Is(err, ErrDeniedRedirect) {
		t.Fatalf("token redirect: got %v, want ErrDeniedRedirect", err)
	}
	foundRedirAlert := false
	for _, n := range sink.notes {
		if n.Action == actionOAuthRefresh && n.Class == ClassRedirectEscape && n.Severity == SeverityCritical {
			foundRedirAlert = true
		}
	}
	if !foundRedirAlert {
		t.Fatalf("missing critical redirect_escape alert for token_url redirect: %+v", sink.notes)
	}

	// 6. Malformed / hostile token responses fail closed without revoking the credential.
	badTokenResponses := []struct {
		name   string
		status int
		hdr    map[string]string
		body   string
	}{
		{"non-bearer", 200, nil, `{"access_token":"abc","token_type":"DPoP","expires_in":60}`},
		{"missing-token-type", 200, nil, `{"access_token":"abc","expires_in":60}`},
		{"missing-access-token", 200, nil, `{"token_type":"Bearer","expires_in":60}`},
		{"dup-access-key", 200, nil, `{"access_token":"a","access_token":"b","token_type":"Bearer"}`},
		{"trailing-garbage", 200, nil, `{"access_token":"abc","token_type":"Bearer"}GARBAGE`},
		{"neg-expires-in", 200, nil, `{"access_token":"abc","token_type":"Bearer","expires_in":-5}`},
		{"float-expires-in", 200, nil, `{"access_token":"abc","token_type":"Bearer","expires_in":3.14}`},
		{"string-expires-in", 200, nil, `{"access_token":"abc","token_type":"Bearer","expires_in":"60"}`},
		{"bad-rotated-rt", 200, nil, `{"access_token":"abc","token_type":"Bearer","refresh_token":"bad\r\n"}`},
		{"oversized", 200, nil, `{"access_token":"` + strings.Repeat("a", maxOAuthTokenResponse) + `","token_type":"Bearer"}`},
		{"undecoded-br", 200, map[string]string{"Content-Encoding": "br"}, `{"access_token":"abc","token_type":"Bearer"}`},
		{"http-500", 500, nil, `{"error":"server_error"}`},
		{"invalid-client-not-revoked", 400, nil, `{"error":"invalid_client"}`},
	}
	for _, tc := range badTokenResponses {
		e.tokenHandler = func(w http.ResponseWriter, _ *http.Request) {
			for k, v := range tc.hdr {
				w.Header().Set(k, v)
			}
			w.WriteHeader(tc.status)
			_, _ = io.WriteString(w, tc.body)
		}
		if _, err := e.principal.BrokerOAuth(e.req(http.MethodGet, oauthTestAPIPrefix)); !errors.Is(err, ErrBrokerUpstream) {
			t.Fatalf("bad token response %s: got %v, want ErrBrokerUpstream", tc.name, err)
		}
		if e.s.creds[0].Lifecycle.State != StateActive {
			t.Fatalf("bad token response %s erroneously changed credential state to %q", tc.name, e.s.creds[0].Lifecycle.State)
		}
	}

	// 7. Audit shape tampering on oauth_refresh is rejected.
	badAudit := []auditEvent{
		{V: auditCapabilityVersion, Action: actionOAuthRefresh, Result: resultAllowed, AgentID: e.agentID, GrantID: e.grant.ID, CredID: e.credID, CredType: "api_key", Operation: OpOAuthBroker},
		{V: auditCapabilityVersion, Action: actionOAuthRefresh, Result: resultAllowed, AgentID: e.agentID, GrantID: e.grant.ID, CredID: e.credID, CredType: CredTypeOAuth, Operation: OpHTTPBroker},
		{V: auditCapabilityVersion, Action: actionOAuthRefresh, Result: resultDeniedScope, AgentID: e.agentID, GrantID: e.grant.ID, CredID: e.credID, CredType: CredTypeOAuth, Operation: OpOAuthBroker},
		{V: auditCapabilityVersion, Action: actionOAuthRefresh, Result: resultRotated, AgentID: "", GrantID: e.grant.ID, CredID: e.credID, CredType: CredTypeOAuth, Operation: OpOAuthBroker},
	}
	for i, ev := range badAudit {
		if err := validAuditShape(ev); !errors.Is(err, ErrAudit) {
			t.Fatalf("badAudit[%d] unexpectedly accepted: %v", i, err)
		}
	}
}

func TestOAuthAgentCapabilityAndMCP(t *testing.T) {
	revisions := []string{mcpProtocolRevision, mcpStdio20251125, mcpStdio20250618}
	for _, rev := range revisions {
		t.Run(rev, func(t *testing.T) {
			e := newOAuthTestEnv(t, oauthAuthBasic, "", http.MethodGet)
			defer e.s.Lock()

			accTok := "AtMCP_" + randHex(t, 16)
			rotRT := "RtMCP_" + randHex(t, 16)
			e.tokenHandler = func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				_, _ = fmt.Fprintf(w, `{"access_token":%q,"token_type":"Bearer","expires_in":3600,"refresh_token":%q}`, accTok, rotRT)
			}
			e.apiHandler = func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				_, _ = io.WriteString(w, `{"echo":"`+accTok+`","rt":"`+rotRT+`"}`)
			}

			capAdapter := bindCap(t, e.s, e.agentID)
			client := mcpNetworkClient(t, capAdapter, rev)

			// 1. list_capabilities exposes oauth_broker with methods & injection=bearer, never secrets or token_url.
			listRes := mustCall(t, client, toolList, map[string]any{})
			entries := entriesOf(t, listRes)
			if len(entries) != 1 {
				t.Fatalf("entries len %d", len(entries))
			}
			entry := entries[0]
			if entry["operation"] != OpOAuthBroker || entry["methods"] != "GET" || entry["injection"] != InjectBearer || entry["status"] != GrantActive {
				t.Fatalf("unexpected entry: %+v", entry)
			}
			listJSON := string(mustJSON(t, entries))
			for _, forbidden := range []string{oauthTestTokenURL, e.clientID, e.clientSecret, e.refreshToken, e.credID} {
				if strings.Contains(listJSON, forbidden) {
					t.Fatalf("list_capabilities leaked %q", forbidden)
				}
			}
			handle := entry["handle"].(string)

			// 2. invoke_capability succeeds, rotates refresh token without breaking handle, and redacts response.
			invRes := mustCall(t, client, toolInvoke, map[string]any{
				"handle": handle,
				"method": "GET",
				"path":   oauthTestAPIPrefix + "/data",
			})
			if invRes.IsError {
				t.Fatalf("invoke error: %s", toolText(t, invRes))
			}
			obj := toolObject(t, invRes)
			if obj["status_code"] != float64(200) || obj["body"] != `{"echo":"[redacted]","rt":"[redacted]"}` {
				t.Fatalf("unexpected invoke result: %+v", obj)
			}

			// 3. Second call with same handle after provider rotation still succeeds via cache!
			invRes2 := mustCall(t, client, toolInvoke, map[string]any{
				"handle": handle,
				"method": "GET",
				"path":   oauthTestAPIPrefix + "/data2",
			})
			if invRes2.IsError || e.tokenCalls.Load() != 1 {
				t.Fatalf("second invoke failed or missed cache: isErr=%v tokenCalls=%d", invRes2.IsError, e.tokenCalls.Load())
			}

			// 4. Out-of-scope method/path and malformed payload rejected.
			badMethod := mustCall(t, client, toolInvoke, map[string]any{"handle": handle, "method": "POST", "path": oauthTestAPIPrefix})
			if !badMethod.IsError {
				t.Fatal("POST accepted on GET-only oauth_broker handle")
			}
			badPayload := mustCall(t, client, toolInvoke, invokeArgs(handle, []byte("hello")))
			if !badPayload.IsError {
				t.Fatal("attestation payload accepted on oauth_broker handle")
			}

			// 5. Human Replace bumps credGen -> old handle becomes revoked and denied without retargeting.
			newJSON := makeOAuthSecretJSON(t, oauthCredential{
				TokenURL:     oauthTestTokenURL,
				ClientID:     e.clientID,
				ClientSecret: e.clientSecret,
				ClientAuth:   oauthAuthBasic,
				RefreshToken: "RtHumanNew_" + randHex(t, 16),
			})
			if _, err := e.s.Replace(e.credID, newJSON, LifecycleOptions{}); err != nil {
				t.Fatal(err)
			}
			descAfter := mustCall(t, client, toolDescribe, map[string]any{"handle": handle})
			if toolObject(t, descAfter)["status"] != GrantRevoked {
				t.Fatalf("old handle not marked revoked after Replace: %+v", toolObject(t, descAfter))
			}
			invAfter := mustCall(t, client, toolInvoke, map[string]any{"handle": handle, "method": "GET", "path": oauthTestAPIPrefix})
			if !invAfter.IsError {
				t.Fatal("old handle succeeded after Replace")
			}

			e.assertNoLeak(t, [][]byte{[]byte(accTok), []byte(rotRT), []byte(e.refreshToken), []byte(e.clientSecret)}, toolText(t, invRes))
		})
	}
}

func TestOAuthRotationWithWitness(t *testing.T) {
	wenv := newWitnessEnv(t)
	pass := []byte("witness-oauth-pass-" + randHex(t, 8))
	s, err := CreateWithWitness(wenv.vaultPath, wenv.witness, pass, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Lock()

	rt1 := "RtW1_" + randHex(t, 16)
	rt2 := "RtW2_" + randHex(t, 16)
	at1 := "AtW1_" + randHex(t, 16)
	rawCred := makeOAuthSecretJSON(t, oauthCredential{
		TokenURL:     oauthTestTokenURL,
		ClientID:     "witness-client",
		RefreshToken: rt1,
	})
	cred, err := s.Put("witness-oauth", CredTypeOAuth, rawCred, PutOptions{})
	if err != nil {
		t.Fatal(err)
	}
	agent, err := s.CreateAgent("witness-agent")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.IssueGrant(GrantSpec{
		AgentID: agent.ID, CredentialID: cred.ID, Operations: []string{OpOAuthBroker},
		Resource: oauthTestAPIOrigin + oauthTestAPIPrefix, ExpiresAt: time.Now().UTC().Add(time.Hour),
		HTTPMethods: []string{http.MethodGet},
	}); err != nil {
		t.Fatal(err)
	}

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/oauth/token" {
			_, _ = fmt.Fprintf(w, `{"access_token":%q,"token_type":"Bearer","expires_in":3600,"refresh_token":%q}`, at1, rt2)
			return
		}
		if r.Header.Get("Authorization") != "Bearer "+at1 {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		_, _ = io.WriteString(w, `{"witness":true}`)
	}))
	defer srv.Close()
	srvURL, _ := url.Parse(srv.URL)
	srvClient := srv.Client()
	defer srvClient.CloseIdleConnections()

	s.resolve = func(_ context.Context, _ string) ([]net.IP, error) {
		return []net.IP{net.ParseIP("1.1.1.1")}, nil
	}
	s.httpDo = func(req *http.Request) (*http.Response, error) {
		out := req.Clone(req.Context())
		out.URL.Scheme, out.URL.Host, out.Host = srvURL.Scheme, srvURL.Host, srvURL.Host
		return srvClient.Do(out)
	}

	p, err := s.Agent(agent.ID)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := p.BrokerOAuth(HTTPRequest{
		CredentialID: cred.ID, Origin: oauthTestAPIOrigin, Method: http.MethodGet, Path: oauthTestAPIPrefix + "/check",
	})
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("BrokerOAuth with witness: resp=%+v err=%v", resp, err)
	}
	s.Lock()

	if _, _, err := VerifyAuditWithWitness(wenv.vaultPath, wenv.witness, pass); err != nil {
		t.Fatalf("VerifyAuditWithWitness: %v", err)
	}
	reopened, err := UnlockWithWitness(wenv.vaultPath, wenv.witness, pass, nil)
	if err != nil {
		t.Fatalf("UnlockWithWitness: %v", err)
	}
	defer reopened.Lock()
	got, err := reopened.Get(cred.ID)
	if err != nil {
		t.Fatal(err)
	}
	defer wipe(got.Secret)
	parsed, err := parseOAuthCredential(got.Secret)
	if err != nil || parsed.RefreshToken != rt2 {
		t.Fatalf("witness reopened refresh_token did not persist rotation")
	}
}

type oauthTestNotifier struct {
	notes []Notification
}

func (n *oauthTestNotifier) Notify(note Notification) error {
	n.notes = append(n.notes, note)
	return nil
}

func TestOAuthSecurityReviewRegressions(t *testing.T) {
	t.Run("duplicate-grant-revoked-during-dns-keeps-audit-valid", func(t *testing.T) {
		e := newOAuthTestEnv(t, oauthAuthBasic, "", http.MethodGet)
		defer e.s.Lock()
		// Issue a second matching grant so judgeOAuthBroker would select it if grant1 is revoked.
		g2, err := e.s.IssueGrant(GrantSpec{
			AgentID: e.agentID, CredentialID: e.credID, Operations: []string{OpOAuthBroker},
			Resource: oauthTestAPIOrigin + oauthTestAPIPrefix, ExpiresAt: time.Now().UTC().Add(2 * time.Hour),
			HTTPMethods: []string{http.MethodGet},
		})
		if err != nil {
			t.Fatal(err)
		}
		firstGrant := e.grant.ID
		if g2.ID < firstGrant {
			firstGrant = g2.ID
		}
		revokedOnce := false
		e.resolveMu.Lock()
		e.resolveFn = func(_ context.Context, host string) ([]net.IP, error) {
			if host == oauthTestAPIHost && !revokedOnce {
				revokedOnce = true
				if err := e.s.RevokeGrant(firstGrant); err != nil {
					t.Errorf("RevokeGrant during DNS: %v", err)
				}
			}
			return []net.IP{net.ParseIP("1.1.1.1")}, nil
		}
		e.resolveMu.Unlock()

		if _, err := e.principal.BrokerOAuth(e.req(http.MethodGet, oauthTestAPIPrefix)); !errors.Is(err, ErrDeniedRevoked) {
			t.Fatalf("got %v, want ErrDeniedRevoked", err)
		}
		if e.tokenCalls.Load() != 0 || e.apiCalls.Load() != 0 {
			t.Fatal("revoked grant during DNS still contacted upstream")
		}
		// Vault audit verification and fresh unlock MUST pass (no invalid broker_http(denied) row).
		if _, err := VerifyAudit(e.path, e.pass); err != nil {
			t.Fatalf("VerifyAudit failed after duplicate-grant revocation: %v", err)
		}
		e.s.Lock()
		reopened, err := Unlock(e.path, e.pass, nil)
		if err != nil {
			t.Fatalf("Unlock failed after duplicate-grant revocation: %v", err)
		}
		reopened.Lock()
	})

	t.Run("non-rotating-concurrent-replace-blocks-superseded-access-token", func(t *testing.T) {
		e := newOAuthTestEnv(t, oauthAuthBasic, "", http.MethodGet)
		defer e.s.Lock()
		humanJSON := makeOAuthSecretJSON(t, oauthCredential{
			TokenURL:     oauthTestTokenURL,
			ClientID:     e.clientID,
			ClientSecret: e.clientSecret,
			ClientAuth:   oauthAuthBasic,
			RefreshToken: "RtHumanNonRot_" + randHex(t, 12),
		})
		replaced := false
		e.tokenHandler = func(w http.ResponseWriter, _ *http.Request) {
			if !replaced {
				replaced = true
				if _, err := e.s.Replace(e.credID, humanJSON, LifecycleOptions{}); err != nil {
					t.Errorf("concurrent Replace: %v", err)
				}
			}
			w.Header().Set("Content-Type", "application/json")
			// Provider returns 200 WITHOUT rotating refresh_token.
			_, _ = io.WriteString(w, `{"access_token":"AtSuperseded123456","token_type":"Bearer","expires_in":3600}`)
		}
		if _, err := e.principal.BrokerOAuth(e.req(http.MethodGet, oauthTestAPIPrefix)); !errors.Is(err, ErrConflict) {
			t.Fatalf("non-rotating concurrent replace: got %v, want ErrConflict", err)
		}
		if e.apiCalls.Load() != 0 {
			t.Fatal("superseded access token was sent to API after concurrent Replace")
		}
		// Ensure oauth_refresh(allowed) was closed with upstream_error.
		var refResults []string
		for _, ev := range e.s.audit {
			if ev.Action == actionOAuthRefresh {
				refResults = append(refResults, ev.Result)
			}
		}
		if strings.Join(refResults, ",") != "allowed,upstream_error" {
			t.Fatalf("oauth_refresh audit = %v, want [allowed upstream_error]", refResults)
		}
	})

	t.Run("active-replace-with-invalid-oauth-bytes-is-audited", func(t *testing.T) {
		e := newOAuthTestEnv(t, oauthAuthBasic, "", http.MethodGet)
		defer e.s.Lock()
		if _, err := e.s.Replace(e.credID, []byte("not-valid-oauth-json"), LifecycleOptions{}); err != nil {
			t.Fatal(err)
		}
		before := len(e.s.audit)
		if _, err := e.principal.BrokerOAuth(e.req(http.MethodGet, oauthTestAPIPrefix)); !errors.Is(err, ErrBrokerUpstream) {
			t.Fatalf("got %v, want ErrBrokerUpstream", err)
		}
		if len(e.s.audit) <= before {
			t.Fatal("failed BrokerOAuth produced no audit row")
		}
		last := e.s.audit[len(e.s.audit)-1]
		if last.Action != actionBroker || last.Result != resultUpstreamError {
			t.Fatalf("last audit row = %+v, want broker_http upstream_error", last)
		}
	})

	t.Run("change-passphrase-wipes-cached-access-token", func(t *testing.T) {
		e := newOAuthTestEnv(t, oauthAuthBasic, "", http.MethodGet)
		defer e.s.Lock()
		if _, err := e.principal.BrokerOAuth(e.req(http.MethodGet, oauthTestAPIPrefix)); err != nil {
			t.Fatal(err)
		}
		entry := e.s.oauthCache[e.credID]
		if entry == nil || len(entry.accessToken) == 0 {
			t.Fatal("expected cached access token before ChangePassphrase")
		}
		cachedBuf := entry.accessToken
		newPass := []byte("new-rekey-pass-" + randHex(t, 8))
		if err := e.s.ChangePassphrase(e.pass, newPass); err != nil {
			t.Fatalf("ChangePassphrase: %v", err)
		}
		e.pass = newPass
		if e.s.oauthCache != nil {
			t.Fatal("oauthCache not cleared after ChangePassphrase")
		}
		for i, b := range cachedBuf {
			if b != 0 {
				t.Fatalf("cached access token byte %d not zeroed on ChangePassphrase", i)
			}
		}
	})

	t.Run("real-pinned-transport-dials-pin-and-ignores-proxy", func(t *testing.T) {
		e := newOAuthTestEnv(t, oauthAuthBasic, "", http.MethodGet)
		defer e.s.Lock()

		// Clear s.httpDo so roundTripInner runs the real pinnedTransportDial + refuseProxy + brokerClient.
		e.s.httpDo = nil
		t.Setenv("HTTP_PROXY", "http://127.0.0.1:1")
		t.Setenv("HTTPS_PROXY", "http://127.0.0.1:1")
		t.Setenv("ALL_PROXY", "http://127.0.0.1:1")

		var dialed []string
		e.s.dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
			dialed = append(dialed, addr)
			// Expect the exact pinned public IP from s.resolve; refuse immediately
			// so we prove pinnedTransportDial passed the validated IP and ignored proxy env.
			return nil, errors.New("synthetic dial stopped at validated pin")
		}

		// Expect ErrBrokerUpstream after token_url dialed the exact pinned IP 1.1.1.1:443.
		if _, err := e.principal.BrokerOAuth(e.req(http.MethodGet, oauthTestAPIPrefix)); !errors.Is(err, ErrBrokerUpstream) {
			t.Fatalf("real pinned dial: got %v, want ErrBrokerUpstream", err)
		}
		if len(dialed) != 1 || dialed[0] != "1.1.1.1:443" {
			t.Fatalf("dialed = %v, want [1.1.1.1:443] (pinned token_url IP, ignoring HTTPS_PROXY)", dialed)
		}
	})

	t.Run("concurrent-cross-session-rotation-rejected-despite-same-gen", func(t *testing.T) {
		e := newOAuthTestEnv(t, oauthAuthBasic, "", http.MethodGet)
		defer e.s.Lock()

		// Open a second unlocked session against the same vault file.
		s2, err := Unlock(e.path, e.pass, nil)
		if err != nil {
			t.Fatalf("Unlock s2: %v", err)
		}
		defer s2.Lock()
		s2.clock = e.s.clock
		s2.resolve = e.s.resolve
		s2.httpDo = e.s.httpDo
		p2, err := s2.Agent(e.agentID)
		if err != nil {
			t.Fatal(err)
		}

		rtWinner := "RtSession2Winner_" + randHex(t, 12)
		rtStale := "RtSession1Stale_" + randHex(t, 12)
		atWinner := "AtSession2_" + randHex(t, 12)
		atStale := "AtSession1_" + randHex(t, 12)

		var callN atomic.Int32
		e.tokenHandler = func(w http.ResponseWriter, _ *http.Request) {
			n := callN.Add(1)
			w.Header().Set("Content-Type", "application/json")
			if n == 1 {
				// While s1's token roundTrip is in flight, s2 completes a
				// rotation (preserving credential.Gen) and commits rtWinner.
				if _, err := p2.BrokerOAuth(e.req(http.MethodGet, oauthTestAPIPrefix)); err != nil {
					t.Errorf("s2 concurrent BrokerOAuth: %v", err)
				}
				_, _ = fmt.Fprintf(w, `{"access_token":%q,"token_type":"Bearer","expires_in":3600,"refresh_token":%q}`, atStale, rtStale)
				return
			}
			_, _ = fmt.Fprintf(w, `{"access_token":%q,"token_type":"Bearer","expires_in":3600,"refresh_token":%q}`, atWinner, rtWinner)
		}

		// s1 must detect the adopted refresh_token change (despite unchanged Gen),
		// return ErrConflict, and NOT overwrite rtWinner with rtStale.
		if _, err := e.principal.BrokerOAuth(e.req(http.MethodGet, oauthTestAPIPrefix)); !errors.Is(err, ErrConflict) {
			t.Fatalf("s1 delayed rotation: got %v, want ErrConflict", err)
		}
		stored, err := e.s.Get(e.credID)
		if err != nil {
			t.Fatal(err)
		}
		defer wipe(stored.Secret)
		parsed, err := parseOAuthCredential(stored.Secret)
		if err != nil || parsed.RefreshToken != rtWinner {
			t.Fatalf("delayed session overwrote newer refresh token (got err=%v)", err)
		}
	})

	t.Run("repeated-rotations-bound-session-redactor-memory", func(t *testing.T) {
		e := newOAuthTestEnv(t, oauthAuthBasic, "", http.MethodGet)
		defer e.s.Lock()

		const rotations = 20
		history := make([]string, 0, rotations+1)
		history = append(history, e.refreshToken)
		var rotIdx int
		e.tokenHandler = func(w http.ResponseWriter, _ *http.Request) {
			rotIdx++
			nextRT := fmt.Sprintf("RtBound%02d_%s", rotIdx, randHex(t, 12))
			history = append(history, nextRT)
			w.Header().Set("Content-Type", "application/json")
			// expires_in=0 forces a fresh rotating refresh on every call.
			_, _ = fmt.Fprintf(w, `{"access_token":"AtBound%02d_%s","token_type":"Bearer","expires_in":0,"refresh_token":%q}`, rotIdx, randHex(t, 8), nextRT)
		}

		for i := 0; i < rotations; i++ {
			if _, err := e.principal.BrokerOAuth(e.req(http.MethodGet, oauthTestAPIPrefix)); err != nil {
				t.Fatalf("rotation %d: %v", i+1, err)
			}
		}

		// Current and immediately-previous in-flight refresh tokens stay redacted;
		// older historical tokens are retired so slot size stays strictly bounded.
		if !e.s.redactor.Contains([]byte(history[len(history)-1])) {
			t.Fatal("latest rotated refresh token missing from redactor")
		}
		if !e.s.redactor.Contains([]byte(history[len(history)-2])) {
			t.Fatal("immediately-previous in-flight refresh token missing from redactor")
		}
		for i := 0; i < len(history)-2; i++ {
			if e.s.redactor.Contains([]byte(history[i])) {
				t.Fatalf("historical refresh token #%d was not retired from redactor", i)
			}
		}
		if slotLen := len(e.s.redactor.slots[e.credID]); slotLen > 4 {
			t.Fatalf("redactor slot grew to %d entries, want <= 4", slotLen)
		}
	})
}
