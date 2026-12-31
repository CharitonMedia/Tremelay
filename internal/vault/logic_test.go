package vault

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/hex"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestAuditHashVector(t *testing.T) {
	prev := make([]byte, 32)
	sum := eventHash(prev, 1, "2026-01-01T00:00:00Z", actionCreate, "abc", "", "", resultAllowed)
	got := hex.EncodeToString(sum)
	const want = "5e042f2a7cc66219aed0043ef67661d5d872a357d6c1106054b455bba75ffed5"
	if got != want {
		t.Fatalf("hash vector changed: %s", got)
	}
}

func TestVerifyChainRejectsTamper(t *testing.T) {
	ev, err := nextEvent(nil, actionCreate, "abc", "", "", resultAllowed)
	if err != nil {
		t.Fatal(err)
	}
	if err := verifyChain([]auditEvent{ev}); err != nil {
		t.Fatal(err)
	}
	ev.Result = resultDenied
	if err := verifyChain([]auditEvent{ev}); !errors.Is(err, ErrAudit) {
		t.Fatalf("tampered event: %v", err)
	}
}

func TestSuffixAllowsDenialOnly(t *testing.T) {
	id := strings.Repeat("ab", 16)
	create, err := nextEvent(nil, actionCreate, id, "", "", resultAllowed)
	if err != nil {
		t.Fatal(err)
	}
	denial, err := nextEvent([]auditEvent{create}, actionUnlock, id, "", "", resultDenied)
	if err != nil {
		t.Fatal(err)
	}
	header := fileHeader{ID: id, AuditHead: create.Hash, AuditSeq: create.Seq}
	if err := suffixAllows([]auditEvent{create, denial}, header); err != nil {
		t.Fatal(err)
	}
	forged, err := nextEvent([]auditEvent{create}, actionGet, id, "id", "api_key", resultAllowed)
	if err != nil {
		t.Fatal(err)
	}
	if err := verifyChain([]auditEvent{create, forged}); err != nil {
		t.Fatal(err)
	}
	if err := suffixAllows([]auditEvent{create, forged}, header); !errors.Is(err, ErrAudit) {
		t.Fatalf("forged allow: %v", err)
	}
	tagged, err := nextEvent([]auditEvent{create}, actionUnlock, id, strings.Repeat("cd", 16), "bearer_token", resultDenied)
	if err != nil {
		t.Fatal(err)
	}
	if err := suffixAllows([]auditEvent{create, tagged}, header); !errors.Is(err, ErrAudit) {
		t.Fatalf("tagged denial: %v", err)
	}
	idOnly, err := nextEvent([]auditEvent{create}, actionUnlock, id, strings.Repeat("ef", 16), "", resultDenied)
	if err != nil {
		t.Fatal(err)
	}
	if err := suffixAllows([]auditEvent{create, idOnly}, header); !errors.Is(err, ErrAudit) {
		t.Fatalf("id-only denial: %v", err)
	}
}

func TestSuffixRejectsBadDenialTime(t *testing.T) {
	id := strings.Repeat("ab", 16)
	const headTS = "2020-01-01T00:00:00Z"
	const laterTS = "2020-01-01T00:00:01Z"
	create, err := linkedEvent(hex.EncodeToString(make([]byte, 32)), 1, headTS, actionCreate, id, "", "", resultAllowed)
	if err != nil {
		t.Fatal(err)
	}
	header := fileHeader{ID: id, AuditHead: create.Hash, AuditSeq: create.Seq}
	same, err := denialAt(create, headTS)
	if err != nil {
		t.Fatal(err)
	}
	if err := suffixAllows([]auditEvent{create, same}, header); err != nil {
		t.Fatal(err)
	}
	later, err := denialAt(create, laterTS)
	if err != nil {
		t.Fatal(err)
	}
	if err := suffixAllows([]auditEvent{create, later}, header); err != nil {
		t.Fatal(err)
	}
	again, err := denialAt(later, laterTS)
	if err != nil {
		t.Fatal(err)
	}
	if err := suffixAllows([]auditEvent{create, later, again}, header); err != nil {
		t.Fatal(err)
	}
	reject := func(name string, ev auditEvent) {
		t.Helper()
		if err := suffixAllows([]auditEvent{create, ev}, header); !errors.Is(err, ErrAudit) {
			t.Fatalf("%s: %v", name, err)
		}
	}
	back, err := denialAt(create, "2019-12-31T23:59:59.999999999Z")
	if err != nil {
		t.Fatal(err)
	}
	reject("backdated", back)
	future, err := denialAt(create, time.Now().UTC().Add(time.Hour).Format(time.RFC3339Nano))
	if err != nil {
		t.Fatal(err)
	}
	reject("future", future)
	malformed, err := denialAt(create, "not-a-time")
	if err != nil {
		t.Fatal(err)
	}
	reject("malformed", malformed)
	padded, err := denialAt(create, "2020-01-01T00:00:01.000000000Z")
	if err != nil {
		t.Fatal(err)
	}
	reject("padded fraction", padded)
	off, err := denialAt(create, "2020-01-01T00:00:01+00:00")
	if err != nil {
		t.Fatal(err)
	}
	reject("numeric offset", off)
	backward, err := denialAt(later, headTS)
	if err != nil {
		t.Fatal(err)
	}
	if err := suffixAllows([]auditEvent{create, later, backward}, header); !errors.Is(err, ErrAudit) {
		t.Fatalf("suffix stepped backward: %v", err)
	}
}

func denialAt(prev auditEvent, ts string) (auditEvent, error) {
	return linkedEvent(prev.Hash, prev.Seq+1, ts, actionUnlock, prev.VaultID, "", "", resultDenied)
}

func linkedEvent(prevHash string, seq uint64, ts, action, vaultID, credID, credType, result string) (auditEvent, error) {
	raw, err := hex.DecodeString(prevHash)
	if err != nil || len(raw) != 32 {
		return auditEvent{}, ErrAudit
	}
	sum := eventHash(raw, seq, ts, action, vaultID, credID, credType, result)
	return auditEvent{
		V:        auditVersion,
		Seq:      seq,
		Time:     ts,
		Action:   action,
		VaultID:  vaultID,
		CredID:   credID,
		CredType: credType,
		Result:   result,
		Prev:     prevHash,
		Hash:     hex.EncodeToString(sum),
	}, nil
}

func TestRedactorHidesSecretAndPassphrase(t *testing.T) {
	secret := randBytesT(t, 24)
	pass := randBytesT(t, 24)
	var r Redactor
	r.Add(secret)
	r.Add(pass)
	msg := r.Redact("failed " + string(secret) + " using " + string(pass))
	if strings.Contains(msg, string(secret)) || strings.Contains(msg, string(pass)) {
		t.Fatal("redactor left secret material in place")
	}
	if !strings.Contains(msg, redacted) {
		t.Fatalf("redactor output = %q", msg)
	}
	var buf bytes.Buffer
	if _, err := (RedactingWriter{Dst: &buf, Redactor: &r}).Write([]byte("log " + string(secret))); err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(buf.Bytes(), secret) {
		t.Fatal("writer left secret material in place")
	}
}

func TestRedactorMatchesLongerSecretFirst(t *testing.T) {
	short := []byte("x")
	long := []byte("xSUPERSECRET")
	for _, order := range [][][]byte{{short, long}, {long, short}} {
		var r Redactor
		for _, secret := range order {
			r.Add(secret)
		}
		got := r.Redact("label " + string(long) + " tail")
		if strings.Contains(got, "SUPERSECRET") || strings.Contains(got, string(long)) {
			t.Fatalf("order %q leaked: %q", order, got)
		}
		if got != "label "+redacted+" tail" {
			t.Fatalf("order %q got %q", order, got)
		}
	}
}

func TestProductionKDFParams(t *testing.T) {
	if prodMemory != 64*1024 || prodTime != 3 || prodThreads != 4 || keyLen != 32 || saltLen != 16 {
		t.Fatalf("production KDF drifted from RFC 9106 second recommendation")
	}
	if algoArgon2id != "argon2id" {
		t.Fatal(algoArgon2id)
	}
}

func TestNoGetSecretMethod(t *testing.T) {
	sessionType := reflect.TypeOf(&Session{})
	if _, ok := sessionType.MethodByName("BrokerHTTP"); ok {
		t.Fatal("human session exports the broker")
	}
	if _, ok := sessionType.MethodByName("BrokerRequest"); ok {
		t.Fatal("human session exports the prefix-scoped broker")
	}
	if _, ok := sessionType.MethodByName("BrokerOAuth"); ok {
		t.Fatal("human session exports the OAuth broker")
	}
	if _, ok := sessionType.MethodByName("LocalAttest"); ok {
		t.Fatal("human session exports local attestation")
	}
	if _, ok := sessionType.MethodByName("SSHUserAuth"); ok {
		t.Fatal("human session exports the SSH userauth stream")
	}
	if _, ok := sessionType.MethodByName("SSHAgent"); ok {
		t.Fatal("human session exports the SSH agent conversation")
	}
	if _, ok := sessionType.MethodByName("GenerateTOTP"); ok {
		t.Fatal("human session exports TOTP generation")
	}
	if _, ok := sessionType.MethodByName("QueryDatabase"); ok {
		t.Fatal("human session exports database brokering")
	}
	if _, ok := sessionType.MethodByName("BrokerBrowserLogin"); ok {
		t.Fatal("human session exports browser form login")
	}
	for _, typ := range []reflect.Type{sessionType, reflect.TypeOf(&AgentPrincipal{})} {
		for i := 0; i < typ.NumMethod(); i++ {
			name := strings.ToLower(typ.Method(i).Name)
			if strings.Contains(name, "getsecret") || strings.Contains(name, "secretvalue") || strings.Contains(name, "dumpheader") || strings.Contains(name, "debugsecret") || name == "secret" {
				t.Fatal(typ.Method(i).Name)
			}
		}
	}
	typ := reflect.TypeOf(&AgentPrincipal{})
	if typ.NumMethod() != 11 {
		t.Fatalf("agent method count %d", typ.NumMethod())
	}
	for i := 0; i < typ.NumMethod(); i++ {
		m := typ.Method(i)
		switch m.Name {
		case "Capabilities":
			if m.Type.NumIn() != 1 {
				t.Fatal("Capabilities accepts a caller argument")
			}
		case "Authorize":
			if m.Type.NumIn() != 4 {
				t.Fatalf("Authorize arity %d", m.Type.NumIn())
			}
			for j := 1; j < m.Type.NumIn(); j++ {
				if m.Type.In(j).Kind() != reflect.String {
					t.Fatalf("Authorize arg %d is %s", j, m.Type.In(j))
				}
			}
		case "BrokerHTTP":
			if m.Type.NumIn() != 2 || m.Type.NumOut() != 2 {
				t.Fatalf("BrokerHTTP signature in %d out %d", m.Type.NumIn(), m.Type.NumOut())
			}
			req := m.Type.In(1)
			if req != reflect.TypeOf(HTTPBrokerRequest{}) || req.NumField() != 3 {
				t.Fatalf("broker request %s", req)
			}
			for j := 0; j < req.NumField(); j++ {
				f := req.Field(j)
				if f.Type.Kind() != reflect.String {
					t.Fatal(f.Name)
				}
				switch f.Name {
				case "CredentialID", "Method", "Target":
				default:
					t.Fatal(f.Name)
				}
			}
			resp := m.Type.Out(0)
			if resp != reflect.TypeOf(HTTPBrokerResponse{}) || resp.NumField() != 1 {
				t.Fatalf("broker response %s", resp)
			}
			field := resp.Field(0)
			if field.Name != "StatusCode" || field.Type.Kind() != reflect.Int {
				t.Fatalf("broker response field %s", field.Name)
			}
		case "BrokerRequest", "BrokerOAuth":
			if m.Type.NumIn() != 2 || m.Type.NumOut() != 2 {
				t.Fatalf("%s signature in %d out %d", m.Name, m.Type.NumIn(), m.Type.NumOut())
			}
			req := m.Type.In(1)
			if req != reflect.TypeOf(HTTPRequest{}) || req.NumField() != 7 {
				t.Fatalf("broker request %s", req)
			}
			// The request cannot name a credential value, an authorization
			// header, a redirect policy, or a destination outside the grant.
			wantReq := map[string]reflect.Kind{
				"CredentialID": reflect.String, "Origin": reflect.String, "Method": reflect.String,
				"Path": reflect.String, "Query": reflect.String, "Headers": reflect.Map, "Body": reflect.Slice,
			}
			for j := 0; j < req.NumField(); j++ {
				f := req.Field(j)
				if wantReq[f.Name] != f.Type.Kind() {
					t.Fatalf("broker request field %s", f.Name)
				}
			}
			resp := m.Type.Out(0)
			if resp != reflect.TypeOf(HTTPResponse{}) || resp.NumField() != 4 {
				t.Fatalf("broker response %s", resp)
			}
			wantResp := map[string]reflect.Kind{
				"StatusCode": reflect.Int, "Headers": reflect.Map, "Body": reflect.Slice, "Truncated": reflect.Bool,
			}
			for j := 0; j < resp.NumField(); j++ {
				f := resp.Field(j)
				if wantResp[f.Name] != f.Type.Kind() {
					t.Fatalf("broker response field %s", f.Name)
				}
			}
		case "LocalAttest":
			if m.Type.NumIn() != 2 || m.Type.NumOut() != 2 {
				t.Fatalf("LocalAttest signature in %d out %d", m.Type.NumIn(), m.Type.NumOut())
			}
			req := m.Type.In(1)
			if req != reflect.TypeOf(LocalAttestRequest{}) || req.NumField() != 3 {
				t.Fatalf("attest request %s", req)
			}
			for j := 0; j < req.NumField(); j++ {
				f := req.Field(j)
				switch f.Name {
				case "CredentialID", "Resource":
					if f.Type.Kind() != reflect.String {
						t.Fatal(f.Name)
					}
				case "Payload":
					if f.Type.Kind() != reflect.Slice || f.Type.Elem().Kind() != reflect.Uint8 {
						t.Fatal(f.Name)
					}
				default:
					t.Fatal(f.Name)
				}
			}
			resp := m.Type.Out(0)
			if resp != reflect.TypeOf(LocalAttestation{}) || resp.NumField() != 5 {
				t.Fatalf("attest response %s", resp)
			}
			for j := 0; j < resp.NumField(); j++ {
				f := resp.Field(j)
				switch f.Name {
				case "Signature":
					if f.Type.Kind() != reflect.Array || f.Type.Len() != 64 {
						t.Fatal(f.Name)
					}
				case "PublicKey":
					if f.Type.Kind() != reflect.Array || f.Type.Len() != 32 {
						t.Fatal(f.Name)
					}
				case "Domain", "Purpose", "Resource":
					if f.Type.Kind() != reflect.String {
						t.Fatal(f.Name)
					}
				default:
					t.Fatal(f.Name)
				}
			}
		case "SSHUserAuth":
			if m.Type.NumIn() != 2 || m.Type.NumOut() != 2 {
				t.Fatalf("SSHUserAuth signature in %d out %d", m.Type.NumIn(), m.Type.NumOut())
			}
			if m.Type.In(1).Kind() != reflect.String {
				t.Fatal("SSHUserAuth accepts more than a grant id")
			}
			if m.Type.Out(0) != reflect.TypeOf(&SSHUserAuth{}) {
				t.Fatal(m.Type.Out(0))
			}
		case "SSHAgent":
			if m.Type.NumIn() != 1 || m.Type.NumOut() != 2 {
				t.Fatalf("SSHAgent signature in %d out %d", m.Type.NumIn(), m.Type.NumOut())
			}
			if m.Type.Out(0) != reflect.TypeOf(&SSHAgent{}) {
				t.Fatal(m.Type.Out(0))
			}
		case "GenerateTOTP":
			if m.Type.NumIn() != 2 || m.Type.NumOut() != 2 {
				t.Fatalf("GenerateTOTP signature in %d out %d", m.Type.NumIn(), m.Type.NumOut())
			}
			req := m.Type.In(1)
			if req != reflect.TypeOf(TOTPGenerateRequest{}) || req.NumField() != 2 {
				t.Fatalf("totp request %s", req)
			}
			for j := 0; j < req.NumField(); j++ {
				f := req.Field(j)
				if f.Type.Kind() != reflect.String {
					t.Fatal(f.Name)
				}
				switch f.Name {
				case "CredentialID", "Resource":
				default:
					t.Fatal(f.Name)
				}
			}
			resp := m.Type.Out(0)
			if resp != reflect.TypeOf(TOTPCode{}) || resp.NumField() != 2 {
				t.Fatalf("totp response %s", resp)
			}
			for j := 0; j < resp.NumField(); j++ {
				f := resp.Field(j)
				switch f.Name {
				case "Code":
					if f.Type.Kind() != reflect.String {
						t.Fatal(f.Name)
					}
				case "ExpiresAt":
					if f.Type != reflect.TypeOf(time.Time{}) {
						t.Fatal(f.Name)
					}
				default:
					t.Fatal(f.Name)
				}
			}
		case "QueryDatabase":
			if m.Type.NumIn() != 3 || m.Type.NumOut() != 2 {
				t.Fatalf("QueryDatabase signature in %d out %d", m.Type.NumIn(), m.Type.NumOut())
			}
			if m.Type.In(1) != reflect.TypeOf((*context.Context)(nil)).Elem() {
				t.Fatalf("QueryDatabase arg 1 %s", m.Type.In(1))
			}
			req := m.Type.In(2)
			if req != reflect.TypeOf(DBQueryRequest{}) || req.NumField() != 3 {
				t.Fatalf("db query request %s", req)
			}
			for j := 0; j < req.NumField(); j++ {
				f := req.Field(j)
				switch f.Name {
				case "CredentialID", "Resource":
					if f.Type.Kind() != reflect.String {
						t.Fatal(f.Name)
					}
				case "Params":
					if f.Type.Kind() != reflect.Map {
						t.Fatal(f.Name)
					}
				default:
					t.Fatal(f.Name)
				}
			}
			resp := m.Type.Out(0)
			if resp != reflect.TypeOf(DBQueryResponse{}) || resp.NumField() != 3 {
				t.Fatalf("db query response %s", resp)
			}
			for j := 0; j < resp.NumField(); j++ {
				f := resp.Field(j)
				switch f.Name {
				case "StatementID":
					if f.Type.Kind() != reflect.String {
						t.Fatal(f.Name)
					}
				case "Columns", "Rows":
					if f.Type.Kind() != reflect.Slice {
						t.Fatal(f.Name)
					}
				default:
					t.Fatal(f.Name)
				}
			}
		case "BrokerBrowserLogin":
			if m.Type.NumIn() != 3 || m.Type.NumOut() != 2 {
				t.Fatalf("BrokerBrowserLogin signature in %d out %d", m.Type.NumIn(), m.Type.NumOut())
			}
			if m.Type.In(1) != reflect.TypeOf((*context.Context)(nil)).Elem() {
				t.Fatalf("browser login arg 1 %s", m.Type.In(1))
			}
			req := m.Type.In(2)
			if req != reflect.TypeOf(BrowserLoginRequest{}) || req.NumField() != 2 {
				t.Fatalf("browser login request %s", req)
			}
			for j := 0; j < req.NumField(); j++ {
				f := req.Field(j)
				if f.Type.Kind() != reflect.String {
					t.Fatal(f.Name)
				}
				switch f.Name {
				case "CredentialID", "Resource":
				default:
					t.Fatal(f.Name)
				}
			}
			resp := m.Type.Out(0)
			if resp != reflect.TypeOf(BrowserLoginReceipt{}) || resp.NumField() != 5 {
				t.Fatalf("browser login receipt %s", resp)
			}
			for j := 0; j < resp.NumField(); j++ {
				f := resp.Field(j)
				switch f.Name {
				case "Outcome", "TemplateID":
					if f.Type.Kind() != reflect.String {
						t.Fatal(f.Name)
					}
				case "StatusCode":
					if f.Type.Kind() != reflect.Int {
						t.Fatal(f.Name)
					}
				case "TemplateRev":
					if f.Type.Kind() != reflect.Uint64 {
						t.Fatal(f.Name)
					}
				case "SubmittedAt":
					if f.Type != reflect.TypeOf(time.Time{}) {
						t.Fatal(f.Name)
					}
				default:
					t.Fatal(f.Name)
				}
			}
		default:
			t.Fatal(m.Name)
		}
		for j := 0; j < m.Type.NumOut(); j++ {
			out := m.Type.Out(j)
			if out.Kind() == reflect.Slice && out.Elem().Kind() == reflect.Uint8 {
				t.Fatalf("%s returns a byte slice", m.Name)
			}
		}
	}
	fields := reflect.TypeOf(AgentPrincipal{})
	for i := 0; i < fields.NumField(); i++ {
		if fields.Field(i).Type == reflect.TypeOf(&Session{}) {
			t.Fatal("AgentPrincipal holds *Session")
		}
	}
	for _, stream := range []reflect.Type{reflect.TypeOf(&SSHUserAuth{}), reflect.TypeOf(&SSHAgent{})} {
		for i := 0; i < stream.NumMethod(); i++ {
			name := stream.Method(i).Name
			switch name {
			case "Serve", "Close":
			default:
				t.Fatal(name)
			}
		}
		for i := 0; i < stream.Elem().NumField(); i++ {
			if stream.Elem().Field(i).Type == reflect.TypeOf(&Session{}) {
				t.Fatalf("%s holds *Session", stream)
			}
		}
	}
}

func TestCapabilityChainBindsAgent(t *testing.T) {
	id := strings.Repeat("ab", 16)
	create, err := nextEvent(nil, actionCreate, id, "", "", resultAllowed)
	if err != nil {
		t.Fatal(err)
	}
	grant, err := nextAudit([]auditEvent{create}, id, auditEvent{
		Action:    actionGrantCreate,
		Result:    resultAllowed,
		AgentID:   id,
		GrantID:   strings.Repeat("cd", 16),
		CredType:  "api_key",
		Operation: OpHTTPRequest,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := verifyChain([]auditEvent{create, grant}); err != nil {
		t.Fatal(err)
	}
	grant.AgentID = strings.Repeat("ef", 16)
	if err := verifyChain([]auditEvent{create, grant}); !errors.Is(err, ErrAudit) {
		t.Fatalf("rebound agent: %v", err)
	}
	header := fileHeader{ID: id, AuditHead: create.Hash, AuditSeq: create.Seq}
	if err := suffixAllows([]auditEvent{create, grant}, header); !errors.Is(err, ErrAudit) {
		t.Fatalf("capability suffix: %v", err)
	}
	prev := make([]byte, 32)
	v1 := eventHash(prev, 1, "2026-01-01T00:00:00Z", actionAuthorize, "abc", "", "", resultAllowed)
	v2 := eventHashV2(prev, 1, "2026-01-01T00:00:00Z", actionAuthorize, "abc", "", "", resultAllowed, "", "", "")
	if bytes.Equal(v1, v2) {
		t.Fatal("v2 hash collapsed into v1")
	}
}

func TestShortPassphraseRejected(t *testing.T) {
	path := filepath.Join(t.TempDir(), "vault.db")
	if _, err := Create(path, []byte("short"), nil); !errors.Is(err, ErrInvalid) {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
}

func TestLiteralPassphraseIsNotRejected(t *testing.T) {
	// The KDF identifier is stored as a constant. A passphrase that happens
	// to equal it is not a copy of that passphrase into the vault header.
	path := filepath.Join(t.TempDir(), "vault.db")
	pass := []byte(algoArgon2id)
	session, err := Create(path, pass, nil)
	if err != nil {
		t.Fatal(err)
	}
	sentinel := randBytesT(t, 32)
	if _, err := session.Put("label", "generic", sentinel, PutOptions{}); err != nil {
		session.Lock()
		t.Fatal(err)
	}
	session.Lock()
	assertAbsent(t, readAll(t, path), sentinel)
	opened, err := Unlock(path, pass, nil)
	if err != nil {
		t.Fatal(err)
	}
	opened.Lock()
}

func TestTruncatedVaultRejected(t *testing.T) {
	path := filepath.Join(t.TempDir(), "vault.db")
	if err := os.WriteFile(path, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	pass := randBytesT(t, 16)
	_, err := Unlock(path, pass, nil)
	if !errors.Is(err, ErrCorrupt) {
		t.Fatal(err)
	}
	if bytes.Contains([]byte(err.Error()), pass) {
		t.Fatal("error contains passphrase")
	}
}

func TestHostileKDFRejectedWithoutDerivation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "vault.db")
	db, err := createDB(path)
	if err != nil {
		t.Fatal(err)
	}
	_, err = db.Exec(`INSERT INTO vault (
		id, format_version, root, kdf_algorithm, kdf_salt, kdf_time, kdf_memory, kdf_threads, kdf_key_len,
		wrap_nonce, wrapped_dek, data_nonce, encrypted_document, audit_head, audit_seq
	) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		strings.Repeat("ab", 16), formatVersion, rootPassphrase, algoArgon2id, bytes.Repeat([]byte{7}, 16),
		3, int64(1)<<31, 4, keyLen,
		bytes.Repeat([]byte{1}, nonceLen), bytes.Repeat([]byte{2}, keyLen+16),
		bytes.Repeat([]byte{3}, nonceLen), bytes.Repeat([]byte{4}, 32),
		strings.Repeat("cd", 32), 1,
	)
	if err != nil {
		db.Close()
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	pass := randBytesT(t, 16)
	_, err = Unlock(path, pass, nil)
	if !errors.Is(err, ErrCorrupt) {
		t.Fatal(err)
	}
	if bytes.Contains([]byte(err.Error()), pass) {
		t.Fatal("error contains passphrase")
	}
}

func TestDatabasePragmasAndExistingFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "vault.db")
	db, err := createDB(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	dsn, err := sqliteDSN(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(dsn, "mode=rw") || strings.Contains(dsn, "mode=rwc") {
		t.Fatal(dsn)
	}
	opened, err := openDB(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := assertDurable(opened); err != nil {
		opened.Close()
		t.Fatal(err)
	}
	opened.Close()
	if _, err := createDB(path); !errors.Is(err, ErrInvalid) {
		t.Fatal(err)
	}
	missing := filepath.Join(t.TempDir(), "missing.db")
	if _, err := Unlock(missing, randBytesT(t, 16), nil); !errors.Is(err, ErrInvalid) {
		t.Fatal(err)
	}
	if _, err := os.Stat(missing); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("unlock created a database")
	}
}

func TestFreshConnectionReportsRequiredPragmas(t *testing.T) {
	path := filepath.Join(t.TempDir(), "vault.db")
	created, err := createDB(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := created.Close(); err != nil {
		t.Fatal(err)
	}
	dsn, err := sqliteDSN(path)
	if err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(dsn)
	if err != nil {
		t.Fatal(err)
	}
	got := u.Query()["_pragma"]
	for _, want := range []string{
		"busy_timeout(5000)",
		"foreign_keys(ON)",
		"journal_mode(DELETE)",
		"synchronous(FULL)",
	} {
		if !slices.Contains(got, want) {
			t.Fatalf("dsn _pragma=%v, missing %s", got, want)
		}
	}

	fresh, err := sql.Open("sqlite", dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { fresh.Close() })
	fresh.SetMaxOpenConns(1)

	var mode string
	if err := fresh.QueryRow(`PRAGMA journal_mode`).Scan(&mode); err != nil {
		t.Fatal(err)
	}
	if !strings.EqualFold(mode, "delete") {
		t.Fatalf("journal_mode=%q", mode)
	}
	var syncMode int
	if err := fresh.QueryRow(`PRAGMA synchronous`).Scan(&syncMode); err != nil {
		t.Fatal(err)
	}
	if syncMode != 2 {
		t.Fatalf("synchronous=%d", syncMode)
	}
	var fk int
	if err := fresh.QueryRow(`PRAGMA foreign_keys`).Scan(&fk); err != nil {
		t.Fatal(err)
	}
	if fk != 1 {
		t.Fatalf("foreign_keys=%d", fk)
	}
	var busy int
	if err := fresh.QueryRow(`PRAGMA busy_timeout`).Scan(&busy); err != nil {
		t.Fatal(err)
	}
	if busy != 5000 {
		t.Fatalf("busy_timeout=%d", busy)
	}
}
