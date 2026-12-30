package vault

import (
	"bytes"
	"encoding/base32"
	"encoding/json"
	"errors"
	"log"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// RFC 6238 Appendix B test vector seed: ASCII "12345678901234567890" (20 bytes).
const rfc6238SHA1Seed = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"

func TestParseTOTPSeed(t *testing.T) {
	// Valid cases across lengths 10..128 bytes, case, canonical padding, and single trailing newline.
	for _, n := range []int{10, 11, 12, 13, 14, 16, 20, 32, 64, 128} {
		raw := bytes.Repeat([]byte{byte(0x41 + n%26)}, n)
		unpadded := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(raw)
		padded := base32.StdEncoding.EncodeToString(raw)
		for _, in := range [][]byte{
			[]byte(unpadded),
			[]byte(strings.ToLower(unpadded)),
			[]byte(padded),
			[]byte(strings.ToLower(padded)),
			[]byte(unpadded + "\n"),
			[]byte(padded + "\r\n"),
		} {
			got, err := parseTOTPSeed(in)
			if err != nil {
				t.Fatalf("len %d (%q): unexpected err %v", n, in, err)
			}
			if string(got) != unpadded {
				t.Fatalf("len %d: canonical %q want %q", n, got, unpadded)
			}
			wipe(got)
		}
	}

	// 11-byte seed has 2 trailing unused bits in its 18th Base32 char (base32.StdEncoding).
	raw11 := []byte("12345678901")
	valid11 := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(raw11)
	// Flip the low pad bit on the final Base32 symbol ('E' -> 'F').
	badPadBitUnpadded := valid11[:len(valid11)-1] + "F"
	badPadBitPadded := badPadBitUnpadded + "======"

	short9 := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(bytes.Repeat([]byte{0x22}, 9))
	long129 := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(bytes.Repeat([]byte{0x22}, 129))
	sentinel := []byte("SENTINEL-NOT-BASE32-SECRET-VALUE-99999")

	rejected := [][]byte{
		nil,
		{},
		[]byte("\n"),
		[]byte("\r\n"),
		[]byte(short9),
		[]byte(long129),
		bytes.Repeat([]byte{'A'}, totpMaxEncodedSeed+1),
		[]byte("otpauth://totp/Example:alice@example.com?secret=" + rfc6238SHA1Seed + "&issuer=Example"),
		[]byte(rfc6238SHA1Seed + "\n\n"),
		[]byte(" " + rfc6238SHA1Seed),
		[]byte(rfc6238SHA1Seed + " "),
		[]byte("GEZD GNBV GY3T QOJQ"),
		[]byte("GEZD-GNBV-GY3T-QOJQ"),
		[]byte("GEZDGNBVGY3TQOJQ\x00"),
		[]byte(valid11 + "="),        // non-multiple-of-8 padding
		[]byte("GEZD=GNBVGY3TQOJQ"),  // mid-string padding
		[]byte(badPadBitUnpadded),    // non-zero unused pad bits
		[]byte(badPadBitPadded),      // non-zero unused pad bits with padding
		[]byte("GEZDGNBVGY3TQOJQ01"), // invalid Base32 digits 0, 1
		[]byte("GEZDGNBVGY3TQOJQ89"), // invalid Base32 digits 8, 9
		sentinel,
	}
	for i, in := range rejected {
		got, err := parseTOTPSeed(in)
		wipe(got)
		if !errors.Is(err, ErrTOTPFailed) || err.Error() != ErrTOTPFailed.Error() || got != nil {
			t.Fatalf("case %d (%q): got %q, %v; want nil, ErrTOTPFailed", i, in, got, err)
		}
		if echoedSecret(err, in, sentinel) || strings.Contains(err.Error(), "base32") || strings.Contains(err.Error(), "illegal") {
			t.Fatalf("case %d echoed input or parser text: %v", i, err)
		}
	}
}

func TestTOTPGenerateRFC6238Vectors(t *testing.T) {
	_, _, s := mustCreate(t, nil)
	cred, err := s.Put("rfc6238", CredTypeTOTP, []byte(rfc6238SHA1Seed), PutOptions{})
	if err != nil {
		t.Fatal(err)
	}
	agent, err := s.CreateAgent("totp-worker")
	if err != nil {
		t.Fatal(err)
	}
	const resource = "account:rfc6238"
	if _, err := s.IssueGrant(GrantSpec{
		AgentID:      agent.ID,
		CredentialID: cred.ID,
		Operations:   []string{OpTOTPGenerate},
		Resource:     resource,
		ExpiresAt:    time.Date(3000, 1, 1, 0, 0, 0, 0, time.UTC),
	}); err != nil {
		t.Fatal(err)
	}
	principal, err := s.Agent(agent.ID)
	if err != nil {
		t.Fatal(err)
	}

	// RFC 6238 Appendix B SHA-1 test vectors (6-digit truncation of the 8-digit vectors).
	vectors := []struct {
		unix    int64
		code    string
		expires int64
	}{
		{59, "287082", 60},
		{1111111109, "081804", 1111111110}, // leading zero
		{1111111111, "050471", 1111111140}, // leading zero
		{1234567890, "005924", 1234567900}, // double leading zero (1234567890/30 = 41152263 -> next = 1234567920? check below)
		{2000000000, "279037", 2000000010},
		{20000000000, "353130", 20000000010},
	}
	for _, v := range vectors {
		wantExp := time.Unix(((v.unix/totpPeriod)+1)*totpPeriod, 0).UTC()
		s.clock = func() time.Time { return time.Unix(v.unix, 500_000_000).UTC() }
		got, err := principal.GenerateTOTP(TOTPGenerateRequest{CredentialID: cred.ID, Resource: resource})
		if err != nil {
			t.Fatalf("t=%d: %v", v.unix, err)
		}
		if got.Code != v.code {
			t.Fatalf("t=%d: code %q want %q", v.unix, got.Code, v.code)
		}
		if !got.ExpiresAt.Equal(wantExp) {
			t.Fatalf("t=%d: expires %v want %v", v.unix, got.ExpiresAt, wantExp)
		}
	}

	// Step boundary rollover: t=59 -> t=60 moves window and code.
	s.clock = func() time.Time { return time.Unix(59, 0).UTC() }
	c59, err := principal.GenerateTOTP(TOTPGenerateRequest{CredentialID: cred.ID, Resource: resource})
	if err != nil {
		t.Fatal(err)
	}
	s.clock = func() time.Time { return time.Unix(60, 0).UTC() }
	c60, err := principal.GenerateTOTP(TOTPGenerateRequest{CredentialID: cred.ID, Resource: resource})
	if err != nil {
		t.Fatal(err)
	}
	if !c59.ExpiresAt.Equal(time.Unix(60, 0).UTC()) || !c60.ExpiresAt.Equal(time.Unix(90, 0).UTC()) {
		t.Fatalf("step boundary: %v -> %v", c59.ExpiresAt, c60.ExpiresAt)
	}
	if c59.Code == c60.Code {
		t.Fatal("expected distinct codes across step boundary")
	}

	// Negative Unix timestamp fails closed.
	s.clock = func() time.Time { return time.Unix(-1, 0).UTC() }
	if got, err := principal.GenerateTOTP(TOTPGenerateRequest{CredentialID: cred.ID, Resource: resource}); !errors.Is(err, ErrTOTPFailed) || got != (TOTPCode{}) {
		t.Fatalf("negative unix time: %+v %v", got, err)
	}

	// Non-multiple-of-5 seed lengths (10, 11, 12, 13, 14, 16, 128 bytes) all generate valid 6-digit codes.
	s.clock = func() time.Time { return time.Unix(1700000000, 0).UTC() }
	for _, n := range []int{10, 11, 12, 13, 14, 16, 128} {
		encoded := base32.StdEncoding.EncodeToString(bytes.Repeat([]byte{byte(0x30 + n%10)}, n))
		c, err := s.Put("len-seed", CredTypeTOTP, []byte(encoded), PutOptions{})
		if err != nil {
			t.Fatalf("put len %d: %v", n, err)
		}
		if _, err := s.IssueGrant(GrantSpec{
			AgentID: agent.ID, CredentialID: c.ID, Operations: []string{OpTOTPGenerate},
			Resource: resource, ExpiresAt: time.Now().UTC().Add(time.Hour),
		}); err != nil {
			t.Fatalf("grant len %d: %v", n, err)
		}
		got, err := principal.GenerateTOTP(TOTPGenerateRequest{CredentialID: c.ID, Resource: resource})
		if err != nil || !validTOTPCode(got.Code) {
			t.Fatalf("generate len %d: %+v %v", n, got, err)
		}
	}
}

func TestTOTPGenerateAuthorizeAndBoundaries(t *testing.T) {
	path, pass, s := mustCreate(t, nil)
	now := time.Date(2026, 12, 29, 12, 0, 10, 0, time.UTC)
	s.clock = func() time.Time { return now }

	seedA := []byte(rfc6238SHA1Seed)
	seedB := []byte(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString([]byte("ABCDEFGHIJKLMNOPQRST")))
	totpCred, err := s.Put("prod-mfa", CredTypeTOTP, seedA, PutOptions{})
	if err != nil {
		t.Fatal(err)
	}
	badSeedCred, err := s.Put("bad-mfa", CredTypeTOTP, []byte("not-a-valid-totp-seed!"), PutOptions{})
	if err != nil {
		t.Fatal(err)
	}
	apiCred, err := s.Put("api-secret", "api_key", seedA, PutOptions{})
	if err != nil {
		t.Fatal(err)
	}
	agent, err := s.CreateAgent("worker")
	if err != nil {
		t.Fatal(err)
	}
	otherAgent, err := s.CreateAgent("other")
	if err != nil {
		t.Fatal(err)
	}
	exp := time.Now().UTC().Add(time.Hour)
	const resource = "mfa:synthetic-service"

	// Refuse invalid grant shapes at IssueGrant.
	badSpecs := []GrantSpec{
		// Class grant
		{AgentID: agent.ID, CredentialClass: CredTypeTOTP, Operations: []string{OpTOTPGenerate}, Resource: resource, ExpiresAt: exp},
		// Combined operations
		{AgentID: agent.ID, CredentialID: totpCred.ID, Operations: []string{OpTOTPGenerate, OpSign}, Resource: resource, ExpiresAt: exp},
		{AgentID: agent.ID, CredentialID: totpCred.ID, Operations: []string{OpTOTPGenerate, OpHTTPRequest}, Resource: resource, ExpiresAt: exp},
		// Wrong credential type
		{AgentID: agent.ID, CredentialID: apiCred.ID, Operations: []string{OpTOTPGenerate}, Resource: resource, ExpiresAt: exp},
		// Invalid stored seed
		{AgentID: agent.ID, CredentialID: badSeedCred.ID, Operations: []string{OpTOTPGenerate}, Resource: resource, ExpiresAt: exp},
		// Wildcard resource
		{AgentID: agent.ID, CredentialID: totpCred.ID, Operations: []string{OpTOTPGenerate}, Resource: "mfa:*", ExpiresAt: exp},
		// Extra SSH or HTTP fields
		{AgentID: agent.ID, CredentialID: totpCred.ID, Operations: []string{OpTOTPGenerate}, Resource: resource, ExpiresAt: exp, SSHUsername: "git"},
		{AgentID: agent.ID, CredentialID: totpCred.ID, Operations: []string{OpTOTPGenerate}, Resource: resource, ExpiresAt: exp, HTTPMethods: []string{"GET"}},
		{AgentID: agent.ID, CredentialID: totpCred.ID, Operations: []string{OpTOTPGenerate}, Resource: resource, ExpiresAt: exp, HTTPInject: InjectBearer},
	}
	for i, spec := range badSpecs {
		if _, err := s.IssueGrant(spec); !errors.Is(err, ErrInvalid) {
			t.Fatalf("bad spec %d: got %v want ErrInvalid", i, err)
		}
	}

	// Non-TOTP grants on the same credential never authorize totp_generate, before or after reopen.
	if _, err := s.IssueGrant(GrantSpec{
		AgentID: agent.ID, CredentialID: totpCred.ID, Operations: []string{OpSign}, Resource: resource, ExpiresAt: exp,
	}); err != nil {
		t.Fatal(err)
	}
	principal, err := s.Agent(agent.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := principal.GenerateTOTP(TOTPGenerateRequest{CredentialID: totpCred.ID, Resource: resource}); !errors.Is(err, ErrDeniedOperation) {
		t.Fatalf("sign grant authorized totp_generate: %v", err)
	}

	// Issue valid totp_generate grant.
	grant, err := s.IssueGrant(GrantSpec{
		AgentID: agent.ID, CredentialID: totpCred.ID, Operations: []string{OpTOTPGenerate}, Resource: resource, ExpiresAt: exp,
	})
	if err != nil {
		t.Fatal(err)
	}
	if grant.KeyID != "" {
		t.Fatalf("totp grant must not store key_id: %q", grant.KeyID)
	}

	// Reopen vault to prove stored totp_generate grant survives unlock and validation.
	s.Lock()
	s, err = Unlock(path, pass, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Lock()
	s.clock = func() time.Time { return now }
	principal, err = s.Agent(agent.ID)
	if err != nil {
		t.Fatal(err)
	}

	// Authorize succeeds and returns exact grant ID without revealing seed.
	if gid, err := principal.Authorize(totpCred.ID, OpTOTPGenerate, resource); err != nil || gid != grant.ID {
		t.Fatalf("authorize: %q %v", gid, err)
	}
	// get_secret probe fails closed.
	if _, err := principal.Authorize(totpCred.ID, "get_secret", resource); !errors.Is(err, ErrInvalid) {
		t.Fatalf("get_secret probe: %v", err)
	}

	// Valid generation and repeated use within same step.
	first, err := principal.GenerateTOTP(TOTPGenerateRequest{CredentialID: totpCred.ID, Resource: resource})
	if err != nil || !validTOTPCode(first.Code) {
		t.Fatalf("first generate: %+v %v", first, err)
	}
	second, err := principal.GenerateTOTP(TOTPGenerateRequest{CredentialID: totpCred.ID, Resource: resource})
	if err != nil || second != first {
		t.Fatalf("second generate: %+v %v", second, err)
	}
	if got := totpCount(t, path, resultCompleted); got != 2 {
		t.Fatalf("completed rows %d want 2", got)
	}

	// Wrong principal, credential, resource, and malformed input denied.
	otherPrincipal, err := s.Agent(otherAgent.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := otherPrincipal.GenerateTOTP(TOTPGenerateRequest{CredentialID: totpCred.ID, Resource: resource}); !errors.Is(err, ErrDeniedAgent) {
		t.Fatalf("wrong principal: %v", err)
	}
	if _, err := principal.GenerateTOTP(TOTPGenerateRequest{CredentialID: apiCred.ID, Resource: resource}); !errors.Is(err, ErrDeniedCredential) {
		t.Fatalf("wrong cred: %v", err)
	}
	if _, err := principal.GenerateTOTP(TOTPGenerateRequest{CredentialID: totpCred.ID, Resource: "mfa:other"}); !errors.Is(err, ErrDeniedScope) {
		t.Fatalf("wrong resource: %v", err)
	}
	if _, err := principal.GenerateTOTP(TOTPGenerateRequest{CredentialID: "", Resource: resource}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("empty cred: %v", err)
	}
	if _, err := principal.GenerateTOTP(TOTPGenerateRequest{CredentialID: totpCred.ID, Resource: "mfa:*"}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("wildcard resource: %v", err)
	}

	// Advisory credential health expiry does NOT block totp_generate.
	past := now.Add(-time.Minute)
	if _, err := s.SetLifecycle(totpCred.ID, LifecycleOptions{ExpiresAt: &past}); err != nil {
		t.Fatal(err)
	}
	if got, err := principal.GenerateTOTP(TOTPGenerateRequest{CredentialID: totpCred.ID, Resource: resource}); err != nil || got.Code != first.Code {
		t.Fatalf("advisory health expiry blocked totp: %+v %v", got, err)
	}

	// Replace with valid seed B changes the generated code.
	if _, err := s.Replace(totpCred.ID, seedB, LifecycleOptions{}); err != nil {
		t.Fatal(err)
	}
	replaced, err := principal.GenerateTOTP(TOTPGenerateRequest{CredentialID: totpCred.ID, Resource: resource})
	if err != nil || !validTOTPCode(replaced.Code) || replaced.Code == first.Code {
		t.Fatalf("replaced seed: %+v %v", replaced, err)
	}

	// Replace with invalid seed fails closed on both GenerateTOTP and Authorize without echoing seed.
	badSentinel := []byte("INVALID-TOTP-SENTINEL-XYZ")
	if _, err := s.Replace(totpCred.ID, badSentinel, LifecycleOptions{}); err != nil {
		t.Fatal(err)
	}
	if got, err := principal.GenerateTOTP(TOTPGenerateRequest{CredentialID: totpCred.ID, Resource: resource}); !errors.Is(err, ErrTOTPFailed) || got != (TOTPCode{}) || echoedSecret(err, badSentinel) {
		t.Fatalf("invalid replaced seed generate: %+v %v", got, err)
	}
	if _, err := principal.Authorize(totpCred.ID, OpTOTPGenerate, resource); !errors.Is(err, ErrTOTPFailed) || echoedSecret(err, badSentinel) {
		t.Fatalf("invalid replaced seed authorize: %v", err)
	}
	// Restore valid seed A.
	if _, err := s.Replace(totpCred.ID, seedA, LifecycleOptions{}); err != nil {
		t.Fatal(err)
	}

	// Non-active credential lifecycle state fails closed.
	s.creds[credIndex(s.creds, totpCred.ID)].Lifecycle.State = "archived"
	if got, err := principal.GenerateTOTP(TOTPGenerateRequest{CredentialID: totpCred.ID, Resource: resource}); !errors.Is(err, ErrTOTPFailed) || got != (TOTPCode{}) {
		t.Fatalf("non-active lifecycle: %+v %v", got, err)
	}
	s.creds[credIndex(s.creds, totpCred.ID)].Lifecycle.State = StateActive

	// Expiry stops generation.
	s.clock = func() time.Time { return exp }
	if got, err := principal.GenerateTOTP(TOTPGenerateRequest{CredentialID: totpCred.ID, Resource: resource}); !errors.Is(err, ErrDeniedExpired) || got != (TOTPCode{}) {
		t.Fatalf("expired grant: %+v %v", got, err)
	}
	s.clock = func() time.Time { return now }

	// Revocation stops generation.
	if err := s.RevokeGrant(grant.ID); err != nil {
		t.Fatal(err)
	}
	if got, err := principal.GenerateTOTP(TOTPGenerateRequest{CredentialID: totpCred.ID, Resource: resource}); !errors.Is(err, ErrDeniedRevoked) || got != (TOTPCode{}) {
		t.Fatalf("revoked grant: %+v %v", got, err)
	}

	// Locked session fails closed.
	s.Lock()
	if got, err := principal.GenerateTOTP(TOTPGenerateRequest{CredentialID: totpCred.ID, Resource: resource}); !errors.Is(err, ErrUnauthenticated) || got != (TOTPCode{}) {
		t.Fatalf("locked session: %+v %v", got, err)
	}
	if _, err := VerifyAudit(path, pass); err != nil {
		t.Fatal(err)
	}
}

func TestTOTPGrantDocumentValidation(t *testing.T) {
	now := time.Now().UTC()
	agent := strings.Repeat("ab", 16)
	cred := strings.Repeat("cd", 16)
	base := grantRecord{
		ID: strings.Repeat("ef", 16), AgentID: agent, CredentialID: cred,
		Operations: []string{OpTOTPGenerate}, Resource: "mfa:one",
		CreatedAt: now, ExpiresAt: now.Add(time.Hour),
	}
	if err := attestFixture(t, now, agent, cred, CredTypeTOTP, base); err != nil {
		t.Fatalf("valid totp grant rejected: %v", err)
	}
	bad := []grantRecord{
		func() grantRecord { g := base; g.CredentialID = ""; g.CredentialClass = CredTypeTOTP; return g }(),
		func() grantRecord { g := base; g.KeyID = strings.Repeat("ab", 32); return g }(),
		func() grantRecord { g := base; g.Operations = []string{OpSign, OpTOTPGenerate}; return g }(),
		func() grantRecord { g := base; g.SSHUsername = "git"; return g }(),
		func() grantRecord { g := base; g.HTTPMethods = []string{"GET"}; return g }(),
		func() grantRecord { g := base; g.HTTPInject = InjectBearer; return g }(),
		func() grantRecord { g := base; g.Resource = "*"; return g }(),
	}
	for i, g := range bad {
		if err := attestFixture(t, now, agent, cred, CredTypeTOTP, g); !errors.Is(err, ErrCorrupt) {
			t.Fatalf("bad document %d: got %v want ErrCorrupt", i, err)
		}
	}
	// Wrong credential type on totp_generate grant fails closed.
	if err := attestFixture(t, now, agent, cred, "api_key", base); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("wrong cred type: got %v want ErrCorrupt", err)
	}
}

func TestTOTPAuditDurabilityFaultsAndDetection(t *testing.T) {
	path, pass, s := mustCreate(t, nil)
	now := time.Unix(1234567890, 0).UTC()
	s.clock = func() time.Time { return now }

	cred, err := s.Put("mfa", CredTypeTOTP, []byte(rfc6238SHA1Seed), PutOptions{})
	if err != nil {
		t.Fatal(err)
	}
	agent, err := s.CreateAgent("worker")
	if err != nil {
		t.Fatal(err)
	}
	const resource = "mfa:audit-test"
	exp := time.Now().UTC().Add(time.Hour)
	grant, err := s.IssueGrant(GrantSpec{
		AgentID: agent.ID, CredentialID: cred.ID, Operations: []string{OpTOTPGenerate},
		Resource: resource, ExpiresAt: exp,
	})
	if err != nil {
		t.Fatal(err)
	}
	principal, err := s.Agent(agent.ID)
	if err != nil {
		t.Fatal(err)
	}
	req := TOTPGenerateRequest{CredentialID: cred.ID, Resource: resource}

	// 1. Failure on allowed write: nothing generated, no row written.
	before := len(mustAudit(t, path))
	s.commitFault = func() error { return errors.New("allowed write fault") }
	if got, err := principal.GenerateTOTP(req); err == nil || got != (TOTPCode{}) {
		t.Fatalf("allowed fault succeeded: %+v %v", got, err)
	}
	s.commitFault = nil
	if len(mustAudit(t, path)) != before {
		t.Fatal("failed allowed write appended an audit row")
	}

	// 2. Failure on completed write: allowed exists without completed, code withheld.
	s.totpFault = func() error {
		s.commitFault = func() error { return errors.New("completed write fault") }
		return nil
	}
	beforeAllowed := totpCount(t, path, resultAllowed)
	beforeCompleted := totpCount(t, path, resultCompleted)
	if got, err := principal.GenerateTOTP(req); err == nil || got != (TOTPCode{}) {
		t.Fatalf("completed fault returned code: %+v %v", got, err)
	}
	s.totpFault = nil
	s.commitFault = nil
	if totpCount(t, path, resultAllowed) != beforeAllowed+1 || totpCount(t, path, resultCompleted) != beforeCompleted {
		t.Fatal("completed fault did not leave allowed without completed")
	}

	// 3. Post-allowed fault callback: records failed and withholds code.
	s.totpFault = func() error { return errors.New("compute fault") }
	if got, err := principal.GenerateTOTP(req); !errors.Is(err, ErrTOTPFailed) || got != (TOTPCode{}) {
		t.Fatalf("post-allowed fault: %+v %v", got, err)
	}
	s.totpFault = nil
	if totpCount(t, path, resultFailed) != 1 {
		t.Fatalf("expected 1 failed row, got %d", totpCount(t, path, resultFailed))
	}

	// 4. Callback race: credential Replace during callback -> denied_credential, code withheld.
	newSeed := []byte(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString([]byte("ZZZZZZZZZZZZZZZZZZZZ")))
	s.totpFault = func() error {
		_, err := s.Replace(cred.ID, newSeed, LifecycleOptions{})
		return err
	}
	if got, err := principal.GenerateTOTP(req); !errors.Is(err, ErrDeniedCredential) || got != (TOTPCode{}) {
		t.Fatalf("callback replace: %+v %v", got, err)
	}
	s.totpFault = nil

	// 5. Callback race: grant expiry during callback -> denied_expired, code withheld.
	s.totpFault = func() error {
		now = exp.Add(time.Minute)
		return nil
	}
	if got, err := principal.GenerateTOTP(req); !errors.Is(err, ErrDeniedExpired) || got != (TOTPCode{}) {
		t.Fatalf("callback expiry: %+v %v", got, err)
	}
	s.totpFault = nil
	now = time.Unix(1234567890, 0).UTC()

	// 6. Callback race: revocation during callback -> denied_revoked (replay/high), code withheld & notifies!
	sink := &MemoryNotifier{}
	if err := s.SetNotifier(sink); err != nil {
		t.Fatal(err)
	}
	s.totpFault = func() error {
		return s.RevokeGrant(grant.ID)
	}
	if got, err := principal.GenerateTOTP(req); !errors.Is(err, ErrDeniedRevoked) || got != (TOTPCode{}) {
		t.Fatalf("callback revoke: %+v %v", got, err)
	}
	s.totpFault = nil

	// Revocation alert must be replay/high and contain no seed or code.
	notes := sink.Snapshot()
	if len(notes) != 1 || notes[0].Class != ClassReplay || notes[0].Severity != SeverityHigh || notes[0].Action != actionTOTPGenerate || notes[0].Result != resultDeniedRevoked {
		t.Fatalf("unexpected notifications: %+v", notes)
	}
	noteJSON, _ := json.Marshal(notes)
	assertNoSecrets(t, noteJSON, [][]byte{[]byte(rfc6238SHA1Seed), newSeed})

	// 7. TOTP denials do not move the broker_http repeated-denial lookback.
	if len(s.detection.Denials) != 0 {
		t.Fatalf("totp denials entered broker lookback: %+v", s.detection.Denials)
	}

	// 8. Containment policy ContainSuspendAgent suspends agent on revoked TOTP replay.
	if err := s.SetResponsePolicy(ResponsePolicy{High: ContainSuspendAgent}); err != nil {
		t.Fatal(err)
	}
	if _, err := principal.GenerateTOTP(req); !errors.Is(err, ErrDeniedRevoked) {
		t.Fatalf("revoked replay: %v", err)
	}
	if _, err := principal.GenerateTOTP(req); !errors.Is(err, ErrDeniedAgent) {
		t.Fatalf("suspended agent should be denied_agent: %v", err)
	}

	if _, err := VerifyAudit(path, pass); err != nil {
		t.Fatal(err)
	}
}

func TestTOTPAuditShape(t *testing.T) {
	vaultID := strings.Repeat("ab", 16)
	agentID := strings.Repeat("cd", 16)
	grantID := strings.Repeat("ef", 16)
	credID := strings.Repeat("12", 16)
	create, err := nextEvent(nil, actionCreate, vaultID, "", "", resultAllowed)
	if err != nil {
		t.Fatal(err)
	}
	validRows := []auditEvent{
		{Action: actionTOTPGenerate, Result: resultAllowed, AgentID: agentID, GrantID: grantID, CredID: credID, CredType: CredTypeTOTP, Operation: OpTOTPGenerate},
		{Action: actionTOTPGenerate, Result: resultCompleted, AgentID: agentID, GrantID: grantID, CredID: credID, CredType: CredTypeTOTP, Operation: OpTOTPGenerate},
		{Action: actionTOTPGenerate, Result: resultFailed, AgentID: agentID, GrantID: grantID, CredID: credID, CredType: CredTypeTOTP, Operation: OpTOTPGenerate},
		{Action: actionTOTPGenerate, Result: resultDenied, AgentID: agentID},
		{Action: actionAuthorize, Result: resultFailed, AgentID: agentID, GrantID: grantID, CredID: credID, CredType: CredTypeTOTP, Operation: OpTOTPGenerate},
		{Action: actionAgentCap, Result: resultAllowed, AgentID: agentID, GrantID: grantID, CredID: credID, CredType: CredTypeTOTP, Operation: OpTOTPGenerate},
	}
	for i, partial := range validRows {
		ev, err := nextAudit([]auditEvent{create}, vaultID, partial)
		if err != nil {
			t.Fatalf("valid %d nextAudit: %v", i, err)
		}
		if err := verifyChain([]auditEvent{create, ev}); err != nil {
			t.Fatalf("valid %d verifyChain: %v", i, err)
		}
	}
	invalidRows := []auditEvent{
		// Wrong cred type on totp_generate
		{Action: actionTOTPGenerate, Result: resultAllowed, AgentID: agentID, GrantID: grantID, CredID: credID, CredType: "api_key", Operation: OpTOTPGenerate},
		// Wrong operation on totp_generate
		{Action: actionTOTPGenerate, Result: resultAllowed, AgentID: agentID, GrantID: grantID, CredID: credID, CredType: CredTypeTOTP, Operation: OpSign},
		// totp_generate on broker_http row
		{Action: actionBroker, Result: resultAllowed, AgentID: agentID, GrantID: grantID, CredID: credID, CredType: CredTypeTOTP, Operation: OpTOTPGenerate},
		// denied_key is invalid on totp_generate
		{Action: actionTOTPGenerate, Result: resultDeniedKey, AgentID: agentID, GrantID: grantID, CredID: credID, CredType: CredTypeTOTP, Operation: OpTOTPGenerate},
		// denied_key is invalid on authorize for totp_generate
		{Action: actionAuthorize, Result: resultDeniedKey, AgentID: agentID, GrantID: grantID, CredID: credID, CredType: CredTypeTOTP, Operation: OpTOTPGenerate},
		// agent_capability allow with wrong cred type for totp_generate
		{Action: actionAgentCap, Result: resultAllowed, AgentID: agentID, GrantID: grantID, CredID: credID, CredType: "api_key", Operation: OpTOTPGenerate},
	}
	for i, partial := range invalidRows {
		ev, err := nextAudit([]auditEvent{create}, vaultID, partial)
		if err != nil {
			continue
		}
		if err := verifyChain([]auditEvent{create, ev}); !errors.Is(err, ErrAudit) {
			t.Fatalf("invalid %d accepted: %v", i, err)
		}
	}
}

func TestTOTPRedactionAndNoLeakage(t *testing.T) {
	var logs bytes.Buffer
	path, pass, s := mustCreate(t, log.New(&logs, "", 0))
	defer s.Lock()

	// Use a deterministic timestamp and RFC 6238 seed whose code is "005924".
	// Fixed audit timestamp avoids incidental collision with "005924".
	fixedAuditTime := time.Date(2026, 12, 29, 10, 11, 12, 131415000, time.UTC)
	prevAuditNow := auditNow
	auditNow = func() time.Time { return fixedAuditTime }
	t.Cleanup(func() { auditNow = prevAuditNow })

	s.clock = func() time.Time { return time.Unix(1234567890, 0).UTC() }

	// High-entropy synthetic seed (RFC 6238 vector gives "005924", plus a random sentinel test).
	seed := []byte(rfc6238SHA1Seed)
	cred, err := s.Put("redaction-mfa", CredTypeTOTP, seed, PutOptions{})
	if err != nil {
		t.Fatal(err)
	}
	agent, err := s.CreateAgent("redaction-worker")
	if err != nil {
		t.Fatal(err)
	}
	const resource = "mfa:redaction-check"
	if _, err := s.IssueGrant(GrantSpec{
		AgentID: agent.ID, CredentialID: cred.ID, Operations: []string{OpTOTPGenerate},
		Resource: resource, ExpiresAt: time.Now().UTC().Add(time.Hour),
	}); err != nil {
		t.Fatal(err)
	}

	// Verify seed IS registered in Session.redactor.
	if !s.redactor.Contains(seed) {
		t.Fatal("TOTP seed must be registered in Session.redactor")
	}

	principal, err := s.Agent(agent.ID)
	if err != nil {
		t.Fatal(err)
	}
	got, err := principal.GenerateTOTP(TOTPGenerateRequest{CredentialID: cred.ID, Resource: resource})
	if err != nil || got.Code != "005924" {
		t.Fatalf("generate: %+v %v", got, err)
	}

	// Key ADR 0035 redaction contract: the 6-digit code MUST NOT be added to Session.redactor.
	if s.redactor.Contains([]byte(got.Code)) {
		t.Fatal("6-digit TOTP code must not be added to Session.redactor")
	}
	// Unrelated log text containing that 6-digit number must NOT be falsely redacted,
	// whereas the seed MUST be redacted.
	var redactedOut bytes.Buffer
	rw := RedactingWriter{Dst: &redactedOut, Redactor: s.redactor}
	_, _ = rw.Write([]byte("request id=005924 seed=" + string(seed)))
	if !strings.Contains(redactedOut.String(), "id=005924") {
		t.Fatalf("unrelated 6-digit number was falsely redacted: %q", redactedOut.String())
	}
	if strings.Contains(redactedOut.String(), string(seed)) || !strings.Contains(redactedOut.String(), "seed="+redacted) {
		t.Fatalf("seed was not redacted: %q", redactedOut.String())
	}

	// Neither the seed nor the 6-digit code may appear in logs or audit rows.
	if strings.Contains(logs.String(), string(seed)) || strings.Contains(logs.String(), got.Code) {
		t.Fatalf("logs leaked seed or code: %q", logs.String())
	}
	rows := mustAudit(t, path)
	auditJSON, err := json.Marshal(rows)
	if err != nil {
		t.Fatal(err)
	}
	assertNoSecrets(t, auditJSON, [][]byte{seed, []byte("12345678901234567890")})
	// Check every non-hash field of every audit row for the 6-digit code (hashes are random SHA-256 hex).
	for _, ev := range rows {
		if strings.Contains(ev.Time, got.Code) || strings.Contains(ev.Action, got.Code) ||
			strings.Contains(ev.Result, got.Code) || strings.Contains(ev.Operation, got.Code) ||
			strings.Contains(ev.Reasons, got.Code) {
			t.Fatalf("audit row leaked code: %+v", ev)
		}
	}
	// Raw SQLite vault bytes must never contain the plaintext seed.
	dbBytes, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	assertNoSecrets(t, dbBytes, [][]byte{seed, []byte("12345678901234567890")})
	if _, err := VerifyAudit(path, pass); err != nil {
		t.Fatal(err)
	}
}

func TestAgentCapAndMCPTOTP(t *testing.T) {
	for _, revision := range []string{mcpProtocolRevision, mcpStdio20251125, mcpStdio20250618} {
		t.Run(revision, func(t *testing.T) {
			var logs bytes.Buffer
			path, pass, s := mustCreate(t, log.New(&logs, "", 0))
			defer s.Lock()
			now := time.Unix(1111111109, 0).UTC() // RFC 6238 code "081804" (leading zero)
			s.clock = func() time.Time { return now }

			seed := []byte(rfc6238SHA1Seed)
			cred, err := s.Put("mcp-mfa", CredTypeTOTP, seed, PutOptions{})
			if err != nil {
				t.Fatal(err)
			}
			agent, err := s.CreateAgent("mcp-totp-agent")
			if err != nil {
				t.Fatal(err)
			}
			otherAgent, err := s.CreateAgent("mcp-other-agent")
			if err != nil {
				t.Fatal(err)
			}
			const resource = "mfa:mcp-demo"
			exp := time.Now().UTC().Add(time.Hour)
			grant1, err := s.IssueGrant(GrantSpec{
				AgentID: agent.ID, CredentialID: cred.ID, Operations: []string{OpTOTPGenerate},
				Resource: resource, ExpiresAt: exp,
			})
			if err != nil {
				t.Fatal(err)
			}
			// Duplicate active grant to verify non-retargeting after grant1 is revoked.
			grant2, err := s.IssueGrant(GrantSpec{
				AgentID: agent.ID, CredentialID: cred.ID, Operations: []string{OpTOTPGenerate},
				Resource: resource, ExpiresAt: exp,
			})
			if err != nil {
				t.Fatal(err)
			}

			capAdapter := bindCap(t, s, agent.ID)
			client := mcpNetworkClient(t, capAdapter, revision)

			// 1. list_capabilities exposes both grants with 5-field entries (no key_id, credID, or seed).
			listRes := mustCall(t, client, toolList, map[string]any{})
			entries := entriesOf(t, listRes)
			if len(entries) != 2 {
				t.Fatalf("entries len %d want 2", len(entries))
			}
			for _, e := range entries {
				if e["operation"] != OpTOTPGenerate || e["resource"] != resource || e["status"] != GrantActive {
					t.Fatalf("unexpected entry: %+v", e)
				}
				if _, hasKey := e["key_id"]; hasKey {
					t.Fatalf("totp entry exposed key_id: %+v", e)
				}
				if _, hasMethods := e["methods"]; hasMethods {
					t.Fatalf("totp entry exposed methods: %+v", e)
				}
			}
			// Identify handle bound to grant1 (list sorts by grantID).
			idx1 := 0
			if grant2.ID < grant1.ID {
				idx1 = 1
			}
			handle1 := entries[idx1]["handle"].(string)
			handle2 := entries[1-idx1]["handle"].(string)

			// 2. describe_capability succeeds for handle1.
			descRes := mustCall(t, client, toolDescribe, map[string]any{"handle": handle1})
			descObj := toolObject(t, descRes)
			if descRes.IsError || descObj["operation"] != OpTOTPGenerate || descObj["status"] != GrantActive {
				t.Fatalf("describe: %+v", descObj)
			}

			// 3. invoke_capability with handle only returns RFC 6238 code & expires_at.
			invRes := mustCall(t, client, toolInvoke, map[string]any{"handle": handle1})
			invObj := toolObject(t, invRes)
			if invRes.IsError || len(invObj) != 2 || invObj["code"] != "081804" || invObj["expires_at"] != "2005-03-18T01:58:30Z" {
				t.Fatalf("invoke: isErr=%v obj=%+v", invRes.IsError, invObj)
			}

			// 4. Malformed arguments (payload or HTTP fields) on totp_generate handle are denied.
			badPayload := mustCall(t, client, toolInvoke, invokeArgs(handle1, []byte("extra")))
			if !badPayload.IsError || badPayload.StructuredContent != nil {
				t.Fatalf("totp invoke accepted payload: %+v", badPayload)
			}
			badHTTP := mustCall(t, client, toolInvoke, map[string]any{"handle": handle1, "method": "GET", "path": "/"})
			if !badHTTP.IsError || badHTTP.StructuredContent != nil {
				t.Fatalf("totp invoke accepted http args: %+v", badHTTP)
			}

			// 5. Foreign handle from another adapter is rejected as unknown_handle.
			otherCap := bindCap(t, s, otherAgent.ID)
			otherClient := mcpNetworkClient(t, otherCap, revision)
			foreignRes := mustCall(t, otherClient, toolInvoke, map[string]any{"handle": handle1})
			if !foreignRes.IsError || !strings.Contains(toolText(t, foreignRes), capUnknownHandle) {
				t.Fatalf("foreign handle: %+v", foreignRes)
			}

			// 6. Revoking grant1 denies handle1 even though grant2 is active (no retargeting).
			if err := s.RevokeGrant(grant1.ID); err != nil {
				t.Fatal(err)
			}
			revokedRes := mustCall(t, client, toolInvoke, map[string]any{"handle": handle1})
			if !revokedRes.IsError || !strings.Contains(toolText(t, revokedRes), capDeniedRevoked) {
				t.Fatalf("revoked handle1: %+v", revokedRes)
			}
			// handle2 still works.
			stillOK := mustCall(t, client, toolInvoke, map[string]any{"handle": handle2})
			if stillOK.IsError || toolObject(t, stillOK)["code"] != "081804" {
				t.Fatalf("handle2 after grant1 revoke: %+v", stillOK)
			}

			// 7. Replacing credential bumps credGen -> old handle2 shows revoked and fails invoke;
			// fresh adapter discovers new generation and returns new code.
			newSeed := []byte(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString([]byte("09876543210987654321")))
			if _, err := s.Replace(cred.ID, newSeed, LifecycleOptions{}); err != nil {
				t.Fatal(err)
			}
			staleDesc := mustCall(t, client, toolDescribe, map[string]any{"handle": handle2})
			if staleDesc.IsError || toolObject(t, staleDesc)["status"] != GrantRevoked {
				t.Fatalf("stale describe after replace: %+v", staleDesc)
			}
			staleInvoke := mustCall(t, client, toolInvoke, map[string]any{"handle": handle2})
			if !staleInvoke.IsError || staleInvoke.StructuredContent != nil {
				t.Fatalf("stale handle2 succeeded after replace: %+v", staleInvoke)
			}
			freshCap := bindCap(t, s, agent.ID)
			freshClient := mcpNetworkClient(t, freshCap, revision)
			freshEntries := entriesOf(t, mustCall(t, freshClient, toolList, map[string]any{}))
			var freshHandle2 string
			for _, e := range freshEntries {
				if e["status"] == GrantActive {
					freshHandle2 = e["handle"].(string)
				}
			}
			if freshHandle2 == "" {
				t.Fatalf("fresh adapter did not find active grant2: %+v", freshEntries)
			}
			freshInv := mustCall(t, freshClient, toolInvoke, map[string]any{"handle": freshHandle2})
			freshObj := toolObject(t, freshInv)
			if freshInv.IsError || !validTOTPCode(freshObj["code"].(string)) || freshObj["code"] == "081804" {
				t.Fatalf("fresh invoke after replace: %+v", freshObj)
			}

			// 8. Replacing with invalid seed + fresh adapter returns totp_failed.
			if _, err := s.Replace(cred.ID, []byte("BAD-SEED-SENTINEL"), LifecycleOptions{}); err != nil {
				t.Fatal(err)
			}
			brokenCap := bindCap(t, s, agent.ID)
			brokenClient := mcpNetworkClient(t, brokenCap, revision)
			brokenEntries := entriesOf(t, mustCall(t, brokenClient, toolList, map[string]any{}))
			var brokenHandle string
			for _, e := range brokenEntries {
				if e["status"] == GrantActive {
					brokenHandle = e["handle"].(string)
				}
			}
			brokenInv := mustCall(t, brokenClient, toolInvoke, map[string]any{"handle": brokenHandle})
			if !brokenInv.IsError || !strings.Contains(toolText(t, brokenInv), capTOTPFailed) || strings.Contains(toolText(t, brokenInv), "BAD-SEED-SENTINEL") {
				t.Fatalf("broken seed invoke: %+v", brokenInv)
			}

			// 9. Audit write failure over MCP returns JSON-RPC internal error with no code.
			if _, err := s.Replace(cred.ID, seed, LifecycleOptions{}); err != nil {
				t.Fatal(err)
			}
			auditCap := bindCap(t, s, agent.ID)
			auditClient := mcpNetworkClient(t, auditCap, revision)
			var auditHandle string
			for _, e := range entriesOf(t, mustCall(t, auditClient, toolList, map[string]any{})) {
				if e["status"] == GrantActive {
					auditHandle = e["handle"].(string)
				}
			}
			s.commitFault = func() error { return errors.New("mcp audit fault") }
			res, err := auditClient.cs.CallTool(t.Context(), &mcp.CallToolParams{Name: toolInvoke, Arguments: map[string]any{"handle": auditHandle}})
			s.commitFault = nil
			if err == nil || (res != nil && !res.IsError) {
				t.Fatalf("mcp audit fault returned result: %+v %v", res, err)
			}

			// Verify no seed leaked into logs or audit chain.
			assertNoSecrets(t, logs.Bytes(), [][]byte{seed, newSeed, []byte("BAD-SEED-SENTINEL")})
			if _, err := VerifyAudit(path, pass); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestTOTPWithWitness(t *testing.T) {
	dir := t.TempDir()
	vaultPath := filepath.Join(dir, "vault.db")
	witnessDir := filepath.Join(t.TempDir(), "witness")
	if err := CreateWitnessDir(witnessDir); err != nil {
		t.Fatal(err)
	}
	witnessPath := filepath.Join(witnessDir, "vault.witness")
	pass := []byte("witness-totp-passphrase-" + randHex(t, 8))

	s, err := CreateWithWitness(vaultPath, witnessPath, pass, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Lock()
	s.clock = func() time.Time { return time.Unix(59, 0).UTC() }

	cred, err := s.Put("witness-mfa", CredTypeTOTP, []byte(rfc6238SHA1Seed), PutOptions{})
	if err != nil {
		t.Fatal(err)
	}
	agent, err := s.CreateAgent("witness-agent")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.IssueGrant(GrantSpec{
		AgentID: agent.ID, CredentialID: cred.ID, Operations: []string{OpTOTPGenerate},
		Resource: "mfa:witness", ExpiresAt: time.Now().UTC().Add(time.Hour),
	}); err != nil {
		t.Fatal(err)
	}
	principal, err := s.Agent(agent.ID)
	if err != nil {
		t.Fatal(err)
	}
	got, err := principal.GenerateTOTP(TOTPGenerateRequest{CredentialID: cred.ID, Resource: "mfa:witness"})
	if err != nil || got.Code != "287082" {
		t.Fatalf("witness totp: %+v %v", got, err)
	}
	s.Lock()
	if _, _, err := VerifyAuditWithWitness(vaultPath, witnessPath, pass); err != nil {
		t.Fatalf("VerifyAuditWithWitness: %v", err)
	}
}

func totpCount(t *testing.T, path, result string) int {
	t.Helper()
	n := 0
	for _, ev := range mustAudit(t, path) {
		if ev.Action == actionTOTPGenerate && ev.Result == result {
			n++
		}
	}
	return n
}

func toolText(t *testing.T, res *mcp.CallToolResult) string {
	t.Helper()
	if res == nil || len(res.Content) == 0 {
		return ""
	}
	tc, ok := res.Content[0].(*mcp.TextContent)
	if !ok {
		return ""
	}
	return tc.Text
}
