package vault

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"log"
	"os"
	"testing"
)

// TestAgentTokenAuthentication is the ADR 0024 authentication contract: the
// principal comes only from the token, the vault keeps only its digest, and
// every attempt leaves exactly one secret-free daemon_auth row.
func TestAgentTokenAuthentication(t *testing.T) {
	var logs bytes.Buffer
	path, pass, session := mustCreate(t, log.New(&logs, "", 0))
	agent, err := session.CreateAgent("token-worker")
	if err != nil {
		t.Fatal(err)
	}
	if len(agent.Token) != AgentTokenLen {
		t.Fatalf("minted token length %d", len(agent.Token))
	}
	token := append([]byte(nil), agent.Token...)
	Wipe(agent.Token)

	// Only the digest is sealed. The token itself is not recoverable.
	sum := sha256.Sum256(token)
	stored := false
	for _, rec := range session.agents {
		if rec.ID == agent.ID {
			stored = bytes.Equal(rec.TokenHash, sum[:])
		}
	}
	if !stored {
		t.Fatal("agent record does not bind this token digest")
	}

	principal, err := session.AuthenticateAgentToken(t.Context(), token)
	if err != nil || principal == nil {
		t.Fatalf("accepted token did not authenticate: %v", err)
	}
	if principal.id != agent.ID {
		t.Fatal("authenticated principal is not the token's agent")
	}
	// The principal is the ordinary agent surface, not a wider authority.
	if _, err := principal.Capabilities(); err != nil {
		t.Fatalf("token principal cannot use its own capability surface: %v", err)
	}

	for name, wrong := range map[string][]byte{
		"wrong token":   randBytesT(t, AgentTokenLen),
		"empty token":   {},
		"short token":   token[:AgentTokenLen-1],
		"long token":    append(append([]byte(nil), token...), 0),
		"digest replay": sum[:],
	} {
		if _, err := session.AuthenticateAgentToken(t.Context(), wrong); !errors.Is(err, ErrUnauthenticated) {
			t.Fatalf("%s authenticated: %v", name, err)
		}
	}

	// A principal whose agent is no longer active is refused by the
	// authentication step itself, not only by a later capability check.
	for i := range session.agents {
		if session.agents[i].ID == agent.ID {
			session.agents[i].State = agentStateSuspended
		}
	}
	if _, err := session.AuthenticateAgentToken(t.Context(), token); !errors.Is(err, ErrDeniedAgent) {
		t.Fatalf("suspended agent authenticated: %v", err)
	}

	rows, err := session.AuditHistory(AuditFilter{Action: "daemon_auth", Limit: auditPageMax})
	if err != nil {
		t.Fatal(err)
	}
	var results []string
	for _, row := range rows {
		results = append(results, row.Result+"/"+row.AgentID)
		if row.GrantID != "" || row.Operation != "" || row.CredentialID != "" {
			t.Fatal("daemon_auth row carries capability metadata")
		}
	}
	// One row per attempt: the accepted token, five unattributed refusals,
	// then the refusal that names the verified but inactive agent.
	want := []string{
		"allowed/" + agent.ID,
		"denied/", "denied/", "denied/", "denied/", "denied/",
		"denied_agent/" + agent.ID,
	}
	if len(results) != len(want) {
		t.Fatalf("daemon_auth rows %v", results)
	}
	for i := range want {
		if results[i] != want[i] {
			t.Fatalf("daemon_auth row %d is %q, want %q", i, results[i], want[i])
		}
	}

	// A locked session cannot authenticate at all, and cannot audit either.
	session.Lock()
	if _, err := session.AuthenticateAgentToken(t.Context(), token); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("locked session authenticated a token: %v", err)
	}

	// The token is never written to the vault file, the audit chain, or logs.
	sealed, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(sealed, token) || bytes.Contains(sealed, pass) {
		t.Fatal("vault file contains a raw token or passphrase")
	}
	if bytes.Contains(logs.Bytes(), token) || bytes.Contains(logs.Bytes(), pass) {
		t.Fatal("logs contain a raw token or passphrase")
	}
	if _, err := VerifyAudit(path, pass); err != nil {
		t.Fatalf("audit chain invalid after token authentication: %v", err)
	}
}

// TestAgentTokenRequiresMintedAgent covers the pre-ADR-0024 record shape: an
// agent sealed without a digest cannot authenticate, and a digest of the wrong
// length is corruption rather than a usable credential.
func TestAgentTokenRequiresMintedAgent(t *testing.T) {
	_, _, session := mustCreate(t, nil)
	agent, err := session.CreateAgent("legacy-shape")
	if err != nil {
		t.Fatal(err)
	}
	token := append([]byte(nil), agent.Token...)
	for i := range session.agents {
		session.agents[i].TokenHash = nil
	}
	if _, err := session.AuthenticateAgentToken(t.Context(), token); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("agent without a token digest authenticated: %v", err)
	}
	sum := sha256.Sum256(token)
	for i := range session.agents {
		session.agents[i].TokenHash = sum[:sha256.Size-1]
	}
	if _, err := session.AuthenticateAgentToken(t.Context(), token); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("short token digest authenticated: %v", err)
	}
	doc := document{Agents: []agentRecord{{
		ID: agent.ID, Label: "legacy-shape", Kind: principalAgent,
		CreatedAt: agent.CreatedAt, State: agentStateActive, TokenHash: sum[:sha256.Size-1],
	}}}
	if err := validateAgentsAndGrants(doc); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("short stored digest accepted: %v", err)
	}
	doc.Agents[0].TokenHash = sum[:]
	if err := validateAgentsAndGrants(doc); err != nil {
		t.Fatalf("valid stored digest rejected: %v", err)
	}
}

// TestAuthenticateBoundAgentToken verifies ADR 0033's bound authentication
// contract: a bearer token must resolve to the exact agent ID mapped from the
// kernel-verified OS peer identity. Presenting another agent's valid token
// fails closed with an unattributed daemon_auth denial, never attributes to
// the victim agent, and preserves token rotation/revocation enforcement.
func TestAuthenticateBoundAgentToken(t *testing.T) {
	var logs bytes.Buffer
	path, pass, session := mustCreate(t, log.New(&logs, "", 0))
	agentA, err := session.CreateAgent("isolated-a")
	if err != nil {
		t.Fatal(err)
	}
	tokenA := append([]byte(nil), agentA.Token...)
	Wipe(agentA.Token)

	agentB, err := session.CreateAgent("isolated-b")
	if err != nil {
		t.Fatal(err)
	}
	tokenB := append([]byte(nil), agentB.Token...)
	Wipe(agentB.Token)

	if ok, err := session.HasAgent(agentA.ID); err != nil || !ok {
		t.Fatalf("HasAgent(A) = %v, %v", ok, err)
	}
	if ok, err := session.HasAgent("00000000000000000000000000000000"); err != nil || ok {
		t.Fatalf("HasAgent(unknown) = %v, %v", ok, err)
	}
	if ok, err := session.HasAgent("*"); err != nil || ok {
		t.Fatalf("HasAgent(wildcard) = %v, %v", ok, err)
	}

	// Matching agent ID + valid token authenticates.
	principalA, err := session.AuthenticateBoundAgentToken(t.Context(), agentA.ID, tokenA)
	if err != nil || principalA == nil || principalA.id != agentA.ID {
		t.Fatalf("bound auth for A failed: %v", err)
	}

	// Agent A presenting Agent B's valid token fails closed without attribution.
	if _, err := session.AuthenticateBoundAgentToken(t.Context(), agentA.ID, tokenB); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("A presenting B's token authenticated: %v", err)
	}
	// Agent B presenting Agent A's valid token fails closed without attribution.
	if _, err := session.AuthenticateBoundAgentToken(t.Context(), agentB.ID, tokenA); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("B presenting A's token authenticated: %v", err)
	}
	// Wildcard or malformed expected agent ID fails closed before touching audit.
	if _, err := session.AuthenticateBoundAgentToken(t.Context(), "*", tokenA); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("wildcard expected agent authenticated: %v", err)
	}
	if _, err := session.AuthenticateBoundAgentToken(t.Context(), "", tokenA); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("empty expected agent authenticated: %v", err)
	}
	// Unknown token fails closed without attribution.
	if _, err := session.AuthenticateBoundAgentToken(t.Context(), agentA.ID, randBytesT(t, AgentTokenLen)); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("unknown token authenticated: %v", err)
	}

	// Rotation invalidates the already-bound principal on its next call and
	// rejects the old token on new bound handshakes.
	rotated, err := session.RotateAgentToken(agentA.ID)
	if err != nil {
		t.Fatal(err)
	}
	tokenA2 := append([]byte(nil), rotated.Token...)
	Wipe(rotated.Token)
	if _, err := principalA.Capabilities(); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("principal authenticated before rotation still served: %v", err)
	}
	if _, err := session.AuthenticateBoundAgentToken(t.Context(), agentA.ID, tokenA); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("rotated-away token authenticated: %v", err)
	}
	if p, err := session.AuthenticateBoundAgentToken(t.Context(), agentA.ID, tokenA2); err != nil || p.id != agentA.ID {
		t.Fatalf("rotated token failed bound auth: %v", err)
	}

	// Suspended agent with its own matching token records denied_agent;
	// presenting another agent's token stays unattributed denied.
	for i := range session.agents {
		if session.agents[i].ID == agentA.ID {
			session.agents[i].State = agentStateSuspended
		}
	}
	if _, err := session.AuthenticateBoundAgentToken(t.Context(), agentA.ID, tokenA2); !errors.Is(err, ErrDeniedAgent) {
		t.Fatalf("suspended agent authenticated: %v", err)
	}
	if _, err := session.AuthenticateBoundAgentToken(t.Context(), agentA.ID, tokenB); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("suspended agent with B's token returned wrong error: %v", err)
	}

	rows, err := session.AuditHistory(AuditFilter{Action: "daemon_auth", Limit: auditPageMax})
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, row := range rows {
		got = append(got, row.Result+"/"+row.AgentID)
		if row.GrantID != "" || row.Operation != "" || row.CredentialID != "" {
			t.Fatal("daemon_auth row carries capability metadata")
		}
	}
	want := []string{
		"allowed/" + agentA.ID,      // A + tokenA
		"denied/",                   // A + tokenB (no false attribution to A or B)
		"denied/",                   // B + tokenA
		"denied/",                   // A + unknown
		"denied_agent/" + agentA.ID, // principalA.Capabilities() after rotation
		"denied/",                   // A + stale tokenA
		"allowed/" + agentA.ID,      // A + rotated tokenA2
		"denied_agent/" + agentA.ID, // suspended A + tokenA2
		"denied/",                   // suspended A + tokenB
	}
	if len(got) != len(want) {
		t.Fatalf("daemon_auth rows = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("daemon_auth row %d = %q, want %q", i, got[i], want[i])
		}
	}

	session.Lock()
	if _, err := session.HasAgent(agentA.ID); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("locked HasAgent = %v", err)
	}
	sealed, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range [][]byte{tokenA, tokenA2, tokenB, pass} {
		if bytes.Contains(sealed, secret) || bytes.Contains(logs.Bytes(), secret) {
			t.Fatal("vault or logs contain raw token or passphrase")
		}
	}
	if _, err := VerifyAudit(path, pass); err != nil {
		t.Fatalf("VerifyAudit failed: %v", err)
	}
}
