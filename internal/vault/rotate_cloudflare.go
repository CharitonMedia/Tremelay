package vault

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"
)

const (
	// ProviderCloudflareAPIToken rotates Cloudflare User API Tokens via the v4 API
	// with overlap-safe mint -> validate -> revoke semantics (ADR 0037).
	ProviderCloudflareAPIToken = "cloudflare_api_token"

	cloudflareAPIOrigin     = "https://api.cloudflare.com"
	cloudflareTokensPath    = "/client/v4/user/tokens"
	cloudflareVerifyPath    = "/client/v4/user/tokens/verify"
	cloudflareMaxNameLen    = 120
	cloudflareMaxPolicies   = 64
)

// RotationProviders returns a copy of the built-in rotation provider names.
func RotationProviders() []string {
	return []string{ProviderCloudflareAPIToken}
}

// NewRotationProvider constructs a built-in rotation provider by canonical name
// pinned to that provider's production HTTPS origin.
func (s *Session) NewRotationProvider(name string) (RotationProvider, error) {
	switch name {
	case ProviderCloudflareAPIToken:
		return s.NewCloudflareAPITokenProvider()
	default:
		return nil, ErrInvalid
	}
}

// CloudflareAPITokenProvider implements RotationProvider for Cloudflare User
// API Tokens using Go's standard library over RotationHTTPClient.
type CloudflareAPITokenProvider struct {
	client *RotationHTTPClient
}

// NewCloudflareAPITokenProvider returns a Cloudflare User API Token rotation
// provider backed by client.
func NewCloudflareAPITokenProvider(client *RotationHTTPClient) (*CloudflareAPITokenProvider, error) {
	if client == nil {
		return nil, ErrInvalid
	}
	return &CloudflareAPITokenProvider{client: client}, nil
}

// NewCloudflareAPITokenProvider constructs the Cloudflare provider pinned to
// https://api.cloudflare.com using s's network policy and transport hooks.
func (s *Session) NewCloudflareAPITokenProvider() (*CloudflareAPITokenProvider, error) {
	client, err := s.NewRotationHTTPClient(cloudflareAPIOrigin)
	if err != nil {
		return nil, err
	}
	return NewCloudflareAPITokenProvider(client)
}

// Name returns the canonical provider identifier.
func (p *CloudflareAPITokenProvider) Name() string {
	return ProviderCloudflareAPIToken
}

// SupportsType reports whether credType is eligible for Cloudflare API token rotation.
func (p *CloudflareAPITokenProvider) SupportsType(credType string) bool {
	return credType == "api_key" || credType == "bearer_token"
}

type cfEnvelope struct {
	Success bool            `json:"success"`
	Result  json.RawMessage `json:"result"`
}

type cfVerifyResult struct {
	ID        string `json:"id"`
	Status    string `json:"status"`
	ExpiresOn string `json:"expires_on,omitempty"`
}

type cfTokenDetail struct {
	ID        string          `json:"id"`
	Name      string          `json:"name"`
	Status    string          `json:"status"`
	Policies  json.RawMessage `json:"policies"`
	Condition json.RawMessage `json:"condition,omitempty"`
	ExpiresOn string          `json:"expires_on,omitempty"`
}

type cfCreateRequest struct {
	Name      string          `json:"name"`
	Policies  json.RawMessage `json:"policies"`
	Condition json.RawMessage `json:"condition,omitempty"`
	ExpiresOn string          `json:"expires_on,omitempty"`
}

type cfCreateResult struct {
	ID        string `json:"id"`
	Status    string `json:"status"`
	Value     string `json:"value"`
	ExpiresOn string `json:"expires_on,omitempty"`
}

// Mint creates a new overlapping Cloudflare User API Token with the exact same
// policies and condition as the predecessor without revoking the predecessor.
func (p *CloudflareAPITokenProvider) Mint(ctx context.Context, authSecret, currentSecret []byte, target RotationTarget) (MintedCredential, error) {
	if p == nil || p.client == nil {
		return MintedCredential{}, ErrRotationFailed
	}
	if !p.SupportsType(target.CredentialType) || !safeHeaderSecret(authSecret) || !safeHeaderSecret(currentSecret) {
		return MintedCredential{}, ErrRotationFailed
	}
	// Always verify currentSecret against Cloudflare before cloning or revoking
	// so any supplied or cached ProviderRef is proven to belong to the vault's
	// active token (and cannot redirect rotation onto a stale or unrelated token).
	if target.ProviderRef != "" && !validProviderRef(target.ProviderRef) {
		return MintedCredential{}, ErrRotationFailed
	}
	vr, err := p.verifyToken(ctx, currentSecret)
	if err != nil {
		return MintedCredential{}, err
	}
	if target.ProviderRef != "" && subtle.ConstantTimeCompare([]byte(vr.ID), []byte(target.ProviderRef)) != 1 {
		return MintedCredential{}, ErrRotationFailed
	}
	predRef := vr.ID

	detail, predExp, err := p.getTokenDetail(ctx, authSecret, predRef)
	if err != nil {
		return MintedCredential{}, err
	}

	wantExp := predExp
	if target.ExpiresAt != nil {
		u := target.ExpiresAt.UTC().Truncate(time.Second)
		wantExp = &u
	}
	reqBody, err := buildCloudflareCreateBody(detail, wantExp)
	if err != nil {
		return MintedCredential{}, ErrRotationFailed
	}
	headers := map[string]string{
		"Authorization": "Bearer " + string(authSecret),
		"Content-Type":  "application/json",
		"Accept":        "application/json",
	}
	status, respBody, err := p.client.Do(ctx, http.MethodPost, cloudflareTokensPath, headers, reqBody)
	if err != nil {
		return MintedCredential{}, passThroughNetErr(err, ErrRotationFailed)
	}
	defer wipe(respBody)
	if status != http.StatusOK && status != http.StatusCreated {
		return MintedCredential{}, ErrRotationFailed
	}
	var env cfEnvelope
	if err := json.Unmarshal(respBody, &env); err != nil || !env.Success || len(env.Result) == 0 {
		return MintedCredential{}, ErrRotationFailed
	}
	var created cfCreateResult
	if err := json.Unmarshal(env.Result, &created); err != nil {
		return MintedCredential{}, ErrRotationFailed
	}
	valBytes := []byte(created.Value)
	if !validProviderRef(created.ID) || created.ID == predRef {
		wipe(valBytes)
		return MintedCredential{}, ErrRotationFailed
	}
	if created.Status != "" && created.Status != "active" {
		wipe(valBytes)
		return MintedCredential{}, ErrRotationFailed
	}
	if !safeHeaderSecret(valBytes) || subtle.ConstantTimeCompare(valBytes, currentSecret) == 1 {
		wipe(valBytes)
		return MintedCredential{}, ErrRotationFailed
	}
	var exp *time.Time
	if created.ExpiresOn != "" {
		t, err := time.Parse(time.RFC3339, created.ExpiresOn)
		if err != nil {
			wipe(valBytes)
			_ = p.Revoke(ctx, authSecret, created.ID)
			return MintedCredential{}, ErrRotationFailed
		}
		u := t.UTC()
		exp = &u
	}
	if wantExp != nil {
		if exp == nil || !exp.Truncate(time.Second).Equal(wantExp.Truncate(time.Second)) {
			wipe(valBytes)
			_ = p.Revoke(ctx, authSecret, created.ID)
			return MintedCredential{}, ErrRotationFailed
		}
	}
	return MintedCredential{
		Secret:         valBytes,
		ProviderRef:    created.ID,
		PredecessorRef: predRef,
		ExpiresAt:      exp,
	}, nil
}

// Validate proves candidateSecret authenticates against Cloudflare's token
// verify endpoint and matches candidateRef with active status.
func (p *CloudflareAPITokenProvider) Validate(ctx context.Context, candidateSecret []byte, candidateRef string) error {
	if p == nil || p.client == nil {
		return ErrRotationValidationFailed
	}
	if !safeHeaderSecret(candidateSecret) {
		return ErrRotationValidationFailed
	}
	if candidateRef != "" && !validProviderRef(candidateRef) {
		return ErrRotationValidationFailed
	}
	vr, err := p.verifyToken(ctx, candidateSecret)
	if err != nil {
		return passThroughNetErr(err, ErrRotationValidationFailed)
	}
	if candidateRef != "" && subtle.ConstantTimeCompare([]byte(vr.ID), []byte(candidateRef)) != 1 {
		return ErrRotationValidationFailed
	}
	return nil
}

// Revoke deletes the Cloudflare User API Token identified by ref. HTTP 404 is
// treated as idempotent success so crash-recovery retries converge cleanly.
func (p *CloudflareAPITokenProvider) Revoke(ctx context.Context, authSecret []byte, ref string) error {
	if p == nil || p.client == nil {
		return ErrRotationRevokeFailed
	}
	if !safeHeaderSecret(authSecret) || !validProviderRef(ref) {
		return ErrRotationRevokeFailed
	}
	headers := map[string]string{
		"Authorization": "Bearer " + string(authSecret),
		"Accept":        "application/json",
	}
	status, respBody, err := p.client.Do(ctx, http.MethodDelete, cloudflareTokensPath+"/"+ref, headers, nil)
	if err != nil {
		return passThroughNetErr(err, ErrRotationRevokeFailed)
	}
	defer wipe(respBody)
	if status == http.StatusNotFound {
		return nil
	}
	if status != http.StatusOK {
		return ErrRotationRevokeFailed
	}
	var env cfEnvelope
	if err := json.Unmarshal(respBody, &env); err != nil || !env.Success {
		return ErrRotationRevokeFailed
	}
	return nil
}

func (p *CloudflareAPITokenProvider) verifyToken(ctx context.Context, secret []byte) (cfVerifyResult, error) {
	headers := map[string]string{
		"Authorization": "Bearer " + string(secret),
		"Accept":        "application/json",
	}
	status, respBody, err := p.client.Do(ctx, http.MethodGet, cloudflareVerifyPath, headers, nil)
	if err != nil {
		return cfVerifyResult{}, passThroughNetErr(err, ErrRotationFailed)
	}
	defer wipe(respBody)
	if status != http.StatusOK {
		return cfVerifyResult{}, ErrRotationFailed
	}
	var env cfEnvelope
	if err := json.Unmarshal(respBody, &env); err != nil || !env.Success || len(env.Result) == 0 {
		return cfVerifyResult{}, ErrRotationFailed
	}
	var vr cfVerifyResult
	if err := json.Unmarshal(env.Result, &vr); err != nil {
		return cfVerifyResult{}, ErrRotationFailed
	}
	if !validProviderRef(vr.ID) || vr.Status != "active" {
		return cfVerifyResult{}, ErrRotationFailed
	}
	return vr, nil
}

func (p *CloudflareAPITokenProvider) getTokenDetail(ctx context.Context, authSecret []byte, ref string) (cfTokenDetail, *time.Time, error) {
	headers := map[string]string{
		"Authorization": "Bearer " + string(authSecret),
		"Accept":        "application/json",
	}
	status, respBody, err := p.client.Do(ctx, http.MethodGet, cloudflareTokensPath+"/"+ref, headers, nil)
	if err != nil {
		return cfTokenDetail{}, nil, passThroughNetErr(err, ErrRotationFailed)
	}
	defer wipe(respBody)
	if status != http.StatusOK {
		return cfTokenDetail{}, nil, ErrRotationFailed
	}
	var env cfEnvelope
	if err := json.Unmarshal(respBody, &env); err != nil || !env.Success || len(env.Result) == 0 {
		return cfTokenDetail{}, nil, ErrRotationFailed
	}
	var detail cfTokenDetail
	if err := json.Unmarshal(env.Result, &detail); err != nil {
		return cfTokenDetail{}, nil, ErrRotationFailed
	}
	if detail.ID != ref || detail.Status != "active" {
		return cfTokenDetail{}, nil, ErrRotationFailed
	}
	name := strings.TrimSpace(detail.Name)
	if name == "" || len(name) > cloudflareMaxNameLen || hasControl(name) {
		return cfTokenDetail{}, nil, ErrRotationFailed
	}
	detail.Name = name
	var policies []json.RawMessage
	if err := json.Unmarshal(detail.Policies, &policies); err != nil || len(policies) == 0 || len(policies) > cloudflareMaxPolicies {
		return cfTokenDetail{}, nil, ErrRotationFailed
	}
	if cond := bytes.TrimSpace(detail.Condition); len(cond) > 0 && !bytes.Equal(cond, []byte("null")) {
		var obj map[string]json.RawMessage
		if err := json.Unmarshal(cond, &obj); err != nil {
			return cfTokenDetail{}, nil, ErrRotationFailed
		}
		if len(obj) == 0 {
			detail.Condition = nil
		}
	} else {
		detail.Condition = nil
	}
	var predExp *time.Time
	if detail.ExpiresOn != "" {
		t, err := time.Parse(time.RFC3339, detail.ExpiresOn)
		if err != nil {
			return cfTokenDetail{}, nil, ErrRotationFailed
		}
		u := t.UTC().Truncate(time.Second)
		predExp = &u
	}
	return detail, predExp, nil
}

func buildCloudflareCreateBody(detail cfTokenDetail, expiresAt *time.Time) ([]byte, error) {
	req := cfCreateRequest{
		Name:      detail.Name,
		Policies:  detail.Policies,
		Condition: detail.Condition,
	}
	if expiresAt != nil {
		req.ExpiresOn = expiresAt.UTC().Format(time.RFC3339)
	}
	return json.Marshal(req)
}

func passThroughNetErr(err, fallback error) error {
	switch {
	case errors.Is(err, ErrDeniedSSRF):
		return ErrDeniedSSRF
	case errors.Is(err, ErrDeniedRedirect):
		return ErrDeniedRedirect
	case errors.Is(err, ErrDeniedOrigin):
		return ErrDeniedOrigin
	case errors.Is(err, ErrDeniedDestination):
		return ErrDeniedDestination
	default:
		return fallback
	}
}
