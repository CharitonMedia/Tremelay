package vault

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"math"
	"net"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgproto3"
	"github.com/jackc/pgx/v5/pgtype"
)

const (
	// OpDBQuery authorizes executing one human-defined, immutable read-only
	// PostgreSQL statement revision bound to a vault-held database credential,
	// with typed driver parameter binding and a fixed result-column allowlist.
	// See ADR 0038.
	OpDBQuery = "db_query"

	// CredTypeDatabase is the only credential type db_query will use.
	CredTypeDatabase = "database"

	dbEnginePostgres = "postgres"
	dbTLSModeFull    = "verify-full"
	dbAuthSCRAM      = "scram-sha-256"

	dbTypeText        = "text"
	dbTypeInt64       = "int64"
	dbTypeBool        = "bool"
	dbTypeUUID        = "uuid"
	dbTypeDate        = "date"
	dbTypeTimestamptz = "timestamptz"
	dbTypeNumeric     = "numeric"
	dbTypeBytea       = "bytea"

	// Quantified limits locked in ADR 0038 Section 7.
	MaxDBCredBytes             = 128 << 10 // 131,072 bytes
	MaxDBCAPEMBytes            = 64 << 10  // 65,536 bytes
	MaxDBAllowedCIDRs          = 16
	MaxDBStatementsPerCred     = 32
	MaxDBSQLBytes              = 16 << 10 // 16,384 bytes
	MaxDBPasswordBytes         = 4096
	MaxDBParams                = 16
	DefaultDBParamBytes        = 1024
	MaxDBParamBytes            = 4096
	MaxDBTotalParamBytes       = 16 << 10 // 16,384 bytes
	MaxDBColumns               = 32
	DefaultDBRows              = 100
	MaxDBRows                  = 500
	DefaultDBFieldBytes        = 4096
	MaxDBFieldBytes            = 4096
	DefaultDBTotalResultBytes  = 32 << 10 // 32,768 bytes
	MaxDBTotalResultBytes      = 32 << 10 // 32,768 bytes
	MaxDBWireMessageBytes      = 64 << 10 // 65,536 bytes
	DBConnectTimeout           = 5 * time.Second
	DefaultDBStatementTimeout  = 5 * time.Second
	MaxDBStatementTimeout      = 30 * time.Second
	DefaultDBMaxConcurrency    = 4
	MaxDBMaxConcurrency        = 8
	MaxDBSessionConcurrency    = 16
	maxDBNumericBytes          = 64
	maxDBIdentifierBytes       = 63
	maxDBSchemaJSONBytes       = 16 << 10
	maxDBJSONDecodeDepth       = 12
)

// DBQueryRequest is the agent-facing database query call.
// It names a credential, the canonical granted resource ("db:<name>@<rev>"),
// and typed parameter values by declared parameter name. It has no SQL,
// host, port, database, role, password, DSN, or override field.
type DBQueryRequest struct {
	CredentialID string
	Resource     string
	Params       map[string]any
}

// DBColumnMeta describes one projected result column in declaration order.
type DBColumnMeta struct {
	Name string `json:"name"`
	Type string `json:"type"`
}

// DBQueryResponse is the broker-defined projection of one read-only statement.
// StatementID is the opaque 32-char hex statement identifier matching the
// audit record. Columns and Rows carry only the human-approved projection.
type DBQueryResponse struct {
	StatementID string         `json:"statement_id"`
	Columns     []DBColumnMeta `json:"columns"`
	Rows        [][]any        `json:"rows"`
}

// DBParamSchema is the agent-visible discovery metadata for one parameter.
type DBParamSchema struct {
	Name     string `json:"name"`
	Type     string `json:"type"`
	Nullable bool   `json:"nullable"`
	MaxBytes int    `json:"max_bytes,omitempty"`
}

// DBColumnSchema is the agent-visible discovery metadata for one result column.
type DBColumnSchema struct {
	Name     string `json:"name"`
	Type     string `json:"type"`
	Nullable bool   `json:"nullable"`
	MaxBytes int    `json:"max_bytes,omitempty"`
}

// DBSchemaView is disclosed in capability discovery/describe for db_query.
// It never contains SQL, host, port, database, role, password, CA PEM, or CIDRs.
type DBSchemaView struct {
	Rev     uint64           `json:"rev"`
	Params  []DBParamSchema  `json:"params"`
	Columns []DBColumnSchema `json:"columns"`
}

type dbTLSConfig struct {
	Mode  string `json:"mode"`
	CAPEM string `json:"ca_pem,omitempty"`
}

type dbLimitsConfig struct {
	MaxRows            int `json:"max_rows,omitempty"`
	MaxFieldBytes      int `json:"max_field_bytes,omitempty"`
	MaxTotalBytes      int `json:"max_total_bytes,omitempty"`
	StatementTimeoutMS int `json:"statement_timeout_ms,omitempty"`
	MaxConcurrency     int `json:"max_concurrency,omitempty"`
}

type dbResolvedLimits struct {
	MaxRows            int `json:"max_rows"`
	MaxFieldBytes      int `json:"max_field_bytes"`
	MaxTotalBytes      int `json:"max_total_bytes"`
	StatementTimeoutMS int `json:"statement_timeout_ms"`
	MaxConcurrency     int `json:"max_concurrency"`
}

type dbParamSpec struct {
	Name     string `json:"name"`
	Type     string `json:"type"`
	Nullable bool   `json:"nullable"`
	MaxBytes int    `json:"max_bytes,omitempty"`
}

type dbColumnSpec struct {
	Name     string `json:"name"`
	Type     string `json:"type"`
	Nullable bool   `json:"nullable"`
	MaxBytes int    `json:"max_bytes,omitempty"`
}

type dbStatementSpec struct {
	StatementID string         `json:"statement_id"`
	Name        string         `json:"name"`
	Rev         uint64         `json:"rev"`
	SQL         string         `json:"sql"`
	Params      []dbParamSpec  `json:"params"`
	Columns     []dbColumnSpec `json:"columns"`
}

type dbCredential struct {
	Version      int               `json:"version"`
	Engine       string            `json:"engine"`
	Host         string            `json:"host"`
	Port         uint16            `json:"port"`
	Database     string            `json:"database"`
	Role         string            `json:"role"`
	Password     string            `json:"password"`
	TLS          dbTLSConfig       `json:"tls"`
	AuthMode     string            `json:"auth_mode,omitempty"`
	AllowedCIDRs []string          `json:"allowed_cidrs,omitempty"`
	Limits       *dbLimitsConfig   `json:"limits,omitempty"`
	Statements   []dbStatementSpec `json:"statements"`

	// Derived normalized fields (never serialized).
	parsedCIDRs  []netip.Prefix
	sortedCIDRs  []string
	caPool       *x509.CertPool
	canonicalCA  string
	resolvedAuth string
	effLimits    dbResolvedLimits
}

// Allowed private-network supernets for human-allowlisted PostgreSQL CIDRs
// (ADR 0038 Section 4.1 / DB-05). Loopback, link-local/metadata, unspecified,
// multicast, broadcast, documentation, and benchmarking are strictly excluded.
var dbAllowedPrivateSupernets = []netip.Prefix{
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("fc00::/7"),
}

// Unconditionally denied operational IP ranges even if an operator tries to
// list them in allowed_cidrs.
var dbAlwaysDeniedPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("192.88.99.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("224.0.0.0/4"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("::/128"),
	netip.MustParsePrefix("::1/128"),
	netip.MustParsePrefix("::ffff:0:0/96"),
	netip.MustParsePrefix("64:ff9b::/96"),
	netip.MustParsePrefix("64:ff9b:1::/48"),
	netip.MustParsePrefix("100::/64"),
	netip.MustParsePrefix("2001::/23"),
	netip.MustParsePrefix("2001:db8::/32"),
	netip.MustParsePrefix("2002::/16"),
	netip.MustParsePrefix("2620:4f:8000::/48"),
	netip.MustParsePrefix("3fff::/20"),
	netip.MustParsePrefix("fe80::/10"),
	netip.MustParsePrefix("fec0::/10"),
	netip.MustParsePrefix("ff00::/8"),
}

// pgConnBaseline overrides all 23 non-service PG* environment keys without
// mutating the process environment. PGSERVICE and PGSERVICEFILE are refused
// fail-closed before ParseConfig is ever called (ADR 0038 Clarification 4).
const pgConnBaseline = "host=placeholder.invalid port=5432 database=x user=x password=x " +
	"passfile='' application_name=tremelay-db-broker connect_timeout=5 " +
	"sslmode=disable sslkey='' sslcert='' sslsni=1 sslrootcert='' sslpassword='' " +
	"sslnegotiation=postgres target_session_attrs=any timezone=UTC options='' " +
	"client_encoding=UTF8 min_protocol_version=3.0 max_protocol_version=3.0 " +
	"channel_binding=prefer require_auth=scram-sha-256"

func soleDBQuery(ops []string) bool {
	return len(ops) == 1 && ops[0] == OpDBQuery
}

// parseDBResource parses canonical "db:<statement_name>@<rev>" resources.
func parseDBResource(resource string) (name string, rev uint64, ok bool) {
	if validateResource(resource) != nil || !strings.HasPrefix(resource, "db:") {
		return "", 0, false
	}
	body := resource[3:]
	at := strings.IndexByte(body, '@')
	if at <= 0 || at == len(body)-1 || strings.IndexByte(body[at+1:], '@') >= 0 {
		return "", 0, false
	}
	name = body[:at]
	revStr := body[at+1:]
	if !dbStatementNameOK(name) || len(revStr) > 20 || revStr[0] == '0' {
		return "", 0, false
	}
	r, err := strconv.ParseUint(revStr, 10, 64)
	if err != nil || r == 0 || strconv.FormatUint(r, 10) != revStr {
		return "", 0, false
	}
	return name, r, true
}

func dbStatementNameOK(s string) bool {
	if len(s) == 0 || len(s) > 64 {
		return false
	}
	if s[0] < 'a' || s[0] > 'z' {
		return false
	}
	for i := 1; i < len(s); i++ {
		c := s[i]
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '_' && c != '-' {
			return false
		}
	}
	return true
}

func dbParamNameOK(s string) bool {
	if len(s) == 0 || len(s) > 64 {
		return false
	}
	if s[0] < 'a' || s[0] > 'z' {
		return false
	}
	for i := 1; i < len(s); i++ {
		c := s[i]
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '_' {
			return false
		}
	}
	return true
}

func dbColumnNameOK(s string) bool {
	if len(s) == 0 || len(s) > maxDBIdentifierBytes {
		return false
	}
	c0 := s[0]
	if !((c0 >= 'a' && c0 <= 'z') || (c0 >= 'A' && c0 <= 'Z') || c0 == '_') {
		return false
	}
	for i := 1; i < len(s); i++ {
		c := s[i]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_') {
			return false
		}
	}
	return true
}

func dbPGIdentOK(s string) bool {
	if len(s) == 0 || len(s) > maxDBIdentifierBytes {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 0x21 || s[i] > 0x7e {
			return false
		}
	}
	return true
}

func dbHostOK(host string, allowPrivateSuffix, allowTestHost bool) bool {
	if host == "" || len(host) > 253 || strings.HasSuffix(host, ".") || looksLikeObfuscatedIP(host) {
		return false
	}
	labels := strings.Split(host, ".")
	if len(labels) < 2 {
		return false
	}
	letter := false
	for _, label := range labels {
		if !labelOK(label) {
			return false
		}
		for i := 0; i < len(label); i++ {
			if label[i] >= 'a' && label[i] <= 'z' {
				letter = true
			}
		}
	}
	if !letter {
		return false
	}
	// Always forbidden in operational configuration.
	switch {
	case host == "localhost" || strings.HasSuffix(host, ".localhost"):
		return false
	case strings.HasSuffix(host, ".arpa") || strings.HasSuffix(host, ".onion") || host == "invalid" || strings.HasSuffix(host, ".invalid"):
		return false
	case host == "test" || strings.HasSuffix(host, ".test"):
		return allowTestHost
	case strings.HasSuffix(host, ".internal") || strings.HasSuffix(host, ".local") || strings.HasSuffix(host, ".localdomain"):
		return allowPrivateSuffix
	default:
		return true
	}
}

func validateDBAllowedCIDR(raw string) (netip.Prefix, string, error) {
	if raw == "" || hasControl(raw) || strings.ContainsAny(raw, " \t") {
		return netip.Prefix{}, "", ErrInvalid
	}
	p, err := netip.ParsePrefix(raw)
	if err != nil || !p.IsValid() {
		return netip.Prefix{}, "", ErrInvalid
	}
	// Reject non-canonical spellings (host bits set, IPv4-mapped IPv6, zone).
	if p.Addr().Zone() != "" || p.Addr().Is4In6() || p.Masked() != p || p.String() != raw {
		return netip.Prefix{}, "", ErrInvalid
	}
	// Must not overlap any unconditionally denied prefix (loopback, metadata, etc.).
	for _, denied := range dbAlwaysDeniedPrefixes {
		if p.Overlaps(denied) {
			return netip.Prefix{}, "", ErrInvalid
		}
	}
	// Must lie strictly within one of the allowed private supernets.
	contained := false
	for _, super := range dbAllowedPrivateSupernets {
		if super.Addr().Is4() == p.Addr().Is4() && super.Bits() <= p.Bits() && super.Contains(p.Addr()) {
			contained = true
			break
		}
	}
	if !contained {
		return netip.Prefix{}, "", ErrInvalid
	}
	return p, p.String(), nil
}

func dbIPAllowed(ip net.IP, allowedCIDRs []netip.Prefix) bool {
	ip = normalizeIP(ip)
	if ip == nil {
		return false
	}
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return false
	}
	addr = addr.Unmap()
	if addr.IsLoopback() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() || addr.IsMulticast() || addr.IsUnspecified() {
		return false
	}
	if prefixContains(dbAlwaysDeniedPrefixes, addr) {
		return false
	}
	if len(allowedCIDRs) == 0 {
		return isPublicIP(ip)
	}
	for _, p := range allowedCIDRs {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

func dbAllIPsAllowed(ips []net.IP, allowedCIDRs []netip.Prefix) bool {
	if len(ips) == 0 {
		return false
	}
	for _, ip := range ips {
		if !dbIPAllowed(ip, allowedCIDRs) {
			return false
		}
	}
	return true
}

func parseDBCAPEM(pemText string) (*x509.CertPool, string, error) {
	if pemText == "" {
		return nil, "", nil
	}
	if len(pemText) > MaxDBCAPEMBytes || !utf8.ValidString(pemText) || strings.ContainsRune(pemText, 0) {
		return nil, "", ErrInvalid
	}
	pool := x509.NewCertPool()
	rest := []byte(pemText)
	var canonical strings.Builder
	count := 0
	for {
		rest = bytes.TrimSpace(rest)
		if len(rest) == 0 {
			break
		}
		block, next := pem.Decode(rest)
		if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 {
			return nil, "", ErrInvalid
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, "", ErrInvalid
		}
		pool.AddCert(cert)
		encoded := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})
		canonical.Write(encoded)
		count++
		if count > 32 {
			return nil, "", ErrInvalid
		}
		rest = next
	}
	if count == 0 {
		return nil, "", ErrInvalid
	}
	return pool, canonical.String(), nil
}

// checkJSONNoDuplicateKeys validates raw JSON has no duplicate object keys at
// any nesting level, no trailing tokens, and bounded depth.
func checkJSONNoDuplicateKeys(raw []byte) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	if err := checkJSONValue(dec, 0); err != nil {
		return err
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return ErrInvalid
	}
	return nil
}

func checkJSONValue(dec *json.Decoder, depth int) error {
	if depth > maxDBJSONDecodeDepth {
		return ErrInvalid
	}
	tok, err := dec.Token()
	if err != nil {
		return ErrInvalid
	}
	d, ok := tok.(json.Delim)
	if !ok {
		return nil
	}
	switch d {
	case '{':
		seen := map[string]struct{}{}
		for dec.More() {
			kt, err := dec.Token()
			if err != nil {
				return ErrInvalid
			}
			k, ok := kt.(string)
			if !ok {
				return ErrInvalid
			}
			if _, dup := seen[k]; dup {
				return ErrInvalid
			}
			seen[k] = struct{}{}
			if err := checkJSONValue(dec, depth+1); err != nil {
				return err
			}
		}
		end, err := dec.Token()
		if err != nil || end != json.Delim('}') {
			return ErrInvalid
		}
	case '[':
		for dec.More() {
			if err := checkJSONValue(dec, depth+1); err != nil {
				return err
			}
		}
		end, err := dec.Token()
		if err != nil || end != json.Delim(']') {
			return ErrInvalid
		}
	default:
		return ErrInvalid
	}
	return nil
}

func parseDBCredential(raw []byte) (dbCredential, error) {
	return parseDBCredentialMode(raw, false)
}

func parseDBCredentialMode(raw []byte, allowTestHost bool) (dbCredential, error) {
	if len(raw) == 0 || len(raw) > MaxDBCredBytes || !utf8.Valid(raw) {
		return dbCredential{}, ErrInvalid
	}
	if err := checkJSONNoDuplicateKeys(raw); err != nil {
		return dbCredential{}, ErrInvalid
	}
	var cred dbCredential
	if err := unmarshalStrict(raw, &cred); err != nil {
		return dbCredential{}, ErrInvalid
	}
	if cred.Version != 1 || cred.Engine != dbEnginePostgres {
		return dbCredential{}, ErrInvalid
	}
	if len(cred.AllowedCIDRs) > MaxDBAllowedCIDRs {
		return dbCredential{}, ErrInvalid
	}
	seenCIDR := map[string]struct{}{}
	for _, rawCIDR := range cred.AllowedCIDRs {
		p, norm, err := validateDBAllowedCIDR(rawCIDR)
		if err != nil {
			return dbCredential{}, ErrInvalid
		}
		if _, dup := seenCIDR[norm]; dup {
			return dbCredential{}, ErrInvalid
		}
		seenCIDR[norm] = struct{}{}
		cred.parsedCIDRs = append(cred.parsedCIDRs, p)
		cred.sortedCIDRs = append(cred.sortedCIDRs, norm)
	}
	slices.Sort(cred.sortedCIDRs)

	if !dbHostOK(cred.Host, len(cred.parsedCIDRs) > 0, allowTestHost) {
		return dbCredential{}, ErrInvalid
	}
	if cred.Port == 0 {
		return dbCredential{}, ErrInvalid
	}
	if !dbPGIdentOK(cred.Database) || !dbPGIdentOK(cred.Role) {
		return dbCredential{}, ErrInvalid
	}
	if len(cred.Password) == 0 || len(cred.Password) > MaxDBPasswordBytes || !safeHeaderSecret([]byte(cred.Password)) {
		return dbCredential{}, ErrInvalid
	}
	if cred.TLS.Mode != dbTLSModeFull {
		return dbCredential{}, ErrInvalid
	}
	pool, canonCA, err := parseDBCAPEM(cred.TLS.CAPEM)
	if err != nil {
		return dbCredential{}, ErrInvalid
	}
	cred.caPool = pool
	cred.canonicalCA = canonCA

	switch cred.AuthMode {
	case "", dbAuthSCRAM:
		cred.resolvedAuth = dbAuthSCRAM
	default:
		return dbCredential{}, ErrInvalid
	}

	eff, err := resolveDBLimits(cred.Limits)
	if err != nil {
		return dbCredential{}, ErrInvalid
	}
	cred.effLimits = eff

	if len(cred.Statements) == 0 || len(cred.Statements) > MaxDBStatementsPerCred {
		return dbCredential{}, ErrInvalid
	}
	seenStmtID := map[string]struct{}{}
	seenNameRev := map[string]struct{}{}
	for i := range cred.Statements {
		st := &cred.Statements[i]
		if safeID(st.StatementID) == "" {
			return dbCredential{}, ErrInvalid
		}
		if _, dup := seenStmtID[st.StatementID]; dup {
			return dbCredential{}, ErrInvalid
		}
		seenStmtID[st.StatementID] = struct{}{}
		if !dbStatementNameOK(st.Name) || st.Rev == 0 {
			return dbCredential{}, ErrInvalid
		}
		nrKey := st.Name + "@" + strconv.FormatUint(st.Rev, 10)
		if _, dup := seenNameRev[nrKey]; dup {
			return dbCredential{}, ErrInvalid
		}
		seenNameRev[nrKey] = struct{}{}
		if len(st.SQL) == 0 || len(st.SQL) > MaxDBSQLBytes || !utf8.ValidString(st.SQL) || strings.ContainsRune(st.SQL, 0) || strings.TrimSpace(st.SQL) == "" {
			return dbCredential{}, ErrInvalid
		}
		if st.Params == nil || len(st.Params) > MaxDBParams {
			return dbCredential{}, ErrInvalid
		}
		seenParam := map[string]struct{}{}
		for j := range st.Params {
			p := &st.Params[j]
			if !dbParamNameOK(p.Name) {
				return dbCredential{}, ErrInvalid
			}
			if _, dup := seenParam[p.Name]; dup {
				return dbCredential{}, ErrInvalid
			}
			seenParam[p.Name] = struct{}{}
			mb, err := validateDBTypeMaxBytes(p.Type, p.MaxBytes, DefaultDBParamBytes, MaxDBParamBytes)
			if err != nil {
				return dbCredential{}, ErrInvalid
			}
			p.MaxBytes = mb
		}
		if len(st.Columns) == 0 || len(st.Columns) > MaxDBColumns {
			return dbCredential{}, ErrInvalid
		}
		seenCol := map[string]struct{}{}
		for j := range st.Columns {
			c := &st.Columns[j]
			if !dbColumnNameOK(c.Name) {
				return dbCredential{}, ErrInvalid
			}
			if _, dup := seenCol[c.Name]; dup {
				return dbCredential{}, ErrInvalid
			}
			seenCol[c.Name] = struct{}{}
			mb, err := validateDBTypeMaxBytes(c.Type, c.MaxBytes, eff.MaxFieldBytes, eff.MaxFieldBytes)
			if err != nil {
				return dbCredential{}, ErrInvalid
			}
			c.MaxBytes = mb
		}
	}
	return cred, nil
}

func resolveDBLimits(cfg *dbLimitsConfig) (dbResolvedLimits, error) {
	out := dbResolvedLimits{
		MaxRows:            DefaultDBRows,
		MaxFieldBytes:      DefaultDBFieldBytes,
		MaxTotalBytes:      DefaultDBTotalResultBytes,
		StatementTimeoutMS: int(DefaultDBStatementTimeout / time.Millisecond),
		MaxConcurrency:     DefaultDBMaxConcurrency,
	}
	if cfg == nil {
		return out, nil
	}
	if cfg.MaxRows != 0 {
		if cfg.MaxRows < 1 || cfg.MaxRows > MaxDBRows {
			return dbResolvedLimits{}, ErrInvalid
		}
		out.MaxRows = cfg.MaxRows
	}
	if cfg.MaxFieldBytes != 0 {
		if cfg.MaxFieldBytes < 1 || cfg.MaxFieldBytes > MaxDBFieldBytes {
			return dbResolvedLimits{}, ErrInvalid
		}
		out.MaxFieldBytes = cfg.MaxFieldBytes
	}
	if cfg.MaxTotalBytes != 0 {
		if cfg.MaxTotalBytes < 64 || cfg.MaxTotalBytes > MaxDBTotalResultBytes {
			return dbResolvedLimits{}, ErrInvalid
		}
		out.MaxTotalBytes = cfg.MaxTotalBytes
	}
	if cfg.StatementTimeoutMS != 0 {
		if cfg.StatementTimeoutMS < 100 || cfg.StatementTimeoutMS > int(MaxDBStatementTimeout/time.Millisecond) {
			return dbResolvedLimits{}, ErrInvalid
		}
		out.StatementTimeoutMS = cfg.StatementTimeoutMS
	}
	if cfg.MaxConcurrency != 0 {
		if cfg.MaxConcurrency < 1 || cfg.MaxConcurrency > MaxDBMaxConcurrency {
			return dbResolvedLimits{}, ErrInvalid
		}
		out.MaxConcurrency = cfg.MaxConcurrency
	}
	return out, nil
}

func validateDBTypeMaxBytes(typ string, configured, defMax, hardMax int) (int, error) {
	switch typ {
	case dbTypeText, dbTypeBytea:
		if configured == 0 {
			return defMax, nil
		}
		if configured < 1 || configured > hardMax {
			return 0, ErrInvalid
		}
		return configured, nil
	case dbTypeNumeric:
		if configured == 0 {
			return maxDBNumericBytes, nil
		}
		if configured < 1 || configured > maxDBNumericBytes {
			return 0, ErrInvalid
		}
		return configured, nil
	case dbTypeInt64, dbTypeBool, dbTypeUUID, dbTypeDate, dbTypeTimestamptz:
		if configured != 0 {
			return 0, ErrInvalid
		}
		return 0, nil
	default:
		return 0, ErrInvalid
	}
}

func (c dbCredential) findStatement(name string, rev uint64) (dbStatementSpec, bool) {
	for _, st := range c.Statements {
		if st.Name == name && st.Rev == rev {
			return st, true
		}
	}
	return dbStatementSpec{}, false
}

// dbBindingDigest computes the canonical SHA-256 digest binding the grant to
// the approved destination, database identity, role, TLS trust root, auth mode,
// CIDR policy, effective limits, and immutable statement definition. Only
// password is excluded (ADR 0038 Clarification 1).
func dbBindingDigest(cred dbCredential, st dbStatementSpec) string {
	type canonicalBinding struct {
		Version      int              `json:"version"`
		Engine       string           `json:"engine"`
		Host         string           `json:"host"`
		Port         uint16           `json:"port"`
		Database     string           `json:"database"`
		Role         string           `json:"role"`
		TLSMode      string           `json:"tls_mode"`
		TLSCAPEM     string           `json:"tls_ca_pem"`
		AuthMode     string           `json:"auth_mode"`
		AllowedCIDRs []string         `json:"allowed_cidrs"`
		Limits       dbResolvedLimits `json:"limits"`
		StatementID  string           `json:"statement_id"`
		Name         string           `json:"name"`
		Rev          uint64           `json:"rev"`
		SQL          string           `json:"sql"`
		Params       []dbParamSpec    `json:"params"`
		Columns      []dbColumnSpec   `json:"columns"`
	}
	cidrs := cred.sortedCIDRs
	if cidrs == nil {
		cidrs = []string{}
	}
	b, _ := json.Marshal(canonicalBinding{
		Version:      cred.Version,
		Engine:       cred.Engine,
		Host:         cred.Host,
		Port:         cred.Port,
		Database:     cred.Database,
		Role:         cred.Role,
		TLSMode:      cred.TLS.Mode,
		TLSCAPEM:     cred.canonicalCA,
		AuthMode:     cred.resolvedAuth,
		AllowedCIDRs: cidrs,
		Limits:       cred.effLimits,
		StatementID:  st.StatementID,
		Name:         st.Name,
		Rev:          st.Rev,
		SQL:          st.SQL,
		Params:       st.Params,
		Columns:      st.Columns,
	})
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func dbSchemaForStatement(st dbStatementSpec) (DBSchemaView, []byte, string, error) {
	view := DBSchemaView{
		Rev:     st.Rev,
		Params:  make([]DBParamSchema, len(st.Params)),
		Columns: make([]DBColumnSchema, len(st.Columns)),
	}
	for i, p := range st.Params {
		view.Params[i] = DBParamSchema{Name: p.Name, Type: p.Type, Nullable: p.Nullable, MaxBytes: p.MaxBytes}
	}
	for i, c := range st.Columns {
		view.Columns[i] = DBColumnSchema{Name: c.Name, Type: c.Type, Nullable: c.Nullable, MaxBytes: c.MaxBytes}
	}
	raw, err := json.Marshal(view)
	if err != nil || len(raw) > maxDBSchemaJSONBytes {
		return DBSchemaView{}, nil, "", ErrInvalid
	}
	sum := sha256.Sum256(raw)
	return view, raw, hex.EncodeToString(sum[:]), nil
}

// --- Grant validation helpers ---

func dbGrantOK(ops []string, spec GrantSpec, credType string) error {
	if !slices.Contains(ops, OpDBQuery) {
		return nil
	}
	if !soleDBQuery(ops) || spec.CredentialID == "" || spec.CredentialClass != "" || credType != CredTypeDatabase {
		return ErrInvalid
	}
	if spec.SSHUsername != "" || len(spec.SSHHostKey) != 0 || len(spec.HTTPMethods) != 0 || spec.HTTPInject != "" || spec.HTTPInjectName != "" {
		return ErrInvalid
	}
	if _, _, ok := parseDBResource(spec.Resource); !ok {
		return ErrInvalid
	}
	return nil
}

func dbCredScope(g grantRecord, op string) bool {
	if op != OpDBQuery {
		return true
	}
	return dbGrantShape(g)
}

func dbGrantShape(g grantRecord) bool {
	if !soleDBQuery(g.Operations) || g.CredentialClass != "" || safeID(g.CredentialID) == "" {
		return false
	}
	if g.KeyID != "" || g.SSHUsername != "" || len(g.SSHHostKey) != 0 || len(g.HTTPMethods) != 0 || g.HTTPInject != "" || g.HTTPInjectName != "" {
		return false
	}
	_, rev, ok := parseDBResource(g.Resource)
	if !ok || safeID(g.DBStatementID) == "" || g.DBStatementRev == 0 || g.DBStatementRev != rev || !canonicalHexN(g.DBBindingDigest, 64) {
		return false
	}
	return true
}

func validateDBGrant(g grantRecord, credTypes map[string]string) error {
	hasDBFields := g.DBStatementID != "" || g.DBStatementRev != 0 || g.DBBindingDigest != ""
	if !grantAllowsOp(g, OpDBQuery) {
		if hasDBFields {
			return ErrCorrupt
		}
		return nil
	}
	if !dbGrantShape(g) || credTypes[g.CredentialID] != CredTypeDatabase {
		return ErrCorrupt
	}
	return nil
}

func (s *Session) screenDBCred(partial auditEvent) (auditEvent, error) {
	g, ok := s.grantByID(partial.GrantID)
	if !ok || !dbGrantShape(g) {
		partial.Result = resultFailed
		return partial, ErrDBUpstream
	}
	c, ok := s.credByID(g.CredentialID)
	if !ok || c.Type != CredTypeDatabase || c.Lifecycle.State != StateActive {
		partial.Result = resultDeniedCredential
		return partial, ErrDeniedCredential
	}
	secret, ok := s.copySecret(g.CredentialID)
	if !ok {
		partial.Result = resultFailed
		return partial, ErrDBUpstream
	}
	cred, err := parseDBCredentialMode(secret, s.dbTestHostAllowed)
	wipe(secret)
	if err != nil {
		partial.Result = resultFailed
		return partial, ErrDBUpstream
	}
	name, rev, ok := parseDBResource(g.Resource)
	if !ok {
		partial.Result = resultDeniedScope
		return partial, ErrDeniedScope
	}
	st, ok := cred.findStatement(name, rev)
	if !ok || st.StatementID != g.DBStatementID || st.Rev != g.DBStatementRev || dbBindingDigest(cred, st) != g.DBBindingDigest {
		partial.Result = resultDeniedScope
		return partial, ErrDeniedScope
	}
	return partial, nil
}

// --- Parameter validation & binding ---

type boundPGParams struct {
	values  [][]byte
	oids    []uint32
	formats []int16
}

func (b *boundPGParams) wipe() {
	for i := range b.values {
		wipe(b.values[i])
	}
	b.values = nil
}

func bindDBParams(specs []dbParamSpec, provided map[string]any) (boundPGParams, error) {
	if len(provided) != len(specs) {
		return boundPGParams{}, ErrDeniedMalformed
	}
	out := boundPGParams{
		values:  make([][]byte, len(specs)),
		oids:    make([]uint32, len(specs)),
		formats: make([]int16, len(specs)),
	}
	totalBytes := 0
	for i, sp := range specs {
		val, ok := provided[sp.Name]
		if !ok {
			out.wipe()
			return boundPGParams{}, ErrDeniedMalformed
		}
		if val == nil {
			if !sp.Nullable {
				out.wipe()
				return boundPGParams{}, ErrDeniedMalformed
			}
			out.values[i] = nil
			out.oids[i] = dbTypeToOID(sp.Type)
			out.formats[i] = pgtype.TextFormatCode
			totalBytes += 4
			continue
		}
		b, oid, format, err := encodeDBParamValue(sp, val)
		if err != nil {
			out.wipe()
			return boundPGParams{}, ErrDeniedMalformed
		}
		totalBytes += len(sp.Name) + len(b)
		if totalBytes > MaxDBTotalParamBytes {
			wipe(b)
			out.wipe()
			return boundPGParams{}, ErrDeniedMalformed
		}
		out.values[i] = b
		out.oids[i] = oid
		out.formats[i] = format
	}
	return out, nil
}

func dbTypeToOID(typ string) uint32 {
	switch typ {
	case dbTypeText:
		return pgtype.TextOID
	case dbTypeInt64:
		return pgtype.Int8OID
	case dbTypeBool:
		return pgtype.BoolOID
	case dbTypeUUID:
		return pgtype.UUIDOID
	case dbTypeDate:
		return pgtype.DateOID
	case dbTypeTimestamptz:
		return pgtype.TimestamptzOID
	case dbTypeNumeric:
		return pgtype.NumericOID
	case dbTypeBytea:
		return pgtype.ByteaOID
	default:
		return 0
	}
}

func encodeDBParamValue(sp dbParamSpec, val any) ([]byte, uint32, int16, error) {
	switch sp.Type {
	case dbTypeText:
		s, ok := val.(string)
		if !ok || !utf8.ValidString(s) || strings.ContainsRune(s, 0) || len(s) > sp.MaxBytes {
			return nil, 0, 0, ErrDeniedMalformed
		}
		return []byte(s), pgtype.TextOID, pgtype.TextFormatCode, nil
	case dbTypeInt64:
		var n int64
		switch x := val.(type) {
		case int64:
			n = x
		case int:
			n = int64(x)
		case int32:
			n = int64(x)
		default:
			return nil, 0, 0, ErrDeniedMalformed
		}
		return strconv.AppendInt(nil, n, 10), pgtype.Int8OID, pgtype.TextFormatCode, nil
	case dbTypeBool:
		b, ok := val.(bool)
		if !ok {
			return nil, 0, 0, ErrDeniedMalformed
		}
		if b {
			return []byte("true"), pgtype.BoolOID, pgtype.TextFormatCode, nil
		}
		return []byte("false"), pgtype.BoolOID, pgtype.TextFormatCode, nil
	case dbTypeUUID:
		s, ok := val.(string)
		if !ok || !canonicalUUID(s) {
			return nil, 0, 0, ErrDeniedMalformed
		}
		return []byte(s), pgtype.UUIDOID, pgtype.TextFormatCode, nil
	case dbTypeDate:
		s, ok := val.(string)
		if !ok || !canonicalDate(s) {
			return nil, 0, 0, ErrDeniedMalformed
		}
		return []byte(s), pgtype.DateOID, pgtype.TextFormatCode, nil
	case dbTypeTimestamptz:
		s, ok := val.(string)
		if !ok || !canonicalAuditTimeOK(s) {
			return nil, 0, 0, ErrDeniedMalformed
		}
		return []byte(s), pgtype.TimestamptzOID, pgtype.TextFormatCode, nil
	case dbTypeNumeric:
		s, ok := val.(string)
		if !ok || len(s) > sp.MaxBytes || !canonicalDecimal(s) {
			return nil, 0, 0, ErrDeniedMalformed
		}
		return []byte(s), pgtype.NumericOID, pgtype.TextFormatCode, nil
	case dbTypeBytea:
		s, ok := val.(string)
		if !ok {
			return nil, 0, 0, ErrDeniedMalformed
		}
		decoded, good := canonicalB64RangeAllowEmpty(s, sp.MaxBytes)
		if !good {
			return nil, 0, 0, ErrDeniedMalformed
		}
		return decoded, pgtype.ByteaOID, pgtype.BinaryFormatCode, nil
	default:
		return nil, 0, 0, ErrDeniedMalformed
	}
}

func canonicalB64RangeAllowEmpty(s string, maxN int) ([]byte, bool) {
	if s == "" {
		return []byte{}, true
	}
	return canonicalB64Range(s, 1, maxN)
}

func canonicalUUID(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i := 0; i < 36; i++ {
		c := s[i]
		if i == 8 || i == 13 || i == 18 || i == 23 {
			if c != '-' {
				return false
			}
			continue
		}
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

func canonicalDate(s string) bool {
	if len(s) != 10 {
		return false
	}
	t, err := time.Parse(time.DateOnly, s)
	return err == nil && t.Format(time.DateOnly) == s
}

func canonicalAuditTimeOK(s string) bool {
	_, ok := canonicalAuditTime(s)
	return ok
}

// canonicalDecimal matches ^-?(0|[1-9][0-9]{0,37})(\.[0-9]{1,18})?$, rejecting
// -0, NaN, Infinity, scientific notation, whitespace, or leading zeros.
func canonicalDecimal(s string) bool {
	if len(s) == 0 || len(s) > maxDBNumericBytes {
		return false
	}
	i := 0
	neg := false
	if s[i] == '-' {
		neg = true
		i++
		if i >= len(s) {
			return false
		}
	}
	intStart := i
	if s[i] == '0' {
		i++
		if i < len(s) && s[i] >= '0' && s[i] <= '9' {
			return false
		}
	} else if s[i] >= '1' && s[i] <= '9' {
		for i < len(s) && s[i] >= '0' && s[i] <= '9' {
			i++
		}
	} else {
		return false
	}
	if i-intStart > 38 {
		return false
	}
	if i < len(s) {
		if s[i] != '.' {
			return false
		}
		i++
		fracStart := i
		if i >= len(s) {
			return false
		}
		for i < len(s) && s[i] >= '0' && s[i] <= '9' {
			i++
		}
		if i != len(s) || i-fracStart < 1 || i-fracStart > 18 {
			return false
		}
	}
	if neg && s == "-0" {
		return false
	}
	return true
}

// --- Result decoding & projection ---

func pgOIDMatchesDBType(oid uint32, want string) bool {
	switch want {
	case dbTypeText:
		return oid == pgtype.TextOID || oid == pgtype.VarcharOID || oid == pgtype.BPCharOID || oid == pgtype.NameOID
	case dbTypeInt64:
		return oid == pgtype.Int8OID || oid == pgtype.Int4OID || oid == pgtype.Int2OID
	case dbTypeBool:
		return oid == pgtype.BoolOID
	case dbTypeUUID:
		return oid == pgtype.UUIDOID
	case dbTypeDate:
		return oid == pgtype.DateOID
	case dbTypeTimestamptz:
		return oid == pgtype.TimestamptzOID
	case dbTypeNumeric:
		return oid == pgtype.NumericOID
	case dbTypeBytea:
		return oid == pgtype.ByteaOID
	default:
		return false
	}
}

func decodePGCell(col dbColumnSpec, raw []byte) (any, int, error) {
	if raw == nil {
		if !col.Nullable {
			return nil, 0, ErrDBUpstream
		}
		return nil, 4, nil
	}
	switch col.Type {
	case dbTypeText:
		if len(raw) > col.MaxBytes {
			return nil, 0, ErrDBLimit
		}
		if !utf8.Valid(raw) || bytes.Contains(raw, []byte{0}) {
			return nil, 0, ErrDBUpstream
		}
		s := string(raw)
		return s, len(s) + 2, nil
	case dbTypeInt64:
		n, err := strconv.ParseInt(string(raw), 10, 64)
		if err != nil {
			return nil, 0, ErrDBUpstream
		}
		return n, len(raw), nil
	case dbTypeBool:
		switch string(raw) {
		case "t", "true":
			return true, 4, nil
		case "f", "false":
			return false, 5, nil
		default:
			return nil, 0, ErrDBUpstream
		}
	case dbTypeUUID:
		s := strings.ToLower(string(raw))
		if !canonicalUUID(s) {
			return nil, 0, ErrDBUpstream
		}
		return s, 38, nil
	case dbTypeDate:
		s := string(raw)
		if !canonicalDate(s) {
			return nil, 0, ErrDBUpstream
		}
		return s, 12, nil
	case dbTypeTimestamptz:
		t, ok := parsePGTimestamptz(string(raw))
		if !ok {
			return nil, 0, ErrDBUpstream
		}
		canon := t.UTC().Format(time.RFC3339Nano)
		return canon, len(canon) + 2, nil
	case dbTypeNumeric:
		s := string(raw)
		if len(s) > col.MaxBytes {
			return nil, 0, ErrDBLimit
		}
		if !canonicalDecimal(s) {
			return nil, 0, ErrDBUpstream
		}
		return s, len(s) + 2, nil
	case dbTypeBytea:
		if len(raw) < 2 || raw[0] != '\\' || raw[1] != 'x' {
			return nil, 0, ErrDBUpstream
		}
		hexPart := raw[2:]
		if len(hexPart)%2 != 0 {
			return nil, 0, ErrDBUpstream
		}
		decodedLen := len(hexPart) / 2
		if decodedLen > col.MaxBytes {
			return nil, 0, ErrDBLimit
		}
		buf := make([]byte, decodedLen)
		if _, err := hex.Decode(buf, hexPart); err != nil {
			return nil, 0, ErrDBUpstream
		}
		enc := base64.StdEncoding.EncodeToString(buf)
		wipe(buf)
		return enc, len(enc) + 2, nil
	default:
		return nil, 0, ErrDBUpstream
	}
}

func parsePGTimestamptz(s string) (time.Time, bool) {
	layouts := []string{
		"2006-01-02 15:04:05.999999999Z07:00",
		"2006-01-02 15:04:05.999999999-07",
		"2006-01-02 15:04:05.999999999-07:00",
		time.RFC3339Nano,
	}
	for _, layout := range layouts {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC(), true
		}
	}
	return time.Time{}, false
}

// --- Safe pgconn.Config builder (Clarification 4: zero env mutation) ---

func (s *Session) buildPGConnConfig(cred dbCredential, pin net.IP, password []byte) (*pgconn.Config, error) {
	// Refuse PGSERVICE/PGSERVICEFILE fail-closed before pgconn.ParseConfig so
	// no ambient service INI file is ever read and the process environment is
	// never mutated (ADR 0038 Clarification 4).
	if os.Getenv("PGSERVICE") != "" || os.Getenv("PGSERVICEFILE") != "" {
		return nil, ErrDeniedDestination
	}
	cfg, err := pgconn.ParseConfig(pgConnBaseline)
	if err != nil {
		return nil, ErrDBUpstream
	}
	portStr := strconv.Itoa(int(cred.Port))
	pinnedAddr := net.JoinHostPort(pin.String(), portStr)
	allowedCIDRs := cred.parsedCIDRs
	dialFn := s.dial
	if dialFn == nil {
		dialFn = (&net.Dialer{Timeout: DBConnectTimeout}).DialContext
	}
	tlsCfg := &tls.Config{
		MinVersion:         tls.VersionTLS12,
		ServerName:         cred.Host,
		RootCAs:            cred.caPool,
		InsecureSkipVerify: false,
	}
	timeoutMS := strconv.Itoa(cred.effLimits.StatementTimeoutMS)

	// Set Host to the already-validated pinned IP literal so pgconn never
	// invokes LookupFunc (which remains fail-closed as defense-in-depth),
	// while TLSConfig.ServerName pins verification to the configured DNS host.
	cfg.Host = pin.String()
	cfg.Port = cred.Port
	cfg.Database = cred.Database
	cfg.User = cred.Role
	cfg.Password = string(password)
	cfg.TLSConfig = tlsCfg
	cfg.Fallbacks = nil
	cfg.ConnectTimeout = DBConnectTimeout
	cfg.MaxProtocolMessageBodyLen = MaxDBWireMessageBytes
	cfg.MinProtocolVersion = "3.0"
	cfg.MaxProtocolVersion = "3.0"
	cfg.SSLNegotiation = "postgres"
	cfg.ChannelBinding = "prefer"
	cfg.RequireAuth = cred.resolvedAuth
	cfg.KerberosSrvName = ""
	cfg.KerberosSpn = ""
	cfg.ValidateConnect = nil
	cfg.AfterConnect = nil
	cfg.OAuthTokenProvider = nil
	cfg.OnNotice = func(_ *pgconn.PgConn, _ *pgconn.Notice) {}
	cfg.OnNotification = func(_ *pgconn.PgConn, _ *pgconn.Notification) {}
	cfg.RuntimeParams = map[string]string{
		"default_transaction_read_only": "on",
		"statement_timeout":             timeoutMS,
		"lock_timeout":                  timeoutMS,
		"application_name":              "tremelay-db-broker",
		"client_encoding":               "UTF8",
		"TimeZone":                      "UTC",
		"DateStyle":                     "ISO, MDY",
		"bytea_output":                  "hex",
	}
	// Never perform a secondary DNS lookup inside pgconn: return only the
	// already-validated pinned IP literal and fail closed on any other host.
	pinStr := pin.String()
	cfg.LookupFunc = func(_ context.Context, host string) ([]string, error) {
		if host != pinStr {
			return nil, errDestination
		}
		return []string{pinStr}, nil
	}
	// Always dial strictly the pre-validated pinned ip:port, ignoring pgconn's addr.
	cfg.DialFunc = func(ctx context.Context, network, _ string) (net.Conn, error) {
		if network != "tcp" && network != "tcp4" && network != "tcp6" {
			return nil, errDestination
		}
		if !dbIPAllowed(pin, allowedCIDRs) {
			return nil, errDestination
		}
		return dialFn(ctx, network, pinnedAddr)
	}
	return cfg, nil
}

// --- Concurrency slots & active execution cancellation ---

type activeDBExec struct {
	agentID  string
	tokenGen uint64
	grantID  string
	credID   string
	credGen  uint64
	cancel   context.CancelFunc
}

func (s *Session) registerActiveDB(ex activeDBExec) uint64 {
	s.dbSlotMu.Lock()
	defer s.dbSlotMu.Unlock()
	if s.dbActive == nil {
		s.dbActive = map[uint64]activeDBExec{}
	}
	s.dbActiveSeq++
	id := s.dbActiveSeq
	s.dbActive[id] = ex
	return id
}

func (s *Session) unregisterActiveDB(id uint64) {
	s.dbSlotMu.Lock()
	delete(s.dbActive, id)
	s.dbSlotMu.Unlock()
}

func (s *Session) cancelAllActiveDB() {
	s.dbSlotMu.Lock()
	var cancels []context.CancelFunc
	for _, ex := range s.dbActive {
		if ex.cancel != nil {
			cancels = append(cancels, ex.cancel)
		}
	}
	s.dbSlotMu.Unlock()
	for _, fn := range cancels {
		fn()
	}
}

// reconcileActiveDBLocked cancels any in-flight db_query execution whose
// session, agent, token generation, grant, or credential generation is no
// longer valid under the current session state. Caller holds s.mu.
func (s *Session) reconcileActiveDBLocked() {
	if s == nil {
		return
	}
	if s.defunct || s.db == nil || len(s.dek) != keyLen {
		s.cancelAllActiveDB()
		return
	}
	s.dbSlotMu.Lock()
	var cancels []context.CancelFunc
	for _, ex := range s.dbActive {
		if ex.cancel == nil {
			continue
		}
		if !s.activeDBStillAuthorizedLocked(ex) {
			cancels = append(cancels, ex.cancel)
		}
	}
	s.dbSlotMu.Unlock()
	for _, fn := range cancels {
		fn()
	}
}

func (s *Session) activeDBStillAuthorizedLocked(ex activeDBExec) bool {
	aIdx := s.agentIndex(ex.agentID)
	if aIdx < 0 || s.agents[aIdx].State != agentStateActive {
		return false
	}
	if ex.tokenGen != 0 {
		rec := s.agents[aIdx]
		if len(rec.TokenHash) != sha256.Size || rec.tokenGen() != ex.tokenGen {
			return false
		}
	}
	g, ok := s.grantByID(ex.grantID)
	if !ok || g.RevokedAt != nil {
		return false
	}
	if s.org != nil {
		if now, err := s.evaluationTime(); err != nil || !grantAuthorityActive(s.org, g, now) {
			return false
		}
	}
	c, ok := s.credByID(ex.credID)
	if !ok || c.Lifecycle.State != StateActive || c.Gen != ex.credGen {
		return false
	}
	return true
}

func dbAllowedType(typ string) bool {
	switch typ {
	case dbTypeText, dbTypeInt64, dbTypeBool, dbTypeUUID, dbTypeDate, dbTypeTimestamptz, dbTypeNumeric, dbTypeBytea:
		return true
	default:
		return false
	}
}

// unmarshalDBQueryResponse strictly decodes a serialized DBQueryResponse while
// preserving full signed 64-bit integer precision (avoiding float64 rounding
// on int64 values outside ±(2^53-1)) and verifying every cell's JSON type
// against its declared column type.
func unmarshalDBQueryResponse(raw []byte) (DBQueryResponse, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	dec.UseNumber()
	var out DBQueryResponse
	if err := dec.Decode(&out); err != nil {
		return DBQueryResponse{}, ErrInvalid
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return DBQueryResponse{}, ErrInvalid
	}
	if safeID(out.StatementID) == "" || len(out.Columns) == 0 || len(out.Columns) > MaxDBColumns || out.Rows == nil || len(out.Rows) > MaxDBRows {
		return DBQueryResponse{}, ErrInvalid
	}
	for _, col := range out.Columns {
		if !dbAllowedType(col.Type) || !dbColumnNameOK(col.Name) {
			return DBQueryResponse{}, ErrInvalid
		}
	}
	for i, row := range out.Rows {
		if len(row) != len(out.Columns) {
			return DBQueryResponse{}, ErrInvalid
		}
		for j, cell := range row {
			if cell == nil {
				continue
			}
			switch out.Columns[j].Type {
			case dbTypeInt64:
				num, ok := cell.(json.Number)
				if !ok {
					return DBQueryResponse{}, ErrInvalid
				}
				n, ok := parseI64(num.String())
				if !ok {
					return DBQueryResponse{}, ErrInvalid
				}
				out.Rows[i][j] = n
			case dbTypeBool:
				if _, ok := cell.(bool); !ok {
					return DBQueryResponse{}, ErrInvalid
				}
			default:
				if _, ok := cell.(string); !ok {
					return DBQueryResponse{}, ErrInvalid
				}
			}
		}
	}
	return out, nil
}

func (s *Session) acquireDBSlot(credID string, credLimit int) bool {
	s.dbSlotMu.Lock()
	defer s.dbSlotMu.Unlock()
	if s.dbInFlightTotal >= MaxDBSessionConcurrency {
		return false
	}
	if s.dbInFlightByCred == nil {
		s.dbInFlightByCred = map[string]int{}
	}
	if s.dbInFlightByCred[credID] >= credLimit {
		return false
	}
	s.dbInFlightTotal++
	s.dbInFlightByCred[credID]++
	return true
}

func (s *Session) releaseDBSlot(credID string) {
	s.dbSlotMu.Lock()
	defer s.dbSlotMu.Unlock()
	if s.dbInFlightTotal > 0 {
		s.dbInFlightTotal--
	}
	if s.dbInFlightByCred != nil {
		if n := s.dbInFlightByCred[credID]; n > 1 {
			s.dbInFlightByCred[credID] = n - 1
		} else {
			delete(s.dbInFlightByCred, credID)
		}
	}
}

// --- Execution & audit pipeline ---

func (s *Session) dbQuery(ctx context.Context, agentID string, tokenGen uint64, req DBQueryRequest, bound *agentCapGrant, releaseCheck *RemoteReleaseCheck) (DBQueryResponse, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := s.begin(); err != nil {
		return DBQueryResponse{}, err
	}
	defer s.end()
	return s.dbQueryLocked(ctx, agentID, tokenGen, req, bound, releaseCheck)
}

func (s *Session) dbQueryLocked(ctx context.Context, agentID string, tokenGen uint64, req DBQueryRequest, bound *agentCapGrant, releaseCheck *RemoteReleaseCheck) (DBQueryResponse, error) {
	if err := s.live(); err != nil {
		return DBQueryResponse{}, err
	}
	// Step 2: Token generation check inside session lock.
	if err := s.checkBoundTokenLocked(agentID, tokenGen); err != nil {
		return DBQueryResponse{}, err
	}
	// Step 3: Exact grant, credential generation, destination & statement binding.
	g, cred, stmt, credGen, partial, cause := s.prepareDBGrantLocked(agentID, req, bound)
	if cause != nil {
		if capHost(cause) {
			return DBQueryResponse{}, cause
		}
		return s.failDB(partial, cause)
	}
	// Step 4: Strict typed parameter validation (zero DB dials on failure).
	params, perr := bindDBParams(stmt.Params, req.Params)
	if perr != nil {
		partial.Result = resultDeniedMalformed
		return s.failDB(partial, ErrDeniedMalformed)
	}
	defer params.wipe()

	// Step 5a: Process-local abuse guard (unlocked callback, then recheck).
	if err := s.abuseHook(AbuseDecision{
		AgentID:      partial.AgentID,
		GrantID:      partial.GrantID,
		CredentialID: partial.CredID,
		Action:       actionRead,
		Class:        resultAllowed,
	}); err != nil {
		partial.Result = resultDeniedAbuse
		return s.failDB(partial, ErrDeniedAbuse)
	}
	if err := s.recheckDBAuthorityLocked(agentID, tokenGen, g.ID, g.CredentialID, g.Resource, credGen, g.DBStatementID, g.DBStatementRev, g.DBBindingDigest, ctx, releaseCheck); err != nil {
		return s.handleDBRecheckErrLocked(partial, err)
	}

	// Step 5b: Concurrency slot admission (non-blocking fail-closed, pre-DNS).
	if !s.acquireDBSlot(g.CredentialID, cred.effLimits.MaxConcurrency) {
		partial.Result = resultDeniedConcurrency
		return s.failDB(partial, ErrDBConcurrency)
	}
	defer s.releaseDBSlot(g.CredentialID)

	// Register an execution-scoped cancellable context so concurrent vault lock,
	// grant revocation, token revocation/rotation, or credential replacement
	// immediately aborts DNS or PostgreSQL I/O instead of waiting for timeout.
	opCtx, opCancel := context.WithCancel(ctx)
	defer opCancel()
	activeID := s.registerActiveDB(activeDBExec{
		agentID:  agentID,
		tokenGen: tokenGen,
		grantID:  g.ID,
		credID:   g.CredentialID,
		credGen:  credGen,
		cancel:   opCancel,
	})
	defer s.unregisterActiveDB(activeID)

	// Step 6: Single DNS lookup outside Session.mu + destination IP pinning.
	dnsCtx, dnsCancel := context.WithTimeout(opCtx, DBConnectTimeout)
	defer dnsCancel()
	var ips []net.IP
	var lookupErr error
	s.duringCallback(func() {
		ips, lookupErr = s.lookupBroker(dnsCtx, cred.Host)
	})
	// Revalidate token generation, grant, credential binding, and witness
	// immediately before committing `allowed` and dialing PostgreSQL (Clarification 2).
	if err := s.recheckDBAuthorityLocked(agentID, tokenGen, g.ID, g.CredentialID, g.Resource, credGen, g.DBStatementID, g.DBStatementRev, g.DBBindingDigest, ctx, releaseCheck); err != nil {
		return s.handleDBRecheckErrLocked(partial, err)
	}
	if lookupErr != nil || len(ips) == 0 || !dbAllIPsAllowed(ips, cred.parsedCIDRs) {
		partial.Result = resultDeniedDestination
		return s.failDB(partial, ErrDeniedDestination)
	}
	pin := normalizeIP(ips[0])
	if !dbIPAllowed(pin, cred.parsedCIDRs) {
		partial.Result = resultDeniedDestination
		return s.failDB(partial, ErrDeniedDestination)
	}

	// Re-copy password from current credential under lock; build safe pgconn.Config
	// before committing allowed (so PGSERVICE env refusal fails closed with 0 allowed rows).
	rawSecret, ok := s.copySecret(g.CredentialID)
	if !ok {
		partial.Result = resultUpstreamError
		return s.failDB(partial, ErrDBUpstream)
	}
	freshCred, cerr := parseDBCredentialMode(rawSecret, s.dbTestHostAllowed)
	wipe(rawSecret)
	if cerr != nil {
		partial.Result = resultUpstreamError
		return s.failDB(partial, ErrDBUpstream)
	}
	password := []byte(freshCred.Password)
	defer wipe(password)

	pgCfg, cfgErr := s.buildPGConnConfig(freshCred, pin, password)
	if cfgErr != nil {
		if errors.Is(cfgErr, ErrDeniedDestination) {
			partial.Result = resultDeniedDestination
			return s.failDB(partial, ErrDeniedDestination)
		}
		partial.Result = resultUpstreamError
		return s.failDB(partial, ErrDBUpstream)
	}

	// Step 7: Durable pre-connect authorization commit (including ADR 0034 witness finalize).
	if err := s.dbCommit(partial, resultAllowed); err != nil {
		return DBQueryResponse{}, err
	}

	// Optional test hook between allowed commit and DB dial.
	if s.dbFaultBeforeDial != nil {
		var herr error
		s.duringCallback(func() { herr = s.dbFaultBeforeDial() })
		if herr != nil {
			partial.Result = resultUpstreamError
			return s.failDB(partial, ErrDBUpstream)
		}
		// Revalidate after fault hook too (supports testing mid-flight revocation before dial).
		if err := s.recheckDBAuthorityLocked(agentID, tokenGen, g.ID, g.CredentialID, g.Resource, credGen, g.DBStatementID, g.DBStatementRev, g.DBBindingDigest, ctx, releaseCheck); err != nil {
			return s.handleDBRecheckErrLocked(partial, err)
		}
	}

	// Step 8: External PostgreSQL execution (unlocked, non-pooled, read-only tx).
	stmtTimeout := time.Duration(freshCred.effLimits.StatementTimeoutMS) * time.Millisecond
	execCtx, execCancel := context.WithTimeout(opCtx, stmtTimeout)
	defer execCancel()

	var resp DBQueryResponse
	var execErr error
	s.duringCallback(func() {
		resp, execErr = executePGStatement(execCtx, pgCfg, stmt, params, freshCred.effLimits)
	})
	// Clear password reference on pgCfg after execution completes.
	pgCfg.Password = ""

	// Optional test hook after external execution and before completion commit.
	if s.dbFaultAfterExec != nil {
		var herr error
		s.duringCallback(func() { herr = s.dbFaultAfterExec() })
		if herr != nil && execErr == nil {
			execErr = ErrDBUpstream
		}
	}

	// Step 9: Password reflection withholding & frame-fit verification (DB-06, DB-07).
	if execErr == nil {
		if dbResponseLeaksPassword(resp, password) {
			resp = DBQueryResponse{}
			execErr = ErrDBUpstream
		} else if !dbResultFits(resp) {
			resp = DBQueryResponse{}
			execErr = ErrDBLimit
		}
	}

	// Step 10: Pre-release revalidation of token generation, grant authority,
	// credential binding, session liveness, and witness immediately before
	// committing `completed` and releasing rows (Clarification 2).
	if err := s.recheckDBAuthorityLocked(agentID, tokenGen, g.ID, g.CredentialID, g.Resource, credGen, g.DBStatementID, g.DBStatementRev, g.DBBindingDigest, ctx, releaseCheck); err != nil {
		resp = DBQueryResponse{}
		return s.handleDBRecheckErrLocked(partial, err)
	}

	if execErr != nil {
		resp = DBQueryResponse{}
		switch {
		case errors.Is(execErr, ErrDBLimit):
			partial.Result = resultLimitExceeded
			return s.failDB(partial, ErrDBLimit)
		case errors.Is(execErr, ErrDBTimeout):
			partial.Result = resultTimeout
			return s.failDB(partial, ErrDBTimeout)
		default:
			partial.Result = resultUpstreamError
			return s.failDB(partial, ErrDBUpstream)
		}
	}

	if err := s.dbCommit(partial, resultCompleted); err != nil {
		return DBQueryResponse{}, err
	}
	return resp, nil
}

func executePGStatement(ctx context.Context, cfg *pgconn.Config, stmt dbStatementSpec, params boundPGParams, limits dbResolvedLimits) (DBQueryResponse, error) {
	connCtx, connCancel := context.WithTimeout(ctx, DBConnectTimeout)
	defer connCancel()

	conn, err := pgconn.ConnectConfig(connCtx, cfg)
	if err != nil {
		return DBQueryResponse{}, mapPGExecErr(ctx, err)
	}
	closed := false
	closeConn := func() {
		if closed {
			return
		}
		closed = true
		if ctx.Err() != nil {
			if raw := conn.Conn(); raw != nil {
				_ = raw.Close()
			}
		}
		cctx, ccancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
		defer ccancel()
		_ = conn.Close(cctx)
	}
	defer closeConn()

	// DB-04 defense-in-depth: refuse any superuser login role or non-UTF8
	// client encoding before executing SQL.
	if conn.ParameterStatus("is_superuser") != "off" || !strings.EqualFold(conn.ParameterStatus("client_encoding"), "UTF8") {
		return DBQueryResponse{}, ErrDBUpstream
	}

	// Start explicit read-only transaction using Extended Query Protocol.
	beginRR := conn.ExecParams(ctx, "BEGIN TRANSACTION ISOLATION LEVEL READ COMMITTED READ ONLY", nil, nil, nil, nil)
	if _, berr := beginRR.Close(); berr != nil {
		return DBQueryResponse{}, mapPGExecErr(ctx, berr)
	}

	// Execute exact human-defined SQL with driver-bound typed parameters.
	rr := conn.ExecParams(ctx, stmt.SQL, params.values, params.oids, params.formats, nil)
	defer func() {
		if !closed {
			_, _ = rr.Close()
		}
	}()

	// Trigger initial Read of RowDescription / first row via NextRow.
	colMeta := make([]DBColumnMeta, len(stmt.Columns))
	for i, c := range stmt.Columns {
		colMeta[i] = DBColumnMeta{Name: c.Name, Type: c.Type}
	}
	rows := [][]any{}
	var colIdx []int
	mapped := false
	// Budget accounts for {"statement_id":"<32>","columns":[...],"rows":[...]} overhead.
	headerOverhead, err := dbHeaderOverheadBytes(stmt.StatementID, colMeta)
	if err != nil || headerOverhead > limits.MaxTotalBytes {
		closeConn()
		return DBQueryResponse{}, ErrDBLimit
	}
	approxBytes := headerOverhead

	for rr.NextRow() {
		if !mapped {
			fds := rr.FieldDescriptions()
			idx, merr := mapAllowlistedColumns(fds, stmt.Columns)
			if merr != nil {
				closeConn()
				return DBQueryResponse{}, merr
			}
			colIdx = idx
			mapped = true
		}
		// Hard row ceiling: max_rows + 1 aborts & closes connection immediately.
		if len(rows) >= limits.MaxRows {
			closeConn()
			return DBQueryResponse{}, ErrDBLimit
		}
		vals := rr.Values()
		row := make([]any, len(stmt.Columns))
		rowBytes := 2 // []
		if len(rows) > 0 {
			rowBytes++ // ,
		}
		for i, col := range stmt.Columns {
			pos := colIdx[i]
			if pos < 0 || pos >= len(vals) {
				closeConn()
				return DBQueryResponse{}, ErrDBUpstream
			}
			decoded, cellBytes, derr := decodePGCell(col, vals[pos])
			if derr != nil {
				closeConn()
				return DBQueryResponse{}, derr
			}
			row[i] = decoded
			if i > 0 {
				rowBytes++
			}
			rowBytes += cellBytes
		}
		approxBytes += rowBytes
		if approxBytes > limits.MaxTotalBytes {
			closeConn()
			return DBQueryResponse{}, ErrDBLimit
		}
		rows = append(rows, row)
	}

	if !mapped {
		// 0-row result: still verify FieldDescriptions match allowlist if present.
		fds := rr.FieldDescriptions()
		if len(fds) > 0 {
			if _, merr := mapAllowlistedColumns(fds, stmt.Columns); merr != nil {
				closeConn()
				return DBQueryResponse{}, merr
			}
		}
	}

	if _, rerr := rr.Close(); rerr != nil {
		closeConn()
		return DBQueryResponse{}, mapPGExecErr(ctx, rerr)
	}

	// Verify exact serialized JSON byte ceiling against MaxTotalBytes.
	resp := DBQueryResponse{
		StatementID: stmt.StatementID,
		Columns:     colMeta,
		Rows:        rows,
	}
	encoded, jerr := json.Marshal(resp)
	if jerr != nil {
		closeConn()
		return DBQueryResponse{}, ErrDBUpstream
	}
	if len(encoded) > limits.MaxTotalBytes {
		wipe(encoded)
		closeConn()
		return DBQueryResponse{}, ErrDBLimit
	}
	wipe(encoded)

	// Always ROLLBACK read-only transaction before closing.
	rbCtx, rbCancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer rbCancel()
	rbRR := conn.ExecParams(rbCtx, "ROLLBACK", nil, nil, nil, nil)
	_, _ = rbRR.Close()
	closeConn()
	return resp, nil
}

func dbHeaderOverheadBytes(stmtID string, cols []DBColumnMeta) (int, error) {
	raw, err := json.Marshal(DBQueryResponse{
		StatementID: stmtID,
		Columns:     cols,
		Rows:        [][]any{},
	})
	if err != nil {
		return 0, ErrDBUpstream
	}
	return len(raw), nil
}

func mapAllowlistedColumns(fds []pgconn.FieldDescription, allow []dbColumnSpec) ([]int, error) {
	if len(fds) == 0 {
		return nil, ErrDBUpstream
	}
	byName := make(map[string]int, len(fds))
	dupNames := map[string]bool{}
	for i, fd := range fds {
		if _, exists := byName[fd.Name]; exists {
			dupNames[fd.Name] = true
			continue
		}
		byName[fd.Name] = i
	}
	idx := make([]int, len(allow))
	for i, col := range allow {
		if dupNames[col.Name] {
			return nil, ErrDBUpstream
		}
		pos, ok := byName[col.Name]
		if !ok {
			return nil, ErrDBUpstream
		}
		if !pgOIDMatchesDBType(fds[pos].DataTypeOID, col.Type) {
			return nil, ErrDBUpstream
		}
		idx[i] = pos
	}
	return idx, nil
}

func mapPGExecErr(ctx context.Context, err error) error {
	if err == nil {
		return nil
	}
	var maxBodyErr *pgproto3.ExceededMaxBodyLenErr
	if errors.As(err, &maxBodyErr) {
		return ErrDBLimit
	}
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		// PostgreSQL SQLSTATE 57014 = query_canceled (including statement_timeout).
		if pgErr.Code == "57014" {
			return ErrDBTimeout
		}
		return ErrDBUpstream
	}
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return ErrDBTimeout
	}
	return ErrDBUpstream
}

// dbResponseLeaksPassword checks all projected string/base64 cells, the
// canonical JSON encoding, and the MCP toolValue encoding against every
// recognized spelling and shifted-base64 run of password (ADR 0038 / DB-07).
func dbResponseLeaksPassword(resp DBQueryResponse, password []byte) bool {
	if len(password) == 0 {
		return false
	}
	forms := credentialForms(grantInjection{}, password)
	shifted := shiftedBase64(password)
	all := append(forms, shifted...)
	defer wipeForms(all)
	check := func(b []byte) bool {
		return containsCredentialForm(b, all)
	}
	for _, row := range resp.Rows {
		for _, cell := range row {
			if s, ok := cell.(string); ok {
				if check([]byte(s)) {
					return true
				}
			}
		}
	}
	raw, err := json.Marshal(resp)
	if err != nil {
		return true
	}
	defer wipe(raw)
	if check(raw) {
		return true
	}
	tv, err := toolValue(resp)
	if err != nil {
		return true
	}
	mcpRaw, err := json.Marshal(tv)
	if err != nil {
		return true
	}
	defer wipe(mcpRaw)
	return check(mcpRaw)
}

func dbResultFits(resp DBQueryResponse) bool {
	raw, err := json.Marshal(resp)
	if err != nil || len(raw) > MaxDBTotalResultBytes || len(raw)+64 > MaxAgentCapMessage {
		return false
	}
	tv, err := toolValue(resp)
	if err != nil {
		return false
	}
	mcpRaw, err := json.Marshal(tv)
	return err == nil && len(mcpRaw)+mcpEnvelopeRoom <= maxMCPFrame
}

func (s *Session) checkBoundTokenLocked(agentID string, tokenGen uint64) error {
	if tokenGen == 0 {
		return nil
	}
	idx := s.agentIndex(agentID)
	if idx < 0 {
		return s.finish(auditEvent{Action: actionDaemonAuth, Result: resultDenied}, ErrUnauthenticated)
	}
	rec := s.agents[idx]
	if len(rec.TokenHash) != 32 || rec.tokenGen() != tokenGen {
		return s.finish(auditEvent{Action: actionDaemonAuth, Result: resultDeniedAgent, AgentID: rec.ID}, ErrUnauthenticated)
	}
	return nil
}

func (s *Session) prepareDBGrantLocked(agentID string, req DBQueryRequest, bound *agentCapGrant) (grantRecord, dbCredential, dbStatementSpec, uint64, auditEvent, error) {
	if bound != nil {
		return s.prepareExactDBGrantLocked(agentID, *bound)
	}
	bare := auditEvent{Action: actionDBQuery, Result: resultDenied}
	if safeID(agentID) != "" && s.agentExists(agentID) && !s.agentActive(agentID) {
		ev := s.destinationEvent(agentID, req.CredentialID, resultDeniedAgent, OpDBQuery)
		ev.Action = actionDBQuery
		return grantRecord{}, dbCredential{}, dbStatementSpec{}, 0, ev, ErrDeniedAgent
	}
	if safeID(req.CredentialID) == "" || validateResource(req.Resource) != nil {
		return grantRecord{}, dbCredential{}, dbStatementSpec{}, 0, bare, ErrInvalid
	}
	partial, cause := s.judge(agentID, req.CredentialID, OpDBQuery, req.Resource)
	partial.Action = actionDBQuery
	if cause != nil {
		if partial.GrantID != "" {
			if g, ok := s.grantByID(partial.GrantID); ok && safeID(g.DBStatementID) != "" {
				partial.StatementID = g.DBStatementID
			}
		}
		return grantRecord{}, dbCredential{}, dbStatementSpec{}, 0, partial, cause
	}
	g, ok := s.grantByID(partial.GrantID)
	if !ok || !dbGrantShape(g) {
		partial.Result = resultDeniedScope
		return grantRecord{}, dbCredential{}, dbStatementSpec{}, 0, partial, ErrDeniedScope
	}
	partial.StatementID = g.DBStatementID
	return s.resolveDBGrantBindingLocked(g, 0, partial)
}

func (s *Session) prepareExactDBGrantLocked(agentID string, bound agentCapGrant) (grantRecord, dbCredential, dbStatementSpec, uint64, auditEvent, error) {
	bare := s.boundAgentDenial(agentID)
	bare.Action = actionDBQuery
	if safeID(agentID) == "" || !s.agentExists(agentID) || safeID(bound.grantID) == "" || bound.operation != OpDBQuery {
		return grantRecord{}, dbCredential{}, dbStatementSpec{}, 0, bare, ErrInvalid
	}
	g, ok := s.grantByID(bound.grantID)
	if !ok || g.AgentID != agentID || !dbGrantShape(g) || g.CredentialID != bound.credID || g.Resource != bound.resource ||
		g.DBStatementID != bound.dbStatementID || g.DBStatementRev != bound.dbStatementRev || g.DBBindingDigest != bound.dbBindingDigest {
		return grantRecord{}, dbCredential{}, dbStatementSpec{}, 0, bare, ErrInvalid
	}
	partial := auditEvent{
		Action:      actionDBQuery,
		AgentID:     agentID,
		GrantID:     g.ID,
		CredID:      g.CredentialID,
		CredType:    CredTypeDatabase,
		Operation:   OpDBQuery,
		StatementID: g.DBStatementID,
	}
	if !s.agentActive(agentID) {
		partial.Result = resultDeniedAgent
		return grantRecord{}, dbCredential{}, dbStatementSpec{}, 0, partial, ErrDeniedAgent
	}
	if g.RevokedAt != nil {
		partial.Result = resultDeniedRevoked
		return grantRecord{}, dbCredential{}, dbStatementSpec{}, 0, partial, ErrDeniedRevoked
	}
	now, err := s.evaluationTime()
	if err != nil || !now.Before(g.ExpiresAt) {
		partial.Result = resultDeniedExpired
		return grantRecord{}, dbCredential{}, dbStatementSpec{}, 0, partial, ErrDeniedExpired
	}
	if s.org != nil && !grantAuthorityActive(s.org, g, now) {
		partial.Result = resultDeniedAuthority
		return grantRecord{}, dbCredential{}, dbStatementSpec{}, 0, partial, ErrDeniedAuthority
	}
	return s.resolveDBGrantBindingLocked(g, bound.credGen, partial)
}

func (s *Session) resolveDBGrantBindingLocked(g grantRecord, pinnedGen uint64, partial auditEvent) (grantRecord, dbCredential, dbStatementSpec, uint64, auditEvent, error) {
	c, ok := s.credByID(g.CredentialID)
	if !ok || c.Type != CredTypeDatabase || c.Lifecycle.State != StateActive {
		partial.Result = resultDeniedCredential
		return grantRecord{}, dbCredential{}, dbStatementSpec{}, 0, partial, ErrDeniedCredential
	}
	if pinnedGen != 0 && c.Gen != pinnedGen {
		partial.Result = resultDeniedCredential
		return grantRecord{}, dbCredential{}, dbStatementSpec{}, 0, partial, ErrDeniedCredential
	}
	secret, ok := s.copySecret(g.CredentialID)
	if !ok {
		partial.Result = resultUpstreamError
		return grantRecord{}, dbCredential{}, dbStatementSpec{}, 0, partial, ErrDBUpstream
	}
	cred, err := parseDBCredentialMode(secret, s.dbTestHostAllowed)
	wipe(secret)
	if err != nil {
		partial.Result = resultDeniedCredential
		return grantRecord{}, dbCredential{}, dbStatementSpec{}, 0, partial, ErrDeniedCredential
	}
	name, rev, ok := parseDBResource(g.Resource)
	if !ok {
		partial.Result = resultDeniedScope
		return grantRecord{}, dbCredential{}, dbStatementSpec{}, 0, partial, ErrDeniedScope
	}
	st, ok := cred.findStatement(name, rev)
	if !ok || st.StatementID != g.DBStatementID || st.Rev != g.DBStatementRev || dbBindingDigest(cred, st) != g.DBBindingDigest {
		partial.Result = resultDeniedScope
		return grantRecord{}, dbCredential{}, dbStatementSpec{}, 0, partial, ErrDeniedScope
	}
	return g, cred, st, c.Gen, partial, nil
}

// errDBTokenRetired is an internal sentinel indicating checkBoundTokenLocked
// already audited daemon_auth denial and returned ErrUnauthenticated.
var errDBTokenRetired = errors.New("db bound agent token retired")

// recheckDBAuthorityLocked revalidates session liveness, witness/reload state,
// agent token generation, agent status, grant revocation/expiry, credential
// generation, and full destination/role/statement binding digest after every
// unlocked I/O boundary (ADR 0038 Clarification 2).
func (s *Session) recheckDBAuthorityLocked(agentID string, tokenGen uint64, grantID, credID, resource string, credGen uint64, stmtID string, stmtRev uint64, bindingDigest string, ctx context.Context, releaseCheck *RemoteReleaseCheck) error {
	if releaseCheck != nil {
		if err := s.runReleaseCheckLocked(agentID, releaseCheck); err != nil {
			if errors.Is(err, ErrUnauthenticated) {
				return errDBTokenRetired
			}
			return err
		}
	}
	if err := s.live(); err != nil {
		return err
	}
	if err := s.adoptLocked(); err != nil {
		return err
	}
	if s.defunct {
		return ErrStale
	}
	if tokenGen != 0 {
		if err := s.checkBoundTokenLocked(agentID, tokenGen); err != nil {
			return errDBTokenRetired
		}
	}
	if !s.agentActive(agentID) {
		return ErrDeniedAgent
	}
	g, ok := s.grantByID(grantID)
	if !ok || g.AgentID != agentID || !dbGrantShape(g) || g.CredentialID != credID || g.Resource != resource ||
		g.DBStatementID != stmtID || g.DBStatementRev != stmtRev || g.DBBindingDigest != bindingDigest {
		return ErrDeniedScope
	}
	if g.RevokedAt != nil {
		return ErrDeniedRevoked
	}
	now, err := s.evaluationTime()
	if err != nil || !now.Before(g.ExpiresAt) {
		return ErrDeniedExpired
	}
	if s.org != nil && !grantAuthorityActive(s.org, g, now) {
		return ErrDeniedAuthority
	}
	c, ok := s.credByID(credID)
	if !ok || c.Type != CredTypeDatabase || c.Lifecycle.State != StateActive || c.Gen != credGen {
		return ErrDeniedCredential
	}
	secret, ok := s.copySecret(credID)
	if !ok {
		return ErrDeniedCredential
	}
	cred, err := parseDBCredentialMode(secret, s.dbTestHostAllowed)
	wipe(secret)
	if err != nil {
		return ErrDeniedCredential
	}
	name, rev, ok := parseDBResource(resource)
	if !ok {
		return ErrDeniedScope
	}
	st, ok := cred.findStatement(name, rev)
	if !ok || st.StatementID != stmtID || st.Rev != stmtRev || dbBindingDigest(cred, st) != bindingDigest {
		return ErrDeniedScope
	}
	if ctx != nil && ctx.Err() != nil {
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return ErrDBTimeout
		}
		return ErrDBUpstream
	}
	return nil
}

func (s *Session) handleDBRecheckErrLocked(partial auditEvent, err error) (DBQueryResponse, error) {
	if errors.Is(err, errDBTokenRetired) {
		return DBQueryResponse{}, ErrUnauthenticated
	}
	if capHost(err) {
		return DBQueryResponse{}, err
	}
	switch {
	case errors.Is(err, ErrDeniedAgent):
		partial.Result = resultDeniedAgent
	case errors.Is(err, ErrDeniedRevoked):
		partial.Result = resultDeniedRevoked
	case errors.Is(err, ErrDeniedAuthority):
		partial.Result = resultDeniedAuthority
	case errors.Is(err, ErrDeniedExpired):
		partial.Result = resultDeniedExpired
	case errors.Is(err, ErrDeniedCredential):
		partial.Result = resultDeniedCredential
	case errors.Is(err, ErrDeniedScope):
		partial.Result = resultDeniedScope
	case errors.Is(err, ErrDBTimeout):
		partial.Result = resultTimeout
	default:
		partial.Result = resultUpstreamError
	}
	return s.failDB(partial, err)
}

func (s *Session) failDB(partial auditEvent, cause error) (DBQueryResponse, error) {
	partial.Action = actionDBQuery
	if err := s.finish(partial, cause); err != nil {
		return DBQueryResponse{}, err
	}
	return DBQueryResponse{}, cause
}

func (s *Session) dbCommit(partial auditEvent, result string) error {
	partial.Action = actionDBQuery
	partial.Result = result
	return s.finish(partial, nil)
}

// --- Audit v6 validation ---

func dbQueryResult(result string) bool {
	switch result {
	case resultAllowed, resultCompleted, resultUpstreamError, resultLimitExceeded, resultTimeout,
		resultDenied, resultDeniedAgent, resultDeniedCredential, resultDeniedOperation,
		resultDeniedScope, resultDeniedExpired, resultDeniedRevoked, resultDeniedMissing,
		resultDeniedMalformed, resultDeniedDestination, resultDeniedSSRF, resultDeniedAbuse,
		resultDeniedConcurrency:
		return true
	default:
		return false
	}
}

func validDBQueryAudit(ev auditEvent) error {
	if ev.V != auditDBQueryVersion || ev.Action != actionDBQuery || !sharedColumnsClear(ev) {
		return ErrAudit
	}
	if ev.Class != "" || ev.RefSeq != 0 || ev.Reasons != "" || ev.CredGen != 0 {
		return ErrAudit
	}
	if ev.AgentID != "" && safeID(ev.AgentID) == "" {
		return ErrAudit
	}
	if ev.GrantID != "" && safeID(ev.GrantID) == "" {
		return ErrAudit
	}
	if ev.CredID != "" && safeID(ev.CredID) == "" {
		return ErrAudit
	}
	if ev.CredType != "" && validateType(ev.CredType) != nil {
		return ErrAudit
	}
	if ev.Operation != "" && ev.Operation != OpDBQuery {
		return ErrAudit
	}
	if ev.StatementID != "" && safeID(ev.StatementID) == "" {
		return ErrAudit
	}
	if !dbQueryResult(ev.Result) {
		return ErrAudit
	}
	switch ev.Result {
	case resultAllowed, resultCompleted, resultUpstreamError, resultLimitExceeded, resultTimeout,
		resultDeniedAbuse, resultDeniedConcurrency:
		if ev.AgentID == "" || ev.GrantID == "" || ev.CredID == "" || ev.CredType != CredTypeDatabase || ev.Operation != OpDBQuery || ev.StatementID == "" {
			return ErrAudit
		}
	case resultDenied:
		if ev.GrantID != "" || ev.Operation != "" || ev.CredID != "" || ev.CredType != "" || ev.StatementID != "" {
			return ErrAudit
		}
	}
	return nil
}

// --- Capability & MCP JSON parameter decoding ---

// parseDBParamsJSON parses a strict JSON object of typed scalar parameters
// using mcpjson.go's strict scanner (no arrays, no duplicates, signed int64,
// no floats) into map[string]any for bindDBParams.
func parseDBParamsJSON(raw []byte) (map[string]any, bool) {
	if len(raw) == 0 || len(raw) > MaxDBTotalParamBytes {
		return nil, false
	}
	v, err := parseJSONValue(raw)
	if err != nil || v.kind != 'o' || len(v.obj) > MaxDBParams {
		return nil, false
	}
	return dbParamsFromJV(v)
}

func dbParamsFromJV(v jv) (map[string]any, bool) {
	if v.kind != 'o' || len(v.obj) > MaxDBParams {
		return nil, false
	}
	out := make(map[string]any, len(v.obj))
	for _, kv := range v.obj {
		if !dbParamNameOK(kv.k) {
			return nil, false
		}
		switch kv.v.kind {
		case 's':
			if len(kv.v.s) > base64.StdEncoding.EncodedLen(MaxDBParamBytes) {
				return nil, false
			}
			out[kv.k] = kv.v.s
		case 'n':
			if !kv.v.okInt {
				return nil, false
			}
			out[kv.k] = kv.v.i
		case 'b':
			out[kv.k] = kv.v.b
		case 'z':
			out[kv.k] = nil
		default:
			// Nested objects/arrays are refused.
			return nil, false
		}
	}
	return out, true
}

func (s *Session) agentCapDBQuery(ctx context.Context, agentID string, tokenGen uint64, bound agentCapGrant, paramsJSON []byte, releaseCheck *RemoteReleaseCheck) ([]byte, error) {
	if err := s.begin(); err != nil {
		return nil, err
	}
	defer s.end()
	params, ok := parseDBParamsJSON(paramsJSON)
	if !ok {
		ev := s.boundAgentDenial(agentID)
		ev.Action = actionAgentCap
		if err := s.finish(ev, nil); err != nil {
			return nil, err
		}
		return nil, ErrDeniedMalformed
	}
	resp, err := s.dbQueryLocked(ctx, agentID, tokenGen, DBQueryRequest{
		CredentialID: bound.credID,
		Resource:     bound.resource,
		Params:       params,
	}, &bound, releaseCheck)
	if err != nil {
		return nil, err
	}
	raw, jerr := json.Marshal(resp)
	if jerr != nil || len(raw) > MaxDBTotalResultBytes {
		return nil, ErrDBLimit
	}
	return raw, nil
}

// dbGrantDiscovery resolves the non-secret schema metadata for a db_query grant
// and reports whether the credential currently satisfies the grant's full
// destination/role/TLS/CIDR/limits/statement binding digest.
func (s *Session) dbGrantDiscovery(g grantRecord) ([]byte, string, bool) {
	if !dbGrantShape(g) {
		return nil, "", false
	}
	c, ok := s.credByID(g.CredentialID)
	if !ok || c.Type != CredTypeDatabase || c.Lifecycle.State != StateActive {
		return nil, "", false
	}
	secret, ok := s.copySecret(g.CredentialID)
	if !ok {
		return nil, "", false
	}
	cred, err := parseDBCredentialMode(secret, s.dbTestHostAllowed)
	wipe(secret)
	if err != nil {
		return nil, "", false
	}
	name, rev, ok := parseDBResource(g.Resource)
	if !ok {
		return nil, "", false
	}
	st, ok := cred.findStatement(name, rev)
	if !ok || st.StatementID != g.DBStatementID || st.Rev != g.DBStatementRev || dbBindingDigest(cred, st) != g.DBBindingDigest {
		return nil, "", false
	}
	_, raw, hash, err := dbSchemaForStatement(st)
	if err != nil {
		return nil, "", false
	}
	return raw, hash, true
}

func encodeDBInvoke(handle [32]byte, paramsJSON []byte) ([]byte, error) {
	if len(paramsJSON) == 0 || len(paramsJSON) > MaxDBTotalParamBytes {
		return nil, ErrInvalid
	}
	return encodeCap(capMethodInvoke, []capWire{
		{id: capFieldHandle, typ: capTypeBytes, val: handle[:]},
		{id: capFieldDBParams, typ: capTypeBytes, val: paramsJSON},
	})
}

// signedInt64Max/Min sanity reference to keep math import explicit.
var _ = math.MinInt64
