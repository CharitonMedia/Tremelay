package browsercdp

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

const (
	// ConfigVersion is the only accepted browser configuration schema version.
	ConfigVersion = 1
	// MaxConfigSize bounds --browser-config JSON files.
	MaxConfigSize = 16 * 1024

	// MinSupportedChromiumMajor is the compiled security floor for Chromium/Chrome.
	// EOL milestones (such as Chromium 120) fail closed. See ADR 0040 Section 4.2.
	MinSupportedChromiumMajor = 158

	// MaxProfileRootLen ensures <profile_root>/r-<12-hex>/t/org.chromium.Chromium.XXXXXX/SingletonSocket
	// always fits within Linux's 108-byte sockaddr_un.sun_path limit.
	MaxProfileRootLen = 40

	// Locked resource and protocol limits (ADR 0040 Section 7.3).
	MaxSingleResponseBytes = 1 << 20 // 1 MiB per individual decrypted HTTP response
	MaxTotalProxyBytes     = 4 << 20 // 4 MiB total relayed proxy traffic
	MaxProxyTunnels        = 4
	MaxCDPMessageBytes     = 1 << 20 // 1 MiB max incoming CDP frame
	MaxNavRequestsDocOnly  = 1
	MaxNavRequestsSubres   = 16
	DefaultNavTimeout      = 10 * time.Second
	DefaultSubmitTimeout   = 10 * time.Second
	DefaultCloseGrace      = 2 * time.Second
)

var (
	// ErrConfig means --browser-config is malformed or violates security bounds.
	ErrConfig = errors.New("browser configuration is invalid or insecure")
	// ErrCustody means the browser binary or profile root fails ownership/mode checks.
	ErrCustody = errors.New("browser binary or profile directory fails custody verification")
	// ErrUnsupportedBrowser means the browser product or version is below the security baseline.
	ErrUnsupportedBrowser = errors.New("browser version is unsupported or below the required security baseline")
	// ErrNetnsRequired means OS-level Linux network namespace isolation could not be established.
	ErrNetnsRequired = errors.New("OS-level browser network namespace isolation is required and unavailable")
)

// Config is the administrator-provisioned configuration for --browser-config.
type Config struct {
	Version             int    `json:"version"`
	Binary              string `json:"binary"`
	BinarySHA256        string `json:"binary_sha256,omitempty"`
	AllowUnpinnedBinary bool   `json:"allow_unpinned_binary,omitempty"`
	MinChromiumMajor    int    `json:"min_chromium_major,omitempty"`
	ProfileRoot         string `json:"profile_root"`
	MaxConcurrent       int    `json:"max_concurrent,omitempty"`
}

// DecodeConfig strictly parses and validates a browser configuration file.
func DecodeConfig(raw []byte) (Config, error) {
	if len(raw) == 0 || len(raw) > MaxConfigSize {
		return Config{}, ErrConfig
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var cfg Config
	if err := dec.Decode(&cfg); err != nil {
		return Config{}, ErrConfig
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return Config{}, ErrConfig
	}
	if cfg.Version != ConfigVersion {
		return Config{}, ErrConfig
	}
	if !validCanonicalPOSIXPath(cfg.Binary) || !validCanonicalPOSIXPath(cfg.ProfileRoot) {
		return Config{}, ErrConfig
	}
	if len(cfg.ProfileRoot) > MaxProfileRootLen {
		return Config{}, ErrConfig
	}
	if cfg.BinarySHA256 != "" {
		if !validLowerHexSHA256(cfg.BinarySHA256) {
			return Config{}, ErrConfig
		}
	} else if !cfg.AllowUnpinnedBinary {
		// Operators must pin the exact approved binary digest unless explicitly
		// opting into unpinned distro-managed binaries (still subject to ownership
		// checks and MinChromiumMajor).
		return Config{}, ErrConfig
	}
	if cfg.MinChromiumMajor == 0 {
		cfg.MinChromiumMajor = MinSupportedChromiumMajor
	}
	if cfg.MinChromiumMajor < MinSupportedChromiumMajor {
		return Config{}, ErrConfig
	}
	if cfg.MaxConcurrent == 0 {
		cfg.MaxConcurrent = 1
	}
	if cfg.MaxConcurrent < 1 || cfg.MaxConcurrent > 2 {
		return Config{}, ErrConfig
	}
	return cfg, nil
}

func validCanonicalPOSIXPath(p string) bool {
	if p == "" || !strings.HasPrefix(p, "/") || strings.ContainsRune(p, 0) {
		return false
	}
	return filepath.ToSlash(filepath.Clean(p)) == p && p != "/"
}

func validLowerHexSHA256(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	_, err := hex.DecodeString(s)
	return err == nil
}

// ParseChromiumMajor extracts and validates the Chromium/Chrome major version
// from CDP Browser.getVersion product strings (e.g. "Chrome/158.0.8127.88",
// "HeadlessChrome/158.0.8127.88", or "Chromium/158.0.8127.0").
func ParseChromiumMajor(product string, minMajor int) (int, error) {
	if minMajor < MinSupportedChromiumMajor {
		minMajor = MinSupportedChromiumMajor
	}
	var ver string
	switch {
	case strings.HasPrefix(product, "Chrome/"):
		ver = strings.TrimPrefix(product, "Chrome/")
	case strings.HasPrefix(product, "HeadlessChrome/"):
		ver = strings.TrimPrefix(product, "HeadlessChrome/")
	case strings.HasPrefix(product, "Chromium/"):
		ver = strings.TrimPrefix(product, "Chromium/")
	default:
		return 0, ErrUnsupportedBrowser
	}
	dot := strings.IndexByte(ver, '.')
	if dot <= 0 {
		return 0, ErrUnsupportedBrowser
	}
	major, err := strconv.Atoi(ver[:dot])
	if err != nil || major < minMajor {
		return 0, ErrUnsupportedBrowser
	}
	return major, nil
}
