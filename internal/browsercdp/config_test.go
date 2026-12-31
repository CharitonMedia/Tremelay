package browsercdp

import (
	"errors"
	"strings"
	"testing"
)

func TestDecodeConfigValidation(t *testing.T) {
	validSHA := strings.Repeat("a", 64)
	good, err := DecodeConfig([]byte(`{"version":1,"binary":"/usr/bin/google-chrome","binary_sha256":"` + validSHA + `","min_chromium_major":158,"profile_root":"/run/tremelay/browser-profiles","max_concurrent":1}`))
	if err != nil {
		t.Fatalf("valid config failed: %v", err)
	}
	if good.MinChromiumMajor != 158 || good.MaxConcurrent != 1 {
		t.Fatalf("unexpected defaults: %+v", good)
	}

	// Unpinned allowed only when explicitly opted in.
	unpinned, err := DecodeConfig([]byte(`{"version":1,"binary":"/usr/bin/google-chrome","allow_unpinned_binary":true,"profile_root":"/run/tremelay/browser-profiles"}`))
	if err != nil || unpinned.MinChromiumMajor != MinSupportedChromiumMajor || unpinned.MaxConcurrent != 1 {
		t.Fatalf("unpinned config failed: %+v err=%v", unpinned, err)
	}

	badCases := []struct {
		name string
		raw  string
	}{
		{"empty", ``},
		{"unknown_field", `{"version":1,"binary":"/usr/bin/chrome","allow_unpinned_binary":true,"profile_root":"/run/p","extra":1}`},
		{"trailing_json", `{"version":1,"binary":"/usr/bin/chrome","allow_unpinned_binary":true,"profile_root":"/run/p"}{}`},
		{"wrong_version", `{"version":2,"binary":"/usr/bin/chrome","allow_unpinned_binary":true,"profile_root":"/run/p"}`},
		{"relative_binary", `{"version":1,"binary":"usr/bin/chrome","allow_unpinned_binary":true,"profile_root":"/run/p"}`},
		{"relative_profile", `{"version":1,"binary":"/usr/bin/chrome","allow_unpinned_binary":true,"profile_root":"run/p"}`},
		{"profile_root_too_long", `{"version":1,"binary":"/usr/bin/chrome","allow_unpinned_binary":true,"profile_root":"/var/lib/tremelay/very-long-browser-profile-root-path"}`},
		{"unpinned_without_flag", `{"version":1,"binary":"/usr/bin/chrome","profile_root":"/run/p"}`},
		{"bad_sha256", `{"version":1,"binary":"/usr/bin/chrome","binary_sha256":"xyz","profile_root":"/run/p"}`},
		{"eol_chromium_120", `{"version":1,"binary":"/usr/bin/chrome","allow_unpinned_binary":true,"min_chromium_major":120,"profile_root":"/run/p"}`},
		{"below_floor_157", `{"version":1,"binary":"/usr/bin/chrome","allow_unpinned_binary":true,"min_chromium_major":157,"profile_root":"/run/p"}`},
		{"too_many_concurrent", `{"version":1,"binary":"/usr/bin/chrome","allow_unpinned_binary":true,"profile_root":"/run/p","max_concurrent":3}`},
	}
	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := DecodeConfig([]byte(tc.raw)); !errors.Is(err, ErrConfig) {
				t.Fatalf("%s: expected ErrConfig, got %v", tc.name, err)
			}
		})
	}
}

func TestParseChromiumMajor(t *testing.T) {
	for _, okProd := range []string{
		"Chrome/158.0.8127.88",
		"HeadlessChrome/158.0.8127.88",
		"Chromium/160.0.0.1",
	} {
		maj, err := ParseChromiumMajor(okProd, MinSupportedChromiumMajor)
		if err != nil || maj < MinSupportedChromiumMajor {
			t.Fatalf("%q: got maj=%d err=%v", okProd, maj, err)
		}
	}
	for _, badProd := range []string{
		"Chrome/120.0.6099.109",
		"HeadlessChrome/157.0.0.1",
		"Chromium/145.0.0.0",
		"Firefox/160.0.0",
		"Chrome/notanumber.0",
		"",
	} {
		if _, err := ParseChromiumMajor(badProd, MinSupportedChromiumMajor); !errors.Is(err, ErrUnsupportedBrowser) {
			t.Fatalf("%q: expected ErrUnsupportedBrowser, got %v", badProd, err)
		}
	}
}
