//go:build !linux

package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestBrowserLoginFailsClosedOnUnsupportedPlatform(t *testing.T) {
	var stdout, stderr bytes.Buffer
	// Desktop mode with prototype flag fails closed immediately.
	code := run([]string{
		"daemon",
		"--vault", "/nonexistent/vault.db",
		"--enable-browser-login-prototype",
		"--browser-config", "/nonexistent/browser.json",
	}, func(string) string { return "" }, strings.NewReader(""), &stdout, &stderr)
	if code == 0 {
		t.Fatalf("expected non-zero exit for browser prototype in desktop mode")
	}
	if !strings.Contains(stderr.String(), "unsupported") {
		t.Fatalf("expected unsupported diagnostic, got %q", stderr.String())
	}

	// Isolated mode with prototype flag fails closed on non-Linux before reading passphrase.
	stdout.Reset()
	stderr.Reset()
	code = run([]string{
		"daemon",
		"--vault", "/nonexistent/vault.db",
		"--mode", "isolated",
		"--isolated-config", "/nonexistent/isolated.json",
		"--enable-browser-login-prototype",
		"--browser-config", "/nonexistent/browser.json",
	}, func(string) string { return "" }, strings.NewReader(""), &stdout, &stderr)
	if code == 0 {
		t.Fatalf("expected non-zero exit for browser prototype on non-Linux")
	}
	if !strings.Contains(stderr.String(), "Linux is required") {
		t.Fatalf("expected Linux-required diagnostic, got %q", stderr.String())
	}
}
