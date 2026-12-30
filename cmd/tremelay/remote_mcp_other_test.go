//go:build !linux

package main

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"
)

// TestRemoteMCPFailsClosedOnUnsupportedPlatforms verifies RM-10 on Windows and
// macOS: tremelay remote-mcp serve fails closed with a fixed diagnostic before
// reading a passphrase, reading configuration, or binding any socket.
func TestRemoteMCPFailsClosedOnUnsupportedPlatforms(t *testing.T) {
	dir := t.TempDir()
	var stdout, stderr bytes.Buffer
	code := run(
		[]string{
			"remote-mcp", "serve",
			"--vault", filepath.Join(dir, "missing-vault.db"),
			"--remote-config", filepath.Join(dir, "missing-remote.json"),
		},
		envGet(map[string]string{"TREMELAY_PASSPHRASE": "should-never-be-read"}),
		strings.NewReader(""),
		&stdout, &stderr,
	)
	if code != 1 {
		t.Fatalf("expected exit 1 on unsupported platform, got %d (stdout=%q stderr=%q)", code, stdout.String(), stderr.String())
	}
	if stdout.Len() != 0 {
		t.Fatalf("expected empty stdout, got %q", stdout.String())
	}
	if !strings.Contains(stderr.String(), errRemoteMCPUnsupported.Error()) {
		t.Fatalf("unexpected stderr %q, want %q", stderr.String(), errRemoteMCPUnsupported.Error())
	}
}
