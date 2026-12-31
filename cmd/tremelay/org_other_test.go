//go:build !linux

package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestOrgControlPlaneNonLinuxFailsClosed(t *testing.T) {
	// Every organizational CLI command and human client helper MUST fail closed
	// on Windows/macOS and never silently fall back to desktop or same-UID mode.
	env := func(k string) string {
		switch k {
		case daemonBrokerUIDEnv:
			return "2001"
		case humanSocketEnv:
			return "/run/tremelay/org-a/humans/alice/human.sock"
		default:
			return ""
		}
	}
	cmds := [][]string{
		{"org", "status"},
		{"org", "create", "--path", "v.db", "--witness", "w.json", "--org-name", "Acme", "--owner-uid", "3001", "--owner-gid", "3001", "--owner-label", "alice"},
		{"org", "migrate", "--path", "v.db", "--witness", "w.json", "--org-name", "Acme", "--owner-uid", "3001", "--owner-gid", "3001", "--owner-label", "alice"},
		{"org", "unlock"},
		{"org", "member", "list"},
		{"org", "credential", "list"},
		{"org", "audit", "list"},
	}
	for _, args := range cmds {
		var out, errBuf bytes.Buffer
		code := run(args, env, strings.NewReader(""), &out, &errBuf)
		if code == 0 {
			t.Fatalf("command %v unexpectedly succeeded on non-Linux: out=%q", args, out.String())
		}
		if !strings.Contains(errBuf.String(), "Linux is required") {
			t.Fatalf("command %v stderr = %q, want Linux-required diagnostic", args, errBuf.String())
		}
	}
}
