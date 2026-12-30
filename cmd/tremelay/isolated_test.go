package main

import (
	"bytes"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/CharitonMedia/Tremelay/internal/vault"
)

func TestDecodeIsolatedConfig(t *testing.T) {
	idA := strings.Repeat("a", 32)
	idB := strings.Repeat("b", 32)
	valid := `{
		"version": 1,
		"control_socket": "/run/tremelay/control/control.sock",
		"agents": [
			{"agent_id": "` + idA + `", "uid": 2002, "gid": 2002, "socket": "/run/tremelay/agents/a/daemon.sock"},
			{"agent_id": "` + idB + `", "uid": 2003, "gid": 2003, "socket": "/run/tremelay/agents/b/daemon.sock"}
		]
	}`
	cfg, err := decodeIsolatedConfig([]byte(valid))
	if err != nil {
		t.Fatalf("valid config rejected: %v", err)
	}
	if len(cfg.Agents) != 2 || cfg.Agents[0].UID != 2002 || cfg.Agents[1].GID != 2003 {
		t.Fatalf("unexpected decoded config: %+v", cfg)
	}

	cases := map[string]string{
		"unknown field": `{"version":1,"extra":true,"control_socket":"/run/t/c/c.sock","agents":[{"agent_id":"` + idA + `","uid":2002,"gid":2002,"socket":"/run/t/a/d.sock"}]}`,
		"trailing json": valid + `{}`,
		"wrong version": `{"version":2,"control_socket":"/run/t/c/c.sock","agents":[{"agent_id":"` + idA + `","uid":2002,"gid":2002,"socket":"/run/t/a/d.sock"}]}`,
		"empty agents":  `{"version":1,"control_socket":"/run/t/c/c.sock","agents":[]}`,
		"wildcard id":   `{"version":1,"control_socket":"/run/t/c/c.sock","agents":[{"agent_id":"*","uid":2002,"gid":2002,"socket":"/run/t/a/d.sock"}]}`,
		"uppercase id":  `{"version":1,"control_socket":"/run/t/c/c.sock","agents":[{"agent_id":"` + strings.Repeat("A", 32) + `","uid":2002,"gid":2002,"socket":"/run/t/a/d.sock"}]}`,
		"root uid":      `{"version":1,"control_socket":"/run/t/c/c.sock","agents":[{"agent_id":"` + idA + `","uid":0,"gid":2002,"socket":"/run/t/a/d.sock"}]}`,
		"invalid uid":   `{"version":1,"control_socket":"/run/t/c/c.sock","agents":[{"agent_id":"` + idA + `","uid":4294967295,"gid":2002,"socket":"/run/t/a/d.sock"}]}`,
		"root gid":      `{"version":1,"control_socket":"/run/t/c/c.sock","agents":[{"agent_id":"` + idA + `","uid":2002,"gid":0,"socket":"/run/t/a/d.sock"}]}`,
		"relative sock": `{"version":1,"control_socket":"/run/t/c/c.sock","agents":[{"agent_id":"` + idA + `","uid":2002,"gid":2002,"socket":"a/d.sock"}]}`,
		"dirty path":    `{"version":1,"control_socket":"/run/t/c/../c/c.sock","agents":[{"agent_id":"` + idA + `","uid":2002,"gid":2002,"socket":"/run/t/a/d.sock"}]}`,
		"dup agent":     `{"version":1,"control_socket":"/run/t/c/c.sock","agents":[{"agent_id":"` + idA + `","uid":2002,"gid":2002,"socket":"/run/t/a/d.sock"},{"agent_id":"` + idA + `","uid":2003,"gid":2003,"socket":"/run/t/b/d.sock"}]}`,
		"dup uid":       `{"version":1,"control_socket":"/run/t/c/c.sock","agents":[{"agent_id":"` + idA + `","uid":2002,"gid":2002,"socket":"/run/t/a/d.sock"},{"agent_id":"` + idB + `","uid":2002,"gid":2003,"socket":"/run/t/b/d.sock"}]}`,
		"dup gid":       `{"version":1,"control_socket":"/run/t/c/c.sock","agents":[{"agent_id":"` + idA + `","uid":2002,"gid":2002,"socket":"/run/t/a/d.sock"},{"agent_id":"` + idB + `","uid":2003,"gid":2002,"socket":"/run/t/b/d.sock"}]}`,
		"shared dir":    `{"version":1,"control_socket":"/run/t/c/c.sock","agents":[{"agent_id":"` + idA + `","uid":2002,"gid":2002,"socket":"/run/t/shared/a.sock"},{"agent_id":"` + idB + `","uid":2003,"gid":2003,"socket":"/run/t/shared/b.sock"}]}`,
		"ctrl dir dup":  `{"version":1,"control_socket":"/run/t/a/c.sock","agents":[{"agent_id":"` + idA + `","uid":2002,"gid":2002,"socket":"/run/t/a/d.sock"}]}`,
	}
	for name, raw := range cases {
		if _, err := decodeIsolatedConfig([]byte(raw)); err != errIsolatedConfig {
			t.Errorf("%s: got %v, want errIsolatedConfig", name, err)
		}
	}
}

func TestParseIsolatedBrokerUID(t *testing.T) {
	if uid, iso, err := parseIsolatedBrokerUID("", nil); uid != 0 || iso || err != nil {
		t.Fatalf("empty: got %d, %v, %v", uid, iso, err)
	}
	if uid, iso, err := parseIsolatedBrokerUID("2001", nil); uid != 2001 || !iso || err != nil {
		t.Fatalf("valid flag: got %d, %v, %v", uid, iso, err)
	}
	if uid, iso, err := parseIsolatedBrokerUID("", envGet(map[string]string{daemonBrokerUIDEnv: "2001"})); uid != 2001 || !iso || err != nil {
		t.Fatalf("valid env: got %d, %v, %v", uid, iso, err)
	}
	if uid, iso, err := parseIsolatedBrokerUID("2001", envGet(map[string]string{daemonBrokerUIDEnv: "2001"})); uid != 2001 || !iso || err != nil {
		t.Fatalf("matching flag and env: got %d, %v, %v", uid, iso, err)
	}
	if _, iso, err := parseIsolatedBrokerUID("2001", envGet(map[string]string{daemonBrokerUIDEnv: "2002"})); !iso || err != errIsolatedBrokerUID {
		t.Fatalf("conflicting flag and env: got iso=%v err=%v", iso, err)
	}
	for _, bad := range []string{"0", "01000", "-1", "+1000", "*", " 1000", "4294967295", "4294967296", "root"} {
		if _, iso, err := parseIsolatedBrokerUID(bad, nil); !iso || err != errIsolatedBrokerUID {
			t.Errorf("bad broker uid %q: got iso=%v err=%v", bad, iso, err)
		}
	}
}

func TestDaemonIsolatedFlagValidationAndLockRefusal(t *testing.T) {
	vaultPath := filepath.Join(t.TempDir(), "vault.db")
	for _, args := range [][]string{
		{"daemon", "--vault", vaultPath, "--mode", "unknown"},
		{"daemon", "--vault", vaultPath, "--mode", "desktop", "--isolated-config", "/etc/tremelay/isolated.json"},
		{"daemon", "--vault", vaultPath, "--mode", "isolated"},
	} {
		var stdout, stderr bytes.Buffer
		if code := run(args, nil, strings.NewReader(""), &stdout, &stderr); code != 2 {
			t.Errorf("args %v: code=%d stderr=%q, want 2", args, code, stderr.String())
		}
	}

	// tremelay lock refuses isolated agent targeting on every platform.
	var stdout, stderr bytes.Buffer
	code := run([]string{"lock"}, envGet(map[string]string{daemonBrokerUIDEnv: "2001"}), strings.NewReader(""), &stdout, &stderr)
	if code != 1 || !strings.Contains(stderr.String(), errIsolatedLockRefused.Error()) {
		t.Fatalf("lock with TREMELAY_BROKER_UID: code=%d stderr=%q", code, stderr.String())
	}
}

func TestIsolatedModeFailsClosedOnNonLinux(t *testing.T) {
	if runtime.GOOS == "linux" {
		t.Skip("non-Linux fail-closed contract")
	}
	vaultPath := filepath.Join(t.TempDir(), "vault.db")
	// Use a missing token file to prove clients fail closed on unsupported
	// platforms BEFORE reading any token material from disk (ADR 0033 §5).
	missingToken := filepath.Join(t.TempDir(), "nonexistent.token")

	var stdout, stderr bytes.Buffer
	code := run(
		[]string{"daemon", "--vault", vaultPath, "--mode", "isolated", "--isolated-config", "/etc/tremelay/isolated.json"},
		nil, strings.NewReader(""), &stdout, &stderr,
	)
	if code != 1 || !strings.Contains(stderr.String(), errIsolatedUnsupported.Error()) {
		t.Fatalf("daemon isolated on %s: code=%d stderr=%q", runtime.GOOS, code, stderr.String())
	}

	stderr.Reset()
	code = run(
		[]string{"mcp", "--daemon", "--token-file", missingToken, "--broker-uid", "2001", "--daemon-socket", "/run/tremelay/a/daemon.sock"},
		nil, strings.NewReader(""), &stdout, &stderr,
	)
	if code != 1 || !strings.Contains(stderr.String(), errIsolatedUnsupported.Error()) {
		t.Fatalf("mcp isolated flag on %s: code=%d stderr=%q", runtime.GOOS, code, stderr.String())
	}

	stderr.Reset()
	code = run(
		[]string{"mcp", "--daemon", "--token-file", missingToken},
		envGet(map[string]string{daemonBrokerUIDEnv: "2001"}), strings.NewReader(""), &stdout, &stderr,
	)
	if code != 1 || !strings.Contains(stderr.String(), errIsolatedUnsupported.Error()) {
		t.Fatalf("mcp isolated env on %s: code=%d stderr=%q", runtime.GOOS, code, stderr.String())
	}

	if runtime.GOOS == "darwin" {
		stderr.Reset()
		code = run(
			[]string{"ssh-agent", "--token-file", missingToken, "--broker-uid", "2001", "--daemon-socket", "/run/tremelay/a/daemon.sock"},
			nil, strings.NewReader(""), &stdout, &stderr,
		)
		if code != 1 || !strings.Contains(stderr.String(), errIsolatedUnsupported.Error()) {
			t.Fatalf("ssh-agent isolated on darwin: code=%d stderr=%q", code, stderr.String())
		}
	}

	// Ensure unused import stays satisfied if vault is only used elsewhere.
	_ = vault.AgentTokenLen
}
