package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/CharitonMedia/Tremelay/internal/vault"
)

func TestBrowserReadCLIWorkflowAndWitness(t *testing.T) {
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	witnessRoot, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	wdir := filepath.Join(witnessRoot, "witness")
	if e := vault.CreateWitnessDir(wdir); e != nil {
		t.Fatal(e)
	}
	w := filepath.Join(wdir, "vault.witness")
	v := filepath.Join(dir, "vault.db")
	pw := filepath.Join(dir, "synthetic.txt")
	if e := os.WriteFile(pw, []byte("synthetic-CLI-read-password-31"), 0600); e != nil {
		t.Fatal(e)
	}
	env := func(k string) string {
		if k == "TREMELAY_PASSPHRASE" {
			return "synthetic-cli-vault-passphrase"
		}
		return ""
	}
	call := func(args ...string) (int, string, string) {
		var out, err bytes.Buffer
		code := run(args, env, strings.NewReader(""), &out, &err)
		return code, out.String(), err.String()
	}
	must := func(args ...string) string {
		t.Helper()
		code, out, err := call(args...)
		if code != 0 {
			t.Fatalf("CLI %s %s failed: %s", args[0], args[1], err)
		}
		return strings.TrimSpace(out)
	}
	must("vault", "create", "--path", v, "--witness", w)
	c := must("credential", "put", "--path", v, "--witness", w, "--label", "portal", "--type", "password", "--secret-file", pw)
	a := must("agent", "create", "--path", v, "--witness", w, "--label", "agent")
	tplRaw := must("browser", "template", "create", "--path", v, "--witness", w, "--label", "login", "--login-url", "https://login.trusted.example/login", "--action-url", "https://login.trusted.example/session", "--form-id", "form", "--password-field-id", "pw", "--submit-id", "submit")
	var tpl vault.BrowserLoginTemplate
	if e := json.Unmarshal([]byte(tplRaw), &tpl); e != nil {
		t.Fatal(e)
	}
	definition, _ := json.Marshal(map[string]any{"template_id": tpl.ID, "template_rev": tpl.Revision, "result_url": "https://login.trusted.example/read", "fields": []vault.BrowserReadField{{Key: "active", ElementID: "active", Kind: "boolean"}}})
	wfRaw := must("browser", "workflow", "create", "--path", v, "--witness", w, "--definition", string(definition))
	var wf vault.BrowserWorkflow
	if e := json.Unmarshal([]byte(wfRaw), &wf); e != nil || wf.Revision != 1 || wf.ID == "" {
		t.Fatal("workflow not created")
	}
	g := must("grant", "create", "--path", v, "--witness", w, "--agent", a, "--credential", c, "--operation", "browser_read", "--workflow", wf.ID, "--resource", tpl.LoginURL, "--expires", time.Now().Add(time.Hour).UTC().Format(time.RFC3339))
	if g == "" {
		t.Fatal("no grant ID")
	}
	code, _, errText := call("browser", "workflow", "create", "--path", v, "--witness", w, "--definition", `{"extra":"SENTINEL_NEVER_ECHO"}`)
	if code == 0 || strings.Contains(errText, "SENTINEL_NEVER_ECHO") {
		t.Fatal("malformed enrollment accepted or reflected")
	}
	updated := must("browser", "workflow", "update", "--path", v, "--witness", w, "--id", wf.ID, "--definition", string(definition))
	if !strings.Contains(updated, `"revision":2`) {
		t.Fatal("workflow not revised")
	}
	listed := must("capability", "list", "--path", v, "--witness", w, "--agent", a)
	if !strings.Contains(listed, g) || !strings.Contains(listed, wf.ID) || !strings.Contains(listed, `"status":"revoked"`) {
		t.Fatal("human grant review missing stale read grant")
	}
	must("audit", "verify", "--path", v, "--witness", w)
	code, _, errText = call("daemon", "--vault", v, "--enable-browser-login-prototype", "--enable-browser-read", "--browser-config", "/not/used")
	if code == 0 || !strings.Contains(errText, "unsupported") {
		t.Fatalf("desktop read enabled: %s", errText)
	}
}
