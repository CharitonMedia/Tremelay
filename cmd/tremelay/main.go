package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"strings"
	"time"

	"golang.org/x/term"

	"github.com/CharitonMedia/Tremelay/internal/browsercdp"
	"github.com/CharitonMedia/Tremelay/internal/vault"
)

func main() {
	// Must run before hardenProcess/CLI parsing when re-execed inside Linux
	// CLONE_NEWUSER|CLONE_NEWNET as the isolated browser network bridge (ADR 0040).
	browsercdp.MaybeRunNetnsBridge()
	if err := hardenProcess(); err != nil {
		// Not fatal: a sandbox that forbids the call should not make the
		// tool unusable. It is said once, in fixed words.
		fmt.Fprintln(os.Stderr, "warning: could not make this process non-dumpable; same-user processes may be able to read its memory")
	}
	vault.ServerVersion, _, _ = versionFromBuildInfo()
	os.Exit(run(os.Args[1:], os.Getenv, os.Stdin, os.Stdout, os.Stderr))
}

func run(args []string, getenv func(string) string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		usage(stderr)
		return 2
	}
	switch args[0] {
	case "help", "-h", "--help":
		usage(stdout)
		return 0
	case "version", "--version":
		return cmdVersion(stdout)
	case "vault":
		return cmdVault(args[1:], getenv, stdin, stdout, stderr)
	case "credential":
		return cmdCredential(args[1:], getenv, stdin, stdout, stderr)
	case "agent":
		return cmdAgent(args[1:], getenv, stdin, stdout, stderr)
	case "grant":
		return cmdGrant(args[1:], getenv, stdin, stdout, stderr)
	case "browser":
		return cmdBrowser(args[1:], getenv, stdin, stdout, stderr)
	case "capability":
		return cmdCapability(args[1:], getenv, stdin, stdout, stderr)
	case "audit":
		return cmdAudit(args[1:], getenv, stdin, stdout, stderr)
	case "witness":
		return cmdWitness(args[1:], getenv, stdin, stdout, stderr)
	case "org":
		return cmdOrg(args[1:], getenv, stdin, stdout, stderr)
	case "mcp":
		return cmdMCP(args[1:], getenv, stdin, stdout, stderr)
	case "remote-mcp":
		return cmdRemoteMCP(args[1:], getenv, stdin, stdout, stderr)
	case "daemon":
		return cmdDaemon(args[1:], getenv, stdin, stdout, stderr)
	case "ssh-agent":
		return cmdSSHAgent(args[1:], getenv, stdout, stderr)
	case "lock":
		return cmdLock(args[1:], getenv, stdout, stderr)
	default:
		fmt.Fprintln(stderr, "unknown command")
		return 2
	}
}

func usage(w io.Writer) {
	fmt.Fprintf(w, `tremelay is the human control plane for a local vault.
Agent and grant commands manage capability authority. They do not retrieve raw secrets.

  tremelay vault create --path PATH [--witness PATH]
  tremelay vault change-passphrase --path PATH [--witness PATH]
  tremelay vault backup --path PATH --output ARTIFACT
  tremelay vault restore --input ARTIFACT --path NEW_PATH --checkpoint-file CHECKPOINT [--witness PATH | --allow-emergency-unwitnessed-restore]
  tremelay witness mkdir --dir PATH
  tremelay witness init --path PATH --witness PATH
  tremelay witness status --witness PATH
  tremelay witness reset --path PATH --witness PATH --confirm-rollback-reset
  tremelay credential put --path PATH --label LABEL --type TYPE --secret-file PATH [--witness PATH]
  tremelay credential get --path PATH --id ID
  tremelay credential list --path PATH
  tremelay credential replace --path PATH --id ID --secret-file PATH
  tremelay credential rotate --path PATH --id ID [--provider NAME] [--provider-ref REF] [--auth-credential ID] [--expires RFC3339] [--resume | --abort | --abandon | --status] [--witness PATH]
  tremelay credential lifecycle --path PATH --id ID [--expires RFC3339] [--review RFC3339] [--rotation RFC3339] [--rotation-every DURATION] [--review-every DURATION]
  tremelay credential health --path PATH [--id ID]
  tremelay credential refresh --path PATH [--id ID]
  tremelay credential policy --path PATH [--min-length N] [--pattern-run N] [--freshness DURATION] [--reminder-lead DURATION] [--compromise-opt-in true|false]
  tremelay agent create --path PATH --label LABEL [--token-file PATH]
  tremelay agent token issue --path PATH --agent ID --token-file PATH
  tremelay agent token rotate --path PATH --agent ID --token-file PATH
  tremelay agent token revoke --path PATH --agent ID
  tremelay grant create --path PATH --agent ID (--credential ID | --class TYPE) --operation OP --resource SCOPE --expires RFC3339 [--ssh-user USER --ssh-host-key HEX] [--method M ... --inject STYLE [--inject-name NAME]] [--template ID | --workflow ID]
  tremelay grant revoke --path PATH --id ID
  tremelay browser template create|update|list|delete --path PATH ... [--witness PATH]
  tremelay capability list --path PATH --agent ID
  tremelay capability authorize --path PATH --agent ID --credential ID --operation OP --resource SCOPE
  tremelay daemon --vault PATH [--witness PATH] [--idle-timeout 1h] [--max-unlock-time 24h] [--alert-command /absolute/path] [--mode desktop|isolated] [--isolated-config /absolute/path] [--enable-browser-login-prototype --browser-config /absolute/path] [--start-locked]
  tremelay org <create|migrate|unlock|lock|status|member|delegation|credential|agent|grant|audit|backup> ...
  tremelay remote-mcp serve --vault PATH --remote-config /absolute/path [--witness PATH] [--idle-timeout 1h] [--max-unlock-time 24h] [--alert-command /absolute/path]
  tremelay mcp --daemon --token-file PATH [--daemon-socket /absolute/path] [--broker-uid UID]
  tremelay ssh-agent --token-file PATH [--socket /absolute/path] [--daemon-socket /absolute/path] [--broker-uid UID]
  tremelay lock
  tremelay mcp serve --path PATH --agent ID --pinentry /absolute/helper [--witness PATH] [--pinentry-tty /absolute/tty] [--unlock-timeout 2m]
  tremelay audit verify --path PATH [--witness PATH] [--archive FILE ...]
  tremelay audit archive --path PATH --out NEW_FILE [--keep N] [--witness PATH]
  tremelay audit list --path PATH [--credential ID] [--agent ID] [--action ACTION] [--class CLASS] [--since RFC3339] [--until RFC3339] [--after SEQ] [--limit N]
  tremelay audit get --path PATH --seq SEQ
  tremelay version

Types: %s
Grant operations: %s
Rotation providers: %s
Passphrase: TREMELAY_PASSPHRASE, or a no-echo terminal prompt.
change-passphrase requires no-echo terminal entry of old, new, and confirmation; it ignores the environment.
daemon unlocks once in your terminal and then serves agents on a user-only endpoint until lock, idle timeout, or exit.
mcp --daemon is the stdio command an MCP client launches; it authenticates with one agent token file and relays MCP only.
ssh-agent publishes an SSH_AUTH_SOCK backed by that agent's ssh_userauth grants; the key stays in the daemon.
mcp serve uses a trusted pinentry helper over private pipes; it ignores the passphrase environment and keeps stdout MCP-only.
The passphrase is not accepted as an argument. credential get writes the raw secret to stdout.
Health is advisory. Refresh runs only while the vault is unlocked; a locked or stopped process does not evaluate credentials.
`, strings.Join(vault.CredentialTypes(), ", "), strings.Join(vault.GrantOperations(), ", "), strings.Join(vault.RotationProviders(), ", "))
}

func cmdVault(args []string, getenv func(string) string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		usage(stderr)
		return 2
	}
	// Let closed stdout pipes reach each lifecycle command's committed-outcome
	// handler instead of terminating the process through Go's default SIGPIPE.
	if args[0] == "change-passphrase" || args[0] == "backup" || args[0] == "restore" {
		stop := lifecyclePipeErrors()
		defer stop()
	}
	switch args[0] {
	case "change-passphrase":
		return cmdChangePassphrase(args[1:], getenv, stdin, stdout, stderr)
	case "backup":
		return cmdBackup(args[1:], getenv, stdin, stdout, stderr)
	case "restore":
		return cmdRestore(args[1:], getenv, stdin, stdout, stderr)
	case "create":
	default:
		usage(stderr)
		return 2
	}
	fs := newHumanFlagSet("vault create")
	path := fs.String("path", "", "vault file")
	witness := fs.String("witness", "", "independent rollback witness file")
	if err := parseHumanFlags(fs, vaultCreateUsage, stderr, args[1:]); err != nil {
		return 2
	}
	if *path == "" || fs.NArg() != 0 {
		usage(stderr)
		return 2
	}
	red := &vault.Redactor{}
	pass, err := readPassphrase(getenv, stdin, stderr)
	if err != nil {
		fmt.Fprintln(stderr, red.Redact(err.Error()))
		return 1
	}
	defer vault.Wipe(pass)
	red.Add(pass)
	logger := log.New(vault.RedactingWriter{Dst: stderr, Redactor: red}, "", 0)
	var session *vault.Session
	if w := resolveWitness(*witness, getenv); w != "" {
		session, err = vault.CreateWithWitness(*path, w, pass, logger)
	} else {
		session, err = vault.Create(*path, pass, logger)
	}
	if err != nil {
		fmt.Fprintln(stderr, red.Redact(err.Error()))
		return 1
	}
	defer session.Lock()
	if _, err := fmt.Fprintln(stdout, "vault created"); err != nil {
		fmt.Fprintln(stderr, red.Redact(err.Error()))
		return 1
	}
	return 0
}

func cmdCredential(args []string, getenv func(string) string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		usage(stderr)
		return 2
	}
	switch args[0] {
	case "put":
		return cmdPut(args[1:], getenv, stdin, stdout, stderr)
	case "get":
		return cmdGet(args[1:], getenv, stdin, stdout, stderr)
	case "list":
		return cmdList(args[1:], getenv, stdin, stdout, stderr)
	case "replace":
		return cmdReplace(args[1:], getenv, stdin, stdout, stderr)
	case "rotate":
		return cmdRotate(args[1:], getenv, stdin, stdout, stderr)
	case "lifecycle":
		return cmdLifecycle(args[1:], getenv, stdin, stdout, stderr)
	case "health":
		return cmdHealth(args[1:], getenv, stdin, stdout, stderr)
	case "refresh":
		return cmdRefresh(args[1:], getenv, stdin, stdout, stderr)
	case "policy":
		return cmdPolicy(args[1:], getenv, stdin, stdout, stderr)
	default:
		fmt.Fprintln(stderr, "unknown command")
		return 2
	}
}

func cmdPut(args []string, getenv func(string) string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := newHumanFlagSet("credential put")
	path := fs.String("path", "", "vault file")
	witness := fs.String("witness", "", "independent rollback witness file")
	label := fs.String("label", "", "label")
	typ := fs.String("type", "", "credential type")
	secretFile := fs.String("secret-file", "", "file containing the secret")
	if err := parseHumanFlags(fs, credentialPutUsage, stderr, args); err != nil {
		// --path is applied before a later bad flag. That is an attempted put.
		// A bad flag before --path leaves the path empty and cannot name a vault.
		return denyKnownVault(*path, resolveWitness(*witness, getenv), getenv, stdin, stderr, func(session *vault.Session) error {
			return session.RejectPut(vault.ErrInvalid)
		})
	}
	// A missing path cannot name a vault. Every other path-known rejection,
	// including an extra positional, is an attempted put and is denied inside
	// the unlocked session so the audit chain records it.
	if *path == "" {
		usage(stderr)
		return 2
	}
	red := &vault.Redactor{}
	return withSession(*path, resolveWitness(*witness, getenv), getenv, stdin, stderr, red, func(session *vault.Session) error {
		if fs.NArg() != 0 || *secretFile == "" {
			return session.RejectPut(vault.ErrInvalid)
		}
		// File checks used to return before unlock, so empty, oversized, and
		// unreadable secret files never produced a credential_put denial.
		secret, err := readSecretFile(*secretFile)
		if err != nil {
			return session.RejectPut(err)
		}
		defer vault.Wipe(secret)
		red.Add(secret)
		cred, err := session.Put(*label, *typ, secret, vault.PutOptions{})
		if err != nil {
			return err
		}
		_, err = fmt.Fprintln(stdout, cred.ID)
		return err
	})
}

func cmdGet(args []string, getenv func(string) string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := newHumanFlagSet("credential get")
	path := fs.String("path", "", "vault file")
	witness := fs.String("witness", "", "independent rollback witness file")
	id := fs.String("id", "", "credential id")
	if err := parseHumanFlags(fs, credentialGetUsage, stderr, args); err != nil {
		return denyKnownVault(*path, resolveWitness(*witness, getenv), getenv, stdin, stderr, func(session *vault.Session) error {
			return session.RejectGet(vault.ErrInvalid)
		})
	}
	// An empty id is an attempted get. Session.Get records a metadata-free denial.
	// An extra positional is rejected the same way, without looking up --id.
	if *path == "" {
		usage(stderr)
		return 2
	}
	red := &vault.Redactor{}
	return withSession(*path, resolveWitness(*witness, getenv), getenv, stdin, stderr, red, func(session *vault.Session) error {
		if fs.NArg() != 0 {
			return session.RejectGet(vault.ErrInvalid)
		}
		cred, err := session.Get(*id)
		if err != nil {
			return err
		}
		defer vault.Wipe(cred.Secret)
		// A writer error can echo the bytes it was given. Do not return that
		// error: it is a direct path for the retrieved secret into stderr.
		if _, err := stdout.Write(cred.Secret); err != nil {
			return errors.New("stdout write failed")
		}
		return nil
	})
}

func cmdList(args []string, getenv func(string) string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := newHumanFlagSet("credential list")
	path := fs.String("path", "", "vault file")
	witness := fs.String("witness", "", "independent rollback witness file")
	if err := parseHumanFlags(fs, credentialListUsage, stderr, args); err != nil {
		return denyKnownVault(*path, resolveWitness(*witness, getenv), getenv, stdin, stderr, func(session *vault.Session) error {
			return session.RejectList(vault.ErrInvalid)
		})
	}
	if *path == "" {
		usage(stderr)
		return 2
	}
	red := &vault.Redactor{}
	return withSession(*path, resolveWitness(*witness, getenv), getenv, stdin, stderr, red, func(session *vault.Session) error {
		if fs.NArg() != 0 {
			return session.RejectList(vault.ErrInvalid)
		}
		creds, err := session.List()
		if err != nil {
			return err
		}
		enc := json.NewEncoder(stdout)
		for _, cred := range creds {
			view := listEntry{
				ID:            cred.ID,
				Label:         cred.Label,
				Type:          cred.Type,
				State:         cred.Lifecycle.State,
				CreatedAt:     cred.Lifecycle.CreatedAt,
				UpdatedAt:     cred.Lifecycle.UpdatedAt,
				ExpiresAt:     cred.Lifecycle.ExpiresAt,
				ReviewDueAt:   cred.Lifecycle.ReviewDueAt,
				RotationDueAt: cred.Lifecycle.RotationDueAt,
				// String form matches time.ParseDuration, including 0s when disabled.
				RotationEvery: cred.Lifecycle.RotationEvery.String(),
				ReviewEvery:   cred.Lifecycle.ReviewEvery.String(),
				Rotation:      cred.Rotation,
			}
			if err := enc.Encode(view); err != nil {
				// A writer error can echo the encoded entry. Labels are
				// free-form and may hold a credential the session redactor
				// does not know. Do not return that error.
				return errors.New("stdout write failed")
			}
		}
		return nil
	})
}

func cmdReplace(args []string, getenv func(string) string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := newHumanFlagSet("credential replace")
	path := fs.String("path", "", "vault file")
	witness := fs.String("witness", "", "independent rollback witness file")
	id := fs.String("id", "", "credential id")
	secretFile := fs.String("secret-file", "", "file containing the secret")
	opt, times := lifecycleFlags(fs)
	if err := parseHumanFlags(fs, credentialReplaceUsage, stderr, args); err != nil {
		return denyKnownVault(*path, resolveWitness(*witness, getenv), getenv, stdin, stderr, func(session *vault.Session) error {
			return session.RejectReplace(vault.ErrInvalid)
		})
	}
	if *path == "" {
		usage(stderr)
		return 2
	}
	red := &vault.Redactor{}
	return withSession(*path, resolveWitness(*witness, getenv), getenv, stdin, stderr, red, func(session *vault.Session) error {
		if fs.NArg() != 0 || *secretFile == "" {
			return session.RejectReplace(vault.ErrInvalid)
		}
		parsed, err := finishLifecycle(*opt, times)
		if err != nil {
			return session.RejectReplace(vault.ErrInvalid)
		}
		secret, err := readSecretFile(*secretFile)
		if err != nil {
			return session.RejectReplace(err)
		}
		defer vault.Wipe(secret)
		red.Add(secret)
		cred, err := session.Replace(*id, secret, parsed)
		if err != nil {
			return err
		}
		_, err = fmt.Fprintln(stdout, cred.ID)
		return err
	})
}

func cmdLifecycle(args []string, getenv func(string) string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := newHumanFlagSet("credential lifecycle")
	path := fs.String("path", "", "vault file")
	witness := fs.String("witness", "", "independent rollback witness file")
	id := fs.String("id", "", "credential id")
	opt, times := lifecycleFlags(fs)
	if err := parseHumanFlags(fs, credentialLifecycleUsage, stderr, args); err != nil {
		return denyKnownVault(*path, resolveWitness(*witness, getenv), getenv, stdin, stderr, func(session *vault.Session) error {
			return session.RejectLifecycle(vault.ErrInvalid)
		})
	}
	if *path == "" {
		usage(stderr)
		return 2
	}
	return withSession(*path, resolveWitness(*witness, getenv), getenv, stdin, stderr, &vault.Redactor{}, func(session *vault.Session) error {
		if fs.NArg() != 0 || *id == "" {
			return session.RejectLifecycle(vault.ErrInvalid)
		}
		parsed, err := finishLifecycle(*opt, times)
		if err != nil {
			return session.RejectLifecycle(vault.ErrInvalid)
		}
		cred, err := session.SetLifecycle(*id, parsed)
		if err != nil {
			return err
		}
		_, err = fmt.Fprintln(stdout, cred.ID)
		return err
	})
}

func cmdHealth(args []string, getenv func(string) string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := newHumanFlagSet("credential health")
	path := fs.String("path", "", "vault file")
	witness := fs.String("witness", "", "independent rollback witness file")
	id := fs.String("id", "", "credential id")
	if err := parseHumanFlags(fs, credentialHealthUsage, stderr, args); err != nil {
		return denyKnownVault(*path, resolveWitness(*witness, getenv), getenv, stdin, stderr, func(session *vault.Session) error {
			return session.RejectHealth(vault.ErrInvalid)
		})
	}
	if *path == "" {
		usage(stderr)
		return 2
	}
	return withSession(*path, resolveWitness(*witness, getenv), getenv, stdin, stderr, &vault.Redactor{}, func(session *vault.Session) error {
		if fs.NArg() != 0 {
			return session.RejectHealth(vault.ErrInvalid)
		}
		enc := json.NewEncoder(stdout)
		if *id == "" {
			items, policy, err := session.ListHealth()
			if err != nil {
				return err
			}
			return enc.Encode(struct {
				Policy vault.HealthPolicy `json:"policy"`
				Items  []vault.Health     `json:"items"`
			}{Policy: policy, Items: items})
		}
		item, err := session.Health(*id)
		if err != nil {
			return err
		}
		return enc.Encode(item)
	})
}

func cmdRefresh(args []string, getenv func(string) string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := newHumanFlagSet("credential refresh")
	path := fs.String("path", "", "vault file")
	witness := fs.String("witness", "", "independent rollback witness file")
	id := fs.String("id", "", "credential id")
	if err := parseHumanFlags(fs, credentialRefreshUsage, stderr, args); err != nil {
		return denyKnownVault(*path, resolveWitness(*witness, getenv), getenv, stdin, stderr, func(session *vault.Session) error {
			return session.RejectRefresh(vault.ErrInvalid)
		})
	}
	if *path == "" {
		usage(stderr)
		return 2
	}
	return withSession(*path, resolveWitness(*witness, getenv), getenv, stdin, stderr, &vault.Redactor{}, func(session *vault.Session) error {
		if fs.NArg() != 0 {
			return session.RejectRefresh(vault.ErrInvalid)
		}
		if err := session.RefreshHealth(*id); err != nil {
			return err
		}
		_, err := fmt.Fprintln(stdout, "refreshed")
		return err
	})
}

func cmdPolicy(args []string, getenv func(string) string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := newHumanFlagSet("credential policy")
	path := fs.String("path", "", "vault file")
	witness := fs.String("witness", "", "independent rollback witness file")
	minLen := fs.Int("min-length", 0, "minimum password length")
	run := fs.Int("pattern-run", 0, "predictable-run length")
	fresh := fs.String("freshness", "", "assessment freshness")
	lead := fs.String("reminder-lead", "", "reminder lead")
	optIn := fs.String("compromise-opt-in", "", "true or false")
	if err := parseHumanFlags(fs, credentialPolicyUsage, stderr, args); err != nil {
		return denyKnownVault(*path, resolveWitness(*witness, getenv), getenv, stdin, stderr, func(session *vault.Session) error {
			return session.RejectHealthPolicy(vault.ErrInvalid)
		})
	}
	if *path == "" {
		usage(stderr)
		return 2
	}
	return withSession(*path, resolveWitness(*witness, getenv), getenv, stdin, stderr, &vault.Redactor{}, func(session *vault.Session) error {
		if fs.NArg() != 0 || (*minLen == 0 && *run == 0 && *fresh == "" && *lead == "" && *optIn == "") {
			return session.RejectHealthPolicy(vault.ErrInvalid)
		}
		_, current, err := session.ListHealth()
		if err != nil {
			return err
		}
		if *minLen != 0 {
			current.MinPasswordLength = *minLen
		}
		if *run != 0 {
			current.PatternRun = *run
		}
		if *fresh != "" {
			d, err := time.ParseDuration(*fresh)
			if err != nil {
				return session.RejectHealthPolicy(vault.ErrInvalid)
			}
			current.Freshness = d
		}
		if *lead != "" {
			d, err := time.ParseDuration(*lead)
			if err != nil {
				return session.RejectHealthPolicy(vault.ErrInvalid)
			}
			current.ReminderLead = d
		}
		switch *optIn {
		case "":
		case "true":
			current.CompromiseOptIn = true
		case "false":
			current.CompromiseOptIn = false
		default:
			return session.RejectHealthPolicy(vault.ErrInvalid)
		}
		if err := session.SetHealthPolicy(current); err != nil {
			return err
		}
		if *optIn == "true" {
			// Nothing in cmd/ installs a CompromiseChecker, so say so rather
			// than let "policy updated" read as "breach checks are on".
			fmt.Fprintln(stderr, "note: this version ships no breach lookup; the opt-in is stored and nothing is checked")
		}
		_, err = fmt.Fprintln(stdout, "policy updated")
		return err
	})
}

type lifecycleTimes struct {
	expires  *string
	review   *string
	rotation *string
	everyRot *string
	everyRev *string
	clearExp *bool
	clearRev *bool
	clearRot *bool
}

func lifecycleFlags(fs *flag.FlagSet) (*vault.LifecycleOptions, lifecycleTimes) {
	opt := &vault.LifecycleOptions{}
	times := lifecycleTimes{
		expires:  fs.String("expires", "", "explicit expiry (RFC3339)"),
		review:   fs.String("review", "", "explicit review time (RFC3339)"),
		rotation: fs.String("rotation", "", "explicit rotation time (RFC3339)"),
		everyRot: fs.String("rotation-every", "", "rotation interval"),
		everyRev: fs.String("review-every", "", "review interval"),
		clearExp: fs.Bool("clear-expires", false, "clear explicit expiry"),
		clearRev: fs.Bool("clear-review", false, "clear explicit review time"),
		clearRot: fs.Bool("clear-rotation", false, "clear explicit rotation time"),
	}
	return opt, times
}

func finishLifecycle(opt vault.LifecycleOptions, times lifecycleTimes) (vault.LifecycleOptions, error) {
	opt.ClearExpires = *times.clearExp
	opt.ClearReview = *times.clearRev
	opt.ClearRotation = *times.clearRot
	var err error
	if opt.ExpiresAt, err = parseOptionalTime(*times.expires); err != nil {
		return opt, err
	}
	if opt.ReviewDueAt, err = parseOptionalTime(*times.review); err != nil {
		return opt, err
	}
	if opt.RotationDueAt, err = parseOptionalTime(*times.rotation); err != nil {
		return opt, err
	}
	if opt.RotationEvery, err = parseOptionalDuration(*times.everyRot); err != nil {
		return opt, err
	}
	if opt.ReviewEvery, err = parseOptionalDuration(*times.everyRev); err != nil {
		return opt, err
	}
	return opt, nil
}

func parseOptionalTime(s string) (*time.Time, error) {
	if s == "" {
		return nil, nil
	}
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		return nil, err
	}
	t = t.UTC()
	return &t, nil
}

func parseOptionalDuration(s string) (*time.Duration, error) {
	if s == "" {
		return nil, nil
	}
	d, err := time.ParseDuration(s)
	if err != nil {
		return nil, err
	}
	return &d, nil
}

type listEntry struct {
	ID            string              `json:"id"`
	Label         string              `json:"label"`
	Type          string              `json:"type"`
	State         string              `json:"state"`
	CreatedAt     time.Time           `json:"created_at"`
	UpdatedAt     time.Time           `json:"updated_at"`
	ExpiresAt     *time.Time          `json:"expires_at,omitempty"`
	ReviewDueAt   *time.Time          `json:"review_due_at,omitempty"`
	RotationDueAt *time.Time          `json:"rotation_due_at,omitempty"`
	RotationEvery string              `json:"rotation_every"`
	ReviewEvery   string              `json:"review_every"`
	Rotation      *vault.RotationInfo `json:"rotation,omitempty"`
}

func cmdAudit(args []string, getenv func(string) string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		usage(stderr)
		return 2
	}
	switch args[0] {
	case "verify":
		return cmdAuditVerify(args[1:], getenv, stdin, stdout, stderr)
	case "list":
		return cmdAuditList(args[1:], getenv, stdin, stdout, stderr)
	case "get":
		return cmdAuditGet(args[1:], getenv, stdin, stdout, stderr)
	case "archive":
		return cmdAuditArchive(args[1:], getenv, stdin, stdout, stderr)
	default:
		usage(stderr)
		return 2
	}
}

// auditArchiveKeep is how many of the newest rows stay in the vault when
// --keep is not given. A running daemon locks if the row it last verified is
// archived, and that row is among the newest; see docs/vault-lifecycle.md.
const auditArchiveKeep = 1000

func cmdAuditArchive(args []string, getenv func(string) string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := newHumanFlagSet("audit archive")
	path := fs.String("path", "", "vault file")
	witness := fs.String("witness", "", "independent rollback witness file")
	out := fs.String("out", "", "new file for the archived rows")
	keep := fs.Int("keep", auditArchiveKeep, "newest rows to leave in the vault")
	if err := parseHumanFlags(fs, auditArchiveUsage, stderr, args); err != nil {
		return 2
	}
	if *path == "" || *out == "" || fs.NArg() != 0 {
		usage(stderr)
		return 2
	}
	return withSession(*path, resolveWitness(*witness, getenv), getenv, stdin, stderr, &vault.Redactor{}, func(session *vault.Session) error {
		info, err := session.ArchiveAudit(*out, *keep)
		if err != nil {
			return err
		}
		if err := json.NewEncoder(stdout).Encode(info); err != nil {
			// The rows are archived whether or not the report can be printed.
			return fmt.Errorf("%w; %w", err, vault.ErrArchiveKept)
		}
		return nil
	})
}

func cmdAuditVerify(args []string, getenv func(string) string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := newHumanFlagSet("audit verify")
	path := fs.String("path", "", "vault file")
	witness := fs.String("witness", "", "independent rollback witness file")
	var archives opsFlag
	fs.Var(&archives, "archive", "archive file, oldest first (repeatable)")
	if err := parseHumanFlags(fs, auditVerifyUsage, stderr, args); err != nil {
		return 2
	}
	if *path == "" || fs.NArg() != 0 {
		usage(stderr)
		return 2
	}
	red := &vault.Redactor{}
	pass, err := readPassphrase(getenv, stdin, stderr)
	if err != nil {
		fmt.Fprintln(stderr, red.Redact(err.Error()))
		return 1
	}
	defer vault.Wipe(pass)
	red.Add(pass)
	var head string
	var covered vault.AuditArchive
	if w := resolveWitness(*witness, getenv); w != "" {
		head, covered, err = vault.VerifyAuditWithWitness(*path, w, pass, archives...)
	} else if len(archives) == 0 {
		head, err = vault.VerifyAudit(*path, pass)
	} else {
		head, covered, err = vault.VerifyAuditArchive(*path, pass, archives...)
	}
	if err != nil {
		fmt.Fprintln(stderr, red.Redact(err.Error()))
		return 1
	}
	if _, err := fmt.Fprintln(stdout, head); err != nil {
		fmt.Fprintln(stderr, red.Redact(err.Error()))
		return 1
	}
	if len(archives) != 0 {
		// The second line says which rows the files hold. They start at row
		// 1 or the check failed: files and vault together are the history.
		if err := json.NewEncoder(stdout).Encode(covered); err != nil {
			fmt.Fprintln(stderr, red.Redact(err.Error()))
			return 1
		}
	}
	return 0
}

func cmdAuditList(args []string, getenv func(string) string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := newHumanFlagSet("audit list")
	path := fs.String("path", "", "vault file")
	witness := fs.String("witness", "", "independent rollback witness file")
	cred := fs.String("credential", "", "credential id")
	agent := fs.String("agent", "", "agent id")
	action := fs.String("action", "", "audit action")
	class := fs.String("class", "", "risk class")
	since := fs.String("since", "", "inclusive start (RFC3339)")
	until := fs.String("until", "", "inclusive end (RFC3339)")
	after := fs.Uint64("after", 0, "return rows after this sequence")
	limit := fs.Int("limit", 0, "page size")
	if err := parseHumanFlags(fs, auditListUsage, stderr, args); err != nil {
		return 2
	}
	if *path == "" || fs.NArg() != 0 {
		usage(stderr)
		return 2
	}
	filter := vault.AuditFilter{
		CredentialID: *cred,
		AgentID:      *agent,
		Action:       *action,
		Class:        *class,
		AfterSeq:     *after,
		Limit:        *limit,
	}
	if *since != "" {
		t, err := time.Parse(time.RFC3339, *since)
		if err != nil {
			fmt.Fprintln(stderr, "invalid vault input")
			return 1
		}
		filter.Since = t
	}
	if *until != "" {
		t, err := time.Parse(time.RFC3339, *until)
		if err != nil {
			fmt.Fprintln(stderr, "invalid vault input")
			return 1
		}
		filter.Until = t
	}
	return withSession(*path, resolveWitness(*witness, getenv), getenv, stdin, stderr, &vault.Redactor{}, func(session *vault.Session) error {
		rows, err := session.AuditHistory(filter)
		if err != nil {
			return err
		}
		enc := json.NewEncoder(stdout)
		for _, row := range rows {
			if err := enc.Encode(row); err != nil {
				return err
			}
		}
		return nil
	})
}

func cmdAuditGet(args []string, getenv func(string) string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := newHumanFlagSet("audit get")
	path := fs.String("path", "", "vault file")
	witness := fs.String("witness", "", "independent rollback witness file")
	seq := fs.Uint64("seq", 0, "audit sequence")
	hash := fs.String("hash", "", "expected row hash")
	if err := parseHumanFlags(fs, auditGetUsage, stderr, args); err != nil {
		return 2
	}
	if *path == "" || *seq == 0 || fs.NArg() != 0 {
		usage(stderr)
		return 2
	}
	return withSession(*path, resolveWitness(*witness, getenv), getenv, stdin, stderr, &vault.Redactor{}, func(session *vault.Session) error {
		row, err := session.AuditBySeq(*seq, *hash)
		if err != nil {
			return err
		}
		enc := json.NewEncoder(stdout)
		return enc.Encode(row)
	})
}

// denyKnownVault records a metadata-free denial when parsing fails after a
// vault path is known. An empty path cannot name a vault.
func denyKnownVault(path, witness string, getenv func(string) string, stdin io.Reader, stderr io.Writer, deny func(*vault.Session) error) int {
	if path == "" {
		return 2
	}
	return withSession(path, witness, getenv, stdin, stderr, &vault.Redactor{}, deny)
}

func withSession(path, witness string, getenv func(string) string, stdin io.Reader, stderr io.Writer, red *vault.Redactor, fn func(*vault.Session) error) int {
	if red == nil {
		red = &vault.Redactor{}
	}
	unlock := func(pass []byte, logger *log.Logger) (*vault.Session, error) {
		if witness != "" {
			return vault.UnlockWithWitness(path, witness, pass, logger)
		}
		return vault.Unlock(path, pass, logger)
	}
	pass, err := readPassphrase(getenv, stdin, stderr)
	if err != nil {
		// No passphrase never reached Unlock, so a credential attempt against
		// an existing vault left no denial. An empty passphrase is rejected
		// and recorded like any other locked-state failure. A missing vault
		// is ErrInvalid from Unlock and still surfaces as ErrPassphrase.
		if errors.Is(err, vault.ErrPassphrase) {
			logger := log.New(vault.RedactingWriter{Dst: stderr, Redactor: red}, "", 0)
			if _, uerr := unlock(nil, logger); uerr != nil && !errors.Is(uerr, vault.ErrInvalid) {
				err = uerr
			}
		}
		fmt.Fprintln(stderr, red.Redact(err.Error()))
		return 1
	}
	defer vault.Wipe(pass)
	red.Add(pass)
	logger := log.New(vault.RedactingWriter{Dst: stderr, Redactor: red}, "", 0)
	session, err := unlock(pass, logger)
	if err != nil {
		fmt.Fprintln(stderr, red.Redact(err.Error()))
		return 1
	}
	defer session.Lock()
	if err := fn(session); err != nil {
		fmt.Fprintln(stderr, red.Redact(err.Error()))
		return 1
	}
	return 0
}

func cmdAgent(args []string, getenv func(string) string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) > 1 && args[0] == "token" {
		return cmdAgentToken(args[1], args[2:], getenv, stdin, stdout, stderr)
	}
	if len(args) == 0 || args[0] != "create" {
		fmt.Fprintln(stderr, "unknown command")
		return 2
	}
	fs := newHumanFlagSet("agent create")
	path := fs.String("path", "", "vault file")
	witness := fs.String("witness", "", "independent rollback witness file")
	label := fs.String("label", "", "agent label")
	tokenFile := fs.String("token-file", "", "write this agent's daemon token here")
	if err := parseHumanFlags(fs, agentCreateUsage, stderr, args[1:]); err != nil {
		return denyKnownVault(*path, resolveWitness(*witness, getenv), getenv, stdin, stderr, func(session *vault.Session) error {
			return session.RejectAgentCreate(vault.ErrInvalid)
		})
	}
	if *path == "" {
		usage(stderr)
		return 2
	}
	return withSession(*path, resolveWitness(*witness, getenv), getenv, stdin, stderr, &vault.Redactor{}, func(session *vault.Session) error {
		if fs.NArg() != 0 || *label == "" {
			return session.RejectAgentCreate(vault.ErrInvalid)
		}
		agent, err := session.CreateAgent(*label)
		if err != nil {
			return err
		}
		// The vault keeps only SHA-256 of this token. Without --token-file the
		// only copy is wiped here, so the agent cannot reach a daemon: an
		// agent gains that authority only when its owner asks for the file.
		defer vault.Wipe(agent.Token)
		if _, err := fmt.Fprintln(stdout, agent.ID); err != nil {
			return err
		}
		if *tokenFile == "" {
			return nil
		}
		if err := writeAgentToken(*tokenFile, agent.Token); err != nil {
			return err
		}
		// The path, never the token. Nothing echoes the token bytes.
		_, err = fmt.Fprintln(stdout, *tokenFile)
		return err
	})
}

// cmdAgentToken is agent token custody: give an agent that has none a token,
// replace the one it has, or take it away. None of them touches the agent's
// id, state or grants, so a client's MCP configuration never changes and an
// agent never has to be recreated to get a working token.
func cmdAgentToken(verb string, args []string, getenv func(string) string, stdin io.Reader, stdout, stderr io.Writer) int {
	var reject func(*vault.Session) error
	switch verb {
	case "issue":
		reject = func(s *vault.Session) error { return s.RejectAgentTokenIssue(vault.ErrInvalid) }
	case "rotate":
		reject = func(s *vault.Session) error { return s.RejectAgentTokenRotate(vault.ErrInvalid) }
	case "revoke":
		reject = func(s *vault.Session) error { return s.RejectAgentTokenRevoke(vault.ErrInvalid) }
	default:
		fmt.Fprintln(stderr, "unknown command")
		return 2
	}
	fs := newHumanFlagSet("agent token " + verb)
	path := fs.String("path", "", "vault file")
	witness := fs.String("witness", "", "independent rollback witness file")
	agent := fs.String("agent", "", "agent id")
	tokenFile := fs.String("token-file", "", "write this agent's daemon token here")
	usageLine := agentTokenIssueUsage
	switch verb {
	case "rotate":
		usageLine = agentTokenRotateUsage
	case "revoke":
		usageLine = agentTokenRevokeUsage
	}
	if err := parseHumanFlags(fs, usageLine, stderr, args); err != nil {
		return denyKnownVault(*path, resolveWitness(*witness, getenv), getenv, stdin, stderr, reject)
	}
	if *path == "" {
		usage(stderr)
		return 2
	}
	return withSession(*path, resolveWitness(*witness, getenv), getenv, stdin, stderr, &vault.Redactor{}, func(session *vault.Session) error {
		// revoke writes no file and must not be handed one, so a mistyped
		// command cannot leave a token on disk that authorizes nothing.
		if fs.NArg() != 0 || *agent == "" || (*tokenFile == "") != (verb == "revoke") {
			return reject(session)
		}
		if verb == "revoke" {
			if err := session.RevokeAgentToken(*agent); err != nil {
				return err
			}
			_, err := fmt.Fprintln(stdout, *agent)
			return err
		}
		// rotate is the only verb that replaces a file, because the point of
		// it is that a client's configured path never changes. What it
		// replaces must already be a token file this tool could read: an
		// existing path that is anything else is a mistyped argument. issue
		// writes a path that is new, like agent create, so it cannot retire
		// another agent's working token file. Either refusal happens before
		// the vault commits.
		if verb == "issue" {
			if _, err := os.Lstat(*tokenFile); err == nil {
				return reject(session)
			}
		} else if stale, err := readAgentToken(*tokenFile); err == nil {
			vault.Wipe(stale)
		} else if _, statErr := os.Lstat(*tokenFile); statErr == nil {
			return reject(session)
		}
		mint, write := session.IssueAgentToken, writeAgentToken
		if verb == "rotate" {
			mint, write = session.RotateAgentToken, replaceAgentToken
		}
		minted, err := mint(*agent)
		if err != nil {
			return err
		}
		// The vault keeps only the digest, so this is the only copy. It is
		// written to the file or wiped; it is never printed.
		defer vault.Wipe(minted.Token)
		if err := write(*tokenFile, minted.Token); err != nil {
			return err
		}
		_, err = fmt.Fprintln(stdout, *tokenFile)
		return err
	})
}

func cmdGrant(args []string, getenv func(string) string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		usage(stderr)
		return 2
	}
	switch args[0] {
	case "create":
		return cmdGrantCreate(args[1:], getenv, stdin, stdout, stderr)
	case "revoke":
		return cmdGrantRevoke(args[1:], getenv, stdin, stdout, stderr)
	default:
		fmt.Fprintln(stderr, "unknown command")
		return 2
	}
}

func cmdGrantCreate(args []string, getenv func(string) string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := newHumanFlagSet("grant create")
	path := fs.String("path", "", "vault file")
	witness := fs.String("witness", "", "independent rollback witness file")
	agent := fs.String("agent", "", "agent id")
	cred := fs.String("credential", "", "credential id")
	class := fs.String("class", "", "credential class")
	resource := fs.String("resource", "", "resource scope")
	expires := fs.String("expires", "", "expiration time (RFC3339)")
	sshUser := fs.String("ssh-user", "", "exact SSH username for ssh_userauth")
	sshHost := fs.String("ssh-host-key", "", "hex ssh-ed25519 host public key blob for ssh_userauth")
	inject := fs.String("inject", "", "http_broker credential placement: "+strings.Join(vault.InjectionStyles(), ", "))
	injectName := fs.String("inject-name", "", "http_broker header name, basic user, or query parameter name")
	templateID := fs.String("template", "", "browser_form_login enrolled template id")
	workflowID := fs.String("workflow", "", "browser_read enrolled workflow ID")
	var ops opsFlag
	fs.Var(&ops, "operation", "permitted operation")
	var methods opsFlag
	fs.Var(&methods, "method", "http_broker allowed method (repeatable)")
	if err := parseHumanFlags(fs, grantCreateUsage, stderr, args); err != nil {
		return denyKnownVault(*path, resolveWitness(*witness, getenv), getenv, stdin, stderr, func(session *vault.Session) error {
			return session.RejectGrantCreate("", vault.ErrInvalid)
		})
	}
	if *path == "" {
		usage(stderr)
		return 2
	}
	return withSession(*path, resolveWitness(*witness, getenv), getenv, stdin, stderr, &vault.Redactor{}, func(session *vault.Session) error {
		if err := vault.ValidateGrantCreateCLI(*agent, *cred, *class, *resource, *expires, ops, fs.NArg()); err != nil {
			return session.RejectGrantCreate(*agent, err)
		}
		exp, err := vault.GrantCreateExpiresCLI(*expires)
		if err != nil {
			return session.RejectGrantCreate(*agent, err)
		}
		hostKey, err := vault.GrantCreateSSHHostKeyCLI(*sshHost)
		if err != nil {
			return session.RejectGrantCreate(*agent, err)
		}
		grant, err := session.IssueGrant(vault.GrantSpec{
			AgentID:         *agent,
			CredentialID:    *cred,
			CredentialClass: *class,
			Operations:      ops,
			Resource:        *resource,
			ExpiresAt:       exp.UTC(),
			SSHUsername:     *sshUser,
			SSHHostKey:      hostKey,
			HTTPMethods:     methods,
			HTTPInject:      *inject,
			HTTPInjectName:  *injectName,
			TemplateID:      *templateID, WorkflowID: *workflowID,
		})
		if err != nil {
			return err
		}
		_, err = fmt.Fprintln(stdout, grant.ID)
		return err
	})
}

func cmdGrantRevoke(args []string, getenv func(string) string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := newHumanFlagSet("grant revoke")
	path := fs.String("path", "", "vault file")
	witness := fs.String("witness", "", "independent rollback witness file")
	id := fs.String("id", "", "grant id")
	if err := parseHumanFlags(fs, grantRevokeUsage, stderr, args); err != nil {
		return denyKnownVault(*path, resolveWitness(*witness, getenv), getenv, stdin, stderr, func(session *vault.Session) error {
			return session.RejectGrantRevoke(vault.ErrInvalid)
		})
	}
	if *path == "" {
		usage(stderr)
		return 2
	}
	return withSession(*path, resolveWitness(*witness, getenv), getenv, stdin, stderr, &vault.Redactor{}, func(session *vault.Session) error {
		if fs.NArg() != 0 || *id == "" {
			return session.RejectGrantRevoke(vault.ErrInvalid)
		}
		if err := session.RevokeGrant(*id); err != nil {
			return err
		}
		_, err := fmt.Fprintln(stdout, *id)
		return err
	})
}

func cmdCapability(args []string, getenv func(string) string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		usage(stderr)
		return 2
	}
	switch args[0] {
	case "list":
		return cmdCapabilityList(args[1:], getenv, stdin, stdout, stderr)
	case "authorize":
		return cmdCapabilityAuthorize(args[1:], getenv, stdin, stdout, stderr)
	default:
		fmt.Fprintln(stderr, "unknown command")
		return 2
	}
}

func cmdCapabilityList(args []string, getenv func(string) string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := newHumanFlagSet("capability list")
	path := fs.String("path", "", "vault file")
	witness := fs.String("witness", "", "independent rollback witness file")
	agentID := fs.String("agent", "", "agent id")
	if err := parseHumanFlags(fs, capabilityListUsage, stderr, args); err != nil {
		return denyKnownVault(*path, resolveWitness(*witness, getenv), getenv, stdin, stderr, func(session *vault.Session) error {
			return session.RejectCapabilityList(vault.ErrInvalid)
		})
	}
	if *path == "" {
		usage(stderr)
		return 2
	}
	return withSession(*path, resolveWitness(*witness, getenv), getenv, stdin, stderr, &vault.Redactor{}, func(session *vault.Session) error {
		if fs.NArg() != 0 || *agentID == "" {
			return session.RejectCapabilityList(vault.ErrInvalid)
		}
		caps, err := session.HumanCapabilities(*agentID)
		if err != nil {
			return err
		}
		enc := json.NewEncoder(stdout)
		for _, cap := range caps {
			view := capabilityEntry{
				GrantID:         cap.GrantID,
				AgentID:         cap.AgentID,
				CredentialID:    cap.CredentialID,
				CredentialClass: cap.CredentialClass,
				Operations:      cap.Operations,
				Resource:        cap.Resource,
				CreatedAt:       cap.CreatedAt,
				ExpiresAt:       cap.ExpiresAt,
				RevokedAt:       cap.RevokedAt,
				Status:          cap.Status,
				KeyID:           cap.KeyID,
				SSHUsername:     cap.SSHUsername,
				SSHHostKey:      cap.SSHHostKey,
				DBStatementID:   cap.DBStatementID,
				DBStatementRev:  cap.DBStatementRev,
			}
			if cap.WorkflowID != "" {
				view.WorkflowID = cap.WorkflowID
				view.WorkflowRev = cap.WorkflowRev
				view.TemplateID = cap.TemplateID
				view.TemplateRev = cap.TemplateRev
				view.BrowserCredGen = cap.BrowserCredGen
			}
			if err := enc.Encode(view); err != nil {
				return errors.New("stdout write failed")
			}
		}
		return nil
	})
}

func cmdCapabilityAuthorize(args []string, getenv func(string) string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := newHumanFlagSet("capability authorize")
	path := fs.String("path", "", "vault file")
	witness := fs.String("witness", "", "independent rollback witness file")
	agentID := fs.String("agent", "", "agent id")
	cred := fs.String("credential", "", "credential id")
	operation := fs.String("operation", "", "operation")
	resource := fs.String("resource", "", "resource scope")
	if err := parseHumanFlags(fs, capabilityAuthorizeUsage, stderr, args); err != nil {
		return denyKnownVault(*path, resolveWitness(*witness, getenv), getenv, stdin, stderr, func(session *vault.Session) error {
			return session.RejectAuthorize(vault.ErrInvalid)
		})
	}
	if *path == "" {
		usage(stderr)
		return 2
	}
	return withSession(*path, resolveWitness(*witness, getenv), getenv, stdin, stderr, &vault.Redactor{}, func(session *vault.Session) error {
		if fs.NArg() != 0 || *agentID == "" || *cred == "" || *operation == "" || *resource == "" {
			return session.RejectAuthorize(vault.ErrInvalid)
		}
		agent, err := session.Agent(*agentID)
		if err != nil {
			return err
		}
		grantID, err := agent.Authorize(*cred, *operation, *resource)
		if err != nil {
			return err
		}
		_, err = fmt.Fprintf(stdout, "allowed %s\n", grantID)
		return err
	})
}

type capabilityEntry struct {
	GrantID         string     `json:"grant_id"`
	AgentID         string     `json:"agent_id"`
	CredentialID    string     `json:"credential_id,omitempty"`
	CredentialClass string     `json:"credential_class,omitempty"`
	Operations      []string   `json:"operations"`
	Resource        string     `json:"resource"`
	CreatedAt       time.Time  `json:"created_at"`
	ExpiresAt       time.Time  `json:"expires_at"`
	RevokedAt       *time.Time `json:"revoked_at,omitempty"`
	Status          string     `json:"status"`
	KeyID           string     `json:"key_id,omitempty"`
	SSHUsername     string     `json:"ssh_username,omitempty"`
	SSHHostKey      []byte     `json:"ssh_host_key,omitempty"`
	DBStatementID   string     `json:"db_statement_id,omitempty"`
	DBStatementRev  uint64     `json:"db_statement_rev,omitempty"`
	WorkflowID      string     `json:"workflow_id,omitempty"`
	WorkflowRev     uint64     `json:"workflow_rev,omitempty"`
	TemplateID      string     `json:"template_id,omitempty"`
	TemplateRev     uint64     `json:"template_rev,omitempty"`
	BrowserCredGen  uint64     `json:"browser_cred_gen,omitempty"`
}

type opsFlag []string

func (o *opsFlag) String() string { return strings.Join(*o, ",") }

func (o *opsFlag) Set(v string) error {
	*o = append(*o, v)
	return nil
}

func readPassphrase(getenv func(string) string, stdin io.Reader, stderr io.Writer) ([]byte, error) {
	if getenv != nil {
		if v := getenv("TREMELAY_PASSPHRASE"); v != "" {
			return []byte(v), nil
		}
	}
	f, ok := stdin.(*os.File)
	if ok && term.IsTerminal(int(f.Fd())) {
		fmt.Fprint(stderr, "passphrase: ")
		pw, err := term.ReadPassword(int(f.Fd()))
		fmt.Fprintln(stderr)
		if err != nil {
			return nil, vault.ErrPassphrase
		}
		return pw, nil
	}
	return nil, vault.ErrPassphrase
}

func readSecretFile(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, vault.ErrInvalid
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, vault.MaxSecret+1))
	if err != nil {
		return nil, vault.ErrIO
	}
	if len(b) == 0 || len(b) > vault.MaxSecret {
		return nil, vault.ErrInvalid
	}
	return b, nil
}
