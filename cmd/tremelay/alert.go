package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/CharitonMedia/Tremelay/internal/vault"
)

const (
	alertMinInterval    = 30 * time.Second
	alertCommandTimeout = 30 * time.Second
	alertFinalTimeout   = 5 * time.Second
	alertPollInterval   = 250 * time.Millisecond
)

var (
	errAlertCommand = errors.New("--alert-command must be the absolute path of an executable file")
	errAlertFailed  = errors.New("alert command failed; the alerts it was given are in the vault audit")
)

// The vault audit chain is the pending queue. A successful helper exit
// acknowledges the entire batch; ambiguous or failed runs can be retried.
type alertSink struct {
	command  string
	stderr   io.Writer
	interval time.Duration
	poll     time.Duration
	timeout  time.Duration
}

// checkAlertCommand refuses a command the daemon could not run later, before
// a passphrase is asked for.
func checkAlertCommand(path string) error {
	if !filepath.IsAbs(path) {
		return errAlertCommand
	}
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() {
		return errAlertCommand
	}
	if _, err := exec.LookPath(path); err != nil {
		return errAlertCommand
	}
	if runtime.GOOS == "windows" && !hasWindowsExecExt(path) {
		return errAlertCommand
	}
	return nil
}

func hasWindowsExecExt(path string) bool {
	ext := filepath.Ext(path)
	if ext == "" {
		return false
	}
	exts := os.Getenv("PATHEXT")
	if exts == "" {
		exts = ".COM;.EXE;.BAT;.CMD"
	}
	for _, e := range strings.Split(exts, ";") {
		if e != "" && strings.EqualFold(ext, e) {
			return true
		}
	}
	return false
}

func newAlertSink(command string, stderr io.Writer) *alertSink {
	return &alertSink{
		command:  command,
		stderr:   stderr,
		interval: alertMinInterval,
		poll:     alertPollInterval,
		timeout:  alertCommandTimeout,
	}
}

// run polls durable decisions without holding up agent calls. Batches are
// bounded by the vault and separated by the existing minimum interval.
func (a *alertSink) run(ctx context.Context, session *vault.Session, onTerminal func(error)) {
	for {
		if ctx.Err() != nil {
			return
		}
		count, err := session.DeliverPendingBatch(func(notes []vault.Notification) error {
			return a.deliver(ctx, notes, a.timeout)
		})
		if err != nil {
			if errors.Is(err, vault.ErrCorrupt) || errors.Is(err, vault.ErrAudit) {
				if onTerminal != nil {
					onTerminal(err)
				}
				return
			}
			select {
			case <-session.Rekeyed():
				return
			default:
			}
			if errors.Is(err, vault.ErrUnauthenticated) {
				return
			}
			fmt.Fprintln(a.stderr, "alert audit update failed")
		}
		delay := a.poll
		if count > 0 {
			delay = a.interval
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(delay):
		}
	}
}

func (a *alertSink) deliver(parent context.Context, notes []vault.Notification, timeout time.Duration) error {
	var input bytes.Buffer
	enc := json.NewEncoder(&input)
	for _, n := range notes {
		if err := enc.Encode(n); err != nil {
			return errAlertFailed
		}
	}
	ctx, cancel := context.WithTimeout(parent, timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, a.command)
	cmd.Stdin = &input
	cmd.Env = alertEnv(os.Environ())
	cmd.WaitDelay = time.Second
	if err := cmd.Run(); err != nil {
		fmt.Fprintln(a.stderr, errAlertFailed.Error())
		return errAlertFailed
	}
	return nil
}

// alertEnv is the daemon's environment without the vault passphrase, which a
// daemon started with TREMELAY_PASSPHRASE still carries.
func alertEnv(env []string) []string {
	out := make([]string, 0, len(env))
	for _, entry := range env {
		// Windows environment names are case-insensitive.
		if !strings.HasPrefix(strings.ToUpper(entry), "TREMELAY_PASSPHRASE=") {
			out = append(out, entry)
		}
	}
	return out
}
