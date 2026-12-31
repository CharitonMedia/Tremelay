//go:build !linux

package browsercdp

import (
	"context"

	"github.com/CharitonMedia/Tremelay/internal/vault"
)

// Supported reports whether this OS supports isolated browser form submission.
const Supported = false

// Runner is unavailable on non-Linux platforms and always fails closed.
type Runner struct{}

// NewRunner fails closed on non-Linux platforms (ADR 0040 Section 4.1).
func NewRunner(Config) (*Runner, error) {
	return nil, vault.ErrBrowserUnsupported
}

// RunLogin fails closed on non-Linux platforms.
func (*Runner) RunLogin(context.Context, vault.BrowserRunRequest, func() error) (vault.BrowserRunResult, error) {
	return vault.BrowserRunResult{}, vault.ErrBrowserUnsupported
}

// RecoverOrphanedProfiles fails closed on non-Linux platforms.
func RecoverOrphanedProfiles(string, uint32, map[string]bool) error {
	return vault.ErrBrowserUnsupported
}

// MaybeRunNetnsBridge is a no-op on non-Linux platforms.
func MaybeRunNetnsBridge() {}

// RunRead fails closed on non-Linux platforms.
func (*Runner) RunRead(context.Context, vault.BrowserRunRequest, func() error) (vault.BrowserRunResult, error) {
	return vault.BrowserRunResult{}, vault.ErrBrowserUnsupported
}
