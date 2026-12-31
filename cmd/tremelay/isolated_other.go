//go:build !linux

package main

import (
	"context"
	"fmt"
	"io"
	"net"
	"time"
)

const isolatedModeSupported = false

func validateIsolatedTargetPlatform(_ func(string) string, _ string, _ uint32) error {
	return errIsolatedUnsupported
}

// Isolated broker mode requires Linux-specific peer-credential and file-custody
// verification (ADR 0033). Other platforms explicitly fail closed and never
// silently fall back to desktop mode.
func serveIsolatedDaemon(_ context.Context, _, _ string, _, _ time.Duration, _, _, _ string, _, _ bool, _ func(string) string, _ io.Reader, _, stderr io.Writer) int {
	fmt.Fprintln(stderr, errIsolatedUnsupported.Error())
	return 1
}

func daemonDialIsolated(_ string, _ uint32) (net.Conn, error) {
	return nil, errIsolatedUnsupported
}
