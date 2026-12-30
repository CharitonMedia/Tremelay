//go:build !linux

package main

import (
	"context"
	"fmt"
	"io"
	"time"
)

const remoteMCPModeSupported = false

func serveRemoteMCP(ctx context.Context, vaultPath, witnessPath string, idle, lifetime time.Duration, alertCommand, configPath string, getenv func(string) string, stdin io.Reader, stdout, stderr io.Writer) int {
	fmt.Fprintln(stderr, errRemoteMCPUnsupported.Error())
	return 1
}
