//go:build !linux

package main

import (
	"encoding/json"
	"fmt"
	"io"
)

const orgControlPlaneSupported = false

func validateOrgClientTargetPlatform(socketPath string, brokerUID uint32) error {
	return errOrgUnsupported
}

func callOrgBroker(socketPath string, brokerUID uint32, action string, params any) (json.RawMessage, error) {
	return nil, errOrgUnsupported
}

func cmdOrgCreate(args []string, getenv func(string) string, stdin io.Reader, stdout, stderr io.Writer) int {
	fmt.Fprintln(stderr, errOrgUnsupported.Error())
	return 1
}

func cmdOrgMigrate(args []string, getenv func(string) string, stdin io.Reader, stdout, stderr io.Writer) int {
	fmt.Fprintln(stderr, errOrgUnsupported.Error())
	return 1
}

func cmdOrgUnlock(args []string, getenv func(string) string, stdin io.Reader, stdout, stderr io.Writer) int {
	fmt.Fprintln(stderr, errOrgUnsupported.Error())
	return 1
}
