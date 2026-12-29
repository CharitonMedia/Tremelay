package main

import (
	"encoding/json"
	"fmt"
	"io"
	"log"

	"github.com/CharitonMedia/Tremelay/internal/vault"
)

const (
	witnessEnv         = "TREMELAY_WITNESS"
	witnessInitUsage   = "usage: tremelay witness init --path PATH --witness WITNESS"
	witnessStatusUsage = "usage: tremelay witness status --witness WITNESS"
	witnessResetUsage  = "usage: tremelay witness reset --path PATH --witness WITNESS --confirm-rollback-reset"
	witnessMkdirUsage  = "usage: tremelay witness mkdir --dir PATH"
)

func resolveWitness(flagVal string, getenv func(string) string) string {
	if flagVal != "" {
		return flagVal
	}
	if getenv != nil {
		return getenv(witnessEnv)
	}
	return ""
}

func cmdWitness(args []string, getenv func(string) string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		usage(stderr)
		return 2
	}
	switch args[0] {
	case "init":
		return cmdWitnessInit(args[1:], getenv, stdin, stdout, stderr)
	case "status":
		return cmdWitnessStatus(args[1:], getenv, stdout, stderr)
	case "reset":
		return cmdWitnessReset(args[1:], getenv, stdin, stdout, stderr)
	case "mkdir":
		return cmdWitnessMkdir(args[1:], stdout, stderr)
	default:
		fmt.Fprintln(stderr, "unknown command")
		return 2
	}
}

func cmdWitnessMkdir(args []string, stdout, stderr io.Writer) int {
	fs := newHumanFlagSet("witness mkdir")
	dir := fs.String("dir", "", "owner-only witness directory")
	if err := parseHumanFlags(fs, witnessMkdirUsage, stderr, args); err != nil {
		return 2
	}
	if *dir == "" || fs.NArg() != 0 {
		fmt.Fprintln(stderr, witnessMkdirUsage)
		return 2
	}
	if err := vault.CreateWitnessDir(*dir); err != nil {
		fmt.Fprintln(stderr, err.Error())
		return 1
	}
	if _, err := fmt.Fprintln(stdout, "witness directory ready"); err != nil {
		fmt.Fprintln(stderr, "stdout write failed")
		return 1
	}
	return 0
}

func cmdWitnessInit(args []string, getenv func(string) string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := newHumanFlagSet("witness init")
	path := fs.String("path", "", "vault file")
	witness := fs.String("witness", "", "new independent rollback witness file")
	if err := parseHumanFlags(fs, witnessInitUsage, stderr, args); err != nil {
		return 2
	}
	w := resolveWitness(*witness, getenv)
	if *path == "" || w == "" || fs.NArg() != 0 {
		fmt.Fprintln(stderr, witnessInitUsage)
		return 2
	}
	red := &vault.Redactor{}
	defer red.Wipe()
	pass, err := readPassphrase(getenv, stdin, stderr)
	if err != nil {
		fmt.Fprintln(stderr, red.Redact(err.Error()))
		return 1
	}
	defer vault.Wipe(pass)
	red.Add(pass)
	logger := log.New(vault.RedactingWriter{Dst: stderr, Redactor: red}, "", 0)
	st, err := vault.InitWitness(*path, w, pass, logger)
	if err != nil {
		fmt.Fprintln(stderr, red.Redact(err.Error()))
		return 1
	}
	if err := json.NewEncoder(stdout).Encode(st); err != nil {
		fmt.Fprintln(stderr, "stdout write failed")
		return 1
	}
	return 0
}

func cmdWitnessStatus(args []string, getenv func(string) string, stdout, stderr io.Writer) int {
	fs := newHumanFlagSet("witness status")
	witness := fs.String("witness", "", "independent rollback witness file")
	if err := parseHumanFlags(fs, witnessStatusUsage, stderr, args); err != nil {
		return 2
	}
	w := resolveWitness(*witness, getenv)
	if w == "" || fs.NArg() != 0 {
		fmt.Fprintln(stderr, witnessStatusUsage)
		return 2
	}
	st, err := vault.InspectWitness(w)
	if err != nil {
		fmt.Fprintln(stderr, err.Error())
		return 1
	}
	if err := json.NewEncoder(stdout).Encode(st); err != nil {
		fmt.Fprintln(stderr, "stdout write failed")
		return 1
	}
	return 0
}

func cmdWitnessReset(args []string, getenv func(string) string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := newHumanFlagSet("witness reset")
	path := fs.String("path", "", "vault file")
	witness := fs.String("witness", "", "independent rollback witness file")
	confirm := fs.Bool("confirm-rollback-reset", false, "explicitly authorize emergency rollback-witness reset")
	if err := parseHumanFlags(fs, witnessResetUsage, stderr, args); err != nil {
		return 2
	}
	w := resolveWitness(*witness, getenv)
	if *path == "" || w == "" || fs.NArg() != 0 {
		fmt.Fprintln(stderr, witnessResetUsage)
		return 2
	}
	if !*confirm {
		fmt.Fprintln(stderr, "emergency witness reset weakens rollback guarantees and requires explicit owner authorization (--confirm-rollback-reset)")
		return 2
	}
	red := &vault.Redactor{}
	defer red.Wipe()
	pass, err := readPassphrase(getenv, stdin, stderr)
	if err != nil {
		fmt.Fprintln(stderr, red.Redact(err.Error()))
		return 1
	}
	defer vault.Wipe(pass)
	red.Add(pass)
	logger := log.New(vault.RedactingWriter{Dst: stderr, Redactor: red}, "", 0)
	st, err := vault.ResetWitness(*path, w, pass, *confirm, logger)
	if err != nil {
		fmt.Fprintln(stderr, red.Redact(err.Error()))
		return 1
	}
	if err := json.NewEncoder(stdout).Encode(st); err != nil {
		fmt.Fprintln(stderr, "stdout write failed")
		return 1
	}
	return 0
}
