package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"

	"github.com/CharitonMedia/Tremelay/internal/vault"
)

// newCLIRotationProvider resolves a built-in rotation provider by name.
// Tests replace this seam to inject synthetic local TLS providers without
// adding an insecure origin-override flag to the production CLI.
var newCLIRotationProvider = func(s *vault.Session, name string) (vault.RotationProvider, error) {
	return s.NewRotationProvider(name)
}

type rotateOutput struct {
	CredentialID  string             `json:"credential_id"`
	SecretVersion uint64             `json:"secret_version"`
	Rotation      vault.RotationInfo `json:"rotation"`
}

func cmdRotate(args []string, getenv func(string) string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := newHumanFlagSet("credential rotate")
	path := fs.String("path", "", "vault file")
	witness := fs.String("witness", "", "independent rollback witness file")
	id := fs.String("id", "", "credential id")
	providerName := fs.String("provider", "", "rotation provider name")
	providerRef := fs.String("provider-ref", "", "optional provider credential id")
	authCredID := fs.String("auth-credential", "", "optional vault credential id used to authenticate mint/revoke")
	expires := fs.String("expires", "", "optional expiry for replacement credential (RFC3339)")
	resume := fs.Bool("resume", false, "resume a pending rotation")
	abort := fs.Bool("abort", false, "abort a staged or cleanup-pending rotation")
	abandon := fs.Bool("abandon", false, "clear local pending rotation state without contacting the provider")
	status := fs.Bool("status", false, "show secret-free rotation status")

	if err := parseHumanFlags(fs, credentialRotateUsage, stderr, args); err != nil {
		return denyKnownVault(*path, resolveWitness(*witness, getenv), getenv, stdin, stderr, func(session *vault.Session) error {
			return session.RejectRotate(vault.ErrInvalid)
		})
	}
	if *path == "" {
		usage(stderr)
		return 2
	}
	red := &vault.Redactor{}
	return withSession(*path, resolveWitness(*witness, getenv), getenv, stdin, stderr, red, func(session *vault.Session) error {
		if fs.NArg() != 0 || *id == "" {
			return session.RejectRotate(vault.ErrInvalid)
		}
		modes := 0
		for _, m := range []bool{*resume, *abort, *abandon, *status} {
			if m {
				modes++
			}
		}
		if modes > 1 {
			return session.RejectRotate(vault.ErrInvalid)
		}

		enc := json.NewEncoder(stdout)
		if *status {
			if *providerName != "" || *providerRef != "" || *authCredID != "" || *expires != "" {
				return session.RejectRotate(vault.ErrInvalid)
			}
			info, err := session.RotationStatus(*id)
			if err != nil {
				return err
			}
			if err := enc.Encode(info); err != nil {
				return errors.New("stdout write failed")
			}
			return nil
		}

		if *abandon {
			if *providerName != "" || *providerRef != "" || *authCredID != "" || *expires != "" {
				return session.RejectRotate(vault.ErrInvalid)
			}
			res, err := session.AbandonRotation(*id)
			if err != nil {
				return err
			}
			return writeRotateOutput(enc, res)
		}

		if *abort {
			if *providerRef != "" || *authCredID != "" || *expires != "" {
				return session.RejectRotate(vault.ErrInvalid)
			}
			provName := *providerName
			if provName == "" {
				info, err := session.RotationStatus(*id)
				if err != nil {
					return err
				}
				provName = info.Provider
			}
			if provName == "" {
				return session.RejectRotate(vault.ErrInvalid)
			}
			prov, err := newCLIRotationProvider(session, provName)
			if err != nil {
				return session.RejectRotate(vault.ErrInvalid)
			}
			res, err := session.AbortRotation(context.Background(), *id, prov)
			if err != nil {
				return err
			}
			return writeRotateOutput(enc, res)
		}

		expTime, err := parseOptionalTime(*expires)
		if err != nil {
			return session.RejectRotate(vault.ErrInvalid)
		}
		provName := *providerName
		if *resume && provName == "" {
			info, err := session.RotationStatus(*id)
			if err != nil {
				return err
			}
			provName = info.Provider
		}
		if provName == "" {
			return session.RejectRotate(vault.ErrInvalid)
		}
		prov, err := newCLIRotationProvider(session, provName)
		if err != nil {
			return session.RejectRotate(vault.ErrInvalid)
		}
		res, err := session.RotateCredential(context.Background(), *id, prov, vault.RotateOptions{
			ProviderRef:      *providerRef,
			AuthCredentialID: *authCredID,
			ExpiresAt:        expTime,
			Resume:           *resume,
		})
		if err != nil {
			return err
		}
		return writeRotateOutput(enc, res)
	})
}

func writeRotateOutput(enc *json.Encoder, res vault.RotationResult) error {
	out := rotateOutput{
		CredentialID:  res.Credential.ID,
		SecretVersion: res.SecretVersion,
		Rotation:      res.Rotation,
	}
	if err := enc.Encode(out); err != nil {
		return errors.New("stdout write failed")
	}
	return nil
}
