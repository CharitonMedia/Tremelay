//go:build !windows

package vault

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// Acceptance 5 (Unix): Prove the actual OS custody boundary for witness files
// and directories: reject sibling/child placement in vault dir, symlinks,
// SQLite sidecar names, group/other permissions, and inaccessible paths.
func TestWitnessUnixOSCustodyBoundary(t *testing.T) {
	env := newWitnessEnv(t)

	// 1. Sibling of vault file (same dir) MUST fail closed.
	sibling := filepath.Join(env.vaultDir, "sibling.witness")
	if _, err := CreateWithWitness(env.vaultPath, sibling, env.pass, nil); !errors.Is(err, ErrWitness) {
		t.Fatalf("sibling witness: got %v, want ErrWitness", err)
	}

	// 2. Child directory inside vault directory MUST fail closed.
	childDir := filepath.Join(env.vaultDir, "nested-witness")
	if err := CreateWitnessDir(childDir); err != nil {
		t.Fatal(err)
	}
	if _, err := CreateWithWitness(env.vaultPath, filepath.Join(childDir, "w"), env.pass, nil); !errors.Is(err, ErrWitness) {
		t.Fatalf("child-dir witness: got %v, want ErrWitness", err)
	}

	// 3. SQLite sidecar names MUST fail closed.
	for _, badName := range []string{"w-wal", "w-journal", "w-shm"} {
		if _, err := CreateWithWitness(env.vaultPath, filepath.Join(env.witnessDir, badName), env.pass, nil); !errors.Is(err, ErrWitness) {
			t.Fatalf("sidecar witness name %s: got %v, want ErrWitness", badName, err)
		}
	}

	// 4. Create valid hardened vault + witness and verify 0700 dir / 0600 file.
	s, err := CreateWithWitness(env.vaultPath, env.witness, env.pass, nil)
	if err != nil {
		t.Fatalf("CreateWithWitness: %v", err)
	}
	s.Lock()
	dirInfo, err := os.Lstat(env.witnessDir)
	if err != nil || dirInfo.Mode().Perm()&0o077 != 0 {
		t.Fatalf("witness dir mode not owner-only: %v %v", dirInfo.Mode(), err)
	}
	fileInfo, err := os.Lstat(env.witness)
	if err != nil || fileInfo.Mode().Perm()&0o077 != 0 {
		t.Fatalf("witness file mode not owner-only: %v %v", fileInfo.Mode(), err)
	}

	// 5. Symlink witness file and symlink ancestor MUST fail closed.
	linkFile := filepath.Join(env.witnessDir, "link.witness")
	if err := os.Symlink(env.witness, linkFile); err != nil {
		t.Fatal(err)
	}
	if _, err := UnlockWithWitness(env.vaultPath, linkFile, env.pass, nil); !errors.Is(err, ErrWitness) {
		t.Fatalf("symlink witness file: got %v, want ErrWitness", err)
	}
	linkDir := filepath.Join(env.root, "link-dir")
	if err := os.Symlink(env.witnessDir, linkDir); err != nil {
		t.Fatal(err)
	}
	if _, err := UnlockWithWitness(env.vaultPath, filepath.Join(linkDir, "vault.witness"), env.pass, nil); !errors.Is(err, ErrWitness) {
		t.Fatalf("symlink ancestor witness dir: got %v, want ErrWitness", err)
	}

	// 6. Group- or world-accessible witness file MUST fail closed.
	for _, perm := range []os.FileMode{0o640, 0o604, 0o644, 0o660} {
		if err := os.Chmod(env.witness, perm); err != nil {
			t.Fatal(err)
		}
		if _, err := UnlockWithWitness(env.vaultPath, env.witness, env.pass, nil); !errors.Is(err, ErrWitness) {
			t.Fatalf("witness file mode %#o: got %v, want ErrWitness", perm, err)
		}
	}
	if err := os.Chmod(env.witness, 0o600); err != nil {
		t.Fatal(err)
	}

	// 7. Group- or world-accessible witness directory MUST fail closed.
	for _, perm := range []os.FileMode{0o750, 0o705, 0o755, 0o770} {
		if err := os.Chmod(env.witnessDir, perm); err != nil {
			t.Fatal(err)
		}
		if _, err := UnlockWithWitness(env.vaultPath, env.witness, env.pass, nil); !errors.Is(err, ErrWitness) {
			t.Fatalf("witness dir mode %#o: got %v, want ErrWitness", perm, err)
		}
	}
	if err := os.Chmod(env.witnessDir, 0o700); err != nil {
		t.Fatal(err)
	}

	// 8. Inaccessible (unreadable/unwritable) witness fails closed when non-root.
	if os.Geteuid() != 0 {
		if err := os.Chmod(env.witness, 0o000); err != nil {
			t.Fatal(err)
		}
		if _, err := UnlockWithWitness(env.vaultPath, env.witness, env.pass, nil); !errors.Is(err, ErrWitness) {
			t.Fatalf("unreadable witness: got %v, want ErrWitness", err)
		}
		if err := os.Chmod(env.witness, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(env.witnessDir, 0o500); err != nil {
			t.Fatal(err)
		}
		if _, err := UnlockWithWitness(env.vaultPath, env.witness, env.pass, nil); !errors.Is(err, ErrWitness) {
			t.Fatalf("read-only witness dir: got %v, want ErrWitness", err)
		}
		if err := os.Chmod(env.witnessDir, 0o700); err != nil {
			t.Fatal(err)
		}
	}

	// Restored owner-only custody opens cleanly again.
	s, err = UnlockWithWitness(env.vaultPath, env.witness, env.pass, nil)
	if err != nil {
		t.Fatalf("UnlockWithWitness after restoring custody: %v", err)
	}
	s.Lock()
}
