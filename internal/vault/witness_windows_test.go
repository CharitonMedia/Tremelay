//go:build windows

package vault

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/windows"
)

// Acceptance 5 (Windows): Prove the actual Windows DACL custody boundary for
// witness directories and files: reject sibling/child placement in vault dir,
// SQLite sidecar names, inherited/permissive DACLs, and verify owner-only ACLs.
func TestWitnessWindowsOSCustodyBoundary(t *testing.T) {
	env := newWitnessEnv(t)

	// 1. Verify CreateWitnessDir applied an owner-only protected DACL.
	if err := VerifyOwnerOnlyPath(env.witnessDir); err != nil {
		t.Fatalf("witnessDir not owner-only: %v", err)
	}

	// 2. Default os.Mkdir directory inherits wide ACLs (SYSTEM/Administrators)
	// and MUST be refused as a witness directory.
	inheritedDir := filepath.Join(env.root, "inherited-witness")
	if err := os.Mkdir(inheritedDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := CreateWithWitness(env.vaultPath, filepath.Join(inheritedDir, "w"), env.pass, nil); !errors.Is(err, ErrWitness) {
		t.Fatalf("inherited-ACL witness dir: got %v, want ErrWitness", err)
	}

	// 3. Sibling and child-of-vault placement MUST be refused.
	if _, err := CreateWithWitness(env.vaultPath, filepath.Join(env.vaultDir, "sibling.witness"), env.pass, nil); !errors.Is(err, ErrWitness) {
		t.Fatalf("sibling witness: got %v, want ErrWitness", err)
	}
	childDir := filepath.Join(env.vaultDir, "nested-witness")
	if err := CreateWitnessDir(childDir); err != nil {
		t.Fatal(err)
	}
	if _, err := CreateWithWitness(env.vaultPath, filepath.Join(childDir, "w"), env.pass, nil); !errors.Is(err, ErrWitness) {
		t.Fatalf("child-dir witness: got %v, want ErrWitness", err)
	}

	// 4. SQLite sidecar names MUST fail closed.
	for _, badName := range []string{"w-wal", "w-journal", "w-shm"} {
		if _, err := CreateWithWitness(env.vaultPath, filepath.Join(env.witnessDir, badName), env.pass, nil); !errors.Is(err, ErrWitness) {
			t.Fatalf("sidecar witness name %s: got %v, want ErrWitness", badName, err)
		}
	}

	// 5. Create valid hardened vault + witness and verify owner-only file DACL.
	s, err := CreateWithWitness(env.vaultPath, env.witness, env.pass, nil)
	if err != nil {
		t.Fatalf("CreateWithWitness: %v", err)
	}
	s.Lock()
	if err := VerifyOwnerOnlyPath(env.witness); err != nil {
		t.Fatalf("witness file not owner-only: %v", err)
	}

	// 6. Widening witness file DACL to Everyone MUST fail closed.
	self, err := CurrentUserSID()
	if err != nil {
		t.Fatal(err)
	}
	wideSD, err := windows.SecurityDescriptorFromString("O:" + self.String() + "G:" + self.String() + "D:P(A;;GA;;;" + self.String() + ")(A;;GR;;;WD)")
	if err != nil {
		t.Fatal(err)
	}
	wideDACL, _, err := wideSD.DACL()
	if err != nil {
		t.Fatal(err)
	}
	if err := windows.SetNamedSecurityInfo(env.witness, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, wideDACL, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := UnlockWithWitness(env.vaultPath, env.witness, env.pass, nil); !errors.Is(err, ErrWitness) {
		t.Fatalf("widened witness file DACL: got %v, want ErrWitness", err)
	}

	// Restore owner-only DACL and verify unlock works again.
	strictSD, err := OwnerOnlySecurityDescriptor(ownerOnlyFileRights)
	if err != nil {
		t.Fatal(err)
	}
	strictDACL, _, err := strictSD.DACL()
	if err != nil {
		t.Fatal(err)
	}
	if err := windows.SetNamedSecurityInfo(env.witness, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, strictDACL, nil); err != nil {
		t.Fatal(err)
	}
	s, err = UnlockWithWitness(env.vaultPath, env.witness, env.pass, nil)
	if err != nil {
		t.Fatalf("UnlockWithWitness after restoring DACL: %v", err)
	}
	s.Lock()
}
