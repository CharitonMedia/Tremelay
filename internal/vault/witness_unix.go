//go:build !windows

package vault

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// CreateWitnessDir creates an owner-only (0700) witness directory at path, or
// verifies an existing directory satisfies owner-only custody. It refuses
// symlinks in any path component and refuses group/other permissions.
func CreateWitnessDir(path string) error {
	if path == "" || strings.ContainsRune(path, 0) {
		return ErrInvalid
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return ErrInvalid
	}
	abs = filepath.Clean(abs)
	if err := walkExistingDirsNoSymlink(filepath.Dir(abs)); err != nil {
		return ErrWitness
	}
	fi, err := os.Lstat(abs)
	if err == nil {
		if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
			return ErrWitness
		}
		return checkWitnessDirCustody(abs)
	}
	if !errors.Is(err, os.ErrNotExist) {
		return ErrWitness
	}
	if err := os.Mkdir(abs, 0o700); err != nil {
		return ErrWitness
	}
	if err := os.Chmod(abs, 0o700); err != nil {
		_ = os.Remove(abs)
		return ErrWitness
	}
	if err := checkWitnessDirCustody(abs); err != nil {
		_ = os.Remove(abs)
		return ErrWitness
	}
	return nil
}

func walkExistingDirsNoSymlink(dir string) error {
	var chain []string
	cur := filepath.Clean(dir)
	for {
		chain = append(chain, cur)
		parent := filepath.Dir(cur)
		if parent == cur {
			break
		}
		cur = parent
	}
	for i := len(chain) - 1; i >= 0; i-- {
		fi, err := os.Lstat(chain[i])
		if err != nil || fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
			return ErrWitness
		}
	}
	return nil
}

func checkWitnessDirCustody(dir string) error {
	fi, err := os.Lstat(dir)
	if err != nil {
		return ErrWitness
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
		return ErrWitness
	}
	return checkUnixOwnerOnly(fi)
}

func checkWitnessFileCustody(path string) error {
	fi, err := os.Lstat(path)
	if err != nil {
		return ErrWitness
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
		return ErrWitness
	}
	return checkUnixOwnerOnly(fi)
}

func verifyWitnessHandleCustody(f *os.File) error {
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() {
		return ErrWitness
	}
	return checkUnixOwnerOnly(fi)
}

func checkUnixOwnerOnly(fi os.FileInfo) error {
	stat, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || int(stat.Uid) != os.Geteuid() {
		return ErrWitness
	}
	if fi.Mode().Perm()&0o077 != 0 {
		return ErrWitness
	}
	return nil
}

func acquireWitnessOSLock(lockPath string) (*os.File, error) {
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return nil, ErrWitness
	}
	if err := verifyWitnessHandleCustody(f); err != nil {
		_ = f.Close()
		return nil, ErrWitness
	}
	for {
		err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX)
		if err == nil {
			return f, nil
		}
		if errors.Is(err, syscall.EINTR) {
			continue
		}
		_ = f.Close()
		return nil, ErrWitness
	}
}

func releaseWitnessOSLock(f *os.File) {
	if f == nil {
		return
	}
	_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
	_ = f.Close()
}
