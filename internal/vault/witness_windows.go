//go:build windows

package vault

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

// CreateWitnessDir creates an owner-only protected-DACL witness directory at
// path, or verifies an existing directory satisfies owner-only custody.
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
	sd, err := OwnerOnlySecurityDescriptor(ownerOnlyFileRights)
	if err != nil {
		return ErrWitness
	}
	wide, err := windows.UTF16PtrFromString(abs)
	if err != nil {
		return ErrWitness
	}
	sa := windows.SecurityAttributes{SecurityDescriptor: sd}
	sa.Length = uint32(unsafe.Sizeof(sa))
	if err := windows.CreateDirectory(wide, &sa); err != nil {
		return ErrWitness
	}
	if err := checkWitnessDirCustody(abs); err != nil {
		_ = os.Remove(abs)
		return ErrSecureCreateACL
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
	if err != nil || fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
		return ErrWitness
	}
	if err := VerifyOwnerOnlyPath(dir); err != nil {
		return ErrWitness
	}
	return nil
}

func checkWitnessFileCustody(path string) error {
	fi, err := os.Lstat(path)
	if err != nil || fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
		return ErrWitness
	}
	if err := VerifyOwnerOnlyPath(path); err != nil {
		return ErrWitness
	}
	return nil
}

func verifyWitnessHandleCustody(f *os.File) error {
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() {
		return ErrWitness
	}
	if err := VerifyOwnerOnlyHandle(windows.Handle(f.Fd())); err != nil {
		return ErrWitness
	}
	return nil
}

func acquireWitnessOSLock(lockPath string) (*os.File, error) {
	f, err := openExclusiveOwnerOnly(lockPath, os.O_RDWR|os.O_CREATE|os.O_EXCL)
	if err != nil {
		if !errors.Is(err, os.ErrExist) {
			return nil, ErrWitness
		}
		fi, lerr := os.Lstat(lockPath)
		if lerr != nil || fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
			return nil, ErrWitness
		}
		wide, werr := windows.UTF16PtrFromString(lockPath)
		if werr != nil {
			return nil, ErrWitness
		}
		share := uint32(windows.FILE_SHARE_READ | windows.FILE_SHARE_WRITE | windows.FILE_SHARE_DELETE)
		handle, cerr := windows.CreateFile(wide, windows.GENERIC_READ|windows.GENERIC_WRITE|windows.READ_CONTROL, share, nil, windows.OPEN_EXISTING, windows.FILE_ATTRIBUTE_NORMAL, 0)
		if cerr != nil {
			return nil, ErrWitness
		}
		if VerifyOwnerOnlyHandle(handle) != nil {
			_ = windows.CloseHandle(handle)
			return nil, ErrWitness
		}
		f = os.NewFile(uintptr(handle), lockPath)
		if f == nil {
			_ = windows.CloseHandle(handle)
			return nil, ErrWitness
		}
		st, serr := f.Stat()
		if serr != nil || !os.SameFile(fi, st) {
			_ = f.Close()
			return nil, ErrWitness
		}
	}
	var ov windows.Overlapped
	if err := windows.LockFileEx(windows.Handle(f.Fd()), windows.LOCKFILE_EXCLUSIVE_LOCK, 0, 1, 0, &ov); err != nil {
		_ = f.Close()
		return nil, ErrWitness
	}
	return f, nil
}

func releaseWitnessOSLock(f *os.File) {
	if f == nil {
		return
	}
	var ov windows.Overlapped
	_ = windows.UnlockFileEx(windows.Handle(f.Fd()), 0, 1, 0, &ov)
	_ = f.Close()
}
