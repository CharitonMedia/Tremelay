//go:build linux

package browsercdp

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

const (
	runDirPrefix       = "r-"
	legacyRunDirPrefix = "run-"
)

func isRunEntryName(name string) bool {
	return strings.HasPrefix(name, runDirPrefix) || strings.HasPrefix(name, legacyRunDirPrefix)
}

// runMeta tracks a live browser invocation in profile_root so unexpected
// broker termination (SIGKILL, crash, OOM) can still terminate all lingering
// browser descendants and wipe orphaned profiles safely without PID-reuse bugs.
type runMeta struct {
	ProfileDir string `json:"profile_dir"`
	OwnerUID   uint32 `json:"owner_uid"`
	PID        int    `json:"pid"`
	PGID       int    `json:"pgid"`
	StartTime  uint64 `json:"start_time"`
	CreatedAt  string `json:"created_at"`
}

func enableSubreaper() {
	_ = unix.Prctl(unix.PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0)
}

func writeRunMeta(metaPath string, meta runMeta) error {
	raw, err := json.Marshal(meta)
	if err != nil {
		return err
	}
	tmp := metaPath + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, metaPath)
}

func readRunMeta(metaPath string) (runMeta, error) {
	raw, err := os.ReadFile(metaPath)
	if err != nil {
		return runMeta{}, err
	}
	var m runMeta
	if err := json.Unmarshal(raw, &m); err != nil {
		return runMeta{}, err
	}
	return m, nil
}

// readProcStartTime reads field 22 (starttime in clock ticks) from /proc/<pid>/stat.
func readProcStartTime(pid int) (uint64, bool) {
	raw, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
	if err != nil {
		return 0, false
	}
	rparen := bytes.LastIndexByte(raw, ')')
	if rparen < 0 || rparen+2 >= len(raw) {
		return 0, false
	}
	fields := strings.Fields(string(raw[rparen+2:]))
	// After ") ", field[0] is state (field 3 overall), so field 22 is index 19.
	if len(fields) < 20 {
		return 0, false
	}
	v, err := strconv.ParseUint(fields[19], 10, 64)
	if err != nil {
		return 0, false
	}
	return v, true
}

func readProcPGID(pid int) (int, bool) {
	raw, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
	if err != nil {
		return 0, false
	}
	rparen := bytes.LastIndexByte(raw, ')')
	if rparen < 0 || rparen+2 >= len(raw) {
		return 0, false
	}
	fields := strings.Fields(string(raw[rparen+2:]))
	// field 5 overall (pgrp) is index 2 after ") ".
	if len(fields) < 3 {
		return 0, false
	}
	v, err := strconv.Atoi(fields[2])
	if err != nil || v <= 0 {
		return 0, false
	}
	return v, true
}

func procOwnedBy(pid int, uid uint32) bool {
	fi, err := os.Stat("/proc/" + strconv.Itoa(pid))
	if err != nil {
		return false
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	return ok && st.Uid == uid
}

func procCmdlineContains(pid int, needle string) bool {
	if needle == "" {
		return false
	}
	raw, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/cmdline")
	if err != nil {
		return false
	}
	return bytes.Contains(raw, []byte(needle))
}

// killProcessTreeAndSweep terminates the process group and sweeps /proc for
// any descendant process owned by ownerUID still matching pgid or referencing
// profileDir in its cmdline (including detached renderer/utility children).
func killProcessTreeAndSweep(pid, pgid int, startTime uint64, profileDir string, ownerUID uint32) {
	myPID := os.Getpid()
	if pgid > 1 && pgid != myPID {
		// Verify pid/starttime before killing -pgid when recovering orphans.
		if pid <= 0 || startTime == 0 {
			_ = syscall.Kill(-pgid, syscall.SIGKILL)
		} else if curStart, ok := readProcStartTime(pid); ok && curStart == startTime && procOwnedBy(pid, ownerUID) {
			_ = syscall.Kill(-pgid, syscall.SIGKILL)
		}
	}
	deadline := time.Now().Add(2 * time.Second)
	for {
		matched := findMatchingProcs(pgid, profileDir, ownerUID, myPID)
		if len(matched) == 0 {
			return
		}
		for _, p := range matched {
			_ = syscall.Kill(p, syscall.SIGKILL)
		}
		if time.Now().After(deadline) {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
}

func findMatchingProcs(pgid int, profileDir string, ownerUID uint32, selfPID int) []int {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return nil
	}
	var out []int
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		p, err := strconv.Atoi(e.Name())
		if err != nil || p <= 1 || p == selfPID {
			continue
		}
		if !procOwnedBy(p, ownerUID) {
			continue
		}
		hit := false
		if pgid > 1 {
			if ppgid, ok := readProcPGID(p); ok && ppgid == pgid {
				hit = true
			}
		}
		if !hit && profileDir != "" && procCmdlineContains(p, profileDir) {
			hit = true
		}
		if hit {
			out = append(out, p)
		}
	}
	return out
}

// RecoverOrphanedProfiles scans profileRoot for leftover run-* directories and
// .meta manifests left by an unexpected broker crash (SIGKILL/OOM), kills any
// verified browser descendants owned by brokerUID, and deletes all orphaned
// profile directories and metadata files (ADR 0040 Section 6.2, Correction #4).
func RecoverOrphanedProfiles(profileRoot string, brokerUID uint32, activeDirs map[string]bool) error {
	entries, err := os.ReadDir(profileRoot)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	var firstErr error
	// Pass 1: process all .meta manifests so PID/PGID/starttime kills run first.
	for _, e := range entries {
		name := e.Name()
		if !isRunEntryName(name) || !strings.HasSuffix(name, ".meta") {
			continue
		}
		metaPath := filepath.Join(profileRoot, name)
		dirPath := strings.TrimSuffix(metaPath, ".meta")
		if activeDirs[dirPath] {
			continue
		}
		if meta, err := readRunMeta(metaPath); err == nil && meta.OwnerUID == brokerUID {
			killProcessTreeAndSweep(meta.PID, meta.PGID, meta.StartTime, dirPath, brokerUID)
		} else {
			killProcessTreeAndSweep(0, 0, 0, dirPath, brokerUID)
		}
		if err := os.RemoveAll(dirPath); err != nil && firstErr == nil {
			firstErr = err
		}
		if err := os.Remove(metaPath); err != nil && !os.IsNotExist(err) && firstErr == nil {
			firstErr = err
		}
	}
	// Pass 2: clean any remaining orphaned run directories or temp files without .meta.
	entries, err = os.ReadDir(profileRoot)
	if err != nil {
		return err
	}
	for _, e := range entries {
		name := e.Name()
		if !isRunEntryName(name) {
			continue
		}
		full := filepath.Join(profileRoot, name)
		baseDir := strings.TrimSuffix(strings.TrimSuffix(full, ".tmp"), ".meta")
		if activeDirs[full] || activeDirs[baseDir] {
			continue
		}
		killProcessTreeAndSweep(0, 0, 0, baseDir, brokerUID)
		if err := os.RemoveAll(full); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}
