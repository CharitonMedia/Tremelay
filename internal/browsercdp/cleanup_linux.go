//go:build linux

package browsercdp

import (
	"bytes"
	"encoding/json"
	"errors"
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
	ProfileDir string         `json:"profile_dir"`
	OwnerUID   uint32         `json:"owner_uid"`
	PID        int            `json:"pid"`
	PGID       int            `json:"pgid"`
	StartTime  uint64         `json:"start_time"`
	CreatedAt  string         `json:"created_at"`
	Pending    map[int]uint64 `json:"pending,omitempty"`
}

func enableSubreaper() error {
	return unix.Prctl(unix.PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0)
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
	// A nondumpable launcher may expose root-owned proc files. Read the
	// actual kernel UID tuple, never infer identity from file ownership.
	raw, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/status")
	if err != nil {
		return false
	}
	for _, line := range strings.Split(string(raw), "\n") {
		if !strings.HasPrefix(line, "Uid:") {
			continue
		}
		fields := strings.Fields(line[4:])
		if len(fields) != 4 {
			return false
		}
		for _, f := range fields {
			v, err := strconv.ParseUint(f, 10, 32)
			if err != nil || uint32(v) != uid {
				return false
			}
		}
		return true
	}
	return false
}

func procCmdlineContains(pid int, profileDir string) bool {
	if profileDir == "" {
		return false
	}
	raw, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/cmdline")
	if err != nil {
		return false
	}
	for _, arg := range bytes.Split(raw, []byte{0}) {
		if string(arg) == "--user-data-dir="+profileDir {
			return true
		}
	}
	return false
}

// verifiedProcessGroup accepts a group only when its recorded leader still
// has the expected identity, ownership and process group.
func verifiedProcessGroup(pid, pgid int, startTime uint64, ownerUID uint32) int {
	if pid <= 1 || pgid != pid || pid == os.Getpid() || startTime == 0 {
		return 0
	}
	if current, ok := readProcStartTime(pid); !ok || current != startTime || !procOwnedBy(pid, ownerUID) {
		return 0
	}
	if current, ok := readProcPGID(pid); !ok || current != pgid {
		return 0
	}
	return pgid
}

// killProcessTreeAndSweep kills only verified group or profile members, tracks
// their identities across reparenting, and reaps adopted children by exact PID.
// The bridge itself is excluded from the adopted-child wait because its exec.Cmd owns that wait.
var errCleanupIncomplete = errors.New("browser cleanup incomplete")

func killProcessTreeAndSweep(pid, pgid int, startTime uint64, profileDir string, ownerUID uint32) error {
	return sweepProcessTree(runMeta{PID: pid, PGID: pgid, StartTime: startTime, ProfileDir: profileDir, OwnerUID: ownerUID}, "")
}

// Persist pinned descendants before signaling the group. If cleanup is
// interrupted after the leader exits, recovery can still identify these PIDs
// without trusting an unverified or reused process group.
func sweepProcessTree(meta runMeta, metaPath string) error {
	pid, pgid, startTime, profileDir, ownerUID := meta.PID, meta.PGID, meta.StartTime, meta.ProfileDir, meta.OwnerUID
	myPID := os.Getpid()
	known := meta.Pending
	if known == nil {
		known = map[int]uint64{}
	}
	for p, st := range known {
		if p <= 1 || p == myPID || st == 0 {
			return errCleanupIncomplete
		}
	}
	var persistErr error

	deadline := time.Now().Add(2 * time.Second)
	for {
		trustedGroup := verifiedProcessGroup(pid, pgid, startTime, ownerUID)
		members, scanErr := findMatchingProcs(trustedGroup, profileDir, ownerUID, myPID)
		if scanErr != nil {
			persistErr = errCleanupIncomplete
		}
		if verifiedProcessGroup(pid, pgid, startTime, ownerUID) != trustedGroup {
			trustedGroup = 0
		}
		changed := false
		for _, p := range members {
			st, ok := readProcStartTime(p)
			if !ok {
				continue
			}
			group, inGroup := readProcPGID(p)
			if !(trustedGroup != 0 && inGroup && group == trustedGroup) && !procCmdlineContains(p, profileDir) {
				continue
			}
			if current, ok := readProcStartTime(p); ok && current == st && procOwnedBy(p, ownerUID) {
				if known[p] != st {
					known[p] = st
					changed = true
				}
			}
		}
		if changed && metaPath != "" {
			meta.Pending = known
			if err := writeRunMeta(metaPath, meta); err != nil {
				persistErr = errCleanupIncomplete
			}
		}
		// Record identities before group kill, while descendants still have
		// cmdlines and the leader can prove group custody.
		if trustedGroup != 0 && verifiedProcessGroup(pid, pgid, startTime, ownerUID) == trustedGroup {
			_ = syscall.Kill(-trustedGroup, syscall.SIGKILL)
		}
		pending := false
		for p, st := range known {
			current, ok := readProcStartTime(p)
			if !ok {
				if _, err := os.Stat("/proc/" + strconv.Itoa(p)); os.IsNotExist(err) {
					delete(known, p)
					continue
				}
				pending = true
				continue
			}
			if current != st {
				delete(known, p)
				continue
			}
			if !procOwnedBy(p, ownerUID) {
				pending = true
				continue
			}
			// pidfd pins the exact process across reuse between verification
			// and signal. Recheck identity after opening the handle.
			fd, err := unix.PidfdOpen(p, 0)
			if err == nil {
				if cur, ok := readProcStartTime(p); ok && cur == st && procOwnedBy(p, ownerUID) {
					_ = unix.PidfdSendSignal(fd, unix.SIGKILL, nil, 0)
					if p != pid {
						// Target the pinned identity, never an arbitrary or
						// reused child PID. ECHILD before adoption is normal.
						var info unix.Siginfo
						if err := unix.Waitid(unix.P_PIDFD, fd, &info, unix.WEXITED|unix.WNOHANG, nil); err == nil && info.Signo != 0 {
							delete(known, p)
						}
					}
				}
				_ = unix.Close(fd)
			}
			if p == pid && procIsZombie(p) {
				// The exec.Cmd owns the group's leader wait; a zombie has
				// exited, and must not keep the sweep pending.
				continue
			}
			if _, exists := known[p]; !exists {
				continue
			}
			pending = true
		}
		if !pending {
			return persistErr
		}
		if time.Now().After(deadline) {
			return errCleanupIncomplete
		}
		time.Sleep(25 * time.Millisecond)
	}
}

func procIsZombie(pid int) bool {
	raw, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
	if err != nil {
		return false
	}
	i := bytes.LastIndexByte(raw, ')')
	return i >= 0 && i+3 < len(raw) && raw[i+2] == 'Z'
}

func findMatchingProcs(pgid int, profileDir string, ownerUID uint32, selfPID int) ([]int, error) {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return nil, err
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
	return out, nil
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
	// Pass 1: process manifests before directories, preserving both whenever
	// teardown cannot be proven. The second pass must not erase failed runs.
	blocked := map[string]bool{}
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
		meta, err := readRunMeta(metaPath)
		if err != nil || meta.OwnerUID != brokerUID || meta.ProfileDir != dirPath {
			// Retain malformed metadata rather than losing recovery evidence.
			blocked[dirPath] = true
			firstErr = errCleanupIncomplete
			continue
		}
		if err := sweepProcessTree(meta, metaPath); err != nil {
			blocked[dirPath] = true
			firstErr = errCleanupIncomplete
			continue
		}
		if err := os.RemoveAll(dirPath); err != nil {
			blocked[dirPath] = true
			firstErr = errCleanupIncomplete
			continue
		}
		if err := os.Remove(metaPath); err != nil && !os.IsNotExist(err) {
			blocked[dirPath] = true
			firstErr = errCleanupIncomplete
		}
	}
	// Pass 2: remaining unmanifested run directories / temporary files.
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
		if activeDirs[full] || activeDirs[baseDir] || blocked[baseDir] {
			continue
		}
		if err := killProcessTreeAndSweep(0, 0, 0, baseDir, brokerUID); err != nil {
			firstErr = errCleanupIncomplete
			continue
		}
		if err := os.RemoveAll(full); err != nil {
			firstErr = errCleanupIncomplete
		}
	}
	return firstErr
}
