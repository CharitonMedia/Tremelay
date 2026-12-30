//go:build linux

package main

import (
	"math"

	"golang.org/x/sys/unix"
)

// peerUID reads the kernel's record of the connected peer's credentials.
// Linux reports them through SO_PEERCRED on the accepted socket.
// INVALID_UID (math.MaxUint32) is rejected as unmapped.
func peerUID(fd int) (uint32, bool) {
	cred, err := unix.GetsockoptUcred(fd, unix.SOL_SOCKET, unix.SO_PEERCRED)
	if err != nil || cred == nil || cred.Uid == math.MaxUint32 {
		return 0, false
	}
	return cred.Uid, true
}
