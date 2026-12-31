//go:build linux

package browsercdp

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

const (
	envNetnsBridge   = "TREMELAY_INTERNAL_NETNS_BRIDGE"
	envNetnsLauncher = "TREMELAY_INTERNAL_NETNS_LAUNCHER"
	netnsModeExec    = "exec"
	netnsModeProbe   = "probe"
)

type netnsBridgeSpec struct {
	Mode       string   `json:"mode"`
	EgressSock string   `json:"egress_sock"`
	Binary     string   `json:"binary,omitempty"`
	Args       []string `json:"args,omitempty"`
	Env        []string `json:"env,omitempty"`
	TargetUID  int      `json:"target_uid"`
	TargetGID  int      `json:"target_gid"`
	DiagStderr bool     `json:"diag_stderr,omitempty"` // test-only pre-credential startup stderr capture
	// Probe fields used only in automated OS network-isolation tests.
	ProbeAddr string `json:"probe_addr,omitempty"`
}

// limitedBuffer captures up to max bytes of test-only pre-credential startup
// stderr and stops/wipes immediately before entering the credential stage.
type limitedBuffer struct {
	mu      sync.Mutex
	max     int
	stopped bool
	buf     bytes.Buffer
}

func newLimitedBuffer(max int) *limitedBuffer {
	return &limitedBuffer{max: max}
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.stopped || b.buf.Len() >= b.max {
		return len(p), nil
	}
	rem := b.max - b.buf.Len()
	if len(p) > rem {
		_, _ = b.buf.Write(p[:rem])
	} else {
		_, _ = b.buf.Write(p)
	}
	return len(p), nil
}

func (b *limitedBuffer) StopAndWipe() {
	if b == nil {
		return
	}
	b.mu.Lock()
	b.stopped = true
	raw := b.buf.Bytes()
	for i := range raw {
		raw[i] = 0
	}
	b.buf.Reset()
	b.mu.Unlock()
}

func (b *limitedBuffer) String() string {
	if b == nil {
		return ""
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

type netnsReadyMsg struct {
	ProxyPort  int    `json:"proxy_port,omitempty"`
	ChromePID  int    `json:"chrome_pid,omitempty"`
	Error      string `json:"error,omitempty"`
	DirectErr  string `json:"direct_err,omitempty"`
	ProxyOK    bool   `json:"proxy_ok,omitempty"`
	Interfaces int    `json:"interfaces,omitempty"`
}

// MaybeRunNetnsBridge checks whether this process was re-executed inside a
// fresh Linux CLONE_NEWUSER|CLONE_NEWNET namespace to bridge Chromium's
// private loopback proxy strictly to the broker's AF_UNIX egress proxy.
// Must be invoked early in main() (and TestMain for package tests).
func MaybeRunNetnsBridge() {
	if os.Getenv(envNetnsLauncher) == "1" {
		_ = os.Unsetenv(envNetnsLauncher)
		os.Exit(runNetnsLauncher())
	}
	if os.Getenv(envNetnsBridge) != "1" {
		return
	}
	_ = os.Unsetenv(envNetnsBridge)
	os.Exit(runNetnsBridge())
}

// A hardened (PR_SET_DUMPABLE=0) broker cannot write its child user
// namespace UID/GID maps on Linux. Exec clears process memory and resets
// dumpability, so a secret-free same-UID launcher creates the namespace
// without ever relaxing the broker. It closes the CDP/spec descriptors and
// hardens itself before relaying the bridge's ready message. The entire tree
// remains in the broker-created process group with parent-death signals.
func runNetnsLauncher() int {
	cdpIn, cdpOut := os.NewFile(3, "launcher-cdp-in"), os.NewFile(4, "launcher-cdp-out")
	specR, readyW := os.NewFile(5, "launcher-spec"), os.NewFile(6, "launcher-ready")
	if cdpIn == nil || cdpOut == nil || specR == nil || readyW == nil {
		return 1
	}
	defer readyW.Close()
	syscall.CloseOnExec(3)
	syscall.CloseOnExec(4)
	syscall.CloseOnExec(5)
	syscall.CloseOnExec(6)
	fail := func() int {
		_, _ = io.WriteString(readyW, `{"error":"isolated namespace launcher failed"}`+"\n")
		return 1
	}
	exe, err := os.Executable()
	if err != nil {
		return fail()
	}
	childReadyR, childReadyW, err := os.Pipe()
	if err != nil {
		return fail()
	}
	defer childReadyR.Close()
	cmd := exec.Command(exe)
	cmd.Env = []string{envNetnsBridge + "=1", "LC_ALL=C.UTF-8", "TZ=UTC"}
	cmd.ExtraFiles = []*os.File{cdpIn, cdpOut, specR, childReadyW}
	cmd.Stderr = os.Stderr
	uid, gid := os.Geteuid(), os.Getegid()
	if uid <= 0 || gid <= 0 {
		childReadyW.Close()
		return fail()
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Cloneflags:                 unix.CLONE_NEWUSER | unix.CLONE_NEWNET,
		UidMappings:                []syscall.SysProcIDMap{{ContainerID: 0, HostID: uid, Size: 1}},
		GidMappings:                []syscall.SysProcIDMap{{ContainerID: 0, HostID: gid, Size: 1}},
		GidMappingsEnableSetgroups: false,
		Pdeathsig:                  unix.SIGKILL,
	}
	err = cmd.Start()
	_ = cdpIn.Close()
	_ = cdpOut.Close()
	_ = specR.Close()
	_ = childReadyW.Close()
	if err != nil {
		return fail()
	}
	if unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0) != nil {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		return fail()
	}
	_ = childReadyR.SetReadDeadline(time.Now().Add(8 * time.Second))
	raw, err := bufio.NewReader(io.LimitReader(childReadyR, 16*1024)).ReadBytes('\n')
	_ = childReadyR.Close()
	if err != nil || len(raw) == 0 {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		return fail()
	}
	if _, err := readyW.Write(raw); err != nil {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		return 1
	}
	_ = readyW.Close()
	if err := cmd.Wait(); err != nil {
		if ee, ok := err.(*exec.ExitError); ok {
			return ee.ExitCode()
		}
		return 1
	}
	return 0
}

// runNetnsBridge executes inside the outer CLONE_NEWUSER|CLONE_NEWNET where
// uid/gid 0 maps to brokerUID/brokerGID (holding CAP_NET_ADMIN strictly inside
// the new netns so we can bring up private lo), then spawns Chromium inside a
// nested CLONE_NEWUSER (sharing this exact isolated CLONE_NEWNET!) mapped back
// to non-root TargetUID/TargetGID so Chromium's native sandbox works with zero
// external network interfaces.
//
// Inherited ExtraFiles layout from broker:
//   - FD 3: CDP read pipe (broker -> Chromium)
//   - FD 4: CDP write pipe (Chromium -> broker)
//   - FD 5: bridge spec read pipe (broker -> bridge)
//   - FD 6: bridge ready/status write pipe (bridge -> broker)
func runNetnsBridge() int {
	// Ensure bridge control pipes (FDs 5 & 6) are NEVER inherited by Chromium.
	syscall.CloseOnExec(5)
	syscall.CloseOnExec(6)
	specFile := os.NewFile(5, "netns-spec")
	readyFile := os.NewFile(6, "netns-ready")
	if specFile == nil || readyFile == nil {
		return 2
	}
	defer readyFile.Close()

	sendMsg := func(msg netnsReadyMsg) {
		raw, _ := json.Marshal(msg)
		raw = append(raw, '\n')
		_, _ = readyFile.Write(raw)
	}

	rawSpec, err := io.ReadAll(io.LimitReader(specFile, 64*1024))
	_ = specFile.Close()
	if err != nil {
		sendMsg(netnsReadyMsg{Error: "read spec failed"})
		return 1
	}
	var spec netnsBridgeSpec
	if err := json.Unmarshal(rawSpec, &spec); err != nil {
		sendMsg(netnsReadyMsg{Error: "decode spec failed"})
		return 1
	}

	// Verify we are genuinely inside an isolated network namespace with ONLY lo.
	ifaces, err := net.Interfaces()
	if err != nil || len(ifaces) != 1 || ifaces[0].Name != "lo" {
		sendMsg(netnsReadyMsg{Error: "network namespace is not isolated (non-loopback interface present)", Interfaces: len(ifaces)})
		return 1
	}
	if err := bringLoopbackUp(ifaces[0].Index); err != nil {
		sendMsg(netnsReadyMsg{Error: "bring lo up failed: " + err.Error()})
		return 1
	}

	if spec.Mode == netnsModeProbe {
		if unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0) != nil {
			sendMsg(netnsReadyMsg{Error: "bridge hardening failed"})
			return 1
		}
		return runNetnsProbe(spec, sendMsg)
	}
	if spec.Mode != netnsModeExec || spec.Binary == "" || spec.EgressSock == "" {
		sendMsg(netnsReadyMsg{Error: "invalid bridge spec"})
		return 1
	}

	// Listen on private-netns 127.0.0.1:0 and relay every TCP connection to
	// the broker's AF_UNIX egress proxy outside the netns.
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		sendMsg(netnsReadyMsg{Error: "netns loopback listen failed: " + err.Error()})
		return 1
	}
	defer ln.Close()
	port := ln.Addr().(*net.TCPAddr).Port

	var relayWG sync.WaitGroup
	relayWG.Add(1)
	go func() {
		defer relayWG.Done()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			relayWG.Add(1)
			go func(tcpConn net.Conn) {
				defer relayWG.Done()
				defer tcpConn.Close()
				uConn, err := net.DialTimeout("unix", spec.EgressSock, 5*time.Second)
				if err != nil {
					return
				}
				defer uConn.Close()
				done := make(chan struct{}, 2)
				go func() {
					_, _ = io.Copy(uConn, tcpConn)
					done <- struct{}{}
				}()
				go func() {
					_, _ = io.Copy(tcpConn, uConn)
					done <- struct{}{}
				}()
				<-done
				_ = tcpConn.Close()
				_ = uConn.Close()
				<-done
			}(c)
		}
	}()

	// Replace placeholder proxy port in Chromium args.
	args := make([]string, len(spec.Args))
	portStr := strconv.Itoa(port)
	for i, a := range spec.Args {
		args[i] = strings.ReplaceAll(a, "__NETNS_PROXY_PORT__", portStr)
	}

	cdpIn := os.NewFile(3, "cdp-in")
	cdpOut := os.NewFile(4, "cdp-out")
	if cdpIn == nil || cdpOut == nil {
		sendMsg(netnsReadyMsg{Error: "missing cdp pipe descriptors"})
		return 1
	}

	cmd := exec.Command(spec.Binary, args...)
	cmd.Env = spec.Env
	cmd.Stdout = nil
	if spec.DiagStderr {
		cmd.Stderr = os.Stderr
	} else {
		cmd.Stderr = nil
	}
	cmd.ExtraFiles = []*os.File{cdpIn, cdpOut}
	// Spawn Chromium inside a nested CLONE_NEWUSER (inheriting this exact
	// isolated CLONE_NEWNET!) mapped to non-root TargetUID/TargetGID so
	// Chromium runs non-root with its native sandbox intact and zero external
	// network interfaces.
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Cloneflags: unix.CLONE_NEWUSER,
		UidMappings: []syscall.SysProcIDMap{
			{ContainerID: spec.TargetUID, HostID: 0, Size: 1},
		},
		GidMappings: []syscall.SysProcIDMap{
			{ContainerID: spec.TargetGID, HostID: 0, Size: 1},
		},
		GidMappingsEnableSetgroups: false,
		Pdeathsig:                  unix.SIGKILL,
	}
	if err := cmd.Start(); err != nil {
		sendMsg(netnsReadyMsg{Error: "start chromium failed: " + err.Error()})
		return 1
	}
	_ = cdpIn.Close()
	_ = cdpOut.Close()
	if unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0) != nil {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		sendMsg(netnsReadyMsg{Error: "bridge hardening failed"})
		return 1
	}

	sendMsg(netnsReadyMsg{ProxyPort: port, ChromePID: cmd.Process.Pid, Interfaces: len(ifaces)})
	_ = readyFile.Close()

	waitErr := cmd.Wait()
	if waitErr != nil && spec.DiagStderr {
		_, _ = fmt.Fprintf(os.Stderr, "[netns-bridge] child wait err=%v\n", waitErr)
	}
	_ = ln.Close()
	relayWG.Wait()
	if waitErr != nil {
		if ee, ok := waitErr.(*exec.ExitError); ok {
			return ee.ExitCode()
		}
		return 1
	}
	return 0
}

func runNetnsProbe(spec netnsBridgeSpec, sendMsg func(netnsReadyMsg)) int {
	// 1. Attempt a direct TCP dial to ProbeAddr (must fail at kernel boundary!).
	directErr := ""
	c, err := net.DialTimeout("tcp", spec.ProbeAddr, 2*time.Second)
	if err == nil {
		_ = c.Close()
		directErr = "UNEXPECTED_SUCCESS"
	} else {
		directErr = err.Error()
	}
	// 2. Verify AF_UNIX bridge to broker egress proxy works across netns.
	proxyOK := false
	if spec.EgressSock != "" {
		uc, uerr := net.DialTimeout("unix", spec.EgressSock, 2*time.Second)
		if uerr == nil {
			proxyOK = true
			_ = uc.Close()
		}
	}
	sendMsg(netnsReadyMsg{DirectErr: directErr, ProxyOK: proxyOK, Interfaces: 1})
	return 0
}

// bringLoopbackUp sets IFF_UP on the loopback interface inside CLONE_NEWNET
// using pure-Go Linux rtnetlink (zero external ip/ifconfig binary needed).
func bringLoopbackUp(ifIndex int) error {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.NETLINK_ROUTE)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	if err := unix.Bind(fd, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return err
	}

	// Build RTM_NEWLINK message: nlmsghdr (16 bytes) + ifinfomsg (16 bytes).
	const msgLen = unix.SizeofNlMsghdr + unix.SizeofIfInfomsg
	var buf [msgLen]byte
	hdr := (*unix.NlMsghdr)(unsafe.Pointer(&buf[0]))
	hdr.Len = uint32(msgLen)
	hdr.Type = unix.RTM_NEWLINK
	hdr.Flags = unix.NLM_F_REQUEST | unix.NLM_F_ACK
	hdr.Seq = 1
	hdr.Pid = uint32(os.Getpid())

	ifi := (*unix.IfInfomsg)(unsafe.Pointer(&buf[unix.SizeofNlMsghdr]))
	ifi.Family = unix.AF_UNSPEC
	ifi.Index = int32(ifIndex)
	ifi.Flags = unix.IFF_UP
	ifi.Change = unix.IFF_UP

	if err := unix.Sendto(fd, buf[:], 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return err
	}
	resp := make([]byte, 4096)
	n, _, err := unix.Recvfrom(fd, resp, 0)
	if err != nil {
		return err
	}
	if n < unix.SizeofNlMsghdr+4 {
		return errors.New("short netlink response")
	}
	nlType := binary.LittleEndian.Uint16(resp[4:6])
	if nlType == unix.NLMSG_ERROR {
		errno := int32(binary.LittleEndian.Uint32(resp[unix.SizeofNlMsghdr : unix.SizeofNlMsghdr+4]))
		if errno != 0 {
			return fmt.Errorf("netlink RTM_NEWLINK errno %d", -errno)
		}
	}
	return nil
}

// launchIsolatedNetns spawns the current executable in a fresh Linux
// CLONE_NEWUSER|CLONE_NEWNET namespace to isolate Chromium's OS network stack.
func launchIsolatedNetns(spec netnsBridgeSpec, cdpIn, cdpOut *os.File, diagStderr *limitedBuffer, onStarted func(*exec.Cmd) error) (*exec.Cmd, netnsReadyMsg, error) {
	exe, err := os.Executable()
	if err != nil {
		return nil, netnsReadyMsg{}, err
	}
	specR, specW, err := os.Pipe()
	if err != nil {
		return nil, netnsReadyMsg{}, err
	}
	readyR, readyW, err := os.Pipe()
	if err != nil {
		specR.Close()
		specW.Close()
		return nil, netnsReadyMsg{}, err
	}

	rawSpec, err := json.Marshal(spec)
	if err != nil {
		specR.Close()
		specW.Close()
		readyR.Close()
		readyW.Close()
		return nil, netnsReadyMsg{}, err
	}

	// Dummy placeholder files for FDs 3 & 4 when probing without CDP pipes.
	var dummyR, dummyW *os.File
	if cdpIn == nil || cdpOut == nil {
		dummyR, dummyW, err = os.Pipe()
		if err != nil {
			specR.Close()
			specW.Close()
			readyR.Close()
			readyW.Close()
			return nil, netnsReadyMsg{}, err
		}
		cdpIn, cdpOut = dummyR, dummyW
	}

	cmd := exec.Command(exe)
	cmd.Env = []string{envNetnsLauncher + "=1", "LC_ALL=C.UTF-8", "TZ=UTC"}
	cmd.Stdout = nil
	if diagStderr != nil && spec.DiagStderr {
		cmd.Stderr = diagStderr
	} else {
		cmd.Stderr = nil
	}
	// ExtraFiles map to child FDs 3, 4, 5, 6 in exact order.
	cmd.ExtraFiles = []*os.File{cdpIn, cdpOut, specR, readyW}
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Setpgid:   true,
		Pdeathsig: unix.SIGKILL,
	}

	if err := cmd.Start(); err != nil {
		specR.Close()
		specW.Close()
		readyR.Close()
		readyW.Close()
		if dummyR != nil {
			dummyR.Close()
			dummyW.Close()
		}
		return nil, netnsReadyMsg{}, fmt.Errorf("%w: %v", ErrNetnsRequired, err)
	}
	specR.Close()
	readyW.Close()
	if dummyR != nil {
		dummyR.Close()
		dummyW.Close()
	}
	// The broker records the exact launcher identity before the bridge
	// receives its spec and can spawn Chromium.
	failStarted := func(msg netnsReadyMsg, err error) (*exec.Cmd, netnsReadyMsg, error) {
		if onStarted != nil {
			return cmd, msg, err
		}
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		_ = cmd.Wait()
		return nil, msg, err
	}
	if onStarted != nil {
		if err := onStarted(cmd); err != nil {
			specW.Close()
			readyR.Close()
			return failStarted(netnsReadyMsg{}, err)
		}
	}

	if _, err := specW.Write(rawSpec); err != nil {
		specW.Close()
		readyR.Close()
		return failStarted(netnsReadyMsg{}, ErrNetnsRequired)
	}
	specW.Close()

	_ = readyR.SetReadDeadline(time.Now().Add(8 * time.Second))
	rawReady, rerr := bufio.NewReader(io.LimitReader(readyR, 16*1024)).ReadBytes('\n')
	readyR.Close()
	if (rerr != nil && !errors.Is(rerr, io.EOF)) || len(bytes.TrimSpace(rawReady)) == 0 {
		return failStarted(netnsReadyMsg{}, ErrNetnsRequired)
	}
	var msg netnsReadyMsg
	if err := json.Unmarshal(bytes.TrimSpace(rawReady), &msg); err != nil {
		return failStarted(netnsReadyMsg{}, ErrNetnsRequired)
	}
	if msg.Error != "" {
		return failStarted(msg, fmt.Errorf("%w: %s", ErrNetnsRequired, msg.Error))
	}
	return cmd, msg, nil
}
