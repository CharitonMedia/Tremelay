//go:build linux

package browsercdp

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/CharitonMedia/Tremelay/internal/vault"
)

// Supported reports that Linux supports isolated browser form submission.
const Supported = true

// Runner executes one isolated browser_form_login per call using Chromium over
// private anonymous CDP pipes inside a dedicated Linux CLONE_NEWUSER|CLONE_NEWNET
// namespace and an independent broker-owned AF_UNIX CONNECT egress proxy.
type Runner struct {
	cfg       Config
	brokerUID uint32
	brokerGID uint32

	mu         sync.Mutex
	activeDirs map[string]bool

	// Overridable limits/seams used ONLY by tests; production leaves zero values
	// which resolve to the locked ADR 0040 constants.
	NavTimeout                  time.Duration
	SubmitTimeout               time.Duration
	MaxSingleResponseBytes      int64
	MaxTotalProxyBytes          int64
	MaxProxyTunnels             int
	TestNSSDBDir                string                           // test-only prebuilt NSS DB dir holding disposable test CA
	TestBeforeSubmitHook        func()                           // test-only hook fired after fill and before POST release
	TestDiagf                   func(format string, args ...any) // test-only fixed-step diagnostic logger (never logs secrets)
	TestBeforeProjectionConfirm func(*cdpPipeClient, string)     // synthetic-only exact-document mutation seam
	TestBeforeCleanupHook       func(string)                     // synthetic-only filesystem cleanup fault seam
	TestBeforeReadHook          func()                           // synthetic-only prewire continuity/revocation seam
}

func (r *Runner) diagf(format string, args ...any) {
	if r != nil && r.TestDiagf != nil {
		r.TestDiagf(format, args...)
	}
}

// NewRunner validates config custody, sets PR_SET_CHILD_SUBREAPER, and runs
// initial orphan crash-recovery in profile_root before accepting any work.
func NewRunner(cfg Config) (*Runner, error) {
	uid := uint32(os.Geteuid())
	gid := uint32(os.Getegid())
	if uid == 0 || gid == 0 {
		return nil, ErrCustody
	}
	if _, err := verifyBinaryCustody(cfg.Binary, cfg.BinarySHA256, uid); err != nil {
		return nil, fmt.Errorf("%w: binary", err)
	}
	if err := verifyProfileRootCustody(cfg.ProfileRoot, uid, gid); err != nil {
		return nil, fmt.Errorf("%w: profile_root", err)
	}
	if err := enableSubreaper(); err != nil {
		return nil, errCleanupIncomplete
	}
	if err := RecoverOrphanedProfiles(cfg.ProfileRoot, uid, nil); err != nil {
		return nil, errCleanupIncomplete
	}
	return &Runner{
		cfg:        cfg,
		brokerUID:  uid,
		brokerGID:  gid,
		activeDirs: map[string]bool{},
	}, nil
}

// CleanupOrphans runs the crash-recovery orphan sweeper for profile_root.
func (r *Runner) CleanupOrphans() error {
	if r == nil {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return RecoverOrphanedProfiles(r.cfg.ProfileRoot, r.brokerUID, r.activeDirs)
}

func (r *Runner) navTimeout() time.Duration {
	if r.NavTimeout > 0 {
		return r.NavTimeout
	}
	return DefaultNavTimeout
}

func (r *Runner) submitTimeout() time.Duration {
	if r.SubmitTimeout > 0 {
		return r.SubmitTimeout
	}
	return DefaultSubmitTimeout
}

func (r *Runner) maxSingleResp() int64 {
	if r.MaxSingleResponseBytes > 0 {
		return r.MaxSingleResponseBytes
	}
	return MaxSingleResponseBytes
}

func (r *Runner) maxTotalProxy() int64 {
	if r.MaxTotalProxyBytes > 0 {
		return r.MaxTotalProxyBytes
	}
	return MaxTotalProxyBytes
}

func (r *Runner) maxProxyTunnels() int {
	if r.MaxProxyTunnels > 0 {
		return r.MaxProxyTunnels
	}
	return MaxProxyTunnels
}

// createProfile registers a new profile before a concurrent orphan sweep can see it.
func (r *Runner) createProfile(profileDir string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if err := os.Mkdir(profileDir, 0o700); err != nil {
		return err
	}
	for _, sub := range []string{"t", "xdg-config", "xdg-cache", "xdg-data", "xdg-run"} {
		if err := os.Mkdir(filepath.Join(profileDir, sub), 0o700); err != nil {
			_ = os.RemoveAll(profileDir)
			return err
		}
	}
	r.activeDirs[profileDir] = true
	return nil
}

// RunLogin executes the 6-stage lockstep browser login defined in ADR 0040.
func (r *Runner) RunLogin(ctx context.Context, req vault.BrowserRunRequest, revalidate func() error) (vault.BrowserRunResult, error) {
	if req.Workflow != nil {
		return vault.BrowserRunResult{}, vault.ErrBrowserUnsupported
	}
	return r.runBrowser(ctx, req, revalidate)
}

// RunRead executes login and one constrained read in the same isolated browser.
func (r *Runner) RunRead(ctx context.Context, req vault.BrowserRunRequest, revalidate func() error) (vault.BrowserRunResult, error) {
	if req.Workflow == nil || req.Workflow.ResultURL == "" ||
		req.Workflow.TemplateID != req.Template.ID || req.Workflow.TemplateRev != req.Template.Revision ||
		len(req.Workflow.Fields) < 1 || len(req.Workflow.Fields) > 8 {
		return vault.BrowserRunResult{}, vault.ErrBrowserUnsupported
	}
	readTarget, err := url.Parse(req.Workflow.ResultURL)
	loginTarget, loginErr := url.Parse(req.Template.LoginURL)
	if err != nil || loginErr != nil || readTarget.Scheme != "https" ||
		readTarget.User != nil || readTarget.Fragment != "" || readTarget.RawQuery != "" ||
		canonicalURLOrigin(readTarget) != canonicalURLOrigin(loginTarget) {
		return vault.BrowserRunResult{}, vault.ErrDeniedDestination
	}
	return r.runBrowser(ctx, req, revalidate)
}

func (r *Runner) runBrowser(ctx context.Context, req vault.BrowserRunRequest, revalidate func() error) (result vault.BrowserRunResult, runErr error) {
	if r == nil {
		return vault.BrowserRunResult{}, vault.ErrBrowserUnsupported
	}
	// Re-verify binary and profile_root custody before every invocation.
	verifiedBinary, err := verifyBinaryCustody(r.cfg.Binary, r.cfg.BinarySHA256, r.brokerUID)
	if err != nil {
		return vault.BrowserRunResult{AuditCode: "failed"}, vault.ErrBrowserUnsupported
	}
	if err := verifyProfileRootCustody(r.cfg.ProfileRoot, r.brokerUID, r.brokerGID); err != nil {
		return vault.BrowserRunResult{AuditCode: "failed"}, vault.ErrBrowserUnsupported
	}
	// Sweep any orphaned profiles left by an earlier unexpected crash.
	if err := r.CleanupOrphans(); err != nil {
		return vault.BrowserRunResult{AuditCode: "failed"}, vault.ErrBrowserUpstream
	}

	var randID [6]byte
	if _, err := rand.Read(randID[:]); err != nil {
		return vault.BrowserRunResult{AuditCode: "failed"}, vault.ErrBrowserUpstream
	}
	runName := runDirPrefix + hex.EncodeToString(randID[:])
	profileDir := filepath.Join(r.cfg.ProfileRoot, runName)
	metaPath := profileDir + ".meta"
	if err := r.createProfile(profileDir); err != nil {
		return vault.BrowserRunResult{AuditCode: "failed"}, vault.ErrBrowserUpstream
	}

	var cmd *exec.Cmd
	var proxy *egressProxy
	var pipeClient *cdpPipeClient
	var pgid int
	var pid int
	var startTime uint64
	var killTree func() error
	meta := runMeta{ProfileDir: profileDir, OwnerUID: r.brokerUID, CreatedAt: time.Now().UTC().Format(time.RFC3339Nano)}
	var origin string
	if req.ApprovedPort == "443" {
		origin = "https://" + req.ApprovedHost
	} else {
		origin = "https://" + req.ApprovedHost + ":" + req.ApprovedPort
	}

	defer func() {
		// Close network custody before any monitor/pipe teardown; detach
		// must never resume a paused Chromium request onto a live tunnel.
		if proxy != nil {
			proxy.close()
		}
		// Guaranteed teardown on both success and every failure path (BR-08, Correction #4).
		if pipeClient != nil {
			closeCtx, closeCancel := context.WithTimeout(context.Background(), DefaultCloseGrace)
			_ = pipeClient.call(closeCtx, "", "Storage.clearDataForOrigin", map[string]any{
				"origin":       origin,
				"storageTypes": "all",
			}, nil)
			_ = pipeClient.call(closeCtx, "", "Browser.close", nil, nil)
			closeCancel()
			pipeClient.close()
			// No successful receipt if monitoring lost any event, including
			// a race with the final response or teardown.
			<-pipeClient.done
			if pipeClient.overflow.Load() {
				result = vault.BrowserRunResult{AuditCode: "upstream_error"}
				runErr = vault.ErrBrowserUpstream
			}
		}
		cleanupOK := true
		if killTree != nil && killTree() != nil {
			cleanupOK = false
		}
		if cmd != nil && cmd.Process != nil {
			// A failed sweep may leave a live command. Do not block result
			// handoff indefinitely while waiting for it.
			waited := make(chan struct{})
			go func() { _ = cmd.Wait(); close(waited) }()
			select {
			case <-waited:
			case <-time.After(2 * time.Second):
				cleanupOK = false
			}
		}
		if r.TestBeforeCleanupHook != nil {
			r.TestBeforeCleanupHook(profileDir)
		}
		if cleanupOK {
			if err := os.RemoveAll(profileDir); err != nil {
				cleanupOK = false
			}
		}
		if cleanupOK {
			if err := os.Remove(metaPath); err != nil && !os.IsNotExist(err) {
				cleanupOK = false
			}
		}
		if !cleanupOK {
			// Preserve manifest/profile for scoped recovery; withhold all
			// output even when the upstream network effect already happened.
			result = vault.BrowserRunResult{AuditCode: "upstream_error"}
			runErr = vault.ErrBrowserUpstream
		}
		r.mu.Lock()
		delete(r.activeDirs, profileDir)
		r.mu.Unlock()
	}()

	// Optional test-only NSS DB copy for disposable test CA (never --ignore-certificate-errors).
	if r.TestNSSDBDir != "" {
		if err := seedTestNSSDB(r.TestNSSDBDir, profileDir); err != nil {
			return vault.BrowserRunResult{AuditCode: "failed"}, vault.ErrBrowserUpstream
		}
	}

	// Start independent broker-owned AF_UNIX egress CONNECT proxy outside netns.
	egressSock := filepath.Join(profileDir, "e.sock")
	tunnelCap := r.maxProxyTunnels()
	if req.Workflow != nil {
		tunnelCap = 1
	}
	proxy, err = startEgressProxyMode(
		egressSock,
		req.ApprovedHost,
		req.ApprovedPort,
		req.PinnedIP,
		tunnelCap,
		r.maxTotalProxy(),
		req.DialContext,
		req.Workflow != nil,
	)
	if err != nil {
		return vault.BrowserRunResult{AuditCode: "failed"}, vault.ErrBrowserUpstream
	}

	// Create private anonymous CDP pipes (broker -> child FD 3, child FD 4 -> broker).
	toChildR, toChildW, err := os.Pipe()
	if err != nil {
		return vault.BrowserRunResult{AuditCode: "failed"}, vault.ErrBrowserUpstream
	}
	fromChildR, fromChildW, err := os.Pipe()
	if err != nil {
		toChildR.Close()
		toChildW.Close()
		return vault.BrowserRunResult{AuditCode: "failed"}, vault.ErrBrowserUpstream
	}

	// Persist pre-spawn manifest so an abrupt SIGKILL still cleans up profileDir.
	if err := writeRunMeta(metaPath, meta); err != nil {
		toChildR.Close()
		toChildW.Close()
		fromChildR.Close()
		fromChildW.Close()
		return vault.BrowserRunResult{AuditCode: "failed"}, vault.ErrBrowserUpstream
	}

	chromeArgs := buildChromiumArgs(profileDir)
	chromeEnv := buildChromiumEnv(profileDir)
	var diagStderr *limitedBuffer
	if r.TestDiagf != nil {
		diagStderr = newLimitedBuffer(4096)
	}
	defer diagStderr.StopAndWipe()
	spec := netnsBridgeSpec{
		Mode:       netnsModeExec,
		EgressSock: egressSock,
		Binary:     verifiedBinary,
		Args:       chromeArgs,
		Env:        chromeEnv,
		TargetUID:  int(r.brokerUID),
		TargetGID:  int(r.brokerGID),
		DiagStderr: diagStderr != nil,
	}

	var ready netnsReadyMsg
	cmd, ready, err = launchIsolatedNetns(spec, toChildR, fromChildW, diagStderr, func(started *exec.Cmd) error {
		pid = started.Process.Pid
		pgid = pid
		startTime, _ = readProcStartTime(pid)
		meta.PID, meta.PGID, meta.StartTime = pid, pgid, startTime
		// Install exact-process cleanup before any post-start failure.
		killTree = sync.OnceValue(func() error {
			err := sweepProcessTree(meta, metaPath)
			_ = started.Process.Kill()
			return err
		})
		if startTime == 0 || writeRunMeta(metaPath, meta) != nil {
			return errCleanupIncomplete
		}
		return nil
	})
	toChildR.Close()
	fromChildW.Close()
	if err != nil {
		toChildW.Close()
		fromChildR.Close()
		r.diagf("launchIsolatedNetns err=%v stderr=%q", err, diagStderr.String())
		return vault.BrowserRunResult{AuditCode: "failed"}, vault.ErrBrowserUnsupported
	}
	pipeClient = newCDPPipeClient(fromChildR, toChildW, proxy.close)
	// Cancel pipe and kill browser immediately if ctx expires or vault locks.
	stopKill := context.AfterFunc(ctx, func() {
		proxy.close()
		pipeClient.close()
		killTree()
	})
	defer stopKill()

	return r.driveCDP(ctx, pipeClient, proxy, ready.ProxyPort, origin, req, revalidate, diagStderr)
}

func buildChromiumArgs(profileDir string) []string {
	return []string{
		"--headless=new",
		"--remote-debugging-pipe",
		"--user-data-dir=" + profileDir,
		"--proxy-server=http://127.0.0.1:__NETNS_PROXY_PORT__",
		"--proxy-bypass-list=<-loopback>",
		"--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1",
		"--disable-quic",
		"--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
		"--disable-extensions",
		"--disable-component-extensions-with-background-pages",
		"--disable-default-apps",
		"--disable-background-networking",
		"--disable-sync",
		"--disable-component-update",
		"--disable-domain-reliability",
		"--disable-client-side-phishing-detection",
		"--disable-crash-reporter",
		"--disable-breakpad",
		"--no-first-run",
		"--no-default-browser-check",
		"--no-pings",
		"--disable-notifications",
		"--disable-gpu",
		"--mute-audio",
		"--disable-features=AsyncDns,AutofillServerCommunication,Translate,OptimizationHints,MediaRouter,DialMediaRouteProvider",
		"--window-size=1280,900",
		"about:blank",
	}
}

func buildChromiumEnv(profileDir string) []string {
	return []string{
		"HOME=" + profileDir,
		"XDG_CONFIG_HOME=" + filepath.Join(profileDir, "xdg-config"),
		"XDG_CACHE_HOME=" + filepath.Join(profileDir, "xdg-cache"),
		"XDG_DATA_HOME=" + filepath.Join(profileDir, "xdg-data"),
		"XDG_RUNTIME_DIR=" + filepath.Join(profileDir, "xdg-run"),
		"TMPDIR=" + filepath.Join(profileDir, "t"),
		"LC_ALL=C.UTF-8",
		"TZ=UTC",
	}
}

func (r *Runner) driveCDP(
	ctx context.Context,
	cdp *cdpPipeClient,
	proxy *egressProxy,
	proxyPort int,
	origin string,
	req vault.BrowserRunRequest,
	revalidate func() error,
	diagStderr *limitedBuffer,
) (vault.BrowserRunResult, error) {
	tpl := req.Template
	readURL := ""
	if req.Workflow != nil {
		readURL = req.Workflow.ResultURL
	}
	// 1. Verify Browser.getVersion meets security baseline (>= min_chromium_major >= 158).
	var verResp struct {
		Product string `json:"product"`
	}
	if err := cdp.call(ctx, "", "Browser.getVersion", nil, &verResp); err != nil {
		if diagStderr != nil {
			time.Sleep(150 * time.Millisecond)
			r.diagf("cdp step=getVersion err=%v startup_stderr=%q", err, diagStderr.String())
		} else {
			r.diagf("cdp step=getVersion err=%v", err)
		}
		return vault.BrowserRunResult{AuditCode: "failed"}, vault.ErrBrowserUpstream
	}
	if _, err := ParseChromiumMajor(verResp.Product, r.cfg.MinChromiumMajor); err != nil {
		r.diagf("cdp step=parseVersion product=%q err=%v", verResp.Product, err)
		return vault.BrowserRunResult{AuditCode: "failed"}, vault.ErrBrowserUnsupported
	}

	// 2. Deny downloads globally and refuse ignoring TLS certificate errors at browser scope.
	if err := cdp.call(ctx, "", "Browser.setDownloadBehavior", map[string]any{"behavior": "deny"}, nil); err != nil {
		r.diagf("cdp step=setDownloadBehavior err=%v", err)
		return vault.BrowserRunResult{AuditCode: "failed"}, vault.ErrBrowserUpstream
	}
	if err := cdp.call(ctx, "", "Security.setIgnoreCertificateErrors", map[string]any{"ignore": false}, nil); err != nil {
		r.diagf("cdp step=setIgnoreCertificateErrors err=%v", err)
		return vault.BrowserRunResult{AuditCode: "failed"}, vault.ErrBrowserUpstream
	}
	if err := cdp.call(ctx, "", "Target.setDiscoverTargets", map[string]any{"discover": true}, nil); err != nil {
		r.diagf("cdp step=setDiscoverTargets err=%v", err)
		return vault.BrowserRunResult{AuditCode: "failed"}, vault.ErrBrowserUpstream
	}

	// 3. Verify zero extension/background/service_worker targets exist and pick the sole page target.
	// Headless Chrome may still be creating its initial about:blank page right after pipe startup.
	var topTargetID string
	var topTabID string
	targetDeadline := time.Now().Add(3 * time.Second)
	for {
		var targetsResp struct {
			TargetInfos []struct {
				TargetID string `json:"targetId"`
				Type     string `json:"type"`
				URL      string `json:"url"`
			} `json:"targetInfos"`
		}
		if err := cdp.call(ctx, "", "Target.getTargets", nil, &targetsResp); err != nil {
			r.diagf("cdp step=getTargets err=%v", err)
			return vault.BrowserRunResult{AuditCode: "failed"}, vault.ErrBrowserUpstream
		}
		topTargetID = ""
		topTabID = ""
		for _, ti := range targetsResp.TargetInfos {
			switch ti.Type {
			case "page":
				if topTargetID != "" {
					r.diagf("cdp step=getTargets multiple pages")
					return vault.BrowserRunResult{AuditCode: "denied_malformed"}, vault.ErrBrowserUpstream
				}
				topTargetID = ti.TargetID
			case "tab":
				if topTabID != "" {
					r.diagf("cdp step=getTargets multiple tabs")
					return vault.BrowserRunResult{AuditCode: "denied_malformed"}, vault.ErrBrowserUpstream
				}
				topTabID = ti.TargetID
			case "browser":
			case "browser_ui":
				if !strings.HasPrefix(ti.URL, "chrome://") {
					r.diagf("cdp step=getTargets forbidden browser_ui url")
					return vault.BrowserRunResult{AuditCode: "denied_malformed"}, vault.ErrBrowserUpstream
				}
			default:
				// Extension background_page, service_worker, shared_worker, worker, iframe -> fail closed.
				r.diagf("cdp step=getTargets forbidden target type=%q", ti.Type)
				return vault.BrowserRunResult{AuditCode: "denied_malformed"}, vault.ErrBrowserUpstream
			}
		}
		if topTargetID != "" {
			break
		}
		if time.Now().After(targetDeadline) {
			r.diagf("cdp step=getTargets timeout waiting for page target")
			return vault.BrowserRunResult{AuditCode: "failed"}, vault.ErrBrowserUpstream
		}
		select {
		case <-ctx.Done():
			return vault.BrowserRunResult{AuditCode: "upstream_error"}, vault.ErrBrowserUpstream
		case <-time.After(50 * time.Millisecond):
		}
	}

	var attachResp struct {
		SessionID string `json:"sessionId"`
	}
	if err := cdp.call(ctx, "", "Target.attachToTarget", map[string]any{
		"targetId": topTargetID,
		"flatten":  true,
	}, &attachResp); err != nil || attachResp.SessionID == "" {
		r.diagf("cdp step=attachToTarget err=%v", err)
		return vault.BrowserRunResult{AuditCode: "failed"}, vault.ErrBrowserUpstream
	}
	sid := attachResp.SessionID

	// Enable domains on the sole top-level page session.
	for _, initCmd := range []struct {
		method string
		params map[string]any
	}{
		{"Page.enable", nil},
		{"Network.enable", nil},
		{"Network.setCacheDisabled", map[string]any{"cacheDisabled": true}},
		{"Network.setBypassServiceWorker", map[string]any{"bypass": true}},
		{"DOM.enable", nil},
		{"Runtime.enable", nil},
		{"Target.setAutoAttach", map[string]any{
			"autoAttach":             true,
			"waitForDebuggerOnStart": true,
			"flatten":                true,
		}},
	} {
		if err := cdp.call(ctx, sid, initCmd.method, initCmd.params, nil); err != nil {
			r.diagf("cdp step=initCmd method=%s err=%v", initCmd.method, err)
			return vault.BrowserRunResult{AuditCode: "failed"}, vault.ErrBrowserUpstream
		}
	}
	// Enable Fetch interception at browser scope ("") across all network schemes
	// so every target — including ServiceWorker script fetches (/sw.js), workers,
	// iframes, and popups — is gated before a single byte hits the proxy (BR-07).
	if err := cdp.call(ctx, "", "Fetch.enable", map[string]any{
		"patterns": []map[string]any{
			{"urlPattern": "http://*", "requestStage": "Request"},
			{"urlPattern": "http://*", "requestStage": "Response"},
			{"urlPattern": "https://*", "requestStage": "Request"},
			{"urlPattern": "https://*", "requestStage": "Response"},
			{"urlPattern": "ws://*", "requestStage": "Request"},
			{"urlPattern": "wss://*", "requestStage": "Request"},
		},
		"handleAuthRequests": true,
	}, nil); err != nil {
		r.diagf("cdp step=fetchEnable err=%v", err)
		return vault.BrowserRunResult{AuditCode: "failed"}, vault.ErrBrowserUpstream
	}

	// A service-worker registration may start a network fetch asynchronously
	// before CDP publishes its target. Refuse the page API synchronously before
	// navigation; retain browser Fetch and target gates as independent controls.
	const swDeniedBinding = "__tremelayServiceWorkerDenied"
	if err := cdp.call(ctx, sid, "Runtime.addBinding", map[string]any{"name": swDeniedBinding}, nil); err != nil {
		return vault.BrowserRunResult{AuditCode: "failed"}, vault.ErrBrowserUpstream
	}
	if err := cdp.call(ctx, sid, "Page.addScriptToEvaluateOnNewDocument", map[string]any{"source": `(() => {
		if (typeof ServiceWorkerContainer === "undefined") return;
		const report = globalThis.__tremelayServiceWorkerDenied;
		Object.defineProperty(ServiceWorkerContainer.prototype, "register", {
			value: function () {
				report("");
				return Promise.reject(new DOMException("Service workers are not permitted", "SecurityError"));
			},
			configurable: false,
			writable: false
		});
	})()`}, nil); err != nil {
		return vault.BrowserRunResult{AuditCode: "failed"}, vault.ErrBrowserUpstream
	}

	// Shared state synchronized between the CDP event processor and main state machine.
	type phase int
	const (
		phaseNavigate phase = iota
		phaseCredLock
		phaseSubmitting
		phaseRead
		phaseDone
	)

	var (
		stMu                 sync.Mutex
		curPhase             = phaseNavigate
		topFrameID           string
		boundLoaderID        string
		navReqCount          int
		submitReqCount       int
		submitReleased       bool
		submitStatus         int
		submitNetworkID      string
		submitFrameLoader    string
		submitResponseLoader string
		navSecState          string
		navTLSProtocol       string
		navConnID            int64
		readConnID           int64
		readFrameLoader      string
		readResponseLoader   string
		readSecure           bool
		readReleased         bool
		readReqCount         int
		readNetworkID        string
		readStatus           int
		readCompleted        = make(chan int, 1)
		readLoaded           = make(chan struct{}, 1)
		reqBytes             = map[string]int64{}
		abortErr             error
		abortAuditCode       string
		loadFiredCh          = make(chan struct{}, 1)
		submitRespCh         = make(chan int, 1)
		submitLoadCh         = make(chan struct{}, 1)
		abortCh              = make(chan struct{}, 1)
	)
	proxyOrigin := fmt.Sprintf("http://127.0.0.1:%d", proxyPort)
	proxyHostPort := fmt.Sprintf("127.0.0.1:%d", proxyPort)
	maxNavReqs := MaxNavRequestsDocOnly
	if tpl.AllowSameOriginSubresources {
		maxNavReqs = MaxNavRequestsSubres
	}
	maxRespBytes := r.maxSingleResp()

	triggerAbort := func(auditCode string, err error) {
		stMu.Lock()
		if abortErr == nil {
			abortErr = err
			abortAuditCode = auditCode
			select {
			case abortCh <- struct{}{}:
			default:
			}
		}
		stMu.Unlock()
	}

	getAbort := func() (string, error) {
		if cdp.overflow.Load() {
			return "upstream_error", vault.ErrBrowserUpstream
		}
		stMu.Lock()
		defer stMu.Unlock()
		return abortAuditCode, abortErr
	}

	// Background event handler processes CDP events asynchronously so Fetch
	// pauses never deadlock synchronous CDP RPC calls.
	// The event monitor must outlive invocation cancellation until network
	// custody has been closed by the invocation teardown.
	evCtx, evCancel := context.WithCancel(context.Background())
	defer evCancel()
	var evWG sync.WaitGroup
	evWG.Add(1)
	go func() {
		defer evWG.Done()
		for {
			select {
			case <-evCtx.Done():
				return
			case <-cdp.done:
				triggerAbort("upstream_error", vault.ErrBrowserUpstream)
				return
			case ev, ok := <-cdp.events:
				if !ok {
					triggerAbort("upstream_error", vault.ErrBrowserUpstream)
					return
				}
				switch ev.Method {
				case "Runtime.bindingCalled":
					var p struct {
						Name string `json:"name"`
					}
					if json.Unmarshal(ev.Params, &p) == nil && p.Name == swDeniedBinding {
						triggerAbort("denied_malformed", vault.ErrDeniedMalformed)
					}
				case "Target.targetCreated":
					var p struct {
						TargetInfo struct {
							TargetID string `json:"targetId"`
							Type     string `json:"type"`
							URL      string `json:"url"`
						} `json:"targetInfo"`
					}
					if json.Unmarshal(ev.Params, &p) == nil &&
						p.TargetInfo.TargetID != topTargetID &&
						p.TargetInfo.TargetID != topTabID &&
						p.TargetInfo.Type != "browser" &&
						!(p.TargetInfo.Type == "browser_ui" && strings.HasPrefix(p.TargetInfo.URL, "chrome://")) {
						r.diagf("cdp event=targetCreated forbidden type=%q", p.TargetInfo.Type)
						go func(tid string) {
							_ = cdp.call(evCtx, "", "Target.closeTarget", map[string]any{"targetId": tid}, nil)
						}(p.TargetInfo.TargetID)
						triggerAbort("denied_malformed", vault.ErrDeniedMalformed)
					}
				case "Target.attachedToTarget":
					var p struct {
						SessionID  string `json:"sessionId"`
						TargetInfo struct {
							TargetID string `json:"targetId"`
							Type     string `json:"type"`
							URL      string `json:"url"`
						} `json:"targetInfo"`
					}
					if json.Unmarshal(ev.Params, &p) == nil &&
						p.TargetInfo.TargetID != topTargetID &&
						!(p.TargetInfo.Type == "browser_ui" && strings.HasPrefix(p.TargetInfo.URL, "chrome://")) {
						go func(tid string) {
							_ = cdp.call(evCtx, "", "Target.closeTarget", map[string]any{"targetId": tid}, nil)
						}(p.TargetInfo.TargetID)
						triggerAbort("denied_malformed", vault.ErrDeniedMalformed)
					}
				case "Browser.downloadWillBegin", "Page.downloadWillBegin":
					triggerAbort("denied_malformed", vault.ErrDeniedMalformed)
				case "Page.windowOpen":
					r.diagf("cdp event=windowOpen")
					triggerAbort("denied_malformed", vault.ErrDeniedMalformed)
				case "Page.javascriptDialogOpening":
					go func() {
						_ = cdp.call(evCtx, sid, "Page.handleJavaScriptDialog", map[string]any{"accept": false}, nil)
					}()
					triggerAbort("denied_malformed", vault.ErrDeniedMalformed)
				case "Page.frameAttached":
					// Reject ALL foreign and same-origin iframes unconditionally (BR-03).
					triggerAbort("denied_malformed", vault.ErrDeniedMalformed)
				case "Page.frameStartedNavigating":
					var p struct {
						FrameID string `json:"frameId"`
						URL     string `json:"url"`
					}
					if json.Unmarshal(ev.Params, &p) == nil {
						stMu.Lock()
						ph := curPhase
						tf := topFrameID
						stMu.Unlock()
						if ph == phaseCredLock || (ph == phaseNavigate && tf != "" && p.FrameID == tf && p.URL != tpl.LoginURL) ||
							(ph == phaseRead && (p.FrameID != tf || p.URL != readURL)) {
							triggerAbort("denied_origin", vault.ErrDeniedOrigin)
						}
					}
				case "Page.frameNavigated":
					var p struct {
						Frame struct {
							ID       string `json:"id"`
							ParentID string `json:"parentId"`
							LoaderID string `json:"loaderId"`
							URL      string `json:"url"`
						} `json:"frame"`
					}
					if json.Unmarshal(ev.Params, &p) == nil {
						if p.Frame.ParentID != "" {
							triggerAbort("denied_malformed", vault.ErrDeniedMalformed)
							continue
						}
						stMu.Lock()
						if curPhase == phaseNavigate && p.Frame.URL == tpl.LoginURL {
							topFrameID = p.Frame.ID
							boundLoaderID = p.Frame.LoaderID
						} else if curPhase == phaseCredLock {
							stMu.Unlock()
							triggerAbort("denied_origin", vault.ErrDeniedOrigin)
							continue
						} else if curPhase == phaseSubmitting {
							if p.Frame.URL != tpl.ActionURL || p.Frame.ID != topFrameID || p.Frame.LoaderID == "" || p.Frame.LoaderID == boundLoaderID ||
								(submitFrameLoader != "" && submitFrameLoader != p.Frame.LoaderID) {
								stMu.Unlock()
								triggerAbort("denied_origin", vault.ErrDeniedOrigin)
								continue
							}
							submitFrameLoader = p.Frame.LoaderID
						}
						if curPhase == phaseRead {
							if p.Frame.URL != readURL || p.Frame.ID != topFrameID || p.Frame.LoaderID == "" ||
								(readFrameLoader != "" && p.Frame.LoaderID != readFrameLoader) {
								stMu.Unlock()
								triggerAbort("denied_origin", vault.ErrDeniedOrigin)
								continue
							}
							readFrameLoader = p.Frame.LoaderID
						}
						stMu.Unlock()
					}
				case "Page.loadEventFired":
					stMu.Lock()
					ph := curPhase
					stMu.Unlock()
					if ph == phaseNavigate {
						select {
						case loadFiredCh <- struct{}{}:
						default:
						}
					} else if ph == phaseSubmitting {
						select {
						case submitLoadCh <- struct{}{}:
						default:
						}
					} else if ph == phaseRead {
						select {
						case readLoaded <- struct{}{}:
						default:
						}
					}
				case "Network.responseReceived":
					var p struct {
						RequestID string `json:"requestId"`
						LoaderID  string `json:"loaderId"`
						Type      string `json:"type"`
						Response  struct {
							URL               string `json:"url"`
							SecurityState     string `json:"securityState"`
							ConnectionID      int64  `json:"connectionId"`
							Status            int    `json:"status"`
							FromDiskCache     bool   `json:"fromDiskCache"`
							FromServiceWorker bool   `json:"fromServiceWorker"`
							SecurityDetails   struct {
								Protocol string `json:"protocol"`
							} `json:"securityDetails"`
						} `json:"response"`
					}
					if json.Unmarshal(ev.Params, &p) == nil {
						stMu.Lock()
						if curPhase == phaseNavigate && p.Type == "Document" && p.Response.URL == tpl.LoginURL {
							navSecState = p.Response.SecurityState
							navTLSProtocol = p.Response.SecurityDetails.Protocol
							navConnID = p.Response.ConnectionID
						}
						if curPhase == phaseSubmitting && p.Type == "Document" && p.Response.URL == tpl.ActionURL && p.RequestID == submitNetworkID {
							submitResponseLoader = p.LoaderID
						}
						if curPhase == phaseRead && p.Type == "Document" && p.Response.URL == readURL && p.RequestID == readNetworkID {
							readConnID = p.Response.ConnectionID
							readResponseLoader = p.LoaderID
							readSecure = p.Response.SecurityState == "secure" && p.Response.SecurityDetails.Protocol == "TLS 1.3" &&
								p.Response.Status == http.StatusOK && !p.Response.FromDiskCache && !p.Response.FromServiceWorker
						}
						stMu.Unlock()
					}
				case "Network.dataReceived":
					// Enforce individual 1 MiB decrypted HTTP response limit (Correction #5).
					var p struct {
						RequestID         string `json:"requestId"`
						DataLength        int64  `json:"dataLength"`
						EncodedDataLength int64  `json:"encodedDataLength"`
					}
					if json.Unmarshal(ev.Params, &p) == nil {
						delta := p.DataLength
						if p.EncodedDataLength > delta {
							delta = p.EncodedDataLength
						}
						stMu.Lock()
						reqBytes[p.RequestID] += delta
						over := reqBytes[p.RequestID] > maxRespBytes
						stMu.Unlock()
						if over {
							go func() {
								_ = cdp.call(evCtx, sid, "Page.stopLoading", nil, nil)
							}()
							triggerAbort("upstream_error", vault.ErrBrowserUpstream)
						}
					}
				case "Network.loadingFinished":
					var p struct {
						RequestID string `json:"requestId"`
					}
					if json.Unmarshal(ev.Params, &p) == nil {
						stMu.Lock()
						isSubmit := submitNetworkID != "" && p.RequestID == submitNetworkID
						badNoContent := isSubmit && submitStatus == http.StatusNoContent && reqBytes[p.RequestID] != 0
						if isSubmit && !badNoContent {
							select {
							case submitRespCh <- submitStatus:
							default:
							}
						}
						if readNetworkID != "" && p.RequestID == readNetworkID {
							select {
							case readCompleted <- readStatus:
							default:
							}
						}
						stMu.Unlock()
						if badNoContent {
							triggerAbort("upstream_error", vault.ErrBrowserUpstream)
						}
					}
				case "Network.loadingFailed":
					var p struct {
						RequestID string `json:"requestId"`
						Type      string `json:"type"`
						ErrorText string `json:"errorText"`
					}
					if json.Unmarshal(ev.Params, &p) == nil {
						stMu.Lock()
						isSubmit := submitNetworkID != "" && p.RequestID == submitNetworkID
						isRead := readNetworkID != "" && p.RequestID == readNetworkID
						// HTTP 204 is bodyless; Chromium aborts the document
						// navigation rather than loading a replacement page.
						// Only the already-authorized matching POST may use
						// this exact terminal event, with no body data.
						noContent := isSubmit && submitReleased && submitStatus == http.StatusNoContent &&
							p.Type == "Document" && p.ErrorText == "net::ERR_ABORTED" && reqBytes[p.RequestID] == 0
						if noContent {
							select {
							case submitRespCh <- submitStatus:
							default:
							}
						}
						stMu.Unlock()
						if p.Type == "Document" && (strings.Contains(p.ErrorText, "ERR_CERT_") || strings.Contains(p.ErrorText, "ERR_SSL_")) {
							triggerAbort("denied_destination", vault.ErrDeniedDestination)
						} else if (isSubmit && !noContent) || isRead {
							triggerAbort("upstream_error", vault.ErrBrowserUpstream)
						}
					}
				case "Fetch.authRequired":
					var p struct {
						RequestID     string `json:"requestId"`
						AuthChallenge struct {
							Source string `json:"source"`
							Origin string `json:"origin"`
						} `json:"authChallenge"`
					}
					if json.Unmarshal(ev.Params, &p) == nil {
						go func(fetchSID, reqID, src, chalOrigin string) {
							if src == "Proxy" && (chalOrigin == proxyOrigin || chalOrigin == proxyOrigin+"/" || chalOrigin == proxyHostPort) {
								_ = cdp.call(evCtx, fetchSID, "Fetch.continueWithAuth", map[string]any{
									"requestId": reqID,
									"authChallengeResponse": map[string]any{
										"response": "ProvideCredentials",
										"username": proxy.proxyUser,
										"password": proxy.proxyPass,
									},
								}, nil)
								return
							}
							r.diagf("cdp event=authRequired refused source=%q origin=%q want=%q", src, chalOrigin, proxyOrigin)
							triggerAbort("denied_origin", vault.ErrDeniedOrigin)
							// Reject HTTP Server auth challenges and foreign proxy origins.
							_ = cdp.call(evCtx, fetchSID, "Fetch.continueWithAuth", map[string]any{
								"requestId": reqID,
								"authChallengeResponse": map[string]any{
									"response": "CancelAuth",
								},
							}, nil)
						}(ev.SessionID, p.RequestID, p.AuthChallenge.Source, p.AuthChallenge.Origin)
					}
				case "Fetch.requestPaused":
					var p struct {
						RequestID string `json:"requestId"`
						NetworkID string `json:"networkId"`
						FrameID   string `json:"frameId"`
						Request   struct {
							URL     string            `json:"url"`
							Method  string            `json:"method"`
							Headers map[string]string `json:"headers"`
						} `json:"request"`
						ResourceType        string `json:"resourceType"`
						ResponseErrorReason string `json:"responseErrorReason"`
						ResponseStatusCode  int    `json:"responseStatusCode"`
						ResponseHeaders     []struct {
							Name  string `json:"name"`
							Value string `json:"value"`
						} `json:"responseHeaders"`
					}
					if json.Unmarshal(ev.Params, &p) != nil {
						continue
					}
					fetchSID := ev.SessionID
					go func() {
						failReq := func(reason, auditCode string, cause error) {
							r.diagf("cdp fetch_fail reason=%s audit=%s method=%s res=%s", reason, auditCode, p.Request.Method, p.ResourceType)
							triggerAbort(auditCode, cause)
							_ = cdp.call(evCtx, fetchSID, "Fetch.failRequest", map[string]any{
								"requestId":   p.RequestID,
								"errorReason": reason,
							}, nil)
						}
						// Response-stage error (e.g., TLS cert failure)?
						if p.ResponseErrorReason != "" {
							stMu.Lock()
							ph := curPhase
							stMu.Unlock()
							isTLS := strings.Contains(p.ResponseErrorReason, "Cert") || strings.Contains(p.ResponseErrorReason, "SSL") ||
								(p.ResponseErrorReason == "Failed" && p.ResourceType == "Document" && ph == phaseNavigate && proxy.tunnels.Load() > 0)
							if isTLS {
								failReq(p.ResponseErrorReason, "denied_destination", vault.ErrDeniedDestination)
								return
							}
							failReq(p.ResponseErrorReason, "upstream_error", vault.ErrBrowserUpstream)
							return
						}
						// Response stage?
						if p.ResponseStatusCode > 0 {
							// 1. Zero-redirect rule: abort ALL 3xx before Chromium follows Location.
							if p.ResponseStatusCode >= 300 && p.ResponseStatusCode <= 399 {
								failReq("Aborted", "denied_redirect", vault.ErrDeniedRedirect)
								return
							}
							// 2. Individual Content-Length cap (1 MiB, Correction #5).
							for _, h := range p.ResponseHeaders {
								if strings.EqualFold(h.Name, "Content-Length") {
									if cl, err := strconv.ParseInt(strings.TrimSpace(h.Value), 10, 64); err == nil &&
										(cl > maxRespBytes || (p.ResponseStatusCode == http.StatusNoContent && cl > 0)) {
										failReq("BlockedByClient", "upstream_error", vault.ErrBrowserUpstream)
										return
									}
								}
							}
							stMu.Lock()
							ph := curPhase
							if ph == phaseSubmitting && p.ResourceType == "Document" && p.Request.Method == http.MethodPost && p.Request.URL == tpl.ActionURL {
								if p.NetworkID == "" {
									stMu.Unlock()
									failReq("BlockedByClient", "upstream_error", vault.ErrBrowserUpstream)
									return
								}
								submitNetworkID = p.NetworkID
								submitStatus = p.ResponseStatusCode
							}
							if ph == phaseRead && p.ResourceType == "Document" && p.Request.Method == http.MethodGet && p.Request.URL == readURL {
								if !readReleased || p.NetworkID == "" || p.NetworkID != readNetworkID || p.ResponseStatusCode != http.StatusOK {
									stMu.Unlock()
									failReq("BlockedByClient", "upstream_error", vault.ErrBrowserUpstream)
									return
								}
								readStatus = p.ResponseStatusCode
							}
							stMu.Unlock()
							_ = cdp.call(evCtx, fetchSID, "Fetch.continueResponse", map[string]any{"requestId": p.RequestID}, nil)
							return
						}

						// Request stage: enforce strict scheme, origin, phase, and pre-wire revalidation!
						reqURL, uerr := url.Parse(p.Request.URL)
						if uerr != nil || reqURL.Scheme != "https" {
							failReq("BlockedByClient", "denied_origin", vault.ErrDeniedOrigin)
							return
						}
						reqOrigin := canonicalURLOrigin(reqURL)
						if reqOrigin != origin {
							failReq("BlockedByClient", "denied_origin", vault.ErrDeniedOrigin)
							return
						}

						stMu.Lock()
						ph := curPhase
						tf := topFrameID
						switch ph {
						case phaseNavigate:
							if tf != "" && p.FrameID != tf {
								stMu.Unlock()
								failReq("BlockedByClient", "denied_malformed", vault.ErrDeniedMalformed)
								return
							}
							// Block browser-initiated /favicon.ico without aborting initial page load.
							if p.Request.Method == http.MethodGet && p.Request.URL == origin+"/favicon.ico" &&
								(p.ResourceType == "Other" || p.ResourceType == "Image") {
								stMu.Unlock()
								_ = cdp.call(evCtx, fetchSID, "Fetch.failRequest", map[string]any{
									"requestId":   p.RequestID,
									"errorReason": "BlockedByClient",
								}, nil)
								return
							}
							navReqCount++
							if navReqCount > maxNavReqs {
								stMu.Unlock()
								failReq("BlockedByClient", "upstream_error", vault.ErrBrowserUpstream)
								return
							}
							allow := false
							if p.ResourceType == "Document" && p.Request.Method == http.MethodGet && p.Request.URL == tpl.LoginURL {
								allow = true
							} else if tpl.AllowSameOriginSubresources && p.Request.Method == http.MethodGet &&
								(p.ResourceType == "Stylesheet" || p.ResourceType == "Script") {
								allow = true
							}
							stMu.Unlock()
							if !allow {
								failReq("BlockedByClient", "denied_origin", vault.ErrDeniedOrigin)
								return
							}
							_ = cdp.call(evCtx, fetchSID, "Fetch.continueRequest", map[string]any{"requestId": p.RequestID}, nil)
							return

						case phaseCredLock:
							// Block browser-initiated /favicon.ico without aborting validation/fill.
							if p.Request.Method == http.MethodGet && p.Request.URL == origin+"/favicon.ico" &&
								(p.ResourceType == "Other" || p.ResourceType == "Image") {
								stMu.Unlock()
								_ = cdp.call(evCtx, fetchSID, "Fetch.failRequest", map[string]any{
									"requestId":   p.RequestID,
									"errorReason": "BlockedByClient",
								}, nil)
								return
							}
							// During validation/fill before submit, ZERO outbound requests permitted.
							stMu.Unlock()
							failReq("BlockedByClient", "denied_origin", vault.ErrDeniedOrigin)
							return

						case phaseSubmitting:
							// Block browser-initiated /favicon.ico without aborting post-submit load.
							if p.Request.Method == http.MethodGet && p.Request.URL == origin+"/favicon.ico" &&
								(p.ResourceType == "Other" || p.ResourceType == "Image") {
								stMu.Unlock()
								_ = cdp.call(evCtx, fetchSID, "Fetch.failRequest", map[string]any{
									"requestId":   p.RequestID,
									"errorReason": "BlockedByClient",
								}, nil)
								return
							}
							if p.FrameID != tf || p.ResourceType != "Document" ||
								p.Request.Method != http.MethodPost || p.Request.URL != tpl.ActionURL {
								stMu.Unlock()
								r.diagf("cdp submit_reject method=%s res=%s", p.Request.Method, p.ResourceType)
								failReq("BlockedByClient", "denied_origin", vault.ErrDeniedOrigin)
								return
							}
							// Require application/x-www-form-urlencoded Content-Type.
							ctOK := false
							for k, v := range p.Request.Headers {
								if strings.EqualFold(k, "Content-Type") && strings.HasPrefix(strings.ToLower(strings.TrimSpace(v)), vault.BrowserLoginEnctypeForm) {
									ctOK = true
									break
								}
							}
							if !ctOK {
								stMu.Unlock()
								failReq("BlockedByClient", "denied_malformed", vault.ErrDeniedMalformed)
								return
							}
							submitReqCount++
							if submitReqCount > 1 {
								stMu.Unlock()
								failReq("BlockedByClient", "denied_malformed", vault.ErrDeniedMalformed)
								return
							}
							stMu.Unlock()

							if readURL != "" && !proxy.workflowBound() {
								r.diagf("workflow POST gate sealed=%t active=%t tunnels=%d denied=%d", proxy.workflowSealed.Load(), proxy.workflowActive.Load(), proxy.tunnels.Load(), proxy.denied.Load())
								failReq("BlockedByClient", "denied_destination", vault.ErrDeniedDestination)
								return
							}
							// Test seam to induce mid-flight revocation right before POST release.
							if r.TestBeforeSubmitHook != nil {
								r.TestBeforeSubmitHook()
							}
							// Correction #3: Revalidate grant, template, credGen, witness & token
							// authority BEFORE releasing the credential-bearing POST onto the wire!
							if revalidate != nil {
								if rerr := revalidate(); rerr != nil {
									failReq("BlockedByClient", auditCodeFromErr(rerr), rerr)
									return
								}
							}
							if readURL != "" && !proxy.workflowBound() {
								failReq("BlockedByClient", "denied_destination", vault.ErrDeniedDestination)
								return
							}
							stMu.Lock()
							submitReleased = true
							stMu.Unlock()
							_ = cdp.call(evCtx, fetchSID, "Fetch.continueRequest", map[string]any{"requestId": p.RequestID}, nil)
							return

						case phaseRead:
							if p.Request.Method == http.MethodGet && p.Request.URL == origin+"/favicon.ico" &&
								(p.ResourceType == "Other" || p.ResourceType == "Image") {
								stMu.Unlock()
								_ = cdp.call(evCtx, fetchSID, "Fetch.failRequest", map[string]any{"requestId": p.RequestID, "errorReason": "BlockedByClient"}, nil)
								return
							}
							readReqCount++
							allowed := p.FrameID == tf && p.ResourceType == "Document" && p.Request.Method == http.MethodGet && p.Request.URL == readURL && readReqCount == 1 && p.NetworkID != ""
							if allowed {
								readNetworkID = p.NetworkID
							}
							stMu.Unlock()
							if !allowed || !proxy.workflowBound() {
								failReq("BlockedByClient", "denied_destination", vault.ErrDeniedDestination)
								return
							}
							if r.TestBeforeReadHook != nil {
								r.TestBeforeReadHook()
							}
							if revalidate != nil {
								if err := revalidate(); err != nil {
									failReq("BlockedByClient", auditCodeFromErr(err), err)
									return
								}
							}
							if !proxy.workflowBound() {
								failReq("BlockedByClient", "denied_destination", vault.ErrDeniedDestination)
								return
							}
							stMu.Lock()
							readReleased = true
							stMu.Unlock()
							if err := cdp.call(evCtx, fetchSID, "Fetch.continueRequest", map[string]any{"requestId": p.RequestID}, nil); err != nil {
								triggerAbort("upstream_error", vault.ErrBrowserUpstream)
							}
							return
						default:
							// Block late browser-initiated /favicon.ico during teardown without aborting.
							if p.Request.Method == http.MethodGet && p.Request.URL == origin+"/favicon.ico" &&
								(p.ResourceType == "Other" || p.ResourceType == "Image") {
								stMu.Unlock()
								_ = cdp.call(evCtx, fetchSID, "Fetch.failRequest", map[string]any{
									"requestId":   p.RequestID,
									"errorReason": "BlockedByClient",
								}, nil)
								return
							}
							stMu.Unlock()
							failReq("BlockedByClient", "denied_origin", vault.ErrDeniedOrigin)
							return
						}
					}()
				}
			}
		}
	}()
	defer func() {
		proxy.close()
		evCancel()
		evWG.Wait()
	}()

	// Stage 3: Constrained Navigation within navTimeout (10s).
	navCtx, navCancel := context.WithTimeout(ctx, r.navTimeout())
	defer navCancel()
	var navResp struct {
		FrameID   string `json:"frameId"`
		LoaderID  string `json:"loaderId"`
		ErrorText string `json:"errorText"`
	}
	if err := cdp.call(navCtx, sid, "Page.navigate", map[string]any{"url": tpl.LoginURL}, &navResp); err != nil {
		if code, aerr := getAbort(); aerr != nil {
			return vault.BrowserRunResult{AuditCode: code}, aerr
		}
		return vault.BrowserRunResult{AuditCode: "upstream_error"}, vault.ErrBrowserUpstream
	}
	if navResp.ErrorText != "" {
		if code, aerr := getAbort(); aerr != nil {
			return vault.BrowserRunResult{AuditCode: code}, aerr
		}
		if strings.Contains(navResp.ErrorText, "ERR_CERT_") || strings.Contains(navResp.ErrorText, "ERR_SSL_") {
			return vault.BrowserRunResult{AuditCode: "denied_destination"}, vault.ErrDeniedDestination
		}
		return vault.BrowserRunResult{AuditCode: "upstream_error"}, vault.ErrBrowserUpstream
	}
	stMu.Lock()
	if topFrameID == "" {
		topFrameID = navResp.FrameID
	}
	if boundLoaderID == "" {
		boundLoaderID = navResp.LoaderID
	}
	stMu.Unlock()

	select {
	case <-loadFiredCh:
	case <-abortCh:
		code, aerr := getAbort()
		return vault.BrowserRunResult{AuditCode: code}, aerr
	case <-navCtx.Done():
		return vault.BrowserRunResult{AuditCode: "upstream_error"}, vault.ErrBrowserUpstream
	}

	if code, aerr := getAbort(); aerr != nil {
		return vault.BrowserRunResult{AuditCode: code}, aerr
	}

	// Verify TLS security state & optional SPKI certificate pin BEFORE CREDENTIAL_LOCK (Correction #5).
	stMu.Lock()
	secState := navSecState
	protocol := navTLSProtocol
	connID := navConnID
	curTopFrame := topFrameID
	curLoader := boundLoaderID
	stMu.Unlock()
	if secState != "secure" || curTopFrame == "" || curLoader == "" {
		r.diagf("cdp step=secState state=%q frame=%v loader=%v", secState, curTopFrame != "", curLoader != "")
		return vault.BrowserRunResult{AuditCode: "denied_destination"}, vault.ErrDeniedDestination
	}
	if tpl.TLSPinSHA256 != "" {
		if err := verifyCDPOriginTLSPin(ctx, cdp, sid, origin, tpl.TLSPinSHA256); err != nil {
			r.diagf("cdp step=tlsPin err=%v", err)
			return vault.BrowserRunResult{AuditCode: "denied_destination"}, vault.ErrDeniedDestination
		}
	}

	if readURL != "" {
		if protocol != "TLS 1.3" || connID == 0 || !proxy.sealWorkflowTunnel() {
			r.diagf("workflow seal refused: protocol=%q conn=%d tunnels=%d", protocol, connID, proxy.tunnels.Load())
			return vault.BrowserRunResult{AuditCode: "denied_destination"}, vault.ErrDeniedDestination
		}
	}
	// Stage 4: Enter CREDENTIAL_LOCK (blocks ALL subresources/third-party requests).
	// Stop and wipe pre-credential startup stderr buffer before credential stage.
	diagStderr.StopAndWipe()
	stMu.Lock()
	curPhase = phaseCredLock
	stMu.Unlock()

	// Create dedicated isolated execution world so page JS cannot poison prototypes.
	var worldResp struct {
		ExecutionContextID int `json:"executionContextId"`
	}
	if err := cdp.call(ctx, sid, "Page.createIsolatedWorld", map[string]any{
		"frameId":             curTopFrame,
		"worldName":           "tremelay_bind",
		"grantUniveralAccess": false,
	}, &worldResp); err != nil || worldResp.ExecutionContextID == 0 {
		return vault.BrowserRunResult{AuditCode: "failed"}, vault.ErrBrowserUpstream
	}
	worldID := worldResp.ExecutionContextID

	// Validate DOM, form, fields, frames, <base>, 5-point overlay hit-test, and install
	// MutationObserver + capture-phase focus lock + other-input length snapshot (Correction #3).
	validateJS := buildValidateAndPinJS(tpl)
	var valEval struct {
		Result struct {
			Value string `json:"value"`
		} `json:"result"`
		ExceptionDetails any `json:"exceptionDetails"`
	}
	if err := cdp.call(ctx, sid, "Runtime.evaluate", map[string]any{
		"contextId":     worldID,
		"expression":    validateJS,
		"returnByValue": true,
	}, &valEval); err != nil || valEval.ExceptionDetails != nil {
		return vault.BrowserRunResult{AuditCode: "denied_malformed"}, vault.ErrDeniedMalformed
	}
	var valRes struct {
		OK          bool   `json:"ok"`
		Reason      string `json:"reason"`
		HasUsername bool   `json:"has_username"`
	}
	if err := json.Unmarshal([]byte(valEval.Result.Value), &valRes); err != nil || !valRes.OK {
		r.diagf("cdp step=validate reason=%q err=%v", valRes.Reason, err)
		return vault.BrowserRunResult{AuditCode: "denied_malformed"}, vault.ErrDeniedMalformed
	}

	// Confirm navigation identity unchanged before credential injection.
	if code, aerr := getAbort(); aerr != nil {
		return vault.BrowserRunResult{AuditCode: code}, aerr
	}

	// Stage 5: First authority revalidation before touching password bytes.
	if revalidate != nil {
		if rerr := revalidate(); rerr != nil {
			return vault.BrowserRunResult{AuditCode: auditCodeFromErr(rerr)}, rerr
		}
	}

	// Fill optional non-secret username first (with focus lock).
	if tpl.Username != "" {
		if err := focusPinnedElement(ctx, cdp, sid, worldID, "userEl"); err != nil {
			r.diagf("cdp step=focus_user err=%v", err)
			return vault.BrowserRunResult{AuditCode: "denied_malformed"}, vault.ErrDeniedMalformed
		}
		if err := cdp.call(ctx, sid, "Input.insertText", map[string]any{"text": tpl.Username}, nil); err != nil {
			r.diagf("cdp step=insert_user err=%v", err)
			return vault.BrowserRunResult{AuditCode: "failed"}, vault.ErrBrowserUpstream
		}
		if err := checkPostFillIntegrity(ctx, cdp, sid, worldID, "userEl", len(tpl.Username)); err != nil {
			r.diagf("cdp step=postfill_user err=%v", err)
			return vault.BrowserRunResult{AuditCode: "denied_malformed"}, vault.ErrDeniedMalformed
		}
	}

	// Focus bound password input with atomic focus-lock + MutationObserver check.
	if err := focusPinnedElement(ctx, cdp, sid, worldID, "passEl"); err != nil {
		r.diagf("cdp step=focus_pass err=%v", err)
		return vault.BrowserRunResult{AuditCode: "denied_malformed"}, vault.ErrDeniedMalformed
	}

	// Inject password via Input.insertText using a wipeable buffer (never Runtime.evaluate).
	if err := cdp.callInsertSecret(ctx, sid, req.Password); err != nil {
		r.diagf("cdp step=insert_pass err=%v", err)
		return vault.BrowserRunResult{AuditCode: "failed"}, vault.ErrBrowserUpstream
	}

	// Correction #3: Immediate post-fill focus & DOM-mutation race check BEFORE submit.
	// Verifies zero focus escapes, activeElement still passEl, MutationObserver clean,
	// passEl.value.length > 0 (length only, never reading value), and zero other inputs modified.
	if err := checkPostFillIntegrity(ctx, cdp, sid, worldID, "passEl", 1); err != nil {
		r.diagf("cdp step=postfill_pass err=%v", err)
		return vault.BrowserRunResult{AuditCode: "denied_malformed"}, vault.ErrDeniedMalformed
	}

	// Pre-submit abort, revalidation & reference-bound requestSubmit.
	if code, aerr := getAbort(); aerr != nil {
		return vault.BrowserRunResult{AuditCode: code}, aerr
	}
	stMu.Lock()
	if boundLoaderID != curLoader {
		stMu.Unlock()
		return vault.BrowserRunResult{AuditCode: "denied_origin"}, vault.ErrDeniedOrigin
	}
	curPhase = phaseSubmitting
	stMu.Unlock()

	subCtx, subCancel := context.WithTimeout(ctx, r.submitTimeout())
	defer subCancel()

	submitJS := buildPreSubmitAndSubmitJS(tpl)
	var subEval struct {
		Result struct {
			Value string `json:"value"`
		} `json:"result"`
		ExceptionDetails any `json:"exceptionDetails"`
	}
	if err := cdp.call(subCtx, sid, "Runtime.evaluate", map[string]any{
		"contextId":     worldID,
		"expression":    submitJS,
		"returnByValue": true,
	}, &subEval); err != nil || subEval.ExceptionDetails != nil {
		return vault.BrowserRunResult{AuditCode: "denied_malformed"}, vault.ErrDeniedMalformed
	}
	var subRes struct {
		OK     bool   `json:"ok"`
		Reason string `json:"reason"`
	}
	if err := json.Unmarshal([]byte(subEval.Result.Value), &subRes); err != nil || !subRes.OK {
		r.diagf("cdp step=submit reason=%q err=%v", subRes.Reason, err)
		return vault.BrowserRunResult{AuditCode: "denied_malformed"}, vault.ErrDeniedMalformed
	}

	// Wait for the single permitted POST response body to finish, even without a
	// success marker (zero implicit retry on timeout/crash!).
	var status int
	select {
	case status = <-submitRespCh:
	case <-abortCh:
		code, aerr := getAbort()
		return vault.BrowserRunResult{AuditCode: code}, aerr
	case <-subCtx.Done():
		return vault.BrowserRunResult{AuditCode: "upstream_error"}, vault.ErrBrowserUpstream
	}

	// A 204 has no replacement document, so a required success marker
	// cannot be satisfied by the original login page.
	if tpl.SuccessElementID != "" && status != http.StatusNoContent {
		select {
		case <-submitLoadCh:
		case <-abortCh:
			code, aerr := getAbort()
			return vault.BrowserRunResult{AuditCode: code}, aerr
		case <-subCtx.Done():
			return vault.BrowserRunResult{AuditCode: "upstream_error"}, vault.ErrBrowserUpstream
		}
	}

	if code, aerr := getAbort(); aerr != nil {
		return vault.BrowserRunResult{AuditCode: code}, aerr
	}

	stMu.Lock()
	curPhase = phaseDone
	released := submitReleased
	postLoader := submitFrameLoader
	postResponseLoader := submitResponseLoader
	if status == 0 {
		status = submitStatus
	}
	stMu.Unlock()
	if !released || status < 200 || status > 599 || (status >= 300 && status <= 399) {
		return vault.BrowserRunResult{AuditCode: "upstream_error"}, vault.ErrBrowserUpstream
	}

	outcome := vault.BrowserOutcomeRejected
	for _, want := range tpl.SuccessStatus {
		if status == want {
			outcome = vault.BrowserOutcomeSubmitted
			break
		}
	}
	if outcome == vault.BrowserOutcomeSubmitted && tpl.SuccessElementID != "" {
		if status == http.StatusNoContent || postLoader == "" || postLoader == curLoader || postLoader != postResponseLoader || !workflowFrameMatches(subCtx, cdp, sid, curTopFrame, postLoader, tpl.ActionURL) {
			outcome = vault.BrowserOutcomeRejected
		} else {
			okMarker, err := verifySuccessElement(subCtx, cdp, sid, curTopFrame, tpl.SuccessElementID)
			if err != nil || !okMarker || !workflowFrameMatches(subCtx, cdp, sid, curTopFrame, postLoader, tpl.ActionURL) {
				outcome = vault.BrowserOutcomeRejected
			}
		}
	}
	if code, aerr := getAbort(); aerr != nil {
		return vault.BrowserRunResult{AuditCode: code}, aerr
	}
	if readURL != "" {
		if outcome != vault.BrowserOutcomeSubmitted || !proxy.workflowBound() {
			return vault.BrowserRunResult{AuditCode: "denied_destination"}, vault.ErrDeniedDestination
		}
		stMu.Lock()
		curPhase = phaseRead
		stMu.Unlock()
		readCtx, readCancel := context.WithTimeout(ctx, r.navTimeout())
		defer readCancel()
		var readNav struct {
			FrameID   string `json:"frameId"`
			LoaderID  string `json:"loaderId"`
			ErrorText string `json:"errorText"`
		}
		if err := cdp.call(readCtx, sid, "Page.navigate", map[string]any{"url": readURL}, &readNav); err != nil || readNav.ErrorText != "" ||
			readNav.FrameID != curTopFrame || readNav.LoaderID == "" || readNav.LoaderID == curLoader {
			return vault.BrowserRunResult{AuditCode: "upstream_error"}, vault.ErrBrowserUpstream
		}
		select {
		case status := <-readCompleted:
			if status != http.StatusOK {
				return vault.BrowserRunResult{AuditCode: "upstream_error"}, vault.ErrBrowserUpstream
			}
		case <-abortCh:
			code, err := getAbort()
			return vault.BrowserRunResult{AuditCode: code}, err
		case <-readCtx.Done():
			return vault.BrowserRunResult{AuditCode: "upstream_error"}, vault.ErrBrowserUpstream
		}
		select {
		case <-readLoaded:
		case <-abortCh:
			code, err := getAbort()
			return vault.BrowserRunResult{AuditCode: code}, err
		case <-readCtx.Done():
			return vault.BrowserRunResult{AuditCode: "upstream_error"}, vault.ErrBrowserUpstream
		}
		stMu.Lock()
		validRead := readReleased && readReqCount == 1 && readSecure && readConnID == connID &&
			readFrameLoader == readNav.LoaderID && readResponseLoader == readNav.LoaderID
		stMu.Unlock()
		// Connection IDs are post-wire corroboration only; pre-wire authority
		// already required the sealed, sole accepted TLS1.3 CONNECT tunnel.
		if !validRead || !proxy.workflowBound() {
			return vault.BrowserRunResult{AuditCode: "upstream_error"}, vault.ErrBrowserUpstream
		}
		if code, aerr := getAbort(); aerr != nil {
			return vault.BrowserRunResult{AuditCode: code}, aerr
		}
		if revalidate != nil {
			if err := revalidate(); err != nil {
				return vault.BrowserRunResult{AuditCode: auditCodeFromErr(err)}, err
			}
		}
		fields, err := extractWorkflowFields(readCtx, cdp, sid, readNav.FrameID, readNav.LoaderID, *req.Workflow, r.TestBeforeProjectionConfirm)
		if err != nil {
			return vault.BrowserRunResult{AuditCode: "denied_malformed"}, vault.ErrDeniedMalformed
		}
		if revalidate != nil {
			if err := revalidate(); err != nil {
				return vault.BrowserRunResult{AuditCode: auditCodeFromErr(err)}, err
			}
		}
		if code, aerr := getAbort(); aerr != nil {
			return vault.BrowserRunResult{AuditCode: code}, aerr
		}
		stMu.Lock()
		curPhase = phaseDone
		stMu.Unlock()
		return vault.BrowserRunResult{Outcome: vault.BrowserOutcomeSubmitted, StatusCode: http.StatusOK, ReadFields: fields}, nil
	}
	return vault.BrowserRunResult{
		Outcome:    outcome,
		StatusCode: status,
	}, nil
}

func verifyCDPOriginTLSPin(ctx context.Context, cdp *cdpPipeClient, sid, origin, wantPinHex string) error {
	var certResp struct {
		TableNames []string `json:"tableNames"`
	}
	if err := cdp.call(ctx, sid, "Network.getCertificate", map[string]any{"origin": origin}, &certResp); err != nil {
		return err
	}
	if len(certResp.TableNames) == 0 {
		return errors.New("missing tls certificate")
	}
	der, err := base64.StdEncoding.DecodeString(certResp.TableNames[0])
	if err != nil {
		return err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return err
	}
	sum := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	gotHex := hex.EncodeToString(sum[:])
	if len(gotHex) != len(wantPinHex) || subtle.ConstantTimeCompare([]byte(gotHex), []byte(wantPinHex)) != 1 {
		return errors.New("tls spki pin mismatch")
	}
	return nil
}

func focusPinnedElement(ctx context.Context, cdp *cdpPipeClient, sid string, worldID int, slot string) error {
	// Resolve pinned element to RemoteObjectId inside isolated world, arm focus lock,
	// call DOM.focus, and verify document.activeElement === pinned[slot] with zero mutations.
	var prepResp struct {
		Result struct {
			ObjectID string `json:"objectId"`
		} `json:"result"`
		ExceptionDetails any `json:"exceptionDetails"`
	}
	expr := fmt.Sprintf(`(() => {
		const st = globalThis.__tremelayPin;
		if (!st || st.dirty || !st.%s || !st.%s.isConnected) throw new Error("stale");
		st.expectFocus = null;
		st.focusTarget = st.%s;
		st.focusEscaped = false;
		st.expectLenTarget = st.%s;
		st.otherLengths = st.snapshotOtherLengths(st.%s);
		return st.%s;
	})()`, slot, slot, slot, slot, slot, slot)
	if err := cdp.call(ctx, sid, "Runtime.evaluate", map[string]any{
		"contextId":     worldID,
		"expression":    expr,
		"returnByValue": false,
	}, &prepResp); err != nil || prepResp.ExceptionDetails != nil || prepResp.Result.ObjectID == "" {
		return errors.New("focus prepare failed")
	}
	if err := cdp.call(ctx, sid, "DOM.focus", map[string]any{"objectId": prepResp.Result.ObjectID}, nil); err != nil {
		return err
	}
	var chkResp struct {
		Result struct {
			Value bool `json:"value"`
		} `json:"result"`
		ExceptionDetails any `json:"exceptionDetails"`
	}
	chkExpr := fmt.Sprintf(`(() => {
		const st = globalThis.__tremelayPin;
		if (!st || st.dirty || st.focusEscaped || document.activeElement !== st.%s || st.%s.form !== st.form) {
			return false;
		}
		const el = st.%s;
		st.expectFocus = el;
		// Replace any prefilled input value without reading it or injecting
		// credential bytes into script. The isolated-world native setter also
		// supports email inputs, unlike setSelectionRange.
		Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value").set.call(el, "");
		return !st.dirty && !st.focusEscaped && el.isConnected && el.form === st.form &&
			document.activeElement === el && el.value.length === 0 &&
			st.visibleAndTopmost(el) && st.verifyOtherLengths(el);
	})()`, slot, slot, slot)
	if err := cdp.call(ctx, sid, "Runtime.evaluate", map[string]any{
		"contextId":     worldID,
		"expression":    chkExpr,
		"returnByValue": true,
	}, &chkResp); err != nil || chkResp.ExceptionDetails != nil || !chkResp.Result.Value {
		return errors.New("focus verification failed")
	}
	return nil
}

func checkPostFillIntegrity(ctx context.Context, cdp *cdpPipeClient, sid string, worldID int, slot string, minLen int) error {
	var chkResp struct {
		Result struct {
			Value bool `json:"value"`
		} `json:"result"`
		ExceptionDetails any `json:"exceptionDetails"`
	}
	chkExpr := fmt.Sprintf(`(() => {
		const st = globalThis.__tremelayPin;
		if (!st || st.dirty || st.focusEscaped) return false;
		const el = st.%s;
		if (!el || !el.isConnected || el.form !== st.form) return false;
		if (document.activeElement !== el) return false;
		if (el.value.length < %d) return false;
		return st.verifyOtherLengths(el);
	})()`, slot, minLen)
	if err := cdp.call(ctx, sid, "Runtime.evaluate", map[string]any{
		"contextId":     worldID,
		"expression":    chkExpr,
		"returnByValue": true,
	}, &chkResp); err != nil || chkResp.ExceptionDetails != nil || !chkResp.Result.Value {
		return errors.New("post-fill race/mutation check failed")
	}
	return nil
}

func verifySuccessElement(ctx context.Context, cdp *cdpPipeClient, sid, frameID, elemID string) (bool, error) {
	var worldResp struct {
		ExecutionContextID int `json:"executionContextId"`
	}
	if err := cdp.call(ctx, sid, "Page.createIsolatedWorld", map[string]any{
		"frameId":             frameID,
		"worldName":           "tremelay_verify",
		"grantUniveralAccess": false,
	}, &worldResp); err != nil || worldResp.ExecutionContextID == 0 {
		return false, err
	}
	idJSON, _ := json.Marshal(elemID)
	var evalResp struct {
		Result struct {
			Value bool `json:"value"`
		} `json:"result"`
		ExceptionDetails any `json:"exceptionDetails"`
	}
	if err := cdp.call(ctx, sid, "Runtime.evaluate", map[string]any{
		"contextId":     worldResp.ExecutionContextID,
		"expression":    fmt.Sprintf(`Boolean(document.getElementById(%s))`, string(idJSON)),
		"returnByValue": true,
	}, &evalResp); err != nil || evalResp.ExceptionDetails != nil {
		return false, errors.New("success marker check failed")
	}
	return evalResp.Result.Value, nil
}

func buildValidateAndPinJS(tpl vault.BrowserLoginTemplate) string {
	cfgJSON, _ := json.Marshal(struct {
		LoginURL   string `json:"login_url"`
		ActionURL  string `json:"action_url"`
		FormID     string `json:"form_id"`
		FormName   string `json:"form_name"`
		HasUser    bool   `json:"has_user"`
		UserID     string `json:"user_id"`
		UserName   string `json:"user_name"`
		PassID     string `json:"pass_id"`
		PassName   string `json:"pass_name"`
		SubmitID   string `json:"submit_id"`
		SubmitName string `json:"submit_name"`
	}{
		LoginURL:   tpl.LoginURL,
		ActionURL:  tpl.ActionURL,
		FormID:     tpl.FormID,
		FormName:   tpl.FormName,
		HasUser:    tpl.Username != "",
		UserID:     tpl.UsernameFieldID,
		UserName:   tpl.UsernameFieldName,
		PassID:     tpl.PasswordFieldID,
		PassName:   tpl.PasswordFieldName,
		SubmitID:   tpl.SubmitControlID,
		SubmitName: tpl.SubmitControlName,
	})

	return fmt.Sprintf(`(() => {
		const cfg = %s;
		const fail = (reason) => JSON.stringify({ok: false, reason});
		if (window.top !== window || window.frameElement !== null) return fail("in_frame");
		if (document.baseURI !== cfg.login_url || window.location.href !== cfg.login_url) return fail("url_mismatch");
		if (document.querySelectorAll('iframe, frame, object, embed, portal, base').length !== 0) return fail("forbidden_elements");

		const matchAttr = (el, wantId, wantName) => {
			if (wantId && el.getAttribute('id') !== wantId) return false;
			if (wantName && el.getAttribute('name') !== wantName) return false;
			return true;
		};
		const forms = Array.from(document.querySelectorAll('form')).filter(f => matchAttr(f, cfg.form_id, cfg.form_name));
		if (forms.length !== 1) return fail("form_count");
		const form = forms[0];
		const method = (form.getAttribute('method') || 'GET').toUpperCase();
		if (method !== 'POST') return fail("form_method");
		const rawAction = form.getAttribute('action');
		const resolvedAction = new URL(rawAction ? rawAction : '', document.baseURI).href;
		if (resolvedAction !== cfg.action_url) return fail("form_action");
		const enctype = (form.getAttribute('enctype') || 'application/x-www-form-urlencoded').toLowerCase();
		if (enctype !== 'application/x-www-form-urlencoded') return fail("form_enctype");
		const target = (form.getAttribute('target') || '').trim();
		if (target !== '' && target !== '_self') return fail("form_target");

		const passMatches = Array.from(document.querySelectorAll('input')).filter(el => matchAttr(el, cfg.pass_id, cfg.pass_name));
		if (passMatches.length !== 1) return fail("pass_count");
		const passEl = passMatches[0];
		if (passEl.tagName !== 'INPUT' || (passEl.getAttribute('type') || '').toLowerCase() !== 'password') return fail("pass_type");
		if (passEl.form !== form || passEl.disabled || passEl.readOnly || !passEl.isConnected) return fail("pass_state");

		let userEl = null;
		if (cfg.has_user) {
			const userMatches = Array.from(document.querySelectorAll('input')).filter(el => matchAttr(el, cfg.user_id, cfg.user_name));
			if (userMatches.length !== 1) return fail("user_count");
			userEl = userMatches[0];
			const ut = (userEl.getAttribute('type') || 'text').toLowerCase();
			if (ut !== 'text' && ut !== 'email') return fail("user_type");
			if (userEl === passEl || userEl.form !== form || userEl.disabled || userEl.readOnly || !userEl.isConnected) return fail("user_state");
		}

		const submitMatches = Array.from(document.querySelectorAll('button, input')).filter(el => matchAttr(el, cfg.submit_id, cfg.submit_name));
		if (submitMatches.length !== 1) return fail("submit_count");
		const submitEl = submitMatches[0];
		const stTag = submitEl.tagName;
		const stType = (submitEl.getAttribute('type') || (stTag === 'BUTTON' ? 'submit' : '')).toLowerCase();
		if (stType !== 'submit' || submitEl.form !== form || submitEl.disabled || !submitEl.isConnected) return fail("submit_state");
		const fa = submitEl.getAttribute('formaction');
		if (fa && new URL(fa, document.baseURI).href !== cfg.action_url) return fail("submit_formaction");
		const fm = submitEl.getAttribute('formmethod');
		if (fm && fm.toUpperCase() !== 'POST') return fail("submit_formmethod");
		const fe = submitEl.getAttribute('formenctype');
		if (fe && fe.toLowerCase() !== 'application/x-www-form-urlencoded') return fail("submit_formenctype");
		const ft = (submitEl.getAttribute('formtarget') || '').trim();
		if (ft !== '' && ft !== '_self') return fail("submit_formtarget");

		const visibleAndTopmost = (el) => {
			const cs = getComputedStyle(el);
			if (!cs || cs.display === 'none' || cs.visibility !== 'visible' || parseFloat(cs.opacity) <= 0) return false;
			const r = el.getBoundingClientRect();
			if (r.width < 4 || r.height < 4) return false;
			if (r.right <= 0 || r.bottom <= 0 || r.left >= window.innerWidth || r.top >= window.innerHeight) return false;
			const dx = Math.min(4, r.width / 4);
			const dy = Math.min(4, r.height / 4);
			const pts = [
				[r.left + r.width / 2, r.top + r.height / 2],
				[r.left + dx, r.top + dy],
				[r.right - dx, r.top + dy],
				[r.left + dx, r.bottom - dy],
				[r.right - dx, r.bottom - dy],
			];
			for (const [x, y] of pts) {
				const hit = document.elementFromPoint(x, y);
				if (!hit || (hit !== el && !el.contains(hit))) return false;
			}
			return true;
		};
		if (!visibleAndTopmost(passEl)) return fail("pass_overlay");
		if (userEl && !visibleAndTopmost(userEl)) return fail("user_overlay");
		if (!visibleAndTopmost(submitEl)) return fail("submit_overlay");

		const snapshotOtherLengths = (active) => {
			const m = new Map();
			for (const el of document.querySelectorAll('input, textarea')) {
				if (el !== active) m.set(el, el.value.length);
			}
			return m;
		};
		const st = {
			form, userEl, passEl, submitEl,
			dirty: false,
			expectFocus: null,
			focusTarget: null,
			focusEscaped: false,
			otherLengths: null,
			visibleAndTopmost,
			snapshotOtherLengths,
			verifyOtherLengths(active) {
				if (!this.otherLengths) return false;
				const cur = document.querySelectorAll('input, textarea');
				if (cur.length - 1 !== this.otherLengths.size) return false;
				for (const el of cur) {
					if (el === active) continue;
					if (!this.otherLengths.has(el) || this.otherLengths.get(el) !== el.value.length) return false;
				}
				return true;
			},
		};
		const obs = new MutationObserver((records) => {
			if (records && records.length > 0) st.dirty = true;
		});
		obs.observe(document, {childList: true, subtree: true, attributes: true});
		const onFocusIn = (ev) => {
			if (st.focusTarget && ev.target !== st.focusTarget) {
				st.focusEscaped = true;
			}
			if (st.expectFocus && document.activeElement !== st.expectFocus) {
				st.focusEscaped = true;
			}
		};
		const onFocusLeave = () => {
			if (st.expectFocus && document.activeElement !== st.expectFocus) {
				st.focusEscaped = true;
			}
		};
		document.addEventListener('focusin', onFocusIn, true);
		document.addEventListener('focusout', onFocusLeave, true);
		document.addEventListener('blur', onFocusLeave, true);
		st.obs = obs;
		globalThis.__tremelayPin = st;
		return JSON.stringify({ok: true, has_username: Boolean(userEl)});
	})()`, string(cfgJSON))
}

func buildPreSubmitAndSubmitJS(tpl vault.BrowserLoginTemplate) string {
	cfgJSON, _ := json.Marshal(struct {
		LoginURL  string `json:"login_url"`
		ActionURL string `json:"action_url"`
	}{
		LoginURL:  tpl.LoginURL,
		ActionURL: tpl.ActionURL,
	})
	return fmt.Sprintf(`(() => {
		const cfg = %s;
		const fail = (reason) => JSON.stringify({ok: false, reason});
		const st = globalThis.__tremelayPin;
		if (!st || st.dirty || st.focusEscaped) return fail("mutated");
		if (window.top !== window || window.frameElement !== null) return fail("in_frame");
		if (document.baseURI !== cfg.login_url || window.location.href !== cfg.login_url) return fail("url_changed");
		if (document.querySelectorAll('iframe, frame, object, embed, portal, base').length !== 0) return fail("forbidden_elements");
		const {form, passEl, submitEl} = st;
		if (!form.isConnected || !passEl.isConnected || !submitEl.isConnected) return fail("detached");
		if (passEl.form !== form || submitEl.form !== form) return fail("rebound");
		if ((form.getAttribute('method') || 'GET').toUpperCase() !== 'POST') return fail("method_changed");
		const rawAction = form.getAttribute('action');
		if (new URL(rawAction ? rawAction : '', document.baseURI).href !== cfg.action_url) return fail("action_changed");
		if ((form.getAttribute('enctype') || 'application/x-www-form-urlencoded').toLowerCase() !== 'application/x-www-form-urlencoded') return fail("enctype_changed");
		const target = (form.getAttribute('target') || '').trim();
		if (target !== '' && target !== '_self') return fail("target_changed");
		if (!st.visibleAndTopmost(submitEl)) return fail("submit_overlay");
		st.expectFocus = null;
		st.focusTarget = null;
		HTMLFormElement.prototype.requestSubmit.call(form, submitEl);
		return JSON.stringify({ok: true});
	})()`, string(cfgJSON))
}

func canonicalURLOrigin(u *url.URL) string {
	host := strings.ToLower(u.Hostname())
	port := u.Port()
	if port == "" || port == "443" {
		return "https://" + host
	}
	return "https://" + host + ":" + port
}

func auditCodeFromErr(err error) string {
	switch {
	case errors.Is(err, vault.ErrDeniedAgent):
		return "denied_agent"
	case errors.Is(err, vault.ErrDeniedRevoked):
		return "denied_revoked"
	case errors.Is(err, vault.ErrDeniedExpired):
		return "denied_expired"
	case errors.Is(err, vault.ErrDeniedCredential):
		return "denied_credential"
	case errors.Is(err, vault.ErrDeniedScope):
		return "denied_scope"
	case errors.Is(err, vault.ErrDeniedOrigin):
		return "denied_origin"
	case errors.Is(err, vault.ErrDeniedRedirect):
		return "denied_redirect"
	case errors.Is(err, vault.ErrDeniedDestination):
		return "denied_destination"
	case errors.Is(err, vault.ErrDeniedMalformed):
		return "denied_malformed"
	default:
		return "failed"
	}
}

// --- Minimal NUL-delimited CDP v1.3 pipe client ---

type cdpEvent struct {
	SessionID string          `json:"sessionId"`
	Method    string          `json:"method"`
	Params    json.RawMessage `json:"params"`
}

type cdpReply struct {
	Result json.RawMessage
	Err    error
}

type cdpPipeClient struct {
	r      *os.File
	w      *os.File
	events chan cdpEvent

	wMu         sync.Mutex
	mu          sync.Mutex
	nextID      atomic.Int64
	pending     map[int64]chan cdpReply
	closed      bool
	overflow    atomic.Bool // terminal: security-relevant event delivery was incomplete
	done        chan struct{}
	beforeClose func() // closes independent egress before CDP transport custody is lost
}

func newCDPPipeClient(r, w *os.File, beforeClose func()) *cdpPipeClient {
	if beforeClose != nil {
		beforeClose = sync.OnceFunc(beforeClose)
	}
	c := &cdpPipeClient{
		r:           r,
		w:           w,
		events:      make(chan cdpEvent, 256),
		pending:     map[int64]chan cdpReply{},
		done:        make(chan struct{}),
		beforeClose: beforeClose,
	}
	go c.readLoop()
	return c
}

func (c *cdpPipeClient) close() {
	if c.beforeClose != nil {
		c.beforeClose()
	}
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return
	}
	c.closed = true
	for id, ch := range c.pending {
		ch <- cdpReply{Err: io.EOF}
		delete(c.pending, id)
	}
	c.mu.Unlock()
	_ = c.r.Close()
	_ = c.w.Close()
}

func (c *cdpPipeClient) readLoop() {
	defer func() {
		c.close()
		close(c.events)
		close(c.done)
	}()
	br := bufio.NewReaderSize(c.r, 64*1024)
	var frame bytes.Buffer
	for {
		chunk, err := br.ReadSlice(0)
		if len(chunk) > 0 {
			if frame.Len()+len(chunk) > MaxCDPMessageBytes+1 {
				return
			}
			frame.Write(chunk)
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		if err != nil {
			return
		}
		raw := frame.Bytes()
		if len(raw) > 0 && raw[len(raw)-1] == 0 {
			raw = raw[:len(raw)-1]
		}
		if len(raw) > 0 && !c.dispatch(raw) {
			return
		}
		frame.Reset()
	}
}

func (c *cdpPipeClient) dispatch(raw []byte) bool {
	var env struct {
		ID        int64           `json:"id"`
		SessionID string          `json:"sessionId"`
		Method    string          `json:"method"`
		Params    json.RawMessage `json:"params"`
		Result    json.RawMessage `json:"result"`
		Error     *struct {
			Code    int    `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}
	if err := json.Unmarshal(raw, &env); err != nil {
		return true
	}
	if env.ID > 0 {
		c.mu.Lock()
		ch, ok := c.pending[env.ID]
		if ok {
			delete(c.pending, env.ID)
		}
		c.mu.Unlock()
		if ok {
			var rerr error
			if env.Error != nil {
				rerr = fmt.Errorf("cdp error %d", env.Error.Code)
			}
			ch <- cdpReply{Result: env.Result, Err: rerr}
		}
		return true
	}
	if env.Method != "" {
		select {
		case c.events <- cdpEvent{SessionID: env.SessionID, Method: env.Method, Params: env.Params}:
		default:
			// Never block the read loop: pending commands may need its
			// replies. Stop instead of continuing without security events.
			c.overflow.Store(true)
			return false
		}
	}
	return true
}

func (c *cdpPipeClient) call(ctx context.Context, sessionID, method string, params any, out any) error {
	id := c.nextID.Add(1)
	reqObj := map[string]any{
		"id":     id,
		"method": method,
	}
	if sessionID != "" {
		reqObj["sessionId"] = sessionID
	}
	if params != nil {
		reqObj["params"] = params
	}
	frame, err := json.Marshal(reqObj)
	if err != nil {
		return err
	}
	frame = append(frame, 0)
	return c.sendAndWait(ctx, id, frame, out)
}

// callInsertSecret builds the Input.insertText JSON frame in a wipeable byte
// buffer and wipes it immediately after writing to anonymous pipe FD 3.
func (c *cdpPipeClient) callInsertSecret(ctx context.Context, sessionID string, secret []byte) error {
	id := c.nextID.Add(1)
	var buf bytes.Buffer
	buf.Grow(len(secret)*2 + 128)
	buf.WriteString(`{"id":`)
	buf.WriteString(strconv.FormatInt(id, 10))
	if sessionID != "" {
		buf.WriteString(`,"sessionId":`)
		sidJSON, _ := json.Marshal(sessionID)
		buf.Write(sidJSON)
	}
	buf.WriteString(`,"method":"Input.insertText","params":{"text":`)
	// Escape secret bytes directly into buf as a JSON string without fmt/logs.
	writeJSONSecretString(&buf, secret)
	buf.WriteString(`}}`)
	buf.WriteByte(0)
	frame := buf.Bytes()
	defer vault.Wipe(frame)
	return c.sendAndWait(ctx, id, frame, nil)
}

func writeJSONSecretString(buf *bytes.Buffer, b []byte) {
	buf.WriteByte('"')
	const hexDigits = "0123456789abcdef"
	for _, c := range b {
		switch c {
		case '"':
			buf.WriteString(`\"`)
		case '\\':
			buf.WriteString(`\\`)
		case '\b':
			buf.WriteString(`\b`)
		case '\f':
			buf.WriteString(`\f`)
		case '\n':
			buf.WriteString(`\n`)
		case '\r':
			buf.WriteString(`\r`)
		case '\t':
			buf.WriteString(`\t`)
		default:
			if c < 0x20 {
				buf.WriteString(`\u00`)
				buf.WriteByte(hexDigits[c>>4])
				buf.WriteByte(hexDigits[c&0x0f])
			} else {
				buf.WriteByte(c)
			}
		}
	}
	buf.WriteByte('"')
}

func (c *cdpPipeClient) sendAndWait(ctx context.Context, id int64, frame []byte, out any) error {
	ch := make(chan cdpReply, 1)
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return io.EOF
	}
	c.pending[id] = ch
	c.mu.Unlock()

	c.wMu.Lock()
	_, werr := c.w.Write(frame)
	c.wMu.Unlock()
	if werr != nil {
		c.mu.Lock()
		delete(c.pending, id)
		c.mu.Unlock()
		return werr
	}
	select {
	case rep := <-ch:
		if rep.Err != nil {
			return rep.Err
		}
		if out != nil && len(rep.Result) > 0 {
			return json.Unmarshal(rep.Result, out)
		}
		return nil
	case <-ctx.Done():
		c.mu.Lock()
		delete(c.pending, id)
		c.mu.Unlock()
		return ctx.Err()
	}
}

// --- Linux file & directory custody checks (matching ADR 0033) ---

func verifyTrustedAncestors(path string, brokerUID uint32) error {
	dir := filepath.Dir(filepath.Clean(path))
	for {
		fi, err := os.Lstat(dir)
		if err != nil {
			return ErrCustody
		}
		if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
			return ErrCustody
		}
		st, ok := fi.Sys().(*syscall.Stat_t)
		if !ok {
			return ErrCustody
		}
		if st.Uid != 0 && st.Uid != brokerUID {
			return ErrCustody
		}
		perm := fi.Mode().Perm()
		// Reject group/world-writable ancestors (except root-owned sticky /tmp or /var/tmp).
		if perm&0o022 != 0 {
			if !(st.Uid == 0 && fi.Mode()&os.ModeSticky != 0) {
				return ErrCustody
			}
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			break
		}
		dir = parent
	}
	return nil
}

func verifyBinaryCustody(binPath, expectedSHA256 string, brokerUID uint32) (string, error) {
	if !validCanonicalPOSIXPath(binPath) {
		return "", fmt.Errorf("%w: path", ErrCustody)
	}
	// Each configured link and every link destination must reside in
	// trusted, non-symlink directories. Resolve only after checking custody.
	resolved := binPath
	var fi os.FileInfo
	for hops := 0; ; hops++ {
		if hops >= 40 || !validCanonicalPOSIXPath(resolved) {
			return "", fmt.Errorf("%w: symlink", ErrCustody)
		}
		if err := verifyTrustedAncestors(resolved, brokerUID); err != nil {
			return "", fmt.Errorf("%w: ancestor", ErrCustody)
		}
		var err error
		fi, err = os.Lstat(resolved)
		if err != nil {
			return "", fmt.Errorf("%w: type", ErrCustody)
		}
		st, ok := fi.Sys().(*syscall.Stat_t)
		if !ok || (st.Uid != 0 && st.Uid != brokerUID) {
			return "", fmt.Errorf("%w: owner", ErrCustody)
		}
		if fi.Mode()&os.ModeSymlink == 0 {
			break
		}
		target, err := os.Readlink(resolved)
		if err != nil {
			return "", fmt.Errorf("%w: symlink", ErrCustody)
		}
		if !filepath.IsAbs(target) {
			target = filepath.Join(filepath.Dir(resolved), target)
		}
		resolved = filepath.Clean(target)
	}
	if !fi.Mode().IsRegular() {
		return "", fmt.Errorf("%w: type", ErrCustody)
	}
	if fi.Mode()&(os.ModeSetuid|os.ModeSetgid) != 0 {
		return "", fmt.Errorf("%w: setid", ErrCustody)
	}
	perm := fi.Mode().Perm()
	if perm&0o022 != 0 || perm&0o111 == 0 {
		return "", fmt.Errorf("%w: mode", ErrCustody)
	}
	if expectedSHA256 != "" {
		f, err := os.Open(resolved)
		if err != nil {
			return "", fmt.Errorf("%w: open", ErrCustody)
		}
		defer f.Close()
		h := sha256.New()
		if _, err := io.Copy(h, f); err != nil {
			return "", fmt.Errorf("%w: read", ErrCustody)
		}
		got := hex.EncodeToString(h.Sum(nil))
		if subtle.ConstantTimeCompare([]byte(got), []byte(expectedSHA256)) != 1 {
			return "", fmt.Errorf("%w: digest", ErrCustody)
		}
	}
	return resolved, nil
}

func verifyProfileRootCustody(rootPath string, brokerUID, brokerGID uint32) error {
	if !validCanonicalPOSIXPath(rootPath) || len(rootPath) > MaxProfileRootLen {
		return ErrCustody
	}
	if err := verifyTrustedAncestors(rootPath, brokerUID); err != nil {
		return ErrCustody
	}
	fi, err := os.Lstat(rootPath)
	if err != nil || fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
		return ErrCustody
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || st.Uid != brokerUID || st.Gid != brokerGID {
		return ErrCustody
	}
	if fi.Mode().Perm() != 0o700 {
		return ErrCustody
	}
	return nil
}

// seedTestNSSDB copies a test-only NSS database containing a disposable local
// test CA into both Chromium M146+ ($HOME/.local/share/pki/nssdb) and legacy
// ($HOME/.pki/nssdb) locations inside the ephemeral profile dir.
func seedTestNSSDB(srcDir, profileDir string) error {
	entries, err := os.ReadDir(srcDir)
	if err != nil {
		return err
	}
	for _, rel := range []string{
		filepath.Join("xdg-data", "pki", "nssdb"),
		filepath.Join(".local", "share", "pki", "nssdb"),
		filepath.Join(".pki", "nssdb"),
	} {
		dstDir := filepath.Join(profileDir, rel)
		if err := os.MkdirAll(dstDir, 0o700); err != nil {
			return err
		}
		for _, e := range entries {
			if e.IsDir() {
				continue
			}
			data, err := os.ReadFile(filepath.Join(srcDir, e.Name()))
			if err != nil {
				return err
			}
			if err := os.WriteFile(filepath.Join(dstDir, e.Name()), data, 0o600); err != nil {
				return err
			}
		}
	}
	return nil
}
