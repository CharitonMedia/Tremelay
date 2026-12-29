package vault

import (
	"bytes"
	"database/sql"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func notifyRowsFor(events []auditEvent, ref uint64) (attempted, delivered, failed int) {
	for _, ev := range events {
		if ev.Action != actionNotify || ev.RefSeq != ref {
			continue
		}
		switch ev.Result {
		case resultAttempted:
			attempted++
		case resultDelivered:
			delivered++
		case resultFailed:
			failed++
		}
	}
	return attempted, delivered, failed
}

func TestDeliverPendingBatchRetryAndCap(t *testing.T) {
	e := newBrokerEnv(t)
	if _, err := e.session.DeliverPendingBatch(nil); !errors.Is(err, ErrInvalid) {
		t.Fatalf("nil callback err=%v, want ErrInvalid", err)
	}

	// Flag-only decisions must never be queued for alert delivery.
	if err := e.session.SetResponsePolicy(ResponsePolicy{High: ContainFlag}); err != nil {
		t.Fatal(err)
	}
	e.deny(t, HTTPBrokerRequest{CredentialID: e.apiID, Method: http.MethodGet, Target: "https://127.0.0.1/flagged"}, ErrDeniedSSRF)

	// Notify decisions persist in the audit chain even with no notifier attached.
	if err := e.session.SetResponsePolicy(ResponsePolicy{High: ContainNotify}); err != nil {
		t.Fatal(err)
	}
	e.deny(t, HTTPBrokerRequest{CredentialID: e.apiID, Method: http.MethodGet, Target: "https://127.0.0.1/retry-ok"}, ErrDeniedSSRF)
	var srcSeq uint64
	for _, ev := range e.session.audit {
		if ev.Action == actionRespond && ev.Result == resultDecisionNotify {
			srcSeq = ev.RefSeq
		}
	}
	if srcSeq == 0 {
		t.Fatal("missing respond/notify decision")
	}

	// Attempt 1 fails with a high-entropy sentinel in the sink error.
	// Neither the error text nor any false delivered row may reach the vault.
	sentinel := "ALERT_ERR_SENTINEL_9f3c2a7e1b8d4065f1a9c3e7"
	var seen1 []Notification
	n, err := e.session.DeliverPendingBatch(func(notes []Notification) error {
		seen1 = append([]Notification(nil), notes...)
		return errors.New(sentinel)
	})
	if err != nil || n != 1 || len(seen1) != 1 || seen1[0].AuditSeq != srcSeq {
		t.Fatalf("attempt 1: n=%d err=%v seen=%+v", n, err, seen1)
	}
	att, del, fail := notifyRowsFor(e.session.audit, srcSeq)
	if att != 1 || del != 0 || fail != 1 {
		t.Fatalf("after attempt 1: attempted=%d delivered=%d failed=%d", att, del, fail)
	}
	raw, err := os.ReadFile(e.path)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(raw, []byte(sentinel)) {
		t.Fatal("sink error text leaked into vault file")
	}
	if _, err := VerifyAudit(e.path, e.pass); err != nil {
		t.Fatalf("VerifyAudit after attempt 1: %v", err)
	}

	// Attempt 2 succeeds and records durable delivery.
	var seen2 []Notification
	n, err = e.session.DeliverPendingBatch(func(notes []Notification) error {
		seen2 = append([]Notification(nil), notes...)
		return nil
	})
	if err != nil || n != 1 || len(seen2) != 1 || seen2[0].AuditSeq != srcSeq || seen2[0].AuditHash != seen1[0].AuditHash {
		t.Fatalf("attempt 2: n=%d err=%v seen=%+v", n, err, seen2)
	}
	att, del, fail = notifyRowsFor(e.session.audit, srcSeq)
	if att != 2 || del != 1 || fail != 1 {
		t.Fatalf("after attempt 2: attempted=%d delivered=%d failed=%d", att, del, fail)
	}

	// Already delivered: third call must not re-invoke the sink.
	called := false
	n, err = e.session.DeliverPendingBatch(func([]Notification) error {
		called = true
		return nil
	})
	if err != nil || n != 0 || called {
		t.Fatalf("post-delivery call: n=%d err=%v called=%v", n, err, called)
	}

	// A second event that fails twice hits the two-attempt cap and stays capped
	// across a vault restart.
	e.deny(t, HTTPBrokerRequest{CredentialID: e.apiID, Method: http.MethodGet, Target: "https://127.0.0.1/retry-cap"}, ErrDeniedSSRF)
	var capSeq uint64
	for _, ev := range e.session.audit {
		if ev.Action == actionRespond && ev.Result == resultDecisionNotify && ev.RefSeq != srcSeq {
			capSeq = ev.RefSeq
		}
	}
	if capSeq == 0 {
		t.Fatal("missing second respond/notify decision")
	}
	for i := 1; i <= notifyAttemptLimit; i++ {
		n, err = e.session.DeliverPendingBatch(func(notes []Notification) error {
			if len(notes) != 1 || notes[0].AuditSeq != capSeq {
				t.Fatalf("cap try %d got %+v", i, notes)
			}
			return errors.New("helper failed")
		})
		if err != nil || n != 1 {
			t.Fatalf("cap try %d: n=%d err=%v", i, n, err)
		}
	}
	att, del, fail = notifyRowsFor(e.session.audit, capSeq)
	if att != notifyAttemptLimit || del != 0 || fail != notifyAttemptLimit {
		t.Fatalf("after cap: attempted=%d delivered=%d failed=%d", att, del, fail)
	}

	restarted := reopen(t, e)
	called = false
	n, err = restarted.DeliverPendingBatch(func([]Notification) error {
		called = true
		return nil
	})
	if err != nil || n != 0 || called {
		t.Fatalf("after restart cap exceeded: n=%d err=%v called=%v", n, err, called)
	}
	if _, err := VerifyAudit(e.path, e.pass); err != nil {
		t.Fatalf("VerifyAudit after cap restart: %v", err)
	}
}

func TestDeliverPendingBatchCrashMidFlightAndRestart(t *testing.T) {
	t.Run("single crash leaves ambiguous attempt and recovers on restart", func(t *testing.T) {
		e := newBrokerEnv(t)
		e.deny(t, HTTPBrokerRequest{CredentialID: e.apiID, Method: http.MethodGet, Target: "https://127.0.0.1/crash-once"}, ErrDeniedSSRF)
		var srcSeq uint64
		for _, ev := range e.session.audit {
			if ev.Action == actionRespond && ev.Result == resultDecisionNotify {
				srcSeq = ev.RefSeq
			}
		}

		// Simulate losing the process after the attempt reservation is durable
		// and the helper was invoked, before any outcome row can be written.
		var firstHash string
		n, err := e.session.DeliverPendingBatch(func(notes []Notification) error {
			if len(notes) != 1 || notes[0].AuditSeq != srcSeq {
				t.Fatalf("unexpected notes: %+v", notes)
			}
			firstHash = notes[0].AuditHash
			// Locking inside callback drops the session before outcome commit,
			// matching a process crash before acknowledgement is written.
			e.session.Lock()
			return nil
		})
		if !errors.Is(err, ErrUnauthenticated) || n != 1 {
			t.Fatalf("crash callback: n=%d err=%v", n, err)
		}

		// On-disk audit chain must verify cleanly with 1 attempt and 0 delivered.
		if _, err := VerifyAudit(e.path, e.pass); err != nil {
			t.Fatalf("VerifyAudit after crash: %v", err)
		}
		restarted, err := Unlock(e.path, e.pass, nil)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(restarted.Lock)
		att, del, fail := notifyRowsFor(restarted.audit, srcSeq)
		if att != 1 || del != 0 || fail != 0 {
			t.Fatalf("after crash before retry: attempted=%d delivered=%d failed=%d", att, del, fail)
		}

		// Restart recovers the pending decision on attempt 2 of 2 and marks delivered.
		var recovered []Notification
		n, err = restarted.DeliverPendingBatch(func(notes []Notification) error {
			recovered = append([]Notification(nil), notes...)
			return nil
		})
		if err != nil || n != 1 || len(recovered) != 1 || recovered[0].AuditSeq != srcSeq || recovered[0].AuditHash != firstHash {
			t.Fatalf("restart delivery: n=%d err=%v recovered=%+v", n, err, recovered)
		}
		att, del, fail = notifyRowsFor(restarted.audit, srcSeq)
		if att != 2 || del != 1 || fail != 0 {
			t.Fatalf("after restart recovery: attempted=%d delivered=%d failed=%d", att, del, fail)
		}
		if _, err := VerifyAudit(e.path, e.pass); err != nil {
			t.Fatalf("VerifyAudit after recovery: %v", err)
		}

		// A subsequent restart must not deliver again.
		again := reopen(t, brokerEnv{path: e.path, pass: e.pass, session: restarted})
		n, err = again.DeliverPendingBatch(func([]Notification) error {
			t.Fatal("delivered event was retried after restart")
			return nil
		})
		if err != nil || n != 0 {
			t.Fatalf("second restart: n=%d err=%v", n, err)
		}
	})

	t.Run("two mid-flight crashes never surpass the attempt cap", func(t *testing.T) {
		e := newBrokerEnv(t)
		e.deny(t, HTTPBrokerRequest{CredentialID: e.apiID, Method: http.MethodGet, Target: "https://127.0.0.1/crash-twice"}, ErrDeniedSSRF)
		var srcSeq uint64
		for _, ev := range e.session.audit {
			if ev.Action == actionRespond && ev.Result == resultDecisionNotify {
				srcSeq = ev.RefSeq
			}
		}

		cur := e.session
		for attempt := 1; attempt <= notifyAttemptLimit; attempt++ {
			n, err := cur.DeliverPendingBatch(func(notes []Notification) error {
				if len(notes) != 1 || notes[0].AuditSeq != srcSeq {
					t.Fatalf("crash %d notes=%+v", attempt, notes)
				}
				cur.Lock()
				return nil
			})
			if !errors.Is(err, ErrUnauthenticated) || n != 1 {
				t.Fatalf("crash %d: n=%d err=%v", attempt, n, err)
			}
			var uerr error
			cur, uerr = Unlock(e.path, e.pass, nil)
			if uerr != nil {
				t.Fatal(uerr)
			}
		}
		t.Cleanup(cur.Lock)

		att, del, fail := notifyRowsFor(cur.audit, srcSeq)
		if att != notifyAttemptLimit || del != 0 || fail != 0 {
			t.Fatalf("after two crashes: attempted=%d delivered=%d failed=%d", att, del, fail)
		}
		n, err := cur.DeliverPendingBatch(func([]Notification) error {
			t.Fatal("third attempt surpassed cap after two crashes")
			return nil
		})
		if err != nil || n != 0 {
			t.Fatalf("post-cap call: n=%d err=%v", n, err)
		}
		if _, err := VerifyAudit(e.path, e.pass); err != nil {
			t.Fatalf("VerifyAudit after two crashes: %v", err)
		}
	})
}

func TestDeliverPendingBatchAtomicReservationAndOutcomeFault(t *testing.T) {
	t.Run("reservation failure writes no attempts and does not invoke sink", func(t *testing.T) {
		e := newBrokerEnv(t)
		for i := 0; i < 3; i++ {
			e.deny(t, HTTPBrokerRequest{CredentialID: e.apiID, Method: http.MethodGet, Target: "https://127.0.0.1/atomic"}, ErrDeniedSSRF)
		}
		var refs []uint64
		for _, ev := range e.session.audit {
			if ev.Action == actionRespond && ev.Result == resultDecisionNotify {
				refs = append(refs, ev.RefSeq)
			}
		}
		if len(refs) != 3 {
			t.Fatalf("refs=%v", refs)
		}

		e.session.commitFault = func() error { return ErrIO }
		called := false
		n, err := e.session.DeliverPendingBatch(func([]Notification) error {
			called = true
			return nil
		})
		e.session.commitFault = nil
		if !errors.Is(err, ErrAudit) || n != 0 || called {
			t.Fatalf("faulted reservation: n=%d err=%v called=%v", n, err, called)
		}
		for _, ref := range refs {
			att, del, fail := notifyRowsFor(e.session.audit, ref)
			if att != 0 || del != 0 || fail != 0 {
				t.Fatalf("ref %d burned attempts on rollback: %d/%d/%d", ref, att, del, fail)
			}
		}

		// All 3 events still have both attempts intact.
		n, err = e.session.DeliverPendingBatch(func(notes []Notification) error {
			if len(notes) != 3 {
				t.Fatalf("attempt 1 got %d notes", len(notes))
			}
			return errors.New("fail once")
		})
		if err != nil || n != 3 {
			t.Fatalf("attempt 1: n=%d err=%v", n, err)
		}
		n, err = e.session.DeliverPendingBatch(func(notes []Notification) error {
			if len(notes) != 3 {
				t.Fatalf("attempt 2 got %d notes", len(notes))
			}
			return nil
		})
		if err != nil || n != 3 {
			t.Fatalf("attempt 2: n=%d err=%v", n, err)
		}
		if _, err := VerifyAudit(e.path, e.pass); err != nil {
			t.Fatalf("VerifyAudit: %v", err)
		}
	})

	t.Run("outcome commit failure does not record false delivery", func(t *testing.T) {
		e := newBrokerEnv(t)
		e.deny(t, HTTPBrokerRequest{CredentialID: e.apiID, Method: http.MethodGet, Target: "https://127.0.0.1/outcome-fault"}, ErrDeniedSSRF)
		var srcSeq uint64
		for _, ev := range e.session.audit {
			if ev.Action == actionRespond && ev.Result == resultDecisionNotify {
				srcSeq = ev.RefSeq
			}
		}

		n, err := e.session.DeliverPendingBatch(func([]Notification) error {
			// Inject storage fault right before outcome commit.
			e.session.commitFault = func() error { return ErrIO }
			return nil
		})
		e.session.commitFault = nil
		if !errors.Is(err, ErrAudit) || n != 1 {
			t.Fatalf("outcome fault: n=%d err=%v", n, err)
		}
		att, del, fail := notifyRowsFor(e.session.audit, srcSeq)
		if att != 1 || del != 0 || fail != 0 {
			t.Fatalf("after outcome fault: attempted=%d delivered=%d failed=%d", att, del, fail)
		}

		restarted := reopen(t, e)
		if _, err := VerifyAudit(e.path, e.pass); err != nil {
			t.Fatalf("VerifyAudit after outcome fault: %v", err)
		}
		n, err = restarted.DeliverPendingBatch(func(notes []Notification) error {
			if len(notes) != 1 || notes[0].AuditSeq != srcSeq {
				t.Fatalf("retry notes=%+v", notes)
			}
			return nil
		})
		if err != nil || n != 1 {
			t.Fatalf("retry after outcome fault: n=%d err=%v", n, err)
		}
		att, del, fail = notifyRowsFor(restarted.audit, srcSeq)
		if att != 2 || del != 1 || fail != 0 {
			t.Fatalf("after retry: attempted=%d delivered=%d failed=%d", att, del, fail)
		}
	})
}

func TestDeliverPendingBatchBound100AndIndexOnly(t *testing.T) {
	_, _, session := mustCreate(t, nil)
	t.Cleanup(session.Lock)

	const total = 105
	for i := 0; i < total; i++ {
		if err := session.writeAudit(auditEvent{
			Action: actionBroker,
			Result: resultDeniedSSRF,
		}, session.creds, session.agents, session.grants); err != nil {
			t.Fatal(err)
		}
	}

	noticeScanVisits.Store(0)
	var got1 []Notification
	n1, err := session.DeliverPendingBatch(func(notes []Notification) error {
		got1 = append([]Notification(nil), notes...)
		return nil
	})
	if err != nil || n1 != 100 || len(got1) != 100 {
		t.Fatalf("batch 1: n=%d len=%d err=%v", n1, len(got1), err)
	}
	var got2 []Notification
	n2, err := session.DeliverPendingBatch(func(notes []Notification) error {
		got2 = append([]Notification(nil), notes...)
		return nil
	})
	if err != nil || n2 != 5 || len(got2) != 5 {
		t.Fatalf("batch 2: n=%d len=%d err=%v", n2, len(got2), err)
	}
	if noticeScanVisits.Load() != 0 {
		t.Fatalf("DeliverPendingBatch scanned %d rows instead of using index", noticeScanVisits.Load())
	}
	n3, err := session.DeliverPendingBatch(func([]Notification) error {
		t.Fatal("unexpected third batch")
		return nil
	})
	if err != nil || n3 != 0 {
		t.Fatalf("batch 3: n=%d err=%v", n3, err)
	}
}

func TestDeliverPendingBatchConcurrentAgentAndControlPlaneCommit(t *testing.T) {
	e := newBrokerEnv(t)
	e.deny(t, HTTPBrokerRequest{CredentialID: e.apiID, Method: http.MethodGet, Target: "https://127.0.0.1/concurrent"}, ErrDeniedSSRF)
	var srcSeq uint64
	for _, ev := range e.session.audit {
		if ev.Action == actionRespond && ev.Result == resultDecisionNotify {
			srcSeq = ev.RefSeq
		}
	}

	started := make(chan struct{})
	release := make(chan struct{})
	var wg sync.WaitGroup
	var batchCount int
	var batchErr error
	wg.Add(1)
	go func() {
		defer wg.Done()
		batchCount, batchErr = e.session.DeliverPendingBatch(func(notes []Notification) error {
			close(started)
			<-release
			return nil
		})
	}()

	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("alert callback did not start")
	}

	// While the helper is blocked:
	// 1) An overlapping DeliverPendingBatch returns immediately without double-sending.
	dupCount, dupErr := e.session.DeliverPendingBatch(func([]Notification) error {
		t.Error("concurrent DeliverPendingBatch double-sent batch")
		return nil
	})
	if dupErr != nil || dupCount != 0 {
		t.Fatalf("overlapping batch: n=%d err=%v", dupCount, dupErr)
	}

	// 2) An agent operation on the same session must not block on the helper.
	principal, err := e.session.Agent(e.agentID)
	if err != nil {
		t.Fatal(err)
	}
	agentDone := make(chan error, 1)
	go func() {
		_, err := principal.Capabilities()
		agentDone <- err
	}()
	select {
	case err := <-agentDone:
		if err != nil {
			t.Fatalf("agent call during helper failed: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("agent call blocked while alert helper was running")
	}

	// 3) Another process (separate Session) commits a control-plane change while
	// the helper is running. DeliverPendingBatch must adopt it instead of failing ErrStale.
	other, err := Unlock(e.path, e.pass, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := other.List(); err != nil {
		other.Lock()
		t.Fatal(err)
	}
	other.Lock()

	close(release)
	wg.Wait()
	if batchErr != nil || batchCount != 1 {
		t.Fatalf("DeliverPendingBatch after concurrent commits: n=%d err=%v", batchCount, batchErr)
	}
	att, del, fail := notifyRowsFor(e.session.audit, srcSeq)
	if att != 1 || del != 1 || fail != 0 {
		t.Fatalf("outcomes: attempted=%d delivered=%d failed=%d", att, del, fail)
	}
	if _, err := VerifyAudit(e.path, e.pass); err != nil {
		t.Fatalf("VerifyAudit after concurrent commits: %v", err)
	}
}

func TestDeliverPendingBatchArchiveDuringCallback(t *testing.T) {
	e := newBrokerEnv(t)
	e.deny(t, HTTPBrokerRequest{CredentialID: e.apiID, Method: http.MethodGet, Target: "https://127.0.0.1/archive-race"}, ErrDeniedSSRF)
	for i := 0; i < 4; i++ {
		if _, err := e.session.List(); err != nil {
			t.Fatal(err)
		}
	}

	started := make(chan struct{})
	release := make(chan struct{})
	var wg sync.WaitGroup
	var batchErr error
	wg.Add(1)
	go func() {
		defer wg.Done()
		_, batchErr = e.session.DeliverPendingBatch(func([]Notification) error {
			close(started)
			<-release
			return nil
		})
	}()

	<-started
	archivePath := filepath.Join(canonicalExisting(t, t.TempDir()), "audit.jsonl")
	other, err := Unlock(e.path, e.pass, nil)
	if err != nil {
		t.Fatal(err)
	}
	// Archive all rows up to the last 2 so the source event leaves the vault
	// while the helper is still running, keeping the attempted tip in the chain.
	if _, err := other.ArchiveAudit(archivePath, 2); err != nil {
		other.Lock()
		t.Fatal(err)
	}
	other.Lock()

	close(release)
	wg.Wait()
	if batchErr != nil {
		t.Fatalf("DeliverPendingBatch after archive: %v", batchErr)
	}
	if _, _, err := VerifyAuditArchive(e.path, e.pass, archivePath); err != nil {
		t.Fatalf("VerifyAuditArchive failed: %v", err)
	}
}

func TestDeliverPendingBatchAuditIntegrityTamperDetection(t *testing.T) {
	makeFailedVault := func(t *testing.T) (string, []byte, uint64, uint64) {
		t.Helper()
		e := newBrokerEnv(t)
		e.deny(t, HTTPBrokerRequest{CredentialID: e.apiID, Method: http.MethodGet, Target: "https://127.0.0.1/tamper"}, ErrDeniedSSRF)
		if _, err := e.session.DeliverPendingBatch(func([]Notification) error {
			return errors.New("helper failed")
		}); err != nil {
			t.Fatal(err)
		}
		var attemptSeq, failedSeq uint64
		for _, ev := range e.session.audit {
			if ev.Action == actionNotify && ev.Result == resultAttempted {
				attemptSeq = ev.Seq
			}
			if ev.Action == actionNotify && ev.Result == resultFailed {
				failedSeq = ev.Seq
			}
		}
		if attemptSeq == 0 || failedSeq == 0 {
			t.Fatalf("missing notify rows: attempt=%d failed=%d", attemptSeq, failedSeq)
		}
		e.session.Lock()
		if _, err := VerifyAudit(e.path, e.pass); err != nil {
			t.Fatalf("baseline VerifyAudit: %v", err)
		}
		return e.path, e.pass, attemptSeq, failedSeq
	}

	t.Run("flipping failed to delivered fails verification", func(t *testing.T) {
		path, pass, _, failedSeq := makeFailedVault(t)
		db, err := sql.Open("sqlite", path)
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		if _, err := db.Exec(`UPDATE audit SET result=? WHERE seq=?`, resultDelivered, failedSeq); err != nil {
			t.Fatal(err)
		}
		if _, err := VerifyAudit(path, pass); !errors.Is(err, ErrAudit) {
			t.Fatalf("tampered result verified: %v", err)
		}
	})

	t.Run("deleting attempted reservation fails verification", func(t *testing.T) {
		path, pass, attemptSeq, _ := makeFailedVault(t)
		db, err := sql.Open("sqlite", path)
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		if _, err := db.Exec(`DELETE FROM audit WHERE seq=?`, attemptSeq); err != nil {
			t.Fatal(err)
		}
		if _, err := VerifyAudit(path, pass); !errors.Is(err, ErrAudit) {
			t.Fatalf("deleted attempt verified: %v", err)
		}
	})

	t.Run("appending forged delivered row after head fails verification", func(t *testing.T) {
		path, pass, _, _ := makeFailedVault(t)
		db, header, events, err := loadVault(path)
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		var src auditEvent
		for _, ev := range events {
			if ev.Action == actionBroker && ev.Result == resultDeniedSSRF {
				src = ev
			}
		}
		forged, err := nextAudit(events, header.ID, noticePartial(actionNotify, resultDelivered, src, Classification{Class: ClassSSRF, Severity: SeverityCritical}))
		if err != nil {
			t.Fatal(err)
		}
		tx, err := db.Begin()
		if err != nil {
			t.Fatal(err)
		}
		if err := insertAudit(tx, forged); err != nil {
			tx.Rollback()
			t.Fatal(err)
		}
		if err := tx.Commit(); err != nil {
			t.Fatal(err)
		}
		if _, err := VerifyAudit(path, pass); !errors.Is(err, ErrAudit) {
			t.Fatalf("forged delivered suffix verified: %v", err)
		}
	})
}
