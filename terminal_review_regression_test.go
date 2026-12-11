// File terminal_review_regression_test.go pins denial publication, commit
// admission, and per-observation elapsed bounds independently of cancellation.
package syntra

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestTerminalReservationOperationAndObservationHeadroom(t *testing.T) {
	for _, tc := range []struct {
		name      string
		operation string
		allowance time.Duration
		want      bool
	}{
		{"empty", "", time.Second, true},
		{"opaque-4096", string(bytes.Repeat([]byte{0xff, 0}, 2048)), time.Second, true},
		{"oversize", string(make([]byte, 4097)), time.Second, false},
		{"only-one-read-and-tail", "", 250 * time.Millisecond, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, hc, a, d := terminalReviewConnection(t, AllowAllAuthorize)
			ctx, cancel := context.WithTimeout(terminalReviewRequest(t, h, hc, 1), tc.allowance)
			defer cancel()
			err := CompleteTerminalReceipt(ctx, tc.operation, 1)
			if tc.want {
				if err != nil || a.owner == nil || a.owner.Operation != tc.operation || d.handoffs.Load() != 1 {
					t.Fatalf("valid reservation did not commit and hand off exact operation: %v", err)
				}
			} else if err == nil || hc.terminalFenced.Load() || a.commits.Load() != 0 {
				t.Fatalf("invalid reservation fenced or mutated: %v", err)
			}
		})
	}
}

func TestTerminalWriteSideShutdownUsesReservedTail(t *testing.T) {
	for _, fail := range []bool{false, true} {
		t.Run(fmt.Sprintf("failed-write=%t", fail), func(t *testing.T) {
			h, hc, _, d := terminalReviewConnection(t, AllowAllAuthorize)
			if fail {
				d.beforeSend = func() {
					d.clock.elapsed.Store(int64(2 * time.Second))
				}
			}
			ctx, cancel := context.WithTimeout(terminalReviewRequest(t, h, hc, 1), time.Second)
			defer cancel()
			var teardown bool
			d.finish = func(ctx context.Context, p *TerminalPermit, until time.Duration) error {
				teardown = true
				if !p.consumed || d.handoffs.Load() != 1 {
					t.Error("write-side shutdown started before receipt handoff")
				}
				deadline, ok := ctx.Deadline()
				if !ok || deadline.Sub(p.wallUntil) > 250*time.Millisecond || !deadline.After(p.wallUntil) ||
					until <= p.until || until > time.Second {
					t.Errorf("teardown did not retain original deadline: wall=%s elapsed=%s", deadline, until)
				}
				return nil
			}
			err := CompleteTerminalReceipt(ctx, "operation", 1)
			if (err != nil) != fail || teardown == fail {
				t.Fatalf("terminal result=%v teardown=%t after failed-write=%t", err, teardown, fail)
			}
		})
	}
}

func TestTerminalWrittenDisarmsObservationAndWriteCutoffs(t *testing.T) {
	for _, expire := range []bool{false, true} {
		t.Run(fmt.Sprintf("final-cutoff=%t", expire), func(t *testing.T) {
			h, hc, a, d := terminalReviewConnection(t, AllowAllAuthorize)
			type lateReadKey struct{}
			readEntered := make(chan context.Context, 1)
			release := make(chan struct{})
			var releaseOnce sync.Once
			defer releaseOnce.Do(func() { close(release) })
			var lateReads atomic.Int32
			a.observe = func(ctx context.Context, tr TerminalTransition) (TerminalObservation, error) {
				if ctx.Value(lateReadKey{}) != nil {
					lateReads.Add(1)
					readEntered <- ctx
					<-release
					return TerminalObservation{State: TerminalDenied}, nil
				}
				if a.commits.Load() == 0 {
					return TerminalObservation{State: TerminalActive, Transition: tr, Revision: 1}, nil
				}
				return TerminalObservation{State: TerminalOwnedCommitted, Transition: tr, Revision: 2}, nil
			}
			d.afterSend = func(p *TerminalPermit) error {
				observeCtx := context.WithValue(context.Background(), lateReadKey{}, true)
				readDone := make(chan error, 1)
				go func() { _, err := p.Observe(observeCtx, false); readDone <- err }()
				var readCtx context.Context
				select {
				case readCtx = <-readEntered:
				case <-time.After(time.Second):
					t.Fatal("post-handoff observation was not admitted")
				}
				if err := p.MarkWritten(nil); err != nil {
					return err
				}
				awaitSignal(t, readCtx.Done(), "obsolete observation cancellation")
				if h.cfg.executions.Live() == 0 {
					t.Error("obsolete observer lost its charge before returning")
				}
				d.clock.elapsed.Store(int64(p.until + time.Nanosecond))
				if p.FailWhileWriting(context.DeadlineExceeded) || p.CheckTime() != nil {
					t.Error("completed write retained its cutoff or freshness")
				}
				if err := p.WithRawWrite(true, false, nil, func() error {
					t.Error("teardown admitted more receipt ciphertext")
					return nil
				}); err == nil {
					t.Error("written permit allowed another write")
				}
				releaseOnce.Do(func() { close(release) })
				if err := <-readDone; err == nil {
					t.Error("obsolete observation became authority for teardown")
				}
				if _, err := p.Observe(observeCtx, false); err == nil || lateReads.Load() != 1 {
					t.Error("teardown admitted a new authority callback")
				}
				return nil
			}
			finished := false
			d.finish = func(_ context.Context, p *TerminalPermit, until time.Duration) error {
				finished = true
				if err := p.CheckTeardown(); err != nil {
					t.Fatalf("tail revoked before final cutoff: %v", err)
				}
				if expire {
					d.clock.elapsed.Store(int64(until))
				}
				return nil // caller must still check the absolute final cutoff
			}
			ctx := terminalReviewRequest(t, h, hc, 1)
			err := CompleteTerminalReceipt(ctx, "operation", 1)
			if !finished || expire && !errors.Is(err, context.DeadlineExceeded) || !expire && err != nil {
				t.Fatalf("finish=%v result=%v", finished, err)
			}
		})
	}
}

func TestTerminalWrittenCannotClearPublishedDenial(t *testing.T) {
	h, hc, _, d := terminalReviewConnection(t, AllowAllAuthorize)
	d.afterSend = func(p *TerminalPermit) error {
		p.Fail(terminalFailure())
		err := p.MarkWritten(nil)
		select {
		case <-p.Written():
			t.Error("denial became completed write")
		default:
		}
		return err
	}
	d.finish = func(context.Context, *TerminalPermit, time.Duration) error {
		t.Error("published denial allowed teardown")
		return nil
	}
	if err := CompleteTerminalReceipt(terminalReviewRequest(t, h, hc, 1), "operation", 1); err == nil {
		t.Fatal("published denial was lost")
	}
}

func TestTerminalReservedFreshnessRenewsFromReadStartAndCannotRevive(t *testing.T) {
	const ms = time.Millisecond
	clock := &terminalReviewClock{}
	clock.elapsed.Store(int64(500 * ms))
	var reads int
	a := &terminalReviewAuthority{observe: func(_ context.Context, tr TerminalTransition) (TerminalObservation, error) {
		reads++
		clock.elapsed.Store(int64(599 * ms))
		return TerminalObservation{State: TerminalActive, Transition: tr, Revision: 1}, nil
	}}
	p := &TerminalPermit{valid: true, clock: clock, until: 2 * time.Second, wallUntil: time.Now().Add(2 * time.Second),
		policy: TerminalMethodPolicy{Authority: a, ObservationTimeout: 100 * ms}, transition: TerminalTransition{ExpectedRevision: 1}}
	if err := p.ClampFreshness(1200 * ms); err != nil || p.freshUntil != 600*ms {
		t.Fatalf("reservation freshness=%v err=%v", p.freshUntil, err)
	}
	clock.elapsed.Store(int64(570 * ms))
	if _, err := p.Observe(context.Background(), false); err != nil || p.freshUntil != 670*ms {
		t.Fatalf("read did not renew from start: freshness=%v err=%v", p.freshUntil, err)
	}
	clock.elapsed.Store(int64(670 * ms))
	if _, err := p.Observe(context.Background(), false); err == nil || reads != 1 || p.CheckTime() == nil {
		t.Fatalf("exact expiry permitted another read or renewed: reads=%d err=%v", reads, err)
	}
}

// terminalReviewMethod identifies the test-only terminal handler.
const terminalReviewMethod = "/example.Authority/Retire"

// terminalReviewClock permits race-safe jumps without waiting for wall deadlines.
type terminalReviewClock struct{ elapsed atomic.Int64 }

// Age samples the injected elapsed time.
func (c *terminalReviewClock) Age() time.Duration { return time.Duration(c.elapsed.Load()) }

// Check leaves continuity valid so tests isolate elapsed cutoff.
func (c *terminalReviewClock) Check() error { return nil }

// terminalReviewAuthority records owned state or delegates to a barrier-controlled hook.
type terminalReviewAuthority struct {
	mu      sync.Mutex
	owner   *TerminalTransition
	commits atomic.Int32
	observe func(context.Context, TerminalTransition) (TerminalObservation, error)
	commit  func(context.Context, TerminalTransition) error
}

// Commit counts conditional mutation admission and optionally stalls its return.
func (a *terminalReviewAuthority) Commit(ctx context.Context, transition TerminalTransition) error {
	a.commits.Add(1)
	if a.commit != nil {
		return a.commit(ctx, transition)
	}
	a.mu.Lock()
	a.owner = &transition
	a.mu.Unlock()
	return ctx.Err()
}

// Observe returns owned evidence or the exact injected failure scenario.
func (a *terminalReviewAuthority) Observe(ctx context.Context, transition TerminalTransition) (TerminalObservation, error) {
	if a.observe != nil {
		return a.observe(ctx, transition)
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.owner != nil {
		return TerminalObservation{State: TerminalOwnedCommitted, Transition: *a.owner, Revision: 2}, nil
	}
	return TerminalObservation{State: TerminalActive, Transition: transition, Revision: 1}, nil
}

// terminalReviewDriver is an explicitly coordinated test driver. Hooks run after
// Begin's successful Active validation; Stop deliberately does not cancel the
// handler, so request-context propagation cannot mask a missing failure gate.
type terminalReviewDriver struct {
	Transport
	clock      *terminalReviewClock
	afterBegin func(context.Context, *TerminalPermit)
	beforeSend func()
	afterSend  func(*TerminalPermit) error
	finish     func(context.Context, *TerminalPermit, time.Duration) error
	handoffs   atomic.Int32
}

func (d *terminalReviewDriver) FinishTerminal(ctx context.Context, p *TerminalPermit, until time.Duration) error {
	if d.finish != nil {
		return d.finish(ctx, p, until)
	}
	return nil
}

// TerminalReceiptDriver preserves the test driver's exact owner.
func (d *terminalReviewDriver) TerminalReceiptDriver() TerminalReceiptDriver { return d }

// TerminalClock returns the barrier-controlled elapsed origin.
func (d *terminalReviewDriver) TerminalClock() TerminalClock { return d.clock }

// TerminalBinding supplies fixed confirmed evidence, independent of request IDs.
func (d *terminalReviewDriver) TerminalBinding() (TerminalChannelBinding, bool) {
	return TerminalChannelBinding{Identity: ChannelIdentity{Mode: "returning", Scope: "review", Epoch: 1, Handle: [8]byte{1}}, ServerKeyID: 1, HandshakeHash: [32]byte{1}}, true
}

// BeginTerminal validates Active state before running the post-begin barrier.
func (d *terminalReviewDriver) BeginTerminal(ctx context.Context, p *TerminalPermit) error {
	if _, err := p.Observe(ctx, false); err != nil {
		return err
	}
	if d.afterBegin != nil {
		d.afterBegin(ctx, p)
	}
	return nil
}

// ValidateTerminal uses the real permit classifier for injected authority evidence.
func (d *terminalReviewDriver) ValidateTerminal(ctx context.Context, p *TerminalPermit, committed bool) error {
	_, err := p.Observe(ctx, committed)
	return err
}

// SendTerminal counts only handoffs that survive the real permit's final gate.
func (d *terminalReviewDriver) SendTerminal(_ context.Context, p *TerminalPermit) error {
	if d.beforeSend != nil {
		d.beforeSend()
	}
	if err := p.Handoff(); err != nil {
		return err
	}
	d.handoffs.Add(1)
	if d.afterSend != nil {
		return d.afterSend(p)
	}
	return nil
}

// StopTerminal intentionally leaves the request live to isolate failure publication.
func (d *terminalReviewDriver) StopTerminal() {}

// terminalReviewRequest creates a live core call and its exact authorized handler scope.
func terminalReviewRequest(t *testing.T, h *Host, hc *hostConn, id uint64) context.Context {
	t.Helper()
	request := &RpcRequest{Method: terminalReviewMethod, TimeoutMs: 3000}
	if _, _, fatal := hc.core.onFrame(mustMarshal(NewRequestFrame(1, id, request))); fatal != nil {
		t.Fatal(fatal)
	}
	got, _, ok := hc.core.takePending()
	if !ok || got != id {
		t.Fatal("request was not admitted")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	t.Cleanup(cancel)
	cc := &callCancel{id: id, stop: cancel, result: make(chan *RpcResult, 1)}
	h.mu.Lock()
	hc.cancels[id] = cc
	h.mu.Unlock()
	return context.WithValue(ctx, terminalRequestKey{}, &terminalRequest{host: h, conn: hc, call: cc, ctx: ctx, method: terminalReviewMethod})
}

// terminalReviewConnection installs a coordinated driver and owned writer for policy tests.
func terminalReviewConnection(t *testing.T, authorize AuthorizeFunc) (*Host, *hostConn, *terminalReviewAuthority, *terminalReviewDriver) {
	t.Helper()
	authority := &terminalReviewAuthority{}
	cfg := testHostConfig()
	cfg.Authorize = authorize
	cfg.TerminalMethods = map[string]TerminalMethodPolicy{terminalReviewMethod: {SuccessPayload: []byte("retired"), Authority: authority, ObservationTimeout: 100 * time.Millisecond}}
	h, hc, _ := newActiveHostFixture(t, cfg)
	d := &terminalReviewDriver{Transport: hc.transport, clock: &terminalReviewClock{}}
	hc.transport = d
	hc.writer = newHostWriter(d, time.Second)
	t.Cleanup(func() { _ = hc.writer.shutdown() })
	return h, hc, authority, d
}

// TestTerminalReviewUnusableRevisionRejectsBeforeFence pins the common
// nonzero/nonexhausted preflight contract without relying on adapter rejection.
func TestTerminalReviewUnusableRevisionRejectsBeforeFence(t *testing.T) {
	for _, revision := range []uint64{0, ^uint64(0)} {
		t.Run(fmt.Sprint(revision), func(t *testing.T) {
			h, hc, authority, _ := terminalReviewConnection(t, AllowAllAuthorize)
			authority.observe = func(_ context.Context, tr TerminalTransition) (TerminalObservation, error) {
				return TerminalObservation{State: TerminalActive, Transition: tr, Revision: tr.ExpectedRevision}, nil
			}
			ctx := terminalReviewRequest(t, h, hc, 1)
			if CompleteTerminalReceipt(ctx, "operation", revision) == nil {
				t.Fatal("unusable revision accepted")
			}
			if authority.commits.Load() != 0 || hc.terminalFenced.Load() {
				t.Fatal("unusable revision reached fencing or mutation")
			}
		})
	}
}

// TestTerminalReviewPublishedAuthorizationDenialPreventsReservation keeps a
// sibling's denial completion unprocessed while testing immediate revocation.
func TestTerminalReviewPublishedAuthorizationDenialPreventsReservation(t *testing.T) {
	entered, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	defer once.Do(func() { close(release) })
	h, hc, authority, driver := terminalReviewConnection(t, func(context.Context, string, string) error {
		close(entered)
		<-release
		return NewRpcError(ErrorCodeUnauthenticated, "withdrawn")
	})
	request := &RpcRequest{Method: "/example.Authority/Sibling", TimeoutMs: 3000}
	if _, _, fatal := hc.core.onFrame(mustMarshal(NewRequestFrame(1, 1, request))); fatal != nil {
		t.Fatal(fatal)
	}
	id, admitted, ok := hc.core.takePending()
	if !ok {
		t.Fatal("sibling not admitted")
	}
	if err := h.dispatch(context.Background(), driver, hc, id, admitted); err != nil {
		t.Fatal(err)
	}
	awaitSignal(t, entered, "sibling authorization")
	ctx := terminalReviewRequest(t, h, hc, 2)
	h.mu.Lock()
	hc.cancels[2].stop = func() {} // isolate sticky denial from context cancellation
	h.mu.Unlock()
	once.Do(func() { close(release) })
	// Deliberately hold the completed callback without processing it in Serve.
	completed := <-hc.completed
	hc.workers--
	if !completed.authRevoked.Load() {
		t.Fatal("sibling did not observe revocation")
	}
	_ = CompleteTerminalReceipt(ctx, "operation", 1)
	if authority.commits.Load() != 0 || driver.handoffs.Load() != 0 {
		t.Fatalf("published denial lost before completion processing: commits=%d handoffs=%d", authority.commits.Load(), driver.handoffs.Load())
	}
}

// TestTerminalReviewFailureAfterBeginPreventsCommitWithoutRequestCancel checks
// sticky failure, lost ownership and elapsed cutoff independently of cancellation.
func TestTerminalReviewFailureAfterBeginPreventsCommitWithoutRequestCancel(t *testing.T) {
	for _, fault := range []string{"unknown", "ownership", "elapsed-deadline"} {
		t.Run(fault, func(t *testing.T) {
			h, hc, authority, driver := terminalReviewConnection(t, AllowAllAuthorize)
			hc.stop = func() {} // hold request cancellation propagation independently
			driver.afterBegin = func(_ context.Context, p *TerminalPermit) {
				switch fault {
				case "unknown":
					p.Fail(terminalFailure())
				case "ownership":
					h.mu.Lock()
					delete(hc.cancels, 1)
					h.mu.Unlock()
				case "elapsed-deadline":
					driver.clock.elapsed.Store(int64(5 * time.Second))
				}
			}
			ctx := terminalReviewRequest(t, h, hc, 1)
			_ = CompleteTerminalReceipt(ctx, "operation", 1)
			if authority.commits.Load() != 0 {
				t.Fatal("Commit invoked after Begin failure with request still live")
			}
		})
	}
}

// TestTerminalReviewObservationChecksItsOwnElapsedDeadline rejects a read that
// exceeds its own trusted elapsed allowance despite a longer total budget.
func TestTerminalReviewObservationChecksItsOwnElapsedDeadline(t *testing.T) {
	clock := &terminalReviewClock{}
	authority := &terminalReviewAuthority{observe: func(_ context.Context, tr TerminalTransition) (TerminalObservation, error) {
		clock.elapsed.Store(int64(100 * time.Millisecond))
		return TerminalObservation{State: TerminalActive, Transition: tr, Revision: 1}, nil
	}}
	p := &TerminalPermit{valid: true, clock: clock, until: 5 * time.Second, wallUntil: time.Now().Add(5 * time.Second), transition: TerminalTransition{ExpectedRevision: 1}, policy: TerminalMethodPolicy{Authority: authority, ObservationTimeout: 10 * time.Millisecond}}
	if _, err := p.Observe(context.Background(), false); err == nil {
		t.Fatal("10ms observation accepted after 100ms trusted elapsed time")
	}
}

// TestTerminalReviewFailureDirectlyCancelsAdmittedCommit verifies cancellation
// is visible synchronously at Fail's return, without request teardown or polling.
func TestTerminalReviewFailureDirectlyCancelsAdmittedCommit(t *testing.T) {
	h, hc, authority, driver := terminalReviewConnection(t, AllowAllAuthorize)
	hc.stop = func() {} // cancellation cannot arrive through connection teardown
	permit := make(chan *TerminalPermit, 1)
	driver.afterBegin = func(_ context.Context, p *TerminalPermit) { permit <- p }
	entered, release := make(chan context.Context, 1), make(chan struct{})
	authority.commit = func(ctx context.Context, _ TerminalTransition) error { entered <- ctx; <-release; return ctx.Err() }
	ctx := terminalReviewRequest(t, h, hc, 1)
	done := make(chan error, 1)
	go func() { done <- CompleteTerminalReceipt(ctx, "operation", 1) }()
	commitCtx := <-entered
	if !TerminalCommitAllowed(commitCtx) || TerminalCommitAllowed(ctx) {
		t.Error("commit entry gate did not distinguish live Commit from handler scope")
	}
	(<-permit).Fail(terminalFailure())
	// Err must be visible synchronously at Fail's return, not after a watcher
	// tick or eventual cancellation of the original handler context.
	if commitCtx.Err() == nil {
		close(release)
		<-done
		t.Fatal("permit failure did not directly cancel Commit context")
	}
	if TerminalCommitAllowed(commitCtx) {
		t.Error("failed reservation remained eligible at Commit entry")
	}
	if ctx.Err() != nil {
		close(release)
		<-done
		t.Fatal("request cancellation masked direct Commit cancellation")
	}
	close(release)
	if err := <-done; err == nil {
		t.Fatal("failed Commit produced success")
	}
}

// TestTerminalReviewExpiredWriteContextPreventsCommit stalls Begin until its
// write context expires and verifies no authority mutation starts afterward.
func TestTerminalReviewExpiredWriteContextPreventsCommit(t *testing.T) {
	h, hc, authority, driver := terminalReviewConnection(t, AllowAllAuthorize)
	hc.stop = func() {}
	policy := h.cfg.terminalMethods[terminalReviewMethod]
	policy.ObservationTimeout = 10 * time.Millisecond
	h.cfg.terminalMethods[terminalReviewMethod] = policy
	var began bool
	driver.afterBegin = func(ctx context.Context, _ *TerminalPermit) { began = true; <-ctx.Done() }
	ctx, cancel := context.WithTimeout(terminalReviewRequest(t, h, hc, 1), 200*time.Millisecond)
	defer cancel()
	_ = CompleteTerminalReceipt(ctx, "operation", 1)
	if !began {
		t.Fatal("did not reach Begin's post-validation barrier")
	}
	if authority.commits.Load() != 0 {
		t.Fatal("expired write context invoked Commit")
	}
}

// TestTerminalReviewPublishedDenialPreventsSelectedHandoff publishes sibling
// revocation after result selection, independently of completion processing.
func TestTerminalReviewPublishedDenialPreventsSelectedHandoff(t *testing.T) {
	entered, release := make(chan struct{}), make(chan struct{})
	var releaseOnce sync.Once
	defer releaseOnce.Do(func() { close(release) })
	h, hc, authority, driver := terminalReviewConnection(t, func(context.Context, string, string) error {
		close(entered)
		<-release
		return NewRpcError(ErrorCodeUnauthenticated, "withdrawn")
	})
	request := &RpcRequest{Method: "/example.Authority/Sibling", TimeoutMs: 3000}
	if _, _, fatal := hc.core.onFrame(mustMarshal(NewRequestFrame(1, 1, request))); fatal != nil {
		t.Fatal(fatal)
	}
	id, admitted, ok := hc.core.takePending()
	if !ok {
		t.Fatal("sibling not admitted")
	}
	if err := h.dispatch(context.Background(), driver, hc, id, admitted); err != nil {
		t.Fatal(err)
	}
	awaitSignal(t, entered, "sibling authorization")
	driver.beforeSend = func() {
		releaseOnce.Do(func() { close(release) })
		completed := <-hc.completed // selected receipt, but denial completion remains unprocessed
		hc.workers--
		if !completed.authRevoked.Load() {
			t.Error("missing sibling withdrawal")
		}
	}
	ctx := terminalReviewRequest(t, h, hc, 2)
	if err := CompleteTerminalReceipt(ctx, "operation", 1); err == nil {
		t.Fatal("published sibling denial allowed selected receipt")
	}
	if authority.commits.Load() != 1 || driver.handoffs.Load() != 0 {
		t.Fatalf("denial handoff: commits=%d handoffs=%d", authority.commits.Load(), driver.handoffs.Load())
	}
}
