package syntra

import (
	"bytes"
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func awaitHostWriterState(t *testing.T, w *hostWriter, ready func(count, bytes int, accepting bool) bool) {
	t.Helper()
	timer := time.NewTimer(time.Second)
	defer timer.Stop()
	tick := time.NewTicker(time.Millisecond)
	defer tick.Stop()
	for {
		w.mu.Lock()
		count, bytes, accepting := w.count, w.bytes, w.accepting
		w.mu.Unlock()
		if ready(count, bytes, accepting) {
			return
		}
		select {
		case <-timer.C:
			t.Fatalf("writer state did not settle: count=%d bytes=%d accepting=%v", count, bytes, accepting)
		case <-tick.C:
		}
	}
}

func awaitHostPendingResults(t *testing.T, w *hostWriter, want int) {
	t.Helper()
	awaitHostWriterState(t, w, func(_, _ int, _ bool) bool {
		w.mu.Lock()
		defer w.mu.Unlock()
		return len(w.pending) == want
	})
}

func hostWriterSignal(t *testing.T, ch <-chan struct{}, name string) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(time.Second):
		t.Fatalf("%s did not progress while the writer was blocked", name)
	}
}

func activeHostWriter(t *testing.T, h *Host) *hostWriter {
	t.Helper()
	// Registration and ready precede creation of the writer. Synchronize by
	// sending an echo, or by waiting for a gated notification before this read.
	h.mu.Lock()
	defer h.mu.Unlock()
	for hc := range h.conns {
		return hc.writer
	}
	t.Fatal("missing host connection")
	return nil
}

func gatedHostWriterPeer(t *testing.T, cfg HostConfig) (*rawSessionPeer, *gatedNotificationTransport, func()) {
	t.Helper()
	gate := &gatedNotificationTransport{entered: make(chan struct{}), release: make(chan struct{})}
	p := newRawSessionPeer(t, cfg, func(tr Transport) Transport { gate.Transport = tr; return gate })
	var once sync.Once
	release := func() { once.Do(func() { close(gate.release) }) }
	t.Cleanup(release)
	if err := p.host.NotifyAll([]byte("writer gate")); err != nil {
		t.Fatal(err)
	}
	hostWriterSignal(t, gate.entered, "notification Send")
	return p, gate, release
}

func TestHostWriterLoopReapsCancelsAndDispatchesDuringStall(t *testing.T) {
	cancelStarted, cancelled := make(chan struct{}), make(chan struct{})
	deadlineStarted, expired := make(chan struct{}), make(chan struct{})
	fast := make(chan struct{}, 2)
	cfg := testHostConfig()
	cfg.WriteTimeout = 10 * time.Second
	cfg.WriterCapacity = 1
	cfg.Handler = func(ctx context.Context, req *RpcRequest) (*RpcResult, error) {
		switch req.GetMethod() {
		case "/example.Wait/Cancel":
			close(cancelStarted)
			<-ctx.Done()
			close(cancelled)
			return nil, ctx.Err()
		case "/example.Wait/Deadline":
			close(deadlineStarted)
			<-ctx.Done()
			close(expired)
			return nil, ctx.Err()
		default:
			fast <- struct{}{}
			return NewSuccessResult([]byte("fast")), nil
		}
	}
	p, _, release := gatedHostWriterPeer(t, cfg)
	w := activeHostWriter(t, p.host)
	p.request(t, 1, "/example.Wait/Cancel")
	hostWriterSignal(t, cancelStarted, "first handler")
	p.send(t, NewCancelFrame(1, 1))
	hostWriterSignal(t, cancelled, "peer cancellation")
	awaitHostPendingResults(t, w, 1)
	p.send(t, NewRequestFrame(1, 2, &RpcRequest{Method: "/example.Wait/Deadline", TimeoutMs: 30}))
	hostWriterSignal(t, deadlineStarted, "deadline handler")
	hostWriterSignal(t, expired, "handler deadline")
	// A selected deadline result waiting while Send is held proves that the
	// core/session expiry path progressed, not only the handler's context timer.
	awaitHostPendingResults(t, w, 2)
	p.request(t, 3, "/example.Echo/Echo")
	hostWriterSignal(t, fast, "subsequent dispatch")
	awaitHostPendingResults(t, w, 3)
	release()
	if f := p.recv(t); BodyKindOf(f) != BodyKindNotification {
		t.Fatalf("FIFO gate frame = %v", f)
	}
	assertTerminalCode(t, p.recv(t), 1, ErrorCodeCancelled)
	assertTerminalCode(t, p.recv(t), 2, ErrorCodeDeadlineExceeded)
	if f := p.recv(t); f.GetRequestId() != 3 || string(f.GetResult().GetPayload()) != "fast" {
		t.Fatalf("subsequent result = %v", f)
	}
	p.request(t, 4, "/example.Echo/Echo")
	if f := p.recv(t); f.GetRequestId() != 4 || !validSuccess(f.GetResult()) {
		t.Fatalf("duplicate terminal result or broken correlation: %v", f)
	}
}

// writerProbe holds the first Send and records actual completions. It does not
// parse frames, allowing exact byte/count boundary tests without codec overhead.
type writerProbe struct {
	entered chan struct{}
	release chan struct{}
	closed  chan struct{}
	sent    chan []byte
	enter   sync.Once
	close   sync.Once
	active  atomic.Int32
	peak    atomic.Int32
}

func newWriterProbe() *writerProbe {
	return &writerProbe{
		entered: make(chan struct{}), release: make(chan struct{}), closed: make(chan struct{}),
		sent: make(chan []byte, hostWriterMaxFrames),
	}
}

func (p *writerProbe) Send(ctx context.Context, raw []byte) error {
	active := p.active.Add(1)
	defer p.active.Add(-1)
	for {
		peak := p.peak.Load()
		if active <= peak || p.peak.CompareAndSwap(peak, active) {
			break
		}
	}
	p.enter.Do(func() { close(p.entered) })
	select {
	case <-p.release:
	case <-p.closed:
		return errors.New("probe closed")
	case <-ctx.Done():
		return ctx.Err()
	}
	copyOfFrame := append([]byte(nil), raw...)
	select {
	case p.sent <- copyOfFrame:
		return nil
	case <-p.closed:
		return errors.New("probe closed")
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (p *writerProbe) Recv(ctx context.Context) ([]byte, error) {
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-p.closed:
		return nil, errors.New("probe closed")
	}
}

func (p *writerProbe) Close() error {
	p.close.Do(func() { close(p.closed) })
	return nil
}

func TestHostWriterFIFOOwnsSnapshotsAndDrainsActualSends(t *testing.T) {
	probe := newWriterProbe()
	w := newHostWriter(probe, 10*time.Second)
	t.Cleanup(func() { _ = w.shutdown() })
	frame := []byte("first")
	if err := w.enqueue(frame); err != nil {
		t.Fatal(err)
	}
	hostWriterSignal(t, probe.entered, "first Send")
	frame[0] = 'X'
	for _, frame := range []string{"second", "third"} {
		if err := w.enqueue([]byte(frame)); err != nil {
			t.Fatal(err)
		}
	}
	drained := make(chan error, 1)
	ctx, stop := context.WithTimeout(context.Background(), time.Second)
	defer stop()
	go func() { drained <- w.drain(ctx) }()
	awaitHostWriterState(t, w, func(count, _ int, accepting bool) bool { return count == 3 && !accepting })
	select {
	case err := <-drained:
		t.Fatalf("drain acknowledged enqueue before Send completed: %v", err)
	default:
	}
	if err := w.enqueue([]byte("late")); callCode(t, err) != ErrorCodeFailedPrecondition {
		t.Fatalf("sealed admission = %v", err)
	}
	close(probe.release)
	if err := runtimeAwait(t, drained); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"first", "second", "third"} {
		select {
		case got := <-probe.sent:
			if string(got) != want {
				t.Fatalf("FIFO/snapshot = %q, want %q", got, want)
			}
		default:
			t.Fatalf("drain returned before %q was sent", want)
		}
	}
	if probe.peak.Load() != 1 {
		t.Fatalf("concurrent Send calls = %d", probe.peak.Load())
	}
	if err := w.shutdown(); err != nil {
		t.Fatal(err)
	}
	hostWriterSignal(t, w.done, "writer join")
}

func TestHostWriterPendingResultOwnsSnapshot(t *testing.T) {
	probe := newWriterProbe()
	w := newBoundedHostWriter(probe, time.Second, 1, 1)
	t.Cleanup(func() { _ = w.shutdown() })
	if err := w.enqueue([]byte("active")); err != nil {
		t.Fatal(err)
	}
	hostWriterSignal(t, probe.entered, "active Send")
	payload := []byte("selected")
	if err := w.enqueueOutput(selectedHostOutput(1, 7, NewSuccessResult(payload), nil)); err != nil {
		t.Fatal(err)
	}
	payload[0] = 'X'
	close(probe.release)
	ctx, stop := context.WithTimeout(context.Background(), time.Second)
	defer stop()
	if err := w.drain(ctx); err != nil {
		t.Fatal(err)
	}
	if got := len(probe.sent); got != 2 {
		t.Fatalf("drain completed with only %d of 2 sends", got)
	}
	if raw := <-probe.sent; string(raw) != "active" {
		t.Fatalf("pending result bypassed active frame: %q", raw)
	}
	frame, err := UnmarshalFrame(<-probe.sent)
	if err != nil || frame.GetRequestId() != 7 || string(frame.GetResult().GetPayload()) != "selected" {
		t.Fatalf("pending result did not retain its selected snapshot: %v %v", frame, err)
	}
}

func TestHostWriterBoundsIncludeActiveFrameAndDiscardOnShutdown(t *testing.T) {
	for _, bound := range []string{"count", "bytes"} {
		t.Run(bound, func(t *testing.T) {
			probe := newWriterProbe()
			w := newHostWriter(probe, 10*time.Second)
			t.Cleanup(func() { _ = w.shutdown() })
			frame := []byte{1}
			admitted := hostWriterMaxFrames
			if bound == "bytes" {
				frame = make([]byte, MaxFrameBytes/2)
				admitted = hostWriterMaxBytes / len(frame)
			}
			if err := w.enqueue(frame); err != nil {
				t.Fatal(err)
			}
			hostWriterSignal(t, probe.entered, "active Send")
			for i := 1; i < admitted; i++ {
				if err := w.enqueue(frame); err != nil {
					t.Fatalf("frame %d rejected before cap: %v", i, err)
				}
			}
			awaitHostWriterState(t, w, func(count, bytes int, _ bool) bool {
				return count == admitted && bytes == admitted*len(frame)
			})
			if err := w.enqueue([]byte{2}); callCode(t, err) != ErrorCodeResourceExhausted {
				t.Fatalf("saturated admission = %v", err)
			}
			if err := runtimeAwait(t, w.fatal); callCode(t, err) != ErrorCodeResourceExhausted {
				t.Fatalf("saturation fatal = %v", err)
			}
			if err := w.shutdown(); err != nil {
				t.Fatal(err)
			}
			hostWriterSignal(t, w.done, "writer shutdown")
			awaitHostWriterState(t, w, func(count, bytes int, accepting bool) bool {
				return count == 0 && bytes == 0 && !accepting
			})
			if len(w.frames) != 0 || len(probe.sent) != 0 || probe.active.Load() != 0 {
				t.Fatal("shutdown retained or delivered discarded frames, or left Send running")
			}
		})
	}
}

func TestHostWriterSelectedResultSaturationTerminatesServeResourceExhausted(t *testing.T) {
	for _, tc := range []struct {
		name    string
		payload []byte
		pending int
	}{
		{name: "count", pending: DefaultConcurrentRPCs},
		{name: "bytes", payload: make([]byte, MaxFrameBytes/2), pending: 15},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := testHostConfig()
			cfg.WriteTimeout, cfg.WriterCapacity = 10*time.Second, 1
			cfg.Handler = func(context.Context, *RpcRequest) (*RpcResult, error) {
				return NewSuccessResult(tc.payload), nil
			}
			p, _, _ := gatedHostWriterPeer(t, cfg)
			w := activeHostWriter(t, p.host)
			for i := 1; i <= tc.pending; i++ {
				p.request(t, uint64(i), "/example.Echo/Echo")
				awaitHostPendingResults(t, w, i)
			}
			p.request(t, uint64(tc.pending+1), "/example.Echo/Echo")
			err := runtimeAwait(t, p.done)
			p.done <- err
			if callCode(t, err) != ErrorCodeResourceExhausted {
				t.Fatalf("saturation Serve result = %v", err)
			}
			hostWriterSignal(t, w.done, "saturated writer join")
			awaitHostPendingResults(t, w, 0)
			runtimeAssertPeerClosed(t, p.peer)
		})
	}
}

func TestTryNotifyFullWriterLeavesConnectionUsable(t *testing.T) {
	for _, tc := range []struct {
		name    string
		limit   int
		payload []byte
		queued  int
	}{
		{name: "count", limit: 2, payload: []byte("try notify"), queued: 1},
		{name: "bytes", limit: hostWriterMaxFrames, payload: make([]byte, MaxFrameBytes/2), queued: 15},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := testHostConfig()
			cfg.WriterCapacity = tc.limit
			cfg.Handler = func(context.Context, *RpcRequest) (*RpcResult, error) {
				return NewSuccessResult(tc.payload), nil
			}
			p, _, release := gatedHostWriterPeer(t, cfg)
			w := activeHostWriter(t, p.host)
			for _, mu := range []*sync.Mutex{&p.host.mu, &w.mu} {
				mu.Lock()
				done := make(chan error, 1)
				go func() { done <- p.host.TryNotify(tc.payload) }()
				select {
				case err := <-done:
					mu.Unlock()
					if callCode(t, err) != ErrorCodeResourceExhausted {
						t.Fatalf("contended TryNotify: %v", err)
					}
				case <-time.After(time.Second):
					mu.Unlock()
					<-done
					t.Fatal("TryNotify waited for admission lock")
				}
			}
			attemptUntil := time.Now().Add(time.Second)
			for i := 0; i < tc.queued; i++ {
				for {
					err := p.host.TryNotify(tc.payload)
					if err == nil {
						break
					}
					if callCode(t, err) != ErrorCodeResourceExhausted || !time.Now().Before(attemptUntil) {
						t.Fatalf("frame %d rejected with space available: %v", i, err)
					}
					time.Sleep(time.Millisecond)
				}
			}
			awaitHostWriterState(t, w, func(count, _ int, accepting bool) bool {
				return count == tc.queued+1 && accepting
			})
			if err := p.host.TryNotify(tc.payload); callCode(t, err) != ErrorCodeResourceExhausted {
				t.Fatalf("full TryNotify: %v", err)
			}
			if err := p.host.NotifyAll(tc.payload); callCode(t, err) != ErrorCodeResourceExhausted {
				t.Fatalf("broadcast bypassed shared writer bound: %v", err)
			}
			p.request(t, 1, "/example.Echo/Echo")
			awaitHostPendingResults(t, w, 1)
			awaitHostWriterState(t, w, func(count, _ int, accepting bool) bool {
				return count == tc.queued+1 && accepting
			})
			if err := p.host.TryNotify(nil); callCode(t, err) != ErrorCodeResourceExhausted {
				t.Fatalf("new notification bypassed pending RPC result: %v", err)
			}
			release()
			if got := p.recv(t).GetNotification(); string(got.GetPayload()) != "writer gate" {
				t.Fatal("active notification did not drain first")
			}
			for i := 0; i < tc.queued; i++ {
				if got := p.recv(t).GetNotification(); got == nil || !bytes.Equal(got.GetPayload(), tc.payload) {
					t.Fatalf("wrong notification %d", i)
				}
			}
			if got := p.recv(t); got.GetRequestId() != 1 || !validSuccess(got.GetResult()) || !bytes.Equal(got.GetResult().GetPayload(), tc.payload) {
				t.Fatal("selected RPC result lost while waiting for writer capacity")
			}
			p.request(t, 2, "/example.Echo/Echo")
			if got := p.recv(t); got.GetRequestId() != 2 || !validSuccess(got.GetResult()) {
				t.Fatal("connection unusable after the writer recovered")
			}
		})
	}
}

type notificationFenceTransport struct {
	Transport
	fenced atomic.Bool
}

func (t *notificationFenceTransport) WithOrdinaryWork(_ bool, admit func()) (bool, bool) {
	if t.fenced.Load() {
		return false, false
	}
	admit()
	return true, false
}

func TestTryNotifyChecksCarrierBeforeQueueAdmission(t *testing.T) {
	gate := new(notificationFenceTransport)
	p := newRawSessionPeer(t, testHostConfig(), func(tr Transport) Transport { gate.Transport = tr; return gate })
	p.request(t, 1, "/example.Echo/Echo")
	if got := p.recv(t); got.GetRequestId() != 1 || !validSuccess(got.GetResult()) {
		t.Fatalf("fixture did not become ready: %v", got)
	}
	gate.fenced.Store(true) // leave the Host live; the pump hasn't seen retirement
	if err := p.host.TryNotify(nil); callCode(t, err) != ErrorCodeUnavailable {
		t.Fatalf("TryNotify after carrier fence: %v", err)
	}
	if p.host.HasReadyConnection() {
		t.Fatal("fenced carrier was still reported ready")
	}
	w := activeHostWriter(t, p.host)
	awaitHostWriterState(t, w, func(count, _ int, accepting bool) bool { return count == 0 && accepting })
}

func TestNotifyHonorsLegacyOrdinaryWorkFence(t *testing.T) {
	gate := new(admissionFenceTransport)
	p := newRawSessionPeer(t, testHostConfig(), func(tr Transport) Transport { gate.Transport = tr; return gate })
	p.request(t, 1, "/example.Echo/Echo")
	if got := p.recv(t); got.GetRequestId() != 1 || !validSuccess(got.GetResult()) {
		t.Fatalf("fixture did not become ready: %v", got)
	}
	if !p.host.HasReadyConnection() {
		t.Fatal("unfenced legacy transport reported unavailable")
	}
	gate.fenced.Store(true)
	if p.host.HasReadyConnection() {
		t.Fatal("legacy transport reported ready after fencing")
	}
	for _, err := range []error{p.host.TryNotify(nil), p.host.Notify(p.ctx, nil)} {
		if callCode(t, err) != ErrorCodeUnavailable {
			t.Fatalf("notification after legacy fence: %v", err)
		}
	}
}

func TestNotifyWaitsForSpaceAndHonorsCancellation(t *testing.T) {
	cfg := testHostConfig()
	cfg.WriterCapacity = 1
	p, _, release := gatedHostWriterPeer(t, cfg)
	w := activeHostWriter(t, p.host)
	waiting := func() {
		t.Helper()
		ctx, cancel := context.WithTimeout(p.ctx, time.Second)
		defer cancel()
		for ctx.Err() == nil {
			w.mu.Lock()
			wait := w.space
			w.mu.Unlock()
			if wait != nil {
				return
			}
			time.Sleep(time.Millisecond)
		}
		t.Fatal("notification didn't wait on the full queue")
	}
	ctx, cancel := context.WithCancel(p.ctx)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- p.host.Notify(ctx, []byte("cancelled")) }()
	waiting()
	cancel()
	if err := runtimeAwait(t, done); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled Notify: %v", err)
	}
	go func() { done <- p.host.Notify(p.ctx, []byte("after space")) }()
	release()
	if err := runtimeAwait(t, done); err != nil {
		t.Fatal(err)
	}
	if got := string(p.recv(t).GetNotification().GetPayload()); got != "writer gate" {
		t.Fatalf("first notification: %q", got)
	}
	if got := string(p.recv(t).GetNotification().GetPayload()); got != "after space" {
		t.Fatalf("next notification: %q", got)
	}
}

func TestHostWriterRevocationCancelsCallbacksBeforeBoundedDrain(t *testing.T) {
	for _, releaseWriter := range []bool{true, false} {
		t.Run(map[bool]string{true: "delivered", false: "drain-timeout"}[releaseWriter], func(t *testing.T) {
			running, cancelled := make(chan struct{}), make(chan struct{})
			var effects atomic.Int32
			cfg := testHostConfig()
			cfg.WriteTimeout = 10 * time.Second
			cfg.Authorize = func(_ context.Context, _, method string) error {
				if method == "/example.Auth/Revoke" {
					return NewRpcError(ErrorCodeUnauthenticated, "private revocation details")
				}
				return nil
			}
			cfg.Handler = func(ctx context.Context, req *RpcRequest) (*RpcResult, error) {
				if req.GetMethod() == "/example.Auth/Hold" {
					close(running)
					<-ctx.Done()
					close(cancelled)
					return nil, ctx.Err()
				}
				effects.Add(1)
				return NewSuccessResult(nil), nil
			}
			p, _, release := gatedHostWriterPeer(t, cfg)
			w := activeHostWriter(t, p.host)
			p.request(t, 1, "/example.Auth/Hold")
			hostWriterSignal(t, running, "in-flight handler")
			p.request(t, 2, "/example.Auth/Revoke")
			hostWriterSignal(t, cancelled, "revoked handler cancellation")
			if releaseWriter {
				release()
				if f := p.recv(t); BodyKindOf(f) != BodyKindNotification {
					t.Fatalf("FIFO notification = %v", f)
				}
				assertTerminalCode(t, p.recv(t), 2, ErrorCodeUnauthenticated)
				assertTerminalCode(t, p.recv(t), 1, ErrorCodeUnauthenticated)
			}
			err := runtimeAwait(t, p.done)
			p.done <- err
			want := ErrorCodeUnavailable
			if releaseWriter {
				want = ErrorCodeUnauthenticated
			}
			if callCode(t, err) != want {
				t.Fatalf("revocation drain = %v, want %v", err, want)
			}
			if effects.Load() != 0 {
				t.Fatal("revoked callback started handler effects")
			}
			hostWriterSignal(t, w.done, "revoked writer join")
			runtimeAssertPeerClosed(t, p.peer)
		})
	}
}

func TestHostWriterGracefulCancellationDrainsOrDiscardsWithinBound(t *testing.T) {
	for _, releaseWriter := range []bool{true, false} {
		t.Run(map[bool]string{true: "drained", false: "discarded"}[releaseWriter], func(t *testing.T) {
			cfg := testHostConfig()
			cfg.WriteTimeout = 10 * time.Second
			cfg.WriterCapacity = 1
			h, err := OpenHost(cfg)
			if err != nil {
				t.Fatal(err)
			}
			a, b := LoopbackPair()
			baseCtx, stopBase := context.WithTimeout(context.Background(), 3*time.Second)
			defer stopBase()
			serveCtx, stopServe := context.WithCancel(baseCtx)
			gate := &gatedNotificationTransport{Transport: a, entered: make(chan struct{}), release: make(chan struct{})}
			var once sync.Once
			release := func() { once.Do(func() { close(gate.release) }) }
			p := &rawSessionPeer{host: h, peer: b, ctx: baseCtx, done: make(chan error, 1)}
			t.Cleanup(func() {
				release()
				stopServe()
				_ = h.Close()
				_ = b.Close()
				_ = runtimeAwait(t, p.done)
			})
			go func() { p.done <- h.Serve(serveCtx, gate) }()
			p.send(t, NewHelloFrame(&ClientHello{MinVersion: 1, MaxVersion: 1}, 1))
			if f := p.recv(t); BodyKindOf(f) != BodyKindReady {
				t.Fatalf("ready = %v", f)
			}
			if err := h.NotifyAll([]byte("graceful gate")); err != nil {
				t.Fatal(err)
			}
			hostWriterSignal(t, gate.entered, "graceful Send")
			w := activeHostWriter(t, h)
			p.request(t, 1, "/example.Echo/Echo")
			awaitHostPendingResults(t, w, 1)
			stopServe()
			if releaseWriter {
				release()
				if f := p.recv(t); BodyKindOf(f) != BodyKindNotification {
					t.Fatalf("graceful FIFO = %v", f)
				}
				if f := p.recv(t); f.GetRequestId() != 1 || !validSuccess(f.GetResult()) {
					t.Fatalf("graceful terminal result = %v", f)
				}
			}
			err = runtimeAwait(t, p.done)
			p.done <- err
			if err != nil {
				t.Fatalf("graceful Serve = %v", err)
			}
			hostWriterSignal(t, w.done, "graceful writer join")
			runtimeAssertPeerClosed(t, b)
			if !releaseWriter {
				// Clean shutdown is not delivery acknowledgement: an unfinished
				// writer drain must still fail after its frames were discarded.
				if err := w.drain(context.Background()); callCode(t, err) != ErrorCodeUnavailable {
					t.Fatalf("discarded frames acknowledged as delivered: %v", err)
				}
			}
		})
	}
}
