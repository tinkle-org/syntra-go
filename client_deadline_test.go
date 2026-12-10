package syntra

import (
	"context"
	"math"
	"sync"
	"testing"
	"time"
)

type clientElapsedTransport struct {
	Transport
	clock TerminalClock
}

func (t *clientElapsedTransport) TerminalClock() TerminalClock { return t.clock }

type clientElapsedSample struct {
	terminalReviewClock
	sampled chan struct{}
	once    sync.Once
}

func (c *clientElapsedSample) Age() time.Duration {
	age := c.terminalReviewClock.Age()
	c.once.Do(func() { close(c.sampled) })
	return age
}

func TestClientElapsedBudgetStartsBeforeReady(t *testing.T) {
	clock := &clientElapsedSample{sampled: make(chan struct{})}
	c, err := OpenClient(ClientConfig{})
	if err != nil {
		t.Fatal(err)
	}
	base, peer := LoopbackPair()
	ctx, stop := context.WithTimeout(context.Background(), 2*time.Second)
	defer stop()
	run := make(chan error, 1)
	go func() { run <- c.Run(ctx, &clientElapsedTransport{Transport: base, clock: clock}) }()
	t.Cleanup(func() {
		_ = c.Close()
		<-run
	})
	_ = alignmentRecv(t, ctx, peer) // Hold Ready until the call finishes.
	result := make(chan error, 1)
	go func() { _, err := c.Call(ctx, "/example.Echo/Echo", nil, 30_000); result <- err }()
	select {
	case <-clock.sampled:
	case <-ctx.Done():
		t.Fatal("call did not sample the clock before Ready")
	}
	// The caller's effective two-second cutoff must project into elapsed
	// time even though the requested RPC budget is much longer.
	clock.elapsed.Add(int64(3 * time.Second))
	select {
	case err := <-result:
		alignmentCode(t, err, ErrorCodeDeadlineExceeded)
		if ctx.Err() != nil {
			t.Fatal("caller deadline, not the elapsed clock, ended the call")
		}
	case <-ctx.Done():
		t.Fatal("the elapsed deadline did not end the call")
	}
}

func TestClientQueuedElapsedHandoff(t *testing.T) {
	for _, tc := range []struct {
		name string
		jump time.Duration
	}{
		{"reduced", 17500 * time.Millisecond},
		{"expired", 21 * time.Second},
	} {
		t.Run(tc.name, func(t *testing.T) {
			clock := &terminalReviewClock{}
			gate := &alignmentGatedSend{entered: make(chan struct{}), release: make(chan struct{})}
			c, peer, ctx := alignmentClient(t, ClientConfig{}, func(base Transport) Transport {
				gate.Transport = base
				return &clientElapsedTransport{Transport: gate, clock: clock}
			})
			callCtx := context.WithoutCancel(ctx) // isolate the requested budgets from the test watchdog
			first := make(chan error, 1)
			go func() { _, err := c.Call(callCtx, "/example.Echo/First", nil, 60_000); first <- err }()
			select {
			case <-gate.entered:
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
			queued := make(chan error, 1)
			go func() { _, err := c.Call(callCtx, "/example.Echo/Queued", nil, 20_000); queued <- err }()
			// Hold the pump on an inbound frame so its periodic reap cannot
			// mask a stale handoff. The writer does not use this gate.
			c.coreLifecycleMu.Lock()
			defer c.coreLifecycleMu.Unlock()
			if err := peer.Send(ctx, mustMarshal(NewNotificationFrame(1, &Notification{Payload: []byte("barrier")}))); err != nil {
				t.Fatal(err)
			}
			tick := time.NewTicker(time.Millisecond)
			defer tick.Stop()
			for len(c.writes) != 1 {
				select {
				case <-tick.C:
				case <-ctx.Done():
					t.Fatal("call did not reach the emission queue")
				}
			}
			clock.elapsed.Add(int64(tc.jump))
			close(gate.release)
			f := alignmentRecv(t, ctx, peer)
			if f.GetRequest().GetMethod() != "/example.Echo/First" {
				t.Fatal("unexpected first request", f)
			}
			if tc.name == "expired" {
				select {
				case err := <-queued:
					alignmentCode(t, err, ErrorCodeDeadlineExceeded)
					if ctx.Err() != nil {
						t.Fatal("the caller timeout masked queued expiry")
					}
				case <-ctx.Done():
					t.Fatal("writer did not resolve the expired request")
				}
				probe := make(chan error, 1)
				go func() { _, err := c.Call(callCtx, "/example.Echo/Probe", nil, 20_000); probe <- err }()
				if f := alignmentRecv(t, ctx, peer); f.GetRequest().GetMethod() != "/example.Echo/Probe" {
					t.Fatal("expired call emitted a frame", f)
				}
			} else {
				f = alignmentRecv(t, ctx, peer)
				if ms := f.GetRequest().GetTimeoutMs(); ms == 0 || ms > 2500 {
					t.Fatalf("wire budget = %d ms, want (0, 2500]", ms)
				}
			}
		})
	}
}

func TestClientElapsedResultSelection(t *testing.T) {
	for _, selected := range []bool{false, true} {
		clock := &terminalReviewClock{}
		c, peer, ctx := alignmentClient(t, ClientConfig{}, func(base Transport) Transport {
			return &clientElapsedTransport{Transport: base, clock: clock}
		})
		type answer struct {
			payload []byte
			err     error
		}
		result := make(chan answer, 1)
		go func() {
			payload, err := c.Call(ctx, "/example.Echo/Echo", nil, 30_000)
			result <- answer{payload, err}
		}()
		id := alignmentRecv(t, ctx, peer).GetRequestId()
		// Select directly at the core so periodic reaping or normal delivery
		// cannot hide whether the selection itself respects the elapsed cutoff.
		c.mu.Lock()
		if !selected {
			clock.elapsed.Add(int64(31 * time.Second))
		}
		ids, _, fatal := c.core.onFrame(mustMarshal(NewResultFrame(1, id, NewSuccessResult([]byte("selected")))))
		if selected {
			clock.elapsed.Add(int64(31 * time.Second))
		}
		c.failWaitersLocked(ErrorCodeUnavailable, "later teardown")
		c.mu.Unlock()
		if fatal != nil || len(ids) != 1 {
			t.Fatalf("selection = %v, %v", ids, fatal)
		}
		got := <-result
		if selected {
			if got.err != nil || string(got.payload) != "selected" {
				t.Fatalf("selected result = %q, %v", got.payload, got.err)
			}
		} else {
			alignmentCode(t, got.err, ErrorCodeDeadlineExceeded)
		}
	}
}

func TestClientIDExhaustionRetiresUnresolvedCalls(t *testing.T) {
	c, peer, ctx := alignmentClient(t, ClientConfig{}, nil)
	c.nextID.Store(math.MaxUint64 - 2)
	selected, unresolved := make(chan error, 1), make(chan error, 1)
	go func() { _, err := c.Call(ctx, "/example.Echo/Selected", nil, 30_000); selected <- err }()
	selectedID := alignmentRecv(t, ctx, peer).GetRequestId()
	go func() { _, err := c.Call(ctx, "/example.Echo/Unresolved", nil, 30_000); unresolved <- err }()
	if id := alignmentRecv(t, ctx, peer).GetRequestId(); id != math.MaxUint64 {
		t.Fatalf("last ID = %d, want %d", id, uint64(math.MaxUint64))
	}
	if ids, _, fatal := c.core.onFrame(mustMarshal(NewResultFrame(1, selectedID, NewSuccessResult(nil)))); fatal != nil || len(ids) != 1 {
		t.Fatalf("selection = %v, %v", ids, fatal)
	}
	_, err := c.Call(ctx, "/example.Echo/Exhausted", nil, 30_000)
	alignmentCode(t, err, ErrorCodeResourceExhausted)
	alignmentCode(t, c.TerminalError(), ErrorCodeResourceExhausted)
	alignmentCode(t, <-unresolved, ErrorCodeUnavailable)
	if err := <-selected; err != nil {
		t.Fatal("exhaustion overwrote selected result:", err)
	}
	if !c.IsClosed() {
		t.Fatal("exhausted ID space did not retire the connection")
	}
	if _, err := peer.Recv(ctx); err == nil || ctx.Err() != nil {
		t.Fatal("peer was not closed by request-ID exhaustion:", err)
	}
}

func TestClientWithdrawalSettlesOnlyCorrelatedRPCAsUnauthenticated(t *testing.T) {
	for _, expired := range []bool{false, true} {
		name := "live"
		if expired {
			name = "expired"
		}
		t.Run(name, func(t *testing.T) {
			c, err := OpenClient(ClientConfig{})
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			if _, err := c.core.helloFrame(); err != nil {
				t.Fatal(err)
			}
			if _, err := c.core.activate(mustMarshal(NewReadyFrame(1, &ServerReady{ConnectionId: "test"}))); err != nil {
				t.Fatal(err)
			}
			clock := &terminalReviewClock{}
			var waiters [4]chan *RpcResult
			for i := range waiters {
				id := uint64(i + 1)
				deadline := clientCallDeadline{at: time.Now().Add(time.Minute), clock: clock, until: time.Minute}
				if i == 2 || i == 0 && expired {
					deadline.until = time.Second
				}
				if _, err := c.core.beginCall(id, "/example.Echo/Echo", nil, 3000, deadline); err != nil {
					t.Fatal(err)
				}
				waiters[i] = make(chan *RpcResult, 1)
				c.waiters[id] = waiters[i]
			}
			if ids, _, fatal := c.core.onFrame(mustMarshal(NewResultFrame(1, 4, NewSuccessResult([]byte("selected"))))); len(ids) != 1 || fatal != nil {
				t.Fatalf("result selection = %v, %v", ids, fatal)
			}
			deny := func(id uint64) error {
				return c.ingest(mustMarshal(NewResultFrame(1, id, NewWireErrorResult(ErrorCodeUnauthenticated, "denied"))))
			}
			if err := deny(42); err != nil {
				t.Fatalf("uncorrelated denial retired connection: %v", err)
			}
			clock.elapsed.Store(int64(2 * time.Second))
			alignmentCode(t, deny(1), ErrorCodeUnauthenticated)
			alignmentCode(t, c.TerminalError(), ErrorCodeUnauthenticated)
			want := ErrorCodeUnauthenticated
			if expired {
				want = ErrorCodeDeadlineExceeded
			}
			_, err = finishCall(<-waiters[0])
			alignmentCode(t, err, want)
			sibling := (<-waiters[1]).GetError()
			if sibling.GetCode() != ErrorCodeUnavailable || sibling.GetMessage() != clientOutcomeUnknown {
				t.Fatalf("sibling result = %v", sibling)
			}
			_, err = finishCall(<-waiters[2])
			alignmentCode(t, err, ErrorCodeDeadlineExceeded)
			if out, err := finishCall(<-waiters[3]); string(out) != "selected" || err != nil {
				t.Fatalf("previously selected result = %q, %v", out, err)
			}
		})
	}
}
