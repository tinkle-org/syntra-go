package syntra

import (
	"context"
	"sync/atomic"
	"testing"
	"time"
)

func TestHostPrincipalChangeRefusalKeepsBinding(t *testing.T) {
	const change = "/example.Auth/Change"
	cfg := testHostConfig()
	cfg.Authorize = func(_ context.Context, principal, method string) error {
		if principal != "test-principal" {
			t.Errorf("bound principal changed to %q", principal)
		}
		if method == change {
			return NewRpcError(ErrorCodeFailedPrecondition, "private policy diagnostic")
		}
		return nil
	}
	cfg.Handler = func(ctx context.Context, req *RpcRequest) (*RpcResult, error) {
		if req.GetMethod() == change {
			t.Error("principal change reached the handler")
		}
		return echoHandler(ctx, req)
	}
	p := newRawSessionPeer(t, cfg, nil)
	p.request(t, 1, change)
	refusal := p.recv(t)
	assertTerminalCode(t, refusal, 1, ErrorCodeFailedPrecondition)
	if got := refusal.GetResult().GetError().GetMessage(); got != "syntra: principal change not permitted" {
		t.Fatalf("unsanitized principal-change refusal: %q", got)
	}
	p.request(t, 2, "/example.Echo/Echo")
	if frame := p.recv(t); frame.GetRequestId() != 2 || !validSuccess(frame.GetResult()) {
		t.Fatalf("original binding not usable after refusal: %v", frame)
	}
}

func TestHostHandlerPanicRetiresPeerAndRetainsLiveWork(t *testing.T) {
	const hold = "/example.Echo/Hold"
	started, canceled, release := make(chan struct{}), make(chan struct{}), make(chan struct{})
	cfg := testHostConfig()
	cfg.ExecutionBudget, _ = NewExecutionBudget(2)
	cfg.OutputBudget, _ = NewOutputBudget(2048, 1024)
	cfg.Handler = func(ctx context.Context, req *RpcRequest) (*RpcResult, error) {
		if req.GetMethod() != hold {
			panic("private handler diagnostic")
		}
		close(started)
		<-ctx.Done()
		close(canceled)
		<-release
		return NewSuccessResult(nil), nil
	}
	p := newRawSessionPeer(t, cfg, nil)
	released := false
	defer func() {
		if !released {
			close(release)
		}
	}()
	p.request(t, 1, hold)
	awaitSignal(t, started, "sibling handler start")
	p.request(t, 2, "/example.Echo/Panic")
	awaitSignal(t, canceled, "sibling cancellation")
	runtimeAssertPeerClosed(t, p.peer) // Panic is a local terminal error, not a wire result.
	err := runtimeAwait(t, p.done)
	p.done <- err
	alignmentCode(t, err, ErrorCodeInternal)
	if err.Error() != NewRpcError(ErrorCodeInternal, "syntra: host handler panicked").Error() {
		t.Fatalf("unsanitized handler failure: %v", err)
	}
	if live, bytes := cfg.ExecutionBudget.Live(), cfg.OutputBudget.BytesInUse(); live != 1 || bytes != 1024 {
		t.Fatalf("retained sibling charges = %d workers, %d bytes", live, bytes)
	}
	if err := p.host.Close(); err != nil {
		t.Fatalf("panic closed the host factory: %v", err)
	}
	close(release)
	released = true
	awaitSignal(t, p.host.Done(), "retained sibling join")
	if live, bytes := cfg.ExecutionBudget.Live(), cfg.OutputBudget.BytesInUse(); live != 0 || bytes != 0 {
		t.Fatalf("charges after join = %d workers, %d bytes", live, bytes)
	}
}

func TestHostLivePolicyRunsBeforeHandlerCapacityRejection(t *testing.T) {
	const hold = "/example.Echo/Hold"
	const allow = "/example.Echo/Allow"
	const deny = "/example.Echo/Deny"
	const revoke = "/example.Echo/Revoke"
	for _, shared := range []bool{false, true} {
		name, live := "connection", MaxConcurrentRPCs
		if shared {
			name, live = "shared", 1
		}
		t.Run(name, func(t *testing.T) {
			clock := &terminalReviewClock{}
			var authorized atomic.Int32
			started := make(chan struct{}, live)
			cfg := testHostConfig()
			cfg.MaxConcurrent = MaxConcurrentRPCs
			if shared {
				cfg.ExecutionBudget, _ = NewExecutionBudget(live)
			}
			cfg.Authorize = func(_ context.Context, _, method string) error {
				switch method {
				case allow:
					authorized.Add(1)
				case deny:
					return NewRpcError(ErrorCodePermissionDenied, "private")
				case revoke:
					// Only this request has the short cutoff: its result must
					// be a timeout, but withdrawal must still retire the binding.
					clock.elapsed.Add(int64(2 * time.Second))
					return NewRpcError(ErrorCodeUnauthenticated, "private")
				}
				return nil
			}
			cfg.Handler = func(ctx context.Context, req *RpcRequest) (*RpcResult, error) {
				if req.GetMethod() != hold {
					t.Errorf("unexpected effects for rejected request: %v", req.GetMethod())
					return NewSuccessResult(nil), nil
				}
				started <- struct{}{}
				<-ctx.Done()
				return nil, ctx.Err()
			}
			p := newRawSessionPeer(t, cfg, func(base Transport) Transport {
				return &terminalReviewDriver{Transport: base, clock: clock}
			})
			for id := 1; id <= live; id++ {
				p.send(t, NewRequestFrame(1, uint64(id), &RpcRequest{Method: hold, TimeoutMs: 20_000}))
			}
			for range live {
				awaitSignal(t, started, "handler capacity to fill")
			}
			id := uint64(live) + 1
			p.request(t, id, allow)
			assertTerminalCode(t, p.recv(t), id, ErrorCodeResourceExhausted)
			if authorized.Load() != 1 {
				t.Fatal("capacity refusal bypassed live authorization")
			}
			p.request(t, id+1, deny)
			assertTerminalCode(t, p.recv(t), id+1, ErrorCodePermissionDenied)
			p.send(t, NewRequestFrame(1, id+2, &RpcRequest{Method: revoke, TimeoutMs: 1000}))
			assertTerminalCode(t, p.recv(t), id+2, ErrorCodeDeadlineExceeded)
			seen := make(map[uint64]bool, live)
			for range live {
				f := p.recv(t)
				sibling := f.GetRequestId()
				if sibling == 0 || sibling >= id || seen[sibling] {
					t.Fatalf("duplicate or invalid sibling result: %v", f)
				}
				assertTerminalCode(t, f, sibling, ErrorCodeUnauthenticated)
				seen[sibling] = true
			}
			err := runtimeAwait(t, p.done)
			p.done <- err
			alignmentCode(t, err, ErrorCodeUnauthenticated)
			runtimeAssertPeerClosed(t, p.peer)
		})
	}
}

func TestHostWithdrawalDropsUnstartedNotificationsButPreservesSelectedResults(t *testing.T) {
	cfg := testHostConfig()
	cfg.WriterCapacity = 2
	cfg.Authorize = func(_ context.Context, _, method string) error {
		if method == "/example.Echo/Revoke" {
			return NewRpcError(ErrorCodeUnauthenticated, "private")
		}
		return nil
	}
	p, _, unblock := gatedHostWriterPeer(t, cfg)
	w := activeHostWriter(t, p.host)
	if err := p.host.TryNotify([]byte("must not emit")); err != nil {
		t.Fatal(err)
	}
	p.request(t, 1, "/example.Echo/Echo")
	awaitHostPendingResults(t, w, 1)
	p.request(t, 2, "/example.Echo/Revoke")
	awaitHostWriterState(t, w, func(_, _ int, _ bool) bool {
		w.mu.Lock()
		defer w.mu.Unlock()
		return w.notificationsFenced
	})
	unblock()
	if f := p.recv(t); string(f.GetNotification().GetPayload()) != "writer gate" {
		t.Fatalf("started frame was retracted: %v", f)
	}
	if f := p.recv(t); f.GetRequestId() != 1 || !validSuccess(f.GetResult()) {
		t.Fatalf("selected result was lost or unstarted notification emitted: %v", f)
	}
	assertTerminalCode(t, p.recv(t), 2, ErrorCodeUnauthenticated)
	err := runtimeAwait(t, p.done)
	p.done <- err
	alignmentCode(t, err, ErrorCodeUnauthenticated)
	runtimeAssertPeerClosed(t, p.peer)
}

func TestHostStickyWithdrawalFencesLowLevelAdmissionAndEffects(t *testing.T) {
	const hold = "/example.Echo/Hold"
	const revoke = "/example.Echo/Revoke"
	const after = "/example.Echo/After"
	entered := make(chan context.Context, 1)
	release := make(chan struct{})
	defer close(release)
	cfg := testHostConfig()
	cfg.Authorize = func(_ context.Context, _, method string) error {
		switch method {
		case hold:
			return nil
		case revoke:
			return NewRpcError(ErrorCodeUnauthenticated, "private")
		default:
			t.Errorf("post-withdrawal authorization called: %v", method)
		}
		return nil
	}
	cfg.AuthorizedRequestBudget = func(_ context.Context, _, method string, _ []byte) (time.Duration, bool, error) {
		if method != hold {
			t.Error("classifier started after withdrawal")
		}
		return 0, false, nil
	}
	cfg.Handler = func(ctx context.Context, req *RpcRequest) (*RpcResult, error) {
		if req.GetMethod() == hold {
			entered <- ctx
			<-release
		} else {
			t.Error("handler started after withdrawal")
		}
		return NewSuccessResult(nil), nil
	}
	h, hc, ctx := newActiveHostFixture(t, cfg)
	raw := func(id uint64, method string) recvResult {
		return recvResult{raw: mustMarshal(NewRequestFrame(1, id, &RpcRequest{Method: method, TimeoutMs: 3000})), receipt: requestReceipt{at: time.Now()}}
	}
	var holdCtx context.Context
	for i, method := range []string{hold, revoke} {
		if _, _, fatal := h.classifyInbound(hc, raw(uint64(i+1), method)); fatal != nil {
			t.Fatal(fatal)
		}
		id, req, ok := hc.core.takePending()
		if !ok {
			t.Fatal("request not admitted")
		}
		if err := h.dispatch(ctx, hc.transport, hc, id, req); err != nil {
			t.Fatal(err)
		}
		if i == 0 {
			select {
			case holdCtx = <-entered:
			case <-time.After(time.Second):
				t.Fatal("sibling did not enter handler")
			}
		}
	}
	// Hold the withdrawal completion before Serve's cleanup can take effect.
	select {
	case cc := <-hc.completed:
		hc.workers--
		if !cc.authRevoked.Load() {
			t.Fatal("withdrawal not published")
		}
	case <-time.After(time.Second):
		t.Fatal("withdrawal did not finish")
	}
	if holdCtx.Err() == nil {
		t.Fatal("withdrawal did not cancel the admitted sibling")
	}
	if _, _, fatal := h.classifyInbound(hc, raw(3, after)); fatal != nil {
		t.Fatal(fatal)
	}
	if _, _, ok := hc.core.takePending(); ok {
		t.Fatal("withdrawn binding admitted new work")
	}
}

func TestHostFatalFrameFencesSelectedReceiptBeforeCarrierInterrupt(t *testing.T) {
	h, hc, _, _ := terminalReviewConnection(t, AllowAllAuthorize)
	ctx := terminalReviewRequest(t, h, hc, 1)
	scope, _ := ctx.Value(terminalRequestKey{}).(*terminalRequest)
	result := make(chan error, 1)
	p := &TerminalPermit{
		valid: true, clock: &terminalReviewClock{}, until: time.Second, wallUntil: time.Now().Add(time.Second),
		owner: scope, proven: true, owned: true, selected: true,
	}
	// Exercise a reentrant first handoff at the carrier interrupt, before the
	// receive pump can perform teardown or cancel the request.
	p.stopIO = func() { result <- p.Handoff() }
	hc.terminal = p
	hc.terminalFenced.Store(true)
	hc.core.fenceTerminal()
	done := make(chan *RpcError, 1)
	go func() {
		_, _, fatal := h.classifyInbound(hc, recvResult{
			raw: mustMarshal(NewReadyFrame(1, &ServerReady{ConnectionId: "bad"})),
		})
		done <- fatal
	}()
	select {
	case err := <-result:
		if err == nil || ctx.Err() != nil {
			t.Fatalf("fatal frame handoff = %v, request context = %v", err, ctx.Err())
		}
	case <-time.After(time.Second):
		t.Fatal("fatal decision did not interrupt I/O outside the host lock")
	}
	if got := <-done; got == nil || got.Code != ErrorCodeFailedPrecondition {
		t.Fatalf("frame classification = %v", got)
	}
}
