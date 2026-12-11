package syntra

import (
	"context"
	"sync"
	"testing"
)

func TestTerminalHandoffWaitsForExactNormalHandlerReturn(t *testing.T) {
	for _, mode := range []string{"exact", "mismatch", "error", "panic", "writer-panic", "cancel", "cutoff"} {
		t.Run(mode, func(t *testing.T) {
			h, hc, authority, driver := terminalReviewConnection(t, AllowAllAuthorize)
			budget, err := NewOutputBudget(1024, 1024)
			if err != nil {
				t.Fatal(err)
			}
			h.cfg.outputBudget = budget
			hc.core.(*goHostCore).cfg.outputBudget = budget

			stopped := make(chan struct{})
			stop, notifyStop := hc.stop, sync.OnceFunc(func() { close(stopped) })
			hc.stop = func() { stop(); notifyStop() }

			proven := make(chan error, 1)
			releaseHandler, handlerReturned := make(chan struct{}), make(chan struct{})
			releaseWriter, writerEntered := make(chan struct{}), make(chan struct{})
			allowReturn := sync.OnceFunc(func() { close(releaseHandler) })
			allowWrite := sync.OnceFunc(func() { close(releaseWriter) })
			defer allowReturn()
			defer allowWrite()
			h.cfg.handler = func(ctx context.Context, _ *RpcRequest) (*RpcResult, error) {
				defer close(handlerReturned)
				res, err := RetireWithTerminalReceipt(ctx, "operation", 1)
				proven <- err
				if err != nil {
					return res, err
				}
				<-releaseHandler
				switch mode {
				case "mismatch":
					res.GetPayload()[0] = 'X'
				case "error":
					return res, NewRpcError(ErrorCodeInternal, "fixture error")
				case "panic":
					panic("fixture handler panic")
				}
				return res, nil
			}
			driver.beforeSend = func() {
				select {
				case <-handlerReturned:
				default:
					t.Error("terminal writer entered before handler returned")
				}
				close(writerEntered)
				if mode == "writer-panic" {
					panic("private terminal writer diagnostic")
				}
				<-releaseWriter
			}

			dispatchBudgetTerminal(t, h, hc)
			if err := runtimeAwait(t, proven); err != nil {
				t.Fatal(err)
			}
			p := hc.terminal // published before the handler signals proof
			if !hc.core.terminalPending(1) || p.isWritten() || driver.handoffs.Load() != 0 {
				t.Fatal("helper selected or wrote before the handler returned")
			}
			cancelWire := func() {
				_, ids, fatal := h.classifyInbound(hc, recvResult{raw: mustMarshal(NewCancelFrame(1, 1))})
				if fatal != nil {
					t.Fatal(fatal)
				}
				for _, id := range ids {
					if err := h.cancelHandler(context.Background(), hc.transport, hc, id); err != nil {
						t.Fatal(err)
					}
				}
			}
			switch mode {
			case "cancel":
				cancelWire()
				awaitSignal(t, stopped, "preselection cancellation retires peer")
			case "cutoff":
				driver.clock.elapsed.Store(int64(p.until))
				awaitSignal(t, stopped, "original write cutoff retires peer before handler return")
			}
			allowReturn()
			if mode == "exact" {
				awaitSignal(t, writerEntered, "receipt writer")
				if live, bytes := h.cfg.executions.Live(), budget.BytesInUse(); live != 1 || bytes != 1024 {
					t.Fatalf("charges during handoff: %d workers, %d bytes", live, bytes)
				}
				cancelWire() // selection already won; even the first raw handoff must survive.
				allowWrite()
			}
			joinBudgetTerminal(t, hc)
			awaitSignal(t, p.handoff.watchDone, "terminal watchdog join")
			if mode == "writer-panic" {
				awaitSignal(t, writerEntered, "receipt writer")
				awaitSignal(t, stopped, "peer teardown")
				h.mu.Lock()
				failure := hc.callbackFailure
				h.mu.Unlock()
				if failure == nil || failure.Code != ErrorCodeInternal || failure.Message != "syntra: terminal receipt writer panicked" {
					t.Fatalf("local writer failure = %v, want sanitized INTERNAL", failure)
				}
			}
			select {
			case <-p.owner.call.result:
				t.Fatal("reserved request also published an ordinary result")
			default:
			}
			want := int32(0)
			if mode == "exact" {
				want = 1
				if budget.BytesInUse() != 0 || h.cfg.executions.Live() != 0 {
					t.Fatal("successful handoff did not release charges")
				}
			}
			if got := driver.handoffs.Load(); got != want || p.isWritten() != (want == 1) {
				t.Fatalf("terminal handoffs = %d, locally written = %v; want %d", got, p.isWritten(), want)
			}
			if authority.commits.Load() != 1 {
				t.Fatal("proof-to-return failure changed the already-committed effect")
			}
		})
	}
}
