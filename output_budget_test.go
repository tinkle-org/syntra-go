package syntra

import (
	"context"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"
)

func TestOutputBudgetBoundsWholeResultFrame(t *testing.T) {
	const limit = 1024
	for _, bad := range [][2]int{{0, limit}, {limit - 1, limit - 1}, {MaxFrameBytes + 1, MaxFrameBytes + 1}} {
		if _, err := NewOutputBudget(bad[0], bad[1]); callCode(t, err) != ErrorCodeInvalidArgument {
			t.Fatalf("invalid output budget %v accepted: %v", bad, err)
		}
	}
	budget, err := NewOutputBudget(4*limit, limit)
	if err != nil {
		t.Fatal(err)
	}
	cfg := testHostConfig()
	cfg.OutputBudget = &OutputBudget{}
	if _, err := OpenHost(cfg); callCode(t, err) != ErrorCodeInvalidArgument {
		t.Fatalf("invalid zero-value output budget accepted: %v", err)
	}
	cfg.OutputBudget = budget
	cfg.Handler = func(_ context.Context, req *RpcRequest) (*RpcResult, error) {
		switch req.GetMethod() {
		case "/example.Echo/Fits":
			payload := make([]byte, limit)
			for proto.Size(NewResultFrame(1, 1, NewSuccessResult(payload))) > limit {
				payload = payload[:len(payload)-1]
			}
			return NewSuccessResult(payload), nil
		case "/example.Echo/Over":
			return NewSuccessResult(make([]byte, limit)), nil
		default:
			return nil, NewRpcError(ErrorCodeAborted, strings.Repeat("a", limit))
		}
	}
	p := newRawSessionPeer(t, cfg, nil)
	p.request(t, 1, "/example.Echo/Fits")
	if f := p.recv(t); f.GetRequestId() != 1 || !validSuccess(f.GetResult()) || proto.Size(f) != limit {
		t.Fatalf("exact frame bound should succeed: id=%d size=%d", f.GetRequestId(), proto.Size(f))
	}
	p.request(t, 2, "/example.Echo/Over")
	assertTerminalCode(t, p.recv(t), 2, ErrorCodeResourceExhausted)
	p.request(t, 3, "/example.Echo/Error")
	f := p.recv(t)
	assertTerminalCode(t, f, 3, ErrorCodeAborted)
	if proto.Size(f) > limit {
		t.Fatalf("error result exceeded the reservation: %d", proto.Size(f))
	}
}

func TestOutputBudgetRetainsCancelledOrExpiredCallUntilBothOwnersRelease(t *testing.T) {
	for _, mode := range []string{"cancel", "deadline"} {
		t.Run(mode, func(t *testing.T) {
			const limit = 1024
			budget, err := NewOutputBudget(limit, limit)
			if err != nil {
				t.Fatal(err)
			}
			workers, err := NewExecutionBudget(1)
			if err != nil {
				t.Fatal(err)
			}
			started, cancelled, leave := make(chan struct{}), make(chan struct{}), make(chan struct{})
			cfg := testHostConfig()
			cfg.OutputBudget = budget
			cfg.ExecutionBudget = workers
			cfg.Handler = func(ctx context.Context, req *RpcRequest) (*RpcResult, error) {
				close(started)
				<-ctx.Done()
				close(cancelled)
				<-leave
				return nil, ctx.Err()
			}
			p, _, release := gatedHostWriterPeer(t, cfg)
			// Registered after the peer, so a failed test also lets the handler
			// return before cleanup attempts to join it.
			defer close(leave)
			w := activeHostWriter(t, p.host)
			want := ErrorCodeCancelled
			if mode == "cancel" {
				p.request(t, 1, "/example.Echo/Wait")
				hostWriterSignal(t, started, "handler start")
				p.send(t, NewCancelFrame(1, 1))
			} else {
				want = ErrorCodeDeadlineExceeded
				p.send(t, NewRequestFrame(1, 1, &RpcRequest{Method: "/example.Echo/Wait", TimeoutMs: 250}))
				hostWriterSignal(t, started, "handler start")
			}
			hostWriterSignal(t, cancelled, "handler context cancellation")
			awaitHostWriterState(t, w, func(count, _ int, _ bool) bool { return count == 2 })
			if got := budget.BytesInUse(); got != limit {
				t.Fatalf("charge after selecting terminal result = %d, want %d", got, limit)
			}
			if mode == "deadline" {
				// Even with the worker gone, the queued deadline result must
				// retain its envelope charge until sent.
				leave <- struct{}{}
				awaitHostWriterState(t, w, func(count, _ int, _ bool) bool { return count == 2 && workers.Live() == 0 })
				if got := budget.BytesInUse(); got != limit {
					t.Fatalf("queued deadline charge = %d, want %d", got, limit)
				}
			}
			release()
			if f := p.recv(t); BodyKindOf(f) != BodyKindNotification {
				t.Fatalf("expected stalled notification first, got %v", f)
			}
			assertTerminalCode(t, p.recv(t), 1, want)
			awaitHostWriterState(t, w, func(count, _ int, _ bool) bool { return count == 0 })
			if mode == "cancel" {
				if got := budget.BytesInUse(); got != limit {
					t.Fatalf("charge lost while cancelled handler still ran: %d", got)
				}
				leave <- struct{}{}
			}
			timer := time.NewTimer(time.Second)
			defer timer.Stop()
			tick := time.NewTicker(time.Millisecond)
			defer tick.Stop()
			for budget.BytesInUse() != 0 {
				select {
				case <-tick.C:
				case <-timer.C:
					t.Fatal("reservation leaked after both owners finished")
				}
			}
		})
	}
}

func TestOutputBudgetWriterDiscardReleasesQueuedButNotActiveCharge(t *testing.T) {
	const limit = 1024
	budget, err := NewOutputBudget(4*limit, limit)
	if err != nil {
		t.Fatal(err)
	}
	probe := newWriterProbe()
	w := newBoundedHostWriter(probe, time.Second, 2, DefaultConcurrentRPCs)
	t.Cleanup(func() { _ = w.shutdown() })
	admit := func(selected bool) error {
		t.Helper()
		r := budget.reserve(0)
		if r == nil {
			t.Fatal("test did not reserve output")
		}
		r.release() // The handler has already returned.
		if selected {
			return w.enqueueOutput(selectedHostOutput(1, 1, NewSuccessResult(nil), r))
		}
		return w.enqueueOutput(hostOutput{frame: []byte{1}, reservation: r})
	}
	if err := admit(false); err != nil {
		t.Fatal(err)
	}
	hostWriterSignal(t, probe.entered, "active Send")
	if err := admit(false); err != nil {
		t.Fatal(err)
	}
	if err := admit(true); err != nil {
		t.Fatalf("selected result could not await capacity: %v", err)
	}
	if err := admit(false); callCode(t, err) != ErrorCodeResourceExhausted {
		t.Fatalf("full writer admission = %v", err)
	}
	if got := budget.BytesInUse(); got != 3*limit {
		t.Fatalf("failed enqueue did not relinquish its charge: %d", got)
	}
	idle := w.fence()
	if got := budget.BytesInUse(); got != limit {
		t.Fatalf("fence did not discard queued output while retaining active Send: %d", got)
	}
	close(probe.release)
	hostWriterSignal(t, idle, "active Send completion")
	if got := budget.BytesInUse(); got != 0 {
		t.Fatalf("active charge leaked after the frame completed: %d", got)
	}
}
