package syntra

import (
	"context"
	"sync/atomic"
	"testing"
	"time"
)

func TestDefaultAdmissionKeepsPolicyInFrameOrder(t *testing.T) {
	const first = "/example.Fixture/First"
	const second = "/example.Fixture/Second"
	capStarted := make(chan struct{})
	capRelease := make(chan struct{})
	secondArrived := make(chan struct{})
	secondAuth := make(chan struct{})
	handlerRelease := make(chan struct{})

	cfg := testHostConfig()
	cfg.RequestBudget = func(_, method string, _ []byte) (time.Duration, bool) {
		if method == second {
			close(secondArrived)
		}
		return 0, false
	}
	cfg.Authorize = func(_ context.Context, _, method string) error {
		if method == second {
			close(secondAuth)
		}
		return nil
	}
	cfg.AuthorizedRequestBudget = func(ctx context.Context, _, method string, _ []byte) (time.Duration, bool, error) {
		if method == first {
			close(capStarted)
			select {
			case <-capRelease:
			case <-ctx.Done():
				return 0, false, ctx.Err()
			}
		}
		return 0, false, nil
	}
	cfg.Handler = func(ctx context.Context, req *RpcRequest) (*RpcResult, error) {
		if req.GetMethod() == first {
			select {
			case <-handlerRelease:
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
		return NewSuccessResult(nil), nil
	}
	p := newRawSessionPeer(t, cfg, nil)
	send := func(id uint64, method string) {
		p.send(t, NewRequestFrame(1, id, &RpcRequest{Method: method, TimeoutMs: 2000}))
	}
	send(1, first)
	select {
	case <-capStarted:
	case <-p.ctx.Done():
		t.Fatal("first classifier did not start")
	}
	send(2, second)
	select {
	case <-secondArrived:
	case <-p.ctx.Done():
		t.Fatal("second request did not reach the host admission path")
	}
	select {
	case <-secondAuth:
		t.Fatal("second authorization bypassed the first classifier")
	case <-time.After(25 * time.Millisecond):
	}
	close(capRelease)
	if f := p.recv(t); f.GetRequestId() != 2 || !validSuccess(f.GetResult()) {
		t.Fatalf("second handler could not finish independently: %v", f)
	}
	close(handlerRelease)
	if f := p.recv(t); f.GetRequestId() != 1 || !validSuccess(f.GetResult()) {
		t.Fatalf("first handler did not finish: %v", f)
	}
}

type admissionFenceTransport struct {
	Transport
	fenced atomic.Bool
}

func (t *admissionFenceTransport) OrdinaryWorkAllowed() bool { return !t.fenced.Load() }

func TestCarrierFenceSkipsQueuedOrdinaryCallbacks(t *testing.T) {
	const head = "/example.Fixture/Head"
	fence := new(admissionFenceTransport)
	started := make(chan struct{})
	release := make(chan struct{})
	cfg := testHostConfig()
	cfg.SerializeAdmission = true
	cfg.Authorize = func(ctx context.Context, _, method string) error {
		if method != head {
			t.Error("queued authorization entered after the carrier fenced")
			return nil
		}
		close(started)
		select {
		case <-release:
		case <-ctx.Done():
		}
		return nil
	}
	cfg.AuthorizedRequestBudget = func(context.Context, string, string, []byte) (time.Duration, bool, error) {
		t.Error("classifier entered after the carrier fenced")
		return 0, false, nil
	}
	cfg.Handler = func(context.Context, *RpcRequest) (*RpcResult, error) {
		t.Error("handler entered after the carrier fenced")
		return NewSuccessResult(nil), nil
	}
	p := newRawSessionPeer(t, cfg, func(base Transport) Transport {
		fence.Transport = base
		return fence
	})
	p.request(t, 1, head)
	select {
	case <-started:
	case <-p.ctx.Done():
		t.Fatal("head authorization did not start")
	}
	p.request(t, 2, "/example.Fixture/Queued")
	fence.fenced.Store(true)
	close(release)
	seen := make(map[uint64]bool)
	for range 2 {
		frame := p.recv(t)
		id := frame.GetRequestId()
		if (id != 1 && id != 2) || seen[id] {
			t.Fatalf("unexpected or repeated result: %v", frame)
		}
		seen[id] = true
		assertTerminalCode(t, frame, id, ErrorCodeUnavailable)
	}
}
