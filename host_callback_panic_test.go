package syntra

import (
	"context"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const privatePanicValue = "private credential and policy diagnostic"

func assertCallbackPanic(t *testing.T, err error) {
	t.Helper()
	if callCode(t, err) != ErrorCodeInternal || strings.Contains(err.Error(), privatePanicValue) {
		t.Fatalf("callback failure = %v; want sanitized INTERNAL", err)
	}
}

func TestHandshakePolicyPanicIsSanitizedAndReleasesExecution(t *testing.T) {
	for _, name := range []string{"credential", "channel"} {
		t.Run(name, func(t *testing.T) {
			budget, err := NewExecutionBudget(1)
			if err != nil {
				t.Fatal(err)
			}
			cfg := HostConfig{ExecutionBudget: budget}
			boom := func(context.Context, []byte) (string, error) { panic(privatePanicValue) }
			if name == "credential" {
				cfg.Policy = boom
			} else {
				cfg.ChannelPolicy = func(ctx context.Context, _ ChannelIdentity, credential []byte) (string, error) {
					return boom(ctx, credential)
				}
			}
			h, err := OpenHost(cfg)
			if err != nil {
				t.Fatal(err)
			}
			defer h.Close()
			a, peer := LoopbackPair()
			defer peer.Close()
			ctx, stop := context.WithTimeout(context.Background(), 2*time.Second)
			defer stop()
			done := make(chan error, 1)
			go func() { done <- h.Serve(ctx, &runtimeChannelTransport{Transport: a, confirm: true}) }()
			raw := mustMarshal(NewHelloFrame(&ClientHello{MinVersion: 1, MaxVersion: 1}, 1))
			if err := peer.Send(ctx, raw); err != nil {
				t.Fatal(err)
			}
			assertCallbackPanic(t, runtimeAwait(t, done))
			runtimeAssertPeerClosed(t, peer)
			if err := h.Close(); err != nil {
				t.Fatal(err)
			}
			if err := h.Wait(ctx); err != nil || budget.Live() != 0 {
				t.Fatalf("callback cleanup = %v, live = %d", err, budget.Live())
			}
		})
	}
}

func TestRequestPolicyPanicRetiresConnectionAndReleasesExecution(t *testing.T) {
	const hold = "/example.Policy/Hold"
	const fail = "/example.Policy/Fail"
	for _, name := range []string{"budget", "authorize", "authorized-budget", "authorize-probe", "authorized-budget-probe"} {
		t.Run(name, func(t *testing.T) {
			probe := strings.HasSuffix(name, "-probe")
			capacity := 3
			if probe {
				capacity = 1
			}
			budget, err := NewExecutionBudget(capacity)
			if err != nil {
				t.Fatal(err)
			}
			cfg := testHostConfig()
			cfg.ExecutionBudget = budget
			entered, release := make(chan struct{}), make(chan struct{})
			var effects atomic.Int32
			boom := func() {
				close(entered)
				<-release
				panic(privatePanicValue)
			}
			switch name {
			case "budget":
				cfg.RequestBudget = func(string, string, []byte) (time.Duration, bool) {
					panic(privatePanicValue)
				}
			case "authorize", "authorize-probe":
				cfg.Authorize = func(_ context.Context, _, method string) error {
					if method == fail {
						boom()
					}
					return nil
				}
			case "authorized-budget", "authorized-budget-probe":
				cfg.AuthorizedRequestBudget = func(_ context.Context, _, method string, _ []byte) (time.Duration, bool, error) {
					if method == fail {
						boom()
					}
					return 0, false, nil
				}
			}
			holding := make(chan struct{})
			cfg.Handler = func(ctx context.Context, req *RpcRequest) (*RpcResult, error) {
				if req.GetMethod() == hold {
					close(holding)
					<-ctx.Done()
					return nil, ctx.Err()
				}
				effects.Add(1)
				return NewSuccessResult(nil), nil
			}
			p := newRawSessionPeer(t, cfg, nil)
			if probe {
				p.request(t, 1, hold)
				awaitSignal(t, holding, "handler to hold primary charge")
			}
			p.request(t, 2, fail)
			if name != "budget" {
				awaitSignal(t, entered, "panicking callback")
				if !probe {
					p.request(t, 3, "/example.Policy/Queued")
				}
			}
			close(release)

			err = runtimeAwait(t, p.done)
			p.done <- err // newRawSessionPeer's cleanup also joins Serve.
			assertCallbackPanic(t, err)
			runtimeAssertPeerClosed(t, p.peer)
			if err := p.host.Close(); err != nil {
				t.Fatal(err)
			}
			if err := p.host.Wait(p.ctx); err != nil || budget.Live() != 0 || effects.Load() != 0 {
				t.Fatalf("callback cleanup = %v, live = %d, effects = %d", err, budget.Live(), effects.Load())
			}
		})
	}
}
