package tcp

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tinkle-org/syntra-go"
	"github.com/tinkle-org/syntra-go/securechannel"
)

type testReceiptClock struct{ age atomic.Int64 }

func (c *testReceiptClock) Age() time.Duration { return time.Duration(c.age.Load()) }
func (*testReceiptClock) Check() error         { return nil }

type testReceiptTransport struct {
	syntra.Transport
	clock *testReceiptClock
}

func (t testReceiptTransport) Recv(ctx context.Context) ([]byte, error) {
	frame, err := t.Transport.Recv(ctx)
	if err == nil {
		syntra.CaptureFrameReceipt(t.clock).Publish(ctx, frame)
	}
	return frame, err
}

func TestTCPDefaultObservationTimeout(t *testing.T) {
	key, err := securechannel.NewStaticKey(securechannel.Key{42})
	if err != nil {
		t.Fatal(err)
	}
	h, err := prepareHost(HostConfig{
		Address: "127.0.0.1:0", Scope: "fixture", StaticKey: key, AllowBootstrap: true,
		Policy: HostPolicy{
			AcceptPeer: func(context.Context, *Peer) (bool, error) { return true, nil },
			Admit:      func(context.Context, VerifiedChannel, []byte) (string, error) { return "fixture", nil },
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if h.cfg.ReadTimeout != 250*time.Millisecond {
		t.Fatalf("default ReadTimeout = %v, want 250ms", h.cfg.ReadTimeout)
	}
}

func TestTCPBindingSchedules(t *testing.T) {
	for _, tc := range []struct {
		idle, read, interval, timeout time.Duration
		terminal                      bool
	}{
		{250, 250, 250, 100, false},
		{500, 500, 250, 100, false},
		{501, 500, 250, 250, false},
		{502, 500, 251, 251, false},
		{800, 250, 400, 250, false},
		{250, 250, 125, 250, true},
		{600, 100, 300, 100, true},
	} {
		cfg := HostConfig{IdleFreshness: tc.idle * time.Millisecond, ReadTimeout: tc.read * time.Millisecond}
		if tc.terminal {
			cfg.Policy.Terminal = new(TerminalPolicy)
		}
		opts := cfg.bindingOptions()
		if opts.BindingCheckInterval != tc.interval*time.Millisecond || opts.BindingCheckTimeout != tc.timeout*time.Millisecond ||
			opts.EnableTerminalReceipts != tc.terminal {
			t.Fatalf("%+v: got %+v", tc, opts)
		}
		if tc.terminal && (opts.BindingFreshness != cfg.IdleFreshness || opts.BindingCloseTimeout != 0) ||
			!tc.terminal && (opts.BindingFreshness != 0 || opts.BindingCloseTimeout != time.Second) {
			t.Fatalf("%+v: wrong freshness or teardown tail: %+v", tc, opts)
		}
	}
}

func TestTCPAuthorizationDeniesWhilePreviousCallbackStillOwnsGate(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	p := &Peer{ctx: ctx, authority: make(chan struct{}, 1)}
	p.bound.Store(&BoundPeer{Principal: "fixture"})
	p.authority <- struct{}{} // Previous callback still owns the gate.
	host := &Host{callbacks: make(chan struct{}, 1), cfg: HostConfig{
		AuthorizeTimeout: time.Second,
		Policy: HostPolicy{
			Authorize: func(ctx context.Context, _ BoundPeer, _ string) (Admission, error) {
				return Allow, ctx.Err()
			},
		},
	}}
	result := make(chan error, 1)
	go func() { result <- host.authorize(p, ctx, "/fixture.Policy/Check") }()
	select {
	case err := <-result:
		if !errors.Is(err, errCallback) {
			t.Fatalf("authorization while previous callback is unresolved: %v", err)
		}
	case <-ctx.Done():
		t.Fatal("authorization waited for an unresolved callback")
	}
	<-p.authority
	if err := host.authorize(p, ctx, "/fixture.Policy/Check"); err != nil {
		t.Fatal(err)
	}
	p.jobs.Wait()
}

func TestTCPAuthorizationRejectsAllowAtElapsedCutoff(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	const timeout = 100 * time.Millisecond
	clock := new(testReceiptClock)
	p := &Peer{ctx: ctx, authority: make(chan struct{}, 1),
		clock: securechannel.NewClockWithSource(securechannel.ElapsedFunc(func() (time.Duration, bool) {
			return clock.Age(), true
		}))}
	p.bound.Store(&BoundPeer{Principal: "fixture"})
	host := &Host{callbacks: make(chan struct{}, 1), cfg: HostConfig{
		AuthorizeTimeout: timeout,
		Policy: HostPolicy{
			Authorize: func(context.Context, BoundPeer, string) (Admission, error) {
				clock.age.Store(int64(timeout))
				return Allow, nil
			},
		},
	}}
	if err := host.authorize(p, ctx, "/fixture.Policy/Check"); !errors.Is(err, errCallback) {
		t.Fatalf("Allow reached policy cutoff: %v", err)
	}
	p.jobs.Wait()
}

func TestTCPPolicyEntryRejectsExpiredReceiptBudget(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	transport, peer := syntra.LoopbackPair()
	clock := &testReceiptClock{}
	p := &Peer{ctx: ctx}
	host := &Host{callbacks: make(chan struct{}, 1)}
	var entered atomic.Bool
	guarded := make(chan error, 1)
	runtime, err := syntra.OpenHost(syntra.HostConfig{
		Policy: syntra.StaticPolicy("fixture", true),
		Authorize: func(ctx context.Context, _, _ string) error {
			budget, ok := syntra.RequestBudgetFromContext(ctx)
			if !ok || budget.Err() != nil {
				return errors.New("missing live request budget")
			}
			// The elapsed receipt budget expires while the Go deadline is
			// still live. Only the adapter entry guard decides whether its
			// application callback runs during this authorization.
			clock.age.Store(int64(time.Hour))
			if ctx.Err() != nil || !errors.Is(budget.Err(), context.DeadlineExceeded) {
				return errors.New("fixture did not isolate elapsed expiration")
			}
			_, err := ordinaryCallback(host, p, ctx, func(context.Context) (struct{}, error) {
				entered.Store(true)
				return struct{}{}, nil
			})
			guarded <- err
			return err
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	client, err := syntra.OpenClient(syntra.ClientConfig{})
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = runtime.Serve(ctx, testReceiptTransport{transport, clock}) }()
	go func() { _ = client.Run(ctx, peer) }()
	t.Cleanup(func() {
		cancel()
		_ = client.Close()
		_ = runtime.Close()
		join, stop := context.WithTimeout(context.Background(), time.Second)
		defer stop()
		if err := runtime.Wait(join); err != nil {
			t.Error(err)
		}
		p.jobs.Wait()
	})
	if _, err := client.Call(ctx, "/fixture.Policy/Check", nil, 0); err == nil {
		t.Fatal("call succeeded despite expired receipt budget")
	}
	select {
	case err := <-guarded:
		if err == nil || entered.Load() {
			t.Fatal("expired elapsed budget reached application callback")
		}
	case <-ctx.Done():
		t.Fatal("receipt expiry fixture did not reach callback guard")
	}
}
