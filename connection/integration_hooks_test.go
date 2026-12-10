package connection_test

import (
	"context"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	syntra "github.com/tinkle-org/syntra-go"
	"github.com/tinkle-org/syntra-go/connection"
	"github.com/tinkle-org/syntra-go/securechannel"
	"github.com/tinkle-org/syntra-go/transport/ordered"
)

type retainedCloseCarrier struct {
	ordered.MessageIO
	entered, release chan struct{}
	once             sync.Once
}

func (c *retainedCloseCarrier) Close() error {
	c.once.Do(func() { _ = c.MessageIO.Close(); close(c.entered) })
	<-c.release
	return nil
}

// Rust reference: A watchdog panic retains the runtime category and joins the
// carrier children; the other peer observes only transport loss.
// https://github.com/tinkle-org/syntra-rs/blob/b6bde671818785e36518f3998791fe61853ce888/crates/syntra-net/src/pump/tests.rs#L550-L589
func TestLowLevelBindingPolicyPanicIsLocalAndAcceptJoins(t *testing.T) {
	const diagnostic = "private enrollment callback diagnostic"
	for _, phase := range []string{"lookup", "lookup-key", "lookup-key-recheck", "initial", "before-ready", "watchdog"} {
		t.Run(phase, func(t *testing.T) {
			cc, sc, err := channelConfigs(securechannel.Returning)
			if err != nil {
				t.Fatal(err)
			}
			var calls atomic.Int32
			var armed atomic.Bool
			switch phase {
			case "lookup":
				sc.Lookup = func(context.Context, securechannel.Context) (securechannel.Enrollment, error) {
					panic(diagnostic)
				}
			case "lookup-key", "lookup-key-recheck":
				sc.Lookup = nil
				sc.LookupKey = func(context.Context, securechannel.Context) (securechannel.Key, error) {
					first := calls.Add(1) == 1
					if first == (phase == "lookup-key") {
						panic(diagnostic)
					}
					return cc.AuthorizationKey, nil
				}
			default:
				sc.Authorize = func(context.Context, securechannel.VerifiedIdentity) error {
					n := calls.Add(1)
					if phase == "initial" && n == 1 || phase == "before-ready" && n == 2 || armed.Load() {
						panic(diagnostic)
					}
					return nil
				}
			}

			host, err := syntra.OpenHost(hostConfig())
			if err != nil {
				t.Fatal(err)
			}
			defer host.Close()
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			a, b := recordPair()
			carrier := &retainedCloseCarrier{MessageIO: b, entered: make(chan struct{}), release: make(chan struct{})}
			var release sync.Once
			defer release.Do(func() { close(carrier.release) })
			opts := testOptions()
			// Cache the observation between explicit readiness reads and the
			// idle watchdog, so the watchdog case does not depend on traffic.
			opts.BindingCheckInterval = 100 * time.Millisecond
			opts.BindingCheckTimeout = 50 * time.Millisecond
			opts.BindingCloseTimeout = 10 * time.Millisecond
			var elapsed atomic.Int64
			if phase == "watchdog" {
				// Make the refresh due without aging its last observation
				// past the cutoff while another process is using the CPU.
				clock := securechannel.NewClockWithSource(securechannel.ElapsedFunc(func() (time.Duration, bool) {
					return time.Duration(elapsed.Load()), true
				}))
				opts.Budget, err = ordered.NewEstablishmentBudget(clock, 3*time.Second)
				if err != nil {
					t.Fatal(err)
				}
			}
			accepted := make(chan error, 1)
			go func() { accepted <- connection.Accept(ctx, carrier, sc, host, opts) }()

			client, peerErr := connection.Connect(ctx, a, cc, syntra.ClientConfig{Credential: []byte("explicit")}, testOptions())
			var healthy *connection.Client
			var healthyDone chan error
			if phase == "watchdog" {
				if peerErr != nil {
					t.Fatal(peerErr)
				}
				defer client.Close()
				// Establish a sibling before the failure so the same live
				// connection must survive it, not merely a replacement.
				healthyCC, healthySC, err := channelConfigs(securechannel.Returning)
				if err != nil {
					t.Fatal(err)
				}
				x, y := recordPair()
				healthyDone = make(chan error, 1)
				go func() { healthyDone <- connection.Accept(ctx, y, healthySC, host, testOptions()) }()
				healthy, err = connection.Connect(ctx, x, healthyCC, syntra.ClientConfig{Credential: []byte("explicit")}, testOptions())
				if err != nil {
					t.Fatal(err)
				}
				defer healthy.Close()
				echo(t, healthy)
				armed.Store(true)
				elapsed.Store(int64(opts.BindingCheckInterval))
				peerErr = client.Wait(ctx)
				if peerErr == nil || errors.Is(peerErr, context.DeadlineExceeded) || errors.Is(peerErr, context.Canceled) {
					t.Fatalf("watchdog did not produce peer loss: %v", peerErr)
				}
			} else if peerErr == nil {
				_ = client.Close()
				t.Fatal("a peer reached Ready despite the callback panic")
			}
			var rpc *syntra.RpcError
			if peerErr != nil && (strings.Contains(peerErr.Error(), diagnostic) || errors.As(peerErr, &rpc) && rpc.Code == syntra.ErrorCodeInternal) {
				t.Fatalf("peer received a local diagnostic: %v", peerErr)
			}
			await(t, carrier.entered)
			select {
			case err := <-accepted:
				t.Fatalf("Accept returned before joining carrier Close: %v", err)
			default:
			}
			if healthy != nil {
				echo(t, healthy)
				_ = healthy.Close()
				_ = join(t, healthyDone)
			}
			release.Do(func() { close(carrier.release) })
			err = join(t, accepted)
			if !errors.As(err, &rpc) || rpc.Code != syntra.ErrorCodeInternal || strings.Contains(err.Error(), diagnostic) {
				t.Fatalf("local failure = %v, want sanitized INTERNAL", err)
			}
			if n := b.closes.Load(); n != 1 {
				t.Fatalf("carrier Close called %d times, want 1", n)
			}
		})
	}
}

func TestReturningBindingPolicyRequiresValidFirstHello(t *testing.T) {
	notification, err := syntra.MarshalFrame(syntra.NewNotificationFrame(1, &syntra.Notification{}))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		raw  []byte
	}{
		{"wrong-body", notification},
		{"malformed-hello", []byte{0x08, 0x01, 0x52, 0x00}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cc, sc, err := channelConfigs(securechannel.Returning)
			if err != nil {
				t.Fatal(err)
			}
			var checked atomic.Bool
			sc.Authorize = func(context.Context, securechannel.VerifiedIdentity) error {
				checked.Store(true)
				return nil
			}
			host, err := syntra.OpenHost(hostConfig())
			if err != nil {
				t.Fatal(err)
			}
			defer host.Close()
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			a, b := recordPair()
			accepted := make(chan error, 1)
			go func() { accepted <- connection.Accept(ctx, b, sc, host, testOptions()) }()
			client, err := ordered.Client(ctx, a, cc, testOptions())
			if err != nil {
				t.Fatal(err)
			}
			defer client.Close()
			if err := client.Send(ctx, tc.raw); err != nil {
				t.Fatal(err)
			}
			if err := join(t, accepted); err == nil || checked.Load() {
				t.Fatalf("invalid first envelope: error=%v binding policy invoked=%v", err, checked.Load())
			}
		})
	}
}

func TestTerminalCauseSurvivesCloseBeforeJoinedDone(t *testing.T) {
	cc, server := fixture(t, hostConfig(), connection.ServerOptions{})
	a, b := recordPair()
	carrier := &retainedCloseCarrier{MessageIO: a, entered: make(chan struct{}), release: make(chan struct{})}
	var release sync.Once
	defer release.Do(func() { close(carrier.release) })
	accepted := make(chan error, 1)
	go func() { accepted <- server.Accept(context.Background(), b, testOptions()) }()
	client, err := connection.Connect(context.Background(), carrier, cc, syntra.ClientConfig{Credential: []byte("explicit")}, testOptions())
	if err != nil {
		t.Fatal(err)
	}
	// This is an invalid authenticated-record tag, rather than a carrier error.
	a.in <- make([]byte, 17)
	await(t, carrier.entered)
	if err := client.TerminalError(); !errors.Is(err, securechannel.ErrRecord) {
		t.Fatal("kernel failure flattened during close", err)
	}
	closed := make(chan error, 1)
	go func() { closed <- client.Close() }()
	select {
	case <-client.Done():
		t.Fatal("Done preceded retained carrier cleanup")
	default:
	}
	release.Do(func() { close(carrier.release) })
	if err := join(t, closed); err != nil {
		t.Fatal(err)
	}
	if err := client.Wait(context.Background()); !errors.Is(err, securechannel.ErrRecord) {
		t.Fatal("local close masked terminal cause", err)
	}
	join(t, accepted)
}

func TestSuspendIsPromptWithRetainedCarrierCleanup(t *testing.T) {
	cc, server := fixture(t, hostConfig(), connection.ServerOptions{})
	a, b := recordPair()
	carrier := &retainedCloseCarrier{MessageIO: a, entered: make(chan struct{}), release: make(chan struct{})}
	var release sync.Once
	defer release.Do(func() { close(carrier.release) })
	opts, _ := clockOptions(t)
	accepted := make(chan error, 1)
	go func() { accepted <- server.Accept(context.Background(), b, testOptions()) }()
	client, err := connection.Connect(context.Background(), carrier, cc, syntra.ClientConfig{Credential: []byte("explicit")}, opts)
	if err != nil {
		t.Fatal(err)
	}
	returned := make(chan struct{})
	go func() { client.Suspend(); close(returned) }()
	select {
	case <-returned:
	case <-time.After(100 * time.Millisecond):
		t.Fatal("Suspend waited for carrier shutdown")
	}
	if !client.IsClosed() || opts.Budget.Check() != context.DeadlineExceeded {
		t.Fatal("Suspend did not fence admission and clock continuity")
	}
	await(t, carrier.entered)
	select {
	case <-client.Done():
		t.Fatal("Suspend relinquished retained cleanup")
	default:
	}
	release.Do(func() { close(carrier.release) })
	if err := client.Close(); err != nil {
		t.Fatal(err)
	}
	join(t, accepted)
}

func TestCarrierWithdrawalFencesWorkQueuedInServe(t *testing.T) {
	cc, sc, err := channelConfigs(securechannel.Returning)
	if err != nil {
		t.Fatal(err)
	}
	var revoked atomic.Bool
	sc.Authorize = func(context.Context, securechannel.VerifiedIdentity) error {
		if revoked.Load() {
			return securechannel.ErrAuth
		}
		return nil
	}
	const held = "/example.Test/Held"
	const queued = "/example.Test/Queued"
	started, canceled, dispatch := make(chan struct{}), make(chan struct{}), make(chan struct{})
	releaseDispatch, releaseClose := make(chan struct{}), make(chan struct{})
	var freeDispatch, freeClose sync.Once
	defer freeClose.Do(func() { close(releaseClose) })
	defer freeDispatch.Do(func() { close(releaseDispatch) })
	var queuedEffects atomic.Int32
	cfg := hostConfig()
	cfg.RequestBudget = func(_ string, method string, _ []byte) (time.Duration, bool) {
		if method == queued {
			// Hold the Serve pump at an already decoded request. It cannot
			// consume the receive worker's carrier failure while here.
			close(dispatch)
			<-releaseDispatch
		}
		return 0, false
	}
	cfg.Authorize = func(_ context.Context, _, method string) error {
		if method == queued {
			queuedEffects.Add(1)
		}
		return nil
	}
	cfg.Handler = func(ctx context.Context, req *syntra.RpcRequest) (*syntra.RpcResult, error) {
		if req.GetMethod() == queued {
			queuedEffects.Add(1)
			return syntra.NewSuccessResult(nil), nil
		}
		close(started)
		<-ctx.Done()
		close(canceled)
		return nil, ctx.Err()
	}
	host, err := syntra.OpenHost(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = host.Close() })
	a, b := recordPair()
	carrier := &retainedCloseCarrier{MessageIO: b, entered: make(chan struct{}), release: releaseClose}
	acceptOpts := testOptions()
	acceptOpts.BindingCheckInterval = 10 * time.Millisecond
	srv := make(chan error, 1)
	go func() { srv <- connection.Accept(context.Background(), carrier, sc, host, acceptOpts) }()
	client, err := connection.Connect(context.Background(), a, cc, syntra.ClientConfig{Credential: []byte("explicit")}, testOptions())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	var calls sync.WaitGroup
	for _, method := range []string{held, queued} {
		calls.Add(1)
		go func() {
			defer calls.Done()
			_, _ = client.Call(context.Background(), method, nil, 15000)
		}()
		if method == held {
			await(t, started)
		}
	}
	await(t, dispatch)
	revoked.Store(true)
	await(t, carrier.entered)
	await(t, canceled)
	freeDispatch.Do(func() { close(releaseDispatch) })
	freeClose.Do(func() { close(releaseClose) })
	if err := join(t, srv); !errors.Is(err, securechannel.ErrAuth) {
		t.Fatalf("Accept lost carrier withdrawal: %v", err)
	}
	calls.Wait()
	if err := host.Close(); err != nil {
		t.Fatal(err)
	}
	wait, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := host.Wait(wait); err != nil {
		t.Fatal(err)
	}
	if n := queuedEffects.Load(); n != 0 {
		t.Fatalf("queued request ran %d callbacks after withdrawal", n)
	}
}
