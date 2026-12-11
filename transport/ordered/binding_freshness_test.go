package ordered

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tinkle-org/syntra-go/securechannel"
)

func TestBindingFreshnessUsesObservationStartAndCannotResurrect(t *testing.T) {
	for _, which := range []string{"timely", "expires-before-start", "expires-during-read"} {
		t.Run(which, func(t *testing.T) {
			var elapsed atomic.Int64
			clock := securechannel.NewClockWithSource(securechannel.ElapsedFunc(func() (time.Duration, bool) {
				return time.Duration(elapsed.Load()), true
			}))
			const window = 100 * time.Millisecond
			var observed atomic.Int32
			key, err := securechannel.GenerateStaticKey()
			if err != nil {
				t.Fatal(err)
			}
			cfg := securechannel.ServerConfig{
				StaticKey: key, Scope: "test", Carrier: securechannel.TCP, AllowBootstrap: true,
				Authorize: func(ctx context.Context, _ securechannel.VerifiedIdentity) error {
					switch observed.Add(1) {
					case 1:
						elapsed.Store(int64(30 * time.Millisecond))
					case 2:
						deadline, ok := ctx.Deadline()
						if !ok || time.Until(deadline) > 31*time.Millisecond {
							t.Error("refresh deadline was not clipped to the original cutoff")
						}
						if which == "timely" {
							elapsed.Store(int64(80 * time.Millisecond))
						} else {
							elapsed.Store(int64(window))
						}
					default:
						t.Error("unexpected observation")
					}
					return nil
				},
			}
			clientCfg := securechannel.ClientConfig{
				Context:         securechannel.Context{Mode: securechannel.Bootstrap, Scope: cfg.Scope, Carrier: cfg.Carrier},
				ServerPublicKey: key.Public(),
			}
			i, m1, err := securechannel.BeginWithClock(clientCfg, clock)
			if err != nil {
				t.Fatal(err)
			}
			defer i.Close()
			ctx := context.Background()
			server, m2, err := securechannel.RespondWithClock(ctx, cfg, m1, clock)
			if err != nil {
				t.Fatal(err)
			}
			client, err := i.Finish(m2)
			if err != nil {
				server.Close()
				t.Fatal(err)
			}
			defer client.Close()
			opts, err := (Options{BindingFreshness: window}).Normalize()
			if err != nil {
				t.Fatal(err)
			}
			m := &memoryIO{in: make(chan []byte, 1), out: make(chan []byte), done: make(chan struct{})}
			tr := newTransport(m, server, &cfg, opts)
			defer tr.Close()
			putRecord(t, m, client, envelope([]byte("hello")))
			if _, err := tr.Recv(ctx); err != nil {
				t.Fatal(err)
			}
			if which == "expires-before-start" {
				elapsed.Store(int64(window))
			} else {
				elapsed.Store(int64(70 * time.Millisecond))
			}
			err = tr.checkPeer(ctx, tr.operationDeadline(time.Second), false)
			if which == "timely" {
				elapsed.Store(int64(window))
				if err != nil || !tr.OrdinaryWorkAllowed() {
					t.Fatalf("timely refresh did not extend authority: %v", err)
				}
				return
			}
			if !errors.Is(err, securechannel.ErrAuth) && !errors.Is(err, ErrClosed) {
				t.Fatalf("expired binding did not reject refresh: %v", err)
			}
			want := int32(2)
			if which == "expires-before-start" {
				want = 1
			}
			if got := observed.Load(); got != want || tr.OrdinaryWorkAllowed() {
				t.Fatalf("expired binding admitted work: reads=%d want=%d", got, want)
			}
			if err := tr.TerminalError(); !errors.Is(err, securechannel.ErrAuth) {
				t.Fatalf("expired binding lost terminal cause: %v", err)
			}
		})
	}
}

func TestCachedBindingReservesCloseTailAndDoesNotReadOnIO(t *testing.T) {
	const ms = time.Millisecond
	var age atomic.Int64
	clock := securechannel.NewClockWithSource(securechannel.ElapsedFunc(func() (time.Duration, bool) {
		return time.Duration(age.Load()), true
	}))
	key, err := securechannel.GenerateStaticKey()
	if err != nil {
		t.Fatal(err)
	}
	var reads atomic.Int32
	authKey, err := securechannel.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	cfg := securechannel.ServerConfig{
		StaticKey: key, Scope: "test", Carrier: securechannel.TCP,
		LookupKey: func(context.Context, securechannel.Context) (securechannel.Key, error) {
			return authKey, nil
		},
		Authorize: func(context.Context, securechannel.VerifiedIdentity) error {
			if reads.Add(1) == 2 {
				age.Store(int64(300 * ms)) // slow success must renew from t=250, not t=300
			}
			return nil
		},
	}
	i, m1, err := securechannel.BeginWithClock(securechannel.ClientConfig{
		Context:          securechannel.Context{Mode: securechannel.Returning, Scope: cfg.Scope, Carrier: cfg.Carrier, Epoch: 1, Handle: [8]byte{1}},
		ServerPublicKey:  key.Public(),
		AuthorizationKey: authKey,
	}, clock)
	if err != nil {
		t.Fatal(err)
	}
	defer i.Close()
	ctx := context.Background()
	server, m2, err := securechannel.RespondWithClock(ctx, cfg, m1, clock)
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	client, err := i.Finish(m2)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	opts, err := (Options{BindingCheckInterval: 250 * ms, BindingCheckTimeout: 100 * ms, BindingCloseTimeout: time.Second}).Normalize()
	if err != nil {
		t.Fatal(err)
	}
	m := &memoryIO{in: make(chan []byte, 1), out: make(chan []byte), done: make(chan struct{})}
	tr := newTransport(m, server, &cfg, opts)
	defer tr.Close()
	tr.establish(15*time.Second, 5*time.Second, true) // drive explicit checks before Ready, without a competing watchdog
	for _, body := range []string{"hello", "next frame"} {
		putRecord(t, m, client, envelope([]byte(body)))
		if got, err := tr.Recv(ctx); err != nil || string(got) != body {
			t.Fatalf("recv = %q, %v", got, err)
		}
	}
	if reads.Load() != 1 {
		t.Fatalf("cached receive did authority I/O: %d reads", reads.Load())
	}
	age.Store(int64(250 * ms))
	if err := tr.checkPeer(ctx, time.Second, false); err != nil {
		t.Fatal(err)
	}
	tr.mu.Lock()
	fresh := tr.bindingUntil
	tr.mu.Unlock()
	if fresh != 1600*ms {
		t.Fatalf("freshness did not retain start plus interval/read/close: %v", fresh)
	}
	age.Store(int64(600 * ms)) // exclusive old freshness minus the 1s teardown tail
	if err := tr.checkPeer(ctx, time.Second, false); !errors.Is(err, securechannel.ErrAuth) || reads.Load() != 2 || tr.OrdinaryWorkAllowed() {
		t.Fatalf("old teardown tail was borrowed: err=%v reads=%d", err, reads.Load())
	}
}
