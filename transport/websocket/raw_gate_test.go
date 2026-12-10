package websocket

import (
	"context"
	"errors"
	"net"
	"sync/atomic"
	"testing"
	"time"

	syntra "github.com/tinkle-org/syntra-go"
	"github.com/tinkle-org/syntra-go/internal/elapsedctx"
	"github.com/tinkle-org/syntra-go/securechannel"
	"github.com/tinkle-org/syntra-go/transport/ordered"
	"github.com/tinkle-org/syntra-go/transport/tlsstream"
)

type rawSteps struct {
	net.Conn
	read, write      func([]byte) (int, error)
	setReadDeadline  func(time.Time)
	setWriteDeadline func()
}

func (c *rawSteps) Read(p []byte) (int, error) {
	if c.read == nil {
		return c.Conn.Read(p)
	}
	return c.read(p)
}
func (c *rawSteps) Write(p []byte) (int, error) {
	if c.write == nil {
		return c.Conn.Write(p)
	}
	return c.write(p)
}
func (c *rawSteps) SetReadDeadline(d time.Time) error {
	if c.setReadDeadline != nil {
		c.setReadDeadline(d)
	}
	return c.Conn.SetReadDeadline(d)
}
func (c *rawSteps) SetWriteDeadline(d time.Time) error {
	if c.setWriteDeadline != nil {
		c.setWriteDeadline()
	}
	return c.Conn.SetWriteDeadline(d)
}

func TestWSRecordReadDeadline(t *testing.T) {
	for _, tc := range []struct {
		name    string
		timeout time.Duration
	}{
		{"caller-short", time.Second},
		{"caller-long", time.Minute},
		{"standalone-default", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, peer := net.Pipe()
			defer peer.Close()
			var applied time.Time
			wire := &rawSteps{
				Conn: a,
				read: func(p []byte) (int, error) {
					return copy(p, frame(2, true, true, make([]byte, 17))), nil
				},
				setReadDeadline: func(d time.Time) {
					if !d.IsZero() {
						applied = d
					}
				},
			}
			r := rawRecords(wire, false)
			defer r.Close()
			ctx := context.Background()
			before := time.Now()
			if tc.timeout != 0 {
				var cancel context.CancelFunc
				ctx, cancel = context.WithDeadline(ctx, before.Add(tc.timeout))
				defer cancel()
			}
			if _, err := r.ReadMessage(ctx, make([]byte, 0, 17)); err != nil {
				t.Fatal(err)
			}
			if want, ok := ctx.Deadline(); ok {
				if !applied.Equal(want) {
					t.Fatalf("read deadline = %v, want %v", applied, want)
				}
			} else if earliest, latest := before.Add(30*time.Second), time.Now().Add(30*time.Second); applied.Before(earliest) || applied.After(latest) {
				t.Fatalf("standalone read deadline = %v, want between %v and %v", applied, earliest, latest)
			}
		})
	}
}

func stepBudget(t *testing.T) (*ordered.EstablishmentBudget, *securechannel.Clock, *atomic.Int64) {
	t.Helper()
	age := new(atomic.Int64)
	clock := securechannel.NewClockWithSource(securechannel.ElapsedFunc(func() (time.Duration, bool) {
		return time.Duration(age.Load()), true
	}))
	b, err := ordered.NewEstablishmentBudget(clock, 10*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	return b, clock, age
}

func TestWSNoisePhaseStopsBeforePayloadWrite(t *testing.T) {
	for _, client := range []bool{true, false} {
		t.Run(map[bool]string{true: "M1", false: "M2"}[client], func(t *testing.T) {
			a, peer := net.Pipe()
			defer a.Close()
			defer peer.Close()
			budget, _, age := stepBudget(t)
			var writes int
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			wire := &rawSteps{Conn: a, write: func(p []byte) (int, error) {
				writes++
				age.Store(int64(time.Second))
				return len(p), nil
			}}
			key, err := securechannel.GenerateStaticKey()
			if err != nil {
				t.Fatal(err)
			}
			cfg := securechannel.ClientConfig{
				Context:         securechannel.Context{Mode: securechannel.Bootstrap, Scope: "test", Carrier: securechannel.WS},
				ServerPublicKey: key.Public(),
			}
			opts := ordered.Options{Budget: budget, HandshakeTimeout: time.Second}
			r := rawRecords(wire, client)
			var owner *ordered.Transport
			if client {
				owner, err = ordered.Client(ctx, r, cfg, opts)
			} else {
				initiator, m1, beginErr := securechannel.Begin(cfg)
				if beginErr != nil {
					t.Fatal(beginErr)
				}
				defer initiator.Close()
				wire.read = func(p []byte) (int, error) { return copy(p, frame(2, true, true, m1)), nil }
				owner, err = ordered.Server(ctx, r, securechannel.ServerConfig{
					StaticKey: key, Scope: "test", Carrier: securechannel.WS, AllowBootstrap: true,
				}, opts)
			}
			if owner != nil {
				_ = owner.Close()
			}
			if err != context.DeadlineExceeded || writes != 1 || budget.Check() != nil {
				t.Fatalf("writes=%d err=%v", writes, err)
			}
		})
	}
}

func TestWSPongAndFragmentsHonorElapsedCutoff(t *testing.T) {
	for _, mode := range []string{"fragment", "pong"} {
		t.Run(mode, func(t *testing.T) {
			a, peer := net.Pipe()
			defer peer.Close()
			_, clock, age := stepBudget(t)
			ctx, cancel := elapsedctx.WithDeadline(context.Background(), clock, time.Second, time.Now().Add(time.Second))
			defer cancel()
			var reads, writes int
			wire := &rawSteps{Conn: a}
			wire.read = func(p []byte) (int, error) {
				reads++
				if mode == "pong" {
					return copy(p, frame(9, true, true, []byte{7})), nil
				}
				age.Store(int64(time.Second))
				return copy(p, frame(2, false, true, []byte{7})), nil
			}
			wire.write = func(p []byte) (int, error) { writes++; return len(p), nil }
			wire.setWriteDeadline = func() { age.Store(int64(time.Second)) }
			r := rawRecords(wire, false)
			defer r.Close()
			out, err := r.ReadMessage(ctx, make([]byte, 0, 17))
			if out != nil || !errors.Is(err, context.DeadlineExceeded) || reads != 1 || writes != 0 {
				t.Fatalf("out=%v error=%v reads=%d writes=%d", out, err, reads, writes)
			}
		})
	}
}

// Split the provider operation into two raw writes, which must not be treated
// as one budgeted unit just because they share one plaintext Write.
type splitProvider struct{}

func (splitProvider) Connect(ctx context.Context, c net.Conn, a tlsstream.Authority) (tlsstream.Result, error) {
	result, err := (trustedObservation{tlsstream.Client}).Connect(ctx, c, a)
	result.Conn = splitTLSWire{c}
	return result, err
}

func (splitProvider) Accept(ctx context.Context, c net.Conn, a tlsstream.Authority) (tlsstream.Result, error) {
	result, err := (trustedObservation{tlsstream.Server}).Accept(ctx, c, a)
	result.Conn = splitTLSWire{c}
	return result, err
}

type splitTLSWire struct{ net.Conn }

func (c splitTLSWire) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p[:1])
	if err != nil || len(p) == 1 {
		return n, err
	}
	m, err := c.Conn.Write(p[1:])
	return n + m, err
}

func TestWSSGateReachesRawWritesInsideTLSProvider(t *testing.T) {
	for _, setup := range []bool{true, false} {
		t.Run(map[bool]string{true: "upgrade", false: "records"}[setup], func(t *testing.T) {
			a, peer := net.Pipe()
			defer peer.Close()
			budget, clock, age := stepBudget(t)
			var writes int
			wire := &rawSteps{Conn: a, write: func(p []byte) (int, error) {
				writes++
				age.Store(int64(time.Second))
				return len(p), nil
			}}
			auth, err := tlsstream.NewAuthority("localhost", 443)
			if err != nil {
				t.Fatal(err)
			}
			proof, err := tlsstream.Connect(context.Background(), wire, splitProvider{}, auth, budget)
			if err != nil {
				t.Fatal(err)
			}
			defer proof.Close()
			ctx, cancel := elapsedctx.WithDeadline(context.Background(), clock, time.Second, time.Now().Add(time.Second))
			defer cancel()
			if setup {
				_, err = NewClientTLS(ctx, proof, "wss://localhost"+EndpointPath, budget)
			} else {
				conn, takeErr := proof.Consume(auth, tlsstream.Client, budget)
				if takeErr != nil {
					t.Fatal(takeErr)
				}
				r := rawRecords(conn, true)
				defer r.Close()
				err = r.WriteMessage(ctx, make([]byte, 17))
			}
			if err != context.DeadlineExceeded || writes != 1 || budget.Check() != nil {
				t.Fatalf("writes=%d error=%v", writes, err)
			}
		})
	}
}

func TestWSSShorterAttemptAppliesBeforeUpgrade(t *testing.T) {
	a, peer := net.Pipe()
	defer peer.Close()
	wire := &observingConn{Conn: a}
	budget, _, age := stepBudget(t)
	auth, err := tlsstream.NewAuthority("localhost", 443)
	if err != nil {
		t.Fatal(err)
	}
	proof, err := tlsstream.Connect(context.Background(), wire, trustedObservation{tlsstream.Client}, auth, budget)
	if err != nil {
		t.Fatal(err)
	}
	defer proof.Close()
	age.Store(int64(2 * time.Second))
	_, err = ConnectTLS(context.Background(), proof, "wss://localhost"+EndpointPath,
		securechannel.ClientConfig{Context: securechannel.Context{Carrier: securechannel.WSS}},
		syntra.ClientConfig{}, ordered.Options{AttemptTimeout: time.Second})
	if err != context.DeadlineExceeded || wire.writes.Load() != 0 || wire.closes.Load() != 1 {
		t.Fatalf("writes=%d closes=%d err=%v", wire.writes.Load(), wire.closes.Load(), err)
	}
}

func TestWSSReadyCannotFinishAfterCoreDeadlineWithinAttempt(t *testing.T) {
	testWSSReadyCutoff(t, 10*time.Second, time.Second, 0, 2*time.Second)
}

func TestWSSReadyCannotFinishAfterOriginalAttempt(t *testing.T) {
	// Spend 12 seconds before TLS. Ready has only the remaining three seconds,
	// even though the core's own limit is five seconds.
	testWSSReadyCutoff(t, 15*time.Second, 5*time.Second, 12*time.Second, 15*time.Second)
}

func testWSSReadyCutoff(t *testing.T, attempt, core, beforeTLS, atReady time.Duration) {
	t.Helper()
	a, peer := net.Pipe()
	defer a.Close()
	defer peer.Close()
	var age atomic.Int64
	clock := securechannel.NewClockWithSource(securechannel.ElapsedFunc(func() (time.Duration, bool) {
		return time.Duration(age.Load()), true
	}))
	budget, err := ordered.NewEstablishmentBudget(clock, attempt)
	if err != nil {
		t.Fatal(err)
	}
	age.Store(int64(beforeTLS))
	var ready atomic.Bool
	var readyWrites atomic.Int32
	wire := &rawSteps{Conn: a, write: func(p []byte) (int, error) {
		if !ready.Load() || len(p) == 0 {
			return a.Write(p)
		}
		// Expire while ciphertext is in flight, before the peer could publish Ready.
		n, err := a.Write(p[:len(p)-1])
		readyWrites.Add(1)
		age.Store(int64(atReady))
		return n, err
	}}
	provider := testTLS(t)
	auth, err := tlsstream.NewAuthority("localhost", 443)
	if err != nil {
		t.Fatal(err)
	}
	key, err := securechannel.GenerateStaticKey()
	if err != nil {
		t.Fatal(err)
	}
	const scope = "ready cutoff"
	host, err := syntra.OpenHost(syntra.HostConfig{
		HandshakeTimeout: core,
		ChannelPolicy: func(context.Context, syntra.ChannelIdentity, []byte) (string, error) {
			ready.Store(true)
			return "verified", nil
		},
		Authorize: syntra.AllowAllAuthorize,
		Handler: func(context.Context, *syntra.RpcRequest) (*syntra.RpcResult, error) {
			t.Error("failed readiness exposed an application effect")
			return nil, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer host.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	accepted := make(chan error, 1)
	go func() {
		proof, err := tlsstream.Accept(ctx, wire, provider, auth, budget)
		if err == nil {
			err = AcceptTLS(ctx, proof, auth, securechannel.ServerConfig{
				StaticKey: key, Scope: scope, Carrier: securechannel.WSS, AllowBootstrap: true,
			}, host, ordered.Options{})
		}
		accepted <- err
	}()
	proof, err := tlsstream.Connect(ctx, peer, provider, auth, testBudget(t))
	if err != nil {
		t.Fatal(err)
	}
	client, err := ConnectTLS(ctx, proof, "wss://localhost"+EndpointPath, securechannel.ClientConfig{
		Context:         securechannel.Context{Mode: securechannel.Bootstrap, Scope: scope, Carrier: securechannel.WSS},
		ServerPublicKey: key.Public(),
	}, syntra.ClientConfig{}, ordered.Options{})
	if client != nil {
		_ = client.Close()
		t.Fatal("client reached Ready after the host's cutoff")
	}
	if err == nil {
		t.Fatal("missing readiness error")
	}
	select {
	case err := <-accepted:
		wantBudget := error(nil)
		if atReady >= attempt {
			wantBudget = context.DeadlineExceeded
		}
		if budgetErr := budget.Check(); err != context.DeadlineExceeded || readyWrites.Load() != 1 || budgetErr != wantBudget {
			t.Fatalf("Ready substep: writes=%d host=%v budget=%v", readyWrites.Load(), err, budgetErr)
		}
	case <-ctx.Done():
		t.Fatal("host did not join")
	}
}
