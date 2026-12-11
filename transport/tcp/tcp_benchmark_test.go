package tcp

import (
	"bytes"
	"context"
	"errors"
	"net"
	"runtime"
	"testing"
	"time"

	syntra "github.com/tinkle-org/syntra-go"
	"github.com/tinkle-org/syntra-go/connection"
	"github.com/tinkle-org/syntra-go/securechannel"
	"github.com/tinkle-org/syntra-go/transport/ordered"
)

const echoMethod = "/example.Echo/Echo"

type tcpBenchmark struct {
	listener *net.TCPListener
	host     *syntra.Host
	client   securechannel.ClientConfig
	server   securechannel.ServerConfig
}

func newTCPBenchmark(tb testing.TB, mode securechannel.Mode) *tcpBenchmark {
	tb.Helper()
	key, err := securechannel.GenerateStaticKey()
	if err != nil {
		tb.Fatal(err)
	}
	const scope = "tcp-benchmark"
	f := &tcpBenchmark{
		client: securechannel.ClientConfig{
			Context: securechannel.Context{Mode: mode, Carrier: securechannel.TCP, Scope: scope}, ServerPublicKey: key.Public(),
		},
		server: securechannel.ServerConfig{
			StaticKey: key, Carrier: securechannel.TCP, Scope: scope, AllowBootstrap: mode == securechannel.Bootstrap,
		},
	}
	if mode == securechannel.Returning {
		psk, err := securechannel.GenerateKey()
		if err != nil {
			tb.Fatal(err)
		}
		f.client.Context.Epoch, f.client.Context.Handle = 1, [8]byte{1}
		f.client.AuthorizationKey = psk
		entry := securechannel.Enrollment{Key: psk, Principal: "benchmark-device", ExpiresAt: time.Now().Add(time.Hour)}
		f.server.Lookup = func(context.Context, securechannel.Context) (securechannel.Enrollment, error) {
			return entry, nil
		}
	}
	f.host, err = syntra.OpenHost(syntra.HostConfig{
		ChannelPolicy: func(context.Context, syntra.ChannelIdentity, []byte) (string, error) { return scope, nil },
		Authorize:     syntra.AllowAllAuthorize,
		Handler: func(_ context.Context, request *syntra.RpcRequest) (*syntra.RpcResult, error) {
			return syntra.NewSuccessResult(request.GetPayload()), nil
		},
	})
	if err != nil {
		tb.Fatal(err)
	}
	tb.Cleanup(func() { _ = f.host.Close() })
	f.listener, err = net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		tb.Fatal(err)
	}
	tb.Cleanup(func() { _ = f.listener.Close() })
	return f
}

func (f *tcpBenchmark) open(tb testing.TB) (*connection.Client, func()) {
	tb.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		conn, err := f.listener.Accept()
		if err == nil {
			// Keep default clock selection on both sides of the actual socket.
			err = Accept(ctx, conn, f.server, f.host, ordered.Options{})
		}
		done <- err
	}()
	client, err := Dial(ctx, f.listener.Addr().String(), f.client, syntra.ClientConfig{}, ordered.Options{})
	if err != nil {
		cancel()
		_ = f.listener.Close() // Release Accept if the dial never reached it.
		<-done
		tb.Fatal(err)
	}
	return client, func() {
		cancel()
		closeErr := client.Close()
		select {
		case err := <-done:
			if err != nil && !errors.Is(err, context.Canceled) && !errors.Is(err, ordered.ErrIO) && !errors.Is(err, ordered.ErrClosed) {
				tb.Fatalf("server close: %v", err)
			}
		case <-time.After(connection.ShutdownTimeout):
			tb.Fatal("server did not shut down")
		}
		if closeErr != nil {
			tb.Fatal(closeErr)
		}
	}
}

func checkTCPEcho(tb testing.TB, client *connection.Client, want []byte) {
	got, err := client.Call(context.Background(), echoMethod, want, 5000)
	if err != nil || !bytes.Equal(got, want) {
		tb.Helper()
		tb.Fatalf("TCP echo differs: %v", err)
	}
}

func TestTCPDefaultClockHandshake(t *testing.T) {
	for _, mode := range []securechannel.Mode{securechannel.Bootstrap, securechannel.Returning} {
		t.Run(mode.String(), func(t *testing.T) {
			client, closePair := newTCPBenchmark(t, mode).open(t)
			defer closePair()
			checkTCPEcho(t, client, []byte("authenticated loopback request"))
		})
	}
}

// Includes a new socket, Noise, protected Ready, and joined shutdown.
func BenchmarkTCPDialReady(b *testing.B) {
	for _, mode := range []securechannel.Mode{securechannel.Bootstrap, securechannel.Returning} {
		b.Run(mode.String(), func(b *testing.B) {
			f := newTCPBenchmark(b, mode)
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				_, closePair := f.open(b)
				closePair()
			}
		})
	}
}

// Measures serial application echo RPCs on a connected, warmed TCP session.
func BenchmarkTCPEcho(b *testing.B) {
	for _, size := range []struct {
		name  string
		bytes int
	}{{"64B", 64}, {"1KiB", 1 << 10}, {"64KiB", 64 << 10}} {
		b.Run(size.name, func(b *testing.B) {
			client, closePair := newTCPBenchmark(b, securechannel.Returning).open(b)
			defer closePair()
			payload := bytes.Repeat([]byte{0x5a}, size.bytes)
			checkTCPEcho(b, client, payload)
			b.ReportAllocs()
			b.SetBytes(int64(2 * len(payload)))
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				checkTCPEcho(b, client, payload)
			}
			b.StopTimer()
		})
	}
}

// BenchmarkTCPNotify distinguishes a draining application from one whose
// notification queue is full. Pace both cases so they do not saturate the
// independent host writer queue or measure a connection teardown.
func BenchmarkTCPNotify(b *testing.B) {
	for _, mode := range []string{"drained", "client-pending"} {
		b.Run(mode, func(b *testing.B) {
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
			defer cancel()
			const scope = "notify-benchmark"
			const writerCapacity = 16
			key, err := securechannel.GenerateStaticKey()
			if err != nil {
				b.Fatal(err)
			}
			accepted := make(chan *Peer, 1)
			host, err := Listen(context.Background(), HostConfig{
				Address: "127.0.0.1:0", Scope: scope, StaticKey: key,
				AllowBootstrap: true, MaxConnections: 1, WriterCapacity: writerCapacity,
				Policy: HostPolicy{
					AcceptPeer: func(ctx context.Context, peer *Peer) (bool, error) {
						select {
						case accepted <- peer:
							return true, nil
						case <-ctx.Done():
							return false, ctx.Err()
						}
					},
					Admit:     func(context.Context, VerifiedChannel, []byte) (string, error) { return scope, nil },
					Authorize: func(context.Context, BoundPeer, string) (Admission, error) { return Allow, nil },
					Handle:    func(context.Context, BoundPeer, string, []byte) ([]byte, error) { return nil, nil },
				},
			})
			if err != nil {
				b.Fatal(err)
			}
			b.Cleanup(func() {
				wait, stop := context.WithTimeout(context.Background(), connection.ShutdownTimeout)
				defer stop()
				if err := host.Close(wait); err != nil {
					b.Error(err)
				}
			})
			client, err := DialClient(ctx, ClientConfig{
				Address: host.Addr().String(),
				Security: securechannel.ClientConfig{
					Context: securechannel.Context{
						Mode: securechannel.Bootstrap, Carrier: securechannel.TCP, Scope: scope,
					},
					ServerPublicKey: key.Public(),
				},
			})
			if err != nil {
				b.Fatal(err)
			}
			b.Cleanup(func() {
				if err := client.Close(); err != nil {
					b.Error(err)
				}
			})
			if _, err := client.Call(ctx, echoMethod, nil); err != nil {
				b.Fatal(err) // Fence the host's Ready transition.
			}
			peer := <-accepted
			notifications := client.Notifications()
			payload := bytes.Repeat([]byte{0x5a}, 64)
			enqueue := func() {
				for attempt := 0; attempt < 128; attempt++ {
					err := peer.TryNotify(payload)
					if err == nil {
						return
					}
					if !errors.Is(err, ErrNotifyBusy) || ctx.Err() != nil {
						b.Fatal(err)
					}
					time.Sleep(50 * time.Microsecond)
				}
				b.Fatal("notification remained busy across 128 attempts")
			}
			pending := mode == "client-pending"
			drops := uint64(0)
			var checkProgress func(func() bool)
			if pending {
				if cap(notifications) == 0 {
					b.Fatal("expected a bounded client notification queue")
				}
				// Park while waiting so single-P runs let the network poller
				// advance. This pacing is included in the sample.
				ticks := time.NewTicker(50 * time.Microsecond)
				defer ticks.Stop()
				checkProgress = func(progress func() bool) {
					for !progress() {
						select {
						case <-ctx.Done():
							b.Fatal("notification progress timed out")
						case <-client.Done():
							b.Fatal("client closed during notification flow")
						case <-ticks.C:
						}
					}
				}
				for n := 1; n <= cap(notifications); n++ {
					enqueue()
					checkProgress(func() bool { return len(notifications) == n })
				}
				drops = verifyTCPNotificationRefusal(b, peer, payload, writerCapacity, client, checkProgress)
			}
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				enqueue()
				if pending {
					drops++
					checkProgress(func() bool { return client.DroppedNotifications() >= drops })
					continue
				}
				select {
				case notification := <-notifications:
					if !bytes.Equal(notification.GetPayload(), payload) {
						b.Fatal("notification differs")
					}
				case <-ctx.Done():
					b.Fatal("notification receive timed out")
				}
			}
			b.StopTimer()
			if client.DroppedNotifications() != drops {
				b.Fatal("unexpected client notification drop count")
			}
		})
	}
}

func verifyTCPNotificationRefusal(b *testing.B, peer *Peer, payload []byte, capacity int, client *Client, progress func(func() bool)) uint64 {
	b.Helper()
	// Give one producer a short unscheduled burst; if it was preempted and
	// the queue drained meanwhile, allow another bounded burst. Neither the
	// forced backlog nor scheduler setup is part of the timing sample.
	previous := runtime.GOMAXPROCS(1)
	defer runtime.GOMAXPROCS(previous)
	drops := uint64(0)
	for attempt := 0; attempt < 8; attempt++ {
		runtime.Gosched() // Let the writer finish releasing the preceding charge.
		refused := false
		for n := 0; n <= capacity; n++ {
			err := peer.TryNotify(payload)
			if err == nil {
				drops++
				continue
			}
			if !errors.Is(err, ErrNotifyBusy) {
				b.Fatalf("notification backlog refusal must be ErrNotifyBusy: %v", err)
			}
			// A paced preceding write can still own one slot briefly. Do
			// not mistake an early try-lock miss for a saturated burst.
			refused = n >= capacity-1
			break
		}
		progress(func() bool { return client.DroppedNotifications() >= drops })
		if refused {
			return drops
		}
	}
	b.Fatal("bounded notification bursts never produced a backlog refusal")
	return 0
}
