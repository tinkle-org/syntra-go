package connection_test

import (
	"bytes"
	"context"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	syntra "github.com/tinkle-org/syntra-go"
	"github.com/tinkle-org/syntra-go/connection"
	"github.com/tinkle-org/syntra-go/securechannel"
	"github.com/tinkle-org/syntra-go/transport/ordered"
	"github.com/tinkle-org/syntra-go/transport/tcp"
)

type gracefulWriteGate struct {
	ordered.MessageIO
	records atomic.Int32
	entered chan struct{}
	release <-chan struct{}
	stopped chan struct{}
}

func gatedWrites(io ordered.MessageIO, release <-chan struct{}) *gracefulWriteGate {
	return &gracefulWriteGate{MessageIO: io, entered: make(chan struct{}), release: release, stopped: make(chan struct{})}
}

func (g *gracefulWriteGate) WriteMessage(ctx context.Context, record []byte) error {
	if g.records.Add(1) == 3 { // M1/M2, Hello/Ready, then the first application record
		close(g.entered)
		select {
		case <-g.stopped:
			return ordered.ErrClosed
		case <-ctx.Done():
			return ctx.Err()
		case <-g.release:
		}
	}
	return g.MessageIO.WriteMessage(ctx, record)
}

func (g *gracefulWriteGate) Close() error {
	close(g.stopped)
	return g.MessageIO.Close()
}

func waitGracefulFence(t *testing.T, fenced func() bool) {
	t.Helper()
	timeout := time.NewTimer(time.Second)
	defer timeout.Stop()
	tick := time.NewTicker(time.Millisecond)
	defer tick.Stop()
	for !fenced() {
		select {
		case <-timeout.C:
			t.Fatal("admission did not close")
		case <-tick.C:
		}
	}
}

func largeGracefulCall(c *connection.Client, payload []byte) <-chan error {
	done := make(chan error, 1)
	go func() {
		got, err := c.Call(context.Background(), echoMethod, payload, 5000)
		if err == nil && !bytes.Equal(got, payload) {
			err = errors.New("echo result did not match")
		}
		done <- err
	}()
	return done
}

func TestClientGracefulCloseFinishesOwnedMultiRecordCall(t *testing.T) {
	cc, server := fixture(t, hostConfig(), connection.ServerOptions{})
	a, b := net.Pipe()
	release := make(chan struct{})
	carrier := gatedWrites(tcp.New(a, nil), release)
	accepted := make(chan error, 1)
	go func() { accepted <- server.Accept(context.Background(), tcp.New(b, nil), testOptions()) }()
	c, err := connection.Connect(context.Background(), carrier, cc, syntra.ClientConfig{Credential: []byte("explicit")}, testOptions())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	call := largeGracefulCall(c, bytes.Repeat([]byte{7}, 200_000))
	await(t, carrier.entered)
	closing := make(chan error, 1)
	go func() { closing <- c.CloseGracefully(context.Background()) }()
	waitGracefulFence(t, c.IsClosed)
	if _, err := c.Call(context.Background(), echoMethod, nil, 100); err == nil {
		t.Fatal("a call entered after the admission fence")
	}
	select {
	case err := <-closing:
		t.Fatalf("close completed with an owned write: %v", err)
	default:
	}
	close(release)
	if err := join(t, call); err != nil {
		t.Fatal(err)
	}
	if err := join(t, closing); err != nil {
		t.Fatal(err)
	}
	await(t, c.Done())
	join(t, accepted)
}

func TestHostGracefulCloseFinishesOwnedMultiRecordResult(t *testing.T) {
	cc, sc, err := channelConfigs(securechannel.Returning)
	if err != nil {
		t.Fatal(err)
	}
	host, err := syntra.OpenHost(hostConfig())
	if err != nil {
		t.Fatal(err)
	}
	defer host.Close()
	a, b := net.Pipe()
	release := make(chan struct{})
	carrier := gatedWrites(tcp.New(b, nil), release)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	peer := connection.AcceptPeer(ctx, carrier, sc, host, testOptions())
	c, err := connection.Connect(context.Background(), tcp.New(a, nil), cc, syntra.ClientConfig{Credential: []byte("explicit")}, testOptions())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	await(t, peer.Ready())

	call := largeGracefulCall(c, bytes.Repeat([]byte{6}, 200_000))
	await(t, carrier.entered)
	closing := make(chan error, 1)
	go func() { closing <- peer.CloseGracefully(context.Background()) }()
	waitGracefulFence(t, func() bool { return !host.HasReadyConnection() })
	if err := host.TryNotify(nil); err == nil {
		t.Fatal("host admitted output after close fence")
	}
	select {
	case err := <-closing:
		t.Fatalf("close completed with an owned write: %v", err)
	default:
	}
	close(release)
	if err := join(t, call); err != nil {
		t.Fatal(err)
	}
	if err := join(t, closing); err != nil {
		t.Fatal(err)
	}
	await(t, peer.Done())
}

func TestHostGracefulCloseAbortsOnAuthenticatedProtocolFailure(t *testing.T) {
	cc, sc, err := channelConfigs(securechannel.Returning)
	if err != nil {
		t.Fatal(err)
	}
	host, err := syntra.OpenHost(hostConfig())
	if err != nil {
		t.Fatal(err)
	}
	defer host.Close()
	a, b := recordPair()
	carrier := gatedWrites(b, nil)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	hostPeer := connection.AcceptPeer(ctx, carrier, sc, host, testOptions())
	peer, err := ordered.Client(ctx, a, cc, testOptions())
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	hello, err := syntra.MarshalFrame(syntra.NewHelloFrame(&syntra.ClientHello{
		MinVersion: syntra.MinSupportedVersion, MaxVersion: syntra.MaxSupportedVersion,
		Credential: []byte("explicit"),
	}, syntra.MaxSupportedVersion))
	if err != nil {
		t.Fatal(err)
	}
	if err := peer.Send(ctx, hello); err != nil {
		t.Fatal(err)
	}
	if _, err := peer.Recv(ctx); err != nil {
		t.Fatal(err)
	}
	await(t, hostPeer.Ready())
	if err := host.Notify(ctx, bytes.Repeat([]byte{6}, 200_000)); err != nil {
		t.Fatal(err)
	}
	await(t, carrier.entered)
	closing := make(chan error, 1)
	go func() { closing <- hostPeer.CloseGracefully(context.Background()) }()
	waitGracefulFence(t, func() bool { return !host.HasReadyConnection() })
	if err := peer.Send(ctx, hello); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-closing:
		var rpc *syntra.RpcError
		if !errors.As(err, &rpc) || rpc.Code != syntra.ErrorCodeFailedPrecondition {
			t.Fatalf("close lost the active session protocol failure: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("close spent grace waiting after a protocol failure")
	}
	await(t, hostPeer.Done())
}

func TestAcceptPeerGracefulCloseRetainsPendingPolicy(t *testing.T) {
	cc, sc, err := channelConfigs(securechannel.Returning)
	if err != nil {
		t.Fatal(err)
	}
	cfg := hostConfig()
	entered, release := make(chan struct{}), make(chan struct{})
	unblock := sync.OnceFunc(func() { close(release) })
	defer unblock()
	cfg.ChannelPolicy = func(context.Context, syntra.ChannelIdentity, []byte) (string, error) {
		close(entered)
		<-release
		return "late-principal", nil
	}
	host, err := syntra.OpenHost(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer host.Close()
	a, b := recordPair()
	peer := connection.AcceptPeer(context.Background(), b, sc, host, testOptions())
	defer peer.Stop()
	connected := make(chan error, 1)
	go func() {
		c, err := connection.Connect(context.Background(), a, cc, syntra.ClientConfig{Credential: []byte("explicit")}, testOptions())
		if c != nil {
			_ = c.Close()
		}
		connected <- err
	}()
	await(t, entered)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Millisecond)
	defer cancel()
	if err := peer.CloseGracefully(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("close did not report the incomplete join: %v", err)
	}
	select {
	case <-peer.Done():
		t.Fatal("peer reported joined with admitted host work still running")
	default:
	}
	unblock()
	await(t, peer.Done())
	select {
	case <-peer.Ready():
		t.Fatal("aborted handshake reported readiness")
	default:
	}
	if err := join(t, connected); err == nil {
		t.Fatal("handshake survived peer closure")
	}
}

func TestClientGracefulElapsedDeadlineRetainsJoin(t *testing.T) {
	cc, server := fixture(t, hostConfig(), connection.ServerOptions{})
	a, b := recordPair()
	var offset atomic.Int64
	origin := time.Now()
	clock := securechannel.NewClockWithSource(securechannel.ElapsedFunc(func() (time.Duration, bool) {
		return time.Since(origin) + time.Duration(offset.Load()), true
	}))
	budget, err := ordered.NewEstablishmentBudget(clock, 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	carrier := &heldCloseCarrier{MessageIO: a, started: make(chan struct{}), release: make(chan struct{})}
	release := sync.OnceFunc(func() { close(carrier.release) })
	defer release()
	writes := gatedWrites(carrier, nil)
	accepted := make(chan error, 1)
	go func() { accepted <- server.Accept(context.Background(), b, testOptions()) }()
	c, err := connection.Connect(context.Background(), writes, cc, syntra.ClientConfig{Credential: []byte("explicit")}, ordered.Options{Budget: budget})
	if err != nil {
		t.Fatal(err)
	}
	call := largeGracefulCall(c, []byte("held"))
	await(t, writes.entered)
	closeCtx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	closing := make(chan error, 1)
	go func() { closing <- c.CloseGracefully(closeCtx) }()
	waitGracefulFence(t, c.IsClosed)
	offset.Add(int64(3200 * time.Millisecond))
	await(t, carrier.started)
	select {
	case err := <-closing:
		t.Fatalf("drain cutoff did not reserve a teardown tail: %v", err)
	default:
	}
	offset.Add(int64(time.Second))
	select {
	case err := <-closing:
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("close = %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("close missed the elapsed hard cutoff")
	}
	select {
	case <-c.Done():
		t.Fatal("close timeout abandoned owned cleanup")
	default:
	}
	if err := c.CloseGracefully(context.Background()); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("repeat close extended the first grace budget: %v", err)
	}
	release()
	await(t, c.Done())
	if err := join(t, call); err == nil {
		t.Fatal("stalled call survived cutoff")
	}
	join(t, accepted)
}

func TestClientGracefulCloseAbortsOnRecordSecurityFailure(t *testing.T) {
	cc, server := fixture(t, hostConfig(), connection.ServerOptions{})
	a, b := recordPair()
	carrier := gatedWrites(a, nil)
	accepted := make(chan error, 1)
	go func() { accepted <- server.Accept(context.Background(), b, testOptions()) }()
	c, err := connection.Connect(context.Background(), carrier, cc, syntra.ClientConfig{Credential: []byte("explicit")}, testOptions())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	call := largeGracefulCall(c, []byte("held"))
	await(t, carrier.entered)
	closing := make(chan error, 1)
	go func() { closing <- c.CloseGracefully(context.Background()) }()
	waitGracefulFence(t, c.IsClosed)
	a.in <- make([]byte, 17) // synthetic record with an invalid authentication tag
	select {
	case err := <-closing:
		if !errors.Is(err, securechannel.ErrRecord) {
			t.Fatalf("close lost the protected-record failure: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("close spent grace waiting after a security failure")
	}
	if err := join(t, call); err == nil {
		t.Fatal("held call survived terminal record failure")
	}
	await(t, c.Done())
	join(t, accepted)
}

type gracefulFinishCarrier struct {
	ordered.MessageIO
	finishing chan context.Context
}

func (c *gracefulFinishCarrier) CloseGracefully(ctx context.Context) error {
	c.finishing <- ctx
	<-ctx.Done()
	return ctx.Err()
}

func TestClientGracefulCarrierFinishCanceledAndJoined(t *testing.T) {
	cc, server := fixture(t, hostConfig(), connection.ServerOptions{})
	a, b := recordPair()
	carrier := &gracefulFinishCarrier{MessageIO: a, finishing: make(chan context.Context, 1)}
	accepted := make(chan error, 1)
	go func() { accepted <- server.Accept(context.Background(), b, testOptions()) }()
	c, err := connection.Connect(context.Background(), carrier, cc, syntra.ClientConfig{Credential: []byte("explicit")}, testOptions())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	closing := make(chan error, 1)
	go func() { closing <- c.CloseGracefully(ctx) }()
	select {
	case hookCtx := <-carrier.finishing:
		deadline, ok := hookCtx.Deadline()
		requested, _ := ctx.Deadline()
		if !ok || deadline.After(requested) || hookCtx.Err() != nil {
			t.Fatalf("invalid carrier teardown budget: deadline %v, err %v", deadline, hookCtx.Err())
		}
	case <-time.After(time.Second):
		t.Fatal("graceful carrier shutdown was not attempted")
	}
	cancel()
	if err := join(t, closing); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancel close = %v", err)
	}
	await(t, c.Done())
	join(t, accepted)
}
