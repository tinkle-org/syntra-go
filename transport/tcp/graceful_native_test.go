package tcp_test

import (
	"bytes"
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tinkle-org/syntra-go/securechannel"
	"github.com/tinkle-org/syntra-go/transport/tcp"
)

func TestNativeTCPClientGracefulCloseFinishesCarrier(t *testing.T) {
	cfg := fixtureHost(t)
	host := fixtureListen(t, cfg)
	c, err := fixtureDial(t, host, cfg, securechannel.Bootstrap)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := testContext(t)
	defer cancel()
	if err := c.CloseGracefully(ctx); err != nil {
		t.Fatal(err)
	}
	if err := c.Wait(ctx); err != nil {
		t.Fatal(err)
	}
}

func TestNativePeerGracefulCloseDrainsAndJoinsWithoutStoppingListener(t *testing.T) {
	cfg := fixtureHost(t)
	entered, release := make(chan struct{}), make(chan struct{})
	unblock := sync.OnceFunc(func() { close(release) })
	defer unblock()
	closed := make(chan *tcp.Peer, 2)
	var calls atomic.Int32
	cfg.Policy.Authorize = func(context.Context, tcp.BoundPeer, string) (tcp.Admission, error) { return tcp.Allow, nil }
	cfg.Policy.Handle = func(ctx context.Context, _ tcp.BoundPeer, _ string, payload []byte) ([]byte, error) {
		if calls.Add(1) == 1 {
			close(entered)
			select {
			case <-release:
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
		return payload, nil
	}
	cfg.Policy.OnPeerClosed = func(p *tcp.Peer) { closed <- p }
	host := fixtureListen(t, cfg)
	c, err := fixtureDial(t, host, cfg, securechannel.Bootstrap)
	if err != nil {
		t.Fatal(err)
	}

	payload := bytes.Repeat([]byte{5}, 200_000)
	result := make(chan error, 1)
	ctx, cancel := testContext(t)
	defer cancel()
	go func() {
		got, err := c.Call(ctx, echo, payload)
		if err == nil && !bytes.Equal(got, payload) {
			err = errors.New("opened peer did not drain the full result")
		}
		result <- err
	}()
	receive(t, entered)
	peers := host.Peers()
	if len(peers) != 1 {
		t.Fatalf("live peers = %d", len(peers))
	}
	p := peers[0]
	closing := make(chan error, 1)
	go func() { closing <- p.CloseGracefully(ctx) }()
	for len(host.Peers()) != 0 {
		select {
		case <-ctx.Done():
			t.Fatal("draining peer remained open to new work")
		case <-time.After(time.Millisecond):
		}
	}
	if err := tryNotify(ctx, p, nil); !errors.Is(err, tcp.ErrPeerClosed) {
		t.Fatalf("notification admitted during graceful close: %v", err)
	}
	unblock()
	if err := receive(t, result); err != nil {
		t.Fatal(err)
	}
	if err := receive(t, closing); err != nil {
		t.Fatal(err)
	}
	select {
	case got := <-closed:
		if got != p {
			t.Fatal("joined the wrong peer")
		}
	default:
		t.Fatal("graceful close did not join OnPeerClosed")
	}

	next, err := fixtureDial(t, host, cfg, securechannel.Bootstrap)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := next.Call(ctx, echo, []byte("next")); err != nil || string(got) != "next" {
		t.Fatalf("listener did not serve another peer: %q, %v", got, err)
	}
}
