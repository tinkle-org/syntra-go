package tcp

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tinkle-org/syntra-go"
	"github.com/tinkle-org/syntra-go/internal/elapsedctx"
	"github.com/tinkle-org/syntra-go/securechannel"
)

type blockedNotifyWriter struct {
	syntra.Transport
	admission chan struct{}
	writing   chan struct{}
	release   chan struct{}
}

func (w *blockedNotifyWriter) WithOrdinaryWork(try bool, admit func()) (bool, bool) {
	admit()
	if !try {
		select {
		case w.admission <- struct{}{}:
		default:
		}
	}
	return true, false
}

func (w *blockedNotifyWriter) Send(ctx context.Context, frame []byte) error {
	if f, err := syntra.UnmarshalFrame(frame); err == nil && f.GetNotification() != nil {
		select {
		case w.writing <- struct{}{}:
		default:
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-w.release:
		}
	}
	return w.Transport.Send(ctx, frame)
}

func TestTCPNotifyBoundedAdmission(t *testing.T) {
	for _, tc := range []struct {
		name string
		want error
	}{
		{"elapsed cap", context.DeadlineExceeded},
		{"short caller deadline", context.DeadlineExceeded},
		{"inherited elapsed deadline", context.DeadlineExceeded},
		{"caller cancellation", context.Canceled},
		{"peer deadline", context.DeadlineExceeded},
		{"peer cancellation", ErrPeerClosed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, stop := context.WithTimeout(context.Background(), 3*time.Second)
			defer stop()
			wait := func(ch <-chan struct{}, what string) {
				t.Helper()
				select {
				case <-ch:
				case <-ctx.Done():
					t.Fatalf("timed out waiting for %s", what)
				}
			}
			caller, stopCaller := context.WithCancelCause(context.Background())
			defer stopCaller(context.Canceled)
			peer, stopPeer := context.WithCancel(context.Background())
			defer stopPeer()

			var age, parentAge atomic.Int64
			clock := securechannel.NewClockWithSource(securechannel.ElapsedFunc(func() (time.Duration, bool) {
				return time.Duration(age.Load()), true
			}))
			// A long-lived peer gets a new wait from the start of each Notify,
			// not from the lifetime origin of the connection.
			age.Store(int64(3 * time.Minute))
			expire := func() { age.Add(int64(120 * time.Second)) }
			switch tc.name {
			case "short caller deadline":
				var cancel context.CancelFunc
				caller, cancel = context.WithTimeout(caller, 10*time.Second)
				defer cancel()
				expire = func() { age.Add(int64(11 * time.Second)) }
			case "inherited elapsed deadline":
				source := securechannel.NewClockWithSource(securechannel.ElapsedFunc(func() (time.Duration, bool) {
					return time.Duration(parentAge.Load()), true
				}))
				var cancel context.CancelFunc
				caller, cancel = elapsedctx.WithDeadline(caller, source, time.Second, time.Now().Add(10*time.Second))
				defer cancel()
				expire = func() { parentAge.Store(int64(time.Second)) }
			case "caller cancellation":
				expire = func() { stopCaller(ErrPeerClosed) }
			case "peer deadline":
				var cancel context.CancelFunc
				peer, cancel = context.WithTimeout(peer, 10*time.Second)
				defer cancel()
				expire = func() { age.Add(int64(11 * time.Second)) }
			case "peer cancellation":
				expire = stopPeer
			}

			p := &Peer{ctx: peer, clock: clock}
			host, err := syntra.OpenHost(syntra.HostConfig{
				Policy: syntra.StaticPolicy("fixture", true), Authorize: syntra.AllowAllAuthorize, WriterCapacity: 1,
				Handler: func(context.Context, *syntra.RpcRequest) (*syntra.RpcResult, error) {
					return syntra.NewSuccessResult(nil), nil
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			p.runtime.Store(host)
			client, err := syntra.OpenClient(syntra.ClientConfig{})
			if err != nil {
				t.Fatal(err)
			}
			hostSide, clientSide := syntra.LoopbackPair()
			writer := &blockedNotifyWriter{
				Transport: hostSide, admission: make(chan struct{}, 1),
				writing: make(chan struct{}, 1), release: make(chan struct{}),
			}
			go func() { _ = host.Serve(ctx, writer) }()
			clientDone := make(chan struct{})
			go func() { defer close(clientDone); _ = client.Run(ctx, clientSide) }()
			defer func() {
				_ = client.Close()
				_ = host.Close()
				if err := host.Wait(ctx); err != nil {
					t.Error(err)
				}
				wait(clientDone, "client shutdown")
			}()
			// An RPC round trip ensures the host writer is published as well as
			// the client being ready.
			if _, err := client.Call(ctx, "/fixture.Sync/Ready", nil, 0); err != nil {
				t.Fatal(err)
			}
			if err := p.Notify(ctx, []byte("first")); err != nil {
				t.Fatal(err)
			}
			wait(writer.admission, "first admission")
			wait(writer.writing, "writer gate")
			if err := p.TryNotify(nil); !errors.Is(err, ErrNotifyBusy) {
				t.Fatalf("TryNotify on full writer = %v", err)
			}

			result := make(chan error, 1)
			go func() { result <- p.Notify(caller, []byte("must not enqueue")) }()
			wait(writer.admission, "Notify to reach admission")
			expire()
			select {
			case err := <-result:
				if !errors.Is(err, tc.want) {
					t.Fatalf("Notify = %v, want %v", err, tc.want)
				}
			case <-ctx.Done():
				t.Fatal("Notify waited for writer capacity after its cutoff")
			}

			close(writer.release)
			if tc.want == ErrPeerClosed {
				return
			}
			if err := p.Notify(ctx, []byte("after cutoff")); err != nil {
				t.Fatalf("wait ended the peer or consumed another wait: %v", err)
			}
			for _, want := range []string{"first", "after cutoff"} {
				event, err := client.NextNotification(ctx)
				if got := string(event.Notification.GetPayload()); err != nil || got != want {
					t.Fatalf("notification = %q, %v, want %q", got, err, want)
				}
			}
		})
	}
}
