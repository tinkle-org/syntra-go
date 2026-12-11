package syntra

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"
)

func TestWriterCallCancellationAfterHandoffIsIsolated(t *testing.T) {
	for _, expiry := range []bool{false, true} {
		name := "cancellation"
		if expiry {
			name = "deadline"
		}
		t.Run(name, func(t *testing.T) {
			gate := &alignmentGatedSend{entered: make(chan struct{}), release: make(chan struct{})}
			c, peer, ctx := alignmentClient(t, ClientConfig{}, func(tr Transport) Transport {
				gate.Transport = tr
				return gate
			})
			var release sync.Once
			t.Cleanup(func() { release.Do(func() { close(gate.release) }) })
			callCtx, cancel := context.WithCancel(ctx)
			defer cancel()
			budget := uint32(3000)
			want := ErrorCodeCancelled
			if expiry {
				budget = 100
				want = ErrorCodeDeadlineExceeded
			}
			first := make(chan error, 1)
			go func() { _, err := c.Call(callCtx, "/example.Echo/First", nil, budget); first <- err }()
			select {
			case <-gate.entered:
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
			if !expiry {
				cancel()
			}
			select {
			case err := <-first:
				alignmentCode(t, err, want)
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
			release.Do(func() { close(gate.release) })
			f := alignmentRecv(t, ctx, peer)
			if f.GetRequest().GetMethod() != "/example.Echo/First" {
				t.Fatal("handed-off request was not sent")
			}
			if !expiry {
				cancelFrame := alignmentRecv(t, ctx, peer)
				if cancelFrame.GetCancel() == nil || cancelFrame.GetRequestId() != f.GetRequestId() {
					t.Fatal("missing advisory cancellation after request")
				}
			}
			second := make(chan error, 1)
			go func() { _, err := c.Call(ctx, "/example.Echo/Second", nil, 3000); second <- err }()
			f = alignmentRecv(t, ctx, peer)
			if f.GetRequest().GetMethod() != "/example.Echo/Second" {
				t.Fatal("unexpected frame after abandoned call")
			}
			alignmentReply(t, ctx, peer, f.GetRequestId())
			select {
			case err := <-second:
				if err != nil {
					t.Fatal("call cancellation stopped shared session", err)
				}
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
		})
	}
}

type writerFindingsTransport struct {
	Transport
	send func(context.Context) error
}

func (tr *writerFindingsTransport) Send(ctx context.Context, raw []byte) error {
	f, err := UnmarshalFrame(raw)
	if err != nil {
		return err
	}
	if f.GetHello() == nil {
		return tr.send(ctx)
	}
	return tr.Transport.Send(ctx, raw)
}

func TestWriterSendErrorLeavesRPCOutcomeUnknown(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
	}{
		{"transport-failure", errors.New("send failed")},
		{"transport-canceled", fmt.Errorf("send: %w", context.Canceled)},
		{"transport-deadline", fmt.Errorf("send: %w", context.DeadlineExceeded)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, _, ctx := alignmentClient(t, ClientConfig{}, func(tr Transport) Transport {
				return &writerFindingsTransport{Transport: tr, send: func(context.Context) error { return tc.err }}
			})
			_, err := c.Call(ctx, "/example.Echo/Echo", nil, 3000)
			alignmentCode(t, err, ErrorCodeUnavailable)
			if !errors.Is(c.TerminalError(), tc.err) {
				t.Fatalf("terminal transport cause = %v, want %v", c.TerminalError(), tc.err)
			}
		})
	}
}

func TestWriterSendDeadlineIsIndependentOfRPCDefault(t *testing.T) {
	for _, control := range []bool{false, true} {
		name := "request"
		if control {
			name = "control"
		}
		t.Run(name, func(t *testing.T) {
			const rpcDefault = 100 * time.Millisecond
			bound := make(chan time.Time, 1)
			release := make(chan struct{})
			defer close(release)
			c, _, ctx := alignmentClient(t, ClientConfig{DefaultTimeout: rpcDefault}, func(tr Transport) Transport {
				return &writerFindingsTransport{Transport: tr, send: func(ctx context.Context) error {
					deadline, _ := ctx.Deadline()
					bound <- deadline
					select {
					case <-release:
						return nil
					case <-ctx.Done():
						return ctx.Err()
					}
				}}
			})
			if control {
				c.enqueueControl(mustMarshal(NewCancelFrame(1, 1)))
			} else {
				go func() { _, _ = c.Call(ctx, "/example.Echo/Echo", nil, 3000) }()
			}
			select {
			case deadline := <-bound:
				upper, _ := ctx.Deadline()
				if !deadline.Equal(upper) {
					t.Fatalf("Send deadline %v, want the earlier connection deadline %v", deadline, upper)
				}
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
		})
	}
}

func TestClientMaxConcurrentFailsFastBehindFullWriter(t *testing.T) {
	const capacity = MaxConcurrentRPCs
	gate := &alignmentGatedSend{entered: make(chan struct{}), release: make(chan struct{})}
	c, peer, ctx := alignmentClient(t, ClientConfig{MaxConcurrent: capacity, WriterCapacity: 1}, func(tr Transport) Transport {
		gate.Transport = tr
		return gate
	})
	var once sync.Once
	unblock := func() { once.Do(func() { close(gate.release) }) }
	defer unblock()

	result := make(chan error, capacity-1)
	for range capacity - 1 {
		go func() { _, err := c.Call(ctx, "/example.Echo/Echo", nil, 3000); result <- err }()
	}
	awaitSignal(t, gate.entered, "active write")
	queuedCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	queued := make(chan error, 1)
	go func() { _, err := c.Call(queuedCtx, "/example.Echo/Abandoned", nil, 3000); queued <- err }()
	waitReservations := func(want int) {
		t.Helper()
		tick := time.NewTicker(time.Millisecond)
		defer tick.Stop()
		for {
			c.mu.Lock()
			got := len(c.waiters) + c.admitting
			c.mu.Unlock()
			if got == want {
				return
			}
			select {
			case <-tick.C:
			case <-ctx.Done():
				t.Fatalf("got %d reservations, want %d", got, want)
			}
		}
	}
	waitReservations(capacity)
	id := c.nextID.Load()
	excessCtx, stop := context.WithTimeout(ctx, 250*time.Millisecond)
	defer stop()
	_, err := c.Call(excessCtx, "/example.Echo/Excess", nil, 3000)
	alignmentCode(t, err, ErrorCodeResourceExhausted)
	if got := c.nextID.Load(); got != id {
		t.Fatalf("overflow consumed request ID: got %d, want %d", got, id)
	}
	cancel()
	alignmentCode(t, <-queued, ErrorCodeCancelled)
	waitReservations(capacity - 1)
	unblock()
	for range capacity - 1 {
		frame := alignmentRecv(t, ctx, peer)
		if frame.GetRequest().GetMethod() != "/example.Echo/Echo" {
			t.Fatalf("unadmitted work emitted: %v", frame)
		}
		alignmentReply(t, ctx, peer, frame.GetRequestId())
	}
	for range capacity - 1 {
		if err := <-result; err != nil {
			t.Fatal(err)
		}
	}
}
