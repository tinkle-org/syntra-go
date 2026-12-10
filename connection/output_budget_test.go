package connection_test

import (
	"bytes"
	"context"
	"io"
	"sync/atomic"
	"testing"
	"time"

	syntra "github.com/tinkle-org/syntra-go"
	"github.com/tinkle-org/syntra-go/connection"
	"github.com/tinkle-org/syntra-go/securechannel"
	"github.com/tinkle-org/syntra-go/transport/ordered"
)

// Hold the second post-Ready record, after the first chunk of the result
// successfully passed to the peer. The first result cannot fit in one record.
type resultRecordGate struct {
	*recordCarrier
	clock   *securechannel.Clock
	records atomic.Int32
	entered chan struct{}
	resume  chan error
}

func (g *resultRecordGate) WriteMessage(ctx context.Context, p []byte) error {
	if g.records.Add(1) == 4 { // Noise M2, Ready, result record 1, result record 2
		close(g.entered)
		select {
		case err := <-g.resume:
			if err != nil {
				return err
			}
		case <-ctx.Done():
			return ctx.Err()
		case <-g.done:
			return io.EOF
		}
		if err := ordered.CheckRawIO(ctx, true); err != nil {
			return err
		}
	}
	return g.recordCarrier.WriteMessage(ctx, p)
}

func TestSharedOutputBudgetThroughFinalRecordAndQueuedEmptyResult(t *testing.T) {
	const responseLimit = securechannel.MaxPlaintext + 512
	const largeMethod = "/example.Echo/Large"
	const emptyMethod = "/example.Echo/Empty"
	const barrierMethod = "/example.Echo/Barrier"
	large := bytes.Repeat([]byte{7}, securechannel.MaxPlaintext+1)
	for _, ending := range []string{"complete", "write error", "shutdown", "clock fenced"} {
		t.Run(ending, func(t *testing.T) {
			budget, err := syntra.NewOutputBudget(2*responseLimit+3, responseLimit)
			if err != nil {
				t.Fatal(err)
			}
			workers, err := syntra.NewExecutionBudget(4)
			if err != nil {
				t.Fatal(err)
			}
			var effects atomic.Int32
			cfg := hostConfig()
			cfg.OutputBudget, cfg.ExecutionBudget = budget, workers
			cfg.WriterCapacity = 1
			barrier := make(chan struct{})
			cfg.Authorize = func(_ context.Context, _, method string) error {
				if method == barrierMethod {
					close(barrier)
					return syntra.NewRpcError(syntra.ErrorCodePermissionDenied, "denied")
				}
				return nil
			}
			cfg.Handler = func(_ context.Context, req *syntra.RpcRequest) (*syntra.RpcResult, error) {
				effects.Add(1)
				if req.GetMethod() == largeMethod {
					return syntra.NewSuccessResult(large), nil
				}
				return syntra.NewSuccessResult(nil), nil
			}
			cc, sc, err := channelConfigs(securechannel.Returning)
			if err != nil {
				t.Fatal(err)
			}
			ctx, stop := context.WithTimeout(context.Background(), 10*time.Second)
			defer stop()
			peer := func(gated bool) (*ordered.Transport, *resultRecordGate, context.CancelFunc, <-chan struct{}) {
				t.Helper()
				// Use different Host instances to prove the explicitly shared pool,
				// rather than incidental connection-local or factory-local capacity.
				h, err := syntra.OpenHost(cfg)
				if err != nil {
					t.Fatal(err)
				}
				parent, cancel := context.WithCancel(ctx)
				a, b := recordPair()
				gate := &resultRecordGate{recordCarrier: b, entered: make(chan struct{}), resume: make(chan error, 1)}
				var carrier ordered.MessageIO = b
				options := testOptions()
				if gated {
					carrier = gate
					origin := time.Now()
					gate.clock = securechannel.NewClockWithSource(securechannel.ElapsedFunc(func() (time.Duration, bool) {
						return time.Since(origin), true
					}))
					options.Budget, err = ordered.NewEstablishmentBudget(gate.clock, 3*time.Second)
					if err != nil {
						t.Fatal(err)
					}
				}
				done := make(chan struct{})
				go func() {
					defer close(done)
					_ = connection.Accept(parent, carrier, sc, h, options)
				}()
				t.Cleanup(func() {
					cancel()
					_ = h.Close()
					_ = a.Close()
					await(t, done)
				})
				c, err := ordered.Client(ctx, a, cc, testOptions())
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = c.Close() })
				sendOutputTestFrame(t, ctx, c, syntra.NewHelloFrame(&syntra.ClientHello{
					MinVersion: 1, MaxVersion: 1, Credential: []byte("explicit"),
				}, 1))
				if f := recvOutputTestFrame(t, ctx, c); f.GetReady() == nil {
					t.Fatalf("expected Ready, got %v", f)
				}
				return c, gate, cancel, done
			}
			first, gate, cancelFirst, firstDone := peer(true)
			other, _, _, _ := peer(false)
			request := func(c *ordered.Transport, id uint64, method string, payload []byte) {
				sendOutputTestFrame(t, ctx, c, syntra.NewRequestFrame(1, id, &syntra.RpcRequest{
					Method: method, Payload: payload, TimeoutMs: 5000,
				}))
			}
			request(first, 1, largeMethod, []byte{1})
			await(t, gate.entered)
			if got := budget.BytesInUse(); got != responseLimit+1 {
				t.Fatalf("active multirecord charge = %d, want %d", got, responseLimit+1)
			}
			request(first, 2, emptyMethod, []byte{1, 2})
			awaitOutputTestState(t, func() bool {
				return effects.Load() == 2 && workers.Live() == 0 && budget.BytesInUse() == 2*responseLimit+3
			})
			sendOutputTestFrame(t, ctx, first, syntra.NewCancelFrame(1, 2))
			request(first, 3, barrierMethod, nil)
			// Dispatch drains published completions before starting Authorize;
			// this guarantees the empty result reached the writer queue.
			await(t, barrier)
			request(other, 1, emptyMethod, nil)
			if f := recvOutputTestFrame(t, ctx, other); f.GetRequestId() != 1 || f.GetResult().GetError().GetCode() != syntra.ErrorCodeResourceExhausted {
				t.Fatalf("other peer should be refused while both charges are held: %v", f)
			}
			if got := effects.Load(); got != 2 {
				t.Fatalf("handler ran without byte reservation: %d effects", got)
			}
			switch ending {
			case "complete":
				gate.resume <- nil
				if f := recvOutputTestFrame(t, ctx, first); f.GetRequestId() != 1 || !bytes.Equal(f.GetResult().GetPayload(), large) {
					t.Fatalf("large response did not survive final record: id=%d size=%d", f.GetRequestId(), len(f.GetResult().GetPayload()))
				}
				assertEmptyOutputTestResult(t, recvOutputTestFrame(t, ctx, first), 2)
				if f := recvOutputTestFrame(t, ctx, first); f.GetRequestId() != 3 || f.GetResult().GetError().GetCode() != syntra.ErrorCodePermissionDenied {
					t.Fatalf("authorization denial was replaced by budget exhaustion: %v", f)
				}
				if got := gate.records.Load(); got != 6 {
					t.Fatalf("expected four result records, got %d", got-2)
				}
			case "write error":
				gate.resume <- io.ErrUnexpectedEOF
				await(t, firstDone)
			case "shutdown":
				cancelFirst()
				await(t, firstDone)
			case "clock fenced":
				gate.clock.Invalidate()
				gate.resume <- nil
				await(t, firstDone)
			}
			if ending != "complete" && gate.records.Load() != 4 {
				t.Fatal("queued result attempted a write after the active record failed")
			}
			awaitOutputTestState(t, func() bool { return budget.BytesInUse() == 0 })
			request(other, 2, emptyMethod, nil)
			assertEmptyOutputTestResult(t, recvOutputTestFrame(t, ctx, other), 2)
			awaitOutputTestState(t, func() bool { return budget.BytesInUse() == 0 })
		})
	}
}

func awaitOutputTestState(t *testing.T, ready func() bool) {
	t.Helper()
	timer := time.NewTimer(time.Second)
	defer timer.Stop()
	tick := time.NewTicker(time.Millisecond)
	defer tick.Stop()
	for !ready() {
		select {
		case <-tick.C:
		case <-timer.C:
			t.Fatal("output accounting did not reach expected state")
		}
	}
}

func sendOutputTestFrame(t *testing.T, ctx context.Context, c *ordered.Transport, frame *syntra.Frame) {
	t.Helper()
	raw, err := syntra.MarshalFrame(frame)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Send(ctx, raw); err != nil {
		t.Fatal(err)
	}
}

func recvOutputTestFrame(t *testing.T, ctx context.Context, c *ordered.Transport) *syntra.Frame {
	t.Helper()
	ctx, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	raw, err := c.Recv(ctx)
	if err != nil {
		t.Fatal(err)
	}
	frame, err := syntra.UnmarshalFrame(raw)
	if err != nil {
		t.Fatal(err)
	}
	return frame
}

func assertEmptyOutputTestResult(t *testing.T, frame *syntra.Frame, id uint64) {
	t.Helper()
	if result := frame.GetResult(); frame.GetRequestId() != id || result.GetOutcome() == nil || result.GetError() != nil || len(result.GetPayload()) != 0 {
		t.Fatalf("expected successful empty response %d, got %v", id, frame)
	}
}
