package ordered

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	syntra "github.com/tinkle-org/syntra-go"
	"github.com/tinkle-org/syntra-go/securechannel"
)

func TestClientRPCUsesElapsedClockAfterOrderedWriterWait(t *testing.T) {
	for _, tc := range []struct {
		name string
		jump time.Duration
	}{
		{"reduced", 2 * time.Second},
		{"expired", 4 * time.Second},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var age atomic.Int64
			clock := securechannel.NewClockWithSource(securechannel.ElapsedFunc(func() (time.Duration, bool) {
				return time.Duration(age.Load()), true
			}))
			budget, err := NewEstablishmentBudget(clock, 15*time.Second)
			if err != nil {
				t.Fatal(err)
			}
			tr, peer := driverPair(t, securechannel.Bootstrap, Options{Budget: budget}, Options{})
			client, err := syntra.OpenClient(syntra.ClientConfig{})
			if err != nil {
				t.Fatal(err)
			}
			ctx, stop := context.WithTimeout(context.Background(), 5*time.Second)
			run := make(chan error, 1)
			go func() { run <- client.Run(ctx, tr) }()
			t.Cleanup(func() {
				stop()
				_ = client.Close()
				<-run
			})
			send := func(frame *syntra.Frame) {
				t.Helper()
				raw, err := syntra.MarshalFrame(frame)
				if err != nil {
					t.Fatal(err)
				}
				if err := peer.Send(ctx, raw); err != nil {
					t.Fatal(err)
				}
			}
			recv := func() *syntra.Frame {
				t.Helper()
				raw, err := peer.Recv(ctx)
				if err != nil {
					t.Fatal(err)
				}
				f, err := syntra.UnmarshalFrame(raw)
				if err != nil {
					t.Fatal(err)
				}
				return f
			}
			if f := recv(); f.GetHello() == nil {
				t.Fatalf("expected Hello: %v", f)
			}
			send(syntra.NewReadyFrame(1, &syntra.ServerReady{ConnectionId: "rpc-handoff"}))
			if err := client.WaitReady(ctx); err != nil {
				t.Fatal(err)
			}
			budget.Release()

			// Model a carrier control operation holding the same gate as Send.
			tr.sendGate <- struct{}{}
			held := true
			defer func() {
				if held {
					<-tr.sendGate
				}
			}()
			call := func(method string) <-chan error {
				result := make(chan error, 1)
				go func() { _, err := client.Call(ctx, method, nil, 3000); result <- err }()
				return result
			}
			result := call("/example.Echo/Queued")
			tick := time.NewTicker(time.Millisecond)
			defer tick.Stop()
			for len(tr.sendAdmission) == 0 {
				select {
				case <-tick.C:
				case <-ctx.Done():
					t.Fatal("call never reached ordered writer admission")
				}
			}
			age.Add(int64(tc.jump))
			<-tr.sendGate
			held = false

			if tc.name == "expired" {
				select {
				case err := <-result:
					var rpc *syntra.RpcError
					if !errors.As(err, &rpc) || rpc.Code != syntra.ErrorCodeDeadlineExceeded || ctx.Err() != nil {
						t.Fatalf("queued call = %v, want elapsed deadline", err)
					}
				case <-ctx.Done():
					t.Fatal("queued call did not expire after source advance")
				}
				result = call("/example.Echo/Probe")
				if f := recv(); f.GetRequest().GetMethod() != "/example.Echo/Probe" {
					t.Fatalf("expired call emitted: %v", f)
				} else {
					send(syntra.NewResultFrame(1, f.GetRequestId(), syntra.NewSuccessResult(nil)))
				}
			} else {
				f := recv()
				if ms := f.GetRequest().GetTimeoutMs(); ms == 0 || ms > 1000 {
					t.Fatalf("wire budget = %d ms, want (0, 1000]", ms)
				}
				send(syntra.NewResultFrame(1, f.GetRequestId(), syntra.NewSuccessResult(nil)))
			}
			if err := <-result; err != nil {
				t.Fatal(err)
			}
		})
	}
}
