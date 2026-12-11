package connection_test

import (
	"context"
	"encoding/binary"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	syntra "github.com/tinkle-org/syntra-go"
	"github.com/tinkle-org/syntra-go/connection"
	"github.com/tinkle-org/syntra-go/securechannel"
)

func readyBatchFrame(t *testing.T, stream []byte, f *syntra.Frame) []byte {
	t.Helper()
	raw, err := syntra.MarshalFrame(f)
	if err != nil {
		t.Fatal(err)
	}
	return append(binary.BigEndian.AppendUint32(stream, uint32(len(raw))), raw...)
}

type readyBatchCarrier struct {
	*recordCarrier
	reads        atomic.Int32
	afterTrickle chan struct{}
}

func (c *readyBatchCarrier) ReadMessage(ctx context.Context, dst []byte) ([]byte, error) {
	if c.reads.Add(1) == 4 { // M2, Ready batch, one partial record, then next read.
		close(c.afterTrickle)
	}
	return c.recordCarrier.ReadMessage(ctx, dst)
}

func TestConnectAccountsForCompleteReadyBatchBeforePublishing(t *testing.T) {
	for _, fatalTail := range []bool{false, true} {
		name := "ordered notifications and partial frame"
		if fatalTail {
			name = "fatal tail"
		}
		t.Run(name, func(t *testing.T) {
			const sent, queue = 500, 32
			cc, sc, err := channelConfigs(securechannel.Bootstrap)
			if err != nil {
				t.Fatal(err)
			}
			opts, age := clockOptions(t)
			opts.FrameTimeout = 100 * time.Millisecond
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			a, b := recordPair()
			carrier := &readyBatchCarrier{recordCarrier: a, afterTrickle: make(chan struct{})}
			ready := syntra.NewReadyFrame(1, &syntra.ServerReady{ConnectionId: "ready-batch"})
			stream := readyBatchFrame(t, nil, ready)
			for i := 0; i < sent; i++ {
				stream = readyBatchFrame(t, stream, syntra.NewNotificationFrame(1, &syntra.Notification{Payload: []byte{byte(i)}}))
			}
			if fatalTail {
				stream = readyBatchFrame(t, stream, ready)
			}
			stream = append(stream, 0) // First byte of the next inner length prefix.
			trickle := make(chan struct{})
			peer := make(chan error, 1)
			go func() {
				peer <- sendReadyBatch(ctx, b, sc, stream, trickle)
			}()
			defer func() { cancel(); _ = b.Close(); _ = join(t, peer) }()

			client, err := connection.Connect(ctx, carrier, cc, syntra.ClientConfig{NotifyBuffer: queue}, opts)
			if fatalTail {
				var rpc *syntra.RpcError
				if client != nil || !errors.As(err, &rpc) || rpc.Code != syntra.ErrorCodeFailedPrecondition {
					t.Fatalf("Connect with fatal Ready tail = %v, %v", client, err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			defer client.Close()
			if id := client.ConnectionID(); id != ready.GetReady().GetConnectionId() {
				t.Fatalf("connection ID at Ready = %q", id)
			}
			if count, bytes := client.LossTotals(); count != sent-queue || bytes != sent-queue {
				t.Fatalf("Ready published before complete batch was accounted for: loss = (%d, %d)", count, bytes)
			}
			for i := 0; i < queue; i++ {
				select {
				case got := <-client.Notifications():
					payload := got.GetPayload()
					if len(payload) != 1 || payload[0] != byte(i) {
						t.Fatalf("notification %d = %v", i, got)
					}
				default:
					t.Fatalf("notification %d missing at Ready", i)
				}
			}
			age.Store(int64(90 * time.Millisecond))
			close(trickle)
			await(t, carrier.afterTrickle)
			age.Store(int64(101 * time.Millisecond))
			if err := client.Wait(ctx); !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("partial frame deadline after Ready and trickle = %v", err)
			}
			if id := client.ConnectionID(); id != ready.GetReady().GetConnectionId() {
				t.Fatalf("connection ID changed after closure: %q", id)
			}
		})
	}
}

func sendReadyBatch(ctx context.Context, peer *recordCarrier, cfg securechannel.ServerConfig, stream []byte, trickle <-chan struct{}) error {
	buf := make([]byte, 0, securechannel.MaxCiphertext)
	m1, err := peer.ReadMessage(ctx, buf)
	if err != nil {
		return err
	}
	start := time.Now()
	clock := securechannel.NewClockWithSource(securechannel.ElapsedFunc(func() (time.Duration, bool) {
		return time.Since(start), true
	}))
	channel, m2, err := securechannel.RespondWithClock(ctx, cfg, m1, clock)
	if err != nil {
		return err
	}
	defer channel.Close()
	if err := peer.WriteMessage(ctx, m2); err != nil {
		return err
	}
	hello, err := peer.ReadMessage(ctx, buf)
	if err != nil {
		return err
	}
	if _, err := channel.Decrypt(nil, hello); err != nil {
		return err
	}
	send := func(plain []byte) error {
		record, err := channel.Encrypt(nil, plain)
		if err != nil {
			return err
		}
		return peer.WriteMessage(ctx, record)
	}
	if err := send(stream); err != nil {
		return err
	}
	select {
	case <-trickle:
		return send([]byte{0})
	case <-ctx.Done():
		return ctx.Err()
	}
}
