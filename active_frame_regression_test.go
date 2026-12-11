package syntra

import (
	"context"
	"fmt"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"
)

func TestActiveHostStructuralFaultsDoNotConsumeRequestIDs(t *testing.T) {
	p := newRawSessionPeer(t, testHostConfig(), nil)
	raw, err := proto.Marshal(NewRequestFrame(1, 77, &RpcRequest{Method: "invalid"}))
	if err != nil {
		t.Fatal(err)
	}
	// Generated decoding alone would accept this duplicate oneof.
	bad := append(raw, 0x62, 0)
	for i := 0; i < 8; i++ {
		if err := p.peer.Send(p.ctx, bad); err != nil {
			t.Fatal(err)
		}
	}
	semantic, err := proto.Marshal(NewRequestFrame(1, 1, &RpcRequest{Method: "invalid"}))
	if err != nil {
		t.Fatal(err)
	}
	if err := p.peer.Send(p.ctx, semantic); err != nil {
		t.Fatal(err)
	}
	assertTerminalCode(t, p.recv(t), 1, ErrorCodeInvalidArgument)
	p.request(t, 2, "/example.Echo/Echo")
	if f := p.recv(t); f.GetRequestId() != 2 || f.GetResult().GetError() != nil {
		t.Fatalf("valid request after 8 faults = %v", f)
	}
	if err := p.peer.Send(p.ctx, bad); err != nil {
		t.Fatal(err)
	}
	err = runtimeAwait(t, p.done)
	p.done <- err
	if callCode(t, err) != ErrorCodeInvalidArgument {
		t.Fatalf("ninth fault closed with %v", err)
	}
	runtimeAssertPeerClosed(t, p.peer)
}

func TestActiveClientStructuralFaultsAndPendingCallSettlement(t *testing.T) {
	for _, tc := range []struct {
		name string
		code ErrorCode
		last func(bad []byte) []byte
	}{
		{"ninth fault", ErrorCodeInvalidArgument, func(bad []byte) []byte { return bad }},
		{"version mismatch", ErrorCodeFailedPrecondition, func([]byte) []byte {
			return mustMarshal(NewNotificationFrame(2, &Notification{}))
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, err := OpenClient(testClientConfig())
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			a, peer := LoopbackPair()
			defer peer.Close()
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			done := make(chan error, 1)
			go func() { done <- c.Run(ctx, a) }()
			if _, err := peer.Recv(ctx); err != nil {
				t.Fatal(err)
			}
			send := func(raw []byte) {
				t.Helper()
				if err := peer.Send(ctx, raw); err != nil {
					t.Fatal(err)
				}
			}
			send(mustMarshal(NewReadyFrame(1, &ServerReady{ConnectionId: "test"})))
			startCall := func() (uint64, <-chan error) {
				t.Helper()
				call := make(chan error, 1)
				go func() {
					payload, err := c.Call(ctx, "/example.Echo/Echo", nil, 2000)
					if err == nil && string(payload) != "selected" {
						err = fmt.Errorf("unexpected payload %q", payload)
					}
					call <- err
				}()
				raw, err := peer.Recv(ctx)
				if err != nil {
					t.Fatal(err)
				}
				f, err := UnmarshalFrame(raw)
				if err != nil || f.GetRequest() == nil {
					t.Fatalf("outbound = %v, %v", f, err)
				}
				return f.GetRequestId(), call
			}
			firstID, first := startCall()
			malformedID, malformed := startCall()
			_, pending := startCall()
			result := NewResultFrame(1, firstID, NewSuccessResult([]byte("selected")))
			bad := append(mustMarshal(result), 0x80, 0x01, 0) // reserved frame field
			for i := 0; i < 8; i++ {
				send(bad)
			}
			raw, err := proto.Marshal(NewResultFrame(1, malformedID, &RpcResult{}))
			if err != nil {
				t.Fatal(err)
			}
			send(raw)
			send(mustMarshal(result))
			send(tc.last(bad))
			if err := runtimeAwait(t, first); err != nil {
				t.Fatalf("selected result = %v", err)
			}
			if err := runtimeAwait(t, malformed); callCode(t, err) != ErrorCodeInvalidArgument {
				t.Fatalf("recoverable correlated error = %v", err)
			}
			if err := runtimeAwait(t, pending); callCode(t, err) != ErrorCodeUnavailable {
				t.Fatalf("unrelated pending call = %v", err)
			}
			if err := runtimeAwait(t, done); callCode(t, err) != tc.code {
				t.Fatalf("local protocol failure = %v", err)
			}
		})
	}
}

func TestActiveFatalEnvelopeDoesNotUseFaultAllowance(t *testing.T) {
	for _, tc := range []struct {
		raw  []byte
		code ErrorCode
	}{
		{make([]byte, MaxFrameBytes+1), ErrorCodeResourceExhausted},
		{[]byte{0x08, 1, 0x92, 1, 0}, ErrorCodeUnimplemented}, // sole future body
		{[]byte{0x7a, 0}, ErrorCodeInvalidArgument},           // zero version
		{mustMarshal(NewReadyFrame(1, &ServerReady{ConnectionId: "again"})), ErrorCodeFailedPrecondition},
	} {
		for _, correlate := range []bool{false, true} {
			var faults activeFrameFaults
			f, id, fatal := faults.decode(tc.raw, 1, correlate, false)
			if f != nil || id != 0 || fatal == nil || fatal.Code != tc.code || faults != 0 {
				t.Fatalf("decode: frame=%v id=%d fatal=%v count=%d, want fatal %v", f, id, fatal, faults, tc.code)
			}
		}
	}
}

func TestTerminalFenceKeepsMalformedEnvelopeFatal(t *testing.T) {
	host := newActiveFindingHost(t, HostConfig{})
	host.fenceTerminal()
	_, _, err := host.onFrame([]byte{0xff})
	if err == nil || err.Code != ErrorCodeInvalidArgument || host.faults != 0 {
		t.Fatalf("malformed fenced frame = %v, active faults = %d", err, host.faults)
	}
}

func TestHostFirstHelloIsValidatedBeforeCredentialPolicy(t *testing.T) {
	for _, tc := range []struct {
		name string
		code ErrorCode
		edit func(*Frame)
	}{
		{"credential bound precedes header", ErrorCodeResourceExhausted, func(f *Frame) {
			f.Version = 0
			f.GetHello().Credential = make([]byte, MaxCredentialBytes+1)
		}},
		{"invalid range", ErrorCodeInvalidArgument, func(f *Frame) { f.GetHello().MinVersion = 2 }},
		{"disjoint range", ErrorCodeUnimplemented, func(f *Frame) {
			f.Version = 2
			f.GetHello().MinVersion, f.GetHello().MaxVersion = 2, 2
		}},
		{"nonzero request id", ErrorCodeInvalidArgument, func(f *Frame) { f.RequestId = 1 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var policies atomic.Int32
			cfg := testHostConfig()
			cfg.Policy = func(context.Context, []byte) (string, error) {
				policies.Add(1)
				return "unexpected", nil
			}
			host, err := OpenHost(cfg)
			if err != nil {
				t.Fatal(err)
			}
			defer host.Close()
			a, peer := LoopbackPair()
			defer peer.Close()
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			done := make(chan error, 1)
			go func() { done <- host.Serve(ctx, a) }()
			frame := NewHelloFrame(&ClientHello{MinVersion: 1, MaxVersion: 1}, 1)
			tc.edit(frame)
			raw, err := proto.Marshal(frame)
			if err != nil {
				t.Fatal(err)
			}
			if err := peer.Send(ctx, raw); err != nil {
				t.Fatal(err)
			}
			if err := runtimeAwait(t, done); callCode(t, err) != tc.code || policies.Load() != 0 {
				t.Fatalf("Hello failure = %v; policy calls = %d", err, policies.Load())
			}
			runtimeAssertPeerClosed(t, peer)
		})
	}
}
