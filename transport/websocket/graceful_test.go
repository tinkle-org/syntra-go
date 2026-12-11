package websocket

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"github.com/tinkle-org/syntra-go/transport/ordered"
	"github.com/tinkle-org/syntra-go/transport/tlsstream"
)

func TestCloseWritesOnlyEmptyControlOnGracefulShutdown(t *testing.T) {
	for _, tc := range []struct {
		name     string
		client   bool
		graceful bool
	}{
		{"server", false, true},
		{"client", true, true},
		{"abortive", true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			deadline, _ := ctx.Deadline()
			listener, err := net.ListenTCP("tcp", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", listener.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			r := rawRecords(conn, tc.client)
			defer r.Close()
			if err := listener.SetDeadline(deadline); err != nil {
				t.Fatal(err)
			}
			peer, err := listener.AcceptTCP()
			if err != nil {
				t.Fatal(err)
			}
			defer peer.Close()
			if err := peer.SetReadDeadline(deadline); err != nil {
				t.Fatal(err)
			}
			if tc.graceful {
				err = r.CloseGracefully(ctx)
			} else {
				err = r.Close()
			}
			if err != nil {
				t.Fatal(err)
			}
			// EOF here, before a full local Close in graceful cases, proves
			// that the write side was shut down after sending the control.
			wire, err := io.ReadAll(io.LimitReader(peer, 128))
			if err != nil {
				t.Fatal(err)
			}
			if !tc.graceful {
				if len(wire) != 0 {
					t.Fatalf("abortive Close sent %x", wire)
				}
				return
			}
			if tc.client {
				if len(wire) != 6 || wire[0] != 0x88 || wire[1] != 0x80 {
					t.Fatalf("expected one empty masked Close frame: %x", wire)
				}
				wire = []byte{wire[0], wire[1] & 127}
			}
			if !bytes.Equal(wire, []byte{0x88, 0}) {
				t.Fatalf("expected Close without status or reason: %x", wire)
			}
			if err := r.WriteMessage(ctx, make([]byte, 17)); !errors.Is(err, ordered.ErrClosed) {
				t.Fatalf("write after Close = %v", err)
			}
		})
	}
}

func TestGracefulCloseUsesCallerDeadline(t *testing.T) {
	a, peer := net.Pipe()
	defer peer.Close()
	r := rawRecords(a, false)
	defer r.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if err := r.CloseGracefully(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("blocked Close = %v", err)
	}
}

func TestWSSGracefulEmitsCloseBeforeTLSShutdown(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	raw := &observingConn{Conn: a}
	provider := testTLS(t)
	auth, err := tlsstream.NewAuthority("localhost", 443)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	cb, sb := testBudget(t), testBudget(t)
	type result struct {
		conn ordered.MessageIO
		err  error
	}
	accepted := make(chan result, 1)
	go func() {
		proof, err := tlsstream.Accept(ctx, b, provider, auth, sb)
		if err != nil {
			accepted <- result{err: err}
			return
		}
		conn, err := NewServerTLS(ctx, proof, auth, sb)
		accepted <- result{conn, err}
	}()
	proof, err := tlsstream.Connect(ctx, raw, provider, auth, cb)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := NewClientTLS(ctx, proof, "wss://localhost"+EndpointPath, cb)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	peer := <-accepted
	if peer.err != nil {
		t.Fatal(peer.err)
	}
	defer peer.conn.Close()
	cb.Release()
	sb.Release()
	client, server := conn.(*records), peer.conn.(*records)
	deadline, _ := ctx.Deadline()
	if err := server.conn.SetReadDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- client.CloseGracefully(ctx) }()
	var wire [6]byte
	if _, err := io.ReadFull(server.reader, wire[:]); err != nil {
		t.Fatal(err)
	}
	if wire[0] != 0x88 || wire[1] != 0x80 {
		t.Fatalf("expected empty masked WS Close before TLS shutdown, got %x", wire)
	}
	if _, err := server.reader.ReadByte(); !errors.Is(err, ordered.ErrClosed) {
		t.Fatalf("peer did not receive TLS shutdown: %v", err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if raw.closes.Load() != 0 {
		t.Fatal("TLS EOF came from full raw close, not close_notify")
	}
}
