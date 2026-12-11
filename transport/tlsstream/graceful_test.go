package tlsstream

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"github.com/tinkle-org/syntra-go/transport/ordered"
)

func TestVerifiedTLSGracefulWriteShutdown(t *testing.T) {
	cert, roots := certificate(t, "localhost", false)
	provider, err := NewStandardProvider(&tls.Config{RootCAs: roots}, &tls.Config{Certificates: []tls.Certificate{cert}})
	if err != nil {
		t.Fatal(err)
	}
	for _, blocked := range []bool{false, true} {
		t.Run(map[bool]string{false: "close_notify", true: "blocked"}[blocked], func(t *testing.T) {
			clientRaw, serverRaw := net.Pipe()
			defer clientRaw.Close()
			defer serverRaw.Close()
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			a, cb, sb := authority(t), budget(t), budget(t)
			type accepted struct {
				proof *Verified
				err   error
			}
			result := make(chan accepted, 1)
			go func() {
				proof, err := Accept(ctx, serverRaw, provider, a, sb)
				result <- accepted{proof, err}
			}()
			clientProof, err := Connect(ctx, clientRaw, provider, a, cb)
			if err != nil {
				t.Fatal(err)
			}
			serverProof := <-result
			if serverProof.err != nil {
				t.Fatal(serverProof.err)
			}
			client, err := clientProof.Consume(a, Client, cb)
			if err != nil {
				t.Fatal(err)
			}
			server, err := serverProof.proof.Consume(a, Server, sb)
			if err != nil {
				t.Fatal(err)
			}
			cb.Release()
			sb.Release()
			writer := client.(interface{ CloseWrite(context.Context) error })
			if blocked {
				cutoff, stop := context.WithTimeout(ctx, 20*time.Millisecond)
				defer stop()
				begin := time.Now()
				if err := writer.CloseWrite(cutoff); !errors.Is(err, context.DeadlineExceeded) || time.Since(begin) > time.Second {
					t.Fatalf("blocked TLS shutdown exceeded its cutoff: %v", err)
				}
				return
			}
			seen := make(chan error, 1)
			go func() {
				_ = server.SetReadDeadline(time.Now().Add(time.Second))
				var b [1]byte
				_, err := server.Read(b[:])
				seen <- err
			}()
			if err := writer.CloseWrite(ctx); err != nil {
				t.Fatal(err)
			}
			if err := <-seen; !errors.Is(err, ordered.ErrClosed) {
				t.Fatalf("peer did not receive TLS close_notify: %v", err)
			}
			// The transport has not called full Close, so TLS is still
			// readable in the opposite direction.
			go func() { _, err := server.Write([]byte{7}); seen <- err }()
			_ = client.SetReadDeadline(time.Now().Add(time.Second))
			var b [1]byte
			if _, err := io.ReadFull(client, b[:]); err != nil || b[0] != 7 {
				t.Fatalf("TLS read after local half-close: %v, %v", b, err)
			}
			if err := <-seen; err != nil {
				t.Fatal(err)
			}
		})
	}
}

type contextualShutdown struct {
	net.Conn
	closeWrite func(context.Context) error
}

func (c contextualShutdown) CloseWrite(ctx context.Context) error { return c.closeWrite(ctx) }

type legacyShutdown struct {
	net.Conn
	closeWrite func() error
}

func (c legacyShutdown) CloseWrite() error { return c.closeWrite() }

func TestProviderWriteShutdownIsBoundedAndNotInferred(t *testing.T) {
	for _, mode := range []string{"context", "legacy", "missing"} {
		t.Run(mode, func(t *testing.T) {
			a, peer := net.Pipe()
			defer peer.Close()
			started := make(chan struct{})
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			provider := providerFunc(func(attempt context.Context, c net.Conn, a Authority) (Result, error) {
				result, err := observed(Client)(attempt, c, a)
				block := func() error {
					// A provider can set its own deadline, as crypto/tls does.
					_ = c.SetWriteDeadline(time.Time{})
					close(started)
					_, err := c.Write([]byte{1})
					return err
				}
				switch mode {
				case "context":
					result.Conn = contextualShutdown{c, func(got context.Context) error {
						if got != ctx {
							t.Error("shutdown did not receive its caller's context")
						}
						return block()
					}}
				case "legacy":
					result.Conn = legacyShutdown{c, block}
				}
				return result, err
			})
			b, auth := budget(t), authority(t)
			proof, err := Connect(ctx, a, provider, auth, b)
			if err != nil {
				t.Fatal(err)
			}
			conn, err := proof.Consume(auth, Client, b)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			b.Release()
			writer := conn.(interface{ CloseWrite(context.Context) error })
			if mode == "missing" {
				if err := writer.CloseWrite(ctx); err != ordered.ErrIO {
					t.Fatalf("missing TLS shutdown: %v", err)
				}
				return
			}
			done := make(chan error, 1)
			go func() { done <- writer.CloseWrite(ctx) }()
			select {
			case <-started:
			case <-time.After(time.Second):
				t.Fatal("TLS shutdown method not called")
			}
			cancel()
			select {
			case err := <-done:
				if err != context.Canceled {
					t.Fatal(err)
				}
			case <-time.After(time.Second):
				t.Fatal("blocked provider did not join after raw stream closed")
			}
		})
	}
}
