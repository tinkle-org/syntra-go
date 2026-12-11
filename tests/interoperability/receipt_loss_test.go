//go:build syntra_interop

package interoperability_test

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"testing"
	"time"
)

// The relay forwards bytes unchanged through the warm-up echo. After the
// initiator confirms that echo and arms it, it drops all server-to-client
// bytes until server EOF. An empty drop is not evidence of a lost receipt.
type receiptRelay struct {
	address string
	arm     chan struct{}
	done    chan struct{}
	dropped int64
	err     error
}

func newReceiptRelay(t *testing.T, ctx context.Context, target string) *receiptRelay {
	t.Helper()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal("listen for receipt relay:", err)
	}
	ctx, cancel := context.WithCancel(ctx)
	r := &receiptRelay{address: listener.Addr().String(), arm: make(chan struct{}), done: make(chan struct{})}
	go func() {
		defer close(r.done)
		down, err := listener.Accept()
		if err != nil {
			r.err = err
			return
		}
		defer down.Close()
		up, err := (&net.Dialer{}).DialContext(ctx, "tcp4", target)
		if err != nil {
			r.err = err
			return
		}
		defer up.Close()
		stop := context.AfterFunc(ctx, func() {
			_ = down.Close()
			_ = up.Close()
		})
		defer stop()

		forwarded := make(chan struct{})
		go func() {
			defer close(forwarded)
			_, _ = io.Copy(up, down)
			_ = up.(*net.TCPConn).CloseWrite()
		}()
		buffer := make([]byte, 4096)
		for {
			n, readErr := up.Read(buffer)
			if n > 0 {
				select {
				case <-r.arm:
					r.dropped += int64(n)
				default:
					if _, err := down.Write(buffer[:n]); err != nil {
						r.err = err
					}
				}
			}
			if r.err != nil || readErr != nil {
				if r.err == nil && !errors.Is(readErr, io.EOF) {
					r.err = readErr
				}
				break
			}
		}
		_ = down.Close()
		_ = up.Close()
		<-forwarded
	}()
	t.Cleanup(func() {
		cancel()
		_ = listener.Close()
		select {
		case <-r.done:
		case <-time.After(lifecycleLimit):
			t.Error("receipt relay did not join")
		}
	})
	return r
}

func (r *receiptRelay) check(t *testing.T, ctx context.Context) {
	t.Helper()
	select {
	case <-r.done:
		if r.err != nil || r.dropped == 0 {
			t.Fatalf("receipt relay must discard server output and observe EOF: %v", r.err)
		}
	case <-ctx.Done():
		t.Fatal("receipt relay did not observe transport shutdown")
	}
}

func rustLossProbe(t *testing.T, ctx context.Context, relay *receiptRelay, peer string, args []string) {
	t.Helper()
	cmd := exec.CommandContext(ctx, peer, args...)
	cmd.Stderr = os.Stderr
	input, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal("open Rust probe control input:", err)
	}
	read, write, err := os.Pipe()
	if err != nil {
		_ = input.Close()
		t.Fatal("open Rust probe control output:", err)
	}
	defer read.Close()
	cmd.Stdout = write
	err = cmd.Start()
	_ = write.Close()
	if err != nil {
		_ = input.Close()
		t.Fatal("start Rust loss probe:", err)
	}
	defer func() {
		_ = input.Close()
		if err := cmd.Wait(); err != nil {
			t.Error("Rust loss probe exit:", err)
		}
	}()
	arm, stop := context.WithTimeout(ctx, callBudget)
	defer stop()
	line, err := childLine(arm, read, cmd.Process.Kill)
	if err != nil || line != "ARM\n" {
		t.Fatalf("Rust loss probe did not reach the relay barrier: %v", err)
	}
	close(relay.arm)
	if _, err := input.Write([]byte{1}); err != nil {
		t.Fatal("release Rust loss probe:", err)
	}
}
