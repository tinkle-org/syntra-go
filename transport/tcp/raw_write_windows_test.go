//go:build syntra_windows_receipts && (amd64 || arm64)

package tcp

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"syscall"
	"testing"
	"time"

	"github.com/tinkle-org/syntra-go/transport/stream"
	"golang.org/x/sys/windows"
)

var (
	WriteWindowsSocketForTest = writeWindowsSocket
	SendWindowsSocketForTest  = sendWindowsSocket
)

func TestWindowsRawWriteKernelBackpressure(t *testing.T) {
	for _, mode := range []string{"resume", "cancel", "timeout", "close"} {
		t.Run(mode, func(t *testing.T) {
			sender, receiver := windowsTCPPair(t)
			if socketWriter(sender) == nil {
				t.Fatal("native Windows writer unavailable")
			}
			raw, err := sender.SyscallConn()
			if err != nil {
				t.Fatal(err)
			}
			queued := saturateWindowsSender(t, raw, receiver)
			marker := []byte("after Winsock backpressure")
			timeout := 3 * time.Second
			if mode == "timeout" {
				timeout = 250 * time.Millisecond
			}
			ctx, cancel := context.WithTimeout(context.Background(), timeout)
			defer cancel()
			blocked := make(chan struct{})
			done := make(chan error, 1)
			w := windowsTestWriter(func(p []byte) (int, error) {
				return writeWindowsSocket(ctx, p, raw, sendWindowsSocket, func(ctx context.Context) error {
					// Signal only after the candidate itself saw WSAEWOULDBLOCK.
					select {
					case <-blocked:
					default:
						close(blocked)
					}
					return waitWindowsWritable(ctx, raw)
				})
			})
			go func() { done <- stream.WriteAll(w, marker) }()
			select {
			case <-blocked:
			case err := <-done:
				t.Fatalf("no retried Winsock write: %v", err)
			case <-ctx.Done():
				t.Fatal("raw send did not return WSAEWOULDBLOCK")
			}
			switch mode {
			case "resume":
				// Go's overlapped read still works with nonblocking sends
				// and while the write side is waiting for space.
				if _, err := receiver.Write([]byte{0x37}); err != nil {
					t.Fatal(err)
				}
				var reply [1]byte
				if _, err := io.ReadFull(sender, reply[:]); err != nil || reply[0] != 0x37 {
					t.Fatalf("concurrent read: %x, %v", reply, err)
				}
				got := make([]byte, queued+len(marker))
				if _, err := io.ReadFull(receiver, got); err != nil {
					t.Fatal(err)
				}
				if !bytes.Equal(got[:queued], bytes.Repeat([]byte{0x5a}, queued)) || !bytes.Equal(got[queued:], marker) {
					t.Fatal("backpressure changed the byte stream")
				}
			case "cancel":
				cancel()
			case "close":
				if err := sender.Close(); err != nil {
					t.Fatal(err)
				}
			}
			var want error
			switch mode {
			case "cancel":
				want = context.Canceled
			case "timeout":
				want = context.DeadlineExceeded
			case "close":
				want = net.ErrClosed
			}
			select {
			case err := <-done:
				if !errors.Is(err, want) {
					t.Fatalf("joined writer = %v, want %v", err, want)
				}
			case <-time.After(time.Second):
				t.Fatal("writer did not join")
			}
		})
	}
}

type windowsTestWriter func([]byte) (int, error)

func (w windowsTestWriter) Write(p []byte) (int, error) { return w(p) }

func windowsTCPPair(t *testing.T) (*net.TCPConn, *net.TCPConn) {
	t.Helper()
	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	deadline := time.Now().Add(5 * time.Second)
	if err := listener.SetDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	peer, err := (&net.Dialer{Deadline: deadline}).DialContext(context.Background(), "tcp4", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = peer.Close() })
	sender, err := listener.AcceptTCP()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sender.Close() })
	receiver := peer.(*net.TCPConn)
	for _, err := range []error{sender.SetDeadline(deadline), receiver.SetDeadline(deadline), sender.SetWriteBuffer(8192), receiver.SetReadBuffer(32768)} {
		if err != nil {
			t.Fatal(err)
		}
	}
	return sender, receiver
}

func saturateWindowsSender(t *testing.T, raw syscall.RawConn, receiver net.Conn) int {
	t.Helper()
	// If the candidate accidentally leaves the sender in blocking mode, its
	// deadline can't interrupt WSASend. Close the other end to unblock it.
	interrupt := time.AfterFunc(3*time.Second, func() { _ = receiver.Close() })
	defer interrupt.Stop()
	chunk := bytes.Repeat([]byte{0x5a}, 32<<10)
	// The fixture's reader has not consumed a byte. Require both the real
	// kernel's WSAEWOULDBLOCK and a readiness wait with no write opportunity.
	deadline := time.Now().Add(2 * time.Second)
	for total := 0; total < 8<<20 && time.Now().Before(deadline); {
		var n int
		var sendErr error
		if err := raw.Write(func(fd uintptr) bool {
			n, sendErr = sendWindowsSocket(fd, chunk)
			return true
		}); err != nil {
			t.Fatal(err)
		}
		total += n
		switch {
		case n == 0 && errors.Is(sendErr, windows.WSAEWOULDBLOCK):
			// Let in-flight loopback ACKs make room before declaring
			// sustained backpressure. The receiver never drains here.
			time.Sleep(10 * time.Millisecond)
			ready, err := pollWindowsWritable(raw)
			if err != nil {
				t.Fatal(err)
			}
			if !ready {
				t.Logf("Winsock returned WSAEWOULDBLOCK after %d bytes; WSAPoll reported no writability", total)
				return total
			}
		case sendErr != nil || n == 0:
			t.Fatalf("socket fill: wrote %d bytes, %v", n, sendErr)
		}
	}
	t.Fatal("bounded loopback fixture never saturated the Winsock sender")
	return 0
}
