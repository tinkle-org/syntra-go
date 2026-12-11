//go:build darwin || dragonfly || freebsd || linux || netbsd || openbsd || solaris

package tcp

import (
	"context"
	"errors"
	"testing"

	"golang.org/x/sys/unix"
)

var WriteSocketForTest = writeSocket

func TestRawWriteDoesNotRepollAfterCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	calls := 0
	n, err := writeSocket(ctx, []byte{1, 2}, func(try func(uintptr) bool) error {
		if try(1) {
			t.Fatal("backpressure did not request a readiness wait")
		}
		cancel() // Before wake, even if the poller has not yet noticed.
		if !try(1) {
			t.Fatal("local cancellation did not retire the pending send")
		}
		return nil
	}, func(uintptr, []byte) (int, error) {
		calls++
		return 0, unix.EAGAIN
	})
	if n != 0 || !errors.Is(err, context.Canceled) || calls != 1 {
		t.Fatalf("got n=%d err=%v sends=%d", n, err, calls)
	}
}

func TestRawWriteRetryAndPartialCount(t *testing.T) {
	calls := 0
	n, err := writeSocket(context.Background(), []byte{1, 2}, func(try func(uintptr) bool) error {
		for !try(1) {
		}
		return nil
	}, func(_ uintptr, p []byte) (int, error) {
		calls++
		switch calls {
		case 1:
			return 0, unix.EINTR
		case 2:
			return 0, unix.EAGAIN
		case 3:
			if len(p) != 2 {
				t.Fatal("retry changed the untouched write")
			}
			return 1, nil // caller must advance, not resend the full prefix
		default:
			t.Fatal("extra send")
			return 0, nil
		}
	})
	if n != 1 || err != nil || calls != 3 {
		t.Fatalf("got n=%d err=%v sends=%d", n, err, calls)
	}
}
