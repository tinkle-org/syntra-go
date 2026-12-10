//go:build darwin || dragonfly || freebsd || linux || netbsd || openbsd || solaris

package tcp

import (
	"context"
	"net"

	"github.com/tinkle-org/syntra-go/transport/ordered"
	"github.com/tinkle-org/syntra-go/transport/stream"
	"golang.org/x/sys/unix"
)

func socketWriter(conn net.Conn) rawWriter {
	// A wrapper's SyscallConn is not proof that writing its descriptor directly
	// preserves its stream semantics. Only use a directly owned native TCP socket.
	tcp, ok := conn.(*net.TCPConn)
	if !ok {
		return nil
	}
	raw, err := tcp.SyscallConn()
	if err != nil {
		return nil
	}
	return func(ctx context.Context, p []byte) (int, error) {
		return writeSocket(ctx, p, raw.Write, func(fd uintptr, p []byte) (int, error) {
			return unix.SendmsgN(int(fd), p, nil, nil, unix.MSG_DONTWAIT|unix.MSG_NOSIGNAL)
		})
	}
}

func writeSocket(ctx context.Context, p []byte, poll func(func(uintptr) bool) error, send func(uintptr, []byte) (int, error)) (int, error) {
	// Rust reference: Revalidate every nonblocking poll and keep readiness waits outside the authority gate; Go integrates that boundary with the native poller.
	// https://github.com/tinkle-org/syntra-rs/blob/b6bde671818785e36518f3998791fe61853ce888/crates/syntra-net/src/pump.rs#L973-L1016
	for {
		var n int
		var attemptErr error
		if err := poll(func(fd uintptr) bool {
			if attemptErr = stream.ContextError(ctx); attemptErr != nil {
				return true
			}
			attemptErr = ordered.AttemptRawWrite(ctx, func() error {
				var err error
				n, err = send(fd, p)
				return err
			})
			// False asks netpoll to wait, after releasing all authority locks.
			return n != 0 || attemptErr != unix.EAGAIN && attemptErr != unix.EWOULDBLOCK
		}); err != nil {
			return n, err
		}
		if n == 0 && attemptErr == unix.EINTR {
			// EINTR does not imply backpressure; retry without waiting, but gate
			// the next attempt again.
			continue
		}
		return n, attemptErr
	}
}
