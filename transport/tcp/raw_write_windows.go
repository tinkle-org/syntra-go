//go:build syntra_windows_receipts && (amd64 || arm64)

package tcp

import (
	"context"
	"net"
	"syscall"
	"time"
	"unsafe"

	"github.com/tinkle-org/syntra-go/transport/ordered"
	"github.com/tinkle-org/syntra-go/transport/stream"
	"golang.org/x/sys/windows"
)

// winsock2.h: use Windows values and the native SOCKET width.
const (
	wsaFIONBIO   = 0x8004667e
	wsaPollWrite = 0x10 // POLLWRNORM
	wsaPollError = 0x07 // POLLERR | POLLHUP | POLLNVAL
)

type wsaPollFD struct {
	socket  uintptr
	events  int16
	revents int16
}

var wsaPoll = windows.NewLazySystemDLL("ws2_32.dll").NewProc("WSAPoll")

func socketWriter(conn net.Conn) rawWriter {
	// Never bypass a wrapper's Write, even if it forwards SyscallConn.
	tcp, ok := conn.(*net.TCPConn)
	if !ok || wsaPoll.Find() != nil {
		return nil
	}
	raw, err := tcp.SyscallConn()
	if err != nil {
		return nil
	}
	// Confirm this Winsock provider supports the readiness query before
	// advertising the receipt capability or changing the socket mode.
	if _, err := pollWindowsWritable(raw); err != nil {
		return nil
	}
	var enabled bool
	if err := raw.Control(func(fd uintptr) {
		s := windows.Handle(fd)
		// Winsock cannot close a nonblocking socket with positive linger and
		// pending data; Go would still retire the descriptor after that error.
		var linger [2]uint16 // Winsock struct linger: l_onoff, l_linger
		size := int32(unsafe.Sizeof(linger))
		if err := windows.Getsockopt(s, windows.SOL_SOCKET, windows.SO_LINGER, (*byte)(unsafe.Pointer(&linger)), &size); err != nil ||
			size != int32(unsafe.Sizeof(linger)) || (linger[0] != 0 && linger[1] != 0) {
			return
		}
		var enable, returned uint32 = 1, 0
		enabled = windows.WSAIoctl(s, wsaFIONBIO, (*byte)(unsafe.Pointer(&enable)), 4, nil, 0, &returned, nil, 0) == nil
	}); err != nil || !enabled {
		return nil
	}
	return func(ctx context.Context, p []byte) (int, error) {
		return writeWindowsSocket(ctx, p, raw, sendWindowsSocket, func(ctx context.Context) error {
			return waitWindowsWritable(ctx, raw)
		})
	}
}

func sendWindowsSocket(fd uintptr, p []byte) (int, error) {
	buf := windows.WSABuf{Len: uint32(len(p)), Buf: &p[0]}
	var sent uint32
	// Nil overlapped and completion routine: no send remains pending in IOCP.
	err := windows.WSASend(windows.Handle(fd), &buf, 1, &sent, 0, nil, nil)
	return int(sent), err
}

func writeWindowsSocket(ctx context.Context, p []byte, raw syscall.RawConn, send func(uintptr, []byte) (int, error), wait func(context.Context) error) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	// Rust reference: Wait outside the authority gate and revalidate each
	// nonblocking poll; the caller retains the same buffer across retries.
	// https://github.com/tinkle-org/syntra-rs/blob/b6bde671818785e36518f3998791fe61853ce888/crates/syntra-net/src/pump.rs#L951-L1016
	for {
		var n int
		var attemptErr error
		if err := raw.Write(func(fd uintptr) bool {
			if attemptErr = stream.ContextError(ctx); attemptErr == nil {
				attemptErr = ordered.AttemptRawWrite(ctx, func() error {
					var err error
					n, err = send(fd, p)
					return err
				})
			}
			// On Windows false is an immediate error, not a readiness wait.
			return true
		}); err != nil {
			return n, err
		}
		if n != 0 || attemptErr != windows.WSAEWOULDBLOCK {
			return n, attemptErr
		}
		if err := wait(ctx); err != nil {
			return 0, err
		}
	}
}

func waitWindowsWritable(ctx context.Context, raw syscall.RawConn) error {
	// Query without blocking an OS thread per backpressured connection.
	// Readiness does not grant authority: each subsequent send reenters the gate.
	tick := time.NewTicker(5 * time.Millisecond)
	defer tick.Stop()
	for {
		if err := stream.CheckRaw(ctx, true); err != nil {
			return err
		}
		if ready, err := pollWindowsWritable(raw); err != nil || ready {
			return err
		}
		select {
		case <-tick.C:
		case <-ctx.Done():
			return stream.ContextError(ctx)
		}
	}
}

func pollWindowsWritable(raw syscall.RawConn) (ready bool, pollErr error) {
	// Control keeps the handle valid for this query only; it does not
	// take the socket write lock or enter the Syntra authority gate.
	if err := raw.Control(func(fd uintptr) {
		poll := wsaPollFD{socket: fd, events: wsaPollWrite}
		n, _, _ := wsaPoll.Call(uintptr(unsafe.Pointer(&poll)), 1, 0)
		switch {
		case int32(n) == 0:
		case int32(n) != 1 || poll.revents&wsaPollWrite == 0 || poll.revents&wsaPollError != 0:
			pollErr = ordered.ErrIO
		default:
			ready = true
		}
	}); err != nil {
		return false, err
	}
	return ready, pollErr
}
