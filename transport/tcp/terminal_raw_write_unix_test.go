//go:build darwin || dragonfly || freebsd || linux || netbsd || openbsd || solaris

package tcp_test

import (
	"context"
	"errors"
	"net"
	"syscall"
	"testing"
	"time"

	syntra "github.com/tinkle-org/syntra-go"
	"github.com/tinkle-org/syntra-go/securechannel"
	"github.com/tinkle-org/syntra-go/transport/ordered"
	"github.com/tinkle-org/syntra-go/transport/tcp"
	"golang.org/x/sys/unix"
)

func TestTerminalTCPRawRepollUsesSameGrantAndFencesDenial(t *testing.T) {
	for _, deny := range []bool{false, true} {
		t.Run(map[bool]string{false: "finish", true: "denial-before-repoll"}[deny], func(t *testing.T) {
			var permit *syntra.TerminalPermit
			var socket syscall.RawConn
			type result struct {
				sends int
				err   error
			}
			repoll := make(chan result, 1)
			f := terminalTCP(t, terminalTCPOptions{
				wrap: func(conn net.Conn) net.Conn {
					var err error
					socket, err = conn.(*net.TCPConn).SyscallConn()
					if err != nil {
						t.Error(err)
					}
					return conn
				},
				wrapTransport: func(tr *ordered.Transport) syntra.Transport {
					return &terminalRepollDriver{Transport: tr, before: func(p *syntra.TerminalPermit) { permit = p }}
				},
				wrapRecords: func(io ordered.MessageIO) ordered.MessageIO {
					pending := true
					return tcp.InstrumentWrites(io, func(ctx context.Context, p []byte, next func(context.Context, []byte) (int, error)) (int, error) {
						if permit == nil || !pending {
							return next(ctx, p)
						}
						pending = false
						sends := 0
						n, err := tcp.WriteSocketForTest(ctx, p, func(try func(uintptr) bool) error {
							return socket.Control(func(fd uintptr) {
								if try(fd) {
									t.Error("first send did not wait for readiness")
									return
								}
								if deny {
									// This publishes while not one attempt holds
									// the lock, before the poller calls back again.
									published := make(chan struct{})
									go func() {
										permit.Fail(securechannel.ErrAuth)
										close(published)
									}()
									select {
									case <-published:
									case <-time.After(250 * time.Millisecond):
										t.Error("raw poll held a permission lock across readiness wait")
										return
									}
								}
								if !try(fd) {
									t.Error("repoll did not finish")
								}
							})
						}, func(fd uintptr, p []byte) (int, error) {
							sends++
							if sends == 1 {
								return 0, unix.EAGAIN
							}
							return unix.SendmsgN(int(fd), p, nil, nil, unix.MSG_DONTWAIT|unix.MSG_NOSIGNAL)
						})
						repoll <- result{sends, err}
						return n, err
					}, nil)
				},
			})
			c := f.connect(t)
			payload, err := c.Call(f.ctx, retireMethod, nil, 2000)
			select {
			case r := <-repoll:
				if deny {
					if err == nil || r.sends != 1 || !errors.Is(r.err, securechannel.ErrAuth) && !errors.Is(r.err, ordered.ErrClosed) {
						t.Fatalf("denied repoll: sends=%d raw=%v call=%v", r.sends, r.err, err)
					}
				} else if err != nil || string(payload) != "retired" || r.sends != 2 || r.err != nil {
					t.Fatalf("allowed repoll: sends=%d raw=%v result=%q err=%v", r.sends, r.err, payload, err)
				}
			case <-f.ctx.Done():
				t.Fatal("terminal send did not reach synthetic netpoll backpressure")
			}
			if f.authority.commits.Load() != 1 {
				t.Fatal("raw repoll changed commit accounting")
			}
		})
	}
}
