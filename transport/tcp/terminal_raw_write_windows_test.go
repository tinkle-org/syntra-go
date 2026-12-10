//go:build syntra_windows_receipts && (amd64 || arm64)

package tcp_test

import (
	"context"
	"errors"
	"net"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	syntra "github.com/tinkle-org/syntra-go"
	"github.com/tinkle-org/syntra-go/securechannel"
	"github.com/tinkle-org/syntra-go/transport/ordered"
	"github.com/tinkle-org/syntra-go/transport/tcp"
	"golang.org/x/sys/windows"
)

func init() { windowsReceiptCandidate = true }

func TestWindowsRawWritePositiveLingerRefusesBeforeMutation(t *testing.T) {
	assertTerminalTCPRefuses(t, func(conn net.Conn) net.Conn {
		if err := conn.(*net.TCPConn).SetLinger(1); err != nil {
			t.Error(err)
		}
		return conn
	})
}

type windowsRawRepoll struct {
	syscall.RawConn
	polls       int
	beforeRetry func()
}

func (p *windowsRawRepoll) Write(attempt func(uintptr) bool) error {
	return p.RawConn.Write(func(fd uintptr) bool {
		p.polls++
		if p.polls == 2 {
			p.beforeRetry()
		}
		return attempt(fd)
	})
}

func TestWindowsRawWriteFencesExpiredOrDeniedRepoll(t *testing.T) {
	for _, mode := range []string{"allowed", "denied", "elapsed"} {
		t.Run(mode, func(t *testing.T) {
			const writeCutoff = 700 * time.Millisecond
			var age atomic.Int64
			clock := securechannel.NewClockWithSource(securechannel.ElapsedFunc(func() (time.Duration, bool) {
				return time.Duration(age.Load()), true
			}))
			budget, err := ordered.NewEstablishmentBudget(clock, 5*time.Second)
			if err != nil {
				t.Fatal(err)
			}
			var raw syscall.RawConn
			var permit *syntra.TerminalPermit
			type evidence struct {
				polls, sends int
				err          error
			}
			repoll := make(chan evidence, 1)
			f := terminalTCP(t, terminalTCPOptions{
				serverOptions:      ordered.Options{Budget: budget, WriteTimeout: writeCutoff},
				observationTimeout: time.Second,
				wrap: func(conn net.Conn) net.Conn {
					var err error
					raw, err = conn.(*net.TCPConn).SyscallConn()
					if err != nil {
						t.Error(err)
					}
					return conn
				},
				wrapTransport: func(tr *ordered.Transport) syntra.Transport {
					return &terminalRepollDriver{Transport: tr, before: func(p *syntra.TerminalPermit) { permit = p }}
				},
				wrapRecords: func(carrier ordered.MessageIO) ordered.MessageIO {
					injected := false
					return tcp.InstrumentWrites(carrier, func(ctx context.Context, p []byte, next func(context.Context, []byte) (int, error)) (int, error) {
						if permit == nil || injected || len(p) < 2 {
							return next(ctx, p)
						}
						injected = true
						n, err := next(ctx, p[:1]) // hand off a partial receipt prefix
						if err != nil || n != 1 {
							t.Errorf("partial prefix = %d, %v", n, err)
							return n, ordered.ErrIO
						}
						retry := &windowsRawRepoll{RawConn: raw, beforeRetry: func() {
							// Force the denial or cutoff after RawConn has
							// admitted the retry, before the gated attempt.
							switch mode {
							case "denied":
								permit.Fail(securechannel.ErrAuth)
							case "elapsed":
								age.Store(int64(writeCutoff))
							}
						}}
						sends := 0
						k, err := tcp.WriteWindowsSocketForTest(context.WithoutCancel(ctx), p[n:], retry, func(fd uintptr, suffix []byte) (int, error) {
							sends++
							if sends == 1 {
								return 0, windows.WSAEWOULDBLOCK
							}
							return tcp.SendWindowsSocketForTest(fd, suffix)
						}, func(context.Context) error { return nil }) // readiness wake
						repoll <- evidence{retry.polls, sends, err}
						return n + k, err
					}, nil)
				},
			})
			client := f.connect(t)
			got, callErr := client.Call(f.ctx, retireMethod, nil, 4000)
			select {
			case r := <-repoll:
				if r.polls != 2 {
					t.Fatalf("retry did not reach the raw write callback: %+v", r)
				}
				if mode == "allowed" {
					if r.sends != 2 || r.err != nil || callErr != nil || string(got) != "retired" {
						t.Fatalf("allowed repoll sent %d times (%v), receipt %q (%v)", r.sends, r.err, got, callErr)
					}
				} else {
					rpcCode(t, callErr, syntra.ErrorCodeUnavailable)
					want := securechannel.ErrAuth
					if mode == "elapsed" {
						want = context.DeadlineExceeded
					}
					// A concurrent watchdog can retire the channel, but
					// two raw callbacks rule out refusal by the fd lock.
					if r.sends != 1 || (!errors.Is(r.err, want) && !errors.Is(r.err, ordered.ErrClosed) && !errors.Is(r.err, securechannel.ErrClosed)) || len(got) != 0 {
						t.Fatalf("fenced repoll sent %d times (%v), receipt %q", r.sends, r.err, got)
					}
				}
			case <-f.ctx.Done():
				t.Fatal("receipt did not reach the Windows retry path")
			}
			receive(t, f.done)
			if f.authority.commits.Load() != 1 {
				t.Fatal("receipt retry changed commit accounting")
			}
		})
	}
}
