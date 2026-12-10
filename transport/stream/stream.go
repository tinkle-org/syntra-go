// Package stream gates connected application I/O during establishment.
package stream

import (
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/tinkle-org/syntra-go/internal/elapsedctx"
	"github.com/tinkle-org/syntra-go/securechannel"
	"github.com/tinkle-org/syntra-go/transport/ordered"
)

// Check samples the original budget synchronously. A released budget must return
// nil, allowing the ordered driver to own active-session deadlines.
func Check(b *ordered.EstablishmentBudget) error {
	if b == nil {
		return nil
	}
	return b.Check()
}

// ContextError preserves elapsed deadline causes without exposing diagnostics.
func ContextError(ctx context.Context) error {
	// A socket deadline may fire just before the context timer is scheduled.
	if deadline, ok := ctx.Deadline(); ok && !time.Now().Before(deadline) {
		return context.DeadlineExceeded
	}
	if ctx.Err() == nil {
		return nil
	}
	if errors.Is(context.Cause(ctx), context.DeadlineExceeded) {
		return context.DeadlineExceeded
	}
	return ctx.Err()
}

// Conn owns exactly one connected stream. Each raw read/write is checked before
// and after I/O, including buffered plaintext returned by a TLS provider.
type Conn struct {
	inner       net.Conn
	budget      *ordered.EstablishmentBudget
	once        sync.Once
	closed      atomic.Bool
	err         error
	read, write atomic.Pointer[rawScope]
}

func New(conn net.Conn, budget *ordered.EstablishmentBudget) *Conn {
	return &Conn{inner: conn, budget: budget}
}

func (c *Conn) Check() error {
	if c.inner == nil || c.closed.Load() {
		return ordered.ErrClosed
	}
	return Check(c.budget)
}

func (c *Conn) Read(p []byte) (int, error) {
	// Rust reference: Gate raw reads before I/O and recheck before releasing returned bytes.
	// https://github.com/tinkle-org/syntra-rs/blob/b6bde671818785e36518f3998791fe61853ce888/crates/syntra-net/src/stream.rs#L16-L31
	if err := c.checkRaw(true); err != nil {
		return 0, err
	}
	n, err := c.inner.Read(p)
	if cutoff := c.checkRaw(false); cutoff != nil {
		return 0, cutoff
	}
	return n, err
}

func (c *Conn) Write(p []byte) (int, error) {
	if err := c.checkRaw(true); err != nil {
		return 0, err
	}
	n, err := c.inner.Write(p)
	if cutoff := c.checkRaw(false); cutoff != nil {
		return n, cutoff
	}
	return n, err
}

func (c *Conn) Close() error {
	c.once.Do(func() {
		c.closed.Store(true)
		if c.inner != nil {
			c.err = c.inner.Close()
		}
	})
	return c.err
}
func (c *Conn) LocalAddr() net.Addr                { return c.inner.LocalAddr() }
func (c *Conn) RemoteAddr() net.Addr               { return c.inner.RemoteAddr() }
func (c *Conn) SetDeadline(t time.Time) error      { return c.inner.SetDeadline(t) }
func (c *Conn) SetReadDeadline(t time.Time) error  { return c.inner.SetReadDeadline(t) }
func (c *Conn) SetWriteDeadline(t time.Time) error { return c.inner.SetWriteDeadline(t) }

type rawScope struct{ ctx context.Context }

// BindRawIO carries the operation deadline through layered connections. Each
// selected direction has a sole owner. No lock is held during I/O; TLS may
// perform raw writes from a read (e.g. TLS alerts or key updates).
func (c *Conn) BindRawIO(ctx context.Context, read, write bool) func() {
	scope := &rawScope{ctx}
	if read {
		c.read.Store(scope)
	}
	if write {
		c.write.Store(scope)
	}
	var unbind func()
	if inner, ok := c.inner.(interface {
		BindRawIO(context.Context, bool, bool) func()
	}); ok {
		unbind = inner.BindRawIO(ctx, read, write)
	}
	return func() {
		if unbind != nil {
			unbind()
		}
		if read {
			c.read.Store(nil)
		}
		if write {
			c.write.Store(nil)
		}
	}
}

// CheckRaw also samples SDK elapsed deadlines before their timer can fire.
func CheckRaw(ctx context.Context, before bool) error {
	if err := ContextError(ctx); err != nil {
		return err
	}
	if elapsedctx.Capture(ctx).Remaining() == 0 {
		return context.DeadlineExceeded
	}
	return ordered.CheckRawIO(ctx, before)
}

func (c *Conn) checkRaw(before bool) error {
	if err := c.Check(); err != nil {
		return err
	}
	r, w := c.read.Load(), c.write.Load()
	if r != nil {
		if err := CheckRaw(r.ctx, before); err != nil && c.read.Load() == r {
			return err
		}
	}
	if w != nil && w != r {
		if err := CheckRaw(w.ctx, before); err != nil && c.write.Load() == w {
			return err
		}
	}
	return nil
}

// Do bounds one direction (or both for setup). Callers serialize each selected
// direction. Cancellation interrupts blocked I/O; the callback is joined before
// deadlines are cleared, so it cannot poison a subsequent operation.
func Do(ctx context.Context, conn net.Conn, read, write bool, fn func() error) error {
	return do(ctx, conn, read, write, false, fn)
}

// DoRaw makes cancellation terminal for this stream, even if opaque TLS I/O
// sets its own deadlines or performs I/O in the opposite direction.
func (c *Conn) DoRaw(ctx context.Context, read, write bool, fn func() error) error {
	// Rust reference: Keep establishment gates above and below opaque TLS I/O; Go binds the context and closes the raw stream to interrupt blocking work.
	// https://github.com/tinkle-org/syntra-rs/blob/b6bde671818785e36518f3998791fe61853ce888/crates/syntra-net/src/tls.rs#L250-L271
	defer c.BindRawIO(ctx, read, write)()
	return do(ctx, c, read, write, true, fn)
}

func do(ctx context.Context, conn net.Conn, read, write, raw bool, fn func() error) error {
	check := ContextError
	if raw {
		check = func(ctx context.Context) error { return CheckRaw(ctx, false) }
	}
	if err := check(ctx); err != nil {
		return err
	}
	if gate, ok := conn.(interface{ Check() error }); ok {
		if err := gate.Check(); err != nil {
			return err
		}
	}
	set := func(t time.Time) error {
		if read && write {
			return conn.SetDeadline(t)
		}
		if read {
			return conn.SetReadDeadline(t)
		}
		return conn.SetWriteDeadline(t)
	}
	deadline, _ := ctx.Deadline()
	if err := set(deadline); err != nil {
		return ordered.ErrIO
	}
	done := make(chan struct{})
	stop := context.AfterFunc(ctx, func() {
		defer close(done)
		if raw {
			_ = conn.Close()
		} else {
			_ = set(time.Now())
		}
	})
	err := fn()
	if !stop() {
		<-done
	}
	clearErr := set(time.Time{})
	if cutoff := check(ctx); cutoff != nil {
		return cutoff
	}
	if gate, ok := conn.(interface{ Check() error }); ok {
		if cutoff := gate.Check(); cutoff != nil {
			return cutoff
		}
	}
	if err != nil {
		return Error(err)
	}
	if clearErr != nil {
		return ordered.ErrIO
	}
	return nil
}

// Error maps opaque stream errors to stable, diagnostic-free carrier errors.
func Error(err error) error {
	if err == nil {
		return nil
	}
	for _, known := range []error{context.Canceled, context.DeadlineExceeded, securechannel.ErrConfig, securechannel.ErrAuth, securechannel.ErrRecord, securechannel.ErrLimit, ordered.ErrProtocol, ordered.ErrOptions, ordered.ErrClosed, ordered.ErrIO} {
		if errors.Is(err, known) {
			return known
		}
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, net.ErrClosed) {
		return ordered.ErrClosed
	}
	return ordered.ErrIO
}

// Options normalizes limits and creates an origin only when none was supplied.
func Options(opts ordered.Options) (ordered.Options, error) {
	o, err := opts.Normalize()
	if err == nil && o.Budget == nil {
		o.Budget, err = ordered.NewEstablishmentBudget(nil, o.AttemptTimeout)
	}
	return o, err
}

// WriteAll detects broken stream implementations that make no progress.
func WriteAll(w io.Writer, p []byte) error {
	for len(p) != 0 {
		n, err := w.Write(p)
		if n < 0 || n > len(p) {
			return ordered.ErrIO
		}
		p = p[n:]
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrNoProgress
		}
	}
	return nil
}
