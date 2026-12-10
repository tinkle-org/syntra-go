package stream

import "context"

// CloseWrite shuts down a carrier write side if the underlying connection
// supports it. The owner still closes and joins the complete stream.
func (c *Conn) CloseWrite(ctx context.Context) error {
	// Rust reference: Check the I/O budget before write-side shutdown; Go dispatches to an optional half-close hook.
	// https://github.com/tinkle-org/syntra-rs/blob/b6bde671818785e36518f3998791fe61853ce888/crates/syntra-net/src/stream.rs#L48-L52
	if err := CheckRaw(ctx, false); err != nil {
		return err
	}
	if err := c.Check(); err != nil {
		return err
	}
	defer c.BindRawIO(ctx, false, true)()
	// A TLS provider may set its own write deadline. Closing the owned raw
	// stream interrupts a blocked shutdown without releasing its join owner.
	done := make(chan struct{})
	stop := context.AfterFunc(ctx, func() { _ = c.Close(); close(done) })
	err := c.closeWrite(ctx)
	if !stop() {
		<-done
	}
	if cutoff := CheckRaw(ctx, false); cutoff != nil {
		return cutoff
	}
	return Error(err)
}

func (c *Conn) closeWrite(ctx context.Context) error {
	switch conn := c.inner.(type) {
	case *Conn:
		return conn.closeWrite(ctx)
	case interface{ CloseWrite(context.Context) error }:
		return conn.CloseWrite(ctx)
	case interface{ CloseWrite() error }:
		return conn.CloseWrite()
	default:
		return nil
	}
}
