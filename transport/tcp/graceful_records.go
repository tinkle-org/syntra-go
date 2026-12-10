package tcp

import (
	"context"

	"github.com/tinkle-org/syntra-go/transport/ordered"
)

// Rust reference: TCP teardown shuts down the underlying writer rather than emitting another record; Go splits the ordinary and terminal hooks.
// https://github.com/tinkle-org/syntra-rs/blob/b6bde671818785e36518f3998791fe61853ce888/crates/syntra-net/src/tcp.rs#L54-L56
func (r *records) CloseGracefully(ctx context.Context) error {
	if err := ordered.CheckRawIO(ctx, true); err != nil {
		return err
	}
	return r.conn.CloseWrite(ctx)
}

func (r *records) ShutdownTerminalWrite(ctx context.Context) error {
	return r.conn.CloseWrite(ctx)
}
