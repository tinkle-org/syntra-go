// Package readybatch scopes the ordered transport's nonblocking Ready tail
// reads to one client handshake without bypassing Transport.Recv wrappers.
package readybatch

import (
	"context"
	"errors"
	"sync/atomic"
)

var Empty = errors.New("syntra: no buffered Ready frames")

type key struct{}
type helloKey struct{}

// CheckClientHello marks a stock responder's first receive, where a valid
// application Hello must precede any binding-policy callback.
//
// Rust reference: Reject pipelining on the first authenticated Hello and validate it before invoking binding policy.
// https://github.com/tinkle-org/syntra-rs/blob/b6bde671818785e36518f3998791fe61853ce888/crates/syntra-net/src/pump.rs#L2494-L2529
func CheckClientHello(ctx context.Context) context.Context {
	return context.WithValue(ctx, helloKey{}, true)
}

func ClientHelloRequired(ctx context.Context) bool {
	required, _ := ctx.Value(helloKey{}).(bool)
	return required
}

type Batch struct {
	more         atomic.Bool
	bufferedOnly atomic.Bool
}

// Track lets an ordered driver report completed frames following its return.
//
// Rust reference: Deliver the whole decoded Ready batch before signaling establishment; Go passes batch state through Recv wrappers instead of owning the iterator here.
// https://github.com/tinkle-org/syntra-rs/blob/b6bde671818785e36518f3998791fe61853ce888/crates/syntra-net/src/pump.rs#L2183-L2205
func Track(ctx context.Context) (context.Context, *Batch) {
	b := &Batch{}
	return context.WithValue(ctx, key{}, b), b
}

func (b *Batch) More() bool       { return b.more.Load() }
func (b *Batch) RequireBuffered() { b.bufferedOnly.Store(true) }

// Report returns whether these remaining frames belong to a tracked batch.
func Report(ctx context.Context, more bool) bool {
	if b, ok := ctx.Value(key{}).(*Batch); ok {
		b.more.Store(more)
		return more
	}
	return false
}

func BufferedOnly(ctx context.Context) bool {
	b, ok := ctx.Value(key{}).(*Batch)
	return ok && b.bufferedOnly.Load()
}
