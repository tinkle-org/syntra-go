package tcp

import (
	"context"
	"sync"

	"github.com/tinkle-org/syntra-go/transport/ordered"
)

type instrumentedRecords struct {
	*records
	onClose func()
	once    sync.Once
}

func (r *instrumentedRecords) Close() error {
	r.once.Do(func() {
		if r.onClose != nil {
			r.onClose()
		}
	})
	return r.records.Close()
}

// InstrumentWrites holds or fragments a test write outside the real send gate.
// Only real TCP record carriers with a raw writer are accepted.
func InstrumentWrites(io ordered.MessageIO, write func(context.Context, []byte, func(context.Context, []byte) (int, error)) (int, error), onClose func()) ordered.MessageIO {
	r := io.(*records)
	next := r.raw
	if next == nil {
		panic("test requires native TCP raw writes")
	}
	r.raw = func(ctx context.Context, p []byte) (int, error) { return write(ctx, p, next) }
	return &instrumentedRecords{records: r, onClose: onClose}
}
