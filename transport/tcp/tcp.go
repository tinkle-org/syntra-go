// Package tcp carries encrypted Syntra records on an owned connected stream.
package tcp

import (
	"context"
	"encoding/binary"
	"io"
	"net"

	syntra "github.com/tinkle-org/syntra-go"
	"github.com/tinkle-org/syntra-go/connection"
	"github.com/tinkle-org/syntra-go/securechannel"
	"github.com/tinkle-org/syntra-go/transport/ordered"
	"github.com/tinkle-org/syntra-go/transport/stream"
)

const Binding = "syntra.1.0"

type rawWriter func(context.Context, []byte) (int, error)

type records struct {
	conn *stream.Conn
	raw  rawWriter
}

// SupportsTerminalReceipt opts this ordered, cancellation-aware stream into the
// complete-frame barrier and exact-ciphertext terminal handoff contract.
func (r *records) SupportsTerminalReceipt() bool { return r.raw != nil }

// SupportsRawIOGate means every send attempt, including netpoll retries, enters
// the ordered gate. The first TCP prefix attempt consumes the receipt grant.
func (r *records) SupportsRawIOGate() bool { return r.raw != nil }

type rawRecordStream struct {
	ctx context.Context
	*stream.Conn
	write rawWriter
}

func (r rawRecordStream) Read(p []byte) (int, error) {
	if err := r.checkBefore(); err != nil {
		return 0, err
	}
	n, err := r.Conn.Read(p)
	if gateErr := ordered.CheckRawIO(r.ctx, false); gateErr != nil {
		return 0, gateErr
	}
	return n, err
}

func (r rawRecordStream) Write(p []byte) (int, error) {
	if err := r.checkBefore(); err != nil {
		return 0, err
	}
	var n int
	var err error
	if r.write == nil {
		n, err = r.Conn.Write(p)
	} else {
		n, err = r.write(r.ctx, p)
	}
	if gateErr := ordered.CheckRawIO(r.ctx, false); gateErr != nil {
		return n, gateErr
	}
	return n, err
}

func (r rawRecordStream) checkBefore() error {
	if err := stream.ContextError(r.ctx); err != nil {
		return err
	}
	return ordered.CheckRawIO(r.ctx, true)
}

// New takes ownership of conn. The same budget must be passed to the ordered
// driver; nil is useful only when establishment is managed externally.
func New(conn net.Conn, budget *ordered.EstablishmentBudget) ordered.MessageIO {
	return &records{conn: stream.New(conn, budget), raw: socketWriter(conn)}
}

func (r *records) Close() error { return stream.Error(r.conn.Close()) }
func (r *records) ReadMessage(ctx context.Context, dst []byte) (out []byte, err error) {
	// Rust reference: Read a u16 big-endian record length and reject it before reading the body if outside the allowed bounds.
	// https://github.com/tinkle-org/syntra-rs/blob/b6bde671818785e36518f3998791fe61853ce888/crates/syntra-net/src/tcp.rs#L24-L33
	err = stream.Do(ctx, r.conn, true, false, func() error {
		raw := rawRecordStream{ctx: ctx, Conn: r.conn}
		var prefix [2]byte
		if _, err := io.ReadFull(raw, prefix[:]); err != nil {
			return err
		}
		n := int(binary.BigEndian.Uint16(prefix[:]))
		if n < 17 || n > min(cap(dst), securechannel.MaxCiphertext) {
			return ordered.ErrProtocol
		}
		out = dst[:n]
		_, err := io.ReadFull(raw, out)
		return err
	})
	if err != nil {
		_ = r.Close()
		return nil, err
	}
	return out, nil
}

func (r *records) WriteMessage(ctx context.Context, p []byte) error {
	// Rust reference: Keep the prefix and payload in one ordered record write and reject zero progress; Go uses checked scalar writes rather than vectored I/O.
	// https://github.com/tinkle-org/syntra-rs/blob/b6bde671818785e36518f3998791fe61853ce888/crates/syntra-net/src/tcp.rs#L36-L53
	if len(p) < 17 || len(p) > securechannel.MaxCiphertext {
		_ = r.Close()
		return ordered.ErrProtocol
	}
	err := stream.Do(ctx, r.conn, false, true, func() error {
		raw := rawRecordStream{ctx, r.conn, r.raw}
		var prefix [2]byte
		binary.BigEndian.PutUint16(prefix[:], uint16(len(p)))
		if err := stream.WriteAll(raw, prefix[:]); err != nil {
			return err
		}
		return stream.WriteAll(raw, p)
	})
	if err != nil {
		_ = r.Close()
	}
	return err
}

// Connect owns a connected stream through authentication and core readiness.
func Connect(ctx context.Context, conn net.Conn, security securechannel.ClientConfig, cfg syntra.ClientConfig, opts ordered.Options) (*connection.Client, error) {
	// Rust reference: Require the TCP channel binding before handing gated stream records to secure establishment.
	// https://github.com/tinkle-org/syntra-rs/blob/b6bde671818785e36518f3998791fe61853ce888/crates/syntra-net/src/tcp.rs#L151-L169
	if conn == nil {
		return nil, connection.ErrConfig
	}
	if security.Context.Carrier != securechannel.TCP {
		_ = conn.Close()
		return nil, securechannel.ErrConfig
	}
	o, err := stream.Options(opts)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	return connection.Connect(ctx, New(conn, o.Budget), security, cfg, o)
}

// Accept serves an owned connected stream until cancellation or session close.
func Accept(ctx context.Context, conn net.Conn, security securechannel.ServerConfig, host *syntra.Host, opts ordered.Options) error {
	if conn == nil {
		return connection.ErrConfig
	}
	if security.Carrier != securechannel.TCP {
		_ = conn.Close()
		return securechannel.ErrConfig
	}
	o, err := stream.Options(opts)
	if err != nil {
		_ = conn.Close()
		return err
	}
	return connection.Accept(ctx, New(conn, o.Budget), security, host, o)
}

// Dial includes address resolution and connection setup in the original budget.
func Dial(ctx context.Context, address string, security securechannel.ClientConfig, cfg syntra.ClientConfig, opts ordered.Options) (*connection.Client, error) {
	// Rust reference: Acquire the attempt budget before dialing and pass it unchanged into encrypted establishment.
	// https://github.com/tinkle-org/syntra-rs/blob/b6bde671818785e36518f3998791fe61853ce888/crates/syntra-net/src/tcp.rs#L277-L295
	if security.Context.Carrier != securechannel.TCP {
		return nil, securechannel.ErrConfig
	}
	o, err := stream.Options(opts)
	if err != nil {
		return nil, err
	}
	attempt, cancel := o.Budget.Context(ctx)
	defer cancel()
	conn, err := (&net.Dialer{}).DialContext(attempt, "tcp", address)
	if err != nil {
		if cutoff := stream.ContextError(attempt); cutoff != nil {
			return nil, cutoff
		}
		return nil, ordered.ErrIO
	}
	if err := stream.Check(o.Budget); err != nil {
		_ = conn.Close()
		return nil, err
	}
	return Connect(ctx, conn, security, cfg, o)
}
