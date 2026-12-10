package tcp

import (
	"context"
	"time"
	"unicode/utf8"

	"github.com/tinkle-org/syntra-go"
	"github.com/tinkle-org/syntra-go/connection"
	"github.com/tinkle-org/syntra-go/securechannel"
	"github.com/tinkle-org/syntra-go/transport/ordered"
)

// ClientConfig provisions one encrypted TCP target. The security context must
// specify securechannel.TCP; DialClient never rewrites it or retries elsewhere.
type ClientConfig struct {
	Address        string
	Security       securechannel.ClientConfig
	Credential     []byte
	AttemptTimeout time.Duration // zero: 15s; max: 15s including address resolution
}

// Client owns a ready encrypted connection. It never reconnects or replays a call.
type Client struct{ conn *connection.Client }

// DialClient bounds dialing through Ready by ctx and one attempt budget. Once
// ready, the connection has its own lifetime; the caller must Close it.
func DialClient(ctx context.Context, cfg ClientConfig) (*Client, error) {
	// Rust reference: A native TCP client makes one bounded attempt through Ready; Go accepts hostnames as well as numeric endpoints.
	// https://github.com/tinkle-org/syntra-rs/blob/b6bde671818785e36518f3998791fe61853ce888/crates/syntra-ffi/src/uniffi_api/client.rs#L78-L107
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	const maxAttempt = 15 * time.Second
	if cfg.AttemptTimeout == 0 {
		cfg.AttemptTimeout = maxAttempt
	}
	if cfg.Address == "" || !utf8.ValidString(cfg.Address) || cfg.AttemptTimeout < time.Millisecond || cfg.AttemptTimeout > maxAttempt {
		return nil, connection.ErrConfig
	}
	if err := cfg.Security.Validate(); err != nil {
		return nil, err
	}
	if err := syntra.ValidateCredentialSize(cfg.Credential); err != nil {
		return nil, err
	}
	conn, err := Dial(ctx, cfg.Address, cfg.Security, syntra.ClientConfig{
		Credential: cfg.Credential,
	}, ordered.Options{AttemptTimeout: cfg.AttemptTimeout})
	if err != nil {
		return nil, err
	}
	return &Client{conn: conn}, nil
}

// Call sends an opaque payload. Set a deadline on ctx to shorten the default
// request budget. Cancellation is advisory and does not roll back peer effects.
// RPC failures, including call cancellation, use *syntra.RpcError.
func (c *Client) Call(ctx context.Context, method string, payload []byte) ([]byte, error) {
	return c.CallWithTimeout(ctx, method, payload, 0)
}

// CallWithTimeout sets the RPC budget in milliseconds. Zero selects 30 seconds
// and values above 120 seconds are clamped. The caller's context can shorten
// the budget. As with Call, cancellation does not roll back peer effects.
func (c *Client) CallWithTimeout(ctx context.Context, method string, payload []byte, timeoutMs uint32) ([]byte, error) {
	return c.conn.Call(ctx, method, payload, timeoutMs)
}

// Notifications carries opaque notifications. The bounded queue drops newest on overflow.
func (c *Client) Notifications() <-chan *syntra.Notification { return c.conn.Notifications() }

// NextNotification waits for a payload, loss change or close.
func (c *Client) NextNotification(ctx context.Context) (syntra.NotificationEvent, error) {
	return c.conn.NextNotification(ctx)
}

// DroppedNotifications reports cumulative notification queue losses.
func (c *Client) DroppedNotifications() uint64 {
	count, _ := c.conn.LossTotals()
	return count
}

// NotificationLoss reports cumulative dropped notification count and payload bytes.
func (c *Client) NotificationLoss() (count, bytes uint64) { return c.conn.LossTotals() }

// ConnectionID is a server-assigned diagnostic ID, not a host peer ID or identity.
func (c *Client) ConnectionID() string { return c.conn.ConnectionID() }

// Done closes after transport and session cleanup have joined.
func (c *Client) Done() <-chan struct{} { return c.conn.Done() }

// IsClosed reports a terminal failure or local stop without waiting for cleanup.
func (c *Client) IsClosed() bool { return c.conn.IsClosed() }

// Wait joins the pump and returns a sanitized terminal error. It does not stop it.
func (c *Client) Wait(ctx context.Context) error { return c.conn.Wait(ctx) }

// Close aborts and joins the pump. If the bounded join fails, Wait or another
// Close can still observe completion; Close never retries an RPC.
func (c *Client) Close() error { return c.conn.Close() }

// CloseGracefully fences new calls, attempts to drain, then joins within ctx.
// It does not prove that the peer received a write or committed an effect.
func (c *Client) CloseGracefully(ctx context.Context) error { return c.conn.CloseGracefully(ctx) }
