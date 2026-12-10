package syntra

import "context"

// NotificationEvent carries a notification (if any) and the cumulative loss
// counters for this connection. A nil Notification signals loss or closure.
// A nonnil Notification may contain a valid empty payload.
type NotificationEvent struct {
	Notification *Notification
	DroppedCount uint64
	DroppedBytes uint64
}

// deliverNotifications fences the final queue admission, not the core poll.
//
// Rust reference: Fence delivery at queue handoff and account for drops on overflow; Go also has a public delivery queue.
// https://github.com/tinkle-org/syntra-rs/blob/b6bde671818785e36518f3998791fe61853ce888/crates/syntra-runtime/src/initiator.rs#L736-L751
func (c *Client) deliverNotifications(n int) {
	for range n {
		ntf, ok := c.core.pollNotification()
		if !ok {
			break
		}
		dropped := false
		admit := func() {
			select {
			case c.notifyCh <- ntf:
			default:
				dropped = true
			}
		}
		c.mu.Lock()
		if c.closed {
			c.mu.Unlock()
			return
		}
		gate, _ := c.transport.(interface{ WithNotificationDelivery(func()) })
		if gate != nil {
			gate.WithNotificationDelivery(admit)
		} else {
			admit()
		}
		c.mu.Unlock()
		if dropped {
			c.recordPublicLoss(len(ntf.GetPayload()))
		}
	}
}

// NextNotification waits for a notification, a loss update, or closure. Use
// one consumer per client, choosing this method or the Notifications channel.
// Compare successive counters to see drops that occurred between calls.
//
// Rust reference: Loss-only changes wake delivery and carry cumulative counters even without a payload.
// https://github.com/tinkle-org/syntra-rs/blob/b6bde671818785e36518f3998791fe61853ce888/crates/syntra-runtime/src/initiator.rs#L1120-L1161
func (c *Client) NextNotification(ctx context.Context) (NotificationEvent, error) {
	if c == nil {
		return NotificationEvent{}, NewRpcError(ErrorCodeFailedPrecondition, "syntra: invalid client")
	}
	count, size := c.LossTotals()
	event := func(n *Notification) NotificationEvent {
		count, size := c.LossTotals()
		return NotificationEvent{Notification: n, DroppedCount: count, DroppedBytes: size}
	}
	for {
		if err := ctx.Err(); err != nil {
			return event(nil), err
		}
		dropped, droppedBytes, changed := c.lossSnapshot()
		// Prefer a queued payload, including a buffered prefix on close.
		select {
		case n := <-c.notifyCh:
			return event(n), nil
		default:
		}
		if dropped != count || droppedBytes != size {
			return NotificationEvent{DroppedCount: dropped, DroppedBytes: droppedBytes}, nil
		}
		select {
		case n := <-c.notifyCh:
			return event(n), nil
		case <-changed:
		case <-ctx.Done():
			return event(nil), ctx.Err()
		}
	}
}
