package ordered

import (
	"time"

	"github.com/tinkle-org/syntra-go/securechannel"
)

// WithNotificationDelivery runs one nonblocking client queue admission unless
// the carrier has retired or lost elapsed continuity. Unlike new work, inbound
// notifications can still be delivered during a graceful drain.
// admit must not call back into the transport.
func (t *Transport) WithNotificationDelivery(admit func()) {
	// Rust reference: Closing may still receive notifications without extending the drain.
	// https://github.com/tinkle-org/syntra-rs/blob/b6bde671818785e36518f3998791fe61853ce888/crates/syntra-runtime/src/initiator.rs#L694-L708
	t.mu.Lock()
	defer t.mu.Unlock()
	if !t.closed && !t.suspended && t.channel.Age() < t.opts.Lifetime {
		// Rust reference: Check carrier availability at the nonblocking notification enqueue boundary.
		// https://github.com/tinkle-org/syntra-rs/blob/b6bde671818785e36518f3998791fe61853ce888/crates/syntra-runtime/src/initiator.rs#L736-L751
		admit()
	}
}

// WithOrdinaryWork runs local queue admission under the carrier fence. Admit
// must not block or call back into the transport. In try mode, a contended
// fence or clock returns busy instead of waiting.
func (t *Transport) WithOrdinaryWork(try bool, admit func()) (allowed, busy bool) {
	// Rust reference: Host try-notify reports contention separately from a fenced or retired carrier; Go puts the transport part of the gate here.
	// https://github.com/tinkle-org/syntra-rs/blob/b6bde671818785e36518f3998791fe61853ce888/crates/syntra-runtime/src/host.rs#L1908-L1954
	if try {
		if !t.mu.TryLock() {
			return false, true
		}
	} else {
		t.mu.Lock()
	}
	defer t.mu.Unlock()
	if t.closed || t.establishing || t.grace != nil || t.terminalPermit != nil {
		return false, false
	}
	var now time.Duration
	clock := t.channel.Clock()
	if try {
		var sampled bool
		now, sampled = clock.TryAge()
		if !sampled {
			return false, true
		}
	} else {
		now = clock.Age()
	}
	if now >= min(securechannel.MaxAge, t.opts.Lifetime, t.lastRecordAt+t.opts.RecordTimeout) ||
		(t.peerRequired && !t.peerAuthorized) ||
		t.bindingExpiredAt(now) {
		return false, false
	}
	admit()
	return true, false
}
