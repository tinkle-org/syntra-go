//go:build linux || darwin || ios

package securechannel

import (
	"math"
	"time"
)

// Rust reference: Reject invalid timespec components; this Go rc.4 helper also checks the narrower time.Duration range.
// https://github.com/tinkle-org/syntra-rs/blob/b6bde671818785e36518f3998791fe61853ce888/crates/syntra-core/src/secure_channel/clock.rs#L154-L164
func checkedTimespec(sec, nsec int64) (time.Duration, bool) {
	if sec < 0 || nsec < 0 || nsec >= 1e9 || sec > (math.MaxInt64-nsec)/1e9 {
		return 0, false
	}
	return time.Duration(sec*1e9 + nsec), true
}
