//go:build linux

package securechannel

import (
	"time"

	"golang.org/x/sys/unix"
)

// Rust reference: Sample CLOCK_BOOTTIME for suspend-inclusive elapsed time and fail closed on bad samples.
// https://github.com/tinkle-org/syntra-rs/blob/b6bde671818785e36518f3998791fe61853ce888/crates/syntra-core/src/secure_channel/clock.rs#L151-L165
func nativeElapsed() (time.Duration, bool) {
	var ts unix.Timespec
	if unix.ClockGettime(unix.CLOCK_BOOTTIME, &ts) != nil {
		return 0, false
	}
	return checkedTimespec(int64(ts.Sec), int64(ts.Nsec))
}
