package securechannel

import (
	"time"

	"golang.org/x/sys/unix"
)

// Rust reference: Use a clock that includes system sleep; Rust uses mach_continuous_time and Go rc.4 uses CLOCK_MONOTONIC_RAW.
// https://github.com/tinkle-org/syntra-rs/blob/b6bde671818785e36518f3998791fe61853ce888/crates/syntra-core/src/secure_channel/clock.rs#L168-L192
func nativeElapsed() (time.Duration, bool) {
	var ts unix.Timespec
	// CLOCK_MONOTONIC_RAW uses continuous time, including system suspension.
	if unix.ClockGettime(unix.CLOCK_MONOTONIC_RAW, &ts) != nil {
		return 0, false
	}
	return checkedTimespec(ts.Sec, ts.Nsec)
}
