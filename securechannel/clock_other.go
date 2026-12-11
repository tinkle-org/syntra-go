//go:build !linux && !darwin && !ios && !windows

package securechannel

import "time"

// Rust reference: Unsupported native targets report no trusted elapsed sample instead of falling back to scheduler time.
// https://github.com/tinkle-org/syntra-rs/blob/b6bde671818785e36518f3998791fe61853ce888/crates/syntra-core/src/secure_channel/clock.rs#L99-L115
func nativeElapsed() (time.Duration, bool) { return 0, false }
