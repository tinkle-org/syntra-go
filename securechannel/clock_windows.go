package securechannel

import (
	"math"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

var interruptTimeAddr = sync.OnceValue(func() uintptr {
	// As in the Go runtime, resolve the API-set contract: kernel32.dll does
	// not export this procedure on every supported Windows target.
	p := windows.NewLazySystemDLL("api-ms-win-core-realtime-l1-1-1.dll").NewProc("QueryInterruptTimePrecise")
	if p.Find() != nil {
		return 0
	}
	return p.Addr()
})

// Rust reference: Use biased interrupt time so sleep and hibernation count; Go dynamically resolves the precise variant and bounds conversion to time.Duration.
// https://github.com/tinkle-org/syntra-rs/blob/b6bde671818785e36518f3998791fe61853ce888/crates/syntra-core/src/secure_channel/clock.rs#L134-L149
func nativeElapsed() (time.Duration, bool) {
	addr := interruptTimeAddr()
	if addr == 0 {
		return 0, false
	}
	// The biased interrupt count includes sleep and hibernation. The API
	// returns void and writes a 64-bit count of 100 ns units on all targets.
	ticks := uint64(math.MaxUint64)
	syscall.SyscallN(addr, uintptr(unsafe.Pointer(&ticks)))
	return checkedInterruptTime(ticks)
}

func checkedInterruptTime(ticks uint64) (time.Duration, bool) {
	const tick = 100 * time.Nanosecond
	if ticks > uint64(math.MaxInt64/tick) {
		return 0, false
	}
	return time.Duration(ticks) * tick, true
}
