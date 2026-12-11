//go:build linux || darwin || ios || windows

package securechannel

import (
	"testing"
	"time"
)

func TestNativeClockAvailable(t *testing.T) {
	first, ok := nativeElapsed()
	if !ok {
		t.Fatal("suspend-inclusive clock unavailable")
	}
	second, ok := nativeElapsed()
	if !ok || second < first || NewClock().Check() != nil {
		t.Fatal("native clock continuity")
	}
	for limit := time.Now().Add(time.Second); second == first; {
		if time.Now().After(limit) {
			t.Fatal("native elapsed clock did not advance")
		}
		time.Sleep(time.Millisecond)
		second, ok = nativeElapsed()
		if !ok || second < first {
			t.Fatal("native clock continuity")
		}
	}
}
