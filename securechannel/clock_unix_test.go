//go:build linux || darwin || ios

package securechannel

import "testing"

func TestCheckedTimespecRejectsInvalidSamples(t *testing.T) {
	if _, ok := checkedTimespec(-1, 0); ok {
		t.Fatal("negative timespec")
	}
	if _, ok := checkedTimespec(0, 1e9); ok {
		t.Fatal("unnormalized timespec")
	}
	if _, ok := checkedTimespec(1<<63-1, 0); ok {
		t.Fatal("timespec overflow")
	}
}
