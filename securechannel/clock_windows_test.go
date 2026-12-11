package securechannel

import (
	"math"
	"testing"
	"time"
)

func TestCheckedInterruptTime(t *testing.T) {
	if elapsed, ok := checkedInterruptTime(10_000_000); !ok || elapsed != time.Second {
		t.Fatalf("one second in ticks: %v, %v", elapsed, ok)
	}
	if _, ok := checkedInterruptTime(math.MaxInt64/100 + 1); ok {
		t.Fatal("interrupt time overflow")
	}
}
