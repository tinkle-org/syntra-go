package ordered

import (
	"sync/atomic"
	"testing"
	"time"

	"github.com/tinkle-org/syntra-go/securechannel"
)

func TestOrdinaryQueueAdmissionAtFreshnessCutoff(t *testing.T) {
	var now atomic.Int64
	clock := securechannel.NewClockWithSource(securechannel.ElapsedFunc(func() (time.Duration, bool) {
		return time.Duration(now.Load()), true
	}))
	client, server := channelsWithClock(t, clock)
	defer client.Close()
	defer server.Close()
	const cutoff = 100 * time.Millisecond
	tr := &Transport{channel: server, opts: Options{Lifetime: time.Hour, RecordTimeout: time.Second},
		peerRequired: true, peerAuthorized: true, bindingUntil: 2 * cutoff, bindingReadUntil: cutoff}
	admitted := 0
	admit := func() { admitted++ }
	if ok, busy := tr.WithOrdinaryWork(true, admit); !ok || busy {
		t.Fatalf("live carrier: ok=%v busy=%v", ok, busy)
	}
	tr.mu.Lock()
	ok, busy := tr.WithOrdinaryWork(true, admit)
	tr.mu.Unlock()
	if ok || !busy {
		t.Fatalf("contended carrier: ok=%v busy=%v", ok, busy)
	}
	now.Store(int64(cutoff))
	for _, try := range []bool{true, false} {
		if ok, busy := tr.WithOrdinaryWork(try, admit); ok || busy {
			t.Fatalf("expired binding read before pump wakes (try=%v): ok=%v busy=%v", try, ok, busy)
		}
	}
	if admitted != 1 {
		t.Fatalf("enqueued %d notifications; want only the live one", admitted)
	}
}
