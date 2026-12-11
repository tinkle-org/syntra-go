package ordered

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tinkle-org/syntra-go/securechannel"
)

func hookBudget(t *testing.T) (*EstablishmentBudget, *atomic.Int64) {
	t.Helper()
	age := new(atomic.Int64)
	clock := securechannel.NewClockWithSource(securechannel.ElapsedFunc(func() (time.Duration, bool) { return time.Duration(age.Load()), true }))
	b, err := NewEstablishmentBudget(clock, 10*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	return b, age
}

func TestBudgetCapRetainsSharedIdentityAndOriginalStart(t *testing.T) {
	b, age := hookBudget(t)
	alias := b
	age.Store(int64(time.Second))
	if err := b.Cap(3 * time.Second); err != nil {
		t.Fatal(err)
	}
	if err := b.Cap(9 * time.Second); err != nil {
		t.Fatal(err)
	}
	opts, _, until, _, err := setup(context.Background(), Options{Budget: b})
	if err != nil || opts.Budget != alias || until != 3*time.Second {
		t.Fatal("setup replaced or extended budget", err)
	}
	age.Store(int64(3 * time.Second))
	if err := alias.Check(); err != context.DeadlineExceeded {
		t.Fatal("cap renewed at current age", err)
	}
	alias.Release()
	if alias.Check() != context.DeadlineExceeded {
		t.Fatal("expired release opened raw I/O")
	}
}

func TestReleasedBudgetRetainsContinuityAndSetupContext(t *testing.T) {
	b, age := hookBudget(t)
	b.Release()
	age.Store(int64(11 * time.Second))
	if b.Check() != nil {
		t.Fatal("released setup cutoff limited active I/O")
	}
	ctx, cancel := b.Context(context.Background())
	defer cancel()
	if ctx.Err() != context.DeadlineExceeded {
		t.Fatal("setup context lost original cutoff")
	}
	age.Store(int64(time.Second))
	if b.Check() != context.DeadlineExceeded {
		t.Fatal("release bypassed clock regression")
	}
}
