// Package graceful coordinates a native session's writer fence, cutoff and join.
package graceful

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/tinkle-org/syntra-go/internal/elapsedctx"
)

const (
	Default = 5 * time.Second
	Max     = 30 * time.Second
)

var ErrInterrupted = errors.New("syntra: graceful drain interrupted")

// Budget is the first close request's immutable pair of elapsed cutoffs.
type Budget struct {
	ctx                    context.Context
	clock                  elapsedctx.Clock
	deadline, cutoff       time.Time
	deadlineAge, cutoffAge time.Duration
}

// Rust reference: Preserve an original elapsed shutdown deadline and reserve up to a quarter (at most one second) for teardown; Go derives the total from ctx.
// https://github.com/tinkle-org/syntra-rs/blob/b6bde671818785e36518f3998791fe61853ce888/crates/syntra-runtime/src/shutdown.rs#L37-L58
func NewBudget(ctx context.Context, clock elapsedctx.Clock) *Budget {
	now := time.Now()
	var age time.Duration
	if clock != nil {
		age = clock.Age()
	}
	total := Default
	if deadline, ok := ctx.Deadline(); ok {
		total = min(Max, deadline.Sub(now))
	}
	total = max(0, min(total, elapsedctx.Remaining(ctx, func(deadline time.Time) time.Duration {
		return deadline.Sub(now)
	})))
	tail := min(total, time.Second, max(time.Nanosecond, total/4))
	drain := total - tail
	return &Budget{ctx: ctx, clock: clock, deadline: now.Add(total), cutoff: now.Add(drain),
		deadlineAge: age + total, cutoffAge: age + drain}
}

func (b *Budget) check(wall time.Time, age time.Duration) error {
	if err := contextError(b.ctx); err != nil {
		return err
	}
	if !time.Now().Before(wall) || (b.clock != nil && (b.clock.Check() != nil || b.clock.Age() >= age)) ||
		elapsedctx.Capture(b.ctx).Remaining() == 0 {
		return context.DeadlineExceeded
	}
	return nil
}

func contextError(ctx context.Context) error {
	if errors.Is(context.Cause(ctx), context.DeadlineExceeded) {
		return context.DeadlineExceeded
	}
	return ctx.Err()
}

func (b *Budget) DrainErr() error { return b.check(b.cutoff, b.cutoffAge) }
func (b *Budget) Err() error      { return b.check(b.deadline, b.deadlineAge) }

func (b *Budget) Context() (context.Context, context.CancelFunc) {
	if b.clock == nil {
		return context.WithDeadline(b.ctx, b.deadline)
	}
	return elapsedctx.WithDeadline(b.ctx, b.clock, b.deadlineAge, b.deadline)
}

// Wait prefers an already joined owner, then observes both the scheduler and
// trusted elapsed deadlines. A second caller cannot move the first deadline.
func (b *Budget) Wait(ctx context.Context, done <-chan struct{}) error {
	return b.wait(ctx, done, nil, false)
}

func (b *Budget) wait(ctx context.Context, done, interrupted <-chan struct{}, drain bool) error {
	deadline, check := b.deadline, b.Err
	if drain {
		deadline, check = b.cutoff, b.DrainErr
	}
	timer := time.NewTimer(time.Until(deadline))
	defer timer.Stop()
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	for {
		if !drain {
			select {
			case <-done:
				return nil
			default:
			}
		}
		if err := check(); err != nil {
			return err
		}
		select {
		case <-interrupted:
			return ErrInterrupted
		default:
		}
		select {
		case <-done:
			if drain {
				return check()
			}
			return nil
		case <-interrupted:
			return ErrInterrupted
		case <-b.ctx.Done():
		case <-ctx.Done():
			return contextError(ctx)
		case <-timer.C:
		case <-ticker.C:
		}
	}
}

type Transport interface {
	GracefulClock() elapsedctx.Clock
	ArmGraceful(*Budget) bool
	FinishGraceful(*Budget) (<-chan struct{}, bool)
	Stopping() <-chan struct{}
	Stop()
	TerminalError() error
}

// Session is bound before readiness. A pending handshake has no drainable
// output; requesting close before readiness aborts it.
type Session struct {
	mu        sync.Mutex
	transport Transport
	runtime   func() <-chan struct{}
	ready     chan struct{}
	failure   error
	close     *attempt
	jobs      sync.WaitGroup
}

type attempt struct {
	budget *Budget
	done   chan struct{}
	err    error
}

type sessionKey struct{}

func WithSession(ctx context.Context, s *Session) context.Context {
	return context.WithValue(ctx, sessionKey{}, s)
}

func FromContext(ctx context.Context) *Session {
	s, _ := ctx.Value(sessionKey{}).(*Session)
	return s
}

func (s *Session) Started() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.close != nil
}

func (s *Session) BindTransport(t Transport) {
	if s != nil {
		s.mu.Lock()
		s.transport = t
		s.mu.Unlock()
	}
}

// Ready is requested once, before serving begins.
func (s *Session) Ready() <-chan struct{} {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ready == nil {
		s.ready = make(chan struct{})
	}
	return s.ready
}

// StopTransport interrupts active I/O. Setup is still owned by the caller.
func (s *Session) StopTransport() {
	s.mu.Lock()
	t := s.transport
	s.mu.Unlock()
	if t != nil {
		t.Stop()
	}
}

// Own accounts for escaped runtime work until its actual departure.
func (s *Session) Own() {
	if s != nil {
		s.jobs.Add(1)
	}
}

func (s *Session) Release() {
	if s != nil {
		s.jobs.Done()
	}
}

// JoinWork runs after the session cannot admit additional jobs.
func (s *Session) JoinWork() {
	if s != nil {
		s.jobs.Wait()
	}
}

// BindRuntime registers a prompt local admission fence. Its channel closes
// only when admitted work and the currently owned output have finished.
func (s *Session) BindRuntime(begin func() <-chan struct{}) func() {
	if s == nil {
		return func() {}
	}
	s.mu.Lock()
	s.runtime = begin
	if s.ready != nil {
		close(s.ready)
	}
	s.mu.Unlock()
	return func() {
		s.mu.Lock()
		s.runtime = nil
		s.mu.Unlock()
	}
}

// RecordFailure publishes a runtime failure before cleanup can block.
func (s *Session) RecordFailure(err error) {
	if s != nil && err != nil {
		s.mu.Lock()
		if s.failure == nil {
			s.failure = err
		}
		s.mu.Unlock()
	}
}

// Close owns the first drain; later calls observe it. abort must signal both
// directions without joining. joined remains independently available after
// cancellation, deadline, or an already-observed transport failure.
//
// Rust reference: Treat drain completion, carrier closure and task joins separately under the same shutdown budget; Go's later callers observe the first close.
// https://github.com/tinkle-org/syntra-rs/blob/b6bde671818785e36518f3998791fe61853ce888/crates/syntra-net/src/pump.rs#L1211-L1249
func (s *Session) Close(ctx context.Context, joined <-chan struct{}, abort func()) error {
	s.mu.Lock()
	if a := s.close; a != nil {
		b := a.budget
		s.mu.Unlock()
		if b != nil {
			if err := b.Wait(ctx, a.done); err != nil {
				return err
			}
		}
		return a.err
	}
	t, begin := s.transport, s.runtime
	var clock elapsedctx.Clock
	if t != nil {
		clock = t.GracefulClock()
	}
	a := &attempt{budget: NewBudget(ctx, clock), done: make(chan struct{})}
	s.close = a
	s.mu.Unlock()

	err := a.budget.DrainErr()
	if err == nil && begin != nil && t != nil {
		if t.ArmGraceful(a.budget) {
			if drained := begin(); drained != nil {
				err = a.budget.wait(ctx, drained, t.Stopping(), true)
			} else {
				err = ErrInterrupted
			}
		} else {
			err = ErrInterrupted
		}
		if err == nil {
			if finished, ok := t.FinishGraceful(a.budget); !ok {
				err = ErrInterrupted
			} else if finished != nil {
				err = a.budget.wait(ctx, finished, t.Stopping(), false)
				if errors.Is(err, ErrInterrupted) && t.TerminalError() == nil {
					// An orderly remote EOF may race the final carrier handoff.
					// The hook's actual result, not the reader wakeup, decides.
					err = a.budget.Wait(ctx, finished)
				}
			}
		}
	}
	if t != nil {
		t.Stop()
	}
	abort()
	terminal := s.terminalError(t)
	if terminal != nil {
		err = terminal
	}
	if (terminal == nil || errors.Is(terminal, context.DeadlineExceeded)) && !errors.Is(err, ErrInterrupted) {
		if joinErr := a.budget.Wait(ctx, joined); err == nil {
			err = joinErr
		}
		if cause := s.terminalError(t); cause != nil {
			err = cause
		}
	}
	s.mu.Lock()
	a.err, a.budget = err, nil
	close(a.done)
	s.mu.Unlock()
	return err
}

func (s *Session) terminalError(t Transport) error {
	s.mu.Lock()
	failure := s.failure
	s.mu.Unlock()
	if failure != nil {
		return failure
	}
	if t != nil {
		return t.TerminalError()
	}
	return nil
}
