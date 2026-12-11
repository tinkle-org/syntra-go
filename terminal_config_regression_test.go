// File terminal_config_regression_test.go checks complete-frame configuration
// budgets and ownership before any terminal authority or session work starts.
package syntra

import (
	"bytes"
	"context"
	"math"
	"sync/atomic"
	"testing"
	"time"
)

// terminalConfigMethod is a valid application method used only for config checks.
const terminalConfigMethod = "/test.Authority/Retire"

// terminalConfigAuthority records any accidental constructor-time authority I/O.
type terminalConfigAuthority struct{ calls atomic.Int32 }

// Commit counts forbidden constructor-time mutations.
func (a *terminalConfigAuthority) Commit(context.Context, TerminalTransition) error {
	a.calls.Add(1)
	return nil
}

// Observe counts forbidden constructor-time authority reads.
func (a *terminalConfigAuthority) Observe(context.Context, TerminalTransition) (TerminalObservation, error) {
	a.calls.Add(1)
	return TerminalObservation{}, nil
}

func TestTerminalObservationTimeoutConfig(t *testing.T) {
	for _, tc := range []struct {
		timeout time.Duration
		valid   bool
	}{
		{0, false},
		{99 * time.Millisecond, false},
		{100 * time.Millisecond, true},
		{time.Second, true},
		{1001 * time.Millisecond, false},
	} {
		t.Run(tc.timeout.String(), func(t *testing.T) {
			a := &terminalConfigAuthority{}
			h, err := OpenHost(HostConfig{TerminalMethods: map[string]TerminalMethodPolicy{terminalConfigMethod: {
				Authority: a, ObservationTimeout: tc.timeout,
			}}})
			if h != nil {
				defer h.Close()
			}
			if (err == nil) != tc.valid || (h != nil) != tc.valid {
				t.Fatalf("host present=%t, error=%v; want valid=%t", h != nil, err, tc.valid)
			}
			if h != nil && h.cfg.terminalMethods[terminalConfigMethod].ObservationTimeout != tc.timeout {
				t.Fatal("constructor changed the configured read bound")
			}
			if a.calls.Load() != 0 {
				t.Fatal("constructor invoked authority")
			}
		})
	}
}

// TestTerminalConfigCompleteFrameBudget checks both sides of the 1024-byte
// ceiling for the widest supported version and correlation varints, not payload alone.
func TestTerminalConfigCompleteFrameBudget(t *testing.T) {
	for _, tc := range []struct {
		name      string
		payload   int
		frameSize int
		valid     bool
	}{
		{name: "empty", payload: 0, frameSize: 17, valid: true},
		{name: "exact-budget", payload: 1005, frameSize: 1024, valid: true},
		{name: "one-byte-over", payload: 1006, frameSize: 1025},
		{name: "payload-only-budget", payload: 1024, frameSize: 1043},
	} {
		t.Run(tc.name, func(t *testing.T) {
			payload := bytes.Repeat([]byte{'x'}, tc.payload)
			frame, err := MarshalFrame(NewResultFrame(MaxSupportedVersion, math.MaxUint64, NewSuccessResult(payload)))
			if err != nil || len(frame) != tc.frameSize {
				t.Fatalf("boundary frame = %d bytes, %v; want %d bytes", len(frame), err, tc.frameSize)
			}
			if len(payload) > 1024 {
				t.Fatal("test does not isolate frame overhead from the payload limit")
			}
			authority := &terminalConfigAuthority{}
			var callbacks atomic.Int32
			budget, err := NewExecutionBudget(16)
			if err != nil {
				t.Fatal(err)
			}
			cfg := HostConfig{
				MaxVersion: math.MaxUint32,
				TerminalMethods: map[string]TerminalMethodPolicy{terminalConfigMethod: {
					SuccessPayload: payload, Authority: authority, ObservationTimeout: 100 * time.Millisecond,
				}},
				ExecutionBudget: budget,
				Policy: func(context.Context, []byte) (string, error) {
					callbacks.Add(1)
					return "principal", nil
				},
				Authorize: func(context.Context, string, string) error { callbacks.Add(1); return nil },
				Handler: func(context.Context, *RpcRequest) (*RpcResult, error) {
					callbacks.Add(1)
					return NewSuccessResult(nil), nil
				},
			}
			host, err := OpenHost(cfg)
			if host != nil {
				t.Cleanup(func() { _ = host.Close() })
			}
			if tc.valid && (err != nil || host == nil) {
				t.Fatalf("valid complete frame rejected: %v", err)
			}
			if !tc.valid && (err == nil || host != nil) {
				t.Errorf("oversize complete frame accepted: host present=%t, error=%v", host != nil, err)
			}
			if authority.calls.Load() != 0 || callbacks.Load() != 0 || budget.Live() != 0 {
				t.Fatal("configuration performed authority, callback, or execution-admission work")
			}
		})
	}
}

// TestTerminalConfigOwnsPolicyCopies ensures neither the caller's map and bytes
// nor a second host share the fixed payload snapshot owned by a constructed host.
func TestTerminalConfigOwnsPolicyCopies(t *testing.T) {
	payload := bytes.Repeat([]byte{'x'}, 1001)
	want := append([]byte(nil), payload...)
	authority := &terminalConfigAuthority{}
	cfg := HostConfig{TerminalMethods: map[string]TerminalMethodPolicy{terminalConfigMethod: {
		SuccessPayload: payload, Authority: authority, ObservationTimeout: 100 * time.Millisecond,
	}}}
	first, err := OpenHost(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = first.Close() })
	second, err := OpenHost(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = second.Close() })
	payload[0] = 'y'
	delete(cfg.TerminalMethods, terminalConfigMethod)
	for _, host := range []*Host{first, second} {
		policy, ok := host.cfg.terminalMethods[terminalConfigMethod]
		if !ok || !bytes.Equal(policy.SuccessPayload, want) || policy.Authority != authority || policy.ObservationTimeout != 100*time.Millisecond {
			t.Fatal("caller mutation changed the configured policy snapshot")
		}
	}
	first.cfg.terminalMethods[terminalConfigMethod].SuccessPayload[0] = 'z'
	if !bytes.Equal(second.cfg.terminalMethods[terminalConfigMethod].SuccessPayload, want) {
		t.Fatal("separately constructed hosts share fixed payload storage")
	}
	if authority.calls.Load() != 0 {
		t.Fatal("copying configuration invoked authority callbacks")
	}
}

// TestTerminalOutcomeConfig validates even the last candidate, including its
// correlated envelope, and checks ownership of both levels of the input slice.
func TestTerminalOutcomeConfig(t *testing.T) {
	for _, tc := range []struct {
		name     string
		fixed    []byte
		outcomes [][]byte
		valid    bool
	}{
		{"one-empty", nil, [][]byte{nil}, true},
		{"eight", nil, make([][]byte, 8), true},
		{"exact", nil, [][]byte{nil, make([]byte, 1005)}, true},
		{"missing-candidates", nil, [][]byte{}, false},
		{"too-many", nil, make([][]byte, 9), false},
		{"mixed-even-if-empty", []byte{}, [][]byte{nil}, false},
		{"oversize-envelope", nil, [][]byte{nil, make([]byte, 1006)}, false},
		{"oversize-payload", nil, [][]byte{nil, make([]byte, 1025)}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := &terminalConfigAuthority{}
			h, err := OpenHost(HostConfig{TerminalMethods: map[string]TerminalMethodPolicy{terminalConfigMethod: {
				Authority: a, ObservationTimeout: time.Second, SuccessPayload: tc.fixed, OutcomePayloads: tc.outcomes,
			}}})
			if h != nil {
				defer h.Close()
			}
			if (err == nil) != tc.valid || (h != nil) != tc.valid || a.calls.Load() != 0 {
				t.Fatalf("host present=%t, error=%v, authority calls=%d", h != nil, err, a.calls.Load())
			}
			if tc.valid {
				p := h.cfg.terminalMethods[terminalConfigMethod]
				for i, payload := range tc.outcomes {
					if len(payload) > 0 {
						payload[0] = 1
					}
					tc.outcomes[i] = []byte{2}
					if got := p.OutcomePayloads[i]; len(got) != len(payload) || (len(got) > 0 && got[0] != 0) {
						t.Fatalf("configured candidate %d aliases caller data", i)
					}
				}
			}
		})
	}
}
