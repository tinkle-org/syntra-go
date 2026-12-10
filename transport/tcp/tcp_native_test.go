package tcp_test

import (
	"bytes"
	"context"
	"errors"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tinkle-org/syntra-go"
	"github.com/tinkle-org/syntra-go/securechannel"
	"github.com/tinkle-org/syntra-go/transport/tcp"
)

const (
	echo   = "/fixture.Transport/Echo"
	wait   = "/fixture.Transport/Wait"
	retire = "/fixture.Transport/Retire"
)

var fixtureAK = securechannel.Key{7}

func fixtureHost(t *testing.T) tcp.HostConfig {
	t.Helper()
	key, err := securechannel.NewStaticKey(securechannel.Key{42})
	if err != nil {
		t.Fatal(err)
	}
	return tcp.HostConfig{Address: "127.0.0.1:0", Scope: "fixture", ServerKeyID: 5, StaticKey: key, AllowBootstrap: true,
		Policy: tcp.HostPolicy{
			AcceptPeer: func(context.Context, *tcp.Peer) (bool, error) { return true, nil },
			Admit:      func(context.Context, tcp.VerifiedChannel, []byte) (string, error) { return "fixture-principal", nil },
		},
	}
}

func fixtureListen(t *testing.T, cfg tcp.HostConfig) *tcp.Host {
	t.Helper()
	host, err := tcp.Listen(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, stop := testContext(t)
		defer stop()
		if err := host.Close(ctx); err != nil {
			t.Errorf("Close host: %v", err)
		}
	})
	return host
}

func fixtureDial(t *testing.T, host *tcp.Host, cfg tcp.HostConfig, mode securechannel.Mode) (*tcp.Client, error) {
	t.Helper()
	wire := securechannel.Context{Mode: mode, Carrier: securechannel.TCP, Scope: cfg.Scope, ServerKeyID: cfg.ServerKeyID}
	var ak securechannel.Key
	if mode == securechannel.Returning {
		wire.Handle, wire.Epoch, ak = [8]byte{1}, 1, fixtureAK
	}
	ctx, stop := testContext(t)
	defer stop()
	client, err := tcp.DialClient(ctx, tcp.ClientConfig{
		Address:  host.Addr().String(),
		Security: securechannel.ClientConfig{Context: wire, ServerPublicKey: cfg.StaticKey.Public(), AuthorizationKey: ak},
	})
	if client != nil {
		t.Cleanup(func() {
			if err := client.Close(); err != nil {
				t.Errorf("Close client: %v", err)
			}
		})
	}
	return client, err
}

func testContext(t *testing.T) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), 4*time.Second)
}

func receive[T any](t *testing.T, ch <-chan T) T {
	t.Helper()
	ctx, stop := testContext(t)
	defer stop()
	select {
	case v := <-ch:
		return v
	case <-ctx.Done():
		t.Fatal("timed out waiting for fixture")
		var zero T
		return zero
	}
}

func rpcCode(t *testing.T, err error, code syntra.ErrorCode) {
	t.Helper()
	var rpc *syntra.RpcError
	if !errors.As(err, &rpc) || rpc.Code != code {
		t.Fatalf("error %v; want RPC %v", err, code)
	}
}

func tryNotify(ctx context.Context, p *tcp.Peer, msg []byte) error {
	for {
		err := p.TryNotify(msg)
		if !errors.Is(err, tcp.ErrNotifyBusy) {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Millisecond):
		}
	}
}

func TestNativeTCPDefaultDenyAndPreHandshakeAdmission(t *testing.T) {
	t.Run("deny socket before hello", func(t *testing.T) {
		cfg := fixtureHost(t)
		var admitted, closed atomic.Int32
		accepted := make(chan *tcp.Peer, 1)
		cfg.Policy.AcceptPeer = func(_ context.Context, p *tcp.Peer) (bool, error) {
			accepted <- p
			return false, nil
		}
		cfg.Policy.Admit = func(context.Context, tcp.VerifiedChannel, []byte) (string, error) {
			admitted.Add(1)
			return "", nil
		}
		cfg.Policy.OnPeerClosed = func(*tcp.Peer) { closed.Add(1) }
		host := fixtureListen(t, cfg)
		// No handshake input is written. Admission must still see this socket.
		conn, err := net.DialTimeout("tcp", host.Addr().String(), time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		p := receive(t, accepted)
		if p.ID() == 0 || p.RemoteAddr().String() != conn.LocalAddr().String() {
			t.Fatalf("peer %d at %s; want %s", p.ID(), p.RemoteAddr(), conn.LocalAddr())
		}
		ctx, stop := testContext(t)
		defer stop()
		if err := p.WaitClosed(ctx); err != nil || admitted.Load() != 0 || closed.Load() != 0 {
			t.Fatalf("rejected peer: joined=%v admit=%d closed=%d", err, admitted.Load(), closed.Load())
		}
	})

	t.Run("empty hello is app-owned and missing authorize denies", func(t *testing.T) {
		cfg := fixtureHost(t)
		var dispatch atomic.Int32
		cfg.Policy.Handle = func(context.Context, tcp.BoundPeer, string, []byte) ([]byte, error) {
			dispatch.Add(1)
			return nil, nil
		}
		cfg.Policy.Admit = func(_ context.Context, ch tcp.VerifiedChannel, credential []byte) (string, error) {
			if len(credential) == 0 && ch.Context.Mode == securechannel.Bootstrap && ch.HandshakeHash != ([32]byte{}) {
				return "bootstrap", nil
			}
			return "", nil
		}
		host := fixtureListen(t, cfg)
		client, err := fixtureDial(t, host, cfg, securechannel.Bootstrap)
		if err != nil {
			t.Fatal(err)
		}
		ctx, stop := testContext(t)
		defer stop()
		_, err = client.Call(ctx, echo, nil)
		rpcCode(t, err, syntra.ErrorCodePermissionDenied)
		if dispatch.Load() != 0 {
			t.Fatal("unauthorized call reached handler")
		}
	})

	t.Run("empty hello is not automatic identity", func(t *testing.T) {
		cfg := fixtureHost(t)
		cfg.Policy.Admit = func(context.Context, tcp.VerifiedChannel, []byte) (string, error) { return "", nil }
		host := fixtureListen(t, cfg)
		if _, err := fixtureDial(t, host, cfg, securechannel.Bootstrap); err == nil {
			t.Fatal("ready despite credential policy rejecting empty hello")
		}
	})

	t.Run("reject invalid UTF-8 principal", func(t *testing.T) {
		cfg := fixtureHost(t)
		cfg.Policy.Admit = func(context.Context, tcp.VerifiedChannel, []byte) (string, error) {
			return string([]byte{0xff}), nil
		}
		host := fixtureListen(t, cfg)
		if _, err := fixtureDial(t, host, cfg, securechannel.Bootstrap); err == nil {
			t.Fatal("ready with non-UTF-8 principal")
		}
	})
}

type callbackHookError struct{ invoked *atomic.Int32 }

func (e callbackHookError) Error() string { e.invoked.Add(1); return "private callback detail" }
func (e callbackHookError) As(any) bool   { e.invoked.Add(1); return false }
func (e callbackHookError) Unwrap() error { e.invoked.Add(1); return nil }

func TestNativeTCPValidatesCallbackResultsBeforeRuntime(t *testing.T) {
	cfg := fixtureHost(t)
	var invoked atomic.Int32
	cfg.Policy.Authorize = func(context.Context, tcp.BoundPeer, string) (tcp.Admission, error) { return tcp.Allow, nil }
	cfg.Policy.Handle = func(_ context.Context, _ tcp.BoundPeer, _ string, request []byte) ([]byte, error) {
		switch string(request) {
		case "hooks":
			return nil, callbackHookError{&invoked}
		case "typed-nil":
			var err *syntra.RpcError
			return nil, err
		case "bad-utf8":
			return nil, &syntra.RpcError{Code: syntra.ErrorCodeInvalidArgument, Message: "\xff"}
		case "long-error":
			return nil, &syntra.RpcError{Code: syntra.ErrorCodeInvalidArgument, Message: strings.Repeat("x", syntra.MaxDiagnosticBytes+1)}
		case "large":
			return make([]byte, syntra.MaxPayloadBytes+1), nil
		case "frame-too-large":
			return make([]byte, syntra.MaxPayloadBytes), nil
		case "panic":
			panic(nil)
		}
		return nil, nil
	}
	host := fixtureListen(t, cfg)
	c, err := fixtureDial(t, host, cfg, securechannel.Bootstrap)
	if err != nil {
		t.Fatal(err)
	}
	ctx, stop := testContext(t)
	defer stop()
	for _, p := range []string{"hooks", "typed-nil", "bad-utf8", "long-error", "panic"} {
		_, err := c.Call(ctx, echo, []byte(p))
		rpcCode(t, err, syntra.ErrorCodeInternal)
		var rpc *syntra.RpcError
		if !errors.As(err, &rpc) || rpc.Message != "syntra: internal error" {
			t.Fatalf("%s leaked a callback diagnostic: %v", p, err)
		}
	}
	for _, p := range []string{"large", "frame-too-large"} {
		_, err := c.Call(ctx, echo, []byte(p))
		rpcCode(t, err, syntra.ErrorCodeResourceExhausted)
	}
	if n := invoked.Load(); n != 0 {
		t.Fatalf("application error method ran %d times", n)
	}
}

func TestNativeTCPCallWithTimeoutSetsExplicitBudget(t *testing.T) {
	cfg := fixtureHost(t)
	budgets := make(chan time.Duration, 2)
	cfg.Policy.Authorize = func(context.Context, tcp.BoundPeer, string) (tcp.Admission, error) { return tcp.Allow, nil }
	cfg.Policy.Handle = func(ctx context.Context, _ tcp.BoundPeer, _ string, payload []byte) ([]byte, error) {
		if d, ok := ctx.Deadline(); ok {
			budgets <- time.Until(d)
		}
		return payload, nil
	}
	host := fixtureListen(t, cfg)
	c, err := fixtureDial(t, host, cfg, securechannel.Bootstrap)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []time.Duration{45 * time.Second, 2 * time.Minute} {
		ms := uint32(want / time.Millisecond)
		if want == 2*time.Minute {
			ms++ // values above the cap clamp
		}
		if _, err := c.CallWithTimeout(context.Background(), echo, nil, ms); err != nil {
			t.Fatal(err)
		}
		if got := receive(t, budgets); got < want-5*time.Second || got > want {
			t.Fatalf("host remaining budget = %s, want %s less elapsed time", got, want)
		}
	}
}

func TestNativeTCPAuthorizationCapNotifyAndCancellation(t *testing.T) {
	cfg := fixtureHost(t)
	cfg.IdleFreshness = 30 * time.Second
	accepted := make(chan *tcp.Peer, 1)
	var lookedUp atomic.Pointer[tcp.Peer]
	var lookups, bindingChecks, capCalls, handlers atomic.Int32
	entered, canceled := make(chan struct{}), make(chan struct{})
	cfg.Policy.AcceptPeer = func(_ context.Context, p *tcp.Peer) (bool, error) { accepted <- p; return true, nil }
	cfg.Policy.LookupKey = func(_ context.Context, p *tcp.Peer, hint securechannel.Context) (securechannel.Key, error) {
		lookups.Add(1)
		lookedUp.Store(p)
		if hint.Scope != cfg.Scope || hint.Epoch != 1 || hint.ServerKeyID != cfg.ServerKeyID || hint.Handle != ([8]byte{1}) {
			return securechannel.Key{}, errors.New("unexpected lookup fields")
		}
		return fixtureAK, nil
	}
	cfg.Policy.BindingActive = func(context.Context, tcp.VerifiedChannel) error {
		bindingChecks.Add(1)
		return nil
	}
	cfg.Policy.Admit = func(_ context.Context, ch tcp.VerifiedChannel, credential []byte) (string, error) {
		if len(credential) != 0 || lookedUp.Load() != ch.Peer || ch.HandshakeHash == ([32]byte{}) {
			return "", errors.New("lookup/confirmation mismatch")
		}
		return "returning", nil
	}
	cfg.Policy.Authorize = func(ctx context.Context, _ tcp.BoundPeer, method string) (tcp.Admission, error) {
		if method == echo {
			select {
			case <-time.After(70 * time.Millisecond):
			case <-ctx.Done():
				return tcp.Deny, ctx.Err()
			}
		}
		if method != echo && method != wait {
			return tcp.Deny, nil
		}
		return tcp.Allow, nil
	}
	cfg.Policy.BudgetMethods = []string{echo, retire}
	cfg.Policy.RequestCap = func(_ context.Context, _ tcp.BoundPeer, _ string, p []byte) (time.Duration, bool, error) {
		capCalls.Add(1)
		switch string(p) {
		case "zero":
			return 0, true, nil
		case "too-late":
			return 40 * time.Millisecond, true, nil
		default:
			return 0, false, nil
		}
	}
	cfg.Policy.Handle = func(ctx context.Context, _ tcp.BoundPeer, method string, payload []byte) ([]byte, error) {
		handlers.Add(1)
		if method == wait {
			close(entered)
			<-ctx.Done()
			close(canceled)
			return nil, ctx.Err()
		}
		return payload, nil
	}
	host := fixtureListen(t, cfg)
	c, err := fixtureDial(t, host, cfg, securechannel.Returning)
	if err != nil {
		t.Fatal(err)
	}
	checksAtReady := bindingChecks.Load()
	if checksAtReady == 0 {
		t.Fatal("Returning reached Ready without live authority checks")
	}
	p := receive(t, accepted)
	ctx, stop := testContext(t)
	defer stop()
	_, err = c.Call(ctx, retire, []byte("denied"))
	rpcCode(t, err, syntra.ErrorCodePermissionDenied)
	if capCalls.Load() != 0 {
		t.Fatal("classifier ran before authorization")
	}
	for _, payload := range []string{"zero", "too-late"} {
		_, err := c.Call(ctx, echo, []byte(payload))
		rpcCode(t, err, syntra.ErrorCodeDeadlineExceeded)
	}
	if capCalls.Load() != 2 || handlers.Load() != 0 {
		t.Fatalf("classification=%d handler=%d", capCalls.Load(), handlers.Load())
	}
	if got, err := c.Call(ctx, echo, []byte("ok")); err != nil || string(got) != "ok" {
		t.Fatalf("echo=%q, err=%v", got, err)
	}
	for _, n := range []int{syntra.MaxPayloadBytes + 1, syntra.MaxFrameBytes} {
		err := p.TryNotify(make([]byte, n))
		if errors.Is(err, tcp.ErrNotifyBusy) {
			t.Fatalf("oversized notification %d reported retryable backpressure", n)
		}
		rpcCode(t, err, syntra.ErrorCodeResourceExhausted)
	}
	notification := []byte("snapshot")
	if err := tryNotify(ctx, p, notification); err != nil {
		t.Fatal(err)
	}
	clear(notification)
	if got := receive(t, c.Notifications()).GetPayload(); string(got) != "snapshot" {
		t.Fatalf("notification=%q", got)
	}
	callCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	result := make(chan error, 1)
	go func() { _, err := c.Call(callCtx, wait, nil); result <- err }()
	receive(t, entered)
	cancel()
	rpcCode(t, receive(t, result), syntra.ErrorCodeCancelled)
	receive(t, canceled)
	p.Cancel()
	if err := p.WaitClosed(ctx); err != nil {
		t.Fatal(err)
	}
	if n := lookups.Load(); n != 1 || bindingChecks.Load() != checksAtReady {
		t.Fatalf("proof lookups=%d; live checks before Ready=%d, total=%d", n, checksAtReady, bindingChecks.Load())
	}
	if err := p.TryNotify(nil); !errors.Is(err, tcp.ErrPeerClosed) {
		t.Fatalf("notify closed peer: %v", err)
	}
}

func TestNativeTCPRetainsTimedOutAdmissionAndJoinsClose(t *testing.T) {
	cfg := fixtureHost(t)
	cfg.MaxConnections = 1
	cfg.AttemptTimeout = 80 * time.Millisecond
	accepted := make(chan *tcp.Peer, 1)
	timedOut, release, closed := make(chan struct{}), make(chan struct{}), make(chan struct{})
	var releaseOnce sync.Once
	unblock := func() { releaseOnce.Do(func() { close(release) }) }
	defer unblock()
	cfg.Policy.AcceptPeer = func(ctx context.Context, p *tcp.Peer) (bool, error) {
		accepted <- p
		<-ctx.Done()
		close(timedOut)
		<-release
		return true, nil
	}
	cfg.Policy.OnPeerClosed = func(*tcp.Peer) { close(closed) }
	host := fixtureListen(t, cfg)
	conn, err := net.DialTimeout("tcp", host.Addr().String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	p := receive(t, accepted)
	receive(t, timedOut)
	_ = conn.SetReadDeadline(time.Now().Add(time.Second))
	var one [1]byte
	if _, err := conn.Read(one[:]); err == nil {
		t.Fatal("establishment cutoff left socket open")
	} else if ne, ok := err.(net.Error); ok && ne.Timeout() {
		t.Fatal("socket did not close before noncooperative callback returned")
	}
	overflow, err := net.DialTimeout("tcp", host.Addr().String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer overflow.Close()
	select {
	case other := <-accepted:
		t.Fatalf("admission slot released before timed-out peer %d joined; accepted %d", p.ID(), other.ID())
	case <-time.After(20 * time.Millisecond):
	}
	waitCtx, stop := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer stop()
	if err := host.Close(waitCtx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Close while callback blocked: %v", err)
	}
	select {
	case <-p.Done():
		t.Fatal("peer claimed joined before actual callback returned")
	default:
	}
	unblock()
	ctx, cancel := testContext(t)
	defer cancel()
	if err := host.Close(ctx); err != nil {
		t.Fatal(err)
	}
	receive(t, closed)
	receive(t, p.Done())
}

func TestNativeTCPReadyPeersAndPreReadyDisconnect(t *testing.T) {
	cfg := fixtureHost(t)
	accepted := make(chan *tcp.Peer, 3)
	cfg.Policy.AcceptPeer = func(_ context.Context, p *tcp.Peer) (bool, error) {
		accepted <- p
		return true, nil
	}
	cfg.Policy.Authorize = func(context.Context, tcp.BoundPeer, string) (tcp.Admission, error) { return tcp.Allow, nil }
	cfg.Policy.Handle = func(_ context.Context, _ tcp.BoundPeer, _ string, b []byte) ([]byte, error) { return b, nil }
	host := fixtureListen(t, cfg)
	raw, err := net.DialTimeout("tcp", host.Addr().String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	pending := receive(t, accepted)
	if len(host.Peers()) != 0 {
		t.Fatal("host exposed a socket before Ready")
	}
	first, err := fixtureDial(t, host, cfg, securechannel.Bootstrap)
	if err != nil {
		t.Fatal(err)
	}
	firstPeer := receive(t, accepted)
	second, err := fixtureDial(t, host, cfg, securechannel.Bootstrap)
	if err != nil {
		t.Fatal(err)
	}
	secondPeer := receive(t, accepted)
	firstID, secondID := first.ConnectionID(), second.ConnectionID()
	if firstID == "" || secondID == "" || firstID == secondID {
		t.Fatalf("diagnostic connection IDs: %q, %q", firstID, secondID)
	}
	ctx, cancel := testContext(t)
	defer cancel()
	for _, c := range []*tcp.Client{first, second} {
		if _, err := c.Call(ctx, echo, nil); err != nil {
			t.Fatal(err)
		}
	}
	if peers := host.Peers(); len(peers) != 2 || peers[0] != firstPeer || peers[1] != secondPeer {
		t.Fatalf("ready peers: %v", peers)
	}
	if err := pending.Disconnect(ctx); err != nil {
		t.Fatal(err)
	}
	if err := firstPeer.Disconnect(ctx); err != nil {
		t.Fatal(err)
	}
	if first.ConnectionID() != firstID {
		t.Fatal("connection ID changed on close")
	}
	if err := firstPeer.Notify(ctx, nil); !errors.Is(err, tcp.ErrPeerClosed) {
		t.Fatalf("Notify to a disconnected generation: %v", err)
	}
	if peers := host.Peers(); len(peers) != 1 || peers[0] != secondPeer {
		t.Fatalf("remaining ready peers: %v", peers)
	}
	if err := secondPeer.Notify(ctx, []byte("survivor")); err != nil {
		t.Fatal(err)
	}
	if got := receive(t, second.Notifications()).GetPayload(); string(got) != "survivor" {
		t.Fatalf("survivor notification: %q", got)
	}
}

func TestNativeTCPCancelAndJoinDuringReturningKeyLookup(t *testing.T) {
	cfg := fixtureHost(t)
	lookup := make(chan *tcp.Peer, 1)
	cancelled, release := make(chan struct{}), make(chan struct{})
	closed := make(chan *tcp.Peer, 1)
	cfg.Policy.LookupKey = func(ctx context.Context, p *tcp.Peer, _ securechannel.Context) (securechannel.Key, error) {
		lookup <- p
		<-ctx.Done()
		close(cancelled)
		<-release
		return fixtureAK, nil
	}
	cfg.Policy.BindingActive = func(context.Context, tcp.VerifiedChannel) error { return nil }
	cfg.Policy.OnPeerClosed = func(p *tcp.Peer) { closed <- p }
	host := fixtureListen(t, cfg)
	var once sync.Once
	unblock := func() { once.Do(func() { close(release) }) }
	defer unblock()
	ctx, cancel := testContext(t)
	defer cancel()
	dial := make(chan error, 1)
	go func() {
		client, err := fixtureDial(t, host, cfg, securechannel.Returning)
		if client != nil {
			_ = client.Close()
		}
		dial <- err
	}()
	p := receive(t, lookup)
	p.Cancel()
	receive(t, cancelled)
	if err := receive(t, dial); err == nil {
		t.Fatal("canceled lookup reached Ready")
	}
	wait, stop := context.WithTimeout(ctx, 20*time.Millisecond)
	defer stop()
	if err := p.WaitClosed(wait); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("join reported before lookup returned: %v", err)
	}
	unblock()
	if err := p.WaitClosed(ctx); err != nil {
		t.Fatal(err)
	}
	select {
	case got := <-closed:
		if got != p {
			t.Fatalf("OnPeerClosed targeted peer %d, want %d", got.ID(), p.ID())
		}
	default:
		t.Fatal("join completed before OnPeerClosed")
	}
}

func TestNativeTCPCanceledHandlerRetainsSharedOutputBudget(t *testing.T) {
	cfg := fixtureHost(t)
	var err error
	cfg.OutputBudget, err = syntra.NewOutputBudget(1024, 1024)
	if err != nil {
		t.Fatal(err)
	}
	started, cancelled, release := make(chan struct{}), make(chan struct{}), make(chan struct{})
	cfg.Policy.Authorize = func(context.Context, tcp.BoundPeer, string) (tcp.Admission, error) { return tcp.Allow, nil }
	cfg.Policy.Handle = func(ctx context.Context, _ tcp.BoundPeer, method string, _ []byte) ([]byte, error) {
		if method == wait {
			close(started)
			<-ctx.Done()
			close(cancelled)
			<-release
		}
		return nil, nil
	}
	host := fixtureListen(t, cfg)
	var once sync.Once
	unblock := func() { once.Do(func() { close(release) }) }
	defer unblock()
	first, err := fixtureDial(t, host, cfg, securechannel.Bootstrap)
	if err != nil {
		t.Fatal(err)
	}
	other, err := fixtureDial(t, host, cfg, securechannel.Bootstrap)
	if err != nil {
		t.Fatal(err)
	}
	ctx, stop := testContext(t)
	defer stop()
	callCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	done := make(chan error, 1)
	go func() { _, err := first.Call(callCtx, wait, nil); done <- err }()
	receive(t, started)
	cancel()
	rpcCode(t, receive(t, done), syntra.ErrorCodeCancelled)
	receive(t, cancelled)
	_, err = other.Call(ctx, echo, nil)
	rpcCode(t, err, syntra.ErrorCodeResourceExhausted)
	unblock()
	tick := time.NewTicker(time.Millisecond)
	defer tick.Stop()
	for cfg.OutputBudget.BytesInUse() != 0 {
		select {
		case <-tick.C:
		case <-ctx.Done():
			t.Fatal("canceled callback did not release its reservation on exit")
		}
	}
	if _, err := other.Call(ctx, echo, nil); err != nil {
		t.Fatalf("reservation did not become reusable: %v", err)
	}
}

func TestNativeTCPCanceledCommitRetainsSharedOutputBudget(t *testing.T) {
	requireNativeTerminalTCP(t)
	cfg := fixtureHost(t)
	var err error
	cfg.OutputBudget, err = syntra.NewOutputBudget(1024, 1024)
	if err != nil {
		t.Fatal(err)
	}
	started, cancelled, release := make(chan struct{}), make(chan struct{}), make(chan struct{})
	cfg.Policy.LookupKey = func(context.Context, *tcp.Peer, securechannel.Context) (securechannel.Key, error) {
		return fixtureAK, nil
	}
	cfg.Policy.Authorize = func(context.Context, tcp.BoundPeer, string) (tcp.Admission, error) { return tcp.Allow, nil }
	cfg.Policy.Handle = func(context.Context, tcp.BoundPeer, string, []byte) ([]byte, error) { return nil, nil }
	cfg.Policy.Terminal = &tcp.TerminalPolicy{
		Methods: map[string][][]byte{retire: {[]byte("receipt")}},
		Prepare: func(context.Context, tcp.BoundPeer, string, []byte) (tcp.Retirement, error) {
			return tcp.Retirement{ExpectedRevision: 7}, nil
		},
		Observe: func(_ context.Context, _ tcp.VerifiedChannel, claim *syntra.TerminalTransition) (syntra.TerminalObservation, error) {
			out := syntra.TerminalObservation{State: syntra.TerminalActive, Revision: 7}
			if claim != nil {
				out.Transition = *claim
			}
			return out, nil
		},
		Commit: func(ctx context.Context, _ tcp.VerifiedChannel, _ syntra.TerminalTransition) error {
			close(started)
			<-ctx.Done()
			close(cancelled)
			<-release
			return ctx.Err()
		},
	}
	host := fixtureListen(t, cfg)
	var once sync.Once
	unblock := func() { once.Do(func() { close(release) }) }
	defer unblock()
	retiring, err := fixtureDial(t, host, cfg, securechannel.Returning)
	if err != nil {
		t.Fatal(err)
	}
	other, err := fixtureDial(t, host, cfg, securechannel.Bootstrap)
	if err != nil {
		t.Fatal(err)
	}
	ctx, stop := testContext(t)
	defer stop()
	callCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	done := make(chan error, 1)
	go func() { _, err := retiring.Call(callCtx, retire, nil); done <- err }()
	receive(t, started)
	cancel()
	rpcCode(t, receive(t, done), syntra.ErrorCodeCancelled)
	receive(t, cancelled)
	receive(t, retiring.Done())
	_, err = other.Call(ctx, echo, nil)
	rpcCode(t, err, syntra.ErrorCodeResourceExhausted)
	unblock()
}

func TestNativeTCPAcceptDoesNotWaitBehindLiveCallbackLimit(t *testing.T) {
	cfg := fixtureHost(t)
	cfg.MaxCallbacks = 16
	accepted := make(chan *tcp.Peer, cfg.MaxCallbacks+1)
	admitEntered := make(chan struct{}, cfg.MaxCallbacks)
	cfg.Policy.AcceptPeer = func(_ context.Context, p *tcp.Peer) (bool, error) { accepted <- p; return true, nil }
	cfg.Policy.Admit = func(ctx context.Context, _ tcp.VerifiedChannel, _ []byte) (string, error) {
		admitEntered <- struct{}{}
		<-ctx.Done()
		return "", ctx.Err()
	}
	host := fixtureListen(t, cfg)
	var dials sync.WaitGroup
	defer dials.Wait()
	defer host.Stop()
	for i := 0; i < cfg.MaxCallbacks; i++ {
		dials.Add(1)
		go func() {
			defer dials.Done()
			// The callback occupies its policy slot until the listener stops.
			c, _ := tcp.DialClient(context.Background(), tcp.ClientConfig{
				Address: host.Addr().String(),
				Security: securechannel.ClientConfig{
					Context:         securechannel.Context{Carrier: securechannel.TCP, Scope: cfg.Scope, ServerKeyID: cfg.ServerKeyID, Mode: securechannel.Bootstrap},
					ServerPublicKey: cfg.StaticKey.Public(),
				},
			})
			if c != nil {
				_ = c.Close()
			}
		}()
		receive(t, accepted)
		receive(t, admitEntered)
	}
	raw, err := net.DialTimeout("tcp", host.Addr().String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	if p := receive(t, accepted); p.RemoteAddr().String() != raw.LocalAddr().String() {
		t.Fatalf("accepted %v; want overflow socket %v", p.RemoteAddr(), raw.LocalAddr())
	}
}

func TestNativeTCPOverlappingAuthorizedCallsWaitForPeerGate(t *testing.T) {
	cfg := fixtureHost(t)
	cfg.AuthorizeTimeout = 500 * time.Millisecond
	entered, release := make(chan struct{}), make(chan struct{})
	var releaseOnce sync.Once
	unblock := func() { releaseOnce.Do(func() { close(release) }) }
	defer unblock()
	secondEntered := make(chan struct{}, 1)
	cfg.Policy.Authorize = func(ctx context.Context, _ tcp.BoundPeer, method string) (tcp.Admission, error) {
		if method == wait {
			close(entered)
			select {
			case <-release:
			case <-ctx.Done():
				return tcp.Deny, ctx.Err()
			}
		} else {
			secondEntered <- struct{}{}
		}
		return tcp.Allow, nil
	}
	cfg.Policy.Handle = func(_ context.Context, _ tcp.BoundPeer, _ string, b []byte) ([]byte, error) { return b, nil }
	host := fixtureListen(t, cfg)
	client, err := fixtureDial(t, host, cfg, securechannel.Bootstrap)
	if err != nil {
		t.Fatal(err)
	}
	ctx, stop := testContext(t)
	defer stop()
	type result struct {
		payload []byte
		err     error
	}
	first, second := make(chan result, 1), make(chan result, 1)
	call := func(method, payload string, done chan<- result) {
		out, err := client.Call(ctx, method, []byte(payload))
		done <- result{out, err}
	}
	go call(wait, "first", first)
	receive(t, entered)
	go call(echo, "second", second)
	select {
	case out := <-second:
		t.Fatalf("overlapping call returned before authorization gate released: %v", out.err)
	case <-secondEntered:
		t.Fatal("second authorization bypassed the peer gate")
	case <-time.After(50 * time.Millisecond):
	}
	unblock()
	for i, calls := range []<-chan result{first, second} {
		want := []string{"first", "second"}[i]
		if out := receive(t, calls); out.err != nil || string(out.payload) != want {
			t.Fatalf("call %s: payload=%q, err=%v", want, out.payload, out.err)
		}
	}
}

func TestNativeTCPIdleBindingCheckSurvivesHandlerSaturation(t *testing.T) {
	cfg := fixtureHost(t)
	cfg.MaxCallbacks = 16
	cfg.ReadTimeout, cfg.IdleFreshness = 100*time.Millisecond, 300*time.Millisecond
	var active atomic.Int32
	entered := make(chan struct{}, cfg.MaxCallbacks)
	idleCheck := make(chan struct{}, 1)
	accepted := make(chan *tcp.Peer, 2)
	cfg.Policy.AcceptPeer = func(_ context.Context, p *tcp.Peer) (bool, error) { accepted <- p; return true, nil }
	cfg.Policy.LookupKey = func(context.Context, *tcp.Peer, securechannel.Context) (securechannel.Key, error) {
		return fixtureAK, nil
	}
	cfg.Policy.BindingActive = func(context.Context, tcp.VerifiedChannel) error {
		if active.Load() == int32(cfg.MaxCallbacks) {
			select {
			case idleCheck <- struct{}{}:
			default:
			}
		}
		return nil
	}
	cfg.Policy.Authorize = func(context.Context, tcp.BoundPeer, string) (tcp.Admission, error) { return tcp.Allow, nil }
	cfg.Policy.Handle = func(ctx context.Context, _ tcp.BoundPeer, _ string, _ []byte) ([]byte, error) {
		active.Add(1)
		defer active.Add(-1)
		entered <- struct{}{}
		<-ctx.Done()
		return nil, ctx.Err()
	}
	host := fixtureListen(t, cfg)
	idle, err := fixtureDial(t, host, cfg, securechannel.Returning)
	if err != nil {
		t.Fatal(err)
	}
	idlePeer := receive(t, accepted)
	busy, err := fixtureDial(t, host, cfg, securechannel.Bootstrap)
	if err != nil {
		t.Fatal(err)
	}
	receive(t, accepted)

	ctx, stop := testContext(t)
	defer stop()
	for i := 0; i < cfg.MaxCallbacks; i++ {
		go func() { _, _ = busy.Call(ctx, wait, nil) }()
		receive(t, entered)
	}
	select {
	case <-idleCheck:
	case <-idle.Done():
		t.Fatal("idle Returning peer closed under unrelated handler saturation")
	case <-ctx.Done():
		t.Fatal("idle verified binding check did not run while handlers held all RPC slots")
	}
	if err := tryNotify(ctx, idlePeer, []byte("still active")); err != nil {
		t.Fatal(err)
	}
	if got := receive(t, idle.Notifications()).GetPayload(); string(got) != "still active" {
		t.Fatalf("idle peer notification: %q", got)
	}
}

func TestNativeTCPLateWithdrawalAndIdleRevocationArePerPeer(t *testing.T) {
	cfg := fixtureHost(t)
	cfg.AuthorizeTimeout, cfg.ReadTimeout, cfg.IdleFreshness = 35*time.Millisecond, 100*time.Millisecond, 240*time.Millisecond
	peers := make(chan *tcp.Peer, 3)
	entered, release := make(chan struct{}), make(chan struct{})
	var releaseOnce sync.Once
	unblock := func() { releaseOnce.Do(func() { close(release) }) }
	defer unblock()
	var revoked atomic.Uint64
	cfg.Policy.AcceptPeer = func(_ context.Context, p *tcp.Peer) (bool, error) { peers <- p; return true, nil }
	cfg.Policy.LookupKey = func(context.Context, *tcp.Peer, securechannel.Context) (securechannel.Key, error) {
		return fixtureAK, nil
	}
	cfg.Policy.BindingActive = func(_ context.Context, ch tcp.VerifiedChannel) error {
		if ch.Peer.ID() == revoked.Load() {
			return securechannel.ErrAuth
		}
		return nil
	}
	cfg.Policy.Authorize = func(_ context.Context, _ tcp.BoundPeer, method string) (tcp.Admission, error) {
		if method == retire {
			close(entered)
			<-release
			return tcp.Withdraw, nil
		}
		return tcp.Allow, nil
	}
	cfg.Policy.Handle = func(_ context.Context, _ tcp.BoundPeer, _ string, b []byte) ([]byte, error) { return b, nil }
	host := fixtureListen(t, cfg)
	dial := func() (*tcp.Client, *tcp.Peer) {
		c, err := fixtureDial(t, host, cfg, securechannel.Returning)
		if err != nil {
			t.Fatal(err)
		}
		return c, receive(t, peers)
	}
	c1, p1 := dial()
	c2, p2 := dial()
	c3, _ := dial()
	ctx, stop := testContext(t)
	defer stop()
	out := make(chan error, 1)
	go func() { _, err := c1.Call(ctx, retire, nil); out <- err }()
	receive(t, entered)
	rpcCode(t, receive(t, out), syntra.ErrorCodePermissionDenied)
	_, err := c1.Call(ctx, echo, nil)
	rpcCode(t, err, syntra.ErrorCodePermissionDenied)
	unblock()
	if err := p1.WaitClosed(ctx); err != nil {
		t.Fatal(err)
	}
	revoked.Store(p2.ID())
	idle, idleStop := context.WithTimeout(ctx, 600*time.Millisecond)
	defer idleStop()
	if err := p2.WaitClosed(idle); err != nil {
		t.Fatalf("idle freshness: %v", err)
	}
	receive(t, c2.Done())
	if got, err := c3.Call(ctx, echo, []byte("unaffected")); err != nil || string(got) != "unaffected" {
		t.Fatalf("unaffected peer: %q, %v", got, err)
	}
}

func TestNativeTCPTerminalPolicySelectsOnlyPersistedReceipt(t *testing.T) {
	requireNativeTerminalTCP(t)
	for _, knownOutcome := range []bool{true, false} {
		name := "unknown"
		if knownOutcome {
			name = "owned"
		}
		t.Run(name, func(t *testing.T) {
			cfg := fixtureHost(t)
			var mu sync.Mutex
			var committed syntra.TerminalTransition
			var prepares, commits, handlers atomic.Int32
			var notifyErr error
			cfg.Policy.LookupKey = func(context.Context, *tcp.Peer, securechannel.Context) (securechannel.Key, error) {
				return fixtureAK, nil
			}
			cfg.Policy.BindingActive = func(context.Context, tcp.VerifiedChannel) error {
				return errors.New("terminal authority must replace this policy")
			}
			cfg.Policy.Authorize = func(context.Context, tcp.BoundPeer, string) (tcp.Admission, error) { return tcp.Allow, nil }
			cfg.Policy.Handle = func(_ context.Context, _ tcp.BoundPeer, _ string, b []byte) ([]byte, error) {
				handlers.Add(1)
				return b, nil
			}
			payload := []byte{0, 0xff, 0x42}
			cfg.Policy.Terminal = &tcp.TerminalPolicy{
				Methods: map[string][][]byte{retire: {[]byte("other"), payload}},
				Prepare: func(_ context.Context, _ tcp.BoundPeer, _ string, raw []byte) (tcp.Retirement, error) {
					prepares.Add(1)
					if string(raw) == "invalid" {
						return tcp.Retirement{}, syntra.NewRpcError(syntra.ErrorCodeInvalidArgument, "invalid input")
					}
					return tcp.Retirement{ExpectedRevision: 7, Operation: "fixture-operation"}, nil
				},
				Observe: func(_ context.Context, _ tcp.VerifiedChannel, claim *syntra.TerminalTransition) (syntra.TerminalObservation, error) {
					mu.Lock()
					defer mu.Unlock()
					if claim != nil {
						if committed == *claim && knownOutcome {
							return syntra.TerminalObservation{State: syntra.TerminalOwnedOutcome, Transition: committed, Revision: 8, OutcomeID: 2}, nil
						}
						return syntra.TerminalObservation{State: syntra.TerminalActive, Transition: *claim, Revision: 7}, nil
					}
					return syntra.TerminalObservation{State: syntra.TerminalActive, Revision: 7}, nil
				},
				Commit: func(ctx context.Context, ch tcp.VerifiedChannel, claim syntra.TerminalTransition) error {
					commits.Add(1)
					mu.Lock()
					defer mu.Unlock()
					if claim.HandshakeHash != ch.HandshakeHash || claim.ServerKeyID != ch.Context.ServerKeyID || claim.ReservationID == ([32]byte{}) {
						return errors.New("claim was not bound to this confirmed connection")
					}
					notifyErr = tryNotify(ctx, ch.Peer, []byte("must be fenced"))
					committed = claim
					return nil
				},
			}
			host := fixtureListen(t, cfg)
			clear(payload) // Listen must snapshot declared receipts before starting admission.
			client, err := fixtureDial(t, host, cfg, securechannel.Returning)
			if err != nil {
				t.Fatal(err)
			}
			ctx, stop := testContext(t)
			defer stop()
			_, err = client.Call(ctx, retire, []byte("invalid"))
			rpcCode(t, err, syntra.ErrorCodeInvalidArgument)
			var rpc *syntra.RpcError
			if !errors.As(err, &rpc) || rpc.Message != "invalid input" {
				t.Fatalf("typed preparation error: %v", err)
			}
			got, err := client.Call(ctx, retire, []byte("approved"))
			if knownOutcome {
				if err != nil || !bytes.Equal(got, []byte{0, 0xff, 0x42}) {
					t.Fatalf("receipt=%x err=%v", got, err)
				}
			} else if err == nil {
				t.Fatalf("receipt delivered without owned outcome: %x", got)
			}
			receive(t, client.Done())
			if err := host.Close(ctx); err != nil {
				t.Fatal(err)
			}
			if prepares.Load() != 2 || commits.Load() != 1 || handlers.Load() != 0 {
				t.Fatalf("prepare=%d commit=%d handle=%d", prepares.Load(), commits.Load(), handlers.Load())
			}
			if !errors.Is(notifyErr, tcp.ErrPeerClosed) {
				t.Fatalf("ordinary notification after terminal fence: %v", notifyErr)
			}
			if n, ok := <-client.Notifications(); ok {
				t.Fatalf("unexpected notification: %v", n)
			}
		})
	}
}
