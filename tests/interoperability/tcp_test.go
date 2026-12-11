//go:build syntra_interop

package interoperability_test

import (
	"bufio"
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	syntra "github.com/tinkle-org/syntra-go"
	"github.com/tinkle-org/syntra-go/securechannel"
	"github.com/tinkle-org/syntra-go/transport/ordered"
	"github.com/tinkle-org/syntra-go/transport/tcp"
)

const (
	echoMethod     = "/interop.Fixture/Echo"
	parallelMethod = "/interop.Fixture/ParallelEcho"
	waitMethod     = "/interop.Fixture/Wait"
	deniedMethod   = "/interop.Fixture/Denied"
	largeMethod    = "/interop.Fixture/LargeReply"
	withdrawMethod = "/interop.Fixture/Withdraw"
	credential     = "interop-credential"
	badCredential  = "invalid"
	principal      = "interop-principal"
	scope          = "interop/loopback"
	keyID          = 19
	epoch          = 7
	parallelCalls  = 4
	callBudget     = 5 * time.Second
	deadlineBudget = time.Second
	cancelBudget   = 10 * time.Second
	lifecycleLimit = 4 * time.Second
)

type rejectedHello struct {
	peer *tcp.Peer
	err  error
}

func TestTCPMatrix(t *testing.T) {
	peer := rustPeer(t)
	for _, mode := range []securechannel.Mode{securechannel.Bootstrap, securechannel.Returning} {
		t.Run(mode.String(), func(t *testing.T) {
			clientSecurity, serverSecurity := security(t, mode)
			for _, pair := range pairings {
				t.Run(pair.client+"-to-"+pair.server, func(t *testing.T) {
					ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
					t.Cleanup(cancel)

					var address string
					var rejection <-chan rejectedHello
					if pair.server == "go" {
						address, rejection = goServer(t, ctx, clientSecurity.Context, serverSecurity)
					} else {
						address = rustServer(t, ctx, peer, "serve", mode.String(), "tcp")
					}
					if pair.client == "go" {
						goProbe(t, ctx, address, clientSecurity)
					} else {
						rustProbe(t, ctx, peer, "probe", mode.String(), "tcp", address, pin(clientSecurity))
					}
					if rejection != nil {
						select {
						case rejected := <-rejection:
							if !rpcCode(rejected.err, syntra.ErrorCodeUnauthenticated) {
								t.Fatalf("Go host credential rejection: want UNAUTHENTICATED, got %v", rejected.err)
							}
							if err := rejected.peer.WaitClosed(ctx); err != nil {
								t.Fatalf("join rejected Go peer: %v", err)
							}
						case <-ctx.Done():
							t.Fatal("Go host did not report its credential rejection")
						}
					}
				})
			}
		})
	}
}

var pairings = []struct{ client, server string }{
	{"rust", "rust"}, {"go", "rust"}, {"rust", "go"}, {"go", "go"},
}

func rustPeer(t *testing.T) string {
	t.Helper()
	peer := os.Getenv("SYNTRA_INTEROP_PEER")
	if peer == "" {
		t.Fatal("build and run the pinned Rust fixture with tests/interoperability/run.sh")
	}
	return peer
}

func pin(cfg securechannel.ClientConfig) string { return hex.EncodeToString(cfg.ServerPublicKey[:]) }

func rustProbe(t *testing.T, ctx context.Context, peer string, args ...string) {
	t.Helper()
	cmd := exec.CommandContext(ctx, peer, args...)
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	if err := cmd.Run(); err != nil {
		t.Fatalf("Rust client probe: %v", err)
	}
}

func security(t *testing.T, mode securechannel.Mode) (securechannel.ClientConfig, tcp.HostConfig) {
	t.Helper()
	// Published, deterministic fixture material: never use it outside this test.
	var private, authorization securechannel.Key
	for i := range private {
		private[i], authorization[i] = 0x42, 0x37
	}
	static, err := securechannel.NewStaticKey(private)
	if err != nil {
		t.Fatal("create fixture static key:", err)
	}
	binding := securechannel.Context{Mode: mode, Carrier: securechannel.TCP, Scope: scope, ServerKeyID: keyID}
	client := securechannel.ClientConfig{ServerPublicKey: static.Public()}
	server := tcp.HostConfig{
		Address: "127.0.0.1:0", StaticKey: static, ServerKeyID: keyID, Scope: scope,
		AllowBootstrap: mode == securechannel.Bootstrap,
	}
	if mode == securechannel.Returning {
		copy(binding.Handle[:], "interop1")
		binding.Epoch = epoch
		client.AuthorizationKey = authorization
		server.Policy.LookupKey = func(ctx context.Context, _ *tcp.Peer, offered securechannel.Context) (securechannel.Key, error) {
			if ctx.Err() != nil || offered != binding {
				return securechannel.Key{}, securechannel.ErrAuth
			}
			return authorization, nil
		}
		server.Policy.BindingActive = func(ctx context.Context, ch tcp.VerifiedChannel) error {
			if ch.Context != binding || ch.HandshakeHash == ([32]byte{}) {
				return securechannel.ErrAuth
			}
			return ctx.Err()
		}
	}
	client.Context = binding
	return client, server
}

func goServer(t *testing.T, lifetime context.Context, binding securechannel.Context, cfg tcp.HostConfig) (string, <-chan rejectedHello) {
	t.Helper()
	rejected := make(chan rejectedHello, 1)
	cfg.Policy.AcceptPeer = func(ctx context.Context, _ *tcp.Peer) (bool, error) {
		return ctx.Err() == nil, ctx.Err()
	}
	cfg.Policy.Admit = func(ctx context.Context, ch tcp.VerifiedChannel, supplied []byte) (string, error) {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		if ch.Peer == nil || ch.Context != binding || ch.HandshakeHash == ([32]byte{}) {
			return "", syntra.NewRpcError(syntra.ErrorCodePermissionDenied, "unexpected channel binding")
		}
		if string(supplied) != credential {
			err := syntra.NewRpcError(syntra.ErrorCodeUnauthenticated, "credential not accepted")
			if string(supplied) == badCredential {
				// Signal this exact hello at the policy boundary; a generic dial error
				// alone cannot prove it reached encrypted credential admission.
				select {
				case rejected <- rejectedHello{peer: ch.Peer, err: err}:
				default:
				}
			}
			return "", err
		}
		return principal, nil
	}
	cfg.Policy.Authorize = func(ctx context.Context, bound tcp.BoundPeer, method string) (tcp.Admission, error) {
		if ordinaryAllowed(bound.Principal, method) {
			return tcp.Allow, ctx.Err()
		}
		return tcp.Deny, nil
	}
	handle := ordinaryHandler(lifetime)
	cfg.Policy.Handle = func(ctx context.Context, bound tcp.BoundPeer, method string, payload []byte) ([]byte, error) {
		return handle(ctx, method, payload, func(ctx context.Context, payload []byte) error {
			return tryNotify(ctx, bound.Channel.Peer.TryNotify, payload)
		})
	}
	host := listenTCP(t, lifetime, cfg)
	return host.Addr().String(), rejected
}

func ordinaryAllowed(subject, method string) bool {
	return subject == principal && (method == echoMethod || method == parallelMethod ||
		method == waitMethod || method == largeMethod || method == withdrawMethod)
}

func ordinaryHandler(lifetime context.Context) func(context.Context, string, []byte, func(context.Context, []byte) error) ([]byte, error) {
	var arrived atomic.Int32
	release := make(chan struct{})
	return func(ctx context.Context, method string, payload []byte, notify func(context.Context, []byte) error) ([]byte, error) {
		switch method {
		case echoMethod:
		case largeMethod:
			return make([]byte, syntra.MaxPayloadBytes), nil
		case withdrawMethod:
			return nil, syntra.NewRpcError(syntra.ErrorCodeUnauthenticated, "binding withdrawn")
		case parallelMethod:
			if arrived.Add(1) == parallelCalls {
				close(release)
			}
			select {
			case <-release:
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		case waitMethod:
			phase := string(payload)
			if phase != "deadline" && phase != "cancel" && phase != "withdraw" {
				return nil, syntra.NewRpcError(syntra.ErrorCodeInvalidArgument, "unexpected fixture phase")
			}
			if err := notify(ctx, []byte(phase+":started")); err != nil {
				return nil, err
			}
			<-ctx.Done()
			if phase == "withdraw" {
				return nil, ctx.Err()
			}
			// The RPC context ended. The stop signal is a separate live
			// notification with its own bounded wait on this exact peer.
			final, stop := context.WithTimeout(lifetime, time.Second)
			defer stop()
			if err := notify(final, []byte(phase+":stopped")); err != nil {
				return nil, err
			}
			return nil, ctx.Err()
		default:
			return nil, syntra.NewRpcError(syntra.ErrorCodeInternal, "unexpected dispatch")
		}
		return payload, nil
	}
}

func listenTCP(t *testing.T, lifetime context.Context, cfg tcp.HostConfig) *tcp.Host {
	t.Helper()
	host, err := tcp.Listen(lifetime, cfg)
	if err != nil {
		t.Fatal("listen with Go fixture host:", err)
	}
	t.Cleanup(func() {
		closeCtx, stop := context.WithTimeout(context.Background(), 6*time.Second)
		defer stop()
		if err := host.Close(closeCtx); err != nil {
			t.Error("close Go fixture host:", err)
		}
	})
	return host
}

func tryNotify(ctx context.Context, notify func([]byte) error, payload []byte) error {
	for ctx.Err() == nil {
		err := notify(payload)
		if !errors.Is(err, tcp.ErrNotifyBusy) {
			return err
		}
		select {
		case <-ctx.Done():
		case <-time.After(time.Millisecond):
		}
	}
	return ctx.Err()
}

func rustServer(t *testing.T, ctx context.Context, peer string, args ...string) string {
	t.Helper()
	cmd := exec.CommandContext(ctx, peer, args...)
	cmd.Stderr = os.Stderr
	stop, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal("Rust server control pipe:", err)
	}
	read, write, err := os.Pipe()
	if err != nil {
		_ = stop.Close()
		t.Fatal("Rust server readiness pipe:", err)
	}
	defer read.Close()
	cmd.Stdout = write
	err = cmd.Start()
	_ = write.Close()
	if err != nil {
		_ = stop.Close()
		t.Fatal("start Rust server:", err)
	}
	t.Cleanup(func() {
		_ = stop.Close()
		if err := cmd.Wait(); err != nil {
			t.Error("Rust server exit:", err)
		}
	})
	line, err := childLine(ctx, read, cmd.Process.Kill)
	if err != nil {
		t.Fatal("read Rust server readiness:", err)
	}
	addr, ok := strings.CutPrefix(strings.TrimSpace(line), "READY ")
	address, err := netip.ParseAddrPort(addr)
	if !ok || err != nil || !address.Addr().IsLoopback() || address.Port() == 0 {
		t.Fatal("Rust server did not announce an assigned loopback endpoint")
	}
	return address.String()
}

func childLine(ctx context.Context, read *os.File, killChild func() error) (string, error) {
	// Windows anonymous pipes need not support read deadlines. The child owns
	// the only writer, so killing it releases even a blocked partial-line read.
	killed := make(chan struct{})
	stop := context.AfterFunc(ctx, func() {
		_ = killChild()
		close(killed)
	})
	// Child control messages are single short lines, not transport data.
	line, err := bufio.NewReaderSize(read, 128).ReadSlice('\n')
	if !stop() {
		<-killed
	}
	if ctx.Err() != nil {
		return "", ctx.Err()
	}
	return string(line), err
}

func goProbe(t *testing.T, ctx context.Context, address string, security securechannel.ClientConfig) {
	t.Helper()
	dial := func(hello string) (*tcp.Client, error) {
		return tcp.DialClient(ctx, tcp.ClientConfig{Address: address, Security: security, Credential: []byte(hello)})
	}
	ordinaryProbe(t, ctx, true, func(hello string) (ordinaryClient, error) {
		client, err := dial(hello)
		if err != nil {
			return nil, err
		}
		return client, nil
	})
}

type ordinaryClient interface {
	Call(context.Context, string, []byte) ([]byte, error)
	Notifications() <-chan *syntra.Notification
	Close() error
}

func ordinaryProbe(t *testing.T, ctx context.Context, checkWithdrawal bool, dial func(string) (ordinaryClient, error)) {
	t.Helper()
	// There is no error frame before Ready. The server asserts its local cause.
	rejected, err := dial(badCredential)
	if rejected != nil {
		_ = rejected.Close()
		t.Fatal("invalid credential reached Go client readiness")
	}
	if !(rpcCode(err, syntra.ErrorCodeUnavailable) || errors.Is(err, ordered.ErrIO) ||
		errors.Is(err, ordered.ErrClosed) || errors.Is(err, securechannel.ErrClosed)) {
		t.Fatalf("invalid credential: want pre-Ready disconnect, got %v", err)
	}
	client, err := dial(credential)
	if err != nil {
		t.Fatal("connect with fixture credential:", err)
	}
	defer func() {
		if err := client.Close(); err != nil {
			t.Error("close Go client:", err)
		}
	}()

	large := make([]byte, 200_000)
	for i := range large {
		large[i] = byte(i % 251)
	}
	call := func(method string, payload []byte) ([]byte, error) {
		callCtx, stop := context.WithTimeout(ctx, callBudget)
		defer stop()
		return client.Call(callCtx, method, payload)
	}
	echo := func(method string, want []byte) error {
		got, err := call(method, want)
		if err != nil {
			return err
		}
		if !bytes.Equal(got, want) {
			return errors.New("payload mismatch")
		}
		return nil
	}
	for _, tc := range []struct {
		name    string
		payload []byte
	}{
		{"empty echo", nil},
		{"binary echo", []byte{0, 255, 128, 10}},
		{"multi-record echo", large},
	} {
		if err := echo(echoMethod, tc.payload); err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
	}
	var wg sync.WaitGroup
	var outcomes [parallelCalls]error
	for i := range outcomes {
		wg.Add(1)
		go func() {
			defer wg.Done()
			outcomes[i] = echo(parallelMethod, bytes.Repeat([]byte{byte(i)}, 31+i))
		}()
	}
	wg.Wait()
	for i, err := range outcomes {
		if err != nil {
			t.Errorf("parallel echo %d: %v", i, err)
		}
	}
	if _, err := call(deniedMethod, nil); !rpcCode(err, syntra.ErrorCodePermissionDenied) {
		t.Fatalf("denied RPC: want PERMISSION_DENIED, got %v", err)
	}
	if _, err := call(largeMethod, nil); !rpcCode(err, syntra.ErrorCodeResourceExhausted) {
		t.Fatalf("oversized reply: want RESOURCE_EXHAUSTED, got %v", err)
	}
	if err := echo(echoMethod, []byte("still-ready")); err != nil {
		t.Fatal("echo after denial:", err)
	}
	checkWait(t, ctx, client, "deadline", deadlineBudget, syntra.ErrorCodeDeadlineExceeded)
	checkWait(t, ctx, client, "cancel", cancelBudget, syntra.ErrorCodeCancelled)
	if err := echo(echoMethod, []byte("after-wait")); err != nil {
		t.Fatal("echo after deadline and cancellation:", err)
	}
	if !checkWithdrawal {
		return // WS/WSS lanes end with an ordinary graceful shutdown.
	}
	pendingCtx, cancel := context.WithTimeout(ctx, cancelBudget)
	defer cancel()
	pending := make(chan error, 1)
	go func() {
		_, err := client.Call(pendingCtx, waitMethod, []byte("withdraw"))
		pending <- err
	}()
	select {
	case event := <-client.Notifications():
		if string(event.GetPayload()) != "withdraw:started" {
			t.Fatal("missing pending-call notification")
		}
	case <-pendingCtx.Done():
		t.Fatal("pending call did not reach the host")
	}
	if _, err := call(withdrawMethod, nil); !rpcCode(err, syntra.ErrorCodeUnauthenticated) {
		t.Fatalf("correlated withdrawal: want UNAUTHENTICATED, got %v", err)
	}
	select {
	case err := <-pending:
		if !rpcCode(err, syntra.ErrorCodeUnavailable) {
			t.Fatalf("unrelated pending call: want UNAVAILABLE, got %v", err)
		}
	case <-pendingCtx.Done():
		t.Fatal("withdrawal did not settle pending call")
	}
}

func checkWait(t *testing.T, ctx context.Context, client ordinaryClient, phase string, rpcBudget time.Duration, want syntra.ErrorCode) {
	t.Helper()
	watch, stopWatch := context.WithTimeout(ctx, lifecycleLimit)
	defer stopWatch()
	// The watchdog bounds the test, but must not shorten the RPC's wire budget.
	call, cancel := context.WithTimeout(context.Background(), rpcBudget)
	done := make(chan struct{})
	var callErr error
	go func() {
		defer close(done)
		_, callErr = client.Call(call, waitMethod, []byte(phase))
	}()
	defer func() {
		cancel()
		select {
		case <-done:
		case <-time.After(time.Second):
			t.Errorf("%s call did not join", phase)
		}
	}()
	expect := func(event string) {
		t.Helper()
		select {
		case got := <-client.Notifications():
			if string(got.GetPayload()) != phase+":"+event {
				t.Fatalf("%s: missing or unexpected %s notification", phase, event)
			}
		case <-watch.Done():
			t.Fatalf("%s: timed out waiting for %s notification", phase, event)
		}
	}
	expect("started")
	if want == syntra.ErrorCodeCancelled {
		select {
		case <-done:
			t.Fatal("blocked RPC ended before explicit cancellation")
		default:
		}
		cancel()
	}
	expect("stopped")
	select {
	case <-done:
		if !rpcCode(callErr, want) {
			t.Fatalf("%s: want %v, got %v", phase, want, callErr)
		}
	case <-watch.Done():
		t.Fatalf("%s: timed out waiting for call outcome", phase)
	}
}

func rpcCode(err error, want syntra.ErrorCode) bool {
	var rpc *syntra.RpcError
	return errors.As(err, &rpc) && rpc.Code == want
}
