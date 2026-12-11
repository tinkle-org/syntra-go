# Benchmarks

These benchmarks cover the standalone Go SDK. They measure wire encoding,
session work, Noise and record processing, and encrypted TCP over loopback.
They use Go 1.26.10 in CI with CGO disabled.

| Benchmark | What is timed |
| --- | --- |
| `BenchmarkWire` | Tag scans, marshal, unmarshal and round trips on verified fixtures. Throughput is serialized envelope bytes (twice for a round trip). Scans can skip opaque payload bytes. |
| `BenchmarkSessionLoopback` | Serial and fixed-worker echo RPCs on a ready in-memory session, including response validation but not setup or teardown. No encryption or socket I/O. |
| `BenchmarkSessionCoreHandshake`, `BenchmarkSessionHandshake`, `BenchmarkSessionHeaderValidation` | Core hello/ready and close, in-memory session establishment through shutdown, and isolated active-phase header checks, respectively. |
| `BenchmarkAppendContext`, `BenchmarkHandshakeAndConfirm`, `BenchmarkRecordWarm` | Canonical context encoding into existing storage; both Noise roles plus one verified record per direction; warmed encrypt/decrypt with advancing nonces. Record throughput counts plaintext length once per pair. |
| `BenchmarkPrefixPreallocated` | Ordered frame-prefix encoding; no encryption or I/O. |
| `BenchmarkTCPDialReady` | A fresh loopback TCP socket, both Noise/session roles through protected readiness, and joined shutdown. Listener, host and credentials are prepared outside the timer. Measures bootstrap and returning peers. |
| `BenchmarkTCPEcho` | Serial checked 64 B, 1 KiB and 64 KiB echo RPCs over one warmed returning TCP connection. Setup and shutdown are untimed. Throughput counts request and echoed application payload, not TCP bytes. |
| `BenchmarkTCPNotify` | Facade `Peer.TryNotify` for a 64 B payload on a ready encrypted TCP connection, paced by either verified application receipt (`drained`) or the client drop counter (`client-pending`). |

Session worker count is the number of callers sharing one connection. The
reported `inflight-limit` is the configured benchmark admission limit, not an
observed peak. The `near1MiB/Workers16` fixture permits at most seven outstanding
calls to stay within the host writer's 8 MiB charge, including an active send.
Admission wait counts toward the measured work. For concurrent cases, `ns/op`
is elapsed time per completed call, not individual RPC latency.

The notification fixture fills the client's application queue before
`client-pending` timing. An untimed bounded producer burst must get the
transient `ErrNotifyBusy`, and every admitted notification must still reach
the client pump and be counted as dropped. This checks host enqueue refusal
separately from the client's drop-newest policy. The timed cases include
observation of receipt or loss and any bounded retry of `ErrNotifyBusy`.
The pending case uses short timer waits to observe the drop counter without
spinning. Neither case isolates enqueue overhead or measures a stalled TCP
reader.

TCP includes localhost sockets and scheduling, but not a WAN, TLS, proxy,
reconnect, or application services. WS and WSS have loopback tests, not
performance benchmarks. None of these measurements establishes deployment
throughput or application latency.

## Run

From the module root, execute all benchmark cases once:

```sh
GOTOOLCHAIN=go1.26.10 CGO_ENABLED=0 go test -mod=readonly -run '^$' -bench . \
  -benchmem -benchtime=1x -count=1 -cpu=1 ./...
```

For a timed local comparison on a quiet host, prepare clean checkouts of the
exact base and candidate revisions. Use Python 3.9+ and the same Go toolchain
for both; pass a new output directory.

```sh
export GOTOOLCHAIN=go1.26.10
go install golang.org/x/perf/cmd/benchstat@v0.0.0-20261209194708-331cfee220ce
export PATH="$(go env GOPATH)/bin:$PATH" # Use $GOBIN instead if set.
python3 -B scripts/benchmarks.py . .tmp/benchmark-report --base /path/to/base-checkout
```

## CI reports

The [Benchmarks workflow](.github/workflows/benchmarks.yml) smokes all cases
on the candidate and collects a [curated selection](scripts/benchmarks.py) on
the same Ubuntu runner at `-cpu=1`. On pull requests, the candidate SHA is the
tested merge commit and the base SHA is the exact event base. The workflow
alternates order between base/candidate and candidate/base for ten sample pairs
targeting 100 ms per case. When the base is the former Rust FFI SDK, there is no
comparable pure-Go suite; the workflow reports a candidate baseline without a
delta. Pushes to `main` and manual runs also collect candidate-only baselines.

The job summary identifies the revisions and shows `benchstat` timing and
allocation tables. Download the artifact for raw `smoke.txt`, `candidate.txt`,
`base.txt` when comparable, and `benchstat.txt`. Cases that are new on the
candidate have no reported delta. An execution error or a missing expected
candidate measurement fails the workflow. Timing changes do not fail it or
affect the required `ci-success` check.

Hosted runners share hardware, so treat timing and p-values as advisory. Use
the same hardware and toolchain on an idle host before making performance
claims. Record revision, working-tree state, host, CPU and toolchain, and
keep the raw samples.
