# Contributing

Use Go 1.23 or later. Use a current security-patched toolchain for deployment;
the module's Go version is a build compatibility floor.

```sh
CGO_ENABLED=0 go build -mod=readonly ./...
CGO_ENABLED=0 go test -mod=readonly -count=1 ./...
go vet -mod=readonly ./...
CGO_ENABLED=1 go test -mod=readonly -race -count=1 ./...
```

Keep Go protobuf sources and generated bindings in sync. Change transport
behavior against the normative spec and record interoperability evidence
against the repository's exact reference pin, rather than assuming the
implementations agree. Keep fixture credentials synthetic and payloads opaque.
Use [the rc.12 parity checklist](RC12-PARITY.md) for changes to transport behavior.
Keep the pinned Rust source link beside the Go code that enforces each changed
protocol rule, and update the corresponding regression or interoperability test.
Tests for domain methods, durable commits, and application synchronization
belong with their application.

The Rust reference peer is test-only and is not built by `go build`. With the
pinned reference commit and toolchain available, run the interoperability suite
with `bash tests/interoperability/run.sh ../syntra-rs`. See the
[interop matrix and evidence format](tests/interoperability/README.md) and
[BENCHMARKS.md](BENCHMARKS.md) for performance checks.
