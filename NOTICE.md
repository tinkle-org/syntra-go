# Third-party notices

`syntra_uniffi.go` and `syntra_uniffi.h` incorporate templates from
[NordSecurity/uniffi-bindgen-go](https://github.com/NordSecurity/uniffi-bindgen-go/tree/0b7fb4ceef12021bd7f790cc516fa9133e001813).
The covered portions are subject to the [Mozilla Public License, version 2.0](https://www.mozilla.org/MPL/2.0/).
The generated source is included in this module; the pinned templates and their
license are available from the linked revision.

The native archives build `syntra-ffi` with `--no-default-features --features
uniffi` using the toolchain and `Cargo.lock` from [`syntra-rust.json`](syntra-rust.json)'s
pinned Rust revision. Include the applicable license, attribution, and source
availability materials for the shipped code in addition to this notice and the
repository `LICENSE`. See [RELEASING.md](RELEASING.md) for the license approval gate.
