# Third-party notices

`syntra_uniffi.go` and `syntra_uniffi.h` incorporate templates from
[NordSecurity/uniffi-bindgen-go](https://github.com/NordSecurity/uniffi-bindgen-go/tree/0b7fb4ceef12021bd7f790cc516fa9133e001813).
The covered portions are subject to the [Mozilla Public License, version 2.0](https://www.mozilla.org/MPL/2.0/).
The generated source is included in this module; the pinned templates and their
license are available from the linked revision.

The `FfiObject` synchronization code in `syntra_uniffi.go` comes from
NordSecurity's Go template, which credits the synchronization design in
[Mozilla UniFFI's Kotlin `ObjectRuntime.kt`](https://github.com/mozilla/uniffi-rs/blob/0dc031132d9493ca812c3af6e7dd60ad2ea95bf0/uniffi_bindgen/src/bindings/kotlin/templates/ObjectRuntime.kt#L31).
That upstream template is also covered by the
[Mozilla Public License, version 2.0](https://github.com/mozilla/uniffi-rs/blob/0dc031132d9493ca812c3af6e7dd60ad2ea95bf0/LICENSE).

The native archives build `syntra-ffi` with `--no-default-features --features
uniffi` using the toolchain and `Cargo.lock` from [`syntra-rust.json`](syntra-rust.json)'s
pinned Rust revision. Include the applicable license, attribution, and source
availability materials for the shipped code in addition to this notice and the
repository `LICENSE`. See [RELEASING.md](RELEASING.md) for the license approval gate.
