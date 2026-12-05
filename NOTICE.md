# Third-party notices

`syntra_uniffi.go` and `syntra_uniffi.h` incorporate code from the
[NordSecurity/uniffi-bindgen-go templates at `0b7fb4c`](https://github.com/NordSecurity/uniffi-bindgen-go/tree/0b7fb4ceef12021bd7f790cc516fa9133e001813/bindgen/templates).
These two files are distributed under the [Mozilla Public License, version 2.0](LICENSE-MPL-2.0).
This module includes the generated source and `scripts/sdk-native.py`, which
normalizes it. The linked revision contains the exact upstream templates.

The `FfiObject` synchronization code in `syntra_uniffi.go` comes from
NordSecurity's Go template, which credits the synchronization design in
[Mozilla UniFFI's Kotlin `ObjectRuntime.kt`](https://github.com/mozilla/uniffi-rs/blob/0dc031132d9493ca812c3af6e7dd60ad2ea95bf0/uniffi_bindgen/src/bindings/kotlin/templates/ObjectRuntime.kt#L31).
That upstream template is also covered by the
[Mozilla Public License, version 2.0](https://github.com/mozilla/uniffi-rs/blob/0dc031132d9493ca812c3af6e7dd60ad2ea95bf0/LICENSE).

The Linux amd64 and arm64 static archives contain Mozilla UniFFI 0.31.0
runtime code and generated Rust scaffolding. The corresponding source is
available without charge under [MPL-2.0](LICENSE-MPL-2.0):

- Runtime: [`uniffi_core` 0.31.0](https://static.crates.io/crates/uniffi_core/uniffi_core-0.31.0.crate).
- Generated scaffolding: [`uniffi_macros` 0.31.0](https://static.crates.io/crates/uniffi_macros/uniffi_macros-0.31.0.crate)
  and [`uniffi_meta` 0.31.0](https://static.crates.io/crates/uniffi_meta/uniffi_meta-0.31.0.crate)
  provide the templates and metadata used by `syntra-ffi` to emit the wrappers.
- The [exact UniFFI source tree](https://github.com/mozilla/uniffi-rs/tree/309762f55db3f0548194a9ceba3027fa64b18a93)
  also contains the `uniffi` facade and the `uniffi_pipeline` and
  `uniffi_internal_macros` build inputs. The separately built Go generator
  is not included in the static archives.

The [pinned `syntra-rs` source tree](https://github.com/tinkle-org/syntra-rs/tree/14342d50e98ee7f9318b1b6733fcdfcafa36108d)
contains the FFI definitions, `Cargo.lock` with the registry checksums, and the
build recipe in `scripts/uniffi-go/check.py`. The archives use `syntra-ffi`
with `--no-default-features --features uniffi`. The repository's Apache-2.0
[`LICENSE`](LICENSE) does not replace the MPL terms for covered code.
