# Changelog

## [1.0.0-rc.8](https://github.com/tinkle-org/syntra-go/compare/v1.0.0-rc.7...v1.0.0-rc.8) (2026-12-11)


### Bug Fixes

* **release:** remove post-publish Go proxy check ([#47](https://github.com/tinkle-org/syntra-go/issues/47)) ([7b014e7](https://github.com/tinkle-org/syntra-go/commit/7b014e75c993bda530451335c46e4003cc78f82b))

## [1.0.0-rc.7](https://github.com/tinkle-org/syntra-go/compare/v1.0.0-rc.6...v1.0.0-rc.7) (2026-12-11)


### ⚠ BREAKING CHANGES

* **sdk:** The generated UniFFI and cgo API is removed. Migrate to context-based Go APIs in transport/tcp, transport/websocket, and connection. Existing published versions are unchanged.

### Features

* **sdk:** replace Rust bindings with a pure-Go transport ([#45](https://github.com/tinkle-org/syntra-go/issues/45)) ([5863e15](https://github.com/tinkle-org/syntra-go/commit/5863e153143380bba8667abf3c1665299161d5ac))

## [1.0.0-rc.6](https://github.com/tinkle-org/syntra-go/compare/v1.0.0-rc.5...v1.0.0-rc.6) (2026-12-08)


### Features

* **sdk:** pin syntra-ffi-v1.0.0-rc.12 and expose host policy ([#43](https://github.com/tinkle-org/syntra-go/issues/43)) ([6d954b8](https://github.com/tinkle-org/syntra-go/commit/6d954b861bd9c2c5ea09fa8c288fde4698825546))

## [1.0.0-rc.5](https://github.com/tinkle-org/syntra-go/compare/v1.0.0-rc.4...v1.0.0-rc.5) (2026-12-06)


### ⚠ BREAKING CHANGES

* **sdk:** The pure-Go API and subpackages are removed. The replacement SDK exposes the Rust-backed TCP API and requires cgo and native static archives.

### Features

* **release:** automate verified Go SDK prereleases ([#37](https://github.com/tinkle-org/syntra-go/issues/37)) ([adf698d](https://github.com/tinkle-org/syntra-go/commit/adf698dcefff519c53b127dbd8b2cef9b8341b87))
* **sdk:** expose Rust request policy and verify Go releases ([#40](https://github.com/tinkle-org/syntra-go/issues/40)) ([818b45c](https://github.com/tinkle-org/syntra-go/commit/818b45c022c3a5cd2d15c64d43344ddc7df5e4c0))
* **sdk:** replace the Go runtime with Syntra Rust bindings ([#35](https://github.com/tinkle-org/syntra-go/issues/35)) ([a103bb6](https://github.com/tinkle-org/syntra-go/commit/a103bb670d30ca356c5d18f3eb750c1babc487ec))


### Bug Fixes

* **packaging:** include UniFFI MPL-2.0 notices ([#36](https://github.com/tinkle-org/syntra-go/issues/36)) ([f1e7bef](https://github.com/tinkle-org/syntra-go/commit/f1e7bef1417c5ffe104bb5a120ba1918ff7f63ba))
* **release:** allow solo maintainer approval ([#39](https://github.com/tinkle-org/syntra-go/issues/39)) ([eaef6f6](https://github.com/tinkle-org/syntra-go/commit/eaef6f6e3d1a3e14f3085110fc4a0cc9ccb5d92d))
* **release:** use publish environment ([#38](https://github.com/tinkle-org/syntra-go/issues/38)) ([130ffad](https://github.com/tinkle-org/syntra-go/commit/130ffad38e08b45c865f3de9bc09403baf811d3e))
* **release:** use the built-in token for release proposals ([#41](https://github.com/tinkle-org/syntra-go/issues/41)) ([a1688c4](https://github.com/tinkle-org/syntra-go/commit/a1688c4d7cbe1b2cb03068642654c092f2afadf3))
