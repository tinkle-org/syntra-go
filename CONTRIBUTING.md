# Contributing to Syntra Go

The Go API comes from the UniFFI exports in `syntra-rs`. To update them, review
the upstream changes, update the release tag, commit, and `Cargo.lock` hash in
[`syntra-rust.json`](syntra-rust.json), then regenerate the Go file and header
together. Never hand-edit the generated files or copy Rust sources into this repo.

## Build and regenerate

Run from the module root with Python 3.11+, Git, a native C toolchain,
Go 1.26.10 (to match CI's formatter), and Rustup. The script fetches the
pinned release into a temporary directory, verifies the tag and lockfile,
and calls upstream's locked build with its toolchain and bindgen pin.

```sh
python3 scripts/sdk-native.py --regenerate
```

For local Linux tests, put the matching archive built under `.tmp/sdk/` beside
`go.mod`. On macOS arm64, leave `libsyntra_go_darwin_arm64.a` in `.tmp/sdk/`;
it is for developer checkout testing and does not ship. The release check must
build and test with `CGO_ENABLED=1` and no custom build tag.

## Verification

- `python3 scripts/sdk-native.py` builds the archive and compares regenerated
  files with the root bindings. CI checks drift on amd64 and builds the arm64
  archive with `--native-only`. Both archives link the same checked-in bindings.
- Use loopback fixtures for readiness, denied admission, cancellation, and
  teardown. Test that unmatched `MethodRules` deny without calling `Handle` and
  that shutdown joins callbacks before reporting completion. Report which Go
  and Rust tests ran, the revision, platform, toolchains, and any failures or
  skips.
- The native [SDK workflow](.github/workflows/sdk.yml) defines the Linux build and
  consumer checks. Its ZIP and vendor smoke tests verify native linkage and
  initialization; they are not evidence of application acceptance or public proxy
  availability. Follow [RELEASING.md](RELEASING.md) for the manual handoff.

To check current tracked and unignored files on native Linux amd64 or arm64,
set `SDK_ARCHIVE_DIR` to a directory containing both raw Linux archives and
`SDK_MIN_GO_BIN` to the minimum Go toolchain's `bin` directory:

```sh
python3 scripts/sdk-dist.py --working-tree "$SDK_ARCHIVE_DIR" \
  --consumer-go "$SDK_MIN_GO_BIN" --report sdk-local.json
```

This mode skips manifest provenance and is for local development only, not CI
or release verification.

Use [SECURITY.md](SECURITY.md) for private vulnerability reports.
