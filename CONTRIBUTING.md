# Contributing to Syntra Go

The Go API comes from the UniFFI exports in `syntra-rs`. The SDK builds from
the release tag, commit, and upstream `Cargo.lock` hash in
[`syntra-rust.json`](syntra-rust.json). Never hand-edit the generated bindings
or copy Rust sources into this repo.

## Update the Rust pin

1. Choose a release tag from [upstream `syntra-rs`](https://github.com/tinkle-org/syntra-rs)
   and review the API, build, dependency, and license changes.
2. In a trusted checkout of `syntra-rs` with the release tag fetched, resolve
   the tag to its commit and hash the exact `Cargo.lock` blob from that commit:

   ```bash
   tag=syntra-ffi-v1.0.0-rc.12  # Replace with the release you reviewed.
   source_commit=$(git rev-parse --verify "refs/tags/$tag^{commit}") &&
     lock_checksum=$(set -o pipefail
       git cat-file blob "$source_commit:Cargo.lock" | shasum -a 256) &&
     printf '%s\n' "$source_commit" "${lock_checksum%% *}"
   ```

   Edit `syntra-rust.json` by hand: set `tag` to the release tag, `source_commit`
   to the peeled commit SHA (first line of output), and `cargo_lock_sha256` to
   the SHA-256 digest (second line). Hash the Git blob, not a working-tree copy.
3. Follow [Build and regenerate](#build-and-regenerate) from the `syntra-go`
   module root. When the Rust source or its dependencies change, review
   [NOTICE.md](NOTICE.md) and update source links, notices, and distributed
   license information as needed.
4. Land `syntra-rust.json` and the regenerated bindings (`syntra_uniffi.go` and
   `syntra_uniffi.h`) in the same change, along with any notice or license updates.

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
  files with the root bindings. On Linux amd64, CI runs this read-only drift
  check using `syntra-rust.json` from the candidate revision and compares the
  output byte for byte with that same revision's checked-in bindings. The
  arm64 job builds with `--native-only`; both archives link the same checked-in
  bindings.
- The drift check runs on PRs and pushes to `main`, and it must pass in the
  release workflow before publishing. Drift fails the required `ci-success`
  check, which can block a PR merge. On `main`, checks run after the push
  and cannot block it.
- Use loopback fixtures for readiness, denied admission, cancellation, and
  teardown. Test that unmatched `MethodRules` deny without calling `Handle` and
  that shutdown joins callbacks before reporting completion. For request-policy
  and host-policy changes, see the consumer fixtures
  ([request_policy_test.go](scripts/sdk-consumer/request_policy_test.go) and
  [host_policy_test.go](scripts/sdk-consumer/host_policy_test.go)) for zero-cap
  expiry, exact terminal receipt bytes, retirement of the initiating peer, live
  host policy limits, `TryNotify`, `TerminalDecisionError`, `ObserveCancel`,
  and `OnPeerClosed`. They use in-memory fixtures, not production storage.
  Report which Go and Rust tests ran, the revision, platform, toolchains, and
  any failures or skips.
- The native [SDK workflow](.github/workflows/sdk.yml) defines the Linux build and
  consumer checks. Its ZIP and vendor smoke tests verify native linkage and
  initialization; they are not evidence of application acceptance or public proxy
  availability. Follow [RELEASING.md](RELEASING.md) for the release PR and
  publication process.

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
