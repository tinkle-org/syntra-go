# Releasing Syntra Go

The first Rust-backed Go candidate is an independent TCP SDK. It does not
qualify the SDK for `client-api`; see the [scope and limits](README.md#scope-and-limits).

Publication is a manual maintainer decision. The SDK workflow must never create
tags or publish releases. If approved, publish the Go rc.10 candidate as
`v1.0.0-rc.10`. The upstream `syntra-ffi` tag is a source pin, not a Go release.
Protect existing `v*` tags against moves, deletion, and reuse, and restrict who
can create new tags. Do not run Release Please for this handoff.

Before preparation, confirm the version-specific UniFFI license exceptions have
been approved in [`syntra-rs/deny.toml`](https://github.com/tinkle-org/syntra-rs/blob/main/deny.toml)
and that the UniFFI-enabled license check passes against the pinned Rust graph
on both Linux targets. A default-feature Rust check does not cover this graph.
Reconcile [NOTICE.md](NOTICE.md) and the distributed license texts with the
actual archives and generated bindings, including any other third-party terms.
Confirm recipients can obtain the exact corresponding source from the links
without signing in. Review the exceptions and source links again when the Rust
or generator pin changes.

Keep `main` source-only. Put the release binaries and manifests on a dedicated
release branch starting at the reviewed source commit; do not merge or cherry-pick
the binary commit back into `main`. Start the next release from reviewed source
on `main`, not from the previous release branch or tag.

Keep the `ci-success` job required in branch protection, as in the previous
`Go` workflow. It covers both Linux build and verification matrices. Ordinary
CI tests fresh builds on source-only commits. Verify committed release files
against the independent preparation bundle before tagging.

## Prepare the candidate

1. On the exact reviewed, source-only commit on `main`, dispatch the
   [Rust-backed Go SDK workflow](.github/workflows/sdk.yml) with `prepare: true`.
   Require both native Linux lanes to pass the locked Rust tests, Go tests,
   race, `cgocheck2`, and offline imports from the module cache and vendor tree.
   The amd64 build also checks generated binding drift. Go tests use
   `CGO_ENABLED=1` and no custom build tag.
   Use reports for that commit and run attempt, not historical results. If
   retrying, rerun all jobs so both lanes produce inputs for the same attempt.
2. Download `sdk-verified-<sha>-<attempt>`. It contains two Linux archives,
   their JSON manifests, and verification reports. Confirm both reports name
   the same candidate module ZIP SHA-256. Compare each archive's byte count and
   SHA-256, target, and source checksums with its manifest; `source_commit` must
   be the reviewed Go commit and `rust` must match [`syntra-rust.json`](syntra-rust.json).
   In default preparation mode,
   [`sdk-dist.py`](scripts/sdk-dist.py) verifies a temporary Git `HEAD` snapshot
   overlaid with the prepared archives and manifests. A passing overlay does not
   prove what a Git tag or the public proxy contains.

## Verify the tree before tagging

Set `SDK_BUILD_SHA` to the source commit recorded in the preparation reports.
In a clean checkout, create the release branch from that exact commit:

```sh
git switch -c release/v1.0.0-rc.10 "$SDK_BUILD_SHA"
```

Add the **exact** tested archives and manifests to the module root in a single
release commit. It must be a direct child of `SDK_BUILD_SHA` and add only these
four files:

| Platform | Archive | Manifest |
| --- | --- | --- |
| Linux amd64 | `libsyntra_go_linux_amd64.a` | `libsyntra_go_linux_amd64.json` |
| Linux arm64 | `libsyntra_go_linux_arm64.a` | `libsyntra_go_linux_arm64.json` |

Inspect the release commit's Git tree and candidate module ZIP, not just the
working tree. Both pairs must be present, byte-for-byte identical to the prepared
inputs. If source changes, rerun preparation from the new reviewed source
commit. Never amend manifests to claim a different build commit. Do not use
Git LFS pointers or GitHub Release attachments as a substitute for real blobs in
the tagged module tree. The ordinary SDK workflow tests source commits only.

With the release commit checked out, run from the module root on **both native
Linux architectures**. Set `SDK_PREPARED_DIR` to the extracted original
preparation bundle outside the checkout and `SDK_MIN_GO_BIN` to the Go 1.23.12
`bin` directory. Use the same bundle and the preparation workflow's build Go
version on both hosts:

```sh
python3 scripts/sdk-dist.py --release "$SDK_PREPARED_DIR" \
  --consumer-go "$SDK_MIN_GO_BIN" \
  --report "sdk-release-$(go env GOHOSTARCH).json"
```

`--release` requires the exact archives and manifests to be present in `HEAD`;
it does not add missing files. It also requires the two original CI reports in
the bundle, and checks that their artifact and ZIP digests match. The script
serves the candidate ZIP from a file
proxy and tests a clean root-import consumer offline from the module cache and
vendor tree, without Rust tools on the consumer's `PATH`, custom tags, or local
module overrides. Keep both reports and logs. Check that both reports say
`snapshot: release`, record the release commit as `tree_commit` and the build
commit as `source_commit`, and agree on `module_zip_sha256`. The local-only
`--working-tree` mode skips manifest provenance and cannot qualify a release.

Only after approval should a maintainer tag that exact commit and publish the
matching GitHub prerelease.

## Verify the public module

From a fresh consumer module and caches, run `go mod download -json` for
`github.com/tinkle-org/syntra-go@v1.0.0-rc.10` with
`GOPROXY=https://proxy.golang.org`, normal checksum database verification,
and no direct fallback or workspace overrides. Check the returned module path,
version, `Sum`, `GoModSum`, and origin commit if reported. Inspect the ZIP for the
generated files, `NOTICE.md`, both license texts, and both archive/manifest pairs.
Compare their SHA-256 hashes
against the reviewed release inputs, and repeat native module-cache and vendor
smoke tests. The prep ZIP is a synthetic version and its whole-ZIP digest is
not the public module checksum. Allow bounded retries for proxy propagation;
if the published contents are wrong, use a new version. Never move the tag.
