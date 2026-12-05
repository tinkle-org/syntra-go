# Releasing Syntra Go

The first Rust-backed Go candidate is an independent TCP SDK. It does not
qualify the SDK for `client-api`; see the [scope and limits](README.md#scope-and-limits).

Start a release from [Rust-backed Go SDK](.github/workflows/sdk.yml) on `main`.
The workflow uses the reviewed Rust pin already in the repository; it does not
pick a new Rust version. The upstream `syntra-ffi` tag is not a Go release.

Before preparation, confirm the version-specific UniFFI license exceptions have
been approved in [`syntra-rs/deny.toml`](https://github.com/tinkle-org/syntra-rs/blob/main/deny.toml)
and that the UniFFI-enabled license check passes against the pinned Rust graph
on both Linux targets. A default-feature Rust check does not cover this graph.
Reconcile [NOTICE.md](NOTICE.md) and the distributed license texts with the
actual archives and generated bindings, including any other third-party terms.
Confirm recipients can obtain the exact corresponding source from the links
without signing in. Review the exceptions and source links again when the Rust
or generator pin changes.

Keep `main` source-only. The workflow creates a release commit as a direct
child of the tested `main` commit. It adds only the two static archives and
their two manifests. The tag points to that commit; no release branch or PR
is pushed. Go reads the module from the tag's Git tree, not GitHub attachments.

Keep the `ci-success` job required in branch protection, as in the previous
`Go` workflow. It covers both Linux build and verification matrices. Ordinary
CI tests fresh builds on source-only commits. Verify committed release files
against the independent preparation bundle before tagging.

## Configure publication once

In GitHub Settings, create the `publish` environment. Restrict deployments
to the `main` branch using **Selected branches and tags**. Add the maintainer
under **Required reviewers**, leave **Prevent self-review** unchecked so the
maintainer can approve their own run, and disable admin bypass. The publish job
still requires a recorded approval before writing. Configure the
tag rules so Actions can create release tags, but not move or delete existing
ones. Only the publish job needs `contents: write`; no separate token is needed.

## Rehearse or release

Leave `publish` unchecked and enter `release_version: v1.0.0-rc.10` to rehearse.
The workflow builds both Linux archives, creates an unpublished release commit,
and runs `sdk-dist.py --release` against that exact commit on native amd64 and
arm64. It verifies the original archive hashes, the tested module ZIP, and
offline consumption through the module cache and vendor tree. This mode never
uses the publication environment.

For a release, enter the version and check `publish`. Once both verification
jobs pass, confirm the version and candidate SHA in the run summary, then
approve the `publish` deployment. Keep `main` unchanged during publication:
the final `main` check is not atomic with tag creation. The workflow creates
the tag and GitHub prerelease, then uses `proxy.golang.org` and the Go checksum
database to verify the published module against the exact release tree. Go
consumers can fetch the tag even if the later GitHub Release or proxy check fails.

Leave `release_version` blank to run ordinary CI. With a blank version,
`prepare: true` additionally uploads the verified archive bundle without
constructing a release commit. Neither mode publishes anything. There is no
need to download the bundle for the automated release.

## Failure recovery

Before a tag exists, rerun **all jobs** or start a fresh dispatch so the proofs
and archives come from one run attempt. Keep any release evidence you need
beyond the 14-day artifact retention window.

If publication fails, check whether the tag already exists before retrying.
If only the GitHub Release is missing, set `VERSION`, `SOURCE_SHA`, and
`CANDIDATE_SHA` from the original run summary. Verify that the remote tag
points to that candidate. A configured `publish` reviewer must confirm the
version and candidate SHA and record their approval in the release handoff
before recreating the release record. The maintainer may approve their own
recovery. Do not rerun publication or create a tag during recovery.

```sh
ref="refs/tags/$VERSION"
test "$(git ls-remote origin "$ref")" = "$(printf '%s\t%s' "$CANDIDATE_SHA" "$ref")" &&
  gh release create "$VERSION" --verify-tag --prerelease --latest=false --title "$VERSION" \
    --notes "Go source: $SOURCE_SHA. Verified release commit: $CANDIDATE_SHA. See NOTICE.md in the module for license and source links."
```

To recheck the public module, check out that verified tag locally and run:

```sh
python3 scripts/sdk-dist.py --public-version "$VERSION"
```

If the published contents are wrong, release a new version. Never move or reuse
a tag: Go's proxy and checksum database may already have recorded the old bytes.
If the proxy has not picked up the tag, wait and rerun only the public
verification job, or use the command above.
