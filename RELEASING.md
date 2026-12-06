# Releasing Syntra Go

The [Rust-backed Go SDK workflow](.github/workflows/sdk.yml) publishes the
Go module using the reviewed pin in [`syntra-rust.json`](syntra-rust.json).
See the [install instructions](README.md#install-on-linux) for the planned
prerelease and the [scope and limits](README.md#scope-and-limits) for deployment.

## Go version sequence

The root [Release Please manifest](.release-please-manifest.json) starts at
Go `1.0.0-rc.4`. After Go `v1.0.0-rc.9`, the next version is `v1.0.0-rc.12`
because Go `v1.0.0-rc.10` and `v1.0.0-rc.11` are retired and must not be
reused. Go and Rust FFI version numbers are independent; the release workflow
does not pick a new Rust version.

After each archive-bearing Go release, update `last-release-sha` in
[`release-please-config.json`](release-please-config.json) to the **Go source**
SHA from the published release notes, not the verified release commit. Merge
that edit in an ordinary PR; it can accompany the next Rust pin update. Release
Please reads this config from `main`. It needs the source SHA as the changelog
cutoff because the public tag points to a packaging commit outside `main`.
The workflow pauses new proposals and reports the expected SHA until the cutoff
matches. The source-only `rc.4` tag is already on `main`, so `rc.5` needs no override.

Once `rc.9` is published, also set `"release-as": "1.0.0-rc.12"` in that config.
Remove it after publishing `rc.12` so normal prerelease increments resume.

## Preflight checks

Before preparation, confirm the version-specific UniFFI license exceptions have
been approved in [`syntra-rs/deny.toml`](https://github.com/tinkle-org/syntra-rs/blob/main/deny.toml)
and that the UniFFI-enabled license check passes against the pinned Rust graph
on both Linux targets. A default-feature Rust check does not cover this graph.
Reconcile [NOTICE.md](NOTICE.md) and the distributed license texts with the
actual archives and generated bindings, including any other third-party terms.
Confirm recipients can obtain the exact corresponding source from the links
without signing in. Review the exceptions and source links again when the Rust
or generator pin changes.

## Configure publication once

- Keep `ci-success` required in `main` branch protection. It requires both
  Linux build and consumer verification matrices to pass. Do not bypass branch
  protection to merge a Release Please PR. If PR approval is required, dismiss
  stale approvals when new commits are pushed to the PR.
- Keep **Allow GitHub Actions to create and approve pull requests** enabled
  under **Settings → Actions → General → Workflow permissions** so Release
  Please can open and update PRs as `github-actions[bot]`. The proposal job uses
  `GITHUB_TOKEN`; no personal access token, custom secret, or repository variable
  is required. Its token needs `contents: write` to update the PR branch; the
  workflow's separate `publish` job gates tagging on maintainer approval.
- Enable **Allow squash merging** and use **Squash and merge** for release
  PRs. The workflow requires a single-parent release commit. A merge commit or
  a rebase that splits the release files across commits fails the release checks.
- In GitHub Settings, create the `publish` environment. Use **Selected branches
  and tags** to allow only deployments from the `main` branch. Add a maintainer
  under **Required reviewers**, leave **Prevent self-review** unchecked so the
  maintainer can approve their own run, and disable admin bypass. The job checks
  for a recorded approval before it writes. Configure release tag rules to allow
  the publish job to create a tag while prohibiting moves and deletions. Do not
  bypass those rules for a release or during recovery.

## Review and publish a release

1. After CI passes on upstream `main`, the official Release Please action opens
   or updates the release PR in PR-only mode. It updates the manifest and
   changelog; it does not tag or publish.
2. When automation opens or updates the release PR with `GITHUB_TOKEN`, GitHub
   [requires approval to run PR CI](https://docs.github.com/en/actions/how-tos/write-workflows/choose-when-workflows-run/trigger-a-workflow#triggering-a-workflow-from-a-workflow).
   A maintainer with write access selects **Approve workflows to run** in the
   PR merge box. This starts CI; approval for the `publish` deployment comes
   later.
3. Review the version and changelog, and confirm the Rust pin at the release
   PR head matches `main`. If the pin moved, let the proposal job refresh the
   PR. Squash merge only after the required `ci-success` check passes for the
   current PR head. PR CI rejects a proposal that skips the expected Go version
   or tries to reuse a retired version.
4. Squash-merging the Release Please PR triggers push CI on `main`. That run
   checks out the exact squash commit SHA and builds both static archives from
   scratch on native Linux amd64 and arm64 runners using the `syntra-rust.json`
   pin at that SHA. Both build and consumer verification matrices must pass
   before assembly.

   After `ci-success` passes, the workflow checks that the squash commit matches
   exactly one PR merged into `main` from the expected Release Please branch in
   the same repository. The PR must be authored by
   `github-actions[bot]` and labeled `autorelease: pending` or
   `autorelease: tagged`. Both the PR and the squash commit must change only
   `.release-please-manifest.json` and `CHANGELOG.md`. Those two files and the
   inherited Rust pin must match the reviewed PR head byte for byte.
5. The workflow assembles one unpublished release commit as a direct child of
   the tested `main` commit. It adds only two static archives and their two
   manifests; `main` stays source-only. Native Linux amd64 and arm64 jobs verify
   that exact child against the original preparation bundle, including the ZIP
   and offline module-cache and vendor consumption. The workflow does not push
   a packaging branch or PR.
6. After both `verify-release` jobs pass, check the Go version, tested source
   SHA, and candidate SHA in the run summary and confirm the Rust pin. Approve
   the protected `publish` deployment for that run. Keep `main` unchanged
   during publication: the final `main` check is not atomic with tag creation.
7. The workflow tags the verified child and creates a GitHub prerelease. The
   notes record the Go version, tested source SHA, and verified release SHA,
   as well as the Rust FFI tag and source SHA. They link to the release PR and
   changelog at the reviewed squash commit. Public verification checks the
   published prerelease and that the tag points to the verified child. It
   compares the module from `proxy.golang.org` with that tree using the Go
   checksum database. Go reads from the tag's Git tree, not GitHub attachments.
   A tag can be fetchable even if a later step fails.

## Manual workflow modes

Run the workflow on upstream `main` for release modes. `workflow_dispatch`
takes a `mode`, not a release version. The workflow reads the version from the
merged release manifest. Only the push at the reviewed squash commit can start
publication automatically. Later pushes do not retry a pending release, and
the workflow pauses proposals for the next version while a release is pending.

| Mode | Result |
| --- | --- |
| `ci` (default) | Run ordinary CI. On upstream `main`, an eligible run can update the release PR. |
| `prepare` | Upload verified archives, manifests, and consumer reports without assembling or publishing a release commit. |
| `rehearse` | Assemble and verify the child for a pending merged release PR. Does not use the `publish` environment. |
| `publish` | Retry the pending merged release at the same version, with fresh preparation, exact-child verification, and protected approval. Requires the reviewed manifest, changelog, and Rust pin, and no existing tag or Release. |

## Failure recovery

If publication fails, first check whether the tag exists. Before it exists,
rerun **all jobs** or dispatch `mode: publish` on `main` for the same pending
version. The archives and proofs must come from one run attempt. If `main`
advanced, start a fresh dispatch; both `rehearse` and `publish` require the
manifest, changelog, and Rust pin to match the reviewed squash commit. Other
intervening source changes are included and tested, so confirm the new source
SHA before approval. Retain the candidate and its proofs if you need the
evidence beyond the 14-day artifact retention window.

If the exact verified tag exists and only the GitHub Release is missing,
recover the release metadata only. Set `VERSION`, `SOURCE_SHA`, and
`CANDIDATE_SHA` from the original run summary and `RUST_TAG` and `RUST_SHA`
from `syntra-rust.json` at that verified candidate. Verify against the original
proofs that the remote tag points to the tested child. A configured `publish`
reviewer must confirm the version and candidate SHA and record their approval
in the release handoff before recreating the record. The maintainer may approve
their own recovery. Do not rerun publication or create, move, or delete a tag.

```sh
ref="refs/tags/$VERSION"
test "$(git ls-remote --refs origin "$ref")" = "$(printf '%s\t%s' "$CANDIDATE_SHA" "$ref")" &&
  gh release create "$VERSION" --verify-tag --prerelease --latest=false --title "$VERSION" \
    --notes "Syntra Go $VERSION. Go source: $SOURCE_SHA. Verified release commit: $CANDIDATE_SHA. Rust pin: $RUST_TAG at $RUST_SHA. See NOTICE.md in the module for license and source links."
```

If only the public check failed, rerun `verify-public` while the evidence is
available. After metadata-only recovery, run the check locally because the
failed `publish` job skipped `verify-public`. If the proxy has not picked up the
tag, wait and retry. Set `VERSION` to the Go version (including the `v` prefix)
and `CANDIDATE_SHA` to the full verified candidate SHA, both from the original
run summary, not from a local tag. From the root of a clean checkout with
`origin` pointing to the upstream repository, run:

```sh
test -n "${VERSION:-}" && test -n "${CANDIDATE_SHA:-}" &&
  git fetch --no-tags origin "refs/tags/$VERSION" &&
  test "$(git rev-parse --verify FETCH_HEAD)" = "$CANDIDATE_SHA" &&
  git checkout --detach "$CANDIDATE_SHA" &&
  python3 scripts/sdk-dist.py --public-version "$VERSION"
```

If the published contents are wrong, release a new version. Never move or reuse
a tag: Go's proxy and checksum database may already have recorded the old bytes.
