# Releasing Syntra Go

Pure-Go releases ship the tested source tree from `main`. There are no native
archives or synthetic packaging commits. Keep `ci-success` required on `main`
and protect `v*` tags against updates and deletion.

Review [the transport parity checklist](RC12-PARITY.md) for the exact candidate;
the Rust reference version is independent of the Go release version.

After required main CI passes, Release Please opens a release PR using
`GITHUB_TOKEN`. Approve the bot's workflow run if GitHub requests it. Review
the version and changelog, then squash merge when the PR checks pass.
The merged commit must pass CI again before publishing.

Configure the `publish` environment for `main` only, without required reviewers.
Required CI tests an isolated cgo-free consumer against the source before
tagging. The publish job verifies that the remote tag points to the tested SHA,
creates the GitHub prerelease, and marks the release PR as tagged. It does not
wait for the public Go proxy to serve the tag.

The next candidate after `v1.0.0-rc.6` is `v1.0.0-rc.7`. The temporary
`last-release-sha` maps the off-main rc.6 archive tag back to its reviewed Go
source for the first proposal. Remove this override after the first source
release. Never reuse rc.10 or rc.11, even though they have no remote tags.
Before proposing after rc.9, explicitly set `release-as` to `1.0.0-rc.12`;
remove that override once rc.12 is published.

If publication fails after creating the tag, verify that its SHA matches the
reviewed run, then repair only the missing GitHub Release or release PR labels.
Do not move or recreate the tag.
