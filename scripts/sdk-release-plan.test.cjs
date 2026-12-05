const assert = require('node:assert/strict');
const { test } = require('node:test');
const { nextTag, plan, protectProposal, verifyProposalCredential } = require('./sdk-release-plan.cjs');

const repo = 'tinkle-org/syntra-go';
const releaseActor = 'syntra-release';
const merge = 'a'.repeat(40);
const later = 'b'.repeat(40);
const prHead = 'c'.repeat(40);
const child = 'd'.repeat(40);
const parent = 'e'.repeat(40);
const filename = '.release-please-manifest.json';
const releaseFiles = [filename, 'CHANGELOG.md'];
const blobs = { [filename]: 'manifest-blob', 'CHANGELOG.md': 'changelog-blob', 'syntra-rust.json': 'pin-blob' };
const manifest = tag => JSON.stringify({ '.': tag.slice(1) });
const rc4 = 'v1.0.0-rc.4';
const rc5 = 'v1.0.0-rc.5';
const legacySource = '2b0bedde59b088bb6ce8839ccd6a6d4d09f7dc0a';

function fixture({ head = merge, remote = head, tag = rc5, previous = rc4,
  mode = 'push', publication, ref, actor = releaseActor, prPatch = {},
  prFiles = releaseFiles.map(filename => ({ filename, status: 'modified' })),
  mergeFiles = releaseFiles, parents = parent, reviewedPatch = {}, laterPatch = {} } = {}) {
  const reads = {
    'git/ref/heads/main': { object: { sha: remote } },
    [`releases/tags/${tag}`]: publication ?? null,
    [`git/ref/tags/${tag}`]: ref ?? null,
    [`git/commits/${child}`]: { parents: [{ sha: later }] },
    [`commits/${merge}/pulls`]: [{
      number: 41, merged_at: 'time', merge_commit_sha: merge,
      user: { login: releaseActor },
      base: { ref: 'main', repo: { full_name: repo } },
      head: { sha: prHead, ref: 'release-please--branches--main--components--syntra-go', repo: { full_name: repo } },
      labels: [{ name: 'autorelease: pending' }], ...prPatch,
    }],
    'pulls/41/files?per_page=3': prFiles,
  };
  for (const [file, sha] of Object.entries(blobs)) {
    reads[`contents/${file}?ref=${prHead}`] = { type: 'file', sha: reviewedPatch[file] ?? sha };
  }
  const gitResults = {
    'rev-parse HEAD': head,
    [`show ${head}:${filename}`]: manifest(tag),
    [`show ${parent}:${filename}`]: manifest(previous),
    [`log --first-parent -1 --format=%H ${head} -- ${filename}`]: merge,
    [`show -s --format=%P ${merge}`]: parents,
    [`diff --name-only --no-renames -z ${parent} ${merge} --`]: mergeFiles.map(f => `${f}\0`).join(''),
    [`merge-base --is-ancestor ${merge} ${later}`]: '',
    [`merge-base --is-ancestor ${later} ${later}`]: '',
    [`merge-base --is-ancestor ${legacySource} ${head}`]: '',
  };
  for (const [file, sha] of Object.entries(blobs)) {
    gitResults[`rev-parse ${merge}:${file}`] = sha;
    gitResults[`rev-parse ${later}:${file}`] = laterPatch[file] ?? sha;
  }
  return {
    repo, actor, head, mode,
    api: async path => { assert.ok(Object.hasOwn(reads, path), path); return reads[path]; },
    git: (...args) => {
      const command = args.join(' ');
      assert.ok(Object.hasOwn(gitResults, command), command);
      return gitResults[command];
    },
  };
}

const published = tag => ({ tag_name: tag, draft: false, prerelease: true, published_at: 'time' });
const lightweight = { object: { type: 'commit', sha: child } };
const releasePlan = tag => ({ version: tag, release_pr: 41, release_merge: merge });

test('published bootstrap starts proposal history at rc.4; cannot be republished', async () => {
  const bootstrap = fixture({ tag: rc4, ref: { object: { type: 'commit', sha: legacySource } }, publication: published(rc4) });
  assert.deepEqual(await plan(bootstrap), { previous_source: legacySource, previous_tag: rc4 });
  await assert.rejects(plan({ ...bootstrap, mode: 'publish' }), /No pending/);
  await assert.rejects(plan(fixture({ tag: rc4 })), /Cannot find/);
});

test('merged release PR schedules publication; later pushes or CI do not', async () => {
  assert.deepEqual(await plan(fixture()), releasePlan(rc5));
  assert.deepEqual(await plan(fixture({ head: later })), {});
  assert.deepEqual(await plan(fixture({ mode: 'ci' })), {});
  for (const mode of ['rehearse', 'publish']) {
    assert.deepEqual(await plan(fixture({ head: later, mode })), releasePlan(rc5));
  }
});

test('stale main, unrelated PR or missing/untrusted author cannot publish', async () => {
  assert.deepEqual(await plan(fixture({ remote: later })), {});
  await assert.rejects(plan(fixture({ remote: later, mode: 'publish' })), /main advanced/);
  await assert.rejects(plan(fixture({ prPatch: { merge_commit_sha: later } })), /No unique merged/);
  await assert.rejects(plan(fixture({ prPatch: { head: { ref: 'other-branch' } } })), /No unique merged/);
  await assert.rejects(plan(fixture({ actor: '' })), /Set the repository variable RELEASE_PLEASE_ACTOR/);
  await assert.rejects(plan(fixture({ prPatch: { user: { login: 'other-user' } } })), /not authored by RELEASE_PLEASE_ACTOR/);
});

test('the squash and PR can change exactly the manifest and changelog', async () => {
  await assert.rejects(plan(fixture({ parents: `${parent} ${prHead}` })), /Squash merge/);
  await assert.rejects(plan(fixture({ mergeFiles: [filename] })), /Squash merge/);
  await assert.rejects(plan(fixture({ mergeFiles: [...releaseFiles, 'other.txt'] })), /Squash merge/);
  const manifestDiff = { filename, status: 'modified' };
  const createdChangelog = { filename: 'CHANGELOG.md', status: 'added' };
  assert.deepEqual(await plan(fixture({ prFiles: [createdChangelog, manifestDiff] })), releasePlan(rc5));
  for (const prFiles of [[manifestDiff], [manifestDiff, manifestDiff],
    [manifestDiff, createdChangelog, { filename: 'syntra-rust.json', status: 'modified' }],
    [manifestDiff, { ...createdChangelog, status: 'renamed' }]]) {
    await assert.rejects(plan(fixture({ prFiles })), /must change only the manifest and changelog/);
  }
});

test('all three reviewed blobs must survive the squash and any release retry', async () => {
  for (const file of Object.keys(blobs)) {
    await assert.rejects(plan(fixture({ reviewedPatch: { [file]: 'unreviewed' } })), error =>
      error.message === `Merged ${file} does not match the reviewed release PR #41`);
    for (const mode of ['rehearse', 'publish']) {
      await assert.rejects(plan(fixture({ head: later, mode, laterPatch: { [file]: 'unreviewed' } })), error =>
        error.message === `Source ${file} does not match the reviewed release merge`);
    }
  }
});

test('proposal resumes only after tag and published prerelease; label reconciliation identifies that PR', async () => {
  const publication = published(rc5);
  assert.deepEqual(await plan(fixture({ head: later, publication, ref: lightweight })), {
    previous_source: later, previous_tag: rc5, release_pr: 41,
  });
  await assert.rejects(plan(fixture({ head: later, mode: 'publish', publication, ref: lightweight })), /already published/);
  await assert.rejects(plan(fixture({ ref: lightweight })), /already exists without a published release/);
  await assert.rejects(plan(fixture({ publication, ref: null })), /Missing lightweight release tag/);
  for (const invalid of [{ draft: true }, { prerelease: false }, { published_at: null }, { tag_name: rc4 }]) {
    await assert.rejects(plan(fixture({ publication: { ...publication, ...invalid } })), /not a published prerelease/);
  }
});

test('bootstrap target is rc.5, then normal increments skip both retired versions', async () => {
  assert.equal(nextTag(rc4), rc5);
  assert.equal(nextTag(rc5), 'v1.0.0-rc.6');
  assert.equal(nextTag('v1.0.0-rc.9'), 'v1.0.0-rc.12');
  for (const tag of ['v1.0.0-rc.10', 'v1.0.0-rc.11']) {
    await assert.rejects(plan(fixture({ tag })), /retired/);
  }
  await assert.rejects(plan(fixture({ tag: 'v1.0.0-rc.6' })), /Expected v1\.0\.0-rc\.5/);
  await assert.rejects(plan(fixture({ previous: 'v1.0.0-rc.8' })), /Expected v1\.0\.0-rc\.9/);
  await assert.rejects(plan(fixture({ previous: rc5, tag: 'v1.0.0-rc.7' })), /Expected v1\.0\.0-rc\.6/);
  await assert.rejects(plan(fixture({ previous: 'v1.0.0-rc.9', tag: 'v1.0.0-rc.13' })), /Expected v1\.0\.0-rc\.12/);
  assert.deepEqual(await plan(fixture({ previous: 'v1.0.0-rc.9', tag: 'v1.0.0-rc.12' })), releasePlan('v1.0.0-rc.12'));
});

test('Release Please uses the same exact next tag and cannot use stale main', async () => {
  const mockManifest = (current, candidate) => ({
    releasedVersions: { '.': current.slice(1) },
    buildPullRequests: async () => [{ version: candidate.slice(1) }],
  });
  for (const candidate of ['v1.0.0-rc.10', 'v1.0.0-rc.11', 'v1.0.0-rc.8', 'v1.0.0-rc.13']) {
    const m = mockManifest('v1.0.0-rc.9', candidate);
    protectProposal(m, 'v1.0.0-rc.9', async () => true);
    await assert.rejects(m.buildPullRequests(), /retired|Expected v1\.0\.0-rc\.12/);
  }
  const stale = mockManifest(rc4, rc5);
  assert.throws(() => protectProposal(stale, rc5, async () => true), /tested manifest/);
  protectProposal(stale, rc4, async () => false);
  assert.deepEqual(await stale.buildPullRequests(), []);
  const good = mockManifest(rc4, rc5);
  protectProposal(good, rc4, async () => true);
  assert.deepEqual(await good.buildPullRequests(), [{ version: rc5.slice(1) }]);
  const skipped = mockManifest('v1.0.0-rc.9', 'v1.0.0-rc.12');
  protectProposal(skipped, 'v1.0.0-rc.9', async () => true);
  assert.deepEqual(await skipped.buildPullRequests(), [{ version: '1.0.0-rc.12' }]);
});

test('proposal token must be available, valid and owned by the configured author', async () => {
  const unread = () => assert.fail('No API call for missing credentials');
  await assert.rejects(verifyProposalCredential('', 'token', unread), /RELEASE_PLEASE_ACTOR/);
  await assert.rejects(verifyProposalCredential(releaseActor, '', unread), /RELEASE_PLEASE_TOKEN/);
  await assert.rejects(verifyProposalCredential(releaseActor, 'token', () => { throw new Error('401'); }), /401/);
  await assert.rejects(verifyProposalCredential(releaseActor, 'token', () => ({ login: 'other-user' })), /does not belong/);
  await verifyProposalCredential(releaseActor.toUpperCase(), 'token', () => ({ login: releaseActor }));
});
