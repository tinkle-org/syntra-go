const { execFileSync } = require('node:child_process');
const { appendFileSync } = require('node:fs');
const { resolve } = require('node:path');

const manifestFile = '.release-please-manifest.json';
const configFile = 'release-please-config.json';
const releaseFiles = [manifestFile, 'CHANGELOG.md'];
const reviewedFiles = [...releaseFiles, 'syntra-rust.json'];
const legacyTag = 'v1.0.0-rc.4';
const legacySource = '2b0bedde59b088bb6ce8839ccd6a6d4d09f7dc0a';
const releaseBranch = 'release-please--branches--main--components--syntra-go';
const shaPattern = /^[a-f0-9]{40}$/;
const pending = 'autorelease: pending';
const tagged = 'autorelease: tagged';

function rc(tag) {
  const match = /^v1\.0\.0-rc\.([1-9][0-9]*)$/.exec(tag);
  if (!match || match[0] !== tag) throw new Error('Expected a v1.0.0-rc.N tag');
  const n = BigInt(match[1]);
  if (n === 10n || n === 11n) throw new Error(`${tag} is retired: never reuse it`);
  return n;
}

function nextTag(tag) {
  const n = rc(tag);
  return `v1.0.0-rc.${n === 9n ? 12n : n + 1n}`;
}

function requireNextTag(previous, tag) {
  rc(tag);
  const expected = nextTag(previous);
  if (tag !== expected) throw new Error(`Expected ${expected} after ${previous}, got ${tag}`);
}

function readTag(json) {
  const manifest = JSON.parse(json);
  if (Object.keys(manifest).length !== 1 || typeof manifest['.'] !== 'string') {
    throw new Error('Expected a root-only release manifest');
  }
  const tag = `v${manifest['.']}`;
  rc(tag);
  return tag;
}

function publishedPrerelease(release, tag) {
  return release.tag_name === tag && release.draft === false && release.prerelease === true &&
    typeof release.published_at === 'string' && release.published_at.length > 0;
}

function exactReleaseFiles(paths) {
  return paths.length === releaseFiles.length && releaseFiles.every(path => paths.includes(path));
}

async function reviewedPR(api, git, repo, actor, merge, tag) {
  if (!actor) throw new Error('Set the repository variable RELEASE_PLEASE_ACTOR');
  const prs = (await api(`commits/${merge}/pulls`)).filter(pr =>
    pr.merged_at && pr.merge_commit_sha === merge && pr.base.ref === 'main' &&
    pr.base.repo.full_name === repo && pr.head.ref === releaseBranch &&
    pr.head.repo?.full_name === repo && pr.labels.some(label => [pending, tagged].includes(label.name)));
  if (prs.length !== 1) throw new Error(`No unique merged Release Please PR for ${tag} at ${merge}`);
  const pr = prs[0];
  if (!shaPattern.test(pr.head.sha) || !Number.isSafeInteger(pr.number)) throw new Error('Invalid release PR identity');
  if (pr.user?.login?.toLowerCase() !== actor.toLowerCase()) {
    throw new Error(`Release PR #${pr.number} was not authored by RELEASE_PLEASE_ACTOR`);
  }
  // Ask for one extra entry so an oversized file list can't be truncated to the allowed set.
  const files = await api(`pulls/${pr.number}/files?per_page=${releaseFiles.length + 1}`);
  if (!exactReleaseFiles(files.map(file => file.filename)) ||
      files.some(file => !['added', 'modified'].includes(file.status))) {
    throw new Error(`Release PR #${pr.number} must change only the manifest and changelog`);
  }
  for (const file of reviewedFiles) {
    const reviewed = await api(`contents/${file}?ref=${pr.head.sha}`);
    if (reviewed.type !== 'file' || reviewed.sha !== git('rev-parse', `${merge}:${file}`)) {
      throw new Error(`Merged ${file} does not match the reviewed release PR #${pr.number}`);
    }
  }
  return pr.number;
}

function requireReviewedTree(git, merge, source) {
  for (const file of reviewedFiles) {
    if (git('rev-parse', `${merge}:${file}`) !== git('rev-parse', `${source}:${file}`)) {
      throw new Error(`Source ${file} does not match the reviewed release merge`);
    }
  }
}

async function plan({ api, git, repo, actor, head, mode }) {
  const explicit = mode === 'publish' || mode === 'rehearse';
  if ((await api('git/ref/heads/main')).object.sha !== head) {
    if (explicit) throw new Error('main advanced; start a fresh dispatch on main');
    return {};
  }
  if (!shaPattern.test(head) || git('rev-parse', 'HEAD') !== head) throw new Error('Expected the workflow commit');

  const tag = readTag(git('show', `${head}:${manifestFile}`));
  const merge = git('log', '--first-parent', '-1', '--format=%H', head, '--', manifestFile);
  const release = await api(`releases/tags/${tag}`, true);
  const ref = await api(`git/ref/tags/${tag}`, true);
  if (release && !publishedPrerelease(release, tag)) throw new Error(`${tag} is not a published prerelease`);

  if (tag === legacyTag) {
    if (!release || ref?.object.type !== 'commit' || ref.object.sha !== legacySource) {
      throw new Error(`Cannot find published bootstrap release ${tag} at ${legacySource}`);
    }
    git('merge-base', '--is-ancestor', legacySource, head);
    if (explicit) throw new Error('No pending reviewed prerelease to assemble');
    return { previous_source: legacySource, previous_tag: tag };
  }

  if (!shaPattern.test(merge)) throw new Error('Could not locate the merged release manifest');
  const parent = git('show', '-s', '--format=%P', merge);
  if (!shaPattern.test(parent) ||
      !exactReleaseFiles(git('diff', '--name-only', '--no-renames', '-z', parent, merge, '--').split('\0').slice(0, -1))) {
    throw new Error('Squash merge the release PR so one commit changes only the manifest and changelog');
  }
  requireNextTag(readTag(git('show', `${parent}:${manifestFile}`)), tag);
  const pr = await reviewedPR(api, git, repo, actor, merge, tag);

  if (release) {
    if (!ref || ref.object.type !== 'commit' || !shaPattern.test(ref.object.sha)) throw new Error(`Missing lightweight release tag ${tag}`);
    const { parents } = await api(`git/commits/${ref.object.sha}`);
    if (parents.length !== 1 || !shaPattern.test(parents[0].sha)) throw new Error(`Invalid source parent for ${tag}`);
    const source = parents[0].sha;
    git('merge-base', '--is-ancestor', merge, source);
    git('merge-base', '--is-ancestor', source, head);
    requireReviewedTree(git, merge, source);
    if (explicit) throw new Error(`${tag} is already published; do not republish it`);
    return { previous_source: source, previous_tag: tag, release_pr: pr };
  }
  if (ref) throw new Error(`${tag} already exists without a published release. Verify the tag and follow metadata-only recovery.`);
  if (!explicit && (mode !== 'push' || head !== merge)) {
    console.log(`${tag} is pending; next release PR blocked. To retry, dispatch publish on main.`);
    return {};
  }
  requireReviewedTree(git, merge, head);
  return { version: tag, release_pr: pr, release_merge: merge };
}

function protectProposal(manifest, previous, checkMain) {
  if (manifest.releasedVersions['.']?.toString() !== previous.slice(1)) {
    throw new Error('Release Please did not load the tested manifest');
  }
  const build = manifest.buildPullRequests.bind(manifest);
  manifest.buildPullRequests = async () => {
    const prs = await build();
    for (const pr of prs) requireNextTag(previous, `v${pr.version?.toString()}`);
    return await checkMain() ? prs : [];
  };
}

async function verifyProposalCredential(actor, token, readUser) {
  if (!actor) throw new Error('Set the repository variable RELEASE_PLEASE_ACTOR');
  if (!token) throw new Error('Set the repository secret RELEASE_PLEASE_TOKEN for release PRs');
  if ((await readUser(token)).login?.toLowerCase() !== actor.toLowerCase()) {
    throw new Error('RELEASE_PLEASE_TOKEN does not belong to RELEASE_PLEASE_ACTOR');
  }
}

async function main() {
  const { GITHUB_API_URL, GITHUB_REPOSITORY: repo, GITHUB_SHA: head, GITHUB_REF,
    GITHUB_EVENT_NAME, GITHUB_OUTPUT, GITHUB_STEP_SUMMARY, GH_TOKEN, RELEASE_PLEASE_TOKEN } = process.env;
  const actor = process.env.RELEASE_PLEASE_ACTOR?.trim();
  if (repo !== 'tinkle-org/syntra-go' || GITHUB_REF !== 'refs/heads/main') throw new Error('Release automation requires upstream main');
  const [command, mode] = process.argv.slice(2);
  const read = async (path, token, missing = false) => {
    const response = await fetch(`${GITHUB_API_URL}/${path}`, {
      headers: { Authorization: `Bearer ${token}`, Accept: 'application/vnd.github+json' },
      redirect: 'error', signal: AbortSignal.timeout(30_000),
    });
    if (missing && response.status === 404) return null;
    if (!response.ok) throw new Error(`GitHub read ${path} failed (${response.status})`);
    return response.json();
  };
  const api = (path, missing) => read(`repos/${repo}/${path}`, GH_TOKEN, missing);
  const git = (...args) => execFileSync('git', args, { encoding: 'utf8' }).trim();
  const state = await plan({ api, git, repo, actor, head, mode: GITHUB_EVENT_NAME === 'push' ? 'push' : mode });
  if (command === 'plan') {
    for (const [key, value] of Object.entries(state)) appendFileSync(GITHUB_OUTPUT, `${key}=${value}\n`);
    if (state.version) {
      const rust = JSON.parse(git('show', `${head}:syntra-rust.json`));
      appendFileSync(GITHUB_STEP_SUMMARY,
        `Reviewed Go release: **${state.version}** from #${state.release_pr} (squash \`${state.release_merge}\`).\n\n` +
        `Tested Go source: \`${head}\`. Rust pin: \`${rust.tag}\` at \`${rust.source_commit}\`.\n`);
    }
    return;
  }
  if (command !== 'propose') throw new Error('Expected plan or propose');
  if (!state.previous_source) return;
  await verifyProposalCredential(actor, RELEASE_PLEASE_TOKEN, token => read('user', token));
  const { GitHub, Manifest } = require(resolve('release-please-tool/node_modules/release-please'));
  const [owner, name] = repo.split('/');
  const github = await GitHub.create({ owner, repo: name, defaultBranch: 'main', token: RELEASE_PLEASE_TOKEN });
  const checkMain = async () => {
    if ((await api('git/ref/heads/main')).object.sha === head) return true;
    console.log('main advanced; leaving release PR updates to its CI run');
    return false;
  };
  // The versioned tag is a packaging child off main. Stop the changelog at its tested parent.
  const manifest = await Manifest.fromManifest(github, 'main', configFile, manifestFile,
    { lastReleaseSha: state.previous_source }, '.', nextTag(state.previous_tag).slice(1));
  protectProposal(manifest, state.previous_tag, checkMain);
  if (!await checkMain()) return;
  if (state.release_pr) {
    const pr = await github.getPullRequest(state.release_pr);
    if (pr.labels.includes(pending)) {
      // PR-only Release Please otherwise blocks on its old merged pending PR.
      await github.addIssueLabels([tagged], pr.number);
      await github.removeIssueLabels([pending], pr.number);
    }
  }
  await manifest.createPullRequests();
}

if (require.main === module) main().catch(error => {
  // Do not serialize upstream HTTP errors (which may contain credentials).
  console.error(error.message);
  process.exitCode = 1;
});

module.exports = { nextTag, plan, protectProposal, verifyProposalCredential };
