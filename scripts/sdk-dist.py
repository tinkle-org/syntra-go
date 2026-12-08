#!/usr/bin/env python3
"""Verify both Linux archives in a real module ZIP and a Rust-free Go consumer."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import time
import unittest
from unittest import mock
import zipfile

from sdk_inputs import BINDINGS, LICENSE_FILES, LINKER, LINUX, PIN, REQUIRED_SOURCE, ROOT, digest, regular, rust_pin, source_hashes

VERSION = "v1.0.0-sdk-ci"
MIN_GO = "go1.23.12"
GATES = ["cgo", "race", "cgocheck2", "module-zip offline", "vendor offline"]
SDK_TESTS = {"TestSDKDualModeLoopback", "TestSDKDefaultDenyDoesNotDispatch",
             "TestSDKHandlerPanicAndNilReply", "TestSDKLateHandlerDeadlineAndRetainedClose",
             "TestSDKGuardedRequestPolicyCallbacks", "TestSDKGuardedPrepareTerminalError",
             "TestSDKGuardedHostPolicyCallbacks", "TestSDKGuardedCancelObserver",
             "TestSDKHostPolicyLifecycleAndEmptyHello",
             "TestSDKHostPolicyTryNotifyTerminalErrorAndObserveCancel"}
CONSUMER_DIR = "./scripts/sdk-consumer"
CONSUMER_MODULE = "github.com/tinkle-org/syntra-go"  # Imported by the fixture as-is.
CONSUMER_FIXTURES = ("request_policy_test.go", "host_policy_test.go")
CONSUMER_TESTS = {"TestTCPRequestTimingAndTerminalReceipt", "TestTCPHostPolicyLifecycleLimitsNotifyAndCancel"}


def check_archives(inputs, source, commit, *, release=False, local=False):
    """Return validated inputs without changing the snapshot or replacing checked-in files."""
    hashes = None if local else source_hashes(source)
    pin = None if local else rust_pin(source)
    build_commit = None if release or local else commit
    archives = {}
    artifacts = {}
    for arch, target in LINUX.items():
        name = f"libsyntra_go_linux_{arch}"
        archive = inputs / f"{name}.a"
        metadata = inputs / f"{name}.json"
        if not archive.is_file() or archive.is_symlink():
            raise SystemExit(f"Expected regular archive: {archive}")
        size = archive.stat().st_size
        with archive.open("rb") as stream:
            if not 8 < size <= 100 * 1024**2 or stream.read(8) != b"!<arch>\n":
                raise SystemExit(f"Expected a nonempty static archive <= 100 MiB: {archive}")
        artifacts[archive.name] = digest(archive)
        artifacts[metadata.name] = None
        archives[arch] = archive
        if local:
            continue
        if not metadata.is_file() or metadata.is_symlink():
            raise SystemExit(f"Expected regular manifest: {metadata}")
        raw = metadata.read_bytes()
        manifest = json.loads(raw)
        if not isinstance(manifest, dict) or manifest.get("rust") != pin:
            raise SystemExit(f"Rust pin mismatch: {metadata}")
        recorded = manifest.get("source_commit")
        if (not isinstance(recorded, str) or not re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", recorded)
                or (build_commit is not None and recorded != build_commit)):
            raise SystemExit(f"Build commit mismatch: {metadata}")
        build_commit = recorded
        if (manifest.get("target") != target or manifest.get("profile") != "release" or
                manifest.get("archive") != archive.name or manifest.get("bytes") != size or
                manifest.get("sha256") != artifacts[archive.name]):
            raise SystemExit(f"Archive/provenance mismatch: {archive}")
        if manifest.get("source_sha256") != hashes:
            raise SystemExit(f"Source/provenance mismatch: {metadata}")
        artifacts[metadata.name] = hashlib.sha256(raw).hexdigest()

    for name, expected in artifacts.items():
        path = source / name
        if release or path.exists() or path.is_symlink():
            if expected is None or not path.is_file() or path.is_symlink() or digest(path) != expected:
                hint = "" if release or local else "; for a release commit use --release with the original bundle"
                raise SystemExit(f"Snapshot must contain the exact verified input: {name}{hint}")
    return archives, {name: sha for name, sha in artifacts.items() if sha is not None}, build_commit


def copy_working_tree(source):
    """Copy current tracked and unignored new files, omitting working-tree deletions."""
    paths = subprocess.check_output(["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard"], cwd=ROOT)
    for name in set(os.fsdecode(paths).split("\0")) - {""}:
        path = ROOT / name
        if path.parent.resolve() != path.parent or not (path.is_file() or path.is_symlink()):
            continue
        destination = source / name
        destination.parent.mkdir(exist_ok=True, parents=True)
        shutil.copyfile(path, destination, follow_symlinks=False)


def git_snapshot(source, work, commit):
    """Fail if git archive omitted or rewrote anything from the committed tree."""
    tarball = work / "head.tar"
    subprocess.run(["git", "archive", "--format=tar", f"--output={tarball}", commit], cwd=ROOT, check=True)
    subprocess.run(["tar", "-xf", tarball, "-C", source], check=True)
    tree = subprocess.check_output(["git", "ls-tree", "-rz", "--full-tree", commit], cwd=ROOT)
    for entry in tree.split(b"\0")[:-1]:
        meta, name = entry.split(b"\t", 1)
        mode, kind, oid = meta.split()
        if kind != b"blob" or mode not in (b"100644", b"100755"):
            raise SystemExit(f"Expected a regular Git blob: {os.fsdecode(name)}")
        file = regular(source / os.fsdecode(name))
        actual = subprocess.check_output(["git", "hash-object", "--no-filters", "--", file], cwd=ROOT).strip()
        if actual != oid:
            raise SystemExit(f"Git archive changed the contents of {os.fsdecode(name)}")


def check_proofs(inputs, commit, pin, artifacts, zip_hash):
    """Match the two original CI reports to this Go tree and artifact bundle."""
    run = None
    for arch in LINUX:
        path = regular(inputs / f"sdk-verify-{arch}.json")
        report = json.loads(path.read_bytes())
        expected = {"snapshot": "prep", "tree_commit": commit, "source_commit": commit,
                    "rust": pin, "artifact_sha256": artifacts, "module_zip_sha256": zip_hash, "passed": GATES,
                    "go": f"go version {MIN_GO} linux/{arch}"}
        if not isinstance(report, dict) or any(report.get(key) != value for key, value in expected.items()):
            raise SystemExit(f"Preparation report does not match this module: {path}")
        identity = (report.get("run_id"), report.get("run_attempt"))
        if not all(isinstance(v, str) and re.fullmatch(r"[1-9][0-9]*", v) for v in identity) or (run and identity != run):
            raise SystemExit(f"Preparation reports must come from the same CI run and attempt: {path}")
        run = identity


def package(inputs, work, *, release=False, local=False):
    """Build a file proxy from Git HEAD or an explicitly local working-tree snapshot."""
    source = work / "source"
    source.mkdir()
    commit = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()
    if local:
        copy_working_tree(source)
    else:
        git_snapshot(source, work, commit)
    archives, artifacts, build_commit = check_archives(inputs, source, commit, release=release, local=local)
    if release:
        parents = subprocess.check_output(["git", "show", "-s", "--format=%P", commit], cwd=ROOT, text=True).split()
        if parents != [build_commit]:
            raise SystemExit("Release commit must be a direct child of the verified Go build commit")
        changes = subprocess.check_output(["git", "diff", "--name-status", "--no-renames", "--ignore-submodules=none", "-z",
                                           build_commit, commit], cwd=ROOT).split(b"\0")
        expected = {(b"A", os.fsencode(name)) for name in artifacts}
        if len(changes) != 2 * len(expected) + 1 or set(zip(changes[::2], changes[1::2])) != expected:
            raise SystemExit("Release commit must add only the verified archive and manifest pairs")
    # Keep committed artifact bytes intact. Overlay only missing files in a prep/local snapshot.
    for name in artifacts:
        if not (source / name).exists():
            shutil.copyfile(inputs / name, source / name)
    date = subprocess.check_output(["git", "show", "-s", "--format=%cI", build_commit or commit], cwd=ROOT, text=True).strip()
    proxy, module, archive_zip = make_proxy(source, work, artifacts, date)
    if release:
        check_proofs(inputs, build_commit, rust_pin(source), artifacts, digest(archive_zip))
    return source, proxy, module, archive_zip, archives, artifacts, build_commit, commit


def check_zip_licenses(archive, prefix, source):
    """Require the reviewed license and notice bytes in the consumer ZIP."""
    for name in LICENSE_FILES:
        try:
            content = archive.read(f"{prefix}/{name}")
        except KeyError:
            raise SystemExit(f"Module ZIP is missing {name}") from None
        if content != regular(source / name).read_bytes():
            raise SystemExit(f"Module ZIP changed {name}")


def make_proxy(source, work, artifacts, date, version=VERSION):
    """Write the Go proxy files and assert the ZIP kept the native package files."""
    env = {**os.environ, "GOENV": "off", "GOFLAGS": "", "GOTOOLCHAIN": "local", "GOWORK": "off"}
    module = json.loads(subprocess.check_output(["go", "mod", "edit", "-json"], cwd=source, env=env))["Module"]["Path"]
    if module != CONSUMER_MODULE:
        raise SystemExit(f"Consumer fixture imports {CONSUMER_MODULE}; refusing candidate module {module}")
    proxy = work / "proxy"
    entry = proxy / module / "@v"
    entry.mkdir(parents=True)
    shutil.copyfile(source / "go.mod", entry / f"{version}.mod")
    (entry / f"{version}.info").write_text(json.dumps({"Version": version, "Time": date}) + "\n")
    archive_zip = entry / f"{version}.zip"

    tool = work / "ziptool"
    tool.mkdir()
    (tool / "go.mod").write_text("module example.test/sdk-zip\n\ngo 1.25.0\n\nrequire golang.org/x/mod v0.37.0\n")
    subprocess.run(["go", "run", "-mod=mod", source / "scripts/sdk-module-zip.go", module, version,
                    source, archive_zip], cwd=tool, env=env, check=True)
    with zipfile.ZipFile(archive_zip) as archive:
        for file in (*BINDINGS, LINKER, "syntra_sdk_guard.go", PIN, *artifacts):
            archive.getinfo(f"{module}@{version}/{file}")
        check_zip_licenses(archive, f"{module}@{version}", source)
    return proxy, module, archive_zip


def zip_hashes(path):
    """Compare file contents without relying on the proxy's ZIP compression or order."""
    hashes = {}
    with zipfile.ZipFile(path) as archive:
        for member in archive.infolist():
            if member.is_dir():
                continue
            if member.filename in hashes:
                raise SystemExit(f"Duplicate module ZIP entry: {member.filename}")
            with archive.open(member) as stream:
                hashes[member.filename] = hashlib.file_digest(stream, "sha256").hexdigest()
    return hashes


def verify_public(version):
    """Check what the public proxy serves against the already verified release tree."""
    if not re.fullmatch(r"v1\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)-rc\.[1-9][0-9]*", version):
        raise SystemExit("Expected a version like v1.0.0-rc.10")
    with tempfile.TemporaryDirectory(prefix="syntra-sdk-public-") as tmp:
        work = Path(tmp)
        source = work / "source"
        source.mkdir()
        commit = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()
        git_snapshot(source, work, commit)
        _, artifacts, _ = check_archives(source, source, commit, release=True)
        date = subprocess.check_output(["git", "show", "-s", "--format=%cI", commit], cwd=ROOT, text=True).strip()
        _, module, expected_zip = make_proxy(source, work, artifacts, date, version)
        env = {**os.environ, "GOENV": "off", "GOFLAGS": "", "GOWORK": "off", "GOTOOLCHAIN": "local",
               "GOPATH": str(work / "gopath"), "GOMODCACHE": str(work / "cache"), "GOVCS": "*:off",
               "GOPROXY": "https://proxy.golang.org", "GOSUMDB": "sum.golang.org",
               "GOPRIVATE": "", "GONOSUMDB": "", "GONOPROXY": "", "GOINSECURE": ""}
        for attempt in range(6):
            result = subprocess.run(["go", "mod", "download", "-json", f"{module}@{version}"],
                                    cwd=work, env=env, text=True, capture_output=True, timeout=60)
            if not result.returncode:
                break
            if attempt == 5 or not any(code in result.stdout for code in ("404 Not Found", "410 Gone")):
                raise SystemExit(result.stdout + result.stderr)
            time.sleep(15)
        info = json.loads(result.stdout)
        if (info.get("Path") != module or info.get("Version") != version
                or not all(info.get(key, "").startswith("h1:") for key in ("Sum", "GoModSum"))
                or info.get("Origin", {}).get("Hash", commit) != commit):
            raise SystemExit("Unexpected public module identity or missing checksums")
        if (digest(Path(info["GoMod"])) != digest(source / "go.mod")
                or zip_hashes(Path(info["Zip"])) != zip_hashes(expected_zip)):
            raise SystemExit("Public module files do not match the verified Git tree; do not move the tag")
        print(f"Verified {module}@{version} at {commit}: {info['Sum']} {info['GoModSum']}")


def require_test_passes(result, expected):
    """Fail if a required test was absent or skipped even if go test succeeded."""
    print(result.stdout, end="", flush=True)
    result.check_returncode()
    passed = {event.get("Test") for event in map(json.loads, result.stdout.splitlines()) if event["Action"] == "pass"}
    if missing := expected - passed:
        raise SystemExit(f"Expected tests did not pass: {', '.join(sorted(missing))}")


def consumer(source, work, proxy, module, archive_zip, archive, go):
    """Download via the file proxy and exercise the API from the module cache and vendor."""
    # Only Go and the system C toolchain are needed. Drop ambient CGO flags,
    # workspace settings, Rust, and all loader search paths for the proof.
    env = {
        "PATH": f"{go.parent}:/usr/bin:/bin", "HOME": str(work),
        "GOENV": "off", "GOWORK": "off", "GOTOOLCHAIN": "local", "GOVCS": "*:off",
        "CGO_ENABLED": "1", "CC": "gcc", "GOCACHE": str(work / "mod-build"),
        "GOMODCACHE": str(work / "mod-cache"),
        "GOPROXY": f"{proxy.as_uri()},https://proxy.golang.org", "GONOSUMDB": module,
    }
    if any(shutil.which(name, path=env["PATH"]) for name in ("cargo", "rustc", "uniffi-bindgen-go")):
        raise SystemExit("Consumer test PATH must not expose Rust tools")
    cwd = work / "consumer"
    cwd.mkdir()

    def run(*args, capture=False):
        """Run Go with the isolated consumer environment."""
        return subprocess.run([go, *args], cwd=cwd, env=env, check=True, text=True,
                              stdout=subprocess.PIPE if capture else None).stdout

    def test(mode):
        print(f"Testing candidate consumer offline with -mod={mode}", flush=True)
        result = subprocess.run([go, "test", "-json", f"-mod={mode}", "-count=1", "-timeout=30s", "."],
                                cwd=cwd, env=env, text=True, stdout=subprocess.PIPE)
        require_test_passes(result, CONSUMER_TESTS)

    version = run("version", capture=True).strip()
    arch = archive.stem.rsplit("_", 1)[-1]
    if version != f"go version {MIN_GO} linux/{arch}":
        raise SystemExit(f"Expected minimum consumer {MIN_GO} for linux/{arch}; got {version}")
    for name in CONSUMER_FIXTURES:
        fixture = regular(source / CONSUMER_DIR / name)
        shutil.copyfile(fixture, cwd / fixture.name)
    run("mod", "init", "example.test/sdk-consumer")
    run("mod", "edit", f"-require={module}@{VERSION}")
    run("mod", "tidy")
    info = json.loads(run("mod", "download", "-json", f"{module}@{VERSION}", capture=True))
    if digest(Path(info["Zip"])) != digest(archive_zip):
        raise SystemExit("Consumer did not download the candidate module ZIP")

    # After fetching the graph, neither vendoring nor testing may download anything.
    env.update(GOPROXY="off", GOSUMDB="off")
    if digest(Path(info["Dir"]) / archive.name) != digest(archive):
        raise SystemExit("Module cache does not contain the tested archive")
    pkg = json.loads(run("list", "-mod=readonly", "-json", module, capture=True))
    if not {BINDINGS[0], LINKER} <= set(pkg.get("CgoFiles", [])):
        raise SystemExit("Consumer did not select the native binding")
    test("readonly")
    run("mod", "vendor")
    vendor = cwd / "vendor" / module
    if digest(vendor / archive.name) != digest(archive):
        raise SystemExit("Go vendoring did not copy the tested archive")
    for name in LICENSE_FILES:
        if digest(regular(vendor / name)) != digest(regular(Path(info["Dir"]) / name)):
            raise SystemExit(f"Go vendoring changed {name}")
    env.update(GOMODCACHE=str(work / "empty-mod-cache"), GOCACHE=str(work / "vendor-build"))
    test("vendor")
    return version


class ArtifactTests(unittest.TestCase):
    """Exercise prep and release checks without a compiler or real archives."""

    def test_candidate_module_must_match_consumer_import(self):
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            with mock.patch.object(subprocess, "check_output", return_value=b'{"Module":{"Path":"example.test/other"}}'):
                with self.assertRaisesRegex(SystemExit, "refusing candidate module example[.]test/other"):
                    make_proxy(work, work, {}, "")
            self.assertFalse((work / "proxy").exists())

    def test_public_zip_comparison_uses_file_contents(self):
        with tempfile.TemporaryDirectory() as tmp:
            one, two = (Path(tmp) / name for name in ("one.zip", "two.zip"))
            prefix = "example.test/sdk@v1.0.0-rc.10/"
            for path, compression in ((one, zipfile.ZIP_STORED), (two, zipfile.ZIP_DEFLATED)):
                with zipfile.ZipFile(path, "w", compression) as archive:
                    archive.writestr(prefix + "LICENSE", "license text")
            self.assertEqual(zip_hashes(one), zip_hashes(two))
            with zipfile.ZipFile(two, "w") as archive:
                archive.writestr(prefix + "LICENSE", "changed license text")
            self.assertNotEqual(zip_hashes(one), zip_hashes(two))

    def test_release_commit_bundle_from_shallow_checkout(self):
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            remote = work / "source"
            subprocess.run(["git", "init", "-q", remote], check=True)
            for _ in range(2):
                subprocess.run(["git", "-c", "user.name=CI", "-c", "user.email=ci@example.test", "commit",
                                "-qm", "test source", "--allow-empty"], cwd=remote, check=True)
            base = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=remote, text=True).strip()
            assemble, restore = work / "assemble", work / "restore"
            for checkout in (assemble, restore):
                subprocess.run(["git", "clone", "-q", "--depth=1", remote.as_uri(), checkout], check=True)
            inputs = work / "bundle-inputs"
            inputs.mkdir()
            for arch in LINUX:
                for suffix in ("a", "json"):
                    (inputs / f"libsyntra_go_linux_{arch}.{suffix}").write_text(arch)
            script = ["bash", ROOT / "scripts/sdk-release.sh"]
            bundle, output = work / "sdk.bundle", work / "outputs"
            quiet = {"stdout": subprocess.PIPE, "stderr": subprocess.PIPE}
            subprocess.run([*script, "assemble", inputs, bundle, "v1.0.0-rc.10"], cwd=assemble, check=True,
                           env={**os.environ, "GITHUB_OUTPUT": str(output), "GITHUB_STEP_SUMMARY": str(work / "summary")},
                           **quiet)
            candidate = output.read_text().strip().removeprefix("commit=")
            subprocess.run([*script, "import", bundle, candidate, base], cwd=restore, check=True, **quiet)
            wrong = subprocess.run([*script, "import", bundle, "a" * 40, base], cwd=restore, **quiet)
            self.assertNotEqual(wrong.returncode, 0)
            self.assertEqual(subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=restore,
                                                     text=True).strip(), base)
            tag = "refs/tags/v1.0.0-rc.10"
            subprocess.run(["git", "push", "origin", f"{candidate}:{tag}"], cwd=restore, check=True, **quiet)
            self.assertEqual(subprocess.check_output(["git", "rev-parse", "HEAD", tag], cwd=remote,
                                                     text=True).splitlines(), [base, candidate])
            duplicate = subprocess.run(["git", "push", "origin", f"{base}:{tag}"], cwd=restore, **quiet)
            self.assertNotEqual(duplicate.returncode, 0)

    def test_zip_requires_exact_license_materials(self):
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp)
            prefix = f"example.test/sdk@{VERSION}"
            archive = source / "module.zip"
            for name in LICENSE_FILES:
                (source / name).write_text(name)
            for omit, change in ((None, None), ("NOTICE.md", None), (None, "LICENSE-MPL-2.0")):
                with self.subTest(omit=omit, change=change):
                    with zipfile.ZipFile(archive, "w") as out:
                        for name in LICENSE_FILES:
                            if name != omit:
                                out.writestr(f"{prefix}/{name}", "changed" if name == change else name)
                    with zipfile.ZipFile(archive) as candidate:
                        if omit or change:
                            with self.assertRaisesRegex(SystemExit, re.escape(omit or change)):
                                check_zip_licenses(candidate, prefix, source)
                        else:
                            check_zip_licenses(candidate, prefix, source)

    def test_existing_release_files_must_match(self):
        """Accept exact inputs; reject stale, missing, or substituted release files."""
        with tempfile.TemporaryDirectory() as tmp:
            source, inputs = Path(tmp) / "source", Path(tmp) / "inputs"
            inputs.mkdir()
            for path in (source / name for name in REQUIRED_SOURCE):
                path.parent.mkdir(exist_ok=True, parents=True)
                path.touch()
            pin = {"tag": "syntra-ffi-v1.0.0-rc.10", "source_commit": "c" * 40, "cargo_lock_sha256": "d" * 64}
            (source / PIN).write_text(json.dumps(pin))
            commit = "a" * 40
            release_commit = "b" * 40
            for arch, target in LINUX.items():
                archive = inputs / f"libsyntra_go_linux_{arch}.a"
                archive.write_text(f"!<arch>\n{arch}")
                archive.with_suffix(".json").write_text(json.dumps({
                    "source_commit": commit, "rust": pin, "target": target, "profile": "release",
                    "archive": archive.name, "bytes": archive.stat().st_size,
                    "sha256": digest(archive), "source_sha256": source_hashes(source),
                }))

            check_archives(inputs, source, commit)
            for path in inputs.iterdir():
                shutil.copyfile(path, source / path.name)
            check_archives(inputs, source, commit)
            check_archives(inputs, source, release_commit, release=True)
            with self.assertRaisesRegex(SystemExit, "Build commit mismatch"):
                check_archives(inputs, source, release_commit)
            for path in inputs.iterdir():
                with self.subTest(path=path.name):
                    existing = source / path.name
                    existing.write_bytes(path.read_bytes() + b"\n")
                    for release in (False, True):
                        with self.assertRaisesRegex(SystemExit, "exact verified input"):
                            check_archives(inputs, source, commit, release=release)
                    existing.unlink()
                    with self.assertRaisesRegex(SystemExit, "exact verified input"):
                        check_archives(inputs, source, release_commit, release=True)
                    shutil.copyfile(path, existing)
            guard = source / "syntra_sdk_guard.go"
            guard.write_text("changed")
            with self.assertRaisesRegex(SystemExit, "Source/provenance mismatch"):
                check_archives(inputs, source, release_commit, release=True)
            guard.write_text("")
            (source / PIN).write_text(json.dumps({**pin, "source_commit": "e" * 40}))
            with self.assertRaisesRegex(SystemExit, "Rust pin mismatch"):
                check_archives(inputs, source, release_commit, release=True)

    def test_release_proofs_bind_both_lanes_to_prepared_bytes(self):
        with tempfile.TemporaryDirectory() as tmp:
            inputs = Path(tmp)
            pin, artifacts = {"source_commit": "c" * 40}, {"archive.a": "d" * 64}
            commit, zip_hash = "a" * 40, "b" * 64
            for arch in LINUX:
                report = {"snapshot": "prep", "tree_commit": commit, "source_commit": commit,
                          "rust": pin, "artifact_sha256": artifacts, "module_zip_sha256": zip_hash,
                          "go": f"go version {MIN_GO} linux/{arch}", "passed": GATES,
                          "run_id": "12", "run_attempt": "1"}
                (inputs / f"sdk-verify-{arch}.json").write_text(json.dumps(report))
            check_proofs(inputs, commit, pin, artifacts, zip_hash)
            with self.assertRaisesRegex(SystemExit, "does not match this module"):
                check_proofs(inputs, commit, pin, {"archive.a": "e" * 64}, zip_hash)
            (inputs / "sdk-verify-arm64.json").write_text(json.dumps({**report, "run_attempt": "2"}))
            with self.assertRaisesRegex(SystemExit, "same CI run and attempt"):
                check_proofs(inputs, commit, pin, artifacts, zip_hash)


def main():
    """Package and test with the selected architecture and Go toolchains."""
    parser = argparse.ArgumentParser(description=__doc__, epilog=(
        "Run on both Linux architectures with the same input pair. For --release, "
        "check out the release commit and pass the downloaded preparation bundle, not the checkout."))
    parser.add_argument("inputs", nargs="?", type=Path, help="directory containing both archives and native manifests")
    parser.add_argument("--consumer-go", type=Path, help="bin directory of the minimum Go toolchain")
    parser.add_argument("--report", type=Path)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--release", action="store_true", help="verify HEAD already contains the exact prepared inputs")
    mode.add_argument("--working-tree", action="store_true",
                      help="local only: verify current files with two raw Linux archives, without provenance")
    mode.add_argument("--self-test", action="store_true", help="run artifact validation regression tests")
    mode.add_argument("--public-version", help="check the version served by the public proxy against HEAD")
    args = parser.parse_args()
    if args.self_test:
        unittest.main(argv=[__file__])
        return
    if args.public_version:
        verify_public(args.public_version)
        return
    if not (args.inputs and args.consumer_go and args.report):
        parser.error("inputs, --consumer-go and --report are required for distribution verification")
    if args.working_tree and (os.environ.get("CI") or os.environ.get("GITHUB_ACTIONS")):
        parser.error("CI requires the Git HEAD snapshot")
    if args.release and args.inputs.resolve() == ROOT:
        parser.error("--release requires the independently prepared inputs, not the checkout")
    go = args.consumer_go.resolve() / "go"
    if not go.is_file():
        parser.error(f"no minimum Go toolchain at {go}")
    host = subprocess.check_output(["go", "env", "GOHOSTOS", "GOHOSTARCH"], cwd=ROOT, text=True).split()
    if host[0] != "linux" or host[1] not in LINUX:
        raise SystemExit("Distribution verification requires native Linux amd64 or arm64")
    with tempfile.TemporaryDirectory(prefix="syntra-sdk-") as tmp:
        work = Path(tmp)
        source, proxy, module, archive_zip, archives, artifacts, build_commit, head = package(
            args.inputs.resolve(), work, release=args.release, local=args.working_tree)
        env = {**os.environ, "GOENV": "off", "GOFLAGS": "", "CGO_ENABLED": "1", "GOWORK": "off",
               "GOTOOLCHAIN": "local", "GOOS": host[0], "GOARCH": host[1]}
        for flags, experiment in (([], ""), (["-race"], ""), ([], "cgocheck2")):
            result = subprocess.run(["go", "test", "-json", "-mod=readonly", "-count=1", *flags, ".", CONSUMER_DIR],
                                    cwd=source, env={**env, "GOEXPERIMENT": experiment}, text=True, stdout=subprocess.PIPE)
            require_test_passes(result, SDK_TESTS | CONSUMER_TESTS)
        version = consumer(source, work, proxy, module, archive_zip, archives[host[1]], go)
        report = {"snapshot": "working-tree" if args.working_tree else "release" if args.release else "prep",
                   "tree_commit": None if args.working_tree else head, "source_commit": build_commit,
                   "rust": None if args.working_tree else rust_pin(source),
                   "go": version, "artifact_sha256": artifacts, "module_zip_sha256": digest(archive_zip),
                   "run_id": os.environ.get("GITHUB_RUN_ID"), "run_attempt": os.environ.get("GITHUB_RUN_ATTEMPT"),
                   "passed": GATES}
        args.report.write_text(json.dumps(report, indent=2) + "\n")


if __name__ == "__main__":
    main()
