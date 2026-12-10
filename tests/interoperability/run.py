#!/usr/bin/env python3
"""Build the pinned Rust fixture and require every selected Go test result."""

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import zipfile
from datetime import datetime, timezone
from pathlib import Path

FIXTURE = Path(__file__).resolve().parent
ROOT = FIXTURE.parents[1]
MSVC = {"amd64": "x86_64-pc-windows-msvc", "arm64": "aarch64-pc-windows-msvc"}


def capture(*command, **kwargs):
    return subprocess.check_output(command, encoding="utf-8", **kwargs).strip()


def run(*command, **kwargs):
    subprocess.run(command, check=True, **kwargs)


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def require(condition, message):
    if not condition:
        raise SystemExit(message)


def read_pin():
    pin = json.loads((ROOT / "syntra-rust.json").read_text(encoding="utf-8"))
    formats = {
        "source_commit": r"[a-f0-9]{40}",
        "cargo_lock_sha256": r"[a-f0-9]{64}",
        "tag": r"syntra-net-v[0-9]+\.[0-9]+\.[0-9]+(?:-rc\.[0-9]+)?",
    }
    require(pin.keys() == formats.keys() and all(
        isinstance(pin[key], str) and re.fullmatch(pattern, pin[key])
        for key, pattern in formats.items()
    ), "Invalid Rust reference pin in syntra-rust.json")
    return pin


def require_go_tests(report, suite, package, tags, env, run_pattern=None):
    file_prefix = "" if suite in {"all", "tcp-terminal"} else f"{suite}-"
    events = report / f"{file_prefix}events.jsonl"
    args = ["go", "test", "-mod=readonly", "-count=1", "-timeout=3m", "-json"]
    if tags:
        args.append(f"-tags={tags}")
    if run_pattern:
        args.extend(("-run", run_pattern))
    with events.open("wb") as stream:
        go = subprocess.run([*args, package], env=env, stdout=stream)
    check = subprocess.run([sys.executable, "-B", FIXTURE / "check-matrix.py", events,
                            report / f"{file_prefix}matrix.json", suite])
    if go.returncode or check.returncode:
        print(events.read_text(encoding="utf-8"), flush=True)
        return False
    return True


def export_reference(git, commit, archive, reference):
    # git archive can apply working-tree line endings, even for an exact SHA.
    # Keep the exported lockfile's byte-for-byte digest independent of the runner.
    run(*git, "-c", "core.autocrlf=false", "-c", "core.eol=lf",
        "archive", "--format=zip", f"--output={archive}", commit)
    with zipfile.ZipFile(archive) as source:
        require(source.comment == commit.encode("ascii"), "Git archive does not identify the Rust pin")
        source.extractall(reference)


def interop(args, pin, work, report):
    commit = pin["source_commit"]
    git = ("git", "-C", Path(args.rust_repo).resolve())
    require(capture(*git, "rev-parse", "--verify", f"{commit}^{{commit}}") == commit,
            f"Reference checkout must contain pinned Rust commit {commit}")
    go_commit = capture("git", "rev-parse", "HEAD")
    if args.ci:
        require(go_commit == os.environ["GITHUB_SHA"], "Go HEAD does not match the CI event SHA")
        require(capture(*git, "rev-parse", "HEAD") == commit, "Rust HEAD does not match the pin")
        run(*git, "fetch", "--no-tags", "--depth=1", "origin", f"refs/tags/{pin['tag']}")
        require(capture(*git, "rev-parse", "FETCH_HEAD^{commit}") == commit,
                "Rust reference tag does not point to the pinned commit")

    archive = work / "reference.zip"
    reference = work / "reference"
    export_reference(git, commit, archive, reference)
    lock = reference / "Cargo.lock"
    require(digest(lock) == pin["cargo_lock_sha256"], "Cargo.lock digest does not match the Rust pin")
    run(sys.executable, "-B", FIXTURE / "test_evidence.py")
    run(sys.executable, "-B", ROOT / "tests/schema/check-reference.py", reference)
    run(sys.executable, "-B", FIXTURE / "check-reference-links.py", reference, commit)

    channel = re.findall(r'^channel = "([0-9]+\.[0-9]+\.[0-9]+)"$',
                         (reference / "rust-toolchain.toml").read_text(encoding="utf-8"), re.M)
    require(len(channel) == 1, "Missing exact Rust toolchain pin")
    channel = channel[0]
    windows_target = MSVC.get(args.windows_arch)
    toolchain = f"{channel}-{windows_target}" if windows_target else channel
    go_env = {**os.environ, "CGO_ENABLED": os.environ.get("CGO_ENABLED", "0"), "GOWORK": "off"}
    if windows_target:
        # Keep the untagged proof untagged even when the caller has saved GOFLAGS.
        go_env.update(CGO_ENABLED="0", GOENV="off", GOFLAGS="", GOTOOLCHAIN="local")
    go_platform = json.loads(capture("go", "env", "-json", "GOHOSTOS", "GOHOSTARCH",
                                     "GOOS", "GOARCH", "CGO_ENABLED", env=go_env))
    if windows_target:
        require(all(go_platform[key] == value for key, value in (
            ("GOHOSTOS", "windows"), ("GOOS", "windows"),
            ("GOHOSTARCH", args.windows_arch), ("GOARCH", args.windows_arch),
        )), f"Expected native windows/{args.windows_arch}, got {go_platform}")

    revisions = report / "revisions.txt"
    revisions.write_text(
        f"UTC: {datetime.now(timezone.utc).isoformat()}\n"
        f"Go commit: {go_commit}\nRust commit: {commit}\nRust tag: {pin['tag']}\n"
        f"Rust archive SHA-256: {digest(archive)}\nRust Cargo.lock SHA-256: {digest(lock)}\n"
        f"Go environment: {json.dumps(go_platform, sort_keys=True)}\n"
        f"{capture('go', 'version', env=go_env)}\n{capture('git', 'status', '--short')}\n",
        encoding="utf-8",
    )

    native = stock = True
    tags = "syntra_interop"
    suite = "all"
    pattern = None
    if windows_target:
        stock = require_go_tests(report, "windows-stock", "./transport/tcp", "", go_env,
                                 "^TestTerminalTCPWindowsRejectsBeforeMutation$")
        native = require_go_tests(
            report, "windows-native", "./transport/tcp", "syntra_windows_receipts", go_env,
            "^Test(TCPDefaultClockHandshake|WindowsRawWrite(KernelBackpressure|FencesExpiredOrDeniedRepoll|"
            "PositiveLingerRefusesBeforeMutation)|TerminalTCP(ReceiptAttemptsWriteSideShutdown|QuiescenceUsesElapsedBudget))$",
        )
        tags += ",syntra_windows_receipts"
        suite = "tcp-terminal"
        pattern = "^Test(ChildLine|TerminalTCPMatrix)$"

    if args.ci:
        run("rustup", "toolchain", "install", toolchain, "--profile", "minimal")
    rust = ("rustup", "run", toolchain)
    rust_version = capture(*rust, "rustc", "-vV", cwd=reference)
    cargo_version = capture(*rust, "cargo", "--version", cwd=reference)
    require(f"release: {channel}" in rust_version.splitlines() and
            cargo_version.split()[:2] == ["cargo", channel], "Rust toolchain versions do not match the reference")
    require(not windows_target or f"host: {windows_target}" in rust_version.splitlines(),
            f"Expected Rust host {windows_target}, got:\n{rust_version}")
    with revisions.open("a", encoding="utf-8") as stream:
        stream.write(f"Rust toolchain: {toolchain}\n{rust_version}\n{cargo_version}\n")
        if windows_target:
            stream.write(f"Windows SDK: {os.getenv('WindowsSDKVersion', 'not set')}\n"
                         f"MSVC tools: {os.getenv('VCToolsVersion', 'not set')}\n")
    print(revisions.read_text(encoding="utf-8"), flush=True)

    # Use the original example/dev graph (including Rustls); do not edit the
    # exported manifest or lockfile. Only copy the fixture into the export.
    name = "syntra-go-interop"
    example = reference / "crates" / "syntra-net" / "examples" / name
    example.mkdir()
    shutil.copyfile(FIXTURE / "peer.rs", example / "main.rs")
    shutil.copyfile(FIXTURE / "terminal.rs", example / "terminal.rs")
    target_dir = work / "target"
    target_args = ("--target", windows_target) if windows_target else ()
    run(*rust, "cargo", "build", "--locked", "-p", "syntra-net", "--no-default-features",
        "--features", "tcp,websocket,tls-rustls", "--example", name,
        "--target-dir", target_dir, *target_args, cwd=reference)
    require(digest(lock) == pin["cargo_lock_sha256"], "Cargo build changed the pinned lockfile")
    executable_dir = target_dir / windows_target if windows_target else target_dir
    peer = executable_dir / "debug" / "examples" / (f"{name}.exe" if windows_target else name)
    with revisions.open("a", encoding="utf-8") as stream:
        stream.write(f"Rust fixture executable SHA-256: {digest(peer)}\n")
    passed = require_go_tests(report, suite, "./tests/interoperability", tags,
                              {**go_env, "SYNTRA_INTEROP_PEER": str(peer)}, pattern)
    return 0 if (stock and native and passed) else 1


def main():
    os.chdir(ROOT)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("rust_repo", nargs="?", default=os.environ.get("SYNTRA_RS_DIR", "../syntra-rs"))
    parser.add_argument("--github-reference-output", action="store_true")
    parser.add_argument("--ci", action="store_true")
    parser.add_argument("--windows-arch", choices=MSVC)
    args = parser.parse_args()
    pin = read_pin()
    if args.github_reference_output:
        with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as output:
            print(f"sha={pin['source_commit']}", file=output)
        return 0
    require((os.name == "nt") == bool(args.windows_arch),
            "Windows candidate evidence requires native Windows and --windows-arch")
    with tempfile.TemporaryDirectory(prefix="si-", dir=os.getenv("RUNNER_TEMP")) as temporary:
        work = Path(temporary)
        report = Path(os.environ.get("SYNTRA_INTEROP_REPORT_DIR", work / "report")).resolve()
        report.mkdir(parents=True, exist_ok=True)
        return interop(args, pin, work, report)


if __name__ == "__main__":
    sys.exit(main())
