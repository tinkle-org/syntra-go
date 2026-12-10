#!/usr/bin/env python3
"""Smoke all benchmarks and collect an advisory, same-host A/B report."""

import argparse
from pathlib import Path
import os
import re
import subprocess
import sys


MODULE = "github.com/tinkle-org/syntra-go"
SAMPLES = 10
BENCHTIME = "100ms"
SUITE = {
    ".": (
        "BenchmarkWire/ScanFrameTags/request/1KiB",
        "BenchmarkWire/MarshalFrame/request/1KiB",
        "BenchmarkWire/UnmarshalFrame/request/1KiB",
        "BenchmarkWire/RoundTrip/request/1KiB",
        "BenchmarkSessionHeaderValidation",
        "BenchmarkSessionLoopback/1KiB/Serial",
        "BenchmarkSessionLoopback/near1MiB/Workers16",
        "BenchmarkSessionCoreHandshake",
        "BenchmarkSessionHandshake",
    ),
    "./securechannel": (
        "BenchmarkAppendContext/returning",
        "BenchmarkHandshakeAndConfirm/NK",
        "BenchmarkHandshakeAndConfirm/NKpsk0",
        "BenchmarkRecordWarm/bootstrap/1024/client-to-server",
        "BenchmarkRecordWarm/returning/1024/server-to-client",
    ),
    "./transport/ordered": ("BenchmarkPrefixPreallocated",),
    "./transport/tcp": (
        "BenchmarkTCPDialReady/bootstrap",
        "BenchmarkTCPDialReady/returning",
        "BenchmarkTCPEcho/1KiB",
        "BenchmarkTCPNotify/drained",
        "BenchmarkTCPNotify/client-pending",
    ),
}


def package_name(path):
    return MODULE if path == "." else MODULE + path[1:]


def selector(cases):
    # Go's -bench splits / and | outside parenthesized regex groups.
    return "|".join("/".join(f"^{re.escape(part)}$" for part in name.split("/")) for name in cases)


def benchmark_rows(output):
    package = None
    rows = set()
    for line in output.splitlines():
        if line.startswith("pkg: "):
            package = line.removeprefix("pkg: ")
        elif line.startswith("--- SKIP:"):
            raise ValueError(f"benchmark skipped: {line}")
        elif re.match(r"^Benchmark\S+\s", line):
            name, count, *metrics = line.split()
            name = re.sub(r"-[0-9]+$", "", name)
            if not package or not count.isdecimal() or int(count) < 1 or len(metrics) % 2:
                raise ValueError(f"invalid benchmark row: {line}")
            if not {"ns/op", "B/op", "allocs/op"}.issubset(metrics[1::2]):
                raise ValueError(f"missing standard benchmark metrics: {line}")
            row = (package, name)
            if row in rows:
                raise ValueError(f"duplicate benchmark row: {row}")
            rows.add(row)
    return rows


def require_rows(label, rows, expected, *, exact):
    missing = expected - rows
    unexpected = rows - expected if exact else set()
    if missing or unexpected:
        raise ValueError(f"{label}: missing {sorted(missing)}; unexpected {sorted(unexpected)}")


def run_bench(tree, packages, pattern, duration, raw):
    cmd = [
        "go", "test", "-mod=readonly", "-run", "^$", "-bench", pattern, "-benchmem",
        "-count=1", "-cpu=1", f"-benchtime={duration}", "-timeout=5m", *packages,
    ]
    result = subprocess.run(cmd, cwd=tree, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    with raw.open("a") as stream:
        stream.write(result.stdout)
    if result.returncode:
        print(result.stdout, file=sys.stderr)
        result.check_returncode()
    return benchmark_rows(result.stdout)


def describe(tree):
    sha = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=tree, text=True).strip()
    dirty = subprocess.check_output(["git", "status", "--porcelain"], cwd=tree, text=True).strip()
    return f"`{sha}`" + (" (dirty working tree)" if dirty else "")


def ffi_base(tree):
    return (
        (tree / "syntra-rust.json").is_file() and (tree / "syntra_uniffi.go").is_file()
        and not (tree / "securechannel").exists() and not (tree / "wire_benchmark_test.go").exists()
    )


def append(path, text):
    with path.open("a") as stream:
        stream.write(text)


def collect(candidate, base, out):
    summary = out / "summary.md"
    go_version = subprocess.check_output(["go", "version"], cwd=candidate, text=True).strip()
    append(summary, "## Syntra Go benchmarks (timings advisory)\n\n")
    append(summary, f"- Tested candidate: {describe(candidate)}\n")
    if base:
        append(summary, f"- Event base: {describe(base)}\n")
    append(summary, f"- `{go_version}`, CGO disabled, `-cpu=1`, {SAMPLES} samples of `{BENCHTIME}` per measured case.\n\n")

    if base and ffi_base(base):
        append(summary, "The event base is the Rust FFI SDK and has no comparable pure-Go suite. Collecting a candidate baseline only.\n\n")
        base = None
    elif base:
        if subprocess.check_output(["go", "version"], cwd=base, text=True).strip() != go_version:
            raise ValueError("base and candidate selected different Go toolchains")
    else:
        append(summary, "No comparison base supplied; collecting a candidate baseline only.\n\n")

    expected = {(package_name(pkg), name) for pkg, cases in SUITE.items() for name in cases}
    smoke = run_bench(candidate, ["./..."], ".", "1x", out / "smoke.txt")
    require_rows("all-package smoke", smoke, expected, exact=False)
    append(summary, f"All-package smoke executed {len(smoke)} benchmark cases at `1x`.\n\n")

    sides = [("candidate", candidate)]
    if base:
        sides.insert(0, ("base", base))
    base_rows = set()
    for n in range(SAMPLES):
        print(f"Collecting benchmark sample {n + 1}/{SAMPLES}", flush=True)
        for label, tree in sides if n % 2 == 0 else reversed(sides):
            for pkg, cases in SUITE.items():
                wanted = {(package_name(pkg), name) for name in cases}
                if label == "base" and not (tree / pkg).is_dir():
                    rows = set()  # The candidate can introduce a new package.
                else:
                    rows = run_bench(tree, [pkg], selector(cases), BENCHTIME, out / f"{label}.txt")
                if label == "base" and n == 0:
                    require_rows(f"{label} {pkg}", rows, wanted & rows, exact=True)
                    base_rows |= rows
                else:
                    require_rows(f"{label} {pkg}", rows, wanted if label == "candidate" else wanted & base_rows, exact=True)
        if base and not base_rows:
            raise ValueError("no shared benchmark cases with the pure-Go base")

    if base and expected - base_rows:
        append(summary, "Candidate-only cases (no comparison):\n\n")
        for pkg, name in sorted(expected - base_rows):
            append(summary, f"- `{pkg}: {name}`\n")
        append(summary, "\n")
    report = out / "benchstat.txt"
    with report.open("w") as stream:
        subprocess.run(
            ["benchstat", "-filter", ".unit:(ns/op OR B/op OR allocs/op)", *[f"{label}.txt" for label, _ in sides]],
            cwd=out, stdout=stream, check=True,
        )
    append(summary, f"```text\n{report.read_text()}```\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("candidate", type=Path)
    parser.add_argument("output", type=Path, help="new directory for raw samples and the report")
    parser.add_argument("--base", type=Path)
    args = parser.parse_args()
    os.environ.update(CGO_ENABLED="0", GOWORK="off", GOFLAGS="")
    os.environ.setdefault("GOTOOLCHAIN", "local")
    out = args.output.resolve()
    out.mkdir(parents=True)
    try:
        collect(args.candidate.resolve(), args.base.resolve() if args.base else None, out)
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        print(f"Benchmark execution or validation failed: {error}", file=sys.stderr)
        append(out / "summary.md", "\nBenchmark execution or validation failed. See job logs and any raw artifacts.\n")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
