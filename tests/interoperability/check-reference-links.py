#!/usr/bin/env python3
"""Check pinned Rust source permalinks against the exported reference tree."""

import re
import sys
from functools import lru_cache
from pathlib import Path

PREFIX = "https://github.com/tinkle-org/syntra-rs/blob/"
PERMALINK = re.compile(r"([0-9a-f]{40})/([\w./-]+)#L([1-9]\d*)-L([1-9]\d*)")
ROOT = Path(__file__).resolve().parents[2]


def check(reference, commit, paths):
    @lru_cache
    def line_count(path):
        with path.open("rb") as source:
            return sum(1 for _ in source)

    count, errors = 0, []
    for path in paths:
        for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            for link in re.findall(re.escape(PREFIX) + r'[^\s)]*', line):
                count += 1
                location = f"{path}:{number}"
                match = PERMALINK.fullmatch(link[len(PREFIX):])
                if not match:
                    errors.append(f"{location}: expected commit/file#Lstart-Lend")
                    continue
                sha, file, start, end = match.groups()
                source = (reference / file).resolve()
                if sha != commit:
                    errors.append(f"{location}: Rust source link does not use the pinned commit")
                elif not source.is_relative_to(reference) or not source.is_file():
                    errors.append(f"{location}: no pinned Rust file at {file}")
                elif not int(start) <= int(end) <= line_count(source):
                    errors.append(f"{location}: invalid Rust line range {start}-{end} in {file}")
    return count, errors


def main(reference, commit):
    paths = [ROOT / "RC12-PARITY.md", *ROOT.glob("*.go")]
    for directory in ("connection", "internal", "securechannel", "transport", "tests/interoperability"):
        paths.extend(sorted((ROOT / directory).rglob("*.go")))
    paths.extend(sorted((ROOT / "tests/interoperability").glob("*.rs")))
    count, errors = check(Path(reference).resolve(), commit, paths)
    if not count:
        errors.append("No pinned Rust source links found")
    if errors:
        sys.exit("\n".join(errors))
    print(f"Checked {count} pinned Rust source links.")


if __name__ == "__main__":
    main(*sys.argv[1:])
