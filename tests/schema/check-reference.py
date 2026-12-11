#!/usr/bin/env python3
"""Compare retained transport declarations with the pinned reference export."""

import re
import sys
from pathlib import Path

TOKEN = re.compile(r'"(?:\\.|[^"\\])*"|//[^\n]*|/\*[\s\S]*?\*/|\w+|[^\s]')


def declarations(path):
    tokens = [token for token in TOKEN.findall(path.read_text(encoding="utf-8"))
              if not token.startswith(("//", "/*"))]
    for i in range(len(tokens) - 4):
        if tokens[i:i + 3] == ["option", "go_package", "="] and tokens[i + 4] == ";":
            del tokens[i:i + 5]
            break
    return tokens


def main():
    suffix = Path("proto/syntra/v1")
    go = Path(__file__).resolve().parents[2] / suffix
    rust = Path(sys.argv[1]) / suffix
    go_files = {file.name for file in go.glob("*.proto")}
    rust_files = {file.name for file in rust.glob("*.proto")}
    if rust_files - {"recovery_profile.proto"} != go_files:
        raise SystemExit(f"Transport schemas differ: Go {sorted(go_files)}, Rust {sorted(rust_files)}")
    for name in sorted(go_files):
        if declarations(go / name) != declarations(rust / name):
            raise SystemExit(f"Transport declarations differ: {suffix / name}")
    print(f"Reference transport declarations match ({len(go_files)} files; recovery excluded).")


if __name__ == "__main__":
    main()
