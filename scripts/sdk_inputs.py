"""Shared source and artifact checks for the Go SDK build and packaging steps."""

import hashlib
import json
from pathlib import Path
import re


ROOT = Path(__file__).resolve().parents[1]
PIN = "syntra-rust.json"
LINUX = {"amd64": "x86_64-unknown-linux-gnu", "arm64": "aarch64-unknown-linux-gnu"}
BINDINGS = ("syntra_uniffi.go", "syntra_uniffi.h")
LINKER = "syntra_sdk_link.go"
LICENSE_FILES = ("LICENSE", "LICENSE-MPL-2.0", "NOTICE.md")
REQUIRED_SOURCE = (*BINDINGS, LINKER, "syntra_sdk_guard.go", PIN,
                   *LICENSE_FILES, "go.mod", "scripts/sdk-native.py", "scripts/sdk_inputs.py")


def digest(path):
    """Hash a file without loading a native archive into memory."""
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def regular(path):
    """Reject missing files and symlinks at the artifact boundary."""
    if not path.is_file() or path.is_symlink():
        raise SystemExit(f"Expected regular file: {path}")
    return path


def rust_pin(source):
    """Read the single Rust release identity shared by both build lanes."""
    pin = json.loads(regular(source / PIN).read_bytes())
    patterns = {"tag": r"syntra-ffi-v[0-9]+\.[0-9]+\.[0-9]+(?:-[A-Za-z0-9.-]+)?",
                "source_commit": r"[0-9a-f]{40}", "cargo_lock_sha256": r"[0-9a-f]{64}"}
    if not isinstance(pin, dict) or pin.keys() != patterns.keys() or any(
        not isinstance(pin[key], str) or not re.fullmatch(pattern, pin[key])
        for key, pattern in patterns.items()
    ):
        raise SystemExit(f"Invalid pinned Rust release: {source / PIN}")
    return pin


def source_hashes(source):
    """Hash the Go inputs that identify the package and its build contract."""
    return {name: digest(regular(source / name)) for name in REQUIRED_SOURCE}
