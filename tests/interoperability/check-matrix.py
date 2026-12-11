#!/usr/bin/env python3
"""Require one passing result for every expected interop leaf."""

import json
import sys
from collections import defaultdict
from itertools import product
from pathlib import Path


SUITES = {
    "all": "interoperability",
    "tcp-terminal": "TCP terminal interoperability",
    "windows-stock": "stock Windows refusal",
    "windows-native": "Windows candidate native",
}


def terminal_cases():
    pairs = ("go-to-rust", "rust-to-go", "go-to-go", "rust-to-rust")
    yield from (f"TestTerminalTCPMatrix/{scenario}/{pair}"
                for scenario, pair in product(
                    ("success", "preflight-refused", "post-commit-unknown", "receipt-lost"), pairs))


def expected_cases(suite="all"):
    if suite == "windows-stock":
        yield "TestTerminalTCPWindowsRejectsBeforeMutation"
        return
    if suite == "windows-native":
        for test, leaves in (
            ("TestTCPDefaultClockHandshake", ("bootstrap", "returning")),
            ("TestWindowsRawWriteKernelBackpressure", ("resume", "cancel", "timeout", "close")),
            ("TestWindowsRawWriteFencesExpiredOrDeniedRepoll", ("allowed", "denied", "elapsed")),
            ("TestTerminalTCPReceiptAttemptsWriteSideShutdown",
             ("remaining-tail", "final-cutoff", "owned-server-tail", "owned-peer-tail")),
        ):
            yield from (f"{test}/{leaf}" for leaf in leaves)
        yield "TestTerminalTCPQuiescenceUsesElapsedBudget"
        yield "TestWindowsRawWritePositiveLingerRefusesBeforeMutation"
        return
    if suite == "tcp-terminal":
        yield from terminal_cases()
        return
    if suite != "all":
        raise ValueError(f"unknown evidence suite: {suite}")
    pairs = ("go-to-rust", "rust-to-go", "go-to-go", "rust-to-rust")
    modes = ("bootstrap", "returning")
    yield from (f"TestTCPMatrix/{mode}/{pair}" for mode, pair in product(modes, pairs))
    yield from (f"TestWebSocketMatrix/{lane}/{mode}/{pair}"
                for lane, mode, pair in product(("ws", "wss"), modes, pairs))
    yield from terminal_cases()
    yield from (f"TestWSSTrustMatrix/{scenario}/{pair}"
                for scenario, pair in product(
                    ("untrusted-root", "wrong-hostname"), pairs[:2]))


def check(lines, suite="all"):
    results = defaultdict(list)
    for line in lines:
        event = json.loads(line)
        if event["Action"] in {"pass", "fail", "skip"} and "Test" in event:
            results[event["Test"]].append(event["Action"])
    cases = {}
    for name in expected_cases(suite):
        actions = results[name]
        cases[name] = actions[0] if len(actions) == 1 else "duplicate" if actions else "missing"
    if suite != "all":
        # A passing parent does not imply its children passed. Reject any
        # additional non-pass or duplicate result within a selected test.
        roots = {name.split("/")[0] for name in cases}
        for name, actions in results.items():
            if name not in cases and name.split("/")[0] in roots and actions != ["pass"]:
                cases[name] = actions[0] if len(actions) == 1 else "duplicate"
    return cases


def main(events_file, report_file, suite="all"):
    with open(events_file, encoding="utf-8") as events:
        cases = check(events, suite)
    Path(report_file).write_text(json.dumps(cases, indent=2) + "\n", encoding="utf-8")
    for name, result in cases.items():
        print(f"{result:9} {name}")
    passed = sum(result == "pass" for result in cases.values())
    print(f"{passed}/{len(cases)} required {SUITES[suite]} cases passed")
    return int(passed != len(cases))


if __name__ == "__main__":
    sys.exit(main(*sys.argv[1:]))
