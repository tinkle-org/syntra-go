import json
import runpy
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
MATRIX = runpy.run_path(str(HERE / "check-matrix.py"))
LINKS = runpy.run_path(str(HERE / "check-reference-links.py"))
RUNNER = runpy.run_path(str(HERE / "run.py"))


class EvidenceTest(unittest.TestCase):
    def test_reference_export_ignores_crlf_configuration(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            repo = root / "repo"
            repo.mkdir()
            git = ("git", "-C", repo)
            run = RUNNER["run"]
            run(*git, "init", "--quiet")
            lock = b'version = 4\n\n[[package]]\nname = "fixture"\n'
            (repo / "Cargo.lock").write_bytes(lock)
            (repo / ".gitattributes").write_bytes(b"Cargo.lock text\n")
            run(*git, "-c", "core.autocrlf=false", "-c", "core.eol=lf",
                "add", "Cargo.lock", ".gitattributes")
            run(*git, "-c", "user.name=Fixture", "-c", "user.email=fixture@example.test",
                "-c", "commit.gpgsign=false", "commit", "--quiet", "-m", "fixture")
            commit = RUNNER["capture"](*git, "rev-parse", "HEAD")
            run(*git, "config", "core.autocrlf", "true")
            run(*git, "config", "core.eol", "crlf")
            reference = root / "reference"
            RUNNER["export_reference"](git, commit, root / "reference.zip", reference)
            self.assertEqual((reference / "Cargo.lock").read_bytes(), lock)

    def test_matrix_requires_each_leaf_to_pass_once(self):
        cases = list(MATRIX["expected_cases"]())
        self.assertEqual(len(set(cases)), 44)

        def event(name, action):
            return json.dumps({"Test": name, "Action": action})

        good = [event(case, "pass") for case in cases]
        self.assertEqual(set(MATRIX["check"](good).values()), {"pass"})
        bad = [event(cases[0], "skip"), event(cases[1], "fail"), good[2], *good[2:-1]]
        results = MATRIX["check"](bad)
        self.assertEqual([results[name] for name in [*cases[:3], cases[-1]]],
                         ["skip", "fail", "duplicate", "missing"])

    def test_windows_suites_require_named_leaves(self):
        for suite, count in (("tcp-terminal", 16), ("windows-native", 15), ("windows-stock", 1)):
            with self.subTest(suite=suite):
                cases = list(MATRIX["expected_cases"](suite))
                self.assertEqual(len(set(cases)), count)

                def event(name, action):
                    return json.dumps({"Test": name, "Action": action})

                events = [event(case, "pass") for case in cases]
                self.assertEqual(set(MATRIX["check"](events, suite).values()), {"pass"})
                # A passing parent alone cannot stand in for any required subtest.
                parents = [event(name, "pass")
                           for name in {case.rsplit("/", 1)[0] for case in cases if "/" in case}]
                failures = (
                    ([*events[1:], *parents], "missing"),
                    ([*events[1:], event(cases[0], "skip")], "skip"),
                    ([*events, events[0]], "duplicate"),
                )
                for bad, expected in failures:
                    self.assertEqual(MATRIX["check"](bad, suite)[cases[0]], expected)
                unexpected = cases[0] + "/extra"
                self.assertEqual(MATRIX["check"]([*events, event(unexpected, "skip")], suite)[unexpected],
                                 "skip")

    def test_reference_rejects_stale_pin_missing_file_and_bad_range(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            (root / "reference.rs").write_text("one\ntwo\n", encoding="utf-8")
            sha = "a" * 40
            prefix = LINKS["PREFIX"]
            go = root / "source.go"
            urls = [f"{sha}/reference.rs#L1-L2", f"{'b' * 40}/reference.rs#L1-L2",
                    f"{sha}/absent.rs#L1-L2", f"{sha}/reference.rs#L1-L3",
                    f"{sha}/reference.rs#L2-L1", f"{sha}/reference.rs"]
            go.write_text("".join(f"// {prefix}{url}\n" for url in urls), encoding="utf-8")
            count, errors = LINKS["check"](root, sha, [go])
            self.assertEqual(count, len(urls))
            self.assertEqual(len(errors), len(urls) - 1)
            for number, error in enumerate(errors, 2):
                self.assertIn(f"source.go:{number}:", error)


if __name__ == "__main__":
    unittest.main()
