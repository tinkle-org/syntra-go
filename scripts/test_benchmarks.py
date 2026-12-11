"""Test benchmark-output validation independently of runner timings."""

import unittest

from benchmarks import benchmark_rows, require_rows, selector


ROW = "pkg: example.com/sdk\nBenchmarkWire/Request-1\t12\t124 ns/op\t8 B/op\t1 allocs/op\n"
EXPECTED = {("example.com/sdk", "BenchmarkWire/Request")}


class BenchmarkOutputTests(unittest.TestCase):
    def test_complete_row(self):
        self.assertEqual(benchmark_rows(ROW), EXPECTED)

    def test_missing_or_duplicate_rows_fail(self):
        with self.assertRaisesRegex(ValueError, "missing"):
            require_rows("candidate", benchmark_rows("PASS\n"), EXPECTED, exact=True)
        with self.assertRaisesRegex(ValueError, "duplicate"):
            benchmark_rows(ROW + ROW)

    def test_incomplete_or_skipped_row_fails(self):
        with self.assertRaisesRegex(ValueError, "missing standard"):
            benchmark_rows(ROW.replace("1 allocs/op", ""))
        with self.assertRaisesRegex(ValueError, "skipped"):
            benchmark_rows("--- SKIP: BenchmarkWire/Request\n")

    def test_selector_has_exact_go_subtest_segments(self):
        self.assertEqual(selector(["BenchmarkWire/Request", "BenchmarkSession"]),
                         "^BenchmarkWire$/^Request$|^BenchmarkSession$")
