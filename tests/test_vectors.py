import json
import unittest
from pathlib import Path

from scriptlab.script import assemble_core
from scriptlab.vectors import run_entry, run_file

SAMPLE = Path(__file__).resolve().parent.parent / "vectors" / "sample_core_format.json"


class TestCoreFormat(unittest.TestCase):
    def test_assemble_core_semantics(self):
        self.assertEqual(assemble_core("0x01 0x0b"), bytes([0x01, 0x0B]))          # raw bytes, not a push
        self.assertEqual(assemble_core("11 EQUAL"), bytes([0x5B, 0x87]))
        self.assertEqual(assemble_core("'ab'"), bytes([2, 0x61, 0x62]))
        self.assertEqual(assemble_core("-1 0 17"), bytes([0x4F, 0x00, 0x01, 0x11]))
        self.assertEqual(assemble_core("OP_DUP CHECKLOCKTIMEVERIFY NOP2"), bytes([0x76, 0xB1, 0xB1]))
        with self.assertRaises(ValueError):
            assemble_core("NOTANOP")
        with self.assertRaises(ValueError):
            assemble_core("0xabc")                                                # odd-length hex

    def test_sample_file_all_pass(self):
        counts, failures = run_file(SAMPLE, log=lambda *_: None)
        self.assertEqual(failures, [])
        self.assertGreaterEqual(counts["pass"], 15)

    def test_wrong_expectation_is_reported_as_failure(self):
        status, detail = run_entry(["1", "1", "NONE", "EVAL_FALSE", "x"])
        self.assertEqual(status, "fail")
        self.assertIn("got OK", detail)

    def test_taproot_flag_is_skipped_not_failed(self):
        self.assertEqual(run_entry(["1", "1", "TAPROOT", "OK", "x"])[0], "skip")


if __name__ == "__main__":
    unittest.main()
