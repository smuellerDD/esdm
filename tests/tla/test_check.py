"""Regression tests for the expected violation of a TLC run."""

import unittest

from check import found_expected, run_passed


class ExpectedViolation(unittest.TestCase):
    def test_exit_status(self):
        for cfg, output, status in (
            ("", "No error has been found", 0),
            (r"\* Expect: Deadlock", "Deadlock reached", 11),
            (r"\* Expect: Safe", "Invariant Safe is violated", 12),
            ("\\* Expect: Live\nPROPERTY Live", "Temporal properties were violated", 13),
        ):
            with self.subTest(status=status):
                self.assertTrue(run_passed(cfg, output, status))
                for wrong in {-15, 0, 11, 12, 13, 255} - {status}:
                    self.assertFalse(run_passed(cfg, output, wrong))

    def test_witness(self):
        cfg = "\\* Expect: Safe\n\\* Witness: pc = 2"
        out = "Invariant Safe is violated"
        self.assertFalse(run_passed(cfg, out, 12))
        self.assertTrue(run_passed(cfg, out + "\npc = 2", 12))

    def test_temporal_name(self):
        output = "Temporal properties were violated."
        cfg = "INVARIANTS\n    ExclusiveUse\nPROPERTIES\n    CallsReturn\n"
        self.assertFalse(found_expected("ExclusiveUse", cfg, output))
        self.assertTrue(found_expected("CallsReturn", cfg, output))
        self.assertFalse(found_expected("CallsReturn", cfg + "    Progress\n", output))
        self.assertFalse(found_expected("CallsReturn", cfg + "LIVE\n", output))
        self.assertTrue(found_expected("CallsReturn", "PROPERTY CallsReturn", output))


if __name__ == "__main__":
    unittest.main()
