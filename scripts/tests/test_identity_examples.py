import runpy
import sys
import unittest
from pathlib import Path

SCRIPTS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SCRIPTS))
verified_identity = runpy.run_path(str(SCRIPTS / "identity-examples.py"))["verified_identity"]


class ExampleIdentityReplay(unittest.TestCase):
    def setUp(self):
        self.summary = {"root_inputs": 3, "replayed": 3, "sample": 1.0, "verified_through_lsn": 12,
                        "changed": False, "divergent_turns": 0, "unverifiable": 0, "pii_masked": 0, "pii_unverified": 0,
                        "exact": 2, "approximate": 0, "synthetic": 0, "live": 0, "forked": 0}

    def test_complete_exact_replay(self):
        self.assertTrue(verified_identity(self.summary, 3, 12))

    def test_a_full_sample_cannot_hide_missing_roots(self):
        for expected, indexed, replayed in ((0, 0, 0), (3, 0, 0), (3, 2, 2), (3, 3, 2), (3, 4, 4)):
            with self.subTest(expected=expected, indexed=indexed, replayed=replayed):
                summary = dict(self.summary, root_inputs=indexed, replayed=replayed)
                self.assertFalse(verified_identity(summary, expected, 12))

    def test_every_root_must_be_verified_through_the_requested_end(self):
        for change in ({"verified_through_lsn": 11}, {"verified_through_lsn": 13}, {"sample": 0.5},
                       {"unverifiable": 1}, {"pii_masked": 1}, {"pii_unverified": 1}):
            with self.subTest(change=change):
                self.assertFalse(verified_identity(self.summary | change, 3, 12))

    def test_complete_coverage_still_requires_an_empty_exact_diff(self):
        for change in ({"changed": True}, {"divergent_turns": 1}, {"approximate": 1},
                       {"synthetic": 1}, {"live": 1}, {"forked": 1}):
            with self.subTest(change=change):
                self.assertFalse(verified_identity(self.summary | change, 3, 12))

    def test_missing_or_malformed_evidence_is_not_a_pass(self):
        for field in ("root_inputs", "replayed", "verified_through_lsn", "unverifiable", "pii_masked"):
            with self.subTest(field=field):
                summary = self.summary.copy()
                del summary[field]
                self.assertFalse(verified_identity(summary, 3, 12))
        self.assertFalse(verified_identity(dict(self.summary, unverifiable=False), 3, 12))
        self.assertFalse(verified_identity(dict(self.summary, replayed=3.0), 3, 12))


if __name__ == "__main__":
    unittest.main()
