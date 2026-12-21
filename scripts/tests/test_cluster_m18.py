"""M18 evidence must not hide an idle worker, partial cut, changed bytes or a slow replay."""

import runpy
import unittest
from pathlib import Path

proof = runpy.run_path(str(Path(__file__).resolve().parents[1] / "cluster-m18.py"))


class ClusterReplayGate(unittest.TestCase):
    def test_idle_voter_with_the_same_total_work(self):
        check = proof["participation"]
        check([(3, 2), (3, 2), (3, 2)], 3, "both", 9)
        with self.assertRaises(RuntimeError):
            check([(3, 2), (6, 4), (0, 0)], 3, "both", 9)
        with self.assertRaises(RuntimeError):
            check([(3, 2), (3, 4), (3, 0)], 3, "both", 9)

    def test_nonzero_shard_missing_or_short(self):
        start = list(range(6))
        end = [n + 10 for n in start]
        windows = [{"shard": i, "fork_lsn": i, "to_lsn": j, "verified_through_lsn": j}
                   for i, j in enumerate(end)]
        cluster = {"windows": windows, "start_shortened": True, "end_shortened": False}
        check = proof["coverage"]
        check(cluster, start, end)
        windows[-1]["verified_through_lsn"] -= 1
        with self.assertRaises(RuntimeError):
            check(cluster, start, end)
        windows[-1]["to_lsn"] -= 1
        with self.assertRaises(RuntimeError):
            check(cluster, start, end)
        windows[-1] = windows[-2]
        with self.assertRaises(RuntimeError):
            check(cluster, start, end)

    def test_equivalent_json_is_not_identical_evidence(self):
        original = (b'{"changed":true}', "a")
        for other in ((b'{"changed": true}', "a"), (original[0], "b")):
            with self.assertRaises(RuntimeError):
                proof["identical"](original, other)

    def test_ratio_of_medians_without_rounding_or_outlier_selection(self):
        speed = proof["speed"]
        self.assertEqual(speed([1, 5, 6], [2, 1, 8]), 2.5)
        with self.assertRaises(RuntimeError):
            speed([4, 4.9999, 100], [2, 1, 3])
