"""What cluster-m16.py takes for a broken M16 criterion (#2009): a rate
exceeded within a second, logical time that goes back, a receipt before its
sending, an old-code turn after a new-code one, and copies of a log that
differ."""

import importlib.util
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
spec = importlib.util.spec_from_file_location("cluster_m16", ROOT / "scripts" / "cluster-m16.py")
m16 = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m16)


def turn(lsn, ms, kind="counter", code="old"):
    return {"turn_id": f"main:3:{lsn}", "lsn": lsn, "logical_time_ms": ms, "kind": kind,
            "code_hash": code}


class WindowPeak(unittest.TestCase):
    def test_a_third_call_within_a_second_is_over_the_rate(self):
        self.assertEqual(m16.window_peak([0.0, 0.5, 0.99], 1.0), 3)

    def test_calls_a_second_apart_and_their_order_do_not_count_together(self):
        self.assertEqual(m16.window_peak([2.0, 1.0, 0.5, 0.0, 1.5], 1.0), 2)

    def test_jitter_narrows_the_window(self):
        self.assertEqual(m16.window_peak([0.0, 0.5, 0.97], 0.95), 2)


class Backwards(unittest.TestCase):
    def test_order_is_the_log_s_not_the_page_s(self):
        self.assertEqual(m16.backwards([turn(9, 100), turn(5, 120), turn(7, 120)]),
                         [("main:3:7", "main:3:9", 20)])

    def test_a_plateau_is_not_going_back(self):
        self.assertEqual(m16.backwards([turn(1, 100), turn(2, 100), turn(3, 101)]), [])


class Early(unittest.TestCase):
    def test_a_receipt_before_any_sending_is_early(self):
        self.assertEqual(m16.early([100, 200], [90, 210]), [(100, 90)])

    def test_receipts_in_another_order_than_the_sends_are_not(self):
        self.assertEqual(m16.early([100, 200, 300], [310, 205, 100]), [])

    def test_more_receipts_by_a_time_than_sends_are(self):
        self.assertEqual(m16.early([100, 300], [150, 160]), [(300, 160)])


class EpochGap(unittest.TestCase):
    OLD = {"counter": "c1", "notes": "n1"}
    NEW = {"counter": "c2", "notes": "n2"}

    def test_the_gap_runs_from_the_last_old_turn_of_any_kind_to_the_first_new(self):
        turns = [turn(1, 100, "counter", "c1"), turn(2, 140, "notes", "n1"),
                 turn(3, 200, "counter", "c2"), turn(4, 180, "notes", "n2")]
        self.assertEqual(m16.epoch_gap(turns, self.OLD, self.NEW), (40, []))

    def test_an_old_turn_of_one_kind_after_a_new_one_of_the_other_is_negative(self):
        turns = [turn(1, 300, "notes", "n1"), turn(2, 200, "counter", "c2")]
        self.assertEqual(m16.epoch_gap(turns, self.OLD, self.NEW), (-100, []))

    def test_another_kind_s_code_is_a_stray(self):
        turns = [turn(1, 100, "counter", "n1"), turn(2, 200, "counter", "c2")]
        self.assertEqual(m16.epoch_gap(turns, self.OLD, self.NEW), (None, ["main:3:1"]))


class LogDisagreements(unittest.TestCase):
    def test_only_the_lsns_every_copy_holds_are_compared(self):
        logs = {1: {"0": {"1": "a", "2": "b", "3": "c"}}, 2: {"0": {"2": "b", "3": "c", "4": "d"}},
                3: {"0": {"3": "c"}}}
        self.assertEqual(m16.log_disagreements(logs), ([], 1))

    def test_a_differing_entry_names_the_shard_the_lsn_and_each_member(self):
        logs = {1: {"0": {"1": "a"}, "5": {"7": "x"}}, 2: {"0": {"1": "a"}, "5": {"7": "y"}}}
        self.assertEqual(m16.log_disagreements(logs),
                         (["shard 5 lsn 7: member 1 x, member 2 y"], 2))


class ShardOf(unittest.TestCase):
    def test_shard_0_has_no_shard_in_its_turn_ids(self):
        self.assertEqual([m16.shard_of("main:12"), m16.shard_of("main:7:12")], [0, 7])


if __name__ == "__main__":
    unittest.main()
