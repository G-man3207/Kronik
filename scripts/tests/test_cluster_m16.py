"""What cluster-m16.py takes for a broken M16 criterion (#2009): a rate
exceeded within a second, logical time that goes back, a receipt before its
sending, an old-code turn after a new-code one, and copies of a log that
differ."""

import importlib.util
import json
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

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

    def test_histories_must_account_for_every_forward_in_both_directions(self):
        send = {"input": {"summary": "POST /counter/s/forward"}, "logical_time_ms": 100}
        receipt = {"input": {"summary": "increment from counter/s"}, "logical_time_ms": 110}
        histories = {}
        load = m16.Forwards(SimpleNamespace(history=histories.__getitem__), "run", [("s", "r")], 1)
        self.addCleanup(load.pool.shutdown)
        load.sent["s"] = 2
        for sends, receipts in [(0, 0), (1, 1), (2, 0), (1, 2), (2, 3), (3, 2), (2, 2)]:
            with self.subTest(sends=sends, receipts=receipts):
                histories.update({"counter/s": [send] * sends, "counter/r": [receipt] * receipts})
                failures = []
                times, _ = load.times(failures)
                if sends == receipts == 2:
                    self.assertEqual(failures, [])
                    self.assertEqual(times, [("s", "r", [100, 100], [110, 110])])
                else:
                    self.assertEqual(failures, [{"from": "counter/s", "to": "counter/r",
                                                "forwards": 2, "matched sends": sends,
                                                "matched receipts": receipts}])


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
    def test_each_shared_lsn_counts_once_even_if_three_members_hold_it(self):
        logs = {1: {"0": {"1": "a", "2": "b", "3": "c"}}, 2: {"0": {"2": "b", "3": "c", "4": "d"}},
                3: {"0": {"3": "c"}}}
        self.assertEqual(m16.log_disagreements(logs), ([], 2))

    def test_a_short_copy_cannot_hide_a_difference_between_the_other_two(self):
        logs = {1: {"0": {"1": "a", "2": "b"}}, 2: {"0": {"1": "x", "2": "b"}},
                3: {"0": {"2": "b"}}}
        self.assertEqual(m16.log_disagreements(logs),
                         (["shard 0 lsn 1: member 1 a, member 2 x"], 2))

    def test_an_empty_copy_fails_even_when_other_shards_and_members_overlap(self):
        logs = {1: {"0": {"1": "a"}, "1": {"7": "x"}}, 2: {"0": {"1": "a"}, "1": {"7": "y"}},
                3: {"0": {"1": "a"}, "1": {}}}
        failures, report = [], {}
        m16.logs_agree(SimpleNamespace(logs=lambda: logs), failures, report)
        self.assertEqual(report["log_entries_compared"], 2)
        self.assertIn({"log": "shard 1: member 3 has no log entries"}, failures)
        self.assertIn({"log": "shard 1 lsn 7: member 1 x, member 2 y"}, failures)

    def test_no_logs_or_disjoint_ranges_are_not_agreement(self):
        wrong, compared = m16.log_disagreements({1: {}, 2: {}, 3: {}})
        self.assertEqual(compared, 0)
        self.assertIn("shard 0: member 3 has no log entries", wrong)
        wrong, compared = m16.log_disagreements({1: {"0": {"1": "a"}}, 2: {"0": {"2": "b"}}})
        self.assertEqual(compared, 0)
        self.assertIn("shard 0: member 1 and member 2 share no log entries", wrong)

    def test_a_differing_entry_names_the_shard_the_lsn_and_each_member(self):
        logs = {1: {"0": {"1": "a"}, "5": {"7": "x"}}, 2: {"0": {"1": "a"}, "5": {"7": "y"}}}
        self.assertEqual(m16.log_disagreements(logs),
                         (["shard 5 lsn 7: member 1 x, member 2 y"], 2))


class ReadLogs(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.data = Path(temp.name)
        log = Path("branches/main/log/00000000000000000001.seg")
        self.image = (ROOT / "tests/compatibility/v0.1.0/data" / log).read_bytes()
        self.segment = self.data / log
        self.segment.parent.mkdir(parents=True)

    def read_logs(self, image):
        self.segment.write_bytes(image)
        return subprocess.run([sys.executable, "-", str(self.data), "2"], input=m16.READ_LOGS,
                              check=False, text=True, capture_output=True)

    def test_the_released_log_and_a_shard_missing_on_every_member(self):
        footer = struct.pack("<IIQB4sI", 8, 0xA414B45B, 0, 255, b"FIDX", 1)
        result = self.read_logs(self.image + footer)
        self.assertEqual(result.returncode, 0, result.stderr)
        logs = json.loads(result.stdout)
        self.assertEqual(list(map(int, logs["0"])), list(range(1, 18)))
        wrong, compared = m16.log_disagreements({1: logs, 2: logs, 3: logs})
        self.assertEqual(compared, 17)
        self.assertIn("shard 1: member 2 has no log entries", wrong)

    def test_bad_segments_cannot_pass_as_a_shorter_log(self):
        for image in (b"", b"????" + self.image[4:], b"KRNK\x02" + self.image[5:],
                      self.image[:27], self.image[:-1], self.image + b"\x01",
                      self.image + self.image[28:],
                      self.image + struct.pack("<IIQB", 0, 0x51E9418B, 18, 99),
                      self.image[:3000] + bytes([self.image[3000] ^ 1]) + self.image[3001:]):
            with self.subTest(size=len(image)):
                result = self.read_logs(image)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(f"shard 0: {self.segment}", result.stderr)


class ShardOf(unittest.TestCase):
    def test_shard_0_has_no_shard_in_its_turn_ids(self):
        self.assertEqual([m16.shard_of("main:12"), m16.shard_of("main:7:12")], [0, 7])


if __name__ == "__main__":
    unittest.main()
