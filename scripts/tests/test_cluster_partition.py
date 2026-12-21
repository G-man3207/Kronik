"""A healthy workload alone is not evidence of a partition (#2222)."""

import contextlib
import importlib.util
import io
import json
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

SCRIPTS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SCRIPTS))
spec = importlib.util.spec_from_file_location("cluster_partition", SCRIPTS / "cluster-partition.py")
assert spec and spec.loader
partition = importlib.util.module_from_spec(spec)
spec.loader.exec_module(partition)


class Partition(unittest.TestCase):
    def run_check(self, *, delay=0, fail=False, setup=0, attempt=(100, 100.5), counter=None,
                  count=1, duplicate=False, missing_history=False, moving=0):
        members = {n: {"host": f"m{n}", "gateway": f"m{n}:80", "ip": f"192.0.2.{n}"}
                   for n in (1, 2, 3)}
        cutting = threading.Event()
        now = 100.0

        def read(path):
            if path.startswith("actors/"):
                sender = "p100s0" in path
                i = 0 if "&before=" in path else count - 1
                tid = f"main:{i + 1}" if sender else f"main:2:{i + 1}"
                return {"turns": [{"turn_id": tid}], "next": i + 1 if i else None}
            tid = path.removeprefix("turns/")
            i = int(tid.split(":")[-1]) - 1
            if tid.startswith("main:2:"):
                if duplicate:
                    i = 0
                actor = "counter/p100r0"
                inp = {"type": "message", "source": "MESSAGE_SOURCE_ACTOR",
                       "sender": "counter/p100s0", "message_id": f"msg{i}"}
                messages = []
            else:
                actor = "counter/p100s0"
                inp = {"type": "http", "method": "POST", "idempotency_key": f"p100-{i}"}
                messages = [{"message_id": f"msg{i}", "to": "counter/p100r0"}]
            return {"turn_id": tid, "actor": actor, "input": inp, "messages": messages,
                    "outcome": {"kind": "committed"}, "causal_key": {"root": f"root{i}"}}

        def command(cmd, **kwargs):
            nonlocal now, moving
            if cmd[-1] == "kronik cluster status":
                return subprocess.CompletedProcess(cmd, 0, '{"metadata":{"leader_member_id":1}}')
            if cmd[-1].startswith("curl "):
                if missing_history:
                    return subprocess.CompletedProcess(cmd, 22, "", "turn unavailable")
                if moving:
                    moving -= 1
                    now += 20
                    body = '{"error":{"code":"NOT_LEADER","message":"shard 12 has no leader now"}}'
                    return subprocess.CompletedProcess(cmd, 22, '{"turns":[]}\n' + body + "\n",
                                                       "curl: (22) The requested URL returned error: 503")
                paths = [json.loads(line.split(" = ")[1]).split("/v1/")[1]
                         for line in kwargs["input"].splitlines()]
                return subprocess.CompletedProcess(cmd, 0, "\n".join(json.dumps(read(p)) for p in paths))
            now += setup
            cutting.set()
            return subprocess.CompletedProcess(cmd, int(fail), "", "isolation refused")

        def request(gateway, method, path, *args, **kwargs):
            nonlocal now
            if method == "GET":
                now += 121
                return {"status": 200, "body": counter or str(count)}
            if not delay:
                self.assertTrue(cutting.wait(5), "the cut never started")
            i = int(kwargs["key"].split("-")[1])
            return {"status": 200, "turn": f"main:{i + 1}", "t0": attempt[0], "t1": attempt[1]}

        out = io.StringIO()
        with tempfile.TemporaryDirectory() as d:
            argv = ["cluster-partition.py", "--hosts", "m1", "m2", "m3", "--count", str(count), "--keys", "1",
                    "--partition-at", str(delay), "--partition-for", "2", "--out", f"{d}/log"]
            with (mock.patch.object(sys, "argv", argv),
                  mock.patch.object(partition, "members", return_value=members),
                  mock.patch.object(partition.subprocess, "run", command),
                  mock.patch.object(partition, "request", request),
                  mock.patch.object(partition, "time") as clock,
                  contextlib.redirect_stdout(out), self.assertRaises(SystemExit) as exit):
                clock.time.side_effect = lambda: now
                partition.main()
        self.assertEqual(cutting.is_set(), delay == 0)
        return exit.exception.code, json.loads(out.getvalue().split("\n", 1)[1])

    def test_lost_and_repeated_delivery_fail_even_with_both_counters_correct(self):
        code, report = self.run_check(count=2)
        self.assertEqual(code, 0, report)
        code, report = self.run_check(count=2, duplicate=True)
        self.assertEqual(code, 1)
        self.assertEqual(report["wrong"], [])
        self.assertFalse(report["exactly_once"])
        self.assertIn("repeated message id msg0", str(report["delivery_errors"]))
        self.assertIn("missing or mismatched delivery msg1", str(report["delivery_errors"]))

    def test_unavailable_history_is_not_proof_of_delivery(self):
        code, report = self.run_check(missing_history=True)
        self.assertEqual(code, 1)
        self.assertFalse(report["exactly_once"])
        self.assertIn("turn unavailable", report["delivery_errors"][0])

    def test_history_is_asked_again_while_a_shard_has_no_leader(self):
        code, report = self.run_check(moving=2)
        self.assertEqual(code, 0, report)
        self.assertTrue(report["exactly_once"])
        code, report = self.run_check(moving=10)
        self.assertEqual(code, 1)
        self.assertFalse(report["exactly_once"])
        self.assertIn("shard 12 has no leader now", report["delivery_errors"][0])

    def test_isolation_failure_reaches_the_report_despite_perfect_counters(self):
        code, report = self.run_check(fail=True)
        self.assertTrue(report["exactly_once"])
        self.assertEqual(code, 1)
        self.assertIsNone(report["cut_at_s"])
        self.assertIsNone(report["leader_cut_off"])
        self.assertIn("isolation refused", report["partition_error"])

    def test_finished_workload_fails_without_a_late_cut(self):
        code, report = self.run_check(delay=60)
        self.assertTrue(report["exactly_once"])
        self.assertEqual(code, 1)
        self.assertIsNone(report["cut_at_s"])
        self.assertEqual(report["overlapping_attempts"], 0)

    def test_cut_at_zero_with_an_overlapping_forward_passes(self):
        code, report = self.run_check()
        self.assertEqual(code, 0)
        self.assertEqual(report["cut_at_s"], 0)
        self.assertEqual(report["overlapping_attempts"], 1)
        self.assertIsNone(report["partition_error"])

    def test_attempts_during_setup_or_after_the_earliest_heal_do_not_count(self):
        for attempt in [(100, 101), (102, 102.5)]:
            with self.subTest(attempt=attempt):
                code, report = self.run_check(setup=1, attempt=attempt)
                self.assertEqual(code, 1)
                self.assertEqual(report["cut_at_s"], 1)
                self.assertEqual(report["overlapping_attempts"], 0)

    def test_in_flight_attempt_overlaps_only_if_a_confirmed_window_remains(self):
        for setup, expected in [(1, 0), (2, 1)]:
            with self.subTest(setup=setup):
                code, _ = self.run_check(setup=setup, attempt=(100, 102.5))
                self.assertEqual(code, expected)

    def test_overlap_does_not_excuse_a_long_wait_or_a_wrong_counter(self):
        code, report = self.run_check(attempt=(100, 104))
        self.assertEqual(code, 1)
        self.assertEqual(report["slow"][0]["took_s"], 4)
        code, report = self.run_check(counter="2")
        self.assertEqual(code, 1)
        self.assertFalse(report["exactly_once"])


if __name__ == "__main__":
    unittest.main()
