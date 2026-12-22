import contextlib
import importlib
import io
import json
import os
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

SCRIPTS = Path(__file__).resolve().parents[1]
with mock.patch.object(sys, "path", [str(SCRIPTS), *sys.path]), mock.patch.object(sys, "dont_write_bytecode", True):
    drill = importlib.import_module("chaos-retention")


class RetentionCoverage(unittest.TestCase):
    def run_cycle(self, first, *, after=None, traffic=True, rows=1):
        attempted = threading.Event()
        daemon = mock.Mock(spec=drill.Daemon)
        daemon.start.return_value = (0.1, 30)

        def cli(command, actor, *args):
            if command == "deploy":
                return
            if actor.startswith("notes/"):
                return {"turn_id": {"notes/idle0": "main:5", "notes/idle1": "main:8"}[actor]}
            attempted.set()
            if not traffic:
                raise drill.Violation("counter send failed")

        def api(method, path):
            if path == "/v1/integrity":
                return 200, {"log_first_lsn": first if after is None else after}
            count = rows if path.endswith("idle1") else 1
            return 200, {"sql": {"tables": [{"name": "notes", "rows": count}]}}

        daemon.cli = cli
        daemon.api = api
        out = io.StringIO()
        with tempfile.TemporaryDirectory() as work:
            log = Path(work) / "data/branches/main/log"

            def kill():
                log.mkdir(parents=True)
                for start in (20, first):
                    (log / f"{start:020}.seg").touch()

            daemon.kill9 = kill
            argv = ["chaos-retention.py", "--bin", "kronik", "--dir", work, "--idle", "2", "--cycles", "1"]
            with (mock.patch.object(sys, "argv", argv), mock.patch.dict(os.environ),
                  mock.patch.object(drill, "Daemon", return_value=daemon), mock.patch.object(drill, "time") as clock,
                  contextlib.redirect_stdout(out)):
                clock.time.return_value = 0
                clock.sleep.side_effect = lambda _: self.assertTrue(attempted.wait(5))
                status = drill.main()
        return status, json.loads(out.getvalue().splitlines()[-1])

    def test_setup_only_or_a_contiguous_log_does_not_exercise_recovery(self):
        for first in (3, 8, 9):
            with self.subTest(first=first):
                status, report = self.run_cycle(first)
                self.assertEqual(status, 1)
                self.assertIn("last idle write at LSN 8", report["violation"])

    def test_compaction_after_start_is_too_late(self):
        status, report = self.run_cycle(3, after=10)
        self.assertEqual(status, 1)
        self.assertIn("LSN 3 at the last crash", report["violation"])

    def test_restart_with_a_gap_after_the_last_write(self):
        status, report = self.run_cycle(10)
        self.assertEqual(status, 0, report)
        self.assertEqual(report["last_idle_lsn"], 8)
        self.assertEqual(report["log_first_lsn_at_crash"], 10)
        self.assertEqual(report["log_first_lsn"], 10)

    def test_a_gap_alone_is_not_enough(self):
        for change, reason in (({"traffic": False}, "no counter increment"), ({"rows": 0}, "notes/idle1"),
                               ({"after": 9}, "first LSN went from")):
            with self.subTest(change=change):
                status, report = self.run_cycle(10, **change)
                self.assertEqual(status, 1)
                self.assertIn(reason, report["violation"])

    def test_an_empty_workload_is_rejected_before_removing_the_work_directory(self):
        for flag in ("--idle", "--cycles"):
            with self.subTest(flag=flag), tempfile.TemporaryDirectory() as work:
                marker = Path(work) / "keep"
                marker.touch()
                argv = ["chaos-retention.py", "--bin", "kronik", "--dir", work, flag, "0"]
                with (mock.patch.object(sys, "argv", argv), contextlib.redirect_stderr(io.StringIO()),
                      self.assertRaises(SystemExit) as exit):
                    drill.main()
                self.assertEqual(exit.exception.code, 2)
                self.assertTrue(marker.exists())
