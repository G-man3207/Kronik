"""The cluster erasure check must see snapshots even on a member with no live state,
and counts a kill as an interruption only when the erasure was still waiting (#2295)."""

import importlib.util
import os
import shlex
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

SCRIPTS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SCRIPTS))
spec = importlib.util.spec_from_file_location("cluster_privacy", SCRIPTS / "cluster-privacy.py")
assert spec and spec.loader
privacy = importlib.util.module_from_spec(spec)
spec.loader.exec_module(privacy)


class Erasure(unittest.TestCase):
    def setUp(self):
        self.data = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(mock.patch.object(privacy, "DATA", str(self.data)))
        self.enterContext(mock.patch.object(privacy.cluster_member, "argv", lambda host, cmd: shlex.split(cmd)))
        with (mock.patch.object(privacy, "ssh", return_value='{"node":1,"gateway":"local"}'),
              mock.patch.object(privacy.Test, "find_leader")):
            self.drill = privacy.Test(SimpleNamespace(hosts=["local"], actors=3, wait=0))
        self.enterContext(mock.patch.object(self.drill, "cli", return_value={"pending_erasures": 0}))

    def database(self, name):
        path = self.data / name
        path.parent.mkdir(parents=True, exist_ok=True)
        return self.enterContext(closing(sqlite3.connect(path, isolation_level=None)))

    def test_requires_a_snapshot_of_the_subject_before_erasing(self):
        live = self.database("branches/main/state.db")
        live.executescript("CREATE TABLE kv(subject TEXT); INSERT INTO kv VALUES ('gone');")
        with self.assertRaisesRegex(SystemExit, "no snapshot"):
            self.drill.wait_for_snapshot("gone")
        snapshot = self.database("shards/1/snapshots/main/20/state.db")
        snapshot.executescript("CREATE TABLE kv(subject TEXT); INSERT INTO kv VALUES ('kept');")
        with self.assertRaisesRegex(SystemExit, "no snapshot"):
            self.drill.wait_for_snapshot("gone")
        snapshot.execute("INSERT INTO kv VALUES ('gone')")
        self.drill.wait_for_snapshot("gone")

    def test_one_stale_row_blocks_erasure_until_removed(self):
        for name in ("snapshots/main/10/state.db", "shards/1/snapshots/main/20/state.db",
                     "branches/main/state.db", "shards/1/branches/main/state.db"):
            with self.subTest(name=name):
                db = self.database(name)
                db.executescript("CREATE TABLE kv(subject TEXT); INSERT INTO kv VALUES ('gone'), ('kept');")
                self.drill.erased("gone", 1, [1])
                self.assertEqual(self.drill.failures, [
                    {"left of": "gone", "where": {"member 1": [[str(self.data / name), 1]]}}
                ])
                self.drill.failures.clear()
                db.execute("DELETE FROM kv WHERE subject = 'gone'")
                self.drill.erased("gone", 1, [1])
                self.assertEqual(self.drill.failures, [])

    def test_an_unreadable_snapshot_is_not_evidence_for_either_check(self):
        self.database("snapshots/main/10/state.db")
        with self.assertRaisesRegex(SystemExit, "no snapshot"):
            self.drill.wait_for_snapshot("gone")
        self.drill.erased("gone", 1, [1])
        self.assertIn("member 1", self.drill.failures[0]["where"])

    def test_only_keys_through_the_erased_version_block_erasure(self):
        db = self.database("keys/keystore.db")
        db.executescript("CREATE TABLE subject_keys(subject TEXT, version INTEGER);"
                         "INSERT INTO subject_keys VALUES ('gone', 1), ('gone', 2), ('kept', 1);")
        self.assertEqual(self.drill.find(1, "gone", 1), [[str(self.data / "keys/keystore.db"), 1]])
        db.execute("DELETE FROM subject_keys WHERE subject = 'gone' AND version = 1")
        self.assertEqual(self.drill.find(1, "gone", 1), [])


class Interruption(unittest.TestCase):
    """A fake member: `systemctl` and `kronik` on PATH, and a daemon that is a
    real process, which the fake `systemctl kill` kills unless told not to."""

    def setUp(self):
        self.dir = Path(self.enterContext(tempfile.TemporaryDirectory()))
        for name, body in {
            "kronik": 'if [ -n "$ON_LEADER" ]; then while [ -e "/proc/$(cat "$FAKE/pid")" ]; do sleep 0.05; done; '
                      'touch "$FAKE/answered"; exit "$ON_LEADER"; fi; sleep "$ERASE_TAKES"; echo "{}"',
            "systemctl": 'case "$1" in show) cat "$FAKE/pid";; '
                         'kill) [ "$KILL" = fails ] && exit 1; [ "$KILL" = ok ] && kill -9 "$(cat "$FAKE/pid")"; '
                         'if [ -n "$ON_LEADER" ]; then until [ -e "$FAKE/answered" ]; do sleep 0.05; done; '
                         'sleep 0.3; fi; exit 0;; esac',
        }.items():
            path = self.dir / name
            path.write_text(f"#!/bin/sh\n{body}\n")
            path.chmod(0o755)
        daemon = subprocess.run(["sh", "-c", "sleep 30 >/dev/null 2>&1 & echo $!"],
                                capture_output=True, text=True, check=True)
        self.pid = daemon.stdout.strip()
        self.addCleanup(subprocess.run, ["kill", "-9", self.pid], capture_output=True)
        (self.dir / "pid").write_text(self.pid + "\n")
        self.enterContext(mock.patch.dict(os.environ, {
            "PATH": f"{self.dir}:{os.environ['PATH']}", "FAKE": str(self.dir),
            "ERASE_TAKES": "2", "KILL": "ok"}))
        self.enterContext(mock.patch.object(privacy.cluster_member, "argv",
                                            lambda host, cmd: ["sh", "-c", cmd]))
        self.enterContext(mock.patch.object(privacy, "GONE_WITHIN_TENTHS_OF_S", 5))
        with (mock.patch.object(privacy, "ssh", return_value='{"node":1,"gateway":"local"}'),
              mock.patch.object(privacy.Test, "find_leader")):
            self.drill = privacy.Test(SimpleNamespace(hosts=["local"], actors=3, wait=0))
        self.drill.lead = 1

    def alive(self):
        return Path(f"/proc/{self.pid}").exists()

    def test_another_members_daemon_killed_while_the_erasure_waits_is_an_interruption(self):
        self.assertEqual(self.drill.interrupted("user:a", 1, 0.05), "interrupted")
        self.assertFalse(self.alive())

    def test_the_leaders_erasure_failing_as_its_daemon_dies_is_an_interruption(self):
        os.environ["ON_LEADER"] = "1"
        self.assertEqual(self.drill.interrupted("user:a", 1, 0.05), "interrupted")

    def test_an_erasure_that_succeeded_as_the_daemon_died_is_not(self):
        os.environ["ON_LEADER"] = "0"
        self.assertEqual(self.drill.interrupted("user:a", 1, 0.05),
                         "the erasure succeeded while the daemon died")

    def test_an_erasure_that_answered_before_the_kill_is_not(self):
        os.environ["ERASE_TAKES"] = "0"
        self.assertEqual(self.drill.interrupted("user:a", 1, 0.5), "the erasure answered before the kill")
        self.assertTrue(self.alive())

    def test_a_kill_that_failed_is_not(self):
        os.environ["KILL"] = "fails"
        self.assertEqual(self.drill.interrupted("user:a", 1, 0.05), "the kill failed")

    def test_a_daemon_that_is_still_the_same_process_is_not(self):
        os.environ["KILL"] = "keeps"
        self.assertEqual(self.drill.interrupted("user:a", 1, 0.05), "the daemon's process did not go")
        self.assertTrue(self.alive())

    def test_a_connection_slower_than_the_erasure_still_interrupts_it(self):
        os.environ["ERASE_TAKES"] = "0.3"
        with mock.patch.object(privacy.cluster_member, "argv", lambda host, cmd: ["sh", "-c", f"sleep 0.4; {cmd}"]):
            self.assertEqual(self.drill.interrupted("user:a", 1, 0.02), "interrupted")
        self.assertFalse(self.alive())

    def test_a_member_without_a_daemon_is_not(self):
        (self.dir / "pid").write_text("0\n")
        self.assertEqual(self.drill.interrupted("user:a", 1, 0.05), "the member had no daemon")


if __name__ == "__main__":
    unittest.main()
