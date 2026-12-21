"""The cluster erasure check must see snapshots even on a member with no live state."""

import importlib.util
import shlex
import sqlite3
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


if __name__ == "__main__":
    unittest.main()
