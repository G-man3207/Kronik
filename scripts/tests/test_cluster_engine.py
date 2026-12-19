"""What cluster-engine.py takes for a fault in a shard's log: turns of an
engine that the shard had not switched to (#2001)."""
from pathlib import Path
import runpy
import sys
import unittest

SCRIPTS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SCRIPTS))
log_faults = runpy.run_path(str(SCRIPTS / "cluster-engine.py"))["log_faults"]


class LogFaults(unittest.TestCase):
    def test_a_shard_switches_once_with_a_record(self):
        logs = {"0": [["turns", "old", 3, 40], ["upgrade", "old", "new", 41, 38],
                      ["turns", "new", 42, 90]],
                "1": [["upgrade", "old", "new", 7, 5]],
                "2": []}
        self.assertEqual(log_faults(1, logs, "new"), [])

    def test_turns_of_another_engine_without_a_record(self):
        logs = {"3": [["turns", "old", 3, 40], ["turns", "new", 41, 90]]}
        self.assertEqual(log_faults(2, logs, "new"),
                         ["member 2, shard 3: turns of new from lsn 41, and the shard's "
                          "engine was old"])

    def test_the_old_engine_after_the_switch(self):
        logs = {"1": [["turns", "old", 3, 40], ["upgrade", "old", "new", 41, 38],
                      ["turns", "new", 42, 50], ["turns", "old", 51, 60]]}
        self.assertEqual(log_faults(1, logs, "new"),
                         ["member 1, shard 1: turns of old from lsn 51, and the shard's "
                          "engine was new",
                          "member 1, shard 1: the shard is still old's"])

    def test_an_upgrade_from_another_engine_or_without_its_check(self):
        logs = {"1": [["turns", "old", 3, 40], ["upgrade", "other", "new", 41, 0]]}
        self.assertEqual(log_faults(1, logs, "new"),
                         ["member 1, shard 1: the upgrade at 41 is from other, and the shard's "
                          "engine was old",
                          "member 1, shard 1: the upgrade at 41 names a check through 0"])

    def test_a_shard_that_did_not_switch(self):
        self.assertEqual(log_faults(3, {"2": [["turns", "old", 3, 40]]}, "new"),
                         ["member 3, shard 2: the shard is still old's"])


if __name__ == "__main__":
    unittest.main()
