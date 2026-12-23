"""What cluster-engine.py takes for a fault in a shard's log: turns of an
engine that the shard had not switched to (#2001); and in the result of
`kronik upgrade roll` (#2003)."""
from pathlib import Path
import runpy
import sys
import unittest

SCRIPTS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SCRIPTS))
ENGINE = runpy.run_path(str(SCRIPTS / "cluster-engine.py"))
log_faults = ENGINE["log_faults"]
roll_faults = ENGINE["roll_faults"]
FORWARD = ENGINE["FORWARD"]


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


def step(member, action, ok=True, rollback=False):
    return {"member_id": member, "action": action, "ok": ok, "rollback": rollback}


def result(outcome, steps, engines, code=None, local=1):
    return {"outcome": outcome, "steps": steps,
            "members": [{"member_id": m, "engine": e, "drained": False,
                         "host": "local" if m == local else f"host{m}"}
                        for m, e in engines.items()],
            "error": {"error": {"code": code}} if code else None}


class RollFaults(unittest.TestCase):
    def test_every_member_in_turn(self):
        steps = [step(m, a) for m in [2, 3, 1] for a in FORWARD]
        done = result("completed", steps, {2: "new", 3: "new", 1: "new"})
        self.assertEqual(roll_faults(done, [2, 3, 1], None, "old", "new"), [])

    def test_a_member_out_of_turn(self):
        steps = [step(m, a) for m in [3, 2, 1] for a in FORWARD]
        done = result("completed", steps, {2: "new", 3: "new", 1: "new"})
        self.assertEqual(len(roll_faults(done, [2, 3, 1], None, "old", "new")), 1)

    def test_a_failed_check_stops_and_rolls_back(self):
        steps = ([step(2, a) for a in FORWARD] + [step(3, "drain"), step(3, "check", False)]
                 + [step(m, "check", rollback=True) for m in [3, 1]]
                 + [step(3, "undrain", rollback=True)]
                 + [step(2, a, rollback=True) for a in FORWARD])
        done = result("rolled_back", steps, {2: "old", 3: "old", 1: "old"},
                      "ENGINE_UPGRADE_DIVERGED")
        self.assertEqual(roll_faults(done, [2, 3, 1], "check", "old", "new"), [])
        self.assertEqual(roll_faults(done, [2, 3, 1], "health", "old", "new")[0][:21],
                         "the roll's steps were")

    def test_a_failed_start_must_roll_back_on_the_host_running_the_roll(self):
        steps = ([step(2, a) for a in FORWARD] + [step(3, a) for a in FORWARD[:3]]
                 + [step(3, "health", False), step(1, "check", rollback=True)]
                 + [step(m, a, rollback=True) for m in [3, 2] for a in FORWARD])
        done = result("rolled_back", steps, {2: "old", 3: "old", 1: "old"}, "UNAVAILABLE", local=3)
        self.assertEqual(roll_faults(done, [2, 3, 1], "health", "old", "new"), [])
        done["members"][1]["host"] = "host3"
        done["members"][2]["host"] = "local"
        self.assertEqual(roll_faults(done, [2, 3, 1], "health", "old", "new"),
                         ["the roll ran on [1], not on failed member 3"])

    def test_a_rollback_that_failed_or_left_a_member_behind(self):
        steps = ([step(3, a) for a in FORWARD] + [step(2, a) for a in FORWARD[:3]]
                 + [step(2, "health", False)]
                 + [step(2, "drain", rollback=True), step(2, "check", False, True)])
        done = result("stopped", steps, {3: "new", 2: "new", 1: "old"}, "UNAVAILABLE", local=2)
        self.assertEqual(roll_faults(done, [3, 2, 1], "health", "old", "new"),
                         [f"the rollback's steps were {steps[10:]}",
                          "the roll's outcome is stopped, not rolled_back",
                          "the roll leaves member 3 on new",
                          "the roll leaves member 2 on new"])


if __name__ == "__main__":
    unittest.main()
