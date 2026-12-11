"""cluster-leave.py ends and reports when the stop times out (#1537).

`systemctl stop kronik` on the member that left raised TimeoutExpired
inside the leave thread's `finally`, so `stop` was never set, the load
never ended and no summary was printed.
"""

import contextlib
import importlib.util
import io
import json
import signal
import subprocess
import sys
import threading
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))


def load():
    spec = importlib.util.spec_from_file_location(
        "cluster_leave", ROOT / "scripts" / "cluster-leave.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def shard(i, leader, voters):
    return {"shard_id": i, "leader_member_id": leader, "under_replicated": False,
            "local": {"voters": voters, "learners": []}}


BEFORE = {"metadata": {"leader_member_id": 1},
          "members": [{"member_id": n, "persisted_phase": "ACTIVE"} for n in (1, 2, 3)],
          "shards": [shard(0, 1, [1, 2, 3]), shard(1, 1, [1, 2, 3])]}
AFTER = {"metadata": {"leader_member_id": 2},
         "members": [{"member_id": 1, "persisted_phase": "REMOVED"}] +
                    [{"member_id": n, "persisted_phase": "ACTIVE"} for n in (2, 3)],
         "shards": [shard(0, 2, [2, 3]), shard(1, 3, [2, 3])]}


def run(stop):
    """main() against fake members whose `systemctl stop` is `stop(cmd,
    timeout)`: its exit code and the summary it printed."""
    leave = load()
    counters, lock = {}, threading.Lock()

    def request(gateway, method, path, key=None, timeout=10.0):
        actor = path.removesuffix("/increment")
        with lock:
            if method == "POST":
                counters[actor] = counters.get(actor, 0) + 1
            return 200, str(counters.get(actor, 0))

    def ssh(host, cmd, check=True, timeout=60):
        if cmd.startswith("systemctl stop"):
            return stop(cmd, timeout)
        return subprocess.CompletedProcess(cmd, 0, "member 1 left", "")

    def hung(signum, frame):
        raise TimeoutError("the load did not end after the stop")

    statuses = iter([BEFORE])
    members = {n: {"host": f"m{n}", "gateway": f"m{n}:80"} for n in (1, 2, 3)}
    argv = ["cluster-leave.py", "--hosts", "m1", "m2", "m3", "--keys", "4",
            "--rate", "50", "--leave-at", "0.2", "--after", "0.2", "--wait", "0"]
    out = io.StringIO()
    # An alarm, not a thread: a hung main() fails here, with the fakes still
    # in place, instead of hanging the test run.
    previous = signal.signal(signal.SIGALRM, hung)
    signal.alarm(30)
    try:
        with mock.patch.object(leave, "members", return_value=members), \
                mock.patch.object(leave, "status", lambda host: next(statuses, AFTER)), \
                mock.patch.object(leave, "request", request), \
                mock.patch.object(leave, "ssh", ssh), \
                mock.patch.object(sys, "argv", argv), \
                contextlib.redirect_stdout(out):
            try:
                leave.main()
            except SystemExit as e:
                code = e.code
    finally:
        signal.alarm(0)
        signal.signal(signal.SIGALRM, previous)
    return code, json.loads(out.getvalue()[out.getvalue().index("{"):])


class Stop(unittest.TestCase):
    def test_a_stop_that_times_out_ends_the_load_and_fails_with_the_leave(self):
        def stop(cmd, timeout):
            raise subprocess.TimeoutExpired(cmd, timeout)

        code, summary = run(stop)
        self.assertEqual(code, 1)
        self.assertEqual(summary["leave"]["code"], 0)
        self.assertEqual(summary["leave"]["stop"], "no answer within 300 s")
        self.assertIn("stopped_at", summary["leave"])
        self.assertEqual(summary["failures"], [{"leave": summary["leave"]}])
        self.assertEqual(summary["unanswered"], [])

    def test_a_stop_that_returns_passes(self):
        timeouts = []

        def stop(cmd, timeout):
            timeouts.append(timeout)
            return subprocess.CompletedProcess(cmd, 0, "", "")

        code, summary = run(stop)
        self.assertEqual((code, summary["failures"]), (0, []))
        self.assertEqual(summary["leave"]["stop"], 0)
        # Past systemd's default stop timeout, after which it kills the daemon.
        self.assertGreater(timeouts[0], 90)


if __name__ == "__main__":
    unittest.main()
