"""A failed request is not evidence that a token stayed revoked (#2297)."""

import contextlib
import importlib.util
import io
import json
import subprocess
import sys
import unittest
from pathlib import Path
from unittest import mock

SCRIPTS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SCRIPTS))
spec = importlib.util.spec_from_file_location("cluster_failover", SCRIPTS / "cluster-failover.py")
assert spec and spec.loader
failover = importlib.util.module_from_spec(spec)
spec.loader.exec_module(failover)

KEPT = "live-test-value"
REVOKED = "revoked-test-value"


class Failover(unittest.TestCase):
    def run_check(self, member=None, token=None, status=None, returncode=0):
        members = {n: {"host": h, "gateway": h} for n, h in enumerate(("old", "new", "third"), 1)}
        argv = ["cluster-failover.py", "--hosts", "old", "new", "third", "--sets", "0"]
        tokens = [{"secret": KEPT}, {"secret": REVOKED}, {}]

        def command(cmd, **kwargs):
            if "input" not in kwargs:
                return subprocess.CompletedProcess(cmd, 0, "", "")
            secret = kwargs["input"].split()[-1].decode()
            if cmd[-2] == member and secret == token:
                if status is None:
                    raise subprocess.TimeoutExpired(cmd, 120, stderr=secret.encode())
                return subprocess.CompletedProcess(cmd, returncode, status.encode(), secret.encode())
            return subprocess.CompletedProcess(cmd, 0, {KEPT: b"200", REVOKED: b"401"}[secret])

        out = io.StringIO()
        with (mock.patch.object(sys, "argv", argv),
              mock.patch.object(failover, "members", return_value=members),
              mock.patch.object(failover, "leader", side_effect=[1, 2]),
              mock.patch.object(failover, "token", side_effect=tokens),
              mock.patch.object(failover.subprocess, "run", command),
              contextlib.redirect_stdout(out), contextlib.redirect_stderr(out),
              self.assertRaises(SystemExit) as exit):
            failover.main()
        code = exit.exception.code
        for secret in (KEPT, REVOKED):
            self.assertNotIn(secret, out.getvalue() + str(code))
        return code, out.getvalue()

    def test_only_completed_200_and_401_pass_on_both_leaders(self):
        code, output = self.run_check()
        self.assertEqual(code, 0)
        report = json.loads(output[output.index("{"):])
        self.assertEqual(report["tokens"], {"kept": "200", "revoked": "401"})

    def test_wrong_status_failed_command_and_timeout_fail_on_either_leader(self):
        bad_statuses = ("000", "", "200", "403", "500", "503", REVOKED, None)
        cases = [(REVOKED, status, 0) for status in bad_statuses]
        cases.extend([(REVOKED, "401", 18), (KEPT, "200", 18), (KEPT, "401", 0)])
        for member in ("old", "new"):
            for token, status, rc in cases:
                with self.subTest(member=member, token=token, status=status, returncode=rc):
                    code, output = self.run_check(member, token, status, rc)
                    if member == "old":
                        self.assertIn("old leader", str(code))
                    else:
                        self.assertEqual(code, 1)
                        self.assertIn("new leader", output)


if __name__ == "__main__":
    unittest.main()
