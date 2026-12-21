import contextlib
import http.client
import importlib.util
import io
import json
import signal
import sys
import unittest
from pathlib import Path
from unittest import mock

SCRIPT = Path(__file__).resolve().parents[1] / "load-m1.py"
spec = importlib.util.spec_from_file_location("load_m1", SCRIPT)
assert spec and spec.loader
load = importlib.util.module_from_spec(spec)
spec.loader.exec_module(load)


class CrashLoad(unittest.TestCase):
    def run_load(self, count, replies, *, crash=True):
        events = []
        responses = iter(replies)

        def request(method, path, body, headers):
            events.append((headers["Idempotency-Key"], body))

        def response():
            reply = next(responses)
            if isinstance(reply, Exception):
                raise reply
            return mock.Mock(status=reply, read=lambda: b"1")

        argv = [str(SCRIPT), "17812", "/notes/alice", str(count), "1", "note", "a note"]
        if crash:
            argv += ["--kill", "123"]
        out = io.StringIO()
        with (mock.patch.object(sys, "argv", argv),
              mock.patch.object(load.os, "kill", side_effect=lambda pid, sig: events.append((pid, sig))),
              mock.patch.object(http.client, "HTTPConnection") as connection,
              contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO())):
            connection.return_value.request.side_effect = request
            connection.return_value.getresponse.side_effect = response
            status = load.main()
        return status, json.loads(out.getvalue()), events

    def test_sent_request_loses_its_reply_and_retries_the_same_key_and_body(self):
        lost = http.client.RemoteDisconnected("closed without a response")
        status, report, events = self.run_load(4, [201, 201, lost, 201, 201])
        self.assertEqual(status, 0)
        self.assertEqual(events, [
            ("note-0", b"a note"), ("note-1", b"a note"), ("note-2", b"a note"),
            (123, signal.SIGKILL), ("note-2", b"a note"), ("note-3", b"a note"),
        ])
        self.assertEqual(report["acked_at_kill"], 2)
        self.assertEqual(report["retried_key"], "note-2")
        self.assertEqual(report["acked"], 4)

    def test_eventual_success_and_unrelated_retries_do_not_prove_interruption(self):
        for replies in ([200, 200, 200, 200], [ConnectionResetError(), 200, 200, 200, 200],
                        [200, 200, 503, 200, 200], [200, 200, 200, ConnectionResetError(), 200]):
            with self.subTest(replies=replies):
                status, report, _ = self.run_load(4, replies)
                self.assertEqual(report["acked"], 4)
                self.assertIsNone(report["retried_key"])
                self.assertNotEqual(status, 0)

    def test_no_kill_before_progress_or_after_the_last_acknowledgement(self):
        for count in (0, 1):
            with self.subTest(count=count):
                status, report, events = self.run_load(count, [200] * count)
                self.assertNotEqual(status, 0)
                self.assertIsNone(report["acked_at_kill"])
                self.assertNotIn((123, signal.SIGKILL), events)

    def test_ordinary_load_needs_no_crash(self):
        status, report, events = self.run_load(1, [200], crash=False)
        self.assertEqual(status, 0)
        self.assertEqual(report["acked"], 1)
        self.assertEqual(events, [("note-0", b"a note")])
