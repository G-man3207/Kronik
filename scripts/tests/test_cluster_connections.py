"""Live chat must span a room election and cannot replace recovered history."""

import contextlib
import importlib.util
import io
import itertools
import json
import subprocess
import sys
import unittest
from pathlib import Path
from unittest import mock

SCRIPTS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SCRIPTS))
spec = importlib.util.spec_from_file_location("cluster_connections", SCRIPTS / "cluster-connections.py")
assert spec and spec.loader
connections = importlib.util.module_from_spec(spec)
spec.loader.exec_module(connections)


class RoomFailover(unittest.TestCase):
    def run_check(self, *, rounds=3, owner=2, successor=3, term=8, stop_error=False,
                  states=("inactive", "inactive"), drop=None, recover=None, post_seq=None):
        self.trace = []
        down = set()
        messages = []
        states = iter(states)
        client = mock.Mock(shard=1, conn="ws", closed=None, ws_frames=[], events=[])

        def connect(gateway, room, wait, last_event_id):
            client.room = room
            client.closed = None
            if 1 in down:
                start = last_event_id or 0
                backlog = messages[start:start + 100]
                client.events.extend(recover(backlog) if recover else backlog)
            return client

        def say(user, text):
            data = {"type": "message", "seq": len(messages) + 1, "user": user, "text": text}
            messages.append(json.dumps(data, separators=(",", ":")))
            return messages[-1]

        def post(gateway, path, body, wait):
            say("http", body)
            return 200, str(len(messages) if post_seq is None else post_seq), None

        def chat(n):
            self.trace.append(("live" if 1 in down else "chat", n))
            event = say(client.room, str(n))
            if 1 in down or drop != ("ws", n):
                client.ws_frames.append(f"echo {n}")
            if 1 in down or drop != ("sse", n):
                client.events.append(event)
            return [f"echo {n}"], event

        client.chat.side_effect = chat

        def command(cmd, **kwargs):
            host, line = cmd[-2:]
            member = int(host[1:])
            gateway = 3 if 1 in down else 1
            if line.startswith("cat "):
                out = {"node": member, "gateway": host}
            elif line == "kronik cluster status":
                if 2 in down:
                    self.trace.append(("leader", successor))
                leaders = [gateway, successor if 2 in down else owner, 3]
                out = {"metadata": {"leader_member_id": gateway}, "shards": [
                    {"shard_id": i, "leader_member_id": n, "local": {"term": term if 2 in down else 7}}
                    for i, n in enumerate(leaders)]}
            elif line.startswith("systemctl kill"):
                self.trace.append(("stop", member))
                down.add(member)
                if stop_error:
                    return subprocess.CompletedProcess(cmd, 1, "", "stop refused")
                out = None
            elif line.startswith("systemctl show"):
                return subprocess.CompletedProcess(cmd, 0, next(states) if member == 2 else "inactive")
            elif line == "systemctl start kronik":
                self.trace.append(("start", member))
                down.remove(member)
                out = None
            elif line.startswith("kronik connections list"):
                ids = [] if 1 in down else ["ws", "sse"]
                if "--state closed" in line:
                    ids = ["sse"]
                out = {"connections": [{"id": i, "actor": f"room/{client.room}", "state": "open",
                                        "closed": {"cause": "restart"}} for i in ids]}
            elif line.startswith("kronik connections close"):
                client.closed = connections.Closed(4001, "bye")
                out = {"ok": True}
            else:
                self.fail(line)
            return subprocess.CompletedProcess(cmd, 0, json.dumps(out))

        argv = ["cluster-connections.py", "--hosts", "m1", "m2", "m3", "--rooms", "1",
                "--rounds", str(rounds), "--wait", "2"]
        with (mock.patch.object(sys, "argv", argv), mock.patch.object(connections, "Client", connect),
              mock.patch.object(connections.subprocess, "run", command),
              mock.patch.object(connections, "post", post),
              mock.patch.object(connections, "time") as clock,
              contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()),
              self.assertRaises(SystemExit) as exit):
            clock.time.side_effect = itertools.count()
            clock.monotonic.side_effect = itertools.count()
            connections.main()
        self.assertFalse(down)
        return exit.exception.code

    def test_chat_spans_a_confirmed_change_of_the_room_not_the_highest_member(self):
        self.assertEqual(self.run_check(), 0)
        self.assertEqual(self.trace, [("chat", 0), ("chat", 1), ("stop", 2), ("chat", 2),
                                      ("leader", 3), ("chat", 3), ("start", 2), ("stop", 1),
                                      ("live", 0), ("live", 1), ("start", 1)])

    def test_offline_post_cannot_redefine_the_expected_sequence(self):
        self.assertIn("expected sequence 5", self.run_check(post_seq=4))

    def test_bad_history_fails_even_when_both_live_rounds_work(self):
        for fault, recover in {
            "empty": lambda m: [],
            "missing offline post": lambda m: m[:-1],
            "reordered": lambda m: [m[1], m[0], *m[2:]],
            "duplicate": lambda m: [*m, m[-1]],
            "wrong sequence": lambda m: [m[0].replace('"seq":1', '"seq":2'), *m[1:]],
            "wrong sender": lambda m: [*m[:-1], m[-1].replace('"http"', '"other"')],
            "wrong text": lambda m: [*m[:-1], m[-1].replace('"back"', '"other"')],
        }.items():
            with self.subTest(fault=fault):
                self.assertEqual(self.run_check(recover=recover), 1)
                self.assertEqual(self.trace[-3:], [("live", 0), ("live", 1), ("start", 1)])

    def test_recovery_window_includes_the_offline_post_at_and_beyond_the_limit(self):
        for rounds in (98, 99, 150):
            with self.subTest(rounds=rounds):
                self.assertEqual(self.run_check(rounds=rounds), 0)
                self.assertEqual(self.run_check(rounds=rounds, recover=lambda m: m[:-1]), 1)

    def test_short_workload_or_no_affected_room_fails_without_killing_anyone(self):
        for args in ({"rounds": 0}, {"rounds": 1}, {"rounds": 2}, {"owner": 1}, {"owner": None}):
            with self.subTest(args=args):
                self.assertNotEqual(self.run_check(**args), 0)
                self.assertNotIn("stop", dict(self.trace))

    def test_failed_stop_or_early_restart_fails_and_restores_the_member(self):
        self.assertIn("stop refused", self.run_check(stop_error=True))
        for states in [("active",), ("inactive", "active")]:
            with self.subTest(states=states):
                self.assertIn("expected kronik to be stopped", self.run_check(states=states))

    def test_perfect_frames_cannot_replace_an_election(self):
        for successor, term in [(None, 8), (2, 8), (4, 8), (3, 7)]:
            with self.subTest(successor=successor, term=term):
                self.assertIn("no new leader", self.run_check(successor=successor, term=term))

    def test_every_round_needs_both_streams(self):
        for drop in itertools.product(("ws", "sse"), range(4)):
            with self.subTest(drop=drop):
                self.assertEqual(self.run_check(drop=drop), 1)


if __name__ == "__main__":
    unittest.main()
