"""The resumed cluster tail must report the new dead letter (#1228, #2451)."""

import json
import runpy
import sys
import unittest
from pathlib import Path

SCRIPTS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SCRIPTS))
lists = runpy.run_path(str(SCRIPTS / "cluster-lists.py"))


def event(shard=3, lsn=9, kind="deadletter", action="created", branch="main", source="actor"):
    return json.dumps({
        "schema": "kronik.event/v1",
        "branch": branch,
        "source": {"kind": source, "shard": shard, "lsn": lsn},
        "data": {"kind": kind, "action": action},
    })


def cursor_footer():
    return json.dumps({
        "schema": "kronik.events-cursor/v1",
        "identity": {"installation": "abc", "branch": "main"},
        "streams": {},
    })


class TailEvents(unittest.TestCase):
    def test_only_the_new_dead_letter_counts(self):
        others = [
            event(kind="turn", action="send"),
            event(lsn=8),
            event(shard=2),
            event(branch="fork"),
            event(source="metadata"),
            event(kind="turn"),
            event(action="resent"),
        ]
        for line in others:
            with self.subTest(line=line), self.assertRaises(SystemExit):
                lists["check_tail"]("main:3:9", line, "", 124)
        out = "\n".join([*others, event(), cursor_footer()])
        lists["check_tail"]("main:3:9", out, "", 124)

    def test_a_missing_event_preserves_the_tail_diagnostics(self):
        error = json.dumps({
            "error": {
                "code": "SECRET_UNAVAILABLE",
                "message": "event stream unavailable",
            },
        })
        incomplete = {"schema": "kronik.event/v1"}
        out = f"{error}\n{cursor_footer()}\n{json.dumps(incomplete)}\nnot json\n"
        self.assertEqual(list(lists["tail_events"](out)), [incomplete])
        with self.assertRaises(SystemExit) as failure:
            lists["check_tail"]("main:3:9", out, "stream ended", 17)
        message = str(failure.exception)
        for detail in ("main:3:9", "17", repr(out), "stream ended"):
            self.assertIn(detail, message)


if __name__ == "__main__":
    unittest.main()
