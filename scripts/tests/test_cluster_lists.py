"""cluster-lists.py reads event envelopes only (#1228).

The tail's cursor footer and its error JSON have no source. Treating every
line as an event raised KeyError and hid the tail's return code.
"""

import importlib.util
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))


def load():
    spec = importlib.util.spec_from_file_location(
        "cluster_lists", ROOT / "scripts" / "cluster-lists.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class TailEvents(unittest.TestCase):
    def test_a_cursor_and_an_error_are_not_events(self):
        lists = load()
        cursor = json.dumps({
            "schema": "kronik.events-cursor/v1",
            "identity": {"installation": "abc", "branch": "main"},
            "streams": {},
        })
        error = json.dumps({
            "error": {
                "code": "SECRET_UNAVAILABLE",
                "message": "event stream unavailable",
            },
        })
        event = json.dumps({
            "schema": "kronik.event/v1",
            "source": {"kind": "actor", "shard": 3, "lsn": 9},
        })
        events = lists.tail_events("\n".join([error, cursor, event, ""]))
        self.assertEqual([event["source"]["shard"] for event in events], [3])
        self.assertFalse(
            any((item.get("source") or {}).get("shard") == 2 for item in events))

    def test_a_line_without_a_source_does_not_raise(self):
        lists = load()
        events = lists.tail_events('{"schema":"kronik.event/v1"}\nnot json\n')
        self.assertEqual(events, [{"schema": "kronik.event/v1"}])
        self.assertFalse(
            any((item.get("source") or {}).get("shard") == 3 for item in events))


if __name__ == "__main__":
    unittest.main()
