"""What demo/vps-restore.sh accepts of a restored node (#2006).

The demo's verdict is the Python that its restore phase runs over two
directories: what the source answered before it was lost, and what the
restored node answers. It is run here as the script holds it.
"""
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest

SCRIPT = (Path(__file__).resolve().parents[2] / "demo/vps-restore.sh").read_text()
COMPARE = re.search(r'python3 - "\$dir/reference" "\$dir/restored" <<\'PY\'.*?\n(.*?)\nPY\n', SCRIPT, re.S).group(1)
SECRETS = {"VPS_RESTORE_SECRET_1": "drill-first-value", "VPS_RESTORE_SECRET_2": "drill-second-value"}
STATE, LOG = "b3:" + "5" * 64, "b3:" + "7" * 64


def integrity(applied, through):
    return {"applied_lsn": applied, "state_hash": STATE, "log_first_lsn": 1, "log_hash": LOG,
            "through_lsn": through, "keys_missing_count": 0}


def turn(lsn):
    return {"turn_id": f"main:{lsn}", "input": {"body": {"value": {"text": "token=[secret:drill-token]"}}}}


class RestoredNode(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.reference, self.restored = Path(temporary.name, "reference"), Path(temporary.name, "restored")
        for node in (self.reference, self.restored):
            node.mkdir()
            self.write(node, "n", "300")
            self.write(node, "history.json", {"turns": [{"turn_id": "main:312"}, turn(311)]})
            self.write(node, "turn-156.json", turn(156))
            self.write(node, "turn-311.json", turn(311))
        self.write(self.reference, "integrity.json", integrity(312, 312))
        self.write(self.reference, "snapshot_lsn", "160\n")
        self.write(self.reference, "turns", "main:156\nmain:311\n")
        self.write(self.reference, "version", "kronik 0.7.0-dev\nengine kronik-0.7.0-dev+wasmtime-50.0.5\n")
        self.write(self.restored, "integrity.json", integrity(313, 312))
        self.write(self.restored, "after.json", {"lines": [{"lsn": 313, "action": "restore"}]})

    def write(self, node, name, content):
        (node / name).write_text(content if isinstance(content, str) else json.dumps(content))

    def change(self, node, name, **fields):
        self.write(node, name, json.loads((node / name).read_text()) | fields)

    def compare(self):
        return subprocess.run([sys.executable, "-", str(self.reference), str(self.restored)], input=COMPARE,
                              capture_output=True, text=True, env=os.environ | SECRETS)

    def assert_refused(self, why):
        result = self.compare()
        self.assertEqual(1, result.returncode, result.stdout + result.stderr)
        self.assertRegex(result.stderr, why)

    def test_the_sources_state_log_and_reads_with_one_restore_event_pass(self):
        result = self.compare()
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertIn("engine   kronik-0.7.0-dev+wasmtime-50.0.5\n", result.stdout)
        self.assertIn("the source applied 312; the restored node adds its restore event at 313", result.stdout)
        self.assertIn("scrubbed token=[secret:drill-token] in main:156 and main:311\n", result.stdout)

    def test_another_state_or_log_is_refused(self):
        for field in ("state_hash", "log_hash", "log_first_lsn"):
            with self.subTest(field):
                self.setUp()
                self.change(self.restored, "integrity.json", **{field: "b3:" + "0" * 64})
                self.assert_refused(field.split("_")[0])

    def test_a_log_compared_through_another_lsn_is_refused(self):
        self.change(self.restored, "integrity.json", through_lsn=311)
        self.assert_refused("log through 312")

    def test_anything_but_one_restore_event_after_the_sources_log_is_refused(self):
        for applied, lines in ((312, []), (313, [{"lsn": 313, "action": "deploy"}]), (313, []),
                               (314, [{"lsn": 313, "action": "restore"}, {"lsn": 314, "action": "restore"}])):
            with self.subTest(lines=lines):
                self.change(self.restored, "integrity.json", applied_lsn=applied)
                self.write(self.restored, "after.json", {"lines": lines})
                self.assert_refused("after lsn 312")

    def test_a_snapshot_beyond_the_sources_log_is_refused(self):
        self.write(self.reference, "snapshot_lsn", "313\n")
        self.assert_refused("snapshot lsn 313 is outside the applied lsn 312 of the source")

    def test_a_sealed_value_without_its_key_is_refused(self):
        self.change(self.restored, "integrity.json", keys_missing_count=2)
        self.assert_refused("2 sealed values have no key")

    def test_another_counter_history_or_turn_is_refused(self):
        for name, content in (("n", "299"), ("history.json", {"turns": [turn(311)]}),
                              ("turn-156.json", turn(155))):
            with self.subTest(name):
                self.setUp()
                self.write(self.restored, name, content)
                self.assert_refused(f"{name} differs from the source's")

    def test_a_read_that_shows_the_secret_is_refused_though_the_source_showed_it_too(self):
        shown = turn(311) | {"input": "token=drill-second-value [secret:drill-token]"}
        for node in (self.reference, self.restored):
            self.write(node, "turn-311.json", shown)
        self.assert_refused("turn-311.json shows a value of the secret")
        for node in (self.reference, self.restored):
            self.write(node, "turn-311.json", turn(311))
            self.write(node, "history.json", {"turns": [{"turn_id": "main:312", "input": "drill-first-value"}]})
        self.assert_refused("history.json shows a value of the secret")

    def test_a_turn_without_the_placeholder_or_a_missing_turn_is_refused(self):
        for node in (self.reference, self.restored):
            self.write(node, "turn-156.json", {"turn_id": "main:156"})
        self.assert_refused(r"turn-156.json lacks token=\[secret:drill-token\]")
        for node in (self.reference, self.restored):
            (node / "turn-156.json").unlink()
        self.assert_refused("want 2 turns that carried the secret")


if __name__ == "__main__":
    unittest.main()
