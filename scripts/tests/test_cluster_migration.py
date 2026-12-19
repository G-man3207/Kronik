"""What scripts/verify-cluster-migration.py accepts of a member's log (#2005)."""
from pathlib import Path
import runpy
import struct
import sys
import tempfile
import unittest

SCRIPTS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SCRIPTS))
MIGRATION = runpy.run_path(str(SCRIPTS / "verify-cluster-migration.py"))
Violation = MIGRATION["Violation"]
SEGMENT = "00000000000000000001.seg"
RELEASED = SCRIPTS.parent / "tests/compatibility/v0.1.0/data/branches/main/log" / SEGMENT


def entry(lsn, kind, payload=b""):
    return struct.pack("<IIQB", len(payload), 0, lsn, kind) + payload


class ReleasedLog(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.log = Path(temporary.name)
        self.released = RELEASED.read_bytes()

    def holds(self, image):
        (self.log / SEGMENT).write_bytes(image)

    def test_the_released_log_names_its_eleven_turns(self):
        entries = MIGRATION["log_entries"](RELEASED.parent)
        self.assertEqual(list(range(1, 18)), [lsn for lsn, _, _ in entries])
        self.assertEqual([f"main:{lsn}" for lsn in (4, 5, 6, 7, 8, 9, 10, 11, 14, 15, 16)],
                         MIGRATION["turn_ids"](entries))

    def test_entries_and_a_footer_may_follow_the_released_bytes(self):
        self.holds(self.released + entry(18, 13, b"engine") + entry(0, 255, b"FIDX"))
        MIGRATION["check_prefix"]({SEGMENT: self.released}, self.log)
        self.assertEqual(18, len(MIGRATION["log_entries"](self.log)))

    def test_a_rewritten_shortened_or_missing_segment_is_refused(self):
        rewritten = bytearray(self.released)
        rewritten[3000] ^= 1
        for image in (bytes(rewritten) + entry(18, 13), self.released[:-1]):
            self.holds(image)
            with self.assertRaisesRegex(Violation, "no longer starts with the released bytes"):
                MIGRATION["check_prefix"]({SEGMENT: self.released}, self.log)
        (self.log / SEGMENT).unlink()
        with self.assertRaisesRegex(Violation, "no longer starts with the released bytes"):
            MIGRATION["check_prefix"]({SEGMENT: self.released}, self.log)

    def test_a_torn_entry_a_gap_and_another_format_are_refused(self):
        for image, why in ((self.released + entry(18, 13, b"engine")[:-1], "ends inside an entry"),
                           (self.released + entry(18, 13)[:9], "ends inside an entry"),
                           (self.released + entry(19, 13), "gap"),
                           (b"KRNK\x02" + self.released[5:], "not a v1 log segment")):
            self.holds(image)
            with self.assertRaisesRegex(Violation, why):
                MIGRATION["log_entries"](self.log)

    def test_peers_agree_through_the_committed_lsn_and_not_past_it(self):
        agree = MIGRATION["check_peers"]
        first = [(1, 4, b"a"), (2, 3, b"b"), (3, 14, b"uncommitted")]
        agree([first, first[:2], [*first[:2], (3, 50, b"term")]], 2)
        for other in (first[:1], [(1, 4, b"a"), (2, 3, b"c")]):
            with self.assertRaisesRegex(Violation, "member 3 does not hold"):
                agree([first, first[:2], other], 2)


if __name__ == "__main__":
    unittest.main()
