"""What cluster-drain.py takes for a drained member, and for one whose drain
has ended, in the members' statuses (#1999)."""
from pathlib import Path
import runpy
import sys
import unittest

SCRIPTS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SCRIPTS))
script = runpy.run_path(str(SCRIPTS / "cluster-drain.py"))
wrong, behind = script["wrong"], script["behind"]


def status(leaders, phase="ACTIVE", drained=True, under_replicated=False):
    """A `kronik cluster status` of three members, with these shard leaders
    and member 1 in this state."""
    return {"members": [{"member_id": 1, "persisted_phase": phase, "drained": drained},
                        {"member_id": 2, "persisted_phase": "ACTIVE", "drained": False}],
            "shards": [{"shard_id": s, "leader_member_id": leader, "local": {"voters": [1, 2, 3]},
                        "under_replicated": under_replicated}
                       for s, leader in enumerate(leaders)]}


class Wrong(unittest.TestCase):
    def test_a_drained_member_leads_nothing_to_any_member(self):
        moved = status([2, 2, 3, 3])
        self.assertEqual(wrong({1: moved, 2: moved}, 1, True), [])
        self.assertEqual(wrong({1: moved, 2: status([2, 2, 3, 1])}, 1, True),
                         ["member 2 sees member 1 lead shard 3"])

    def test_a_drained_member_stays_in_the_cluster_under_its_id(self):
        for state in [{"phase": "REMOVED"}, {"drained": False}]:
            found = wrong({2: status([2, 2, 3, 3], **state)}, 1, True)
            self.assertEqual(len(found), 1)
            self.assertIn("member 2 has member 1 as", found[0])
        self.assertEqual(wrong({2: status([2, 2, 3, 3])}, 4, True), ["member 2 has member 4 as []"])

    def test_the_shards_return_after_the_end_but_shard_0_need_not(self):
        back = status([2, 2, 3, 1], drained=False)
        self.assertEqual(wrong({3: back}, 1, False), [])
        self.assertEqual(wrong({3: status([2, 2, 3, 3], drained=False)}, 1, False),
                         ["member 3 sees member 3 lead shard 3"])
        self.assertIn("member 3 has member 1 as", wrong({3: status([2, 2, 3, 1])}, 1, False)[0])

    def test_a_shard_stays_with_another_leader_only_while_its_own_leads(self):
        spread = status([2, 1, 3, 3], drained=False)
        self.assertEqual(wrong({2: spread}, 1, False), [])
        self.assertEqual(wrong({2: status([2, 2, 3, 2], drained=False)}, 1, False),
                         ["member 2 sees member 2 lead shard 3"])

    def test_a_shard_that_its_member_opens_again_has_not_returned(self):
        opening = status([2, 2, 3, None], drained=False)
        opening["shards"][3]["local"]["voters"] = []
        self.assertEqual(wrong({3: opening}, 1, False), ["member 3 sees member None lead shard 3"])

    def test_a_member_without_an_answer(self):
        self.assertEqual(wrong({2: None}, 1, True), ["member 2 gave no status"])


class Behind(unittest.TestCase):
    def test_only_a_shards_leader_says_whether_it_is_replicated(self):
        lagging = status([2, 3], under_replicated=True)
        self.assertEqual(behind({1: lagging, 2: lagging, 3: None}), ["shard 0"])
        self.assertEqual(behind({2: status([2, 2])}), [])


if __name__ == "__main__":
    unittest.main()
