"""How cluster-balance.py measures the members' loads from their statuses,
and what it takes for a placement that has settled (ADR 0206, #2002)."""
from pathlib import Path
import runpy
import sys
import unittest

SCRIPTS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SCRIPTS))
script = runpy.run_path(str(SCRIPTS / "cluster-balance.py"))
commits, shard_loads, member_loads = script["commits"], script["shard_loads"], script["member_loads"]
apart, preferred, leaders_of = script["apart"], script["preferred"], script["leaders_of"]
unsettled, weight = script["unsettled"], script["weight"]


def status(leaders, commit=(), voters=(1, 2, 3), learners=(), zones=None, removed=(),
           under_replicated=False):
    """A `kronik cluster status` with these shard leaders and commit indexes;
    the members are the voters and learners, with these zones."""
    ids = sorted({*voters, *learners, *removed})
    return {"members": [{"member_id": m, "labels": {"zone": zones[m]} if zones else {},
                         "persisted_phase": "REMOVED" if m in removed else "ACTIVE"} for m in ids],
            "shards": [{"shard_id": s, "leader_member_id": leader,
                        "local": {"voters": list(voters), "learners": list(learners),
                                  "commit_index": commit[s] if commit else 0},
                        "under_replicated": under_replicated}
                       for s, leader in enumerate(leaders)]}


class Measure(unittest.TestCase):
    def test_the_work_is_on_two_of_every_four_shards(self):
        self.assertEqual([weight(s) for s in range(8)], [0, 2, 1, 0, 0, 2, 1, 0])

    def test_a_shards_commit_index_is_the_highest_any_member_reports(self):
        seen = {1: status([1, 2], commit=[40, 7]), 2: status([1, 2], commit=[38, 9]), 3: None}
        self.assertEqual(commits(seen), {0: 40, 1: 9})

    def test_a_load_needs_a_window_of_samples(self):
        samples = [(100.0, {0: 10, 1: 0, 2: 5})]
        self.assertIsNone(shard_loads(samples, 60))
        samples.append((130.0, {0: 10, 1: 300, 2: 20}))
        self.assertIsNone(shard_loads(samples, 60))
        samples.append((161.0, {0: 10, 1: 900, 2: 64}))
        self.assertEqual(shard_loads(samples, 60), {0: 0, 1: 900, 2: 59})
        samples.append((191.0, {0: 10, 1: 1500, 2: 99, 3: 70}))
        self.assertEqual(shard_loads(samples, 60), {0: 0, 1: 1200, 2: 79, 3: 0},
                         "from the newest sample that is a window old")

    def test_a_members_load_is_what_the_shards_it_leads_committed(self):
        loads = {0: 5, 1: 100, 2: 50, 3: 100}
        leaders = {0: 1, 1: 2, 2: 3, 3: 2, 4: None}
        self.assertEqual(member_loads(loads, leaders, [1, 2, 3, 4]), {1: 5, 2: 200, 3: 50, 4: 0})
        self.assertEqual(member_loads(loads, leaders, [1, 3]), {1: 5, 3: 50})

    def test_members_are_apart_by_the_difference_in_percent_of_the_higher(self):
        self.assertEqual(apart({1: 100, 2: 80, 3: 90}), 20.0)
        self.assertEqual(apart({1: 300, 2: 0}), 100.0)
        self.assertEqual(apart({1: 0, 2: 0}), 0.0)
        self.assertEqual(apart({}), 0.0)

    def test_by_count_a_shard_is_with_its_shard_mod_n_th_voter(self):
        seen = status([3, 1, 1, 1, 1, 1], voters=(1, 2, 3, 4))
        self.assertEqual(preferred(seen), {0: 3, 1: 2, 2: 3, 3: 4, 4: 1, 5: 2})

    def test_a_shards_leader_is_the_member_that_says_it_leads(self):
        seen = {1: status([1, 2, 3]), 2: status([1, 2, 3]), 3: None}
        self.assertEqual(leaders_of(seen), {0: 1, 1: 2, 2: None})


def seen(by_all, among):
    """The same status from every member of `among`."""
    return dict.fromkeys(among, by_all)


class Unsettled(unittest.TestCase):
    def test_every_member_votes_and_one_of_them_leads(self):
        self.assertEqual(unsettled(seen(status([1, 2, 3]), [1, 2, 3]), [1, 2, 3]), [])
        self.assertEqual(unsettled({1: status([1, 2, 3]), 2: None}, [1, 2]),
                         ["member 1: shard 0 has voters [1, 2, 3], learners [], leader 1",
                          "member 1: shard 1 has voters [1, 2, 3], learners [], leader 2",
                          "member 1: shard 2 has voters [1, 2, 3], learners [], leader 3",
                          "member 2 gave no status"])

    def test_a_member_that_still_catches_up_or_leads_from_outside(self):
        joining = status([1, 2], voters=(1, 2, 3), learners=(4,))
        self.assertEqual(len(unsettled({1: joining}, [1])), 2)
        gone = status([1, 4], voters=(1, 2, 3), removed=(4,))
        self.assertEqual(unsettled(seen(gone, [1, 2, 3]), [1, 2, 3], removed=4),
                         [f"member {n}: shard 1 has voters [1, 2, 3], learners [], leader 4"
                          for n in [1, 2, 3]])
        self.assertEqual(unsettled(seen(status([1, 2]), [1, 2, 3]), [1, 2, 3], removed=4),
                         [f"member {n} has member 4 as None" for n in [1, 2, 3]])

    def test_only_a_shards_leader_says_whether_it_is_replicated(self):
        lagging = status([1, 2], under_replicated=True)
        self.assertEqual(unsettled(seen(lagging, [1, 2, 3]), [1, 2, 3]),
                         ["shard 0 is under-replicated on its leader 1",
                          "shard 1 is under-replicated on its leader 2"])

    def test_with_three_zones_a_shard_has_a_voter_in_each(self):
        zones = {1: "a", 2: "b", 3: "c", 4: "a"}
        spread = status([1, 2], voters=(1, 2, 3), learners=(4,), zones=zones)
        self.assertEqual(unsettled(seen(spread, [1, 2, 3, 4]), [1, 2, 3, 4]), [])
        twice = status([1, 2], voters=(1, 2, 4), learners=(3,), zones=zones)
        self.assertEqual(len(unsettled({1: twice}, [1, 2, 3, 4])), 5)
        two = {1: "a", 2: "b", 3: "b"}
        self.assertEqual(unsettled(seen(status([1, 2], zones=two), [1, 2, 3]), [1, 2, 3]), [])


if __name__ == "__main__":
    unittest.main()
