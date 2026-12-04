"""The cluster scripts' members (#1108): how a script reaches one, and when
scripts/cluster-docker.py lets a script start."""
from pathlib import Path
import runpy
import sys
import unittest

SCRIPTS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SCRIPTS))
argv = runpy.run_path(str(SCRIPTS / "cluster_member.py"))["argv"]
balanced = runpy.run_path(str(SCRIPTS / "cluster-docker.py"))["balanced"]


def status(leaders, voters=(1, 2, 3)):
    """A `kronik cluster status` of three members, with these shard leaders."""
    return {"members": [{}, {}, {}],
            "shards": [{"shard_id": s, "leader_member_id": lead, "local": {"voters": list(voters)}}
                       for s, lead in enumerate(leaders)]}


class Argv(unittest.TestCase):
    def test_an_ssh_target_runs_the_line_in_its_login_shell(self):
        self.assertEqual(argv("root@192.0.2.1", "kronik cluster status"),
                         ["ssh", "-o", "BatchMode=yes", "root@192.0.2.1", "kronik cluster status"])

    def test_a_container_runs_the_line_in_sh_with_stdin(self):
        self.assertEqual(argv("docker:kronik-m1", "systemctl stop kronik; cat > f"),
                         ["docker", "exec", "-i", "kronik-m1", "sh", "-c", "systemctl stop kronik; cat > f"])


class Balanced(unittest.TestCase):
    def test_every_shard_but_0_led_by_its_shard_mod_3_th_voter(self):
        self.assertTrue(balanced(status([3, 2, 3, 1, 2])))

    def test_a_shard_that_will_still_move(self):
        self.assertFalse(balanced(status([3, 2, 1, 1, 2])))

    def test_a_shard_without_a_leader_or_a_voter(self):
        self.assertFalse(balanced(status([1, None, 3])))
        self.assertFalse(balanced(status([1, 2, 3], voters=(1, 2))))


if __name__ == "__main__":
    unittest.main()
