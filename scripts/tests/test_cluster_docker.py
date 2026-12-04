"""cluster_member: how the cluster scripts reach a member (#1108)."""
from pathlib import Path
import runpy
import unittest

SCRIPTS = Path(__file__).resolve().parents[1]
argv = runpy.run_path(str(SCRIPTS / "cluster_member.py"))["argv"]


class Argv(unittest.TestCase):
    def test_an_ssh_target_runs_the_line_in_its_login_shell(self):
        self.assertEqual(argv("root@192.0.2.1", "kronik cluster status"),
                         ["ssh", "-o", "BatchMode=yes", "root@192.0.2.1", "kronik cluster status"])

    def test_a_container_runs_the_line_in_sh_with_stdin(self):
        self.assertEqual(argv("docker:kronik-m1", "systemctl stop kronik; cat > f"),
                         ["docker", "exec", "-i", "kronik-m1", "sh", "-c", "systemctl stop kronik; cat > f"])


if __name__ == "__main__":
    unittest.main()
