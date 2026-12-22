import json
import os
import pathlib
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))

from kronik.testkit import TestHost  # noqa: E402


class BuildTest(unittest.TestCase):
    def test_test_host_rebuilds_after_a_helper_only_edit(self):
        binary = os.environ.get("KRONIK_BIN", "kronik")
        with tempfile.TemporaryDirectory() as root:
            subprocess.run([binary, "init", "--lang", "python", "shop"], cwd=root, check=True)
            project = pathlib.Path(root) / "shop"
            actor = project / "src/actor.py"
            actor.write_text("from target.helper import step\n" + actor.read_text().replace("+ 1", "+ step"))
            helper = project / "src/target/helper.py"
            helper.parent.mkdir()
            (helper.parent / "__init__.py").touch()
            for step in (2, 3):
                helper.write_text(f"step = {step}\n")
                with TestHost.start(project) as host:
                    response = host.http("POST", "/shop/alice/increment")
                    self.assertEqual(response.status, 200)
                    self.assertEqual(response.json(), {"n": step})
                build = subprocess.check_output([binary, "--json", "build", "--dir", project])
                self.assertIs(json.loads(build)["cached"], True)
