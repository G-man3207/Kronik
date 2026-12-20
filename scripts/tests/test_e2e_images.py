"""Every Docker image a script of scripts/ names is pinned by digest (#2146).

A tag such as `debian:13-slim` moves: the harness then runs on another image
with no commit, and a failure cannot be reproduced from the repository. The
Docker-based harnesses name their images in constants (`IMAGE`, `RUNTIME`,
`BASE`, `IMAGES`, `PG_BASE=` or `image=${KRONIK_S3_IMAGE:-...}`), and a
constant holding a `NAME:TAG` reference must also carry its `@sha256:`
digest. A bare name such as `kronik-cluster-member`, which cluster-docker.py
builds, has no tag and is not checked.
"""
from pathlib import Path
import ast
import re
import unittest

ROOT = Path(__file__).resolve().parents[2]
TAGGED = re.compile(r"(?=[a-z])[a-z0-9._/-]+(?::[0-9]+/[a-z0-9._/-]+)?:\w[\w.-]*")
SHELL = re.compile(r"""^\s*(?:(?:export|local|readonly)\s+)?\w+=["']?(?:\$\{\w+:?-)?([^"'\s}]+)""", re.M)


def floating(name, text):
    """The image references with a tag and no digest that the module-level
    assignments of the Python `text`, or the shell assignments of the shell
    `text`, name."""
    if name.endswith(".py"):
        values = [node.value for statement in ast.parse(text).body
                  if isinstance(statement, (ast.Assign, ast.AnnAssign)) and statement.value
                  for node in ast.walk(statement.value)
                  if isinstance(node, ast.Constant) and isinstance(node.value, str)]
    else:
        values = SHELL.findall(text)
    return [value for value in values if TAGGED.fullmatch(value)]


class E2eImages(unittest.TestCase):
    def test_every_docker_script_pins_its_images_by_digest(self):
        scripts = {path.name: path.read_text() for pattern in ("*.py", "*.sh")
                   for path in (ROOT / "scripts").glob(pattern)}
        self.assertEqual({name: references for name, text in sorted(scripts.items())
                          if "docker" in text and (references := floating(name, text))}, {})

    def test_a_tag_without_a_digest_floats(self):
        self.assertEqual(floating("e2e-x.py", 'IMAGE = "debian:13-slim"\n'
                                              'IMAGES = {"gcp": "ghcr.io/o/emulator:1.2"}\n'),
                         ["debian:13-slim", "ghcr.io/o/emulator:1.2"])
        self.assertEqual(floating("e2e-x.sh", "PG_BASE=postgres:16\n"
                                              "    local image=${KRONIK_X_IMAGE:-localhost:5000/moto:5}\n"),
                         ["postgres:16", "localhost:5000/moto:5"])

    def test_a_digest_a_local_name_and_other_constants_do_not(self):
        digest = "@sha256:" + "0" * 64
        python = (f'BASE = "debian{digest}"\nIMAGE = ("otel/collector:0.1"\n         "{digest}")\n'
                  'LOCAL = "kronik-cluster-member"\nURL = "https://controller.test:8443"\n'
                  'PATH = "/usr/bin:/bin"\ndef f():\n    image = "debian:13-slim"\n')
        self.assertEqual(floating("e2e-x.py", python), [])
        self.assertEqual(floating("e2e-x.sh", f"image=${{KRONIK_X_IMAGE:-moto/moto:5{digest}}}\n"
                                              'name="kronik-$$"\nhost=127.0.0.1:5000\n'), [])


if __name__ == "__main__":
    unittest.main()
