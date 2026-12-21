"""Docker images in the scripts and foreign tests are pinned by digest (#2146, #2300).

Both `debian:13-slim` and `debian` can change without a commit. Only the
cluster member image is built locally rather than pulled from a registry.
"""
import ast
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
TAGGED = re.compile(r"(?=[a-z])[a-z0-9._/-]+(?::[0-9]+/[a-z0-9._/-]+)?:\w[\w.-]*")
DIGEST = re.compile(r"@sha256:[0-9a-f]{64}\Z")
SHELL = re.compile(r"""^\s*(?:(?:export|local|readonly)\s+)?(\w+)=["']?(?:\$\{\w+:?-)?([^"'\s}]+)""",
                   re.MULTILINE)
RUST_IMAGE = re.compile(r'\bconst\s+(\w+_IMAGE)\s*:\s*&str\s*=\s*"([^"]*)"')
IMAGE_NAMES = {"IMAGE", "IMAGES", "BASE", "RUNTIME", "PG_BASE", "image"}


def python_constants(text):
    for statement in ast.parse(text).body:
        if not isinstance(statement, (ast.Assign, ast.AnnAssign)) or statement.value is None:
            continue
        targets = statement.targets if isinstance(statement, ast.Assign) else [statement.target]
        key = next((t.id for t in targets if isinstance(t, ast.Name) and t.id in IMAGE_NAMES), None)
        value = statement.value
        for node in ast.walk(value):
            if isinstance(node, ast.Constant) and isinstance(node.value, str):
                is_key = isinstance(value, ast.Dict) and node in value.keys
                yield None if is_key else key, node.value


def floating(name, text):
    values = python_constants(text) if name.endswith(".py") else SHELL.findall(text)
    return [value for key, value in values
            if (key in IMAGE_NAMES or TAGGED.fullmatch(value))
            and (name, key, value) != ("cluster-docker.py", "IMAGE", "kronik-cluster-member")
            and not DIGEST.search(value)]


class E2eImages(unittest.TestCase):
    def test_foreign_registry_is_pinned_by_digest(self):
        images = RUST_IMAGE.findall((ROOT / "crates/kronik/tests/foreign.rs").read_text())
        self.assertIn("REGISTRY_IMAGE", [key for key, _ in images])
        for key, value in images:
            self.assertRegex(value, DIGEST, key)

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

    def test_implicit_latest_and_incomplete_digests_float(self):
        self.assertEqual(floating("e2e-x.py", 'IMAGE = "debian"\nIMAGES = {"aws": "motoserver/moto"}\n'),
                         ["debian", "motoserver/moto"])
        self.assertEqual(floating("e2e-x.sh", "PG_BASE=postgres\nimage=${KRONIK_X_IMAGE:-moto@sha256:abc}\n"),
                         ["postgres", "moto@sha256:abc"])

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
