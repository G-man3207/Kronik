"""The OIDC tests' Python runtime installs only wheels whose SHA-256 its
requirements pin (#1959).

scripts/requirements-oidc-tests.txt pinned cryptography, cffi and pycparser
by version only, and every install of it ran `pip install
--only-binary=:all:` without `--require-hashes`, so pip installed whatever
wheel the index served under the pinned version. Each requirement now
carries the SHA-256 of its version's wheels, and the installs in ci.yml,
nightly.yml and CONTRIBUTING.md pass `--require-hashes`, with which pip
refuses a wheel with any other digest and a requirement without a hash, even
if the file lost all of its hashes.
"""
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[2]
REQUIREMENTS = "scripts/requirements-oidc-tests.txt"
INSTALLS = (".github/workflows/ci.yml", ".github/workflows/nightly.yml", "CONTRIBUTING.md")


def logical_lines(text):
    """The lines of `text` with backslash continuations joined, as pip and the shell read them."""
    return text.replace("\\\n", " ").splitlines()


class RequirementsOidcTests(unittest.TestCase):
    def test_every_requirement_is_pinned_by_version_and_sha256(self):
        requirements = [line.split() for line in logical_lines((ROOT / REQUIREMENTS).read_text())
                        if line.strip() and not line.startswith("#")]
        self.assertTrue(requirements)
        for requirement, *options in requirements:
            with self.subTest(requirement):
                self.assertRegex(requirement, r"^[\w.-]+==[\w.!+-]+$")
                self.assertTrue(options, "the requirement has no --hash")
                for option in options:
                    self.assertRegex(option, r"^--hash=sha256:[0-9a-f]{64}$")

    def test_every_install_requires_hashes_and_wheels(self):
        for name in INSTALLS:
            commands = [line.split() for line in logical_lines((ROOT / name).read_text())
                        if "pip install" in line and REQUIREMENTS in line]
            with self.subTest(name):
                self.assertTrue(commands, "no pip install of " + REQUIREMENTS)
                for command in commands:
                    self.assertIn("--require-hashes", command)
                    self.assertIn("--only-binary=:all:", command)


if __name__ == "__main__":
    unittest.main()
