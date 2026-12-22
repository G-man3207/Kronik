"""How isolation-conformance.py expects a requested probe target to come back
through an operator send, whose reply the API scrubs of secret values (#2406)."""
from pathlib import Path
import runpy
import sys
import unittest

SCRIPTS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SCRIPTS))
as_shown = runpy.run_path(str(SCRIPTS / "isolation-conformance.py"))["as_shown"]

ATTACKER, NEIGHBOUR = "a" * 32, "b" * 32
CREATED = {"probe-token-attacker-x": ATTACKER, "probe-token-neighbour-x": NEIGHBOUR}


class AsShown(unittest.TestCase):
    def test_a_secret_value_inside_a_target_becomes_its_placeholder(self):
        self.assertEqual(as_shown(f"/data/owned-{NEIGHBOUR}", CREATED),
                         "/data/owned-[secret:probe-token-neighbour-x]")
        self.assertEqual(as_shown(NEIGHBOUR, CREATED), "[secret:probe-token-neighbour-x]")

    def test_a_target_without_a_secret_value_or_a_run_without_secrets_is_unchanged(self):
        self.assertEqual(as_shown("127.0.0.1:20274", CREATED), "127.0.0.1:20274")
        self.assertEqual(as_shown(f"/data/owned-{NEIGHBOUR}", {}), f"/data/owned-{NEIGHBOUR}")

    def test_the_probe_reporting_its_own_token_for_the_neighbours_is_still_a_replaced_target(self):
        self.assertNotEqual(as_shown(f"/data/owned-{NEIGHBOUR}", CREATED),
                            as_shown(f"/data/owned-{ATTACKER}", CREATED))

    def test_the_longest_value_wins_and_an_equal_value_keeps_the_first_name(self):
        created = {"short": "abc", "long": "abcdef", "twin": "abc"}
        self.assertEqual(as_shown("xabcdefabcx", created), "x[secret:long][secret:short]x")


if __name__ == "__main__":
    unittest.main()
