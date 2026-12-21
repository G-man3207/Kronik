import json
import sys
import unittest
from pathlib import Path
from unittest import mock
from urllib.parse import parse_qs, urlsplit

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from chaos import Daemon, Violation, verify_dead_letters

UNKNOWN = "EFFECT_OUTCOME_UNKNOWN"


def letter(n):
    return {"id": f"main:{n}", "actor": f"counter/u{n}", "error_code": UNKNOWN}


def failures(count):
    return {f"main:{n}": (f"counter/u{n}", UNKNOWN) for n in range(1, count + 1)}


class CrashDeadLetters(unittest.TestCase):
    def setUp(self):
        self.daemon = mock.Mock(spec=Daemon)

    def test_an_empty_list_only_passes_without_failed_turns(self):
        self.daemon.api.return_value = (200, {"dead_letters": [], "next": None})
        self.assertEqual(verify_dead_letters(self.daemon, {}, 1), 0)
        with self.assertRaisesRegex(Violation, "missing dead letter main:1"):
            verify_dead_letters(self.daemon, failures(1), 2)

    def test_an_http_error_is_not_an_empty_list(self):
        self.daemon.api.return_value = (503, {"error": {"code": "UNAVAILABLE"}})
        with self.assertRaisesRegex(Violation, "HTTP 503"):
            verify_dead_letters(self.daemon, {}, 1)

    def test_malformed_pages_cannot_pass_as_complete(self):
        bodies: list[object] = [
            None, {}, {"dead_letters": {}}, {"dead_letters": [None]},
            {"dead_letters": [], "next": "main:1"}, {"dead_letters": [letter(1)], "next": 1},
            {"dead_letters": [letter(1)], "next": "main:2"},
        ]
        for body in bodies:
            with self.subTest(body=body), self.assertRaisesRegex(Violation, "malformed|cursor"):
                self.daemon.api.return_value = (200, body)
                verify_dead_letters(self.daemon, failures(1), 1)
        self.daemon.api.side_effect = json.JSONDecodeError("invalid", "{", 0)
        with self.assertRaisesRegex(Violation, "invalid JSON"):
            verify_dead_letters(self.daemon, {}, 1)

    def test_turn_actor_and_error_must_all_match(self):
        for change in [{"id": "main:2"}, {"actor": "counter/u2"}, {"error_code": "TURN_FAILED"}]:
            with self.subTest(change=change), self.assertRaisesRegex(Violation, "unexpected dead letter"):
                self.daemon.api.return_value = (200, {"dead_letters": [letter(1) | change]})
                verify_dead_letters(self.daemon, failures(1), 1)

    def two_pages(self, last):
        first = {"dead_letters": [letter(n) for n in range(1, 101)], "next": "main:100"}
        self.daemon.api.side_effect = [(200, first), (200, {"dead_letters": [last], "next": None})]

    def test_an_unexpected_letter_after_the_first_hundred_fails(self):
        self.two_pages(letter(101))
        with self.assertRaisesRegex(Violation, "unexpected dead letter.*main:101"):
            verify_dead_letters(self.daemon, failures(100), 1)

    def test_a_repeated_letter_across_pages_fails(self):
        self.two_pages(letter(100))
        with self.assertRaisesRegex(Violation, "duplicate dead letter main:100"):
            verify_dead_letters(self.daemon, failures(100), 1)

    def test_each_restart_rechecks_old_letters_without_counting_them_twice(self):
        expected = failures(101)
        for cycle in (1, 2):
            self.two_pages(letter(101))
            self.assertEqual(verify_dead_letters(self.daemon, expected, cycle), 101)
            query = urlsplit(self.daemon.api.call_args.args[1]).query
            self.assertEqual(parse_qs(query)["after"], ["main:100"])
        self.two_pages(letter(102))
        expected["main:102"] = ("counter/u102", UNKNOWN)
        with self.assertRaisesRegex(Violation, "missing dead letter main:101"):
            verify_dead_letters(self.daemon, expected, 3)
