import base64
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock
from urllib.parse import parse_qs, urlsplit

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from chaos import (
    Clients,
    Daemon,
    Violation,
    effect_coverage,
    privacy_phase,
    verify_dead_letters,
    verify_identity_replay,
    verify_keyed_receipts,
)

UNKNOWN = "EFFECT_OUTCOME_UNKNOWN"


def letter(n):
    return {"id": f"main:{n}", "actor": f"counter/u{n}", "error_code": UNKNOWN}


def failures(count):
    return {f"main:{n}": (f"counter/u{n}", UNKNOWN) for n in range(1, count + 1)}


class CrashIdentityReplay(unittest.TestCase):
    def setUp(self):
        self.daemon = mock.Mock(spec=Daemon)
        self.summary = {"root_inputs": 3, "replayed": 3, "changed": False, "divergent_turns": 0, "confidence": 1}
        self.daemon.cli.return_value = {"summary": self.summary}

    def test_all_roots_including_any_beyond_the_acknowledged_requests_are_replayed(self):
        for acknowledged in (2, 3):
            report = {"acknowledged": acknowledged}
            verify_identity_replay(self.daemon, 4, report, skip=False)
            self.assertEqual(report["identity_replay"], self.summary)

    def test_an_empty_diff_does_not_prove_coverage(self):
        cases = ((0, 0, 0), (3, 2, 2), (2, 2, 3), (2, 3, 2), (True, 1, 1), (1, True, 1), (2, 2.0, 2))
        for roots, replayed, acknowledged in cases:
            with self.subTest(roots=roots, replayed=replayed, acknowledged=acknowledged):
                summary = self.summary | {"root_inputs": roots, "replayed": replayed}
                self.daemon.cli.return_value = {"summary": summary}
                with self.assertRaisesRegex(Violation, "incomplete identity replay"):
                    verify_identity_replay(self.daemon, 4, {"acknowledged": acknowledged}, skip=False)

    def test_missing_counts_cannot_pass_as_zero(self):
        for field in ("root_inputs", "replayed", "divergent_turns"):
            with self.subTest(field=field), self.assertRaises(Violation):
                summary = self.summary.copy()
                del summary[field]
                self.daemon.cli.return_value = {"summary": summary}
                verify_identity_replay(self.daemon, 4, {"acknowledged": 2}, skip=False)

    def test_complete_replay_still_requires_an_empty_diff(self):
        for change in ({"changed": True}, {"divergent_turns": 1}):
            with self.subTest(change=change), self.assertRaisesRegex(Violation, "not empty"):
                self.daemon.cli.return_value = {"summary": self.summary | change}
                verify_identity_replay(self.daemon, 4, {"acknowledged": 2}, skip=False)

    def test_explicit_skip_is_not_a_pass(self):
        report = {"acknowledged": 2}
        verify_identity_replay(self.daemon, 4, report, skip=True)
        self.assertEqual(report["identity_replay"], {"skipped": True})
        self.daemon.cli.assert_not_called()


class CrashKeyedReceipts(unittest.TestCase):
    def setUp(self):
        self.report = {"keyed_reached_target": 0, "keyed_resent": 0}
        self.receipt = ("ab" * 32, b"pay 10")

    def test_missing_or_malformed_keys_never_count_even_when_identical(self):
        for key in (None, "", "a" * 63, "a" * 65, "g" * 64):
            for count in (1, 2):
                with self.subTest(key=key, count=count), self.assertRaisesRegex(Violation, "Idempotency-Key"):
                    verify_keyed_receipts("k1", [(key, b"pay 10")] * count, self.report, 1)
        self.assertEqual(self.report, {"keyed_reached_target": 0, "keyed_resent": 0})

    def test_a_later_retry_must_keep_both_key_and_body(self):
        for retry in [(None, b"pay 10"), ("cd" * 32, b"pay 10"), (self.receipt[0], b"pay 20")]:
            with self.subTest(retry=retry), self.assertRaisesRegex(Violation, "requests differ"):
                verify_keyed_receipts("k1", [self.receipt, self.receipt, retry], self.report, 1)
        self.assertEqual(self.report, {"keyed_reached_target": 0, "keyed_resent": 0})

    def test_count_reached_effects_separately_from_identical_retries(self):
        for count in (0, 1, 3):
            verify_keyed_receipts(f"k{count}", [self.receipt] * count, self.report, 1)
        self.assertEqual(self.report, {"keyed_reached_target": 2, "keyed_resent": 2})


class CrashIngressRetries(unittest.TestCase):
    def acknowledge(self, turn):
        clients = Clients(0)
        with mock.patch("chaos.post", return_value=(200, "1", turn)):
            clients.worker([("k1-0", "/counter/c0/increment", b"")], 0)
        return clients

    def test_missing_turn_id_is_not_an_acknowledgement(self):
        for turn in (None, "", " \t"):
            with self.subTest(turn=turn):
                clients = self.acknowledge(turn)
                self.assertNotIn("k1-0", clients.acks)
                self.assertIn("Kronik-Turn-Id", clients.errors[0])

    def test_only_the_same_answer_from_the_same_turn_counts(self):
        clients = self.acknowledge("main:7")
        report = {"retried_keys": 0}
        for reply in (None, (500, "1", "main:7"), (200, "2", "main:7"), (200, "1", None),
                      (200, "1", ""), (200, "1", "main:8")):
            with (self.subTest(reply=reply), mock.patch("chaos.post", return_value=reply),
                  self.assertRaisesRegex(Violation, "retrying k1-0")):
                clients.verify_retry("k1-0", report, 1)
        self.assertEqual(report["retried_keys"], 0)
        with mock.patch("chaos.post", return_value=(200, "1", "main:7")):
            clients.verify_retry("k1-0", report, 1)
        self.assertEqual(report["retried_keys"], 1)


class CrashEffectCoverage(unittest.TestCase):
    def setUp(self):
        self.report = {"cycles": 1000, "unsafe_sent": 1000, "unsafe_reached_target": 1000,
                       "unsafe_dead_letters": 1, "keyed_sent": 1000, "keyed_reached_target": 1000,
                       "keyed_resent": 1}

    def test_one_verified_letter_and_one_retry_cover_the_run(self):
        self.assertEqual(effect_coverage(self.report), "complete")

    def test_all_effects_committed_without_a_retry(self):
        self.report.update(unsafe_dead_letters=0, keyed_resent=0)
        with self.assertRaisesRegex(Violation, "EFFECT_OUTCOME_UNKNOWN.*keyed retry"):
            effect_coverage(self.report)

    def test_neither_recovery_path_substitutes_for_the_other(self):
        for field, missing in (("unsafe_dead_letters", f"unsafe {UNKNOWN}"), ("keyed_resent", "keyed retry")):
            with self.subTest(field=field):
                with self.assertRaisesRegex(Violation, missing):
                    effect_coverage(self.report | {field: 0})
                short = self.report | {field: 0, "cycles": 999}
                self.assertEqual(effect_coverage(short), f"not exercised: {missing}")

    def test_all_effect_messages_refused_even_on_a_short_run(self):
        self.report.update(cycles=50, unsafe_reached_target=0, keyed_reached_target=0,
                           unsafe_dead_letters=0, keyed_resent=0)
        with self.assertRaisesRegex(Violation, "no unsafe effect reached"):
            effect_coverage(self.report)

    def test_both_targets_must_receive_requests(self):
        for kind in ("unsafe", "keyed"):
            with self.subTest(kind=kind), self.assertRaisesRegex(Violation, f"no {kind} effect reached"):
                effect_coverage(self.report | {f"{kind}_reached_target": 0, "keyed_resent": 0})


class CrashPrivacy(unittest.TestCase):
    def setUp(self):
        self.data = Path(self.enterContext(tempfile.TemporaryDirectory())) / "data"
        self.state = self.data / "branches/main/state.db"
        self.state.parent.mkdir(parents=True)
        self.state.touch()
        self.daemon = mock.Mock(spec=Daemon)
        self.daemon.start.return_value = (0.1, 10)
        self.daemon.api.side_effect = self.api
        self.target = mock.Mock(port=12345)
        self.turns = {}
        self.erased = None
        self.fetch_result = {}
        self.rebuilt_fault = None

    def api(self, method, path, body: dict | None = None):
        if body is not None:
            if path == "/v1/privacy/mode":
                return 200, {}
            if path == "/v1/privacy/erase":
                self.erased = body["subject"]
                return 200, {}
            self.assertTrue(path.endswith("/messages"))
            turn_id = f"main:{len(self.turns) + 1}"
            canary = body["text"].split("\n\n")[1]
            self.target.receipts.return_value = [(None, canary.encode())]
            reply = f"200 {canary}"
            self.turns[turn_id] = (body["subject"], body["text"], reply)
            result = {"turn_id": turn_id, "outcome": {"kind": "committed"}, "reply": {"text": reply}}
            return 200, result | self.fetch_result
        summary = {"outcome": {"kind": "committed"}, "effects": [{"kind": "http.fetch", "status": "ok"}]}
        if path.endswith("/history"):
            return 200, {"turns": [summary | {"turn_id": key} for key in self.turns]}
        turn_id = path.removeprefix("/v1/turns/")
        subject, spec, reply = self.turns[turn_id]

        def message(text):
            if subject == self.erased:
                text = "[erased]"
            value = {"text": text, "base64": base64.b64encode(text.encode()).decode()}
            return {"body": {"subject": subject, "value": value}}

        turn = summary | {"turn_id": turn_id, "actor": "counter/privacy1",
                          "input": {"msg": message(spec)}, "output": {"reply": message(reply)}}
        if not self.state.exists() and self.rebuilt_fault:
            self.rebuilt_fault(turn, subject == self.erased, spec)
        return 200, turn

    def test_http_success_does_not_prove_a_committed_fetch_with_a_turn_id(self):
        for result in ({"reply": {"text": "error Timeout"}}, {"outcome": {"kind": "failed"}}, {"turn_id": None}):
            with self.subTest(result=result), self.assertRaisesRegex(Violation, "fetch"):
                self.fetch_result = result
                privacy_phase(self.daemon, self.data, self.target, 1)

    def test_successful_reply_requires_a_matching_target_receipt(self):
        for receipts in ([], [(None, b"wrong body")]):
            with self.subTest(receipts=receipts), self.assertRaisesRegex(Violation, "receipt"):
                self.target.receipts.side_effect = [receipts]
                privacy_phase(self.daemon, self.data, self.target, 1)

    def test_retained_reply_lost_only_on_the_rebuilt_daemon(self):
        def lose_reply(turn, erased, spec):
            if not erased:
                turn["output"]["reply"]["body"]["value"] = {"text": "[erased]"}

        self.rebuilt_fault = lose_reply
        with self.assertRaisesRegex(Violation, "rebuilt from the log.*retained"):
            privacy_phase(self.daemon, self.data, self.target, 1)

    def test_erased_request_survives_only_on_the_rebuilt_daemon(self):
        def leak(turn, erased, spec):
            if erased:
                turn["input"]["msg"]["body"]["value"]["text"] = spec

        self.rebuilt_fault = leak
        with self.assertRaisesRegex(Violation, "rebuilt from the log.*erased"):
            privacy_phase(self.daemon, self.data, self.target, 1)

    def test_erased_text_cannot_hide_a_surviving_base64_copy(self):
        def leak(turn, erased, spec):
            if erased:
                turn["input"]["msg"]["body"]["value"]["base64"] = base64.b64encode(spec.encode()).decode()

        self.rebuilt_fault = leak
        with self.assertRaisesRegex(Violation, "rebuilt from the log.*erased"):
            privacy_phase(self.daemon, self.data, self.target, 1)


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
