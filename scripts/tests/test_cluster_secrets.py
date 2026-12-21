"""The deletion drill needs the actor's recorded HMAC denial (#2382)."""

import importlib.util
import json
import sys
import unittest
from pathlib import Path
from unittest import mock

SCRIPTS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SCRIPTS))
spec = importlib.util.spec_from_file_location("cluster_secrets", SCRIPTS / "cluster-secrets.py")
assert spec and spec.loader
drill = importlib.util.module_from_spec(spec)
spec.loader.exec_module(drill)


def evidence(turn_id="main:3:42", reason="SECRET_NOT_FOUND"):
    denial = f"{reason}: test-key"
    message = f'hmac: Denied("{denial}")'
    body = json.dumps({"error": {"code": "TURN_FAILED", "message": f"turn {turn_id} failed: {message}"}})
    turn = {
        "turn_id": turn_id,
        "input": {"type": "http", "summary": "POST /counter/a/hmac"},
        "outcome": {"kind": "failed", "error_code": "TURN_FAILED", "message": message},
        "effects": [{"kind": "crypto.hmac-sha256", "target": "secret:test-key",
                     "status": "denied", "error": denial}],
    }
    return (500, body, turn_id), {"actor": "counter/a", "turn": turn}


class Deletion(unittest.TestCase):
    def check(self, response, trace):
        with mock.patch.object(drill, "ssh", return_value=json.dumps(trace)):
            return drill.deletion_error("leader", "a", "test-key", response)

    def test_denial_on_shard_zero_and_another_shard(self):
        for turn_id in ("main:42", "main:3:42"):
            self.assertIsNone(self.check(*evidence(turn_id)))

    def test_transport_timeout_and_exhausted_retries_fail(self):
        with mock.patch.object(drill.http.client, "HTTPConnection") as connection:
            answer = connection.return_value.getresponse
            answer.side_effect = [TimeoutError(), mock.Mock(status=503, read=lambda: b"unavailable")]
            for failure in ("timeout", "503"):
                with self.subTest(failure=failure):
                    got = drill.post(["gateway"], 0, "/counter/a/hmac", "test-key\ndata", wait=-1)
                    self.assertIsNotNone(self.check(got, evidence()[1]))

    def test_mac_missing_route_unrelated_failure_and_malformed_replies_fail(self):
        (_, body, turn_id), trace = evidence()
        for response in [(200, "mac", turn_id), (404, "not found", None),
                         (500, body.replace("TURN_FAILED", "INTERNAL"), turn_id),
                         (500, body.replace(turn_id, "main:99"), turn_id),
                         (500, "not JSON", turn_id), (500, "{}", turn_id), (500, "[]", turn_id),
                         (500, body, None), (500, body, "not a turn")]:
            with self.subTest(response=response):
                self.assertIsNotNone(self.check(response, trace))

    def test_an_unavailable_secret_is_not_deleted(self):
        self.assertIsNotNone(self.check(*evidence(reason="SECRET_UNAVAILABLE")))

    def test_gateway_message_alone_is_not_proof(self):
        response, trace = evidence()
        turn = trace["turn"]
        for invalid in [None, {}, dict(trace, actor="counter/b")]:
            with self.subTest(trace=invalid):
                self.assertIsNotNone(self.check(response, invalid))
        for change in [{"turn_id": "main:42"}, {"input": {"type": "http", "summary": "POST /counter/b/hmac"}},
                       {"outcome": dict(turn["outcome"], kind="trap")}, {"effects": []},
                       {"effects": turn["effects"] * 2}, {"effects": None}]:
            with self.subTest(change=change):
                self.assertIsNotNone(self.check(response, dict(trace, turn=turn | change)))

    def test_record_must_deny_this_hmac_for_this_secret(self):
        response, trace = evidence()
        turn = trace["turn"]
        effect = turn["effects"][0]
        for change in [{"kind": "secret.reveal"}, {"target": "secret:other"}, {"status": "ok"},
                       {"error": "SECRET_NOT_FOUND: other"}, {"error": "SECRET_UNAVAILABLE: test-key"}]:
            with self.subTest(change=change):
                changed = dict(turn, effects=[effect | change])
                self.assertIsNotNone(self.check(response, dict(trace, turn=changed)))


if __name__ == "__main__":
    unittest.main()
