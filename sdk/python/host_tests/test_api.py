"""The testkit's `api` against a real test host (`kronik test-host`), with the
cases every SDK's testkit runs (sdk/testdata/testhost-api.json). They need a
kronik binary in KRONIK_BIN: scripts/ci.sh sdks runs them after it builds one."""

import json
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "sdk" / "python"))

from kronik.testkit import TestHost  # noqa: E402

CASES = json.loads((ROOT / "sdk" / "testdata" / "testhost-api.json").read_text(encoding="utf-8"))["cases"]


class ApiTest(unittest.TestCase):
    def test_send_and_state_use_literal_actor_keys(self):
        actors = json.loads((ROOT / "sdk" / "testdata" / "testhost-actors.json").read_text(encoding="utf-8"))
        with TestHost.start(dir=None, wasm=[ROOT / "tests" / "guests" / "counter.wasm"]) as host:
            for actor in actors:
                host.send(actor, "store", actor)
            for actor, path in actors.items():
                with self.subTest(actor=actor):
                    answer = host.api("GET", path)
                    self.assertEqual(answer.status, 200, answer.body)
                    self.assertEqual(answer.body["state"][0]["text"], actor)
                    self.assertEqual(host.state(actor), {"stored": actor.encode()})

    def test_api_requests_answer_as_the_shared_fixture_says(self):
        with TestHost.start(dir=None) as host:
            for case in CASES:
                request = case["request"]
                answer = host.api(request["method"], request["path"], request.get("body"), query=request.get("query"))
                self.assertEqual({"status": answer.status, "body": answer.body}, case["answer"], request)


if __name__ == "__main__":
    unittest.main()
