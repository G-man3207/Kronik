"""The send-now trap must be visible before a reader reaches the method docs."""

import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def sdk_docs(path, declaration):
    before, after = (ROOT / "sdk" / path).read_text().split(declaration, 1)
    if path.endswith(".py"):
        return after.split('"""', 2)[1]
    return before.rsplit("\n\n", 1)[-1]


class ConnectionDocsTest(unittest.TestCase):
    def test_overviews_distinguish_the_opening_id_from_other_ids(self):
        examples = (ROOT / "docs/reference/wit-examples.md").read_text()
        overview = examples.split("## connections\n", 1)[1].split("```", 1)[0]
        for language, docs, method, result in (
            ("Rust", sdk_docs("rust/src/connections.rs", "pub struct Connections {"), "send_now", "Ok(false)"),
            ("Go", sdk_docs("go/connections.go", "type ConnectionOps struct"), "SendNow", "false"),
            ("Python", sdk_docs("python/kronik/ctx.py", "class ConnectionOps:"), "send_now", "False"),
            ("TypeScript", sdk_docs("ts/src/ctx.ts", "export class Connections {"), "sendNow", "false"),
            ("WIT", overview, "send-now", "closed"),
        ):
            with self.subTest(language=language):
                opening, _, other = docs.partition("any other")
                for term in (method, "opens", "traps", "fails"):
                    self.assertIn(term, opening)
                self.assertNotIn(result, opening)
                for term in ("live", method, result):
                    self.assertIn(term, other)

    def test_open_handlers_explain_how_to_send_a_welcome_frame(self):
        for path, declaration, send, send_now in (
            ("rust/src/actor.rs", "fn connection_open(", "send", "send_now"),
            ("go/connections.go", "Open func(", "Send", "SendNow"),
            ("python/kronik/connections.py", "class Connections:", "send", "send_now"),
            ("ts/src/actor.ts", "open?(req:", "send", "sendNow"),
        ):
            with self.subTest(path=path):
                docs = sdk_docs(path, declaration)
                self.assertRegex(docs, rf"\b{send}\b")
                for term in ("buffered", "handshake", send_now, "traps"):
                    self.assertIn(term, docs)

    def test_wit_open_example_buffers_its_welcome_frame(self):
        examples = (ROOT / "docs/reference/wit-examples.md").read_text()
        handler = examples.split("fn open(", 1)[1].split("fn frame(", 1)[0]
        self.assertIn("connections::send(", handler)
        self.assertNotIn("connections::send_now(", handler)
