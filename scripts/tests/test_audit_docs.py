"""Audit guidance follows the exported line and the retained inventory decision."""

import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
DOCS = ROOT / "docs"
OPERATIONS = (DOCS / "guides/operations.md").read_text()
SECURITY = (DOCS / "guides/security.md").read_text()
DESIGN = (DOCS / "design/m28-otel.md").read_text()
AUDIT = OPERATIONS.split("### The audit log\n", 1)[1].split("\n### ", 1)[0]
RETENTION = OPERATIONS.split("### Secret retention\n", 1)[1].split("\n### ", 1)[0]
GOLDEN = ROOT / "crates/kronik-otel/tests/golden/audit.jsonl"
LINES = [json.loads(line) for line in GOLDEN.read_text().splitlines()]


class AuditDocsTest(unittest.TestCase):
    def test_operations_explains_the_exported_hash(self) -> None:
        prefix, _ = LINES[0]["record_hash"].rsplit(":", 1)
        marker = f"`{prefix}:`"
        self.assertIn(marker, AUDIT)
        paragraph = next(p for p in AUDIT.split("\n\n") if marker in p)
        for term in (
            LINES[0]["schema"],
            "`record_hash`",
            "scrubbed free text",
            "master key",
            "`kronik audit verify`",
        ):
            self.assertIn(term, " ".join(paragraph.split()))

    def test_cluster_membership_audit_by_release(self) -> None:
        policy = (ROOT / "SECURITY.md").read_text().split("## Security model\n", 1)[1]
        actions = {
            line["action"]
            for line in LINES
            if line["kind"] == "cluster_member" and line["action"].startswith("cluster.")
        }
        self.assertTrue(actions)
        for name, section in (("policy", policy), ("operations", AUDIT)):
            with self.subTest(section=name):
                paragraphs = [" ".join(p.split()) for p in section.split("\n\n")]
                self.assertTrue(
                    any("`v0.6.5`" in p and "membership" in p and "no audit line" in p
                        for p in paragraphs),
                    "missing v0.6.5 membership audit exception",
                )
                for action in actions:
                    self.assertTrue(
                        any("`v0.7.0`" in p and f"`{action}`" in p for p in paragraphs),
                        f"missing v0.7.0 audit action: {action}",
                    )

    def test_retained_inventory_and_withheld_reason(self) -> None:
        reasons = (line["reason"] for line in LINES)
        withheld = next(reason for reason in reasons if reason.startswith("[withheld:"))
        sections = {
            "operations": RETENTION,
            "security": SECURITY.split("- **Audit.**", 1)[1].split("\n- **", 1)[0],
            "M28": DESIGN.split("### 4.3 ", 1)[1].split("\n### ", 1)[0],
        }
        for name, section in sections.items():
            with self.subTest(section=name):
                text = " ".join(section.split())
                self.assertIn("0082-what-leaves-the-node.md#amendment-2026-12-04", text)
                self.assertIn("v0.5.0", text)
                self.assertIn("503 `SECRET_UNAVAILABLE`", text)
                self.assertIn(withheld, text)
