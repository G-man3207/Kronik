"""The M3 design and its grounding example agree with the diff schema."""

import json
import unittest
from pathlib import Path

DOCS = Path(__file__).resolve().parents[2] / "docs"
DESIGN = (DOCS / "design/m3-fork.md").read_text()
DEFS = json.loads((DOCS / "reference/diff-v1.schema.json").read_text())["$defs"]


def section(heading: str) -> str:
    return DESIGN.split(heading, 1)[1].split("\n#", 1)[0]


class DiffDocsTest(unittest.TestCase):
    def test_confidence_uses_the_schema_formula(self) -> None:
        description = DEFS["DiffSummary"]["properties"]["confidence"]["description"]
        formula = description.partition(";")[0]
        self.assertIn(
            formula, DEFS["DiffGroundingRow"]["properties"]["confidence"]["description"]
        )
        self.assertIn("`forked`", section("### 5.1 "))
        for heading in ("### 5.1 ", "### 5.3 ", "## 11. "):
            with self.subTest(heading=heading):
                self.assertIn(formula, " ".join(section(heading).split()))

    def test_grounding_example_counts_answers_from_copies(self) -> None:
        example = section("### 5.3 ").partition("```json")[2].partition("```")[0]
        self.assertTrue(example, "missing grounding example in §5.3")
        rows = json.loads(example)
        self.assertTrue(any(row["forked"] for row in rows))
        for row in rows:
            total = sum(
                row[k] for k in ("exact", "approximate", "synthetic", "live", "forked")
            )
            self.assertEqual(row["confidence"], round(row["exact"] / total, 6))
