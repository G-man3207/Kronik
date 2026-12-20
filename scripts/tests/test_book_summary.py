"""The book lists every decision once, in numerical order."""

import re
import unittest
from pathlib import Path

DOCS = Path(__file__).resolve().parents[2] / "docs"


class BookSummaryTest(unittest.TestCase):
    def test_decision_chapters(self) -> None:
        decisions = [
            path.name
            for path in (DOCS / "adr").glob("[0-9]*.md")
            if path.name != "0000-template.md"
        ]
        summary = (DOCS / "SUMMARY.md").read_text()
        chapters = re.findall(r"^- \[.+\]\(adr/([^)]+\.md)\)", summary, re.MULTILINE)
        self.assertCountEqual(chapters, decisions)
        self.assertEqual(chapters, sorted(chapters))
