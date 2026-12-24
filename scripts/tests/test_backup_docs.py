import unittest
from pathlib import Path

GUIDE = (Path(__file__).resolve().parents[2] / "docs/guides/operations.md").read_text()


def section(heading: str) -> str:
    return GUIDE.split(heading + "\n", 1)[1].split("\n##", 1)[0]


class BackupDocsTest(unittest.TestCase):
    def test_shipping_distinguishes_legacy_and_current_coverage(self) -> None:
        intro = " ".join(section("## Shipping to object storage").split())
        self.assertRegex(intro, r"`v0\.7\.1`[^.]*only shard 0")
        for term in (
            "`--shards 1`",
            "each shard's leader",
            "empty prefix",
            "`cluster.json`",
            "`backup.inventory_complete`",
            "`backup.shards[]`",
            "(#recovering-a-cluster)",
        ):
            self.assertIn(term, intro)

    def test_restore_options_scope_dry_runs_to_the_backup_layout(self) -> None:
        options = section("#### Restore options and interrupted installs")
        paragraphs = [" ".join(p.split()) for p in options.split("\n\n")]
        for layout, checks in (
            ("single-shard", ("listed", "no manifest")),
            (
                "`cluster.json`",
                ("verifies", "temporary", "all shards", "does not install"),
            ),
        ):
            with self.subTest(layout=layout):
                paragraph = next(
                    (p for p in paragraphs if layout in p and "`--dry-run`" in p), ""
                )
                for check in checks:
                    self.assertIn(check, paragraph)
