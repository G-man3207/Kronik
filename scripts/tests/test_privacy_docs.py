"""The M8 API and CLI table follows the published privacy interfaces."""

import json
import re
import unittest
from pathlib import Path
from typing import Any

DOCS = Path(__file__).resolve().parents[2] / "docs"
DESIGN = (DOCS / "design/m8-privacy.md").read_text()
API = DESIGN.split("## 12. API and CLI\n", 1)[1].split("\n## ", 1)[0]
CLI = (DOCS / "reference/cli.md").read_text()
OPENAPI = json.loads((DOCS / "reference/openapi.json").read_text())
SCHEMAS = OPENAPI["components"]["schemas"]


def fields(body: dict[str, Any]) -> set[str]:
    ref = body["content"]["application/json"]["schema"]["$ref"]
    return set(SCHEMAS[ref.rsplit("/", 1)[1]]["properties"])


class PrivacyDocsTest(unittest.TestCase):
    def test_api_table_matches_openapi(self) -> None:
        operations = {
            f"`{method.upper()} {path}`": operation
            for path, methods in OPENAPI["paths"].items()
            if path == "/v1/privacy" or path.startswith("/v1/privacy/")
            for method, operation in methods.items()
        }
        rows = [
            line.strip("| ").split(" | ")
            for line in API.splitlines()
            if line.startswith("| `")
        ]
        self.assertCountEqual([row[0] for row in rows], operations)
        for endpoint, scope, request, response in rows:
            with self.subTest(endpoint=endpoint):
                operation = operations[endpoint]
                self.assertEqual(scope, f"`{operation['x-kronik-scope']}`")
                body = operation.get("requestBody")
                self.assertCountEqual(
                    re.findall(r"\w+", request), fields(body) if body else set()
                )
                self.assertCountEqual(
                    re.findall(r"\w+", response), fields(operation["responses"]["200"])
                )

    def test_status_names_the_nested_counts(self) -> None:
        for schema in ("KeystoreCounts", "ResealStatus"):
            for field in SCHEMAS[schema]["properties"]:
                self.assertIn(f"`{field}`", API)

    def test_commands_match_the_cli_reference(self) -> None:
        self.assertNotIn("planned", API.lower())
        for command in ("mode", "status", "erase", "reseal"):
            section = CLI.split(f"## kronik privacy {command}\n", 1)[1]
            usage = section.split("`", 2)[1]
            self.assertIn(usage, API)

    def test_erase_example_has_the_full_response(self) -> None:
        example = CLI.split("$ kronik --json privacy erase ", 1)[1].splitlines()[1]
        expected = SCHEMAS["ErasureResponse"]["properties"]
        self.assertEqual(json.loads(example).keys(), expected.keys())
