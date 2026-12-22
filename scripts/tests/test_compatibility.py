"""Frozen inventory boundary tests; public-binary replay is a separate exercised check."""
import argparse
import contextlib
import copy
import io
import json
from pathlib import Path
import runpy
import shutil
import sys
import tempfile
import unittest
from unittest import mock

SCRIPTS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SCRIPTS))
VERIFY = runpy.run_path(str(SCRIPTS / "verify-compatibility.py"))
FIXTURES = SCRIPTS.parent / "tests/compatibility"


class CompatibilityIndexTest(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.index = json.loads((FIXTURES / "releases.json").read_text())
        for case in self.index["releases"]:
            relatives = [case["manifest"], *[item["path"] for item in case["components"]],
                         *[item["path"] for item in case["contracts"].values()]]
            for relative in relatives:
                destination = self.root / relative
                destination.parent.mkdir(parents=True, exist_ok=True)
                # Keep source read-only; private mutation fixtures need writable copies.
                shutil.copyfile(FIXTURES / relative, destination)
        self.path = self.root / "releases.json"

    def load(self, index=None):
        self.path.write_text(json.dumps(self.index if index is None else index))
        return VERIFY["load_index"](self.path)

    def test_actual_frozen_source_and_payload_inventory_is_accepted(self):
        cases = self.load()
        self.assertTrue(cases)
        for case in cases:
            self.assertEqual(VERIFY["component_roles"](case["release"]),
                             {item["role"] for item in case["components"]})
        self.assertEqual({"counter", "notes", "media", "room"},
                         {item["role"] for item in cases[-1]["components"]})

    def test_changed_manifest_bytes_require_new_explicit_provenance(self):
        manifest = self.root / self.index["releases"][0]["manifest"]
        manifest.write_bytes(manifest.read_bytes() + b"\n")
        with self.assertRaisesRegex(VERIFY["Violation"], "manifest digest mismatch"):
            self.load()

    def test_changed_released_component_is_not_an_old_component(self):
        component = self.root / self.index["releases"][0]["components"][0]["path"]
        component.write_bytes(component.read_bytes() + b"changed")
        with self.assertRaisesRegex(VERIFY["Violation"], "payload differs"):
            self.load()

    def test_component_git_object_cannot_be_relabelled_without_bytes(self):
        self.component("v0.1.0", "counter")["git_blob"] = "a" * 40
        with self.assertRaisesRegex(VERIFY["Violation"], "component payload differs from its declared Git blob"):
            self.load()

    def test_another_releases_counter_cannot_replace_the_original(self):
        counter = self.component("v0.1.0", "counter")
        replacement = self.component("v0.3.0", "counter")
        original_blob = counter["git_blob"]
        counter.update(replacement, git_blob=original_blob)
        with self.assertRaisesRegex(VERIFY["Violation"], "component payload differs from its declared Git blob"):
            self.load()

        counter["git_blob"] = replacement["git_blob"]
        for change in ({}, {"producer_git_blob": original_blob, "edit": "rebuilt"}):
            with self.subTest(change=change), mock.patch.dict(counter, change):
                cases = self.load()
                with self.assertRaisesRegex(VERIFY["Violation"], r"v0\.1\.0.*tests/guests/counter\.wasm"):
                    VERIFY["contract_lineage"](cases, FIXTURES)

    def test_release_revision_cannot_disagree_with_actual_producer_manifest(self):
        self.index["releases"][0]["producer_revision"] = "f" * 40
        with self.assertRaisesRegex(VERIFY["Violation"], "producer provenance disagrees"):
            self.load()

    def test_duplicate_releases_do_not_hide_missing_coverage(self):
        self.index["releases"].append(copy.deepcopy(self.index["releases"][0]))
        with self.assertRaisesRegex(VERIFY["Violation"], "duplicate actual release"):
            self.load()

    def test_sql_component_cannot_be_replaced_by_another_counter(self):
        self.index["releases"][0]["components"][1] = copy.deepcopy(self.index["releases"][0]["components"][0])
        with self.assertRaisesRegex(VERIFY["Violation"], "SQL component"):
            self.load()

    def component(self, release, role):
        return next(item for item in self.case(release)["components"] if item["role"] == role)

    def case(self, release):
        return next(case for case in self.index["releases"] if case["release"] == release)

    def test_from_v0_5_0_a_release_has_its_media_and_room_components(self):
        later = [case for case in self.load() if VERIFY["corpus"].records_blobs_and_connections(case["release"])]
        self.assertEqual("v0.5.0", later[0]["release"])
        for case in later:
            self.assertEqual({"counter", "notes", "media", "room"}, {item["role"] for item in case["components"]})

    def test_the_blob_and_connection_guests_come_together(self):
        case = self.case("v0.5.0")
        case["components"] = [item for item in case["components"] if item["role"] != "room"]
        with self.assertRaisesRegex(VERIFY["Violation"], "media and room components"):
            self.load()

    def test_a_role_is_not_listed_twice(self):
        case = self.case("v0.5.0")
        case["components"].append(copy.deepcopy(case["components"][2]))
        with self.assertRaisesRegex(VERIFY["Violation"], "media and room components"):
            self.load()

    def test_a_release_before_v0_5_0_has_no_media_or_room_component(self):
        case = self.case("v0.4.1")
        for role in ("media", "room"):
            case["components"].append(self.component("v0.5.0", role))
        with self.assertRaisesRegex(VERIFY["Violation"], "media and room components"):
            self.load()

    def test_a_v0_5_0_manifest_says_what_its_blobs_and_connections_were(self):
        case = self.case("v0.5.0")
        manifest_path = self.root / case["manifest"]
        manifest = json.loads(manifest_path.read_text())
        manifest["observations"].pop("blobs")
        manifest_path.write_text(json.dumps(manifest))
        case["manifest_sha256"] = VERIFY["corpus"].digest(manifest_path)
        with self.assertRaisesRegex(VERIFY["Violation"], "records blobs and connections"):
            self.load()

    def test_future_index_format_needs_a_deliberate_reader(self):
        self.index["format"] = "kronik.compatibility-index/v99"
        with self.assertRaisesRegex(VERIFY["Violation"], "unsupported"):
            self.load()

    def test_fixture_reference_must_be_normalized_relative_to_corpus(self):
        self.index["releases"][0]["components"][0]["path"] = "../outside.wasm"
        with self.assertRaisesRegex(VERIFY["Violation"], "normalized and relative"):
            self.load()

    def test_nonobject_index_is_a_clean_format_error(self):
        with self.assertRaisesRegex(VERIFY["Violation"], "must be an object"):
            self.load([])

    def test_omitting_a_published_release_cannot_make_the_matrix_green(self):
        self.index["releases"].pop()
        with self.assertRaises(VERIFY["Violation"]):
            self.load()

    def test_published_release_catalog_cannot_be_implicit(self):
        del self.index["published_releases"]
        with self.assertRaises(VERIFY["Violation"]):
            self.load()

    def test_original_root_count_is_not_a_truthy_flag(self):
        self.index["releases"][0]["root_inputs"] = True
        with self.assertRaises(VERIFY["Violation"]):
            self.load()

    def test_contract_bytes_are_from_the_pinned_tag_not_a_regeneration(self):
        contract = self.root / self.index["releases"][0]["contracts"]["api"]["path"]
        contract.write_bytes(contract.read_bytes() + b" ")
        with self.assertRaises(VERIFY["Violation"]):
            self.load()

    def test_contract_git_object_cannot_be_relabelled_without_bytes(self):
        self.index["releases"][0]["contracts"]["api"]["git_blob"] = "a" * 40
        with self.assertRaises(VERIFY["Violation"]):
            self.load()

    def test_contract_role_cannot_be_relabelled_as_another_source(self):
        self.index["releases"][0]["contracts"]["api"]["source_path"] = "docs/reference/json.md"
        with self.assertRaises(VERIFY["Violation"]):
            self.load()

    def test_an_edited_snapshot_names_its_releases_blob_and_the_edit(self):
        edited = next(contract for case in self.index["releases"]
                      for contract in case["contracts"].values() if "producer_git_blob" in contract)
        for change in ({"edit": ""}, {"producer_git_blob": edited["git_blob"]},
                       {"producer_git_blob": "not a blob"}):
            index = copy.deepcopy(self.index)
            target = next(contract for case in index["releases"]
                          for contract in case["contracts"].values() if "producer_git_blob" in contract)
            target.update(change)
            with self.subTest(change=change), self.assertRaisesRegex(VERIFY["Violation"], "edited contract"):
                self.load(index)


class ReleaseTagCoverageTest(unittest.TestCase):
    """The declared catalog is checked against the repository's release tags."""

    def setUp(self):
        self.cases = VERIFY["load_index"](FIXTURES / "releases.json")
        self.revisions = {case["release"]: case["producer_revision"] for case in self.cases}

    def test_a_published_release_tag_needs_a_corpus_case(self):
        tag = f"v0.{max(VERIFY['corpus'].release_version(release)[0] for release in self.revisions) + 1}.0"
        revisions = {**self.revisions, tag: "f" * 40}
        with self.assertRaisesRegex(VERIFY["Violation"], tag.replace(".", "\\.") + " has no corpus case"):
            VERIFY["check_release_tags"](self.cases, revisions)

    def test_a_corpus_case_needs_a_published_release_tag(self):
        revisions = dict(self.revisions)
        del revisions["v0.5.0"]
        with self.assertRaisesRegex(VERIFY["Violation"], "v0\\.5\\.0 is not a published release tag"):
            VERIFY["check_release_tags"](self.cases, revisions)

    def test_a_case_pins_its_release_tags_commit(self):
        revisions = {**self.revisions, "v0.5.0": "f" * 40}
        with self.assertRaisesRegex(VERIFY["Violation"], "v0\\.5\\.0 corpus case"):
            VERIFY["check_release_tags"](self.cases, revisions)

    def test_the_checked_in_catalog_matches_the_release_tags(self):
        revisions = VERIFY["release_tag_revisions"](FIXTURES)
        self.assertIsNotNone(revisions, "needs a Git clone with the release tags: git fetch --unshallow --tags")
        VERIFY["check_release_tags"](self.cases, revisions)


class ContractLineageTest(unittest.TestCase):
    """Each snapshot against its source file at the producer revision, in this clone."""

    def setUp(self):
        self.cases = VERIFY["load_index"](FIXTURES / "releases.json")
        self.assertTrue(VERIFY["contract_lineage"](self.cases, FIXTURES),
                        "needs the producer revisions in the Git history: git fetch --unshallow --tags")

    def edited(self, cases):
        return next(contract for case in cases for contract in case["contracts"].values()
                    if "producer_git_blob" in contract)

    def test_an_undeclared_edit_is_refused(self):
        cases = copy.deepcopy(self.cases)
        edited = self.edited(cases)
        del edited["producer_git_blob"], edited["edit"]
        with self.assertRaisesRegex(VERIFY["Violation"], "declares no edit"):
            VERIFY["contract_lineage"](cases, FIXTURES)

    def test_a_declared_edit_names_the_blob_its_release_had(self):
        cases = copy.deepcopy(self.cases)
        self.edited(cases)["producer_git_blob"] = "a" * 40
        with self.assertRaisesRegex(VERIFY["Violation"], "declares no edit"):
            VERIFY["contract_lineage"](cases, FIXTURES)

    def test_an_unedited_snapshot_cannot_claim_an_edit(self):
        cases = copy.deepcopy(self.cases)
        api = cases[0]["contracts"]["api"]
        api["producer_git_blob"], api["edit"] = "a" * 40, "invented"
        with self.assertRaisesRegex(VERIFY["Violation"], "declares no edit"):
            VERIFY["contract_lineage"](cases, FIXTURES)


class ComponentsStartTest(unittest.TestCase):
    """What the components check prints about its daemon's start."""

    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.work = Path(self.temporary.name) / "components"
        self.case = VERIFY["load_index"](FIXTURES / "releases.json")[-1]

    def check(self, failure=None):
        """check_components with a daemon that writes one log line, starts
        or raises `failure`, and stops the check at its first API call."""
        class Daemon:
            proc = None

            def __init__(self, bin, data, sock, port, log, healthy_timeout):
                self.log = open(log, "ab")
                self.log.write(b"the daemon's last line\n")
                self.log.flush()

            def start(self, env):
                if failure:
                    raise failure
                return 1.234, 7

            def api(self, method, path, body=None, timeout=60):
                raise VERIFY["Violation"]("stopped after the start")

        stderr = io.StringIO()
        args = argparse.Namespace(binary=Path("kronik"), port=47831)
        with mock.patch.dict(VERIFY["check_components"].__globals__, Daemon=Daemon), \
                contextlib.redirect_stderr(stderr), self.assertRaises(VERIFY["Violation"]) as raised:
            VERIFY["check_components"](args, self.case, FIXTURES, self.work)
        return raised.exception, stderr.getvalue()

    def test_a_healthy_start_prints_its_seconds(self):
        error, output = self.check()
        self.assertEqual("stopped after the start", str(error))
        self.assertTrue(output.startswith("compatibility verification: the daemon was healthy after 1.2 s\n"), output)

    def test_a_failed_start_prints_the_log_tail_and_still_fails(self):
        failure = VERIFY["Violation"]("the daemon was not healthy within 30 s")
        error, output = self.check(failure)
        self.assertIs(failure, error)
        self.assertNotIn("healthy after", output)
        self.assertIn("the daemon's last line", output)


def identity_summary(roots=9):
    return {"changed": False, "divergent_turns": 0, "root_inputs": roots,
            "replayed": roots, "approximate": 0, "synthetic": 0, "unverifiable": 0}


class OriginalRootIdentityTest(unittest.TestCase):
    def test_all_original_roots_are_required_not_just_one_successful_root(self):
        VERIFY["corpus"].check_identity_summary(identity_summary(), 9)
        with self.assertRaises(VERIFY["Violation"]):
            VERIFY["corpus"].check_identity_summary(identity_summary(8), 9)

    def test_recorded_effect_identity_cannot_be_approximate_or_synthetic(self):
        for field, value in (("changed", True), ("divergent_turns", 1), ("approximate", 1),
                             ("synthetic", 1), ("unverifiable", 1), ("replayed", 8)):
            with self.subTest(field=field), self.assertRaises(VERIFY["Violation"]):
                VERIFY["corpus"].check_identity_summary({**identity_summary(), field: value}, 9)

    def test_json_counts_are_integers_not_float_or_boolean_lookalikes(self):
        for value in (9.0, True, "9"):
            with self.subTest(value=value), self.assertRaises(VERIFY["Violation"]):
                VERIFY["corpus"].check_identity_summary({**identity_summary(), "root_inputs": value}, 9)


class LiveActorStateTest(unittest.TestCase):
    def setUp(self):
        self.source = FIXTURES / "v0.1.0"
        self.manifest = json.loads((self.source / "manifest.json").read_text())
        observed = self.manifest["observations"]
        self.actors = {"counter/a": observed["counter"], "counter/sink": observed["sink"], "notes/a": observed["notes"]}
        self.notes = "released alpha [-]\nreleased beta [-]\n"

    def api(self, method, path, body, timeout=60):
        if path == "/v1/health":
            return 200, {"engine": "candidate"}
        if path.startswith("/v1/integrity?"):
            before = self.manifest["integrity"]
            return 200, {**before, "through_lsn": before["applied_lsn"], "state_hash": "new projection"}
        if path == "/v1/forks":
            return 200, {}
        actor = path.removeprefix("/v1/actors/")
        if method == "GET":
            if actor not in self.actors:
                return 404, {}
            self.inspected.add(actor)
            return 200, self.actors[actor]
        self.assertEqual(self.inspected, {"counter/a", "counter/sink", "notes/a"})
        replies = {("notes/a/messages", "list"): self.notes,
                   ("counter/a/messages", "hmac"): self.manifest["observations"]["hmac"]}
        return 200, {"outcome": {"kind": "committed"}, "reply": {"text": replies[actor, body["name"]]}}

    def verify(self):
        self.inspected: set[str] = set()
        corpus = VERIFY["corpus"]
        upgrade = {"passed": True, "from_engine": self.manifest["engine"], "to_engine": "candidate",
                   "root_inputs": 9, "unverifiable": 0}
        replay = {"summary": identity_summary()}
        with (tempfile.TemporaryDirectory() as root, contextlib.redirect_stdout(io.StringIO()),
              mock.patch.object(corpus.Daemon, "start"), mock.patch.object(corpus.Daemon, "api", self.api),
              mock.patch.object(corpus, "run_json", side_effect=[upgrade, replay, replay])):
            work = Path(root) / "candidate"
            corpus.verify(argparse.Namespace(corpus=self.source, binary=Path(sys.executable), revision="b" * 40,
                                             expected_roots=9, workdir=work, port=47831))
            return json.loads((work / "proof.json").read_text())

    def test_new_fields_and_a_new_projection_are_compatible(self):
        self.actors["counter/a"]["state"][0]["extra"] = True
        proof = self.verify()
        self.assertEqual(proof["state_hash_delta"]["candidate"], "new projection")

    def test_a_changed_counter_or_sink_fails_despite_exact_replay(self):
        for actor in ("counter/a", "counter/sink"):
            with (self.subTest(actor=actor), mock.patch.dict(self.actors[actor]["state"][0], text="0"),
                  self.assertRaisesRegex(VERIFY["Violation"], actor)):
                self.verify()

    def test_a_missing_actor_fails(self):
        del self.actors["counter/sink"]
        with self.assertRaisesRegex(VERIFY["Violation"], "counter/sink.*404"):
            self.verify()

    def test_missing_sql_rows_fail(self):
        self.actors["notes/a"]["sql"]["tables"][0]["rows"] = 0
        with self.assertRaisesRegex(VERIFY["Violation"], "notes/a"):
            self.verify()

    def test_two_reported_rows_do_not_prove_the_contents(self):
        for notes in ("released alpha [-]\n", "released alpha [-]\nreleased zeta [-]\n"):
            with self.subTest(notes=notes), self.assertRaisesRegex(VERIFY["Violation"], "notes/a"):
                self.notes = notes
                self.verify()


if __name__ == "__main__":
    unittest.main()
