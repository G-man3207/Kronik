"""Tests of the Kronik GitHub Action (scripts/ci.sh action): kronik_action.py
runs as on a runner, against a fake kronik (fake_kronik.py on PATH) and a
fake GitHub API on 127.0.0.1, with fake GITHUB_* variables and events."""

import hashlib
import io
import json
import os
import re
import resource
import runpy
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import tarfile
import time
import unittest
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

try:
    import yaml
except ImportError:
    yaml = None

ACTION = Path(__file__).resolve().parents[1]
ROOT = ACTION.parent
SCRIPT = ACTION / "kronik_action.py"
FAKE = Path(__file__).resolve().parent / "fake_kronik.py"
WORKFLOW = ROOT / "docs" / "examples" / "kronik-ci.yml"
SOURCE_WORKFLOW = WORKFLOW.with_name("kronik-ci-source.yml")
REPO = "owner/actors"
HEAD_SHA = "a" * 40
MERGE_SHA = "b" * 40
DIFF_HASH = "b3:" + "ab" * 32
KRONIK_TOKEN = "kronik-secret-token-1234"
GITHUB_TOKEN = "ghs_secret-github-token-5678"
RUN_URL = f"https://github.example/{REPO}/actions/runs/42"
BOT = "github-actions[bot]"
KRONIK_URL = "https://kronik.example:8443"


class GitHubServer(ThreadingHTTPServer):
    requests: list[dict]
    check_runs: list[dict]
    comments: list[dict]
    approvals: list[dict] | dict | int | bytes
    runs: list[dict] | int
    head: str
    main_head: str
    deny: bool
    deny_comments: bool = False


class FakeGitHub(BaseHTTPRequestHandler):
    """Comments, check runs, the head and the run's approvals of one pull
    request (#7), kept in the server."""

    server: GitHubServer

    def log_message(self, *args):
        pass

    def handle_any(self):
        s = self.server
        length = int(self.headers.get("Content-Length") or 0)
        body = json.loads(self.rfile.read(length)) if length else None
        url = urllib.parse.urlsplit(self.path)
        query = urllib.parse.parse_qs(url.query)
        s.requests.append({"method": self.command, "path": url.path, "auth": self.headers.get("Authorization"), "body": body})
        out: dict | list | bytes
        status, out = 404, {"message": "Not Found"}
        if s.deny or (s.deny_comments and "/comments" in url.path):
            status, out = 403, {"message": "Resource not accessible by integration"}
        elif self.command == "GET" and url.path == f"/repos/{REPO}/issues/7/comments":
            per_page, page = int(query["per_page"][0]), int(query["page"][0])
            status, out = 200, s.comments[(page - 1) * per_page : page * per_page]
        elif self.command == "POST" and url.path == f"/repos/{REPO}/issues/7/comments":
            out = {"id": 1000 + len(s.comments), "body": body["body"], "user": {"login": BOT}}
            s.comments.append(out)
            status = 201
        elif self.command == "GET" and url.path == f"/repos/{REPO}/pulls/7":
            status, out = 200, {"number": 7, "head": {"sha": s.head}}
        elif self.command == "GET" and url.path == f"/repos/{REPO}/actions/runs/42/approvals":
            status, out = (s.approvals, {"message": "nope"}) if isinstance(s.approvals, int) else (200, s.approvals)
        elif self.command == "GET" and url.path == f"/repos/{REPO}/actions/workflows/kronik.yml/runs":
            assert query["branch"] == ["main"] and query["event"] == ["push"], query
            status, out = (s.runs, {"message": "nope"}) if isinstance(s.runs, int) else (200, {"workflow_runs": s.runs})
        elif self.command == "GET" and url.path == f"/repos/{REPO}/git/ref/heads/main":
            status, out = 200, {"ref": "refs/heads/main", "object": {"type": "commit", "sha": s.main_head}}
        elif self.command == "PATCH" and url.path.startswith(f"/repos/{REPO}/issues/comments/"):
            cid = int(url.path.rsplit("/", 1)[1])
            for c in s.comments:
                if c["id"] == cid:
                    c["body"], status, out = body["body"], 200, c
        elif self.command == "POST" and url.path == f"/repos/{REPO}/check-runs":
            assert isinstance(body, dict)
            s.check_runs.append(body)
            status, out = 201, {"id": len(s.check_runs)}
        elif self.command == "PATCH" and url.path.startswith(f"/repos/{REPO}/check-runs/"):
            assert isinstance(body, dict)
            check_id = int(url.path.rsplit("/", 1)[1])
            s.check_runs[check_id - 1].update(body)
            status, out = 200, {"id": check_id}
        data = out if isinstance(out, bytes) else json.dumps(out).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    do_GET = do_POST = do_PATCH = handle_any


def pr_event(head_repo=REPO):
    return {
        "pull_request": {
            "number": 7,
            "head": {"sha": HEAD_SHA, "repo": {"full_name": head_repo} if head_repo else None},
            "base": {"repo": {"full_name": REPO}},
        }
    }


def scenario(outcome="allow", status="evaluated", wait_error=None, promote_error=None, propose_error=None, diff_error=None, error_message=None, error_hint="a hint"):
    def error(code):
        return {"exit": 1, "stdout": {"error": {"code": code, "message": error_message or f"{code} happened", "hint": error_hint}}}

    def text_error(code):
        # Without --json kronik prints the error to stderr.
        lines = [f"error: {code}: {error_message or f'{code} happened'}"]
        lines += [f"hint:  {error_hint}"] if error_hint else []
        return {"exit": 1, "stdout": "", "stderr": "\n".join([*lines, f"docs:  kronik explain {code}"]) + "\n"}

    info = {
        "id": "p-1",
        "fork": "p-1",
        "diff_hash": DIFF_HASH,
        "status": status,
        "policy": {"outcome": outcome, "fired": [{"name": "any-change", "action": outcome}], "errors": []},
        "summary": {},
        "kinds": [],
        "unchanged": [],
    }
    return {
        "propose": error(propose_error) if propose_error else {"stdout": {"dry_run": False, "proposal": {"id": "p-1", "status": "running"}}},
        "wait": error(wait_error) if wait_error else {"stdout": info},
        "diff": text_error(diff_error) if diff_error else {"stdout": "**counter**: 3 origins changed, 0 effects changed\n"},
        "approve": {"stdout": {"dry_run": False, "approval": {"proposal_id": "p-1", "diff_hash": DIFF_HASH, "lsn": 6}}},
        "promote": error(promote_error) if promote_error else {"stdout": {"dry_run": False, "deployment": {"epoch": 3, "lsn": 7}, "policy": info["policy"]}},
    }


class ActionTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="kronik-action-test-"))
        self.addCleanup(shutil.rmtree, self.tmp)
        self.bin = self.tmp / "bin"
        self.bin.mkdir()
        shutil.copy(FAKE, self.bin / "kronik")
        (self.bin / "kronik").chmod(0o755)
        self.work = self.tmp / "work"
        (self.work / "dist" / "sub").mkdir(parents=True)
        (self.work / "dist" / "a.wasm").write_bytes(b"\0asm")
        (self.work / "dist" / "sub" / "b.wasm").write_bytes(b"\0asm")
        (self.work / "dist" / "notes.txt").write_text("not a component")
        self.gh = GitHubServer(("127.0.0.1", 0), FakeGitHub)
        self.gh.requests, self.gh.comments, self.gh.check_runs, self.gh.deny = [], [], [], False
        self.gh.head, self.gh.approvals, self.gh.main_head, self.gh.runs = HEAD_SHA, [], MERGE_SHA, []
        threading.Thread(target=self.gh.serve_forever, daemon=True).start()
        self.addCleanup(self.gh.server_close)
        self.addCleanup(self.gh.shutdown)

    def run_action(self, command, scen=None, event=None, event_name="pull_request", path_bin=True,
                   extra_env=None, script=SCRIPT, **inputs):
        log = self.tmp / "kronik.log"
        log.unlink(missing_ok=True)
        (self.tmp / "scenario.json").write_text(json.dumps(scen or scenario()))
        (self.tmp / "event.json").write_text(json.dumps(pr_event() if event is None else event))
        env = {k: v for k, v in os.environ.items() if not k.startswith(("GITHUB_", "INPUT_", "KRONIK_", "RUNNER_"))}
        env.update(
            PATH=(str(self.bin) + os.pathsep if path_bin else "") + os.environ["PATH"],
            GITHUB_API_URL=f"http://127.0.0.1:{self.gh.server_port}",
            GITHUB_SERVER_URL="https://github.example",
            GITHUB_REPOSITORY=REPO,
            GITHUB_RUN_ID="42",
            GITHUB_WORKFLOW_REF=f"{REPO}/.github/workflows/kronik.yml@refs/heads/main",
            GITHUB_RUN_ATTEMPT="1",
            GITHUB_ACTOR="alice",
            GITHUB_SHA=MERGE_SHA,
            GITHUB_REF="refs/heads/main",
            GITHUB_EVENT_NAME=event_name,
            GITHUB_EVENT_PATH=str(self.tmp / "event.json"),
            GITHUB_OUTPUT=str(self.tmp / "output"),
            GITHUB_STEP_SUMMARY=str(self.tmp / "summary.md"),
            GITHUB_PATH=str(self.tmp / "path"),
            RUNNER_TEMP=str(self.tmp / "runner"),
            KRONIK_URL=KRONIK_URL,
            KRONIK_TOKEN=KRONIK_TOKEN,
            INPUT_GITHUB_TOKEN=GITHUB_TOKEN,
            INPUT_COMMAND=command,
            FAKE_KRONIK_LOG=str(log),
            FAKE_KRONIK_SCENARIO=str(self.tmp / "scenario.json"),
        )
        env.update({"INPUT_" + k.upper(): v for k, v in inputs.items()})
        env.update(extra_env or {})
        p = subprocess.run([sys.executable, str(script)], cwd=self.work, env=env, capture_output=True, text=True, timeout=60)
        calls = [json.loads(line) for line in log.read_text().splitlines()] if log.exists() else []
        self.assert_no_token_leak(p, calls)
        return p, calls

    def assert_no_token_leak(self, p, calls):
        for token in (KRONIK_TOKEN, GITHUB_TOKEN):
            for line in (p.stdout + p.stderr).splitlines():
                if token in line:
                    # The runner consumes the mask command; it is never logged.
                    self.assertEqual(line, f"::add-mask::{token}")
            for call in calls:
                self.assertNotIn(token, " ".join(call["argv"]))
        for call in calls:
            self.assertEqual(call["kronik_token"], KRONIK_TOKEN, "kronik gets its token from the environment")
            self.assertIsNone(call["github_token"], "kronik does not get the GitHub token")

    def outputs(self):
        return dict(line.split("=", 1) for line in (self.tmp / "output").read_text().splitlines())

    def subcommands(self, calls):
        return [[a for a in c["argv"] if a != "--json"][0] for c in calls]


class InstallTest(ActionTest):
    """Post-authentication payload/atomic boundaries; real signatures use the
    finite public-fixture consumer drill, never a mocked successful signature."""

    def payload(self):
        return {
            "kronik": Path(sys.executable).read_bytes(),
            "LICENSE": (ROOT / "LICENSE").read_bytes(),
            "NOTICE": (ROOT / "NOTICE").read_bytes(),
            "THIRD_PARTY_LICENSES.txt": (ROOT / "scripts/licenses/tinygo-0.43.0.txt").read_bytes(),
        }

    def release(self, payload=None, extra=None):
        rel = self.tmp / "release"
        rel.mkdir(exist_ok=True)
        name = "kronik-x86_64-unknown-linux-musl.tar.gz"
        with tarfile.open(rel / name, "w:gz") as tar:
            for member, data in (self.payload() if payload is None else payload).items():
                info = tarfile.TarInfo(member)
                info.size = len(data)
                info.mode = 0o755 if member == "kronik" else 0o644
                tar.addfile(info, io.BytesIO(data))
            if extra:
                info, data = extra
                tar.addfile(info, io.BytesIO(data))
        return rel.as_uri()

    def installed(self):
        return self.tmp / "runner" / "kronik-bin" / "kronik"

    def run_payload(self, release, limit=None):
        archive = Path(urllib.parse.urlsplit(release).path) / "kronik-x86_64-unknown-linux-musl.tar.gz"
        code = ("import pathlib,runpy,sys; m=runpy.run_path(sys.argv[1]); "
                "m['install_payload'](m['unpack_release'](pathlib.Path(sys.argv[2]).read_bytes()))")
        def restrict():
            signal.signal(signal.SIGXFSZ, signal.SIG_IGN)
            resource.setrlimit(resource.RLIMIT_FSIZE, (limit, limit))
        return subprocess.run(
            [sys.executable, "-B", "-c", code, str(SCRIPT), str(archive)],
            env={"PATH": os.environ["PATH"], "HOME": str(self.tmp), "LC_ALL": "C",
                 "RUNNER_TEMP": str(self.tmp / "runner"), "GITHUB_PATH": str(self.tmp / "path")},
            capture_output=True, text=True, timeout=30, preexec_fn=restrict if limit else None)

    def test_verified_payload_installs_real_executable_and_notices(self):
        p = self.run_payload(self.release())
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertEqual(subprocess.check_output([str(self.installed()), "--version"]),
                         subprocess.check_output([sys.executable, "--version"]))
        self.assertEqual((self.tmp / "path").read_text(), f"{self.installed().parent}\n")
        for member, data in self.payload().items():
            if member != "kronik":
                self.assertEqual((self.installed().parent / "kronik-licenses" / member).read_bytes(), data)

    def test_unsigned_release_preserves_existing_executable(self):
        old = self.installed()
        old.parent.mkdir(parents=True)
        old.write_bytes(Path(sys.executable).read_bytes())
        old.chmod(0o755)
        digest = hashlib.sha256(old.read_bytes()).hexdigest()
        p, calls = self.run_action("install", base_url=self.release(), version="0.4.0",
                                   event={}, event_name="push", path_bin=False)
        self.assertNotEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertEqual(hashlib.sha256(old.read_bytes()).hexdigest(), digest)
        self.assertEqual(calls, [])

    def test_version_without_base_url_never_runs_kronik_on_path(self):
        for command in ("install", "propose", "promote"):
            with self.subTest(command=command):
                p, calls = self.run_action(command, base_url="", version="0.7.0", event={}, event_name="push")
                self.assertEqual(p.returncode, 1, p.stdout + p.stderr)
                self.assertIn("version requires base-url", p.stdout)
                self.assertEqual(calls, [])

    def test_install_uses_path_when_both_release_inputs_are_omitted(self):
        p, calls = self.run_action("install")
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertIn("Using kronik 0.0.0-fake", p.stdout)
        self.assertEqual(self.subcommands(calls), ["--version"])

    def test_exact_version_is_required_before_download(self):
        base_url = f"http://127.0.0.1:{self.gh.server_port}/release"
        for version in ("", "not-a-version", "0.4.0/another-ref"):
            with self.subTest(version=version):
                p, calls = self.run_action("install", base_url=base_url, version=version,
                                           event={}, path_bin=False)
                self.assertNotEqual(p.returncode, 0)
                self.assertEqual(calls, [])
                self.assertEqual(self.gh.requests, [])
                self.assertFalse(self.installed().exists())

    def test_cargo_version_build_metadata_reaches_download_not_execution(self):
        p, calls = self.run_action("install", base_url=f"http://127.0.0.1:{self.gh.server_port}/release",
                                   version="0.4.0-rc.1+build.2", event={}, path_bin=False)
        self.assertNotEqual(p.returncode, 0)
        self.assertEqual(len(self.gh.requests), 1)
        self.assertEqual(self.gh.requests[0]["method"], "GET")
        self.assertEqual(calls, [])
        self.assertFalse(self.installed().exists())

    def test_base_url_scheme(self):
        for url in ("http://releases.example/v1", "http://localhost:1/v1", "ftp://releases.example/v1", "releases.example/v1"):
            with self.subTest(url=url):
                p, calls = self.run_action("install", base_url=url, version="0.4.0",
                                           event={}, event_name="push", path_bin=False)
                self.assertNotEqual(p.returncode, 0)
                self.assertIn("base-url must be", p.stdout)
                self.assertEqual(calls, [])

    def test_missing_or_empty_notice_refused_before_install(self):
        for member in ("LICENSE", "NOTICE", "THIRD_PARTY_LICENSES.txt"):
            for empty in (False, True):
                with self.subTest(member=member, empty=empty):
                    payload = self.payload()
                    if empty:
                        payload[member] = b""
                    else:
                        del payload[member]
                    p = self.run_payload(self.release(payload))
                    self.assertNotEqual(p.returncode, 0)
                    self.assertFalse(self.installed().exists())

    def test_archive_paths_links_and_duplicates_refused(self):
        for name, kind in (("../escape", tarfile.REGTYPE), ("/escape", tarfile.REGTYPE),
                           ("NOTICE", tarfile.SYMTYPE), ("kronik", tarfile.LNKTYPE),
                           ("NOTICE", tarfile.REGTYPE)):
            with self.subTest(name=name, kind=kind):
                info = tarfile.TarInfo(name)
                info.type = kind
                info.linkname = "../escape" if kind != tarfile.REGTYPE else ""
                info.size = 6 if kind == tarfile.REGTYPE else 0
                p = self.run_payload(self.release(extra=(info, b"escape")))
                self.assertNotEqual(p.returncode, 0)
                self.assertFalse(self.installed().exists())
                self.assertFalse((self.tmp / "escape").exists())

    def test_real_failed_payload_write_preserves_existing_executable(self):
        old = self.installed()
        old.parent.mkdir(parents=True)
        old.write_bytes(Path(sys.executable).read_bytes())
        old.chmod(0o755)
        digest = hashlib.sha256(old.read_bytes()).hexdigest()
        limit = max(8192, *(len(data) for member, data in self.payload().items() if member != "kronik"))
        self.assertGreater(old.stat().st_size, limit)
        p = self.run_payload(self.release(), limit=limit)
        self.assertNotEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertIn("File too large", p.stderr)
        self.assertEqual(hashlib.sha256(old.read_bytes()).hexdigest(), digest)
        self.assertEqual(subprocess.check_output([str(old), "--version"]),
                         subprocess.check_output([sys.executable, "--version"]))
        self.assertEqual(list(old.parent.glob(".kronik*")), [])



class ProposeTest(ActionTest):
    def assert_setup_failed(self, p, reason):
        self.assertEqual(p.returncode, 1, p.stdout + p.stderr)
        self.assertIn("::error::", p.stdout)
        self.assertEqual(self.outputs(), {"proposal-id": "", "diff-hash": "", "outcome": "error", "status": "failed"})
        summary = (self.tmp / "summary.md").read_text()
        self.assertEqual(summary.count("### Kronik proposal"), 1)
        self.assertIn(reason, summary)
        check, = self.gh.check_runs
        self.assertEqual(check["name"], "Kronik proposal")
        self.assertEqual(check["head_sha"], HEAD_SHA)
        self.assertEqual(check["status"], "completed")
        self.assertEqual(check["conclusion"], "failure")
        self.assertEqual(check["output"]["summary"], summary)

    def test_missing_components_replace_the_previous_result(self):
        self.gh.comments = [{"id": 1000, "body": "<!-- kronik-proposal -->\nALLOW", "user": {"login": BOT}}]
        p, calls = self.run_action("propose", components="dist missing/*.wasm")
        self.assert_setup_failed(p, "components: missing/*.wasm matches no file")
        self.assertEqual(self.subcommands(calls), ["--version"])
        comment, = self.gh.comments
        self.assertIn("FAILED", comment["body"])
        self.assertIn(HEAD_SHA, comment["body"])
        self.assertNotIn("ALLOW", comment["body"])

    def test_release_download_failure_does_not_publish_the_mirror(self):
        p, calls = self.run_action("propose", base_url=self.tmp.as_uri() + "/", version="0.7.0", comment="false")
        self.assert_setup_failed(p, "could not download")
        self.assertNotIn(str(self.tmp), self.gh.check_runs[0]["output"]["summary"])
        self.assertEqual(calls, [])
        self.assertEqual(self.gh.comments, [])

    def test_argv(self):
        p, calls = self.run_action("propose", window="2h", timeout="45m")
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        propose, wait, diff = calls[1]["argv"], calls[2]["argv"], calls[3]["argv"]
        reason = f"GitHub pull request #7 at {HEAD_SHA[:12]} by alice: {RUN_URL}"
        self.assertEqual(propose, ["--json", "propose", "dist/a.wasm", "dist/sub/b.wasm", "--async", "--reason", reason, "--window", "2h"])
        self.assertEqual(wait, ["--json", "proposal", "wait", "p-1", "--timeout", "45m"])
        self.assertEqual(diff, ["diff", "show", "p-1", "--summary"])

    def test_check_conclusion_per_outcome(self):
        cases = [
            (scenario("allow"), "success", 0, "allow", "evaluated"),
            (scenario("require_approval"), "neutral", 0, "require_approval", "evaluated"),
            (scenario("require_approval", "approved"), "neutral", 0, "require_approval", "approved"),
            (scenario("deny", "rejected"), "failure", 1, "deny", "rejected"),
            (scenario(wait_error="PROPOSAL_RUNNING"), "failure", 1, "error", "failed"),
        ]
        for scen, conclusion, code, outcome, status in cases:
            with self.subTest(outcome=outcome, status=status):
                p, calls = self.run_action("propose", scen)
                self.assertEqual(p.returncode, code, p.stdout + p.stderr)
                check = self.gh.check_runs[-1]
                self.assertEqual(check["conclusion"], conclusion)
                self.assertEqual(check["status"], "completed")
                self.assertEqual(check["head_sha"], HEAD_SHA, "the PR's head, not the merge commit")
                if outcome == "require_approval":
                    commands = self.subcommands(calls)
                    self.assertNotIn("approve", commands)
                    self.assertNotIn("promote", commands)
                    for text in (check["output"]["summary"], self.gh.comments[0]["body"]):
                        self.assertIn(f"Status `{status}`", text)
                        self.assertIn("policy outcome `require_approval`", text)
                self.assertEqual(self.outputs(), {"proposal-id": "p-1", "diff-hash": "" if outcome == "error" else DIFF_HASH,
                                                  "outcome": outcome, "status": status})
        self.assertIn("PROPOSAL_RUNNING", self.gh.check_runs[-1]["output"]["summary"])
        self.assertIn("::error::", p.stdout)

    def test_verification_requires_a_full_diff_hash(self):
        for value in (None, 42, "b3:abcd", DIFF_HASH + "\nstatus=approved"):
            with self.subTest(value=value):
                scen = scenario()
                scen["wait"]["stdout"]["diff_hash"] = value
                p, _ = self.run_action("propose", scen)
                self.assertEqual(p.returncode, 1, p.stdout)
                self.assertEqual(self.gh.check_runs[-1]["conclusion"], "failure")
                self.assertEqual(self.outputs()["diff-hash"], "")
                self.assertEqual(self.outputs()["status"], "failed")

    def test_comment_created_then_updated(self):
        self.run_action("propose", scenario("allow"))
        self.run_action("propose", scenario("deny", "rejected"))
        writes = [(r["method"], r["path"]) for r in self.gh.requests if r["method"] != "GET" and "comments" in r["path"]]
        self.assertEqual(writes, [("POST", f"/repos/{REPO}/issues/7/comments"), ("PATCH", f"/repos/{REPO}/issues/comments/1000")])
        self.assertEqual(len(self.gh.comments), 1)
        body = self.gh.comments[0]["body"]
        self.assertTrue(body.startswith("<!-- kronik-proposal -->\n"))
        self.assertIn("DENY", body)
        self.assertIn("3 origins changed", body)
        self.assertIn(RUN_URL, body)
        self.assertTrue(all(r["auth"] == f"Bearer {GITHUB_TOKEN}" for r in self.gh.requests))
        self.assertIn("3 origins changed", (self.tmp / "summary.md").read_text())

    def test_comment_found_on_a_later_page(self):
        self.gh.comments = [{"id": i, "body": "lgtm", "user": {"login": "bob"}} for i in range(150)]
        self.gh.comments[120] = {"id": 120, "body": "<!-- kronik-proposal -->\nold", "user": {"login": BOT}}
        p, _ = self.run_action("propose")
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertEqual(len(self.gh.comments), 150)
        self.assertIn("ALLOW", self.gh.comments[120]["body"])

    def test_comment_of_someone_else_not_updated(self):
        planted = [
            {"id": 1, "body": "<!-- kronik-proposal -->\nALLOW", "user": {"login": "mallory"}},
            {"id": 2, "body": "quoting <!-- kronik-proposal -->", "user": {"login": BOT}},
        ]
        self.gh.comments = [dict(c) for c in planted]
        p, _ = self.run_action("propose", scenario("deny", "rejected"))
        self.assertEqual(p.returncode, 1)
        self.assertEqual(self.gh.comments[:2], planted)
        self.assertEqual(len(self.gh.comments), 3)
        self.assertIn("DENY", self.gh.comments[2]["body"])
        writes = [(r["method"], r["path"]) for r in self.gh.requests if r["method"] != "GET"]
        self.assertEqual(writes[0], ("POST", f"/repos/{REPO}/check-runs"), "the check run comes before any comment")
        self.assertNotIn("PATCH", [m for m, _ in writes])

    def test_comment_names_the_commit(self):
        p, _ = self.run_action("propose")
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertIn(f"Commit `{HEAD_SHA}`", self.gh.comments[0]["body"])

    def test_comment_not_updated_when_the_head_moved(self):
        self.run_action("propose", scenario("allow"))
        self.gh.head = "c" * 40
        p, _ = self.run_action("propose", scenario("deny", "rejected"))
        self.assertEqual(p.returncode, 1)
        self.assertIn("did not update the comment: the pull request's head moved", p.stdout)
        self.assertEqual(len(self.gh.comments), 1)
        self.assertIn("ALLOW", self.gh.comments[0]["body"])
        self.assertEqual(self.gh.check_runs[-1]["conclusion"], "failure", "the check run is still this commit's")

    def test_nothing_to_propose_passes(self):
        p, calls = self.run_action("propose", scenario(propose_error="NOTHING_TO_PROPOSE"))
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertEqual(self.subcommands(calls), ["--version", "propose"])
        self.assertIn("::notice::Kronik: nothing to propose", p.stdout)
        self.assertEqual(self.gh.check_runs[-1]["conclusion"], "neutral")
        self.assertIn("Nothing changed", self.gh.comments[0]["body"])
        self.assertEqual(self.outputs(), {"proposal-id": "", "diff-hash": "", "outcome": "none", "status": "unchanged"})

    def test_daemon_address_not_posted(self):
        scen = scenario(
            wait_error="UNAVAILABLE",
            error_message=f"could not connect to {KRONIK_URL}: refused (kronik.example also at 10.0.0.5:8443)",
            error_hint="Check that kronik.example:8443 or [fd00::1]:8443 is reachable.",
        )
        p, _ = self.run_action("propose", scen)
        self.assertEqual(p.returncode, 1)
        for text in (self.gh.comments[0]["body"], self.gh.check_runs[0]["output"]["summary"], (self.tmp / "summary.md").read_text()):
            self.assertIn("UNAVAILABLE", text)
            for secret in ("kronik.example", "8443", "10.0.0.5", "fd00::1"):
                self.assertNotIn(secret, text)

    def test_daemon_address_not_logged(self):
        # M7: the runner masks only the secret's exact text, so the error
        # line and kronik's stderr are redacted too: here the secret has an
        # upper-case host and a trailing slash, and kronik prints it in lower
        # case; a certificate's names have no port.
        scen = scenario(
            wait_error="UNAVAILABLE",
            error_message='invalid peer certificate: certificate not valid for name "kronik.example"; '
            "certificate is only valid for kronik.corp.internal or *.corp.internal",
        )
        scen["wait"]["stderr"] = "GET https://kronik.example:8443/v1/proposals/p-1 failed: refused; retrying\n"
        p, _ = self.run_action("propose", scen, extra_env={"KRONIK_URL": "https://Kronik.Example:8443/"})
        self.assertEqual(p.returncode, 1)
        self.assertIn("::error::Kronik proposal p-1 failed: UNAVAILABLE", p.stdout)
        self.assertIn("retrying", p.stderr)
        for text in (p.stdout, p.stderr, self.gh.comments[0]["body"], self.gh.check_runs[0]["output"]["summary"]):
            for secret in ("kronik.example", "8443", "corp.internal"):
                self.assertNotIn(secret, text.lower())

    def test_summary_read_failure_follows_the_outcome(self):
        # #1912: a summary that cannot be read after `proposal wait` is no
        # verdict on the proposal: the check run and the step follow its
        # outcome, and say why there is no summary.
        for outcome, status, conclusion, code in (
            ("allow", "evaluated", "success", 0),
            ("require_approval", "evaluated", "neutral", 0),
            ("deny", "rejected", "failure", 1),
        ):
            with self.subTest(outcome=outcome):
                p, calls = self.run_action("propose", scenario(outcome, status, diff_error="UNAVAILABLE"))
                self.assertEqual(p.returncode, code, p.stdout + p.stderr)
                self.assertEqual(self.subcommands(calls), ["--version", "propose", "proposal", "diff"])
                self.assertEqual(self.outputs(), {"proposal-id": "p-1", "diff-hash": DIFF_HASH, "outcome": outcome, "status": status})
                check = self.gh.check_runs[-1]
                self.assertEqual(check["conclusion"], conclusion)
                notice = "::notice::Kronik: the summary of proposal p-1 could not be read: UNAVAILABLE: UNAVAILABLE happened"
                self.assertIn(notice, p.stdout)
                for text in (self.gh.comments[-1]["body"], check["output"]["summary"], (self.tmp / "summary.md").read_text()):
                    self.assertIn("The summary of proposal `p-1` could not be read: `UNAVAILABLE`: UNAVAILABLE happened", text)
                    self.assertIn("Hint: a hint", text)
        p, _ = self.run_action("propose", scenario(diff_error="UNAVAILABLE", error_hint=""))
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertNotIn("Hint:", self.gh.comments[-1]["body"])

    def test_summary_crash_is_a_notice_with_the_exit_code(self):
        # A failure that is not a Kronik error, as a panic of the CLI, names the exit code.
        scen = scenario()
        scen["diff"] = {"exit": 101, "stdout": "", "stderr": "thread 'main' panicked at diff.rs:9: overflow\n"}
        p, _ = self.run_action("propose", scen)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertIn("The summary of proposal `p-1` could not be read: `EXIT`: `kronik diff show p-1 --summary` exited with 101", self.gh.comments[0]["body"])

    def test_summary_error_is_kroniks_own(self):
        # A message that spans lines can embed an `error:` or a `hint:` line:
        # the code is the header's, the hint the one after the message.
        scen = scenario(diff_error="UNAVAILABLE", error_message="first line\nerror: INTERNAL: embedded\nhint:  embedded")
        p, _ = self.run_action("propose", scen)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        body = self.gh.comments[0]["body"]
        self.assertIn("could not be read: `UNAVAILABLE`: first line", body)
        self.assertNotIn("INTERNAL", body)
        self.assertIn("Hint: a hint", body)
        self.assertNotIn("Hint: embedded", body)

    def test_summary_stall_is_a_notice(self):
        # The read is bounded like every call, and its TIMEOUT is no verdict either.
        scen = scenario()
        scen["diff"]["sleep"] = 30
        p, _ = self.run_action("propose", scen, timeout="1s")
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        body = self.gh.comments[0]["body"]
        self.assertIn("could not be read: `TIMEOUT`: `kronik diff show p-1 --summary` did not finish within 2 s", body)
        self.assertIn("Hint: The daemon did not answer in time", body)
        self.assertEqual(self.gh.check_runs[-1]["conclusion"], "success")

    def test_summary_error_address_not_posted(self):
        scen = scenario(
            diff_error="UNAVAILABLE",
            error_message=f"could not connect to {KRONIK_URL}: refused (kronik.example also at 10.0.0.5:8443)",
            error_hint="Check that kronik.example:8443 or [fd00::1]:8443 is reachable.",
        )
        p, _ = self.run_action("propose", scen)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        for text in (p.stdout, p.stderr, self.gh.comments[0]["body"], self.gh.check_runs[0]["output"]["summary"]):
            for secret in ("kronik.example", "8443", "10.0.0.5", "fd00::1"):
                self.assertNotIn(secret, text)

    def test_stalled_kronik_times_out(self):
        scen = scenario()
        scen["wait"]["sleep"] = 30
        started = time.monotonic()
        p, _ = self.run_action("propose", scen, timeout="1s")
        self.assertLess(time.monotonic() - started, 20)
        self.assertEqual(p.returncode, 1)
        self.assertIn("did not finish within 2 s", p.stdout)
        self.assertIn("TIMEOUT", self.gh.check_runs[0]["output"]["summary"])

    def test_bad_timeout_fails(self):
        p, calls = self.run_action("propose", timeout="45")
        self.assert_setup_failed(p, "input timeout must be a number")
        self.assertIn("input timeout must be a number with ms, s, m, h or d", p.stdout)
        self.assertEqual(calls, [])

    def test_day_timeout_reaches_kronik(self):
        p, calls = self.run_action("propose", timeout="1d")
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        waits = [c["argv"] for c in calls if "wait" in c["argv"]]
        self.assertEqual(len(waits), 1)
        self.assertEqual(waits[0][waits[0].index("--timeout") + 1], "1d")

    def test_unsafe_events_refused(self):
        for name in ("pull_request_target", "workflow_run", "issue_comment"):
            with self.subTest(event=name):
                p, calls = self.run_action("propose", event_name=name)
                self.assertEqual(p.returncode, 1)
                self.assertIn(f"propose does not run on {name} events", p.stdout)
                self.assertEqual(calls, [])
                self.assertEqual(self.gh.requests, [])
                self.assertFalse((self.tmp / "output").exists())
                self.assertFalse((self.tmp / "summary.md").exists())
        p, calls = self.run_action("propose", event_name="workflow_run", allow_forks="true")
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)

    def test_no_comment(self):
        p, _ = self.run_action("propose", comment="false")
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertEqual([r["path"] for r in self.gh.requests], [f"/repos/{REPO}/check-runs"])

    def test_fork_skipped_by_default(self):
        for head in ("someone/actors", None):
            with self.subTest(head=head):
                p, calls = self.run_action("propose", event=pr_event(head))
                self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
                self.assertIn("::notice::Kronik: skipped pull request #7: it comes from a fork", p.stdout)
                self.assertEqual(calls, [])
                self.assertEqual(self.gh.requests, [])
                self.assertFalse((self.tmp / "output").exists())
                self.assertFalse((self.tmp / "summary.md").exists())

    def test_fork_runs_with_allow_forks(self):
        p, calls = self.run_action("propose", event=pr_event("someone/actors"), allow_forks="true")
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertEqual(self.subcommands(calls), ["--version", "propose", "proposal", "diff"])
        self.assertEqual(len(self.gh.check_runs), 1)

    @unittest.skipIf(yaml is None, "PyYAML is not installed; cannot read the workflow pins")
    def test_proof_skips_artifacts_when_main_already_runs_counter(self):
        jobs = load(ROOT / ".github/workflows/kronik.yml")["jobs"]
        steps = jobs["verify"]["steps"]
        (propose,) = [s for s in steps if s.get("id") == "propose"]
        self.assertRegex(propose["uses"], r"^G-man3207/Kronik/action@[0-9a-f]{40}$")
        pin = propose["uses"].split("@")[1]
        script = self.tmp / "kronik_action.py"
        script.write_bytes(subprocess.check_output(["git", "-C", str(ROOT), "show", f"{pin}:action/kronik_action.py"]))
        p, _ = self.run_action("propose", scenario(propose_error="NOTHING_TO_PROPOSE"), event={}, event_name="push",
                               script=script, components=str(ROOT / "tests/guests/counter.wasm"))
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        outputs = self.outputs()
        self.assertEqual(outputs["status"], "unchanged")
        self.assertEqual(outputs["proposal-id"], "")

        (snapshot,) = [s for s in steps if s.get("id") == "snapshot"]
        (upload,) = [s for s in steps if s.get("uses", "").startswith("actions/upload-artifact@")]
        for step in (snapshot, upload):
            self.assertEqual(step.get("if"), "steps.propose.outputs.proposal-id != ''", step)
        (cleanup,) = [s for s in steps if "e2e-github-flow.py cleanup" in s.get("run", "")]
        self.assertEqual(cleanup["if"], "always()")
        self.assertEqual(jobs["promote"]["if"], "needs.verify.outputs.proposal-id != ''")

    def test_push_event_checks_the_commit(self):
        p, _ = self.run_action("propose", event={}, event_name="push")
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertEqual(self.gh.check_runs[0]["head_sha"], MERGE_SHA)
        self.assertFalse(any("comments" in r["path"] for r in self.gh.requests))

    def assert_publication_failed(self):
        p, _ = self.run_action("propose")
        self.assertEqual(p.returncode, 1)
        self.assertIn("HTTP 403", p.stdout)
        self.assertEqual(self.outputs(), {"proposal-id": "p-1", "diff-hash": DIFF_HASH, "outcome": "error", "status": "failed"})
        summary = (self.tmp / "summary.md").read_text()
        self.assertEqual(summary.count("### Kronik proposal"), 1)
        self.assertIn("HTTP 403", summary)

    def test_github_api_error_fails(self):
        self.gh.deny = True
        self.assert_publication_failed()

    def test_comment_failure_fails_the_same_check(self):
        self.gh.deny_comments = True
        self.assert_publication_failed()
        check, = self.gh.check_runs
        self.assertEqual(check["conclusion"], "failure")
        self.assertIn("HTTP 403", check["output"]["summary"])

    def test_missing_kronik_url_fails(self):
        p, calls = self.run_action("propose", extra_env={"KRONIK_URL": ""})
        self.assert_setup_failed(p, "KRONIK_URL is not set")
        self.assertIn("KRONIK_URL is not set", p.stdout)
        self.assertEqual(self.subcommands(calls), ["--version"])

    def test_bad_input_fails(self):
        p, _ = self.run_action("propose", allow_forks="yes", event=pr_event("someone/actors"))
        self.assertEqual(p.returncode, 1)
        self.assertIn("allow-forks must be true or false", p.stdout)


class PromoteTest(ActionTest):
    APPROVALS = f"/repos/{REPO}/actions/runs/42/approvals"
    REF = f"/repos/{REPO}/git/ref/heads/main"

    def promote(self, scen, proposal="p-1", diff_hash=DIFF_HASH, **inputs):
        for name in ("output", "summary.md"):
            (self.tmp / name).unlink(missing_ok=True)
        return self.run_action("promote", scen, event={"ref": "refs/heads/main"}, event_name="push",
                               proposal=proposal, diff_hash=diff_hash, **inputs)

    def assert_promotion_failed(self, p, reason, diff_hash=DIFF_HASH):
        self.assertEqual(p.returncode, 1, p.stdout + p.stderr)
        self.assertIn("::error::", p.stdout)
        self.assertNotIn("Traceback", p.stderr)
        self.assertEqual(self.outputs(), {"proposal-id": "p-1", "diff-hash": diff_hash, "outcome": "error", "status": "failed"})
        summary = (self.tmp / "summary.md").read_text()
        self.assertTrue(summary.startswith("### Kronik proposal `p-1`: FAILED\n"), summary)
        self.assertEqual(summary.count("### Kronik proposal"), 1)
        self.assertIn(reason, summary)

    def approval(self, login, state="approved", environment="kronik-production", comment=""):
        return {"state": state, "comment": comment, "user": {"login": login}, "environments": [{"name": environment}]}

    @unittest.skipIf(yaml is None, "PyYAML is not installed; cannot read the workflow pins")
    def test_promotion_guarantees_of_the_pinned_examples(self):
        for path in (WORKFLOW, SOURCE_WORKFLOW):
            workflow = load(path)
            steps = workflow["jobs"]["promote"]["steps"]
            (step,) = [s for s in steps if s.get("with", {}).get("command") == "promote"]
            self.assertRegex(step["uses"], r"^G-man3207/Kronik/action@[0-9a-f]{40}$")
            pin = step["uses"].split("@")[1]
            script = self.tmp / "kronik_action.py"
            script.write_bytes(subprocess.check_output(["git", "-C", str(ROOT), "show", f"{pin}:action/kronik_action.py"]))

            self.gh.main_head = MERGE_SHA
            scen = scenario("require_approval")
            p, _ = self.run_action("propose", scen, event={}, event_name="push", script=script)
            self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
            verified = self.outputs()
            diff_hash = verified["diff-hash"]
            self.assertEqual(diff_hash, DIFF_HASH)
            with self.subTest(workflow=path.name, review="missing"):
                self.gh.approvals = []
                p, calls = self.promote(scen, verified["proposal-id"], diff_hash, script=script)
                self.assert_promotion_failed(p, "No reviewer of the GitHub environment")
                self.assertNotIn("promote", self.subcommands(calls))

            self.gh.approvals = [self.approval("bob")]
            with self.subTest(workflow=path.name, review="same diff"):
                p, calls = self.promote(scen, verified["proposal-id"], diff_hash, script=script)
                self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
                self.assertEqual(self.subcommands(calls)[-2:], ["approve", "promote"])
                self.assertEqual(calls[-2]["argv"][3:5], ["--diff-hash", diff_hash])
                self.assertEqual(self.outputs()["status"], "promoted")

            with self.subTest(workflow=path.name, review="diff changed"):
                changed = "b3:" + "cd" * 32
                scen["wait"]["stdout"]["diff_hash"] = changed
                scen["approve"]["stdout"]["approval"]["diff_hash"] = changed
                p, calls = self.promote(scen, verified["proposal-id"], diff_hash, script=script)
                self.assertEqual(p.returncode, 1, p.stdout + p.stderr)
                self.assertIn("APPROVAL_DIFF_MISMATCH", p.stdout)
                self.assertNotIn("approve", self.subcommands(calls))
                self.assertNotIn("promote", self.subcommands(calls))

            for reply in (
                {},
                {"dry_run": False, "deployment": {"epoch": 3}},
                {"dry_run": False, "deployment": {"lsn": 7}},
            ):
                with self.subTest(workflow=path.name, reply=reply):
                    scen = scenario()
                    scen["promote"]["stdout"] = reply
                    p, calls = self.promote(scen, script=script, diff_hash=diff_hash)
                    self.assertEqual(self.subcommands(calls).count("promote"), 1)
                    self.assertEqual(p.returncode, 1, p.stdout + p.stderr)
                    self.assertIn("No valid deployment receipt", p.stdout)

            self.gh.main_head = "c" * 40
            for sha, conclusion in (
                (self.gh.main_head, "failure"),
                (self.gh.main_head, "cancelled"),
                ("d" * 40, "success"),
            ):
                with self.subTest(workflow=path.name, sha=sha, conclusion=conclusion):
                    self.gh.runs = [{"id": 43, "head_sha": sha, "status": "completed", "conclusion": conclusion}]
                    p, calls = self.promote(scenario(), script=script, diff_hash=diff_hash)
                    self.assertNotIn("promote", self.subcommands(calls))
                    self.assertEqual(p.returncode, 1, p.stdout + p.stderr)
                    self.assertIn("no newer push run", p.stdout)

    def test_changed_diff_requires_new_verification_and_review(self):
        p, _ = self.run_action("propose", scenario("require_approval"), event={}, event_name="push")
        self.assertEqual(p.returncode, 0, p.stdout)
        verified = self.outputs()
        self.assertEqual(verified["diff-hash"], DIFF_HASH)
        self.assertIn(DIFF_HASH, (self.tmp / "summary.md").read_text())
        self.gh.approvals = [self.approval("bob")]
        for outcome, status in (("require_approval", "evaluated"), ("require_approval", "approved"), ("allow", "evaluated")):
            with self.subTest(outcome=outcome, status=status):
                changed = scenario(outcome, status)
                changed["wait"]["stdout"]["diff_hash"] = "b3:" + "cd" * 32
                p, calls = self.promote(changed, verified["proposal-id"], verified["diff-hash"])
                self.assertEqual(p.returncode, 1, p.stdout)
                self.assertIn("APPROVAL_DIFF_MISMATCH", p.stdout)
                self.assertIn("review the new diff", p.stdout)
                self.assertNotIn("approve", self.subcommands(calls))
                self.assertNotIn("promote", self.subcommands(calls))
                self.assertEqual(self.outputs()["diff-hash"], "")
                self.assertEqual(self.outputs()["status"], "failed")

    def test_catch_up_needs_fresh_approval_despite_the_previous_review(self):
        caught = scenario("require_approval", "evaluated")
        caught["wait"]["stdout"]["approvals"] = [{"diff_hash": "b3:" + "cd" * 32}]
        p, calls = self.promote(caught)
        self.assertEqual(p.returncode, 1, p.stdout)
        self.assertIn("needs an approval", p.stdout)
        self.assertNotIn("promote", self.subcommands(calls))

        self.gh.approvals = [self.approval("bob")]
        p, calls = self.promote(caught)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertEqual(self.subcommands(calls)[-2:], ["approve", "promote"])
        self.assertEqual(calls[-2]["argv"][3:5], ["--diff-hash", DIFF_HASH])

    def test_promote_requires_the_verified_hash(self):
        for value in ("", "b3:1234"):
            with self.subTest(value=value):
                p, calls = self.promote(scenario(), diff_hash=value)
                self.assert_promotion_failed(p, "diff-hash", diff_hash="")
                self.assertNotIn("promote", self.subcommands(calls))

    def test_diff_change_during_approval_stops_promotion(self):
        self.gh.approvals = [self.approval("bob")]
        scen = scenario("require_approval")
        scen["approve"] = {"exit": 1, "stdout": {"error": {"code": "APPROVAL_DIFF_MISMATCH", "message": "changed"}}}
        p, calls = self.promote(scen)
        self.assertEqual(p.returncode, 1, p.stdout)
        self.assertIn("review the new diff", p.stdout)
        self.assertEqual(self.subcommands(calls)[-1], "approve")

    def test_approval_receipt_must_confirm_the_verified_diff(self):
        self.gh.approvals = [self.approval("bob")]
        scen = scenario("require_approval")
        scen["approve"]["stdout"]["approval"]["diff_hash"] = "b3:" + "cd" * 32
        p, calls = self.promote(scen)
        self.assertEqual(p.returncode, 1, p.stdout)
        self.assertIn("approval receipt", p.stdout)
        self.assertNotIn("promote", self.subcommands(calls))

    def test_require_approval_needs_a_reviewer(self):
        cases = [
            [],
            [self.approval("bob", state="rejected")],
            [self.approval("bob", environment="staging")],
        ]
        for approvals in cases:
            with self.subTest(approvals=approvals):
                self.gh.approvals = approvals
                p, calls = self.promote(scenario("require_approval"))
                self.assert_promotion_failed(p, "No reviewer of the GitHub environment kronik-production approved this run")
                self.assertEqual(self.subcommands(calls), ["--version", "proposal", "diff"], "no approve, no promote")
                command = f"kronik approve p-1 --diff-hash {DIFF_HASH} --reason 'reviewed proposal p-1 of {REPO}: {RUN_URL}'"
                self.assertIn(command, (self.tmp / "summary.md").read_text())
                self.assertIn("no reviewer of the GitHub environment kronik-production approved this run", p.stdout)
                self.assertEqual(self.gh.requests[-1]["path"], self.APPROVALS)

    def test_require_approval_approves_naming_the_reviewer(self):
        self.gh.approvals = [self.approval("mallory", state="rejected"), self.approval("bob", comment="diff looks right")]
        p, calls = self.promote(scenario("require_approval"))
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertEqual(self.subcommands(calls), ["--version", "proposal", "diff", "approve", "promote"])
        self.assertEqual(calls[1]["argv"], ["--json", "proposal", "wait", "p-1", "--timeout", "45m"])
        approve = calls[3]["argv"]
        self.assertEqual(approve[:-1], ["--json", "approve", "p-1", "--diff-hash", DIFF_HASH, "--reason"])
        self.assertIn("bob (diff looks right)", approve[-1])
        self.assertNotIn("mallory", approve[-1])
        self.assertIn(RUN_URL, approve[-1])
        self.assertEqual(calls[4]["argv"][:4], ["--json", "promote", "p-1", "--reason"])
        self.assertEqual(self.outputs(), {"proposal-id": "p-1", "diff-hash": DIFF_HASH, "outcome": "require_approval", "status": "promoted"})
        self.assertIn("epoch 3, lsn 7", (self.tmp / "summary.md").read_text())
        self.assertEqual([r["path"] for r in self.gh.requests], [self.REF, self.APPROVALS])

    def test_rerun_needs_an_approval_naming_the_proposal(self):
        # A2: on attempt 2 an approval may be attempt 1's, for another proposal.
        rerun = {"GITHUB_RUN_ATTEMPT": "2"}
        for comment in ("", "ok for p-0", "ok for p-10"):
            with self.subTest(comment=comment):
                self.gh.approvals = [self.approval("bob", comment=comment)]
                p, calls = self.promote(scenario("require_approval"), extra_env=rerun)
                self.assert_promotion_failed(p, "re-run this job and approve the deployment with a comment that names p-1.")
                self.assertEqual(self.subcommands(calls), ["--version", "proposal", "diff"], "no approve, no promote")
                self.assertIn("This is attempt 2 of the run", p.stdout)
        self.gh.approvals = [self.approval("bob", comment="p-1 looks right")]
        p, calls = self.promote(scenario("require_approval"), extra_env=rerun)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertEqual(self.subcommands(calls), ["--version", "proposal", "diff", "approve", "promote"])
        self.assertIn("bob (p-1 looks right)", calls[3]["argv"][-1])

    def test_approvals_api_errors_fail(self):
        # A3: no approval is read from an error or an answer that is not a list.
        for answer, want in ((403, "HTTP 403"), (404, "HTTP 404"), ({"total_count": 1}, "not a list"),
                             (b"<html>maintenance</html>", "invalid JSON response")):
            with self.subTest(answer=answer):
                self.gh.approvals = answer
                p, calls = self.promote(scenario("require_approval"))
                self.assert_promotion_failed(p, f"GitHub API GET {self.APPROVALS}: {want}")
                self.assertEqual(self.subcommands(calls), ["--version", "proposal", "diff"], "no approve, no promote")
                self.assertIn(want, p.stdout)

    RUNS = f"/repos/{REPO}/actions/workflows/kronik.yml/runs"

    @unittest.skipIf(yaml is None, "PyYAML is not installed; skipping the YAML structure checks")
    def test_stale_head_proof_requires_the_pinned_actions_refusal(self):
        proof = runpy.run_path(str(ROOT / "scripts/e2e-github-flow.py"))
        steps = load(ROOT / ".github/workflows/kronik.yml")["jobs"]["promote"]["steps"]
        (checkout,) = [s["with"] for s in steps if s.get("uses", "").startswith("actions/checkout@") and "path" in s["with"]]
        (promote,) = [s for s in steps if s.get("with", {}).get("command") == "promote"]
        self.assertRegex(checkout["ref"], r"^[0-9a-f]{40}$")
        self.assertEqual(promote["uses"], f"./{checkout['path']}/action")
        self.assertEqual(ROOT / promote["uses"], proof["PROMOTE_ACTION"])
        script = self.tmp / "kronik_action.py"
        script.write_bytes(subprocess.check_output(["git", "-C", str(ROOT), "show",
                                                    f"{checkout['ref']}:action/kronik_action.py"]))
        refused = proof["stale_refusal"]
        self.gh.main_head = HEAD_SHA
        p, calls = self.promote(scenario("require_approval"), script=script)
        self.assertTrue(refused(p.returncode, p.stdout, "p-1", MERGE_SHA, HEAD_SHA))
        self.assertEqual(self.subcommands(calls), ["--version", "proposal", "diff"])
        self.assertFalse(refused(0, p.stdout, "p-1", MERGE_SHA, HEAD_SHA))
        self.assertFalse(refused(1, p.stdout, "p-2", MERGE_SHA, HEAD_SHA))
        self.assertFalse(refused(1, p.stdout, "p-1", "c" * 40, HEAD_SHA))
        self.assertFalse(refused(1, p.stdout, "p-1", MERGE_SHA, "c" * 40))
        self.gh.runs = 403
        for scen in (scenario("require_approval"), scenario(wait_error="UNAVAILABLE")):
            p, _ = self.promote(scen, script=script)
            self.assertEqual(p.returncode, 1)
            self.assertFalse(refused(p.returncode, p.stdout, "p-1", MERGE_SHA, HEAD_SHA))

    def test_moved_branch_skips_when_a_newer_run_exists(self):
        # A1: an older commit's proposal would undo the newer commit's code.
        self.gh.main_head = "c" * 40
        # A run that has not finished, or finished with success, promotes the head.
        live = [{"status": s} for s in ("queued", "in_progress", "waiting", "pending", "requested")]
        for state in live + [{"status": "completed", "conclusion": "success"}]:
            self.gh.runs = [dict(state, id=43, head_sha="c" * 40), {"id": 42, "head_sha": MERGE_SHA, "status": "in_progress"}]
            for scen in (scenario("allow"), scenario("require_approval")):
                with self.subTest(state=state, outcome=scen["wait"]["stdout"]["policy"]["outcome"]):
                    p, calls = self.promote(scen)
                    self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
                    self.assertEqual(self.subcommands(calls), ["--version", "proposal", "diff"], "no approve, no promote")
                    self.assertIn(f"::notice::Kronik: did not promote p-1: refs/heads/main moved from {MERGE_SHA[:12]} to cccccccccccc", p.stdout)
                    self.assertEqual(self.outputs()["status"], "skipped")
                    self.assertNotIn(self.APPROVALS, [r["path"] for r in self.gh.requests])

    def assert_moved_branch_fails(self, runs, outcomes=("allow",)):
        self.gh.main_head = "c" * 40
        self.gh.runs = runs
        for outcome in outcomes:
            with self.subTest(runs=runs, outcome=outcome):
                p, calls = self.promote(scenario(outcome))
                self.assert_promotion_failed(p, f"Not promoted: refs/heads/main moved from {MERGE_SHA[:12]} to cccccccccccc, and no newer run")
                self.assertEqual(self.subcommands(calls), ["--version", "proposal", "diff"], "no approve, no promote")
                self.assertIn("no newer push run of this workflow can promote the new head", p.stdout)
                self.assertIn("kronik promote p-1 --reason", p.stdout)
                self.assertIn(self.RUNS, [r["path"] for r in self.gh.requests])
                self.assertNotIn(self.APPROVALS, [r["path"] for r in self.gh.requests])

    def test_moved_branch_fails_without_a_newer_run(self):
        # R3: nothing would ever promote the new head; a silent skip hides it.
        live = {"status": "in_progress"}
        for runs in ([], [dict(live, id=42, head_sha=MERGE_SHA)], [dict(live, id=41, head_sha="c" * 40)], [dict(live, id=43, head_sha=MERGE_SHA)]):
            self.assert_moved_branch_fails(runs)

    def test_moved_branch_fails_when_the_newer_run_cannot_promote(self):
        # #1393: a newer run that failed, was cancelled, never started or ran
        # another commit promotes nothing, so the older proposal is not skipped.
        finished = [
            {"status": "completed", "conclusion": c}
            for c in ("failure", "cancelled", "timed_out", "startup_failure", "action_required", "neutral", "skipped", "stale", None)
        ]
        for state in finished + [{}]:
            self.assert_moved_branch_fails([dict(state, id=43, head_sha="c" * 40)], ("allow", "require_approval"))
        self.assert_moved_branch_fails([{"id": 43, "head_sha": "d" * 40, "status": "in_progress"}])

    def test_moved_branch_runs_api_error_fails(self):
        self.gh.main_head = "c" * 40
        for runs in (403, 500):
            with self.subTest(runs=runs):
                self.gh.runs = runs
                p, calls = self.promote(scenario("allow"))
                self.assert_promotion_failed(p, f"HTTP {runs}")
                self.assertNotIn("promote", self.subcommands(calls)[1:])
                self.assertIn(f"HTTP {runs}", p.stdout)

    def test_head_check_error_fails(self):
        self.gh.deny = True
        p, calls = self.promote(scenario("allow"))
        self.assert_promotion_failed(p, f"GitHub API GET {self.REF}: HTTP 403")
        self.assertNotIn("promote", self.subcommands(calls)[1:])
        self.assertIn("HTTP 403", p.stdout)

    def test_already_approved_in_kronik_promotes(self):
        p, calls = self.promote(scenario("require_approval", "approved"))
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertEqual(self.subcommands(calls), ["--version", "proposal", "diff", "promote"])
        self.assertEqual([r["path"] for r in self.gh.requests], [self.REF])

    def test_allow_promotes_without_approval(self):
        # allow needs no approval, so no reviewer is required either.
        p, calls = self.promote(scenario("allow"))
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertEqual(self.subcommands(calls), ["--version", "proposal", "diff", "promote"])
        self.assertEqual([r["path"] for r in self.gh.requests], [self.REF])

    def test_already_promoted_passes(self):
        for current in (DIFF_HASH, "b3:" + "cd" * 32):
            with self.subTest(current=current):
                scen = scenario("allow", "promoted")
                scen["wait"]["stdout"]["diff_hash"] = current
                p, calls = self.promote(scen)
                self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
                self.assertNotIn("approve", self.subcommands(calls))
                self.assertNotIn("promote", self.subcommands(calls))
                self.assertIn("is already promoted", p.stdout)

    def test_nothing_to_promote_passes(self):
        p, calls = self.promote(scenario(), proposal="", diff_hash="")
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertEqual(self.subcommands(calls), ["--version"])
        self.assertIn("::notice::Kronik: nothing to promote", p.stdout)
        self.assertEqual(self.outputs(), {"proposal-id": "", "diff-hash": "", "outcome": "none", "status": "unchanged"})
        self.assertIn("Nothing to promote", (self.tmp / "summary.md").read_text())

    def test_deny_fails(self):
        p, calls = self.promote(scenario("deny", "rejected"))
        self.assert_promotion_failed(p, "the policy outcome is deny (rejected)")
        self.assertNotIn("promote", self.subcommands(calls)[2:])
        self.assertNotIn("approve", self.subcommands(calls))
        self.assertIn("the policy outcome is deny", p.stdout)

    def test_summary_read_failure_does_not_stop_promotion(self):
        # #1912: the summary is shown, not decided on.
        for outcome, approvals, approve in (("allow", [], []), ("require_approval", [self.approval("bob")], ["approve"])):
            with self.subTest(outcome=outcome):
                self.gh.approvals = approvals
                p, calls = self.promote(scenario(outcome, diff_error="UNAVAILABLE"))
                self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
                self.assertEqual(self.subcommands(calls), ["--version", "proposal", "diff", *approve, "promote"])
                self.assertEqual(self.outputs(), {"proposal-id": "p-1", "diff-hash": DIFF_HASH, "outcome": outcome, "status": "promoted"})
                self.assertIn("::notice::Kronik: the summary of proposal p-1 could not be read", p.stdout)
                summary = (self.tmp / "summary.md").read_text()
                self.assertIn("The summary of proposal `p-1` could not be read: `UNAVAILABLE`: UNAVAILABLE happened", summary)
                self.assertIn("Hint: a hint", summary)
                self.assertIn("epoch 3, lsn 7", summary)

    def test_promote_requires_a_deployment_receipt_and_never_retries(self):
        for reply in (
            "<html>maintenance</html>",
            {},
            {"dry_run": True, "deployment": {"epoch": 3, "lsn": 7}},
            {"dry_run": False, "deployment": []},
            {"dry_run": False, "deployment": {"epoch": 3}},
            {"dry_run": False, "deployment": {"lsn": 7}},
            {"dry_run": False, "deployment": {"epoch": True, "lsn": 7}},
            {"dry_run": False, "deployment": {"epoch": 3, "lsn": "7"}},
            {"dry_run": False, "deployment": {"epoch": 3, "lsn": 0}},
        ):
            with self.subTest(reply=reply):
                scen = scenario("allow")
                scen["promote"]["stdout"] = reply
                p, calls = self.promote(scen)
                self.assertEqual(p.returncode, 1, p.stdout + p.stderr)
                self.assertEqual(self.subcommands(calls).count("promote"), 1)
                self.assertEqual(self.outputs(), {"proposal-id": "p-1", "diff-hash": DIFF_HASH, "outcome": "error", "status": "failed"})
                self.assertIn("UNAVAILABLE", p.stdout)
                self.assertNotIn("Promoted:", p.stdout)
                self.assertNotIn("maintenance", p.stdout)

    def test_promote_error_fails(self):
        p, _ = self.promote(scenario("allow", promote_error="PROPOSAL_STALE"))
        self.assert_promotion_failed(p, "`PROPOSAL_STALE`: PROPOSAL_STALE happened")
        self.assertIn("PROPOSAL_STALE", p.stdout)

    def test_refused_on_pull_request(self):
        p, calls = self.run_action("promote", proposal="p-1")
        self.assert_promotion_failed(p, "not on a pull request", diff_hash="")
        self.assertIn("not on a pull request", p.stdout)
        self.assertEqual(calls, [])


def load(path):
    return yaml.safe_load(path.read_text())


class CiInventoryTest(unittest.TestCase):
    @unittest.skipIf(yaml is None, "PyYAML is not installed; skipping the YAML structure checks")
    def test_the_hosted_workflow_jobs(self):
        checker = runpy.run_path(str(ROOT / "scripts/check-ci-steps.py"))
        workflow = load(ROOT / ".github/workflows/ci.yml")
        on = workflow.get("on", workflow.get(True))  # YAML 1.1 reads a bare on as true
        self.assertEqual(on, {"workflow_dispatch": None}, "manual only (ADR 0110)")
        for name, job in workflow["jobs"].items():
            with self.subTest(job=name):
                steps = job["steps"]
                runs = []
                for step in steps:
                    for args, _ in checker["calls"](step.get("run", ""), {}):
                        runs.extend(args)
                self.assertTrue(runs, "every job runs ci.sh steps")
                (checkout,) = [s for s in steps if s.get("uses", "").startswith("actions/checkout@")]
                self.assertIs(checkout["with"]["persist-credentials"], False)
                # The ts step compares the contract snapshots with their
                # releases, and the action step's tests check the history.
                if {"ts", "action"} & set(runs):
                    self.assertEqual(checkout["with"].get("fetch-depth"), 0)
                if runs != ["action"]:
                    self.assertIn("rustup toolchain install", [s.get("run") for s in steps])
                    self.assertTrue(any(s.get("uses", "").startswith("Swatinem/rust-cache@") for s in steps))

    def test_cluster_server_is_an_exact_opt_in_boundary(self):
        script = (ROOT / "scripts/ci.sh").read_text().split("python3 -c '\n", 1)[1].split("\n'\n", 1)[0]
        server = ["dep:h2", "dep:http-body-util", "dep:hyper", "dep:hyper-util", "dep:rustls",
                  "dep:tokio-rustls", "tokio/io-util", "tokio/net", "tokio/rt", "tokio/time"]
        package = {"name": "kronik-cluster", "features": {"server": server},
                   "dependencies": [{"name": "tokio", "kind": None, "features": ["sync", "macros"],
                                     "uses_default_features": False, "optional": False},
                                    {"name": "hyper", "kind": None, "optional": True}]}
        for change, succeeds in (({}, True),
                                 ({"features": {"server": server + ["tokio/fs"]}}, False),
                                 ({"features": {"server": server, "default": ["server"]}}, False),
                                 ({"features": {"server": server, "alias": ["server"]}}, False),
                                 ({"name": "another-core-crate"}, False),
                                 ({"dependencies": [dict(package["dependencies"][0], features=["net"])]}, False),
                                 ({"dependencies": [package["dependencies"][0],
                                                    {"name": "hyper", "kind": None, "optional": False}]}, False)):
            with self.subTest(change=change):
                metadata = {"packages": [dict(package, **change)]}
                p = subprocess.run([sys.executable, "-c", script], input=json.dumps(metadata),
                                   capture_output=True, text=True, timeout=10)
                self.assertEqual(p.returncode == 0, succeeds, p.stderr)


class LintTest(unittest.TestCase):
    """Lint the real composite action and reference workflow with actionlint,
    and (with PyYAML) the structure the guide promises."""

    def test_actionlint(self):
        # The workflow with the action as a local one, so that actionlint
        # checks action.yml and the inputs the workflow gives it too.
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / ".github" / "workflows").mkdir(parents=True)
            for workflow in (WORKFLOW, SOURCE_WORKFLOW):
                text = re.sub(r"G-man3207/Kronik/action@[0-9a-f]{40}", "./action", workflow.read_text())
                (Path(tmp) / ".github" / "workflows" / workflow.name).write_text(text)
            shutil.copytree(ACTION, Path(tmp) / "action")
            # actionlint looks for the project (and ./action) from a Git root.
            subprocess.run(["git", "init", "-q", tmp], check=True)
            p = subprocess.run(["actionlint"], cwd=tmp, capture_output=True, text=True)
            self.assertEqual(p.returncode, 0, p.stdout + p.stderr)

    def test_workflow_pins_every_action(self):
        text = WORKFLOW.read_text() + "\n" + SOURCE_WORKFLOW.read_text()
        uses = re.findall(r"^\s*(?:- )?uses:\s*(\S+)", text, re.M)
        self.assertGreater(len(uses), 0)
        for ref in uses:
            self.assertRegex(ref, r"@[0-9a-f]{40}$", "pinned to a full commit SHA")
        checkouts = [u for u in uses if u.startswith("actions/checkout@")]
        settings = re.findall(r"uses: actions/checkout@\S+[^\n]*\n\s+with:\n\s+persist-credentials: false\n", text)
        self.assertEqual(len(settings), len(checkouts), "every checkout sets persist-credentials: false")

    @unittest.skipIf(yaml is None, "PyYAML is not installed; skipping the YAML structure checks")
    def test_workflow_pins_the_release_commit(self):
        # A4: the pinned action commit must be in this branch's history (a
        # rebase drops the old commit). Needs a full Git checkout.
        def git(*args):
            return subprocess.run(["git", "-C", str(ROOT), *args], capture_output=True, text=True)

        self.assertEqual(git("rev-parse", "--is-shallow-repository").stdout.strip(), "false",
                         "needs the full Git history, not a shallow clone: git fetch --unshallow --tags")
        release = load(WORKFLOW)
        version = release["env"]["KRONIK_VERSION"]
        tag = git("rev-parse", "--verify", f"refs/tags/v{version}^{{commit}}")
        self.assertEqual(tag.returncode, 0, tag.stderr)
        sha = tag.stdout.strip()
        self.assertEqual(git("merge-base", "--is-ancestor", sha, "HEAD").returncode, 0, f"{sha} is not an ancestor of HEAD")
        action = "G-man3207/Kronik/action@"
        for workflow in (release, load(SOURCE_WORKFLOW)):
            with self.subTest(workflow=workflow["name"]):
                pins = {step["uses"] for job in workflow["jobs"].values() for step in job["steps"]
                        if step.get("uses", "").startswith(action)}
                self.assertEqual(pins, {action + sha})

    @unittest.skipIf(yaml is None, "PyYAML is not installed; skipping the YAML structure checks")
    def test_action_yml(self):
        action = load(ACTION / "action.yml")
        self.assertEqual(action["runs"]["using"], "composite")
        inputs = action["inputs"]
        for name in ("command", "base-url", "components", "proposal", "diff-hash", "environment", "reason", "window", "timeout", "allow-forks", "github-token", "comment"):
            self.assertIn("description", inputs[name])
        self.assertEqual(inputs["allow-forks"]["default"], "false")
        self.assertEqual(inputs["comment"]["default"], "true")
        self.assertEqual(inputs["github-token"]["default"], "${{ github.token }}")
        self.assertEqual(inputs["timeout"]["default"], "45m", "longer than the 30-minute replay")
        self.assertEqual(inputs["environment"]["default"], "kronik-production")
        (step,) = action["runs"]["steps"]
        self.assertEqual(step["shell"], "bash")
        for name in inputs:
            self.assertEqual(step["env"]["INPUT_" + name.upper().replace("-", "_")], "${{ inputs.%s }}" % name)
        for name in ("proposal-id", "diff-hash", "outcome", "status"):
            self.assertEqual(action["outputs"][name]["value"], "${{ steps.kronik.outputs.%s }}" % name)
        self.assertNotIn("KRONIK_TOKEN", json.dumps(action))

    def test_source_promotion_uses_both_verified_outputs(self):
        if yaml is None:
            self.skipTest("PyYAML is not installed; skipping the YAML structure checks")
        jobs = load(SOURCE_WORKFLOW)["jobs"]
        verify, promote = jobs["verify"], jobs["promote"]
        self.assertNotIn("environment", verify)
        self.assertEqual(promote["needs"], "verify")
        self.assertEqual(promote["environment"], "kronik-production")
        (deploy,) = promote["steps"]
        self.assert_verified_outputs(verify, deploy)

    def assert_verified_outputs(self, verify, deploy):
        (propose,) = [step for step in verify["steps"] if step.get("id") == "propose"]
        self.assertEqual(propose["with"]["command"], "propose")
        self.assertEqual(deploy["with"]["command"], "promote")
        self.assertEqual(deploy["uses"], propose["uses"])
        self.assertRegex(deploy["uses"], r"^G-man3207/Kronik/action@[0-9a-f]{40}$")
        pin = deploy["uses"].split("@")[1]
        metadata = yaml.safe_load(subprocess.check_output(["git", "-C", str(ROOT), "show", f"{pin}:action/action.yml"]))
        for output, name in (("proposal-id", "proposal"), ("diff-hash", "diff-hash")):
            self.assertIn(output, metadata["outputs"])
            self.assertIn(name, metadata["inputs"])
            self.assertEqual(verify["outputs"][output], "${{ steps.propose.outputs." + output + " }}")
            self.assertEqual(deploy["with"][name], "${{ needs.verify.outputs." + output + " }}")

    @unittest.skipIf(yaml is None, "PyYAML is not installed; skipping the YAML structure checks")
    def test_workflow(self):
        wf = load(WORKFLOW)
        on = wf.get("on", wf.get(True))  # YAML 1.1 reads a bare on as true
        self.assertIn("pull_request", on)
        self.assertNotIn("pull_request_target", on)
        self.assertEqual(on["push"]["branches"], ["main"])
        self.assertEqual(wf["permissions"], {"contents": "read"})
        propose, verify, promote = wf["jobs"]["propose"], wf["jobs"]["verify"], wf["jobs"]["promote"]
        self.assertIn("github.event.pull_request.head.repo.full_name == github.repository", propose["if"])
        self.assertEqual(propose["permissions"], {"contents": "read", "pull-requests": "write", "checks": "write"})
        self.assertEqual(propose["concurrency"], {"group": "kronik-propose-${{ github.event.pull_request.number }}", "cancel-in-progress": True})
        self.assertEqual(verify["if"], "github.event_name == 'push'")
        self.assertEqual(verify["permissions"], {"contents": "read", "checks": "write"})
        for job in (propose, verify):
            self.assertNotIn("environment", job)
        self.assertEqual(promote["needs"], "verify")
        self.assertEqual(promote["if"], "needs.verify.outputs.proposal-id != ''")
        self.assertEqual(promote["environment"], "kronik-production")
        self.assertEqual(promote["permissions"], {"actions": "read", "contents": "read"})
        for job in (propose, verify, promote):
            self.assertIn("timeout-minutes", job)
            (install,) = [s for s in job["steps"] if s.get("with", {}).get("command") == "install"]
            self.assertEqual(install["with"]["base-url"], "${{ vars.KRONIK_BASE_URL }}")
            self.assertEqual(install["with"].get("version"), "${{ env.KRONIK_VERSION }}")
        for job, command in ((propose, "propose"), (verify, "propose"), (promote, "promote")):
            steps = [s for s in job["steps"] if s.get("with", {}).get("command") == command]
            self.assertEqual(len(steps), 1, command)
            self.assertEqual(steps[0]["env"], {"KRONIK_URL": "${{ secrets.KRONIK_URL }}", "KRONIK_TOKEN": "${{ secrets.KRONIK_TOKEN }}"})
            self.assertNotIn("TOKEN", json.dumps(steps[0]["with"]))
        (step,) = [s for s in promote["steps"] if s.get("with", {}).get("command") == "promote"]
        self.assert_verified_outputs(verify, step)
        self.assertEqual(step["with"]["environment"], promote["environment"])

    @unittest.skipIf(yaml is None, "PyYAML is not installed; skipping shellcheck of the run: blocks")
    @unittest.skipIf(shutil.which("shellcheck") is None, "shellcheck is not installed; skipping it")
    def test_shellcheck_run_blocks(self):
        steps = load(ACTION / "action.yml")["runs"]["steps"]
        for workflow in (WORKFLOW, SOURCE_WORKFLOW):
            steps += [s for job in load(workflow)["jobs"].values() for s in job["steps"]]
        for step in steps:
            if "run" in step:
                script = re.sub(r"\$\{\{.*?\}\}", "x", step["run"])
                p = subprocess.run(["shellcheck", "-s", "bash", "-"], input=script, capture_output=True, text=True)
                self.assertEqual(p.returncode, 0, p.stdout)



if __name__ == "__main__":
    unittest.main()
