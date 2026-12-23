#!/usr/bin/env python3
"""The Kronik GitHub Action (action.yml runs it; the guide is on the wiki).

Installs kronik from a release after verifying its GitHub OIDC attestation, then:

- install: nothing more;
- propose: proposes the components (of a pull request, or of main in the
  verify job after a merge), waits for the proposal, creates a check run
  whose conclusion follows the policy outcome and, on a pull request,
  comments its summary (one comment, updated);
- promote: checks the verify job's proposal and diff-hash before promoting,
  approving it first when the policy requires an approval and a reviewer
  of the job's GitHub environment approved this run; skipped when the
  branch moved on and a newer push run of this workflow for the new head is
  queued, running or finished with success; failed when the branch moved and
  no such run exists (a newer run that failed or was cancelled promotes
  nothing).

Standard library only. The inputs come as INPUT_* variables; KRONIK_URL and
KRONIK_TOKEN reach kronik through its environment, never its command line.
"""

import glob
import hashlib
import http.client
import ipaddress
import io
import json
import os
import platform
import re
from pathlib import Path
import shlex
import subprocess
import struct
import sys
import tarfile
import tempfile
import threading
import urllib.error
import urllib.parse
import urllib.request

MARKER = "<!-- kronik-proposal -->"
# The login of GITHUB_TOKEN's comments: only its comments are updated.
BOT = "github-actions[bot]"
# require_approval is neutral, not action_required: the approval is the
# production environment's after the merge, and a neutral check does not
# block the merge as a required check, which action_required would.
CONCLUSIONS = {"allow": "success", "require_approval": "neutral", "deny": "failure", "none": "neutral"}
TITLES = {"allow": "ALLOW", "require_approval": "APPROVAL REQUIRED", "deny": "DENY", "none": "NOTHING TO PROPOSE"}
PASSING = ("allow", "require_approval", "none")
# The statuses of a workflow run that has not finished, so can still promote.
LIVE_RUN = ("requested", "queued", "pending", "waiting", "in_progress")
SUMMARY_LIMIT = 65000  # the Checks API takes at most 65535 characters
DIFF_HASH = re.compile(r"b3:[0-9a-f]{64}")
# Events whose pull request code is_fork cannot judge: refused unless
# allow-forks (they can run a fork's code with the secrets).
UNSAFE_EVENTS = ("pull_request_target", "workflow_run", "issue_comment")

# Release identities are source policy, never inputs or environment overrides.
RELEASE_REPOSITORY = "G-man3207/Kronik"
RELEASE_REPOSITORY_ID = "1432583300"
RELEASE_WORKFLOW = ".github/workflows/release.yml"
RELEASE_ISSUER = "https://token.actions.githubusercontent.com"
RELEASE_REF = "refs/tags/v{version}"
RELEASE_ARCHIVE = "kronik-{arch}-unknown-linux-musl.tar.gz"
RELEASE_FILES = {name: name for name in ("kronik", "LICENSE", "NOTICE", "THIRD_PARTY_LICENSES.txt")}
RELEASE_EXTRA_FILES = ("kronik.cdx.json",)
VERIFIER_VERSION = "2.103.3"
VERIFIER_URL = "https://github.com/cli/cli/releases/download/v2.103.3"
VERIFIER_SHA256 = {
    "amd64": "4c806978ffce1cec70853302a56d70ac6da4f19bae7adca4e1a8ab00633dd91d",
    "arm64": "ee32df2323c8847f5fac6cb6b4b69ca75828e9329a8f22f677021f7b3306ce63",
}


class Failure(Exception):
    """Ends the run with an error annotation and exit code 1."""


class KronikError(Failure):
    def __init__(self, code, message, hint=""):
        super().__init__(f"{code}: {message}")
        self.code, self.message, self.hint = code, message, hint


def inp(name, default=""):
    return os.environ.get("INPUT_" + name.upper().replace("-", "_"), "").strip() or default


def flag(name, default):
    value = inp(name, default)
    if value not in ("true", "false"):
        raise Failure(f"input {name} must be true or false, not {value!r}")
    return value == "true"


def env(name, default=""):
    return os.environ.get(name) or default


def annotate(kind, message):
    """A workflow command (::error:: or ::notice::), its message escaped."""
    message = message.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")
    print(f"::{kind}::{message}", flush=True)


def run_url():
    server = env("GITHUB_SERVER_URL", "https://github.com")
    return f"{server}/{env('GITHUB_REPOSITORY')}/actions/runs/{env('GITHUB_RUN_ID')}"


def is_fork(pr):
    head = (pr.get("head") or {}).get("repo")  # null when the fork was deleted
    base = (pr.get("base") or {}).get("repo") or {}
    return not head or head.get("full_name") != base.get("full_name")


def download(url):
    try:
        with urllib.request.urlopen(url, timeout=120) as response:
            return response.read()
    except (OSError, http.client.HTTPException) as e:
        reason = getattr(e, "reason", None)
        detail = reason.strerror if isinstance(reason, OSError) and reason.filename else str(e)
        raise Failure(f"could not download {url}: {detail}") from e


def verify_release(archive, bundle, version, arch, work):
    gh_arch = {"x86_64": "amd64", "aarch64": "arm64"}[arch]
    name = f"gh_{VERIFIER_VERSION}_linux_{gh_arch}"
    verifier = download(f"{VERIFIER_URL}/{name}.tar.gz")
    if hashlib.sha256(verifier).hexdigest() != VERIFIER_SHA256[gh_arch]:
        raise Failure("the official GitHub verifier does not match its source-pinned SHA-256")
    gh = work / "gh"
    try:
        with tarfile.open(fileobj=io.BytesIO(verifier), mode="r:gz") as tar:
            for member, destination in (("bin/gh", gh), ("LICENSE", work / "gh-LICENSE")):
                destination.write_bytes(tar.extractfile(f"{name}/{member}").read())
    except (tarfile.TarError, KeyError, OSError) as error:
        raise Failure(f"could not read the pinned GitHub verifier: {error}") from error
    gh.chmod(0o700)
    private = {}
    for key, directory in (("HOME", "home"), ("GH_CONFIG_DIR", "config"),
                           ("XDG_CACHE_HOME", "cache"), ("TMPDIR", "tmp")):
        path = work / directory
        path.mkdir(mode=0o700)
        private[key] = str(path)
    private.update(PATH="/usr/bin:/bin", LC_ALL="C", GH_HOST="github.com", GH_PROMPT_DISABLED="1")
    ref = RELEASE_REF.format(version=version)
    query = ('if length > 0 and all(.[].verificationResult.signature.certificate; '
             f'.sourceRepositoryIdentifier == "{RELEASE_REPOSITORY_ID}") then true '
             'else error("wrong numeric repository identity") end')
    args = [str(gh), "attestation", "verify", str(archive), "--bundle", str(bundle),
            "--repo", RELEASE_REPOSITORY,
            "--cert-identity", f"https://github.com/{RELEASE_REPOSITORY}/{RELEASE_WORKFLOW}@{ref}",
            "--source-ref", ref, "--cert-oidc-issuer", RELEASE_ISSUER,
            "--deny-self-hosted-runners", "--format", "json", "--jq", query]
    try:
        result = subprocess.run(args, env=private, capture_output=True, text=True, timeout=180)
    except (OSError, subprocess.TimeoutExpired) as error:
        raise Failure(f"release signature verification failed: {error}") from error
    if result.returncode != 0 or result.stdout.strip() != "true":
        raise Failure(f"release signature verification failed: {result.stderr.strip()}")


def unpack_release(archive):
    payload, seen = {}, set()
    try:
        with tarfile.open(fileobj=io.BytesIO(archive), mode="r:gz") as tar:
            for member in tar:
                if not member.isfile() or member.name not in (*RELEASE_FILES.values(), *RELEASE_EXTRA_FILES):
                    raise Failure(f"unsafe release archive member: {member.name!r}")
                if member.name in seen:
                    raise Failure(f"duplicate release archive member: {member.name}")
                seen.add(member.name)
                names = [name for name, path in RELEASE_FILES.items() if path == member.name]
                if names:
                    data = tar.extractfile(member).read()
                    payload.update((name, data) for name in names)
            for member in RELEASE_FILES:
                if not payload.get(member):
                    raise Failure(f"release archive has no nonempty {member}")
    except (tarfile.TarError, EOFError, OSError) as error:
        raise Failure(f"invalid release archive: {error}") from error
    return payload


def install_payload(payload):
    bin_dir = os.path.join(env("RUNNER_TEMP", tempfile.gettempdir()), "kronik-bin")
    license_dir = os.path.join(bin_dir, "kronik-licenses")
    candidate = None
    try:
        os.makedirs(license_dir, exist_ok=True)
        for member in RELEASE_FILES:
            if member == "kronik":
                continue
            with open(os.path.join(license_dir, member), "wb") as f:
                f.write(payload[member])
        path = os.path.join(bin_dir, "kronik")
        fd, candidate = tempfile.mkstemp(prefix=".kronik-", dir=bin_dir)
        with os.fdopen(fd, "wb") as f:
            f.write(payload["kronik"])
            f.flush()
            os.fchmod(f.fileno(), 0o755)
            os.fsync(f.fileno())
        os.replace(candidate, path)
    except OSError as error:
        raise Failure(f"could not install kronik; the existing binary is unchanged: {error}") from error
    finally:
        if candidate is not None and os.path.exists(candidate):
            os.unlink(candidate)
    os.environ["PATH"] = bin_dir + os.pathsep + env("PATH")
    if env("GITHUB_PATH"):
        with open(env("GITHUB_PATH"), "a") as f:
            f.write(bin_dir + "\n")


def install(base_url):
    if platform.system() != "Linux":
        raise Failure(f"kronik runs on Linux runners, not {platform.system()}")
    machine = platform.machine().lower()
    arch = {"x86_64": "x86_64", "amd64": "x86_64", "aarch64": "aarch64", "arm64": "aarch64"}.get(machine)
    if not arch:
        raise Failure(f"there is no kronik for {machine}; there is one for x86_64 and one for aarch64")
    check_base_url(base_url)
    version = inp("version").removeprefix("v")
    if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?", version):
        raise Failure("version must name the exact signed release, for example 0.4.0")
    base_url = base_url.rstrip("/")
    name = RELEASE_ARCHIVE.format(arch=arch)
    archive = download(f"{base_url}/{name}")
    bundle = download(f"{base_url}/{name}.sigstore.json")
    with tempfile.TemporaryDirectory(prefix="kronik-verify-") as directory:
        work = Path(directory)
        archive_path, bundle_path = work / name, work / "bundle.json"
        archive_path.write_bytes(archive)
        bundle_path.write_bytes(bundle)
        verify_release(archive_path, bundle_path, version, arch, work)
    payload = unpack_release(archive)
    binary = payload["kronik"]
    machine_id = {"x86_64": 62, "aarch64": 183}[arch]
    if len(binary) < 20 or binary[:6] != b"\x7fELF\x02\x01" or struct.unpack_from("<H", binary, 18)[0] != machine_id:
        raise Failure(f"the signed release is not a 64-bit little-endian {arch} ELF")
    install_payload(payload)
    print(f"Installed {name} from {base_url}, verified {RELEASE_REPOSITORY} release v{version}")


def check_base_url(base_url):
    """Keep release transport confined to HTTPS, local files or loopback HTTP."""
    url = urllib.parse.urlsplit(base_url)
    if url.scheme in ("https", "file"):
        return
    if url.scheme == "http":
        try:
            if ipaddress.ip_address(url.hostname or "").is_loopback:
                return
        except ValueError:
            pass
    raise Failure(f"base-url must be an https:// or file:// URL, or http:// to a loopback IP address, not {base_url!r}")


def timeout_seconds():
    """The input timeout (kronik's duration: a number with ms, s, m, h or d)."""
    m = re.fullmatch(r"(\d+)(ms|s|m|h|d)", inp("timeout", "45m"))
    if not m:
        raise Failure(
            f"input timeout must be a number with ms, s, m, h or d, such as 45m, not {inp('timeout')!r}"
        )
    return int(m[1]) * {"ms": 0.001, "s": 1, "m": 60, "h": 3600, "d": 86400}[m[2]]


def kronik(*args, as_json=True):
    """Runs kronik: the parsed JSON (or stdout without as_json) on success."""
    argv = ["kronik", *(["--json"] if as_json else []), *args]
    print("$ " + shlex.join(argv), flush=True)
    # kronik needs KRONIK_URL and KRONIK_TOKEN, not the GitHub token.
    child_env = {k: v for k, v in os.environ.items() if k != "INPUT_GITHUB_TOKEN"}
    # The wait itself is bounded by --timeout; this also bounds a stalled
    # connection, with a margin for kronik to report its own timeout first.
    limit = timeout_seconds() + min(timeout_seconds(), 60)
    # kronik's stderr (progress, retries) is relayed as it comes, redacted,
    # and kept: without --json kronik prints its error there. The runner masks
    # only KRONIK_URL's exact text.
    read_end, write_end = os.pipe()
    kept = []
    relay = threading.Thread(target=relay_stderr, args=(read_end, kept), daemon=True)
    relay.start()
    try:
        p = subprocess.run(argv, stdout=subprocess.PIPE, stderr=write_end, text=True, env=child_env, timeout=limit)
    except FileNotFoundError as e:
        raise Failure("kronik is not on PATH; set base-url and version, or install it in an earlier step") from e
    except subprocess.TimeoutExpired as e:
        raise KronikError(
            "TIMEOUT",
            f"`{shlex.join(argv)}` did not finish within {limit:g} s",
            "The daemon did not answer in time: check that it is reachable, or raise the input timeout.",
        ) from e
    finally:
        os.close(write_end)
        relay.join(5)
    if not as_json:
        if p.returncode:
            # kronik's error block is `error: CODE: message`, then `hint:  ...`. A message
            # that spans lines can embed either: the code is the first `error:` line's, the
            # hint the last `hint:` line's.
            stderr = "".join(kept)
            errors = re.findall(r"^error: ([A-Z0-9_]+): (.*)$", stderr, re.M)
            hints = re.findall(r"^hint:  (.*)$", stderr, re.M)
            if errors:
                code, message = errors[0]
                raise KronikError(code, message, hints[-1] if hints else "")
            raise KronikError("EXIT", f"`{shlex.join(argv)}` exited with {p.returncode}")
        return p.stdout
    try:
        out = json.loads(p.stdout)
    except ValueError:
        out = None
    if p.returncode == 0 and isinstance(out, dict):
        return out
    err = out.get("error") if isinstance(out, dict) else None
    if isinstance(err, dict):
        raise KronikError(err.get("code", "ERROR"), err.get("message", ""), err.get("hint", ""))
    if p.returncode == 0:
        raise KronikError("UNAVAILABLE", f"`{shlex.join(argv)}` returned no JSON object; the outcome is unknown")
    raise KronikError("EXIT", f"`{shlex.join(argv)}` exited with {p.returncode} without JSON")


def components():
    files = []
    for entry in inp("components", "dist").split():
        if os.path.isdir(entry):
            found = glob.glob(os.path.join(entry, "**", "*.wasm"), recursive=True)
        else:
            found = glob.glob(entry, recursive=True)
        if not found:
            raise Failure(f"components: {entry} matches no file")
        files += [f for f in sorted(found) if f not in files]
    return files


def blank(pid=""):
    return {"id": pid, "sha": "", "diff_hash": "", "status": "failed", "outcome": "error",
            "fired": [], "summary": "", "error": None, "extra": ""}


def fetch(r, expected_hash=None):
    """Waits for proposal r["id"] and fills in its outcome and summary."""
    info = kronik("proposal", "wait", r["id"], "--timeout", inp("timeout", "45m"))
    diff_hash = info.get("diff_hash")
    if info.get("id") != r["id"] or not isinstance(diff_hash, str) or not DIFF_HASH.fullmatch(diff_hash):
        raise KronikError("UNAVAILABLE", f"No valid proposal and diff hash returned for {r['id']}")
    policy = info.get("policy") or {}
    r["status"], r["outcome"] = info.get("status", ""), policy.get("outcome", "error")
    r["fired"] = policy.get("fired") or []
    if expected_hash is not None and diff_hash != expected_hash:
        if r["status"] == "promoted":
            r["summary"] = "Already promoted. The current diff differs from the verified diff."
            return
        raise KronikError("APPROVAL_DIFF_MISMATCH", f"The diff of proposal {r['id']} changed since verification")
    r["diff_hash"] = diff_hash
    try:
        r["summary"] = kronik("diff", "show", r["id"], "--summary", as_json=False)
    except KronikError as e:
        # The proposal is decided; its summary is only shown, so an error of
        # this read is no verdict on it.
        annotate("notice", f"Kronik: the summary of proposal {r['id']} could not be read: {e.code}: {redact(e.message)}")
        r["summary"] = f"The summary of proposal `{r['id']}` could not be read: `{e.code}`: {redact(e.message)}"
        if e.hint:
            r["summary"] += f"\n\nHint: {redact(e.hint)}"


def evaluate(reason):
    """Proposes the components and waits: the proposal's result."""
    r = blank()
    try:
        prepare("propose")
        args = ["propose", *components(), "--async", "--reason", reason]
        if inp("window"):
            args += ["--window", inp("window")]
        started = kronik(*args)
        r["id"] = (started.get("proposal") or {}).get("id") or ""
        if not r["id"]:
            raise KronikError("EXIT", f"kronik propose printed no proposal id: {json.dumps(started)[:500]}")
        fetch(r)
    except (Failure, OSError, ValueError, OverflowError) as e:
        if isinstance(e, KronikError) and e.code == "NOTHING_TO_PROPOSE":
            annotate("notice", f"Kronik: nothing to propose: {redact(e.message)}")
            r.update(status="unchanged", outcome="none", summary="Nothing changed: main already runs every component.")
        else:
            r.update(status="failed", outcome="error", error=e)
    return r


def passed(r):
    return r["error"] is None and r["outcome"] in PASSING


def redact(text):
    """text without the daemon's address: KRONIK_URL is a secret, and the log's
    masking (exact text only) does not reach comments and check runs. Host
    names match in any case; a certificate's names, which have no port, go
    too (rustls: "certificate is only valid for a or b")."""
    url = env("KRONIK_URL")
    if url:
        names = [url, url.rstrip("/")]
        try:
            parts = urllib.parse.urlsplit(url)
            names.extend((parts.netloc, parts.hostname))
        except ValueError:
            pass
        for s in names:
            if s:
                text = re.sub(re.escape(s), "<KRONIK_URL>", text, flags=re.I)
    for secret in (env("KRONIK_TOKEN"), inp("github-token"), inp("base-url").rstrip("/")):
        if secret:
            text = text.replace(secret, "***")
    text = re.sub(r"(only valid for ).*", r"\1<names>", text)
    return re.sub(r"(\[[0-9A-Fa-f:.]+\]|localhost|[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+):\d{1,5}\b", "<host:port>", text)


def relay_stderr(fd, kept):
    with os.fdopen(fd, errors="replace") as f:
        for line in f:
            line = redact(line)
            kept.append(line)
            sys.stderr.write(line)
            sys.stderr.flush()


def render(r):
    title = TITLES.get(r["outcome"], "FAILED") if r["error"] is None else "FAILED"
    lines = [f"### Kronik proposal `{r['id']}`: {title}" if r["id"] else f"### Kronik proposal: {title}", ""]
    if r["sha"]:
        lines += [f"Commit `{r['sha']}`", ""]
    if r["diff_hash"]:
        lines += [f"Diff hash `{r['diff_hash']}`", ""]
    e = r["error"]
    if isinstance(e, KronikError):
        lines.append(f"`{e.code}`: {redact(e.message)}")
        if e.hint:
            lines += ["", f"Hint: {redact(e.hint)}"]
    elif e is not None:
        lines.append(redact(r["extra"] or str(e)))
    else:
        fired = ", ".join(f"`{f.get('name')}` ({f.get('action')})" for f in r["fired"]) or "none"
        lines += [f"Status `{r['status']}`, policy outcome `{r['outcome']}`; rules fired: {fired}", ""]
        lines.append(r["summary"].strip())
        if r["extra"]:
            lines += ["", r["extra"]]
    lines += ["", f"[Workflow run]({run_url()})"]
    return title, "\n".join(lines) + "\n"


def report(r, body):
    """The step's outputs and job summary."""
    if env("GITHUB_OUTPUT"):
        with open(env("GITHUB_OUTPUT"), "a") as f:
            f.write(f"proposal-id={r['id']}\ndiff-hash={r['diff_hash']}\noutcome={r['outcome']}\nstatus={r['status']}\n")
    if env("GITHUB_STEP_SUMMARY"):
        with open(env("GITHUB_STEP_SUMMARY"), "a") as f:
            f.write(body)
    print(body)


def github(method, path, body=None):
    url = env("GITHUB_API_URL", "https://api.github.com").rstrip("/") + path
    request = urllib.request.Request(
        url,
        method=method,
        data=None if body is None else json.dumps(body).encode(),
        headers={
            "Authorization": f"Bearer {inp('github-token')}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
            "Content-Type": "application/json",
            "User-Agent": "kronik-action",
        },
    )
    try:
        with urllib.request.urlopen(request, timeout=60) as response:
            data = response.read()
    except urllib.error.HTTPError as e:
        detail = e.read().decode("utf-8", "replace")[:300]
        raise Failure(
            f"GitHub API {method} {path}: HTTP {e.code} {detail} (check the job's permissions: propose needs "
            "pull-requests: write and checks: write, promote actions: read and contents: read)"
        ) from e
    except (OSError, http.client.HTTPException) as e:
        raise Failure(f"GitHub API {method} {path}: {e}") from e
    try:
        return json.loads(data) if data else None
    except ValueError as e:
        raise Failure(f"GitHub API {method} {path}: invalid JSON response") from e


def upsert_comment(repo, number, body):
    """Updates the pull request's comment that BOT wrote and that starts with
    MARKER, or creates it: anyone can write the marker in a comment."""
    page = 1
    while True:
        comments = github("GET", f"/repos/{repo}/issues/{number}/comments?per_page=100&page={page}")
        for c in comments:
            if (c.get("user") or {}).get("login") == BOT and (c.get("body") or "").startswith(MARKER):
                github("PATCH", f"/repos/{repo}/issues/comments/{c['id']}", {"body": body})
                return
        if len(comments) < 100:
            break
        page += 1
    github("POST", f"/repos/{repo}/issues/{number}/comments", {"body": body})


def propose(event):
    pr = event.get("pull_request")
    sha = ((pr or {}).get("head") or {}).get("sha") or env("GITHUB_SHA")
    if pr:
        default = f"GitHub pull request #{pr.get('number')} at {sha[:12]} by {env('GITHUB_ACTOR')}: {run_url()}"
    else:
        default = f"GitHub {env('GITHUB_EVENT_NAME')} at {sha[:12]} by {env('GITHUB_ACTOR')}: {run_url()}"
    r = evaluate(inp("reason", default))
    r["sha"] = sha
    title, body = render(r)
    repo = env("GITHUB_REPOSITORY")
    checks = f"/repos/{repo}/check-runs"
    check = None
    try:
        check = github("POST", checks, {
            "name": "Kronik proposal",
            "head_sha": sha,
            "status": "completed",
            "conclusion": CONCLUSIONS.get(r["outcome"], "failure"),
            "details_url": run_url(),
            "output": {"title": f"Kronik proposal: {title}", "summary": body[:SUMMARY_LIMIT]},
        })
        if pr and inp("comment", "true") == "true":
            # A run that finishes after a newer push's run must not overwrite it.
            head = ((github("GET", f"/repos/{repo}/pulls/{pr['number']}") or {}).get("head") or {}).get("sha")
            if head != sha:
                annotate("notice", f"Kronik: did not update the comment: the pull request's head moved from {sha[:12]} to {str(head)[:12]}")
            else:
                upsert_comment(repo, pr["number"], f"{MARKER}\n{body}")
    except Failure as e:
        if r["error"] is not None:
            raise
        r.update(status="failed", outcome="error", error=e)
        title, body = render(r)
        if check:
            github("PATCH", f"{checks}/{check['id']}", {
                "conclusion": "failure",
                "output": {"title": f"Kronik proposal: {title}", "summary": body[:SUMMARY_LIMIT]},
            })
    finally:
        report(r, body)
    return r


def environment_approval(name, pid):
    """The approve reason naming the reviewers who approved this run for the
    environment name, or None when none did. After the run's first attempt
    only an approval whose comment names pid counts: the run's approvals may
    include an earlier attempt's, given for another proposal."""
    repo, run_id = env("GITHUB_REPOSITORY"), env("GITHUB_RUN_ID")
    approvals = github("GET", f"/repos/{repo}/actions/runs/{run_id}/approvals")
    if not isinstance(approvals, list):
        raise Failure(f"GitHub API GET /repos/{repo}/actions/runs/{run_id}/approvals: not a list: {json.dumps(approvals)[:300]}")
    first = env("GITHUB_RUN_ATTEMPT") == "1"
    names_pid = re.compile(rf"(?<![\w-]){re.escape(pid)}(?![\w-])")
    who = [
        (a.get("user") or {}).get("login", "?") + (f" ({a['comment']})" if a.get("comment") else "")
        for a in approvals
        if a.get("state") == "approved"
        and any(e.get("name") == name for e in a.get("environments") or [])
        and (first or names_pid.search(a.get("comment") or ""))
    ]
    if not who:
        return None
    return f"approved in the GitHub environment {name} of {repo} by {'; '.join(who)}: {run_url()}"


def head_of_ref():
    """The commit GITHUB_REF's branch points to now."""
    ref = env("GITHUB_REF")
    if not ref.startswith("refs/heads/"):
        raise Failure(f"promote runs on a push to a branch, not on {ref!r}")
    path = f"/repos/{env('GITHUB_REPOSITORY')}/git/ref/{urllib.parse.quote(ref.removeprefix('refs/'))}"
    head = ((github("GET", path) or {}).get("object") or {}).get("sha")
    if not head:
        raise Failure(f"GitHub API GET {path}: no commit sha in the answer")
    return head


def newer_push_run(head):
    """Whether a push run of this workflow, newer than this run, can still
    promote `head`, GITHUB_REF's current commit: it has not finished, or it
    finished with success. A run that failed, was cancelled or ran another
    commit promotes nothing. API errors raise: fail closed."""
    repo, ref = env("GITHUB_REPOSITORY"), env("GITHUB_REF")
    workflow = env("GITHUB_WORKFLOW_REF").split("@", 1)[0].rsplit("/", 1)[-1]
    if not workflow:
        raise Failure("GITHUB_WORKFLOW_REF is not set: cannot look for a newer run of this workflow")
    branch = urllib.parse.quote(ref.removeprefix("refs/heads/"), safe="")
    path = f"/repos/{repo}/actions/workflows/{urllib.parse.quote(workflow)}/runs?branch={branch}&event=push&per_page=100"
    runs = (github("GET", path) or {}).get("workflow_runs")
    if not isinstance(runs, list):
        raise Failure(f"GitHub API GET {path}: no workflow_runs list in the answer")
    # Run ids grow with time; the newest runs come first.
    me = int(env("GITHUB_RUN_ID"))
    return any(
        int(run.get("id") or 0) > me
        and run.get("head_sha") == head
        and (run.get("status") in LIVE_RUN or (run.get("status"), run.get("conclusion")) == ("completed", "success"))
        for run in runs
    )


def prepare(command):
    flag("comment", "true")  # bad values fail before anything runs
    timeout_seconds()
    if base_url := inp("base-url"):
        install(base_url)
    elif inp("version"):
        raise Failure("version requires base-url; omit both inputs to use kronik on PATH")
    version = kronik("--version", as_json=False).strip()
    print(f"Using {version}")
    if command != "install" and not env("KRONIK_URL"):
        raise Failure("KRONIK_URL is not set; pass it (and KRONIK_TOKEN) to this step's env from secrets")


def promote(event):
    pid = inp("proposal")
    r = blank(pid)
    try:
        if event.get("pull_request"):
            raise Failure("promote runs on a push to the main branch, not on a pull request")
        prepare("promote")
        if not pid:
            annotate("notice", "Kronik: nothing to promote: the input proposal is empty (the verify job proposed nothing)")
            r.update(status="unchanged", outcome="none", summary="Nothing to promote: the proposal input is empty.")
            return r
        sha = env("GITHUB_SHA")
        reason = inp("reason", f"GitHub {env('GITHUB_EVENT_NAME')} of {sha[:12]} to {env('GITHUB_REF')} by {env('GITHUB_ACTOR')}: {run_url()}")
        diff_hash = inp("diff-hash")
        if not DIFF_HASH.fullmatch(diff_hash):
            raise KronikError("BAD_REQUEST", "promote requires the verify job's full diff-hash output")
        fetch(r, diff_hash)
        if not passed(r):
            raise Failure(f"the policy outcome is {r['outcome']} ({r['status']})")
        if r["status"] == "promoted":
            annotate("notice", f"Kronik: proposal {pid} is already promoted")
        elif (head := head_of_ref()) != sha:
            # An older commit's proposal would put its code back over the
            # newer commit's; skip only if a newer run will promote the newer one.
            moved = f"{env('GITHUB_REF')} moved from {sha[:12]} to {head[:12]}"
            if not newer_push_run(head):
                cmd = shlex.join(["kronik", "promote", pid, "--reason", reason])
                r["extra"] = f"Not promoted: {moved}, and no newer run of this workflow will promote it."
                raise Failure(
                    f"{moved}, and no newer push run of this workflow can promote the new head "
                    f"(none is queued or running, or finished with success). "
                    f"Re-run the workflow for the new head, or, if {pid} is still wanted, run: {cmd}"
                )
            r["status"] = "skipped"
            r["extra"] = f"Not promoted: {moved}; a newer run of this workflow promotes the new head."
            annotate("notice", f"Kronik: did not promote {pid}: {moved}; a newer run of this workflow promotes it")
        else:
            if r["outcome"] == "require_approval" and r["status"] != "approved":
                name = inp("environment", "kronik-production")
                approval = environment_approval(name, pid)
                approve = ["approve", pid, "--diff-hash", diff_hash, "--reason"]
                if approval is None:
                    cmd = shlex.join(["kronik", *approve, f"reviewed proposal {pid} of {env('GITHUB_REPOSITORY')}: {run_url()}"])
                    why = f"no reviewer of the GitHub environment {name} approved this run"
                    retry = ""
                    attempt = env("GITHUB_RUN_ATTEMPT", "?")
                    if attempt != "1":
                        why += f" with a comment that names {pid}"
                        retry = (
                            f" This is attempt {attempt} of the run, and an approval of an earlier attempt may be for "
                            f"another proposal: re-run this job and approve the deployment with a comment that names {pid}."
                        )
                    r["extra"] = (
                        f"Kronik: {why[0].upper()}{why[1:]}, so the action neither approved nor promoted.{retry} "
                        f"Or a person who reviewed the proposal can approve it, then re-run this job:\n\n"
                        f"```\n{cmd}\n```"
                    )
                    raise Failure(f"it needs an approval, and {why}.{retry} Or run: {cmd}")
                result = kronik(*approve, approval)
                recorded = result.get("approval")
                if (result.get("dry_run") is not False or not isinstance(recorded, dict)
                        or recorded.get("proposal_id") != pid or recorded.get("diff_hash") != diff_hash):
                    raise KronikError("UNAVAILABLE", "The approval receipt does not confirm the verified proposal and diff")
            receipt = kronik("promote", pid, "--reason", reason)
            deployment = receipt.get("deployment")
            if (
                receipt.get("dry_run") is not False
                or not isinstance(deployment, dict)
                or not all(type(n) is int and 0 < n < 2**64 for n in (deployment.get("epoch"), deployment.get("lsn")))
            ):
                raise KronikError(
                    "UNAVAILABLE",
                    "No valid deployment receipt; the promotion outcome is unknown",
                    f"Check `kronik proposal status {pid}` before retrying.",
                )
            r["status"] = "promoted"
            r["extra"] = f"Promoted: epoch {deployment['epoch']}, lsn {deployment['lsn']}"
    except Failure as e:
        if isinstance(e, KronikError) and e.code == "APPROVAL_DIFF_MISMATCH":
            e.hint = "Re-run verification and review the new diff before promoting."
        r.update(status="failed", outcome="error", error=e)
    return r


def main():
    command = inp("command")
    if command not in ("install", "propose", "promote"):
        raise Failure(f"input command must be install, propose or promote, not {command!r}")
    for name in ("KRONIK_TOKEN", "INPUT_GITHUB_TOKEN"):
        if env(name):
            print(f"::add-mask::{env(name)}", flush=True)
    event = {}
    if env("GITHUB_EVENT_PATH"):
        with open(env("GITHUB_EVENT_PATH")) as f:
            event = json.load(f)
    pr = event.get("pull_request")
    if command == "propose" and env("GITHUB_EVENT_NAME") in UNSAFE_EVENTS and not flag("allow-forks", "false"):
        raise Failure(
            f"propose does not run on {env('GITHUB_EVENT_NAME')} events, which can run a fork's code with this "
            "repository's secrets; run it on pull_request, push or workflow_dispatch (or set allow-forks: true)"
        )
    # A fork's code must not run with this repository's Kronik token, also
    # when the workflow's if: is missing.
    if command == "propose" and pr and is_fork(pr) and not flag("allow-forks", "false"):
        annotate(
            "notice",
            f"Kronik: skipped pull request #{pr.get('number')}: it comes from a fork, "
            "and forks do not get the Kronik token (set allow-forks: true to change that)",
        )
        return 0
    if command == "install":
        prepare(command)
        return 0
    if command == "promote":
        r = promote(event)
        report(r, render(r)[1])
    else:
        r = propose(event)
    if r["error"] is not None:
        raise Failure(f"Kronik proposal {r['id'] or '(none)'} failed: {r['error']}")
    if not passed(r):
        raise Failure(f"Kronik proposal {r['id']}: the policy outcome is {r['outcome']} ({r['status']})")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Failure as e:
        annotate("error", redact(str(e)))
        sys.exit(1)
