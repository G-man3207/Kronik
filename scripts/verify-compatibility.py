#!/usr/bin/env python3
"""Verify frozen released logs and genuine released components through a candidate."""
import argparse
import importlib.util
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import subprocess
import sys

from kronikd import Daemon, Violation

spec = importlib.util.spec_from_file_location("compatibility_corpus", Path(__file__).with_name("compatibility-corpus.py"))
corpus = importlib.util.module_from_spec(spec)
spec.loader.exec_module(corpus)
spec = importlib.util.spec_from_file_location("compatibility_contracts", Path(__file__).with_name("compatibility-contracts.py"))
contracts = importlib.util.module_from_spec(spec)
spec.loader.exec_module(contracts)


def component_roles(release):
    """The released components of a case: the counter and SQL components, and
    from v0.5.0 the blob (`media`) and connection (`room`) guests too."""
    if corpus.records_blobs_and_connections(release):
        return {"counter", "notes", "media", "room"}
    return {"counter", "notes"}


def fixture_file(root, relative):
    if not isinstance(relative, str) or "\\" in relative or "\0" in relative:
        raise Violation("invalid compatibility fixture path")
    parts = relative.split("/")
    if not parts or any(part in ("", ".", "..") for part in parts):
        raise Violation("compatibility fixture path must be normalized and relative")
    path = root / PurePosixPath(relative)
    if not path.resolve(strict=True).is_relative_to(root.resolve(strict=True)):
        raise Violation("compatibility fixture escapes its root")
    metadata = path.lstat()
    if not stat.S_ISREG(metadata.st_mode) or metadata.st_size > corpus.MAX_FILE:
        raise Violation("compatibility fixture must be a regular file at most 2 MiB")
    return path


def release_tag_revisions(repository):
    """The commit each v0.x release tag names, or None outside a Git checkout."""
    try:
        inside = subprocess.run(["git", "-C", str(repository), "rev-parse", "--is-inside-work-tree"],
                                capture_output=True, text=True, timeout=60, check=False)
        if inside.returncode != 0 or inside.stdout.strip() != "true":
            return None
        listed = subprocess.run(["git", "-C", str(repository), "tag", "--list", "v0.*"],
                                capture_output=True, text=True, timeout=60, check=False)
    except (FileNotFoundError, OSError, subprocess.SubprocessError):
        return None
    if listed.returncode != 0:
        raise Violation("cannot read the repository's release tags")
    revisions = {}
    for tag in listed.stdout.split():
        if not re.fullmatch(r"v0\.[0-9]+\.[0-9]+", tag):
            continue
        commit = subprocess.run(["git", "-C", str(repository), "rev-parse", "--verify", "--quiet", tag + "^{commit}"],
                                capture_output=True, text=True, timeout=60, check=False)
        if commit.returncode != 0 or not re.fullmatch(r"[0-9a-f]{40}", commit.stdout.strip()):
            raise Violation(f"release tag {tag} does not name a commit")
        revisions[tag] = commit.stdout.strip()
    return revisions


def check_release_tags(cases, revisions):
    """The corpus covers exactly the published release tags, at their commits."""
    covered = {case["release"]: case["producer_revision"] for case in cases}
    missing = sorted(set(revisions) - set(covered))
    if missing:
        raise Violation(f"published release tag {missing[0]} has no corpus case")
    extra = sorted(set(covered) - set(revisions))
    if extra:
        raise Violation(f"corpus case {extra[0]} is not a published release tag")
    for release, revision in covered.items():
        if revisions[release] != revision:
            raise Violation(f"the {release} corpus case does not pin its release tag's commit")


def load_index(path):
    if path.stat().st_size > 1 << 20:
        raise Violation("compatibility index exceeds 1 MiB")
    index = json.loads(path.read_text())
    if not isinstance(index, dict):
        raise Violation("compatibility index must be an object")
    cases = index.get("releases")
    if index.get("format") != "kronik.compatibility-index/v2" or not isinstance(cases, list) or not 1 <= len(cases) <= 128:
        raise Violation("unsupported or empty compatibility index")
    published = index.get("published_releases")
    if (not isinstance(published, list) or not 1 <= len(published) <= 128
            or not all(isinstance(release, str) and re.fullmatch(r"v0\.[0-9]+\.[0-9]+", release) for release in published)
            or len(set(published)) != len(published)):
        raise Violation("declare the complete inspected published release set")
    seen = set()
    for case in cases:
        if not isinstance(case, dict):
            raise Violation("release entry must be an object")
        release = case.get("release", "")
        if not re.fullmatch(r"v0\.[0-9]+\.[0-9]+", release) or release in seen:
            raise Violation("invalid or duplicate actual release")
        seen.add(release)
        if not re.fullmatch(r"[0-9a-f]{40}", case.get("producer_revision", "")):
            raise Violation("release source revision must be pinned")
        for field in ("producer_binary_sha256", "manifest_sha256"):
            if not re.fullmatch(r"[0-9a-f]{64}", case.get(field, "")):
                raise Violation(f"release {field} must be pinned")
        if type(case.get("root_inputs")) is not int or case["root_inputs"] <= 0:
            raise Violation("pin the original producer root count")
        snapshots = case.get("contracts")
        source_paths = {"api": ("openapi.json", "docs/reference/openapi.json"),
                        "cli": ("cli-json.txt", "docs/reference/json.md"),
                        "diff": ("diff-v1.schema.json", "docs/reference/diff-v1.schema.json"),
                        "wit": ("actor.wit", "wit/kronik-actor.wit")}
        if not isinstance(snapshots, dict) or snapshots.keys() != source_paths.keys():
            raise Violation("pin every released interface source snapshot")
        for role, (name, source_path) in source_paths.items():
            snapshot = snapshots[role]
            if (not isinstance(snapshot, dict) or snapshot.get("source_path") != source_path
                    or snapshot.get("path") != f"{release}/contracts/{name}"):
                raise Violation("released contract source lineage changed")
            payload = fixture_file(path.parent, snapshot["path"])
            content = payload.read_bytes()
            git_blob = hashlib.sha1(b"blob " + str(len(content)).encode() + b"\0" + content, usedforsecurity=False).hexdigest()
            if (type(snapshot.get("bytes")) is not int or len(content) != snapshot["bytes"]
                    or corpus.digest(payload) != snapshot.get("sha256") or git_blob != snapshot.get("git_blob")):
                raise Violation("released contract snapshot differs from pinned source bytes")
            # A snapshot edited after its release says so: the Git blob the
            # release had, and what the edit changed (contract_lineage checks it).
            if "producer_git_blob" in snapshot or "edit" in snapshot:
                original, edit = snapshot.get("producer_git_blob"), snapshot.get("edit")
                if (not isinstance(original, str) or not re.fullmatch(r"[0-9a-f]{40}", original)
                        or original == git_blob or not isinstance(edit, str) or not edit.strip()):
                    raise Violation("an edited contract snapshot must name its release's Git blob and the edit")
        manifest_path = fixture_file(path.parent, case["manifest"])
        if corpus.digest(manifest_path) != case["manifest_sha256"]:
            raise Violation("frozen producer manifest digest mismatch")
        manifest = json.loads(manifest_path.read_text())
        for field in ("release", "producer_revision", "producer_binary_sha256"):
            if manifest.get(field) != case[field]:
                raise Violation(f"producer provenance disagrees with index: {field}")
        corpus.check_observations(manifest)
        components = case.get("components")
        roles = [item.get("role") for item in components] if isinstance(components, list) else None
        if (roles is None or not all(isinstance(item, dict) for item in components)
                or not all(isinstance(role, str) for role in roles)
                or len(set(roles)) != len(roles) or set(roles) != component_roles(release)):
            raise Violation("each actual release needs its counter and SQL component, "
                            "and from v0.5.0 its media and room components")
        for component in components:
            if not re.fullmatch(r"[0-9a-f]{40}", component.get("git_blob", "")) or not re.fullmatch(r"[0-9a-f]{64}", component.get("sha256", "")):
                raise Violation("released component source and payload must be pinned")
            if component.get("source_path") != f"tests/guests/{component['role']}.wasm":
                raise Violation("unexpected released component source path")
            payload = fixture_file(path.parent, component["path"])
            if type(component.get("bytes")) is not int or payload.stat().st_size != component["bytes"] or corpus.digest(payload) != component["sha256"]:
                raise Violation("released component payload differs from source evidence")
    if seen != set(published):
        raise Violation("published release coverage is incomplete")
    revisions = release_tag_revisions(path.parent)
    if revisions is not None:
        check_release_tags(cases, revisions)
    return cases


def contract_lineage(cases, repository):
    """Compares every contract snapshot with its source file at the producer revision.

    A snapshot must be the bytes its release had, or declare the edit made to it
    since (`producer_git_blob`, `edit`). The comparison needs the producer
    revisions in the Git repository; a shallow clone or a source archive has none.
    Returns whether the comparison ran.
    """
    def git(*arguments):
        try:
            result = subprocess.run(["git", "-C", str(repository), *arguments], capture_output=True,
                                    text=True, timeout=60, check=False)
        except FileNotFoundError:
            return None
        return result.stdout.strip() if result.returncode == 0 else None

    for case in cases:
        if git("cat-file", "-e", case["producer_revision"] + "^{commit}") is None:
            return False
    for case in cases:
        for role, snapshot in case["contracts"].items():
            released = git("rev-parse", "--verify", "--quiet",
                           f"{case['producer_revision']}:{snapshot['source_path']}")
            if released != snapshot.get("producer_git_blob", snapshot["git_blob"]):
                raise Violation(f"the {case['release']} {role} contract snapshot is not its release's "
                                f"{snapshot['source_path']}, and declares no edit")
    return True


def deploy_component(command, work, name):
    output, errors = work / f"{name}.json", work / f"{name}.stderr"
    with output.open("xb") as stdout, errors.open("xb") as stderr:
        result = subprocess.run(command, stdout=stdout, stderr=stderr, timeout=60, check=False)
    if output.stat().st_size > 1 << 20:
        raise Violation("component deployment response exceeds 1 MiB")
    value = json.loads(output.read_text())
    contracts.deployment_result(result.returncode, value)
    return result.returncode, value


def check_policy(daemon, root):
    fixture = json.loads(fixture_file(root, "policy-cases.json").read_text())
    cases = fixture.get("cases")
    if (fixture.get("format") != "kronik.policy-compatibility/v1" or not isinstance(cases, list)
            or not 1 <= len(cases) <= 128 or len({case["id"] for case in cases}) != len(cases)):
        raise Violation("invalid versioned public policy cases")
    results = {}
    for case in cases:
        rules_toml = "".join("[[rule]]\n" + "".join(f"{key} = {json.dumps(rule[key])}\n" for key in ("name", "when", "action"))
                             for rule in case["rules"])
        actual = corpus.checked_api(daemon, "POST", "/v1/policy/test",
                                    {"proposal": "released-components", "rules_toml": rules_toml})
        contracts.policy_result_compatible(case, actual)
        results[case["id"]] = actual
    return results


def exercise_media(daemon, port):
    """The released `media` component through the candidate's host (M25, M26),
    at the corpus's blob threshold: an upload that it reads back in 4 KiB
    chunks, a blob it writes in 4 KiB chunks and answers with, and one it
    puts, then holds and reads back. Returns its answers and the root inputs
    it sent."""
    upload = corpus.fixture_bytes("released media", 100_000)
    pattern = corpus.media_pattern(70_000)
    info = corpus.blob_answer(corpus.gateway_text(port, "POST", "/media/released/info", upload))
    summed = corpus.gateway_text(port, "POST", "/media/released/sum?chunk=4096", upload)
    status, written = corpus.gateway(port, "POST", f"/media/released/write?size={len(pattern)}&chunk=4096")
    put = corpus.blob_answer(corpus.gateway_text(port, "POST", f"/media/held/put?size={len(pattern)}"))
    held = [entry.get("hash") for entry in corpus.actor_blobs(daemon, "media/held")]
    held_sum = corpus.gateway_text(port, "POST", "/media/held/held-sum")
    if (info["size"] != len(upload) or summed != f"{len(upload)} {corpus.fnv1a64(upload)}"
            or status != 200 or written != pattern or put["size"] != len(pattern) or held != [put["hash"]]
            or held_sum != f"{len(pattern)} {corpus.fnv1a64(pattern)}"):
        raise Violation(f"the released media component's blobs changed: info {info}, sum {summed!r}, write HTTP "
                        f"{status} ({len(written)} bytes), put {put}, holds {held}, held-sum {held_sum!r}")
    return {"upload": info, "sum": summed, "written_bytes": len(written), "put": put, "held_sum": held_sum}, 5


def exercise_room(daemon, port):
    """The released `room` component through the candidate's gateway (M24): a
    WebSocket member with the subject user:7 says something, streams two
    frames with `send-now` and says `bye`, so the actor closes it. Returns its
    transcript and the room's messages, and the root inputs it sent."""
    member = corpus.Member(port, "/room/released/ws?user=7")
    member.expect_welcome(members=1)
    member.send("say released component hello")
    member.expect("the message", corpus.room_message(1, "7", "released component hello"))
    member.send("stream 2")
    for i in range(2):
        member.expect("a send-now frame", f"tok {i}")
    member.expect("the stream's end", "done 2")
    member.send("bye")
    member.expect_close("the actor's close", 1000, "bye")
    corpus.until("the close input", lambda: corpus.closed_by_their_turns(daemon, [member.id]))
    transcript = {"connection": member.id, "path": member.path, "sent": member.sent, "received": member.received,
                  "close": {"initiator": "actor", "cause": "actor", "code": 1000}}
    corpus.check_transcript(corpus.connection_view(daemon, member.id), transcript)
    messages = corpus.gateway_text(port, "GET", "/room/released/messages")
    if messages != "1 7 released component hello\n":
        raise Violation(f"the released room component's messages changed: {messages!r}")
    # Its open, its three frames, its close, and the query.
    return {"transcript": transcript, "messages": messages}, 6


def check_blob_and_connection_components(daemon, port, command, work):
    """The released media and room components (from v0.5.0), configured as
    the corpus is, from a stable point of their own: their blob and
    connection inputs, then both replays of exactly those inputs, unchanged,
    each kind's roots, frames and `send-now` included."""
    corpus.configure_blobs_and_connections(daemon)
    stable_lsn = corpus.checked_api(daemon, "GET", "/v1/health")["applied_lsn"]
    roots, proof = {}, {}
    proof["media"], roots["media"] = exercise_media(daemon, port)
    proof["room"], roots["room"] = exercise_room(daemon, port)
    expected = sum(roots.values())
    corpus.checked_api(daemon, "POST", "/v1/forks",
                       {"at": stable_lsn, "name": "released-blobs-and-connections", "reason": corpus.REASON})
    proof["replays"] = {}
    for mode in ("isolated", "continuous"):
        result = corpus.run_json(command + ["replay", "released-blobs-and-connections", "--mode", mode,
                                            "--reason", corpus.REASON],
                                 work, f"blobs-and-connections-replay-{mode}", timeout=120)
        summary = result["summary"]
        corpus.check_identity_summary(summary, expected)
        diff = corpus.checked_api(daemon, "GET", "/v1/forks/released-blobs-and-connections/diff")
        corpus.check_kinds_replayed(diff, roots)
        corpus.check_frames_replayed(diff, [proof["room"]["transcript"]], 2)
        proof["replays"][mode] = summary
    return proof


def check_components(args, case, root, work):
    work.mkdir(mode=0o700)
    data, sock = work / "data", work / "api.sock"
    daemon = Daemon(str(args.binary), str(data), str(sock), args.port, str(work / "components.log"), healthy_timeout=30)
    env = corpus.configure(work, data, sock)
    command = [str(args.binary), "--socket", str(sock), "--json"]
    source_root = Path(__file__).resolve().parents[1]
    old_package = contracts.wit_package(fixture_file(root, case["contracts"]["wit"]["path"]).read_text())
    supported_package = contracts.wit_package((source_root / "wit/kronik-actor.wit").read_text())
    component_modes = []
    try:
        # A failed start raises Violation, and corpus.close below prints the
        # end of components.log then.
        seconds, _ = daemon.start(env)
        print(f"compatibility verification: the daemon was healthy after {seconds:.1f} s", file=sys.stderr)
        for component in case["components"]:
            before = corpus.checked_api(daemon, "GET", "/v1/deployments")
            status, response = deploy_component(command + ["deploy", str(fixture_file(root, component["path"])), "--reason", corpus.REASON],
                                                work, f"deploy-{component['role']}")
            mode = {"role": component["role"], "status": "legacy-component-executed", "deployment": response}
            if status:
                if not contracts.migration_rejection(response, old_package, supported_package):
                    raise Violation("old WIT component needs an actual clear product migration rejection, not a generic failure")
                if corpus.checked_api(daemon, "GET", "/v1/deployments") != before:
                    raise Violation("rejected old component partially changed deployments")
                current = fixture_file(source_root, f"tests/guests/{component['role']}.wasm")
                current_status, current_response = deploy_component(command + ["deploy", str(current), "--reason", corpus.REASON],
                                                                    work, f"deploy-current-{component['role']}")
                if current_status:
                    raise Violation("the current maintained component cannot execute the stated migration path")
                mode = {"role": component["role"], "status": "clear-migration-rejection",
                        "rejection_exit_code": status, "rejection": response,
                        "current_component_sha256": corpus.digest(current), "deployment": current_response}
            component_modes.append(mode)
        stable_lsn = corpus.checked_api(daemon, "GET", "/v1/health")["applied_lsn"]
        for _ in range(2):
            corpus.message(daemon, "counter/released", "increment")
        counter = corpus.message(daemon, "counter/released", "get")["reply"]["text"]
        corpus.message(daemon, "notes/released", "add", "released component retained row")
        sql_rows = corpus.message(daemon, "notes/released", "count")["reply"]["text"]
        if counter != "2" or sql_rows != "1":
            raise Violation(f"released component state transitions changed: counter={counter!r}, SQL rows={sql_rows!r}")
        corpus.checked_api(daemon, "POST", "/v1/forks", {"at": stable_lsn, "name": "released-components", "reason": corpus.REASON})
        replays = {}
        for mode in ("isolated", "continuous"):
            result = corpus.run_json(command + ["replay", "released-components", "--mode", mode, "--reason", corpus.REASON],
                                     work, f"components-replay-{mode}", timeout=120)
            summary = result["summary"]
            if (summary.get("changed") is not False or summary.get("divergent_turns") != 0 or
                    summary.get("root_inputs") != 5 or summary.get("replayed") != 5 or
                    summary.get("approximate") != 0 or summary.get("synthetic") != 0):
                raise Violation(f"released component {mode} replay is not exact and complete: {summary}")
            replays[mode] = summary
        diff = corpus.checked_api(daemon, "GET", "/v1/forks/released-components/diff")
        if diff.get("schema") != "kronik.diff/v1":
            raise Violation("public diff lost its versioned compatibility contract")
        for field in ("changed", "divergent_turns", "root_inputs", "replayed", "approximate", "synthetic"):
            if diff.get("summary", {}).get(field) != replays["continuous"][field]:
                raise Violation(f"public API diff disagrees with the actual CLI replay: {field}")
        policy = check_policy(daemon, root)
        proof = {"release": case["release"], "counter": counter, "sql_rows": sql_rows,
                 "components": case["components"], "replays": replays, "diff_schema": diff["schema"],
                 "wit": {"original_package": old_package, "supported_package": supported_package, "components": component_modes},
                 "policy": policy, "passed": True}
        # From v0.5.0 the released media and room components run too, after
        # the replays above and the policy cases on their diff, from a stable
        # point of their own.
        if corpus.records_blobs_and_connections(case["release"]):
            proof["blobs_and_connections"] = check_blob_and_connection_components(daemon, args.port, command, work)
        return proof
    finally:
        corpus.close(daemon)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--index", type=Path, required=True)
    parser.add_argument("--binary", type=Path, required=True)
    parser.add_argument("--revision", required=True)
    parser.add_argument("--workdir", type=Path, required=True)
    parser.add_argument("--port", type=int, required=True)
    args = parser.parse_args()
    if not re.fullmatch(r"[0-9a-f]{40}", args.revision) or not 1024 <= args.port <= 65535:
        parser.error("use an exact 40-hex candidate revision and an owned fixture port")
    os.umask(0o077)
    args.binary = args.binary.resolve(strict=True)
    args.index = args.index.resolve(strict=True)
    cases = load_index(args.index)
    # The repository that holds the index, which has the producer revisions
    # unless it is a shallow clone.
    lineage = contract_lineage(cases, args.index.parent)
    if not lineage:
        print("compatibility verification: the producer revisions are not in this clone, so the "
              "contract snapshots were not compared with them", file=sys.stderr)
    args.workdir = args.workdir.resolve()
    args.workdir.mkdir(mode=0o700)
    proofs = []
    for case in cases:
        log_args = argparse.Namespace(binary=args.binary, revision=args.revision, port=args.port,
                                      corpus=fixture_file(args.index.parent, case["manifest"]).parent,
                                      expected_roots=case["root_inputs"],
                                      workdir=args.workdir / f"{case['release']}-log")
        corpus.verify(log_args)
        proofs.append(check_components(args, case, args.index.parent, args.workdir / f"{case['release']}-components"))
    result = {"format": "kronik.compatibility-index-proof/v2", "candidate_revision": args.revision,
              "candidate_binary_sha256": corpus.digest(args.binary), "index_sha256": corpus.digest(args.index),
              "contract_lineage_checked": lineage, "releases": proofs, "passed": True}
    (args.workdir / "proof.json").write_text(json.dumps(result, indent=2, allow_nan=False) + "\n")
    print(json.dumps(result, allow_nan=False))


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError, TypeError, Violation, RuntimeError, subprocess.SubprocessError) as error:
        print(f"compatibility verification: {error}", file=sys.stderr)
        sys.exit(1)
