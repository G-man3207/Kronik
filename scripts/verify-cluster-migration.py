#!/usr/bin/env python3
"""A released v0.1.0 node becomes member 1 of a cluster and keeps its history
(M16's eighth criterion, #2005).

Usage: python3 scripts/verify-cluster-migration.py --index tests/compatibility/releases.json \\
           --binary target/release/kronik --revision "$(git rev-parse HEAD)" --workdir DIR

Works in DIR, which must not exist yet, on a copy of the data that the
published v0.1.0 binary wrote (tests/compatibility/v0.1.0). The candidate
passes `kronik upgrade check` on it, starts and stops as a single node, and
`kronik cluster init` makes it member 1 of a cluster of 16 shards, which two
new members on this machine join. The proof holds when:

- the released segment files still start member 1's, byte for byte, after the
  start, after `cluster init` and at the end. The engine upgrade is the next
  record, and member 1 and the two joins are recorded after it;
- every turn in the released bytes is read under its original id, with the
  same content, from the single node, from member 1, and from the member that
  leads shard 0 after member 1 has stopped;
- the released actors keep their state and go on with turns of shard 0
  (`main:<lsn>`), where the placement hash would put all three on other shards
  (counter/a on 6, notes/a on 15, counter/sink on 2), while a new actor's turn
  is another shard's (`main:<shard>:<lsn>`);
- the three logs of shard 0 hold the same entries through the LSN that was
  committed on all of them before member 1 stopped.

Whole logs are not compared: each leader appends to its own. Prints the proof
as JSON, with the candidate's revision and the producer release, and writes it
to DIR/proof.json.
"""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys

from kronikd import Daemon, Violation, command, free_port, wait_for, write


def sibling(name):
    spec = importlib.util.spec_from_file_location(name.replace("-", "_"), Path(__file__).with_name(name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


compatibility = sibling("verify-compatibility")
corpus = compatibility.corpus
balanced = sibling("cluster-docker").balanced

RELEASE = "v0.1.0"
SHARDS = 16
REASON = "released node to cluster member"
NEW_ACTOR = "counter/joined-later"
ENVELOPE = struct.Struct("<IIQB")
TURN_RECORD, FOOTER = 3, 255


def log_entries(directory):
    """(LSN, kind, bytes) of each record in a log directory, from LSN 1 on."""
    entries = []
    for path in sorted(directory.glob("*.seg")):
        image = path.read_bytes()
        if image[:8] != b"KRNK\x01\x00\x00\x00":
            raise Violation(f"{path} is not a v1 log segment")
        offset = 24 + struct.unpack_from("<I", image, 16)[0]
        while offset < len(image):
            body = offset + ENVELOPE.size
            size, _, lsn, kind = ENVELOPE.unpack_from(image, offset) if body <= len(image) else (0, 0, 0, 0)
            if body + size > len(image):
                raise Violation(f"{path} ends inside an entry")
            if kind != FOOTER:
                entries.append((lsn, kind, image[offset:body + size]))
            offset = body + size
    if [lsn for lsn, _, _ in entries] != list(range(1, len(entries) + 1)):
        raise Violation(f"the log in {directory} has a gap or does not start at LSN 1")
    return entries


def turn_ids(entries):
    """The ids that a single node gave the turns in `entries`."""
    return [f"main:{lsn}" for lsn, kind, _ in entries if kind == TURN_RECORD]


def check_prefix(released, directory):
    """Each released segment (name to bytes) still starts the file of its name."""
    for name, image in released.items():
        path = directory / name
        if not path.is_file() or not path.read_bytes().startswith(image):
            raise Violation(f"{path} no longer starts with the released bytes")


def check_peers(logs, committed):
    """Every member's entries are member 1's through the LSN `committed`."""
    for number, log in enumerate(logs, start=1):
        if len(log) < committed or log[:committed] != logs[0][:committed]:
            raise Violation(f"member {number} does not hold member 1's entries through LSN {committed}")


class Member:
    """A member on this machine, with a directory of its own under `work`."""

    def __init__(self, work, binary, number):
        self.binary, self.address = binary, f"127.0.0.1:{free_port()}"
        home = work / f"member-{number}"
        self.data, self.key, self.config = home / "data", home / "master.key", home / "kronik.toml"
        self.log, port, sock = self.data / "branches/main/log", free_port(), home / "api.sock"
        write(self.config, f"""[server]
data_dir = {json.dumps(str(self.data))}
api_socket = {json.dumps(str(sock))}
http_listen = "127.0.0.1:{port}"
admin_listen = "127.0.0.1:0"

[keys]
master_key_file = {json.dumps(str(self.key))}

[foreign]
run_dir = {json.dumps(str(home / "run"))}
""")
        self.daemon = Daemon(str(binary), str(self.data), str(sock), port, str(home / "serve.log"),
                             config=str(self.config))

    def cluster(self, subcommand, *arguments):
        return command(self.binary, "cluster", subcommand, "--config", self.config, *arguments).stdout.decode()

    def enter(self, subcommand, *arguments):
        return self.cluster(subcommand, "--advertise", self.address, "--listen", self.address,
                            "--reason", REASON, *arguments)

    def leads(self):
        """Whether it serves the API, which only shard 0's leader does."""
        try:
            return self.daemon.api("GET", "/v1/health", timeout=5)[0] == 200
        except OSError:
            return False


def supervise(members):
    """Starts each member whose daemon has exited, as a service manager does."""
    for member in members:
        if member.daemon.proc.poll() is not None:
            member.daemon.spawn()


def settled(members):
    """The status of member 1, shard 0's leader, once every shard has its three
    voters and the leader it moves to on its own, and both other members have
    all of shard 0's log. The leader's lag behind itself is null."""
    supervise(members)
    status = json.loads(members[0].cluster("status"))
    lags = [member["metadata_lag"] for member in status["members"]]
    return status if balanced(status) and lags.count(0) == 2 else None


def check_history(daemon, manifest, turns):
    """The released records hash as their producer said, and each turn in
    `turns` (id to view) reads as it did."""
    through, log_hash = (manifest["integrity"][field] for field in ("applied_lsn", "log_hash"))
    if corpus.checked_api(daemon, "GET", f"/v1/integrity?through={through}")["log_hash"] != log_hash:
        raise Violation(f"the log through LSN {through} no longer has its producer's hash")
    for turn, view in turns.items():
        if corpus.checked_api(daemon, "GET", f"/v1/turns/{turn}") != view:
            raise Violation(f"turn {turn} does not read as it did before the migration")


def check_actors(daemon, observations):
    """The released actors have the turns, state and SQL tables they had."""
    for name in ("counter", "notes", "sink"):
        released = observations[name]
        actor = f"{released['actor']['kind']}/{released['actor']['key']}"
        now = corpus.checked_api(daemon, "GET", f"/v1/actors/{actor}")
        if {field: now.get(field) for field in released} != released:
            raise Violation(f"{actor} is not as {RELEASE} left it: {now}")


def send(daemon, actor, expected, name, text=""):
    """One turn that replies `expected`; its id."""
    answer = corpus.message(daemon, actor, name, text)
    if answer["reply"]["text"] != expected:
        raise Violation(f"{actor}/{name} replied {answer['reply']['text']!r}, not {expected!r}")
    return answer["turn_id"]


def check_shard(turn, actor, on_shard_0):
    if (re.fullmatch(r"main:[0-9]+", turn) is not None) != on_shard_0:
        raise Violation(f"{actor} ran {turn}, which is {'not ' if on_shard_0 else ''}a turn of shard 0")
    return turn


def check_follows(daemon, manifest, engine):
    """The LSNs of the engine upgrade, which comes right after the released
    records, and of the memberships, which come after it."""
    through = manifest["integrity"]["applied_lsn"]
    lines = [line for line in corpus.checked_api(daemon, "GET", "/v1/audit?limit=1000")["lines"]
             if line["kind"] in ("engine_upgrade", "cluster_member")]
    if ([line["action"] for line in lines] != ["engine.upgrade", "cluster.init", "cluster.join", "cluster.join"]
            or lines[0]["lsn"] != through + 1
            or lines[0]["details"] != {"from": manifest["engine"], "to": engine}
            or [line["details"]["node"] for line in lines[1:]] != [1, 2, 3]
            or any(line["reason"] != REASON for line in lines[1:])):
        raise Violation(f"no engine upgrade right after LSN {through}, then the three memberships: {lines}")
    return {line["action"] + (f" {line['details']['node']}" if line["kind"] == "cluster_member" else ""): line["lsn"]
            for line in lines}


def migrate(args, case, manifest, source, members):
    first, *joiners = members
    daemon, observations = first.daemon, manifest["observations"]
    shutil.copytree(source / "data", first.data, copy_function=shutil.copyfile)
    write(first.key, manifest["dummy_master_key"] + "\n")
    released = {path.name: path.read_bytes() for path in first.log.glob("*.seg")}
    entries = log_entries(first.log)
    through = manifest["integrity"]["applied_lsn"]
    if len(entries) != through:
        raise Violation(f"the released log ends at LSN {len(entries)}, not {through}")

    report = json.loads(command(args.binary, "--json", "upgrade", "check", "--config", first.config).stdout)
    daemon.start()
    engine = corpus.checked_api(daemon, "GET", "/v1/health")["engine"]
    corpus.check_upgrade_report(report, case["root_inputs"], manifest["engine"], engine)
    turns = {turn: corpus.checked_api(daemon, "GET", f"/v1/turns/{turn}") for turn in turn_ids(entries)}
    if [f"main:{view['lsn']}" for view in turns.values()] != list(turns):
        raise Violation("the single node does not read the released turns under their ids")
    check_history(daemon, manifest, turns)
    check_actors(daemon, observations)
    daemon.stop()
    check_prefix(released, first.log)

    first.enter("init", "--shards", SHARDS)
    check_prefix(released, first.log)
    daemon.start()
    for joiner in joiners:
        joiner.enter("join", first.cluster("token").strip())
        joiner.daemon.spawn()
    wait_for("three voters on every shard", lambda: settled(members), seconds=180, retry=(AssertionError,))

    check_history(daemon, manifest, turns)
    check_actors(daemon, observations)
    follows = check_follows(daemon, manifest, engine)
    new_turns = {}
    for actor, expected, *message in (("counter/a", "7", "increment"), ("notes/a", "2", "count"),
                                      ("counter/sink", "1", "get"),
                                      ("counter/a", observations["hmac"], "hmac", "compat-key\nrecorded data")):
        new_turns.setdefault(actor, []).append(check_shard(send(daemon, actor, expected, *message), actor, True))
    new_turns[NEW_ACTOR] = [check_shard(send(daemon, NEW_ACTOR, "0", "get"), NEW_ACTOR, False)]
    status = wait_for("the new turns on every member", lambda: settled(members), seconds=60, retry=(AssertionError,))
    committed = status["metadata"]["local"]["commit_index"]

    daemon.stop()

    def successor():
        supervise(joiners)
        return next((joiner for joiner in joiners if joiner.leads()), None)

    leader = wait_for("another member leads shard 0", successor)
    check_history(leader.daemon, manifest, turns)
    new_turns["counter/a"].append(check_shard(send(leader.daemon, "counter/a", "8", "increment"), "counter/a", True))
    for joiner in joiners:
        joiner.daemon.stop()
    check_prefix(released, first.log)
    check_peers([log_entries(member.log) for member in members], committed)

    return {"upgrade": report, "shards": SHARDS,
            "released_segments": [entry for entry in manifest["files"] if entry["path"].startswith("branches/main/log/")],
            "released_through_lsn": through, "released_log_hash": manifest["integrity"]["log_hash"],
            "released_turns": list(turns), "follows": follows, "new_turns": new_turns,
            "led_after_member_1": members.index(leader) + 1, "identical_through_lsn": committed}


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--index", type=Path, required=True)
    parser.add_argument("--binary", type=Path, required=True, help="the candidate")
    parser.add_argument("--revision", required=True, help="the commit that built --binary")
    parser.add_argument("--workdir", type=Path, required=True)
    args = parser.parse_args()
    if not re.fullmatch(r"[0-9a-f]{40}", args.revision):
        parser.error("revision must be the exact 40-hex source commit")
    os.umask(0o077)
    args.binary = args.binary.resolve(strict=True)
    case = next(case for case in compatibility.load_index(args.index.resolve(strict=True)) if case["release"] == RELEASE)
    manifest_file = compatibility.fixture_file(args.index.resolve().parent, case["manifest"])
    manifest, source = json.loads(manifest_file.read_text()), manifest_file.parent
    if corpus.inventory(source / "data") != manifest["files"]:
        raise Violation("producer corpus differs from its frozen file inventory")
    work = args.workdir.resolve()
    work.mkdir(mode=0o700)
    members = [Member(work, args.binary, number) for number in (1, 2, 3)]
    try:
        proof = migrate(args, case, manifest, source, members)
    finally:
        for member in members:
            corpus.close(member.daemon)
    result = {"format": "kronik.cluster-migration-proof/v1", "release": RELEASE,
              "producer_revision": case["producer_revision"], "producer_binary_sha256": case["producer_binary_sha256"],
              "candidate_revision": args.revision, "candidate_binary_sha256": corpus.digest(args.binary),
              **proof, "passed": True}
    write(work / "proof.json", json.dumps(result, indent=2, allow_nan=False) + "\n")
    print(json.dumps(result, allow_nan=False))


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError, TypeError, AssertionError, Violation, RuntimeError,
            subprocess.SubprocessError) as error:
        print(f"cluster migration: {error}", file=sys.stderr)
        sys.exit(1)
