#!/usr/bin/env python3
"""Kronik's crash test (brief: Test strategy and Definition of done): kill -9
in a loop under load on a real disk, with the invariants checked after every
restart.

Usage: [KRONIK_BIN=path] python3 scripts/chaos.py [--cycles N] [--dir DIR] [options]
Defaults: 1000 cycles in /var/tmp/kronik-chaos (a real disk, not tmpfs);
KRONIK_BIN, else $CARGO_TARGET_DIR/release/kronik or target/release/kronik; the
test guests from tests/guests. Needs python3. Prints a line per cycle and a
JSON summary; exits non-zero on the first violation, keeping the work
directory for inspection.

Every cycle starts load on the daemon, kills it with SIGKILL at a random
moment, restarts it on the same data directory and checks:

- the daemon comes back healthy within --healthy-timeout seconds, and
  within --max-recovery seconds; the median restart of the last 50 cycles
  is at most --max-recovery-growth seconds above that of the first 50, so
  start-up work that grows with the log fails the run long before the
  timeout does;
- a scrubbed read (an actor's history) answers right after the restart:
  the secret inventory is certified before the daemon reports healthy, and
  nothing retires it again, so a 503 there is a violation;
- no acknowledged turn is lost and none is applied twice: every HTTP request
  carries its own Idempotency-Key and is retried with it until it is
  acknowledged, and then each counter's and each notes actor's answers are
  exactly 1..n, where n is its counter value or row count;
- every acknowledgement has a nonempty Kronik-Turn-Id. Requests sent
  again with their key after the restart get the same answer and turn id;
- logical time never goes below what is durable: the first turn after the
  restart has a later logical time than every turn in the recovered log;
- effects: a POST to the `unsafe` target is never sent twice; when the kill
  leaves its outcome unknown, the re-executed turn fails with
  EFFECT_OUTCOME_UNKNOWN and its message becomes a dead letter; the
  `idempotency-keyed` target receives a 64-digit lowercase hex key and
  every retry has the same key and body; no other dead letter appears;
- every --verify-every cycles and at the end, the derived state after
  recovery (state.db and every SQL database) is the same as the state
  rebuilt from the log alone.

Both targets must receive requests. A run of 1000 cycles or more must
observe both an unsafe outcome-unknown dead letter and a keyed retry.
A shorter run that misses either reports "not exercised", finishes the
remaining checks and exits non-zero.

At the end, a fork right after the setup (the deploys and grants) replays
all of main's root inputs with the same code. There must be at least one
root input and at least as many as acknowledged requests. Every root must
be replayed and the behavior diff must be empty (identity replay).

After that, a short privacy phase (--privacy-cycles): the target echoes two
subjects' distinct requests, one subject is erased and the daemon is killed.
After each restart, including one without the coverage watermark and one
rebuilt from the log, history must still show both sealed effects without
their requests. The operator must see the retained input and reply in the
turn API and only [erased] in place of the other subject's values.
The first violation stops the run and keeps the data directory.
"""

import argparse
import base64
import contextlib
import fcntl
import hashlib
import http.client
import json
import os
from pathlib import Path
import random
import re
import shutil
import socket
import sqlite3
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import NamedTuple
from urllib.parse import urlencode

sys.dont_write_bytecode = True
from kronikd import Daemon, Violation, artifact  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
FULL_CYCLES = 1000


def median(values):
    """The middle value of `values` (0 for none)."""
    ordered = sorted(values)
    return ordered[len(ordered) // 2] if ordered else 0.0


class Target:
    """The local HTTP service the effects go to; it records every request."""

    def __init__(self, rng):
        self.lock = threading.Lock()
        self.seen = {}  # path -> [(idempotency key, body)]
        target = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                body = self.rfile.read(int(self.headers.get("content-length", 0)))
                with target.lock:
                    target.seen.setdefault(self.path, []).append((self.headers.get("idempotency-key"), body))
                    # Some slow answers make a kill between a request and
                    # its recorded result likely.
                    delay = 0.2 + rng.random() * 0.8 if rng.random() < 0.3 else rng.random() * 0.02
                time.sleep(delay)
                reply = body if self.path.startswith("/privacy/") else b"ok"
                try:
                    self.send_response(200)
                    self.send_header("content-length", str(len(reply)))
                    self.end_headers()
                    self.wfile.write(reply)
                except OSError:
                    pass  # the daemon was killed while waiting for the answer

            def log_message(self, *_):
                pass

        class DualStack(ThreadingHTTPServer):
            address_family = socket.AF_INET6
            daemon_threads = True

            def server_bind(self):
                self.socket.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
                super().server_bind()

        self.server = DualStack(("::", 0), Handler)
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def receipts(self, path):
        with self.lock:
            return list(self.seen.get(path, []))


def post(port, path, key, body):
    """One HTTP request through the gateway: (status, body text, turn id), or None."""
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=30)
    try:
        conn.request("POST", path, body=body, headers={"Idempotency-Key": key})
        resp = conn.getresponse()
        text = resp.read().decode(errors="replace")
        return resp.status, text, resp.getheader("kronik-turn-id")
    except OSError:
        return None
    finally:
        conn.close()


class Clients:
    """The HTTP load: every request has its own Idempotency-Key and is retried
    with it until it is acknowledged; after a failure, a client waits until
    the main thread says the daemon is back."""

    RETRY = (409, 429, 500, 502, 503, 504)

    def __init__(self, port):
        self.port = port
        self.lock = threading.Lock()
        self.acks = {}  # key -> (path, answer, turn id, acknowledged at)
        self.resume = threading.Event()
        self.resume.set()
        self.errors = []

    def worker(self, jobs, deadline):
        for key, path, body in jobs:
            while True:
                r = post(self.port, path, key, body)
                if r is not None and r[0] == 200:
                    if not (r[2] or "").strip():
                        self.errors.append(f"{key}: HTTP 200 without a Kronik-Turn-Id")
                        return
                    with self.lock:
                        if key in self.acks:
                            self.errors.append(f"{key} was acknowledged twice")
                        self.acks[key] = (path, r[1].strip(), r[2], time.time())
                    break
                if r is not None and r[0] not in self.RETRY:
                    self.errors.append(f"{key}: HTTP {r[0]} {r[1][:200]}")
                    return
                if time.time() > deadline:
                    self.errors.append(f"{key} was not acknowledged before the deadline")
                    return
                self.resume.wait(timeout=max(0.0, deadline - time.time()))
                time.sleep(0.01)

    def verify_retry(self, key: str, report: dict, cycle: int) -> None:
        path, answer, turn, _ = self.acks[key]
        body = f"note {key}".encode() if path.startswith("/notes/") else b""
        r = post(self.port, path, key, body)
        if r is None or r[0] != 200 or r[1].strip() != answer or r[2] != turn:
            raise Violation(f"cycle {cycle}: retrying {key} gave {r}, not {answer!r} from {turn}")
        report["retried_keys"] += 1


def effect_worker(daemon, actor, spec, wait):
    """Sends one effect message, once and never again, whatever happens."""
    time.sleep(wait)
    try:
        daemon.api("POST", f"/v1/actors/counter/{actor}/messages",
                   {"name": "fetch", "text": spec, "reason": "chaos"}, timeout=30)
    except OSError:
        pass


# A scrubbed read (an actor's history) needs the certified secret
# inventory, and answers 503 SECRET_UNAVAILABLE while there is none. The
# daemon certifies it before it reports healthy and nothing in this run
# retires it again (no secret is written, no deployment or grant changes
# after the setup), so a 503 after a restart is a violation. A budget above
# 0 (--history-retry-budget) lets a read retry that long, as the CLI does
# (crates/kronik/src/cli/fork.rs: 30 s at a 100 ms backoff); the retries
# are counted in the report either way.
HISTORY_RETRY_CODES = ("SECRET_UNAVAILABLE", "UNAVAILABLE")
HISTORY_RETRY_BACKOFF_S = 0.1


def read_history(daemon, actor, query, budget):
    """One history page and the number of retries it took: only the
    secret-coverage window is retried, and only within `budget` seconds."""
    deadline = time.monotonic() + budget
    retries = 0
    while True:
        status, body = daemon.api("GET", f"/v1/actors/{actor}/history{query}")
        if status != 503:
            return status, body, retries
        code = ""
        try:
            code = body.get("error", {}).get("code", "")
        except AttributeError:
            pass
        if code not in HISTORY_RETRY_CODES or time.monotonic() >= deadline:
            return status, body, retries
        retries += 1
        time.sleep(HISTORY_RETRY_BACKOFF_S)


class Turns:
    """The turns of the actors the run uses, fetched as they appear."""

    def __init__(self, daemon, retry_budget):
        self.daemon = daemon
        self.retry_budget = retry_budget
        self.retries = 0
        self.by = {}  # actor -> its turns fetched so far, oldest first

    def fetch(self, actor):
        """Fetches the actor's turns since the last fetch; returns the new ones, oldest first."""
        known = self.by.setdefault(actor, [])
        after, before, new = (known[-1]["lsn"] if known else 0), None, []
        while True:
            q = "?limit=200" + (f"&before={before}" if before else "")
            status, body, retries = read_history(self.daemon, actor, q, self.retry_budget)
            self.retries += retries
            if status == 404:
                return []
            if status != 200:
                raise Violation(f"history of {actor}: HTTP {status} {body}")
            page = body.get("turns", [])
            fresh = [t for t in page if t["lsn"] > after]
            new.extend(fresh)
            if len(fresh) < len(page) or not body.get("next"):
                break
            before = body["next"]
        new.sort(key=lambda t: t["lsn"])
        known.extend(new)
        return new


def verify_dead_letters(daemon: Daemon, expected: dict[str, tuple[str, str]], cycle: int) -> int:
    """Count the complete listing only if it matches all unsafe failures so far."""
    seen = set()
    path = "/v1/dead-letters"
    while True:
        try:
            status, body = daemon.api("GET", path)
        except (json.JSONDecodeError, UnicodeDecodeError) as e:
            raise Violation(f"cycle {cycle}: {path}: invalid JSON: {e}") from e
        if status != 200:
            raise Violation(f"cycle {cycle}: {path}: HTTP {status} {body}")
        if not isinstance(body, dict) or not isinstance(body.get("dead_letters"), list):
            raise Violation(f"cycle {cycle}: {path}: malformed dead-letter listing")
        page = body["dead_letters"]
        for letter in page:
            if not isinstance(letter, dict) or not isinstance(letter.get("id"), str):
                raise Violation(f"cycle {cycle}: malformed dead letter: {letter}")
            turn_id = letter["id"]
            if turn_id in seen:
                raise Violation(f"cycle {cycle}: duplicate dead letter {turn_id}")
            if expected.get(turn_id) != (letter.get("actor"), letter.get("error_code")):
                raise Violation(f"cycle {cycle}: unexpected dead letter: {letter}")
            seen.add(turn_id)
        after = body.get("next")
        if after is None:
            break
        if not page or after != page[-1]["id"]:
            raise Violation(f"cycle {cycle}: {path}: invalid dead-letter cursor {after!r}")
        path = "/v1/dead-letters?" + urlencode({"after": after})

    if len(seen) != len(expected):
        missing = next(turn_id for turn_id in expected if turn_id not in seen)
        raise Violation(f"cycle {cycle}: missing dead letter {missing} for {expected[missing][0]}")
    return len(seen)


def verify_keyed_receipts(actor: str, receipts: list[tuple[str | None, bytes]], report: dict, cycle: int) -> None:
    if not receipts:
        return
    first = receipts[0]
    if not re.fullmatch(r"[0-9a-f]{64}", first[0] or ""):
        raise Violation(f"cycle {cycle}: {actor} sent an invalid Idempotency-Key: {first[0]!r}")
    if any(receipt != first for receipt in receipts):
        raise Violation(f"cycle {cycle}: {actor}'s requests differ: {receipts}")
    report["keyed_reached_target"] += 1
    report["keyed_resent"] += len(receipts) - 1


def effect_coverage(report: dict) -> str:
    for kind in ("unsafe", "keyed"):
        if not report[f"{kind}_reached_target"]:
            raise Violation(f"no {kind} effect reached the target")

    missing = []
    if not report["unsafe_dead_letters"]:
        missing.append("unsafe EFFECT_OUTCOME_UNKNOWN")
    if not report["keyed_resent"]:
        missing.append("keyed retry")
    if not missing:
        return "complete"
    detail = "not exercised: " + ", ".join(missing)
    if report["cycles"] >= FULL_CYCLES:
        raise Violation(detail)
    return detail


def verify_identity_replay(daemon: Daemon, setup_lsn: int, report: dict, *, skip: bool) -> None:
    if skip:
        report["identity_replay"] = {"skipped": True}
        return

    daemon.cli("fork", "create", "--at", str(setup_lsn), "--name", "chaos-identity", "--reason", "chaos")
    replay = daemon.cli("replay", "chaos-identity", "--reason", "chaos identity replay")
    summary = replay.get("summary") if isinstance(replay, dict) else None
    if not isinstance(summary, dict):
        raise Violation("identity replay: missing or malformed summary")
    report["identity_replay"] = {k: summary.get(k) for k in
                                 ("root_inputs", "replayed", "changed", "divergent_turns", "confidence")}
    roots, replayed = summary.get("root_inputs"), summary.get("replayed")
    acknowledged = report["acknowledged"]
    if (type(roots) is not int or roots <= 0 or roots < acknowledged
            or type(replayed) is not int or replayed != roots):
        raise Violation(f"incomplete identity replay: root_inputs={roots!r}, replayed={replayed!r}, "
                        f"acknowledged={acknowledged}")
    divergent = summary.get("divergent_turns")
    if summary.get("changed") is not False or type(divergent) is not int or divergent != 0:
        raise Violation(f"the identity replay is not empty: {json.dumps(replay)[:2000]}")


def digest(data):
    """The derived state of a stopped daemon: state.db and the SQL databases."""
    branch = os.path.join(data, "branches", "main")
    sql = []
    for root, _, names in os.walk(os.path.join(branch, "sql")):
        sql += [os.path.relpath(os.path.join(root, n), branch) for n in names if n.endswith(".db")]
    files = ["state.db"] + sorted(sql)
    h = hashlib.sha256()
    with tempfile.TemporaryDirectory(dir=os.path.dirname(data)) as tmp:
        for rel in files:
            src, copy = os.path.join(branch, rel), os.path.join(tmp, rel.replace("/", "_"))
            for suffix in ("", "-wal"):
                if os.path.exists(src + suffix):
                    shutil.copyfile(src + suffix, copy + suffix)
            db = sqlite3.connect(copy)
            h.update(rel.encode() + b"\0")
            tables = [r[0] for r in db.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name")]
            for t in tables:
                cols = [r[1] for r in db.execute(f'PRAGMA table_info("{t}")')]
                h.update(f"{t}({','.join(cols)})\0".encode())
                order = ", ".join(f'"{c}"' for c in cols)
                for row in db.execute(f'SELECT * FROM "{t}" ORDER BY {order}'):
                    h.update(repr(row).encode())
            db.close()
    return h.hexdigest()


def rebuild_check(daemon, data, *, check_reads=None):
    """Recovered derived state == derived state rebuilt from the log alone."""
    def restart(when):
        seconds, _ = daemon.start()
        if check_reads is not None:
            check_reads(when)
        return seconds

    daemon.stop()
    # The stop took a shutdown snapshot and appended its marker without waiting
    # for the applier: a process that exits first leaves state.db one record
    # behind a log that holds the marker, and recovery applies it. The state
    # to compare is the recovered one, so the daemon starts again and is killed
    # once it serves, as the rebuilt one is below.
    restart("before rebuilding from the log")
    daemon.kill9()
    live = digest(data)
    branch = os.path.join(data, "branches", "main")
    kept = os.path.join(os.path.dirname(data), "derived-as-recovered")
    shutil.rmtree(kept, ignore_errors=True)
    os.makedirs(kept)
    # Without state and snapshots the start replays the whole log.
    moved = [(os.path.join(branch, n), os.path.join(kept, n)) for n in os.listdir(branch)
             if n.startswith("state.db") or n == "sql"]
    if os.path.isdir(os.path.join(data, "snapshots")):
        moved.append((os.path.join(data, "snapshots"), os.path.join(kept, "snapshots")))
    for src, dst in moved:
        shutil.move(src, dst)
    seconds = restart("on the state rebuilt from the log")
    # Killed once it serves (its replay is applied by then): a stop would
    # take a shutdown snapshot, whose marker the recovered state lacks.
    daemon.kill9()
    rebuilt = digest(data)
    if live != rebuilt:
        raise Violation(f"the recovered derived state ({live[:12]}, kept in {kept}) is not the "
                        f"state rebuilt from the log ({rebuilt[:12]})")
    for name in os.listdir(branch):
        if name.startswith("state.db"):
            os.remove(os.path.join(branch, name))
    for path in (os.path.join(branch, "sql"), os.path.join(data, "snapshots")):
        shutil.rmtree(path, ignore_errors=True)
    for src, dst in moved:
        shutil.move(dst, src)
    shutil.rmtree(kept)
    restart("after restoring the recovered databases")
    return seconds


# Where this script and the crates' tests (crates/kronik/tests/common) claim the
# ports they hand out.
CLAIMS = "/var/tmp/kronik-test-ports"
_claims = []  # this process's claims, held until it exits


def free_port():
    """A port for the gateway, which every restart binds again: below the kernel's
    ephemeral range, which bind(0) and connect() never hand out, free now, and
    claimed with a lock in CLAIMS until this process exits. A fixed port inside the
    range (the old default 47970) was taken by another process during a restart."""
    os.makedirs(CLAIMS, exist_ok=True)
    try:
        os.chmod(CLAIMS, 0o1777)  # every user's runs share it, as they share /tmp
    except OSError:
        pass
    with open("/proc/sys/net/ipv4/ip_local_port_range") as f:
        start = int(f.read().split()[0])
    pick = random.SystemRandom()
    for _ in range(10_000):
        port = pick.randrange(start // 2, start)
        try:
            claim = open(os.path.join(CLAIMS, str(port)), "a")
        except OSError:
            continue  # another user's claim
        try:
            fcntl.flock(claim, fcntl.LOCK_EX | fcntl.LOCK_NB)
            with socket.socket() as s:
                s.bind(("127.0.0.1", port))
        except OSError:
            claim.close()
            continue
        _claims.append(claim)
        return port
    raise SystemExit(f"no free port in {start // 2}..{start}")


class PrivacyTurn(NamedTuple):
    turn_id: str
    subject: str
    canary: str
    spec: str


def privacy_fetch(daemon: Daemon, target: Target, actor: str, subject: str, canary: str) -> PrivacyTurn:
    path = f"/privacy/{canary}"
    spec = f"POST http://127.0.0.1:{target.port}{path}\n\n{canary}"
    status, body = daemon.api("POST", f"/v1/actors/{actor}/messages",
                              {"name": "fetch", "text": spec, "subject": subject, "reason": "chaos"})
    try:
        turn_id = body["turn_id"]
        if (status != 200 or not re.fullmatch(r"main:[1-9][0-9]*", turn_id)
                or body["outcome"]["kind"] != "committed" or body["reply"]["text"] != f"200 {canary}"):
            raise Violation(f"privacy phase: {subject} fetch failed: HTTP {status} {body}")
    except (KeyError, TypeError) as e:
        raise Violation(f"privacy phase: {subject} invalid fetch response: HTTP {status} {body}") from e
    receipts = target.receipts(path)
    if len(receipts) != 1 or receipts[0][1] != canary.encode():
        raise Violation(f"privacy phase: {subject} expected one matching receipt for {turn_id}")
    return PrivacyTurn(turn_id, subject, canary, spec)


def verify_privacy(daemon: Daemon, actor: str, turns: list[PrivacyTurn], erased: str | None, when: str) -> None:
    where = f"privacy phase: {actor} {when}"
    status, history, _ = read_history(daemon, actor, "", 0)
    if status != 200:
        raise Violation(f"{where}: history answered HTTP {status}")
    history_text = json.dumps(history)
    try:
        summaries = {t["turn_id"]: t for t in history["turns"]}
        for turn_id, subject, canary, spec in turns:
            status, turn = daemon.api("GET", f"/v1/turns/{turn_id}")
            if status != 200 or turn["turn_id"] != turn_id or turn["actor"] != actor:
                raise Violation(f"{where}: expected turn {turn_id}, got HTTP {status} {turn}")
            for view in (summaries[turn_id], turn):
                effect, = view["effects"]
                if (view["outcome"]["kind"] != "committed" or effect["kind"] != "http.fetch"
                        or effect["status"] != "ok" or "request" in effect or "secrets" in effect):
                    raise Violation(f"{where}: expected a sealed HTTP fetch in {turn_id}")
            if subject == erased and canary in json.dumps(turn):
                raise Violation(f"{where}: erased data visible in {turn_id}")
            if canary in history_text:
                raise Violation(f"{where}: sealed data visible in history for {turn_id}")
            for message, text in ((turn["input"]["msg"], spec), (turn["output"]["reply"], f"200 {canary}")):
                expected = "[erased]" if subject == erased else text
                value = {"text": expected, "base64": base64.b64encode(expected.encode()).decode()}
                if message["body"]["subject"] != subject or message["body"]["value"] != value:
                    raise Violation(f"{where}: wrong {'erased' if subject == erased else 'retained'} "
                                    f"payload in {turn_id}")
    except (KeyError, TypeError, ValueError) as e:
        raise Violation(f"{where}: missing or malformed privacy turn: {e}") from e


def privacy_phase(daemon: Daemon, data: str | Path, target: Target, cycles: int) -> None:
    """Turns of subjects make sealed requests, the subjects are erased, the daemon is killed.

    The key of an erased subject is destroyed on purpose, so its sealed requests
    can never be opened again; the secret inventory is certified over them all
    the same, from the last watermark and from the first record. A subject that
    is not erased keeps its turns readable beside them.
    """
    status, body = daemon.api("POST", "/v1/privacy/mode", {"mode": "on", "reason": "chaos: the privacy phase"})
    if status != 200:
        raise Violation(f"privacy mode on: HTTP {status} {body}")
    actors: dict[str, tuple[list[PrivacyTurn], str]] = {}

    def read_all(when):
        for actor, (turns, erased) in actors.items():
            verify_privacy(daemon, actor, turns, erased, when)

    for cycle in range(1, cycles + 1):
        actor = f"counter/privacy{cycle}"
        subject, kept = f"user:privacy{cycle}", f"user:kept{cycle}"
        turns = [privacy_fetch(daemon, target, actor, owner, f"canary-{cycle}-{i}")
                 for i, owner in enumerate((subject, kept))]
        verify_privacy(daemon, actor, turns, None, "before erasure")
        # Every other subject is kept: its sealed requests stay readable.
        status, body = daemon.api("POST", "/v1/privacy/erase", {"subject": subject, "reason": "chaos"})
        if status != 200:
            raise Violation(f"privacy phase: erasing {subject}: HTTP {status} {body}")
        actors[actor] = turns, subject
        daemon.kill9()
        recovery, _ = daemon.start()
        read_all(f"after cycle {cycle} and a restart")
        print(f"privacy cycle {cycle}: {subject} erased, {kept} kept, healthy again in "
              f"{recovery:.2f} s, {len(actors)} histories and {2 * len(actors)} turns checked: ok", flush=True)
    # A start that has no watermark reads the whole log, the erased requests included.
    daemon.stop()
    with contextlib.suppress(FileNotFoundError):
        os.remove(os.path.join(data, "secret-coverage.json"))
    daemon.start()
    read_all("after a restart without a watermark")
    rebuild_check(daemon, data, check_reads=read_all)


def main():
    p = argparse.ArgumentParser(description="Kronik's crash test: kill -9 in a loop under load")
    p.add_argument("--bin", type=Path, default=artifact("KRONIK_BIN", "release", "kronik"),
                   help="an already-built kronik (default: KRONIK_BIN, else the repository's release build)")
    p.add_argument("--dir", default="/var/tmp/kronik-chaos",
                   help="the work directory on a real disk, removed at the start and kept after a violation")
    p.add_argument("--port", type=int,
                   help="the gateway's port (default: a free one below the ephemeral range, claimed)")
    p.add_argument("--cycles", type=int, default=FULL_CYCLES)
    p.add_argument("--seed", type=int, default=1)
    p.add_argument("--verify-every", type=int, default=50)
    p.add_argument("--healthy-timeout", type=float, default=60)
    p.add_argument("--max-recovery", type=float, default=10,
                   help="most seconds a restart may take to be healthy again; more is a violation (0: no limit)")
    p.add_argument("--max-recovery-growth", type=float, default=5,
                   help="most seconds the median restart of the last 50 cycles may exceed the median of the "
                        "first 50, from 100 cycles on (0: no limit)")
    p.add_argument("--history-retry-budget", type=float, default=0,
                   help="seconds a history read may retry after a 503 SECRET_UNAVAILABLE (default: none)")
    p.add_argument("--min-kill", type=float, default=0.2, help="least seconds of load before the kill")
    p.add_argument("--max-kill", type=float, default=2.0, help="most seconds of load before the kill")
    p.add_argument("--clients", type=int, default=12)
    p.add_argument("--guests", default=ROOT / "tests/guests")
    p.add_argument("--skip-identity-replay", action="store_true")
    p.add_argument("--privacy-cycles", type=int, default=2,
                   help="cycles of the privacy phase after the identity replay: erase a subject whose turns "
                        "made sealed requests, then kill (0: no such phase)")
    args = p.parse_args()
    if args.port is None:
        args.port = free_port()
    # The admin listener (/metrics) is not used here: port 0, which nothing can take first.
    os.environ.setdefault("KRONIK_ADMIN_LISTEN", "127.0.0.1:0")

    rng = random.Random(args.seed)
    shutil.rmtree(args.dir, ignore_errors=True)
    os.makedirs(args.dir)
    data, sock = os.path.join(args.dir, "data"), os.path.join(args.dir, "api.sock")
    daemon = Daemon(args.bin, data, sock, args.port, os.path.join(args.dir, "serve.log"), args.healthy_timeout)
    target = Target(random.Random(args.seed + 1))
    clients = Clients(args.port)
    turns = Turns(daemon, args.history_retry_budget)
    counters = [f"/counter/c{i}/increment" for i in range(4)]
    notes = [f"/notes/n{i}" for i in range(4)]
    actors = [f"counter/c{i}" for i in range(4)] + [f"notes/n{i}" for i in range(4)] + ["counter/probe"]
    expected_letters = {}
    durable_time = 0
    recoveries = []
    report = {"cycles": 0, "acknowledged": 0, "retried_keys": 0, "rebuild_checks": 0,
              "unsafe_sent": 0, "unsafe_reached_target": 0, "unsafe_dead_letters": 0,
              "keyed_sent": 0, "keyed_reached_target": 0, "keyed_resent": 0}
    started = time.time()

    daemon.start()
    for wasm in ("counter.wasm", "notes.wasm"):
        daemon.cli("deploy", os.path.join(args.guests, wasm), "--reason", "chaos")
    # POST to 127.0.0.1 is unsafe (the default); to localhost it is keyed.
    daemon.cli("grant", "counter", "http:127.0.0.1", "--reason", "chaos: the unsafe target")
    daemon.cli("grant", "counter", "http:localhost", "--delivery", "idempotency-keyed",
                "--reason", "chaos: the keyed target")
    # The identity replay forks here: a fork has the deployments and grants
    # of its fork point, so it must come after the setup.
    setup_lsn = daemon.api("GET", "/v1/health")[1]["applied_lsn"]

    try:
        for cycle in range(1, args.cycles + 1):
            jobs = []
            for i in range(rng.randint(40, 200)):
                key = f"k{cycle}-{i}"
                if rng.random() < 0.7:
                    jobs.append((key, rng.choice(counters), b""))
                else:
                    jobs.append((key, rng.choice(notes), f"note {key}".encode()))
            effects = []
            for i in range(rng.randint(1, 4)):
                u, k = f"u{cycle}x{i}", f"k{cycle}x{i}"
                effects.append((u, f"POST http://127.0.0.1:{target.port}/unsafe/{u}\n\n{u}"))
                effects.append((k, f"POST http://localhost:{target.port}/keyed/{k}\n\n{k}"))
            kill_after = args.min_kill + rng.random() * (args.max_kill - args.min_kill)
            deadline = time.time() + 180
            threads = [threading.Thread(target=clients.worker, args=(jobs[i::args.clients], deadline), daemon=True)
                       for i in range(args.clients)]
            threads += [threading.Thread(target=effect_worker, args=(daemon, actor, spec, rng.random() * kill_after))
                        for actor, spec in effects]
            for t in threads:
                t.start()
            time.sleep(kill_after)
            clients.resume.clear()
            killed_at = time.time()
            daemon.kill9()
            recovery, boundary = daemon.start()
            recoveries.append(recovery)
            if args.max_recovery and recovery > args.max_recovery:
                raise Violation(f"cycle {cycle}: the daemon was healthy again after {recovery:.1f} s, "
                                f"above --max-recovery {args.max_recovery:g} s")
            if args.max_recovery_growth and len(recoveries) >= 100:
                first, last = median(recoveries[:50]), median(recoveries[-50:])
                if last - first > args.max_recovery_growth:
                    raise Violation(f"cycle {cycle}: the median restart grew from {first:.2f} s (cycles 1-50) "
                                    f"to {last:.2f} s (the last 50), above --max-recovery-growth "
                                    f"{args.max_recovery_growth:g} s: start-up work that grows with the log")

            # Logical time: the first new turn is later than everything durable.
            for actor in actors + [f"counter/{a}" for a, _ in effects]:
                for t in turns.fetch(actor):
                    if t["lsn"] <= boundary:
                        durable_time = max(durable_time, t["logical_time_ms"])
            status, body = daemon.api("POST", "/v1/actors/counter/probe/messages",
                                      {"name": "probe", "text": "", "reason": "chaos"})
            m = re.search(r"now=(\d+)", (body.get("reply") or {}).get("text") or "")
            if status != 200 or not m:
                raise Violation(f"cycle {cycle}: the probe failed: {status} {body}")
            if int(m.group(1)) <= durable_time:
                raise Violation(f"cycle {cycle}: the first turn after the restart has logical time "
                                f"{m.group(1)}, not above {durable_time} in the recovered log")
            clients.resume.set()
            for t in threads:
                t.join()
            if clients.errors:
                raise Violation(f"cycle {cycle}: {clients.errors[:3]}")

            # An ingress retry never makes a new turn.
            before = sorted(k for k, a in clients.acks.items() if a[3] < killed_at and k.startswith(f"k{cycle}-"))
            for key in rng.sample(before, min(20, len(before))):
                clients.verify_retry(key, report, cycle)

            # No acknowledged turn lost, none applied twice.
            answers = {}
            for path, answer, _, _ in clients.acks.values():
                answers.setdefault(path, []).append(int(answer))
            for path, got in answers.items():
                if sorted(got) != list(range(1, len(got) + 1)):
                    raise Violation(f"cycle {cycle}: {path}'s {len(got)} acknowledged answers are not "
                                    f"exactly 1..{len(got)} ({len(got) - len(set(got))} repeated)")
            for path in counters:
                actor = path.split("/")[2]
                _, body = daemon.api("GET", f"/v1/actors/counter/{actor}")
                n = int(next((e["text"] for e in body.get("state", []) if e["key"] == "n"), "0"))
                if n != len(answers.get(path, [])):
                    raise Violation(f"cycle {cycle}: counter/{actor} is {n}, but "
                                    f"{len(answers.get(path, []))} increments were acknowledged")
            for path in notes:
                actor = path.split("/")[2]
                _, body = daemon.api("GET", f"/v1/actors/notes/{actor}")
                tables = (body.get("sql") or {}).get("tables", [])
                rows = next((t["rows"] for t in tables if t["name"] == "notes"), 0)
                if rows != len(answers.get(path, [])):
                    raise Violation(f"cycle {cycle}: notes/{actor} has {rows} rows, but "
                                    f"{len(answers.get(path, []))} inserts were acknowledged")
            report["acknowledged"] = len(clients.acks)

            # Effects. A turn that sent its request had a durable TurnBegin,
            # so it ends, committed or failed, once the daemon is back.
            for actor, _ in effects:
                kind = "unsafe" if actor.startswith("u") else "keyed"
                path = f"/{kind}/{actor}"
                # History lists ended turns only, so the first one is final. A
                # request that reached the target had a durable TurnBegin, so
                # its turn must end. One the target never got may still have
                # been under way (cut off by the kill: outcome unknown), or
                # its message was never durable and there is no turn at all.
                for attempt in range(600):
                    turns.fetch(f"counter/{actor}")
                    if turns.by[f"counter/{actor}"]:
                        break
                    if attempt == 40 and not target.receipts(path):
                        break
                    time.sleep(0.05)
                receipts = target.receipts(path)
                if kind == "unsafe":
                    report["unsafe_sent"] += 1
                    if receipts:
                        report["unsafe_reached_target"] += 1
                    if len(receipts) > 1:
                        raise Violation(f"cycle {cycle}: the unsafe effect {actor} was sent {len(receipts)} times")
                else:
                    report["keyed_sent"] += 1
                    verify_keyed_receipts(actor, receipts, report, cycle)
                if not turns.by[f"counter/{actor}"]:
                    if receipts:
                        raise Violation(f"cycle {cycle}: {actor} reached the target, but no turn of it ended")
                    continue
                if len(turns.by[f"counter/{actor}"]) > 1:
                    raise Violation(f"cycle {cycle}: {actor}'s one message gave several turns")
                turn = turns.by[f"counter/{actor}"][0]
                outcome = turn["outcome"]
                if outcome["kind"] == "committed":
                    continue
                if kind == "unsafe" and outcome.get("error_code") == "EFFECT_OUTCOME_UNKNOWN":
                    expected_letters[turn["turn_id"]] = (f"counter/{actor}", outcome["error_code"])
                    continue
                raise Violation(f"cycle {cycle}: {actor} ended {outcome}")
            report["unsafe_dead_letters"] = verify_dead_letters(daemon, expected_letters, cycle)

            if args.verify_every and cycle % args.verify_every == 0:
                rebuild_check(daemon, data)
                report["rebuild_checks"] += 1
            report["cycles"] = cycle
            print(f"cycle {cycle}: {len(jobs)} requests and {len(effects)} effects, killed after "
                  f"{kill_after:.2f} s, healthy again in {recovery:.2f} s, {len(clients.acks)} "
                  f"acknowledged so far: ok", flush=True)

        report["effect_coverage"] = effect_coverage(report)

        if not args.verify_every or args.cycles % args.verify_every:
            rebuild_check(daemon, data)
            report["rebuild_checks"] += 1

        # Identity replay: all of main's root inputs since the setup, through
        # the same code, must give an empty behavior diff.
        verify_identity_replay(daemon, setup_lsn, report, skip=args.skip_identity_replay)

        if args.privacy_cycles:
            privacy_phase(daemon, data, target, args.privacy_cycles)
            report["privacy_cycles"] = args.privacy_cycles
    except Violation as v:
        report["violation"] = str(v)
    finally:
        try:
            daemon.stop()
        except Exception:  # noqa: BLE001 - it may be dead already
            pass
    rec = sorted(recoveries) or [0.0]
    report["healthy_after_restart_s"] = {"p50": round(rec[len(rec) // 2], 3),
                                         "p99": round(rec[min(len(rec) - 1, len(rec) * 99 // 100)], 3),
                                         "max": round(rec[-1], 3),
                                         "first50_p50": round(median(recoveries[:50]), 3),
                                         "last50_p50": round(median(recoveries[-50:]), 3)}
    report["history_retries"] = turns.retries
    report["seconds"] = round(time.time() - started, 1)
    print(json.dumps(report))
    return 0 if "violation" not in report and report["effect_coverage"] == "complete" else 1

if __name__ == "__main__":
    sys.exit(main())
