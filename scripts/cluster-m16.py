#!/usr/bin/env python3
"""The build brief's M16 criteria on a real cluster that no other
scripts/cluster-*.py checks (#2009): actors spread over the members' shards,
a member killed under load, two kinds switched at one epoch, logical time
across a leader whose clock is 30 s off, a rate held across the members, and
failing writes on one member's disk.

Usage: python3 scripts/cluster-m16.py --hosts SSH_TARGET... --serve-host ADDR
           [--checks NAME...] [options]

Needs a running cluster of three members and 16 or more shards, each
reachable as `ssh SSH_TARGET` (root: services are killed and started, clocks
set, device-mapper tables changed) with its data in /var/lib/kronik, the
CLI on its PATH, curl, the API at /run/kronik/api.sock and history that
keeps a check's turns until it ends, the test guest's `counter` kind
(tests/guests/counter.wasm) deployed with `kronik limits set counter
--effect-timeout 60s` and a grant of
`http:<--serve-host>`, and the cluster balanced: every shard has three voters
and the leader it moves to on its own. This machine serves the members'
fetches on port 80 of --serve-host (a fetch may name no other port) and must
reach every member's gateway at the address the member advertises. Each check starts from such a cluster
and leaves one; every acknowledged request is kept, each once, or the check
fails.

- `distribution`: every member sees three members and every shard led, with
  three voters, and every member leads shards; --actors counters land on
  shards that every member leads.
- `failover`: forwards (`POST /counter/<s>/forward`, which increments s and
  sends `increment` to r) go at --rate through every gateway, each with an
  `Idempotency-Key` of its own and sent again with it to the next gateway
  until it is answered. Twice, first on a member that does not lead shard 0
  and then on the one that does, --held counters on the shards the member
  leads fetch from this machine, which holds each request --hold seconds;
  once every fetch has arrived, so its turn has begun, the member is killed
  (`kill -9`), kept stopped --down seconds and started again. Fails when a
  sender's answers are not 1, 2, ... once each, a counter is not the
  forwards it sent or received, an acknowledged forward's turn did not
  send exactly one message to its receiver or that message id did not
  arrive exactly once there with the same sender and causal root (each
  arrives once, also when its shard's leader changes in the middle of a
  delivery; the actors' histories are read as cluster-partition.py reads
  them), a held fetch did not arrive
  again after the kill from another member with the same `idempotency-key`
  (the new leader re-ran the turn its `TurnBegin` began), was not answered,
  or ran in more than one turn.
- `epoch`: increments and notes go to --actors counters and --actors notes
  of every shard while one proposal of `counter` and `notes` is promoted,
  and while a second puts the code back (tests/guests/counter-step2.wasm and
  notes-tally.wasm, deploying notes.wasm first when the kind is absent).
  Fails when a promote's deployment is not both kinds at one epoch, a member
  does not report that epoch, a turn ran code of neither side, or a turn of
  the old code of either kind began more than --skew-ms after a turn of the
  new code of either kind, on any shard (logical time, the members' clocks
  being in sync). Each catch-up round of a promote rebuilds the proposal's
  window (ADR 0220), so the members' `[promote] max_gap` must exceed one
  round under this load (scripts/cluster-docker.py's kronik.toml sets 30 s),
  and their `[retention] history` more than the proposal's window of an
  hour: with less, the window starts at the oldest turn kept, which the
  load moves past before the promote.
- `rate`: the grant of `http:<--serve-host>` gets `--rate 2/s`; --calls
  fetches go to counters on shards that every member leads at once. Fails
  when one is not answered, the fetches did not come from every member, or
  more than two arrived within any 1 s less --jitter. The grant is given
  again without a rate.
- `clock`: forwards as in `failover`, while one member's clock is set 30 s
  behind and the other two are drained (`kronik node drain`), so that it
  leads every shard; then its clock is set 30 s ahead, the drains end and
  it is drained in turn, so that members 30 s behind it lead. Its clock is
  then set from this machine's. Fails as `failover` does, when it does not
  lead every shard, its clock was not off by 30 s +- 2 s while it led, the
  histories do not show one send and one receipt per forward, an actor's
  logical time goes back from one turn to the next, or a counter received
  more increments up to some logical time than were sent to it.
  Stop time synchronization on that machine first: the check stops the
  member's own, but not the host's of a container.
- `disk`: forwards as in `failover`, while writes to the disk of --disk-host
  fail for --fail-for seconds: /var/lib/kronik there is a filesystem on the
  device-mapper device --dm with a `linear` table, which is loaded with a
  `flakey` table that fails every write (`error_writes`), and then loaded
  back; the member's service is stopped, the filesystem checked with fsck
  and mounted again, and the service started. Fails as `failover` does, or
  when the member has not caught up within --wait.

After `failover`, `clock` and `disk`, each pair of members must share at
least one log entry on every shard and agree at every LSN they share.
`log_entries_compared` counts each such LSN once per shard. An unreadable
segment fails the check. The default checks are distribution, failover,
epoch and rate: `clock` sets a machine's clock, and `disk` needs the device.
"""

import argparse
import concurrent.futures as cf
import http.client
import http.server
import importlib.util
import itertools
import json
import pathlib
import re
import subprocess
import sys
import threading
import time

import cluster_member

ROOT = pathlib.Path(__file__).resolve().parents[1]
_spec = importlib.util.spec_from_file_location(
    "cluster_partition", pathlib.Path(__file__).with_name("cluster-partition.py"))
partition = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(partition)
GUESTS = ROOT / "tests" / "guests"
DATA = "/var/lib/kronik"
REASON = "--reason 'cluster-m16.py'"
CHECKS = ["distribution", "failover", "rate", "clock", "disk", "epoch"]
DEFAULT = ["distribution", "failover", "epoch", "rate"]

READ_LOGS = r'''
"""Prints every shard's log on the member as {shard: {lsn: digest}}: a
segment is a header and entries of `len, crc, lsn, kind, payload`
(crates/kronik-log)."""
import hashlib
import json
import struct
import sys
from pathlib import Path

RECORD_KINDS = {*range(1, 18), 40, 45, 46, 50, 51, 52, 53, 54}
CRC_TABLE = []
for c in range(256):
    for _ in range(8):
        c = (c >> 1) ^ 0x82F63B78 if c & 1 else c >> 1
    CRC_TABLE.append(c)

def crc32c(data):
    c = 0xFFFFFFFF
    for b in data:
        c = CRC_TABLE[(c ^ b) & 0xFF] ^ (c >> 8)
    return c ^ 0xFFFFFFFF

def entries(log):
    if not log.exists():
        return
    expected = None
    for path in sorted(p for p in log.iterdir() if p.name.endswith(".seg")):
        image = memoryview(path.read_bytes())
        if len(image) < 28 or image[:8] != b"KRNK\x01\x00\x00\x00":
            raise ValueError(f"{path}: not a v1 segment")
        start, length, branch, crc = struct.unpack_from("<QI4sI", image, 8)
        if (length != 4 or branch != b"main" or crc32c(image[:24]) != crc
                or path.name != f"{start:020}.seg"):
            raise ValueError(f"{path}: invalid main segment header")
        if expected is not None and start != expected:
            raise ValueError(f"{path}: expected segment at lsn {expected}")
        expected, off = start, 28
        while off < len(image):
            if off + 17 > len(image):
                raise ValueError(f"{path}: truncated envelope at {off}")
            size, crc, lsn, kind = struct.unpack_from("<IIQB", image, off)
            end = off + 17 + size
            body = image[off + 8:end]
            if end > len(image) or crc32c(body) != crc:
                raise ValueError(f"{path}: truncated or corrupt entry at {off}")
            if kind == 255:
                if lsn or end != len(image) or body[9:17] != b"FIDX\x01\x00\x00\x00":
                    raise ValueError(f"{path}: invalid footer at {off}")
                break
            if kind not in RECORD_KINDS:
                raise ValueError(f"{path}: unknown record kind {kind} at {off}")
            if lsn != expected:
                raise ValueError(f"{path}: lsn {lsn}, expected {expected}")
            yield lsn, hashlib.sha256(body).hexdigest()[:16]
            expected, off = lsn + 1, end

data = Path(sys.argv[1])
logs = {}
for shard in range(int(sys.argv[2])):
    directory = data / "shards" / str(shard) if shard else data
    try:
        logs[shard] = dict(entries(directory / "branches/main/log"))
    except (OSError, ValueError) as e:
        raise SystemExit(f"shard {shard}: {e}")
print(json.dumps(logs))
'''


def window_peak(times, width):
    """The most of `times` (seconds) that lie within `width` of each other."""
    times, peak, first = sorted(times), 0, 0
    for last, t in enumerate(times):
        while t - times[first] >= width:
            first += 1
        peak = max(peak, last - first + 1)
    return peak


def backwards(turns):
    """Consecutive turns of one actor, in LSN order, whose logical time goes
    back: [(turn id, turn id, ms back)]."""
    turns = sorted(turns, key=lambda t: t["lsn"])
    return [(p["turn_id"], q["turn_id"], p["logical_time_ms"] - q["logical_time_ms"])
            for p, q in zip(turns, turns[1:]) if q["logical_time_ms"] < p["logical_time_ms"]]


def early(sent, received):
    """Logical times of receipts that precede their sending: with the k-th
    earliest receipt before the k-th earliest send, more had been received
    by then than sent, whichever receipt belongs to which send."""
    return [(s, r) for s, r in zip(sorted(sent), sorted(received)) if r < s]


def epoch_gap(turns, old, new):
    """Milliseconds from the last turn that began on the old code to the
    first that began on the new, over every kind and shard, and the turns
    that ran neither: (gap, strays). `old` and `new` map kind to code."""
    olds = [t["logical_time_ms"] for t in turns if t["code_hash"] == old[t["kind"]]]
    news = [t["logical_time_ms"] for t in turns if t["code_hash"] == new[t["kind"]]]
    strays = [t["turn_id"] for t in turns if t["code_hash"] not in (old[t["kind"]], new[t["kind"]])]
    gap = min(news) - max(olds) if olds and news else None
    return gap, strays


def log_disagreements(logs):
    """Missing pairwise coverage, differing entries and the number of
    distinct (shard, LSN) pairs compared."""
    missing, wrong, compared = [], [], 0
    members = sorted(logs)
    for shard in sorted({"0"}.union(*logs.values()), key=int):
        copies = {}
        for node in members:
            if entries := logs[node].get(shard):
                copies[node] = entries
            else:
                missing.append(f"shard {shard}: member {node} has no log entries")
        checked = set()
        for (a, left), (b, right) in itertools.combinations(copies.items(), 2):
            shared = left.keys() & right.keys()
            if not shared:
                missing.append(f"shard {shard}: member {a} and member {b} share no log entries")
            checked.update(shared)
            different = (lsn for lsn in shared if left[lsn] != right[lsn])
            for lsn in sorted(different, key=int):
                wrong.append(f"shard {shard} lsn {lsn}: member {a} {left[lsn]}, "
                             f"member {b} {right[lsn]}")
        compared += len(checked)
    return missing + wrong, compared


def shard_of(turn):
    """main:LSN on shard 0, main:SHARD:LSN on the others."""
    parts = turn.split(":")
    return int(parts[1]) if len(parts) == 3 else 0


def ssh(host, cmd, check=True, timeout=120, stdin=None):
    r = subprocess.run(cluster_member.argv(host, cmd), input=stdin,
                       capture_output=True, text=True, timeout=timeout)
    if check and r.returncode != 0:
        raise SystemExit(f"ssh {host} {cmd!r} failed: {r.stdout.strip()} {r.stderr.strip()}")
    return r


def put(host, path, data):
    r = subprocess.run(cluster_member.argv(host, f"cat > {path}"), input=data,
                       capture_output=True, timeout=120)
    if r.returncode != 0:
        raise SystemExit(f"ssh {host}: writing {path} failed: {r.stderr.decode()[-500:]}")


def request(gateway, method, path, body=b"", key=None, timeout=10.0):
    try:
        c = http.client.HTTPConnection(gateway, timeout=timeout)
        c.request(method, path, body=body, headers={"Idempotency-Key": key} if key else {})
        r = c.getresponse()
        out = (r.status, r.read()[:300].decode("utf-8", "replace"), r.getheader("kronik-turn-id"))
        c.close()
        return out
    except (OSError, http.client.HTTPException) as e:
        return None, f"{type(e).__name__}: {e}", None


class Cluster:
    def __init__(self, hosts):
        self.ms = {}
        for h in hosts:
            m = json.loads(ssh(h, f"cat {DATA}/cluster/member.json").stdout)
            self.ms[m["node"]] = {"host": h, "gateway": m["gateway"], "shards": m["shards"]}
        self.gateways = [m["gateway"] for _, m in sorted(self.ms.items())]

    def status(self, node):
        try:
            return json.loads(ssh(self.ms[node]["host"], "kronik cluster status --json",
                                  check=False, timeout=30).stdout)
        except (ValueError, subprocess.TimeoutExpired):
            return None

    def statuses(self, nodes=None):
        with cf.ThreadPoolExecutor(len(self.ms)) as pool:
            nodes = sorted(nodes or self.ms)
            return dict(zip(nodes, pool.map(self.status, nodes)))

    def leaders(self):
        """{shard: leader} as the leader of shard 0 sees it."""
        for s in self.statuses().values():
            if s and s["metadata"]["leader_member_id"] is not None:
                return {g["shard_id"]: g["leader_member_id"] for g in s["shards"]}
        return {}

    def cli(self, line, timeout=600, check=True):
        """`kronik LINE --json` on the member that leads shard 0, asked again
        while that member changes; the parsed answer."""
        deadline = time.time() + 120
        while True:
            lead = self.leaders().get(0)
            if lead is not None:
                r = ssh(self.ms[lead]["host"], f"kronik {line} --json", check=False, timeout=timeout)
                try:
                    out = json.loads(r.stdout)
                except ValueError:
                    out = {"error": {"code": "NO_JSON", "message": (r.stdout + r.stderr)[-500:]}}
                code = out.get("error", {}).get("code") if isinstance(out, dict) else None
                if code not in ("NOT_LEADER", "UNAVAILABLE", "NO_JSON") or time.time() > deadline:
                    if check and code:
                        raise SystemExit(f"kronik {line}: {out['error']}")
                    return out
            elif time.time() > deadline:
                raise SystemExit("shard 0 has no leader")
            time.sleep(1)

    def settle(self, wait, live=None):
        """Waits until the members in `live` (all) each see every shard led by
        one of them, and the leaders see their shards fully replicated."""
        live = sorted(live or self.ms)
        deadline, wrong = time.time() + wait, ["no status yet"]
        while time.time() < deadline:
            wrong = []
            for node, s in self.statuses(live).items():
                if s is None:
                    wrong.append(f"member {node} gave no status")
                    continue
                for g in s["shards"]:
                    if g["leader_member_id"] not in live:
                        wrong.append(f"member {node}: shard {g['shard_id']} led by {g['leader_member_id']}")
                    elif (g["leader_member_id"] == node and len(live) == len(self.ms)
                          and g["under_replicated"] is not False):
                        wrong.append(f"shard {g['shard_id']} is under-replicated on {node}")
            if not wrong:
                return []
            time.sleep(2)
        return wrong

    def send(self, method, path, body=b"", key=None, until=None, start=0, skip=()):
        """A request sent again, with the same key, to the next gateway while
        no member could answer it (no answer, 409 in flight, 502 to 504),
        until `until` (a time); the last answer."""
        gateways = [m["gateway"] for n, m in sorted(self.ms.items()) if n not in skip]
        n = 0
        while True:
            out = request(gateways[(start + n) % len(gateways)], method, path, body, key)
            if out[0] not in (None, 409, 502, 503, 504) or time.time() > (until or 0):
                return out
            n += 1
            time.sleep(0.2)

    def shard(self, path, wait=60.0):
        """The shard of the actor at `path`, from the turn a GET of it runs."""
        code, text, turn = self.send("GET", path, until=time.time() + wait)
        if code != 200 or not turn:
            raise SystemExit(f"GET {path}: {code} {text}")
        return shard_of(turn)

    def placed(self, prefix, shards, count, kind="counter", most=400):
        """`count` actors `<kind>/<prefix><i>` on `shards`, found by probing."""
        out = []
        for i in range(most):
            key = f"{prefix}{i}"
            if self.shard(f"/{kind}/{key}") in shards:
                out.append(key)
                if len(out) == count:
                    return out
        raise SystemExit(f"no {count} actors of {kind} on shards {sorted(shards)} in {most} tries")

    def history(self, actor):
        turns, before = [], None
        while True:
            page = self.cli(f"history {actor} --limit 500" + (f" --before {before}" if before else ""))
            turns += page.get("turns", [])
            before = page.get("next")
            if not before or not page.get("turns"):
                return turns

    def counter(self, key):
        code, text, _ = self.send("GET", f"/counter/{key}", until=time.time() + 60)
        return int(text) if code == 200 and text.strip().isdigit() else f"{code} {text[:200]}"

    def logs(self):
        out = {}
        for node, m in sorted(self.ms.items()):
            r = ssh(m["host"], f"python3 - {DATA} {m['shards']:d}", stdin=READ_LOGS,
                    check=False, timeout=600)
            if r.returncode != 0:
                raise SystemExit(f"member {node}: reading the logs failed: {r.stderr.strip()[-500:]}")
            out[node] = json.loads(r.stdout)
        return out


class Upstream:
    """This machine's HTTP server for the members' fetches: every request is
    recorded; /hold/<id> is answered after `hold` seconds, anything else at
    once, with the last path segment as the body."""

    def __init__(self, host, port, hold):
        self.seen, self.lock, self.hold = [], threading.Lock(), hold
        outer = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                with outer.lock:
                    outer.seen.append({"t": time.time(), "from": self.client_address[0],
                                       "path": self.path,
                                       "key": self.headers.get("idempotency-key")})
                if self.path.startswith("/hold/"):
                    time.sleep(outer.hold)
                try:
                    self.send_response(200)
                    self.end_headers()
                    self.wfile.write(self.path.rsplit("/", 1)[-1].encode())
                except OSError:
                    pass

            def log_message(self, *_):
                pass

        server = http.server.ThreadingHTTPServer((host, port), Handler)
        server.daemon_threads = True
        threading.Thread(target=server.serve_forever, daemon=True).start()

    def requests(self, path):
        with self.lock:
            return [r for r in self.seen if r["path"] == path]


class Forwards:
    """Forwards from sender to receiver counters at `rate` a second."""

    def __init__(self, c, run, pairs, rate, workers=16):
        self.c, self.run, self.pairs, self.rate = c, run, pairs, rate
        self.pool = cf.ThreadPoolExecutor(workers)
        self.lock, self.stop_at = threading.Lock(), None
        self.acks, self.sent, self.received, self.unanswered = {}, {}, {}, []
        self.acked = {}
        self.futures, self.halt = [], threading.Event()
        self.thread = threading.Thread(target=self.load, daemon=True)

    def answer(self, i, sender, receiver):
        n = 0
        while True:
            key = f"{self.run}-f{i}"
            code, text, turn = request(self.c.gateways[(i + n) % len(self.c.gateways)], "POST",
                                       f"/counter/{sender}/forward", receiver.encode(), key=key)
            if code == 200:
                with self.lock:
                    self.acks.setdefault(sender, []).append(text.strip())
                    self.acked[key] = (turn, f"counter/{sender}", f"counter/{receiver}")
                return
            if self.stop_at and time.time() > self.stop_at + 120:
                with self.lock:
                    self.unanswered.append({"i": i, "sender": sender, "last": f"{code} {text[:200]}"})
                return
            n += 1
            time.sleep(0.2)

    def load(self):
        start, i = time.time(), 0
        while not self.halt.is_set():
            time.sleep(max(0.0, start + i / self.rate - time.time()))
            sender, receiver = self.pairs[i % len(self.pairs)]
            self.sent[sender] = self.sent.get(sender, 0) + 1
            self.received[receiver] = self.received.get(receiver, 0) + 1
            self.futures.append(self.pool.submit(self.answer, i, sender, receiver))
            i += 1

    def start(self):
        self.thread.start()

    def stop(self):
        self.stop_at = time.time()
        self.halt.set()
        self.thread.join()
        for f in self.futures:
            f.result()
        self.pool.shutdown()

    def check(self, wait=120.0):
        """What was lost or ran twice, once every forward has arrived."""
        failures = [{"unanswered": u} for u in self.unanswered[:10]]
        for sender, n in sorted(self.sent.items()):
            got = sorted(self.acks.get(sender, []), key=lambda t: int(t) if t.isdigit() else -1)
            if got != [str(v) for v in range(1, n + 1)]:
                failures.append({"actor": f"counter/{sender}", "forwards": n, "answers": got[:50]})
            elif self.c.counter(sender) != n:
                failures.append({"actor": f"counter/{sender}", "forwards": n,
                                 "counter": self.c.counter(sender)})
        deadline = time.time() + wait
        while True:
            late = {r: v for r in sorted(self.received)
                    if (v := self.c.counter(r)) != self.received[r]}
            if not late or time.time() > deadline:
                break
            time.sleep(2)
        failures += [{"actor": f"counter/{r}", "received": self.received[r], "counter": v}
                     for r, v in late.items()]
        if not failures:
            failures += [{"delivery": e} for e in self.deliveries()[:20]]
        return failures

    def deliveries(self):
        """Each acknowledged forward's send matched to one arrival, from the
        actors' histories on the leader of shard 0."""
        lead = self.c.leaders().get(0)
        if lead is None:
            return ["no leader of shard 0 to read the forwards' histories"]
        keys = sorted({k for pair in self.pairs for k in pair})
        try:
            return partition.delivery_errors(self.acked, partition.turns(self.c.ms[lead]["host"], keys))
        except (SystemExit, OSError, subprocess.TimeoutExpired, ValueError) as e:
            return [f"could not verify the deliveries: {e}"]

    def times(self, failures):
        """Per pair, the logical times of the sender's forwards and of the
        receiver's increments from it; and every actor's turns."""
        out, turns = [], {}
        for sender, receiver in self.pairs:
            turns[sender] = self.c.history(f"counter/{sender}")
            turns[receiver] = self.c.history(f"counter/{receiver}")
            sent = [t["logical_time_ms"] for t in turns[sender]
                    if t["input"]["summary"].endswith("/forward")]
            got = [t["logical_time_ms"] for t in turns[receiver]
                   if t["input"]["summary"] == f"increment from counter/{sender}"]
            expected = self.sent.get(sender, 0)
            if len(sent) != expected or len(got) != expected:
                failures.append({"from": f"counter/{sender}", "to": f"counter/{receiver}",
                                 "forwards": expected, "matched sends": len(sent),
                                 "matched receipts": len(got)})
                continue
            out.append((sender, receiver, sent, got))
        return out, turns


def pairs(c, run, count):
    """Sender and receiver keys, the receivers on other shards than their
    senders where the probes allow."""
    out = []
    for i in range(count):
        s = f"{run}s{i}"
        r = next(f"{run}r{i}x{j}" for j in range(32)
                 if c.shard(f"/counter/{run}r{i}x{j}") != c.shard(f"/counter/{s}") or j == 31)
        out.append((s, r))
    return out


def logs_agree(c, failures, report):
    wrong, compared = log_disagreements(c.logs())
    report["log_entries_compared"] = compared
    failures += [{"log": w} for w in wrong[:20]]


def check_distribution(c, a, failures, report):
    for node, s in c.statuses().items():
        if s is None:
            failures.append(f"member {node} gave no status")
            continue
        if sorted(m["member_id"] for m in s["members"]) != sorted(c.ms):
            failures.append(f"member {node} sees members {[m['member_id'] for m in s['members']]}")
        for g in s["shards"]:
            if g["leader_member_id"] is None or len(g["local"]["voters"]) != 3:
                failures.append(f"member {node}: shard {g['shard_id']} has leader "
                                f"{g['leader_member_id']}, voters {g['local']['voters']}")
    leaders = c.leaders()
    by_member = {n: sorted(s for s, l in leaders.items() if l == n) for n in sorted(c.ms)}
    failures += [f"member {n} leads no shard" for n, s in by_member.items() if not s]
    run = f"d{int(time.time()) % 1000000}"
    shards = {}
    for i in range(a.actors):
        shards.setdefault(c.shard(f"/counter/{run}a{i}"), []).append(i)
    on = {n: sum(len(v) for s, v in shards.items() if leaders.get(s) == n) for n in sorted(c.ms)}
    failures += [f"no counter of {a.actors} landed on a shard that member {n} leads"
                 for n, k in on.items() if not k]
    report["distribution"] = {"shards": len(leaders), "led_by_member": by_member,
                              "actors": a.actors, "shards_with_actors": len(shards),
                              "actors_by_member": on}


def check_failover(c, a, up, failures, report):
    run = f"f{int(time.time()) % 1000000}"
    load = Forwards(c, run, pairs(c, run, a.pairs), a.rate)
    load.start()
    rounds, held = [], []
    with cf.ThreadPoolExecutor(2 * a.held) as pool:
        try:
            for k in range(2):
                time.sleep(a.before)
                leaders = c.leaders()
                victim = (next(n for n in sorted(c.ms) if n != leaders[0] and n in leaders.values())
                          if k == 0 else leaders[0])
                shards = {s for s, n in leaders.items() if n == victim}
                keys = c.placed(f"{run}h{k}x", shards, a.held)
                ids = [f"{run}-{k}-{i}" for i in range(a.held)]
                futures = [pool.submit(c.send, "POST", f"/counter/{key}/fetch",
                                       f"GET http://{a.serve_host}/hold/{hid}".encode(),
                                       f"{run}-h{k}-{i}",
                                       time.time() + 300, i, (victim,))
                           for i, (key, hid) in enumerate(zip(keys, ids))]
                deadline = time.time() + 60
                while not all(up.requests(f"/hold/{h}") for h in ids):
                    if time.time() > deadline:
                        raise SystemExit(f"the held fetches {ids} did not all arrive")
                    time.sleep(0.1)
                killed = time.time()
                with cluster_member.stopped(c.ms[victim]["host"]):
                    print(f"member {victim}, which led shards {sorted(shards)}, killed with "
                          f"{a.held} turns waiting for their fetches", flush=True)
                    time.sleep(a.down)
                wrong = c.settle(a.wait)
                failures += [{"cluster": w} for w in wrong[:10]]
                held += [(key, hid, f, killed) for key, hid, f in zip(keys, ids, futures)]
                rounds.append({"killed": victim, "led": sorted(shards), "held": keys,
                               "down_s": round(time.time() - killed, 1), "settled": not wrong})
        finally:
            load.stop()
    failures += load.check()
    resumed = []
    for key, hid, f, killed in held:
        code, text, turn = f.result()
        reqs = up.requests(f"/hold/{hid}")
        before = [r for r in reqs if r["t"] < killed]
        after = [r for r in reqs if r["t"] >= killed]
        fetches = [t for t in c.history(f"counter/{key}")
                   if t["input"]["summary"].endswith("/fetch")]
        if code != 200 or text != f"200 {hid}":
            failures.append({"held": key, "answer": f"{code} {text}"})
        if not before or not after or {r["from"] for r in after} == {before[0]["from"]}:
            failures.append({"held": key, "not re-run by another member after the kill": reqs})
        if len({r["key"] for r in reqs}) != 1:
            failures.append({"held": key, "idempotency keys": sorted({str(r["key"]) for r in reqs})})
        if len(fetches) != 1 or (turn and fetches[0]["turn_id"] != turn):
            failures.append({"held": key, "fetch turns": [t["turn_id"] for t in fetches],
                             "answered by": turn})
        resumed.append({"actor": key, "turn": turn, "first_from": before[0]["from"] if before else None,
                        "again_from": sorted({r["from"] for r in after})})
    logs_agree(c, failures, report)
    report["failover"] = {"rounds": rounds, "forwards": sum(load.sent.values()),
                          "held_fetches": resumed}


def code_of(c, kind):
    entries = [e for e in c.cli("deployments list")["deployments"]
               if any(k["kind"] == kind for k in e["kinds"])]
    if not entries:
        return None
    newest = max(entries, key=lambda e: e["epoch"])
    return next(k["code_hash"] for k in newest["kinds"] if k["kind"] == kind)


def check_epoch(c, a, failures, report):
    for m in c.ms.values():
        for name in ["counter", "counter-step2", "notes", "notes-tally"]:
            put(m["host"], f"/root/cluster-m16-{name}.wasm", (GUESTS / f"{name}.wasm").read_bytes())
    if code_of(c, "notes") is None:
        c.cli(f"deploy /root/cluster-m16-notes.wasm {REASON}")
    run = f"e{int(time.time()) % 1000000}"
    sets = [["counter-step2", "notes-tally"], ["counter", "notes"]]
    switches = []
    for k in range(2):
        counters = [f"{run}c{k}x{i}" for i in range(a.actors)]
        notes = [f"{run}n{k}x{i}" for i in range(a.actors)]
        shards = {"counter": len({c.shard(f"/counter/{key}") for key in counters}),
                  "notes": len({c.shard(f"/notes/{key}") for key in notes})}
        old = {"counter": code_of(c, "counter"), "notes": code_of(c, "notes")}
        files = " ".join(f"/root/cluster-m16-{n}.wasm" for n in sets[0])
        proposal = c.cli(f"propose {files} {REASON}", check=False)
        if proposal.get("error", {}).get("code") == "NOTHING_TO_PROPOSE":
            sets.reverse()
            files = " ".join(f"/root/cluster-m16-{n}.wasm" for n in sets[0])
            proposal = c.cli(f"propose {files} {REASON}", check=False)
        started = re.search(r"proposal (p-[0-9a-f]+) started, but following it failed",
                            proposal.get("error", {}).get("message", ""))
        if started:
            print(f"following {started[1]} again: {proposal['error']}", flush=True)
            proposal = {"proposal": c.cli(f"proposal wait {started[1]}", check=False)}
        info = proposal.get("proposal", {})
        if "error" in proposal or sorted(k["kind"] for k in info.get("kinds", [])) != ["counter", "notes"]:
            raise SystemExit(f"the proposal of {sets[0]} does not change both kinds: {proposal}")
        stop, lock, answers = threading.Event(), threading.Lock(), []

        def load(i):
            while not stop.is_set():
                kind, key = ("counter", counters[i % a.actors]) if i % 2 else ("notes", notes[i % a.actors])
                path = f"/counter/{key}/increment" if kind == "counter" else f"/notes/{key}"
                code, text, _ = c.send("POST", path, b"m16", f"{run}-{k}-{i}", time.time() + 120, i)
                with lock:
                    answers.append(code)
                i += a.workers
                time.sleep(a.workers / a.rate)

        with cf.ThreadPoolExecutor(a.workers) as pool:
            futures = [pool.submit(load, i) for i in range(a.workers)]
            try:
                time.sleep(a.before)
                promoted = c.cli(f"promote {info['id']} {REASON}")["deployment"]
                time.sleep(a.before)
            finally:
                stop.set()
            for f in futures:
                f.result()
        new = {k["kind"]: k["code_hash"] for k in promoted["kinds"]}
        epochs = {n: s and s.get("configuration_epoch") for n, s in c.statuses().items()}
        failures += [f"member {n} reports configuration epoch {e}, not {promoted['epoch']}"
                     for n, e in epochs.items() if e is None or e < promoted["epoch"]]
        failures += [f"{sum(1 for x in answers if x != 200)} of {len(answers)} requests "
                     "were not answered"] if any(x != 200 for x in answers) else []
        if sorted(new) != ["counter", "notes"]:
            failures.append(f"the promote switched {sorted(new)}")
            continue
        turns = [dict(t, kind=kind) for kind, keys in (("counter", counters), ("notes", notes))
                 for key in keys for t in c.history(f"{kind}/{key}")]
        gap, strays = epoch_gap(turns, old, new)
        sides = {side: {kind: len({shard_of(t["turn_id"]) for t in turns
                                   if t["kind"] == kind and t["code_hash"] == code[kind]})
                        for kind in ("counter", "notes")}
                 for side, code in (("old", old), ("new", new))}
        if strays:
            failures.append({"turns of other code": strays[:10]})
        if gap is None or min(n for side in sides.values() for n in side.values()) < 2:
            failures.append(f"the load did not run on both codes of both kinds on two shards: {sides}")
        elif gap < -a.skew_ms:
            failures.append(f"a turn of the old code began {-gap} ms after one of the new")
        switches.append({"epoch": promoted["epoch"], "lsn": promoted["lsn"], "code": sets[0],
                         "shards": shards, "gap_ms": gap, "shards_by_code": sides,
                         "requests": len(answers)})
        sets.reverse()
    report["epoch"] = {"switches": switches}


def check_rate(c, a, up, failures, report):
    run = f"r{int(time.time()) % 1000000}"
    leaders = c.leaders()
    keys = [k for n in sorted(c.ms)
            for k in c.placed(f"{run}n{n}x", {s for s, l in leaders.items() if l == n}, a.per_member)]
    host = f"http:{a.serve_host}"
    grant = c.cli(f"grant counter {host} --rate 2/s {REASON}")["grant"]
    deadline = time.time() + 60
    while any(s is None or (s.get("configuration_epoch") or 0) < grant["epoch"]
              for s in c.statuses().values()):
        if time.time() > deadline:
            failures.append(f"the members did not all reach epoch {grant['epoch']}")
            break
        time.sleep(1)
    try:
        with cf.ThreadPoolExecutor(a.calls) as pool:
            futures = [pool.submit(c.send, "POST", f"/counter/{keys[i % len(keys)]}/fetch",
                                   f"GET http://{a.serve_host}/rate/{run}-{i}".encode(), f"{run}-{i}",
                                   time.time() + 600, i) for i in range(a.calls)]
            answers = [f.result() for f in futures]
    finally:
        c.cli(f"grant counter {host} {REASON}")
    arrivals = [r for r in up.seen if r["path"].startswith(f"/rate/{run}-")]
    times = [r["t"] for r in arrivals]
    failures += [f"fetch {i}: {code} {text}" for i, (code, text, _) in enumerate(answers)
                 if code != 200 or not text.startswith("200 ")][:10]
    sources = sorted({r["from"] for r in arrivals})
    if len(sources) < len(c.ms):
        failures.append(f"the fetches came from {sources}, not from all {len(c.ms)} members")
    peak = window_peak(times, 1.0 - a.jitter)
    if peak > 2:
        failures.append(f"{peak} fetches arrived within {1.0 - a.jitter:.2f} s")
    span = max(times) - min(times) if len(times) > 1 else 0
    report["rate"] = {"actors": keys, "calls": a.calls, "arrived": len(times), "from": sources,
                      "most_in_1s": window_peak(times, 1.0),
                      f"most_in_{1.0 - a.jitter:.2f}s": peak,
                      "per_second": round((len(times) - 1) / span, 2) if span else None}


def offset(host):
    """The member's clock less this machine's, s."""
    t0 = time.time()
    there = float(ssh(host, "date +%s.%N").stdout)
    return there - (t0 + time.time()) / 2


def set_clock(host, ahead):
    """Sets the member's clock `ahead` s from this machine's."""
    ssh(host, "systemctl stop systemd-timesyncd chrony chronyd ntp ntpsec 2>/dev/null; "
              f"date -s @{time.time() + ahead:.3f} >/dev/null")


def drain(c, node, on, end=False):
    """`kronik node drain`, run on the member `on`, which must stay up."""
    r = ssh(c.ms[on]["host"], f"kronik node drain {node} {REASON}{' --end' if end else ''}",
            check=False, timeout=300)
    if r.returncode != 0:
        raise SystemExit(f"node drain {node}{' --end' if end else ''}: {r.stdout} {r.stderr}")


def lead_all(c, node, wait):
    deadline = time.time() + wait
    while time.time() < deadline:
        if set(c.leaders().values()) == {node}:
            return True
        time.sleep(1)
    return False


def check_clock(c, a, failures, report):
    run = f"c{int(time.time()) % 1000000}"
    leaders = c.leaders()
    victim = next(n for n in sorted(c.ms) if n != leaders[0])
    others = [n for n in sorted(c.ms) if n != victim]
    host = c.ms[victim]["host"]
    load = Forwards(c, run, pairs(c, run, a.pairs), a.rate)
    phases = []
    load.start()
    try:
        time.sleep(a.before)
        for ahead in (-30, 30):
            set_clock(host, ahead)
            if ahead < 0:
                for n in others:
                    drain(c, n, victim)
            else:
                for n in others:
                    drain(c, n, victim, end=True)
                drain(c, victim, others[0])
            leads = (lead_all(c, victim, a.wait) if ahead < 0
                     else not set(c.leaders().values()) & {victim})
            at = offset(host)
            time.sleep(a.hold_for)
            phases.append({"clock_ahead_s": ahead, "offset_s": [round(at, 2), round(offset(host), 2)],
                           "leaders": sorted(set(c.leaders().values())), "moved": leads})
            print(f"member {victim}'s clock {ahead:+d} s: {phases[-1]}", flush=True)
            if not leads:
                failures.append(f"the leadership did not move as planned with member {victim} "
                                f"{ahead:+d} s: {c.leaders()}")
            if any(abs(o - ahead) > 2 for o in phases[-1]["offset_s"]):
                failures.append(f"member {victim}'s clock was off by {phases[-1]['offset_s']} s, "
                                f"not {ahead} s")
    finally:
        try:
            for n in others:
                drain(c, n, victim, end=True)
            drain(c, victim, others[0], end=True)
        finally:
            set_clock(host, 0)
            ssh(host, "systemctl start systemd-timesyncd 2>/dev/null; true", check=False)
            load.stop()
    failures += load.check()
    failures += [{"cluster": w} for w in c.settle(a.wait)[:10]]
    times, turns = load.times(failures)
    back = [b for actor in turns.values() for b in backwards(actor)]
    failures += [{"logical time went back": b} for b in back[:10]]
    for sender, receiver, sent, got in times:
        if e := early(sent, got):
            failures.append({"received before sent": f"counter/{receiver} from counter/{sender}",
                             "ms": e[:5]})
    logs_agree(c, failures, report)
    report["clock"] = {"member": victim, "phases": phases, "forwards": sum(load.sent.values()),
                       "turns": sum(len(t) for t in turns.values()), "backwards": len(back)}


def check_disk(c, a, failures, report):
    node = next(n for n, m in c.ms.items() if m["host"] == a.disk_host)
    host = a.disk_host
    linear = ssh(host, f"dmsetup table {a.dm}").stdout.split()
    if len(linear) != 5 or linear[2] != "linear":
        raise SystemExit(f"{a.dm} on {host} has no linear table: {linear}")
    size, dev, start = linear[1], linear[3], linear[4]
    mount = ssh(host, f"findmnt -n -o FSTYPE,OPTIONS {DATA}").stdout.split()
    if not mount:
        raise SystemExit(f"{DATA} on {host} is no mount")
    run = f"k{int(time.time()) % 1000000}"
    load = Forwards(c, run, pairs(c, run, a.pairs), a.rate)
    leaders = c.leaders()
    def table(t):
        return (f"dmsetup suspend --nolockfs {a.dm} && dmsetup load {a.dm} --table '{t}' && "
                f"dmsetup resume {a.dm}")

    load.start()
    try:
        time.sleep(a.before)
        failed_at = time.time()
        ssh(host, table(f"0 {size} flakey {dev} {start} 0 3600 1 error_writes"))
        print(f"member {node}, which led shards "
              f"{sorted(s for s, n in leaders.items() if n == node)}: writes fail", flush=True)
        time.sleep(a.fail_for)
        state = ssh(host, "systemctl is-active kronik", check=False).stdout.strip()
        ssh(host, table(f"0 {size} linear {dev} {start}"))
        repair = ssh(host, f"systemctl stop kronik; umount {DATA} && "
                           f"{{ fsck -y /dev/mapper/{a.dm}; mount -t {mount[0]} /dev/mapper/{a.dm} {DATA}; }}; "
                           "systemctl reset-failed kronik; systemctl start kronik", check=False, timeout=600)
        wrong = c.settle(a.wait)
        report["disk"] = {"member": node, "device": a.dm, "failed_s": round(time.time() - failed_at, 1),
                          "service_while_failing": state, "repair": (repair.stdout + repair.stderr)[-600:],
                          "caught_up": not wrong}
        failures += [{"cluster": w} for w in wrong[:10]]
        time.sleep(a.before)
    finally:
        load.stop()
    failures += load.check()
    logs_agree(c, failures, report)
    report["disk"]["forwards"] = sum(load.sent.values())


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--hosts", nargs="+", required=True, help="the members: SSH targets, or docker:CONTAINER")
    ap.add_argument("--serve-host", required=True, help="this machine's address as the members reach it")
    ap.add_argument("--checks", nargs="+", choices=CHECKS, default=DEFAULT)
    ap.add_argument("--actors", type=int, default=48, help="actors of a kind for distribution and epoch")
    ap.add_argument("--pairs", type=int, default=24, help="forwarding pairs")
    ap.add_argument("--rate", type=float, default=20.0, help="requests per second")
    ap.add_argument("--workers", type=int, default=8, help="the epoch check's clients")
    ap.add_argument("--before", type=float, default=10.0, help="load before and after a fault, s")
    ap.add_argument("--held", type=int, default=3, help="fetches in progress at a kill")
    ap.add_argument("--hold", type=float, default=15.0, help="how long a held fetch waits, s")
    ap.add_argument("--down", type=float, default=20.0, help="how long a killed member stays down, s")
    ap.add_argument("--wait", type=float, default=180.0, help="for the cluster to settle, s")
    ap.add_argument("--skew-ms", type=int, default=50, help="the members' clocks agree within this")
    ap.add_argument("--calls", type=int, default=30, help="the rate check's fetches")
    ap.add_argument("--per-member", type=int, default=2, help="the rate check's actors per member")
    ap.add_argument("--jitter", type=float, default=0.05, help="network jitter the rate allows, s")
    ap.add_argument("--hold-for", type=float, default=45.0, help="each clock phase, s")
    ap.add_argument("--disk-host", help="disk: the member whose disk fails, as in --hosts")
    ap.add_argument("--dm", help="disk: the device-mapper device under its /var/lib/kronik")
    ap.add_argument("--fail-for", type=float, default=30.0, help="disk: how long writes fail, s")
    a = ap.parse_args()
    if "disk" in a.checks and not (a.disk_host in a.hosts and a.dm):
        ap.error("disk needs --disk-host, one of --hosts, and --dm")

    c = Cluster(a.hosts)
    if len(c.ms) != 3:
        raise SystemExit(f"{len(c.ms)} members: the checks need three")
    up = Upstream(a.serve_host, 80, a.hold) if {"failover", "rate"} & set(a.checks) else None
    results = {}
    for name in [n for n in CHECKS if n in a.checks]:
        failures, report = [], {}
        print(f"{name} ...", flush=True)
        start = time.time()
        try:
            wrong = c.settle(a.wait)
            if wrong:
                raise SystemExit(f"the cluster is not settled: {wrong[:5]}")
            {"distribution": lambda: check_distribution(c, a, failures, report),
             "failover": lambda: check_failover(c, a, up, failures, report),
             "epoch": lambda: check_epoch(c, a, failures, report),
             "rate": lambda: check_rate(c, a, up, failures, report),
             "clock": lambda: check_clock(c, a, failures, report),
             "disk": lambda: check_disk(c, a, failures, report)}[name]()
        except (SystemExit, subprocess.TimeoutExpired, ValueError, KeyError) as e:
            failures.append({"error": f"{type(e).__name__}: {e}"})
        results[name] = {"passed": not failures, "took_s": round(time.time() - start),
                         **report, "failures": failures[:20]}
        print(json.dumps({name: results[name]}, indent=1), flush=True)
    print(json.dumps({"passed": [n for n, r in results.items() if r["passed"]],
                      "failed": [n for n, r in results.items() if not r["passed"]]}))
    sys.exit(0 if all(r["passed"] for r in results.values()) else 1)


if __name__ == "__main__":
    main()
