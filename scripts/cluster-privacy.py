#!/usr/bin/env python3
"""The cluster's privacy test (M16, #1070, ADR 0181): actors of every shard
keep subjects' values sealed, and an erasure destroys a subject's on every
member, also on one that is away and when members fail in the middle.

Usage: python3 scripts/cluster-privacy.py --hosts SSH_TARGET... [options]

Needs a running cluster of three members and several shards, each member
reachable as `ssh SSH_TARGET` (root: the member's service, `kronik`, is killed
and started again; with python3) with its data in /var/lib/kronik and the CLI
on its PATH, and the counter test guest (tests/guests/counter.wasm, kind
`counter`) deployed. On every member `[privacy] subject_from =
"header:x-subject"`, and this machine among `[gateway] trusted_proxies`; a
short `snapshot_interval` in `[retention]` ("15s") and `segment_max_age_s` in
`[log]` let the erasures meet snapshots. This machine must reach every
member's gateway at the address the member advertises.

Privacy mode is turned on. `--actors` actors, which spread over the shards,
get a value of one of several subjects, and send others to actors of other
shards. Then

1. the first subject is erased while a member, not the leader of shard 0, is
   stopped, and the member is started again; and
2. `--rounds` times over, a subject is erased while the leader of shard 0 is
   killed with `kill -9`, and another while one of the other members is; the
   erasure is made again on the new leader, and the member started again.
   A kill counts as an interruption only when the erasure command had
   started on the leader and had not answered when the kill was sent, the
   kill succeeded, the member's daemon process is gone, and the command had
   not succeeded by then (on the leader it fails as its daemon dies).
   Otherwise the subject is erased all the same and a new one is tried,
   after a shorter wait, up to `--attempts` times.

The test fails when

- no snapshot contains a row of the first subject within `--wait` before
  the first erasure;
- a value is in a file of a member's data directory;
- `--wait` after an erasure, a member has a row of the subject in a state or a
  snapshot, or a key of it in its keystore, or `kronik privacy status` still
  counts a pending erasure;
- a value of a subject that is never erased is not what was written, at any
  time;
- a value that an erased subject gets since is not kept; or
- a round's erasure was never interrupted, or no erasure was interrupted by
  the death of the leader of shard 0 or by that of another member.

Stopped members are started again at the end, also when the test fails.
"""

import argparse
import http.client
import json
import random
import secrets
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor

import cluster_member

DATA = "/var/lib/kronik"
GONE_WITHIN_TENTHS_OF_S = 100

# The rows and keys of a subject in a member's databases: its keystore, and
# the state and the snapshots of each shard.
FIND = """
import glob, json, os, sqlite3, sys
from contextlib import closing

data, subject = sys.argv[1:3]
found = []
def count(path, sql, *args):
    try:
        with closing(sqlite3.connect("file:" + path + "?mode=ro", uri=True, timeout=10)) as db:
            n = db.execute(sql, args).fetchone()[0]
    except sqlite3.OperationalError as e:
        n = str(e) if os.path.exists(path) else 0
    if n != 0:
        found.append([path, n])

bases = [data] + glob.glob(data + "/shards/*")
rows = "SELECT count(*) FROM kv WHERE subject = ?"
for base in bases:
    for path in glob.iglob(base + "/snapshots/*/*/state.db"):
        count(path, rows, subject)
if len(sys.argv) > 3:
    for base in bases:
        for path in glob.iglob(base + "/branches/*/state.db"):
            count(path, rows, subject)
    count(data + "/keys/keystore.db",
          "SELECT count(*) FROM subject_keys WHERE subject = ? AND version <= ?", subject, int(sys.argv[3]))
print(json.dumps(found))
"""


def ssh(host, cmd, check=True, stdin=None):
    r = subprocess.run(cluster_member.argv(host, cmd), input=stdin,
                       capture_output=True, text=True, timeout=180)
    if check and r.returncode != 0:
        raise SystemExit(f"ssh {host} {cmd!r} failed: {r.stdout.strip()} {r.stderr.strip()}")
    return r.stdout


def status(host):
    try:
        return json.loads(ssh(host, "kronik cluster status", check=False))
    except ValueError:
        return None


def leader(host):
    s = status(host)
    return s and s["metadata"]["leader_member_id"]


class Test:
    def __init__(self, a):
        self.wait, self.failures, self.ms, self.values = a.wait, [], {}, []
        for h in a.hosts:
            m = json.loads(ssh(h, f"cat {DATA}/cluster/member.json"))
            self.ms[m["node"]] = {"host": h, "gateway": m["gateway"]}
        self.run = f"p{int(time.time()) % 1000000}"
        self.why = "--reason 'cluster privacy test'"
        self.keys = [f"{self.run}-{i:03}" for i in range(a.actors)]
        # What each actor was last given: {key: (subject, value)}.
        self.have = {}
        self.lead = None
        self.find_leader(sorted(self.ms))

    def find_leader(self, live):
        deadline = time.time() + self.wait
        while time.time() < deadline:
            for n in live:
                lead = leader(self.ms[n]["host"])
                if lead in live and status(self.ms[lead]["host"]):
                    self.lead = lead
                    return
            time.sleep(0.5)
        raise SystemExit(f"shard 0 has no leader among {live} after {self.wait}s")

    def cli(self, cmd, check=True):
        """On the leader of shard 0, as JSON; tried again while a shard has
        no leader."""
        deadline = time.time() + self.wait
        while True:
            r = subprocess.run(cluster_member.argv(self.ms[self.lead]["host"], cmd),
                               capture_output=True, text=True, timeout=180)
            if r.returncode == 0:
                return json.loads(r.stdout)
            if not check or time.time() > deadline:
                if check:
                    raise SystemExit(f"{cmd!r} failed: {r.stdout.strip()} {r.stderr.strip()}")
                return None
            time.sleep(1)
            self.find_leader([n for n in sorted(self.ms) if status(self.ms[n]["host"])])

    def post(self, key, op, subject, body):
        """Through the leader of shard 0, whose peer this machine is."""
        deadline = time.time() + self.wait
        idem = secrets.token_hex(8)
        while True:
            try:
                c = http.client.HTTPConnection(self.ms[self.lead]["gateway"], timeout=30)
                c.request("POST", f"/counter/{key}/{op}", body=body,
                          headers={"x-subject": subject, "idempotency-key": idem})
                r = c.getresponse()
                got = (r.status, r.read().decode("utf-8", "replace"))
                c.close()
            except (OSError, http.client.HTTPException) as e:
                got = (None, f"{type(e).__name__}: {e}")
            if got[0] not in (None, 502, 503, 504) or time.time() > deadline:
                return got
            time.sleep(0.5)

    def note(self, subject, keys):
        def one(key):
            value = secrets.token_hex(24)
            got = self.post(key, "note", subject, value)
            return key, value, got
        with ThreadPoolExecutor(16) as pool:
            for key, value, got in pool.map(one, keys):
                self.values.append(value)
                self.have[key] = (subject, value)
                if got[0] != 200:
                    self.failures.append({"note": key, "got": got[0], "answer": got[1][:200]})

    def check(self, what, gone=()):
        """Every actor's value is there, but the erased subjects'."""
        bad = 0
        for key, (subject, value) in self.have.items():
            seen = self.cli(f"kronik actors inspect counter/{key} --json")
            got = [s.get("text") for s in seen["state"] if s["key"] == "last"]
            if got != ([] if subject in gone else [value]):
                bad += 1
                self.failures.append({what: key, "subject": subject, "got": str(got)[:100]})
        print(f"{what}: {len(self.have) - bad} of {len(self.have)} actors as expected", flush=True)

    def find(self, n, subject, version=""):
        """Snapshot rows only before erasure; with a key version, live rows and keys too."""
        return json.loads(ssh(self.ms[n]["host"], f"python3 - {DATA} {subject} {version}", stdin=FIND))

    def wait_for_snapshot(self, subject):
        deadline = time.time() + self.wait
        while True:
            for n in self.ms:
                for path, rows in self.find(n, subject):
                    if isinstance(rows, int) and rows > 0:
                        print(f"member {n}: {path} has {rows} rows of {subject}", flush=True)
                        return
            if time.time() >= deadline:
                raise SystemExit(f"no snapshot contains {subject} after {self.wait}s")
            time.sleep(1)

    def erased(self, subject, version, live):
        """No member has a row or a key of `subject` any more."""
        deadline = time.time() + self.wait
        while True:
            left = {}
            pending = self.cli("kronik privacy status --json")["pending_erasures"]
            if pending:
                left["pending erasures"] = pending
            for n in live:
                found = self.find(n, subject, version)
                if found:
                    left[f"member {n}"] = found[:5]
            if not left:
                print(f"{subject} is erased on members {live}", flush=True)
                return
            if time.time() > deadline:
                self.failures.append({"left of": subject, "where": left})
                return
            time.sleep(1)

    def leaks(self, values, what):
        """The patterns go over stdin, so they are in no command line."""
        for n in sorted(self.ms):
            found = ssh(self.ms[n]["host"], f"grep -rlaF -f - {DATA} || true", stdin="\n".join(values))
            if found.strip():
                self.failures.append({what: n, "files": found.split()[:5]})

    def daemon(self, n):
        """The main PID of the member's service, or None when it has none."""
        pid = ssh(self.ms[n]["host"], "systemctl show -p MainPID --value kronik", check=False).strip()
        return pid if pid.isdigit() and pid != "0" else None

    def interrupted(self, subject, victim, delay):
        """Erases `subject` on the leader and kills `victim` once the command
        has run there for `delay` s, at least 20 ms: "interrupted" when the
        victim's daemon died while the erasure had no answer, else why not.
        The kill's session is open before the erasure starts, so the kill
        costs one message, not a new SSH connection, which can outlast an
        erasure."""
        before = self.daemon(victim)
        if before is None:
            return "the member had no daemon"
        kill = subprocess.Popen(
            cluster_member.argv(self.ms[victim]["host"],
                                "echo ready && read go && systemctl kill -s KILL --kill-whom=main kronik || exit 3; "
                                f"for i in $(seq {GONE_WITHIN_TENTHS_OF_S}); do "
                                f"test -e /proc/{before} || exit 0; sleep 0.1; done; exit 4"),
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        try:
            if kill.stdout.readline().strip() != "ready":
                return "the kill's session did not open"
            erase = subprocess.Popen(
                cluster_member.argv(self.ms[self.lead]["host"],
                                    f"echo started && exec kronik privacy erase {subject} {self.why} --json"),
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            try:
                if erase.stdout.readline().strip() != "started":
                    return "the erasure did not start"
                time.sleep(max(delay, 0.02))
                if erase.poll() is not None:
                    return "the erasure answered before the kill"
                kill.stdin.write("go\n")
                kill.stdin.flush()
                killed = kill.wait(timeout=60)
                if killed == 3:
                    return "the kill failed"
                if killed != 0:
                    return "the daemon's process did not go"
                if erase.poll() == 0:
                    return "the erasure succeeded while the daemon died"
                return "interrupted"
            finally:
                erase.communicate(timeout=180)
        finally:
            kill.communicate(timeout=60)

    def start(self, n):
        ssh(self.ms[n]["host"], "systemctl start kronik", check=False)

    def caught_up(self):
        """Every shard has a leader, which has no member behind."""
        deadline = time.time() + self.wait
        while time.time() < deadline:
            all_ = [status(m["host"]) for m in self.ms.values()]
            if all(all_):
                led = [s["under_replicated"] for m in all_ for s in m["shards"]
                       if s["under_replicated"] is not None]
                if len(led) == len(all_[0]["shards"]) and not any(led):
                    self.find_leader(sorted(self.ms))
                    return
            time.sleep(1)
        raise SystemExit(f"a member is behind after {self.wait}s")


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--hosts", nargs="+", required=True, help="the members: SSH targets, or docker:CONTAINER")
    ap.add_argument("--actors", type=int, default=48, help="counter actors")
    ap.add_argument("--rounds", type=int, default=2, help="erasures with a member killed")
    ap.add_argument("--attempts", type=int, default=6, help="tries to interrupt each such erasure")
    ap.add_argument("--wait", type=float, default=120.0, help="for a new leader and each answer, s")
    a = ap.parse_args()
    t = Test(a)
    print(f"run {t.run}: member {t.lead} leads shard 0", flush=True)
    print(t.cli(f"kronik privacy mode on {t.why} --json"), flush=True)

    first, kept = f"user:{t.run}-a", f"user:{t.run}-kept"
    third = len(t.keys) // 3
    t.note(first, t.keys[:third])
    t.note(kept, t.keys[third:2 * third])
    for key in t.keys[:8]:
        t.post(key, "fanout", first, "4")
    t.check("sealed and read back")
    t.wait_for_snapshot(first)
    t.leaks(t.values, "a value in a file of member")

    away = next(n for n in sorted(t.ms) if n != t.lead)
    try:
        print(f"member {away} is away", flush=True)
        ssh(t.ms[away]["host"], "systemctl stop kronik")
        live = [n for n in sorted(t.ms) if n != away]
        t.find_leader(live)
        done = t.cli(f"kronik privacy erase {first} {t.why} --json")
        print(done, flush=True)
        t.check("after the first erasure", gone=[first])
        t.erased(first, done["key_version"], live)
    finally:
        t.start(away)
    t.caught_up()
    t.erased(first, done["key_version"], sorted(t.ms))
    for key in [k for k, (s, _) in t.have.items() if s == first]:
        del t.have[key]
    t.note(first, t.keys[:4])
    t.check("a value of the erased subject since")

    interruptions = {"leader of shard 0": 0, "another member": 0}
    for i in range(2 * a.rounds):
        role = "leader of shard 0" if i % 2 == 0 else "another member"
        for attempt in range(a.attempts):
            subject = f"user:{t.run}-{i}-{attempt}"
            keys = t.keys[2 * third:]
            t.note(subject, keys)
            victim = t.lead if i % 2 == 0 else next(n for n in sorted(t.ms) if n != t.lead)
            try:
                outcome = t.interrupted(subject, victim, random.uniform(0.05, 0.6) / 2 ** attempt)
                hit = outcome == "interrupted"
                print(f"erasure {i}, attempt {attempt}, member {victim} ({role}): {outcome}", flush=True)
                time.sleep(3)
                t.find_leader([n for n in sorted(t.ms) if status(t.ms[n]["host"])])
                again = t.cli(f"kronik privacy erase {subject} {t.why} --json")
            finally:
                t.start(victim)
            t.caught_up()
            t.check(f"after erasure {i}", gone=[subject])
            t.erased(subject, again["key_version"], sorted(t.ms))
            for key in keys:
                del t.have[key]
            if hit:
                interruptions[role] += 1
                break
        else:
            t.failures.append({"erasure": i, "never interrupted by killing": role,
                               "attempts": a.attempts})
    t.failures += [{"no erasure interrupted by killing": role}
                   for role, n in interruptions.items() if not n]

    t.check("at the end")
    t.leaks(t.values, "a value in a file of member, at the end")
    print(json.dumps({"run": t.run, "actors": len(t.keys), "interruptions": interruptions,
                      "failures": t.failures[:20], "failed": len(t.failures)}, indent=1))
    sys.exit(1 if t.failures else 0)


if __name__ == "__main__":
    main()
