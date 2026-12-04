#!/usr/bin/env python3
"""The cluster's retention test (M16, #1072, ADR 0179): a member that was away
past retention catches up on every shard, and carries them when another
member fails.

Usage: python3 scripts/cluster-retention.py --hosts SSH_TARGET... [options]

Needs a running cluster of three members, each reachable as `ssh SSH_TARGET`
(root: the members' service, `kronik`, is killed and started again) with its
data in /var/lib/kronik and the CLI on its PATH, the counter test guest
(tests/guests/counter.wasm, kind `counter`) deployed, and a short history on
every member, for instance `history = "1m"` and `snapshot_interval = "10s"` in
`[retention]`, `segment_max_age_s = 5` in `[log]` and `refresh = "15s"` in
`[secrets]`. This machine must reach every member's gateway at the address the
member advertises.

A secret is set, and `counter` may reveal it. `--actors` counters, which spread
over the shards, are incremented all along.
A member that does not lead shard 0 is killed and kept stopped until every
shard's log on both other members, its leader and its follower, starts after
what the stopped member has. It is started again, and, once it has caught up,
each other member in turn is killed and kept stopped for a while. The test
fails when

- a shard's log on one of them is not trimmed, or no snapshot is there,
  within `--wait`;
- the member that was away does not take a snapshot of every shard;
- no member leads shard 0 within `--wait` of a failure, or the one that does
  cannot show the secret's history (its inventory is not certified, ADR 0164);
  or
- a counter is not what its answered increments make it.

A stopped member is started again at the end, also when the test fails.
"""

import argparse
import http.client
import json
import subprocess
import sys
import time

import cluster_member
from concurrent.futures import ThreadPoolExecutor

DATA = "/var/lib/kronik"


def ssh(host, cmd, check=True, stdin=None):
    r = subprocess.run(cluster_member.argv(host, cmd), input=stdin,
                       capture_output=True, text=True, timeout=180)
    if check and r.returncode != 0:
        raise SystemExit(f"ssh {host} {cmd!r} failed: {r.stdout.strip()} {r.stderr.strip()}")
    return r.stdout


def leader(host):
    try:
        return json.loads(ssh(host, "kronik cluster status", check=False))["metadata"]["leader_member_id"]
    except (ValueError, KeyError, TypeError):
        return None


def request(gateway, method, path, key=None):
    try:
        c = http.client.HTTPConnection(gateway, timeout=30)
        c.request(method, path, headers={"Idempotency-Key": key} if key else {})
        r = c.getresponse()
        out = (r.status, r.read().decode("utf-8", "replace"))
        c.close()
        return out
    except (OSError, http.client.HTTPException) as e:
        return None, f"{type(e).__name__}: {e}"


def until_ok(gateways, n, method, path, wait, key=None):
    """Through gateway `n`, then the others, until one answers 200."""
    deadline = time.time() + wait
    while True:
        got = request(gateways[n % len(gateways)], method, path, key)
        if got[0] == 200 or time.time() > deadline:
            return got
        n += 1
        time.sleep(0.5)


def numbers(host, what):
    """Per shard, the LSNs that the names in its directories of `what` are."""
    out = {}
    for line in ssh(host, f"cd {DATA} && find . -path '*/{what}/*' -prune -print").split():
        shard = int(line.split("/")[2]) if line.startswith("./shards/") else 0
        name = line.rsplit("/", 1)[1].removesuffix(".seg")
        if name.isdigit():
            out.setdefault(shard, []).append(int(name))
    return out


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--hosts", nargs=3, required=True, help="the members: SSH targets, or docker:CONTAINER")
    ap.add_argument("--actors", type=int, default=160, help="counter actors")
    ap.add_argument("--wait", type=float, default=300.0, help="for retention, each catch-up and each leader, s")
    a = ap.parse_args()

    ms = {}
    for h in a.hosts:
        m = json.loads(ssh(h, f"cat {DATA}/cluster/member.json"))
        ms[m["node"]] = {"host": h, "gateway": m["gateway"], "shards": m["shards"]}
    lead = leader(a.hosts[0])
    if lead not in ms:
        raise SystemExit(f"shard 0 has no leader among {sorted(ms)} now; try again shortly")
    shards = range(ms[lead]["shards"])
    away = max(n for n in ms if n != lead)
    others = sorted(n for n in ms if n != away)
    run = f"r{int(time.time()) % 1000000}"
    counts = {f"{run}-{i:03}": 0 for i in range(a.actors)}
    failures, sent = [], [0]
    pool = ThreadPoolExecutor(16)
    print(f"run {run}: member {away} is away; member {lead} leads shard 0", flush=True)

    def increment(live):
        gateways = [ms[n]["gateway"] for n in live]
        sent[0] += 1

        def one(i, key):
            return key, until_ok(gateways, i, "POST", f"/counter/{key}/increment", a.wait,
                                 key=f"{key}-{sent[0]}")
        for key, got in pool.map(lambda x: one(*x), enumerate(counts)):
            if got[0] == 200:
                counts[key] += 1
            else:
                failures.append({"increment": key, "got": got[0], "answer": got[1][:200]})

    def check(what, live):
        gateways = [ms[n]["gateway"] for n in live]

        def one(i, key):
            return key, until_ok(gateways, i, "GET", f"/counter/{key}", a.wait)
        bad = 0
        for key, got in pool.map(lambda x: one(*x), enumerate(counts)):
            if got != (200, str(counts[key])):
                bad += 1
                failures.append({what: key, "want": counts[key], "got": got[0], "answer": got[1][:200]})
        print(f"{what}: {len(counts) - bad} of {len(counts)} counters as expected", flush=True)

    def behind(node):
        """The shards whose log on `node` starts before `mark`."""
        logs = numbers(ms[node]["host"], "log")
        return [s for s in shards if min(logs.get(s, [0])) < mark[s]]

    def stop(node):
        ssh(ms[node]["host"], "systemctl kill -s KILL kronik; systemctl stop kronik", check=False)

    def start(node):
        ssh(ms[node]["host"], "systemctl reset-failed kronik; systemctl start kronik", check=False)

    name, why = f"{run}-key", "--reason 'cluster retention test'"
    ssh(ms[lead]["host"], f"kronik grant counter secret-reveal:{name} {why}")
    ssh(ms[lead]["host"], f"kronik secret set {name} {why}", stdin=run)
    try:
        increment(sorted(ms))
        stop(away)
        since = int(time.time())
        # A segment of every shard that starts after the member stopped: with
        # the next ones, the last one's start is past what it has.
        for _ in range(3):
            time.sleep(6)
            increment(others)
        logs = numbers(ms[others[0]]["host"], "log")
        mark = {s: max(logs[s]) for s in shards}
        had = numbers(ms[away]["host"], "log")
        for s in shards:
            if max(had[s]) >= mark[s]:
                raise SystemExit(f"shard {s} had no new segment: is [log] segment_max_age_s short?")
        began = time.time()
        while time.time() - began < a.wait:
            increment(others)
            if not any(behind(n) for n in others):
                break
            time.sleep(2)
        for n in others:
            print(f"member {n}: {len(shards) - len(behind(n))} of {len(shards)} logs trimmed past the "
                  f"away member's after {time.time() - began:.0f}s", flush=True)
            kept = numbers(ms[n]["host"], "snapshots/main")
            for s in shards:
                if s in behind(n) or not kept.get(s):
                    failures.append({"not trimmed, or no snapshot, on member": n, "shard": s})
        if failures:
            raise SystemExit(json.dumps(failures[:20], indent=1))

        start(away)
        began = time.time()
        while behind(away) and time.time() - began < a.wait:
            increment(others)
            time.sleep(1)
        journal = ssh(ms[away]["host"], f"journalctl -u kronik --since @{since} --no-pager -o cat")
        installed = {w for line in journal.splitlines() if "installed a snapshot: " in line
                     for w in line.split() if w.startswith("group=")}
        print(f"member {away}: {len(shards) - len(behind(away))} of {len(shards)} logs go on after a "
              f"snapshot after {time.time() - began:.0f}s", flush=True)
        if behind(away) or len(installed) < len(shards):
            failures.append({"not caught up": away, "shards": behind(away), "installed": sorted(installed)})

        for down in others:
            # Leaderships spread, and the members catch up.
            time.sleep(30)
            live = [n for n in sorted(ms) if n != down]
            increment(sorted(ms))
            stop(down)
            killed, new = time.time(), None
            while new not in live and time.time() - killed < a.wait:
                time.sleep(0.5)
                new = leader(ms[live[0]]["host"])
            if new not in live:
                raise SystemExit(f"no survivor leads shard 0 {a.wait}s after member {down} failed")
            print(f"member {new} leads shard 0 while member {down} is stopped", flush=True)
            check(f"with member {down} stopped", live)
            seen = ssh(ms[new]["host"], f"sleep 5; kronik secret history {name} 2>&1", check=False)
            if "cluster retention test" not in seen:
                failures.append({"no secret history on member": new, "answer": seen[:200]})
            increment(live)
            check(f"with member {down} stopped, again", live)
            start(down)
    finally:
        for n in ms:
            start(n)

    time.sleep(15)
    check("with every member", sorted(ms))
    print(json.dumps({"run": run, "actors": len(counts), "increments": sum(counts.values()),
                      "failures": failures[:20], "failed": len(failures)}, indent=1))
    sys.exit(1 if failures else 0)


if __name__ == "__main__":
    main()
