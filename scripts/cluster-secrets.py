#!/usr/bin/env python3
"""The cluster's secrets test (M16, #1069, ADR 0178): actors of every shard
use a built-in secret, its rotation and its deletion, also after the leader
of shard 0 fails.

Usage: python3 scripts/cluster-secrets.py --hosts SSH_TARGET... [options]

Needs a running cluster of three or more members and several shards, each
member reachable as `ssh SSH_TARGET` (root: the member's service, `kronik`,
is killed and started again) with its data in /var/lib/kronik and the CLI on
its PATH, and the counter test guest (tests/guests/counter.wasm, kind
`counter`) deployed. This machine must reach every member's gateway at the
address the member advertises.

A random value is set as a new secret, granted to `counter`, and used
(`crypto.hmac-sha256`) by `--actors` actors, which spread over the shards,
through each gateway in turn. The test fails when

- a MAC is not the newest version's, right after a `secret set` returned;
- it is not after `kill -9` of the leader of shard 0, with the member kept
  stopped, or after another `secret set` on the new leader;
- an actor that reveals the value has it in its state, or `counter/sink`,
  which each of them sends it to, has it in its state or history;
- a MAC is made after `secret delete` returned; or
- a value is in a file of a member's data directory.

The stopped member is started again at the end, also when the test fails.
"""

import argparse
import hashlib
import hmac
import http.client
import json
import secrets
import subprocess
import sys
import time

import cluster_member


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


def request(gateway, path, body):
    try:
        c = http.client.HTTPConnection(gateway, timeout=30)
        c.request("POST", path, body=body)
        r = c.getresponse()
        out = (r.status, r.read().decode("utf-8", "replace"))
        c.close()
        return out
    except (OSError, http.client.HTTPException) as e:
        return None, f"{type(e).__name__}: {e}"


def post(gateways, n, path, body, wait):
    """Through gateway `n`, then the others while an election answers 503."""
    deadline = time.time() + wait
    while True:
        got = request(gateways[n % len(gateways)], path, body)
        if got[0] not in (None, 503) or time.time() > deadline:
            return got
        n += 1
        time.sleep(0.5)


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--hosts", nargs="+", required=True, help="the members: SSH targets, or docker:CONTAINER")
    ap.add_argument("--actors", type=int, default=48, help="counter actors")
    ap.add_argument("--wait", type=float, default=90.0, help="for a new leader and each answer, s")
    a = ap.parse_args()

    ms = {}
    for h in a.hosts:
        m = json.loads(ssh(h, "cat /var/lib/kronik/cluster/member.json"))
        ms[m["node"]] = {"host": h, "gateway": m["gateway"]}
    lead = leader(a.hosts[0])
    if lead not in ms:
        raise SystemExit(f"shard 0 has no leader among {sorted(ms)} now; try again shortly")
    run = f"s{int(time.time()) % 1000000}"
    name, why = f"{run}-key", "--reason 'cluster secrets test'"
    keys = [f"{run}-{i:03}" for i in range(a.actors)]
    values, failures = [], []
    live, host = sorted(ms), ms[lead]["host"]
    print(f"run {run}: member {lead} leads shard 0 and fails later", flush=True)

    def put():
        values.append(secrets.token_hex(24))
        ssh(host, f"kronik secret set {name} {why}", stdin=values[-1])

    def use(what):
        want = values and hmac.new(values[-1].encode(), b"data", hashlib.sha256).hexdigest()
        gateways, bad = [ms[n]["gateway"] for n in live], 0
        for i, key in enumerate(keys):
            got = post(gateways, i, f"/counter/{key}/hmac", f"{name}\ndata", a.wait)
            if got != (200, want):
                bad += 1
                failures.append({what: key, "got": got[0], "answer": got[1][:200]})
        print(f"{what}: {len(keys) - bad} of {len(keys)} MACs as expected", flush=True)

    ssh(host, f"kronik grant counter secret:{name} {why}")
    ssh(host, f"kronik grant counter secret-reveal:{name} {why}")
    put()
    use("version 1")
    put()
    use("version 2")

    gateways = [ms[n]["gateway"] for n in live]
    for i, key in enumerate(keys):
        got = post(gateways, i, f"/counter/{key}/reveal-persist", name, a.wait)
        if got[0] != 200 or values[-1] in got[1]:
            failures.append({"reveal": key, "got": got[0], "answer": got[1][:200]})
    time.sleep(2)
    for actor in [f"counter/{keys[0]}", f"counter/{keys[-1]}", "counter/sink"]:
        seen = ssh(host, f"kronik actors inspect {actor} --json && kronik history {actor} --json")
        if any(v in seen for v in values):
            failures.append({"a value in the state or history of": actor})

    old = host
    try:
        ssh(old, "systemctl kill -s KILL kronik; systemctl stop kronik", check=False)
        killed, live = time.time(), [n for n in sorted(ms) if n != lead]
        new = None
        while new not in live and time.time() - killed < a.wait:
            time.sleep(0.5)
            new = leader(ms[live[0]]["host"])
        if new not in live:
            raise SystemExit(f"no survivor leads shard 0 {a.wait}s after member {lead} failed")
        print(f"member {new} leads shard 0 after {time.time() - killed:.1f}s", flush=True)
        host = ms[new]["host"]
        use("version 2 after the failover")
        put()
        use("version 3 on the new leader")
    finally:
        ssh(old, "systemctl start kronik", check=False)

    ssh(host, f"kronik secret delete {name} {why}")
    live, gateways = sorted(ms), [ms[n]["gateway"] for n in sorted(ms)]
    made = 0
    for i, key in enumerate(keys):
        got = post(gateways, i, f"/counter/{key}/hmac", f"{name}\ndata", a.wait)
        if got[0] == 200:
            made += 1
            failures.append({"a MAC after the deletion": key})
    print(f"deleted: {made} of {len(keys)} MACs made", flush=True)

    # The pattern goes over stdin, so it is in no command line.
    for n in sorted(ms):
        found = ssh(ms[n]["host"], "grep -rlaF -f - /var/lib/kronik || true", stdin="\n".join(values))
        if found.strip():
            failures.append({"a value in a file of member": n, "files": found.split()[:5]})
    print(json.dumps({"run": run, "actors": len(keys), "failures": failures[:20],
                      "failed": len(failures)}, indent=1))
    sys.exit(1 if failures else 0)


if __name__ == "__main__":
    main()
