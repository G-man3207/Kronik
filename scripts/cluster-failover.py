#!/usr/bin/env python3
"""The cluster's failover test for blobs and API tokens (M16, #1073): blobs
and tokens made through the leader of shard 0 outlast that member's failure.

Usage: python3 scripts/cluster-failover.py --hosts SSH_TARGET... [options]

Needs a running cluster of three or more members, each reachable as
`ssh SSH_TARGET` (root: the member's service, `kronik`, is killed and
started again), with its data in /var/lib/kronik, the media test guest
(tests/guests/media.wasm, kind `media`) deployed, and `server.api_listen`
set to --api on every member, so that a token can be used on the member
that leads shard 0. This machine must reach every member's gateway at the
address the member advertises.

Before the failover, for each of --sets sets of four actors:

- `media/<run>a<i>` puts a blob it then holds,
- `media/<run>b<i>` retains the blob that an upload became (the script
  sets the kind's blob threshold to 64 KiB; a request for another shard's
  actor is forwarded with its body, at most 1 MiB),
- `media/<run>a<i>` calls `media/<run>c<i>` with its blob, which `c`
  retains (an input that may cross shards), and
- `media/<run>d<i>` calls `media/<run>a<i>`, whose reply carries its blob,
  and retains it (an answer that may cross shards),

and every actor's `held-sum` is read. The leader of shard 0 then creates
two tokens with the read scope and revokes one of them. On both the old
and the new leader, `GET /v1/actors` must complete with HTTP 200 for the
kept token and HTTP 401 for the revoked one.

The old leader's service is killed and kept stopped until a survivor leads
shard 0. Through the survivors' gateways, every actor's `held-sum` must
match the one read before (a blob the new leader of its shard lacks reads
as BLOB_MISSING).

The stopped member is started again at the end, also when the test fails.
"""

import argparse
import http.client
import json
import os
import subprocess
import sys
import time

import cluster_member

EXPECTED_TOKEN_STATUSES = {"kept": "200", "revoked": "401"}


def ssh(host, cmd, check=True):
    r = subprocess.run(cluster_member.argv(host, cmd), check=False,
                       capture_output=True, text=True, timeout=120)
    if check and r.returncode != 0:
        raise SystemExit(f"ssh {host} {cmd!r} failed: {r.stderr.strip()}")
    return r.stdout


def members(hosts):
    out = {}
    for h in hosts:
        m = json.loads(ssh(h, "cat /var/lib/kronik/cluster/member.json"))
        out[m["node"]] = {"host": h, "gateway": m["gateway"]}
    return out


def leader(host):
    out = ssh(host, "kronik cluster status", check=False)
    try:
        return json.loads(out)["metadata"]["leader_member_id"]
    except (ValueError, KeyError, TypeError):
        return None


def request(gateway, method, path, body=None, timeout=30.0):
    try:
        c = http.client.HTTPConnection(gateway, timeout=timeout)
        c.request(method, path, body=body)
        r = c.getresponse()
        out = (r.status, r.read().decode("utf-8", "replace"))
        c.close()
        return out
    except (OSError, http.client.HTTPException) as e:
        return None, f"{type(e).__name__}: {e}"


def until_ok(gateways, method, path, body=None, wait=90.0):
    """Sends until a gateway answers 200, at most `wait` seconds."""
    deadline, n = time.time() + wait, 0
    while True:
        status, text = request(gateways[n % len(gateways)], method, path, body)
        if status == 200 or time.time() > deadline:
            return status, text
        n += 1
        time.sleep(0.5)


def token(host, args):
    out = ssh(host, f"kronik token {args} --reason 'cluster failover test' --json")
    return json.loads(out)


def token_statuses(host, port, kept, revoked):
    cmd = cluster_member.argv(host, "curl -q -s -o /dev/null -w '%{http_code}' -H @- "
                                    f"http://127.0.0.1:{port}/v1/actors")

    def status(secret):
        try:
            r = subprocess.run(cmd, check=False, input=f"Authorization: Bearer {secret}\n".encode(),
                               stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=120)
        except subprocess.TimeoutExpired:
            return "timed out"
        if r.returncode:
            return f"command exited {r.returncode}"
        code = r.stdout.strip()
        return code.decode() if len(code) == 3 and code.isdigit() else "invalid HTTP status"

    return {"kept": status(kept), "revoked": status(revoked)}


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--hosts", nargs="+", required=True, help="the members: SSH targets, or docker:CONTAINER")
    ap.add_argument("--sets", type=int, default=8, help="sets of four actors")
    ap.add_argument("--put", type=int, default=600_000, help="bytes a put blob holds (<= 1 MiB)")
    ap.add_argument("--upload", type=int, default=900_000, help="bytes an upload holds (< 1 MiB)")
    ap.add_argument("--api", type=int, default=9470, help="the members' server.api_listen port")
    ap.add_argument("--wait", type=float, default=120.0, help="for a new leader and each read, s")
    a = ap.parse_args()

    ms = members(a.hosts)
    lead = leader(a.hosts[0])
    if lead not in ms:
        raise SystemExit(f"shard 0 has no leader among {sorted(ms)} now; try again shortly")
    gateways = [ms[n]["gateway"] for n in sorted(ms)]
    run = f"f{int(time.time()) % 1000000}"
    print(f"run {run}: member {lead} leads shard 0 and fails", flush=True)

    old = ms[lead]["host"]
    ssh(old, "kronik limits set media --blob-threshold 64Ki --reason 'cluster failover test'")
    failures = []
    for i in range(a.sets):
        steps = [
            ("POST", f"/media/{run}a{i}/put?size={a.put}", None),
            ("POST", f"/media/{run}b{i}/retain", os.urandom(a.upload)),
            ("POST", f"/media/{run}a{i}/call?to={run}c{i}&op=retain", b""),
            ("POST", f"/media/{run}d{i}/call?to={run}a{i}&op=reply&keep=1", b""),
        ]
        for method, path, body in steps:
            status, text = until_ok(gateways, method, path, body)
            if status != 200:
                raise SystemExit(f"{method} {path}: {status} {text}")
    actors = [f"{run}{x}{i}" for i in range(a.sets) for x in "abcd"]
    before = {}
    for actor in actors:
        status, text = until_ok(gateways, "GET", f"/media/{actor}/held-sum")
        if status != 200:
            raise SystemExit(f"{actor} before the failover: {status} {text}")
        before[actor] = text
    for i in range(a.sets):
        sums = {before[f"{run}{x}{i}"] for x in "acd"}
        if len(sums) != 1:
            failures.append({"set": i, "a, c and d hold different blobs": sorted(sums)})

    kept = token(old, f"create --name {run}-kept --scopes read")["secret"]
    gone = token(old, f"create --name {run}-gone --scopes read")["secret"]
    token(old, f"revoke {run}-gone")
    tokens = token_statuses(old, a.api, kept, gone)
    if tokens != EXPECTED_TOKEN_STATUSES:
        raise SystemExit(f"GET /v1/actors on the old leader: expected {EXPECTED_TOKEN_STATUSES}, "
                         f"got {tokens}; is server.api_listen set on every member?")

    survivors = [n for n in sorted(ms) if n != lead]
    try:
        ssh(old, "systemctl kill -s KILL kronik; systemctl stop kronik", check=False)
        killed = time.time()
        new = None
        while time.time() - killed < a.wait:
            new = leader(ms[survivors[0]]["host"])
            if new in survivors:
                break
            time.sleep(1)
        if new not in survivors:
            raise SystemExit(f"no survivor leads shard 0 {a.wait}s after member {lead} failed")
        elected = time.time() - killed
        print(f"member {new} leads shard 0 after {elected:.1f}s", flush=True)

        live = [ms[n]["gateway"] for n in survivors]
        for actor in actors:
            status, text = until_ok(live, "GET", f"/media/{actor}/held-sum", wait=a.wait)
            if (status, text) != (200, before[actor]):
                failures.append({"actor": f"media/{actor}", "before": before[actor],
                                 "after": f"{status} {text[:300]}"})
        tokens = token_statuses(ms[new]["host"], a.api, kept, gone)
        for name, expected in EXPECTED_TOKEN_STATUSES.items():
            if tokens[name] != expected:
                failures.append({f"{name} token on the new leader": tokens[name]})
    finally:
        ssh(old, "systemctl start kronik", check=False)

    print(json.dumps({
        "run": run,
        "failed_member": lead,
        "new_leader": new,
        "elected_after_s": round(elected, 1),
        "actors": len(actors),
        "tokens": tokens,
        "failures": failures,
    }, indent=1))
    sys.exit(1 if failures else 0)


if __name__ == "__main__":
    main()
