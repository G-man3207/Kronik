#!/usr/bin/env python3
"""The cluster's leave test (M16, ADR 0171 point 8, #1190): `kronik cluster
leave` on a member that leads shards, while increments go to actors on
every shard, with what was acknowledged checked afterwards.

Usage: python3 scripts/cluster-leave.py --hosts SSH_TARGET... [options]

Needs a running cluster of three or more members, each reachable as
`ssh SSH_TARGET` (root: the leaving member's service, `kronik`, is stopped),
with its data in /var/lib/kronik, the configuration in
/etc/kronik/kronik.toml, and the test guest (tests/guests/test-actor, its
`counter` kind) deployed. This machine must reach every member's gateway at
the address the member advertises.

Increments `POST /counter/<key>/increment` go to --keys actors, which the
cluster places on its shards, at --rate a second through the gateways of
the members that stay. Each has an `Idempotency-Key` of its own; on any
answer but 200, or no answer within --timeout, it goes again with the same
key to the next gateway. After --leave-at seconds the member that leads
shard 0, and its share of the other shards, runs `kronik cluster leave`
(its daemon restarts as it hands shard 0 over; with --keep-shard-0, the
first member that leads other shards and not shard 0 leaves), and its
service is stopped once the command returns. The increments go on
for --after seconds, then every actor is incremented once more. The test
fails when

- `kronik cluster leave` fails, or `systemctl stop kronik` on the member
  that left fails or has no answer within 300 seconds,
- an increment still has no answer two minutes after the last was sent,
- an actor's answers are not 1, 2, ... up to its increments, each once, or
  its counter is not its increments (an acknowledged increment was lost, or
  one ran twice), or
- within --wait seconds, the members that stay do not each see every shard
  led by one of them, with them as its voters and no learner, the leader
  of every shard does not report it fully replicated, or the member that
  left is not REMOVED.

The member that left stays out of the cluster with its service stopped. To
bring it back, empty its data directory and join it again, as the
operations guide's "A cluster" says.
"""

import argparse
import concurrent.futures as cf
import http.client
import json
import subprocess
import sys
import threading
import time

import cluster_member

# `systemctl stop kronik` waits out the unit's stop timeout (systemd's
# default, 90 s: deploy/systemd/kronik.service sets none), kills the daemon,
# and then runs the unit's ExecStopPost cleanup.
STOP_TIMEOUT = 300


def ssh(host, cmd, check=True, timeout=60):
    r = subprocess.run(cluster_member.argv(host, cmd),
                       capture_output=True, text=True, timeout=timeout)
    if check and r.returncode != 0:
        raise SystemExit(f"ssh {host} {cmd!r} failed: {r.stderr.strip()}")
    return r


def members(hosts):
    out = {}
    for h in hosts:
        m = json.loads(ssh(h, "cat /var/lib/kronik/cluster/member.json").stdout)
        out[m["node"]] = {"host": h, "gateway": m["gateway"]}
    return out


def status(host):
    try:
        return json.loads(ssh(host, "kronik cluster status", check=False).stdout)
    except ValueError:
        return None


def request(gateway, method, path, key=None, timeout=10.0):
    try:
        c = http.client.HTTPConnection(gateway, timeout=timeout)
        c.request(method, path, body=b"", headers={"Idempotency-Key": key} if key else {})
        r = c.getresponse()
        out = (r.status, r.read()[:300].decode("utf-8", "replace"))
        c.close()
        return out
    except (OSError, http.client.HTTPException) as e:
        return None, f"{type(e).__name__}: {e}"


def read(gateway, path, wait=60.0):
    """A GET that is asked again while its answer is not 200: a shard whose
    leadership moves answers 503 until its next leader runs it (ADR 0206)."""
    deadline = time.time() + wait
    while True:
        code, text = request(gateway, "GET", path)
        if code == 200 or time.time() > deadline:
            return code, text
        time.sleep(0.5)


def settled(statuses, stay, left):
    """What is still wrong with the shards as the members that stay see
    them; empty once every shard has left the member behind."""
    wrong = []
    for node, s in statuses.items():
        if s is None:
            wrong.append(f"member {node} gave no status")
            continue
        phase = {m["member_id"]: m["persisted_phase"] for m in s["members"]}
        if phase.get(left) != "REMOVED":
            wrong.append(f"member {node} sees member {left} as {phase.get(left)}")
        for g in s["shards"]:
            voters, learners = sorted(g["local"]["voters"]), g["local"]["learners"]
            if voters != stay or learners or g["leader_member_id"] not in stay:
                wrong.append(f"member {node}: shard {g['shard_id']} has voters {voters}, "
                             f"learners {learners}, leader {g['leader_member_id']}")
            if g["leader_member_id"] == node and g["under_replicated"] is not False:
                wrong.append(f"shard {g['shard_id']} is under-replicated on its leader {node}")
    return wrong


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--hosts", nargs="+", required=True, help="the members: SSH targets, or docker:CONTAINER")
    ap.add_argument("--keys", type=int, default=128, help="actors, spread over the shards")
    ap.add_argument("--rate", type=float, default=20.0, help="new increments per second")
    ap.add_argument("--workers", type=int, default=16)
    ap.add_argument("--timeout", type=float, default=10.0, help="the client's timeout, s")
    ap.add_argument("--leave-at", type=float, default=10.0, help="s after the first increment")
    ap.add_argument("--after", type=float, default=20.0, help="increments after the leave, s")
    ap.add_argument("--wait", type=float, default=120.0, help="for the shards to settle, s")
    ap.add_argument("--keep-shard-0", action="store_true",
                    help="a member that does not lead shard 0 leaves")
    a = ap.parse_args()

    ms = members(a.hosts)
    if len(ms) < 3:
        raise SystemExit(f"{len(ms)} members: a leave needs three or more")
    s = status(a.hosts[0])
    lead = s and s["metadata"]["leader_member_id"]
    if lead not in ms:
        raise SystemExit(f"shard 0 has no leader among {sorted(ms)} now; try again shortly")
    leads = {n: [g["shard_id"] for g in s["shards"] if g["leader_member_id"] == n and g["shard_id"]]
             for n in ms}
    left = next((n for n in sorted(ms) if n != lead and leads[n]), None) if a.keep_shard_0 else lead
    if not leads.get(left):
        raise SystemExit("no member to leave leads a shard above 0; wait for the cluster to "
                         "move the shards to their preferred leaders")
    led = leads[left]
    stay = sorted(n for n in ms if n != left)
    gateways = [ms[n]["gateway"] for n in stay]
    run = f"l{int(time.time()) % 1000000}"
    print(f"run {run}: member {left} leads shards {led}{' and shard 0' if left == lead else ''}, "
          f"and leaves after {a.leave_at}s", flush=True)

    lock = threading.Lock()
    acks = {}
    sent = {}
    unanswered = []
    leave = {}
    stop = threading.Event()

    def increment(i, key, deadline):
        n = 0
        while True:
            code, text = request(gateways[(i + n) % len(gateways)], "POST",
                                 f"/counter/{key}/increment", key=f"{run}-{i}",
                                 timeout=a.timeout)
            if code == 200:
                with lock:
                    acks.setdefault(key, []).append(text.strip())
                return
            if time.time() > deadline():
                with lock:
                    unanswered.append({"i": i, "key": key, "last": f"{code} {text[:200]}"})
                return
            n += 1
            time.sleep(0.2)

    def leaving():
        time.sleep(a.leave_at)
        host = ms[left]["host"]
        t0 = time.time()
        try:
            # The command gives up by itself after three minutes.
            r = ssh(host, "kronik cluster leave --reason 'cluster-leave.py'", check=False,
                    timeout=300)
            leave.update(code=r.returncode, output=(r.stdout + r.stderr).strip()[-2000:])
        except subprocess.TimeoutExpired:
            leave.update(code=None, output="no answer within 300 s")
        finally:
            leave["took_s"] = round(time.time() - t0, 1)
            try:
                leave["stop"] = ssh(host, "systemctl stop kronik", check=False,
                                    timeout=STOP_TIMEOUT).returncode
            except subprocess.TimeoutExpired:
                leave["stop"] = f"no answer within {STOP_TIMEOUT} s"
            finally:
                leave["stopped_at"] = time.time()
                stop.set()

    start = time.time()
    # Every increment has an answer two minutes after the last was sent.
    last = {}

    def deadline():
        return last.get("at", float("inf")) + 120

    threading.Thread(target=leaving, daemon=True).start()
    with cf.ThreadPoolExecutor(a.workers) as pool:
        futures, i = [], 0
        while not (stop.is_set() and time.time() > leave["stopped_at"] + a.after):
            time.sleep(max(0.0, start + i / a.rate - time.time()))
            key = f"{run}k{i % a.keys}"
            sent[key] = sent.get(key, 0) + 1
            futures.append(pool.submit(increment, i, key, deadline))
            i += 1
        before_last_round = i
        # Once more for every actor, with the member that left stopped.
        for k in range(a.keys):
            key = f"{run}k{k}"
            sent[key] = sent.get(key, 0) + 1
            futures.append(pool.submit(increment, i, key, deadline))
            i += 1
        last["at"] = time.time()
        for f in futures:
            f.result()

    failures = []
    if leave.get("code") != 0 or leave.get("stop") != 0:
        failures.append({"leave": leave})
    for key, n in sorted(sent.items()):
        got = sorted(acks.get(key, []), key=lambda t: int(t) if t.isdigit() else -1)
        if got != [str(v) for v in range(1, n + 1)]:
            failures.append({"actor": f"counter/{key}", "increments": n, "answers": got})
            continue
        code, text = read(gateways[0], f"/counter/{key}")
        if (code, text.strip()) != (200, str(n)):
            failures.append({"actor": f"counter/{key}", "increments": n,
                             "counter": f"{code} {text[:200]}"})

    deadline_at = time.time() + a.wait
    while True:
        wrong = settled({n: status(ms[n]["host"]) for n in stay}, stay, left)
        if not wrong or time.time() > deadline_at:
            break
        time.sleep(2)
    failures += [{"cluster": w} for w in wrong]

    print(json.dumps({
        "run": run,
        "left": left,
        "led_shards": led,
        "stay": stay,
        "leave": leave,
        "increments": i,
        "before_the_last_round": before_last_round,
        "unanswered": unanswered[:10],
        "failures": failures[:20],
    }, indent=1))
    sys.exit(1 if failures or unanswered else 0)


if __name__ == "__main__":
    main()
