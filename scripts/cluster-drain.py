#!/usr/bin/env python3
"""The cluster's drain test (M17, ADR 0201, #1999): `kronik node drain` on the
member that leads shard 0 and other shards, while increments go to actors on
every shard; then the member is stopped, started again and given its shards
back, and what was acknowledged is checked.

Usage: python3 scripts/cluster-drain.py --hosts SSH_TARGET... [options]

Needs the cluster that scripts/cluster-leave.py needs: three or more members,
each reachable as `ssh SSH_TARGET` (root: the drained member's service,
`kronik`, is stopped and started), and the test guest (its `counter` kind)
deployed. This machine must reach every member's gateway at the address the
member advertises.

Increments `POST /counter/<key>/increment` go to --keys actors, which the
cluster places on its shards, at --rate a second through every member's
gateway in turn, also the drained one's. Each has an `Idempotency-Key` of its
own; on any answer but 200, or no answer within --timeout, it goes again with
the same key to the next gateway. After --before seconds another member
drains the leader of shard 0, first as a dry run. The drained member's
service then runs for --window seconds, is stopped for as long and runs again
for as long, and the drain is ended. Every actor is incremented once more
after the shards are back. The test fails when

- a command fails, or does not name shard 0 among the shards that the
  member led (the others can move to a member that carries less, ADR 0206),
- from the drain's success until its end is asked for, a member that runs
  sees the drained one lead a shard, or does not have it as the ACTIVE and
  drained member of the same id,
- no increment is answered while the member is stopped,
- within --wait seconds of its start the member has not caught up, or of the
  end a shard but 0 is not with its preferred leader while that member
  leads no shard (one that leads can carry more than the shard's leader,
  and then the shard stays, ADR 0206),
- the member's own identity file has changed,
- an increment has no answer within two minutes, or
- an actor's answers are not 1, 2, ... up to its increments, each once, or
  its counter is not its increments (an acknowledged increment was lost, or
  one ran twice).
"""

import argparse
import concurrent.futures as cf
import http.client
import itertools
import json
import subprocess
import sys
import threading
import time

import cluster_member


def ssh(host, cmd, check=True, timeout=60):
    r = subprocess.run(cluster_member.argv(host, cmd),
                       capture_output=True, text=True, timeout=timeout)
    if check and r.returncode != 0:
        raise SystemExit(f"ssh {host} {cmd!r} failed: {r.stderr.strip()}")
    return r


def members(hosts):
    out = {}
    for h in hosts:
        identity = json.loads(ssh(h, "cat /var/lib/kronik/cluster/member.json").stdout)
        out[identity["node"]] = {"host": h, "gateway": identity["gateway"], "identity": identity}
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


def wrong(statuses, node, drained):
    """What in the members' statuses is not as it has to be while `node` is
    `drained`, or after the end of its drain; empty once nothing is. After
    the end a shard is with its preferred leader, or that member leads
    another: then it can carry more than the shard's leader (ADR 0206)."""
    out = []
    for n, s in statuses.items():
        if s is None:
            out.append(f"member {n} gave no status")
            continue
        book = [(m["persisted_phase"], m["drained"]) for m in s["members"] if m["member_id"] == node]
        if book != [("ACTIVE", drained)]:
            out.append(f"member {n} has member {node} as {book}")
        leading = {g["leader_member_id"] for g in s["shards"]}
        for g in s["shards"]:
            shard, leader = g["shard_id"], g["leader_member_id"]
            voters = sorted(g["local"]["voters"])
            if drained and leader == node:
                out.append(f"member {n} sees member {node} lead shard {shard}")
            prefers = voters[shard % len(voters)] if voters else None
            if not drained and shard and (
                    leader is None or leader != prefers and prefers not in leading):
                out.append(f"member {n} sees member {leader} lead shard {shard}")
    return out


def behind(statuses):
    """The shards that their leaders do not report as fully replicated."""
    return [f"shard {g['shard_id']}" for n, s in statuses.items() if s for g in s["shards"]
            if g["leader_member_id"] == n and g["under_replicated"] is not False]


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--hosts", nargs="+", required=True, help="the members: SSH targets, or docker:CONTAINER")
    ap.add_argument("--keys", type=int, default=128, help="actors, spread over the shards")
    ap.add_argument("--rate", type=float, default=50.0, help="new increments per second")
    ap.add_argument("--workers", type=int, default=32)
    ap.add_argument("--timeout", type=float, default=10.0, help="the client's timeout, s")
    ap.add_argument("--before", type=float, default=10.0, help="increments before the drain, s")
    ap.add_argument("--window", type=float, default=20.0, help="each part of the maintenance, s")
    ap.add_argument("--wait", type=float, default=120.0, help="for the member or its shards to return, s")
    a = ap.parse_args()

    ms = members(a.hosts)
    if len(ms) < 3:
        raise SystemExit(f"{len(ms)} members: a drain needs three or more to stop one")
    s = status(a.hosts[0])
    node = s and s["metadata"]["leader_member_id"]
    led = [g["shard_id"] for g in s["shards"] if g["leader_member_id"] == node] if s else []
    if node not in ms or len(led) < 2:
        raise SystemExit("no member leads shard 0 and another shard now; wait for the cluster to "
                         "move the shards to their preferred leaders")
    host = ms[node]["host"]
    stay = [n for n in ms if n != node]
    gateways = [m["gateway"] for m in ms.values()]
    run = f"d{int(time.time()) % 1000000}"
    print(f"run {run}: member {node} leads shards {led}", flush=True)

    lock = threading.Lock()
    acks, sent, unanswered, failures, commands = {}, {}, [], [], {}
    stop = threading.Event()

    def increment(i, key):
        until = time.time() + 120
        for n in itertools.count(i):
            code, text = request(gateways[n % len(gateways)], "POST", f"/counter/{key}/increment",
                                 key=f"{run}-{i}", timeout=a.timeout)
            with lock:
                if code == 200:
                    acks.setdefault(key, []).append(text.strip())
                    return
                if time.time() > until:
                    unanswered.append({"i": i, "key": key, "last": f"{code} {text[:200]}"})
                    return
            time.sleep(0.1)

    def answered():
        with lock:
            return sum(map(len, acks.values()))

    def load(pool):
        start, i = time.time(), 0
        while not stop.is_set():
            time.sleep(max(0.0, start + i / a.rate - time.time()))
            send(pool, i)
            i += 1
        for last in range(i, i + a.keys):
            send(pool, last)

    def send(pool, i):
        key = f"{run}k{i % a.keys}"
        sent[key] = sent.get(key, 0) + 1
        pool.submit(increment, i, key)

    def drain(name, *args):
        start = time.time()
        r = ssh(ms[stay[0]]["host"], f"kronik --json node drain {node} {' '.join(args)} "
                "--reason 'cluster-drain.py'", check=False, timeout=240)
        commands[name] = {"took_s": round(time.time() - start, 1), "answered": answered(),
                          "output": (r.stdout + r.stderr).strip()[-2000:]}
        want = {"dry_run": name == "plan", "cluster_id": s["cluster_id"], "member_id": node,
                "drained": name != "end"}
        answer = json.loads(r.stdout) if r.returncode == 0 else {}
        shards = answer.pop("led_shards", None)
        if answer != want or (shards != [] if name == "end" else 0 not in (shards or [])):
            raise SystemExit(f"{name}: {commands[name]['output']}")

    def ask(nodes):
        with cf.ThreadPoolExecutor(len(nodes)) as pool:
            return dict(zip(nodes, pool.map(lambda n: status(ms[n]["host"]), nodes)))

    def watch(nodes):
        until, first = time.time() + a.window, answered()
        while time.time() < until:
            found = wrong(ask(nodes), node, True)
            if found:
                raise SystemExit(f"while member {node} is drained: {found[:5]}")
            time.sleep(0.5)
        return answered() - first

    def until(check):
        deadline = time.time() + a.wait
        while True:
            found = check(ask(ms))
            if not found:
                return
            if time.time() > deadline:
                raise SystemExit(f"after {a.wait} s: {found[:5]}")
            time.sleep(1)

    def maintain():
        time.sleep(a.before)
        drain("plan", "--dry-run")
        drain("drain")
        watch(ms)
        ssh(host, "systemctl stop kronik", timeout=300)
        commands["away"] = {"answered": watch(stay)}
        if not commands["away"]["answered"]:
            raise SystemExit(f"no increment was answered while member {node} was stopped")
        ssh(host, "systemctl start kronik")
        until(lambda seen: wrong(seen, node, True) + behind(seen))
        watch(ms)
        drain("end", "--end")
        until(lambda seen: wrong(seen, node, False) + behind(seen))
        if members([host])[node]["identity"] != ms[node]["identity"]:
            raise SystemExit(f"the identity of member {node} has changed")

    with cf.ThreadPoolExecutor(a.workers) as pool:
        loader = threading.Thread(target=load, args=(pool,))
        loader.start()
        try:
            maintain()
        except (SystemExit, subprocess.TimeoutExpired, ValueError) as e:
            failures.append({"cluster": str(e)})
        finally:
            stop.set()
            loader.join()

    for key, n in sorted(sent.items()):
        got = sorted(acks.get(key, []), key=lambda t: int(t) if t.isdigit() else -1)
        if got != [str(v) for v in range(1, n + 1)]:
            failures.append({"actor": f"counter/{key}", "increments": n, "answers": got})
            continue
        code, text = read(gateways[0], f"/counter/{key}")
        if (code, text.strip()) != (200, str(n)):
            failures.append({"actor": f"counter/{key}", "increments": n,
                             "counter": f"{code} {text[:200]}"})

    print(json.dumps({
        "run": run,
        "drained": node,
        "led_shards": led,
        "commands": commands,
        "increments": sum(sent.values()),
        "unanswered": unanswered[:10],
        "failures": failures[:20],
    }, indent=1))
    sys.exit(1 if failures or unanswered else 0)


if __name__ == "__main__":
    main()
