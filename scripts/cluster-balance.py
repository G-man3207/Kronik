#!/usr/bin/env python3
"""The cluster's placement test (M17's first criterion, ADR 0206, #2002): a
member joins a cluster whose work is uneven over its shards, and gets shards
on its own until the members' loads are within 20 % of each other; then it
leaves while the work goes on, and what was acknowledged is checked.

Usage: python3 scripts/cluster-balance.py --hosts SSH_TARGET... --join SSH_TARGET
           --advertise HOST:PORT [options]

Needs a cluster as scripts/cluster-leave.py does, of two or more members and
16 or more shards, idle, each member reachable as `ssh SSH_TARGET` (root),
and the test guest (its `counter` kind) deployed. --join is a machine that is no
member: `kronik` is installed there as on the members, its service is
stopped, and its data directory and master key are absent, as before a
`kronik cluster join`. --advertise is where the members reach it. This
machine must reach every member's gateway at the address the member
advertises.

The work is fixed on shards: one counter on every shard whose number is 1
modulo 4 gets two increments for every one that a counter on every shard
that is 2 modulo 4 gets, and no other shard gets any. With four voters all
the former prefer one member and all the latter another, so equal numbers of
shards are not equal loads. Increments go at --rate a second through every
member's gateway in turn, each with an `Idempotency-Key` of its own and
repeated until it is answered.

The script measures as ADR 0206 defines it, from `kronik cluster status`
alone: a shard's load is the advance of its commit index over --window
seconds, a member's is the sum over the shards it leads, and two members
are apart by the difference in percent of the higher. It also reads a
member's own figures, the gauge `kronik_cluster_member_load` at the admin
listener, where that answers: under the root service, on the member that
leads shard 0.

1. The members settle under the work: nobody's leadership moved for
   --quiet seconds, more than a window, so that every member's figures are
   of the placement that stays. Their loads are recorded.
2. The machine at --join joins and its service starts. Once it votes on
   every shard and the leaderships are quiet again, the loads are recorded
   with the shards it leads.
3. It runs `kronik cluster leave` and its service is stopped. Once the
   members that stay have its shards, the loads are recorded once more.
4. Every counter is incremented once more and read.

The test fails when

- a command fails,
- within --wait seconds the leaderships are not quiet, the new member does
  not vote on every shard, or the members that stay do not each see every
  shard led by one of them, with only them as voters, in different zones
  where three or more zones are labeled,
- after the join the new member leads no shard, or two members are more
  than 20 % apart, by the script's measure or by a member's own gauge,
- a shard's leader does not report it fully replicated,
- an increment has no answer within two minutes, or
- a counter's answers are not 1, 2, ... up to its increments, each once, or
  its value is not its increments (an acknowledged increment was lost, or
  one ran twice).

The loads after the leave are reported and not judged: the brief sets the
20 % for a join. The machine that left stays out of the cluster with its
service stopped. To use it again, empty its data directory and remove its
master key.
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

CONFIG = "/etc/kronik/kronik.toml"
GAUGE = "kronik_cluster_member_load"
METRICS = "http://127.0.0.1:9464/metrics"


def ssh(host, cmd, check=True, timeout=60, stdin=None):
    r = subprocess.run(cluster_member.argv(host, cmd), input=stdin,
                       capture_output=True, text=True, timeout=timeout)
    if check and r.returncode != 0:
        raise SystemExit(f"ssh {host} {cmd!r} failed: {r.stderr.strip()}")
    return r


def member(host):
    m = json.loads(ssh(host, "cat /var/lib/kronik/cluster/member.json").stdout)
    return m["node"], {"host": host, "gateway": m["gateway"]}


def status(host):
    try:
        return json.loads(ssh(host, "kronik cluster status", check=False).stdout)
    except (ValueError, subprocess.TimeoutExpired):
        return None


def gauge(host):
    """A member's own figure for each member, or None where its admin
    listener does not answer."""
    try:
        r = ssh(host, f"curl -fsS -m 5 {METRICS}", check=False)
    except subprocess.TimeoutExpired:
        return None
    lines = [line for line in r.stdout.splitlines() if line.startswith(GAUGE + "{")]
    if r.returncode != 0 or not lines:
        return None
    return {int(line.split('member="')[1].split('"')[0]): float(line.rsplit(" ", 1)[1])
            for line in lines}


def increment(gateway, key, operation, timeout=10.0):
    """The status, the value and the shard of an increment."""
    try:
        c = http.client.HTTPConnection(gateway, timeout=timeout)
        c.request("POST", f"/counter/{key}/increment", body=b"",
                  headers={"Idempotency-Key": operation})
        r = c.getresponse()
        turn = (r.getheader("Kronik-Turn-Id") or "").split(":")
        out = (r.status, r.read()[:300].decode("utf-8", "replace").strip(),
               int(turn[1]) if len(turn) == 3 else 0)
        c.close()
        return out
    except (OSError, ValueError, http.client.HTTPException) as e:
        return None, f"{type(e).__name__}: {e}", None


def read(gateway, key, wait=60.0):
    """A counter's status and value, asked again while the answer is not
    200: a shard whose leadership moves answers 503 until its next leader
    runs it."""
    deadline = time.time() + wait
    while True:
        try:
            c = http.client.HTTPConnection(gateway, timeout=10)
            c.request("GET", f"/counter/{key}")
            r = c.getresponse()
            value = (r.status, r.read()[:300].decode("utf-8", "replace").strip())
            c.close()
        except (OSError, http.client.HTTPException) as e:
            value = (None, f"{type(e).__name__}: {e}")
        if value[0] == 200 or time.time() > deadline:
            return value
        time.sleep(0.5)


def weight(shard):
    """How many increments a counter on `shard` gets in a round of the work."""
    return {1: 2, 2: 1}.get(shard % 4, 0)


def commits(statuses):
    """Each shard's commit index: the highest that a member reports."""
    out = {}
    for s in statuses.values():
        for g in s["shards"] if s else []:
            out[g["shard_id"]] = max(out.get(g["shard_id"], 0), g["local"]["commit_index"])
    return out


def shard_loads(samples, window):
    """What each shard committed over the last `window` seconds of `samples`,
    pairs of a time and the commit indexes then; None until they cover it
    (ADR 0206)."""
    now, last = samples[-1]
    old = [commit for at, commit in samples if at <= now - window]
    if not old:
        return None
    return {shard: index - old[-1].get(shard, index) for shard, index in last.items()}


def member_loads(loads, leaders, among):
    """The load of each member of `among`: the sum over the shards it leads."""
    out = dict.fromkeys(among, 0)
    for shard, leader in leaders.items():
        if leader in out:
            out[leader] += loads.get(shard, 0)
    return out


def apart(loads):
    """How far the least loaded member is below the most loaded, in percent
    of the latter."""
    most = max(loads.values(), default=0)
    return round((most - min(loads.values(), default=0)) * 100 / most, 1) if most else 0.0


def preferred(status_of_one):
    """Each shard's leader by the count rule alone: the `shard mod n`-th of
    its voters; shard 0 where it is."""
    out = {}
    for g in status_of_one["shards"]:
        voters = sorted(g["local"]["voters"])
        out[g["shard_id"]] = (voters[g["shard_id"] % len(voters)]
                              if g["shard_id"] and voters else g["leader_member_id"])
    return out


def leaders_of(statuses):
    """Each shard's leader as its own status says, None where no member
    says that it leads the shard."""
    out = {}
    for n, s in statuses.items():
        for g in s["shards"] if s else []:
            out.setdefault(g["shard_id"], None)
            if g["leader_member_id"] == n:
                out[g["shard_id"]] = n
    return out


def unsettled(statuses, among, removed=None):
    """What is not as it has to be in the statuses of the members `among`:
    each sees every shard led by one of them, with only them as voters and
    nobody still catching up, fully replicated on its leader, and the member
    `removed` gone. Where three or more zones are labeled, a shard's voters
    are three, in different zones (ADR 0202); else all of `among` vote."""
    out = []
    for n in among:
        s = statuses.get(n)
        if s is None:
            out.append(f"member {n} gave no status")
            continue
        book = {m["member_id"]: m for m in s["members"]}
        if removed is not None and book.get(removed, {}).get("persisted_phase") != "REMOVED":
            out.append(f"member {n} has member {removed} as "
                       f"{book.get(removed, {}).get('persisted_phase')}")
        zone = {m: book.get(m, {}).get("labels", {}).get("zone") for m in among}
        zoned = len({z for z in zone.values() if z}) >= 3
        for g in s["shards"]:
            voters, learners = sorted(g["local"]["voters"]), sorted(g["local"]["learners"])
            placed = (len({zone.get(v) for v in voters}) == 3 and set(voters + learners) == set(among)
                      if zoned else voters == sorted(among) and not learners)
            if not placed or g["leader_member_id"] not in voters:
                out.append(f"member {n}: shard {g['shard_id']} has voters {voters}, learners "
                           f"{learners}, leader {g['leader_member_id']}")
            if g["leader_member_id"] == n and g["under_replicated"] is not False:
                out.append(f"shard {g['shard_id']} is under-replicated on its leader {n}")
    return out


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--hosts", nargs="+", required=True, help="the members: SSH targets, or docker:CONTAINER")
    ap.add_argument("--join", required=True, help="the machine that joins: an SSH target, or docker:CONTAINER")
    ap.add_argument("--advertise", required=True, help="where the members reach it, as host:port")
    ap.add_argument("--zone", help="its failure zone, where the members have zones")
    ap.add_argument("--rate", type=float, default=60.0, help="increments per second")
    ap.add_argument("--workers", type=int, default=32)
    ap.add_argument("--window", type=float, default=60.0, help="the seconds a load covers")
    ap.add_argument("--quiet", type=float, default=75.0, help="how long no leadership moves, s")
    ap.add_argument("--wait", type=float, default=600.0, help="for each step to settle, s")
    a = ap.parse_args()

    ms = dict(member(h) for h in a.hosts)
    if len(ms) < 2:
        raise SystemExit(f"{len(ms)} members: the test needs two or more")
    first = status(a.hosts[0])
    if not first or first["metadata"]["leader_member_id"] not in ms:
        raise SystemExit("shard 0 has no leader among the members now; try again shortly")
    busy = [g["shard_id"] for g in first["shards"] if weight(g["shard_id"])]
    if len(first["shards"]) < 16:
        raise SystemExit(f"{len(first['shards'])} shards: the work needs 16 or more to spread")
    if ssh(a.join, "test -e /var/lib/kronik/cluster/member.json", check=False).returncode == 0:
        raise SystemExit(f"{a.join} is a member of a cluster already")
    gateways = [m["gateway"] for m in ms.values()]
    run = f"b{int(time.time()) % 1000000}"

    lock = threading.Lock()
    acks, sent, unanswered, failures, steps = {}, {}, [], [], {}
    stop = threading.Event()

    def repeat(i, key):
        until = time.time() + 120
        for n in itertools.count(i):
            through = tuple(gateways)
            code, text, _ = increment(through[n % len(through)], key, f"{run}-{i}")
            with lock:
                if code == 200:
                    acks.setdefault(key, []).append(text)
                    return
                if time.time() > until:
                    unanswered.append({"i": i, "key": key, "last": f"{code} {text[:200]}"})
                    return
            time.sleep(0.1)

    def counter_on_each(shards):
        """A counter on each of `shards`: counters are tried until each has
        one, since the cluster places an actor by a hash of its name."""
        found = {}
        for i in itertools.count():
            if len(found) == len(shards):
                return found
            if i > 400 * len(shards):
                raise SystemExit(f"no counter on shards {sorted(set(shards) - set(found))}")
            key = f"{run}c{i}"
            code, text, shard = increment(gateways[i % len(gateways)], key, f"{run}-find-{i}")
            if code == 200 and shard in shards and shard not in found:
                found[shard] = key
                sent[key], acks[key] = 1, [text]

    def work(pool, plan):
        start = time.time()
        for i in itertools.count():
            if stop.is_set():
                break
            time.sleep(max(0.0, start + i / a.rate - time.time()))
            send(pool, i, plan[i % len(plan)])
        for j, key in enumerate(sorted(set(plan))):
            send(pool, i + 1 + j, key)

    def send(pool, i, key):
        sent[key] = sent.get(key, 0) + 1
        pool.submit(repeat, i, key)

    samples, moved = [], [time.time(), None]

    def look(among):
        """The statuses of the members `among` now, into the samples."""
        with cf.ThreadPoolExecutor(len(among)) as pool:
            seen = dict(zip(among, pool.map(lambda n: status(ms[n]["host"]), among)))
        samples.append((time.time(), commits(seen)))
        leaders = leaders_of(seen)
        if leaders != moved[1]:
            moved[:] = [time.time(), leaders]
        return seen

    def settle(what, among, removed=None):
        """Waits until the members `among` are as [`unsettled`] wants them
        and no leadership has moved for --quiet seconds, with a full window
        of samples; the loads then."""
        deadline = time.time() + a.wait
        while True:
            seen = look(among)
            found = unsettled(seen, among, removed)
            loads = shard_loads(samples, a.window)
            quiet = time.time() - moved[0]
            if not found and loads is not None and quiet >= a.quiet:
                break
            if time.time() > deadline:
                raise SystemExit(f"{what}: after {a.wait} s: "
                                 f"{found[:5] or f'a leadership moved {quiet:.0f} s ago'}")
            time.sleep(3)
        leaders = moved[1]
        by_member = member_loads(loads, leaders, among)
        by_count = member_loads(loads, preferred(seen[among[0]]), among)
        with cf.ThreadPoolExecutor(len(among)) as pool:
            gauges = dict(zip(among, pool.map(lambda n: gauge(ms[n]["host"]), among)))
        own = {n: {m: g.get(m, 0.0) for m in among} for n, g in gauges.items() if g}
        steps[what] = {
            "answered": sum(map(len, acks.values())),
            "loads": by_member,
            "apart_percent": apart(by_member),
            "led_shards": {n: sorted(s for s, lead in leaders.items() if lead == n) for n in among},
            "by_shard_count": {"loads": by_count, "apart_percent": apart(by_count)},
            "gauge": {n: {"loads": g, "apart_percent": apart(g)} for n, g in own.items()},
        }
        print(f"{what}: {json.dumps(steps[what])}", flush=True)
        return steps[what]

    def judge(what, step, new):
        if not step["led_shards"][new]:
            raise SystemExit(f"{what}: member {new} leads no shard")
        views = {"the script": step["apart_percent"],
                 **{f"member {n}": g["apart_percent"] for n, g in step["gauge"].items()}}
        over = {who: percent for who, percent in views.items() if percent > 20}
        if over:
            raise SystemExit(f"{what}: the loads are more than 20 % apart: {over}")

    def scenario(pool):
        counters = counter_on_each(busy)
        plan = [counters[s] for s in busy for _ in range(weight(s))]
        print(f"run {run}: {len(ms)} members, {len(first['shards'])} shards, work on "
              f"{len(busy)} of them", flush=True)
        worker = threading.Thread(target=work, args=(pool, plan))
        worker.start()
        try:
            before = sorted(ms)
            settle("before the join", before)

            token = ssh(ms[before[0]]["host"], f"kronik cluster token --config {CONFIG}").stdout
            zone = f"--zone {a.zone} " if a.zone else ""
            ssh(a.join, f"kronik cluster join --config {CONFIG} --advertise {a.advertise} "
                f"--listen {a.advertise} {zone}--reason 'cluster-balance.py' \"$(cat)\" && "
                "systemctl start kronik", stdin=token.strip(), timeout=300)
            new, joined = member(a.join)
            ms[new] = joined
            gateways.append(joined["gateway"])
            judge("after the join", settle("after the join", sorted(ms)), new)

            gateways.remove(joined["gateway"])
            ssh(a.join, f"kronik cluster leave --config {CONFIG} --reason 'cluster-balance.py'",
                timeout=600)
            ssh(a.join, "systemctl stop kronik", timeout=300)
            del ms[new]
            settle("after the leave", before, removed=new)
        finally:
            stop.set()
            worker.join()

    with cf.ThreadPoolExecutor(a.workers) as pool:
        try:
            scenario(pool)
        except (SystemExit, subprocess.TimeoutExpired, ValueError) as e:
            failures.append({"cluster": str(e)})
        finally:
            stop.set()

    for key, n in sorted(sent.items()):
        got = sorted(acks.get(key, []), key=lambda t: int(t) if t.isdigit() else -1)
        if got != [str(v) for v in range(1, n + 1)]:
            failures.append({"actor": f"counter/{key}", "increments": n, "answers": got[-5:]})
            continue
        value = read(gateways[0], key)
        if value != (200, str(n)):
            failures.append({"actor": f"counter/{key}", "increments": n, "counter": value})

    print(json.dumps({
        "run": run,
        "steps": steps,
        "increments": sum(sent.values()),
        "unanswered": unanswered[:10],
        "failures": failures[:20],
    }, indent=1))
    sys.exit(1 if failures or unanswered else 0)


if __name__ == "__main__":
    main()
