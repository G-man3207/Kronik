#!/usr/bin/env python3
"""The cluster's engine test (M19, ADR 0203, #2001): the members' binary is
changed to one of another engine, one member at a time and by hand's steps,
while actors on every shard increment, send to and call each other. Every
shard must switch engines once, in its own log, on its own check.

Usage: python3 scripts/cluster-engine.py --hosts SSH_TARGET... --binary PATH [options]

Needs the cluster that scripts/cluster-leave.py needs: three or more members
on one engine, each reachable as `ssh SSH_TARGET` (root: the member's
service, `kronik`, is stopped and started, and /usr/local/bin/kronik is
replaced), and the test guest (its `counter` kind) deployed. Every member
needs at --binary a `kronik` of another engine than the one that runs:
`kronik --version` names it. This machine must reach every member's gateway
at the address the member advertises. Only SSH targets: it does not run in
scripts/cluster-docker.py's containers, which have one binary.

Requests go at --rate a second through every member's gateway in turn, each
with an `Idempotency-Key` of its own and repeated until it is answered:
increments of --keys counters, messages from as many counters to as many
others (`forward`), and calls from as many to as many others (`call`), so
that every shard's log holds inputs from other shards. Then, for each member,
the one that leads shard 0 last:

1. another member drains it (`kronik node drain`);
2. `--binary upgrade check` runs on it next to its daemon, and must pass for
   every shard, with a report for each;
3. its service is stopped, /usr/local/bin/kronik becomes --binary, and the
   service is started;
4. once it has caught up, its drain is ended and its shards return.

After the first member, that member is stopped for --control seconds: its
shards have switched, the other members still run the old engine, and each
of them must refuse a shard with `ENGINE_VERSION_MISMATCH`. The test fails
when

- a command fails, or a check does not pass or does not cover every shard,
- within --wait seconds a member has not caught up, or a shard is not back
  with its preferred leader while that member leads no shard (one that
  leads can carry more than the shard's leader, and then the shard stays,
  ADR 0206),
- no member refused a switched shard while the first member was stopped,
- a request has no answer within --patience seconds,
- a counter's answers are not 1, 2, ... up to its requests, each once, or a
  counter is not what was sent to it (an acknowledged request was lost, or
  one ran twice); a call may time out while its callee's shard has no
  leader on its engine, and then its callee may run later or not at all, or
- on any member, a shard's log has a turn of another engine than the
  shard's at that place, which only an `EngineUpgrade` record from that
  engine changes; or a shard with turns is not the new engine's at its end.

The members stay on the new engine. The old binary is kept as
/usr/local/bin/kronik.before-engine-test.

With --roll one `kronik upgrade roll` changes the members in place of the
steps above, without the control (#2003, ADR 0212). It runs on the leader
of shard 0, except with --fault health, when it runs on the member whose
daemon fails. That host must reach every other member as root with `ssh`
at the host the member advertises. The roll's result must show every
member drained, checked, switched and healthy, its drain ended and healthy
again, before the next member begins, in the order above. With --fault the
second member in that order fails: `check` makes its `kronik upgrade check`
report a behavior change, and `health` keeps its daemon from starting on the
new binary. The roll must then stop at that step and roll back, and every
member run the old engine again, with every shard's log as above. For the
run, the fault replaces --binary on that member's host with a script that
runs the binary otherwise. The old binary is kept as
/usr/local/bin/kronik.before-roll.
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

READ_LOGS = r'''
"""Prints every shard's turns by engine and its engine upgrades, from the
member's log segments. A segment is a header and entries of `len, crc, lsn,
kind, payload` (crates/kronik-log); TurnBegin is kind 1 with its engine in
field 4, TurnRecord kind 3 with it in field 5, EngineUpgrade kind 13."""
import glob, json, os, struct, sys

def fields(buf):
    out, i = {}, 0
    while i < len(buf):
        tag, shift = 0, 0
        while True:
            b = buf[i]; i += 1
            tag |= (b & 0x7f) << shift; shift += 7
            if b < 0x80: break
        number, wire = tag >> 3, tag & 7
        if wire == 0:
            value, shift = 0, 0
            while True:
                b = buf[i]; i += 1
                value |= (b & 0x7f) << shift; shift += 7
                if b < 0x80: break
        elif wire == 2:
            size, shift = 0, 0
            while True:
                b = buf[i]; i += 1
                size |= (b & 0x7f) << shift; shift += 7
                if b < 0x80: break
            value = buf[i:i + size]; i += size
        elif wire == 1:
            value = buf[i:i + 8]; i += 8
        elif wire == 5:
            value = buf[i:i + 4]; i += 4
        else:
            raise ValueError(f"wire type {wire}")
        out.setdefault(number, value)
    return out

def records(log):
    for path in sorted(glob.glob(os.path.join(log, "*.seg"))):
        image = open(path, "rb").read()
        if image[:4] != b"KRNK":
            raise SystemExit(f"{path}: not a log segment")
        expected, = struct.unpack_from("<Q", image, 8)
        branch, = struct.unpack_from("<I", image, 16)
        off = 20 + branch + 4
        while off + 17 <= len(image):
            size, _crc, lsn, kind = struct.unpack_from("<IIQB", image, off)
            if lsn != expected or off + 17 + size > len(image):
                break  # the footer, or the end of the active segment
            yield lsn, kind, image[off + 17:off + 17 + size]
            expected, off = lsn + 1, off + 17 + size

data, out = sys.argv[1], {}
shards = [(0, data)] + sorted((int(s), os.path.join(data, "shards", s))
                              for s in os.listdir(os.path.join(data, "shards")))
for shard, directory in shards:
    # In LSN order: ["turns", engine, first, last] and
    # ["upgrade", from, to, lsn, checked_through].
    events = []
    for lsn, kind, payload in records(os.path.join(directory, "branches/main/log")):
        if kind in (1, 3):
            engine = fields(payload).get(4 if kind == 1 else 5, b"").decode()
            if events and events[-1][:2] == ["turns", engine]:
                events[-1][3] = lsn
            else:
                events.append(["turns", engine, lsn, lsn])
        elif kind == 13:
            f = fields(payload)
            events.append(["upgrade", f.get(2, b"").decode(), f.get(3, b"").decode(), lsn,
                           f.get(6, 0)])
    out[shard] = events
print(json.dumps(out))
'''


def ssh(host, cmd, check=True, timeout=60, stdin=None):
    r = subprocess.run(cluster_member.argv(host, cmd), input=stdin,
                       capture_output=True, text=True, timeout=timeout)
    if check and r.returncode != 0:
        raise SystemExit(f"ssh {host} {cmd!r} failed: {(r.stdout + r.stderr).strip()[-2000:]}")
    return r


def members(hosts):
    out = {}
    for h in hosts:
        identity = json.loads(ssh(h, "cat /var/lib/kronik/cluster/member.json").stdout)
        out[identity["node"]] = {"host": h, "gateway": identity["gateway"]}
    return out


def status(host):
    try:
        return json.loads(ssh(host, "kronik cluster status", check=False).stdout)
    except (ValueError, subprocess.TimeoutExpired):
        return None


def engine(host, binary):
    lines = ssh(host, f"{binary} --version").stdout.split("\n")
    found = [line.split(" ", 1)[1] for line in lines if line.startswith("engine ")]
    if len(found) != 1:
        raise SystemExit(f"{host}: {binary} --version names no engine")
    return found[0]


def request(gateway, method, path, body=b"", key=None, timeout=10.0):
    try:
        c = http.client.HTTPConnection(gateway, timeout=timeout)
        c.request(method, path, body=body, headers={"Idempotency-Key": key} if key else {})
        r = c.getresponse()
        out = (r.status, r.read()[:300].decode("utf-8", "replace"))
        c.close()
        return out
    except (OSError, http.client.HTTPException) as e:
        return None, f"{type(e).__name__}: {e}"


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
            if not drained and shard and leader != prefers and prefers not in leading:
                out.append(f"member {n} sees member {leader} lead shard {shard}")
            if leader is None:
                out.append(f"member {n} sees no leader of shard {shard}")
    return out


def behind(statuses):
    """The shards that their leaders do not report as fully replicated."""
    return [f"shard {g['shard_id']}" for n, s in statuses.items() if s for g in s["shards"]
            if g["leader_member_id"] == n and g["under_replicated"] is not False]


def engines(statuses, engine):
    """The members whose daemon does not run `engine`, as each one says."""
    return [f"member {n} runs {m.get('engine_version')}" for n, s in statuses.items() if s
            for m in s["members"] if m["member_id"] == n and m.get("engine_version") != engine]


FORWARD = ["drain", "check", "switch", "health", "undrain", "health"]
CODES = {"check": "ENGINE_UPGRADE_DIVERGED", "health": "UNAVAILABLE"}


def roll_faults(result, order, fault, old, new):
    """What is wrong with the result of `kronik upgrade roll` over the members
    in `order`: without a fault, every step of each member in turn, passed;
    with one, the second member's step `fault` failed and stopped the roll,
    and its rollback brought every member back to `old`, none drained."""
    out = []
    expected = [(m, action, True) for m in order for action in FORWARD]
    if fault:
        expected = expected[:len(FORWARD) + FORWARD.index(fault) + 1]
        expected[-1] = (order[1], fault, False)
    done = [(s["member_id"], s["action"], s["ok"]) for s in result["steps"] if not s["rollback"]]
    if done != expected:
        out.append(f"the roll's steps were {done}, not {expected}")
    back = [s for s in result["steps"] if s["rollback"]]
    if bool(back) != bool(fault) or not all(s["ok"] for s in back):
        out.append(f"the rollback's steps were {back}")
    outcome = "rolled_back" if fault else "completed"
    if result["outcome"] != outcome:
        out.append(f"the roll's outcome is {result['outcome']}, not {outcome}")
    code = (result.get("error") or {}).get("error", {}).get("code")
    if code != CODES.get(fault):
        out.append(f"the roll's error is {code}, not {CODES.get(fault)}")
    if fault == "health":
        local = [m["member_id"] for m in result["members"] if m["host"] == "local"]
        if local != [order[1]]:
            out.append(f"the roll ran on {local}, not on failed member {order[1]}")
    engine = old if fault else new
    for m in result["members"]:
        if m["engine"] != engine or m["drained"]:
            out.append(f"the roll leaves member {m['member_id']} on {m['engine']}"
                       f"{', drained' if m['drained'] else ''}")
    return out


def fault_script(fault, real):
    """A stand-in for the new binary on one member's host that runs `real`,
    except that its `upgrade check` reports a behavior change (`check`), or
    its daemon does not start (`health`)."""
    if fault == "check":
        case = (f'*" upgrade check "*) engine=$({real} --version | sed -n "s/^engine //p")\n'
                '  printf \'{"to_engine":"%s","passed":false,"turns":0,'
                '"code":"ENGINE_UPGRADE_DIVERGED"}\\n\' "$engine"; exit 1;;\n')
    else:
        case = '*" serve "*) echo "cluster-engine.py: a daemon that fails" >&2; exit 1;;\n'
    return f'#!/bin/sh\ncase " $* " in\n{case}esac\nexec {real} "$@"\n'


def log_faults(member, logs, new):
    """What is wrong with the engines in a member's copy of each shard's log:
    a shard runs one engine at a time, and changes it with a record."""
    out = []
    for shard, events in sorted(logs.items(), key=lambda kv: int(kv[0])):
        where, engine = f"member {member}, shard {shard}", None
        for event in events:
            if event[0] == "turns":
                if engine not in (None, event[1]):
                    out.append(f"{where}: turns of {event[1]} from lsn {event[2]}, and the "
                               f"shard's engine was {engine}")
                engine = event[1]
            else:
                _, was, becomes, lsn, checked_through = event
                if engine not in (None, was):
                    out.append(f"{where}: the upgrade at {lsn} is from {was}, and the shard's "
                               f"engine was {engine}")
                if not 0 < checked_through < lsn:
                    out.append(f"{where}: the upgrade at {lsn} names a check through "
                               f"{checked_through}")
                engine = becomes
        if engine not in (None, new):
            out.append(f"{where}: the shard is still {engine}'s")
    return out


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--hosts", nargs="+", required=True, help="the members: SSH targets")
    ap.add_argument("--binary", required=True, help="on every member, a kronik of another engine")
    ap.add_argument("--keys", type=int, default=64, help="counters of each role, spread over the shards")
    ap.add_argument("--rate", type=float, default=20.0, help="new requests per second")
    ap.add_argument("--workers", type=int, default=32)
    ap.add_argument("--timeout", type=float, default=10.0, help="the client's timeout, s")
    ap.add_argument("--patience", type=float, default=180.0, help="how long a request is repeated, s")
    ap.add_argument("--before", type=float, default=15.0, help="requests before the first member, s")
    ap.add_argument("--control", type=float, default=20.0, help="how long the first member is stopped, s")
    ap.add_argument("--wait", type=float, default=180.0, help="for a member or its shards to return, s")
    ap.add_argument("--roll", action="store_true",
                    help="change the members with one `kronik upgrade roll`")
    ap.add_argument("--fault", choices=sorted(CODES),
                    help="with --roll: the second member's step that fails (health runs the roll there)")
    a = ap.parse_args()
    if a.fault and not a.roll:
        ap.error("--fault needs --roll")

    ms = members(a.hosts)
    if len(ms) < 3:
        raise SystemExit(f"{len(ms)} members: the test needs three or more to stop one")
    s = status(a.hosts[0])
    moving = [g["shard_id"] for g in s["shards"] if g["shard_id"] and g["leader_member_id"]
              != sorted(g["local"]["voters"])[g["shard_id"] % len(g["local"]["voters"])]] if s else []
    if not s or moving:
        raise SystemExit(f"shards {moving} are not with their preferred leaders; wait for the "
                         "cluster to settle")
    first_leader = s["metadata"]["leader_member_id"]
    shard_count = len(s["shards"])
    olds = {engine(m["host"], "kronik") for m in ms.values()}
    news = {engine(m["host"], a.binary) for m in ms.values()}
    if len(olds) != 1 or len(news) != 1 or olds == news:
        raise SystemExit(f"the members run {sorted(olds)} and have {sorted(news)} at {a.binary}: "
                         "the test needs one engine that runs and one other to change to")
    old, new = olds.pop(), news.pop()
    final = old if a.fault else new
    order = sorted(ms, key=lambda n: (n == first_leader, n))
    gateways = [m["gateway"] for m in ms.values()]
    run = f"e{int(time.time()) % 1000000}"
    print(f"run {run}: {old} -> {new}, members {order}, {shard_count} shards", flush=True)

    lock = threading.Lock()
    acks, sent, received, calls, unanswered, failures, steps = {}, {}, {}, {}, [], [], []
    stop = threading.Event()

    def plan(i):
        """The request `i`: the counter it is sent to, its operation, its
        body, and the counter that a message or a call from it reaches."""
        k = i // 4 % a.keys
        if i % 4 < 2:
            return f"{run}k{k}", "increment", b"", None
        if i % 4 == 2:
            return f"{run}s{k}", "forward", f"{run}t{k}".encode(), f"{run}t{k}"
        return f"{run}c{k}", "call", f"counter/{run}u{k} increment".encode(), f"{run}u{k}"

    def one(i):
        key, op, body, to = plan(i)
        until = time.time() + a.patience
        for n in itertools.count(i):
            code, text = request(gateways[n % len(gateways)], "POST", f"/counter/{key}/{op}",
                                 body=body, key=f"{run}-{i}", timeout=a.timeout)
            with lock:
                if code == 200:
                    acks.setdefault(key, []).append(text.strip())
                    if op == "forward":
                        received[to] = received.get(to, 0) + 1
                    return
                if time.time() > until:
                    unanswered.append({"i": i, "key": key, "last": f"{code} {text[:200]}"})
                    return
            time.sleep(0.2)

    def answered():
        with lock:
            return sum(map(len, acks.values()))

    def load(pool):
        start, i = time.time(), 0
        while not stop.is_set():
            time.sleep(max(0.0, start + i / a.rate - time.time()))
            send(pool, i)
            i += 1
        for last in range(i, i + 4 * a.keys):
            send(pool, last)

    def send(pool, i):
        key = plan(i)[0]
        sent[key] = sent.get(key, 0) + 1
        pool.submit(one, i)

    def ask(nodes):
        with cf.ThreadPoolExecutor(len(nodes)) as pool:
            return dict(zip(nodes, pool.map(lambda n: status(ms[n]["host"]), nodes)))

    def until(what, check, nodes=None):
        deadline = time.time() + a.wait
        while True:
            found = check(ask(nodes or list(ms)))
            if not found:
                return
            if time.time() > deadline:
                raise SystemExit(f"{what}: after {a.wait} s: {found[:5]}")
            time.sleep(1)

    def drain(node, by, *args):
        r = ssh(ms[by]["host"], f"kronik --json node drain {node} {' '.join(args)} "
                "--reason 'cluster-engine.py'", check=False, timeout=240)
        if r.returncode != 0:
            raise SystemExit(f"node drain {node} {args}: {(r.stdout + r.stderr).strip()[-2000:]}")

    def check(node):
        host = ms[node]["host"]
        r = ssh(host, f"{a.binary} --json upgrade check --window 6h "
                "--config /etc/kronik/kronik.toml", check=False, timeout=900)
        try:
            v = json.loads(r.stdout)
        except ValueError:
            raise SystemExit(f"member {node}: upgrade check: {(r.stdout + r.stderr)[-2000:]}")
        covered = [c["shard"] for c in v.get("shards", []) if c["passed"] and c.get("report_path")]
        if r.returncode != 0 or not v["passed"] or covered != list(range(shard_count)):
            raise SystemExit(f"member {node}: the check did not pass for every shard: "
                             f"{json.dumps(v)[-2000:]}")
        return {"root_inputs": sum(c["root_inputs"] for c in v["shards"]),
                "turns": sum(c["turns"] for c in v["shards"]),
                "from": sorted({c["from_engine"] for c in v["shards"]})}

    def led_by(node, seen):
        return sorted(g["shard_id"] for g in seen["shards"] if g["leader_member_id"] == node)

    def change(node):
        host, others = ms[node]["host"], [n for n in ms if n != node]
        step = {"member": node, "led": led_by(node, status(host) or {"shards": []})}
        drain(node, others[0])
        step["check"] = check(node)
        ssh(host, "systemctl stop kronik && cp -p /usr/local/bin/kronik "
            f"/usr/local/bin/kronik.before-engine-test && install -m 755 {a.binary} "
            "/usr/local/bin/kronik && systemctl start kronik", timeout=300)
        until(f"member {node} on {new}", lambda seen: wrong(seen, node, True) + behind(seen))
        drain(node, others[0], "--end")
        until(f"member {node}'s shards", lambda seen: wrong(seen, node, False) + behind(seen))
        step["answered"] = answered()
        steps.append(step)
        print(f"member {node} runs {new}: {json.dumps(step)}", flush=True)

    def control(node):
        """The first member's shards have switched and the others run the
        old engine: without it, each of them refuses a shard."""
        host, others = ms[node]["host"], [n for n in ms if n != node]
        since = ssh(host, "date '+%Y-%m-%d %H:%M:%S'").stdout.strip()
        ssh(host, "systemctl stop kronik", timeout=300)
        time.sleep(a.control)
        refused = {}
        for n in others:
            journal = ssh(ms[n]["host"], f"journalctl -u kronik --since '{since}' --no-pager "
                          "| grep ENGINE_VERSION_MISMATCH | grep -o 'shard=[0-9]*' | sort -u",
                          check=False).stdout.split()
            refused[n] = sorted(int(line.split("=")[1]) for line in journal)
        ssh(host, "systemctl start kronik")
        steps.append({"control": node, "stopped_s": a.control, "refused": refused})
        print(f"member {node} was stopped: the others refused {refused}", flush=True)
        if not any(refused.values()):
            raise SystemExit(f"no member refused a shard of {new} while member {node} was stopped")
        until(f"member {node}'s shards after the control",
              lambda seen: wrong(seen, node, False) + behind(seen))

    def roll():
        time.sleep(a.before)
        for i, node in enumerate(order):
            change(node)
            if i == 0 and a.control > 0:
                control(node)

    def rolled():
        """One `kronik upgrade roll`, with the fault on the second member's
        host for its run."""
        time.sleep(a.before)
        faulted = ms[order[1]]["host"] if a.fault else None
        if faulted:
            ssh(faulted, f"mv {a.binary} {a.binary}.real && cat > {a.binary} && "
                f"chmod 755 {a.binary}", stdin=fault_script(a.fault, f"{a.binary}.real"))
        try:
            host = faulted if a.fault == "health" else ms[first_leader]["host"]
            r = ssh(host, f"kronik --json upgrade roll --binary {a.binary} "
                    "--reason 'cluster-engine.py'", check=False, timeout=7200)
        finally:
            if faulted:
                ssh(faulted, f"mv {a.binary}.real {a.binary}")
        try:
            result = json.loads(r.stdout)
        except ValueError:
            raise SystemExit(f"upgrade roll: {(r.stdout + r.stderr).strip()[-2000:]}")
        steps.append({"roll": result["outcome"], "error": result.get("error"), "steps": [
            f"{s['member_id']} {s['action']}{' (rollback)' if s['rollback'] else ''}"
            f"{'' if s['ok'] else ' failed'}" for s in result["steps"]]})
        print(f"upgrade roll: {json.dumps(steps[-1])}", flush=True)
        problems = roll_faults(result, order, a.fault, old, new)
        if problems:
            raise SystemExit(f"upgrade roll: {problems}")
        until(f"every member on {final}", lambda seen: engines(seen, final) + behind(seen))

    with cf.ThreadPoolExecutor(a.workers) as pool:
        loader = threading.Thread(target=load, args=(pool,))
        loader.start()
        try:
            rolled() if a.roll else roll()
        except (SystemExit, subprocess.TimeoutExpired, ValueError) as e:
            failures.append({"cluster": str(e)})
        finally:
            stop.set()
            loader.join()

    def counter(key):
        """The counter's answer, from whichever gateway gives one."""
        for n in range(3 * len(gateways)):
            code, text = request(gateways[n % len(gateways)], "GET", f"/counter/{key}")
            if code == 200:
                break
            time.sleep(1)
        return f"{code} {text.strip()[:200]}"

    timed_out = 0
    for key, n in sorted(sent.items()):
        got = acks.get(key, [])
        if key.startswith(f"{run}c"):
            replies = sorted(int(t.split()[1]) for t in got if t.startswith("reply "))
            errors = [t for t in got if not t.startswith("reply ")]
            timed_out += len(errors)
            calls[f"{run}u{key[len(run) + 1:]}"] = (replies, len(errors))
            if len(got) != n or any(t != "error CallError::Timeout" for t in errors):
                failures.append({"actor": f"counter/{key}", "requests": n, "answers": got[:50]})
            continue
        got = sorted(got, key=lambda t: int(t) if t.isdigit() else -1)
        if got != [str(v) for v in range(1, n + 1)]:
            failures.append({"actor": f"counter/{key}", "requests": n, "answers": got[:50]})
        elif counter(key) != f"200 {n}":
            failures.append({"actor": f"counter/{key}", "requests": n, "counter": counter(key)})
    for key, (replies, errors) in sorted(calls.items()):
        answer = counter(key)
        value = int(answer[4:]) if answer.startswith("200 ") and answer[4:].isdigit() else -1
        if len(set(replies)) != len(replies) or not (
                replies[-1:] <= [value] and len(replies) <= value <= len(replies) + errors):
            failures.append({"actor": f"counter/{key}", "replies": replies, "timeouts": errors,
                             "counter": answer})
    deadline = time.time() + 60
    while True:
        late = {key: counter(key) for key, n in sorted(received.items())
                if counter(key) != f"200 {n}"}
        if not late or time.time() > deadline:
            break
        time.sleep(1)
    failures += [{"actor": f"counter/{key}", "received": received[key], "counter": got}
                 for key, got in late.items()]

    logs = {}
    if not any("cluster" in failure for failure in failures):
        for node, m in ms.items():
            read = ssh(m["host"], "python3 - /var/lib/kronik", stdin=READ_LOGS, check=False)
            if read.returncode != 0:
                failures.append({"logs": f"member {node}: {read.stderr.strip()[-500:]}"})
                continue
            logs[node] = json.loads(read.stdout)
            failures += [{"log": fault} for fault in log_faults(node, logs[node], final)]
    switched = {shard: [e[1:4] for e in events if e[0] == "upgrade"]
                for shard, events in
                sorted(next(iter(logs.values()), {}).items(), key=lambda kv: int(kv[0]))}

    print(json.dumps({
        "run": run,
        "from_engine": old,
        "to_engine": new,
        "fault": a.fault,
        "steps": steps,
        "requests": sum(sent.values()),
        "calls_timed_out": timed_out,
        "engine_upgrades_by_shard": switched,
        "unanswered": unanswered[:10],
        "failures": failures[:20],
    }, indent=1))
    sys.exit(1 if failures or unanswered else 0)


if __name__ == "__main__":
    main()
