#!/usr/bin/env python3
"""The cluster's partition test (M16, #1077): forwards between actors sent
round-robin to every member's gateway while the leader of shard 0 is cut off
from the other members, with the invariants checked afterwards.

Usage: python3 scripts/cluster-partition.py --hosts SSH_TARGET... [options]

Needs a running cluster of three or more members, each reachable as
`ssh SSH_TARGET` (root: the cut is made with iptables), with its data in
/var/lib/kronik and the test guest (tests/guests/test-actor, its `counter`
kind) deployed. This machine must reach every member's gateway at the
address the member advertises.

Each forward is `POST /counter/<sender>/forward` with the receiver's key as
its body and an `Idempotency-Key` of its own; on any answer but 200, or no
answer within --timeout, it goes again with the same key to the next
gateway. After --partition-at seconds the leader of shard 0 drops all
traffic to and from the other members for --partition-for seconds; the heal
is scheduled on that member (systemd-run) before the cut, so a lost SSH
session cannot leave it cut off. The test fails when

- the forwards finish before the cut, the isolation command fails, or no
  forwarding attempt overlaps the confirmed partition, or
- a sender's or receiver's counter is not exactly --step times the forwards
  it sent or received (each arrives exactly once), or
- an attempt waited longer than --max-wait seconds for its answer: a member
  must give up on a leader it no longer hears from within an election
  timeout (ADR 0172), not at the client's timeout, or
- a forward still has no answer two minutes after the cut healed.

Every attempt is written to --out as a JSON line (gateway, times, status,
turn id, answer), so a slow one can be traced to the member that held it.
The report's cut_at_s is null without a confirmed cut. Overlap counts from
the command's success until the earliest the scheduled heal could run:
--partition-for seconds after starting the command, not after its return.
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

CHAIN = "KRONIK-PARTITION"


def ssh(host, cmd):
    r = subprocess.run(cluster_member.argv(host, cmd),
                       check=False, capture_output=True, text=True, timeout=60)
    if r.returncode != 0:
        raise SystemExit(f"ssh {host} {cmd!r} failed: {r.stderr.strip()}")
    return r.stdout


def members(hosts):
    out = {}
    for h in hosts:
        m = json.loads(ssh(h, "cat /var/lib/kronik/cluster/member.json"))
        out[m["node"]] = {"host": h, "ip": m["advertise"].rsplit(":", 1)[0],
                          "gateway": m["gateway"]}
    return out


def cut_off(host, peers, seconds):
    rules = "".join(f"iptables -A {CHAIN} -s {p} -j DROP && iptables -A {CHAIN} -d {p} -j DROP && "
                    for p in peers)
    heal = (f"iptables -D INPUT -j {CHAIN}; iptables -D OUTPUT -j {CHAIN}; "
            f"iptables -F {CHAIN}; iptables -X {CHAIN}")
    ssh(host, f"systemd-run --quiet --on-active={seconds} --unit=kronik-heal-{int(time.time())} "
              f"/bin/sh -c '{heal}' && iptables -N {CHAIN} && {rules}"
              f"iptables -I INPUT -j {CHAIN} && iptables -I OUTPUT -j {CHAIN}")


def request(gateway, method, path, body=None, key=None, timeout=10.0):
    rec = {"gw": gateway, "t0": time.time()}
    try:
        c = http.client.HTTPConnection(gateway, timeout=timeout)
        c.request(method, path, body=body,
                  headers={"Idempotency-Key": key} if key else {})
        r = c.getresponse()
        rec.update(status=r.status, turn=r.getheader("kronik-turn-id"),
                   body=r.read()[:300].decode("utf-8", "replace"))
        c.close()
    except (OSError, http.client.HTTPException) as e:
        rec.update(status=None, error=f"{type(e).__name__}: {e}")
    rec["t1"] = time.time()
    return rec


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--hosts", nargs="+", required=True, help="the members: SSH targets, or docker:CONTAINER")
    ap.add_argument("--count", type=int, default=2000, help="forwards")
    ap.add_argument("--rate", type=float, default=40.0, help="new forwards per second")
    ap.add_argument("--workers", type=int, default=16)
    ap.add_argument("--keys", type=int, default=48, help="senders, and as many receivers")
    ap.add_argument("--timeout", type=float, default=10.0, help="the client's timeout, s")
    ap.add_argument("--partition-at", type=float, default=15.0)
    ap.add_argument("--partition-for", type=int, default=40)
    ap.add_argument("--step", type=int, default=1, help="what one increment adds")
    ap.add_argument("--max-wait", type=float, default=3.0)
    ap.add_argument("--out", default="partition-attempts.jsonl")
    a = ap.parse_args()
    if a.count <= 0 or a.partition_for <= 0:
        ap.error("--count and --partition-for must be positive")
    if a.partition_at < 0:
        ap.error("--partition-at must not be negative")

    ms = members(a.hosts)
    if len(ms) < 3:
        raise SystemExit(f"{len(ms)} members: a partition needs three or more")
    status = json.loads(ssh(a.hosts[0], "kronik cluster status"))
    lead = status["metadata"]["leader_member_id"]
    if lead not in ms:
        raise SystemExit(f"shard 0 has no leader among {sorted(ms)} now; try again shortly")
    peers = [m["ip"] for n, m in ms.items() if n != lead]
    gateways = [ms[n]["gateway"] for n in sorted(ms)]
    run = f"p{int(time.time()) % 1000000}"
    print(f"run {run}: member {lead} leads shard 0; cut scheduled after {a.partition_at}s",
          flush=True)

    lock = threading.Lock()
    start = time.time()
    # Every forward has an answer once the cut has healed and a leader is
    # elected; one still without one by then fails the run.
    deadline = start + a.count / a.rate + a.partition_at + a.partition_for + 120
    unanswered: list[int] = []

    def sender(i):
        return f"{run}s{i % a.keys}"

    def receiver(i):
        return f"{run}r{(i * 7) % a.keys}"

    def forward(i):
        n = 0
        while True:
            rec = request(gateways[(i + n) % len(gateways)], "POST",
                          f"/counter/{sender(i)}/forward", receiver(i),
                          key=f"{run}-{i}", timeout=a.timeout)
            rec.update(i=i, n=n)
            with lock:
                log.write(json.dumps(rec) + "\n")
            if rec["status"] == 200:
                return
            if time.time() > deadline:
                with lock:
                    unanswered.append(i)
                return
            n += 1
            time.sleep(0.1)

    def send_all():
        with cf.ThreadPoolExecutor(a.workers) as pool:
            futures = []
            for i in range(a.count):
                time.sleep(max(0.0, start + i / a.rate - time.time()))
                futures.append(pool.submit(forward, i))
            for f in futures:
                f.result()

    cut_at = None
    partition_error = None
    with open(a.out, "w") as log, cf.ThreadPoolExecutor(1) as worker:
        sending = worker.submit(send_all)
        cf.wait([sending], timeout=a.partition_at)
        if sending.done():
            partition_error = "forwarding finished before the scheduled cut"
        else:
            earliest_heal = time.time() + a.partition_for
            try:
                cut_off(ms[lead]["host"], peers, a.partition_for)
                cut_at = time.time()
            except (SystemExit, OSError, subprocess.TimeoutExpired) as e:
                partition_error = str(e)
        sending.result()

    want: dict[str, int] = {}
    for i in range(a.count):
        for k in (sender(i), receiver(i)):
            want[k] = want.get(k, 0) + a.step
    settle = time.time() + 120
    while True:
        wrong = []
        for k, n in want.items():
            r = request(gateways[0], "GET", f"/counter/{k}")
            body = r.get("body", "") if r["status"] == 200 else ""
            got = int(body) if body.isdigit() else None
            if got != n:
                wrong.append({"actor": f"counter/{k}", "counter": got, "want": n})
        if not wrong or time.time() > settle:
            break
        time.sleep(2)

    with open(a.out) as log:
        attempts = [json.loads(line) for line in log]
    overlap = 0
    if cut_at is not None:
        if cut_at < earliest_heal:
            overlap = sum(r["t0"] < earliest_heal and r["t1"] > cut_at for r in attempts)
        if not overlap:
            partition_error = "no forwarding attempt overlapped the confirmed partition"
    slow = sorted((r for r in attempts if r["t1"] - r["t0"] > a.max_wait), key=lambda r: r["t0"])
    waits = sorted(r["t1"] - r["t0"] for r in attempts)
    print(json.dumps({
        "run": run,
        "leader_cut_off": lead if cut_at is not None else None,
        "cut_at_s": round(cut_at - start, 2) if cut_at is not None else None,
        "overlapping_attempts": overlap,
        "partition_error": partition_error,
        "forwards": a.count,
        "attempts": len(attempts),
        "longest_wait_s": round(waits[-1], 2),
        "p99_wait_s": round(waits[int(len(waits) * 0.99)], 2),
        "slow": [{k: r.get(k) for k in ("i", "n", "gw", "status", "error")} |
                 {"took_s": round(r["t1"] - r["t0"], 2)} for r in slow],
        "unanswered": sorted(unanswered),
        "exactly_once": not wrong,
        "wrong": wrong[:10],
    }, indent=1))
    sys.exit(1 if not overlap or wrong or slow or unanswered else 0)


if __name__ == "__main__":
    main()
