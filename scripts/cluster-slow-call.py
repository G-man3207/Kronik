#!/usr/bin/env python3
"""The cluster's slow-callee test (M16, #1081): a call to an actor of another
shard whose turn queues longer than the cluster port's 10 s answer timeout,
on a real cluster.

Usage: python3 scripts/cluster-slow-call.py --hosts SSH_TARGET... [options]

Needs a running cluster of two or more members whose shards are led by more
than one of them, each reachable as `ssh SSH_TARGET`, with the test guest
(tests/guests/test-actor, its `counter` kind) deployed, an effect timeout
for `counter` longer than the test's turns (`kronik limits set counter
--effect-timeout 60s`), and a grant of `http:<--serve-host>` to `counter`.
This machine serves the slow answers on port 80 of --serve-host (a fetch
may not name another port) and must reach every member's gateway at the
address the member advertises.

The callee, counter/<run>b, gets two `fetch` turns of --turn seconds each
from an HTTP server here that answers after that long. Then
counter/<run>a<i>, on a shard another member leads, calls `increment` on
it: the call queues behind both. Alongside, another counter/<run>a<i> on
such a shard sends it `increment` through its outbox. Then the callee gets
two more such turns, which queue behind the call and the message. The test
fails when

- the call's answer took more than --slack seconds longer than the two
  turns ahead of it: a call whose answer outlasts a network timeout and is
  sent again waits behind the turns queued meanwhile (#1081), or
- the call took less than 10 s, so it did not test that, or
- the callee's counter did not go up by exactly two increments (--step
  each) once both inputs arrived: the call and the message each ran once.
"""

import argparse
import concurrent.futures as cf
import http.client
import http.server
import json
import subprocess
import sys
import threading
import time

import cluster_member


def ssh(host, cmd):
    r = subprocess.run(cluster_member.argv(host, cmd),
                       capture_output=True, text=True, timeout=60)
    if r.returncode != 0:
        raise SystemExit(f"ssh {host} {cmd!r} failed: {r.stderr.strip()}")
    return r.stdout


def request(gateway, method, path, body=None, timeout=60.0):
    rec = {"t0": time.time()}
    try:
        c = http.client.HTTPConnection(gateway, timeout=timeout)
        c.request(method, path, body=body)
        r = c.getresponse()
        rec.update(status=r.status, turn=r.getheader("kronik-turn-id"),
                   body=r.read()[:300].decode("utf-8", "replace"))
        c.close()
    except (OSError, http.client.HTTPException) as e:
        rec.update(status=None, error=f"{type(e).__name__}: {e}")
    rec["t1"] = time.time()
    return rec


def serve_slowly(host, port, seconds):
    class Slow(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            time.sleep(seconds)
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"slow")

        def log_message(self, *_):
            pass

    srv = http.server.ThreadingHTTPServer((host, port), Slow)
    threading.Thread(target=srv.serve_forever, daemon=True).start()


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--hosts", nargs="+", required=True, help="the members: SSH targets, or docker:CONTAINER")
    ap.add_argument("--serve-host", required=True,
                    help="this machine's address as the members reach it")
    ap.add_argument("--turn", type=float, default=6.0, help="one slow turn, s")
    ap.add_argument("--slack", type=float, default=3.0)
    ap.add_argument("--step", type=int, default=1, help="what one increment adds")
    a = ap.parse_args()

    status = json.loads(ssh(a.hosts[0], "kronik cluster status"))
    leaders = {s["shard_id"]: s["leader_member_id"] for s in status["shards"]}
    gateways = {}
    for h in a.hosts:
        m = json.loads(ssh(h, "cat /var/lib/kronik/cluster/member.json"))
        gateways[m["node"]] = m["gateway"]
    gw = gateways[leaders[0]]
    run = f"s{int(time.time()) % 1000000}"

    def shard(key):
        r = request(gw, "GET", f"/counter/{key}")
        if r["status"] != 200:
            raise SystemExit(f"counter/{key}: {r}")
        # main:LSN on shard 0, main:SHARD:LSN on the others.
        parts = r["turn"].split(":")
        return int(parts[1]) if len(parts) == 3 else 0, int(r["body"])

    b = f"{run}b"
    b_shard, before = shard(b)
    callers = []
    for i in range(64):
        s, _ = shard(f"{run}a{i}")
        if leaders.get(s) not in (None, leaders[b_shard]):
            callers.append(f"{run}a{i}")
            if len(callers) == 2:
                break
    if len(callers) < 2:
        raise SystemExit("no actor on a shard another member leads; is the cluster balanced?")
    caller, sender = callers
    print(f"run {run}: counter/{b} on shard {b_shard} (member {leaders[b_shard]}), "
          f"called from counter/{caller} and sent to from counter/{sender}", flush=True)

    serve_slowly(a.serve_host, 80, a.turn)
    slow = f"GET http://{a.serve_host}/slow"
    with cf.ThreadPoolExecutor(8) as pool:
        ahead = [pool.submit(request, gw, "POST", f"/counter/{b}/fetch", slow)
                 for _ in range(2)]
        time.sleep(0.5)
        call = pool.submit(request, gw, "POST", f"/counter/{caller}/call",
                           f"counter/{b} increment")
        send = pool.submit(request, gw, "POST", f"/counter/{sender}/forward", b)
        time.sleep(1.0)
        behind = [pool.submit(request, gw, "POST", f"/counter/{b}/fetch", slow)
                  for _ in range(2)]
        fetches = [f.result() for f in ahead + behind]
        call, send = call.result(), send.result()

    took = call["t1"] - call["t0"]
    # The call reaches the callee about when it is sent; the two turns ahead
    # of it end about 2 * turn after the first went out.
    due = ahead[0].result()["t0"] + 2 * a.turn - call["t0"]
    settle = time.time() + 60
    while True:
        _, after = shard(b)
        if after - before >= 2 * a.step or time.time() > settle:
            break
        time.sleep(1)
    failures = []
    if call["status"] != 200 or not call.get("body", "").startswith("reply "):
        failures.append(f"the call answered {call}")
    if took > due + a.slack:
        failures.append(f"the call took {took:.1f}s, its turn was due after {due:.1f}s")
    if took < 10:
        failures.append(f"the call took {took:.1f}s, under the 10 s it should outlast")
    if send["status"] != 200:
        failures.append(f"the send answered {send}")
    if any(f["status"] != 200 for f in fetches):
        failures.append(f"a slow turn failed: {[f.get('body') for f in fetches]}")
    if after - before != 2 * a.step:
        failures.append(f"the callee's counter went from {before} to {after}, "
                        f"not up by {2 * a.step}")
    print(json.dumps({
        "run": run,
        "call_took_s": round(took, 2),
        "call_due_s": round(due, 2),
        "call_answer": call.get("body") or call.get("error"),
        "fetches": [f["status"] for f in fetches],
        "callee_counter": [before, after],
        "failures": failures,
    }, indent=1))
    sys.exit(1 if failures else 0)


if __name__ == "__main__":
    main()
