#!/usr/bin/env python3
"""HTTP load for the M1 acceptance runs (scripts/acceptance-m1.sh).

Sends COUNT POST requests to PATH on 127.0.0.1:PORT from CONCURRENCY threads.
Every request has its own Idempotency-Key; a request that fails (connection
refused or reset while the daemon is killed, 5xx) is retried with the same
key until it gets a 2xx, so after a kill -9 and restart each request ends up
acknowledged exactly once. Prints JSON: acknowledged count, the largest
counter value seen, and how many were acknowledged before the first failure.
With --kill PID, kill the daemon on a send after half the acknowledgements.
Require a sent request to lose its reply and succeed on retry after the kill.
"""

import argparse
import http.client
import json
import os
import signal
import sys
import threading
import time


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("port", type=int)
    parser.add_argument("path")
    parser.add_argument("count", type=int)
    parser.add_argument("concurrency", type=int)
    parser.add_argument("prefix")
    parser.add_argument("body", nargs="?", default="")
    parser.add_argument("--kill", type=int, metavar="PID")
    args = parser.parse_args()
    if args.kill is not None and args.kill <= 1:
        parser.error("--kill requires a daemon PID greater than 1")
    body = args.body.encode()
    lock = threading.Lock()
    state = {"next": 0, "acked": 0, "retries": 0, "max": 0}
    kill_after = max(1, args.count // 2)
    acked_before_failure: int | None = None
    acked_at_kill: int | None = None
    retried_key: str | None = None

    def take() -> int | None:
        with lock:
            if state["next"] >= args.count:
                return None
            i = state["next"]
            state["next"] += 1
            return i

    def on_send() -> bool:
        nonlocal acked_at_kill
        with lock:
            if acked_at_kill is not None:
                return False
            if state["acked"] >= kill_after:
                os.kill(args.kill, signal.SIGKILL)
                acked_at_kill = state["acked"]
            return True

    def worker() -> None:
        nonlocal acked_before_failure, retried_key
        conn = None
        while True:
            i = take()
            if i is None:
                return
            key = f"{args.prefix}-{i}"
            deadline = time.monotonic() + 120
            interrupted = False
            while True:
                sent_before_kill = False
                try:
                    if conn is None:
                        conn = http.client.HTTPConnection("127.0.0.1", args.port, timeout=60)
                    conn.request("POST", args.path, body=body, headers={"Idempotency-Key": key})
                    if args.kill is not None:
                        try:
                            sent_before_kill = on_send()
                        except OSError as e:
                            print(f"cannot kill daemon: {e}", file=sys.stderr)
                            return
                    resp = conn.getresponse()
                    data = resp.read()
                    if 200 <= resp.status < 300:
                        with lock:
                            state["acked"] += 1
                            if interrupted and retried_key is None:
                                retried_key = key
                            try:
                                state["max"] = max(state["max"], int(data))
                            except ValueError:
                                pass
                        break
                    raise RuntimeError(f"HTTP {resp.status}: {data[:200]!r}")
                except (OSError, http.client.HTTPException, RuntimeError) as e:
                    if conn is not None:
                        conn.close()
                        conn = None
                    with lock:
                        state["retries"] += 1
                        if acked_before_failure is None:
                            acked_before_failure = state["acked"]
                        if (sent_before_kill and acked_at_kill is not None
                                and isinstance(e, (ConnectionResetError, http.client.IncompleteRead))):
                            interrupted = True
                    if time.monotonic() > deadline:
                        print(f"giving up on {key}: {e}", file=sys.stderr)
                        return
                    time.sleep(0.05)

    threads = [threading.Thread(target=worker) for _ in range(args.concurrency)]
    start = time.monotonic()
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    del state["next"]
    report: dict[str, object] = {
        **state,
        "acked_before_failure": acked_before_failure,
        "seconds": round(time.monotonic() - start, 2),
    }
    if args.kill is not None:
        report.update(acked_at_kill=acked_at_kill, retried_key=retried_key)
    print(json.dumps(report))
    if args.kill is not None and retried_key is None:
        print("FAIL: no sent request lost its reply across SIGKILL and succeeded on retry", file=sys.stderr)
        return 1
    return 0 if state["acked"] == args.count else 1


if __name__ == "__main__":
    sys.exit(main())
