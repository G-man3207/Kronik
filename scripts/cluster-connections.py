#!/usr/bin/env python3
"""The cluster's connections test (M16, #1075, ADR 0180): WebSocket and SSE
clients of actors on every shard, through changes of the leader of their
actor's shard and of the gateway; and calls from every shard to a foreign
actor.

Usage: python3 scripts/cluster-connections.py --hosts SSH_TARGET... [options]

Needs a running cluster of three or more members and several shards, each
member reachable as `ssh SSH_TARGET` (root: the members' service, `kronik`,
is killed and started again) with its data in /var/lib/kronik and the CLI on
its PATH, and the room test guest (tests/guests/room.wasm, kind `room`)
deployed and granted `connection:send-now`. With `--foreign URL`, also the
counter test guest (tests/guests/counter.wasm, kind `counter`) granted the
foreign actor that URL names (foreign://NAME/PATH). This machine must reach
every member's gateway at the address the member advertises.

A WebSocket and an SSE client connect to each of `--rooms` rooms, which
spread over the shards, at the gateway of the member that leads shard 0. The
test fails when

- a WebSocket does not get the answers to its frames (a broadcast, an echo, a
  `send-now`) in order, each once, or its SSE stream the broadcasts;
- no member other than the gateway leads a connected room, the test cannot
  kill (`kill -9`) and keep that member stopped, or the gateway does not see
  new leaders for its rooms' shards in higher terms;
- a connection closes or misses frames before, during or after that change.
  On a shard that member led, one `send-now` per client may have been in
  flight: its result did not
  reach the log, so the new leader's re-run does not send the frame again and
  answers `now unknown` (M24 criterion 3, ADR 0180 point 5). The frame went
  out once or not at all;
- `kronik connections list` does not show every connection, or an operator's
  close does not reach its client;
- a connection is still open after `kill -9` of the leader of shard 0, its
  room does not get one close with the cause `restart`, a reconnected SSE
  stream misses or changes any of the last 100 messages (including one
  posted while disconnected), or clients cannot chat again; or
- a call from a counter of any shard to the foreign actor is not answered,
  also on the new leader of shard 0.

A stopped member is started again at the end, also when the test fails.
"""

import argparse
import http.client
import json
import subprocess
import sys
import threading
import time
from collections import deque
from concurrent.futures import ThreadPoolExecutor

import cluster_member
from m24_ws import Closed, EventStream, WebSocket

HISTORY_LIMIT = 100


def ssh(host, cmd, check=True):
    r = subprocess.run(cluster_member.argv(host, cmd),
                       capture_output=True, text=True, timeout=180)
    if check and r.returncode != 0:
        raise SystemExit(f"ssh {host} {cmd!r} failed: {r.stdout.strip()} {r.stderr.strip()}")
    return r.stdout


def leader(host):
    try:
        return json.loads(ssh(host, "kronik cluster status", check=False))["metadata"]["leader_member_id"]
    except (ValueError, KeyError, TypeError):
        return None


def shard_leaders(host):
    status = json.loads(ssh(host, "kronik cluster status"))
    return {s["shard_id"]: (s["leader_member_id"], s["local"]["term"]) for s in status["shards"]}


def require_stopped(host):
    state = ssh(host, "systemctl show -p ActiveState --value kronik").strip()
    if state not in ("inactive", "failed"):
        raise SystemExit(f"{host}: expected kronik to be stopped, got {state!r}")


def kill_and_stop(host):
    ssh(host, "systemctl kill -s KILL kronik && systemctl stop kronik")
    require_stopped(host)


def wait_for_successors(ms, lead, victim, lost, wait):
    deadline = time.monotonic() + wait
    while True:
        leaders = shard_leaders(ms[lead]["host"])
        if leaders[0][0] != lead:
            raise SystemExit(f"shard 0's leader moved to member {leaders[0][0]}; run the test again")
        moved = {s: n for s, (n, term) in leaders.items()
                 if s in lost and n in ms and n != victim and term > lost[s]}
        if moved.keys() == lost.keys():
            print(f"room shards formerly led by member {victim}: new leaders {moved}", flush=True)
            return
        if time.monotonic() >= deadline:
            raise SystemExit(f"no new leader for room shards {sorted(lost.keys() - moved.keys())} "
                             f"after waiting {wait}s with member {victim} stopped")
        time.sleep(0.5)


def post(gateway, path, body, wait):
    """The answer and the shard that ran it, again while nobody answers."""
    deadline = time.time() + wait
    while True:
        try:
            c = http.client.HTTPConnection(gateway, timeout=30)
            c.request("POST", path, body=body)
            r = c.getresponse()
            out = r.status, r.read().decode("utf-8", "replace"), r.headers.get("kronik-turn-id")
            c.close()
        except (OSError, http.client.HTTPException) as e:
            out = None, f"{type(e).__name__}: {e}", None
        if out[0] not in (None, 503) or time.time() > deadline:
            return out
        time.sleep(0.5)


def message(seq, user, text):
    return json.dumps({"type": "message", "seq": seq, "user": user, "text": text},
                      separators=(",", ":"))


class Client:
    """A WebSocket and an SSE stream of one room; the frames each got."""

    def __init__(self, gateway, room, wait, last_event_id=None):
        self.gateway, self.room = gateway, room
        self.ws_frames, self.events, self.closed, self.sent = [], [], None, 0
        host, port = gateway.rsplit(":", 1)
        deadline = time.time() + wait
        while True:
            try:
                self.ws = WebSocket(host, int(port), f"/room/{room}/ws?user={room}", timeout=30)
                self.sse = EventStream(host, int(port), f"/room/{room}/events",
                                       last_event_id=last_event_id, timeout=wait)
                if self.sse.status != 200:
                    raise ConnectionError(f"SSE answered {self.sse.status}")
                break
            except OSError as e:
                if time.time() > deadline:
                    raise SystemExit(f"room {room} at {gateway}: {e}")
                time.sleep(0.5)
        turn = self.ws.headers["kronik-turn-id"].split(":")
        self.shard = int(turn[1]) if len(turn) == 3 else 0
        self.conn = json.loads(self.ws.recv())["connection"]
        for read in (self.read_ws, self.read_sse):
            threading.Thread(target=read, daemon=True).start()

    def read_ws(self):
        try:
            while True:
                frame = self.ws.recv(timeout=600)
                if '"joined"' not in frame:
                    self.ws_frames.append(frame)
        except (Closed, OSError) as e:
            self.closed = e

    def read_sse(self):
        try:
            while True:
                self.events.append(self.sse.next_event()[2])
        except (Closed, OSError, ValueError, AttributeError):
            pass

    def send(self, text):
        self.ws.send_text(text)

    def chat(self, n):
        """One round, and the frames and the event it must bring."""
        self.send(f"say {n}")
        self.send(f"echo e{n}")
        self.send(f"now-to {self.conn} n{n}")
        self.sent += 1
        said = message(self.sent, self.room, str(n))
        return [said, f"e{n}", f"n{n}", "now ok"], said


def parted(got, want):
    """Where what a client got parts from what it should have: the index and
    a few items of each from there; None when they are the same."""
    if got == want:
        return None
    i = next((i for i, (g, w) in enumerate(zip(got, want)) if g != w), min(len(got), len(want)))
    return {"at": i, "want": want[i:i + 4], "got": got[i:i + 4]}


def unknown_once(got, want):
    """Whether a client got what it should have but for one `now unknown`
    for a `now ok`, with its send-now's frame before it or without."""
    if "now unknown" not in got:
        return False
    i = got.index("now unknown")
    return want in (got[:i] + ["now ok"] + got[i + 1:],
                    got[:i] + want[i:i + 1] + ["now ok"] + got[i + 1:])


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--hosts", nargs="+", required=True, help="the members: SSH targets, or docker:CONTAINER")
    ap.add_argument("--rooms", type=int, default=32, help="rooms")
    ap.add_argument("--rounds", type=int, default=40, help="rounds across the first failure (at least 3)")
    ap.add_argument("--foreign", help="foreign://NAME/PATH, answered 200")
    ap.add_argument("--wait", type=float, default=90.0, help="for a new leader and each answer, s")
    a = ap.parse_args()
    if a.rounds < 3:
        ap.error("--rounds needs at least 3 rounds: before the stop, while stopped and after election")

    ms = {}
    for h in a.hosts:
        m = json.loads(ssh(h, "cat /var/lib/kronik/cluster/member.json"))
        ms[m["node"]] = {"host": h, "gateway": m["gateway"]}
    lead = leader(a.hosts[0])
    if lead not in ms:
        raise SystemExit(f"shard 0 has no leader among {sorted(ms)} now; try again shortly")
    run = f"c{int(time.time()) % 1000000}"
    rooms, failures = [f"{run}-{i:03}" for i in range(a.rooms)], []
    history = {r: deque(maxlen=HISTORY_LIMIT) for r in rooms}
    pool = ThreadPoolExecutor(16)
    print(f"run {run}: member {lead} leads shard 0", flush=True)

    def connect(member, last_event_id=None):
        return list(pool.map(lambda r: Client(ms[member]["gateway"], r, a.wait, last_event_id), rooms))

    def rounds(what, clients, numbers, pause, lost=()):
        """Every client chats a round per number; the frames come back. Of a
        client of a shard in `lost`, whose leader is killed meanwhile, one
        `now ok` can be `now unknown`, its frame sent once or not at all."""
        want = {c: ([], []) for c in clients}
        for n in numbers:
            time.sleep(pause)
            for c in clients:
                frames, event = c.chat(n)
                want[c][0].extend(frames)
                want[c][1].append(event)
                history[c.room].append(event)
        check(what, want, lost)

    def check(what, want, lost=()):
        clients = want.keys()
        deadline = time.time() + a.wait
        def settled(c):
            return len(c.ws_frames) >= len(want[c][0]) and len(c.events) >= len(want[c][1])
        while time.time() < deadline and not all(map(settled, clients)):
            time.sleep(0.1)
        bad = unknown = 0
        for c in clients:
            frames = list(c.ws_frames)
            received = len(c.events)
            if c.shard in lost and unknown_once(frames, want[c][0]):
                frames, unknown = want[c][0], unknown + 1
            if c.closed or (frames, c.events) != want[c]:
                bad += 1
                failures.append({what: c.room, "shard": c.shard, "closed": str(c.closed),
                                 "frames": f"{len(c.ws_frames)} of {len(want[c][0])}",
                                 "events": f"{len(c.events)} of {len(want[c][1])}",
                                 "frames part": parted(c.ws_frames, want[c][0]),
                                 "events part": parted(c.events, want[c][1])})
            c.ws_frames.clear()
            del c.events[:received]
        print(f"{what}: {len(clients) - bad} of {len(clients)} clients got every frame in order, "
              f"of {len({c.shard for c in clients})} shards"
              + (f", {unknown} with a send-now whose outcome is unknown" if unknown else ""), flush=True)

    def foreign(what, member):
        if not a.foreign:
            return
        got = list(pool.map(lambda r: post(ms[member]["gateway"], f"/counter/{r}/fetch-ok",
                                           f"GET {a.foreign}", a.wait), rooms))
        bad = [{what: r, "answer": g[1][:200]} for r, g in zip(rooms, got)
               if g[0] != 200 or not g[1].startswith("200")]
        failures.extend(bad)
        shards = {int(t.split(":")[1]) if t and t.count(":") == 2 else 0 for _, _, t in got}
        print(f"{what}: {len(rooms) - len(bad)} of {len(rooms)} calls answered, from actors of "
              f"{len(shards)} shards", flush=True)

    def cli(member, cmd):
        """The command's JSON, again while a shard has no leader."""
        deadline = time.time() + a.wait
        while True:
            out = json.loads(ssh(ms[member]["host"], f"kronik {cmd} --json", check=False) or "{}")
            if out and "error" not in out:
                return out
            if time.time() > deadline:
                raise SystemExit(f"kronik {cmd} on member {member}: {out}")
            time.sleep(0.5)

    def listed(member, state):
        ids, after = [], ""
        while True:
            page = cli(member, f"connections list --state {state} --kind room --limit 200 {after}")
            ids += [c for c in page["connections"] if c["actor"].startswith(f"room/{run}-")]
            if not page.get("next"):
                return ids
            after = f"--after {page['next']}"

    clients = connect(lead)
    rounds("chat", clients, range(1), 0.1)
    foreign("foreign calls", lead)
    stopped = []
    try:
        # A member that leads other shards fails while every client chats.
        leaders = shard_leaders(ms[lead]["host"])
        shards = {c.shard for c in clients if c.shard}
        candidates = {n for s, (n, _) in leaders.items() if s in shards and n in ms and n != lead}
        if not candidates:
            raise SystemExit("no member other than the gateway leads a connected room; try more rooms")
        victim = max(candidates)
        host = ms[victim]["host"]
        lost = {s: term for s, (n, term) in leaders.items() if s in shards and n == victim}
        local = shard_leaders(host)
        if local[0][0] != lead or any(local.get(s) != leaders[s] for s in lost):
            raise SystemExit(f"member {victim} disagrees with the gateway on leadership; try again")

        def across_stop():
            yield 1
            stopped.append(victim)
            kill_and_stop(host)
            yield from range(2, a.rounds)

        rounds(f"member {victim} failed", clients, across_stop(), 0.25, lost)
        wait_for_successors(ms, lead, victim, lost, a.wait)
        rounds("chat on the new shard leaders", clients, [a.rounds], 0.1)
        require_stopped(host)
        ssh(host, "systemctl start kronik")
        stopped.remove(victim)

        seen = {c["id"] for c in listed(lead, "open") if c["state"] == "open"}
        missing = [c.room for c in clients if c.conn not in seen]
        print(f"listed: {len(seen)} open connections, {len(missing)} missing", flush=True)
        if missing or len(seen) != 2 * len(clients):
            failures.append({"not listed": missing, "open": len(seen)})
        target = next((c for c in clients if c.shard), clients[0])
        cli(lead, f"connections close {target.conn} --code 4001 --message bye --reason test")
        deadline = time.time() + a.wait
        while time.time() < deadline and not target.closed:
            time.sleep(0.1)
        if getattr(target.closed, "code", None) != 4001:
            failures.append({"an operator's close of": target.conn, "seen": str(target.closed)})

        # The gateway fails: its connections end, and clients come back.
        time.sleep(10)
        old = lead
        stopped.append(old)
        kill_and_stop(ms[old]["host"])
        killed, live = time.time(), [n for n in sorted(ms) if n != old]
        while lead == old and time.time() - killed < a.wait:
            time.sleep(0.5)
            now = leader(ms[live[0]]["host"])
            lead = now if now in live else lead
        if lead == old:
            raise SystemExit(f"no survivor leads shard 0 {a.wait}s after member {old} failed")
        print(f"member {lead} leads shard 0 after {time.time() - killed:.1f}s", flush=True)
        deadline = time.time() + a.wait
        left = listed(lead, "open")
        while left and time.time() < deadline:
            time.sleep(1)
            left = listed(lead, "open")
        causes = {}
        for c in listed(lead, "closed"):
            causes.setdefault(c["closed"]["cause"], []).append(c["id"])
        print("closed: " + ", ".join(f"{len(i)} {c}" for c, i in sorted(causes.items())), flush=True)
        if left or len(causes.get("restart", [])) != 2 * len(clients) - 1:
            failures.append({"left open": len(left), "causes": {c: len(i) for c, i in causes.items()}})
        last = a.rounds + 2
        for r in rooms:
            got = post(ms[lead]["gateway"], f"/room/{r}/say", "back", a.wait)
            if got[0] != 200 or got[1] != str(last):
                raise SystemExit(f"room {r} on the new leader: expected sequence {last}, got {got}")
            history[r].append(message(last, "http", "back"))
        again = connect(lead, last - HISTORY_LIMIT if last > HISTORY_LIMIT else None)
        for c in again:
            c.sent = last
        check("recovered history", {c: ([], list(history[c.room])) for c in again})
        rounds("chat on the new gateway", again, range(2), 0.1)
        foreign("foreign calls on the new leader", lead)
        for c in again:
            c.ws.close()
    finally:
        for n in stopped:
            ssh(ms[n]["host"], "systemctl start kronik")
    print(json.dumps({"run": run, "rooms": len(rooms), "failures": failures[:20],
                      "failed": len(failures)}, indent=1))
    sys.exit(1 if failures else 0)


if __name__ == "__main__":
    main()
