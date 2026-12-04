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
- it does not with a member that leads no shard 0 killed (`kill -9`) and kept
  stopped meanwhile, or one of the connections closes. Of a client of a shard
  that member led, one `send-now` can have been under way: its result did not
  reach the log, so the new leader's re-run does not send the frame again and
  answers `now unknown` (M24 criterion 3, ADR 0180 point 5). The frame went
  out once or not at all;
- `kronik connections list` does not show every connection, or an operator's
  close does not reach its client;
- a connection is still open after `kill -9` of the leader of shard 0, its
  room does not get one close with the cause `restart`, or clients cannot
  connect and chat again; or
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

import cluster_member
from concurrent.futures import ThreadPoolExecutor

from m24_ws import Closed, EventStream, WebSocket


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


class Client:
    """A WebSocket and an SSE stream of one room; the frames each got."""

    def __init__(self, gateway, room, wait):
        self.gateway, self.room = gateway, room
        self.ws_frames, self.events, self.closed, self.sent = [], [], None, 0
        host, port = gateway.rsplit(":", 1)
        deadline = time.time() + wait
        while True:
            try:
                self.ws = WebSocket(host, int(port), f"/room/{room}/ws?user={room}", timeout=30)
                self.sse = EventStream(host, int(port), f"/room/{room}/events", timeout=wait)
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
        said = json.dumps({"type": "message", "seq": self.sent + 1, "user": self.room,
                           "text": str(n)}, separators=(",", ":"))
        self.sent += 1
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
    ap.add_argument("--rounds", type=int, default=40, help="rounds during the first failure")
    ap.add_argument("--foreign", help="foreign://NAME/PATH, answered 200")
    ap.add_argument("--wait", type=float, default=90.0, help="for a new leader and each answer, s")
    a = ap.parse_args()

    ms = {}
    for h in a.hosts:
        m = json.loads(ssh(h, "cat /var/lib/kronik/cluster/member.json"))
        ms[m["node"]] = {"host": h, "gateway": m["gateway"]}
    lead = leader(a.hosts[0])
    if lead not in ms:
        raise SystemExit(f"shard 0 has no leader among {sorted(ms)} now; try again shortly")
    run = f"c{int(time.time()) % 1000000}"
    rooms, failures = [f"{run}-{i:03}" for i in range(a.rooms)], []
    pool = ThreadPoolExecutor(16)
    print(f"run {run}: member {lead} leads shard 0", flush=True)

    def connect(member, names):
        return list(pool.map(lambda r: Client(ms[member]["gateway"], r, a.wait), names))

    def rounds(what, clients, numbers, pause, lost=()):
        """Every client chats a round per number; the frames come back. Of a
        client of a shard in `lost`, whose leader is killed meanwhile, one
        `now ok` can be `now unknown`, its frame sent once or not at all."""
        want = {c: ([], []) for c in clients}
        for n in numbers:
            for c in clients:
                frames, event = c.chat(n)
                want[c][0].extend(frames)
                want[c][1].append(event)
            time.sleep(pause)
        deadline = time.time() + a.wait
        def settled(c):
            return len(c.ws_frames) >= len(want[c][0]) and len(c.events) >= len(want[c][1])
        while time.time() < deadline and not all(map(settled, clients)):
            time.sleep(0.1)
        bad = unknown = 0
        for c in clients:
            frames = list(c.ws_frames)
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
            c.events.clear()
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

    clients = connect(lead, rooms)
    rounds("chat", clients, range(1), 0.1)
    foreign("foreign calls", lead)
    stopped = []
    try:
        # A member that leads other shards fails while every client chats.
        victim = max(n for n in ms if n != lead)
        shards = json.loads(ssh(ms[lead]["host"], "kronik cluster status"))["shards"]
        lost = {s["shard_id"] for s in shards if s["leader_member_id"] == victim}
        stopped.append(victim)
        kill = threading.Timer(2.0, ssh, (ms[victim]["host"],
                               "systemctl kill -s KILL kronik; systemctl stop kronik", False))
        kill.start()
        rounds(f"member {victim} failed", clients, range(1, a.rounds + 1), 0.25, lost)
        kill.join()
        now = leader(ms[lead]["host"])
        if now != lead:
            raise SystemExit(f"shard 0's leader moved to member {now}; run the test again")
        ssh(ms[victim]["host"], "systemctl start kronik")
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
        ssh(ms[old]["host"], "systemctl kill -s KILL kronik; systemctl stop kronik", check=False)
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
        # A room that has no connection left still takes messages; its next
        # SSE client gets them all from the room's history.
        last = {}
        for r in rooms:
            got = post(ms[lead]["gateway"], f"/room/{r}/say", "back", a.wait)
            if got[0] != 200:
                raise SystemExit(f"room {r} on the new leader: {got}")
            last[r] = int(got[1])
        again = connect(lead, rooms)
        for c in again:
            c.sent = last[c.room]
        deadline = time.time() + a.wait
        while time.time() < deadline and any(len(c.events) < c.sent for c in again):
            time.sleep(0.1)
        for c in again:
            c.events.clear()
        rounds("chat on the new gateway", again, range(2), 0.1)
        foreign("foreign calls on the new leader", lead)
        for c in again:
            c.ws.close()
    finally:
        for n in stopped:
            ssh(ms[n]["host"], "systemctl start kronik", check=False)
    print(json.dumps({"run": run, "rooms": len(rooms), "failures": failures[:20],
                      "failed": len(failures)}, indent=1))
    sys.exit(1 if failures else 0)


if __name__ == "__main__":
    main()
