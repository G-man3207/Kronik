#!/usr/bin/env python3
"""Remove a shard leader under write load and verify every acknowledged note (#1190).

Usage: python3 scripts/cluster-leave.py --hosts MEMBER MEMBER MEMBER

Destructive: use a disposable, balanced three-member cluster with several
shards and tests/guests/notes.wasm deployed. The client must reach the members'
advertised gateways. Members are root SSH targets or docker:CONTAINER, with
systemd and the usual /var/lib/kronik. The member that leaves stays stopped.
"""

import argparse
from concurrent.futures import ThreadPoolExecutor
import http.client
import json
import re
import subprocess
import time

import cluster_member


def command(host, line, timeout=15):
    try:
        p = subprocess.run(cluster_member.argv(host, line), capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired as e:
        raise RuntimeError(f"{host}: {line} exceeded {timeout}s: {e.stdout!r} {e.stderr!r}") from e
    if p.returncode:
        raise RuntimeError(f"{host}: {line} exited {p.returncode}: {p.stdout.strip()} {p.stderr.strip()}")
    return p.stdout.strip()


def status(host):
    return json.loads(command(host, "kronik cluster status"))


def note(gateway, actor, marker=None):
    method = "POST" if marker else "GET"
    deadline = time.monotonic() + 30
    while True:
        conn = http.client.HTTPConnection(gateway, timeout=5)
        try:
            sent = time.monotonic()
            conn.request(method, f"/notes/{actor}", body=marker,
                         headers={"Idempotency-Key": marker} if marker else {})
            resp = conn.getresponse()
            text = resp.read().decode()
            if resp.status == 200:
                turn = resp.getheader("kronik-turn-id", "")
                match = re.fullmatch(r"main:(?:(\d+):)?(\d+)", turn)
                if not match:
                    raise RuntimeError(f"{gateway} {actor}: invalid acknowledged turn id {turn!r}")
                return text, int(match[1] or 0), int(match[2]), sent, time.monotonic()
            why = f"HTTP {resp.status}: {text[:400]}"
            if resp.status not in (409, 429, 500, 502, 503, 504):
                raise RuntimeError(f"{gateway} {method} {actor} {marker}: {why}")
        except (OSError, http.client.HTTPException) as e:
            why = str(e)
        finally:
            conn.close()
        if time.monotonic() >= deadline:
            raise RuntimeError(f"{gateway} {method} {actor} {marker}: no acknowledgement in 30s: {why}")
        time.sleep(0.2)


def check_survivor(host, live, gone, shards, shard, through):
    deadline = time.monotonic() + 60
    while True:
        s = status(host)
        phases = {m["member_id"]: m["persisted_phase"] for m in s["members"]}
        groups = {g["shard_id"]: g["local"] for g in s["shards"]}
        wrong = {i: (g["leader_member_id"], g["voters"], g["learners"]) for i, g in groups.items()
                 if g["leader_member_id"] not in live or set(g["voters"]) != live or g["learners"]}
        commit = groups.get(shard, {}).get("commit_index", 0)
        if (phases == (dict.fromkeys(live, "ACTIVE") | {gone: "REMOVED"}) and not wrong
                and groups.keys() == shards and commit >= through):
            print(f"{host}: {len(groups)} shards have only voters {sorted(live)}; "
                  f"shard {shard} committed {commit} (last write {through})", flush=True)
            return
        if time.monotonic() >= deadline:
            raise RuntimeError(f"{host}: phases={phases}, shard ids={sorted(groups)}, "
                               f"wrong shards (leader, voters, learners)={wrong}, "
                               f"shard {shard} commit={commit}, need {through}")
        time.sleep(0.5)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--hosts", nargs=3, required=True, metavar="MEMBER")
    a = ap.parse_args()
    members = [json.loads(command(h, "cat /var/lib/kronik/cluster/member.json")) for h in a.hosts]
    hosts = {m["node"]: h for m, h in zip(members, a.hosts)}
    gateways = {m["node"]: m["gateway"] for m in members}
    s = status(a.hosts[0])
    leaders = {g["shard_id"]: g["leader_member_id"] for g in s["shards"]}
    shards = set(range(members[0]["shards"]))
    if (len(hosts) != 3 or leaders.keys() != shards or set(leaders.values()) != hosts.keys()
            or any(m["cluster_id"] != s["cluster_id"] for m in members)):
        raise RuntimeError(f"need three members of one cluster, each leading shards: {hosts}, {leaders}")

    run = f"leave-{time.time_ns():x}"
    for i in range(128):
        actor = f"{run}-{i}"
        rows, shard, *_ = note(gateways[leaders[0]], actor)
        if rows:
            raise RuntimeError(f"notes/{actor} is not empty before the test")
        gone = leaders[shard]
        if gone != leaders[0]:
            break
    else:
        raise RuntimeError(f"no note on a shard led by a non-metadata leader: {leaders}")
    live = hosts.keys() - {gone}
    clients = [gateways[n] for n in sorted(live)]
    print(f"notes/{actor} on shard {shard}: removing member {gone}; survivors {sorted(live)}", flush=True)

    acks = []

    def append(gateway):
        marker = f"{actor}-{len(acks) + 1}"
        count, actual_shard, lsn, sent, received = note(gateway, actor, marker)
        if (count != str(len(acks) + 1) or actual_shard != shard or (acks and lsn <= acks[-1][1])):
            raise RuntimeError(f"{gateway}: {marker} acknowledged on shard {actual_shard} at {lsn} "
                               f"with count {count!r}; expected row {len(acks) + 1} on shard {shard}, "
                               f"previous acknowledgement {acks[-1:]}")
        acks.append((marker, lsn, sent, received))

    def leave():
        local = next(g["local"] for g in status(hosts[gone])["shards"] if g["shard_id"] == shard)
        if (local["role"] != "LEADER" or local["leader_member_id"] != gone
                or set(local["voters"]) != hosts.keys()):
            raise RuntimeError(f"member {gone} no longer leads shard {shard} with three voters: {local}")
        start = time.monotonic()
        print(command(hosts[gone], "kronik cluster leave", timeout=210), flush=True)
        return start, time.monotonic()

    for _ in range(3):
        append(clients[0])
    with ThreadPoolExecutor(1) as pool:
        leaving = pool.submit(leave)
        while not leaving.done():
            append(clients[len(acks) % len(clients)])
            time.sleep(0.1)
        start, end = leaving.result()
    overlap = sum(start <= sent <= received <= end for _, _, sent, received in acks)
    if not overlap:
        raise RuntimeError("no write overlapped the leave command")
    print(f"{len(acks)} acknowledged writes; {overlap} overlapped the {end - start:.1f}s leave", flush=True)

    command(hosts[gone], "systemctl stop kronik", timeout=120)
    state = command(hosts[gone], "systemctl show kronik -p ActiveState --value")
    if state != "inactive":
        raise RuntimeError(f"departed member {gone} still has service state {state!r}")
    for gateway in clients:
        append(gateway)
    through = acks[-1][1]
    for n in sorted(live):
        check_survivor(hosts[n], live, gone, shards, shard, through)
        rows, actual_shard, *_ = note(gateways[n], actor)
        got = rows.splitlines()
        for i, (marker, lsn, _, _) in enumerate(acks):
            if got[i:i + 1] != [f"{marker} [-]"]:
                raise RuntimeError(f"member {n}: notes/{actor} row {i + 1}: expected {marker} "
                                   f"(acknowledged at {shard}:{lsn}), got {got[i:i + 1]}")
        if len(got) != len(acks) or actual_shard != shard:
            raise RuntimeError(f"member {n}: got {len(got)} rows on shard {actual_shard}, "
                               f"expected {len(acks)} on shard {shard}")
    print(f"ok: both survivors retained all {len(acks)} acknowledged notes with member {gone} offline")


if __name__ == "__main__":
    main()
