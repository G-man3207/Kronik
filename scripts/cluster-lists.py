#!/usr/bin/env python3
"""The cluster's test of the API's lists (M16, #1074, ADR 0176): actors,
dead letters and events of every shard, and a resend on the dead letter's
own shard.

Usage: python3 scripts/cluster-lists.py --hosts SSH_TARGET... [options]

Needs a running cluster of several shards, each member reachable as
`ssh SSH_TARGET` with its data in /var/lib/kronik and the CLI on its PATH,
and the counter test guest (tests/guests/counter.wasm, kind `counter`)
deployed. The commands run on the member that leads shard 0, through its
API socket.

The test sends `--actors` counter actors an `increment` and a `fail`, which
spread them and their dead letters over the shards, and fails when

- `kronik actors list`, paged by `--page`, does not list each of them
  once, in kind/key order;
- `kronik dead-letters list`, paged by `--page` with `--after`, does not
  list each failed turn once, shard after shard and in LSN order within
  one;
- a resend of a dead letter of a shard that another member leads does not
  run on that shard, or a second one is not refused with
  DEAD_LETTER_ALREADY_RESENT, or the list does not show `resent_as`;
- `kronik events list --source actor-<s>` has no event of shard `s`, or
  paging `kronik events list` from the start with its cursors does not
  reach the events of every shard that has a dead letter; or
- `kronik events tail`, from that cursor, does not show `deadletter/created`
  for the new failed turn on a shard that another member leads.
"""

import argparse
import json
import subprocess
import time

import cluster_member


def ssh(host, cmd, check=True, stdin=None, timeout=120):
    r = subprocess.run(cluster_member.argv(host, cmd), check=False, input=stdin,
                       capture_output=True, text=True, timeout=timeout)
    if check and r.returncode != 0:
        raise SystemExit(f"ssh {host} {cmd!r} failed: {r.stdout.strip()} {r.stderr.strip()}")
    return r.stdout


def kronik(host, args, check=True, stdin=None, timeout=120):
    return ssh(host, f"kronik {args}", check=check, stdin=stdin, timeout=timeout)


def shard(turn_id):
    parts = turn_id.split(":")
    return (int(parts[1]) if len(parts) == 3 else 0, int(parts[-1]))


def tail_events(text):
    """Event envelopes only. The tail also prints its cursor footer, and on
    failure its error JSON; neither has a source (#1228)."""
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            item = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(item, dict) and item.get("schema") == "kronik.event/v1":
            yield item


def check_tail(turn_id, out, err, returncode):
    shard_id, lsn = shard(turn_id)
    source = {"kind": "actor", "shard": shard_id, "lsn": lsn}
    branch = turn_id.partition(":")[0]
    for event in tail_events(out):
        data = event.get("data")
        if (event.get("branch") == branch and event.get("source") == source
                and isinstance(data, dict) and data.get("kind") == "deadletter"
                and data.get("action") == "created"):
            return
    raise SystemExit(f"events tail: no deadletter/created for {turn_id}: "
                     f"{returncode} {out!r} {err!r}")


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--hosts", nargs="+", required=True, help="the members: SSH targets, or docker:CONTAINER")
    ap.add_argument("--actors", type=int, default=40, help="counter actors to fail")
    ap.add_argument("--page", type=int, default=7, help="the lists' page size")
    a = ap.parse_args()

    ids = {}
    for h in a.hosts:
        ids[json.loads(ssh(h, "cat /var/lib/kronik/cluster/member.json"))["node"]] = h
    status = json.loads(kronik(a.hosts[0], "cluster status"))
    me = next(m for m in status["members"] if m["member_id"] == status["local_member_id"])
    leaders = {g["shard_id"]: g["status"]["leader_member_id"] for g in me["groups"]}
    lead = status["metadata"]["leader_member_id"]
    if lead not in ids:
        raise SystemExit(f"shard 0 has no leader among {sorted(ids)} now; try again shortly")
    host = ids[lead]
    run = f"l{int(time.time()) % 1000000}"
    print(f"run {run}: member {lead} leads shard 0; {len(leaders)} shards", flush=True)

    actors = [f"{run}-{i:03}" for i in range(a.actors)]
    failed = {}
    for key in actors:
        kronik(host, f"send counter/{key} increment --reason 'cluster lists test'")
        out = json.loads(kronik(host, f"send counter/{key} fail --reason 'cluster lists test' --json",
                                check=False))
        failed[out["turn_id"]] = key
    shards = sorted({shard(t)[0] for t in failed})
    print(f"{len(failed)} dead letters on shards {shards}", flush=True)
    if len(shards) < 2:
        raise SystemExit("every actor is on one shard; use more --actors")

    listed, after = [], None
    while True:
        more = f" --after counter/{after}" if after else ""
        page = json.loads(kronik(host, f"actors list --kind counter --limit {a.page}{more} --json"))
        listed += [x["key"] for x in page["actors"]]
        if not page["next"]:
            break
        after = page["next"].split("/", 1)[1]
    mine = [k for k in listed if k.startswith(f"{run}-")]
    if mine != actors or len(listed) != len(set(listed)) or listed != sorted(listed):
        raise SystemExit(f"actors list: {mine} is not {actors}")
    print(f"actors list: {len(listed)} counters in order, {len(mine)} of this run", flush=True)

    letters, after = [], None
    while True:
        more = f" --after {after}" if after else ""
        page = json.loads(kronik(host, f"dead-letters list --limit {a.page}{more} --json"))
        letters += page["dead_letters"]
        if len(page["dead_letters"]) < a.page:
            break
        after = page["dead_letters"][-1]["id"]
    order = [shard(d["id"]) for d in letters]
    if order != sorted(order) or len(order) != len(set(order)):
        raise SystemExit(f"dead letters are not shard after shard, in LSN order: {order}")
    seen = {d["id"] for d in letters}
    if not set(failed) <= seen:
        raise SystemExit(f"dead letters list lacks {sorted(set(failed) - seen)}")
    print(f"dead-letters list: {len(letters)} in order, all {len(failed)} of this run", flush=True)

    remote = [t for t in failed if leaders[shard(t)[0]] != lead and shard(t)[0] != 0]
    if not remote:
        raise SystemExit("no dead letter on a shard another member leads; use more --actors")
    target = remote[0]
    s = shard(target)[0]
    reason = "--reason 'cluster lists test'"
    kronik(host, f"dead-letters resend {target} {reason} --dry-run")
    out = json.loads(kronik(host, f"dead-letters resend {target} {reason} --json", check=False))
    if shard(out["turn_id"])[0] != s:
        raise SystemExit(f"resend of {target} ran as {out['turn_id']}, not on shard {s}")
    again = kronik(host, f"dead-letters resend {target} {reason} --json", check=False)
    if "DEAD_LETTER_ALREADY_RESENT" not in again:
        raise SystemExit(f"a second resend of {target}: {again}")
    page = json.loads(kronik(host, "dead-letters list --limit 1000 --json"))
    shown = {d["id"]: d["resent_as"] for d in page["dead_letters"]}
    if shown.get(target) != out["turn_id"]:
        raise SystemExit(f"{target} shows resent_as {shown.get(target)}, not {out['turn_id']}")
    print(f"resend: {target} (shard {s}, member {leaders[s]}) ran as {out['turn_id']}", flush=True)

    page = json.loads(kronik(host, f"events list --source actor-{s} --limit 256 --json"))
    if not any(e["source"].get("shard") == s for e in page["events"]):
        raise SystemExit(f"events list --source actor-{s}: no event of shard {s}")
    cursor, sources = None, set()
    for _ in range(10_000):
        more = " --cursor -" if cursor else ""
        page = json.loads(kronik(host, f"events list --limit 256{more} --json", stdin=cursor))
        sources |= {e["source"].get("shard") or 0 for e in page["events"]}
        cursor = json.dumps(page["cursor"])
        if not page["more"]:
            break
    if not set(shards) <= sources:
        raise SystemExit(f"events list reached shards {sorted(sources)}, not all of {shards}")
    print(f"events list: paged through {len(sources)} shards' sources", flush=True)

    # A new dead letter of a shard another member leads, while the stream
    # follows every source from where the pages ended.
    t, key = shard(remote[-1])[0], failed[remote[-1]]
    tail = subprocess.Popen(
        cluster_member.argv(host, "timeout -s INT 20 kronik events tail --json --cursor -"),
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    assert tail.stdin is not None and tail.stdout is not None and tail.stderr is not None
    tail.stdin.write(cursor)
    tail.stdin.close()
    time.sleep(3)
    sent = json.loads(kronik(host, f"send counter/{key} fail {reason} --json", check=False))
    turn_id = sent["turn_id"]
    if shard(turn_id)[0] != t:
        raise SystemExit(f"counter/{key} moved from shard {t}: {turn_id}")
    out, err = tail.stdout.read(), tail.stderr.read()
    tail.wait(timeout=90)
    check_tail(turn_id, out, err, tail.returncode)
    print(f"events tail: new dead letter {turn_id} (member {leaders[t]})", flush=True)
    print("ok")


if __name__ == "__main__":
    main()
