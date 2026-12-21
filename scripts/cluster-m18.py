#!/usr/bin/env python3
"""Prove M18 on three distinct VPSs. See docs/perf.md for the workload and gate."""

import argparse
import ipaddress
import json
import re
import shlex
import subprocess
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from pathlib import Path
from statistics import median

GUESTS = Path(__file__).resolve().parents[1] / "tests/guests"
SHARDS = {"w0": 0, "w16": 1, "w1": 2, "w2": 2, "f0": 2, "w13": 3, "w3": 4, "w4": 5}
COUNT = 6
ROUNDS = 12
SPINS = 85_000_000
REASON = "--reason M18"
RULES = b'''[[rule]]
name = "broken-read"
when = "diff.errors.introduced > 0"
action = "deny"
[[rule]]
name = "changed-delivery"
when = "diff.summary.inter_shard_messages_changed > 0"
action = "require_approval"
'''

HOLD = b'''from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
import time

class Hold(BaseHTTPRequestHandler):
    def do_GET(self):
        with open("requests", "a") as f:
            print(self.path, file=f)
        while not Path("release").exists():
            time.sleep(.02)
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"released")

with HTTPServer(("127.0.0.1", 0), Hold) as server:
    Path("port").write_text(str(server.server_port))
    server.serve_forever()
'''


def require(ok, detail):
    if not ok:
        raise RuntimeError(detail)


def until(description, condition):
    deadline = time.monotonic() + 40
    while not condition():
        require(time.monotonic() < deadline, f"timeout: {description}")
        time.sleep(0.1)


class Member:
    def __init__(self, host, sockets, stack):
        self.ssh = ["ssh", "-oBatchMode=yes", "-oControlMaster=auto", "-oControlPersist=60",
                    "-S", f"{sockets}/%C"]
        self.host = host
        address, self.boot, cpus, self.path = subprocess.check_output(
            [*self.ssh, "--", host, ('echo "$SSH_CONNECTION" | cut -d" " -f3; '
             'cat /proc/sys/kernel/random/boot_id; nproc; mktemp -d /var/tmp/kronik-m18-XXXXXXXX')],
            text=True).split()
        require(re.fullmatch(r"/var/tmp/kronik-m18-[A-Za-z0-9]{8}", self.path), "unsafe workdir")
        self.unit = Path(self.path).name
        stack.callback(subprocess.run, [*self.ssh, "-O", "exit", "--", host], capture_output=True)
        stack.callback(self.run, f"rm -rf -- {self.path}")
        ip = ipaddress.IPv4Address(address)
        require(not ip.is_global and not ip.is_loopback, "use private SSH addresses")
        require(int(cpus) == 4, "expected four vCPUs per VPS")
        self.address = f"{ip}:32206"
        self.cli = f"./kronik --socket {self.path}/api.sock --json"
        self.stack = stack
        self.completed = 0

    def run(self, cmd, *, data=None, code=0):
        result = subprocess.run([*self.ssh, "--", self.host, f"cd {self.path} && {cmd}"],
                                check=False, input=data, capture_output=True, timeout=180)
        if result.returncode != code:
            raise RuntimeError(f"{cmd}: exit {result.returncode}: "
                               f"{(result.stderr or result.stdout).decode()[-1500:]}")
        return result.stdout

    def service(self, name, cmd):
        unit = f"{self.unit}-{name}"
        self.run(f"systemd-run --quiet --collect --unit={unit} --working-directory={self.path} "
                 f"-p RuntimeMaxSec=1800 -p MemoryMax=6G -p StandardOutput=append:{self.path}/{name}.log "
                 f"-p StandardError=inherit {cmd}")
        self.stack.callback(self.run, f'if systemctl is-active --quiet {unit}; then systemctl stop {unit}; fi')

    def start(self, binary, token):
        with binary.open("rb") as source:
            subprocess.run([*self.ssh, "--", self.host, f"cat >{self.path}/kronik"],
                           stdin=source, check=True, timeout=120)
        self.run("chmod 700 kronik; mkdir keys data; cat >config.toml", data=f'''[server]
data_dir = "{self.path}/data"
api_socket = "{self.path}/api.sock"
http_listen = "127.0.0.1:32206"
admin_listen = "127.0.0.1:0"
[keys]
master_key_file = "{self.path}/keys/master.key"
'''.encode())
        if token is None:
            self.run("umask 077; openssl rand -hex 32 >keys/master.key")
            action = f"init --shards {COUNT}"
        else:
            action = 'join "$(cat)"'
        self.run(f"./kronik cluster {action} --config config.toml --advertise {self.address} "
                 f"--listen {self.address} {REASON}", data=token)
        self.service("daemon", "env KRONIK_LOG=kronik_fork::replay::cluster::distributed::worker=debug "
                     f"{self.path}/kronik serve --config config.toml --concurrency 24 --log-format json")
        self.run("for i in $(seq 1 200); do ./kronik cluster status --config config.toml "
                 "&& exit 0; sleep .1; done; tail daemon.log >&2; exit 1")

    def command(self, args, *, error=None):
        result = json.loads(self.run(f"{self.cli} {args}", code=1 if error else 0))
        if error:
            require(result["error"]["code"] == error, result)
        return result

    def status(self):
        return json.loads(self.run("./kronik cluster status --config config.toml"))

    def work(self, member):
        rows = self.run("grep 'cluster replay work completed' daemon.log || test $? = 1").splitlines()
        new = [json.loads(row)["fields"] for row in rows[self.completed:]]
        self.completed = len(rows)
        require(all(r["member"] == member for r in new), new)
        return tuple(sum(r[key] for r in new) for key in ("trees", "shards"))


def balanced(members):
    for node in members:
        status = node.status()
        if sum(m["persisted_phase"] == "ACTIVE" for m in status["members"]) != len(members):
            return False
        groups = status["shards"]
        if len(groups) != COUNT or any(
            g["leader_member_id"] != 1 + g["shard_id"] % len(members)
            or g["local"]["voters"] != list(range(1, len(members) + 1)) for g in groups
        ):
            return False
    return True


def send(node, actor, op, text="", reply=None):
    turn = node.command(f"send counter/{actor} {op} --text {shlex.quote(text)} {REASON}")
    require(turn["outcome"]["kind"] == "committed", turn)
    if reply is not None:
        require(turn["reply"]["text"] == reply, turn)
    parts = turn["turn_id"].split(":")
    require((0 if len(parts) == 2 else int(parts[1])) == SHARDS[actor], turn)
    return int(parts[-1])


def state(node, key):
    return {entry["key"]: entry["text"] for entry in node.command(f"actors inspect counter/{key}")["state"]}


def record(leader, destination):
    for name in ("counter", "counter-fail-get", "counter-step2"):
        leader.run(f"cat >{name}.wasm", data=(GUESTS / f"{name}.wasm").read_bytes())
    leader.run("cat >rules.toml", data=RULES)
    for args in ("deploy counter.wasm", "limits set counter --fuel 3000000000 --effect-timeout 60s",
                 "grant counter http:127.0.0.1", "policy set rules.toml"):
        leader.command(f"{args} {REASON}")
    destination.run("cat >hold.py", data=HOLD)
    destination.service("hold", "python3 hold.py")
    until("loopback upstream", lambda: destination.run("test -s port && echo ready || :"))
    port = int(destination.run("cat port"))
    send(leader, "f0", "probe")
    with ThreadPoolExecutor(1) as pool:
        fetch = pool.submit(send, leader, "w1", "fetch", f"GET http://127.0.0.1:{port}/hold", "200 released")
        try:
            until("fetch in flight", lambda: destination.run("test -s requests && echo held || :"))
            sent = send(leader, "w16", "forward", "w1", "1")
            fork = leader.command(f"fork create --name trial --at now {REASON}")["fork"]["cluster"]
            start = [w["fork_lsn"] for w in fork["windows"]]
            require(fork["start_shortened"] and start[1] >= sent, fork)
            send(leader, "w16", "fanout", "1", "2")
            send(leader, "w13", "fanout", "1", "1")
            until("second sender arrives first", lambda: state(leader, "f0") == {"last": "1"})
        finally:
            destination.run("touch release")
        require(fetch.result() > start[2], "open fetch inside start cut")
    until("delayed note", lambda: state(leader, "f0") == {"last": "2"})
    send(leader, "f0", "forward", "w16", "1")
    until("return send", lambda: state(leader, "w16") == {"n": "3"})
    send(leader, "w16", "call", "counter/f0 increment", "reply 2")
    send(leader, "f0", "call", "counter/w16 increment", "reply 4")
    read = send(leader, "w4", "get", reply="0")
    for i in range(ROUNDS):
        for actor in ("w2", "w3", "w0"):
            send(leader, actor, "spin", str(SPINS))
            marker = send(leader, actor, "note", str(i))
    send(leader, "w4", "increment", reply="1")
    send(leader, "w0", "probe")
    return start, read, marker


def history(node):
    return {key: sorted(node.command(f"history counter/{key} --limit 100")["turns"],
                        key=lambda t: t["lsn"]) for key in SHARDS}


def check_history(turns, start):
    expected = {
        "w16": ["forward", "fanout", "increment from counter/f0", "call", "increment from counter/f0"],
        "w13": ["fanout"], "w1": ["fetch", "increment from counter/w16"],
        "f0": ["probe", "note from counter/w13", "note from counter/w16", "forward",
               "increment from counter/w16", "call"],
        "w4": ["get", "increment"],
        **{key: ["spin", "note"] * ROUNDS for key in ("w0", "w2", "w3")},
    }
    expected["w0"].append("probe")
    for key, names in expected.items():
        inputs = [t["input"]["summary"] for t in turns[key]]
        require(inputs == [n if " " in n else n + " from operator" for n in names], (key, inputs))
        for i, t in enumerate(turns[key]):
            require(t["outcome"]["kind"] == "committed", t)
            require((t["lsn"] <= start[SHARDS[key]]) == (i == 0 and key in ("w16", "f0")),
                    f"wrong side of cut: {t['turn_id']}")
    require(turns["w16"][1]["logical_time_ms"] < turns["w13"][0]["logical_time_ms"], "sender order")
    for sender, index, receiver, op in (("w16", 0, "w1", "increment"), ("w16", 1, "f0", "note"),
                                        ("w13", 0, "f0", "note"), ("f0", 3, "w16", "increment")):
        messages = turns[sender][index]["messages"]
        require(messages == [{"to": f"counter/{receiver}", "name": op}], messages)
    return [max(t["lsn"] for k, s in SHARDS.items() if s == shard for t in turns[k])
            for shard in range(COUNT)]


def coverage(cluster, start, last):
    windows = cluster["windows"]
    require([w["shard"] for w in windows] == list(range(COUNT)), cluster)
    require(cluster["start_shortened"] and not cluster["end_shortened"], cluster)
    for w, lo, hi in zip(windows, start, last, strict=True):
        require(w["fork_lsn"] == lo and w["verified_through_lsn"] == w["to_lsn"] >= hi > lo, w)


def participation(work, workers, mode, trees):
    require(len(work) == 3, work)
    for i, (isolated, continuous) in enumerate(work):
        require((isolated > 0) == (i < workers and mode != "continuous"), work)
        require((continuous > 0) == (i < workers and mode != "isolated"), work)
    require(sum(t for t, _ in work) == (0 if mode == "continuous" else trees), work)
    require(sum(s for _, s in work) == (0 if mode == "isolated" else COUNT), work)


def identical(reference, candidate):
    require(reference[0] == candidate[0], "serialized diff bytes changed")
    require(reference[1] == candidate[1], "diff hash changed")


def speed(one, three):
    require(len(one) == len(three) == 3 and min(one + three) > 0, (one, three))
    ratio = median(one) / median(three)
    require(ratio >= 2.5, f"{ratio:.6f}x below 2.5x: {one}, {three}")
    return ratio


def compare(members, start, last, read):
    leader = members[0]
    roots = 6 * ROUNDS + 9
    saved = None
    times: dict[int, list[float]] = {1: [], 3: []}
    for case, mode, policy in (("unchanged", "isolated", "allow"), ("unchanged", "continuous", "allow"),
                               ("unchanged", "both", "allow"), ("fail-get", "both", "deny"),
                               ("step2", "both", "require_approval")):
        if case != "unchanged":
            leader.command(f"fork deploy trial counter-{case}.wasm {REASON}")
        reference = None
        orders = [(1, 3)]
        if case == "unchanged" and mode == "both":
            orders += [(1, 3), (3, 1), (1, 3)]
        for pair, order in enumerate(orders):
            for workers in order:
                args = f"replay trial --to {last[0]} --mode {mode} --sample 100% --threads {workers} {REASON}"
                begin = time.monotonic()
                response = leader.command(args)
                elapsed = time.monotonic() - begin
                work = [node.work(i) for i, node in enumerate(members, 1)]
                participation(work, workers, mode, roots + 1)
                raw = leader.run("cat data/branches/trial/diff.json")
                meta = json.loads(leader.run("cat data/branches/trial/proposal.json"))
                diff = json.loads(raw)
                digest = response["diff_hash"]
                require(digest == meta["diff_hash"] and re.fullmatch("b3:[0-9a-f]{64}", digest), digest)
                require(diff["fork"] == response["fork"] == "trial", "different fork")
                require(response["cluster"] == diff["base"]["cluster"] == meta["cluster"], "coverage mismatch")
                coverage(response["cluster"], start, last)
                if saved is None:
                    saved = meta["manifest"]
                    print("cuts", start, saved["end"]["positions"], "history", saved["history_hash"])
                require(meta["manifest"] == saved, "saved window changed")
                if reference is None:
                    reference = (raw, digest)
                    print(case, mode, len(raw), digest)
                identical(reference, (raw, digest))
                summary = diff["summary"]
                require(summary == response["summary"], "different summary")
                require(summary["root_inputs"] == summary["replayed"] == roots, summary)
                require(summary["turns_prod"] == summary["turns_fork"] == roots + 6, summary)
                require(summary["exact"] > 0 and not any(summary[k] for k in
                        ("live", "synthetic", "approximate", "unverifiable")), summary)
                require(summary["changed"] == (policy != "allow"), summary)
                if case == "fail-get":
                    require(diff["errors"]["introduced"] == summary["divergent_turns"] == 1, summary)
                    require(diff["errors"]["items"][0]["turn_prod"] == f"main:5:{read}", diff["errors"])
                elif case == "step2":
                    require(summary["inter_shard_messages_changed"] == 2, summary)
                    values = {(a["actor"], v["key"]): (v["prod"], v["fork"])
                              for a in diff["state"]["continuous"] for v in a["keys"]}
                    require(values == {("counter/f0", "last"): ("2", "3"), ("counter/f0", "n"): ("2", "4"),
                                       ("counter/w1", "n"): ("1", "2"), ("counter/w16", "n"): ("4", "7"),
                                       ("counter/w13", "n"): ("1", "2"), ("counter/w4", "n"): ("1", "2")}, values)
                verdict = leader.command("policy test trial")
                require(verdict["outcome"] == policy and not verdict["errors"], verdict)
                if pair:
                    times[workers].append(elapsed)
                print(f"pair={pair} members={workers} work(trees,shards)={work} wall={elapsed:.6f}s", flush=True)
    return times


def sampled_proposal(leader, last):
    args = f"propose counter-step2.wasm --window 1h --mode both --sample 50% --threads 3 {REASON}"
    p = leader.command(args)["proposal"]
    diff = leader.command(f"diff show {p['id']}")
    require(diff["base"]["cluster"] == p["cluster"] and diff["summary"] == p["summary"], p)
    summary = diff["summary"]
    require(0 < summary["replayed"] < summary["root_inputs"], summary)
    require(summary["inter_shard_messages_changed"] == 2, summary)
    require(p["policy"]["outcome"] == "require_approval" and not p["policy"]["errors"], p)
    for shard, (w, hi) in enumerate(zip(p["cluster"]["windows"], last, strict=True)):
        require(w["shard"] == shard and w["verified_through_lsn"] == w["to_lsn"] >= hi, w)
    print("sampled proposal", summary, p["policy"]["outcome"])


def catch_up(leader, marker):
    p = leader.command(f"propose counter-fail-get.wasm --at {marker} --mode both --threads 3 {REASON}")["proposal"]
    require(p["policy"]["outcome"] == "allow", p)
    proposal = p["id"]
    approval = leader.command(f"approve {proposal} --diff-hash {p['diff_hash']} {REASON}")["approval"]
    require(approval["diff_hash"] == p["diff_hash"], approval)
    before = leader.command("deployments list")
    allowed = leader.command(f"promote {proposal} --dry-run {REASON}")["deployment"]["cluster"]
    read = send(leader, "w4", "get", reply="1")
    leader.command(f"promote {proposal} {REASON}", error="POLICY_DENIED")
    denied = leader.command(f"proposal status {proposal}")
    require(denied["policy"]["outcome"] == "deny" and denied["status"] == "rejected", denied)
    require(denied["diff_hash"] != approval["diff_hash"], "still approved")
    windows = denied["cluster"]["windows"]
    require(windows[:5] == allowed["windows"][:5], "traffic outside shard 5")
    require(windows[5]["verified_through_lsn"] == read > allowed["windows"][5]["to_lsn"], windows)
    require(leader.command("deployments list") == before, "denied code deployed")
    print("post-approval shard 5 read: denied, no deployment")


def failed_worker(leader, worker):
    before = leader.run("cat data/branches/trial/proposal.json")
    raw = leader.run("cat data/branches/trial/diff.json")
    with ThreadPoolExecutor(1) as pool:
        kill = pool.submit(worker.run, "for i in $(seq 1 600); do if ls -d data/cluster/replay-* "
                           f">/dev/null 2>&1; then systemctl kill -s KILL {worker.unit}-daemon; exit $?; fi; "
                           "sleep .02; done; exit 1")
        error = leader.command(f"replay trial --mode both --threads 3 {REASON}", error="UNAVAILABLE")
        kill.result()
    require("member 3 did not answer the replay request" in error["error"]["message"], error)
    require(leader.run("cat data/branches/trial/proposal.json") == before and
            leader.run("cat data/branches/trial/diff.json") == raw, "failed replay published evidence")
    print("member 3 lost during replay: unavailable, previous evidence intact")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, required=True)
    parser.add_argument("--hosts", nargs=3, required=True, help="SSH destinations on a private IPv4 network")
    args = parser.parse_args()
    print(f"M18: {ROUNDS} rounds x 3 (spin {SPINS}, note), full both replay, warm-up then "
          "1/3, 3/1, 1/3; median CLI wall time ratio >= 2.5", flush=True)
    with ExitStack() as stack:
        sockets = stack.enter_context(tempfile.TemporaryDirectory())
        members = [Member(host, sockets, stack) for host in args.hosts]
        require(len({m.boot for m in members}) == 3, "need three different VPSs")
        leader, _, destination = members
        for i, member in enumerate(members):
            token = leader.run("./kronik cluster token --config config.toml") if i else None
            member.start(args.binary, token)
            until(f"{i + 1} active voters", lambda group=members[:i + 1]: balanced(group))
        start, read, marker = record(leader, destination)
        turns = history(leader)
        last = check_history(turns, start)
        expected = {"w1": {"n": "1"}, "w16": {"n": "4"}, "w13": {"n": "1"},
                    "f0": {"last": "2", "n": "2"}, "w4": {"n": "1"},
                    **{k: {"last": str(ROUNDS - 1)} for k in ("w0", "w2", "w3")}}
        require({k: state(leader, k) for k in SHARDS} == expected, "wrong production state")
        require(balanced(members), "leadership changed during recording")
        times = compare(members, start, last, read)
        sampled_proposal(leader, last)
        require(history(leader) == turns, "replay changed production history")
        catch_up(leader, marker)
        require({k: state(leader, k) for k in SHARDS} == expected, "production state changed")
        require(destination.run("cat requests") == b"/hold\n", "unexpected live HTTP")
        failed_worker(leader, destination)
    print(f"PASS M18: {speed(times[1], times[3]):.6f}x")


if __name__ == "__main__":
    main()
