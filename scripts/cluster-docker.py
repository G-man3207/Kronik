#!/usr/bin/env python3
"""Three members of a cluster in containers on this machine, and the checks of
the eleven cluster scripts against them (#1108).

Usage: sudo python3 scripts/cluster-docker.py --bin KRONIK --out DIR [--only NAME...]

Each member is a Debian 13 container with systemd as its first process, the
root service that `kronik serve --init --root` installs, and an address of its own on
a bridge network: as on a VM, a script kills its service with systemctl, cuts
it off with iptables and reads its journal. The scripts reach the members with
`docker exec` (`--hosts docker:CONTAINER`, scripts/cluster_member.py), and
this machine is the client the scripts' usage lines describe: it reaches the
gateways on the bridge, serves cluster-slow-call.py's slow answers on port 80
of the bridge's address, and is the members' trusted proxy. Root, for that
port and for the privileged containers.

Each script gets a cluster of its own, so that what one leaves behind (a
member stopped, traffic, open state) decides no other's result. It is formed
as the operations guide's "A cluster" says, with 16 shards, the test guests
counter, media and room deployed, and the settings that the scripts' usage
lines ask for, and removed after the script. The script starts once every
shard has the leader the cluster moves it to on its own, so that no
leadership moves in the middle of it. cluster-connections.py runs
without --foreign: the members have no runsc. cluster-balance.py gets a
fourth container that is no member yet, for its join. Every script runs,
also after one failed. --out gets a directory per script with its output, the
partition's attempts, and every member's configuration, cluster status and
journal. Exits 1 when a script failed.
"""

import argparse
import json
import pathlib
import subprocess
import sys
import time

import cluster_member

ROOT = pathlib.Path(__file__).resolve().parents[1]
BASE = "debian@sha256:f6b08b09a05725f9431502d3b5714f5c4576e82c1a84fa1debe0c24a7e0c3ec4"
IMAGE = "kronik-cluster-member"
NETWORK = "kronik-cluster"
MEMBERS = ["kronik-m1", "kronik-m2", "kronik-m3"]
SPARE = "kronik-m4"
CONFIG = "/etc/kronik/kronik.toml"
REASON = "--reason 'cluster-docker.py'"
# systemd, the system's root certificates (an actor's fetch loads them, also
# for plain HTTP), and what the scripts run on a member besides kronik:
# iptables (partition), curl (failover), python3 (privacy).
DOCKERFILE = f"""FROM {BASE}
RUN apt-get update \\
 && apt-get install -y --no-install-recommends systemd systemd-sysv ca-certificates \\
    iptables curl python3 \\
 && rm -rf /var/lib/apt/lists/*
STOPSIGNAL SIGRTMIN+3
CMD ["/sbin/init"]
"""
CHECKS = ["cluster-partition.py", "cluster-slow-call.py", "cluster-failover.py",
          "cluster-lists.py", "cluster-secrets.py", "cluster-connections.py",
          "cluster-retention.py", "cluster-privacy.py", "cluster-leave.py",
          "cluster-drain.py", "cluster-balance.py"]


def run(cmd, stdin=None, check=True, timeout=300):
    r = subprocess.run(cmd, input=stdin, capture_output=True, text=True, timeout=timeout)
    if check and r.returncode != 0:
        raise SystemExit(f"{' '.join(cmd)!r} failed: {r.stdout.strip()} {r.stderr.strip()}")
    return r.stdout


def on(member, line, stdin=None, check=True):
    """A shell line on a member, as the scripts run it."""
    return run(cluster_member.argv(f"docker:{member}", line), stdin=stdin, check=check)


def config(proxy, history):
    """The members' kronik.toml: the gateway on every address, the master
    key where `serve --init` puts it, and the settings of the scripts' usage
    lines."""
    return f"""[server]
http_listen = "0.0.0.0:80"
api_listen = "127.0.0.1:9470"

[keys]
master_key_file = "/etc/kronik/master.key"

[gateway]
trusted_proxies = ["{proxy}"]

[privacy]
subject_from = "header:x-subject"

[retention]
history = "{history}"
snapshot_interval = "10s"

[log]
segment_max_age_s = 5

[secrets]
refresh = "15s"

[promote]
max_gap = "30s"
"""


def status(member):
    try:
        return json.loads(on(member, "kronik cluster status", check=False))
    except ValueError:
        return None


def leader():
    """The container that leads shard 0, or None."""
    for m in MEMBERS:
        s = status(m)
        if s and s["metadata"]["leader_member_id"] is not None:
            lead = s["metadata"]["leader_member_id"]
            for n in MEMBERS:
                if json.loads(on(n, "cat /var/lib/kronik/cluster/member.json"))["node"] == lead:
                    return n
    return None


def balanced(s):
    """Whether every shard has three voters and the leader it moves to on its
    own: the `shard mod 3`-th voter, but for shard 0, which stays where it is
    (`preferred_leader` in crates/kronik-cluster/src/member.rs)."""
    for g in s["shards"]:
        voters = sorted(g["local"]["voters"])
        if len(voters) != 3 or g["leader_member_id"] is None:
            return False
        if g["shard_id"] and g["leader_member_id"] != voters[g["shard_id"] % 3]:
            return False
    return len(s["members"]) == 3 and len(s["shards"]) > 1


def settle(wait=180.0):
    """Waits until the cluster is balanced: a leadership that moved during a
    script would be a failover the script did not make."""
    deadline = time.time() + wait
    while time.time() < deadline:
        s = status(MEMBERS[0])
        if s and balanced(s):
            return
        time.sleep(1)
    raise SystemExit(f"the cluster did not settle within {wait}s: {s}")


def boot(member, wait=120.0):
    """Waits until the member's systemd has started (degraded: a container
    loads no kernel modules)."""
    deadline = time.time() + wait
    while on(member, "systemctl is-system-running --wait", check=False).strip() not in (
            "running", "degraded"):
        if time.time() > deadline:
            raise SystemExit(f"{member}: systemd did not start within {wait}s")
        time.sleep(1)


def machine(m, binary, proxy, history="1m"):
    """Starts the container `m` with the service installed; its address."""
    run(["docker", "run", "-d", "--name", m, "--hostname", m, "--network", NETWORK,
         "--privileged", "--cgroupns=private", IMAGE])
    run(["docker", "cp", binary, f"{m}:/usr/local/bin/kronik"])
    boot(m)
    on(m, f"mkdir -p /etc/kronik && cat > {CONFIG}", stdin=config(proxy, history))
    on(m, "kronik serve --init --root")
    return run(["docker", "inspect", "-f",
                f'{{{{(index .NetworkSettings.Networks "{NETWORK}").IPAddress}}}}', m]).strip()


def spare(binary, proxy):
    """Starts a machine as it is before `kronik cluster join`; its address."""
    address = machine(SPARE, binary, proxy)
    on(SPARE, "systemctl stop kronik && find /var/lib/kronik -mindepth 1 -delete && "
              "rm /etc/kronik/master.key")
    return address


def form(binary, proxy, history):
    """Starts the members and forms the cluster."""
    address = {m: machine(m, binary, proxy, history) for m in MEMBERS}
    first, *others = MEMBERS
    at = f"{address[first]}:7480"
    on(first, f"systemctl stop kronik && kronik cluster init --config {CONFIG} "
              f"--advertise {at} --listen {at} --shards 16 --reason 'cluster check' && "
              "systemctl start kronik")
    token = on(first, f"kronik cluster token --config {CONFIG}").strip()
    for m in others:
        at = f"{address[m]}:7480"
        on(m, "systemctl stop kronik && find /var/lib/kronik -mindepth 1 -delete && "
              "rm /etc/kronik/master.key")
        # Refused while the first member starts; a join again is the same.
        deadline = time.time() + 120
        while True:
            r = subprocess.run(cluster_member.argv(
                f"docker:{m}", f'kronik cluster join --config {CONFIG} --advertise {at} '
                               f'--listen {at} --reason "cluster check" "$(cat)"'),
                input=token, capture_output=True, text=True)
            if r.returncode == 0:
                break
            if time.time() > deadline:
                raise SystemExit(f"{m}: cluster join failed: {r.stderr.strip()}")
            time.sleep(2)
        on(m, "systemctl start kronik")
    settle()


def deploy(serve_host):
    """The guests and the grants and limits the scripts need, through the
    leader of shard 0."""
    lead = leader()
    for guest in ["counter", "media", "room"]:
        run(["docker", "cp", str(ROOT / f"tests/guests/{guest}.wasm"), f"{lead}:/root/"])
        on(lead, f"kronik deploy /root/{guest}.wasm {REASON}")
    on(lead, f"kronik limits set counter --effect-timeout 60s {REASON}")
    on(lead, f"kronik grant counter http:{serve_host} {REASON}")
    on(lead, f"kronik grant room connection:send-now {REASON}")


def remove(image=False):
    """The containers and their network, also of a run that was stopped."""
    subprocess.run(["docker", "rm", "-f", *MEMBERS, SPARE], capture_output=True)
    subprocess.run(["docker", "network", "rm", NETWORK], capture_output=True)
    if image:
        subprocess.run(["docker", "image", "rm", IMAGE], capture_output=True)


def collect(out):
    for m in [*MEMBERS, SPARE]:
        if subprocess.run(["docker", "inspect", m], capture_output=True).returncode != 0:
            continue
        d = out / m
        d.mkdir(exist_ok=True)
        for name, line in [("kronik.toml", f"cat {CONFIG}"),
                           ("cluster-status.json", "kronik cluster status"),
                           ("journal.log", "journalctl -u kronik --no-pager -o short-precise")]:
            r = subprocess.run(cluster_member.argv(f"docker:{m}", line),
                               capture_output=True, text=True, timeout=300)
            (d / name).write_text(r.stdout + r.stderr)


def check(name, binary, d, timeout):
    """Runs the script `name` against a cluster of its own; its output and the
    members' files go to `d`. The script's exit code, or why it did not run."""
    d.mkdir(parents=True, exist_ok=True)
    try:
        run(["docker", "network", "create", NETWORK])
        # This machine's address on the bridge, as the members see it.
        proxy = run(["docker", "network", "inspect", "-f",
                     "{{range .IPAM.Config}}{{.Gateway}}{{end}}", NETWORK]).strip()
        form(binary, proxy, "1h" if name == "cluster-partition.py" else "1m")
        deploy(proxy)
        args = {"cluster-partition.py": ["--out", str(d / "partition-attempts.jsonl")],
                "cluster-slow-call.py": ["--serve-host", proxy]}.get(name, [])
        if name == "cluster-balance.py":
            args = ["--join", f"docker:{SPARE}", "--advertise", f"{spare(binary, proxy)}:7480"]
        with open(d / "output.log", "w") as log:
            return subprocess.run(
                [sys.executable, str(ROOT / "scripts" / name),
                 "--hosts", *[f"docker:{m}" for m in MEMBERS], *args],
                stdout=log, stderr=subprocess.STDOUT, timeout=timeout).returncode
    except subprocess.TimeoutExpired as e:
        return f"timed out: {e}"
    except SystemExit as e:
        return f"the cluster: {e}"
    finally:
        try:
            collect(d)
        finally:
            remove()


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--bin", required=True, help="the kronik binary the members run")
    ap.add_argument("--out", required=True, help="where the logs go")
    ap.add_argument("--only", nargs="+", choices=CHECKS, help="these scripts only")
    ap.add_argument("--timeout", type=float, default=2400.0, help="for one script, s")
    a = ap.parse_args()
    out = pathlib.Path(a.out)

    failed = []
    remove(image=True)
    try:
        run(["docker", "build", "-q", "-t", IMAGE, "-"], stdin=DOCKERFILE, timeout=900)
        for name in a.only or CHECKS:
            print(f"{name} ...", flush=True)
            start = time.time()
            d = out / name.removesuffix(".py")
            code = check(name, a.bin, d, a.timeout)
            print(f"{name}: {'passed' if code == 0 else f'FAILED ({code})'} "
                  f"in {time.time() - start:.0f}s", flush=True)
            if code != 0:
                failed.append(name)
                if (d / "output.log").exists():
                    print((d / "output.log").read_text()[-4000:], flush=True)
    finally:
        remove(image=True)
    print(json.dumps({"failed": failed}))
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
