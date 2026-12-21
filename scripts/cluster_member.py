"""How the cluster scripts (scripts/cluster-*.py) reach a member (#1108).

A member is an SSH target, which runs a command as `ssh TARGET COMMAND`, or
`docker:CONTAINER`, a member that scripts/cluster-docker.py started on this
machine, which runs it as `docker exec`. Either way the command is a line of
the member's shell, so the scripts' checks are the same on three VMs and on
one runner.
"""

import subprocess
from contextlib import contextmanager

DOCKER = "docker:"


def argv(target, cmd):
    """The command that runs the shell line `cmd` on the member `target`."""
    if target.startswith(DOCKER):
        return ["docker", "exec", "-i", target[len(DOCKER):], "sh", "-c", cmd]
    return ["ssh", "-o", "BatchMode=yes", target, cmd]


def ssh(host, cmd, check=True, stdin=None):
    r = subprocess.run(argv(host, cmd), input=stdin, check=False,
                       capture_output=True, text=True, timeout=180)
    if check and r.returncode != 0:
        raise SystemExit(f"ssh {host} {cmd!r} failed: {r.stdout.strip()} {r.stderr.strip()}")
    return r.stdout


def require_stopped(host):
    state = ssh(host, "systemctl show -p ActiveState --value kronik").strip()
    if state not in ("inactive", "failed"):
        raise SystemExit(f"{host}: expected kronik to be stopped, got {state!r}")


@contextmanager
def stopped(host):
    """Kill a member and check it is down on both sides of the survivor checks."""
    try:
        ssh(host, "systemctl kill -s KILL --kill-whom=main kronik && systemctl stop kronik")
        require_stopped(host)
        yield
        require_stopped(host)
    finally:
        ssh(host, "systemctl start kronik && systemctl is-active --quiet kronik")
