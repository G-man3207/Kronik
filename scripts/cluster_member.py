"""How the cluster scripts (scripts/cluster-*.py) reach a member (#1108).

A member is an SSH target, which runs a command as `ssh TARGET COMMAND`, or
`docker:CONTAINER`, a member that scripts/cluster-docker.sh started on this
machine, which runs it as `docker exec`. Either way the command is a line of
the member's shell, so the scripts' checks are the same on three VMs and on
one runner.
"""

DOCKER = "docker:"


def argv(target, cmd):
    """The command that runs the shell line `cmd` on the member `target`."""
    if target.startswith(DOCKER):
        return ["docker", "exec", "-i", target[len(DOCKER):], "sh", "-c", cmd]
    return ["ssh", "-o", "BatchMode=yes", target, cmd]
