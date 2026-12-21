# 0212. Roll an engine change member by member

- **Status:** Proposed. Ships with `kronik upgrade roll` (#2003) and awaits a
  maintainer's acceptance.
- **Date:** 2026-12-20

## Context

The build brief's M19 has `kronik upgrade roll` upgrade one node at a time:
drain, switch, health check, then the next. The upgrade stops and is rolled
back automatically if `upgrade check` or a health check fails. Each shard
admits an engine on its own check ([ADR
0203](0203-each-shard-admits-an-engine-on-its-own-check.md)), and `kronik
node drain` moves a member's shards away ([ADR
0201](0201-drain-a-member-for-maintenance.md)). With those, the operations
guide changed a member's binary by hand in four steps, and
`scripts/cluster-engine.py` ran the same steps over ssh.

A switch replaces the binary that the member's service runs and restarts
the service. That takes root on the member's host, outside the daemon:
both units run under `ProtectSystem=strict`, so the daemon cannot replace
its own binary. The brief prescribes no service that distributes binaries.
A check's report is local to its member and is never copied (ADR 0203).

## Decision

1. **The roll is a command on a member that reaches the other hosts with
   ssh.** `kronik upgrade roll --binary <PATH> --reason <REASON>` runs as
   root on a member whose daemon runs. It reads every member's `/status`
   over the cluster port with this member's certificate, as `kronik node
   drain` does, and records the drains with its reason. The host's part of
   a step runs with `sh` on this member's host. On another member's host it
   runs with `ssh -o BatchMode=yes <host>`, where `<host>` is the host of
   the member's advertised address; ssh's own configuration can give it a
   user, a port or a key. The operator puts the new binary at `--binary` on
   every host first. The roll replaces the binary that `kronik.service`
   runs, which has to be the binary that runs the roll, at the same path on
   every host. It keeps the replaced binary next to it, with `.before-roll`
   appended to its name.
2. **A roll begins on a healthy cluster, with one engine to change.**
   Before it changes anything, and in place of changing anything with
   `--dry-run`, the roll requires that every member answers and none is
   drained, and that every shard has a leader that reports every voter
   caught up. It reads, on every host, which binary the service runs and
   the engines of that binary and of `--binary`. The service must run this
   command's binary, of the engine that the member's daemon reports, and
   `--binary` must have one engine on every host. The members that do not
   run that engine must all run one other. Those that run it already are
   skipped, so a roll that stopped can be run again.
3. **One member at a time, the leader of shard 0 last.** The members go in
   the order of their ids, the leader of shard 0 at the start last, as the
   manual steps had it (ADR 0203). For each member:
   1. drain it;
   2. run `<binary> --json upgrade check --window <WINDOW>` on its host,
      which must exit 0 and pass;
   3. switch it: keep the binary, `systemctl stop kronik`, install
      `--binary` in its place, `systemctl reset-failed kronik`, and
      `systemctl start kronik`;
   4. check its health, drained;
   5. end its drain;
   6. check its health again.

   The next member's drain begins only once the last health check has
   passed.
4. **Health is what the members answer, five seconds in a row.** A health
   check passes when, in five rounds a second apart and in a row, every
   member answers its `/status`, the member's own answer names the engine
   it was switched to, every member agrees on whether it is drained, a
   drained member leads no shard, and every shard has a leader that reports
   no voter behind it (`under_replicated` is false). The member that
   restarted is a voter of every shard, so the last condition covers its
   catching up. Five rounds in a row catch a daemon that restarts in a
   loop. The check fails after three minutes and says what was wrong last.
5. **A failed step stops the roll and rolls back.** No other member is
   switched after the step that failed. The rollback takes the same steps
   with the binary kept as `.before-roll`:
   1. If a member that the roll switched had its drain ended, it may lead
      shards that switched engines, which the members on the old engine
      refuse (ADR 0203). Each of those members first runs the old binary's
      own check, so that it can lead them again.
   2. The drain of the member that failed ends, if the roll had not
      switched it.
   3. The members that the roll switched go back, the last first: drain,
      the check with the kept binary, the switch back, health, the end of
      the drain, health.

   A roll that rolled back exits 1 with the code of the failure that
   stopped it, and with `--json` prints its result with `outcome`
   `rolled_back`. When a step of the rollback fails too, the rollback stops
   there, with `outcome` `stopped`. The roll reports both failures and
   each member's drain state and confirmed engine. A switch may have
   replaced the binary even if it failed, so it still needs rollback.
   But the script may not even have started: until the member passes its
   first health check after the attempt, its engine is `unverified` in
   both text and JSON (#2272). The operator goes on by hand, as the
   operations guide says, or runs the roll again with the binary that
   every member should run.
6. **The output says what happened.** The text has one line for each step
   as it ends. `--json` prints one result with the plan, every step, the
   outcome and the errors, also when the command exits 1.
7. **A member declines to take over a shard that it refuses.** While the
   members run two engines, a leader on the new engine hands a switched
   shard to its preferred leader, or to a less loaded member, on the old
   engine. That member refuses the shard and gives it up (ADR 0203), the
   leader takes it back and hands it over again. On three machines a shard
   went back and forth every six seconds and was without a leader for two
   and a half of them, so no health check passed. A member that has
   refused a shard for its engine therefore ignores the leader's
   `TimeoutNow` for that shard, as a drained member does (ADR 0201): the
   leader keeps the shard and asks another voter, or the same one again
   after ten seconds. The member takes such a shard again once it has run
   it, or once a report for its engine is written in the shard's directory
   after the refusal, since the check may have been run for this. An
   election still makes it the shard's leader when no other member can
   be, as ADR 0203 has it.

## Alternatives

- **Let the daemons switch themselves, coordinated in shard 0's log.** The
  units' hardening keeps the daemon from replacing its binary. That is worth
  keeping: a daemon that can rewrite the binary it starts from can make a
  compromise outlast a restart. It would also need new log records, a
  format change.
- **Run from an operator's machine, all over ssh.** That needs no member
  certificate, but each round of questions would cost an ssh connection for
  each member, and the drains would go through ssh as well. On a member, the
  roll uses the drain's own code and view of the cluster.
- **Copy the binary to the hosts.** Distribution is the operator's, since
  the brief names no service for it. The roll reads the engine of
  `--binary` on every host before it begins, so a wrong or missing file
  stops it before it changes anything.
- **Roll back only the member that failed.** The brief has the upgrade
  rolled back. While the members run two engines, a shard that switched can
  be led only by some of them (ADR 0203), which is the state a rollback
  ends.
- **Health from `GET /v1/health`.** Only the leader of shard 0 serves the
  API, and its health does not say whether a member has caught up.
- **One record in shard 0's log for the cluster's engine**, the alternative
  that ADR 0203 left to this command. Each shard still switches on its own
  check, and the roll orders the switches without such a record.
- **Members tell each other their engines, and leaders hand shards only to
  members of the shard's engine.** That would avoid even the declined
  hand-over, but needs a new field in what members exchange and in the
  placement. A member knows best what it refuses, and the drain's decline
  already exists.
- **Health checks that tolerate a shard without a leader now and then.**
  They would have passed the back and forth of point 7, in which the shard
  answered nothing for seconds at a time: the brief asks for an upgrade
  without interruption.

## Consequences

- The roll needs root on every host, and ssh from the member it runs on to
  every other one, without a password and with each host's key known. It
  takes every member to be installed by `kronik serve --init`: the unit
  `kronik.service`, the binary at one path, and the configuration at
  `--config`'s path.
- While a roll runs, a shard that switched can be led only by members on
  the new engine. A member on the old engine that is elected to it refuses
  it (ADR 0203), and the health checks wait until the shard has a leader.
- Each member checks its own copy of every shard, and its reports stay
  where it wrote them: no step copies a report.
- A roll that stopped leaves the members as its output says. The operations
  guide's manual steps are the way on, and so is the roll itself, run again.
- The roll is only as good as each member's check. A member checks a shard
  that it has followed and never led from its snapshots and the log after
  them (#2123, ADR 0203).
- Unit tests of `kronik::cluster::roll` cover the order, the refusals, the
  health checks, the check's verdict, and the steps of a roll, of each of
  its rollbacks and of a rollback that stops, with a stand-in cluster. A
  test of `kronik-cluster` has a member decline a shard's hand-over and take
  it once it no longer declines. `scripts/cluster-engine.py --roll` runs the
  command on three machines under load, and with `--fault check` and
  `--fault health` the second member's check fails or its daemon does not
  start. It needs two binaries of different engines and root over ssh, so no
  workflow runs it.
- On three VPSs and 16 shards (2026-12-20), with release builds of this
  change as v0.7.0-dev and v0.7.1-dev, and counters on every shard that
  increment, send to and call each other through every member's gateway:
  - the roll from v0.7.0-dev to v0.7.1-dev completed: three members, 18
    steps in order, 2,312 requests with none lost, run twice or left
    unanswered, and every shard's log on every member ending on v0.7.1-dev
    after an `EngineUpgrade` of this roll, one engine at a time;
  - from v0.7.1-dev back, with the second member's check failing, the roll
    stopped there, the two members still on the old engine checked with
    it, and the first member went back: 2,187 requests, every member and
    every shard on v0.7.1-dev again, the switches and their reversal
    recorded in order;
  - the same with the second member's daemon not starting: its health
    check failed after three minutes, and both switched members went back,
    the second first: 6,691 requests, none lost;
  - with the builds rebuilt after the last change to the code, the roll
    from v0.7.1-dev back to v0.7.0-dev completed: 18 steps, 3,376 requests,
    none lost, and every shard on v0.7.0-dev.

  Before point 7, the first roll stopped at the second member's health
  check, with a shard going back and forth as that point says, and rolled
  back.
