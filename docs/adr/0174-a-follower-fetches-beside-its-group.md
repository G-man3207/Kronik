# 0174. A follower fetches beside its group, while its leader is heard from

- **Status:** Accepted (decided under the [maintainers' delegation of the
  cluster track](https://github.com/G-man3207/Kronik/wiki/Project-status#milestones),
  2026-12-01)
- **Date:** 2026-12-01

## Context

Before a follower writes a leader's entries, it fetches from that leader
what they need: a deployment's code, shard 0's keystore or the secret store
(ADR 0170). The fetch ran inside the group's driver
(`GroupConfig::before_write`), the task that also ticks the group, steps its
votes and answers the leader's heartbeats. It uses the cluster port's calls:
up to 3 s to connect, 3 s for TLS and 10 s for the answer (#1079).

While a fetch waited, the follower's group stood still. When the leader died
or was cut off during a fetch, the follower neither noticed the silence nor
voted until its fetches gave up, so the election waited for a majority's
fetches. A fetch that was only slow did harm too: the followers that waited
did not answer the leader's heartbeats, and after an election timeout
check-quorum deposed a leader that was working. On three VMs, with the
leader of shard 0 refusing new connections on its cluster port, so that the
followers' fetch of a deploy's code stalled, the leader lost shard 0 within
the 6 s stall in two runs out of two, and its member restarted (ADR 0169).

ADR 0172 bounds a forward to a leader by the group's lease
(`Raft::live_leader`). The fetch could not use that bound, because the lease
is the driver's own state and the driver was the one waiting.

## Decision

1. The driver polls the hook once. With nothing to fetch, as for nearly
   every append, the hook is ready at once and the append is stepped as
   before.
2. A hook that is still pending runs on a task of its own, and its append
   waits beside the driver. The driver goes on ticking and stepping votes,
   heartbeats and appends without entries. When the fetch succeeds, the
   driver steps the append; when it fails, the append is dropped as before
   and the leader sends it again.
3. A fetch lasts while its sender is the leader this replica hears from in
   the append's term (`live_leader`, ADR 0172). The driver checks this after
   every input; once the check fails, the fetch is dropped at its next await
   and the append with it. No fetch starts for an append from a leader this
   replica has not heard from yet (a new term's first message): the next
   heartbeat makes that member the leader, and it sends the append again.
4. A group runs one fetch at a time, until the fetch's task has ended, even
   a dropped one: the hooks install whole stores (ADR 0170), and they never
   run twice at once on one group. Appends with entries that arrive
   meanwhile are dropped, and the leader sends them again after its next
   heartbeat.

## Alternatives

- **A timeout well under an election timeout, with the append retried.**
  It bounds the wait, but not by the leader's liveness: a fetch that needs
  longer, such as large code on a slow link, would fail every time, and
  the entry would never reach that follower.
- **Queue the appends that arrive during a fetch.** The leader sends them
  again after a heartbeat anyway, and a queue would grow with appends that
  a change of leader makes stale.
- **Step the append and write its entries once the fetch ends.** The core
  would count entries that are not in the log yet, and every later append
  and answer would have to wait for that write: an asynchronous log, a much
  larger change.

## Consequences

The group tests in `kronik-cluster` hold the followers' fetches. A fetch
that lasts five election timeouts leaves the leader in place, and its append
commits once the fetch ends. When the leader stops answering while both
followers fetch from it and the fetches never end, the others elect a leader
within the usual time (under 2 s with 10 ms ticks) and commit. Both tests
fail without this change. On the three VMs, with the same stall, the leader
kept shard 0 through the stall in three runs out of three. Each follower's
fetch timed out twice meanwhile, and once the leader was cut off, the
followers gave their fetches up and saw another leader 1.3 to 1.5 s after
the cut, within an election timeout of 1 to 2 s. The partition test of ADR
0172 still passed: every forward arrived once, the longest wait 1.8 s.

A follower whose leader answers heartbeats but not fetches still spends a
fetch's timeout on each try, and its append waits that long, but its group
goes on meanwhile. While a follower fetches, the leader sends it an append
after each heartbeat, which the follower drops; before, those appends
queued in the follower's driver.
