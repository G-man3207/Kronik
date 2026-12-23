# 0234. A durable decision for rollback by replay across shards

- **Status:** Accepted
- **Date:** 2026-12-23

## Context

[Issue 1071](https://github.com/G-man3207/Kronik/issues/1071) extends
[the state rebase](0017-state-rebase-record.md) to a cluster. A configuration
barrier does not drain running turns, replace mailboxes or tell a newly
elected leader what to do if the coordinator's reply was lost.

## Decision

Start before each shard's copy of the newest deployment. Close the cut as
in [ADR 0217](0217-cluster-replay-windows.md), including both sides of a
call. Refuse a rewind past the previous configuration, a state replacement
or retained history. Show all the actual starts and ends in one reviewed
diff. Require approval even if policy allows the change.

Use the cluster replay engine on the coordinator's replicas. Match sends
from the fork, not production arrivals. Keep the receiver's order for
matched turns. Leave new unmatched messages and timers pending for live
execution. Stage turns and their ordered delivery records on the respective
shard logs under a fresh attempt ID. They are inert without a switch.

Drain and fence all shards. Recheck the tails under the fence, replay any
gap, check the approval and stage only an identical prefix's extension.
Each nonzero leader commits its exact local switch as a `Prepare` before
voting. A prepared shard stays fenced across elections and restart. Shard
zero commits its `Switch` only with every vote. This is the decision; the
configuration copier installs each matching prepared range, not shard
zero's range. The existing epoch barrier releases turns once all shards
have installed. Delivery and acknowledgement attempts from before the
switch cannot act on the replacement mailboxes.

Recovery asks shard zero under the same deploy lock as the decision. A
missing reply or a local read is not an abort. Without a committed switch,
shard zero must commit an abort before the participant can record the abort
and resume. At `max_pause`, an unprepared pause expires. A prepared shard
instead returns `UNAVAILABLE` for requests it has not started until the
decision is known. A committed switch must finish even after timeout.

## Alternatives

Independent shard replays can invent deliveries. Reopening on a timeout
can acknowledge writes the switch will overwrite. Installing on a timeout
can make an aborted change visible.

## Consequences

Loss of quorum can prevent progress, not split the decision. Recovery
needs retained staging records and a reconstructible base. Tests distinguish
commit from abort on the same participant log and delay a delivery and an
acknowledgement across replacement. Upgrade all members before using this
operation: old readers do not understand the new `StateRebase` parts.
