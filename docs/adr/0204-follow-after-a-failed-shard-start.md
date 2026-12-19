# 0204. Follow a shard whose node could not start

- **Status:** Proposed. Ships with #2037 and awaits a maintainer's acceptance
  of the rule for returning to leadership.
- **Date:** 2026-12-19

## Context

A replica can have every log entry and still be unable to run the shard's
node, for example when its local `state.db` is damaged. Reopening its group
as after a lost leadership (ADR 0171) lets it win the next election or accept
another handover. On three members, the preferred leader of shard 1 failed
11 starts in 16 seconds while two others could run it.

## Decision

If the node of a shard above 0 fails to start while this member still leads
it, log the cause and reopen the group as a follower that cannot campaign.
This applies to both an election timeout and a leader's `TimeoutNow`. The
replica continues to vote and replicate. The restriction is local to this
shard and lasts until the member restarts. It changes no membership, log
record or message. Losing leadership during startup is not a failed start.

A start that the shard's engine check refuses (`ENGINE_VERSION_MISMATCH`)
is not one either. That member stays electable and asks again each time it
leads the shard, as ADR 0203 decides and for the reasons it gives.

## Alternatives

Exiting the member as for shard 0 would interrupt its other shards and let
a service manager repeat the failure. Declining handovers alone would let
the replica win an ordinary election. A drain (ADR 0201) affects every shard
and still allows an election.

## Consequences

A leader can still try a handover. As with other unanswered transfers, the
leader resumes appends after at most one election timeout and waits before
asking again (ADR 0168). If no eligible voter has a sufficiently recent log,
the shard needs repair before it can elect a leader. The three-member test
in `cluster_rejoin_empty.rs` damages a shard's state, checks the new leader
and the follower's progress, then repairs and restarts the member.
