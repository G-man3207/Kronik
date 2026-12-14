# 0189. A sole voter waits for the second before writing the promotion

- **Status:** Proposed. Ships with the fix for #1828 and awaits a
  maintainer's acceptance.
- **Date:** 2026-12-14

## Context

A configuration takes effect on append ([ADR 0168](0168-raft-of-our-own-on-kroniks-log.md)).
When the sole voter promotes a learner, the new majority is **both**
replicas. If the learner stops answering, the old voter cannot commit the
change, undo it or win another election. It cannot tell whether the
learner wrote the entry and lost its reply. A leader that already has
three voters can get a majority of four without the fourth.

## Decision

For this transition alone, reserve the promotion as the last entry and
send it before writing it locally. Give the second voter one election
interval to acknowledge that index. A vote, a heartbeat or an ack of an
earlier entry does not count. The old voter can still lead alone; the
promotion itself commits only after **both** replicas have fsynced it.

Without the ack, drop just that reservation, elect the sole voter in a
new term and write its `ClusterTerm` at the reserved index. Persist the
new term and vote first, as in any election. The term change makes a
late reply stale and a learner's copy conflict. The leader never lost
ownership of the log ([ADR 0169](0169-a-leader-runs-the-whole-node.md)).
The writer reserves a configuration separately, so no client entry has
to move. The promotion fails, not the writer.

## Alternatives

Reusing the index in the same term would let two different records match.
Truncating a configuration found on disk at startup is unsafe: the known
commit index can lag a committed change. Holding the entry out of the
leader's log uses the existing recovery rule that discards state beyond
the durable log. There is no new persistent or wire format.

## Consequences

A successful promotion costs two successive fsyncs instead of two in
parallel. Other writes can wait behind it. Once it commits, loss of either
voter still costs the two-voter group its quorum. The group tests lose
the learner's reply after its fsync, commit another record on the sole
voter, reconnect the learner and retry with both kinds of log writer.
