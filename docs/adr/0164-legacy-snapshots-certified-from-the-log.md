# 0164. Snapshots from before v0.4 are certified from the log

- **Status:** Accepted
- **Date:** 2026-11-29

## Context

Before a read that scrubs secret values, and since #268 before an operator
record whose reason it scrubs, the node certifies the inventory of every secret
version that its retained data can hold. The inventory takes the ledger rows
of the current state and of every retained snapshot, and checks the version
that each effect record in the retained log cites against them.

A snapshot that v0.3.0 or older wrote has no ledger (no `secret_versions`
table), and certification refused every such snapshot. On data from v0.1.0
or v0.3.0, ten reads answered 503 `SECRET_UNAVAILABLE` from v0.4.0 on, for as
long as retention kept such a snapshot. With #268, every operator mutation
that carries a reason refused as well, and the released-compatibility check
failed for both releases (#965). Invariant I16 has every release read the
format of the releases before it, and the compatibility corpus checks each
published release directly.

The evidence that the refusal asked for exists:

- Releases before v0.4 keep every secret version as a row of
  `keys/secrets.db`, and a delete clears the value but keeps the row. The
  start imports every legacy row into the ledger, under the legacy fence
  (`LEGACY_SECRET_VERSION_MAX`).
- Secret bytes reach actor state only through effects. An effect records the
  version that it used ([ADR 0090](0090-secret-backends-and-versions-in-the-log.md)),
  and the log scan checks each such version against the ledger.
- A snapshot is the state after the log's records up to its LSN.
- For the log itself, legacy data already has a rule: certification refuses
  when a reveal grant or a foreign actor's secret exists, the ledger carries
  the legacy fence, and the retained log no longer starts at LSN 1.

## Decision

A snapshot without a ledger is certified with the same evidence as the
legacy log:

- It is accepted only when the ledger's format floor is the legacy fence, that
  is, when the store was imported from one older than v0.4. In any other
  store, a snapshot without a ledger has lost it, and certification still
  refuses.
- It contributes no ledger rows. Its config records join the current ones,
  so its reveal grants and foreign actors count toward the legacy log's rule.
- The legacy log's rule then decides. With the log retained from LSN 1, the
  scan covers every record that the snapshot was made from. Without reveal
  grants, no secret value could have reached its state.

## Alternatives

- Quarantine a snapshot from before v0.4 once a newer one exists. This
  removes the restore points and fork bases at those LSNs, and it is safe
  only by the same argument as above.
- Accept such a snapshot only while the log starts at LSN 1, with or without
  reveal grants. The current state derives from the same legacy records and
  is accepted under the legacy log's rule, so the stricter rule would make
  nothing safer and would keep compacted nodes failing.
- Declare a direct upgrade from v0.1.0 or v0.3.0 unsupported. This drops an
  upgrade path that the compatibility corpus covers, without the notice that
  the compatibility policy gives.

## Consequences

The data of v0.1.0 and v0.3.0 certifies its inventory at the first start, and
the compatibility check passes for both releases. The test
`a_snapshot_without_a_ledger_certifies_in_a_store_imported_from_a_legacy_one`
checks the rule, and the installation identity's test of #962 checks that a
snapshot without a ledger still refuses in a store that was never a legacy
one.

What the legacy log's rule refuses is unchanged. A node imported from a store
older than v0.4, with a reveal grant or a foreign actor's secret, whose log no
longer starts at LSN 1, still cannot certify its inventory. Since #268 that
also refuses operator mutations that carry a reason. A node that has
certified since its upgrade can rely on what that certification read; that
is #968, and the amendment below.

## Amendment 2026-11-29: a compacted legacy log that the watermark covers

The legacy log's rule refused every node imported from a store older than v0.4,
with a reveal grant or a foreign actor's secret, whose log no longer starts at
LSN 1, even when a certification had read the records that retention removed
later (#968). The rule now also accepts a log whose first record is at LSN
`first` when the node's coverage watermark (`secret-coverage.json`) notes a
finished certification through LSN `first - 1` or later.

This adds no new trust: every certification's scan already skips what the
watermark covers. It is also sound for this rule. Every release that writes a
watermark the node trusts (schema v2, since v0.4.1) applies the legacy rule to
reveal names taken from the full config history, which nothing trims, and from
the retained snapshots. So the certification that wrote the watermark either
read the log from LSN 1, itself or through an earlier watermark, or found no
reveal grant and no foreign actor's secret. In the second case, no record
before its watermark can show a version reaching an actor. A watermark that
v0.4.0 wrote (schema v1) is still ignored, a restored node has none, and a node
without one that covers the removed records still cannot certify. The test
`a_legacy_store_with_a_reveal_grant_certifies_a_compacted_log_its_watermark_covers`
checks both outcomes.
