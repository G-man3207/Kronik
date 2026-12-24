# M3 fork, replay and behavior diff

Status: binding for M3. Builds on `m1-core.md` and `m2-effects.md`; brief
sections "Forks, replay och beteendediff", "Deploy, propose, promote och
rollback", policy, invariants I1, I4, I5, I7, I13. §7 (the policy interface)
is self-contained for the `kronik-policy` implementer.

## 1. Crates

| Crate | M3 adds |
| --- | --- |
| `kronik-fork` | `Fork` (branch metadata and state at the fork point), `ProductionIndex` (root inputs, production turns by causal key, effects by causal key and ordinal), `Replayer` (isolated and continuous replay, the deterministic scheduler, the replay effect gate), `Diff` (builder, `kronik.diff/v1` JSON, Markdown), `Sampler`. Pure except for reading logs and opening in-memory stores. |
| `kronik-policy` | Rules in TOML, CEL evaluation against the diff JSON, default rules (§7). Implemented against §7. |
| `kronik-store` | Overlays (`Store::overlay_begin/rollback`: savepoints on `state.db` and on every actor database touched), `StateDb::apply` inside a savepoint so it nests in an overlay, in-memory stores for production cursors. |
| `kronik-sched` | Branch-aware code lookup for replay, `propose`, `approve`, `promote` with catch-up, `rollback`, policy records; `Deployment` with `PROMOTE`/`ROLLBACK`. |
| `kronik-api` | The endpoints in §9. |

## 2. Branches and forks

- **A fork is a branch** named `f-<12 hex>` (or `--name`), created at a
  fork point `fork_lsn` on `main` (`--at <lsn>`, `--at <RFC 3339 time>`: the
  last LSN whose logical time is ≤ the time, found from `segments.last_time_ms`
  and a read that walks back across a configuration-only segment, or `now`:
  the applied LSN).
- **Storage.** `branches/<fork>/log/` holds the fork's own records; its
  first record is `BranchCreated {branch, parent_branch: "main", fork_lsn,
  no_pii, proposal_id, audit}` at LSN `fork_lsn + 1`. Fork LSNs continue
  main's numbering from the fork point, so turn ids `<fork>:<lsn>` never
  collide with main's. `branches/<fork>/diff.json` holds the latest diff.
  Main knows its forks by scanning `branches/` at startup.
- **State at the fork point** is main's state after `fork_lsn`: built by
  applying main's log `1..=fork_lsn` into an in-memory store (snapshots from
  M6 will start from the nearest snapshot instead). A fork's own state is
  that plus its own records.
- **Configuration (I5).** Deployments, grants, limits and policy as of the
  fork point (main's configuration records with LSN ≤ `fork_lsn`), plus the
  fork's own configuration records (a proposal deploys its code in the fork
  with a `Deployment` in the fork's log; a direct deploy over history is
  allowed in a fork).
- **No live effects (I7).** The replay gate never calls `Net`. An effect is
  answered from production's recording (§3.5), or by a stub rule, or
  `FailClosed`. `[fork] live_allowlist` (hosts) may allow replay-safe GETs to
  listed hosts; empty by default, and nothing else ever leaves.
- **`--no-pii`**: the fork's actors read pseudonyms in place of
  subject-tagged values, whether recorded plain or sealed
  ([M8 privacy](m8-privacy.md) §9). The diff redacts subject-tagged
  values with or without the flag (§5.4).

## 3. Replay

### 3.1 Root inputs

The input of replay is every **root input** in main within the window
`(fork_lsn, to_lsn]`: each main `TurnRecord` whose causal key has an empty
path and whose input is not `migrate` (HTTP requests, operator messages,
dead-letter resends). Inner messages, calls, timers and migrations are never
taken from the recording; they arise from the fork's code. A root input is
identified by its production LSN and its root id.

### 3.2 Production index

Built once per replay from main's log over the window (plus the records
needed for state, §3.3): production turns by causal key (`TurnRecord` with
outcome, writes, messages, timers, effects, SQL change sizes, fuel, memory,
logical time, seed), production effects by `(causal key, ordinal)`, and the
causal tree of each root input (production turns whose causal key starts with
the root id).

### 3.3 Isolated replay (default for the diff's main part)

- Each root input runs against **production's state at its own LSN** in an
  overlay that is discarded afterwards: a production cursor (an in-memory
  store) applies main's records in LSN order up to the record before the
  tree's first one: the root turn's `TurnBegin` when it wrote one (a turn
  that calls commits its callees' turns before its own record, and those
  belong to its tree), else its `TurnRecord`; the
  root input's whole causal tree then runs under the fork's code inside an
  overlay (savepoints on `state.db` and on each actor database touched);
  the overlay is rolled back. A difference therefore cannot infect a later
  root input.
- Migrations: if the fork's code has a higher schema version than an actor
  touched by the tree, `migrate(from)` runs first, inside the overlay.
- Timers set inside an isolated tree fire only where production fired the
  same timer in the window: the fork's timer turn gets the production timer
  turn's causal key exactly when the fork set the same timer, and it runs
  at that turn's place. Before any matched consequence, including a call
  that commits before the root, the overlay applies the production records in
  between that are not part of this tree, so the turn reads the state
  production had there. A later root's write of the same key is not a
  difference of this tree. Other timers do not fire (continuous replay shows
  them); a production timer turn the fork did not schedule counts as
  missing, caused by the scheduling turn's difference.
- **Parallelism.** Root inputs are partitioned into contiguous chunks, one
  per worker; each worker builds its own cursor (state at the fork point,
  then main's records up to its chunk) and runs its chunk in order of the
  trees' first records. The first cursor loads one read-only image of the
  base snapshot per production index. Other cursors, including continuous
  replay's, wait for that load and share the image. If the load fails, the
  next cursor can retry. Each cursor copies only the pages it writes.
  Results are merged in LSN order. Each root input's result depends only
  on (state at its LSN, its input, the fork's code, the recordings), so the
  diff is byte-identical with 1, 4 or 16 workers. A request for more workers
  than the daemon's one instance pool has room for, with each worker's
  call chain, is clamped to that room rather than run until a turn finds no
  instance (`UNAVAILABLE`).

### 3.4 Continuous replay

- One fork store starts at the fork point and evolves under the fork's code
  in production order over **all** root inputs of the window (never
  sampled). It shows cumulative effects, writes the fork's log, and is the
  fork that catch-up continues.
- Single-threaded, deterministic.

### 3.5 The deterministic scheduler and matching

- **Turn matching.** A fork turn matches a production turn with the same
  causal key. A matched turn reuses the recorded logical time and seed. An
  unmatched (new) turn gets the logical time of its causal parent (or of the
  timer's due time) and the seed `blake3("kronik.fork.seed.v1" + fork name
  + causal key encoding)`.
- **Order.** Each pending fork turn has an order key, a sequence of u64
  compared lexicographically: a matched turn has `[production LSN]`; a new
  turn has its causal parent's key followed by `ordinal + 1`. The scheduler
  always runs the pending turn with the smallest key; per actor, turns are
  serialized in that order. So matched turns run in production order and
  new turns run right after their causal parent.
  A send that matches production by causal key, destination and message
  but has no delivery in the window stays pending. A send only the fork
  made still runs as new. Catch-up queues pending messages at their
  recorded deliveries.
- **Calls** run the callee's turn in the fork (re-executed, not taken from
  the recording); its result is internal. On a single node and within each
  cluster shard, continuous replay starts a matched caller at the first
  synchronous local callee's commit, not at the caller's begin or commit.
  Later calls and the caller's own commit wait for their recorded positions.
  An independent input to the callee thus sees the call's writes only if it
  followed the call in production.
  The call's record names that fork turn as its callee source
  (`callee_source`: the fork's name and the
  turn's LSN in the fork's store), as production names the callee's turn
  in its log, so a reply over what the caller may take is withheld and
  recorded as `HOST_REDACTION_FAILURE` with the callee's status, as in
  production. In a [cluster fork](../adr/0216-delivery-and-execution-in-a-cluster-fork.md)
  the source also names the callee's shard. The caller waits for the
  destination's fork turn, not for a recorded reply. Before the caller
  resumes, its shard receives the blobs in the reply, including a blob
  returned as an HTTP response body. The caller can read or retain them
  just as in production. If no turn can satisfy a dependency in receiver
  order, replay stops without a diff.
- **Calls whose answer an erasure tombstoned.** The callee committed and its
  reply is the erasure's tombstone. The fork replays the callee at
  production's position and answers the caller the recorded
  `SUBJECT_ERASED` call error, exactly as production did; the effect names
  the fork's callee turn and records the observed commit (ADR 0124). It is
  a committed outcome, not a failed callee: a caller that then fails still
  owns the orphan and receives the call's compensation once.
- **Calls that timed out.** The fork's own calls never time out, so a call
  that timed out in production and makes the same request again (same
  ordinal and fingerprint) is served its recorded `timeout`, as recorded
  effects are matched; re-running it would answer the caller where
  production's caller got `timeout`. The callee's turn still runs, as a
  consequence at production's position, if production has it. A queued call
  lost to a restart never ran: the next start closed it as a failed turn
  without a seed (m2-effects §5), and the fork records that turn the same
  way, with production's error, without running the guest. If the caller
  failed, the call's compensation goes out
  once the callee's turn committed in the fork, as the fork's store decides
  it for production's rules (#30): with the caller's record when the callee
  committed first, else when the callee's turn is applied; a callee turn
  that failed drops it. In isolated replay that callee turn is always
  applied, not buffered as a leaf, because applying it decides the
  compensation. Across shards, a timeout before the fork point can leave
  a callee to run inside the window. A snapshot of the caller after the
  timeout does not remove that work: replay uses the retained call's
  position and erasure status without running the caller again.
- **Compensation subject.** The compensation turn's default subject is the
  subject tag on the compensation message body, the same tag live delivery
  uses, whether the failed record queues the compensation or the callee's
  turn releases it. Its KV writes, SQL rows and outgoing messages are
  attributed as they were on main. A body with no subject runs with no
  default subject. Across shards the caller's store owns the orphan and
  the held compensation. The destination's commit releases the hold for a
  late call and resolves the orphan for a successful compensation. A lost
  acknowledgement does not cause another execution.
- **Fork-only timers** (continuous): a timer due at `d` fires at the first
  production position whose logical time is ≥ `d`, before that root input.
  The first qualifying root is the earliest in LSN order, even when actors
  commit with equal or decreasing logical times (ADR 0006). On a single
  node, timers the fork schedules for the same position fire in scheduling
  order, even for equal deadlines. Their order key is `[root LSN - 1,
  u64::MAX, scheduling turn's fork LSN, operation ordinal]`. Timers already
  pending at the fork point come first there, in the store's deadline order.
  Catch-up recovers the scheduling LSN and ordinal from the stored timer
  and its causal key. A recorded firing still takes precedence over
  placement by deadline.
- **Effect matching**, per external effect of a fork turn (`http.fetch`,
  `foreign.http`, `crypto.*`, `secret.reveal`; `connection.send-now` is
  matched outside `grounding`, ADR 0116):
  1. **Exact**: a production effect with the same causal key, ordinal, kind
     and fingerprint: its recorded result is returned (`GROUNDING_EXACT`).
  2. **Approximate**: same causal key, ordinal, kind and *target*, but a
     different request: the recorded result is reused, the effect is
     flagged approximate (`GROUNDING_APPROXIMATE`) and the request
     difference goes to the diff. The target of an HTTP effect is method,
     host and **route pattern**: the URL path with each segment that is a
     decimal number, a UUID, 8 or more hex characters, or a mix of letters
     and 6 or more digits replaced by `{}`; the query is ignored.
  3. **Synthetic**: no counterpart: a stub rule (from the proposal) if one
     matches, else `FailClosed`, which gives the guest
     `denied("replay: no recording")` (`GROUNDING_SYNTHETIC`); the turn is
     marked divergent.
- **Crypto and reveal.** Crypto matches exactly by fingerprint (name and
  data hash): the recorded result is returned (exact). An unmatched call
  depends on the in-forks mode of the `secret:<name>` grant (ADR 0112).
  `compute` recomputes it on the host with the production key (the key never
  leaves the host, but the fork gets a real HMAC or signature over data its
  code chose), and it counts as exact. `recorded`, the default for a new
  grant, does not compute: the guest gets `denied("replay: no recording")`
  and the effect is graded synthetic (`fail-closed`). A grant written before
  the mode existed is `compute`. Under `compute`, a name that is linked to an
  external backend at the fork point is recomputed with the value the node
  already holds for that link (m23 §6); when it holds none the effect is
  denied with `SECRET_UNAVAILABLE`, as a fork never fetches. Both are graded
  synthetic (ADR 0132): what the node holds is not in the log, so the grade
  does not depend on it. `secret.reveal` in a fork never gets the value: it
  answers the placeholder `[secret:<name>]` (exact when production revealed
  at that point, else synthetic). Production records HTTP and call requests,
  and fingerprints them, with the same placeholder in place of revealed
  values, so requests a fork builds from a value used verbatim match exactly.
  A value the guest transformed (Basic auth's base64 of `user:secret`, an
  HMAC or a JWT it computed from a revealed key) is not scrubbed in
  production and comes out differently from the placeholder in the fork, so
  such requests match approximately or not at all: a known gap of exact-only
  scrubbing.
- **Order and count.** The ordinal is the operation's position in the
  turn's one counter, not a hint, and the gate grades a fork effect only
  against production's effect at the same `(causal key, ordinal)`. The
  exact and approximate checks do not search another ordinal for a better
  fingerprint, and the gate does not align the two sequences (ADR 0147).
  A change in the order or the number of calls is graded at the ordinals it
  moves, not normalized away:
  - **Two HTTP calls to different targets swapped.** Neither ordinal has
    production's other target, so both calls take the synthetic path (a
    live allowlisted GET would be `live`); with no stub, live rule or
    simulator the guest gets `denied` and code that uses the answer can
    fail. The diff reports two changed effects, not one moved pair, and
    those failures would not happen in production.
  - **Two HTTP calls to the same target swapped.** Each ordinal has a
    production request of the target but a different fingerprint, so
    both are approximate and each gets the recording at its own ordinal:
    the response to the other call. The diff shows two changed requests;
    it does not say the responses crossed.
  - **Two calls with the same kind, target and fingerprint swapped.**
    They are indistinguishable to the gate, so both are exact. Each
    still gets the response at its ordinal; nothing in the log says the
    code meant the other one.
  - **An external effect in `effects` inserted or removed before another
    external effect.** Every later ordinal shifts. At each shifted ordinal the
    fork's effect is graded against production's effect there, so it
    becomes approximate (same target, other fingerprint), synthetic
    (other target) or exact (identical request); an insertion after the
    last external effect, or a removal of the last, is the only one that
    is `added` or `removed` at its own ordinal. The diff pairs by the same
    ordinal (§5.5), so a mid-turn insertion is reported as changed pairs
    plus an added tail, not as a pure insertion at its position; a
    removal is the mirror with a removed tail.
  - **An operation outside `effects` inserted or removed.** `send`,
    `call`, `timers.schedule` and `connection.send-now` take the same
    ordinal counter, so inserting one before an HTTP effect shifts the
    HTTP effect although the external call sequence did not change. The
    shifted effects are graded against production's effects at their new
    ordinals; the first vacated ordinal in `effects` has production only
    (removed) and the new tail has the fork only (added). A removal is the
    mirror: added at the first re-used ordinal, removed at the old tail.
    The operation's message id, timer id or child causal key also changes
    with the ordinal, and a `send-now` is paired in `frames` by its new
    ordinal, so descendants or frames can be new or missing in the diff.
    Buffered connection frames (`send`, `broadcast`, `close`) take no
    ordinal (ADR 0115).
  The `effects` counts are ordinal-pair differences, not a set difference
  of call sites: a single inserted call can make one `added` and several
  `changed` items, and a removed call before another call of the same kind
  that takes its ordinal is a `changed` pair, not a `removed` item. The
  diff's policy uses this (§7).

## 4. Comparison

A fork turn and its production turn **differ** when any of these differ:
outcome kind and error code; output; state writes
(key, operation, value); outgoing messages (target, name, body); timer
operations (op, due time relative to the turn's time, message); external
effects (kind, target, fingerprint); SQL changes (row-level, §5.4). Fuel and
memory are compared separately (§5.10); a fuel change under 2 % is not a
change. **Noise filters**: per proposal, `ignore_headers` (names) and
`ignore_json_paths` (JSONPath subset `$.a.b[*].c`) are removed from bodies
and headers before comparison.

**Output.** For HTTP inputs, compare the status, headers and body the
gateway sends (§5.4). For a non-HTTP reply, compare the message name,
content type, normalized body and ordered list of attached blobs. Each
attachment is compared by hash and size, without reading its contents or
requiring a change to the actor's blob holds.

**Effects are compared per ordinal.** A turn's external effects are paired
with production's effect at the same operation ordinal (§3.5), not as a
multiset and not by request. A change that moves a call before another
therefore shifts every later ordinal and differs at each shifted pair whose
request differs; an insertion or removal before the last external effect
also leaves an added or removed item at the tail, not a pure one at its
position (ADR 0147). The effect counts in §5.5 are pair counts, and a removed
call is not a fork effect that §5.3 can ground.

**Causal grouping.** An **origin** is a differing turn whose input is
byte-identical to production's (the root turn of a tree, or a turn whose
message did not change). Every other difference in the same tree (a turn
with a changed input, a turn that is new in the fork, a production turn
missing in the fork) is a **consequence** of its nearest differing ancestor.
A turn the replay could not verify is neither: one that read pseudonyms
(`pii_masked`, M8) or met erased data (`unverifiable`, ADR 0109), and a
production turn missing below one. Its differences are not counted as
changes.

**Whole-cluster comparison (M18, [ADR 0219](../adr/0219-one-diff-for-a-cluster-window.md)).**
`ClusterReplay::diff` on one member compares the complete causal tree,
including receivers and callees on other shards. A changed reply to the
same call is a changed input to the caller. Its consequences follow the
return path back to the differing callee. A redirected turn is a
consequence even if it writes the same value at its new destination.
Inherited work adds no external root. Sampling is stratified across all
shards together. Root counts, state, resource percentiles, capped examples
and the CEL decision are computed once, not merged from reports.

## 5. `kronik.diff/v1`

Canonical JSON: object keys in the order listed here, arrays in the stated
order, integers as JSON integers, ratios as JSON numbers with at most 6
decimals (rounded half-even), no timestamps from the host clock. The same
fork, code and options always give the same bytes (except `forked` answers
of copies of foreign actors, M14, ADR 0020); `diff_hash =
blake3(bytes)`. The JSON Schema is
[`docs/reference/diff-v1.schema.json`](../reference/diff-v1.schema.json),
and tests validate real diffs against it. It includes the fields added as
built: `live` (§11), `stubs`, `live_allowlist` and `no_pii` in `options`,
`pii_masked` (M8), `kinds`, each actor kind on its own, after `summary`
(M9, [m9-system-proposals.md](m9-system-proposals.md) §3, ADR 0012),
`preview_inputs` and `samples.preview` (M11, §11), and two mutually
exclusive coverage fields:

- `base.shards` (`count`, `replayed`) still means **partial** coverage.
  `has(diff.base.shards)` continues to detect shard-0-only proposals,
  including saved ones. A single-node diff has neither marker.
- `base.cluster` marks a whole-cluster comparison. Its `windows` array
  gives `shard`, `fork_lsn`, `to_lsn` and `verified_through_lsn` in shard
  order, including idle shards. `start_shortened` and `end_shortened`
  report cuts shortened for consistency. The scalar LSNs in `base` and
  `summary` refer to shard 0 only. An isolated sample that skips any root
  verifies only the start vector (§6). See the
  [cluster fixture](fixtures/diff-cluster.json). A proposal also carries
  the `proposal_id`; a plain replay is not a proposal.

```json
{
  "schema": "kronik.diff/v1",
  "fork": "p-7h3k2a9c1d0e",
  "proposal_id": "p-7h3k2a9c1d0e",
  "base": {"branch": "main", "fork_lsn": 1200, "from_lsn": 1201, "to_lsn": 9800},
  "code": {
    "before": [{"kind": "counter", "code_hash": "b3:…", "schema_version": 0}],
    "after":  [{"kind": "counter", "code_hash": "b3:…", "schema_version": 0}]
  },
  "options": {"mode": "both", "sample": 1.0, "ignore_headers": [], "ignore_json_paths": [], "fuel_threshold": 0.02, "stubs": [], "live_allowlist": [], "no_pii": false},
  "summary": { … §5.1 },
  "causes": [ … §5.2 ],
  "grounding": [ … §5.3 ],
  "responses": { … §5.4 },
  "effects": { … §5.5 },
  "state": { … §5.6 },
  "cumulative": { … §5.7 },
  "errors": { … §5.8 },
  "resources": { … §5.9 },
  "samples": { … §5.10 }
}
```

### 5.1 `summary`

| Field | Type | Meaning |
| --- | --- | --- |
| `root_inputs` | int | root inputs in the window |
| `replayed` | int | root inputs replayed in isolated mode |
| `sample` | number | `replayed / root_inputs` (1.0 when the window is empty) |
| `turns_prod` | int | production turns of the replayed trees |
| `turns_fork` | int | fork turns of the replayed trees |
| `divergent_turns` | int | turns that differ (§4) and are not `pii_masked` or `unverifiable`, both modes deduplicated by causal key |
| `origins`, `consequences` | int | §4 |
| `inter_shard_messages_changed` | int | whole-cluster only: sends added, removed, redirected or changed across shards in either replay pass, once per sender turn and ordinal; retries do not count |
| `exact`, `approximate`, `synthetic`, `live`, `forked` | int | totals across all grounding rows (§5.3). `live` counts allowlisted GETs (§11) and `forked` counts answers from copies of foreign actors (ADR 0020) |
| `confidence` | number | `exact / (exact + approximate + synthetic + live + forked)`, or `1.0` without effects |
| `verified_through_lsn` | int | the last main LSN whose root inputs ran through the fork's code: the window's end when continuous replay ran or isolated replay ran every root input, the fork point when isolated replay alone ran a sample (§6) |
| `changed` | bool | any difference the replay verified: not one of a turn that read pseudonyms or met erased data, nor of a production turn missing below one (S-16, ADR 0109); a policy's approval floor reads `pii_masked + pii_unverified` instead (ADR 0031) |
| `pii_masked` | int | differing turns that read pseudonyms (a `--no-pii` fork, M8) or met erased data, and production turns missing below them; not counted as divergent; always written |
| `pii_unverified` | int | turns of a kind whose code changed that read pseudonyms and came out identical (ADR 0031); always written |
| `unverifiable` | int | turns that met erased data, differing or not, and production turns missing below one (ADR 0109); always written |
| `preview_inputs` | int | in a preview fork, the requests it took at its URL (M11, §11); absent when 0 |

### 5.2 `causes`

Sorted by origins descending, then kind, then input:
`[{"kind": "counter", "input": "POST /counter/{key}/{op}" | "message increment" | "timer increment", "origins": 3, "consequences": 10412, "root_inputs": 3, "samples": ["p-…:r1290.0"]}]`
(`input` is the method and route pattern for HTTP, `message <name>` or
`timer <name>` otherwise).

### 5.3 `grounding`

The diff lists one row per external target, sorted by kind, method, host
and route. For crypto and reveal, `method` and `route` are `""` and `host` is
the secret name. The summary and every row always include `forked`, which
is `0` when the fork has no copy. Readers treat a missing `forked` in diffs
from before M14 as `0`.

```json
[
  {"kind": "foreign.http", "method": "POST", "host": "pg", "route": "/sql",
   "exact": 5, "approximate": 0, "synthetic": 0, "live": 0, "forked": 3, "confidence": 0.625},
  {"kind": "http.fetch", "method": "POST", "host": "payments.internal", "route": "/v1/charges/{}",
   "exact": 120, "approximate": 4, "synthetic": 0, "live": 0, "forked": 0, "confidence": 0.967742}
]
```

Each row's `confidence` uses that target's counts in
`exact / (exact + approximate + synthetic + live + forked)`. The five exact
answers and three answers from the copy of `pg` give `5 / 8 = 0.625`.
With no effects, `grounding` is empty and `summary.confidence` is `1.0`.

The rows count the fork's effects only. A production call the fork no
longer makes has no row, so it does not lower a row's `confidence` or
`summary.confidence`; it appears in `effects` (§5.5). An approximate row
reuses a recording of a *different* request at the same ordinal; on a
write target that difference can be the behavior change, not a harmless
normalization.

### 5.4 `responses`

Count each HTTP root input once, using isolated replay when both modes run.
The turn comparison and `responses` use the HTTP answer the gateway sends:
a reply is `200` with its body and `content-type` (default
`application/octet-stream`), and a commit without output is `204`. A
missing or failed turn has no committed status (`null`). Turns replayed
on pseudonyms or erased data do not enter either response count.

`{"unchanged": N, "changed": N, "items": [{"root_lsn", "route", "turn_prod", "turn_fork", "status": {"prod", "fork"}, "headers": [{"name", "prod", "fork"}], "body": [ <json diff ops> ]}]}`, items in root LSN
order in isolated replay. Body diff: when both bodies are JSON, a list of `{"op": "add" |
"remove" | "replace", "path": "/a/0/b", "prod", "fork"}` (JSON Pointer
paths, sorted); otherwise `[{"op": "replace", "path": "", "prod": <text or
base64>, "fork": …}]`. Values with a subject tag are redacted:
`{"redacted": true, "subject": "user:1", "hash": "b3:…"}`.

### 5.5 `effects`

`{"added": N, "removed": N, "changed": N, "items": [{"change": "added" | "removed" | "changed", "kind", "method", "host", "route", "grounding", "turn_prod", "turn_fork", "fields": [{"field": "url" | "method" | "header:<name>" | "body", "prod", "fork"}]}]}`
grouped (sorted) by kind, host, route, then turn. Secret header values never
appear (name and version hash only).

Effects are paired with production per turn and operation ordinal (§3.5),
not aligned as a sequence. The item's kind, method, host and route describe
the fork's effect; for `removed` there is no fork effect, so they describe
production's, and `fields` carries the two sides. An external effect inserted
or removed in mid-turn therefore shifts the pairs: at each ordinal from that
point whose request differs, the item is `changed`; the extra or missing
effect is `added` or `removed` at the tail. A `removed` item's `grounding` is
`live` only because there is no fork effect to grade. `items` is capped at
200; the counts and the targets checked for approval are not. ADR 0147
gives the cases and the policy limits.

### 5.6 `state`

`{"isolated": [{"root_lsn", "actor", "keys": [{"key", "op": "set" | "delete" | "unchanged-missing", "prod", "fork"}], "sql": [{"table", "op": "insert" | "update" | "delete", "pk": [...], "prod": {...}, "fork": {...}}]}], "continuous": [{"actor", "keys": [...], "sql": [...]}]}`.
Isolated entries compare the writes of each root input's tree; continuous
entries compare each actor's final state (fork store vs production cursor at
`to_lsn`). Values with a subject are redacted as in §5.4.

When blob holds differ, an actor entry also lists `blobs` (at most 200).
Each item gives the blob's `hash` and `size` in bytes, never its contents
or subject. In isolated replay `op` is `retain` or `release`: `prod` and
`fork` say which side committed that net operation in a turn. In continuous
replay `op` is `held`: the booleans say which side still holds the blob.
A retain followed by a release in another turn can therefore change the
isolated diff but not the final state. See the [omitted retain
example](fixtures/diff-blob-holds.json).

### 5.7 `cumulative`

Differences visible only in continuous replay: actors whose final state
differs although every isolated tree that touched them was unchanged, or
whose drift grows: `{"actors_changed": N, "items": [{"actor", "keys": [...], "sql": [...]}]}`.

### 5.8 `errors`

| Field | Meaning |
| --- | --- |
| `introduced` | fork turns that fail where production committed, plus new turns that fail |
| `fixed` | turns that committed in the fork but failed in production |
| `new_orphans` | orphans created in the fork that production did not create: calls without a compensation, in a failed turn, whose callee committed (a successful call, one whose reply was withheld, one whose committed answer an erasure tombstoned, or one that timed out while its callee's turn still committed, as in the `orphans` table) |
| `outcome_unknown` | fork effects matched to a production effect whose recorded status was outcome-unknown |
| `items` | `[{"kind": "introduced" | "fixed" | "new_orphan" | "outcome_unknown", "error_code", "message", "turn_prod", "turn_fork", "input"}]`, at most 20 per kind |

### 5.9 `resources`

`{"fuel": {"prod": {"p50", "p95", "p99"}, "fork": {...}}, "memory": {"prod": {...}, "fork": {...}}, "fuel_p99_change": number, "memory_p99_change": number}`,
over matched turns; `*_change = (fork - prod) / prod` (0.0 when prod is 0).

### 5.10 `samples`

Up to 20 fork turn ids per category, in order: `{"origins": [...], "consequences": [...], "responses_changed": [...], "effects_changed": [...], "errors_introduced": [...], "synthetic": [...]}`,
and `"pii_masked": [...]` when there are any (M8), and `"preview": [{"turn",
"method", "route", "status", "outcome"}]` for a preview's requests (M11,
§11).
Fork turn ids: continuous turns `<fork>:<lsn>`; isolated turns
`<fork>:r<root_lsn>.<n>` (n-th turn of that tree).
A whole-cluster diff qualifies even shard 0: `main:<shard>:<lsn>`,
`<fork>:<shard>:<lsn>` or `<fork>:<shard>:r<root_shard>-<root_lsn>.<n>`.
`n` counts turns on that shard in the tree. The pair `root_shard`,
`root_lsn` also identifies the root in response, frame and isolated state
items. If the root of inherited work is no longer retained, the pair
anchors the tree at the pending sender or recorded timer turn.

### 5.11 Markdown

`GET …/diff?format=md` renders: a header (fork, base, code, policy
outcome), a summary table, causes (origins first, "3 origins, 10 412
consequences"), grounding per target (approximate and synthetic rows
first), changed responses and effects with field diffs, errors, resources,
and samples with `kronik trace` hints. Deterministic like the JSON.

## 6. Sampling

`propose --sample 10%` replays a deterministic, stratified sample in
isolated mode. Strata: (actor kind, input) as in §5.2. In each stratum the
root inputs are ordered by `blake3(proposal_id + root id)` and the first
`ceil(p × n)` are taken (at least one per stratum). The same proposal always
samples the same inputs; `summary.sample` shows the coverage. Continuous
replay always covers all root inputs. Sampling selects within the window
§8 defines; it does not move the window's anchor (the newest root input, or
HEAD when there is none) or either end.

A sample is not a prefix of the window, so isolated replay alone of a
sample that skipped a root input verifies none of the window:
`summary.verified_through_lsn` is the fork point. `promote` refuses a
proposal replayed in isolated mode alone with a sample below 100%
(`BAD_REQUEST`, before catch-up): the roots it skipped never ran through
the new code ([ADR 0184](../adr/0184-an-isolated-sample-is-not-promoted.md),
#1351). `both` and `continuous` verify the whole window, sample or not.

## 7. Policy interface (self-contained)

This section is the contract for `kronik-policy`.

- **Input**: the diff JSON of §5 as a `serde_json::Value`, bound to the
  variable `diff`. JSON integers are CEL `int`, other numbers `double`,
  strings `string`, booleans `bool`, arrays `list`, objects `map`. Integers
  and doubles must compare numerically with each other (`diff.summary.sample
  < 1` and `diff.errors.introduced > 0.0` both work).
- **Rules** (TOML, `kronik policy set rules.toml`):

  ```toml
  [[rule]]
  name = "payments-must-be-exact"      # unique, [a-z0-9-]+
  when = "diff.grounding.exists(t, t.host.endsWith('payments.internal') && t.approximate + t.synthetic > 0)"
  action = "require_approval"         # allow | require_approval | deny
  ```

  The file is at most 64 KiB of UTF-8 with at most 64 rules and guards
  combined. Unknown keys and duplicate names are parse errors.
- **CEL subset that must work**: literals, field selection, indexing,
  `== != < <= > >=`, `&& || !`, `+ - * /`, `in`, `size()`,
  `.exists(x, p)`, `.all(x, p)`, `.exists_one(x, p)`, `.filter(x, p)`,
  `.map(x, e)`, `.startsWith()`, `.endsWith()`, `.contains()`,
  `.matches()`, `has()`.
- **Outcome**: the strictest action among the rules whose expression is
  true (`allow < require_approval < deny`); `allow` when none fire. A rule
  whose expression fails to evaluate (missing field, type error) counts as
  firing with at least `require_approval` and is listed in `errors`.
- **API** (Rust):

  ```rust
  pub enum Action { Allow, RequireApproval, Deny }          // Ord: Allow < RequireApproval < Deny
  pub struct Rule { pub name: String, pub when: String, pub action: Action }
  pub struct RuleSet { pub rules: Vec<Rule> }
  pub struct Fired { pub name: String, pub action: Action }
  pub struct RuleError { pub name: String, pub message: String }
  pub struct Evaluation { pub outcome: Action, pub fired: Vec<Fired>, pub errors: Vec<RuleError> }
  impl RuleSet {
      pub fn parse_toml(text: &str) -> Result<RuleSet, PolicyError>;
      pub fn defaults() -> RuleSet;                          // the brief's six rules, verbatim
      pub fn evaluate(&self, diff: &serde_json::Value) -> Evaluation;  // pure; fired in rule order
  }
  ```

  `PolicyError` carries the rule name and a message (stable code
  `BAD_REQUEST` at the API).
- **Default rules** (when no `Policy` record exists): `no-new-errors`
  (deny), `no-new-orphans` (require_approval), `low-grounding-needs-approval`
  (require_approval), `payments-must-be-exact` (require_approval),
  `payments-full-coverage` (deny), `fuel-regression` (deny), exactly as in
  the brief. Next to any rule set, a floor in code: `pii-masked-needs-approval`
  (require_approval) fires when `summary.pii_masked + summary.pii_unverified
  > 0` (ADR 0031).
- **Reordering and count changes.** Grounding is per target, so
  `payments-must-be-exact` already requires approval when a payment effect is
  approximate or synthetic: a call moved, inserted or changed in its
  request. It cannot see a payment call the fork no longer makes, because
  that call has no fork effect. If the ordinal now carries nothing or a
  non-payment effect, no payment grounding row is raised; if it carries
  another payment effect, that effect is graded on its own. An uncapped but
  target-blind gate is `when = "diff.effects.added + diff.effects.removed +
  diff.effects.changed > 0"`; it reviews any difference in the `effects`
  section.
  A targeted gate on removed items is
  `when = "diff.effects.items.exists(e, e.host.endsWith('payments.internal') && e.change == 'removed')"`,
  but `effects.items` is capped at 200 and a same-kind successor that takes
  the ordinal turns the removal into a `changed` item whose host is the
  successor. A per-target absence gate that is both complete and narrow needs
  the production-side counts that ADR 0147 defers. `exact` does not order an
  effect against local state writes, which the turn record does not order.
- **JSON rendering of an evaluation**: `{"outcome": "allow" |
  "require_approval" | "deny", "fired": [{"name", "action", "reason"?}],
  "errors": [{"name", "message"}]}`; only the floor has a `reason`.
- **Fields the default rules read**: `diff.errors.introduced` (int),
  `diff.errors.new_orphans` (int), `diff.summary.confidence` (double),
  `diff.summary.sample` (double), `diff.grounding[*].host` (string),
  `diff.grounding[*].approximate` and `.synthetic` (int),
  `diff.resources.fuel_p99_change` (double).
- **Test fixtures**: `docs/design/fixtures/diff-*.json` (identity,
  counter +2, approximate payments, sampled payments, introduced error)
  are committed with this design; for each, the expected default-rule
  outcome is in its `"expected_policy"` field (removed before evaluation).
- **As built (M11): guards.** A rules file may also hold `[[guard]]`
  tables (`name`, `when`, `action = "alert" | "rollback"`), evaluated by
  `kronik watch` with the variable `guard` instead of `diff`
  (`RuleSet::guards`, `RuleSet::evaluate_guards(&Value) -> GuardEvaluation
  { fired, errors }`; an erroring guard does not fire and is listed in
  `errors`; a guard naming `diff` is refused; a `guard` key, even
  `guard = []`, replaces the default guards). Rule evaluation ignores
  guards. Contract: `docs/design/m11-watch.md` §2.

## 8. Proposals, approval, promote, rollback

- **`propose`** (`wasm` per kind, `window` default 1 h of logical time
  back from the newest completed root input, or `at <lsn>` for an
  explicit fork point,
  `mode` default `both`, `sample` default 100 %, noise filters, stub
  rules; components whose code main already runs are skipped, M9):
  creates the fork `p-<12 hex>` at the fork point, writes a `Deployment`
  (cause `DEPLOY`) with the new code in the fork's log, runs replay over
  `(fork_lsn, HEAD]`, writes the diff and evaluates the policy. On one
  node the window starts before any overlapping open root and ends before
  the first committed callee of an unfinished synchronous call, moving
  back over any other calls that would straddle that end. Catch-up
  includes the deferred suffix once the callers finish. The proposal lives
  in the fork (BranchCreated with `proposal_id`, diff file) and in
  main's `state.db` table `proposals (id, fork, status,
  verified_through_lsn, diff_hash, policy, created_lsn)` rebuilt from the
  fork directories at startup.
- **`approve`** writes `Approval {proposal_id, diff_hash,
  verified_through_lsn, audit}` in main's log. An approval holds for the
  diff (hash) it was given for. The request names that diff with
  `diff_hash`: another hash than the proposal's current diff's is refused
  with `APPROVAL_DIFF_MISMATCH` and records nothing, a dry run too (#1187).
  A request without it, as a released client sends, approves the current
  diff. The approval names the diff file it read: the log's `Approval`
  carries that file's hash and `verified_through_lsn`, and the proposal's
  `approved` the same hash (#1607). The proposal describes that file too.
  `diff.json` is replaced before `proposal.json`, so a process that stops
  between the two leaves the new diff beside the previous record. When
  the proposals load, and before one is read, approved or promoted, a
  record not yet promoted that names another diff takes the file's hash,
  summary and `verified_through_lsn`. It drops the other diff's sample
  (#1708) and evaluates the file under the rules in force, as `approve`
  does (#1798). Both Markdown views show that evaluation. If it requires
  approval and no approval names the file's hash, `proposal status`
  suggests `kronik approve` even if an earlier diff was approved.
  If the process stops after logging an approval but before saving it in
  `proposal.json`, recovery takes the latest completed approval for the
  file's hash after the cached approval's LSN (#2220). A request or an
  approval of another diff does not replace the cached approval. The
  recovered approval keeps the proposal's sample only when the proposal
  described the file. Without a sample, it holds for that exact diff alone.
- **`promote`** (refused with `BAD_REQUEST` for a proposal replayed in
  isolated mode alone with a sample below 100%, §6):
  1. Catch-up: continuous replay continues from `verified_through_lsn` to
     HEAD in rounds until the gap is at most `promote.max_gap` (2 s of
     logical time between HEAD's last root input and
     `verified_through_lsn`'s). On one shard, the gap check reads no log
     records when the applied head hasn't advanced. Otherwise it checks
     only turns after the verified point, newest LSN first, stopping at
     the first completed root. No pending root means a zero gap.
     New root inputs keep arriving meanwhile; main is not paused.
     Not converged within `promote.catch_up_timeout`
     (5 min), or the fork point is outside retention: `PROPOSAL_STALE`.
     [On several shards](../adr/0220-cluster-proposals.md) catch-up
     validates the stored cuts and recomputes from the same start through
     the new closed end, including sends across the previous end. The gap
     bound applies to each shard, not the cluster's busiest or oldest clock.
     A round so ends about as far behind as it takes: when one ends no
     closer than the round before, `PROPOSAL_STALE` names the gap and
     `max_gap` at once. A round that a member or a shard's leadership could
     not run (`UNAVAILABLE`) runs again until the timeout.
  2. The policy is evaluated again on the whole diff (isolated part plus
     catch-up). If the outcome is `deny`: refused with `POLICY_DENIED`. If
     it is `require_approval` and there is no approval for this diff's
     hash, or the outcome is stricter than when approved, or targets changed
     that were unchanged when approved: refused with `APPROVAL_REQUIRED`.
     Otherwise the diff is saved before the switch, with the proposal's
     hash, summary, sample and `verified_through_lsn`: a switch that gives
     up (a revoked request, a failed log barrier) leaves the proposal
     describing the diff file on disk (#1607). A rollback via replay saves
     it before its disk check (m13-rebase).
  3. The switch: a `Deployment {epoch: next, kinds: the fork's code,
     effective_lsn: 0 (= its own LSN), verified_through_lsn,
     unverified_inputs: root inputs in (verified_through_lsn,
     effective_lsn), cause: PROMOTE, proposal_id, audit}`. Turns that start
     after it run the new code; running turns finish with the old. The node
     counts the root inputs itself and does not use a count taken before the
     switch: under the switch gate it takes the turn-commit gate, waits for
     the turn appends already under way (a barrier gives their last LSN),
     counts through that head, and appends the Deployment. The append of a
     turn that had started but not reached the log waits and gets an LSN
     above the Deployment, so no root turn lands between the count and the
     record. On several shards `verified_shards` gives the approved
     positions in shard order. Each copy records the local position and
     count at its own switch under the same epoch.
     A running turn is not made to finish: an open turn keeps its
     re-run across the switch. Under
     the deploy lock, each kind the proposal changes must still run on main
     the code main ran for it when the proposal was made (`created_lsn`,
     fixed: not the fork point, which a window often places before a
     promote the proposal was made after, and not the verified point, which
     catch-up moves outside the deploy lock; or main already runs the
     proposed code); else another promote or rollback changed it since, and promote
     refuses with `PROPOSAL_STALE` instead of overwriting it (also on
     `--dry-run`). A process that stops after the Deployment is applied and
     before promote saves the proposal leaves it to the next `get`,
     `approve` or `promote`, which marks it promoted from the Deployment:
     its epoch, its LSN and its `verified_through_lsn`. A diff file older
     than that LSN (one a release before #1608 saved only after the switch,
     or a rollback via replay's diff from before its last round,
     m13-rebase §5) is kept as it is, and the proposal's `warnings` say that
     it covers main only through its own `summary.verified_through_lsn`.
  4. Migrations run as each actor's first turn under the new code (as
     replayed in the fork).
- **`rollback <epoch>`**: a new `Deployment` (cause `ROLLBACK`,
  `rollback_of_epoch`) whose kinds are those in force *before* that epoch.
  If any kind's schema version would go down: `ROLLBACK_SCHEMA_CHANGED`.
  From M13, `rollback <epoch> --by-replay` rolls back across a schema
  change by replay instead ([m13-rebase.md](m13-rebase.md)).
- New error codes: `PROPOSAL_NOT_FOUND` (404), `POLICY_DENIED` and
  `APPROVAL_REQUIRED` (exist), `PROPOSAL_STALE` (exists),
  `ROLLBACK_SCHEMA_CHANGED` (exists), `FORK_NOT_FOUND` (exists),
  `DEPLOYMENT_NOT_FOUND` (404).

## 9. API (`/v1`, conventions as in m1-core §4)

| Method and path | Request | Response |
| --- | --- | --- |
| `POST /v1/forks` | `{"at": 1200 \| "now" \| "2026-10-25T10:00:00Z", "name": null, "no_pii": false, "reason", "dry_run"}` | `{"dry_run", "fork": {"name", "fork_lsn", "no_pii", "proposal_id": null}}` |
| `GET /v1/forks` | | `{"forks": [{"name", "fork_lsn", "head_lsn", "proposal_id", "verified_through_lsn"}]}` |
| `DELETE /v1/forks/{name}` | `{"reason", "dry_run"}` | `{"dry_run", "deleted": "<name>"}` |
| `POST /v1/forks/{name}/deployments` | `{"wasm_base64", "reason", "dry_run"}` | as `POST /v1/deployments`, in the fork (allowed over history) |
| `POST /v1/forks/{name}/replay` | `{"to_lsn": null, "mode": "both", "sample": 1.0, "ignore_headers": [], "ignore_json_paths": [], "threads": null, "reason"}` | `{"fork", "summary": {§5.1}, "diff_hash"}` |
| `GET /v1/forks/{name}/diff?format=json\|md` | | the diff (§5) or Markdown (`text/markdown`) |
| `POST /v1/proposals` | `{"wasm_base64": ["…"], "window_ms": 3600000, "at": null, "mode": "both", "sample": 1.0, "ignore_headers": [], "ignore_json_paths": [], "reason", "dry_run"}` | `{"dry_run", "proposal": {"id", "fork", "status", "verified_through_lsn", "diff_hash", "policy": {§7}, "summary": {§5.1}}}` |
| `GET /v1/proposals` | | `{"proposals": [{"id", "fork", "status", "verified_through_lsn", "policy": {"outcome"}}]}` |
| `GET /v1/proposals/{id}` | | the proposal object |
| `GET /v1/proposals/{id}/diff?format=json\|md` | | the diff or Markdown |
| `POST /v1/proposals/{id}/approve` | `{"reason", "dry_run", "diff_hash"}` (`diff_hash` optional: the diff read) | `{"dry_run", "approval": {"proposal_id", "diff_hash", "verified_through_lsn", "lsn"}}` |
| `POST /v1/proposals/{id}/promote` | `{"reason", "dry_run"}` | `{"dry_run", "deployment": {"epoch", "lsn", "effective_lsn", "verified_through_lsn", "unverified_inputs", "kinds": [...]}, "policy": {§7}}` |
| `POST /v1/deployments/{epoch}/rollback` | `{"reason", "dry_run"}` | `{"dry_run", "deployment": {...}}` |
| `GET /v1/policy` | | `{"rules_toml", "epoch", "default": bool}` |
| `PUT /v1/policy` | `{"rules_toml", "reason", "dry_run"}` | `{"dry_run", "epoch", "lsn"}` |
| `POST /v1/policy/test` | `{"rules_toml", "proposal"}` | the evaluation (§7) |
| `GET /v1/turns/{id}/trace` | | `{"turn": {…}, "root": {"lsn", "root_id", "input"}, "ancestors": [{…}], "descendants": [{"turn_id", "actor", "input", "outcome", "children": [...]}]}` |
| `POST /v1/forks/{name}/actors/{kind}/{key}/messages` | as `POST /v1/actors/{kind}/{key}/messages` | `{"fork", "turn_id", "outcome", "reply", "effects": [{"kind", "target", "status", …}]}` |
| `POST /v1/proposals/{id}/request-approval` | `{"reason", "dry_run"}` | `{"dry_run", "request": {"proposal_id", "diff_hash", "verified_through_lsn", "lsn", "command"}}` |

Proposal `status`: `evaluated`, `approved`, `promoted`, `rejected`
(policy deny), `stale`.

- **Trace** (`kronik trace`, MCP `trace_turn`): the causal tree of a turn,
  up to its root input and down to everything it caused (at most 1000
  descendants). `state.db` keeps `trees (root, lsn)` from every applied
  `TurnRecord`, so a trace reads only the tree's records, and of a tree
  of more than 2000 other turns only the 2000 nearest the turn in the log
  and the root input; `truncated_by` names the bound that cut a trace
  ([ADR 0205](../adr/0205-bound-a-trace-by-the-turns-nearest-it.md)). In a cluster
  the trace covers the turns indexed on the requested turn's shard
  ([M16](m16-cluster.md)). Fork turns
  trace too: `<fork>:<lsn>` from the fork's log, `<fork>:r<root>.<n>` from
  `branches/<fork>/isolated.jsonl`, where every isolated tree the diff
  names (samples, causes, changed responses, effects, errors) is persisted
  with the diff, so the diff's turn ids survive a restart. A fork trace
  reads only its tree's records too ([ADR 0200](../adr/0200-index-a-forks-turns.md)):
  the fork log's `turns.db` holds each turn's position and causal root,
  and `isolated.idx` the byte range of each isolated tree's lines.
  Cluster replay saves the sealed trees named by the diff with their
  shard-qualified turn ids, including named continuous turns.
- **Send to a fork** (MCP `send_to_fork`, local forks only): a message into an actor of a
  fork, run under the fork's code on the fork's continuous store with the
  replay gate: no recording matches, so every external effect is synthetic
  (`denied("replay: no recording")`, I7) and calls run in the fork. The
  root id is drawn from the entropy source like any root input. The turn
  becomes part of the fork's live state; a later replay of the fork starts
  again from the fork point.
- **Request approval** (MCP `request_approval`): an `Approval` record
  with `request: true` and `command` (additive fields) in main's log
  (history, I5): nothing is approved; `command` is the exact command for the
  human (`kronik approve <id> --diff-hash <hash> --reason '...'`). A
  request is pending until an `Approval` without `request` for the same
  proposal follows it.
  `GET /v1/proposals/{id}` lists `approval_requests` with `pending`.
- **Caller identity and scopes** (for M5 tokens and the MCP server):
  `Api::handle` resolves every request to a `Caller {token_id, scopes}`
  through an `Authenticator` (today the local socket's caller,
  `unix:uid=<n>`, has every scope) and checks `required_scope(method,
  path)` before routing (`SCOPE_MISSING`, 403). The table: `GET` and
  `POST /v1/policy/test` need `read`; forks (create, deploy, replay,
  messages, delete) `fork`; `POST /v1/proposals` and request-approval
  `propose`; approve `approve`; promote, rollback and deploy on main
  `promote`; `PUT /v1/policy` `admin`; everything else (grants, limits,
  secrets, messages and resends on main) `operate`. `admin` implies every
  scope. M5 adds a token store with `Api::with_authenticator` without
  touching handlers (`crates/kronik-api/src/auth.rs`).

## 10. Testing and performance

- Identity replay of 10 000 recorded requests: empty diff, isolated and
  continuous. Counter `+2`: changed responses and state for every touched
  actor, 0 synthetic. Approximate effects (changed request body to a granted
  target): approximate grounding, confidence < 1, per-target grounding. A
  body the actor also signs (webhook-relay-rs) is approximate only under a
  `compute` grant of the key; under `recorded` the signature is denied and
  graded synthetic, and webhook-relay-rs then makes no request (ADR 0112).
  Isolation: an early change does not leak into later root inputs; diffs
  byte-identical at 1, 4 and 16 workers. Causal grouping: one origin with
  1 000 consequences. Continuous drift in `cumulative`. Sampling: same
  sample twice; `payments-full-coverage` stops promote under a sample.
  Same fork and code twice: identical bytes. Promote with catch-up, a
  catch-up that finds a new error stops promote, rollback restores
  behaviour. `demo/verify-change.sh` end to end.
- **Speed**: replay of the reference workload (the counter workload of
  `docs/perf.md`) at ≥ 20× real time on the test VPS, measured as
  production wall time of the window divided by replay wall time, recorded
  in `docs/perf.md`. The 2026-10-25 and 2026-10-26 `Both` results used a
  benchmark shortcut that skipped the production-store rebuild, so they do
  not establish the target for the production path (#402). The test VPS is
  gone; ADR 0167 checks the target on the gate machine (two CPUs), where
  `Both` runs at 47× to 62× on the production path (#611). The test
  machine, which ran v0.1 1.5 to 1.7 times slower than the test VPS, stays
  as the floor: `Both` 13.2× to 14.3× there.

## 11. As built (M3 implementation notes)

Where the implementation settles details this design left open, or
differs from it:

- **Proposal state** lives in `branches/<id>/proposal.json` and
  `branches/<id>/diff.json`, read back at startup into memory (the planned
  `proposals` table in `state.db` would only duplicate them). Plain forks
  use the same files with `plain_fork: true`.
- **Fork logs** hold the fork's continuous history: `BranchCreated` and
  the fork's `Deployment` at `fork_lsn + 1` and `+ 2`, then every
  continuous turn (and messages sent into the fork) at the LSN it was
  applied at in the fork's store, so `<fork>:<lsn>` ids are the log's.
  Catch-up appends; a new replay of a fork rewrites its log. `GET
  /v1/turns/<fork>:<lsn>` reads them. `log/turns.db` indexes the log's
  turns by LSN and causal root after each append that continues what it
  holds, and goes with the log when a new replay removes it; a read uses it
  only while the log's newest segment has the length it recorded, and
  scans the log otherwise. Isolated turns
  (`<fork>:r<root>.<n>`) exist only in the diff's samples and in memory.
  Isolated trees the diff names are kept in `isolated.jsonl` (see Trace,
  §9). **Promote after eviction or a restart**: up to four completed
  local proposals keep their catch-up state (the isolated trees and the
  continuous fork) in memory ([ADR 0228](../adr/0228-bounded-proposal-replays.md)).
  On a miss, promote replays `(fork_lsn, verified_through_lsn]` again
  before catching up. This costs one replay of the window. Each
  catch-up round re-samples the whole window, `(fork_lsn, head]`, and
  reconciles the isolated trees with that sample: the trees are the one
  take §6 defines, not the union of each round's fresh roots.
  A sampled root keeps its isolated replay only if its production tree
  has gained no turns since the previous round. If a timer fired in the
  meantime, catch-up replays its tree with the new recording before
  comparing effects and checking the approval.
- **Lists in the diff are capped** at 200 items (responses, effects, state
  entries, cumulative), 20 per sample category and error kind, 5 samples
  per cause; the counts always cover everything. Body diff operations come
  in document order (object keys sorted, then array indices). Typed objects
  keep the key order listed in §5; free-form objects (state values, SQL
  rows) have sorted keys.
- **Failure** in errors and orphans means any outcome but committed
  (rejected, failed, trap, fuel, memory, outcome unknown).
- **`cumulative`** lists actors whose final state differs in continuous
  replay and whose isolated trees changed them in no root input or in two
  or more (drift across inputs); with continuous replay alone, every actor
  whose final state differs.
- **Approvals across catch-up**: an approval holds for the diff it was
  given for, and also for a later diff (after catch-up) whose outcome is
  not stricter, whose changed targets (approximate, forked or synthetic
  grounding rows, changed effects) were all changed when approved, and which
  replays every root input the approved diff sampled in isolation. The
  target check includes removed calls beyond the 200 items shown in
  `effects.items`, even though they have no fork grounding row. A later
  diff that drops one of those roots needs a new approval, even if its
  changed targets are a subset: the approval does not cover evidence it
  never saw.
- **Both modes**: continuous replay runs on its own task next to the
  isolated workers (one fewer isolated worker).
- **Stub rules** come with a replay or proposal (`stubs` in the request:
  `[{"method", "url_prefix", "status", "headers", "body"}]` or `{...,
  "error": "network" | "timeout" | "too-large" | "denied"}`), are checked
  in order for an effect without a recording, count as synthetic, and are
  recorded in the diff's `options.stubs`.
- **`[fork] live_allowlist`** in `kronik.toml` lets the fork send an
  unrecorded `GET` to a listed host only if the request has no secret
  headers and the grant's effective delivery class is `replay-safe`.
  Grants classed as `unsafe` or `idempotency-keyed` never qualify. The
  diff counts these live GETs as `live` and answers from copies of foreign
  actors as `forked`. Both enter the denominator of `confidence` in
  `summary` and `grounding` (§5.1, §5.3). The formula is
  `exact / (exact + approximate + synthetic + live + forked)`, or `1.0`
  without effects. POSTs and `foreign://` calls never go out live. A listed
  host matches as an `http:` grant does: lowercase, an IPv6 literal without
  brackets (`::1` is `http://[::1]/`). The hosts in force are recorded in
  `options.live_allowlist` in that spelling.
- **The fetch gate's refusals (#269).** An HTTP effect without a recording
  that production's gate refuses before any socket opens, a non-default port
  beyond loopback (`HTTP_PORT_REFUSED`), a secret header over cleartext
  `http` (`SECRET_CLEARTEXT_REFUSED`) or a `Host` header naming another
  authority than the URL (`HTTP_HOST_REFUSED`, #2058), is denied in the
  same words, ahead of stub rules, simulators and the live allowlist
  (#1508). A recorded effect is still answered from its recording.
- **`fork create` and `propose`** record the effective setting in
  `options.no_pii` and `BranchCreated.no_pii`. For tokens without
  `pii:read` it is always true, even if the caller did not request masking.
- **Codes**: unknown proposals answer `PROPOSAL_NOT_FOUND`, unknown epochs
  `DEPLOYMENT_NOT_FOUND`.
- **Preview inputs (M11)**: a preview fork's requests run under causal
  roots starting with `preview-`. The diff lifts their turns out of the
  comparison before §4 runs: they count in `summary.preview_inputs` and
  `samples.preview` (the root turns, with method, route pattern, HTTP
  status and outcome), never in `turns_fork`, divergence, causes, effects,
  grounding or errors; their writes show in `state.continuous` like any
  continuous turn's. The Markdown adds a "Preview inputs" summary row
  (counts only, also in `--summary`) and a section listing them. See
  [M11 previews](m11-preview.md).
