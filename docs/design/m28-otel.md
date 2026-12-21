# M28: OpenTelemetry and audit export (design)

Status: accepted design and implemented hardening. The 102-test exporter
suite and the actual binary archive/restore proofs are described below.
Since v0.5.0 the secret inventory includes deleted built-in versions and
recorded external versions even after a restart (M23, see §4.3 and the
[2026-12-04 amendment to ADR 0082](../adr/0082-what-leaves-the-node.md#amendment-2026-12-04-the-retained-secret-inventory-is-complete)).
Decisions are in ADRs 0080–0084.

B2 (trace and metrics export) is implemented, with these refinements:
- The open-turn set (§3.1) also decides links into other traces: a link
  names the cause's trace from the set while the cause is open or kept,
  else from its key (the root's, its open caller's, or the trace it
  started).
- A first start of the trace export, without a cursor, starts at the
  applied LSN: history is not replayed into a new backend. That cursor is
  saved before the first batch, so a refused first batch
  is resent after a restart.
- `[otel] batch_spans` caps the log records read per request (each turn
  record gives its turn span plus one per effect).
- The cursor retains a small `kronik.trace-state/v1` reference rather than
  serializing the open/kept sets into `export.json`. Legacy open-pairs and
  `{open,kept}` migrate once; selected modern state must validate (§4.6).

Fixes to the export follower and traces:
- A failed `audit.gap` record keeps the cursor before the gap: the
  follower counts it as an error (`last_error` is the sink's code), backs
  off and records the gap again; the gap is counted once it is recorded.
- A batch also stops at 4 MiB of encoded records (`BATCH_BYTES`,
  for both streams); a larger record goes alone.
- A committed callee that joined its caller's trace stays in the
  open-turn set ("kept") until its messages and timers have arrived, and,
  while its caller has not committed or failed with a compensation for it,
  so links from them name its span in the caller's trace. Kept turns are
  capped like open ones (100,000), dropping the oldest (a cancelled timer
  never arrives).
  This count limit does not establish a blanket heap bound; checkpoint
  payloads are separately byte-limited (§4.6).
- `kronik export rewind traces` rebuilds the open-turn set at the
  rewind point by replaying the retained log's beginnings and commits from
  an empty set, so a re-export sends the same spans. Chosen over refusing a
  rewind past open turns, which would refuse almost every rewind of a busy
  node. Limit: a turn begun before the first retained record and still
  open or kept there is unknown.
- A malformed `headers_env` pair or value is reported by the variable and
  its position, a rejected `[otel] endpoint` by scheme and host, and S3
  failures (audit sink log and status, `audit verify`) by a classified code
  (`s3_forbidden`, `s3_not_found`, …), never by their text.
- A callee whose call timed out joins its caller's trace (the
  caller is kept until it arrives); a migrate turn's ids include its target
  schema version, and its link names the trace its input will join; the
  lag gauge is set on every failed delivery; an idle, caught-up follower
  refreshes the audit hold's time each interval, so `max_hold` measures
  lag, not idleness; the trace exporter and the audit export run under a
  supervisor that restarts a dead follower from its saved cursor after a
  backoff (`last_error = "panic"`). Each start first rewrites
  `export.json` and waits (`cursor_save`) while it cannot. The audit sink
  is built again from the same target: it reads its gap coverage and its
  S3 slot again and shares the file writer, so a latched `storage_sync`
  stays latched. The hold stays where the dead follower left it, at or
  before its saved cursor, until the new follower moves it (#1935).
  Clamping stays per batch (§3.3, documented).

B3 (audit export) is implemented, with these refinements:
- The audit cursor of a first start is the record before the first
  retained one (not 0). The hold never advances ahead of the durably saved
  cursor.
- `kronik audit verify` reads historical directory files by their original
  mtime/name order, then `audit-v2-<sequence>.jsonl` by numeric sequence.
  Historical top-level S3 objects precede `audit/v2/<sequence>.jsonl`.
  Numbered publication does not depend on wall clocks or reused LSNs.
  `branch` and `epoch` are compared identity fields.
- `audit.config` is recorded after the stream's start cursor (so `from =
  "now"` exports it too), and not on a node that never had `[otel]` or
  `[audit]` on. The hash is over the settings in force, overrides included.
- `GET /v1/export` has `stalled_ms` (time since the last delivery while
  there is lag); `kronik doctor`'s `export` check reads it from a running
  daemon. For the audit stream it is the hold's age.
- The completeness test drives foreign add and remove as failures (no
  sandbox in its CI step), which must export nothing, as `mutations.rs`
  does. The foreign step drives both to success
  (`crates/kronik/tests/foreign.rs`, #1932): each writes its
  `ForeignActor` record with the operator's reason, and the export has
  their `foreign.add` and `foreign.remove` lines at those LSNs, in order.

Further fixes:
- Startup durably clamps or initializes trace/audit cursors after
  restore, including absent/from-now entries, and discards lost-tail
  resume state before marker removal and parent sync (§4.2).
- No sink overwrites earlier lines when LSNs repeat: new files never
  reuse a name, object names are exclusively created numeric slots, and
  webhook retry keys bind the body and replay generation (§4.4). Current
  file/S3 names use confirmed numeric slots, independent of wall clocks.
- A rewind's retention floor holds until the follower resends from it;
  a batch in flight does not raise it (§5).
- Free disk is measured for `hold_release` with `[log] disk_reserve`
  at 0 too (§5).
- Reasons, `AuditEvent` targets and details and approval commands are
  scrubbed when they are written (§4.3).
- An erasure's `record_hash` covers its subject's keyed label, not the
  subject (§4.3).

## The brief

> **M28 OpenTelemetry och audit-export.** Kronik passar in i befintlig
> övervakning. Berör en ny crate `kronik-otel`.
>
> - Varje turn blir ett span. Meddelanden och anrop blir länkar, och
>   effekter blir underspan.
> - Mätvärden exporteras via OpenTelemetry och Prometheus.
> - Audit-loggen över alla mutationer exporteras löpande som JSON-rader till
>   fil, webhook eller objektlagring.
>
> * [ ] Ett anrop genom tre aktörer syns som en sammanhängande trace i en
>   vanlig OpenTelemetry-backend.
> * [ ] Den exporterade audit-loggen är fullständig jämfört med loggens
>   poster, och ett test jämför dem.

M28 builds on v0.1 and needs no other v0.2+ milestone. It can use M11's
`TurnRecord.duration_us` (field 23) if M11 is implemented first (§3.3).

## 1. What existed when M28 was designed (2026-10-27, before v0.1.0)

- **Log.** Every turn commits one `TurnRecord` (kind 3), with its `CausalKey
  {root, path}`, `logical_time_ms`, input, effects (`EffectRecord`, with
  `ordinal`, `kind`, `target`, `status`, `grounding` and `duration_us`) and
  outcome. Turns with live effects also write `TurnBegin` (1) and
  `EffectResult` (2) first. Callees commit before their callers.
- **Causal tree.** `CausalKey.root` is 32 lowercase hex characters (16
  random bytes), the size of a W3C trace id. A turn's parent key is its path
  minus the last step. That step names the actor that produced it and its
  operation ordinal, which is the call effect's ordinal for a call. `GET
  /v1/turns/{id}/trace` builds the tree this way.
- **Message sources.** `MessageInput.source` is ACTOR (a send), CALL,
  OPERATOR, DEAD_LETTER_RESEND or COMPENSATION. `TimerInput.scheduled_by`
  names the scheduling turn.
- **Time.** `logical_time_ms` is set when a turn starts: `max(wall, high
  water mark, parent)`, so it is close to the wall clock. There is no
  turn-level duration yet (M11 adds field 23). `EffectRecord.duration_us`
  is set only for live `http.fetch` and `foreign.http`, and no effect
  records a start time.
- **Metrics.** `kronik-metrics` has no dependencies. It keeps 12 metrics
  (counters, gauges, histograms) in a registry and `render()` writes the
  Prometheus text format. The admin listener serves it as `GET /metrics`.
  There is no API to read values back.
- **Audit.** `pb::Audit {token_id, reason, wall_time_ms}` is on these
  records:
  - Deployment (4), Grant (5), Limits (6), Policy (7), Approval (8),
    PrivacyMode (9), ForeignActor (10), Erasure (12), EngineUpgrade (13);
  - operator sends and resends (`MessageInput.audit` in the `TurnRecord`),
    and resends of a connection's frame or close (`ConnectionInput.audit`,
    M24).

  `BranchCreated` (11) carries one only in fork logs. Twelve mutating
  routes write no audited record to main's log (§4.2), and six of them drop
  their `reason`.
- **Object storage.** `kronik-ship` uses `object_store` 0.14 (S3 and
  `file://`, ring, `AWS_*` from the environment).
- **Outgoing HTTP.** `Env::net().http(..)` uses hyper with rustls (ring) and
  native roots. `NetError::Connect` means "not sent"; `Io` means "maybe
  delivered".
- **Following the log.** `node.reader().read(from, upto, f)` plus
  `node.store().applied.wait(lsn)` follow the committed log in LSN order,
  with no scheduler change (reseal already does this). Retention (`Node::
  compact`) deletes closed segments without regard to any reader.
- **Not present:**
  - no OpenTelemetry, Prometheus or tonic crate in `Cargo.lock`;
  - no `tracing` span anywhere;
  - the gateway stores every incoming header (so a `traceparent` too) but
    does nothing with it.

## 2. Shape

A new crate, `kronik-otel`, with two exporters. Both follow the committed log
from a durable cursor and run as `env.spawn` tasks of `kronik serve`. Neither
runs in the turn path.

| Exporter | Reads | Sends | Delivery |
|---|---|---|---|
| traces | `TurnRecord` (kind 3) | OTLP/HTTP protobuf, `POST <endpoint>/v1/traces` | at least once, in LSN order; best effort past retention (§5) |
| metrics | the `kronik-metrics` registry, every `metrics_interval` | OTLP/HTTP protobuf, `POST <endpoint>/v1/metrics`, cumulative | each push replaces the last |
| audit | every audited record (§4.1) | JSON lines to a file directory, a webhook, or object storage | at least once, in LSN order, never past retention (§5) |

Prometheus stays as it is (`GET /metrics` on the admin listener). Together
with the OTLP push, that is what "mätvärden exporteras via OpenTelemetry och
Prometheus" asks for.

The crate depends on `kronik-core` (Env), `kronik-log`, `kronik-proto`,
`kronik-store` (applied LSN), `kronik-metrics`, `kronik-privacy` (keyed
hashes) and `object_store`. To respect the hygiene rule, it uses no tokio
runtime features of its own: it gets the clock, spawning and network from
`Env`.

## 3. Traces (ADR 0080, ADR 0081)

### 3.1 Spans and ids

- **Trace id:** `causal_key.root`, decoded from 32 hex characters. A root
  that is not 32 hex characters (only tests make those) maps to the first 16
  bytes of `blake3("kronik trace v1" ‖ root)`.
  - An incoming W3C `traceparent` never sets the trace id: a
    callee computes its trace id from its own record, and a CALL input
    carries no trace context, so an adopted trace id would split the trace.
    Instead the root span gets a **link** to the incoming span
    (`kronik.link = "traceparent"`), with only its two ids after a strict
    format check (version 00, non-zero ids). Backends show the link.
  - The header is read from the recorded input. A sealed one (privacy mode
    with a subject) is opened with the node's sealer; once its subject is
    erased, the link is left out, which is the only way a re-export can
    differ.
  - **A trace is one root and its synchronous calls.** Timers and sends
    start a new trace, linked to their cause: a timer's or a
    message's causal key is a child of the turn that caused it, so a
    self-rescheduling timer, or two actors messaging each other, would
    otherwise make one trace for their whole life, and backends cap trace
    size. This is also the brief's "meddelanden … blir länkar". The new
    trace's id is the first 16 bytes of `blake3_keyed(id key, "kronik trace
    v1" ‖ encode(key))` of the turn's own key.
  - **A callee's trace** is its caller's. The causal key does not say
    whether an ancestor started a trace (a timer's key looks like a send's),
    so the exporter keeps the trace id of every begun, uncommitted turn,
    read from `TurnBegin`. A call is synchronous, so its caller is always
    open when the callee's record arrives: the set is bounded by the turns
    in flight, and is saved with the cursor. A committed callee that
    joined its caller's trace is kept while its messages, timers or
    compensation are still to come, and a caller while the callee of a
    timed-out call has not run. A turn whose parent is
    neither open nor kept for it (a compensation, which never joins a
    committed callee) starts its own trace, linked.
- **Turn span id:** the first 8 bytes of `blake3_keyed(id key, "kronik span
  v1" ‖ causal::encode(key))`. A migrate turn also hashes
  `u32_le(to_schema_version)`, in its span, effect span and trace ids: one
  input migrates twice under one key when a code switch lands during the
  first migration.
- **Effect span id:** the first 8 bytes of `blake3_keyed(id key, "kronik
  effect span v1" ‖ encode(key) ‖ ordinal)`.
- **The id key**: `causal::encode` holds every step's actor
  kind and key in plain, so an unkeyed id would let a backend confirm a
  guessed actor key (an e-mail, say) against an exported id, whatever
  `actor_keys` says. Every id but a root's trace id (16 random bytes) is
  therefore keyed, with `Sealer::keyed_hash("kronik otel ids v1", [])` from
  the master key, or on a node without one the same construction with the
  node-local key of §3.5.
- **Only deterministic functions of the record and the id key.** Any
  exporter with the key (a restarted one, a rewound one, another node with
  the same master key) computes the same ids, so a span sent twice is the
  same span. A callee can name its caller's call-effect span without any
  lookup.

### 3.2 Parents and links

"Meddelanden och anrop blir länkar" alone would not give one connected
trace: in a backend, spans without a parent in the trace show as separate
roots. So every turn has both a parent, inside the root's trace, and a link
that says how it was caused:

| The turn's input | Parent span | Link |
|---|---|---|
| HTTP root, operator send, resend | none (root span) | to the incoming `traceparent`'s span, if any, `kronik.link = "traceparent"` |
| `CALL` from turn T, effect ordinal n | T's `actor.call` effect span (n) | to that span, `kronik.link = "call"` |
| `ACTOR` (a send) from turn T | none: a new trace (§3.1) | to T's turn span, `kronik.link = "message"` |
| timer scheduled by T | none: a new trace (§3.1) | to T's turn span, `kronik.link = "timer"` |
| `COMPENSATION` | the turn its key path names, `child(child(key, caller, n), callee, COMP)`, if it is still open; else none (a new trace) | to the caller's turn span, `kronik.link = "compensation"` |
| migrate | none: the input turn runs after it | to the input turn's span, `kronik.link = "migrate"` |

- **Resends:** a resend has a new root, so it is a new trace. It gets a
  link to the dead-lettered turn's span (`kronik.link = "resend"`), whose
  trace id comes from that turn's record.
- **Span kinds:** HTTP root = SERVER, a call callee = SERVER, its caller's
  effect span = CLIENT, a send's receiver = CONSUMER, other effect spans =
  CLIENT, everything else = INTERNAL.
- **A link that is also the parent** (a call, a compensation while its
  callee is open) carries `opentracing.ref_type = "child_of"`. Jaeger's
  model merges a link to the parent into the parent reference and types it
  FOLLOWS_FROM otherwise, which showed every callee as asynchronous (found
  by `demo/vps-otel.sh`).

### 3.3 Times

- **Turn span start:** `logical_time_ms` (milliseconds).
- **Turn span end:** start + `duration_us` when the record has it (M11's
  field 23, from the start of the turn to its record). Records without it
  (before M11, or recomputed by a fork) end when their last child effect
  span ends, else 1 µs after the start.
- **Effect span start:** a new `EffectRecord.offset_us` (field 80), the
  effect's start as an offset from the turn's start (the same monotonic
  clock as M11's duration). Records without it start at the turn's start.
- **Effect span end:** start + `duration_us`, at least 1 µs after the
  start (below).
- **Phase B work:** set `duration_us` for `actor.call`, crypto and reveal
  effects too; today only fetch sets it.
- **Children inside parents**: `logical_time_ms` has
  millisecond resolution and can run ahead of the wall clock, so an effect
  span is clamped into its turn span, and a callee's turn span into its
  caller's `actor.call` span when the exporter has the caller's record in
  the same batch. Otherwise the callee keeps its own time; backends handle
  the skew (Jaeger 2.22's default configuration does not adjust it). So a
  callee's times depend on where a batch was cut: a re-export cut
  differently can send the same span with other times. A wall-clock start
  in µs in the record would remove this and is a follow-up.
- **No span shorter than 1 µs:** an effect can take less than the
  record's microsecond, and a span that lies wholly after or before its
  parent would land on that edge, both with no duration, which Jaeger
  2.22 reports as a negative one. A turn or effect span lasts at least
  1 µs, and a clamped span keeps 1 µs at the edge it landed on (all of
  its parent, were that shorter).
- **Clocks:** the times are what the record says. They are never the
  exporter's clock, so a re-export or a late export gives the same span.

### 3.4 Attributes (ADR 0082: what leaves the node)

**Resource:**
- `service.name` (`[otel] service_name`, default `kronik`);
- `service.version`;
- `kronik.node` (the branch, `main`);
- `kronik.engine`.

**Turn span:**
- name: `<kind> <input>`, e.g. `counter POST /counter/{key}/{op}` (the route
  pattern, never the path), `counter message increment`, `counter timer
  tick`;
- `kronik.turn_id` (`main:<lsn>`), `kronik.actor.kind`, `kronik.actor.key`
  (§3.5);
- `kronik.input` (http, message, timer or migrate), `kronik.message.name`,
  `kronik.message.source`;
- `http.request.method`, `http.route`, `http.response.status_code`;
- `kronik.outcome` (committed, rejected, failed, trap, fuel_exhausted,
  memory_limit, effect_outcome_unknown), `kronik.error_code`;
- `kronik.code_hash`, `kronik.config_epoch`, `kronik.fuel_used`;
- span status ERROR for every outcome except committed.

**Effect span:**
- name: the effect kind, e.g. `http.fetch`;
- `kronik.effect.kind`, `kronik.effect.ordinal`, `kronik.effect.status`,
  `kronik.effect.grounding`, `kronik.effect.delivery`;
- the target as its kind plus `server.address` for `http:<host>`, the actor
  kind for `actor:<kind>/<key>`, and the secret name for `secret:<name>`;
- span status ERROR for failed, timed-out and outcome-unknown effects.

**Never exported:**
- any `Sealable` value (bodies, headers, paths and queries of requests with
  a subject, message bodies, effect requests and responses, replies, writes);
- `Outcome.message` and `EffectRecord.error` (free text that guest code
  writes, which can hold a value read from state);
- query strings and paths (only the route pattern);
- subject ids.

Secrets never reach the log in plain, and a revealed value is scrubbed when
recorded (I8). Since none of the free-text fields above is exported, no
secret can leave this way.

### 3.5 Actor keys

Kronik's model treats actor keys as identities that are plain everywhere
(privacy guide). A key can still be an e-mail address
(`counter/carol@example.com`), and a third-party backend is outside the
node. So:
- `[otel] actor_keys = "hashed"` is the default. It exports
  `kronik.actor.key = "kh:" + 12 hex` of `Sealer::keyed_hash("kronik otel
  key v1", [kind, key])`: stable for correlation, and not reversible without
  the master key. A node without a master key hashes with a
  node-local key, 32 random bytes in `<data>/otel.key` (0600), created at
  first use: still stable on that node and not reversible.
- `"plain"` exports the key as it is.
- `"none"` leaves it out.

The same rule applies to the target of an `actor.call` effect. Span and
trace ids hide actor keys in every mode: they are keyed with the same key
under their own purpose (§3.1).

### 3.6 Transport (ADR 0081)

- **OTLP over HTTP with protobuf**, the OTLP 1.x wire format: `POST
  /v1/traces` and `POST /v1/metrics`, `content-type:
  application/x-protobuf`.
- **Messages:** compiled from the `.proto` files of
  `open-telemetry/opentelemetry-proto` (Apache-2.0), vendored in
  `proto/opentelemetry/` and compiled with the workspace's protox +
  prost-build, as `kronik-proto` is. The exporter sends through `Env::net()`.
- **No OpenTelemetry crate and no gRPC** (ADR 0081 explains why).
- **Batching and retries:** up to `[otel] batch_spans` spans (default 512),
  4 MiB of encoded log records (a larger record goes
  alone) or `[otel] interval` (default 5 s). A failed POST is retried with
  backoff (1 s doubling to 60 s, from `env.clock`).
- **HTTP answers:**
  - 2xx advances the cursor.
  - 400 (the collector refused the batch) is logged and skipped, with
    `kronik_export_dropped_total{stream="traces"}`.
  - 429 and 5xx are retried, honouring `Retry-After` (#1933): seconds, or
    an HTTP-date in any of the three forms RFC 9110 has a recipient
    accept, counted from the wall time of `env.clock` when the answer came.
    A date that is not later asks for no wait of its own: the backoff
    applies. Either wait is cut to an hour.
- **Settings:**
  - `[otel] headers_env` names an environment variable that holds extra
    headers (`key=value,…`, as `OTEL_EXPORTER_OTLP_HEADERS`). Credentials
    stay out of the config file. As there (W3C Baggage, #1933), the text
    is split at the commas and each pair at its first `=`, and then the
    value is percent-decoded: `a%2Cb` is `a,b`, a literal `%` is `%25`, and
    `+` stays a plus. A malformed escape, a value that is not UTF-8 once
    decoded, or one with a byte a header cannot carry (a CR or LF) stops
    the start, reported by the variable and the pair's position.
  - `https://` endpoints use the native roots.
  - `http://` to a host that is not loopback is refused at config check when
    `headers_env` is set: the headers usually carry credentials.

### 3.7 Metrics over OTLP

- **Read-back API:** `kronik-metrics` gets one public function,
  `snapshot() -> Vec<Sample>`, returning the registry's current values.
  Labels, counters, gauges and histograms (14 fixed bounds) are as
  `render()` writes them.
- **Export:** every `[otel] metrics_interval` (default 60 s), the exporter
  converts the snapshot to OTLP:
  - counters → monotonic cumulative `Sum`;
  - gauges → `Gauge`;
  - histograms → cumulative `Histogram` with explicit bounds;
  - `start_time` is the daemon's start.
- The scrape-time gauges (`kronik_applied_lsn`, disk) are set before each
  push as the admin endpoint sets them.

## 4. The audit export (ADR 0083)

### 4.1 What is exported: the audited records of main's log

The audit log is the log. The exporter writes one JSON line per **audited
record** of main's log, in LSN order. An audited record is:
- a record of kind 4–10, 12, 13, 15 (`SimulatorConfig`, M12), 17
  (`GuardTriggered`, M11), 16 when it is a rebase's switch (`StateRebase`,
  M13; its rebased turns are the fork's, not operator actions), 40 (the
  new `AuditEvent`, §4.2), or 52 when it is a member's record with the
  audit of `kronik cluster init`, `join` or `leave` (`ClusterMeta`, M16,
  #1196; a member's record written before it had one has no line, and the
  cluster's other records are bookkeeping);
- a `TurnRecord` whose input is a message with source `OPERATOR` or
  `DEAD_LETTER_RESEND`, which carries `MessageInput.audit`, or a resent
  connection frame or close (a `ConnectionInput` with `resend_of`, M24
  §4.9), which carries `ConnectionInput.audit` (#1396). An operator close
  has no turn line: its `connection.close` `AuditEvent` is the line;
- each `secret.reveal` effect of any `TurnRecord` (the brief says
  a reveal "syns i audit"). One line per reveal effect, keyed by the turn's
  LSN and the effect's ordinal, naming the actor (per §3.5) and the secret,
  never the value.

The classifier is one function in `kronik-otel`. A unit test walks every
record message of `kronik-proto` and fails when one with an `Audit` field
is not classified, so a new audited kind cannot be missed.

The same Mapper accepts validated ActorSource values from each held native
frame. Its actor-specific line, operational and verification entrypoints borrow
that actual WAL-header branch, not the target Mapper's configured branch. The
classification and private record identity pipeline are unchanged; no Mapper
copy, new public hash or native/member position alias is introduced.

`lines_at` and `expected_at` also accept a metadata index
(`SourcePos::Metadata`); it never turns into an actor LSN, and only audit
events, secret versions, secret links and validated proposal approvals are
valid there. The existing metadata coverage-gap, signing-key-change and replay
schemas preserve only their strictly validated public coordinates and stream
identity. String fields in those schemas, and in secret-version, secret-link,
and typed operation details, are still scrubbed for stored secret values and
token spellings. Numeric coordinates, epochs, and digest spellings are not
rewritten by substring replacement. Export preparation stalls when the
inventory cannot be loaded, rather than writing those strings unscrubbed.
Persisted free audit reasons retain the shared whole-cell withholding policy;
no protected approval identity is published.

No runtime in this repository produces metadata records, so the read-only
metadata audit source (`MetadataAuditSource` and its captured
record/index/native-adoption image), the Mapper's `lines_metadata`,
`operational_lines_metadata` and `expected_metadata` view and its typed
native-adoption fact were removed with the rest of the metadata-source event
pipeline (ADR 0162). A Member metadata host restores them together with its
producer. No metadata producer, source factory, readiness, governing reader
fence or full-member support exists here.

Not exported:
- `TurnBegin` copies of that audit, because `TurnRecord` is the
  authoritative one;
- `SnapshotMarker` (no audit; snapshots made by request now get an
  `AuditEvent`);
- `BranchCreated`, which only fork logs have.

### 4.2 Mutations outside the log become log records

"Alla mutationer" is wider than the log today. The mutating routes in the
first table below change state outside main's log, or nothing durable, and
six of them drop their `reason`.

Phase B adds record kind **40, `AuditEvent`** (`config.proto`), as follows:

```proto
// A mutation whose effect is not a log record of its own (secrets, tokens,
// forks and proposals, snapshots, reseal): written after it succeeded, so
// that the log is the complete audit trail (M28, ADR 0083). Applying it
// changes no state.
message AuditEvent {
  string action = 1;   // e.g. "secret.set", "token.create", "fork.delete"
  string target = 2;   // the secret's or token's name, the fork or proposal id
  map<string, string> details = 3;  // plain, non-secret facts: scopes, version
  Audit audit = 4;
}
```

It is written by:

| Route | `action` | `target` | `details` |
|---|---|---|---|
| PUT `/v1/secrets/{name}` | `secret.set` | name | (none: written before the change) |
| DELETE `/v1/secrets/{name}` | `secret.delete` | name | (none: written before the change) |
| POST `/v1/tokens` | `token.create` | name | `scopes`, `token_id` (never the token) |
| POST `/v1/tokens/{name}/revoke` | `token.revoke` | name | `token_id` |
| POST `/v1/forks` | `fork.create` | fork | `at`, `no_pii` |
| DELETE `/v1/forks/{name}` | `fork.delete` | fork | |
| POST `/v1/forks/{name}/deployments` | `fork.deploy` | fork | `kinds` with code hashes |
| POST `/v1/forks/{name}/replay` | `fork.replay` | fork | `mode` |
| POST `/v1/forks/{name}/actors/{kind}/{key}/messages` | `fork.send` | fork | `actor` (per §3.5), `message` |
| POST `/v1/proposals` | `proposal.create` | proposal id | `kinds` with code hashes, `fork_lsn` |
| POST `/v1/privacy/reseal` | `privacy.reseal` | | `segments`, `values_sealed`, `tombstones` |
| POST `/v1/snapshots` | `snapshot.create` | snapshot id | `lsn` |
| POST `/v1/deployments/{epoch}/watch` | `watch.start` | watch id | `epoch`, `for_ms` |
| POST `/v1/deployments/{epoch}/rebase` | `rebase.create` | rebase id (`r-…`) | `rolled_back_epoch`, `base_lsn` |
| POST `/v1/watches/{id}/stop` | `watch.stop` | watch id | |
| POST `/v1/previews` | `preview.create` | preview id | `proposal`, `no_pii` |
| DELETE `/v1/previews/{id}` | `preview.delete` | preview id | |

Rules for `AuditEvent`:
- **Ordering, security-relevant routes**: secret set, secret
  delete, token create, token revoke and operator blob GC append their `AuditEvent` *before*
  the change, as the intent. If the change then fails, a second event with
  the action plus `.failed` and the error code follows. A crash in between
  leaves an intent without a change, which over-reports: the safe side.
  Token create picks the token id before the append so the intent names it.
- **Ordering, the other routes:** the `AuditEvent` follows the change. A
  crash, or a dropped request, after the change and before the event's
  commit returns loses the event while the fork directory, proposal,
  rebase or snapshot remains; the window is the event's append (one
  group commit) after the change's own writes. The two routes that wait
  for a job write their event before waiting: `watch.start`
  is appended before the watch is saved and starts, so it precedes any
  guard record or rollback the watch writes, and a crash in between
  over-reports; `proposal.create` is appended once the job is started
  and before the request waits for its replay, so a client that times out
  or disconnects while waiting does not lose it.
- **The append is not refused by the disk reserve:** it uses the
  `check_alive` path, as incident records do, so an action that ran is
  recorded.
- **Dry runs write none.** Other failed actions write none.
- **System events** (`token_id = "system"`), written by the node itself:
  - `restore`, on the first start after `kronik restore`, with
    `through_lsn`: `restore` leaves a marker file, written durably as part
    of the staged install before its commit step, with the last LSN of the
    staged log (the snapshot's when no segment follows it), so restored
    state never comes without it. The start records the
    event unless the log after `through_lsn` holds it already. Startup
    then durably clamps or initializes both export cursors, even if absent
    or configured from `"now"`; drops lost-tail resume state; resets the
    lost-tail audit-configuration hash; preserves/clamps pending replay;
    and assigns a new applied generation. Only after durable cursors does
    it remove the marker and sync its parent directory, with exports on
    or off. `restore --force` may keep an old `export.json`.
  - `audit.gap`, for a range retention deleted before export (§5);
  - `audit.config`, at a start where `[audit]` or `[otel]` differ from the
    last recorded one, with the settings' hash and the sink's
    scheme and host.
- **Tests:** the existing `crates/kronik-api/tests/mutations.rs` lists
  every mutating route. It gains a column: the record each route writes,
  configuration record or `AuditEvent`. A new route without one fails the
  test.

### 4.3 The JSON line (`kronik.audit/v3`)

One object per line, UTF-8, `\n`-terminated, keys in this order:

```json
{"schema":"kronik.audit/v3","lsn":1234,"kind":"deployment","action":"promote",
 "at_wall_ms":1761500000123,"token_id":"token:ci-promote","reason":"PR #12",
 "branch":"main","epoch":7,
 "details":{"proposal_id":"p-…","kinds":[{"kind":"counter","code_hash":"b3:…","schema_version":0}]},
 "record_hash":"b3k:v3:<64 hex>"}
```

- **The dedup key is (`lsn`, `effect`, `record_hash`)**.
  Delivery is at least once. `effect` is the ordinal on reveal lines and
  absent otherwise. The LSN alone is not unique: after `kronik restore` from
  an older ship point, new records reuse the LSNs of the lost tail. The
  `restore` event marks the point, and `kronik audit verify` reports lines
  that share an LSN but conflict.
- **`record_hash`** is `b3k:v3:` and 64 hex: a keyed BLAKE3 hash, with the
  purpose `kronik audit record v3` and the node's key derived from the
  master key (the one its subject labels use), of the record kind byte and
  the canonical record encoding. The canonical record is the source record
  with every sealable's value removed (its subject tag stays), an
  erasure's subject replaced by its keyed label (in its reason too), and
  the key in an `AuditEvent`'s `details.actor` replaced by its keyed label.
  Free text (reasons, messages, details) stays in the hashed bytes as it
  was recorded, scrubbed for secret values and token spellings: the key,
  not a placeholder, keeps the hash from confirming a guess of private
  text. Building or verifying a line therefore needs the master key, which
  the daemon loads at start; without it the hash is never replaced by a
  public digest, and the line fails with `UNAVAILABLE` ("audit identity
  requires the protected master key"). Resealing does not change the hash.
  New emissions use v3 only.
- **Earlier lines** are read-only compatibility: verification also accepts
  `kronik.audit/v2` lines, whose `b3:` hash is the public BLAKE3 of
  `kronik.audit/v2\0`, the kind byte and the same canonical encoding, and
  `kronik.audit/v1` lines, whose hash has no prefix string and v1's subject
  masking. It derives each from the source record and never accepts an
  arbitrary alternate hash. Known schema, hash and identity fields must
  match. Retries in mixed formats count as one logical source item. Only
  trusted source restore records authorize superseding cuts; a sink cannot
  authorize a cut.
- **Positions:** `restore.through_lsn` and `audit.gap.from`/`to` are
  action-specific validated `u64` values internally, JSON numbers in v3 and
  v2, and explicitly decimal strings in legacy v1. Key names do not exempt
  generic details or free text from scrubbing.
- **`action` and `details` per kind:**

| Kind | `action` | `details` |
|---|---|---|
| Deployment | `deploy`, `promote` or `rollback` | `epoch`, `kinds`, `proposal_id`, `rollback_of_epoch` |
| Grant | `grant` or `revoke` | `kind`, `capability`, `delivery`, `rate` |
| Limits | `limits` | the limits |
| Policy | `policy` | `rules_hash` (b3 of the rules text) and the rule names |
| Approval | `approve` or `request_approval` | `proposal_id`, `diff_hash`, `verified_through_lsn`, `command` |
| PrivacyMode | `privacy.mode` | `mode` |
| ForeignActor | `foreign.add` or `foreign.remove` | `name`, `image` (the digest only: an `oci-layout:` reference is a local path), `port`, secret names |
| Erasure | `privacy.erase` | `subject` as `s:` + 12 hex (the diff's keyed subject hash), `key_version` |
| EngineUpgrade | `engine.upgrade` | `from`, `to` |
| SimulatorConfig | `simulators.set` | `target`, `stubs` (a count), `contract` (a flag: whether one is set), `neighbor`, `model` |
| GuardTriggered | `watch.guard` | `watch_id`, `guard`, `action`, `outcome`, `deployment_epoch`, `rollback_epoch` |
| StateRebase (switch) | `rollback.rebase` | `rebase_id`, `rolled_back_epoch`, `base_lsn`, `turns`, `diff_hash`, `irreversible_effects` |
| ClusterMeta (member, kind `cluster_member`) | `cluster.leave` when it marks the member removed, `node.drain` or `node.drain.end` when it drains the member or ends its drain, otherwise `cluster.init` for member 1 (the member `init` makes) and `cluster.join` for any other | `node`, `address`, `gateway` |
| AuditEvent | its `action` | `target` and `details` |
| operator send / resend | `send` or `resend` | `actor` (per §3.5), `message` (the name; never the body), `resend_of` |
| connection frame or close resend | `resend` | `actor` (per §3.5), `resend_of`; never the frame, the close reason or the connection id |
| `secret.reveal` effect | `secret.reveal` | `effect` (ordinal), `actor` (per §3.5), `secret` (the name), `version`, `status` |

- **Privacy (ADR 0082):**
  - No sealable value appears in a line, and no subject id.
  - Free text, names and span labels are scrubbed for secret values and
    token spellings at recording and export. Subject masking handles
    case, percent encoding and identifier boundaries.
  - `reason` is capped at 4 KiB (`"reason_truncated":true` marks an export
    cut); the API rejects longer reasons with `BAD_REQUEST`. Do not put
    personal data in reasons.
  - Since v0.5.0 the node certifies every secret version the retained log,
    state and snapshots can hold, including deleted built-in versions.
    It keeps an encrypted, scrub-only copy of each recorded external
    version in `keys/secrets.db`. On restart a valid coverage watermark
    lets it scan only the log after that point
    ([ADR 0082, amended 2026-12-04](../adr/0082-what-leaves-the-node.md#amendment-2026-12-04-the-retained-secret-inventory-is-complete)).
  - While the inventory is uncertified, privacy-sensitive API projections
    return HTTP 503 `SECRET_UNAVAILABLE` and both exporters stall without
    advancing their cursors. A mutation waits for a rebuild in flight for
    at most `[secrets] fetch_timeout` plus 5 s. If the wait expires, it
    records `[withheld: secrets could not be loaded]` in place of its
    reason. While rebuilds keep failing, it records the placeholder
    without waiting.
- **Fixed fields:** `token_id` is the caller's token id (`token:<name>`,
  `unix:uid=<n>`, `kronik`, `system`), as the history shows it today.
  `at_wall_ms` is the audit's own `wall_time_ms`.

### 4.4 Sinks

`[audit] sink` is one URL. The `v2` in the file and object names below
belongs to the numbered-slot scheme, not to the line format: the names are
frozen, and the lines in them are `kronik.audit/v3`.

- **Directory:** `file:///var/log/kronik/audit/`. Lines are appended to
  `audit-v2-<sequence:020>.jsonl` (mode 0640) and fsynced before the cursor
  moves. `[audit] file_max_bytes` is 1 B–1 GiB (default 64 MiB), a soft
  whole-batch threshold: oversized records are not dropped. Recovery
  selects the highest canonical sequence, not an mtime or first LSN.
  Rotation uses exclusive create and syncs its directory; an existing
  file is never overwritten. Historical LSN-named files retain their
  original read order but receive no new appends.
  - **Torn lines:** at start, a fixed-buffer tail scan finds the last `\n`
    and truncates a partial tail. Files are opened no-follow, must be
    regular and uniquely linked; a new name never overwrites an old file.
  - Kronik never deletes a file; rotation is the operator's. Keep the
    newest numbered file across restarts so recovery retains the high-water
    mark; do not renumber archive files or assume removed history is checked.
    The sink starts a new file when the newest one is gone, replaced (another
    inode, as logrotate's `create` leaves it) or shorter than written (its
    `copytruncate`), never writing at a stale offset.
    The systemd unit gets `LogsDirectory=kronik`, so the default path is
    writable under `ProtectSystem=strict`.
  - Removed directories are recreated; recoverable open/write failures
    retry. Any sync failure or EIO permanently latches that export writer
    as `storage_sync`, with no later filesystem attempts or cursor
    acknowledgement. The node remains usable. Repair/quarantine storage,
    create a new writer and safely rewind; restarting alone is not proof
    durability was repaired. There is no automatic COW repair.
- **Webhook:** `https://…`. One POST per batch of up to `[audit]
  batch_records` (default 500) lines, `content-type: application/x-ndjson`,
  with `kronik-audit-range: <first>-<last>` and `idempotency-key:
  <generation>-<first>-<last>-<32 hex of the body's blake3>` headers.
  Retries keep the key; an intentional replay gets a new generation,
  so a receiver cannot answer the new delivery from an old ACK cache.
  - 2xx is delivered.
  - 4xx other than 408 and 429 stops the export with
    `kronik_export_errors_total{stream="audit"}` and a warning. It retries
    with backoff, because dropping audit lines is never automatic.
  - Credentials come from `[audit] headers_env`, as for OTLP: the same
    format, percent-decoded the same way (§3.6).
  - `http://` is allowed only to a loopback address.
- **Object storage:** `s3://bucket/prefix` with `[audit] endpoint`, using
  `kronik-ship`'s `Remote` and the same `AWS_*` credentials/ring provider.
  `audit/v2/<sequence:020>.jsonl` is an atomic create-only publication slot.
  Recovery streams its tail once; confirmed create or collision advances
  the candidate, but only a successful create acknowledges this delivery.
  Unknown failures do not invent holes; lost ACKs can cause duplicates.
  Legacy top-level objects are read first, then canonical numbered objects.
  Overflow or invalid names stall; unsupported conditional create is
  `s3_unsupported`, without cursor advance. This relies on an append-only
  v2 namespace and the backend's atomic/durable create contract: external
  deletion or bucket-lifecycle removal plus stale listing can reuse a hole.
  Kronik never deletes audit objects. Historical clock misordering is not
  repaired, and there is no extra head/reservation/wrapper protocol.

The sink is shown and refused like `[ship] url`: an unknown scheme is a
configuration error at start.

### 4.5 "Complete compared to the log's records"

The definition, which the test checks:

> For a log range (F, L], the set of exported lines, deduplicated by
> (`lsn`, `effect`, `record_hash`), equals the set of audited items of §4.1
> in (F, L]: audited records, and reveal effects. They are equal on (`lsn`,
> `effect`, `kind`, `action`, `token_id`, `at_wall_ms`, `record_hash`).
> There are no extra lines and no missing ones, and no two lines share
> (`lsn`, `effect`) with different hashes. The lines are in increasing
> `lsn` order, apart from retried batches that repeat earlier lines.

Here F is the cursor's start (0 on a new data directory). L is a point where
the export cursor equals the applied LSN.

**Observed evidence:**
- One complete current exporter run: 102 tests pass, including replay
  generations, cursor faults, source gaps across restart, bounded frame
  decoding, fatal sync latching and archive compatibility fixtures.
- All seven actual binary audit tests pass. The real ship/restore/verify
  path reproduces and now survives owned-file mtime rollback, initializes
  fresh from-now cursors, and re-audits configuration lost by a restore.
- A 27.31 s actual local S3 binary run against pinned Moto verifies
  conditional create, legacy/current readback and forged-line rejection,
  rewind/restart without overwrite, and `s3_unsupported` with durable
  cursor zero while the counter still runs. Its seven archive objects
  and daemon logs exclude the needle.
- The earlier 2.66 s daemon/API/OTLP smoke exercises recoverable I/O,
  whole-batch rotation, removed-directory recovery, and restart with
  corrupt secret ciphertext: three API 503s, both export cursors frozen
  and an unrelated healthy turn. Two actual OTLP binary tests passed.
- These runs do not establish physical fsync repair, cloud IAM or HSM
  behavior, or complete retained external/deleted-version secret coverage.

### 4.6 Delivery and order

- **Batches:** the exporter reads from its cursor, builds a batch, delivers
  it to the sink, then advances the cursor. A batch resumes at the last
  consumed file offset: it does not CRC-walk records already exported, and
  it does not hold the snapshot lock across that read. A read before that
  offset, as a resend's link to an exported turn or a trace rewind needs,
  opens only the segments it reads (#1533).
- **Trace retries.** The follower retries a failed preparation from the
  same cursor without rewinding. The trace exporter validates every source
  before changing the open-turn set. If a batch includes a resend, reading
  its original turn can still fail, so the exporter works on a copy until
  all records succeed. Later spans see earlier commits in the batch, and
  a retry cannot add a second compensation to a kept callee (#1817).
- **Native admission (current source, not a new runtime receipt):** startup
  captures the genuine local operator once before exporter awaits; configured
  exporters retain that same original. Operator rewinds use the actual request
  original. HTTP dispatch, file/S3 writes, trace checkpoints and cursor writes
  use their existing bounded owned queue. A revoked original cannot hand off a
  new command; one exact command already admitted may finish.
- **Retained disclosure:** records preparation captures the native certified
  snapshot and publication together. The records guard owns that exact Arc
  through the actual HTTP response EOF or owned file/checkpoint/cursor job;
  keeping bytes alive is not permission to send them. Final admission checks
  the original and current publication atomically, without I/O under the fence.
  The same records guard also owns its genuine captured native reader and checks
  its active original role, held-root and same configuration epoch inside that
  final admission. A pathname descriptor is not a retained file proof.
  Control-only checkpoints contain causal IDs and cursor coordinates, not a
  grant to disclose records.
  Metadata workers and metadata responses have no guard mode until a Member
  metadata host exists (ADR 0162).
- **Changed publication:** a fingerprint alone never reattaches old prepared
  bytes to a new publication. The follower captures a fresh actual pair and
  rereads the same bounded LSN coordinates from a fresh genuine captured reader,
  then rebuilds using its actual per-frame source and the durable cursor. Only
  exactly equal prepared bytes can resume; encoded raw-record equality is not
  required because legitimate value-only resealing may change stored bytes. A changed projection holds the
  pending batch with `disclosure_conflict` until explicit rewind/control; it
  neither changes the immutable source nor silently retries different bytes.
  After remote acknowledgement, local persistence can requalify the same
  preparation but does not resend the acknowledged request.
- **Worker lifecycle:** names are owned `Arc<str>` values, not leaked static
  strings. A stream is bound to its exact Cursors Arc. Configured audit and
  trace supervisors and metric workers register their real Env join handles
  before publication. Stop is sticky and wakes idle/backoff/control waits;
  concurrent or cancelled stop callers retain the same join receipt. Already
  admitted bounded sends finish at their owned EOF rather than being detached
  by stop or rewind. Stop joins workers and drains active control before
  returning; it is not a replacement authority or a claim that a failed worker
  completed.
- **Cursor:** `<data>/export.json` holds per-stream entries, written by
  temp file, sync, rename and directory sync. Optional version-1 `control`
  contains the applied 128-bit generation and durable pending replay's
  earliest cut and old acknowledged-through position. Acknowledgement
  merges newer requests. A new generation first checkpoints exactly its
  cut and clears pending replay only when that generation reaches its head.
  Changes queued while a replacement runs share the next one, and each
  returns once that one is durable (ADR 0208).
- **Rewind ownership:** an owned `Env` task survives caller cancellation.
  Audit intent precedes the effect; failures record an event and stable
  code. Requests wake retry loops; webhook keys bind generation and S3
  replay creates new ordered objects.
- **Trace state:** the cursor stores only a `kronik.trace-state/v1`
  reference (`format`, `slot`, `generation`, `end`, `lsn`, `hash`).
  Two fixed files plus scratch hold checksummed snapshot/deltas, preserve
  kept sequence/next values and compact dirty-key appends. Each load makes
  a fresh snapshot. Payloads share the log's 128 MiB `MAX_RECORD`; selected
  prefix is bounded by `24 + 2 * (40 + 128 MiB)`. Bounded serialization
  rejects excess with `trace_state_limit`, never truncation; count limits
  alone are not a heap bound. Legacy open-pairs/`{open,kept}` migrate once
  before audit cursor writes; corrupt selected modern state stalls traces.
- **Disabled exporters:** if both cursor exporters are off, unreadable
  `export.json` is left unchanged. Configuration observations remain
  source-audited even if its cache is unavailable.
- The complete current exporter run and binary restore/S3 proofs above
  exercise these control/checkpoint contracts.
- **Order:** in LSN order, at least once. A crash after delivery and before
  the cursor write re-sends that batch, so consumers dedup by (`lsn`, `effect`, `record_hash`).
- **Duplicates and gaps:** the only duplicates are such re-sent batches. The
  only gaps are the ones §5 makes visible, which never happen for audit
  while the hold is on.

## 5. Retention and reseal (ADR 0084)

Retention deletes closed segments once a snapshot covers them and they are
older than `[retention] history`. A slow sink would otherwise lose records.

- **Audit holds retention, but never production**. `Node::compact`
  takes a floor: it keeps every segment with records past the audit cursor.
  The floor is exposed as a `RetentionHold` that the exporter updates.
  - **Released before the disk reserve:** when free disk falls below
    `[audit] hold_release` (default 2 × `[log] disk_reserve`), compaction
    ignores the hold, deletes what retention allows, and the export records
    a gap. Below `disk_reserve` new root inputs are refused, so a sink that
    is down for days (or answers 401) would otherwise stop all turns: the
    core must not depend on an outside service (I10).
    Free disk is measured whenever retention runs, also with
    `disk_reserve = 0`, which would otherwise leave only `max_hold` to
    protect the disk. Once the hold has given way, the
    once-a-second disk check runs retention itself, at most once a minute,
    so the release does not wait for the next snapshot pass. A configuration
    whose `hold_release` is at or below `disk_reserve` (`"0B"` with `"2x"`,
    or `"1x"`) and has no `max_hold` is refused, after the flags too: that
    hold could never give way before the reserve refuses work.
  - `[audit] max_hold` (default 0 = no time cap) can also cap the hold.
  - **Durable floor:** the hold is restored before exporter spawn, then
    updated only after durable checkpoints. A replay request's earliest
    pending cut survives an older in-flight acknowledgement.
  - Gaps are derived from authoritative retained source positions even
    while remote delivery retries. `audit.gap` notices deduplicate across
    checkpoint failure/restart, and the skipped range is durably saved
    before later preparation. Its typed native append retains the same
    original admission and essential-audit reserve policy; the metric counts
    it and the node serves.
  - A sink that stays down shows in the export status,
    `kronik_export_lag_records{stream="audit"}`, and `kronik doctor`, which
    warns once the hold is older than `[retention] history`.
  - Test: a sink that answers 503, a disk budget near the reserve: compaction
    releases the hold, the gap record appears, root inputs are still
    admitted, and the gap metric counts it.
- **Traces do not hold retention.** Past retention, the trace export skips
  to the first segment and counts a gap.
- **Reseal** rewrites sealables only. Audit lines and spans export no
  sealable value, and `record_hash` is over the canonical form with each
  sealable replaced by its subject tag (§4.3), so a reseal changes nothing
  either exports.
- **Enabling export on an existing data directory.** The cursor starts at
  `[audit] from`: `"start"` (default; the first retained record) or
  `"now"` (the applied LSN at enable). The first line's `lsn` shows where
  it started.

## 6. Configuration, CLI and API

### 6.1 Configuration

Two new sections. `[telemetry]` is already the unknown-section example in
the config tests, so the names are `[otel]` and `[audit]`.

```toml
[otel]
endpoint = "http://127.0.0.1:4318"   # none: off
traces = true
metrics = true
service_name = "kronik"
actor_keys = "hashed"                # hashed | plain | none
interval = "5s"
metrics_interval = "60s"
batch_spans = 512
headers_env = "KRONIK_OTEL_HEADERS"  # the variable holding extra headers

[audit]
sink = "file:///var/log/kronik/audit/"   # none: off; file://, https://, s3://
endpoint = "http://127.0.0.1:3900"       # s3:// only, as [ship] endpoint
batch_records = 500
interval = "1s"
file_max_bytes = "64MiB"
headers_env = "KRONIK_AUDIT_HEADERS"
from = "start"                            # start | now
max_hold = "0s"                           # 0: no time cap on the hold
hold_release = "2x"                       # release below 2 x [log] disk_reserve
```

Environment overrides: `KRONIK_OTEL_ENDPOINT` and `KRONIK_AUDIT_SINK`.
`Config::check` refuses:
- an unknown scheme;
- `http://` to a non-loopback address for the webhook (OTLP may use plain
  HTTP to a local collector, the usual deployment, but not with
  `headers_env` set);
- `s3://` without a bucket;
- `endpoint` without `s3://`.

### 6.2 CLI and API

Every command has `--json`.

| CLI | API | Scope | What |
|---|---|---|---|
| `kronik export status` | GET `/v1/export` | read | per stream: enabled, the sink's or endpoint's scheme and host only (webhook URLs often carry credentials in the path), cursor, applied LSN, lag, last success, last error code (not its text, which can contain the URL), gaps |
| `kronik audit show [--from LSN] [--limit N]` | GET `/v1/audit?from=&limit=` | admin | the audit lines, as the sink receives them, from the log (also when the export is off) |
| `kronik audit verify [--sink URL] [--from LSN] [--to LSN]` | (local; no API) | — | compares a sink's lines with the log, by §4.5's definition. `--sink` is a `file://` or `s3://` URL (default: `[audit] sink`; a webhook cannot be read back). Prints the missing, extra and conflicting lines, and exits 1 if there are any. The completeness test runs it. |
| `kronik export rewind <stream> --to LSN --reason R [--dry-run]` | POST `/v1/export/{stream}/rewind` | operate | moves a cursor back to re-send (after a sink lost data). A mutation, so it has a reason and a dry run, and writes an `AuditEvent` `export.rewind`. |

`kronik audit show` uses scope `admin` because the lines name tokens and
callers, as `token list` does.

**Error codes:**
- `EXPORT_NOT_CONFIGURED` (409): `export rewind` for a stream that is off.
- `AUDIT_RANGE_GONE` (410): `audit show --from` or `rewind --to` before the
  first retained record. The hint names the first retained LSN.
- Bad LSNs reuse `BAD_REQUEST`.

**Metrics** (added to the catalog, so in `/metrics` and OTLP):
- `kronik_export_records_total{stream}`;
- `kronik_export_lag_records{stream}`;
- `kronik_export_errors_total{stream}`;
- `kronik_export_dropped_total{stream}`;
- `kronik_export_gaps_total{stream}`.

`kronik doctor` warns when a stream's last success is older than 10 ×
interval.

## 7. Dependencies

| Need | Choice | New crate? |
|---|---|---|
| OTLP messages | vendored `opentelemetry-proto` `.proto` files (v1.x, Apache-2.0) compiled with protox + prost-build | no (protox, prost and prost-build are in the tree) |
| HTTP client (OTLP, webhook) | `Env::net()` (hyper, hyper-rustls with ring, native roots) | no |
| Object storage | `object_store` through `kronik-ship`'s `Remote` | no |
| JSON | `serde_json` | no |
| Hashes | `blake3`, `Sealer::keyed_hash` | no |

**New third-party crates: none.**

Considered and rejected (ADR 0081):
- `opentelemetry` / `opentelemetry_sdk` / `opentelemetry-otlp` 0.33.1:
  - the SDK records live spans with the wall clock (we export recorded
    turns);
  - the batch processor needs its own runtime or thread (hygiene);
  - it is a 0.x API with frequent breaking releases;
  - `reqwest/rustls` and `opentelemetry-otlp/reqwest-rustls` pull in
    aws-lc-rs.
- `opentelemetry-proto` alone with `gen-tonic-messages` would be acceptable
  (prost only). It still couples us to its release train for a few stable
  files. If the vendored protos ever drift from the spec, it is the
  fallback.
- `tonic` (OTLP/gRPC): adds tonic, tower and the gRPC stack, and every
  common backend and collector accepts OTLP/HTTP.
- `tracing-opentelemetry`: Kronik has no `tracing` spans, and the spans come
  from the log.
- `opentelemetry-prometheus` / `prometheus`: `/metrics` exists.

**Licensing:** NOTICE gains the opentelemetry-proto attribution (Apache-2.0,
already allowed in `deny.toml`). No C code is added; the only C in the tree
remains SQLite (bundled), zstd, blake3, ring and wasmtime's, unchanged.

## 8. Proving the acceptance on the test VPS

**"Ett anrop genom tre aktörer syns som en sammanhängande trace i en vanlig
OpenTelemetry-backend":**

- **The backend.** Jaeger v2 (`jaegertracing/jaeger`, pinned by digest) is
  an ordinary OpenTelemetry backend. It receives OTLP/HTTP on 4318 and
  serves its query API on 16686.
- **Where it runs:** in docker on the test VPS, under the VPS lock
  (`flock /var/tmp/kronik-vps.lock`), as the install suites already use
  docker there. The test entry is `suite otel 'scripts/s3.sh scripts/jaeger.sh
  demo/vps-otel.sh' 5` under M28.
- **`demo/vps-otel.sh`**, in the shape of `demo/vps-restore.sh`:
  1. Start Jaeger with `--rm` on free loopback ports (`scripts/jaeger.sh`,
     Jaeger 2.22.0 pinned by digest).
  2. Start `kronik serve` with `[otel] endpoint` set to it and
     `actor_keys = "plain"` (test data only).
  3. Deploy the test-actor counter. `POST /counter/a/call` with body
     `counter/b call`: counter/a calls counter/b, which calls counter/x.
     That is three actors in one root.
  4. Read the root's trace id (`causal_key.root`) by requesting
     `GET /v1/turns/<id>` on the daemon's API Unix socket with
     `curl -sf --unix-socket <socket> "http://kronik/v1/turns/<id>"`,
     where `<id>` is that call's turn id (gateway response header
     `kronik-turn-id`, `main:<lsn>`) and `<socket>` is that daemon's API
     socket (`docs/reference/cli.md`: `--socket` / `kronik serve
     --api-socket`, default `/run/kronik/api.sock`).
  5. Wait for `kronik export status` to show the trace cursor past the
     turn's LSN.
  6. Poll `GET <query>/api/traces/<trace id>` (the UI's model: references
     and warnings) until it has the five spans (Jaeger's ingestion is
     asynchronous; 30 s limit), then read `/api/v3/traces/<trace id>` (OTLP
     JSON: links with their attributes, which the UI's model drops).
  7. Check in python3:
     - one trace;
     - three turn spans, of `counter/a`, `counter/b` and `counter/x`;
     - two `actor.call` effect spans;
     - every span except the root has its parent in the trace (Jaeger
       reports no "orphan" warnings);
     - each callee has a `call` link to its caller's effect span.
  8. Print `PASS`. Stop Jaeger and the daemon.
- **On a developer machine:** `scripts/jaeger.sh demo/vps-otel.sh`, like
  `scripts/s3.sh`.
- **In the nightly workflow:** the `otel-jaeger` job runs
  `scripts/s3.sh scripts/jaeger.sh demo/vps-otel.sh` with the release build
  and `KRONIK_TEST_S3=require` on a hosted runner.
- **In a Collector:** the same job runs `scripts/e2e-otelcol.py` against an
  OpenTelemetry Collector (`opentelemetry-collector-contrib` 0.166.0, pinned
  by digest). Traces and metrics go to its `otlp` receiver over HTTP. The audit
  lines are JSON, not OTLP (ADR 0083), so they go to its `webhook_event`
  receiver, as the webhook sink. The script reads back what the Collector
  wrote: two calls through three actors, each one connected trace, and a failed
  turn; every metric; and the audit lines, which must be those of `kronik audit
  show` and complete by `kronik audit verify`. The Collector's `debug` exporter
  and its own counters must show the same items and none refused, and the
  daemon no failed delivery.
- **In CI, without docker:** `crates/kronik/tests/otel.rs` starts an
  in-process OTLP receiver (a small hyper server that decodes
  `ExportTraceServiceRequest` with the vendored types). It makes the same
  three-actor call and the same connectivity checks, plus: the same call
  with a `traceparent` header keeps one trace and links it, and every
  child lies within its parent. The Jaeger run then
  proves that a real backend accepts and joins the spans.
- **Independent decode** (the receiver test decodes with our own types): an
  `ExportTraceServiceRequest` as the Collector encodes it is checked in
  (`crates/kronik-otel/tests/golden/otelcol-traces.binpb`), and a CI test
  decodes it with the vendored types and finds no field they lack. The
  Collector was given the request as OTLP/JSON, by field names, and wrote it as
  protobuf with its `file` exporter (`scripts/e2e-otelcol.py --capture`).
  The plan was a sample of `telemetrygen`, whose spans are its own; this
  request has the fields that Kronik sends.

**"Den exporterade audit-loggen är fullständig jämfört med loggens poster,
och ett test jämför dem":** `crates/kronik/tests/audit.rs` (§4.5), in the
normal test suite. On the test VPS, the same `kronik audit verify` runs on
the S3 sink of `demo/vps-otel.sh`'s second half, under `scripts/s3.sh`
(`kronik audit verify --sink s3://…`).

## 9. Determinism and invariants

- **Off the turn path:** both exporters read committed records only. They
  never run in the turn path and never affect what a turn sees (I1, I4).
  DST does not run them; the export unit tests drive them with the
  simulated `Env`.
- **I5:** the log is the audit trail, now including every mutation (§4.2).
  `AuditEvent` is additive: a new kind with compat fixtures (I16), and
  older binaries refuse to read it (unknown record kind), as for every new
  kind.
- **I7:** forks and previews export nothing (they have their own logs and
  no exporter).
- **I8:** no secret value leaves (§3.4, §4.3).
- **M8 privacy:** no sealable value and no subject id leaves; actor keys
  are hashed by default.

## 10. Numbering

- **ADRs:** 0080 spans from the log, 0081 OTLP transport and dependencies,
  0082 what leaves the node, 0083 the audit export, 0084 export cursors and
  retention.
- **Record kinds:** 40 `AuditEvent`. 41–44 are not used.
- **Proto fields:** `EffectRecord.offset_us = 80`. 81–89 are not used.
  `TurnRecord.duration_us` is M11's field 23. If M28 is implemented first, it
  takes that field rather than adding a second one.
- **Error codes:** `EXPORT_NOT_CONFIGURED`, `AUDIT_RANGE_GONE` (milestone
  "M28").

## 11. Phase B plan

Each slice comes with its tests (failing before the change) and its docs.
Each runs the gates through the CI harness.

1. **B1 `kronik-otel` core**
   - vendored OTLP protos and their build;
   - the span mapping (ids, parents, links, times, attributes, key hashing)
     as pure functions over `TurnRecord`s;
   - `EffectRecord.offset_us` and effect durations in the scheduler;
   - unit and golden tests, including the privacy needles.
2. **B2 trace and metrics export**
   - the exporter loop over `Env` (cursor file, batching, retries,
     `Retry-After`), and `kronik-metrics::snapshot`;
   - the OTLP metrics push and the new `[otel]` config;
   - `kronik export status`, GET `/v1/export`, the export metrics;
   - `crates/kronik/tests/otel.rs` with the in-process receiver;
   - `traceparent` as a link on HTTP roots;
   - the node-local hash key when there is no master key.
3. **B3 audit export**
   - B3a, in: record kind 40 `AuditEvent` with its compat fixture; the
     twelve routes writing it (intent first for secrets and tokens, with
     `<action>.failed` and `code` on failure; `kinds` is `kind=b3:<hex>`
     joined by commas); every `AuditEvent` written with `check_alive` only;
     the `mutations.rs` column and its real-run test; the `restore` event
     (`kronik restore` leaves `branches/<b>/restored.json`, the next `serve`
     writes the event with `through_lsn`, then deletes the marker); the
     `reason` cap;
   - B3b, the rest:
     - the line mapping for every kind, and the file, webhook and S3 sinks;
     - `[audit]` config, the retention hold and gap records;
     - `audit show`, `audit verify`, `export rewind`, the error codes;
     - `crates/kronik/tests/audit.rs`.
4. **B4 proof and docs**
   - `demo/vps-otel.sh`, `scripts/jaeger.sh` and the CI harness entry;
   - an operations guide section (OTLP to a collector, Jaeger, Grafana
     Tempo; the audit sinks), privacy guide lines (§3.4, §4.3), `cli.md`,
     `json.md`, `openapi.json`, `errors.md`;
   - the project status page.

Before B2, a spike in the CI harness:
- check that the vendored protos compile with protox 0.10 and prost 0.14;
- check that a recorded batch is accepted by Jaeger and by the OpenTelemetry
  Collector's OTLP/HTTP receiver. That needs the docker images, and network
  once for the image pull. Both are checked: §8, and ADR 0081's amendment.

## 12. Open questions

- The default for actor keys: `hashed` (proposed) or `plain`, which matches
  Kronik's "keys are identities" model.
- The audit hold's release point: below 2 × `disk_reserve` (proposed), with
  no time cap by default.
- Whether outgoing `http.fetch` requests should carry a `traceparent`, so
  that services Kronik calls join the trace. This is not in the brief and
  is not proposed. It would add a header on the wire only (not in the
  recorded request), as `idempotency-key` is added.
