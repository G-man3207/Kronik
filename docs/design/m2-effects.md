# M2 effects design

Status: binding for M2. It extends `docs/design/m1-core.md`; the brief's
sections are "Effekter och capabilities", "Turn-semantik" and invariants
I6, I7, I8, I14 and I17.

## 1. Crates

| Crate | M2 adds |
| --- | --- |
| `kronik-privacy` | `MasterKey` (load or create `[keys] master_key_file`), `SecretStore` (`keys/secrets.db`, XChaCha20-Poly1305 under a key derived from the master key, versioned values, version hashes). |
| `kronik-effects` | Capability matching (`http:<host>`, `*.example.com`, `secret:<name>`, `secret-reveal:<name>`), `Config` (grants and limits as of an epoch), delivery classes, HTTP fingerprints, secret header rendering and response scrubbing, host-side crypto, the per grant and target rate limiter, the `EffectSimulator` trait with `RecordedMatch` (`FailClosed` is a test-only illustration; forks fail closed in `kronik-fork`'s replay gate). Pure code except the limiter's clock. |
| `kronik-runtime` | The `EffectGate` trait the host calls for `http-client.fetch`, `messaging.call`, `crypto.*` and `secrets.reveal`; buffered `timers.schedule/cancel`; compensations in `TurnOutput`. |
| `kronik-store` | Tables `grant_records`, `limit_records`, `open_turns`, `open_effects`, `timers`, `orphans`, `timed_out_calls`; saved call responses in `deliveries`. |
| `kronik-sched` | The per-turn gate (`TurnBegin`, `EffectResult`, replay of recorded results, re-execution by delivery class), `call` execution, compensations, the timer wheel, recovery re-runs, and `grant`/`revoke`/`set_limits`/secret operations. |
| `kronik-core::env::real` | The outbound `Net`: hyper client over rustls with the system roots. |
| `kronik-api` | The endpoints in §8. |

## 2. Log schema additions (additive, v1)

- `EffectRecord`: `target` (11, e.g. `http:api.example.com`,
  `actor:billing/acme`, `secret:stripe-key`), `error` (12, the guest-visible
  error text for non-OK statuses).
- `MessageInput`: `call_chain` (8, the actors waiting in `call` on this
  causal chain, for cycle detection), `compensates` (9, the call's message
  id for a compensation, kept by a resend).
- New `effects.proto`: the plaintext inside `EffectRecord.request` and
  `.response` (each a `Sealable` holding the encoded message):
  `HttpEffectRequest {method, url, headers, body}` where a header value is
  either text or a `SecretRef {name, template, version, version_hash}` (never
  the value); `HttpEffectResponse {status, headers, body}`;
  `CallEffectRequest {to, msg, compensate, message_id}`;
  `CallEffectResponse {reply}`; `CryptoEffectRequest {algorithm, secret,
  data_hash}` with the result bytes as response; `RevealEffectRequest
  {secret}` with no response payload (the value is never recorded).

## 3. The effect pipeline

Every effect-like host call gets the next operation ordinal (shared with
`send`, `call` and `timers.schedule`, see m1-core §3) and goes through the
turn's gate:

1. **Capability.** The grant is looked up in the configuration of the
   turn's epoch (`TurnBegin.config_epoch`), so re-runs and forks see the
   same answer. `http-client.fetch` needs `http:<host>` (exact, or the most
   specific `*.suffix` wildcard; a wildcard never matches the apex). An
   IPv6 literal is matched without URI brackets, so `http:[::1]` and a
   fetch to `http://[::1]/` are the capability `http:::1`. A port in the
   capability is refused. Beyond loopback, a fetch URL must use the scheme's
   default port (`HTTP_PORT_REFUSED` otherwise); a granted host's
   cleartext `http` form carries no secret header, so the value never
   transits unencrypted (`SECRET_CLEARTEXT_REFUSED`). Loopback
   (`localhost`, `127.0.0.1`, `::1`) keeps both: its bytes never leave the
   host (#269). A `Host` header must name the URL's host and port, in any
   letter case and with or without the scheme's default port, and appear
   once; otherwise the fetch is refused (`HTTP_HOST_REFUSED`), loopback
   included, because a proxy at the granted host could route it to another
   (#2058). A secret header or
   `crypto.*` needs `secret:<name>`; `secrets.reveal`
   needs `secret-reveal:<name>`. Without it the guest gets
   `denied("CAPABILITY_NOT_GRANTED")` and an `EffectRecord`
   with status `DENIED` goes into the turn record (deterministic from the
   configuration, so no fsync). `foreign://` targets are denied until M7.
   A new pre-grant HTTP/foreign denial has no prepared disclosure scope:
   its free host target is explicitly withheld, not copied from the original
   URL or reconstructed through a cold secret lookup. The real `DENIED`
   status and stable machine code remain unchanged; no HTTP receipt is invented.
2. **`TurnBegin` first (I14).** Before the turn's first external effect,
   first `call`, or first secret use (crypto, reveal), the gate appends and
   fsyncs a `TurnBegin` with execution id, actor, code hash, engine version,
   causal key, logical time, seed, input and epoch. Turns without any of
   these still write no `TurnBegin`.
3. **Replay check.** If the turn is a re-run (§4) and an `EffectResult`
   exists for this ordinal, its fingerprint must equal the new request's; a
   mismatch traps with `REPLAY_DIVERGED`. The recorded result is returned
   without contacting anything.
4. **Execution.**
   - HTTP: the rate limiter waits for a slot (§6); secret header templates
     are filled from the secret store; the request carries
     `Idempotency-Key: hex(blake3(causal key + ordinal))` for every delivery
     class; the call runs under the kind's effect timeout (10 s) and response
     limit (10 MiB). Exact occurrences of the inserted secret values are
     replaced by `[secret:<name>]` in the response before anyone sees it.
     Outcomes: `ok`, `network` (connection failed or the exchange broke),
     `timeout`, `too-large`.
   - `call`: §5. Crypto: computed on the host with the secret's current
     version. Reveal: the current version's value.
5. **`EffectResult` before the guest sees it.** The `EffectRecord`
   (ordinal, kind, target, fingerprint, request, response, idempotency key,
   duration, delivery class, status, `GROUNDING_LIVE`) is appended in an
   `EffectResult` and fsynced; only then does the host return to the guest.
   For reveal the record holds the secret's name and version hash only.
6. **Turn record.** The turn record repeats every `EffectRecord` (denied
   ones included), so history and forks need only the turn record. The
   narrowly defined host-disclosure projection below is the exception to
   byte-identical repetition.

Effect kinds (`EffectRecord.kind`): `http.fetch`, `actor.call`,
`crypto.hmac-sha256`, `crypto.sign-ed25519`, `secret.reveal`.

**The ordinal is identity, not a position hint.** The counter starts at 0,
and one counter per turn is shared by `send`, `call`, `timers.schedule` and
every external effect (m1-core §3). It is part of the HTTP idempotency key,
a sent message's id, a timer's id and a called turn's causal key. A re-run
returns recorded results in ordinal order (§4); a fork grades an external
effect against production's effect at the same `(causal key, ordinal)` and
never pairs it with another ordinal ([m3-fork](m3-fork.md) §3.5,
[ADR 0147](../adr/0147-effect-matching-by-operation-ordinal.md)). Inserting
or removing an operation before later external effects shifts those
ordinals, and with them the grades and the diff's pairs. Buffered connection
frames take no ordinal (ADR 0115).

**Legacy fingerprint (HTTP, version 0).** `blake3` over: method, scheme, lowercase host, port
(when not the default), path, query parameters sorted by name then value,
`blake3(body)`, and the headers sorted by lowercase name, without
`authorization`, `cookie`, `date`, `idempotency-key`, `user-agent` and
`x-request-id`; a secret header contributes its name, secret name and
version hash. Other kinds fingerprint their encoded request.

New HTTP requests use fingerprint version 2 and the canonical
`kronik.fingerprint.http.v2` domain. The producer parses the ORIGINAL URL
once, prepares its free components with one literal-secret matcher, and
hashes the already-prepared typed target without reparsing generated
markers. Protocol delimiters remain syntax; host labels, path/query data,
header names and values, and bodies are free data. Version 0 remains an
exact, private historical verifier, never a new writer or hash alias.
Raw host data is matched before case normalization. A raw no-match falls
back only to that original component's existing canonical v2 normalization;
unmatched host case and its existing fingerprint bytes remain unchanged.

**Per-kind rules, version 3 (ADR 0134).** An actor type may leave further
header names and query-parameter names out of its `http.fetch` and
`foreign.http` fingerprints (`kronik limits set <kind>
--fingerprint-exclude-header ... --fingerprint-exclude-query ...`, fields
11 and 12 of the `Limits` record; the six default headers always stay out).
A turn uses the rules of its configuration epoch. A request with rules is
recorded as version 3: version 2's encoding and hash less those names, the
names themselves in `HttpEffectRequest` fields 6 and 7 (canonical: lowercase
headers, sorted, without duplicates), hashed after the headers under the
domain `kronik.fingerprint.http.v3`. Without rules a request stays version
2, byte for byte. A recording's fingerprint is recomputed from the
recording alone; a fork compares its request with a recording under that
recording's names, never under the configuration's now.

**Disclosure failure after a durable external result.** An actual HTTP
response whose structured redaction fails records status
`HOST_REDACTION_FAILURE` (11), the real numeric HTTP status, and explicitly
withheld free payloads before returning the runtime's typed host failure.
A genuine transport failure remains `NETWORK`; it does not invent an HTTP
response. A qualified call observation preserves its actual callee source
and original `OK`/`REJECTED`/`FAILED` status separately. The common runtime
host-trap path keeps real meters, discards buffered guest writes, messages,
timers, connection operations and SQL, and closes the turn once.

An already durable, valid-fingerprint legacy result proven unsafe to
disclose is not resent or rewritten. Its ORIGINAL EffectResult bytes,
status and fingerprint remain facts. Only the NEW terminal observation is
projected to status 11 with fixed safe diagnostics and withheld unsafe free
fields, including a free HTTP/foreign host target. An unknown inventory or
unreadable source is a prerequisite failure, not proof of unsafe disclosure.
Already-prepared version-2 requests and replies are not scrubbed again.
Native cold recovery, replay, recorded neighbors and model examples first
select the original fact. A covering identity prefix comes only from the
actual original input and same-source effects through that ordinal; future
references and today's inventory cannot manufacture it. Without coverage,
a current match is an actor-local prerequisite before guest disclosure or
new external I/O, not a changed return, a new status 11, or a resend.
No-match fields pass unchanged; a covering source scope preserves genuine
generated markers unchanged. Missing bodies or source custody remain
prerequisites, never empty success or a proved empty inventory.
The scope is ephemeral current-producer evidence, not a new wire field or
permission to dispatch. Public HTTP completions drop that internal evidence;
fresh internal call completions retain it. A durable cached response without
its original scope remains unknown and must pass the canonical disclosure
guard, never a scope reconstructed from engine version or today's inventory.

Persisted `Audit.reason` is not mutable operator input. Typed read views
reuse one current credential-aware OUTPUT matcher: a match (even identical
marker bytes), or a missing field plan, withholds the whole reason rather
than replacing text inside generated markers. No-match reasons retain
exact bytes; who, time and committed source facts remain unchanged.
A withheld field does not certify inventory completeness or convert a
source/certificate error into read success. Raw operator input still uses
the existing one-pass `for_log` policy before persistence.

Fresh call messages and compensations containing known plaintext secret
matches are denied before callee admission, without changing their intent.
A subject label alone is not protection. A successful legacy call with an
unsafe declared compensation instead requires the closed host-only whole
Message reference to its genuine prior durable EffectResult, plus admitted
source/blob/key custody. Only actual compensation containers accept this
reference; ordinary sent messages, call arguments/replies, timers and public
selectors do not. The original cleanup payload is resolved only in memory,
never copied raw into new log or index records. Missing custody is an
explicit prerequisite failure, not an empty cleanup or a dropped action.

**Persisted audit reasons.** Read views and exports apply the current
credential-aware output matcher to an already stored `Audit.reason`. If it
matches and marker provenance is not proved, the whole reason is the canonical
withheld cell, not a replacement inside a previous generated marker. A reason
that was free text when recorded can therefore be wholly withheld after a later
secret is added. No-match reasons retain their exact bytes; who, time, version,
hash and committed source facts remain unchanged. The immutable original audit
is not rewritten. The withheld cell is final typed output and is not scrubbed
again. This projection neither contacts providers during GET nor certifies an
unavailable inventory; source and certificate failures still fail closed.


**Delivery class** of an HTTP effect: the matching grant's `--delivery`,
else `replay-safe` for GET, HEAD and OPTIONS and `unsafe` otherwise.
Internal kinds have none.

## 4. Crash recovery: re-running open turns

`state.db` tracks `open_turns` (a `TurnBegin` without a turn record with
the same execution id; inserted when the `TurnBegin` is applied, removed by
the turn record) and `open_effects` (their `EffectResult`s). At startup,
the node rebuilds configuration history from `config_records` and
`deployments` in LSN order, just as a fork does from a snapshot. A deployment
advances the epoch even when no grant or limit changes, so a recorded reveal
can be checked against the exact epoch of its `TurnBegin`.

Before the mailbox is re-queued and before the gateway and API accept
requests, the node queues open turns in `TurnBegin` LSN order. It holds
the turn-start gate until they are all queued. When both ends of a local
`call` are open, this keeps the caller's retry from entering the callee's
queue before the original turn. Each turn is re-run on its actor:

- same execution id, input, code hash, engine version, logical time, seed,
  causal key and configuration epoch; no new `TurnBegin`;
- recorded results are returned in ordinal order (§3.3);
- an effect without a recorded result is handled by its delivery class:
  `replay-safe` and `idempotency-keyed` are performed again with the same
  `Idempotency-Key`; `unsafe` is not performed (I17): the guest gets
  `outcome-unknown`, recorded as the effect's result (`OUTCOME_UNKNOWN`);
  a `call` without a recorded result is re-issued with the same message id
  and is answered from the callee's saved response if it committed (§5);
  crypto and reveal are recomputed;
- a turn that fails after any `OUTCOME_UNKNOWN` result fails with
  `EFFECT_OUTCOME_UNKNOWN` (outcome kind `EFFECT_OUTCOME_UNKNOWN`); a message
  or timer input then goes to the dead letters with the turn record, which
  holds the unsent request.

The input of an open turn is not delivered again: its mailbox entry and
its ingress key belong to the re-run (an HTTP retry with the same
`Idempotency-Key` joins the re-run).

A re-run that ends `UNAVAILABLE` is tried again in the same start, with
the backoff above, for a recorded prerequisite that the applier or a
call's callee may still supply. If the start's retries end that way, the
start counts; on the third such start the turn is closed as failed with
`UNAVAILABLE`, under its own execution id, with the latest recorded
effects (`close_open_turn`): the close waits until the applier has the
result of an effect that start's last attempt made, unless the node has
failed, which leaves the turn open (#1426). A message or timer input other
than a `call`'s then becomes a dead letter: fix the prerequisite, then
resend it; an HTTP client sends a new request with a new
`Idempotency-Key`, since the failed outcome is now recorded for the old one
(ADR 0148). The count lives in
`state.db`'s `meta` table, per branch, not in the log: a rebuilt state starts
it over.
`SECRET_UNAVAILABLE` is not counted and waits without bound, because the
recorded value itself is what is missing (design m23 §5.3), and a start
whose node failed does not count either: the next start has to run the
turn.

Until its turn record is applied, an open turn is its actor's next input
(ADR 0148). If the first attempt stops after writing `TurnBegin` and
leaves the turn open, the caller gets the error and the actor's later
inputs wait until restart (#1746). The worker uses the effect gate's
acknowledgement of the append because `open_turns` may still be catching
up. The first attempt does not spend one of the three recovery starts.

The next start runs the open turn first. If a re-run or its close leaves
the turn open, later inputs again wait until restart (#1235, #1430).
Errors such as a failure to read the recorded effects, a missing input
or causal key, or a failure to write the closing record do not themselves
count as an exhausted `UNAVAILABLE` re-run.

## 5. `call`, compensations and orphans

- **Message id** `= message_id(caller causal key, ordinal)`; the callee's
  turn has the causal key `child(caller key, caller, ordinal)` and input
  `MessageInput {source: CALL, sender, msg, message_id, call_chain}`.
- **Cycles.** `call_chain` is the caller's chain plus the caller. A call to
  an actor in the chain (or to itself) returns `reentrant` at once.
- **Timeout.** The kind's effect timeout (10 s); then `timeout`, recorded.
  (A cross-chain wait cycle ends this way.) The callee's turn stays queued
  and can still commit after the caller has given up.
- **Dedup.** The callee's turn record is applied with
  `deliveries(message_id → lsn, outcome)`. A call whose message id is
  already in `deliveries` gets the saved outcome and the callee does not
  run again. The callee's reply is its `output::reply`; `rejected` and
  `failed` handler errors map to `call-error::rejected/failed`; a trap or
  fuel exhaustion to `failed`; no deployment to `not-found`. Failed call
  turns are not dead letters (the caller got the error).
- **Compensation.** When the caller's turn fails, each successful call with
  a compensation becomes an `OutboundMessage` in `TurnRecord.compensations`,
  delivered exactly once like a sent message: source `COMPENSATION`, causal
  key `child(callee turn key, callee, COMPENSATION_ORDINAL = 2^32 - 2)`,
  message id = its `causal-id`, `compensates` = the call's message id.
- **A legacy compensation past the budget.** A re-run of a turn a release
  before 0.5 began takes its compensations from the recorded calls, which
  the gate never charged. If the failed record is still over the budget
  after its effects' payloads go, the closing ladder (ADR 0130's
  2026-11-15 amendment, issue #87) leaves the compensations out before the
  effects. Such a call whose callee committed is an orphan with no
  compensation: its `EffectResult` record stays, the callee's committed
  change stays visible, and no compensation message is delivered for it.
  When the effects stay in the closing record, the applier lists the call in
  `orphans` with no compensation; when only the input fits, the effects go
  too and `history --orphans` does not name it, though the call's
  `EffectResult` and the callee's history still do. The outcome names the
  number left out.
- **Orphans.** When the caller's turn fails, every successful call (status
  OK, `HOST_REDACTION_FAILURE` that observed OK, or a call error whose
  `FAILED` record observed the callee's committed outcome, ADR 0124) adds an
  `orphans` row: callee, callee turn, caller turn, call message id,
  compensation message id (if any). A committed turn whose input has
  `compensates = m` resolves the orphan for `m`. A failed compensation is a
  dead letter; its resend keeps `compensates`, so a successful resend
  resolves the orphan. `history --orphans` lists unresolved rows.
- **An erased answer** is such a successful call. The callee's turn ran
  across the subject's erasure and committed; its answer is the erasure's
  tombstone, so the caller gets `call-error::failed("SUBJECT_ERASED: ...")`
  as any other call error. The effect record keeps `FAILED` and that text,
  names the callee in `callee_source`, and records the observed commit in
  `observed_callee_status = OK` (a v0.5.0 record carries only the text and
  source). The compensation is remembered and delivered once, and the
  orphan names the callee's own turn. The guest-visible call error does not
  change (ADR 0123 §5, ADR 0124).
- **A call that timed out** (#30) is such a call once its callee's turn
  commits, which can happen before the caller's failed record or after it.
  Its compensation, if any, is in `TurnRecord.compensations` too. The
  applier decides from the log alone: when the callee's turn of the call
  (its `deliveries` row) is already applied, a committed one makes the
  orphan at once and its compensation goes out with the caller's record;
  otherwise the call waits in `timed_out_calls` (ids only, no user data)
  and its compensation is held in the mailbox (not loaded, not delivered)
  until that turn is applied: committed, the orphan is added (callee turn
  taken from `deliveries`) and the compensation released; failed, nothing
  changed and the compensation is dropped. The node whose record released
  a compensation delivers it (`released_lsn`); a released one not yet
  delivered goes out at the next start.
- **A call lost to a restart.** A queued call lives only in the process
  that queued it, so a restart loses a call its callee had not run yet; a
  call whose callee turn had begun (a `TurnBegin`) is re-run instead.
  Before any turn runs, startup checks both the waiting calls of failed
  callers (`released_lsn` unset) and the recorded timeouts of open callers
  (#2677). For a local call with neither a saved delivery nor an open
  callee turn, it records a failed `CALL` turn of the callee with
  `UNAVAILABLE` ("the daemon stopped while the call waited for its callee").
  An open caller that fails on re-run thus finds the failed delivery and
  never holds a compensation for a call that cannot finish.
  The closing record takes the message, sender, chain, message id and
  causal key from the caller's final record or, for an open caller, its
  `TurnBegin` and `EffectResult`. The caller's final record supplies the
  LSN for sealing, or its `TurnBegin` does if it is still open (ADR 0123
  §1). A value of a subject erased since, including a message whose request
  can no longer be opened, becomes the erasure's tombstone, never a value
  under a new key version.
  Applying that record resolves the call as a callee that did not commit:
  the held compensation is dropped, there is no orphan, and the
  `timed_out_calls` row goes, in a rebuild of the log too. A waiting call
  whose caller's record the log no longer holds is left as it is, with a
  warning.

## 6. Grants, limits and rates

- `Grant` records (kind, capability, op, delivery, rate, epoch, audit) and
  `Limits` records (unset fields keep the previous value) are applied into
  `grant_records`/`limit_records`; the node folds them into a `Config` per
  epoch. Grants apply per kind, not per hash.
- **Rate** `N/s`, `N/m` or `N/h` per grant and target host: a sliding
  window of the last N send times per (kind, capability, host); a call waits
  until the oldest is older than the period. **Guarantee:** no period-long
  window ever holds more than N *sends* (the moment the daemon hands the
  request to the network), across crashes and restarts: the windows are not
  persisted, but every window starts full at process start, as if N sends
  had just happened, so the first rate-limited call after a restart waits
  one period (up to an hour for `N/h`). A grant that changes the rate for a
  (kind, capability, host) starts that window over at the new rate's pace:
  the superseded grant's floor and send history do not carry, so raising
  `1/h` to `60/s` no longer waits out the hour, while a lowered rate starts
  full and waits one new pace before its first send. Arrivals at the target
  are not bounded: network delay can bunch two windows' worth of sends into
  one period. Waiting uses `Env::clock`; logical time and forks are
  unaffected. N is at most 10000, as a window keeps its last N send times;
  a larger N recorded before that cap is paced as 10000. A window idle for
  longer than its period is dropped (a revoked grant's, or a host paced
  once under a wildcard grant), so its key's next send is a new key's, and
  the limiter keeps at most 65536 windows: a new key while all of them are
  in use waits until one goes idle.
- **Limits** per kind: fuel, memory, message and state value size, SQL size
  per actor, effect timeout, effect response size. A turn uses the limits
  of its epoch.

## 7. Secrets and timers

- **Master key.** `[keys] master_key_file` (`kronik serve
  --master-key-file`, default `<data_dir>/keys/master.key`): 32 random
  bytes, hex, mode 0600, created at first start if missing (logged once).
- **Secret store** `keys/secrets.db`: rows `(name, version, nonce,
  ciphertext, version_hash, created, token_id, reason, deleted)`. Values
  are sealed with XChaCha20-Poly1305 under `derive_key("kronik secrets v1",
  master)`, with `name|version` as associated data. `version_hash = 16 bytes
  of blake3_keyed(derive_key("kronik secret version v1", master), name \0
  version \0 value)`, so the log reveals nothing about low-entropy values.
  `secret set` adds a version; `delete` marks every version deleted (later
  re-runs needing it fail the effect with `denied`).
- **Values never reach the log, history or API output.** Guest log events
  and the API's turn JSON have exact occurrences of revealed values
  replaced by `[secret:<name>]`.
- **Timers.** `timers.schedule(delay, msg)` buffers a `TimerOp SCHEDULE`
  with id `u64` from `blake3(causal key + ordinal)` and due time
  `now-ms + delay`; `cancel(id)` buffers `CANCEL` and returns whether the
  timer is pending (committed or scheduled earlier in the turn). Applied
  with the turn record into `timers (kind, key, id, due_ms, msg, causal
  key)`. At startup and after a rebase the scheduler streams just the actor,
  timer id and due time into the wheel. The timer loop queues ids and due
  times in bounded batches, yielding between batches. Only when a timer
  reaches the head of its actor's queue and has a turn permit does the worker
  read the matching message, causal key and scheduling LSN from `state.db`.
  The timer fires as a turn with `TimerInput`, logical
  time ≥ due, causal key `child(scheduling turn key, actor, ordinal)`. The
  turn runs, and applying it removes the row, only when the stored `due_ms`
  is still the due time that fired. A later schedule of the same id replaces
  the row and stays on the wheel; the fire already taken does not run.
  Cancel still removes the row, so that fire does not run either. A failed
  timer turn is a dead letter. A store error while reading the row at fire
  time is not a missing row: the timer stays on the wheel and the read is
  retried, with a warning (#280). A timer is due when logical time
  (`max(wall clock, high-water mark)`) reaches its due time, or when the
  delay it had left when the wheel took it (at commit, or at start for the
  rows in `state.db`: due less logical time then) has passed on the
  monotonic clock, whichever is first (ADR 0006). So a host clock that
  steps back, which holds logical time still at its high-water mark until
  the wall clock catches up, delays no timer; one that steps forward fires
  the timers logical time passes. At start, and when a rebase switch
  replaces the queued messages and timers (m13-rebase §4), the node queues
  each receiver's overdue timers before the first message to that receiver
  released at or after their due time. A message to another actor cannot
  move a timer ahead of an earlier message, even when turns commit out of
  logical time order (#1429, #1653, #1654, #2386). A turn releases its
  messages and compensations when it commits, and its record keeps that
  logical time (`released_logical_time_ms`, read just
  before the append). So a timer that came due while the sending turn ran
  stays ahead of that turn's messages. Older records and turns a fork
  recomputes have no release time, so the node uses the message's sent time.
- **Local delivery.** The actor queue keeps a message ID, not a second
  copy of the input. At the head of the queue, the worker takes a turn
  permit before reading the input and causal key from the mailbox. It still
  checks the delivery receipt before running the message (#2744). At start
  and on a rebase reload, one scan restores the IDs in release order,
  reading inputs only for rows without a release time (#2374).
- **Mailbox order.** When a callee commits and releases a held
  compensation, the node queues it after the callee's own messages at
  `timed_out_calls.released_lsn` (#1745). Its release time therefore cannot
  move a timer ahead of an earlier message. The callee's release time
  replaces the caller's provisional time. If the callee has no release
  time, the store clears `mailbox.released_ms` and the node orders the
  compensation against timers by its sent time (#1763). The compensation
  keeps the caller's `mailbox.lsn` for erasure checks (ADR 0123).

## 8. API additions (`/v1`, same conventions as m1-core §4)

| Method and path | Request | Response |
| --- | --- | --- |
| `POST /v1/grants` | `{"kind","capability","delivery":"replay-safe"\|"idempotency-keyed"\|"unsafe"\|null,"rate":"2/s"\|null,"reason","dry_run"}` | `{"dry_run","grant":{"kind","capability","delivery","rate","epoch","lsn"}}` |
| `POST /v1/grants/revoke` | `{"kind","capability","reason","dry_run"}` | `{"dry_run","revoked":{"kind","capability","epoch","lsn"}}`; `CAPABILITY_NOT_GRANTED` if absent |
| `GET /v1/grants?kind=` | | `{"grants":[{"kind","capability","delivery","rate","epoch","lsn","reason"}]}` |
| `POST /v1/limits` | `{"kind","fuel","memory_bytes","message_bytes","state_value_bytes","sql_bytes_per_actor","effect_timeout_ms","effect_response_bytes","fingerprint_exclude_headers":[...],"fingerprint_exclude_query":[...],"reason","dry_run"}` (omitted fields unchanged; a list replaces the kind's and `[]` clears it) | `{"dry_run","limits":{"kind", every field with its effective value,"epoch","lsn"}}` |
| `GET /v1/limits?kind=` | | `{"limits":[{"kind", every field}]}` |
| `PUT /v1/secrets/{name}` | `{"text"\|"base64","reason","dry_run"}` | `{"dry_run","secret":{"name","version","version_hash","created_wall_ms"}}` |
| `GET /v1/secrets` | | `{"secrets":[{"name","version","version_hash","created_wall_ms"}]}` (never values) |
| `DELETE /v1/secrets/{name}` | `{"reason","dry_run"}` | `{"dry_run","deleted":{"name","versions"}}`; `SECRET_NOT_FOUND` if absent |
| `GET /v1/orphans?all=false` | | `{"orphans":[{"actor","turn_id","caller","caller_turn_id","call_message_id","compensation":{"message_id","state":"pending"\|"dead_letter"\|"done"}\|null,"resolved_turn_id"}]}` |
| `GET /v1/actors/{kind}/{key}/timers` | | `{"timers":[{"id","due_ms","name"}]}`; `id` is a decimal string (a u64 does not fit a JSON number exactly) |

`GET /v1/health` gains `"http_listen"`, the gateway's bound address.
Request and response types live in `kronik_api::types`.

History entries and the turn JSON gain `"effects":[{"ordinal","kind",
"target","status","delivery","error","hint"}]`, where `hint` for a
`DENIED` effect may name an exact grant only when its capability is known and
safe to disclose. A withheld free host is not a grant locator and does not
produce an exact grant command. Secret names must match
`[a-z0-9][a-z0-9_.-]{0,63}`.

## 9. Testing

- **Crash acceptance (SIGKILL).** `crates/kronik/tests/kill.rs` runs `kronik
  serve` as a child process. The test HTTP server signals the harness when
  the daemon's request arrives; the harness kills the daemon with SIGKILL,
  restarts it on the same data directory and checks the log, the API and
  what the server saw: `TurnBegin` durable before the request; a recorded
  result not requested again and the next request byte-identical; an
  `idempotency-keyed` target seeing the same key again; an `unsafe` target
  seeing no second request while the turn dead-letters with
  `EFFECT_OUTCOME_UNKNOWN`; and a caller killed after its callee committed
  (hidden `serve --test-hold-after-call` holds the caller at exactly that
  point) getting the saved response without the callee running again.
- **In-process (more targeted).** `crates/kronik-sched/tests/effects.rs`
  drops the daemon's tokio runtime at the same points. It also restarts
  with both caller and callee open, polling each worker as it is spawned
  and letting the caller retry first. Other tests cover denied effects,
  compensations and orphans, timers, rate limits and the secret leak scan
  of every file.
- **DST.** A simulated external service on the supervisor node (survives
  daemon crashes) with idempotency-key dedup and fault injection; invariants:
  no request before its durable `TurnBegin`, no duplicate processing for
  `idempotency-keyed`, never two requests for one `unsafe` effect,
  byte-identical retries, rate never exceeded, plus all M1 invariants.
