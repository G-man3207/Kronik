# WIT reference

Guest code is a WebAssembly component for the package `kronik:actor@0.1.1`,
defined in `wit/kronik-actor.wit` in the repository. Most actors use the
world `actor`: they export `handler` and may import Kronik's interfaces and a
deterministic part of WASI, nothing else. Since `0.1.1` the world `actor` also
imports [`blobs`](#blobs), for large bodies and apps' blobs (M25, M26). An
actor that holds WebSocket or
SSE connections (M24) uses the world `actor-connections`, which adds the
`connections` import and the `connection-handler` export.

The package grows on the 0.1 track by additions only
([ADR 0113](../adr/0113-v05-actor-abi.md)): existing interfaces, types,
functions and worlds never change, new functionality comes as new
interfaces that are complete when they first appear, and a new export is
optional. Components built for `kronik:actor@0.1.0` link and run unchanged
([M1 core design](../design/m1-core.md), §5). The brief's single entry
point holds for the log, the scheduler and replay, where a connection event
is one more kind of input; in the WIT, a component that holds connections
has a second export.

This page covers every interface and function, what the host guarantees
about each, the determinism rules, the limits, and what v0.1 does not offer.
The [complete WIT](#the-complete-wit) is at the end.

| Interface | What it gives | Milestone |
| --- | --- | --- |
| [`handler`](#handler) (export) | `describe` and `handle` | M1 |
| [`types`](#types) | Shared records and variants | M1 |
| [`state`](#state) | The actor's key-value state | M1 |
| [`sql`](#sql) | The actor's SQLite database | M1 |
| [`context`](#context) | The actor's id, the causal id, logical time and randomness | M1 |
| [`messaging`](#messaging) | `send` (M1) and `call` (M2) | M1 |
| [`timers`](#timers) | Timers that fire as turns | M2 |
| [`http-client`](#http-client) | Outgoing HTTP, with secret headers | M2 |
| [`crypto`](#crypto) | HMAC and signatures with secrets the guest never sees | M2 |
| [`secrets`](#secrets) | Raw secret values, by exception | M2 |
| [`log`](#log) | Log events | M1 |
| [`privacy`](#privacy) | The subject that written values belong to | M1 |
| [`connections`](#connections) | Frames to WebSocket and SSE clients, and closing their connections | M24 |
| [`connection-handler`](#connection-handler) (export) | `open`, `frame` and `close` of a connection | M24 |
| [`blobs`](#blobs) | Reading large bodies in chunks, writing and holding blobs | M25, M26 |

A turn is one call of `handle`, or of one `connection-handler` function. Everything it writes or sends is buffered by
the host and committed together with the turn record, or discarded if the
turn fails. A trap ends the turn as failed; so does a host function that
traps because a rule on this page is broken, with the rule in the turn's
error message.

## handler

```wit
interface handler {
  use types.{input, output, handler-error, manifest};
  describe: func() -> manifest;
  handle: func(input: input) -> result<output, handler-error>;
}
```

**`describe`** runs at deploy, in an isolated turn without state and without
effects, and returns the manifest:

- `kind`: the actor type that the component implements.
- `schema-version`: the version of the actor's state schema. A new actor of
  a kind whose schema version is above 0 first runs `migrate(0)`. After a
  deployment with a higher schema version, each existing actor first runs
  `migrate(old)` under the new code.
- `routes`: the HTTP routes, each a method and a pattern such as
  `/counter/{key}/increment`. A `{name}` segment matches one path segment
  and arrives in `http-request.params`; `{key}` names the actor's key, and a
  route without `{key}` goes to the actor `<kind>/_`. The method is `GET`,
  `HEAD`, `POST`, `PUT`, `PATCH`, `DELETE` or `OPTIONS`, or from M24 the
  pseudo-method `WEBSOCKET` or `SSE` of a [connection](#connections) route;
  a kind with a connection route must export `connection-handler`, or
  deploy and propose refuse it with `BAD_REQUEST`. Two kinds with the same
  method and pattern are `ROUTE_CONFLICT` at deploy. So are an `SSE` and a
  `GET` route on the same pattern, also within one manifest, because both
  answer a plain GET; a `WEBSOCKET` and a `GET` route may share a pattern
  (one URL serves the page and its socket).
- `capabilities`: the capabilities the kind asks for. Asking grants nothing:
  deploy answers with a warning and the `kronik grant` command for each
  requested capability, and only the operator's grants count (M2).

Only `log` may be used inside `describe`; `context`, state, SQL, messaging,
timers, effects and `privacy` (`set-subject` and `current-subject`) trap
there. A trap in `describe` fails the deploy with `TURN_FAILED`.

**`handle`** runs once per turn, in a fresh instance of the component, so
nothing in guest memory survives to the next turn (I3). The input:

| Input | When |
| --- | --- |
| `http(http-request)` | The gateway matched one of the kind's routes. |
| `message(incoming)` | Another actor sent a message (`sender` is that actor), or the operator did through the API or `kronik send` (`sender` is none). From M2 also a `call` from another actor, and a compensation. |
| `timer(timer-fired)` | A timer that this actor scheduled fell due (M2). |
| `migrate(from)` | The first turn under code with a higher schema version; `from` is the old version. DDL is allowed only here. |

The output:

- For an HTTP input, `http(http-response)` is the response;
  `reply(message)` becomes 200 with the message's body and content type
  (`application/octet-stream` if empty); `none` becomes 204.
- For an operator message, `reply` is returned to the API caller. For a
  `call` (M2), `reply` is the callee's answer and `none` answers with no
  message.
- An `http(http-response)` answer to a message is a message named
  `http <status>` (`http 200`), with an empty content type and the
  response's body. A body that is a blob (M25) stays one: the API caller
  of an operator message gets its reference as the reply's `blob`, never
  its bytes (`kronik blobs get` reads them), and a caller of `call` gets a
  message with an empty body and the blob as its one entry in `blobs`,
  which it may read and retain (M26).
- `err(handler-error)` fails the turn, like a trap: `rejected(reason)` for an
  input the actor refuses, `failed(reason)` for an error. An HTTP client
  gets 500 `TURN_FAILED` with the turn id; a guest that wants a 4xx returns
  it as `http(http-response)`. For a `call`, the two become
  `call-error::rejected` and `call-error::failed`.

A response's headers are limited like an open accept: at most 64, of 16 KiB
together. More than that fails the turn with `TURN_FAILED` and the headers
are not copied. A response the gateway could not send fails the turn the
same way, before anything is recorded: a status outside 200 to 599, or a
header whose name is not an HTTP token or whose value holds a control
character other than a tab, such as a newline. An open's refusal follows the
same rules. The gateway sends a reply's content type as the `content-type`
header, so a reply whose content type holds such a character fails the turn
the same way, whatever its input.

A failed turn writes a failed turn record and discards its writes, SQL
changes, messages and timers; there is no automatic retry. A failed message
or timer input becomes a dead letter.

## types

```wit
record actor-ref { kind: string, key: string }
record blob-ref { hash: string, size: u64 }
record message { name: string, content-type: string, body: list<u8>, blobs: list<blob-ref> }
variant http-body { inline(list<u8>), blob(blob-ref) }
record header { name: string, value: string }
record incoming { sender: option<actor-ref>, msg: message }
record http-request {
  method: string, path: string, query: string,
  params: list<tuple<string, string>>, headers: list<header>, body: http-body,
}
record http-response { status: u16, headers: list<header>, body: http-body }
record timer-fired { id: u64, msg: message }
variant input { http(http-request), message(incoming), timer(timer-fired), migrate(u32) }
variant output { none, reply(message), http(http-response) }
variant handler-error { rejected(string), failed(string) }
record route { method: string, pattern: string }
record manifest { kind: string, schema-version: u32, routes: list<route>, capabilities: list<string> }
```

- An `actor-ref` is `kind/key`, for example `billing/acme`; an invalid one
  traps where it is used.
- A `blob-ref` is a blob's hash and size, not a permission. `message.blobs`
  carries references the receiver may read; an empty list is a message with
  no blobs. An `http-body` is `inline` bytes or a `blob` reference (see
  [who gets blobs](#blobs)). A blob in a turn that has no blob host traps
  with `NOT_IMPLEMENTED`.

## state

```wit
interface state {
  get: func(key: string) -> option<list<u8>>;
  set: func(key: string, value: list<u8>);
  set-for: func(subject: option<string>, key: string, value: list<u8>);
  delete: func(key: string);
  keys: func(prefix: string) -> list<string>;
}
```

The actor's key-value state. Reads see the state at the start of the turn
plus the turn's own writes; no other turn changes the actor's state in the
meantime, because an actor runs one turn at a time.

- `get` returns the value, or none.
- `set` buffers a write, tagged with the current default subject (see
  [`privacy`](#privacy)). A value over the kind's state value limit (1 MiB by
  default) traps.
- `set-for` buffers a write tagged with an explicit subject, whatever the
  default is; none means no subject. The subject must be one `set-subject`
  accepts, or the call traps and the write is not stored.
- `delete` buffers a deletion.
- `keys` returns the keys that start with `prefix` in ascending order,
  including the turn's own writes and without its deletions. It returns at
  most 100,000 keys of 16 MiB together; a prefix that matches more traps
  and fails the turn with `TURN_TOO_LARGE`, and does not return part of the
  set. The committed keys are counted before the turn's deletions, and the
  result again with its writes. List a narrower prefix, or keep a large set
  in `sql`.

## sql

```wit
interface sql {
  variant sql-value { null, integer(s64), real(f64), text(string), blob(list<u8>) }
  record rows { columns: list<string>, values: list<list<sql-value>> }
  variant sql-error { syntax(string), constraint(string), denied(string), too-large }
  query: func(statement: string, params: list<sql-value>) -> result<rows, sql-error>;
  execute: func(statement: string, params: list<sql-value>) -> result<u64, sql-error>;
}
```

Each actor has its own SQLite database, owned by the host
([ADR 0005](../adr/0005-sql-state.md)). `query` returns the result rows;
`execute` returns the number of changed rows. Parameters bind to `?`
placeholders in order.

- **Result names.** All four SDKs use the first column with an exact,
  case-sensitive name, even if its value is `NULL`. For `SELECT 1 AS id,
  2 AS id`, reading `id` gives `1`. Go also writes just `{"id":1}` as
  JSON. Give the columns distinct aliases to read both by name, or use
  their positions: Rust `Row::get_index(1)`, Go `row.Values[1]`, or
  `rows.raw[0][1]` in TypeScript and Python for the second value of the
  first row. The raw values keep their WIT types.
- **Recorded as changesets.** A turn's statements run in a savepoint and
  are captured as changesets in the turn record, so production, recovery
  and a rebuild from the log build the same database. A failed turn changes
  nothing.
- **Schema.** DDL is allowed only in a `migrate` turn, before its first DML
  statement; elsewhere it is `denied`. Tables without a `PRIMARY KEY` are
  allowed, and so are indexes, views and triggers that are not TEMP. A
  trigger runs on ordinary turns, and its effects are captured in the
  turn's changeset with the statement's own. Secret scrubbing and erasure
  run with guest triggers off, so a trigger cannot copy a secret or an
  erased row. DDL is recorded and replayed as written, so it cannot be
  scrubbed: a `migrate` turn whose DDL holds the value of a secret it used
  or revealed fails (`TURN_FAILED`) and changes nothing.
- **Primary keys.** A statement that leaves a NULL in a primary-key column,
  itself or through a trigger or a foreign-key action, fails with
  `constraint` (`NOT NULL constraint failed: <table>.<column> ...`) and
  changes nothing. SQLite allows that NULL unless the key is an `INTEGER
  PRIMARY KEY` or the table is `WITHOUT ROWID`, but the changeset cannot
  record such a row, so it would be lost when the turn ends
  ([ADR 0213](../adr/0213-a-null-primary-key-fails-the-statement.md)).
- **Subjects.** A row's subject is its `_subject` column, in any ASCII case
  of that name; rows of tables without one take the turn's default subject.
  The SQL function
  `kronik_subject()` returns the current default subject, for example
  `_subject TEXT DEFAULT (kronik_subject())`. `UPDATE ... SET _subject` is
  denied, and a turn that moves a row to another subject fails. Secret
  scrubbing does not rewrite `_subject`.
- **Denied** with `denied(reason)`: `load_extension()`, `ATTACH` and
  `DETACH`, `VACUUM`, `ANALYZE`, a standalone `REINDEX`, transaction control
  (`BEGIN`, `COMMIT`, `ROLLBACK`, `SAVEPOINT`, `RELEASE`), TEMP objects
  (a TEMP table, view, trigger or index; see **Schema** for the others),
  virtual tables, `CREATE TABLE ... AS`,
  `changes()` and `total_changes()`, the `dbstat` table, tables, views,
  indexes and triggers whose names start with `_kronik` in any ASCII case,
  an index or trigger on such a table, and every pragma except a read-only allowlist (`table_info`,
  `table_xinfo`, `table_list`, `index_list`, `index_info`, `index_xinfo`,
  `foreign_key_list`, `foreign_key_check`, `collation_list`,
  `function_list`, `pragma_list` and `compile_options`, plus reading
  `user_version`, `schema_version`, `application_id` and `encoding`).
  A table already stored under another spelling of that prefix is still
  scrubbed, erased and included in the state hash.
- **Deterministic.** `'now'` in every date and time function and
  `CURRENT_TIMESTAMP` give the turn's logical time; `localtime` is UTC;
  `random()` and `randomblob()` draw from the turn's seed;
  `last_insert_rowid()` starts over in every turn.
- **Limits.** A value over 1 MiB, or a database over the kind's SQL size
  limit (1 GiB per actor by default), gives `too-large`. SQL runs in the
  host, outside Wasm fuel: a turn's statements may run at most as many
  SQLite VM steps as the kind's fuel limit, after which the turn fails with
  `FUEL_EXHAUSTED`. Foreign keys are enforced.

## context

```wit
interface context {
  self-ref: func() -> actor-ref;
  causal-id: func() -> string;
  now-ms: func() -> u64;
  random-bytes: func(len: u32) -> list<u8>;
}
```

- `self-ref` returns the actor's own `kind/key`.
- `causal-id` returns 32 hex characters derived from the turn's causal key.
  It is the same in production and replay, so it is the id to use for
  correlation. The host's execution id is never visible to the guest.
- `now-ms` returns the turn's logical time in milliseconds since the Unix
  epoch. It is constant within the turn, never goes backwards, and is never
  lower than the time of the message or timer that started the turn
  ([ADR 0006](../adr/0006-logical-time.md)). Several turns may share a
  millisecond, so it is not an id.
- `random-bytes` returns bytes from a ChaCha20 stream seeded with the turn's
  recorded 32-byte seed. A request for more than 1 MiB traps.

## messaging

```wit
interface messaging {
  variant call-error { not-found, rejected(string), failed(string), reentrant, timeout }
  send: func(to: actor-ref, msg: message);
  call: func(to: actor-ref, msg: message, compensate: option<message>) -> result<option<message>, call-error>;
}
```

**`send`** buffers a message. It is delivered exactly once, and only if the
sending turn commits; the receiver handles it as `input::message` with this
actor as `sender`. Its body is tagged with the current default subject, and
the receiver's turn starts with that subject as its default. A body over the
kind's message limit (1 MiB by default) traps. A message to a kind without a
deployment gets a failed turn record with `ACTOR_NOT_FOUND` and becomes a
dead letter.

**`call`** (M2) happens now: the callee runs and commits a turn of its own,
and its `reply` comes back as `ok(some(message))`, or `ok(none)` for an
`output::none`. The result is recorded in the caller's turn as an effect
(`actor.call`) before the caller sees it. Errors:

- `not-found`: the callee's kind has no deployment.
- `rejected(reason)` and `failed(reason)`: the callee returned that
  `handler-error`; a trap or fuel exhaustion in the callee is `failed`.
  Failed call turns are not dead letters, because the caller got the error.
- `reentrant`: the callee is already waiting in a `call` on this causal
  chain, or is the caller itself.
- `timeout`: no answer within the kind's effect timeout (10 s by default).

`call` is not atomic with the caller's turn. If the caller fails afterwards,
the callee's turn stands. When the call carried `compensate`, that message
is delivered exactly once to the callee, as a message from the caller; a
compensation that fails becomes a dead letter. Until a compensation
succeeds, the callee's change is an orphaned change, listed by
`kronik history --orphans`. After a crash, a `call` whose callee already committed
gets the saved answer, and the callee does not run again. Use `send` for
changes and `call` for queries.

## timers

```wit
interface timers {
  schedule: func(delay-ms: u64, msg: message) -> u64;
  cancel: func(id: u64) -> bool;
}
```

Timers (M2) are internal and need no capability.

- `schedule` buffers a timer that is registered when the turn commits, due
  at the turn's `now-ms` plus `delay-ms`, and returns its id. The id derives
  from the turn's causal key, so it is the same in a re-run. When the timer
  falls due, it fires as a turn of this actor with `input::timer`, at a
  logical time no lower than the due time. A failed timer turn becomes a
  dead letter.
- `cancel` buffers the cancellation of a timer and returns whether it was
  pending: committed and not yet fired, or scheduled earlier in this turn
  and not cancelled since. It takes effect when the turn commits.

`kronik actors timers <kind/key>` lists an actor's pending timers.

## http-client

```wit
interface http-client {
  record secret-template { name: string, template: string }
  variant header-value { text(string), secret(secret-template) }
  record request-header { name: string, value: header-value }
  record request { method: string, url: string, headers: list<request-header>, body: http-body }
  record response { status: u16, headers: list<tuple<string, string>>, body: http-body }
  variant fetch-error { denied(string), network(string), timeout, too-large, outcome-unknown }
  fetch: func(req: request) -> result<response, fetch-error>;
}
```

`fetch` (M2) sends an HTTP request from the host
([M2 effects design](../design/m2-effects.md), §3):

- **HTTP and HTTPS.** For `http://` or `https://` (TLS with the system's
  root certificates), the kind needs `http:<host>` or a wildcard grant
  `http:*.<suffix>`. The most specific wildcard wins, and a wildcard never
  matches the bare suffix. An IPv6 literal may be granted with brackets
  (`http:[::1]`); the denial names the host without them (`http:::1`), the
  same string the grant stores. A port is not part of the capability.
- **Foreign actors.** `foreign://<name>/...` calls the actor declared with
  [`kronik foreign add`](cli.md#kronik-foreign-add). The calling kind needs
  the exact grant `foreign:<name>`; neither an `http:` grant nor a wildcard
  covers it. The effect is recorded as `foreign.http`, not `http.fetch`.
- **Missing grant.** The host records the denial and the guest gets
  `denied("CAPABILITY_NOT_GRANTED: http:<host>")` or
  `denied("CAPABILITY_NOT_GRANTED: foreign:<name>")`.
- **Foreign bodies.** Send `http-body::inline` within the kind's message
  size limit. On an authorized call, passing a blob the turn holds traps
  the turn with [`NOT_IMPLEMENTED`](../errors.md#not_implemented) before
  dispatch, in production and replay. Responses stay inline even above the
  blob threshold. A response over the effect response limit or the turn's
  remaining effect or record budget gives `too-large`, not a blob.
- **Secret headers.** A `secret(secret-template)` value names a secret and
  a template such as `Bearer {}`; the host puts the secret's current value
  in place of `{}` on the wire. It needs the capability `secret:<name>`. The
  value never enters guest memory or the log, which records the secret's
  name, version hash and header template. Replay uses the recorded secret
  version with each header's own template from the fork. Changing only
  that template makes an otherwise identical request an approximate match
  if the header is part of the HTTP fingerprint.
- **Idempotency key.** Every request carries `Idempotency-Key:
  hex(blake3(causal key + ordinal))`, the same when the turn runs again; a
  guest's own `Idempotency-Key` header is replaced.
- **Framing.** The host frames the request from its body. A guest's
  `Content-Length`, `Transfer-Encoding`, `Connection`, `Keep-Alive`, `TE`,
  `Trailer`, `Upgrade` and `Proxy-*` headers are not sent.
- **Host.** For `foreign://`, the bridge sets `Host` to the actor's name.
  For HTTP and HTTPS the default is the URL's host and port.
  A guest's `Host` header must name them (in any letter case, with or
  without the scheme's default port) and appear once, as text; otherwise
  the guest gets `denied("HTTP_HOST_REFUSED: <host>")` and nothing is sent,
  so a proxy at the granted host cannot route the request to another.
- **Rate.** A grant with a rate (`N/s`, `N/m` or `N/h`) makes the call wait
  for a free slot.
- **Errors.** `network(message)` when the connection fails or breaks,
  `timeout` after the kind's effect timeout (10 s by default), `too-large`
  for a response over the kind's effect response limit (10 MiB by default).
  An inline request body over the message limit traps.
- **Response.** Exact occurrences of the inserted secret values are
  replaced by `[secret:<name>]` before the guest sees the response.
- **Recording.** Before the turn's first external effect, `call` or secret
  use, the host fsyncs a `TurnBegin` (I14); each result is fsynced as an
  `EffectResult` before the guest sees it. A turn that runs again after a
  crash gets the recorded results; a request that differs from the
  recorded one traps with `REPLAY_DIVERGED`.
- **Uncertain outcomes.** If the daemon crashed after sending a request but
  before recording its result, the request is sent again with the same
  idempotency key when the target's delivery class is `replay-safe` or
  `idempotency-keyed`. For an `unsafe` target it is not sent again, and the
  guest gets `outcome-unknown` (I17); a turn that then fails fails with
  `EFFECT_OUTCOME_UNKNOWN`. The delivery class comes from the grant, and
  defaults to `replay-safe` for GET, HEAD and OPTIONS and `unsafe`
  otherwise.

### Calling a foreign actor

From the repository root, run `scripts/build-foreign-examples.sh --only foreign-echo`
and [add the image as `echo`](cli.md#kronik-foreign-add) on a test node
with gVisor. The `media` test guest makes a GET with an empty inline body.
Deploy warns about `http:*` in the guest's manifest, but this request needs
only `foreign:echo`:

```sh
kronik deploy tests/guests/media.wasm --reason demo
kronik limits set media --blob-threshold 1B --reason demo
kronik grant media foreign:echo --reason healthcheck
kronik send media/a fetch --text foreign://echo/healthz --reason healthcheck
```

The guest reports `status 200 inline 2`: the two bytes of `ok` stay inline
despite the one-byte threshold. With only `http:echo` granted, it reports
`denied(CAPABILITY_NOT_GRANTED: foreign:echo)`.

## crypto

```wit
interface crypto {
  variant crypto-error { denied(string), unsupported(string) }
  hmac-sha256: func(secret: string, data: list<u8>) -> result<list<u8>, crypto-error>;
  sign-ed25519: func(secret: string, data: list<u8>) -> result<list<u8>, crypto-error>;
}
```

Host-side cryptography (M2) with a secret named by `secret`; the value never
enters guest memory.

- `hmac-sha256` returns the 32-byte HMAC-SHA256 of `data` under the secret.
- `sign-ed25519` returns the 64-byte Ed25519 signature of `data`. The
  secret must be a 32-byte seed, raw or as 64 hex characters; anything else
  gives `unsupported(reason)`.
- Both need the capability `secret:<name>`, else
  `denied("CAPABILITY_NOT_GRANTED: secret:<name>")`; an unknown secret gives
  `denied("SECRET_NOT_FOUND: <name>")`. They use the secret's current
  version and are recorded as effects with the secret's name and version
  hash and a hash of `data`.

## secrets

```wit
interface secrets {
  reveal: func(name: string) -> result<string, string>;
}
```

`reveal` (M2) returns a secret's raw value, as an exception for code that
cannot use a header template or `crypto`. It needs its own capability,
`secret-reveal:<name>`; without it the error is
`CAPABILITY_NOT_GRANTED: secret-reveal:<name>`, and an unknown secret gives
`SECRET_NOT_FOUND: <name>`. The log records only the secret's name and
version hash. Exact occurrences of a value that the turn used or revealed
are replaced by `[secret:<name>]` before anything from the turn is written
(a SQL cell whose marker would contain one of those values is set to
`[~]`),
but code that has seen a value can always leak it (I8). In a fork, `reveal`
returns `[secret:<name>]` itself, never the value. `crypto` returns a
matching recording, or else follows the grant's in-forks mode: `recorded`
denies the call and `compute` signs on the host. The key never leaves the
host. See the [security model](../guides/security.md#secrets).

## log

```wit
interface log {
  enum level { trace, debug, info, warn, error }
  emit: func(lvl: level, message: string, fields: list<tuple<string, string>>);
}
```

`emit` produces a log event in the daemon's log, with the actor, the causal
id and the execution id added by the host and with secret values that the
turn used replaced by `[secret:<name>]`. Log events are not part of the
turn record. Writes to WASI stdout become `info` events and writes to
stderr `warn` events.

## privacy

```wit
interface privacy {
  set-subject: func(subject: option<string>);
  current-subject: func() -> option<string>;
}
```

A subject is the person that a value belongs to, such as `user:123`.

- `set-subject` sets the default subject for the values that the turn
  writes from then on: state values written with `set`, the bodies of
  messages and timers, and SQL rows of tables without a `_subject` column.
  It accepts only none, or 1 to 256 bytes of printable ASCII without spaces
  (`user:123`). Anything else traps, and the value is not stored.
  `state.set-for` uses the same rule.
- `current-subject` returns the current default subject. A turn starts with
  the subject of the message or timer that started it (for an operator
  message, the subject given in the API request), else none. From M8 the
  gateway can also take it from an HTTP header or a JWT claim
  (`privacy.subject_from`).

In v0.1 every value carries its subject tag in the log, but values are
stored in plaintext until privacy mode seals them under the subject's key
(M8).

## connections

```wit
interface connections {
  type connection-id = string;
  enum protocol { websocket, sse }
  record sse-event { event: string, id: string, data: string }
  variant frame { text(string), binary(list<u8>), event(sse-event) }
  record open-request { connection: connection-id, protocol: protocol, request: http-request, subprotocols: list<string> }
  record incoming-frame { connection: connection-id, seq: u64, frame: frame }
  enum close-initiator { client, actor, host }
  record close-info { initiator: close-initiator, code: u16, reason: string }
  record closed { connection: connection-id, info: close-info }
  record accept { subprotocol: option<string>, headers: list<header>, subject: option<string> }
  variant open-reply { accept(accept), refuse(http-response) }
  variant send-error { closed, outcome-unknown, denied(string) }
  send: func(conn: connection-id, frame: frame);
  broadcast: func(conns: list<connection-id>, frame: frame);
  close: func(conn: connection-id, code: u16, reason: string);
  send-now: func(conn: connection-id, frame: frame) -> result<_, send-error>;
}
```

Long-lived connections (M24,
[the design](../design/m24-connections.md)): the gateway holds every
WebSocket and server-sent-events (SSE) connection, and the actor that
accepted it, its **owner**, sends on it and closes it
([ADR 0114](../adr/0114-only-the-accepting-actor-sends.md)). The open,
every incoming frame and the close are inputs of the owner, delivered to
[`connection-handler`](#connection-handler).

- **Connection ids** are `c-` and 32 lowercase hex characters, assigned
  when the connection opens, recorded and the same in replay. An id is
  data, not a capability: storing it or sending it in a message grants
  nothing.
- **Frames.** On a WebSocket, `text` and `event` (its data) are text frames
  and `binary` is a binary frame. On SSE, `event` is an event, `text` is an
  event with only data, and `binary` traps. An event's `event` and `id`
  must not contain CR, LF or NUL; they are recorded in plain text, so keep
  personal data out of them.
- **Ownership.** A turn may use the connection its `open` input names and
  the live connections its actor accepted earlier. Any other id, one that
  closed, one that was never accepted or one that another actor holds, is
  recorded as dropped: its frames are never delivered, `close` does nothing
  and `send-now` answers `closed`. A turn decides from its own actor's
  connections only, so it replays the same (ADR 0114, amended 2026-11-14).
  A malformed id traps. Ids are 128 random bits, so
  they cannot be guessed.
- **`send`, `broadcast` and `close` are buffered**, like `messaging.send`:
  they are recorded in the turn record in call order and handed to the
  connections after the turn commits, before its response or reply goes
  out. A failed turn sends nothing. `broadcast` records one frame for many
  connections; duplicate ids are ignored. `close` closes the connection
  after the frames before it, with `code` (1000, 1001, 1003, 1007, 1008,
  1009, 1011, or 3000 to 4999) and `reason` (at most 123 bytes); an SSE
  stream just ends. Frames after a close are never written.
- **`send-now`** sends during the turn, as an effect with the delivery class
  `unsafe` that needs a grant of `connection:send-now` (else
  `denied("CAPABILITY_NOT_GRANTED: connection:send-now")`). Its `TurnBegin`
  is fsynced first (I14) and its result before the guest sees it. `ok`
  means the frame was handed to the connection in order, not that the
  client received it; `closed` means it was not sent: the connection is
  closed or closing, or the client did not read for the kind's effect
  timeout, which also closes the connection as a slow consumer. After a crash, a
  re-run never sends it again: the guest gets `outcome-unknown`, and a turn
  that then fails fails with `EFFECT_OUTCOME_UNKNOWN` (I17). On the
  connection that the current turn opens it traps and fails that turn,
  instead of answering `closed`: the connection opens only when the turn
  commits, so use `send` there. Use `send-now` for
  intermediate results, such as the tokens of a streamed answer, and `send`
  for final notices, such as "payment complete": a stream can reach the
  client before its turn fails.
- **Order.** A connection's frames go out in one order: within a turn its
  `send-now` frames first, then its buffered ones; and a turn's frames
  before the next turn's.
- **Delivery.** An acknowledged turn means that its frames are recorded and
  were handed to their connections, or dropped because a connection was
  closed; not that a client received them. Frames to a closed connection
  are recorded and dropped, and history shows each frame as written,
  dropped, queued or unknown. Apps that need confirmation number their
  messages.
- **Limits** per turn: 10,000 `send`, `broadcast` and `close` calls, 100,000
  frame targets, 16 MiB of buffered frame payload; one frame's payload is
  at most the kind's message limit (1 MiB by default). Those byte counts
  include the subject copied onto the frame or the close reason. Breaking
  one traps.
- **Subjects.** Frame data and close reasons are tagged with the turn's
  default subject at the call, like message bodies.

## connection-handler

```wit
interface connection-handler {
  use types.{handler-error};
  use connections.{open-request, open-reply, incoming-frame, closed};
  open: func(request: open-request) -> result<open-reply, handler-error>;
  frame: func(event: incoming-frame) -> result<_, handler-error>;
  close: func(event: closed) -> result<_, handler-error>;
}
```

The export of the world `actor-connections`. Each call is one turn of the
connection's owner, the actor that the `WEBSOCKET` or `SSE` route names. A
component without the export runs exactly as before, but a kind with a
connection route needs it.

- **`open`**: a client asks to open a connection. `accept` may select one of
  the offered subprotocols (WebSocket only), add response headers, and set
  the subject of the connection's later inputs (none: the request's).
  `refuse` answers with an HTTP response; refusing an SSE request with 204
  tells the browser's EventSource to stop reconnecting. The client gets
  `101 Switching Protocols` or the `200` event stream only after the open
  turn's record is durable; frames that `open` sends follow it. A failed
  open answers 500 `TURN_FAILED`, as for HTTP, and is not a dead letter.
- **`frame`**: one incoming WebSocket message, with its incoming `seq` (0, 1,
  2, ... in the order the client sent them). SSE has no incoming frames.
- **`close`**: the connection ended, by the client, the actor (a committed
  `connections.close`) or the host. Every accepted connection gets exactly
  one, after its frames, also after a crash. The host's reasons are
  `restart` (code 1012, after any restart), `ping-timeout`, `too-large`,
  `slow-consumer`, `protocol`, `operator`, `rebase`, `abandoned` and
  `unavailable`.
- A failed `frame` or `close` turn is a dead letter, and `kronik
  dead-letters resend` runs it again.

## blobs

```wit
interface blobs {
  use types.{blob-ref};
  variant blob-error { not-held, quota-exceeded, erased, invalid(string) }
  get: func(blob: blob-ref, offset: u64, len: u32) -> result<list<u8>, blob-error>;
  put: func(bytes: list<u8>) -> result<blob-ref, blob-error>;
  retain: func(blob: blob-ref) -> result<_, blob-error>;
  release: func(blob: blob-ref) -> result<_, blob-error>;
  resource writer {
    constructor();
    write: func(chunk: list<u8>) -> result<_, blob-error>;
    finish: func() -> result<blob-ref, blob-error>;
  }
}
```

Blobs hold large HTTP bodies and apps' own large objects outside the log
([M25](../design/m25-streaming-bodies.md), [M26](../design/m26-blobs.md)).
A `blob-ref` is the blob's identity and size, not a permission: every call
checks the references the turn may use
([ADR 0119](../adr/0119-blob-reference-graph.md)), and any other reference,
whatever its hash, is `not-held` (`BLOB_NOT_HELD`).

`kronik serve` always starts a blob store, so these functions work on a
normal turn. A turn with no blob host traps with `NOT_IMPLEMENTED`.

- **Who gets blobs.** A component that imports `blobs` reads blob bodies:
  a gateway request body or an HTTP or HTTPS response above the kind's
  blob threshold (1 MiB by default) reaches it as `http-body::blob`.
  [Foreign calls](#http-client) use inline bodies in both directions.
  A component without `blobs` keeps getting inline bodies and their limits.
- **`get`** returns up to `len` bytes (at most 1 MiB) from `offset`, fewer
  only at the end of the blob and none at or past it. Its result depends only
  on the blob and the arguments; the host reads only the 64 KiB frames the
  range touches, and charges the turn's blob budget (64 bytes per unit of the
  fuel limit) for each of them whole, so many tiny reads cost what they
  make the host read.
- **`writer`** writes a blob of any size in chunks of at most 1 MiB, with the
  turn's default subject at construction. `finish` returns a reference the
  turn may use: retain it, send it, or return it as a body. A writer that is
  dropped, or still open when the turn ends, is discarded. A turn holds at
  most 64 writers open at once: constructing another traps (finished and
  dropped writers do not count). Every blob a `finish` or `put` makes costs
  the turn's blob budget one 64 KiB frame on top of its bytes, as the host
  writes its header and syncs it even when it is empty or already stored.
- **Quota.** The bytes one turn stores in blobs, with `put` or a writer, may
  not pass the kind's `blob_bytes_per_actor`; a call that would is
  `quota-exceeded` and stores nothing. A refused `finish` stores no blob,
  and its writer's chunks stop counting. They count as stored: once the turn
  has used a secret, its value is stored, and counted, as its
  `[secret:<name>]` placeholder, and a writer refused then takes no more
  data.
- **`put`, `retain` and `release`** (M26) store and hold blobs: `put` and
  `retain` make the actor hold the blob once the turn commits, and `release`
  ends the actor's own hold at commit. Holds are recorded in the turn record
  and change only when the turn commits.
- **Subjects.** A blob with a subject is named with a hash keyed by the
  subject's key, and sealed with it in privacy mode
  ([ADR 0118](../adr/0118-sealed-blob-identity.md)); erasing the subject
  makes it `erased`.

## Determinism

Every source of non-determinism reaches the guest through the host, and the
host either records it or derives it from what it recorded (I1, I2):

- **Time** is the turn's logical time: `context.now-ms`, WASI's wall clock
  and monotonic clock, and SQL's `'now'`. It does not move during a turn,
  and a WASI sleep returns at once. The actor guide says what that means in
  each language, and how to wait with a timer
  ([Time inside a turn](https://github.com/G-man3207/Kronik/wiki/Writing-actors#time-inside-a-turn)).
- **Randomness** comes from the turn's recorded 32-byte seed, in separate
  ChaCha20 streams for `context.random-bytes`, `wasi:random/random`,
  `wasi:random/insecure`, `wasi:random/insecure-seed` and SQL's `random()`,
  so a language runtime that draws randomness at startup does not shift the
  bytes the actor gets.
- **The outside world** answers through recorded effects (M2); a turn that
  runs again gets the recorded answers.
- **The engine.** Wasmtime is pinned at an exact version and configured
  with NaN canonicalization, deterministic relaxed SIMD, no threads, and
  fuel instead of wall-clock interruption
  ([ADR 0001](../adr/0001-wasmtime-determinism.md)). The engine version,
  Kronik's plus Wasmtime's, is recorded with every turn.
- **No memory between turns.** Every turn starts from a fresh instance, so
  globals and caches in guest memory start over.

## Limits

| Limit | Default | When exceeded |
| --- | --- | --- |
| Fuel per turn | 50,000,000 | The turn fails with `FUEL_EXHAUSTED` |
| Memory per instance (all linear memories together) | 64 MiB, at most 1 GiB | `memory.grow` returns -1; a trap that follows fails the turn with `TURN_FAILED` |
| Host buffers per turn (guest logs and stdout/stderr, state writes, messages, timers), 128 bytes of bookkeeping per entry, plus the subject copied onto each message, timer, response header and open accept header | the memory limit, 64 MiB by default, at most 1 GiB | Traps; the turn fails with `TURN_TOO_LARGE` and commits none of its writes, messages or timers (ADR 0149) |
| HTTP response headers | 64 headers, 16 KiB together | The turn fails with `TURN_FAILED` |
| Message body | 1 MiB | Traps in a turn; `PAYLOAD_TOO_LARGE` at the API |
| Gateway request body | 1 MiB, or the kind's upload size (64 MiB) when its code imports `blobs` | `PAYLOAD_TOO_LARGE` |
| State value | 1 MiB | Traps |
| Keys one `state.keys` returns | 100,000 keys, 16 MiB together; not a setting | Traps; the turn fails with `TURN_TOO_LARGE` |
| `random-bytes` request | 1 MiB | Traps |
| SQL value | 1 MiB | `too-large` |
| SQL database per actor | 1 GiB | `too-large`, and the turn changes nothing |
| SQL work per turn | the fuel limit, in SQLite VM steps | The turn fails with `FUEL_EXHAUSTED` |
| Effect timeout (M2) | 10 s | `timeout` |
| Effect response (M2) | 10 MiB | `too-large` |
| Everything one turn records: its input, effects and their results, state writes, messages, timers, SQL changes and output | 128 MiB, one log record; not a setting | A new effect that no longer fits does not happen and the turn fails with `TURN_TOO_LARGE`; a response larger than what is left is `too-large`; a turn whose writes, messages, SQL changes or output do not fit fails with `TURN_TOO_LARGE` |
| Table elements | 100,000 per table; not a setting | `table.grow` returns -1; a component that declares a larger table is refused at deploy |
| Blob bytes a turn reads and writes (M25), reads counted in whole 64 KiB frames, and each blob it finishes as one more frame; a refusal does not count | 64 per unit of the fuel limit | The turn fails with `FUEL_EXHAUSTED` |
| Blob writers open at once in one turn (M25) | 64 | Constructing another traps |

Fuel, memory (which also sets the host-buffer budget), message and state
value size, SQL size per actor, effect timeout and effect response size can
be set per kind from M2
(`kronik limits set`); a turn uses the limits of its configuration epoch.
Fuel is charged for bulk memory instructions in proportion to their length,
so with the defaults a turn runs out of fuel before it can touch all of its
memory. A kind that does not import `blobs` gets inline request bodies, and
the gateway accepts those up to 1 MiB. A kind that imports `blobs` may
accept a body up to its upload size (64 MiB by default, `kronik limits set
<kind> --upload-size`); above that it answers 413 `PAYLOAD_TOO_LARGE`. It
answers 504 `GATEWAY_TIMEOUT` after `[gateway] timeout` (30 s by default),
while the turn still completes.

## WASI and the import allowlist

Toolchains import parts of WASI even for code that never uses them. Deploy
reads the component's imports before compiling it and accepts only these:

| Package | Interfaces | Version | Host implementation |
| --- | --- | --- | --- |
| `kronik:actor` | `types`, `state`, `sql`, `context`, `messaging`, `timers`, `http-client`, `crypto`, `secrets`, `log`, `privacy`, `connections`, `blobs` | `0.1.x` | Kronik |
| `wasi:io` | `error`, `poll`, `streams` | `0.2.x` | Wasmtime's; `poll`, `pollable.block` and the blocking stream calls first run the turn's outgoing `wasi:http` requests, and a wait that could never end traps |
| `wasi:clocks` | `wall-clock`, `monotonic-clock` | `0.2.x` | Logical time, 1 ms resolution; sleeps return at once |
| `wasi:random` | `random`, `insecure`, `insecure-seed` | `0.2.x` | ChaCha20 from the turn's seed |
| `wasi:cli` | `environment`, `exit`, `stdin`, `stdout`, `stderr`, `terminal-input`, `terminal-output`, `terminal-stdin`, `terminal-stdout`, `terminal-stderr` | `0.2.x` | Empty environment, no arguments, empty stdin; stdout and stderr become log events; `exit` traps |
| `wasi:http` | `types`, `outgoing-handler` | `0.2.x` | Each request is an [`http.fetch` effect](#standard-fetch-wasihttp) (M22) |

Everything else is rejected, including `wasi:filesystem`, `wasi:sockets`,
`wasi:http/incoming-handler`, `wasi:clocks/timezone`, WASI 0.3, other
packages, unversioned names and bare function imports. Deploy then fails with
[`IMPORT_NOT_ALLOWED`](../errors.md#import_not_allowed), and the message
lists the offending imports in this form:

```text
IMPORT_NOT_ALLOWED: the component imports <import>, <import>, ...
```

Only the outer component's imports count; imports between its nested
modules are satisfied inside it. The engine links only the allowed
interfaces, so a component that got past the check still could not
instantiate. A Rust component built for `wasm32-wasip2` stays inside the
allowlist ([ADR 0001](../adr/0001-wasmtime-determinism.md), §9), and so does
a TypeScript component built with jco and ComponentizeJS without the
`fetch-event` and `stdio` features
([ADR 0002](../adr/0002-typescript-components.md), M4). Its standard `fetch`
imports `wasi:http/types` and `wasi:http/outgoing-handler`, which are allowed
since M22: each request is an `http.fetch` effect
([ADR 0070](../adr/0070-wasi-http-outgoing-handler.md)).

## Standard fetch (wasi:http)

Since M22 a component may send HTTP requests through
`wasi:http/outgoing-handler`, which is what a TypeScript `fetch` does
([ADR 0070](../adr/0070-wasi-http-outgoing-handler.md)). Each request is an
`http.fetch` effect, as with [`http-client`](#http-client): the same
capability (`http:<host>`), delivery class, rate limit, recording, replay,
fork matching and simulators. For `foreign://` use `http-client` instead.

- A request runs when the guest waits (`wasi:io/poll`, `pollable.block` or a
  blocking stream call) and its body is complete. Requests run one at a
  time, in the order they were started among those whose bodies are
  complete; each takes the turn's next operation ordinal when it runs.
- A header value with one `{{secret:NAME}}` is a secret header: the host
  inserts the secret, with the rest of the value as its template (`Bearer
  {{secret:api-key}}` is the template `Bearer {}`). It needs `secret:NAME`;
  the guest never holds the value, and responses are scrubbed of it. A
  cleartext `http` URL beyond loopback is refused (`SECRET_CLEARTEXT_REFUSED`).
  Two
  placeholders in one value, or a literal `{}` beside one, are not sent.
- The request body counts against `message_bytes`, like `http-client`'s;
  responses are read whole within the effect limits. Trailers are not
  supported, and `request-options` timeouts are ignored (the effect timeout
  applies). A turn may have 32 requests that it has not waited for.
- For a component that imports `kronik:actor/blobs` (M25), on a node with
  a blob store, bodies above the kind's blob threshold
  (`blob_threshold_bytes`, 1 MiB by default) are blobs. A request body that
  passes it is stored as a blob of the turn's subject while the guest writes
  it and sent from the store; bytes the store accepts count against the
  bytes a turn may write into blobs (`blob_bytes_per_actor`), past which the
  request is not sent and the guest gets `HTTP-request-body-size`. A
  refusal does not count, and a body whose request is not sent stops
  counting. A response above it, up to
  `effect_response_bytes`, is a blob that the guest reads through the
  body's stream: the host reads it one 64 KiB frame at a time, only when the
  guest waits after the stream ran out, so what a read returns never
  depends on timing. A secret value the turn revealed and wrote into a body
  above the threshold is stored, and sent, as its placeholder, and the
  turn's log gets a warning: send secrets in `{{secret:NAME}}` headers.
- Errors arrive as `wasi:http` error codes: denied (a missing capability
  or secret) is `HTTP-request-denied`, a timeout
  `HTTP-response-timeout`, an answer over the limit
  `HTTP-response-body-size` with that limit (`some(limit)`), a network
  error or an unknown outcome
  `internal-error` with the reason (`outcome-unknown`). In TypeScript every
  one of them is a `TypeError` from `fetch`; use `ctx.http.fetch` when the
  kind of error matters.
- A request whose future the guest drops before it waits is never sent,
  and so is one still unwaited when the turn ends; the turn's log then has
  a warning (`wasi:http: N request(s) the turn never waited for were not
  sent`). A clock pollable is ready at once (time does not move during a
  turn), so a timeout raced against a request, such as `AbortSignal.timeout`
  in TypeScript, does not bound it; the effect timeout does. A
  wait that could never end, such as one for the response to a request
  whose body was never finished, fails the turn at once.

## Not in v0.1

- `wasi:filesystem`, `wasi:sockets` and `wasi:http/incoming-handler`: no
  files or sockets, and no inbound HTTP but the gateway's. Outgoing HTTP is
  `http-client` or, since M22, `wasi:http/outgoing-handler` (both the
  `http.fetch` effect). WASI 0.3 waits for Wasmtime to support it stably
  ([ADR 0070](../adr/0070-wasi-http-outgoing-handler.md) §5).
- Threads and shared memory.

## The complete WIT

```wit
{{#include ../../wit/kronik-actor.wit}}
```
