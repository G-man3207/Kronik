# 0070. Standard `fetch` through `wasi:http/outgoing-handler` as an `http.fetch` effect

- **Status:** Accepted. §1 to §4 are implemented and tested since v0.4.0; the
  gate of §5 has not opened (amendment 2026-12-04)
- **Date:** 2026-10-27, amended 2026-11-07 (the gate of §5), 2026-11-26
  (the gate is checked by hand), 2026-12-03 (a turn under `kronik-sim`, and
  `pollable.ready`), 2026-12-04 (what is implemented), 2026-12-08 (a
  blocking body write) and 2026-12-12 (a request body above the blob
  threshold)

## Current decision

- `kronik-runtime` uses `wasmtime-wasi-http = { version = "=50.0.5",
  default-features = false, features = ["p2"] }`, never
  `default-send-request`, `p3` or `component-model-async`, and keeps no
  network code (§1; amendment 2026-11-07).
- Host-side `wasi:http` progress happens only while the guest is blocked in a
  `wasi:io` wait: each wait first runs drive, which goes through the queued
  requests in `handle` order and runs the effect of each one whose body is
  finished via `EffectGate::fetch`, one at a time, with the operation ordinal
  taken when the effect runs, not in `handle`, so every wait returns a ready
  set that depends only on guest actions and recorded results (§2).
- A blocking wait that finds nothing ready and nothing left to drive traps
  the turn at once with `TURN_FAILED` instead of hanging until the effect
  timeout. A blocking body write that filled the outgoing channel is not
  that wait: drive takes the frames it just queued and the write continues,
  and the turn traps only when a drive leaves the stream unwritable. A turn
  may have 32 requests it has not waited for, the 33rd `handle` returning
  `connection-limit-reached` (§2; amendment 2026-12-08).
- `pollable.ready` asks once, with a no-op waker: it drives nothing, and only
  the effect a turn waits for holds the turn's waker. So a turn needs no tokio
  runtime of its caller's and is deterministic under `kronik-sim`
  (amendment 2026-12-03).
- A request through `wasi:http/outgoing-handler` is an `http.fetch` effect,
  with no second kind and no second HTTP stack: capability `http:<host>` and
  the same `FetchRequest` → `HttpEffectRequest`, fingerprint, `EffectRecord`,
  delivery class (default by method), idempotency key, rate limit and
  `kronik-sim` simulators (§3).
- A request body is collected in memory up to the kind's `message_bytes`
  (1 MiB by default), and one over it gets
  `HTTP-request-body-size(some(limit))` without an effect. For a component
  that imports `kronik:actor/blobs`, on a node with a blob store, a body
  that passes the kind's blob threshold is spooled into a blob instead, and
  `message_bytes` does not apply to it: its bytes count against the bytes a
  turn may write into blobs (`blob_bytes_per_actor`), past which the guest
  gets `HTTP-request-body-size(some(quota))` without an effect (ADR 0121 §6;
  amendment 2026-12-12). `request-options` timeouts are ignored and the
  effect timeout applies; and request trailers are refused with
  `HTTP-request-denied` (§3).
- A header value containing exactly one `{{secret:NAME}}` becomes a
  `FetchHeader::Secret`, to which the existing gate applies unchanged (the
  `secret:NAME` capability, the value lookup, a `SecretRef` in the record,
  the value only in wire headers, and response headers, body and network
  errors scrubbed of every secret known to the turn); the guest only ever
  holds the placeholder; and two placeholders in one value, or a literal `{}`
  beside one, are rejected as `HTTP-request-denied` (§3).
- Errors map from `FetchOutcome` to `wasi:http/types.error-code` with no new
  error codes (`Denied` → `HTTP-request-denied`, `Timeout` →
  `HTTP-response-timeout`, `TooLarge` →
  `HTTP-response-body-size(some(limit))`, `Network(msg)` →
  `internal-error(some(msg))`, and `OutcomeUnknown` →
  `internal-error(some("outcome-unknown"))`, which fails the turn with
  `EFFECT_OUTCOME_UNKNOWN`), and because StarlingMonkey turns every error code
  into the same `TypeError: NetworkError when attempting to fetch resource`, a
  TypeScript actor that must tell a denial from a network error uses
  `ctx.http.fetch` (§3).
- The allowlist allows `wasi:http/types` and `wasi:http/outgoing-handler` at
  `0.2.x`, which every TypeScript component imports whether or not it calls
  `fetch`, and keeps denied `wasi:http/incoming-handler`, `wasi:sockets`,
  `wasi:filesystem` and every `0.3.x` package (§4; amendment 2026-11-07).
- M22's third criterion, "Components for WASI 0.3 pass the determinism test
  and identity replay", is deferred until the three-part gate of §5 opens,
  with (a) and (b) read on the newest Wasmtime `release-N.0.0` branch whose
  final tag `vN.0.0` exists: (a) the leading `//!` block of neither `p3`
  module calls it experimental, unstable or incomplete, not compliant with
  semver or not ready for production, or says that fixes limited to wasip3
  get no patch releases; (b) `docs/stability-tiers.md` has a `Tier 1` or
  `Tier 2` row for `component-model-async` and one for WASIp3, which is the
  2026-11-07 amendment's reading of §5 and the maintainers can overrule; and
  (c) a componentize-js release targets `wasi:http@0.3`, met when
  `wasi:http/client@0.3.x` replaces `wasi:http/outgoing-handler@0.2.x` in the
  imports of a module that calls `fetch` (§5; amendment 2026-11-07).
- The gate is checked by hand with the three *Check* bullets of the
  2026-11-07 amendment at each Wasmtime major upgrade, when Wasmtime 51.0.0
  is released, when the p3 banner or the tiers document changes, or when the
  maintainers settle the reading of part (b); when it opens, that is recorded
  in a further amendment here, the async-handler ABI is decided in its own
  ADR, and then §5 is followed (amendment 2026-11-07; amendment 2026-11-26).

## Context

M22 (brief "M22 WASI 0.3 och wasi:http") wants standard `fetch` in guest code
recorded and matched like other effects, secrets in `wasi:http` headers as
`{{secret:NAME}}` inserted by the host, and WASI 0.3 components "when Wasmtime
supports them stably". Today `wasi:http` is denied (`IMPORT_NOT_ALLOWED`,
`crates/kronik-runtime/src/allowlist.rs`), TypeScript builds use `--disable http
fetch-event stdio` (`crates/kronik/src/project/build.rs:32`, ADR 0002 §3), and
the TS SDK's `ctx.http.fetch` calls `kronik:actor/http-client.fetch`
(`sdk/ts/src/ctx.ts:8,139`). That path ends in `EffectGate::fetch`
(`crates/kronik-runtime/src/host.rs:155`), which the scheduler implements with
capability checks, secret rendering, recording, replay, limits, delivery
classes and scrubbing (`crates/kronik-sched/src/effects.rs:236-512`).

Findings (registry sources under `~/.cargo/registry/src/index.crates.io-*/`):

**1. `wasmtime-wasi-http` 50.0.0 exists and implements `wasi:http@0.2.12`**
(`wit/deps/http.wit:1`; `src/p2/mod.rs:9-13` lists `outgoing-handler`, `types`,
`incoming-handler`).

- Hook: `WasiHttpHooks::send_request(&mut self, http::Request<WasiBody>,
  Option<RequestOptions>, fut) -> Box<dyn Future<Output = Result<(Response<WasiBody>,
  io)>> + Send>` (`src/ctx.rs:251-322`); without `default-send-request` it has
  no default, so no request can bypass Kronik. Also `forbidden_header_filter`,
  `is_supported_scheme`, `set_host_header`, `default_scheme` and the p2 body
  buffer sizes (`src/ctx.rs:215-337`), reached through `WasiHttpCtxView.hooks`.
- `outgoing-handler.handle` is sync: it builds the request, calls
  `send_request` and spawns the future with `wasmtime_wasi::runtime::spawn`
  (tokio, else a global runtime; `wasmtime-wasi-50.0.0/src/runtime.rs`)
  (`src/p2/http_impl.rs:20-119`).
- Features: `default = [default-send-request, p2, p3]`; only
  `default-send-request` pulls `rustls`+`ring`, `tokio-rustls`, `webpki-roots`;
  `hyper` (`full`) and `tokio` are unconditional. `cargo tree --offline` on a
  scratch crate with `default-features = false, features = ["p2"]` adds one
  crate to Kronik's `Cargo.lock`, `wasmtime-wasi-http` itself (`hyper`, `h2`,
  `tokio`, `rustix` are already there); no C dependency. MSRV 1.97 ≤ 1.99.1.
- Bodies: the outgoing body is an `mpsc` channel with `buffer_chunks + 1`
  slots; `check-write` returns 0 when the channel is full, so its answer
  depends on how fast the host drains (`src/p2/body.rs:417,588-603`). The
  incoming body stream reads frames with a no-op waker; a fully buffered
  `Full<Bytes>` body is readable at once (`src/p2/body.rs:173-219`).
  `future-incoming-response.get` returns `none` until a pollable on it has
  observed readiness (`src/p2/types.rs:229-259`, `types_impl.rs:609-614`).
- Non-determinism: `wasi:io/poll.poll` returns every pollable that is ready
  *at that moment* (`wasmtime-wasi-io-50.0.0/src/impls.rs:15-67`), and
  StarlingMonkey runs the ready task with the lowest index (below). Two
  in-flight fetches can therefore resolve in different orders live and in
  replay. `request-options` timeouts are only used by `default_send_request`.
  Kronik's clock pollables are already always ready (`host.rs:880-900`).

**2. WASI 0.3 is not stable in Wasmtime 50.** WASI 0.3.0 was ratified on
2026-06-11 ([WASI v0.3.0](https://github.com/WebAssembly/WASI/releases/tag/v0.3.0)),
and [wasi.dev/releases](https://wasi.dev/releases) says Wasmtime 46+ runs 0.3
components by default. The component-model `async` ABI is on by default when
the `component-model-async` Cargo feature is compiled in
(`wasmtime-50.0.0/src/config.rs:2629-2635`) and is listed with all boxes ticked
except the C API in [stability-wasm-proposals.md@release-50.0.0](https://github.com/bytecodealliance/wasmtime/blob/release-50.0.0/docs/stability-wasm-proposals.md).
But: the host side is explicitly unstable. `wasmtime_wasi::p3` and
`wasmtime_wasi_http::p3` (which implements `wasi:http@0.3.0`) say "Experimental,
unstable and incomplete … not compliant with semver … not ready for production
use … Bug and security fixes limited to wasip3 will not be given patch
releases" (`wasmtime-wasi-50.0.0/src/p3/mod.rs:1-9`,
`wasmtime-wasi-http-50.0.0/src/p3/mod.rs:1-9`); `Config::wasm_component_model_async`
still says "very incomplete" (`config.rs:1301-1314`); neither
`component-model-async` nor WASIp3 appears in any tier of
[stability-tiers.md@release-50.0.0](https://github.com/bytecodealliance/wasmtime/blob/release-50.0.0/docs/stability-tiers.md)
(`wasi-http` there is the 0.2 implementation). ADR 0001 keeps
`component-model-async` out of the build. **Verdict: M22's third bullet is not
met by Wasmtime 50.**

**3. TypeScript `fetch` needs only two `wasi:http` imports.** The pinned
toolchain is `@bytecodealliance/jco` 1.39.0 → `componentize-js` 0.23.0
(`sdk/ts/package-lock.json`). Its features are `stdio random clocks http
fetch-event`; `http` is "outbound HTTP via the `fetch` global"
(`node_modules/@bytecodealliance/componentize-js/src/componentize.js:64`,
`README.md:185`). ADR 0002's measured imports: with `http` enabled the
component adds `wasi:http/types@0.2.10` and `wasi:http/outgoing-handler@0.2.10`
(the rest: `wasi:io/{poll,error,streams}`, `wasi:clocks/*`, `wasi:random`,
`wasi:cli/stderr`); `wasi:filesystem` only comes with `stdio`. Wasmtime's linker
resolves `@0.2.10` to a `@0.2.12` definition (`wasmtime-50.0.0/src/runtime/component/linker.rs:26-49`).
In [StarlingMonkey](https://github.com/bytecodealliance/StarlingMonkey) `main`
(read on 2026-10-27; that the engine in componentize-js 0.23 behaves the same
is [INFERENCE]), every body, even a string, becomes a `ReadableStream`
(`builtins/web/fetch/request-response.cpp`, `extract_body`), so `fetch` calls
`outgoing-handler.handle` *before* writing the body
(`builtins/web/fetch/fetch-api.cpp:105-131`); the event loop polls all pending
tasks and runs the lowest ready index (`host-apis/wasi-0.2.0/host_api.cpp`,
`AsyncTask::select`). It sets `content-length` and, for text, `content-type`.
componentize-js 0.23 has no WASI 0.3 target [INFERENCE from its feature list].

## Decision

### 1. Dependency

Use `wasmtime-wasi-http = { version = "=50.0.5", default-features = false,
features = ["p2"] }` in `kronik-runtime` (security patches, 2026-10-30,
2026-11-27, 2026-12-06 and 2026-12-18;
[ADR 0001](0001-wasmtime-determinism.md#3-engine-version)). The findings
above describe the original 50.0.0 spike. Never `default-send-request`, `p3`
or `component-model-async`. `kronik-runtime` keeps no network code.

### 2. Interception: queue in the hook, drive in `wasi:io`

- `TurnHost` gets a `WasiHttpCtx` and a `KronikHttpHooks`. `send_request`
  never touches the network: it hands the request back to the host and
  returns a future that never resolves. `set_host_header` → `false`;
  `is_supported_scheme` → `http`/`https` only; `forbidden_header_filter` =
  default list.
- Kronik links `wasi:http/outgoing-handler.handle` by hand (`func_wrap`; the
  generated `add_to_linker` needs all of `wasi:http/types` on the store type,
  through `types::Host`'s supertraits). The wrapper calls wasmtime-wasi-http's
  `outgoing_handler::Host::handle` and queues the request with the returned
  `future-incoming-response`'s table index, in `handle` order. A new handle
  that reuses a queued index means the guest dropped the old future: that
  request is never sent.
- Kronik implements `wasi:io/poll.poll`, `pollable.block` and the
  `blocking-*` stream calls itself, as wrappers around wasmtime-wasi-io that
  first run **drive**: for each queued request in `handle` order, take the
  body frames that are already there (no-op waker); when the body is
  finished (≤ limit), take the next operation ordinal, run the effect via
  `EffectGate::fetch` on the turn's executor and replace the future's table
  entry with `Ready(response)`. The task `handle` spawned is aborted with
  it: no answer goes through tokio, so readiness never depends on when a
  task runs. Effects of one turn run one at a time, in ordinal order, like
  `http-client.fetch` today.
- The ordinal is taken when the effect runs, not in `handle`: StarlingMonkey
  calls `handle` before it writes a body, so bodies complete in another
  order than `handle` (spike: a `GET` started second runs first). Ordinals
  stay in the order effects happen, and that order depends only on where
  the guest blocks.
- Result: host-side `wasi:http` progress happens only while the guest is
  blocked in a `wasi:io` wait, and every wait returns a ready set that depends
  only on guest actions and recorded results. `check-write` capacity changes
  only during drive, so write loops (and fuel) are deterministic too.
- A blocking wait that finds nothing ready and nothing left to drive cannot
  ever finish. An example is a guest that waits for the response to a
  request whose body it never closed. A `blocking-write-and-flush` that
  filled the outgoing channel is not that wait: the channel is two slots of
  1 MiB, drive takes the frames the write just queued, and the write
  continues. The turn traps when a drive leaves the stream unwritable. It
  traps at once with `TURN_FAILED` ("wasi:http: ... waits for something that
  can never be ready"), instead of hanging until the effect timeout. The
  trap depends only on what the guest did.
- A turn may have 32 requests it has not waited for (each holds up to a
  request body in host memory); the 33rd `handle` returns
  `connection-limit-reached`.

### 3. Mapping onto the `http.fetch` effect

- **Kind and target:** `http.fetch`, capability `http:<host>`, the same
  `FetchRequest` → `HttpEffectRequest`, fingerprint, `EffectRecord`, delivery
  class (default by method), idempotency key, rate limit and `kronik-sim`
  simulators. No second kind and no second HTTP stack. The gate rejects
  userinfo, so the raw host for redaction starts immediately after `://`.
  For grant matching, strip brackets only from IPv6 literals and leave zone
  IDs encoded. Stripping arbitrary brackets would let `http:example.com`
  cover `[example.com]` too.
- **Request:** method, absolute URI as `url`, every header value as one
  `(name, FetchHeader)` entry, body collected in memory up to the kind's
  `message_bytes` (1 MiB by default), the limit `http-client.fetch` applies
  to request bodies. For a component that imports `kronik:actor/blobs`, on
  a node with a blob store, a body that passes the kind's blob threshold is
  spooled into a blob, which the effect's request carries, and counts
  against `blob_bytes_per_actor` instead of `message_bytes` (ADR 0121 §6;
  [amendment 2026-12-12](#amendment-2026-12-12-a-request-body-above-the-blob-threshold-is-a-blob)).
  `request-options` timeouts are ignored; the effect timeout applies.
  Request trailers are refused (`HTTP-request-denied`).
- **Secrets:** a header value containing exactly one
  `{{secret:NAME}}` (NAME matching `[a-z0-9][a-z0-9_.-]{0,63}`) becomes
  `FetchHeader::Secret { name: NAME, template: value with the placeholder
  replaced by "{}" }`. From there the existing gate applies unchanged:
  capability `secret:NAME` (else `CAPABILITY_NOT_GRANTED: secret:NAME`), value
  lookup (else `SECRET_NOT_FOUND: NAME`), `SecretRef` (name, version, version
  hash) in the record, value only in wire headers, response headers, body and
  network errors scrubbed of every secret known to the turn
  (`effects.rs:281-333,456-491`). The guest only ever holds the placeholder.
  Two placeholders in one value, or a literal `{}` beside one, are rejected as
  `HTTP-request-denied` with a turn log event (`wasi:http: ... not sent`).
- **Response:** `status`, scrubbed headers, body as one `Full<Bytes>`, no
  trailers.
- **Errors** (`FetchOutcome` → `wasi:http/types.error-code`): `Denied` →
  `HTTP-request-denied`; `Timeout` → `HTTP-response-timeout`; `TooLarge` →
  `HTTP-response-body-size(some(limit))`; `Network(msg)` →
  `internal-error(some(msg))`; `OutcomeUnknown` →
  `internal-error(some("outcome-unknown"))`, and the turn fails with
  `EFFECT_OUTCOME_UNKNOWN` exactly as for `http-client.fetch`
  (`node.rs:1281`). A request body over the limit →
  `HTTP-request-body-size(some(limit))` without an effect (deterministic from
  guest input). No new error codes. StarlingMonkey turns every error code
  into the same `TypeError: NetworkError when attempting to fetch resource`,
  so a TypeScript actor that must tell a denial from a network error uses
  `ctx.http.fetch` (`webhook-relay-ts` does; `uptime-ts` uses `fetch`).

### 4. Imports and build

- Allow `wasi:http/types` and `wasi:http/outgoing-handler` at `0.2.x`. Keep
  denied: `wasi:http/incoming-handler` (the gateway owns inbound HTTP),
  `wasi:sockets`, `wasi:filesystem`, every `0.3.x` package.
- `kronik build --lang ts` drops `http` from `DISABLED_FEATURES` (keeps
  `fetch-event stdio`). `globals.d.ts` gains `fetch`, `Headers`, `Response`
  and `ReadableStream`; `ctx.http.fetch` stays (the path to `foreign://`
  and to error kinds). Every TypeScript component now imports the two
  `wasi:http` interfaces, whether or not it calls `fetch`.
- The TS SDK's handlers may be `async`: `handle` returns the handler's
  promise, ComponentizeJS runs the event loop until it settles, and a
  rejection becomes the handler error as a throw does.
- The example `uptime-ts` fetches its targets with `Promise.all` and a
  `Bearer {{secret:NAME}}` header; its tests run in the test host and
  `scripts/identity-examples.sh` replays it.

### 5. WASI 0.3

Not in M22 on Wasmtime 50. Gate to revisit: a Wasmtime release where the
`p3` modules of `wasmtime-wasi`/`wasmtime-wasi-http` lose the "experimental,
no patch releases" banner and WASIp3 / `component-model-async` is listed at
tier 1 (or tier 2) in `stability-tiers.md`, plus a componentize-js release
that targets `wasi:http@0.3`. Then: compile `component-model-async`, add `p3`,
re-run ADR 0001's determinism suite with the async scheduler, and route the
0.3 `wasi:http/client.send` import (`src/p3/wit/deps/http.wit:454`) through
the same `send_request` hook, queue and gate. The gate is restated, with how
to check each part and what else stands in the way, in the
[amendment of 2026-11-07](#amendment-2026-11-07-m22-what-reopens-the-wasi-03-gate)
at the end of this ADR.

### 6. Spike results (2026-10-27)

A standalone harness (Kronik's engine from `kronik_runtime::build_engine`,
the real `EffectGate`/`FetchRequest`/`FetchHeader` types, a stand-in gate
that renders and scrubs secrets as `effects.rs` does, 0 to 4 ms of random
real latency per effect) runs a guest built with the pinned jco 1.39.0 /
componentize-js 0.23.0 with only `fetch-event stdio` disabled. Its imports
are exactly `wasi:http/{types,outgoing-handler}@0.2.10` beside the
allowlisted `wasi:io`, `wasi:clocks`, `wasi:random` and `wasi:cli/stderr`.
100 runs per mode:

| Mode | Transcripts (output, effects, every `poll` ready list, fuel) |
| --- | --- |
| `Promise.all` of a `POST` with a string body and a `GET` with `authorization: Bearer {{secret:api}}` | 1 of 100, fuel 2 345 224 |
| a `POST` whose body is a `ReadableStream` of 64 one-byte chunks (more than the body buffer) | 1 of 100 (64 waits on the body stream), fuel 3 616 482 |
| a denied request | 1 of 100; the guest sees `TypeError: NetworkError when attempting to fetch resource` (StarlingMonkey drops the error code) |
| the first mode with the effect inside `send_request`'s future (the first alternative below) | 8 of 100: completion order, effect order and fuel vary |

The secret header reached the gate as `FetchHeader::Secret { name: "api",
template: "Bearer {}" }`; the guest saw `Bearer [secret:api]` in the echo,
never the value. StarlingMonkey adds `content-length` and, for text,
`content-type`, and waits with `poll` and `blocking-flush`. Not covered by
the spike: the real gate (capability, records, replay), `kronik-sim`'s
executor (`handle` still calls `wasmtime_wasi::runtime::spawn`, which needs
a tokio runtime), forks and simulators. Those are M22's implementation.

## Alternatives

- **Effect inside `send_request`'s future.** Simplest, but it runs on a tokio
  task outside the turn executor (breaks `kronik-sim`) and completes at a
  wall-clock time the guest observes through `poll` (spike: 8 different
  transcripts in 100 runs).
- **Block in `handle` until the response exists.** StarlingMonkey writes the
  body after `handle`: deadlock for every `fetch` with a body.
- **Own bindings for all of `wasi:http/types`.** ~2,000 lines of resource
  plumbing duplicated from `wasmtime-wasi-http`.
- **`default-send-request` or a separate `wasi.http` kind.** A second network
  stack (own TLS roots) or a second record format for the same effect.
- **SDK polyfill of `globalThis.fetch` over `http-client`.** TS only; kept as
  fallback if the drive design fails its determinism test.

## Consequences

- One new crate, no new C code, no new error codes; the effect layer, record
  format, fork matching and simulators are unchanged.
- Parallel `fetch` calls in a turn run sequentially (as with the SDK today),
  in the order their bodies complete at the guest's waits.
- Responses are fully buffered within the limit; streaming waits for M25
  blobs. `fetch` and `ctx.http.fetch` fingerprints can differ (headers added
  by StarlingMonkey), so switching an actor between them breaks matching.
- No response goes through a tokio task: drive writes it into the table
  (§2). `handle` itself still spawns one (aborted unanswered), but a turn
  needs no tokio runtime of its caller's, under `kronik-sim` either (checked
  on 2026-12-03; see the
  [amendment](#amendment-2026-12-03-m22-a-turn-under-kronik-sim)).
- A guest that never finishes a request body fails its turn at its first
  blocking wait (§2), deterministically.
- **Verification (M22 acceptance):** a TS actor with `fetch` (string body,
  1-byte chunked stream body, `Promise.all` of two fetches) against a
  simulated server with jittered latency: identical turn records and fuel
  over 100 runs, identity replay without network, a fork matching the
  recording; a `{{secret:API}}` header whose value is grepped for in the data
  directory, the log and guest-visible responses (also echoed by the server)
  and never found; ungranted and unknown secrets give `HTTP-request-denied`
  with `CAPABILITY_NOT_GRANTED`/`SECRET_NOT_FOUND` records; the allowlist
  accepts the new imports and still rejects `incoming-handler` and `@0.3`.
- Revisit if Wasmtime adds a hook that exposes the response pollable (drive
  could then drop the `handle` wrapper), or when the WASI 0.3 gate in §5 opens.

## Amendment (2026-11-07, M22): what reopens the WASI 0.3 gate

M22's third criterion, "Components for WASI 0.3 pass the determinism test
and identity replay", is deferred. Wasmtime 50 does not meet it, the 51
release branch does not either, and releases ship without it until the gate
of §5 opens. §1 to §4 and the decision of §5 stand: no `p3`, no
`component-model-async`, and the allowlist still rejects every `0.3.x`
import. What changes is that the gate becomes something one can check, and
that the blockers it did not name are written down.

The three parts were read from the public sources on 2026-11-06 and again
on 2026-11-07. A statement marked [not re-read] is from 2026-11-06 only. A
statement marked [INFERENCE] is a conclusion, not an observation.

### The gate, part by part

(a) and (b) are read on a Wasmtime *release*, because Kronik pins exact
releases and never `main` ([ADR 0001](0001-wasmtime-determinism.md#3-engine-version)).
The release is the newest `release-N.0.0` branch whose final tag `vN.0.0`
exists: a release branch exists before its release, and a release candidate
is tagged `vN.0.0-rc.K`. A condition that holds only on `main` reaches a
release with the next major version.

- **(a) The `p3` modules lose the banner.**
  - *State: not met.*
    [`crates/wasi/src/p3/mod.rs`](https://github.com/bytecodealliance/wasmtime/blob/release-51.0.0/crates/wasi/src/p3/mod.rs)
    and
    [`crates/wasi-http/src/p3/mod.rs`](https://github.com/bytecodealliance/wasmtime/blob/release-51.0.0/crates/wasi-http/src/p3/mod.rs)
    still open with "Experimental, unstable and incomplete implementation
    of wasip3 …", "not compliant with semver and … not ready for production
    use" and "Bug and security fixes limited to wasip3 will not be given
    patch releases", on `release-50.0.0`, `release-51.0.0` and `main`.
    Release 51 is a candidate (tag `v51.0.0-rc.1`) and due as final on
    2026-11-20 [not re-read].
  - *Check.* Read the leading `//!` block of both files on the newest
    released branch, or in the published `wasmtime-wasi` and
    `wasmtime-wasi-http` crates. Met when neither calls the module
    experimental, unstable or incomplete, not compliant with semver or not
    ready for production, and neither says that fixes limited to wasip3 get
    no patch releases. Only that block counts: "unstable" occurs elsewhere in
    the files.
- **(b) Tier 1 or 2 in `stability-tiers.md`.**
  - *State: not met.* `component-model-async` is a Tier 1 row on
    `release-51.0.0` and `main` and is absent from `release-50.0.0`. No tier
    lists WASIp3 on any of the three. The `wasi-http` row (Tier 1) is the 0.2
    implementation [INFERENCE: the document does not say which WASI version a
    row means]. See
    [stability-tiers.md@release-51.0.0](https://github.com/bytecodealliance/wasmtime/blob/release-51.0.0/docs/stability-tiers.md).
  - *Check.* Read the `Tier 1` and `Tier 2` tables of
    `docs/stability-tiers.md` on the newest released branch: a row for
    `component-model-async` and a row for WASIp3 (the WASI 0.3 interfaces,
    under a name such as `wasip3` or "WASI 0.3"). The compiler-support
    matrices further down name `component-model-async` too and are not tiers.
  - *Reading.* §5 writes "WASIp3 / `component-model-async` is listed at tier
    1 (or tier 2)", and the slash can mean "or", "and", or one thing under
    two names. This amendment reads it as **both rows**. (1) The brief pairs
    them: M22 asks for "components for WASI 0.3 and the asynchronous
    component model" "when Wasmtime supports them stably". (2) Part (a) is
    about the WASI 0.3 host modules; a tier for the engine feature underneath
    says nothing about the module Kronik would link, and the one WASI row
    there is, `wasi-http`, describes 0.2. (3) Read as "or", (b) would be met
    by Wasmtime 51 alone and carry no information from then on, while opening
    the work early costs far more than waiting for one more row (below). It
    is a reading, not a decision: the maintainers can overrule it, and the
    check below looks at the two rows separately (b1 and b2), so that either
    reading can be applied to its result.
- **(c) A componentize-js release targets `wasi:http@0.3`.**
  - *State: not met.* npm `latest` is 0.23.0 (published 2026-09-21), the
    version that `sdk/ts/package-lock.json` pins. Its README names
    `wasi:http/incoming-handler@0.2.0` and no 0.3 interface, and its features
    are `stdio`, `random`, `clocks`, `http` and `fetch-event`. A p3 rewrite of
    componentize-js is unreleased, and jco 1.41.0 and `preview3-shim` 0.13.0
    are host-side [not re-read].
  - *Check.* `npm view @bytecodealliance/componentize-js dist-tags version`
    (the same document is at
    [registry.npmjs.org](https://registry.npmjs.org/@bytecodealliance%2fcomponentize-js)),
    then the README and the release notes of a new release, then the test
    that decides: componentize a small module that calls `fetch` and list the
    imports with `wasm-tools component wit`. Met when
    `wasi:http/client@0.3.x` replaces `wasi:http/outgoing-handler@0.2.x`. The
    jco release that uses it has to be pinned together with it.

### Blockers the gate does not name

None of these doubts the gate. Each has to be resolved before the criterion
can pass, and the first is a decision for the project, not an upstream event.

1. **`handle` is a synchronous export.** In `wit/kronik-actor.wit`,
   `handler.handle` is a plain `func`. The component model says that a
   sync-typed export that blocks traps, and Wasmtime raises
   `CannotBlockSyncTask` unless the host future completes on its first poll
   or another thread of the instance is ready [not re-read; see
   [Concurrency.md](https://github.com/WebAssembly/component-model/blob/main/design/mvp/Concurrency.md),
   "Blocking", and `concurrent.rs` in Wasmtime]. A WASI 0.3 guest that really
   awaits `wasi:http/client.send` or a body stream would trap, unless the
   export becomes an `async func` or Kronik supplies a non-concurrent `send`
   binding. The first is an ABI decision that the long-lived connections
   (M24) and streaming bodies (M25) milestones face as well, and it needs its
   own ADR before p3 work starts. The second is what a spike would try.
2. **The WASI version has moved.** WASI 0.3.1 (2026-08-11) and 0.3.2
   (2026-10-13) exist, Wasmtime's `p3` WIT is still 0.3.0, and the `wasip3`
   crate 0.10 targets 0.3.2 [not re-read]. A guest built for 0.3.2 may not
   link against a 0.3.0 host [INFERENCE: an import of `0.2.10` resolves to a
   `0.2.12` definition (Context, finding 3), not the other way round], so the
   allowlist's `0.3.x` is not the only place that has to pin the version.
3. **The Rust toolchain.** The rust-std for `wasm32-wasip3` is in Rust 1.100
   (beta on 2026-11-06, stable due 2026-11-12) and not in the pinned 1.99.1
   (`rust-toolchain.toml`). The standard library of that target may still
   import 0.2 interfaces, so the allowlist would have to admit a mixed 0.2
   and 0.3 import set [not re-read]. A p3 component also imports the 0.3
   versions of `clocks`, `random` and `cli` [INFERENCE], so the allowlist and
   the linker need a p3 subset of those, not only of `wasi:http`.
4. **Security fixes.** The banner says that fixes limited to wasip3 get no
   patch releases, and `deny.toml` does not ignore vulnerability advisories
   (ADR 0154 records only the unmaintained chrono and humantime exceptions),
   so every advisory has to be fixed by upgrading. Once Kronik links `p3`, a
   p3-only advisory could be fixed only by the next major Wasmtime: a new
   engine id and a `kronik upgrade check` (ADR 0001 §3), with `cargo deny`
   failing until then [INFERENCE]. This is why part (a) matters beyond maturity.

### The vehicle for the criterion

When the gate opens, the criterion is met with a **Rust guest**: Rust has a
WASI 0.3 target (blocker 3) and the TypeScript toolchain has none (part (c)).
The shape follows the existing test guests [INFERENCE: planned, not
designed]: a feature of `tests/guests/test-actor`, as `wasi-http` is for 0.2,
built for `wasm32-wasip3` by `scripts/build-test-guests.sh` and committed as
a prebuilt component, so that `cargo test` still needs no wasm toolchain and
only that script needs a newer Rust. The evidence is what the criterion
names:

- **The determinism test.** Identical turn records and fuel over many runs
  under jittered latency, as `crates/kronik-runtime/tests/wasi_http.rs` does
  for 0.2, now with Wasmtime's async scheduler (§5, ADR 0001).
- **Identity replay.** A fork replayed in both modes with an empty diff, as
  `scripts/identity-examples.sh` does for the examples.

TypeScript and the other SDKs follow when their toolchains have a 0.3
target. Part (c) is the TypeScript part of the gate, and the criterion's
evidence does not depend on it. The three-part gate stays as decided in §5;
to open the Rust-guest work on (a) and (b) alone would be a decision for the
maintainers; the gate stays closed while only (c) is met.

### What reopening costs

Estimates in ideal engineer-days (one experienced engineer who knows the
codebase), low / likely / high. They are judgement made on 2026-11-06 from
reading the source, not measurements.

| Package | Contents | IED |
| --- | --- | --- |
| Spike (optional) | A Rust p3 guest on today's synchronous `handle`: see `CannotBlockSyncTask`, try a non-concurrent `send` binding, probe the scheduler for determinism | 3 / 4 / 6 |
| Minimal p3 | The `component-model-async` and `p3` features, the engine configuration, a p3 allowlist and linker subset (clocks, random, cli), the guest, the determinism test and identity replay, docs, the new engine id with its `upgrade check` | 14 / 20 / 30 |
| Async handler | The ABI ADR and a turn runner on Wasmtime's `run_concurrent`, shared with M24 and M25 | 8 / 12 / 20 |
| p3 `send` | `wasi:http/client.send` through the `send_request` hook, queue and gate with a deterministic completion order, DST, forks and simulators | 10 / 16 / 28 |

A p3 guest that does not touch the network needs the first two rows
(17 / 24 / 36). `wasi:http` over WASI 0.3 needs all four (35 / 52 / 84, or
32 / 48 / 78 without the optional spike). Cheaper is not earlier: even the
smallest subset links the `p3` modules, whose banner (part (a)) says that
they get no patch releases, which is why the gate is not waived for it.

What reopening changes [INFERENCE from ADR 0001 §3; to confirm in the
implementation]:

- **A new engine id.** Enabling `component-model-async` changes the engine
  configuration, which ships as a new Kronik version and a new engine id.
  Existing data is served only after a passing `kronik upgrade check`.
  Precompiled `.cwasm` files are per engine id, so stale ones are a cache
  miss.
- **Old history.** p2 turns must replay identically under the new engine
  (identity replay, the compatibility corpus). `fuel_used` is part of the
  canonical outcome and may shift: that is tolerated across engines, not
  within one.
- **Rollback.** An older binary rejects a deployed p3 component
  (`IMPORT_NOT_ALLOWED` or a link error), so rolling the binary back past a
  p3 deployment needs a documented procedure.
- **Records.** No new record kind: the effect stays `http.fetch`. p3 request
  fingerprints differ from p2 ones (headers), so switching an actor between
  p2 and p3 `fetch` breaks matching, as noted above for `ctx.http.fetch`. A
  p3 component belongs among the compatibility corpus fixtures.
- **Documentation.** The allowlist table in `docs/reference/wit.md`, ADR 0001
  §8, §5 here, the `IMPORT_NOT_ALLOWED` text, and the tests in
  `crates/kronik-runtime/src/allowlist.rs`.

## Amendment (2026-11-26, M22): the gate is checked by hand

The informational gate script, its offline tests and the `wasi-p3-gate` job
in the nightly workflow are removed. The job ran only when someone started
the nightly workflow by hand, and it was `continue-on-error`, so its result
never blocked a run; an open gate was still confirmed with the three *Check*
bullets above. The gate itself is unchanged.

The gate is checked by hand with those *Check* bullets, at each Wasmtime
major upgrade and at the revisit points of the 2026-11-07 amendment. Revisit
that amendment when Wasmtime 51.0.0 is released (row b1 should then read
met), when the p3 banner or the tiers document changes, or when the
maintainers settle the reading of part (b). When the gate opens, record that
in a further amendment here, decide the async-handler ABI in its own ADR,
and then follow §5.

## Amendment (2026-12-03, M22): a turn under `kronik-sim`

Consequences left open whether a `wasi:http` turn runs under `kronik-sim`,
whose executor is not tokio's. It does. `wasmtime_wasi::runtime::spawn` finds
no runtime there and spawns on a process-wide one of `wasmtime-wasi`'s own,
which its first use starts with one thread per CPU.

**What keeps a run deterministic.** Those threads run two kinds of tasks,
and neither may reach the turn. The task of `handle` awaits a future that
never resolves, and the empty worker task of a response is never awaited.
Every wait polls with a no-op waker. One call did not: `pollable.ready` went
to wasmtime-wasi-io, which polls once with the waker of the turn. Asked of a
response that had not been driven, it left that waker with the task of
`handle`, and the task's abort, on a thread of its own, could wake the
simulator's executor at any moment. 961 of 10,000 seeds then gave two traces
(8 processes, 8 CPUs).

**The same call was wrong in the daemon.** That poll also spent tokio's
cooperative budget of 128. Past it, `ready` said no of a body that took
bytes, until the turn's task had yielded, which depends on whether an effect
really waited. A replay, where effects are matched at once, could see another
answer than the recorded turn. `ready` now polls with a no-op waker and
outside the budget, as the waits do.

**Evidence.** The scenario `wasi-http` of `kronik-sim` (part of `all`) is the
effects workload with the guest `counter-wasi-http`: one and two requests,
one-byte writes, `ready`, dropped and abandoned requests, under crashes, lost
responses and rate limits. Its trace has the hash of every turn's record,
fuel included, and every run's log is replayed, which must diverge nowhere.
Seeds 0 to 9,999, each twice: no violation, no nondeterminism. It fails when
the drive order depends on the clock and when an effect runs before its
request's body is complete (both planted by hand). In `kronik-runtime`,
`only_the_effect_a_turn_waits_for_can_wake_it` and
`asking_whether_a_response_is_ready_runs_no_request` pin the two halves of
`ready`.

## Amendment (2026-12-04): §1 to §4 are implemented

The status line gave the state of the spike of 2026-10-27 (§6): §2 and §3's
secret mapping proved for TypeScript `fetch`, §5 blocked. §1 to §4 shipped
in v0.4.0 (`CHANGELOG.md`) as M22's implementation, with what the spike did
not cover: the real gate's capability check, records and replay, forks and
simulators, and, since the amendment of 2026-12-03, `kronik-sim`'s executor.

- The interception and the mapping of §2 and §3 are
  `crates/kronik-runtime/src/host/wasi_http.rs`, the allowlist of §4 is
  `crates/kronik-runtime/src/allowlist.rs`, and the build of §4 is
  `crates/kronik/src/project/build.rs`.
- `crates/kronik-runtime/tests/wasi_http.rs` tests determinism under random
  latency, `handle` order, secret headers, streamed bodies, waits that can
  never finish and error codes. The guest `counter-wasi-http` runs in the
  scheduler's effect tests (`crates/kronik-sched/tests/effects.rs`), in forks
  with simulators (`crates/kronik-fork/tests/simulators.rs`) and in the
  `wasi-http` scenario of `kronik-sim`.

What remains is §5. Its gate has not opened, so M22's third criterion stays
deferred and is checked by hand as the amendments of 2026-11-07 and
2026-11-26 say.

## Amendment (2026-12-08): a blocking body write drives the frames it queued

`blocking-write-and-flush` of more than the outgoing channel waited inside
the call for the frames it had just queued. Drive had already run, so the
turn trapped as if the wait could never finish, and a body past the blob
threshold was never spooled. The write now drives again when the stream
cannot take another chunk, and traps only when that drive leaves
`check-write` at 0. `pollable.ready` still drives nothing. A sibling whose
body is already finished still runs at the drive the write starts with, so
effect order and fuel of the existing waits are unchanged.
`blocking-write-zeroes-and-flush` stays at most 4096 bytes and
`blocking-flush` writes nothing, so one drive still finishes them.

`one_blocking_write_above_the_channel_is_spooled` writes 3 MiB in one call
and checks the spool. `a_wait_that_can_never_finish_fails_the_turn` is the
wait that still traps.

## Amendment (2026-12-12): a request body above the blob threshold is a blob

The current decision and §3 said that every request body is collected up
to the kind's `message_bytes`. Since M25 that holds only while the body
stays in memory. For a component that imports `kronik:actor/blobs`, on a
node with a blob store, drive spools a body that passes the kind's blob
threshold into a blob of the turn's subject, and the effect's request
carries the blob (ADR 0121 §6). The threshold is the smaller of
`blob_threshold_bytes` (1 MiB by default) and `message_bytes`, so a spooled
body does not meet the inline cap: its bytes count against
`blob_bytes_per_actor`, and past them the request is not sent and the
guest gets `HTTP-request-body-size(some(quota))`. Without the import, or on
a node without a blob store, the body stays in memory and one over
`message_bytes` gets `HTTP-request-body-size(some(limit))`, as before. A
multi-megabyte body from a component that imports blobs is the spool, not a
bug.

The Context of 2026-10-27 is unchanged: it describes the baseline the
decision was written for. `take_data` in
`crates/kronik-runtime/src/host/wasi_http.rs` applies the rule, and
`a_request_body_above_the_threshold_becomes_a_blob`,
`a_request_body_past_the_turns_blob_quota_is_not_sent` and
`one_blocking_write_above_the_channel_is_spooled` in
`crates/kronik-runtime/tests/wasi_http.rs` test it.
