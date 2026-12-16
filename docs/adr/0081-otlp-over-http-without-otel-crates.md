# 0081. OTLP over HTTP with vendored protos, no OpenTelemetry crates

- **Status:** Accepted (2026-11-13; shipped in v0.4.0)
- **Date:** 2026-10-27

## Context

The traces and metrics must reach "en vanlig OpenTelemetry-backend": an
OpenTelemetry Collector, Jaeger, Grafana Tempo, or a vendor's endpoint. All
of them accept OTLP. OTLP comes in three wire forms: gRPC, HTTP with
protobuf, and HTTP with JSON.

Constraints:
- **Hygiene (ADR 0004):** a new crate may not enable tokio's runtime
  features and has to use `Env` for clock, spawning and network.
- **One rustls provider:** the tree uses ring. aws-lc-rs must not slip in,
  and reqwest's `rustls` feature and `opentelemetry-otlp/reqwest-rustls`
  would bring it in.
- **No new C code:** only the bundled SQLite and the existing zstd, blake3,
  ring and wasmtime C.
- **cargo-deny:** licenses as allowed, no unmaintained crates.
- **Justify every new dependency.**

The candidates are the 0.33.1 OpenTelemetry crates:
- `opentelemetry` and `opentelemetry_sdk`;
- `opentelemetry-otlp`, `opentelemetry-proto` and `opentelemetry-http`;
- `opentelemetry-prometheus` and `tracing-opentelemetry`.

None of them is in the offline crate cache, and their API breaks between 0.x
releases.

## Decision

- **Transport:** OTLP/HTTP with protobuf only. `POST <endpoint>/v1/traces`
  and `POST <endpoint>/v1/metrics`, `content-type: application/x-protobuf`.
- **Messages:** compiled from the `.proto` files of
  `open-telemetry/opentelemetry-proto` (Apache-2.0):
  - the common, resource, trace and metrics files, and the trace and
    metrics service requests;
  - vendored under `proto/opentelemetry/` with their tag recorded;
  - compiled by the workspace's protox and prost-build, as `kronik-proto`
    is. NOTICE carries the attribution.
- **HTTP:** sent through `Env::net()`, the hyper and hyper-rustls client
  with ring that effects already use.
- **Batching, retries and `Retry-After`:** in `kronik-otel` (m28-otel
  §3.6).
- **Metrics:** come from `kronik-metrics` through a new `snapshot()`.
  `GET /metrics` stays as it is.
- **New third-party crates: none.**

## Alternatives

- **The OpenTelemetry SDK with `opentelemetry-otlp`.**
  - The SDK's model is live spans timed by the process. Ours are built from
    records (ADR 0080), so we would bypass most of it.
  - Its batch processor wants its own thread or tokio runtime (hygiene).
  - Its HTTP clients are reqwest or hyper with their own TLS features.
  - It is about ten crates for what amounts to five message types and one
    POST.
- **`opentelemetry-proto` alone** (`default-features = false, features =
  ["gen-tonic-messages", "trace", "metrics"]`, prost only).
  - Acceptable, and the fallback if the vendored files ever drift from the
    spec.
  - Rejected for now because it ties prost upgrades to its release train,
    for files that change rarely and stay compatible within OTLP 1.x.
- **OTLP/gRPC** (`tonic`): adds tonic, tower and the gRPC stack. Every
  backend above also takes OTLP/HTTP, and the Collector translates.
- **OTLP/HTTP with JSON:** protobuf is the default in the spec and smaller,
  and we already have the protobuf toolchain.
- **`opentelemetry-prometheus`:** `/metrics` already exists, with no
  dependencies.

## Consequences

- `kronik-otel` builds offline with the crates already in the tree, and
  cargo-deny is unchanged except for the NOTICE line.
- We implement OTLP's small HTTP contract ourselves:
  - status codes;
  - `Retry-After`;
  - partial success, which we log.

  Covered by unit tests and by the in-process receiver test.
- **No gzip:** flate2 would be a new crate. Batches are small, and a
  Collector can compress onward.
- **Phase B spike:** compile the vendored protos with protox 0.10 and prost
  0.14, and confirm that Jaeger and the Collector's `otlphttp` receiver
  accept a recorded batch.
- Revisit if OTLP 2 changes the wire format, or if users need gRPC-only
  endpoints without a Collector in between.

## Amendment 2026-12-04: confirmed with a Collector (#1111)

The spike of "Consequences" is done. Jaeger accepts Kronik's export since #1021;
until now no OpenTelemetry Collector had received it.

`scripts/e2e-otelcol.py` sends it to `opentelemetry-collector-contrib` 0.166.0,
pinned by digest, and the `otel-jaeger` job of the nightly workflow runs it.
The Collector's OTLP/HTTP receiver (it is named `otlp`; `otlphttp` is the
exporter) takes the traces and the metrics. The audit export is not OTLP: its
JSON lines (ADR 0083) go to the `webhook_event` receiver. Everything arrived
whole, and the Collector refused nothing, on 2026-12-04 on a GitHub-hosted
runner too
([run 47244068777](https://github.com/G-man3207/Kronik/actions/runs/47244068777);
a small workflow ran the job alone).

What the Collector does where OTLP leaves room:

- **An empty partial success.** Its 200 carries a `partial_success` without
  fields. Kronik warns only when the count of rejected items is above 0, so it
  takes this for a full success, as it is.
- **Unknown fields.** A field that it does not know is dropped, with a 200 and
  without a warning. A status code therefore does not show that the vendored
  protos agree with it: the script compares what it wrote.
- **A malformed request** is refused with 400, which Kronik drops with a warning
  and does not retry.
- **Field order.** It writes the fields of a message last to first.

The golden sample of `crates/kronik-otel/tests/spans.rs` is the Collector's
encoding of a request that it was given by field names. It replaces the sample
encoded by hand, and the job fails when the two no longer agree. Two things are
not covered: the sample has no metrics, and the Collector is reached over plain
HTTP on loopback, not over https.

## Amendment 2026-12-16: encoded header values (#1933)

`headers_env` takes the format of `OTEL_EXPORTER_OTLP_HEADERS`, which is W3C
Baggage without properties: the text is split at the commas and each pair at
its first `=`, and then the value is percent-decoded. Kronik split the text but
sent each value as written, so a comma could not be part of a value. It now
decodes the value: `%2C` is a comma, `%25` a `%`, and `+` stays a plus, because
a value is not a form. A key is not decoded. A value with a malformed escape,
with bytes that are not UTF-8 once decoded, or with a byte that a header cannot
carry (a CR or LF) stops the start. The error names the variable and the pair's
position, as for a pair without `=`, and never the value, which is usually a
credential.

The audit webhook's `[audit] headers_env` goes through the same parser, so its
values are decoded too: one format for both variables. That is the
compatibility decision. A value that holds a literal `%` must now be written
`%25`; otherwise the start fails with the error above, or the value changes
when the `%` is followed by two hex digits. The release notes say so.

## Amendment 2026-12-16: dated `Retry-After` (#1933)

RFC 9110 allows seconds or an HTTP-date, and a recipient accepts the date in
three forms. Kronik read seconds only, so a collector that named a date was
retried on the ordinary backoff, sometimes sooner than it asked. The date is
now parsed with `httpdate`, which is already in the tree through hyper, so no
crate is added to the build. The wait is counted from the wall time of
`Env::clock` when the answer came (ADR 0004). A date that is not later than
that asks for no wait of its own: the ordinary backoff applies, as without the
header, so a collector whose clock runs behind is not retried at once in a
loop. The trace export, the audit webhook and the event webhooks share this
function. Every wait is still cut to an hour (`MAX_RETRY_AFTER`).
