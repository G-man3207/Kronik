# 0188. Dot keys in actor history URLs

- **Status:** Proposed. Ships with the fix for #1723 and awaits a
  maintainer's acceptance.
- **Date:** 2026-12-14

## Context

The admin UI uses the public API ([ADR 0104](0104-admin-ui-as-a-public-api-client.md)). Browsers
remove `.` and `..` path segments before sending a request. Opening the
history of `counter/.` requested `/v1/actors/counter/history` instead,
which inspects a different actor. Opening `counter/..` lost the kind too.

## Decision

On `GET /v1/actors/{kind}/{key}/history` only, accept `%2F.` for `.` and
`%2F..` for `..` as well as the original spellings. Split the path before
percent-decoding each segment once. Neither `/.` nor `/..` can be a key,
so these two decoded values unambiguously identify the dot keys. Resolve
them before choosing a shard and when reading on that shard.

## Alternatives

Browsers [also remove encoded dots](https://url.spec.whatwg.org/#single-dot-path-segment).
Double encoding would collide with literal keys such as `%2E`. A query
parameter would need a rule for choosing between it and the path key.

## Consequences

The UI uses the new spellings only for those two keys. Clients that keep
dot segments, including the CLI, need no change. Proxies must preserve the
encoded slash. Chrome tests check the paths that reach the server; API
tests check the returned turns for local and forwarded reads.
