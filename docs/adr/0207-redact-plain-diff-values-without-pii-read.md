# 0207. Redact plain diff values without pii:read

- **Status:** Proposed. Ships with the fix for #2057 and awaits a
  maintainer's acceptance.
- **Date:** 2026-12-20

## Context

`GET /v1/forks/{name}/diff`, `GET /v1/proposals/{id}/diff` and
`POST /v1/policy/test` need only the `read` scope, the default agent
token's. For a caller without `pii:read` the diff hid the values of
credential headers and nothing else that had no subject (#2057). An
effect's URL kept its query string (`?access_token=…`) and user info, and
a body without a subject, a JSON body's keys and values, and a frame's
data showed as recorded. A policy rule of the caller's own could probe
them value by value through `policy test`. The turn view
already leaves the query out of an effect's request line.

The stored diff and its `diff_hash` cannot change: the proposal's policy
and approvals refer to them. A reader's diff is therefore the stored one,
redacted after it is read, without the records it came from.

## Decision

For a caller without `pii:read`, the API also
redacts the following, in the JSON, the Markdown and the diff that
`policy test` evaluates:

- Each body operation of a response and each data operation of a frame:
  every key and index of its JSON Pointer path reads `[redacted]`
  (`/[redacted]/[redacted]`), and so does each value on either side.
- An effect's `body` field: each side reads `[redacted]`.
- An effect's `url` field: its user info, its query and its fragment each
  read `[redacted]` when present (`https://[redacted]@host/path?[redacted]`).
  Scheme, host and path stay, as in the turn view's request line.

A value that shows nothing of the data stays: null, a blob's reference
(`{"blob": "b3:<64 hex>", "size": N}`), `{"sealed": true}`, and a
subject's redacted value whose subject and hash are keyed hashes, `-` or
`[sql]`. The check is by exact shape and format, so a body that only
resembles one of them is redacted.

Credential headers read `[redacted]` as before; other headers, state
values and SQL rows are unchanged.

## Alternatives

- Redact only the values of query parameters and keep their names: a
  name can be personal data (`?alice@example.com`), and JSON keys were in
  scope for the same reason.
- Replace a plain value with a keyed hash, as a subject's value is: the
  diff lists only values that differ, so a hash tells a reader little
  more, and the redaction would need the master key.
- Build a second, redacted diff at replay time: twice the work per replay
  and a second document to keep in step with the first.

## Consequences

A reader without `pii:read` sees which responses, frames and effects
changed, where their bodies changed and how deep, but no value. A policy
rule that reads bodies or URL queries gives the same outcome for such a
caller whatever the values are; the proposal's own evaluation runs on the
stored diff and is unchanged. The redacted diff does not hash to
`diff_hash`, as before. Tests: `diff::tests::redacted_diffs_hide_plain_bodies_json_keys_and_url_queries`
and the robustness tests `credential_headers_stay_hidden_in_diffs` and
`policy_test_cannot_guess_hidden_credentials`.

## Amendment 2026-12-22: credential headers

[ADR 0230](0230-credential-headers-are-not-personal-data-access.md) extends
credential header redaction to every caller. `pii:read` still reveals an
effect's secret handles and the plain body and URL parts described above.
