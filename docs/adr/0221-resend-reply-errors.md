# 0221. Identify a recorded resend when its reply fails

- **Status:** Accepted
- **Date:** 2026-12-21

## Context

A resend can record a new turn and then fail to prepare, scrub or encode
its reply (#2236). The same HTTP status and error code can also mean the
request was refused. An operator must not be invited to repeat a recorded
change.

## Decision

On a resend reply error, return the recorded turn's ID in `Kronik-Turn-Id`,
as the gateway does for a turn whose response is too large. Preserve the
error status and JSON. Forward the header through the existing shard
response headers. The admin UI uses it to mark the letter resent and
reports the reply problem separately. It says nothing about whether the
actor succeeded.

## Alternatives

Matching error text makes it a protocol. Reloading the dead letters is not
sufficient: the same unavailable secret inventory can prevent that read.

## Consequences

The header needs neither the reply nor a new error format. A lost answer
still leaves the outcome unknown. API and browser tests distinguish a
recorded resend from a refusal and exercise a turn on another shard.

## Amendment (2026-12-22): a lost reply from another shard

When shard 0 loses or cannot decode another shard's reply to a real
resend, it knows no turn ID. It sets `Kronik-Resend-Outcome: unknown`
on the `NOT_LEADER` response (#2615). A refusal before dispatch and a
dry run keep the same error code without the header. The UI can thus
require a fresh read of the letter without parsing error text, even if
the HTTP error body is unreadable.
