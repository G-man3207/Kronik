# 0193. Return to a proposal after sign-in

- **Status:** Proposed. Ships with the fix for #1881 and awaits a
  maintainer's acceptance.
- **Date:** 2026-12-15

## Context

Reviewing a diff can take longer than the provider's ID token lasts.
The browser does not send its `#proposals/…` fragment to the server.
A redirect to `/ui/` therefore left the reviewer on History.

## Decision

Offer sign-in five minutes before expiry without moving focus. The UI may
send a view name or a proposal route to `GET /v1/auth/login`. Only a
proposal's generated opaque id (`p-` and 12 lowercase hex digits) can
qualify a view. Both ends check the spelling. The daemon builds a local
`/ui/#…` destination and keeps it in the existing single-use, browser-bound
login (ADR 0103). The issuer and callback request do not carry the view.
Only a successful callback uses it. Refusals keep their fixed destination.

## Alternatives

A general return URL is unnecessary. Passing arbitrary fragments could
expose user input. Saving a draft across sign-ins would carry data across
an authentication boundary (ADR 0104).

## Consequences

No change to the session lifetime or the registered redirect URI. The UI
loads the proposal and diff under the new session's scopes. It neither
saves form values nor resubmits an approval. A new view or proposal id
format needs a matching change to the two lists and the API reference.

## Amendment (2026-12-23): return to a turn or dead letter (#2711)

History, diffs and the dead-letter list link to individual records. Both
ends now accept canonical main turn IDs and, for turns, the generated fork
IDs in diffs, including isolated trees. A custom fork name can contain
operator input, so it stays out of the login query.

For these two detail routes the fixed refusal page can keep the validated
fragment so its retry link starts a fresh login for the same record. A
callback gets the fragment only from a live pending login after the browser
binding matches, never from callback parameters. Missing, stale or reused
logins still give the bare refusal page. No browser storage is needed.

## Amendment (2026-12-24): extend a session without leaving the view (#2712)

Before expiry, offer the ordinary OIDC login in a separate tab with no
opener. A modal dialog keeps the original view inert until the user returns
and the original tab checks `GET /v1/auth/session`. The new tab receives
neither the route nor a draft. No session lifetime changes and nothing is
stored or passed between tabs by the UI.

Only the same opaque principal with the same scopes can resume the existing
view. Replace the CSRF token and deadline from the session response, keep
the original diff hash and return focus to the last edited reason. Neither
renewal nor a retry of the check submits a form. A failed authentication or
a change of principal or scopes clears the view as in ADR 0104.
