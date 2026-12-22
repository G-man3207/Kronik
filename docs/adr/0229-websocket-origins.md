# 0229. Check WebSocket origins at the gateway

- **Status:** Accepted ([maintainer decision on #2543](https://github.com/G-man3207/Kronik/issues/2543#issuecomment-7968312062))
- **Date:** 2026-12-22

## Context

A browser can open a WebSocket from another site with the user's cookies.
An actor that checks the cookie but not the page's `Origin` can give that
site access to the user's session. The gateway already checks the handshake
before admitting the open as a root input ([M24 §5.3](../design/m24-connections.md#53-opening-a-websocket)).

## Decision

Accept a missing `Origin` for non-browser clients. Otherwise require one
HTTP or HTTPS origin. Compare its host case-insensitively and its port
numerically with `Host`, filling in omitted ports on both sides from the
origin's scheme. Do not compare the scheme with the gateway transport:
a reverse proxy may terminate TLS.

`[gateway] websocket_origins` lists additional origins by exact string
match, including the scheme. `"*"` allows any origin. A disallowed origin,
`null`, malformed input or multiple `Origin` headers get 403
`WEBSOCKET_ORIGIN_REFUSED` before any actor runs or turn is recorded.
This is an admission setting like `trusted_proxies`, not recorded actor
behavior. The actor can still narrow the policy. SSE is unchanged and
previews do not take connections.

## Alternatives

Leaving the check to each actor or making it opt-in leaves applications
unprotected by default. Per-route settings would require changing the
actor interface and all four SDKs.

## Consequences

A proxy must preserve the public `Host` or the operator must list the
public origin. A separate frontend also needs an entry. Each entry applies
to all WebSocket routes, so a gateway serving cookie-authenticated apps
must not allow `"*"`. The check does not authenticate clients.
Gateway tests check refusal without a turn; the daemon test exercises a
cookie-authenticated actor with trusted and untrusted pages.
