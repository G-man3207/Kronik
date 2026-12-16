# 0008. The MCP server: rmcp over the in-process API

- **Status:** Accepted
- **Date:** 2026-10-25
- **Updated:** 2026-12-04 (rmcp at 3.10.0; the four deferred tools and the
  guide resource exist), 2026-12-05 (what `/mcp` checks of `Host` and
  `Origin` over TCP), 2026-12-12 (the scopes of `rollback`'s two branches)

## Context

The build brief ("Agent interface: API, CLI and MCP") asks for `kronik
mcp` on stdio and Streamable HTTP on the API listener, built with the
official Rust MCP SDK "if it is sufficient", with the tools of its table and
resources for concepts, the WIT, the error catalog, the configuration and
`AGENT_GUIDE.md`. The CLI and MCP are thin layers over the same JSON API, so
agents get the same results and the same stable error codes as humans.

The MCP specification changed under us. Revision 2026-07-28 drops the
`initialize` handshake and sessions: every request carries its protocol
version and capabilities in `_meta.io.modelcontextprotocol/*`, which
Streamable HTTP mirrors into headers (`MCP-Protocol-Version`, `Mcp-Method`,
…). Clients that still speak the initialization-based revisions (2024-11-05
to 2025-11-25) must keep working, through the fallback rules in the spec's
versioning page.

The official SDK is `rmcp`. At 3.7.0 (2026-10-22) it implements every
revision up to 2026-07-28 with the backward-compatible fallback, a
`StreamableHttpService` (a tower service) with a stateless mode
(`NeverSessionManager`, no `Mcp-Session-Id`) and JSON responses, a stdio
server transport, and a Streamable HTTP client over a Unix socket. It is
Apache-2.0, and its dependencies (`schemars`, `chrono`, `tokio-util`,
`tokio-stream`, `sse-stream`, `tower-service`, `uuid`, `rand`, …) pass
`cargo deny` without changes to `deny.toml`. It depends on tokio's `rt`
and `time` features and spawns tasks internally.

## Decision

- **rmcp, pinned exactly** (`=3.7.0`; `=3.10.0` since 2026-11-13,
  amendment 2026-12-04): following the protocol, its
  revisions and their fallbacks is the SDK's job. An upgrade is a reviewed
  change that reruns `crates/kronik/tests/mcp.rs`.
- **One implementation.** `kronik-mcp` implements `rmcp::ServerHandler`
  over the in-process `kronik_api::Api`: each tool call is an `ApiRequest`
  with the caller's token id, so results, dry runs, `REASON_REQUIRED` and the
  error JSON (`code`, `message`, `hint`, `docs`) are the API's. A tool result
  is the API response as `structuredContent`. A failed call is a result with
  `isError` and the stable error JSON, not a protocol error; only an unknown
  tool is one. `explain` and the concept and error-catalog resources read
  `kronik_core::explain`, as `kronik explain` does.
- **Streamable HTTP at `/mcp` on the API listener.** `kronik_api::server`
  gained `serve_with(listener, api, mount)`: requests to the mount's path go
  to a handler that gets the caller's token id (`SO_PEERCRED` now, tokens in
  M5) and the request with its body read under the API's size limit.
  Responses became a boxed body so that a mount may stream. `kronik-mcp`'s
  `mount` wraps the `StreamableHttpService`: stateless, JSON responses, no
  SSE keep-alive. It passes the token id to the handler through the request
  extensions.
- **`kronik mcp` is a protocol-level proxy.** It serves MCP on stdio with
  rmcp and answers each request with the daemon's answer, through an rmcp
  client on the API socket. Each side negotiates its own protocol revision
  with rmcp, so a host on any supported revision works, and no tool logic
  lives in the CLI.
- **Schemas and scopes.** Every tool has a hand-written input schema
  (mutations require `reason` and accept `dry_run`) and an output schema
  that admits the stable error object. Every tool records the scope it needs
  in `_meta["kronik/scope"]` and in its description (`rollback`: see the
  [amendment of 2026-12-12](#amendment-2026-12-12-the-scopes-of-rollbacks-two-branches)).
  Enforcement comes with M5 tokens: the API checks the scope of every route,
  and MCP calls go through the API as the caller.
- **Shell, not core.** `kronik-mcp` serves HTTP like `kronik-api`'s server
  module (ADR 0004 §3). rmcp's tasks and timers run on the daemon's tokio
  runtime; nothing in the deterministic core or the simulator uses them.

## Alternatives

- **Implementing the protocol subset ourselves.** The subset we need is
  small, and it would avoid ~100 crates. But it would mean the 2026-07-28
  per-request metadata and header mirroring, the initialization-based
  fallback, and following the spec as it moves, for both the server and the
  bridge. The SDK already does this.
- **rmcp's model types only**, with our own dispatch: still pulls in rmcp's
  non-optional tokio `rt`/`time` and `chrono`, and leaves the protocol
  handling to us.
- **A byte-level stdio bridge** (stdin lines to `POST /mcp`): it would have
  to derive `MCP-Protocol-Version` and `Mcp-Method` headers per message, and
  remember the negotiated revision for older clients. The rmcp proxy is the
  same size and stays correct across revisions.
- **MCP over the socket with stdio framing** (allowed by the 2026-07-28
  spec for custom transports): one more transport for clients to support;
  Streamable HTTP is what hosts speak.

## Consequences

- An agent gets the same tools on stdio (`kronik mcp`) and HTTP (`/mcp`),
  answered by the same code, with the CLI's error codes and hints.
- The tools whose API endpoints do not exist yet are not listed:
  `trace_turn` (no trace endpoint), `send_to_fork` (no endpoint for messages
  into a fork) and `request_approval` (no pending-approval record), and
  there is no `AGENT_GUIDE.md` resource until the guide exists. Each one
  arrives with its endpoint or document. (All four exist now: amendment
  2026-12-04.)
- When TCP with tokens arrives (M5), the rmcp host and origin allowlists
  must be configured for the listener's names; on the Unix socket only
  `localhost` is accepted, which is what the bridge and rmcp's Unix-socket
  client send. (Replaced for TCP by the amendment of 2026-12-05: no `Host`
  allowlist, and a request that carries `Origin` is refused.)
- rmcp's minor releases have changed its API. Pinning keeps the protocol
  behavior fixed between reviewed upgrades.

## Amendment (2026-12-04): rmcp 3.10.0, and the tools and the guide that arrived

- **The pin.** The workspace pins `rmcp = "=3.10.0"` (`Cargo.toml`), since
  2026-11-13. Before 3.9.0, rmcp's Streamable HTTP clients, which `kronik
  mcp` uses on the Unix socket, read a response body into memory without a
  limit
  ([RUSTSEC-2026-0462](https://rustsec.org/advisories/RUSTSEC-2026-0462)),
  so 3.9.0 is the floor. The releases since 3.7.0 needed no change in
  Kronik. The pin stays exact, and an upgrade is still a reviewed change.
- **The deferred tools.** `trace_turn`, `send_to_fork` and
  `request_approval` are listed, each over the endpoint that arrived for it
  (`crates/kronik-mcp/src/tools.rs`): `GET /v1/turns/{id}/trace`, `POST
  /v1/forks/{fork}/actors/{kind}/{key}/messages` and `POST
  /v1/proposals/{id}/request-approval`.
- **The guide.** `kronik://agent-guide` is a resource
  (`crates/kronik-mcp/src/resources.rs`): `docs/AGENT_GUIDE.md`, embedded in
  the binary (`AGENT_GUIDE` in `crates/kronik-core/src/explain.rs`), the
  same text as `kronik explain agent`.

## Amendment (2026-12-05): what `/mcp` checks of `Host` and `Origin` over TCP

The Consequences said that once TCP arrived, the rmcp host and origin
allowlists must be configured for the listener's names. TCP arrived with
M5 (`server.api_listen`), and `mount_for_tcp`
(`crates/kronik-mcp/src/lib.rs`) disabled the `Host` allowlist instead and
set no origin allowlist, with no decision recorded. The maintainers ruled
on 2026-12-05 (#1100), and this replaces that sentence for TCP:

- **`Host` is not checked over TCP.** `mount_for_tcp` keeps
  `disable_allowed_hosts()`. rmcp's `Host` check guards against DNS
  rebinding, where a browser lends a page its ambient credentials. The
  API's TCP listener has none to lend: `serve_connection` refuses a request
  without `Authorization: Bearer` before it reaches the mount, the listener
  reads no cookie, and the API sends no CORS headers. The admin listener,
  which has the OIDC session cookie, does not mount `/mcp`. The names the
  API is reached by are the operator's, so an allowlist would be
  configuration with nothing to protect.
- **A request that carries `Origin` is refused over TCP.** `mount_for_tcp`
  also calls `enforce_origin_validation()` with an empty list, so a request
  with an `Origin` header, whatever its value, gets 403 from rmcp, and one
  without it passes. MCP's Streamable HTTP transport asks servers to
  validate `Origin`. No MCP client outside a browser sends one, and without
  CORS no browser client could use the endpoint anyway. The check keeps
  browsers out if the listener ever gains ambient credentials.
- **The Unix socket is unchanged**: loopback `Host` names only.
- The fleet control connection (ADR 0105), which the node opens to its
  controller, serves the same mount as TCP, so the same checks hold there.

`the_endpoint_checks_origin_over_tcp_and_host_on_the_socket`
(`crates/kronik/tests/mcp.rs`) fails if `/mcp` over TCP checks `Host` or
serves a request that carries `Origin`, or if the socket serves a `Host`
that is not loopback. The security guide's API access section says what the
TCP listener checks, and why.

## Amendment (2026-12-12): the scopes of `rollback`'s two branches

`rollback` is two API routes. A switch back is
`POST /v1/deployments/{epoch}/rollback`, which needs `promote`. With
`by_replay: true` it is `POST /v1/deployments/{epoch}/rebase`, which needs
`propose`, and `pii:read` because the rebase replays on full data; it does
not need `promote`. The generated sentence "Requires the `promote` scope."
told a host that `promote` covered both, so a token minted from the tool
metadata could switch production back and could not start the replay
(#1625).

`_meta["kronik/scope"]` stays one string, `promote`, the switch back's
scope: hosts read it as a single scope, and the switch back is the call
without options. `rollback`'s description does not get the generated
sentence. It states both: "A switch back requires the `promote` scope.
`by_replay` requires the `propose` and `pii:read` scopes instead". Every
other tool is one route and keeps the generated sentence.
`rollback_names_the_scopes_of_both_branches` (`crates/kronik-mcp`) fails
if the rollback text ends with the generated sentence again, and
`tools_and_resources_take_the_tokens_scopes` (`crates/kronik/tests/mcp.rs`)
calls each branch with exactly the scopes the text names.

## Clarification (2026-12-16): advice and dispatch must agree

Validate `by_replay` as a boolean and `mode` and `threads` against the
rebase schema before choosing a route. Refuse rebase arguments without
`by_replay: true`. Treating malformed input as a missing option could turn
a request for a proposal into a live switch (#1357, #1718).

A dry run of `propose_change` stores neither proposal nor diff. Even if it
returns an id and an outcome, `next` only suggests repeating the call
without `dry_run` (#1719). For a saved proposal, keep the masked-turn
warning in the approval command as shell syntax so the command still runs
([ADR 0031](0031-pii-masked-approval-floor.md)).
