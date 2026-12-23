# API examples and coverage

[openapi.json](openapi.json) is the authoritative declared `/v1` operation,
parameter, request/response and error-schema inventory. The
[JSON reference](json.md) maps ordinary CLI commands to the exact API operation
they consume; each has an example in the [CLI reference](cli.md). This page
covers operations without a corresponding CLI command. It does not claim
that a documentation inventory exercises every endpoint's runtime behavior.

The request examples below are HTTP/1.1 request heads/bodies, not a shell
command to send a token to the public actor gateway. Send them to the actual
management API socket or its configured TLS port. Unix-socket access without
a bearer is full local authority; `--api-listen` requires a scoped bearer.
The browser authentication examples use the separate admin listener.

```sh
curl --unix-socket /owned/fixture/api.sock http://kronik/v1/health
```

Use only an owned fixture in a drill, and never put a real bearer in argv,
history or committed documentation.

Every mutation needs a `reason` containing at least one non-whitespace
character, even for a dry run. The daemon counts UTF-8 bytes (at most
4,096), not characters. Set `dry_run` to `true` to check a mutation
without applying it, except for fork replay and messages sent into a
fork. Neither supports dry runs. For fork messages, omit `dry_run` or
set it to `false`; `true` returns `BAD_REQUEST`.

## GET /v1/health

Observe this installation's actual engine, applied LSN and advertised gateway
address before selecting an upgrade/recovery point. This is management health,
not proof that a proposed component or a lost cluster member is safe. When the
last retention pass kept log segments past `[retention] history` for an open
turn, `retention_pin` names the turn (its execution id, and its actor and the
LSN of its begin, or the snapshot that holds it open) and the segments and
bytes kept; `kronik doctor` warns about it in its `retention` check. On a node
that ships, `ship` has how long the bucket has been behind and the LSN through
which it has the closed segments; `kronik doctor` warns in `ship_lag`.

```http
GET /v1/health HTTP/1.1
Host: kronik
```

## GET /v1/blobs/{hash}/content

A blob's bytes, streamed through the secret output matcher (`kronik blobs
get`), with their exact `Content-Length`; `X-Kronik-Blob-Size` is the blob's
own size. `offset` and `len` select a part of that output, which is the
blob's own bytes when it holds no secret value. A subject's blob needs
`pii:read`. The answer starts once the daemon has read the blob up to the
end of the part, to count and check it. A part of at most 1 MiB is sent
from that read; a larger one is read again as it is sent. A transfer that
stops before `Content-Length` is a failure.

```http
GET /v1/blobs/b3:4f1c09ab77e9d0c3b2a1f0e9d8c7b6a5f4e3d2c1b0a9f8e7d6c5b4a3f2e1d0c9/content HTTP/1.1
Host: kronik
```

## GET /v1/openapi.json

Retrieve the schemas served by the running binary before constructing a client
request. A stale source copy is not evidence of a new binary's actual surface.

```http
GET /v1/openapi.json HTTP/1.1
Host: kronik
```

## GET /v1/turns/{id}

Read the actual turn identified by branch and LSN. The response follows
[turn.schema.json](turn.schema.json), including its input/outcome/effect
projection and the caller's data visibility; it is not a mutation. An effect
that used a secret lists it in `secrets`: the secret's name, its version and
the first 8 hex characters of the version hash, never a value. A rotation
therefore shows as a higher version in the turns after it, while earlier turns
keep the version they used. `GET /v1/actors/{kind}/{key}/history` and the
trace of a turn carry the same field on their effects.

```http
GET /v1/turns/main%3A42 HTTP/1.1
Host: kronik
```

## GET /v1/foreign/{name}

Read one configured foreign actor's metadata before investigating a deployment.
This is not permission to inspect another application's container or filesystem.

```http
GET /v1/foreign/payments HTTP/1.1
Host: kronik
```

## POST /v1/proposals/{id}/request-approval

An agent can record a pending request and hand the returned exact human command
to an approver. This does not itself approve/promote the proposal or bypass
policy. Inspect the real diff first and give the observed evidence in `reason`.
Replace the illustrative proposal id with one from the actual installation.
Compare `request.diff_hash` with the hash you reviewed and, on a multi-shard
proposal, compare `request.cluster.windows` too. If either changed, review
the new diff before handing it over. Keep `--diff-hash` in `request.command`.
On `APPROVAL_DIFF_MISMATCH`, review the diff again before approving the new hash.

```http
POST /v1/proposals/p-7h3k2a9c1d0e/request-approval HTTP/1.1
Host: kronik
Content-Type: application/json

{"reason":"Please review the checkout response change and unchanged exact effects before promotion."}
```

## Required surface check

```sh
python3 scripts/check-doc-surface.py --binary target/debug/kronik
```

The checker inventories the actual binary's visible and hidden CLI leaf
commands using bounded `--help` calls, actual API method/path dispatch arms,
the generated OpenAPI operations, all current Kronik WIT functions, and the
authoritative error macro's code inventory. The real API source and declared
schema must agree in both directions; parameter names may differ, but their
path positions may not. Unsupported dispatch patterns fail explicitly rather
than silently reducing coverage.

It requires a syntactically valid CLI command example; an API schema plus a
documented CLI consumer or explicit HTTP example; a WIT usage example rather
than its declaration; and each error's typical cause/remediation example. The
CLI reference's `/metrics` table must list exactly the metrics of the
`kronik-metrics` catalog, each with the catalog's type and help text.
Empty/malformed inventories and missing coverage fail. The existing generated
document/schema checks remain required: this checker does not replace them or
exercise every endpoint's runtime behavior. Final API/WIT integration must
rerun it against the actual integrated binary and source.

## Fleet and event operations (M29-M30)

These operations are in the binary since `v0.4.1`. M29 (fleet control) and M30
(operational events and webhooks) are accepted since `v0.7.0` (see the wiki's
Project status). These examples do not independently verify the controller,
streaming authority or webhook delivery.

Use a configured owned fixture. A preview is not permission to send a real
one-time enrollment credential to an example URL. For shell request examples,
the surface check reads explicit `curl --request` and `--url` arguments; URLs
inside JSON payloads are not transport targets.

## GET /v1/fleet

Inspect durable local enrollment and derived admission before attempting a
change. `configured`, `admitting`, the durable phase and a recovery hint are
different facts; an unavailable admission source must not become `ready`.

```http
GET /v1/fleet HTTP/1.1
Host: kronik
```

## POST /v1/fleet/enroll

With the fixture's trusted controller CA, installation identity and scopes
already configured, preview the plan before real enrollment. The URL is the
owned fixture controller, not a replacement for its pinned trust configuration.
This request deliberately omits the optional one-time token and uses
`dry_run`; actual enrollment requires its approved private credential flow.

```sh
curl --fail --silent --show-error --unix-socket /owned/fixture/api.sock \
  --request POST --url http://kronik/v1/fleet/enroll \
  --header 'Content-Type: application/json' \
  --data-binary '{"url":"https://controller.example.test","reason":"preview owned fixture enrollment","dry_run":true}'
```

## POST /v1/fleet/revoke

Preview revocation of the owned fixture's fleet epoch. A preview result is
not evidence that active outbound authority was durably cancelled. Inspect
the actual subsequent status when performing a real authorized revocation.

```sh
curl --fail --silent --show-error --unix-socket /owned/fixture/api.sock \
  --request POST --url http://kronik/v1/fleet/revoke \
  --header 'Content-Type: application/json' \
  --data-binary '{"reason":"preview owned fixture fleet revocation","dry_run":true}'
```

## GET /v1/events

Read a bounded metadata-only operational page for an actual source:
`actor-native`, shard 0's, or on a cluster `actor-N` for a shard N above 0.
There is no `actor-0` or `metadata` source; asking for one answers
`400 BAD_REQUEST`. Each source has its own coordinate namespace; never derive
a global order by taking their maximum. Keep the returned `cursor` unchanged
with its installation and branch identity.

```http
GET /v1/events?source=actor-native&limit=100 HTTP/1.1
Host: kronik
```

An inventory/readiness failure is a failure, not an empty successful page.
So is a caller revoked while its page is prepared: the answer is the refusal,
such as `401 UNAUTHENTICATED` with the error JSON, never 200 with an empty body.
Honor an explicit retention gap instead of claiming all earlier events remain.

## GET /v1/events/stream

Open the SSE transport without a request body. An SSE `id` is the next resume
cursor; an event's `data.id` is its replay-stable operational identity. Persist
the former for reconnect and use the latter for consumer deduplication.

```http
GET /v1/events/stream HTTP/1.1
Host: kronik
Accept: text/event-stream
Content-Length: 0
```

Resume with the actual saved cursor in `Last-Event-ID`; that standard header
takes precedence over the query cursor. Do not manufacture a cursor or treat
an already-open stream as permanent authority after revocation.

An `event: error` frame carries the error JSON,
`{"error":{"code","message","hint","docs"}}` as an error response has it, and
ends the stream; it is not an operational event and never advances the resume
cursor. The daemon reports an early end this way before closing the body, so a
client that reaches EOF without either that frame or its own cancellation
should treat the stream as disconnected, not caught up.

## GET /v1/events/ws

Use a real WebSocket client after a successful authenticated upgrade. This
request head uses the RFC example client nonce, not a bearer credential.
The stream carries explicit cursor/gap information and per-source ordering,
not a global total order. On the admin listener, a handshake authenticated by
the session cookie needs the exact configured `Origin`; another or a missing
one is `SCOPE_MISSING`, not `101`. A bearer needs none.

```http
GET /v1/events/ws HTTP/1.1
Host: kronik
Connection: Upgrade
Upgrade: websocket
Sec-WebSocket-Version: 13
Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==
Content-Length: 0
```

A failure the daemon reports on this stream is one text message with the same
error JSON as the SSE `event: error` frame, not an operational event; the
connection then ends.

## GET /v1/events/schemas

Read the actual published registry before decoding operational event or cursor
frames. The current source identifiers are `kronik.event/v1` and
`kronik.events-cursor/v1`; a future incompatible format needs its own version.
The `docs/reference/events.schema.json` file is a separate publication
artifact, not a reason to regenerate historical event bytes.

```http
GET /v1/events/schemas HTTP/1.1
Host: kronik
```

## GET /v1/events/webhooks

Inspect the configured webhook's typed source cursor, enabled state, gap count
and stable failure code before considering replay. Successful local
inspection does not prove remote receipt or exactly-once application behavior.

```http
GET /v1/events/webhooks HTTP/1.1
Host: kronik
```

## POST /v1/events/webhooks/{name}/replay

For a configured `owned` fixture webhook, whose stream of the source
`actor-native` is `owned:actor-native` (the name `GET /v1/events/webhooks`
lists, with the colon encoded as `%3A` in the path), obtain a real
same-installation cursor and preview that retained boundary. The page is
bounded; this does not accumulate the entire journal in memory. No delivery
is asserted by this preview.

```bash
set -euo pipefail
curl --fail --silent --show-error --unix-socket /owned/fixture/api.sock \
  --request GET --url 'http://kronik/v1/events?source=actor-native&limit=1' |
  python3 -c 'import json,sys; page=json.load(sys.stdin); print(json.dumps({"cursor":page["cursor"],"reason":"preview owned retained webhook boundary","dry_run":True}))' |
  curl --fail --silent --show-error --unix-socket /owned/fixture/api.sock \
    --request POST --url http://kronik/v1/events/webhooks/owned%3Aactor-native/replay \
    --header 'Content-Type: application/json' --data-binary @-
```

For an earlier desired boundary, use its previously retained cursor from this
same installation/branch, not an invented actor LSN or metadata index. Validate
the actual preview, retention/gap status and authorization before choosing a
real durable rewind. Do not change event identity to hide duplicate delivery.


## M23 external-secret examples

These five examples are available since `v0.5.0` (M23 B2-B6).
Documentation parsing below is not evidence that an external provider works.

For an owned fixture only, the product configuration accepts this environment
backend definition:

```toml
[secrets.backends.demo-env]
type = "env"
allowed_refs = ["KRONIK_DEMO_API_KEY"]
```

Supply a dummy `KRONIK_DEMO_API_KEY` in that fixture daemon's environment
**before it starts**. The backend captures permitted environment values at
startup; changing a parent shell later does not update the running daemon's
snapshot. `allowed_refs` are prefixes that match at a `/` or `#` boundary:
`KRONIK_DEMO_API_KEY` covers that variable, not `KRONIK_DEMO_API_KEY_OLD`,
and no prefix captures the daemon's own `KRONIK_MASTER_KEY` or
`KRONIK_TOKEN`. Never use a production credential for this example.

## GET /v1/secrets/backends

Inspect actual backend IDs, kinds, bindings, `configured` and
`inventory_complete` before selecting a source. Configuration and complete
historical inventory are separate facts, not a provider health guarantee;
`last_success_ms`, `last_error_ms`, `last_error` and `uncached` say what
this node last heard from each external backend and which linked names it
would have to fetch.

```http
GET /v1/secrets/backends HTTP/1.1
Host: kronik
```

## PUT /v1/secrets/{name}/link

Preview binding a logical fixture name to the explicitly configured source and
permitted reference. This admin operation requires a nonblank reason.
A successful preview does not commit a link or activate a secret version.

```http
PUT /v1/secrets/demo-api-key/link HTTP/1.1
Host: kronik
Content-Type: application/json

{"backend":"demo-env","ref":"KRONIK_DEMO_API_KEY","reason":"preview owned fixture binding","dry_run":true}
```

## POST /v1/secrets/{name}/refresh

For a separately approved, committed fixture link, preview resolving its
source. The preceding dry-run link request alone does not establish that
precondition. Inspect the actual response; a preview is not evidence that a
new version became active.

```http
POST /v1/secrets/demo-api-key/refresh HTTP/1.1
Host: kronik
Content-Type: application/json

{"reason":"preview owned fixture refresh","dry_run":true}
```

## GET /v1/secrets/{name}/history

Read recorded version identities, source identities, phase and deletion
markers. Neither a `reserved` nor a `failed` row proves an activated value.
Historical replay must retain the recorded identity rather than silently
substitute the backend's current version. To see which version an actor's
effects used, read the actor's history: each effect lists the `name`,
`version` and first 8 hex characters of the `version_hash` in `secrets`, to be
matched with the rows here.

```http
GET /v1/secrets/demo-api-key/history HTTP/1.1
Host: kronik
```

## DELETE /v1/secrets/{name}/link

For an existing fixture link, preview returning the logical name to the
built-in source. This is an admin link mutation, not deletion of the remote
provider's value or proof that historical versions can be discarded.

```http
DELETE /v1/secrets/demo-api-key/link HTTP/1.1
Host: kronik
Content-Type: application/json

{"reason":"preview owned fixture unlink","dry_run":true}
```

## Admin listener, embedded UI and cluster observations: current surface

These operations are declared by the current generated OpenAPI and served
by its binary. They are absent from the published v0.3.0 binary. The browser
authentication operations (`/v1/auth/session`, `/v1/auth/login`,
`/v1/auth/callback` and `/v1/auth/logout`) are public OpenAPI operations on the
admin listener only. Every other `/v1` operation is served there as well,
through the same router and scope checks as on the Unix socket and TCP, so the
embedded UI is an ordinary API client
([ADR 0104](../adr/0104-admin-ui-as-a-public-api-client.md)). The listener also
answers `/metrics` and `/healthz`. These two paths accept only `GET`; the
embedded assets accept `GET` and `HEAD`. Other methods on these paths return
405 `METHOD_NOT_ALLOWED` with `Allow: GET` or `Allow: GET, HEAD`, respectively.

A browser drives the sign-in flow. The examples show the request heads the
daemon must receive, not an invitation to automate a login. Cookie mutations require
the session's exact CSRF token and the configured Origin, and a cookie
`/v1/events/ws` handshake requires the configured Origin; a bearer supplied
explicitly wins, and cookie credentials never gain the Unix socket's local
identity. Never put a real bearer, session cookie, CSRF token or provider
credential in argv, history or committed documentation.

## GET /ui

The admin listener's embedded administration page. Static assets are never
mounted on application routes, and an ordinary `/v1` client never needs them.

```http
GET /ui HTTP/1.1
Host: kronik
```

## HEAD /ui

The same asset's headers without the body, for cache revalidation.

```http
HEAD /ui HTTP/1.1
Host: kronik
```

## GET /ui/

The trailing-slash alias of the embedded administration page.

```http
GET /ui/ HTTP/1.1
Host: kronik
```

## HEAD /ui/

The alias's headers without the body.

```http
HEAD /ui/ HTTP/1.1
Host: kronik
```

## GET /ui/app.css

The embedded administration page's stylesheet.

```http
GET /ui/app.css HTTP/1.1
Host: kronik
```

## HEAD /ui/app.css

The stylesheet's headers without the body.

```http
HEAD /ui/app.css HTTP/1.1
Host: kronik
```

## GET /ui/app.js

The embedded administration page's script.

```http
GET /ui/app.js HTTP/1.1
Host: kronik
```

## HEAD /ui/app.js

The script's headers without the body.

```http
HEAD /ui/app.js HTTP/1.1
Host: kronik
```

## GET /ui/icon.svg

The embedded administration page's icon.

```http
GET /ui/icon.svg HTTP/1.1
Host: kronik
```

## HEAD /ui/icon.svg

The icon's headers without the body.

```http
HEAD /ui/icon.svg HTTP/1.1
Host: kronik
```

## GET /v1/auth/login

Begin the browser's OIDC authorization-code flow with PKCE, state and nonce.
The answer is a `303` redirect to the configured issuer's authorization
endpoint; the browser transaction is bound server-side. This requires an
admitted authentication profile on the admin listener. When sign-in cannot
start, the answer is still `303`, to `/ui/?sign_in=refused`, and the daemon
logs the class `unavailable`. The body is not the error JSON.

For example, `GET /v1/auth/login?view=proposals%2Fp-012345abcdef` asks the
callback to return to `/ui/#proposals/p-012345abcdef` on success. The optional
`view` is a UI view name (`history`, `turn`, `proposals`, `deadletters`,
`deployments` or `cluster`) or one of these detail routes:

- `proposals/p-` followed by 12 lowercase hex digits.
- `turn/main:12` or `deadletters/main:12`, for example
  `GET /v1/auth/login?view=deadletters%2Fmain%3A12`. Use the turn's positive
  decimal LSN, with the shard number before it on shards above zero
  (`main:7:12`).
- `turn/` followed by a generated fork turn ID, including isolated replay
  (`turn/p-012345abcdef:r12.0`). The fork name must be `p-`, `v-` or `f-`
  followed by 12 lowercase hex digits.

`view` is not a URL. An absent, repeated or unknown view falls back to
`/ui/`. The issuer never receives the view.

```http
GET /v1/auth/login HTTP/1.1
Host: kronik
```

## GET /v1/auth/callback

The address the configured issuer redirects the browser back to. The daemon
consumes the provider's single-use code together with the browser-bound state,
and on success installs the opaque session cookie with the `303` answer. A
refusal is the same status, with `Location: /ui/?sign_in=refused` and no
session cookie. A refused login or a refusal after the callback matches
the live browser-bound login keeps a validated turn or dead-letter route
as a fragment for retry, for example `/ui/?sign_in=refused#turn/main:12`.
The location never contains the authorization code or state. The daemon
logs one class and nothing from the request:
`no_binding` (no mapping, or the mapped token is missing or revoked),
`expired_or_reused` (the login expired, was already used, or does not match
this browser), or `provider_error` (the provider denied the login, or its
token could not be verified). A caller that has not been redirected by the
actual provider has no code or state a callback would accept.

The callback reads `code`, `state`, `error` and `iss`. If present, `iss` must
match the configured issuer exactly. Kronik ignores other parameters such as
`session_state` and `client_info`, but rejects any repeated parameter name,
including names that match after percent decoding.

```http
GET /v1/auth/callback HTTP/1.1
Host: kronik
```

## GET /v1/auth/session

On the admin listener, `authenticated` describes the caller. `oidc_enabled`
reports whether browser sign-in is available, even for an anonymous caller.
`oidc_reason` is `null` when sign-in is available and otherwise explains why
it is not (for example, `not_configured`).

### Anonymous

Without a credential the caller has no principal or scopes.

```http
GET /v1/auth/session HTTP/1.1
Host: admin.example.test
```

```json
{
  "authenticated": false,
  "oidc_enabled": true,
  "oidc_reason": null,
  "principal": null,
  "identity": null,
  "scopes": [],
  "csrf_token": null,
  "expires_at_ms": null
}
```

### Ordinary scoped bearer

An explicit bearer takes precedence over a session cookie. An invalid bearer
does not fall back to the cookie. A valid ordinary token supplies its principal
and live scopes, but `identity`, `csrf_token` and `expires_at_ms` are `null`.
Bearer-authenticated writes do not need a CSRF token.

```http
GET /v1/auth/session HTTP/1.1
Host: admin.example.test
Authorization: Bearer <scoped token>
```

```json
{
  "authenticated": true,
  "oidc_enabled": true,
  "oidc_reason": null,
  "principal": "token:reader",
  "identity": null,
  "scopes": ["read"],
  "csrf_token": null,
  "expires_at_ms": null
}
```

### Browser session

The session cookie supplies an opaque principal and the mapped token's live
scopes. `identity` holds the verified OIDC issuer and subject, or `null` if
erased. Only a browser session supplies `expires_at_ms` (Unix milliseconds)
and `csrf_token`. For cookie-authenticated writes, send that token as
`X-Kronik-CSRF` along with the exact configured `Origin`.

```http
GET /v1/auth/session HTTP/1.1
Host: admin.example.test
Cookie: __Host-kronik-session=<session cookie value>
```

```json
{
  "authenticated": true,
  "oidc_enabled": true,
  "oidc_reason": null,
  "principal": "oidc:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
  "identity": {"issuer": "https://idp.example.test", "subject": "reviewer"},
  "scopes": ["read", "approve"],
  "csrf_token": "<session CSRF token>",
  "expires_at_ms": 1800000000000
}
```

## POST /v1/auth/logout

Revoke one browser session. The cookie answer requires the session's exact
CSRF token and the configured Origin; the reason is required and recorded.
The session stays valid until this committed answer, and a revoked cookie is
never resurrected by a retry.

```http
POST /v1/auth/logout HTTP/1.1
Host: kronik
Content-Type: application/json
Origin: https://admin.example.test
X-Kronik-CSRF: <the session's exact csrf_token>

{"reason":"close this browser session"}
```

## GET /v1/auth/config

The durably admitted authentication profile's audit source, digest and
activation status: whether a profile is enabled and whether the running
admin listener's browser authentication is actually active, with the typed
reason when it is not. This is configuration state, not a provider health
check.

```http
GET /v1/auth/config HTTP/1.1
Host: kronik
```

## PUT /v1/auth/config

Admit a typed authentication profile, or `null` to disable browser
authentication explicitly. The profile names the HTTPS issuer, the client id
and a redirect URI ending in `/v1/auth/callback`, and maps verified subjects
to existing token names. A dry run prepares and digests the profile without
committing it; a committed change that the running listener cannot apply
until a restart reports `restart_required` and stays inactive until then.

```http
PUT /v1/auth/config HTTP/1.1
Host: kronik
Content-Type: application/json

{"config":{"issuer":"https://idp.example.test","client_id":"kronik-admin","redirect_uri":"https://admin.example.test/v1/auth/callback","bindings":[{"subject":"operator@example.test","token":"operator-ro"}]},"reason":"admit the owned fixture's OIDC profile","dry_run":true}
```

## GET /v1/cluster/status

The installation's actual cluster observation. A native installation answers
`{"member": false}`. The leader of a cluster (M16 phase A) answers with its
member's view in the member shape of the schema: shard 0's term, leader,
commit index and configuration, and the members it knows. Its own row in
`members` has its engine, clock, free disk and hosted groups; another
member's row has them null, and its `groups` empty, because the leader does
not observe them. Followers run no API; `kronik cluster status` asks any
member over the cluster port.

```http
GET /v1/cluster/status HTTP/1.1
Host: kronik
```
