# 0104. The embedded admin UI is only a public API client

- **Status:** Accepted
- **Date:** 2026-10-30
- **Updated:** 2026-12-04 (what the cluster-status route answers), 2026-12-20
  (what the three-member cluster gate requires)

## Context

M27 adds human review to the same verification loop used by CLI and MCP. I10
requires one binary; I12 requires ordinary scopes, reasons, dry runs and stable
errors. A second server-side business layer or frontend build chain would add
security and maintenance work without changing that loop. M27 also depends on
the M10 API and actual M16 cluster status, not invented browser fixture data.

## Decision

The `ui/` directory contains native HTML, CSS and JavaScript. The new
`kronik-ui` crate embeds their exact bytes at compilation, with explicit routes
for `/ui`, `/ui/`, `/ui/app.js`, `/ui/app.css` and `/ui/icon.svg`. There is no asset server,
frontend framework, CDN, runtime JavaScript dependency or extra application
port. Only the existing admin listener mounts the assets and same-origin `/v1`
transport. The application gateway and ordinary API listeners do not mount UI
assets. Their actual GET/HEAD operations and MIME types, alongside authentication
transport operations, are documented in OpenAPI as admin-listener-only. Browser
network coverage does not silently exclude assets from this public surface.

The browser calls ordinary published APIs for actors/history, turn detail and
causal trace, proposals/diffs, approve/promote, dead letters/resend, deployment
timeline and cluster status. Server-side policy and PII projection remain the
same as CLI/MCP. The UI shows responses, effects, state and per-target grounding
rather than an aggregate confidence alone. Missing cluster integration is an
actual API error, never a synthetic healthy status (amendment 2026-12-04).
Mutation forms require an explicit reason, expose dry-run, and disable
unavailable scopes with explanation; the server remains the final authority.

Use native landmarks, headings, links, labels, buttons, details and tables.
Navigation moves focus to the view heading; loading/results/errors are announced.
Keyboard focus is visible, targets remain usable at narrow widths and contrast
meets AA. Every untrusted product value is inserted as text, not HTML. No product
value, credential or PII is written to URL parameters, localStorage,
sessionStorage, IndexedDB, service workers or offline caches. Displayed data is
cleared on logout/authentication failure and replaced on view navigation.

OIDC sessions follow ADR 0103. An optional ordinary bearer can be entered in a
password control and kept only in memory; it is sent only in Authorization,
with cookie credentials omitted. Discarding it in the UI does not revoke the
ordinary token. Cookie writes send session CSRF plus exact Origin. Responses
are `no-store`, with `nosniff`, no-referrer, same-origin isolation and a CSP
allowing only local scripts/styles/connections and no framing or HTML base URL.

Acceptance observes an actual Chromium browser, not only source strings or
copied operation lists. Collect the browser's real product/auth network
operations, match each against generated OpenAPI, and require all specified
view/mutation surfaces to have been observed. Run installed axe-core WCAG2A,
WCAG2AA, WCAG21AA and WCAG22AA rules on every required view, plus explicit
keyboard/focus checks and PII-denied principal checks. A real local TLS
OIDC-code issuer verifies protocol/identity behavior; it does not supply a real
human or integrated-cluster acceptance by assertion.

The API mutation table and real CLI audit consumers reuse the same owned
TLS/code/PKCE/JWT provider in `scripts/e2e-ui-oidc.py`. Prepare Python 3.11+ with
`scripts/requirements-oidc-tests.txt` (cryptography and its pinned
closure), following `CONTRIBUTING.md`; tests use `KRONIK_TEST_PYTHON` and never
download packages or rely on ambient imports. CI scopes that prepared runtime
to its existing Cargo test step, not unrelated SDK/action Python callers.
Their private, finite fixture uses genuine cookie sessions for logout and
ordinary administration for profile changes, retaining the exhaustive write
classification, reason/dry-run and exact audit checks without a mock identity
or a production test-only authenticator.

`e2e-ui-oidc.py --stream-auth-only` is a separately labelled, finite consumer
of the ordinary cookie-authenticated SSE/WebSocket endpoints. It reuses the
same provider, embedded UI login, browser and public OpenAPI/network
observation. Real ordinary token operations supply actual public event
identities: both streams receive the pre-logout event, but not a distinct
event appended after the self-logout ACK. Revoked-cookie reconnects and a
separate real read-only OIDC login must be denied before any feed. Older
already-admitted frames may finish; no graceful-close code, browser Ping API
or global rollback is assumed. Native uses the actual `actor-native` source;
an explicitly owned live fixture must provide the actual metadata source,
including a member with zero actors, never an invented actor or node zero.
This focus never deploys a guest, invokes a fork/model/body/kernel path, or
requires approval/key-fault/recovery capabilities. Its result always says
`full_acceptance: false`; it neither replaces the unchanged full M27 fixture
nor resumes any authoritatively stopped dependency work. Execute with the
prepared interpreter and existing isolated, resource-bounded browser runner;
source availability alone is not runtime evidence.

## Alternatives

- A frontend framework/bundler: no required interaction justifies it.
- A server-side UI business API: duplicates existing public behavior and risks
  weaker scopes, policy, grounding or PII enforcement.
- Serving on the application gateway: exposes an operator surface to app users
  and violates the specified admin-listener boundary.
- Static operation-list comparison alone: cannot prove which requests a browser
  actually makes or that the required views and transitions work.

## Consequences

The normal single-binary packaging includes the app without an asset install
step. An accessible native implementation is small enough to review directly.
Browser and accessibility packages are acceptance-only tools, not product
runtime dependencies. Human review, public M10 flow and actual integrated
cluster status must be recorded separately and cannot be fabricated by the
synthetic fixture or a green unit test.

## Amendment (2026-12-04): what the cluster-status route answers

The Decision says that missing cluster integration is an actual API error.
`GET /v1/cluster/status` does not answer one: it answers 200 on every node,
with that node's real observation.

- A node that is not a member of a cluster, as every native installation is,
  answers `{"member": false}` (the route in `crates/kronik-api/src/lib.rs`).
  That is not a synthetic healthy status: it claims no member, term or
  leader. [ADR 0162](0162-member-seams-wait-for-a-member-runtime.md) removed
  the member seam that nothing installed and kept this answer (#336).
- Since M16, `Api::with_cluster` takes a `ClusterStatus`, and `kronik serve`
  installs it on the member that leads shard 0, whose API is the cluster's
  (`Cluster::status_fn`, `crates/kronik/src/serve.rs`). That member answers
  its real report in the member shape of
  `docs/reference/cluster-status.schema.json`
  ([ADR 0162](0162-member-seams-wait-for-a-member-runtime.md), amendment
  2026-12-04; [ADR 0169](0169-a-leader-runs-the-whole-node.md)).

The UI's cluster view (`clusterView` in `ui/app.js`) shows what the route
answers and adds no status of its own, so the rest of the paragraph holds.

## Amendment (2026-12-20): what the three-member cluster gate requires

The maintainers decided in #2008 that the browser acceptance's cluster gate
(`clusterGate` in `scripts/test-ui-browser.cjs`) requires only what the
member that answers `GET /v1/cluster/status`, the leader of shard 0,
observes itself. The gate and the schema date from before M16, and the gate
required boot ids, incarnations and every member's disk, clock and hosted
groups, for which M16 has no producer.

- **From the API member's answer** the gate requires the cluster id, the
  local member id, the metadata durable index, an applied configuration epoch
  and no active barrier; at least three distinct members that are `ACTIVE`,
  live and ready, at distinct addresses, with the metadata lag of each peer;
  for the metadata group and every shard a leader that is a member, its term,
  three or more voters, no learners, no backfilling and the local replica's
  indexes, with `under_replicated` false for a group the member leads and
  null for one it follows; and its own row's engine, clock, free disk,
  observation age and hosted groups.
- **May be null:** boot ids, incarnations and the registration index of every
  member, and the other members' engine, clock, free disk and observation
  age. Another member's `groups` is empty: the published contract has no
  null for it, so the schema says that an empty list there is unobserved.
- **Membership, leadership and replication** come from the members' own
  reports. The runner asks every member for its `kronik cluster status
  --json` twice, through one owned capability per member in the live
  fixture's `member_status_commands`. The reports must name the same cluster
  and members and agree on every group's leader and term, each group's
  leader must report it not under-replicated, and every voter's later report
  must have the group caught up to what its leader had committed in the
  earlier one.
- **The browser** must show the API member's answer as the route gave it,
  each null as `null`.

`e2e-ui-oidc.py --cluster-only` runs only this gate, after an OIDC sign-in,
against a live fixture that is a member of a cluster. Its result says
`full_acceptance: false`: with the single-node run up to the gate, it is the
evidence for M27 on a cluster. No boot id is synthesized and no other
member's groups are filled in from the placement.
