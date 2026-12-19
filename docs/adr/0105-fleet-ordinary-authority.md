# 0105. Fleet enrollment uses an ordinary principal and an outbound connection

- **Status:** Accepted
- **Date:** 2026-10-31
- **Updated:** 2026-12-19 (a local policy vetoes a promote through the tunnel)

## Context

M29 must reach installations behind NAT without another listening port or a
privileged remote command API. The controller is an untrusted request origin,
not an issuer of local scopes, policy, credentials or CA configuration. M10's
ordinary API and M16's original execution/principal admission remain the
security boundary. Audit records describe operations; their issuer text is not
an authorization credential.

## Decision

- `fleet enroll URL --token ONE_TIME --reason ...` uses the locally configured
  canonical controller origin, realm CA, installation/node/cluster identity and
  exact ordinary scopes. The controller cannot replace those values through a
  reply, redirect, cookie or request header. Prefer `--token-stdin` or an owned
  `--token-file` to avoid an argument in shell history and process listings.
  An ordinary API bearer is never an implicit enrollment credential.
- Before the first enrollment request, persist the installation's owned leaf key,
  CSR and public request identity. Use the existing host identity library and
  secure-file/KeySource custody; do not generate a production root CA or send a
  private key to the controller. Host-only identity dependencies stay optional
  in Core and out of default WASI guest graphs.
  Private leaf and enrollment-body buffers use the existing B1 zeroizing Bytes
  owner; secure-write buffers stay guarded through deferred I/O and failure.
- Trusted server TLS admits the one-time enrollment exchange. The returned client
  certificate must match the exact CSR key, request, enrollment epoch and local
  identity, and pass trusted-chain/client-auth checks before activation. Pure
  DER/protobuf validation is structural validation, not a CA or signature proof.
- A lost reply resumes only the same durable request/CSR identity. It does not
  resend the bootstrap token or turn token rejection into permissive reuse.
  `Requested` recovery is not an ordinary command authority: the original
  enrollment caller's lease remains required through the certificate/body wait
  and final activation enqueue. A new explicit recovery request uses its own
  ordinary authorization, never upgrades the old job. Dry-run generates no key,
  consumes no credential, changes no durable authority and contacts no controller.
- Fleet control state is `AuditEvent.operation` 5 (`FleetState`); installation
  identity is operation 6. Existing record kinds and fields 1–4 are unchanged.
  These are bounded typed public authority facts, not JSON in `details`.
  Free audit reasons still use the shared scrubber or are withheld when secret
  inventory is unavailable. Secret spelling must not change public identities,
  schema names, origins, certificate bindings or numeric positions.
- Activation creates an ordinary local TokenStore credential bound to the exact
  durable fleet request, enrollment epoch and scopes. Its new local bearer has
  owned 0600 restart custody; it is not a disk mirror of an external secret.
  Managed scopes use the versioned strict BLOB format with required matching
  provenance. Ordinary scope TEXT is unchanged. Missing/mixed provenance is
  rejected, and the old TEXT-only reader must fail closed before a grant.
- The installation initiates the authenticated outbound connection. Unary,
  SSE and WebSocket requests use ordinary API capture, scopes, policy and audit;
  controller-supplied credentials/cookies do not replace the captured local
  principal. There is no fleet-only privileged dispatcher.
- All composed revocations use one publication fence. A bounded synchronous
  final mutation enqueue under the original lease is the admission point;
  capacity/body/network/ReadIndex waits occur outside that fence. Recheck exact
  durable authority after those waits. A leader receiver resolves current
  authority from the original principal/version proof, not serialized scopes.
- Revoke durably publishes `Revoked` and fences old channels, queued requests and
  new final admissions before acknowledging success. Preserve the certificate's
  enrollment epoch on revoke; only a new enrollment advances it. Active phase,
  request identity and control revision also participate in admission, so a
  delayed old reply cannot reactivate a revoked request. A specifically owned,
  already-admitted revoke may finish its durable completion, not issue new
  authority. Already-admitted effects may finish; revocation is not global undo.

## Alternatives

- Incoming fleet ports or a second control framework: unnecessary reachability
  and authorization surfaces.
- Requiring a manually provisioned client key/certificate for normal bootstrap:
  excludes the one-time enrollment workflow without improving local custody.
- Controller-issued local scopes, a cached Caller, or audit issuer/action text as
  authority: bypasses current ordinary policy and revocation.
- Incrementing the certificate-bound epoch on revoke: invalidates the retained
  certificate's own binding and makes a valid Active → Revoked transition fail.

## Consequences

The local CLI/API remains useful when the controller is unavailable. Rotation,
restart, recovery and revocation are explicit durable transitions. A private
controller fixture is evidence tooling, not a commercial controller product.

`scripts/e2e-fleet.py` exercises a supplied real binary with private internal
Docker LAN/router/WAN networks and actual SNAT, no published ports. The native
scenario passed enrollment, wrong-CA and wrong-binding rejection, lost reply,
restart, revoke/re-enroll, scope parity, ignored higher remote credentials and
native SSE/WebSocket traffic. This source/native proof is not an external audit
or proof of the complete member/leader final-admission path; that path requires
its own real race evidence before a whole M29 acceptance claim.

An earlier narrow native byte-body/B6 cohort independently rebuilt Proto and Core
and exercised original enqueue/EOF ownership, seeded leaf/CSR custody, pinned
mutual TLS, protected filesystem transitions and standard WebSocket traffic.
Default Core and the separate maintained SDK also built for `wasm32-wasip2`;
their normal/build graphs excluded host identity crypto and native entropy
packages. This does not remove Core's existing `blake3` C build helper.

WebSocket terminal reads retain the existing house sticky-close behavior under
the same read mutex. A valid protocol close stays EOF; an actual TLS truncation
before protocol close remains an error. Both boundaries were exercised over
real mutual TLS. These component receipts do not substitute for the combined
current fleet/ordinary-authority or real member/leader race proof.

When this was written, the Root adoption was source-only; the binary now
uses it (amendment 2026-12-04). Its buffered enrollment transport, retained startup original, ordinary TokenStore producer
and actual native API and command-line consumers must be adopted together. No
historical component or native-product receipt establishes that newer source
cohort. Concrete Member and registered-source factories remain independently
required, not substituted with a native fallback or an apparently ready empty
resource.

## Amendment (2026-12-04): the binary uses the fleet path, and its proof ran

The last paragraph said that the Root adoption was source-only. The binary
uses it, and its proof ran:

- `kronik serve` opens the fleet and starts its outbound connection (`open`
  and `start` in `crates/kronik/src/fleet.rs`) and installs it on the API
  (`Api::with_fleet`; `crates/kronik-api/src/fleet.rs`, which admits a
  request through the ordinary `TokenStore` and its `FleetToken`).
  `kronik fleet enroll`, `status` and `revoke`
  (`crates/kronik/src/cli/fleet.rs`) call `POST /v1/fleet/enroll`,
  `GET /v1/fleet` and `POST /v1/fleet/revoke`.
- `scripts/e2e-fleet.py` passed by hand with v0.6.1 on Docker 26.1.5 on
  2026-11-30 (#1062; the table "Acceptance scripts run by hand" in
  `CONTRIBUTING.md`): a real binary enrolls through a real SNAT hop, follows
  events over SSE and WebSocket, keeps its identity over a restart, is
  refused with the wrong CA or certificate, and a revocation closes its
  stream.

That run is the native scenario. The proof of the member/leader
final-admission path (the Consequences' first paragraph) and the Member and
registered-source factories are still required before a whole M29
acceptance claim. [ADR 0162](0162-member-seams-wait-for-a-member-runtime.md)
removed the Member-only seams, `Host::Registered` among them, until a real
producer exists.

## Amendment (2026-12-18): an enrollment when another member takes shard 0

A cluster has one enrollment, recorded in shard 0's log, and the member that
leads shard 0 serves it. Its client key and bearer stay on the member that
enrolled: they are not replicated, and recovery does not copy them (#1995).

- **The former leader** may finish what it admitted. It cannot commit on
  shard 0, and another shard refuses its later requests by shard 0's term
  ([ADR 0186](0186-a-shard-checks-a-forwarded-operators-token.md), amendment
  2026-12-18).
- **The new leader** fails closed. It shows the same `active` enrollment with
  `admitting: false`, `UNAVAILABLE` and the recovery hint, opens no
  connection, and keeps the local API and CLI.
- **Recovery** is a local `kronik fleet revoke` and a `kronik fleet enroll`
  with a new one-time credential on the new leader. If the member that
  enrolled leads shard 0 again first, the same enrollment connects again.

`crates/kronik/tests/cluster_fleet.rs` shows this with three members of the
real binary, two shards and `scripts/fleet-controller.py`, in `cargo test`.
Member 1 is enrolled and leads shard 0, and member 2 leads shard 1:

| Step | Shard 0's leader | Enrollment | Controller |
| --- | --- | --- | --- |
| Enrolled | member 1 | epoch 1, admitting | a turn on each shard 200, `GET /v1/tokens` 403 |
| Member 1 paused | member 2 or 3 | epoch 1, not admitting, `UNAVAILABLE`, no `keys/fleet/` | the old connection stays open |
| A request through the old connection, member 1 resumed | member 2 or 3 | unchanged | no 200, no turn; the connection closes |
| Member 1 elected again | member 1 | the same request id, epoch, plan and key, admitting | a second connection; 200, 200 and 403 as before |
| Instead, revoked and enrolled on the successor | member 2 or 3 | epoch 2, the same plan, another key, admitting | 200, 200 and 403 as before; the old bearer is 401 |
| Revoked again | member 2 or 3 | `revoked` | the connection closes; the bearer is 401 |

The same steps, except member 1's second election, passed by hand with a
release build on three machines on 2026-12-18. `scripts/e2e-fleet.py` passed
with that build too.

It is evidence for these transitions, not for uninterrupted remote control and
not for every race of a member and a leader at admission.

## Amendment (2026-12-19): a local policy vetoes a promote through the tunnel

The proof compared refusals for a missing scope only. Those do not show that
the installation's policy stops an operation that the enrollment may perform
(#1997).

`scripts/e2e-fleet.py` now sets a local policy with one deny rule,
`owned-no-state-change`, and makes two proposals: one changes the actor's
state and one does not. It enrolls with the scopes `read` and `promote`, and
sends each promote through the tunnel. Each dry run is also sent to the local
socket with the enrollment's own bearer, and the two answers must have the
same status and body:

| Promote | Through the tunnel | Locally | Active deployment |
| --- | --- | --- | --- |
| Denied proposal, dry run | 403 `POLICY_DENIED`, the rule named | the same body | unchanged |
| Allowed proposal, dry run | 200 | the same body | unchanged |
| Denied proposal | 403, the same body as its dry run | not sent | unchanged |
| Allowed proposal | 200 | not sent | the proposal's code |

The last promote's audit line names the enrollment's token, its reason and the
proposal, although the controller sends an administrator's credential with
every request. The proof passed with a release build of 1128b7a4
(v0.7.0-dev) on Docker 29.10.1 on 2026-12-19. An enrollment with `read` alone
gets `SCOPE_MISSING`, and the proof fails.

It is evidence for a single node. It does not replace the cluster proof above
or accept the milestone.
