# Error scenario examples

The [generated catalog](../errors.md) defines each stable code, HTTP status,
meaning and detailed remediation. These are **illustrative fixture scenarios**,
not claims that every failure was induced. Commands assume an
owned installation, the stated precondition and the appropriate scoped token;
replace example ids with real fixture ids. Do not induce faults in production,
change shared host settings, or pass actual credentials in argv to reproduce an
example. A corrected prerequisite, not suppression of the error, is the fix.

## ACTOR_NOT_FOUND

Inspect an actor that has never run. Deploy the kind and send its first input,
or select an existing key from `actors list`.

```sh
kronik actors inspect counter/not-created
```

## APPROVAL_DIFF_MISMATCH

Approve a fixture proposal by the hash of a diff it no longer holds, as
after a real promote caught it up and saved another one. Read the diff again
and approve it by the hash `kronik diff show` prints now; nothing was recorded
for the refused request.

```sh
kronik approve p-0123456789ab --diff-hash b3:0000000000000000000000000000000000000000000000000000000000000000 --reason "approve the diff read earlier"
```

## APPROVAL_REQUIRED

Promote an evaluated fixture proposal whose policy requires approval but which
has no approval for its current diff. Have an authorized human review/approve
that diff before retrying; a request for approval is not approval itself.

```sh
kronik promote p-0123456789ab --reason "promote the reviewed fixture change"
```

## AUDIT_RANGE_GONE

Read an audit range older than the fixture's actual first retained LSN. Start
at the authoritative retained position named by the error; do not manufacture
missing history from a sink copy.

```sh
kronik audit show --from 1
```

## BAD_REQUEST

A management request with truncated JSON is malformed, independent of the
actor's business logic. Correct the JSON/field named in the response.

```http
PUT /v1/secrets/fixture-key HTTP/1.1
Host: fixture-management
Content-Type: application/json
Content-Length: 8

{"text":
```

## BLOB_MISSING

A fixture data directory was restored without some of its blobs, and a turn
reads one. Find the turn that failed, then restore the blob files from the
same backup as the log; do not delete records to hide the error.

```sh
kronik history media/fixture --limit 5
```

## BLOB_NOT_FOUND

An operator asks about a blob by a hash copied from another node. This node
knows no such blob: no record within retention or row of its state
references it, and no file of that identity is in its store. Check the hash
against the blobs this node's actors hold; a blob nothing kept any more may
have been collected.

```sh
kronik blobs list --actor media/fixture
kronik blobs gc --dry-run
```

## BLOB_NOT_HELD

A fixture `media` actor stored a blob's hash in state and, in a later turn,
built a `blob-ref` from it and returned it as its response. A hash is not a
reference: find the failed turn, then change the code to use the reference
its input carried, or to retain the blob (M26) in the turn that received it.

```sh
kronik history media/fixture --limit 5
```

## BLOB_QUOTA_EXCEEDED

A fixture `media` actor retains every upload it receives and reaches its
kind's `blob_bytes_per_actor`. Look at what it holds and what its timers and
waiting messages carry, then release or cancel what it no longer needs in
its code, or raise the quota for the kind.

```sh
kronik limits set media --blob-size-per-actor 4Gi --reason "media keeps originals"
```

## BLOB_STORE_FULL

An owned fixture's disk is filled until the blob store is below
`[blobs] disk_reserve`; an upload that would become a blob is refused. The
health check says so with `"blobs_low_disk": true`. Free space on the
fixture's file system, then retry the upload.

```http
GET /v1/health
```

## CAPABILITY_NOT_GRANTED

An actor calls an ungranted HTTP host or secret. Review the requested authority
and add only the needed fixture grant; the manifest's request grants nothing.

```sh
kronik grant counter secret:fixture-key --reason "allow the fixture HMAC key"
```

## CERTIFICATE_INVALID

An owned fixture's TLS certificate has expired, or its PEM files cannot be
read. Renew or replace the certificate; do not serve with the expired files.

```sh
kronik doctor --config /owned/fixture/expired-cert.toml
```

## CONNECTION_LIMIT

Open more WebSocket connections to a fixture actor than `[connections]
max_per_actor` allows: the next upgrade request answers 503 with
`retry-after: 5`, and no turn runs. Reconnect later with backoff; operators
raise the limit in `kronik.toml` and check the open-file limit.

```sh
kronik doctor
```

## CONNECTION_NOT_FOUND

Inspect, or close as the operator, a connection id that no connection has,
or close one that its client already closed. List the connections to find
the right id; a closed connection can be inspected but not closed.

```sh
kronik connections inspect c-0123456789abcdef0123456789abcdef
```

## DEAD_LETTER_ALREADY_RESENT

Attempt a second resend of a dead letter that already names its `resent_as`
turn. Inspect that turn instead of creating another duplicate operation.

```sh
kronik dead-letters resend main:42 --reason "retry the fixture after repair"
```

## DEAD_LETTER_NOT_FOUND

Resend a nonexistent fixture dead-letter id. Select the actual retained id
from the list rather than guessing a turn position.

```sh
kronik dead-letters list
```

## DEPLOYMENT_NOT_FOUND

Request rollback of an epoch absent from the installation. Read its actual
deployment history before selecting a rollback target.

```sh
kronik deployments list
```

## EFFECT_BYTES_EXCEEDED

Have a fixture actor fetch, in one turn, responses that add up past its kind's
`effect_bytes_per_turn` (32 MiB by default). The effect that would pass it
fails with this code in its recorded result and the turn goes on. Stream
large bodies into blobs, split the work over several turns, or raise the
limit for the kind.

```sh
kronik limits set billing --effect-bytes-per-turn 64Mi --reason "monthly export fetches large pages"
```

## EFFECT_OUTCOME_UNKNOWN

An unsafe fixture effect was admitted before a crash, but no result was
recorded. Inspect its target's actual outcome before authorizing any resend;
absence of a receipt does not mean the effect did not happen.

```sh
kronik dead-letters list
```

## ENGINE_UPGRADE_DIVERGED

The candidate's replay changes a recorded response/effect/state. Keep the old
binary and inspect the saved diff; never rewrite historical engine identities.

```sh
kronik upgrade check --data-dir /owned/fixture/data --config /owned/fixture/kronik.toml --workers 2
```

## ENGINE_VERSION_MISMATCH

Start a different engine against existing fixture data without its exact
passing upgrade report. Run the candidate's real upgrade check first.

```sh
kronik serve --config /owned/fixture/kronik.toml
```

## ERASURE_BLOCKED

Erase a subject whose SQL row is still referenced by another subject's row.
Delete or reassign that row first. The command writes nothing: the keys
stay, and no `Erasure` record is appended.

```sh
kronik privacy erase user:1 --reason "another subject's row still references this subject"
```

## EXPORT_NOT_CONFIGURED

Rewind an audit stream that is disabled in the owned configuration. Inspect
export status, then deliberately configure/restart the stream if required.

```sh
kronik export status
```

## FOREIGN_EXISTS

Add a fixture foreign name that is already declared. Inspect the existing
identity/configuration before deliberately removing or replacing it.

```sh
kronik foreign list
```

## FOREIGN_NOT_FOUND

Read logs for a name that is not declared. Use the actual name reported by the
foreign list; it is not necessarily the OCI image name.

```sh
kronik foreign logs not-declared --tail 20
```

## FOREIGN_UNAVAILABLE

A declared fixture process is in backoff or cannot be reached. Inspect its
actual runtime log and repair the fixture's application/image configuration.

```sh
kronik foreign logs echo --tail 20
```

## FORK_NOT_FOUND

Replay a deleted or unknown fixture fork. Create/select a current fork; forks
and proposal diffs are not restored merely by restoring the main log.

```sh
kronik fork list
```

## FUEL_EXHAUSTED

A fixture handler exceeds its turn fuel budget. Remove the excessive work or
explicitly review an appropriate per-kind limit; do not turn a failed turn
into a committed result.

```sh
kronik limits show --kind counter
```

## GATEWAY_TIMEOUT

An admitted turn outlives the gateway's wait. It can still commit. With
`[gateway] idempotency_header = "X-Idem"`, repeat this request to main
unchanged before the key expires, **only if the original used this key**:

```http
POST /counter/a/increment HTTP/1.1
Host: fixture
X-Idem: fixture-retry-1
Content-Length: 0
```

If the original lacked `X-Idem` or sent only the default `Idempotency-Key`,
check `kronik history counter/a` first. A retry can increment twice.
WebSocket and SSE opens and previews are never deduplicated. Check the
preview's own history with `kronik diff show <preview> --json`.

## HTTP_HOST_REFUSED

A fixture actor granted `http:shared.example` fetches
`https://shared.example/admin` with the header `Host: admin.internal`. Kronik
connects to the URL's host, and a reverse proxy or virtual-host listener there
routes by `Host`, so the request would reach a host no capability covers.
Leave the `Host` header out (Kronik sends the URL's authority), or set it to
the URL's host and port. To reach another host, fetch its own URL and grant
it.

```sh
kronik grant fetcher http:admin.internal --reason "allow the fixture admin service by its own name"
```

## HTTP_PORT_REFUSED

A fixture actor granted `http:api.example.com` fetches
`https://api.example.com:8443/rates`. Outside loopback, no grant covers a
non-default port. Fetch `https://api.example.com/rates` on port 443, or
give the service on the other port a host name of its own that answers on the
default port (for example a reverse proxy in front of it), and grant that name.

```sh
kronik grant fetcher http:rates.example.com --reason "allow the fixture rates service by its own name"
```

## IDEMPOTENCY_IN_FLIGHT

With the default header, repeat a key while the original turn is running.
If the wait times out, retry the same input and key in the configured
header before the key expires.

```http
POST /counter/a/increment HTTP/1.1
Host: fixture
Idempotency-Key: fixture-in-flight-1
Content-Length: 0
```

## IDEMPOTENCY_KEY_REUSED

With the default header, reuse an accepted key for different input bytes.
A distinct operation needs its own key in the configured header; changing
the key is not permission to duplicate an uncertain operation.

```http
POST /counter/a/increment HTTP/1.1
Host: fixture
Idempotency-Key: fixture-already-used-for-other-input
Content-Length: 7

changed
```

## IMAGE_INVALID

A fixture OCI archive has invalid metadata, content digest or paths. Rebuild
and validate the actual pinned image; do not disable archive checks.

```sh
kronik foreign add echo --image oci-layout:/owned/fixture/invalid.oci --port 8080 --reason "inspect the owned fixture image" --dry-run
```

## IMPORT_NOT_ALLOWED

A component requests an import outside the allowed actor/deterministic WASI
surface. Build for a supported interface; do not broaden the host allowlist
merely to accept arbitrary imports.

```sh
kronik deploy /owned/fixture/unsupported-import.wasm --reason "validate fixture imports" --dry-run
```

## INTERNAL

The fixture encounters an unexpected implementation failure rather than bad
input. Preserve its version, request and diagnostics, and report the defect;
repeatedly changing the input is not proof that the server was repaired.

```sh
kronik history counter/a --limit 10
```

## KEYSTORE_INCOMPLETE

A restored fixture has sealed values but lacks a required subject key. Supply
the correct shipped keystore/key authority; do not use a destructive missing-key
option as routine recovery.

```sh
kronik integrity
```

## KEY_PROTECTION_UNAVAILABLE

The OS refuses the configured key mapping's required memory protection. Repair
the owned service's supported resource/privilege prerequisites; do not silently
fall back to unprotected key buffers.

```sh
kronik serve --config /owned/fixture/kronik.toml
```

## KEY_SOURCE_UNAVAILABLE

The already configured fixture KMS cannot unwrap/rewrap within its deadline.
Restore actual provider availability/authority and retry; do not generate a
replacement seed over the existing encrypted stores.

```sh
kronik keys rewrap --reason "rewrap the owned fixture after provider repair"
```

## KVM_UNAVAILABLE

An owned foreign fixture explicitly requires KVM (`platform = "kvm"` or
`isolation = "microvm"`) on a host without usable KVM. Select an actually
supported isolation backend (`gvisor`); do not relabel systrap as KVM.

```sh
kronik doctor --config /owned/fixture/kvm-required.toml
```

## MASTER_KEY_MISMATCH

A fixture restore is supplied the wrong separate master-key material. Keep the
source/target intact and obtain the correct key; rewrap is not seed replacement.

```sh
kronik restore --from file:///owned/fixture/shipped --config /owned/fixture/recovery.toml --data-dir /owned/fixture/restored
```

## MASTER_KEY_MISSING

Existing encrypted fixture stores have no usable original key. Restore that
key through its approved source; never create a new master file over the stores.

```sh
kronik serve --config /owned/fixture/missing-key.toml
```

## METHOD_NOT_ALLOWED

A monitor sends `POST` to the admin listener's health probe. The response is
`405 METHOD_NOT_ALLOWED` with `Allow: GET`. Configure the monitor to use `GET`.

```http
POST /healthz HTTP/1.1
Host: kronik
Content-Length: 0
```

## NOTHING_TO_PROPOSE

Every submitted fixture component already runs at the relevant deployment
points. Keep using the current code or make an actual change before proposing.

```sh
kronik propose dist/counter.wasm --reason "evaluate the fixture change"
```

## NOT_IMPLEMENTED

An unsupported management route has no implementation in this binary. Consult
the running OpenAPI document instead of assuming a future milestone endpoint.

```http
GET /v1/unsupported-route HTTP/1.1
Host: kronik
```

## NOT_LEADER

A cluster member that follows cannot forward a gateway request: an election is
under way, or the leader cannot be reached. Check that a majority of the
members reach each other. For keyed HTTP to main, repeat the same input
and key in the configured header before expiry. Otherwise check history first.

```sh
kronik cluster status --config /etc/kronik/kronik.toml
```

## PAYLOAD_TOO_LARGE

The owned fixture sends a body beyond the configured ingress limit. Split or
reduce the legitimate input according to the actual interface; do not remove
the limit to conceal an invalid request.

```sh
curl --data-binary @/owned/fixture/over-limit.bin http://127.0.0.1:47813/counter/a/increment
```

## POLICY_DENIED

Promote a fixture proposal whose evaluated policy outcome is deny. Read/fix the
introduced behavior and propose again; an approval does not override deny.

```sh
kronik diff show p-0123456789ab --summary
```

## PREVIEW_FULL

A preview has consumed its allocated request/turn budget, or its blob space
holds `[fork] preview_blob_bytes` already. Inspect its status and create an
intentionally budgeted replacement rather than bypassing limits.

```sh
kronik preview list
```

## PREVIEW_LIMIT

The fixture installation already has the allowed number of previews. Delete
an actual unneeded preview before allocating another.

```sh
kronik preview list
```

## PREVIEW_NOT_FOUND

Read a deleted/expired fixture preview id. Select a current one or create a
new preview from the actual proposal.

```sh
kronik preview list
```

## PROPOSAL_NOT_FOUND

Inspect a nonexistent or non-restored proposal. Select an actual proposal on
this installation; restoring main history does not restore proposal files.

```sh
kronik proposals list
```

## PROPOSAL_RUNNING

Read a final diff while a fixture's asynchronous proposal is still replaying.
Wait for that actual job to finish and inspect its final status.

```sh
kronik proposal wait p-0123456789ab --timeout 30s
```

## PROPOSAL_STALE

Main's relevant code/configuration changed after the fixture proposal was
made. Create a fresh proposal against the actual current history/code.

```sh
kronik propose dist/counter.wasm --reason "re-evaluate the fixture against current main"
```

## REASON_REQUIRED

Send a mutating API request without its required nonblank reason. Supply the
actual purpose, not a secret value, in the corrected request.

```http
POST /v1/snapshots HTTP/1.1
Host: fixture-management
Content-Type: application/json
Content-Length: 2

{}
```

## REPLAY_DIVERGED

A re-run requests an effect unlike its recorded request. Inspect the actual
recorded input/effect and code identity; never return a fake recorded success.

```sh
kronik history counter/a --limit 10
```

## ROLLBACK_SCHEMA_CHANGED

A fixture deployment changed state schema, so ordinary rollback cannot restore
its old state semantics. Evaluate an actual rollback-by-replay proposal.

```sh
kronik rollback 3 --by-replay --reason "evaluate the fixture schema rollback"
```

## ROOTLESS_UNAVAILABLE

The nonroot service's owned user namespace cannot be established on an owned
installation, for example because the `kronik` user has no subordinate id range
or the pin belongs to another identity. Repair the root-controlled setup; never
loosen the pin's ownership or choose another namespace to hide the error.

```sh
kronik userns pin --dry-run
```

## ROUTE_CONFLICT

A new component declares a route already owned by another kind. Give it a
nonconflicting route or deliberately migrate the complete affected system.

```sh
kronik deploy /owned/fixture/conflicting-route.wasm --reason "validate fixture routes" --dry-run
```

## ROUTE_NOT_FOUND

Call a public actor path no deployed manifest serves. Check actual deployed
routes rather than treating the gateway as the management API.

```http
GET /not-a-deployed-route HTTP/1.1
Host: fixture
```

## RUNC_MISSING

An owned fixture selected the trusted/runc backend without its required runtime.
Install/provision the supported runtime through the operator's normal process;
this is not evidence that a different sandbox backend was exercised.

```sh
kronik doctor --config /owned/fixture/trusted-runtime.toml
```

## RUNSC_MISSING

The owned foreign fixture lacks the required usable runsc. Inspect the actual
runtime prerequisite rather than declaring the Wasm-only control sufficient.

```sh
kronik doctor --config /owned/fixture/kronik.toml
```

## SCOPE_MISSING

An agent's read/fork/propose token attempts a human-only operation. Hand the
reviewed command to a properly authorized person; do not broaden agent scopes
just to make the same request pass.

```sh
kronik promote p-0123456789ab --reason "promote the reviewed fixture proposal"
```

## SECRET_NOT_FOUND

A fixture effect names a secret that was never set or is no longer available
under that name/version. Provision the intended key through stdin, not argv.

```sh
printf '%s' 'fixture-only-value' | kronik secret set fixture-key --reason "provision the owned fixture key"
```

## SECRET_UNAVAILABLE

An operation cannot obtain the complete required retained-value inventory.
Restore that actual prerequisite; do not interpret an unavailable catalogue as
empty or substitute current values for historical references. After a
restart this includes a recorded version that the provider no longer serves
and that the node holds no scrub-only copy of (ADR 0142), until the provider
serves the version again (see the operations guide). After an upgrade of data
written by v0.3.0 or older that ever had a `secret-reveal` grant or a foreign
actor's secret configured, it includes a log that no longer starts at LSN 1
when no finished certification read the records that retention removed (see
the operations guide). An effect
that cannot get its secret fails with this code inside its turn, and the guest
decides what the turn does; the request is not answered 503.

```sh
kronik audit show --from 1
```

`foreign add --secret` and each subsequent actor start resolve a linked
name through the node's cache. If the backend is down and no usable cached
value remains, the add or start fails with `SECRET_UNAVAILABLE`. After a
failed restart, calls report `FOREIGN_UNAVAILABLE` with the cause in the
message. If the backend reports that the secret no longer exists, the
start fails with `SECRET_NOT_FOUND` instead.
Check `kronik secret backends` for the last error and uncached names.

A fork never fetches a secret. It reuses a matching recording. For an
unmatched `crypto.*` call, `--in-forks recorded` denies the call with
`replay: no recording`. With `--in-forks compute`, a name linked at the
fork point requires a still-authorized value the node already holds for
that link. Without one, the call is denied with `SECRET_UNAVAILABLE`.
Neither a fork nor a foreign actor falls back to an older built-in value.

## STORAGE_CORRUPT

A fixture log/store fails its integrity checks. Preserve evidence and restore
from a verified recovery point; never edit committed log bytes to hide damage.

```sh
kronik integrity
```

## SUBJECT_ERASED

An operation needs a subject key already erased by the installation's policy.
Do not recreate that identity's old key or silently reintroduce erased data.

```sh
kronik privacy status
```

## TOKEN_NOT_FOUND

Revoke a name that was never created in this installation. Inspect the actual
names (not bearer bytes or token attribution strings) before choosing one.

```sh
kronik token list
```

## TURN_FAILED

A fixture handler returns a rejection/failure or traps. Inspect its actual
outcome and causal history; failed writes/messages must not be published.

```sh
kronik history counter/a --limit 10
```

## TURN_NOT_FOUND

Trace a validly formatted branch/LSN id absent from the fixture's retained log.
Select an actual id from history and respect retention boundaries.

```sh
kronik trace main:999999
```

## TURN_TOO_LARGE

Send a fixture actor an input whose turn records more than one log record holds
(128 MiB): a reply, state writes or fetched responses that add up past it. Find
the failed turn in its history and split the work over several turns; raising a
size limit does not help, the record limit is fixed.

```sh
kronik history counter/a --limit 10
```

## UNAUTHENTICATED

Send a protected management request without a valid bearer over TCP, or with a
revoked dummy bearer. Obtain the correct scoped token; local socket authority
is not permission to bypass remote authentication.

```http
GET /v1/actors HTTP/1.1
Host: fixture-management
Authorization: Bearer fixture-revoked-value
```

## UNAVAILABLE

The fixture node stopped admitting work after a storage/availability failure.
Repair the actual prerequisite before retrying with the original idempotency
key; an arbitrary sleep is not proof of recovery.

```sh
kronik doctor --config /owned/fixture/kronik.toml
```

## UPLOAD_TOO_SLOW

A fixture client sends an upload to a kind whose code reads blobs a few
bytes at a time, below `[gateway] upload_min_rate` once the grace has
passed. Send the body at a steady rate, for example with a client that
streams the file instead of trickling it.

```sh
curl -sS --data-binary @fixture.bin http://127.0.0.1:8080/media/a/sum
```

## VERIFY_REQUIRED

Deploy code directly to a kind with history. Use proposal/replay/policy instead
of bypassing the existing application's verification path.

```sh
kronik propose dist/counter.wasm --reason "verify the change against fixture history"
```

## WATCH_NOT_FOUND

Inspect an unknown fixture watch id. Select an actual watch from this
installation rather than a deployment epoch or proposal id.

```sh
kronik watches list
```

## WEBSOCKET_ORIGIN_REFUSED

A page at `https://app.example` opens a WebSocket on `chat.example`.
The default gateway returns 403 before the actor runs. If that page is
trusted on every WebSocket route, set `websocket_origins = ["https://app.example"]`
under `[gateway]`, restart the gateway and retry the handshake:

```http
GET /chat/lobby/ws?user=ada HTTP/1.1
Host: chat.example
Origin: https://app.example
Connection: Upgrade
Upgrade: websocket
Sec-WebSocket-Version: 13
Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==
```

An actor can still refuse the request in `open`.

## M23 external-secret errors

These six codes are in the error catalog since `v0.5.0` (M23 B2-B6). The
failures shown were not induced against a real provider here; the
[CLI](cli.md) and [API examples](api-examples.md) describe the commands and
the backend setup.

## KEY_HELPER_FAILED

An owned fixture's configured PKCS#11 helper cannot complete: inspect its
reported failure class, trusted module digest, private PIN credential and
enrolled token/key identity through the approved operator procedure.
Restore that exact prerequisite; never create a fallback master key or put
the PIN in argv, logs or an example report. `kronik keys enroll` re-verifies
the configured helper, module and possession probe offline, without loading
or changing the master seed; `kronik keys status` reports the loaded source.

```sh
kronik keys enroll --config /owned/fixture/pkcs11.toml
kronik keys status
```

## SECRET_BACKEND_UNKNOWN

A link names a backend ID absent from the local configuration. List the
actual configured IDs, then choose the intended one or have an administrator
configure it explicitly. A typed provider name is not implicit permission to
create a new source.

```sh
kronik --socket /owned/fixture/api.sock secret backends
```

## SECRET_CLEARTEXT_REFUSED

A fixture actor sends a secret header (`{{secret:NAME}}`) to a cleartext
`http://` URL beyond loopback. Change the actor to call the service's `https`
URL and propose that version, so that it is verified against recorded traffic
before it replaces the running one. A loopback sidecar may keep `http`.

```sh
kronik propose fixture-https.wasm --window 1h --reason "send the fixture API key over https only"
```

## SECRET_EXTERNAL

The fixture's `stripe` name is already linked to an external secret manager.
`secret set` and `secret delete` change only built-in values, so even this
dry run fails with `SECRET_EXTERNAL` (HTTP 409) and leaves the link intact:

```sh
kronik --json secret delete stripe --reason decommission --dry-run
```

To rotate the value, change it in the external manager, then run
`kronik secret refresh stripe --reason "observe provider rotation"`.
Foreign actors and forks can use linked secrets. If they cannot get a
usable value, see [`SECRET_UNAVAILABLE`](#secret_unavailable).

## SECRET_REF_NOT_ALLOWED

A fixture link requests a reference outside the configured backend prefixes.
This request illustrates the rejected boundary, not a way around it. Use a
permitted reference or have an administrator deliberately review the source
configuration; do not broaden `allowed_refs` merely to hide a failure.

```http
PUT /v1/secrets/demo-api-key/link HTTP/1.1
Host: kronik
Content-Type: application/json

{"backend":"demo-env","ref":"UNAPPROVED_EXAMPLE","reason":"inspect owned fixture rejection","dry_run":true}
```

## SECRET_VERSION_EXHAUSTED

The durable version domain for this name has no next usable identity.
Inspect its real history and arrange a reviewed new logical name and binding.
Never reset, truncate or rewrite the existing version ledger, including its
wide-version representation.

```sh
kronik --socket /owned/fixture/api.sock secret history demo-api-key
```

## SECRET_VERSION_GONE

The exact recorded provider version is unavailable, for example after loss
of its immutable source version or a changed environment snapshot.
Restore access to the matching source, recorded identity and configuration;
the current provider value is not a substitute. History is diagnostic, not
permission to bypass this condition or proof that recovery succeeded.

```http
GET /v1/secrets/demo-api-key/history HTTP/1.1
Host: kronik
```

## HOST_REDACTION_FAILURE

The host cannot safely disclose recorded free effect data. A newly issued
external request may already have completed; the durable host-disclosure
failure is not a fabricated network error or an empty successful response.
Recovery consumes that failure rather than automatically issuing the request
again. A proven unsafe legacy receipt keeps its original identity; missing
keys or incomplete scrub inventory retain their normal prerequisite handling.

Inspect the failed turn and external system, then repair the reported
redaction resource or data boundary before considering a new attempt. Do not
disable matching, discard retained secret versions or resend a dead letter
without checking whether its external effect already happened.

```sh
kronik dead-letters list
```
