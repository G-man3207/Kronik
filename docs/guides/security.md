# Security model

Kronik assumes that actor code, foreign images and agents can be wrong or
hostile, and limits what each of them can do. This page lists the threats,
the protections that the brief requires against each, and which of them the
code has today; the others are marked with the milestone that brings them.

Kronik is in beta: do not run it in production yet. `SECURITY.md` in the
repository root says how to report a vulnerability.

## Threats and protections

| Threat | Protection | In the code today |
| --- | --- | --- |
| Untrusted actor code | Wasm sandbox, fresh instance per turn, capabilities with default deny, limits for fuel and memory | All of them: the sandbox, fresh instances and limits since M1, default deny since M2 |
| Untrusted images | gVisor, no external network, images pinned by digest, resource limits | All of them since M7: gVisor sandboxes with no outbound network, images pinned by digest, CPU and memory limits ([M7 design](../design/m7-foreign.md)); `isolation = "trusted"` runs runc with a seccomp filter instead |
| Agents with too much power | Tokens with scopes, policy and approvals, a reason on every mutation. A caller without `pii:read` cannot receive personal data in a fork. A token without `pii:read` always gets a fork without personal data; a Unix-socket caller without a token keeps subject values unless `--no-pii` | A reason on every mutation. Policy and approvals: M3. Tokens and scopes: M5. Forks without personal data: M8 |
| Leaked secrets | Handles by default: the value is inserted at the effect boundary and never reaches the guest or the log. Revealing a value requires its own capability, and the value is scrubbed | All of them, since M2 |
| Theft of the data directory | Sealed subject values and encrypted secrets, with their master seed held separately; encrypt the disk for plaintext log data | Privacy mode since M8; M23 B1 adds KMS-wrapped master seeds. This does not encrypt ordinary log inputs/metadata or protect a compromised live host. A [cluster member](#cluster-members) also keeps signing keys in its data directory |
| Unauthorized API access | Unix socket with file permissions, TCP only with a token, TLS for external traffic | The Unix socket; TCP only with a bearer token and, off loopback, only with TLS (M5); scopes per token (M5); TLS for the gateway and the TCP API since M6 |
| Unauthorized cluster access | Restrict the cluster port to member hosts; use mutual TLS between members and a secret token for joining | A join token is reusable until expiry. Removing a member does not revoke its keys (see [Cluster members](#cluster-members)) |
| The supply chain | cargo-deny, SBOM and release builds that are as reproducible as possible | CI checks each Cargo graph separately. Only the host workspace allows unmaintained chrono and humantime (ADR 0154). A new duplicate crate version fails the check; exceptions name an exact version in one graph ([ADR 0163](../adr/0163-commit-hook-and-duplicate-crates.md)). Static release binaries arrive with M6, and the SBOM with the v0.1.0 release |

## Actor code

- **Sandbox.** An actor is a Wasm component. It reaches nothing outside
  its own memory except through the imports in the
  [WIT reference](../reference/wit.md). Deploy rejects a component that
  imports anything else, such as `wasi:filesystem` or `wasi:sockets`, with
  `IMPORT_NOT_ALLOWED`, and the engine links only the allowed interfaces, so
  such a component could not even be instantiated
  ([ADR 0001](../adr/0001-wasmtime-determinism.md)).
- **Fresh instance per turn (I3).** Nothing in guest memory survives to the
  next turn, so one input cannot leave state behind for the next except
  through the actor's recorded state.
- **Limits.** Fuel bounds a turn's CPU, a resource limiter its memory (64
  MiB by default), and the host the size of messages, state values, SQL
  values and each actor's database. SQL runs in the host, but its VM steps
  count against the turn's fuel limit. Limits can be set per kind from M2.
- **Host buffer budget.** The guest data the host copies into its per-turn
  buffers shares one budget: guest logs and stdout/stderr, state writes,
  messages and timers. The budget is the kind's memory limit (64 MiB by
  default, at most 1 GiB), counted with 128 bytes of bookkeeping per
  buffered entry and the subject copied onto each message, timer,
  response header and open accept header. A turn that passes it fails with
  `TURN_TOO_LARGE` before the daemon's memory grows further, and commits
  none of its writes, messages or timers (the entries logged up to the
  budget remain for diagnosis). A response is also limited to 64 headers
  of 16 KiB together, and one `state.keys` call to 100,000 keys of 16 MiB
  together, which the host stops reading past.
  A hostile actor therefore cannot make one turn allocate gigabytes of host
  memory through `log.emit`, `state.set`, `messaging.send`,
  `timers.schedule` or a subject copied onto every response or accept
  header; see [ADR 0149](../adr/0149-bounded-host-buffers-per-turn.md).
- **Default deny (I6, M2).** An actor can do nothing beyond its own state,
  its messages and its timers until the operator grants a capability:
  `http:<host>` or `http:*.<suffix>` for outgoing HTTP (an IPv6 literal may
  be written with brackets; the grant and the denial use the host without
  them, and a port is not part of the capability; a fetch URL beyond
  loopback must use the scheme's default port, and its cleartext `http` form
  carries no secret header — `HTTP_PORT_REFUSED` and `SECRET_CLEARTEXT_REFUSED` say
  so; a `Host` header naming another host or port than the URL is refused
  with `HTTP_HOST_REFUSED`, so a proxy at the granted host cannot route the
  request to one that is not granted), `secret:<name>` to
  use a secret in a header or in `crypto`, `secret-reveal:<name>` to read
  its value, `connection:send-now` to send on a connection before the turn
  commits (M24). Without a grant the guest gets `denied` and the denied effect
  is recorded. The capabilities that a component asks for in its manifest
  grant nothing. Grants are records in the log, apply per kind (so new code
  of a kind keeps them), carry a delivery class and an optional rate, and
  are checked against the configuration of the turn's epoch. The host
  frames an outgoing request from its body: an actor's `Content-Length`,
  `Transfer-Encoding`, `Connection` or other hop-by-hop header is not sent,
  so a request cannot smuggle a second one to the upstream.
- **Host code.** `unsafe_code` is denied in the workspace. The modules that
  opt out are listed, each with its reason, in `scripts/unsafe-allowlist.txt`,
  and the hygiene step enforces the list (a module with `unsafe` that the file
  omits fails, and so does an entry whose module no longer has any). They
  include loading precompiled code in `kronik-runtime`, the SQLite bindings in
  `kronik-store`, and the isolation boundary: the namespace, id-map and
  capability code and the microVM jail in `crates/kronik-foreign/src/sys.rs`,
  the KVM ioctls in `crates/kronik-foreign/src/microvm_sys.rs`, and the
  guest's PID 1 in `crates/kronik-guest-init/src/sys.rs`. Precompiled code is
  read only from Kronik's own data directory, never from user input.

Known gaps: SQLite has no memory limit per statement, so the VM step budget
bounds sorts and recursive queries only indirectly (ADR 0005 leaves this for
the hardening milestone, M31).

## Secrets

Secrets arrive with M2.

- **Storage.** The file source loads `<data>/keys/master.key`
  (`--master-key-file`), or creates 32 random bytes in hex, mode 0600.
  `KRONIK_MASTER_KEY` supplies that seed from the environment without a key
  file. M23 B1 also supports OpenBao transit, AWS KMS, GCP Cloud KMS and
  Azure Key Vault: the provider wraps the same 32-byte seed, and only its
  ciphertext envelope lives at `<data>/keys/master.wrapped`. A fresh
  KMS-backed node never writes a plaintext seed file. Secret values remain
  in `<data>/keys/secrets.db`, sealed with XChaCha20-Poly1305 under a derived
  key, one row per version. These key sources change custody of the master
  seed, not the built-in secret store into an external secret backend.
- **Copies of external values.** A value fetched from an external secret
  backend is held in memory for effects, never on disk. For each version of
  it that the node records, `secrets.db` also keeps one scrub-only copy
  (table `external_scrub_copies`), sealed with XChaCha20-Poly1305 under its
  own key derived from the master seed and bound to that version's identity
  ([ADR 0142](../adr/0142-scrub-only-copies-of-external-secret-versions.md)).
  It exists so that the views can still remove the value from what they show
  after a restart when the backend no longer serves the version. It never
  answers an effect, a re-run, a fork, a reveal or a foreign actor, and no
  API shows it. It travels inside snapshots and the bucket with
  `secrets.db`, stays valid across `keys rewrap`, and is kept as long as the
  version's record, like the built-in store's deleted versions; a copy of a
  version that never became active is deleted at the next start. So a
  backend's revocation ends every use of a value at once, but not every
  encrypted trace of it in the data directory and its backups.
- **Handles.** Guest code names a secret in an HTTP header template such as
  `Bearer {}` (with standard `fetch`, M22, the header value `Bearer
  {{secret:NAME}}`) or in a `crypto` call, and the host inserts the value at
  the effect boundary or computes with it. The value never enters guest memory,
  and the log records only the secret's name and a keyed hash of its
  version, which reveals nothing even about short values. `kronik history`
  and the turn JSON show that identity for each effect that used a secret,
  as `secret:<name>@v<N>` with the first 8 hex characters of the hash, so
  a rotation shows up as a new version in the turns after it. A request
  sealed for a data subject shows none of it to a caller who may not read
  the request, nor once the subject is erased.
- **Operations.** `kronik secret set` reads the value from stdin, never
  from the command line, and does not echo it on a terminal;
  `kronik secret list` shows names, versions and version hashes but never
  values; `kronik secret delete` marks every version deleted;
  `kronik secret restore` (admin) gives a node back the value of a recorded
  version it lacks, read from stdin as well; a linked secret's version
  comes back as its scrub-only copy, never as a value for an effect. It
  accepts only a value that matches the version's keyed hash in the log,
  checks no value for a version the node holds nor in a dry run, and
  records each attempt (ADR 0177). Every operation needs a reason.
- **A secret that cannot be fetched.** A secret from an external backend
  that is not cached and cannot be fetched within `[secrets] fetch_timeout`,
  or that the backend refuses, fails the effect that asked for it with
  `SECRET_UNAVAILABLE`, as a network
  error does: `http.fetch` answers `network` with that text, `crypto.*` and
  `secrets.reveal` a denial with it. Nothing is sent. The error is recorded
  in the turn before the guest sees it, and the guest decides: a handler
  that fails ends the turn as failed (a message or timer becomes a dead
  letter), one that handles the error commits. The caller is not answered
  with a 503, and no turn is left open to run at the next start. Repeating
  the same HTTP request to main with the same key in the configured header
  gets the recorded answer until `[gateway] idempotency_ttl` has passed;
  use a new key to try again. A fork replays the recorded error and never
  asks the backend. See
  [A turn whose effect cannot get its secret](operations.md#a-turn-whose-effect-cannot-get-its-secret).
- **Reveal.** `secrets.reveal` returns a raw value only with the capability
  `secret-reveal:<name>`. In a fork it returns the placeholder
  `[secret:<name>]`, never the value. `crypto.*` in a fork returns a
  matching recording when one exists. Otherwise the grant's in-forks mode
  decides ([ADR 0112](../adr/0112-fork-crypto-grant-mode.md)): `recorded`,
  the default for a new grant, denies the call (`replay: no recording`) and
  does not compute; `compute` signs on the host with the production key.
  The key stays on the host either way: it is not in the guest, the log, or
  the diff. A `compute` grant still lets code in a fork (scope `fork`)
  obtain HMACs and signatures under production keys over data it chooses,
  which is as good as the key for webhooks and tokens signed with it. Each
  such computation is a log line and a `kronik_fork_crypto_computations_total`
  sample. Grant `fork`, and `compute`, only to callers you would trust with
  that. An older grant with no mode stays `compute`; re-granting without
  `--in-forks compute` writes `recorded`. A name that is linked to an
  external backend at the fork point is computed with the value the node
  already holds for that link, and denied (`SECRET_UNAVAILABLE`) when it
  holds none: a fork never asks the backend. Both are graded synthetic
  (ADR 0132). A preview (M11) answers whoever
  has its URL, so it gets no production key at all: its `crypto.*` calls
  answer `no recording`.
- **Scrubbing.** When a turn used or revealed a secret, exact occurrences of
  the value are replaced by `[secret:<name>]` in the turn's state writes,
  SQL text and blob values (a blob stays a blob; a cell whose marker would
  contain one of the values is set to `[~]` instead; a `_subject` column
  keeps its value, which names the row's subject), messages, timers,
  compensations, output, effect requests and responses (each
  `EffectResult` before it is appended) and log events before anything is
  written, so the value reaches neither the log nor a state file. DDL
  cannot be scrubbed, because it is replayed as written: a migration whose
  DDL holds such a value fails instead. Fork turns are scrubbed the same way. Responses from HTTP targets are scrubbed of the inserted
  values before the guest sees them, and the API's views of actors,
  history, turns, timers and dead letters replace the values of all live
  secrets. A turn view also replaces them in a connection open's request,
  an inbound frame, a close reason, buffered connection operations, and an
  accept's headers. Ids, routes, codes and positions stay.

Scrubbing matches exact bytes, and only values of at least 4 bytes other
than `true`, `false` and `null` (which would break JSON). An
encoded, split or otherwise transformed value is not caught, and code that
has seen a value can always leak it, for example to a host it may call
(I8). A value handed to another actor in a `call` is the callee's input:
the callee did not use or reveal the secret, so its turn record, its state
and its reply hold the value as it got it (messages sent with `send` and
compensations are scrubbed in the sender's turn before delivery, so their
receivers get the placeholder). Grant `secret-reveal` as rarely as
possible.

**Secrets linked to an external backend.** The views that remove secret
values (`history`, `actors inspect`, turns, traces, dead letters and the
audit log, among others) need the value of every secret version that the node
recorded. After a restart a node takes them from its scrub-only copies (see
above), so a version that the provider no longer serves is still removed. A
recorded version without a copy (one an earlier release recorded, or one
recorded after the newest snapshot of a restored node) that the provider no
longer serves makes the views answer 503 `SECRET_UNAVAILABLE` instead of
showing data they cannot scrub; the log and the state are intact and turns
keep running. `kronik secret restore` with the version's exact value writes
its copy and repairs that (ADR 0177). See [Secrets that an external backend
no longer serves](operations.md#secrets-that-an-external-backend-no-longer-serves).

### Master-key custody

Keep file keys and KMS bootstrap credentials apart from the data directory
and its backups. Relative provider credential/CA paths resolve beneath
`CREDENTIALS_DIRECTORY`; absolute paths are also accepted. Each provider's
custom CA and OpenBao client identity are scoped to that provider, not
guest HTTP effects. There is no insecure TLS or unprotected-memory fallback.

The long-lived master seed and its derived storage/hash keys occupy locked
pages. Linux marks those mappings `MADV_DONTDUMP` and the key-loading process
non-dumpable; macOS disables core dumps and locks the mappings. Failure to
establish required protection is `KEY_PROTECTION_UNAVAILABLE`, not a warning.
Controlled KMS payload and credential buffers are zeroized on drop, but
HTTP headers and libraries can make ordinary transient copies that are not
all controlled or wiped. This is not a blanket guarantee against sensitive
data reaching swap. The protections do not defend against a privileged
attacker on the running host or make arbitrary application state secret.

A running node keeps its loaded seed: an unavailable KMS does not stop
turns or force the shipper to unwrap again. Start, offline verification and
rewrap do need the provider and fail with `KEY_SOURCE_UNAVAILABLE` within
the configured total operation budget. Missing ciphertext over existing
encrypted stores is `MASTER_KEY_MISSING`; Kronik must not regenerate a
replacement seed there.

`keys wrap` migrates an existing file/environment seed offline; stop the
daemon first. Older v0.3 daemons do not participate in the new cooperative
directory lock. The old file is preserved unless `--remove-file` is explicit,
and removing it does not erase copies in filesystem snapshots or backups.
Migration is therefore not proof that a seed was never on disk.

Online `keys rewrap` needs `admin` and a reason, retains the seed, verifies
the new ciphertext and records the change. It is not seed rotation. Keep
old provider key versions decryptable for retained backups. Shipping stores
the current encrypted envelope independently and pairs keystore backups
with ciphertext; restore validates these and the restored stores before
installing them. Neither plaintext seeds nor bootstrap credentials belong
in the bucket. Theft of the envelope **and** credentials authorized to unwrap
it can still expose the seed; use least-privilege provider policy.

See [the operations guide](operations.md#the-master-key) for provider
configuration, migration, outages and restore.


## The log is sensitive

The log holds the whole history of the system: every input, state value, SQL
change, message, and effect request and response. With privacy mode off,
the log is plaintext. Even with privacy mode on, it
holds every turn's random seed, so anyone with the log can recreate a token
that a turn generated from `random-bytes`.

- Treat the data directory as a secret, and from M6 also its snapshots and
  the copies shipped to object storage.
- Put the data directory on an encrypted disk.
- With privacy mode **on**, Kronik seals credential headers on HTTP
  requests and responses, WebSocket and SSE opens, accepts and refusals.
  It uses the subject's key when there is one, otherwise a key in Kronik's
  keystore that no application can name or erase. Back up the keystore.
  A credential alone does not hide a public path or query. Use a subject
  for other personal data. The API replaces credential header
  values with `[redacted]` for **every** caller, including `pii:read`,
  `admin` and the local Unix socket. This covers main and fork turns,
  JSON and Markdown diffs, MCP `get_diff` and the diff evaluated by
  `policy test`. It also covers a credential header used as the ingress
  key. Header names are matched case-insensitively: any name containing
  `authorization`, `sec-websocket-protocol`, `x-auth`, `cookie`, `api-key`,
  `apikey`, `api_key`, `access-key`, `session`, `jwt` or `password`, or
  ending in `token` or `secret`. A reviewer with `pii:read` can still see
  which stored secret an HTTP effect uses (name and version hash, not the
  value) in a diff.
- Enabling privacy mode does not protect earlier untagged headers.
  `kronik privacy reseal` cannot identify them. Rotate long-lived tokens;
  treat old logs, snapshots, backups and forks as sensitive until retention
  removes them. Prefer short-lived tokens. A replay with personal data
  gets the original values, as does crash recovery. A `--no-pii` fork
  gets pseudonyms instead, so more proposals may require approval.
- Bodies and URLs can carry tokens too. Without `pii:read`, the diff
  also shows `[redacted]` for every body value of a
  response, a connection frame or an HTTP effect, other than a blob's
  reference and a subject's redacted value, for each key of a JSON body's
  path, and for the user info, query and fragment of an effect's URL
  (#2057). Use the proposal's `diff_hash` for approval. It identifies the
  stored diff, which proposal policy evaluates, not the redacted view.
- At every start `kronik serve` gives the data directory mode 0700 (0710
  when the API socket is inside it, so that the socket's group can reach
  it), `keys/` mode 0700, and the key stores in it (`master.key`,
  `secrets.db` and `keystore.db`, with their SQLite `-wal` and `-shm`
  files) mode 0600. It creates the token store, `tokens.db`, with mode 0600
  too, but does not correct one that others could write: see
  [who owns the data directory](#who-owns-the-data-directory). New or
  replaced KMS ciphertext envelopes are mode 0600; loading an existing or
  custom `wrapped_file` does not universally reset its permissions. The API
  socket has mode 0660. Where Kronik sets no file mode, the process's
  default permissions apply; the directory's mode keeps those files private.
  The systemd unit that `kronik serve --init` installs creates the data
  directory with mode 0700 too.

## Who owns the data directory

The data directory belongs to the user the daemon runs as: root for the root
service, `kronik` for the nonroot service, and you for a daemon that you start
yourself. The daemon accepts every API token whose hash is in
`keys/tokens.db`, so whoever can write or replace that file can give a token
of their own the `admin` scope.

`kronik serve` therefore stops with `BAD_REQUEST`, before it reads the log,
unless

- the data directory and `keys/` belong to its own user, and `keys/` is not a
  symbolic link;
- `tokens.db` and the `-wal`, `-shm` and `-journal` files beside it, where
  they exist, are regular files of that user with one hard link and no
  permission for the group or others.

The message names the path, its owner and its mode. A cluster member's copy of
the token store has to meet the same rule, and so does `otel.key`, the key
that a node without a master key hashes exported actor keys with.

Kronik does not correct any of this itself: a file that others could write may
already hold their token. Find out who could write there.

- A copy or a backup that lost the file modes: `chmod 600` the file.
- A user whose changes you can account for: stop that user's processes, since
  one that has a file open can still write to it, and give the files to the
  daemon's user. For uid 1000 and the root service that is
  `chown -R --from=1000 root: /var/lib/kronik`. Without `--from`, `chown -R`
  would also take the files of foreign actors, which have owners of their own.
- Anyone else: move `tokens.db` and the files beside it whose names start with
  `tokens.db-` out of the data directory, and create the tokens again with
  `kronik token create`. Leave the other files in `keys/`: they hold the
  secrets and the subject keys. Someone who owned the data directory itself
  could have changed the log, the deployed code and the policies too, so in
  that case restore the installation into a new directory.

**The root service.** Its unit has `StateDirectory=kronik`: unless
`/var/lib/kronik` belongs to both root and the group `kronik`, systemd gives
root everything in it before the daemon starts, a planted token store
included, and the daemon cannot tell. So do not give that directory to another
user, and after it happened do not just `chown` it back and start the service.
Run `kronik serve --init --root` again: it warns whose the directory was,
gives the directory itself to root and the group, and stops while anything
directly in it belongs to another user or the token store does not meet the
rule above. A later start then refuses that token store too. To have every
start look at the owner, take the directory out of systemd's hands with
`systemctl edit kronik.service`, and restart the service:

```ini
[Service]
StateDirectory=
ReadWritePaths=/var/lib/kronik
```

The directories above the data directory are not checked, and whoever can
write to one of them can replace it: keep it below directories that only root
can write to. `kronik doctor` reports a data directory that belongs to neither
root nor the `kronik` user (`data_dir`).

## Cluster members

- **Listener.** `kronik cluster init` and `kronik cluster join` set the
  daemon's cluster address with `--listen` (default `0.0.0.0:7480`, all
  IPv4 interfaces). `--advertise` tells peers where to connect; it does
  not restrict the bind. Allow TCP to this port only from member hosts,
  including a host you intend to join. This is not the gateway or the API.
  Members use HTTP/2 over mutually authenticated TLS 1.3: the cluster CA
  signs each member's certificate, whose serial number identifies the
  member. Only `/join` accepts a caller without a client certificate, and
  it requires a valid join token. The cluster port gives each handshake
  (TLS, then HTTP/2) 3 s and closes idle connections after 3 s without
  an open request. Once TLS completes, clients without certificates can
  hold at most half the slots. A `/join` request body must fit in 32 KiB
  and arrive within 10 s. These limits do not replace the firewall rule.
- **Admission.** `kronik cluster token` prints a bearer token valid for
  60 minutes by default (`--ttl-minutes`, 1 to 525600: a year at most).
  It names the cluster, the issuing member's address, the CA's SHA-256
  fingerprint and an expiry. The joiner pins the CA to that fingerprint;
  the cluster checks the token's keyed BLAKE3 hash, cluster id and
  expiry. Send the token privately: anyone who holds it and can reach the
  port can reuse it until expiry. There is no per-token revocation. A new
  member joins as a learner and becomes a voter after catching up; token
  expiry does not undo admission.
- **Keys on disk.** The leader issues the new member an id, a certificate
  and a private key (`node.pem`, `node.key`). It also sends the shared CA
  certificate and signing key (`ca.pem`, `ca.key`), and the shared key
  for signing join tokens (`cluster.key`). `init` and `join` write these
  files with mode 0600 under `<data_dir>/cluster/`, alongside the member
  settings (`member.json`), membership book (`members`) and Raft state
  (`shard-<id>.state`). Every member can therefore issue certificates and join
  tokens. A stolen copy of the data directory exposes those signing keys
  even if the master key is kept out of its backups.
- `init` and `join` create the cluster directory with mode 0700 and
  replace each file atomically. They refuse links and files accessible
  to group or others. An existing cluster directory must be owned by
  the service user and not writable by anyone else. Joining requires
  `[keys] source = "file"`: if the leader has a configured master key
  file, the joiner receives that key over TLS and writes it to the
  configured `master_key_file` if absent. It keeps an identical key and
  refuses to overwrite a different one.
- **Leaving is not revocation.** Run `kronik cluster leave` on the departing
  member while its daemon is running. It hands over the shards it leads
  and waits for removal from every shard. Then stop the daemon and remove
  the host's network access. For a lost or rolled-back disk, instead
  [fence the old member and retire its id](operations.md#replacing-a-lost-disk)
  with `cluster leave --lost` on shard 0's leader. In either case, the
  host still holds the data
  replicated up to departure, its certificate and private key, the shared
  signing keys and any file master key. `leave` neither wipes those copies
  nor revokes the certificate or rotates shared keys. Protect or securely
  dispose of the disks and backups when decommissioning the host.
- **A member can drain any other.** `kronik node drain` runs on any member
  and needs only that member's certificate, so root on one member can move
  the leaderships off another. The audit record has the reason and the local
  user's id, not the member that the command ran on.

See [A cluster](operations.md#a-cluster) for the setup and removal procedure.

## API access

- **Unix socket.** The JSON API listens on a Unix socket,
  `/run/kronik/api.sock` unless `--api-socket` says otherwise, with mode
  0660: the socket file's owner and group can use the API, nobody else.
  A caller without a token has every scope there, so whoever can connect
  has full control; a caller that sends a token gets that token's scopes.
- **Tokens and scopes (M5).** `kronik token create` makes a bearer token
  with scopes: `read`, `fork`, `propose`, `approve`, `promote`, `operate`
  (grants, limits, secrets, messages and resends on main), `pii:read` and
  `admin` (every scope, and tokens). An agent's token has `read`, `fork`
  and `propose` by default: it can read, fork, propose and ask for an
  approval, and a human with `approve` and `promote` takes it from there.
  The token is shown once; `<data dir>/keys/tokens.db` (mode 0600) keeps
  its BLAKE3 hash, never the token, and `kronik token revoke` stops it at
  once, on every listener. Every request is checked against the scope its
  route needs (`SCOPE_MISSING` otherwise), MCP tool calls included.
- **The API over TCP (M5)** is off unless `server.api_listen` or
  `--api-listen` sets an address. There, every request needs
  `Authorization: Bearer <token>` (`UNAUTHENTICATED` otherwise), checked
  before the body is read. Without `[tls]` only a loopback address is
  accepted; with it, the TCP API uses the gateway's certificate, so tokens
  never cross a network in the clear. A client has 10 s to send a request
  head and 120 s for its body; how many connections may be open at once
  follows from the limit on open files (below).
- **Audit.** Every mutation needs a non-empty reason (`REASON_REQUIRED`
  otherwise) and can run as a dry run first. It is recorded with the reason,
  the wall-clock time and the caller's token id: `token:<name>` for a token,
  else `unix:uid=<n>`, the uid of the connecting process from the socket's
  peer credentials. Token names are never reused, so the id stays
  unambiguous in the log.
  Secret/token changes record intent before changing their stores and
  record a `.failed` event if the change fails; intent is not proof of
  success. Audit export emits `kronik.audit/v3` only. Free text, names and
  spans are scrubbed for secret values and token spellings. A line's
  `record_hash` covers the scrubbed free text and is keyed with the master
  key, so it does not confirm a guess of private text, and checking it
  (`kronik audit verify`) needs the master key. Subject masking handles
  case, percent encoding and identifier boundaries.
  Since v0.5.0 the node can rebuild the secret inventory after a restart
  using retained copies of deleted built-in versions and encrypted,
  scrub-only copies of recorded external versions
  ([ADR 0082, amended 2026-12-04](../adr/0082-what-leaves-the-node.md#amendment-2026-12-04-the-retained-secret-inventory-is-complete)).
  While the inventory is uncertified, privacy-sensitive API projections
  return 503 `SECRET_UNAVAILABLE` and both exporters stall without advancing
  their cursors. A mutation waits for a rebuild in flight for at most
  `[secrets] fetch_timeout` plus 5 s. If the wait expires, it records
  `[withheld: secrets could not be loaded]` in place of its reason. While
  rebuilds keep failing, it records the placeholder without waiting.
  Unrelated node work remains usable.
  Export rewind also records intent before its effect; intent is not a
  success claim. An owned task preserves the durable replay request after
  caller cancellation. Configuration observations remain source-audited
  even if the export cursor cache is unavailable.
- **The gateway** does not authenticate requests: every deployed route is
  open to whoever can reach the port. A config-less `kronik serve` listens
  on `127.0.0.1:8080` (no file, so `[tls]` is off). With a file, the bound
  address is `server.http_listen` when set, else `127.0.0.1:8080` with
  `[tls]` off and `0.0.0.0:443` with `[tls]` `files` or `acme`.
  `--http-listen` overrides the file. `kronik serve --init` without
  `--domain` and without `--http-listen` writes
  `http_listen = "0.0.0.0:80"` and `[tls] mode = "off"`, and binds that, not
  the loopback port of a config-less start. With `--domain` it writes
  `0.0.0.0:443` and ACME, unless `--http-listen` names another address,
  which is written into the file instead. HTTPS is on when `[tls]` sets
  `mode = "files"` (a certificate and key, reloaded every 12 hours) or
  `mode = "acme"` (a certificate for `domains` by ACME TLS-ALPN-01 on the
  gateway's own port, renewed 30 days before expiry or at the last third
  of a shorter life), since M6
  ([ADR 0009](../adr/0009-acme-instant-acme.md)). A
  client has 10 s to send a request head. A kind whose code does not import
  `blobs` accepts a body of at most 1 MiB, and that body must arrive within
  30 s. A kind whose code imports `blobs` (the actor world does, so an SDK
  actor does) accepts a body up to the kind's upload size, 64 MiB by default
  (`kronik limits set <kind> --upload-size`). That body has no whole-body
  deadline: a chunk must arrive within an idle timeout of 30 s, and once a
  30 s grace has passed it must average `[gateway] upload_min_rate` (8 KiB/s).
  At that rate a full upload holds the connection for hours. On a cluster
  of more than one shard, the leader of shard 0 holds an upload for an
  actor whose shard another member leads in memory before it forwards it:
  up to the upload size, at most 63 MiB per request. The limit on open
  files (below) sets the gateway's connection cap. On each listener,
  including a follower's, one client address may hold a quarter of the
  slots (at least four, within the cap). Connections count from accept,
  before a request head arrives. Over that share the gateway answers
  `503 UNAVAILABLE` with `retry-after: 1` and `connection: close`; if all
  64 refusal slots are busy, it closes the connection without an answer.
  A reverse proxy carries many users' traffic from one address: list it
  in `[gateway] trusted_proxies`, which exempts it from the share. If a
  response write makes no progress for `[connections] ping_timeout`, the
  gateway closes the connection and frees the slot.
  An actor's response cannot set
  `Content-Length`, `Connection`, `Transfer-Encoding` or another hop-by-hop
  header, nor `kronik-turn-id`, so it cannot spill into the next response
  on a connection; a status outside 200 to 599, an informational one (1xx)
  or one of 600 and above, or a header or reply content type the gateway
  cannot send, such as one with a newline, fails the turn, which keeps none
  of its writes or messages, and is answered with `TURN_FAILED`. A failure
  inside Kronik is answered with a generic
  `INTERNAL`, and the daemon's log has the details. Without TLS, keep the
  gateway on a private address or behind a proxy that terminates TLS.
- **File descriptors.** `kronik serve` raises its soft limit on open files
  to the hard one at start (the systemd unit sets `LimitNOFILE=65536`) and
  keeps half of them, at most 1 024, for the log, the actor databases and
  the key stores. On a standalone node the gateway may hold three quarters
  of the rest (between 16 and 1 024) and the TCP API a quarter (between 4
  and 256). On a cluster member, the cluster port, admin listener and TCP
  API (if enabled) each get a quarter, at most 256. The gateway gets what
  remains, at most 1 024. For example, with a limit of 1 024 and the TCP
  API off, a member allows 128 cluster, 128 admin and 256 gateway
  connections. The start-up logs `cluster member started` and
  `kronik is serving` show the caps. A failed `accept()` is logged and
  retried after a pause of up to a second. The admin listener gives a
  client 10 s for a request head. Its public sign-in, callback and session
  operations take no body: one is refused with `PAYLOAD_TOO_LARGE` before
  it is buffered, at once when `Content-Length` declares it. A logout with
  its session and the other API operations, which need a credential, keep
  the API's 64 MiB.
- **Request bodies.** The API reads a request body of at most 64 MiB on the
  Unix socket, the TCP API and the admin listener, and refuses a larger one
  with `PAYLOAD_TOO_LARGE`, at once when `Content-Length` declares it. A GET
  or HEAD takes no body: one with a body is refused the same way before it
  is buffered, or left unread by the routes that stream their answer (events
  and blob content). Each of those listeners holds at most 256 MiB of
  request bodies at once, across its connections: the bodies it is reading
  or handling ([ADR 0199](../adr/0199-request-body-budget.md)). A declared
  length counts before any of the body arrives, and a chunked body's chunks
  as they arrive. A body that does not fit is refused with `UNAVAILABLE`
  (503) before it is buffered; a request without a body is not affected. So
  a caller with any token, even one with only `read`, cannot make a listener
  hold more than 256 MiB of bodies, whatever its connection cap.
- **Pending sign-ins.** `GET /v1/auth/login` on the admin listener needs no
  credential. Each request starts a sign-in that stays pending until its
  callback, for at most five minutes, and the daemon keeps at most 256
  pending sign-ins. When all 256 are in use, a new sign-in replaces the
  oldest pending one of the client address that holds the most: the
  connection's IPv4 address, or its IPv6 address's /64. So a client that
  starts sign-ins faster than they expire replaces its own. It cannot keep
  another address from starting a sign-in, and an address's only pending
  sign-in is replaced only when 256 addresses each hold one. Clients
  behind one NAT or proxy count as one address.

The MCP server is served at `/mcp` on the Unix socket and, with
`--api-listen`, on TCP. It makes every tool call as an API request with the
caller's token, so an agent has exactly its token's scopes. A token without
`pii:read` always gets forks without personal data: the API records
`no_pii` on every fork and proposal it makes, and in every privacy mode the
fork's actors read each value tagged with a subject as a pseudonym (see
[forks without personal data](https://github.com/G-man3207/Kronik/wiki/Privacy#forks-without-personal-data)).
Policy and approvals for proposals exist since M3.

On the socket, `/mcp` accepts only loopback `Host` names, which is what
`kronik mcp` sends. Over TCP it accepts any `Host`, and it refuses with 403
every request that carries an `Origin` header, whatever its value
([ADR 0008](../adr/0008-mcp-server.md), amendment 2026-12-05). A `Host`
check guards against DNS rebinding, where a browser lends a page its
ambient credentials, and the TCP listener has none to lend: every request
needs a bearer token, the listener reads no cookie and the API sends no
CORS headers. The admin listener, which has the OIDC session cookie, does
not serve `/mcp`. Only a browser sends `Origin`, and MCP clients outside a
browser send none, so refusing it keeps browsers out should the listener
ever gain ambient credentials.

**Previews (M11)** run unapproved proposal code for anyone who reaches the
gateway, with only the `fork` scope behind them. With `[gateway]
preview_domain` they answer only at `<id>.<preview_domain>`; the domain
must not be, or be a parent of, a `[tls] domains` name (refused at start).
Make it a separate registrable domain (`example-preview.com`, not
`preview.example.com`): a subdomain of the production site shares its
site, so cookies set for `Domain=example.com` reach preview code, and
SameSite defences treat the two as one. Without a preview domain previews
answer under `/__preview/<id>/` on the production origin; there Kronik
drops the request's `Cookie`, `Authorization` and `Proxy-Authorization` headers before the
preview's code and log see them, keeps only an allowlist of response
headers (no `Set-Cookie`, HSTS, `Clear-Site-Data`, NEL/Report-To or
`Location`), and adds `Content-Security-Policy: sandbox`, so a preview
page runs in an opaque origin and cannot read or use the production
site's cookies.
Prefer a preview domain wherever previews take traffic from browsers.

## WebSocket and SSE connections

Long-lived connections ([Connections](https://github.com/G-man3207/Kronik/wiki/Connections), M24):

- **Owner-only sending.** Only the actor that accepted a connection sends
  on it or closes it: another actor's frames to it are recorded as dropped
  and never delivered
  ([ADR 0114](../adr/0114-only-the-accepting-actor-sends.md)). A
  connection's id is 128 random bits, so an actor cannot find another
  actor's connections by guessing ids; a frame to an id that no live
  connection has is recorded as dropped.
- **WebSocket origins.** A browser sends the page's `Origin` and may send
  the user's cookies even when another site opens the socket. Before the
  actor runs, the gateway compares the origin's host and port with `Host`
  ([ADR 0229](../adr/0229-websocket-origins.md)). Missing ports default to
  80 for an HTTP origin or 443 for HTTPS. The gateway may sit behind a TLS
  proxy, so it does not compare the scheme with the connection's scheme.
  Preserve the client's `Host` and `Origin` at the proxy.
  For pages served elsewhere, set `[gateway] websocket_origins` to their
  exact origins, for example `["https://app.example"]`. This trusts those
  pages on **all** WebSocket routes. `["*"]` allows any origin; do not use
  it for cookie-authenticated apps. A disallowed, `null`, malformed or
  repeated `Origin` gets `403 WEBSOCKET_ORIGIN_REFUSED` and no turn.
  Clients without `Origin` are admitted, so this is not authentication.
  Authenticate in `open`; `request.origin()` still lets the actor enforce
  a narrower policy. Kronik's admin cookies are stripped as for HTTP.
  This check does not apply to SSE.
- **Tokens in `Sec-WebSocket-Protocol`.** Browsers cannot set
  `Authorization` on a WebSocket, so apps pass bearer tokens in this
  header. With privacy mode on Kronik seals it like `Authorization`,
  even before the actor knows the user. With privacy mode off the token
  stays in plain text. The API redacts the header and shows only the selected
  subprotocol's position, never its value. This does not change the live
  WebSocket handshake.
- **Subjects.** As for HTTP, only `[gateway] trusted_proxies` may set the
  subject of an open, and an empty list trusts nobody. `privacy.subject_from`
  is refused at start unless that list is non-empty, so a client cannot forge
  a subject and replay that subject's saved response. An actor that learns
  its user from a token sets the connection's subject in its accept; the API
  shows a connection's subject only with `pii:read`.
- **Caps and memory.** Connections are capped in total, per actor and per
  client (the forwarded client behind a trusted proxy, an IPv6 /64), and
  their buffers per connection and node-wide (`[connections]`). A client
  that stops reading is closed as a slow consumer within `ping_timeout`.
- **`connection:send-now`** sends during a turn, before it commits, and
  needs its grant (always delivery class `unsafe`); buffered `send`,
  `broadcast` and `close` on the actor's own connections need none. A
  revealed secret in the frame is replaced with `[secret:<name>]` before
  it is sent or recorded, the same as a buffered send.
- **Closing a client.** An operator closes any open connection, such as an
  abusive client's, with `kronik connections close` (scope `operate`); the
  reason is audited.

## Root

`kronik serve --init` uses root only for setup and installs the nonroot
`kronik` service (M21), the default from 0.7.0. Before 0.7.0 it installed the
root service of v0.1 to v0.4, which `kronik serve --init --root` still does,
and the nonroot service was the opt-in `--init --rootless`. Its design is
accepted
([ADR 0060](../adr/0060-non-root-daemon-user-namespace.md),
[ADR 0061](../adr/0061-runsc-in-the-kronik-user-namespace.md),
[ADR 0062](../adr/0062-non-root-systemd-units.md) and
[ADR 0065](../adr/0065-api-peer-identity-acceptor.md)), and the installed
proofs of [ADR 0064](../adr/0064-foreign-isolation-conformance.md) passed on
2026-11-14 on GitHub-hosted Ubuntu 24.04 runners (virtual machines on AMD
and Intel hosts), once with that
distribution's AppArmor restriction on unprivileged user namespaces active and
once with it lifted. Kronik checks `user.max_user_namespaces` and
`kernel.unprivileged_userns_clone` and does nothing about the AppArmor
restriction: the namespace is made by root, and the proofs passed with it on.
They have not run on other distributions.

The daemon runs as `kronik` with the group `kronik` and the umask 0007. Its
API acceptor stays in the initial user namespace with that host uid and no
capability, so Unix peer uids remain real host identities in the audit trail
and for token attribution. Before the logger and the runtime start, the
daemon binds its ports and then empties all capability sets, including when
foreign isolation is unavailable and only Wasm actors can run.

The sandboxes need root inside a namespace, not on the host. A short-lived,
root-controlled setup (`kronik userns pin`, run by `kronik-userns.service`)
pins a user namespace owned by `kronik`, with namespace root mapped to that
user and ids 1 to 65535 to its subordinate range. At start the daemon checks
the namespace's type, owner and exact maps through one open descriptor and
enters that descriptor; namespace root is the nonzero host uid, never host
root. `runsc` and `runc` then run as namespace root inside it. The brief's M21
says "`runsc` runs in rootless mode where the kernel allows it"; Kronik does
not use `runsc --rootless`, whose limits ADR 0061 describes. The maintainers
ratified that deviation from the brief's wording on 2026-11-13. A missing pin
or delegation gives typed foreign unavailability (`FOREIGN_UNAVAILABLE` with
the reason), never an automatic trusted runtime or a root fallback. The pinned
namespace denies `setgroups(2)`: namespace root could otherwise drop the
supplementary groups the unit runs with (`kvm`, the service user's groups) and
so reach a file whose mode denies one of those groups, such as `0604
root:kvm`. Every namespace made inside it inherits the denial.

`serve --init --root` installs the separate root service,
which keeps the hardening decisions of
[ADR 0027](../adr/0027-systemd-unit-hardening.md). Both
modes keep strict host file system protection, no-new-privileges and private
runtime storage. `RestrictSUIDSGID` stays out because M14's `runsc restore`
needs `openat2`.

Image unpacking clears setuid and setgid bits, as do gVisor directory
checkpoints and copies. A sandbox can still set them in its own persistent
directory: in the nonroot installation namespace-root ownership maps to the
service uid, and a root installation can leave root-owned files. Keep those
private trees private and never copy their modes into a public or executable
location. A microVM's guest inode modes stay inside its opaque drive; they
are not host setid files.

A microVM's VMM (M20) that escaped its guest can change three
files of the host's data file system and nothing else there: its data drive
and the two files of a snapshot, which the daemon makes before the VMM starts.
Its output directory is read-only, so it creates, renames and removes nothing
in it. Each file it writes is limited to the larger of the data drive (1 GiB)
and the VM's memory (`RLIMIT_FSIZE`; a write past it ends the VMM), and a data
drive that grew past its size is refused at the next start or checkpoint.
`/dev/kvm` is bound read-only: the VMM opens and uses the device, but on a root
installation, where the VMM is uid 0 and owns the device node, it cannot
change the node's mode, owner or ACLs. Its jail directory is under
`[foreign] run_dir`, but it is a small file system of its own (1 MiB, 64
inodes), so what the VMM writes there never fills the host's `/run` or a disk.
Its disk I/O bandwidth is not limited
([ADR 0095](../adr/0095-pinned-firecracker-guest.md)).

A command that root runs against a nonroot installation (`sudo kronik ...`,
`sudo kronik doctor`, the readiness check of `serve --init`) does not connect
to the API socket by path: `/run/kronik` belongs to the service user, who could
put a link to another of the host's sockets, a FIFO or a listener of its own in
place of the daemon's socket, and root would connect with its own authority
and send its token. Root reaches the socket's directory from `/` through
directories that root controls and links that root made only, opens the socket
without following a link, requires a socket that the directory's owner made,
connects to exactly that inode and requires the same owner at the other end
(`SO_PEERCRED`); anything else is refused with the reason. The service user can
still answer root's requests, as the daemon does; it cannot redirect them. A
socket in a directory that only root controls (the root service's) is used as
before.

`sudo kronik restore` into a nonroot installation works in two phases: as root
it reads the key source and checks the newest keystore backup, then it gives up
root and reads the rest of the bucket as the data directory's owner. A
`file://` bucket may belong to the service user (the daemon ships to
`/var/lib/kronik-ship`), so in the root phase it is read by descriptor: reached
from `/` without following a link anywhere, never created, and below it only
real directories on its file system and regular files with one link, the
wrapped key at most 1 MiB. A link to a file that only root may read, a
FIFO that would hang the restore, or a linked directory in the bucket fails
the restore instead. (A mount on the way is crossed: on a host whose
`/etc/fuse.conf` has `user_allow_other`, a FUSE mount of the bucket's owner
that stalls could still hang the restore until it is interrupted.)

`sudo kronik audit verify` against a nonroot installation also reads only the
master key (and the credentials of an `s3://` sink) as root, then gives up
root and reads the log, `export.json`, the stores and a `file://` sink as the
data directory's owner. It opens a log segment or `export.json` only if it is
a regular file with one link and at most 4 GiB, without following a link or
waiting on a FIFO, so a link to a file that only root may read, or a FIFO in a
segment's place, fails the command. It reads a `file://` sink's files the same
way, and copies a store in `keys` for the check against the key only if it is
a regular file with one link and at most 64 GiB, so a FIFO, a link or a sparse
file over the cap planted there fails the command instead of hanging it or
filling the temporary directory. `upgrade check` and `restore` copy the stores
the same way after their drop.

`sudo kronik cluster init` gives up root for the data directory's owner before
it locks or reads that directory, also with `--dry-run`. The dry run reads the
log's segments as `kronik audit verify` does, so a link, a FIFO or a second
hard link in a segment's place fails the plan at once instead of reading a
file of root's or hanging with the data directory's lock held.

On a nonroot installation, check the host with `sudo kronik doctor --rootless`.
Plain `kronik doctor` run as root checks the host as root, by path, also in the
service user's directories (the run directory, the data directory's key
source). Nothing exploitable was found there, but the rule that root opens
nothing in a tree another user controls
([ADR 0062](../adr/0062-non-root-systemd-units.md)) holds only with
`--rootless`, which reads the key source as root and then runs the other checks
as the service user.

The installer picks the `kronik` user's subordinate ranges so that they overlap
no account and no range in `/etc/passwd`, `/etc/group`, `/etc/subuid`,
`/etc/subgid` and the accounts the name service enumerates (`getent`). A
directory service that does not enumerate its accounts (sssd or LDAP with
`enumerate = false`) hides its users from that check, so the range can cover a
real remote uid; namespace root can become any uid of the range, and so reach
that user's files on the host. On such a host, make sure that the range that
`kronik userns status` shows holds no remote account.

`/run/kronik` is mode 0750 with group `kronik`: whoever may use the API socket
can list it. The runtime state of the sandboxes beneath it (`runsc/`, `runc/`)
is mode 0700, because a runtime's state file holds the container's
environment, resolved secret values included. Only the service user and host
root can read it, not every member of the API group.

The nonroot service is `kronik serve --rootless` (M21,
[ADR 0060](../adr/0060-non-root-daemon-user-namespace.md)); the unit that
`serve --init --rootless` writes passes the flag. The daemon needs write access to the
data directory and to the socket's directory (by default `/var/lib/kronik` and
`/run/kronik`). While it still has one thread it takes the data directory's
lock and binds its listeners, then empties all its capability sets and sets
`no_new_privs`, moves into a `daemon` leaf of its cgroup when that cgroup is
delegated to it, and starts a small acceptor process that stays in the initial
user namespace without any capability and hands each API connection over
together with its caller's host uid, so the audit trail and token attribution
keep real uids. Last it enters the pinned Kronik user namespace if one exists.
Foreign actors need both the namespace and the delegated cgroup. Without them
it still serves Wasm actors, and foreign actors answer `FOREIGN_UNAVAILABLE`
with the reason; it never falls back to a weaker backend or to unbounded
resources. `kronik userns
status` shows the namespace.

`--rootless` fails closed. It stops with `ROOTLESS_UNAVAILABLE`, before it
creates or binds anything, where it cannot keep the promise above: as root;
when the real, effective and saved user ids are not one and the same; and in a
user namespace whose uid map is not the host's identity map, such as a
rootless container or a nested user namespace. There the kernel would
translate every API caller's uid, and the audit trail and token attribution
would name the wrong users. Rootless containers and nested user namespaces are
not supported for the nonroot unit: use the root service (`serve --init
--root`). `kronik doctor --rootless` reports the same condition as `uid_view`
before the service is started.

Plain `kronik serve`, without `--rootless`, starts as it did before M21, as
root or as an ordinary user: it takes no early lock, forks no acceptor, empties
no capability set, does not set `no_new_privs` and does not enter a namespace.
