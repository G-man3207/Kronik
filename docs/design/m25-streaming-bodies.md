# M25 streaming bodies: design

Status: accepted design for M25 (v0.5), 2026-11-13; built by slices B1 to
B13 and the M25 review's fixes (2026-11-14), and switched on for good by
M26's B20; the as-built notes record where the build differs. It fixes what
the implementation slices of §18 build, so that none of them has to decide anything again. It
builds on [M1 core](m1-core.md), [M2 effects](m2-effects.md),
[M3 fork](m3-fork.md), [M6 storage](m6-storage.md),
[M8 privacy](m8-privacy.md) and [ADR 0070](../adr/0070-wasi-http-outgoing-handler.md).
The decisions are ADRs [0117](../adr/0117-blob-store.md) (the store),
[0118](../adr/0118-sealed-blob-identity.md) (identities and metadata),
[0119](../adr/0119-blob-reference-graph.md) (references),
[0120](../adr/0120-blob-gc-roots-and-leases.md) (collection),
[0121](../adr/0121-blob-interface-and-wasi-0-3.md) (the interface) and
[0122](../adr/0122-shipping-and-restoring-blobs.md) (shipping). ADR 0113 of
the M24 design (the v0.5 actor ABI) sets the rule both milestones follow:
v0.5 is `kronik:actor@0.1.1`, which grows only by new interfaces (and M24's
one optional export), each complete when it first appears. M26 ([blob storage for apps](m26-blobs.md)) completes ownership,
collection, privacy and shipping; both milestones land before v0.5.0.

## 1. Scope

The brief's M25 bullets, as requirements:

| | Requirement |
| --- | --- |
| R1 | Bodies above a threshold, 1 MiB by default, are stored content-addressed in the blob store; the log holds only the hash and the size. |
| R2 | An upload is streamed into the blob store before the turn starts, so the turn sees a complete body with a known hash. |
| R3 | An `http.fetch` response above the threshold is streamed to the blob store and the guest gets a handle; a large outgoing request body is given as a handle and streamed from the store; the recording holds only the hash, so replay gives the same blob. |
| R4 | A reference from an HTTP body or an effect result is borrowed: read access during the turn; the blob then lives as long as a log record within retention references it. A reference the actor has not received or created during the turn gives `BLOB_NOT_HELD`, even with the right hash. |
| R5 | The guest reads a large body in chunks through a handle, lazily, so replay fetches only what the guest reads. |
| R6 | Large responses are written to the store during the turn and streamed to the client after commit. Streaming while the turn works is SSE or `send-now` (M24). |

Acceptance criteria (the brief's, numbered for §17):

1. A 300 MB upload is received with constant memory and appears to the actor
   as a handle with hash and size.
2. An `http.fetch` of a 40 MB PDF is streamed to the blob store with constant
   memory, the guest gets a handle, and replay gives the same hash.
3. The log holds only the hash for bodies above the threshold, and replay
   reads the same bytes from the blob store.
4. A 1 GB response is streamed with constant memory.
5. A reference the actor has not received or created during the turn, for
   example a hash from an earlier turn, gives `BLOB_NOT_HELD`.

Outside M25: owning blobs (`put`, `retain`, `release`), blobs in messages,
collection of every root, privacy and the full shipping story are M26. Range
requests answered by the gateway, operator uploads through the API and blobs
in a cluster are outside v0.5 (§19).

## 2. Terms

| Term | Meaning |
| --- | --- |
| Inline body | Bytes inside the record (`Body.inline`), as before M25. |
| Blob body | `Body.blob`: a reference to a blob; the bytes are in the store. |
| Threshold | `Limits.blob_threshold_bytes`, per kind, 1 MiB by default. |
| Reads blobs | A component that imports `kronik:actor/blobs` (ADR 0119 §1). Only such a component gets blob bodies. |
| The turn's references, `T` | The references a turn may use (ADR 0119 §2): held ones (M26), those in its input, and those it obtained. |
| Borrowed | In `T` but not held: usable in this turn only. |
| Space | Where a blob is written: main's store, a fork's space, or an isolated replay's scratch space. |
| Lease | An in-memory root with an expiry, renewed by its holder (ADR 0120 §4). |

## 3. The paths at a glance

```text
upload:    client ─▶ gateway: route, M24 classification, body phase ──▶ spool ─▶ store
                                           │ (fsync, name, dir sync)          │
                                           └▶ root input with Body.blob ─▶ mailbox ─▶ turn
fetch:     turn ─▶ gate: TurnBegin ─▶ Net (stream) ─▶ scrub ─▶ spool ─▶ store ─▶ EffectResult ─▶ guest: blob-ref
request:   guest blob-ref ─▶ gate: check T, record ref ─▶ Net streams the body from the store
response:  guest writer ─▶ store ─▶ output::http(blob) ─▶ TurnRecord (fsync) ─▶ gateway streams from store
read:      guest blobs.get(ref, offset, len) ─▶ check T ─▶ store frames (lazy)
```

## 4. The `kronik-blob` crate

### 4.1 Interface

The crate depends on `kronik-core` (Env), `kronik-proto` (`BlobRef`),
`blake3`, `chacha20poly1305`, `crc32c`, `bytes`, `zeroize`, `thiserror` and
`tracing`; all are in the workspace. It holds no key and never reads
`keystore.db`.

```rust
/// "b3:<hex>" (no subject) or "b3s:<hex>" (keyed, ADR 0118).
pub struct BlobId { /* keyed, digest */ }
impl BlobId {
    pub const fn plain(digest: [u8; 32]) -> BlobId;
    pub const fn keyed(digest: [u8; 32]) -> BlobId;
    pub fn parse(s: &str) -> Result<BlobId, BlobError>;
    pub fn file_name(&self) -> String;                 // "b3-<hex>" or "b3s-<hex>"
    pub fn from_file_name(name: &str) -> Option<BlobId>;
    pub fn shard(&self) -> String;                     // digest[0] as two hex digits
}
/// A complete reference (ADR 0118 §3).
pub struct BlobMeta { pub id: BlobId, pub size: u64, pub subject: Option<String>, pub key_version: u32 }
impl BlobMeta {
    pub fn to_pb(&self) -> pb::BlobRef;
    pub fn from_pb(r: &pb::BlobRef) -> Result<BlobMeta, BlobError>;   // validates ADR 0118 §3
}
/// Keys of one subject's blobs, from `Sealer::blob_keys` (§4.6).
pub struct BlobKeys {
    pub subject: String,
    pub key_version: u32,
    pub identity: Zeroizing<[u8; 32]>,          // K_id
    pub seal: Option<Zeroizing<[u8; 32]>>,      // the blob key derived from K(s, v), when privacy mode is on
}
/// Keys for readers, never created by a lookup.
pub trait KeyAccess: Send + Sync {
    fn seal_key(&self, subject: &str, version: u32) -> KeyAnswer;      // Found(blob key) | Erased | Missing
    fn identity_key(&self, subject: &str, version: u32) -> KeyAnswer;  // K_id, to verify an identity
}
pub enum Space { Main, Fork(String), Scratch(PathBuf) }

pub struct BlobStore { /* env, paths, per-directory claim and sync locks, leases, free space */ }
impl BlobStore {
    /// Creates the layout if missing, syncs the 256 shard directories,
    /// deletes tmp/ (ADR 0117 §4.4).
    pub async fn open(env: Env, data_dir: &Path, cfg: StoreConfig) -> Result<Arc<BlobStore>, BlobError>;
    /// The same for a fork or scratch space, once per space per process.
    pub async fn prepare(&self, space: &Space) -> Result<(), BlobError>;
    /// A writer of at most `limit` plaintext bytes; the blob joins `lease`.
    pub async fn writer(self: &Arc<Self>, space: Space, keys: Option<BlobKeys>, limit: u64, lease: Lease)
        -> Result<BlobWriter, BlobError>;
    pub async fn reader(&self, space: &Space, meta: &BlobMeta, keys: &dyn KeyAccess)
        -> Result<BlobReader, BlobError>;
    /// One sync_dir per shard directory holding a name of `ids` not yet
    /// synced, shared by concurrent callers (ADR 0117 §4.3).
    pub async fn ensure_durable(&self, space: &Space, ids: &[BlobId]) -> Result<(), BlobError>;
    pub fn leases(&self) -> &Arc<Leases>;
    pub async fn refresh_free(&self) -> Result<u64, BlobError>;
    pub fn set_free(&self, bytes: u64);
    /// Free bytes when below `[blobs] disk_reserve`, else None.
    pub fn below_reserve(&self) -> Option<u64>;
    pub async fn contains(&self, space: &Space, id: &BlobId) -> Result<bool, BlobError>;
    // From B10/B11: delete_space, delete, and the sweep (m26-blobs §6, §9).
}
impl BlobWriter {
    pub async fn write(&mut self, chunk: &[u8]) -> Result<(), BlobError>;  // checks the limit and the reserve
    pub fn written(&self) -> u64;
    /// Header, sync_data, rename or claim (ADR 0117 §4.2, §6).
    pub async fn finish(self) -> Result<BlobMeta, BlobError>;
    pub async fn abort(self);   // dropping a writer also deletes its part file
}
impl BlobReader {
    pub fn meta(&self) -> &BlobMeta;
    /// Up to `len` bytes from `offset`, reading and checking only the frames touched.
    pub async fn read_at(&self, offset: u64, len: usize) -> Result<Bytes, BlobError>;
    /// One frame, checked: sequential readers (the gateway, the shipper).
    pub async fn frame(&self, index: u64) -> Result<Bytes, BlobError>;
    pub fn frames(&self) -> u64;
    /// Every frame, the body digest and the identity.
    pub async fn verify(&self, keys: &dyn KeyAccess) -> Result<(), BlobError>;
}
pub enum BlobError {
    NotFound(BlobId), Corrupt { id: BlobId, why: String }, StoreFull { free: u64, reserve: u64 },
    Erased, KeyMissing(String /* subject */), TooLarge { limit: u64 }, Invalid(String),
    Io { context: &'static str, source: std::io::Error },
}
```

`StoreConfig { reserve: u64, lease_ttl: Duration }`; each writer gets its
own limit. Errors map to codes in §14: `Corrupt` is `STORAGE_CORRUPT`,
`NotFound` of a committed reference is `BLOB_MISSING`, and both a reserve
check (`StoreFull`) and a full file system (`Io` with `ErrorKind::StorageFull`)
give `BLOB_STORE_FULL`. Only the reserve check has free-space and reserve
figures. `Erased` is `SUBJECT_ERASED`, `KeyMissing` is `KEYSTORE_INCOMPLETE`.

### 4.2 Layout and format

As [ADR 0117](../adr/0117-blob-store.md) §1–§3: `<data>/blobs/objects/<2
hex>/<name>`, a 512-byte header, frames of 64 KiB with a CRC32C (plain) or an
AEAD tag (sealed). A fork's space is `<data>/branches/<fork>/blobs/`, an
isolated replay's scratch space `<data>/branches/<fork>/blobs/scratch/<tree>/`.

### 4.3 Writing and durability

The write protocol is ADR 0117 §4. Who calls `ensure_durable`, and when:

| Record appended | Blobs it references | Caller |
| --- | --- | --- |
| `TurnBegin` (an upload's input) | the request body | the gateway, when the spool finishes, before admission |
| `EffectResult` | request and response bodies | the effect gate, before `record()` |
| `TurnRecord` | input, output, effects, messages, timers, `blob_refs` | `Node::commit` of a turn record: the turn's created blobs |
| `StateRebase` turn parts (M13) | the rebased turns' references | rebase staging, after it copied every fork-space blob the turns reference into main's store |

A rebased turn may reference blobs in the rebase fork's space; staging copies
them into main's store (reader to writer, same identity) before it appends,
because the fork's space is deleted with the fork.

### 4.4 Reading

`reader` opens the object in the given space, then in main's store; checks
the header; `read_at` reads only the touched frames. A sealed file needs
`KeyAccess::seal_key`, and nothing in its header is trusted before the header
tag checks out under that key: `Erased` gives `BlobError::Erased`, `Missing` gives
`KeyMissing` (`KEYSTORE_INCOMPLETE` at the API, a host failure in a turn, as
for sealed values today).

### 4.5 Spaces

| Writer | Space |
| --- | --- |
| main's turns, main's gateway | `Main` |
| a fork's continuous replay, catch-up, `send_to_fork`, a preview's requests | `Fork(name)` |
| one root input's tree in isolated replay | `Scratch`, deleted when the tree's result is merged |
| `kronik upgrade check` | A space of its own, removed when the check ends. (As built: `Fork("upgrade-<engine version>")`, under the data directory's `branches`; no fork can have that name.) |

### 4.6 Keys

`kronik-privacy` adds:

```rust
impl Keystore {
    /// The subject's oldest key version that is not erased, created (after
    /// the erasure floor) when there is none: the identity version (ADR 0118).
    pub fn identity_key(&self, subject: &str, fresh: [u8; 32], nonce: [u8; 24], wall_ms: u64)
        -> Result<SubjectKey, PrivacyError>;
}
impl Sealer {
    /// K_id and, when the mode is on, the sealing key of that version.
    pub fn blob_keys(&self, subject: &str, fill: Fill<'_>, wall_ms: u64) -> Result<BlobKeys, PrivacyError>;
    /// `KeyAccess` for readers: the key of an exact version, never created.
    pub fn blob_key_access(&self) -> BlobKeyAccess<'_>;   // impl KeyAccess
}
```

`K_id` is `BLAKE3-derive-key("kronik blob identity v1", K(s, v))` and the
frame key `BLAKE3-derive-key("kronik blob seal v1", K(s, v))`
(`BLOB_IDENTITY_LABEL`, `BLOB_SEAL_LABEL`); values are sealed with `K(s, v)`
itself, so no two uses share a key. Both go through the existing
revision-bound key cache, which also remembers each subject's oldest live
version. A daemon always opens a keystore, in either privacy mode.
`Sealer::plain()` (tests, the simulator) names blobs with a fixed test key of
version 1 derived from the subject and never seals; a sealed blob it is asked
to read has no key there (`KEYSTORE_INCOMPLETE`).

### 4.7 A full store

Below the reserve, the gateway refuses a body that would become a blob
with 503 `BLOB_STORE_FULL` (ADR 0117 §9). When a turn's blob write hits
the reserve, the worker retries in place without writing a `TurnRecord`.
An effect response that cannot be stored is treated like a crash after
the request left. On `BLOB_STORE_FULL`, `Node::worker` backs off from
100 ms to 30 s, doubling the delay each time. It re-runs an open turn
from its `TurnBegin` and `open_effects` and retries any other job unchanged.
`kronik_blob_turn_retries_total` counts the retries.

The store's free space is read every second, and every frame written in
between is subtracted from the reading, so concurrent writers stop at the
reserve. After five attempts in a row that each began with room and
met the reserve anyway, the worker stops retrying and the caller gets
`BLOB_STORE_FULL`. With a durable `TurnBegin`, the worker tells the caller
to avoid resending the request and holds the actor for the next start,
which runs the open turn first. Without one, a caller can retry an
unrecorded request after making room. A mailbox message or timer stays
queued and holds the actor in either case. The worker also holds the actor
if a retry of an open turn stops on another error, such as a failure to
read `open_effects` (#1430).

## 5. The WIT and the turn host

### 5.1 The interface

`wit/kronik-actor.wit` becomes `package kronik:actor@0.1.1`, adds the
`blobs` interface of [ADR 0121](../adr/0121-blob-interface-and-wasi-0-3.md)
§1 with `@since(version = 0.1.1)`, and `world actor` imports it. No existing
type or function changes: `blob-ref`, `message.blobs` and `http-body.blob`
are used as they are. The SDKs' WIT copies (`sdk/python/wit`, `sdk/go/wit`)
follow. `allowlist.rs` accepts `kronik:actor/blobs` at 0.1.x (its test that
refuses it flips). Wasmtime 50 resolves 0.1.0 imports and exports against
0.1.1 definitions in both directions, so one binding generation serves old
and new components.

| Function | M25 | M26 |
| --- | --- | --- |
| `get(blob, offset, len)` | works | works |
| `writer`: `constructor`, `write`, `finish` | works; the result is borrowed | works |
| `put(bytes)` | traps `NOT_IMPLEMENTED` | works; the actor holds the result |
| `retain(blob)`, `release(blob)` | trap `NOT_IMPLEMENTED` | work |

### 5.2 Semantics

- `get`: `len` 0 to 1 MiB, else `invalid`; a reference not in `T` is
  `not-held`; an erased subject's blob is `erased`. Returns
  `min(len, size - offset)` bytes, an empty list at or past the end.
- `writer`: the constructor records the default subject; `write` takes at
  most 1 MiB per call and fails with `quota-exceeded` when the bytes the turn
  created would pass `blob_bytes_per_actor`; `finish` installs the blob (its
  bytes synced before its name exists, ADR 0117 §4) and adds the reference
  to `T` as borrowed; the turn's commit names every blob it finished durably
  before its record is appended (§4.3). A writer that is dropped or still
  open when the turn ends is discarded.
- Every function is denied in `describe` (it traps, like `state`).
- Bytes the store accepted for `get` and `write` count against the turn's
  blob budget, `fuel × 64` bytes; exceeding it traps with `FUEL_EXHAUSTED`.
  A guest-visible refusal (`erased`, `quota-exceeded`, including a
  `wasi:http` body the store will not take) does not count, and a chunk the
  remaining create quota or I/O budget cannot hold is refused before the
  store is called. A `get` is charged for every 64 KiB frame it touches,
  whole, since the store reads and checks whole frames
  (`kronik_runtime::read_charge`). Every blob the store finishes (`put`, a
  writer's `finish`, a spooled `wasi:http` request body) also costs one
  frame of the I/O budget (`BLOB_FINISH_BYTES`) on top of its bytes, since
  the store writes its header and syncs its file even for an empty blob or
  one it already has (#1482). A finish the budget cannot pay for traps
  before the store is called; a refused one costs nothing.
- A written blob counts against the create quota and the I/O budget by the
  bytes the store keeps, after scrubbing (below), not the bytes the guest
  passed: a secret shorter than its placeholder grows. A `write`, `put` or
  `finish` (which stores what the scrubber held back) whose scrubbed bytes
  do not fit what is left of either is `quota-exceeded` or `FUEL_EXHAUSTED`
  and stores nothing; a writer whose scrubber has taken in a refused chunk
  stores nothing more, and its later writes and its finish are
  `quota-exceeded`. When the store refused that chunk for the room the turn
  gave it, it has discarded the writer, with its part file and what the
  earlier chunks stored there, so the bytes they counted stop counting
  against either at that `write`, once, whether the guest then drops the
  writer or finishes it (#1683). The turn host remembers the discard.
  `finish` then closes the writer and returns `quota-exceeded` without
  reserving a frame of I/O, since there is no file to sync (#1773).
  A writer that still has its part file keeps the charge of its chunks
  when it is dropped. This covers both a writer that scrubs nothing and
  one whose scrubber stopped first at the writer's own limit of
  `blob_bytes_per_actor` bytes. A `finish` the store refuses
  (`erased` or `quota-exceeded`) keeps no blob, so, as for a refused `put`,
  the bytes the writer's chunks counted no longer count against either;
  the writer stays finished. The same holds for a spooled `wasi:http`
  request body that is not sent (§7.6): the bytes the store kept of it
  stop counting (#1682).
- A turn holds at most 64 writers open at once (`MAX_OPEN_WRITERS`); the
  constructor cannot return an error, so another traps. A writer creates its
  part file with its first full frame and writes every frame when it is
  complete, so it holds one frame of data at most.
- A writer's bytes are scrubbed of the secret values the turn has revealed so
  far, with the stream scrubber of §7.4; a value revealed later cannot be in
  bytes written before the guest had it. A turn that revealed nothing pays
  nothing.

### 5.3 Who reads blobs

`kronik_runtime::Program` computes `reads_blobs()` when it is created: whether
the component imports `kronik:actor/blobs`. `Node`'s per-kind state keeps
it, and `RouteEntry` gains `blobs: Option<BodyLimits { threshold, upload }>`
(from the program and the limits of the current epoch) for the gateway.
Forks and replays use the flag of the code they run.

### 5.4 The turn's references

The rules live in `kronik-runtime` (`host/blobs.rs`), so production and
every replay apply the same ones: `TurnHost` keeps `T` as a map from
(hash, size) to the complete reference, the open writers, the bytes the turn
created and the bytes it moved. Storage sits behind a trait the scheduler and
the fork engine implement:

```rust
pub trait BlobHost: Send + Sync {
    /// Up to `len` bytes of `blob` from `offset`: fewer only at its end.
    fn read(&self, blob: &pb::BlobRef, offset: u64, len: u32) -> BoxFuture<'static, Result<Vec<u8>, BlobHostError>>;
    /// Starts a blob of `subject`; returns the writer's id.
    fn create(&self, subject: Option<String>) -> BoxFuture<'static, Result<u64, BlobHostError>>;
    fn write(&self, writer: u64, chunk: Vec<u8>) -> BoxFuture<'static, Result<(), BlobHostError>>;
    /// Ends the writer and names its blob: a complete reference.
    fn finish(&self, writer: u64) -> BoxFuture<'static, Result<pb::BlobRef, BlobHostError>>;
    fn discard(&self, writer: u64);
    // M26: holds (put, retain, release) and the held references.
}
pub enum BlobHostError { Erased, KeyMissing(String), StoreFull(String), Host(String) }
```

`Program::run_with_blobs(req, state, sql, gate, Option<Arc<dyn BlobHost>>)`
runs a turn with blobs; `Program::run` passes none, and without a blob host
every blob function traps with `NOT_IMPLEMENTED`. `BlobHostError::Erased`
is the guest's `blob-error::erased`; `KeyMissing` abandons the turn with
`RunError::KeyMissing` (`KEYSTORE_INCOMPLETE`), `StoreFull` with
`RunError::BlobStoreFull`, which the scheduler retries in place (§4.7), and
`Host` is a host failure. The scheduler's implementation (B6) writes to the
turn's space, scrubs writes of revealed secrets (§5.2) and keeps the turn's
lease (ADR 0120 §4), which covers every blob the turn read or created until
its record is applied.

### 5.5 Bodies in and out of the guest

- **Input.** `input_to_wit` maps `Body.blob` to `http-body::blob`, and
  `run_with_blobs` adds every reference of the input to `T`.
- **Output.** `committed()` (runtime `turn.rs`) maps `http-body::blob(r)` to
  `Body.blob` with the complete reference from `T`; a reference not in `T`
  fails the turn: outcome `TRAP` with code `BLOB_NOT_HELD`.
  `http-body::inline` keeps its `message_bytes` limit.
- **`http-client.fetch`.** `FetchRequest.body` is
  `FetchBody { Inline(Vec<u8>), Blob(pb::BlobRef), NotHeld { hash, size } }`:
  a complete reference when the body is in `T`, else `NotHeld`, which the
  gate turns into a recorded denial (§7.2). `kronik-runtime` needs no
  dependency on `kronik-blob`. `FetchResponse.body` is
  `FetchResponseBody { Inline(Vec<u8>), Blob(pb::BlobRef) }`; a `Blob`
  response is added to `T` and given to the guest as `http-body::blob`. A
  recorded `body_blob` (a re-run, a replay) decodes to the same `Blob`
  (`outcome_of_fetch`, checked against `EffectRecord.blobs`).
- **Messages.** Until M26, a message, timer, call or reply with `blobs`
  still traps with `NOT_IMPLEMENTED` (`check_message`).
- **Traps.** A reference the turn may not use traps with outcome code
  `BLOB_NOT_HELD`, like `NOT_IMPLEMENTED`. The trap carries its code in a
  typed cause that `classify_error` reads by downcast, not from how the
  message begins (#1918).
- **Who reads blobs.** `Program::reads_blobs()` is true when the component
  imports `kronik:actor/blobs@0.1.x`.

A component that does not read blobs never receives a blob body; if one
arrives anyway (a deployment switched to such code between admission and
turn start), the guest gets the `blob` variant it cannot read, which its SDK
reports as an error: documented, not prevented.

## 6. The gateway

### 6.1 The request path

The service function stays callable from the simulator. Its request and
response types change (`crates/kronik-gateway/src/body.rs`, owned by this
milestone; M24 adds one response variant):

```rust
pub enum RequestBody {
    Inline(Bytes),                     // the simulator, tests, small bodies
    Stream(Box<dyn BodySource>),       // hyper's Incoming, adapted in server.rs
}
pub enum ResponseBody {
    Inline(Vec<u8>),
    Blob(BlobBody),                    // streamed from the store after commit
    // Events(connections::sse::EventStream)   added by M24
}
```

`server.rs` no longer collects the body; it hands `Incoming` over as a
`BodySource` and turns a `ResponseBody` into one `http_body::Body`
implementation. The order of `Gateway::serve`:

1. Route match (404 without reading the body).
2. M24's classification: a WebSocket upgrade or an SSE route takes the
   connection path, which never reads a body.
3. `node.check_running()` (the log's reserve) and the blob reserve, before
   the body is spooled: before anything is stored. (The first B8 commit
   checks them there rather than before the first byte is read, so that a
   retry that joins its turn or gets its saved answer, which store nothing,
   keep working on a full disk, as they did before M25.)
4. The body phase (§6.2).
5. Admission (`Node::ingress`), the wait, the response (§6.5).

### 6.2 The body phase

For a kind that does not read blobs, the body is read into memory up to the
gateway's fixed `max_body`, 1 MiB, exactly as today (413 above it).

For a kind that reads blobs (`RouteEntry.blobs = Some(limits)`):

1. A `content-length` above `upload_bytes` is 413 `PAYLOAD_TOO_LARGE` at
   once, naming the limit and the hint
   `kronik limits set <kind> --upload-size <size> --reason '...'`.
2. With an `Idempotency-Key`, the gateway first asks the node whether the key
   has a saved response or a turn in flight (`Node::ingress_peek`). If so, the
   body is only hashed, never spooled, and admission continues with that hash
   (§6.3).
3. Up to `threshold + 1` bytes are read into memory. A body that ends there
   is inline. Once more than `upload_bytes` have been read, which can happen
   here when `upload_bytes` is the lower of the two, the request is 413 as
   in step 1, whether or not it declared its length (#1587).
4. Otherwise, below the blob reserve the request is 503 `BLOB_STORE_FULL`.
   Else the gateway opens a writer in main's space (a preview's space for a
   preview request) with the request's subject (`privacy.subject_from`,
   known before the body) and its keys (§4.6), under an upload lease, writes
   what it read and streams the rest: each chunk as hyper delivers it, at
   most 64 KiB buffered, BLAKE3 of the plaintext computed on the way.
5. More than `upload_bytes` is 413 (the part file is deleted); no data for
   the gateway's fixed `body_idle_timeout`, 30 s, is 400 `BAD_REQUEST`
   ("the request body stopped arriving"); a client that goes away aborts
   the spool.
6. `finish` (fsync, name), then `ensure_durable`: the blob is durable before
   the input exists. The input's body is `Body.blob` with the complete
   reference; the upload lease goes into the job and ends when the turn's
   record is applied (a join or saved answer ends it at once, and the blob
   is loose).

The whole-body timeout of today (`BODY_TIMEOUT`, 30 s) keeps applying to
inline bodies; a spooled upload has the idle timeout instead, so a slow
300 MB upload is not cut off while bytes keep arriving. Bytes must keep
arriving at a pace, though: once `[gateway] upload_rate_grace` (30 s) has
passed, the last `upload_rate_window` (30 s) must bring at least `[gateway]
upload_min_rate` (8 KiB/s) per second, checked as each chunk arrives, else
408 `UPLOAD_TOO_SLOW` and the part file goes. Without it, a byte just inside
the idle timeout would hold a connection slot and a writer indefinitely
(review I-1). A preview's uploads and its turns' blobs count against
`[fork] preview_blob_bytes` (256 MiB): the preview's space is public and no
collector sweeps it while the preview lives, and it is deleted with the
preview (review M-1).

### 6.3 Idempotency with large bodies

`HttpInput.request_hash` version 4 (`INGRESS_HASH_VERSION = 4`) hashes
`BLAKE3(body)` (32 bytes) where version 3 hashed the body itself; method,
path, query and requester are as before, keyed as before. The digest is the
same for an inline and a spooled body, so a retry matches whatever the
threshold says. Saved version-3 rows stay valid during their TTL: for an
inline body the gateway also computes the version-3 hash and passes it,
unrecorded, to `Node::ingress`, which matches a version-3 row with it. A
version-3 row never matches a blob body (none existed). After
`idempotency_ttl` no version-3 row is left.

### 6.4 Previews

A preview request whose actor reads blobs spools into the preview fork's
space: `PreviewRouter` gains `blob_space(id) -> Space`. The preview turn reads
it there; the space is deleted with the preview.

### 6.5 Streaming the response after commit

`turn_response` maps an `Outcome` whose HTTP body is `Body.blob` to
`ResponseBody::Blob`: before any header is sent, the gateway opens the
reader under a streaming lease (an erased blob is 410 `SUBJECT_ERASED`, a
missing one 500 `BLOB_MISSING`, both with the turn id), sets the length to
the blob's size, and streams frames as hyper polls: one 64 KiB frame in
memory at a time, decrypted when sealed. A frame that fails its check after
the headers went out aborts the connection (the client sees a short body).
The lease ends with the stream. A saved idempotent response with a blob body
streams the same way; its ingress row pins the blob (ADR 0120 §2). `HEAD`
and `kronik-turn-id` behave as for inline bodies. A prefix preview keeps its
header filter and sandbox.

### 6.6 The simulator

The DST harness calls `Gateway::handle` with `RequestBody::Inline` or with a
`BodySource` that yields seeded chunks, and reads `ResponseBody::Blob`
through the same frames, so the spool, the admission and the streaming run
under the simulated disk.

## 7. Effects

### 7.1 Streaming in `Net`

`kronik_core::env` gains streaming next to the buffered calls, with a default
implementation that buffers (so test nets keep working):

```rust
pub trait BodySource: Send + 'static {
    /// The next chunk, None at the end.
    fn next(&mut self) -> BoxFuture<'_, io::Result<Option<Bytes>>>;
}
pub enum HttpBody { Bytes(Bytes), Stream { len: u64, source: Box<dyn BodySource> } }
pub struct HttpStreamRequest { pub method: String, pub url: String, pub headers: Vec<(String, String)>,
                               pub body: HttpBody, pub max_response_bytes: u64 }
pub struct HttpStreamResponse { pub status: u16, pub headers: Vec<(String, String)>, pub body: Box<dyn BodySource> }
pub trait Net {
    // existing methods ...
    fn http_stream_authorized(&self, req: HttpStreamRequest, original: AuthLease)
        -> BoxFuture<'static, Result<HttpStreamResponse, NetError>>;
}
```

The default sends a whole body through `http_authorized` and gives the
response as one chunk; it refuses a streamed request body as not sent
(`NetError::Connect`), since it could only collect it after the call. A body
read past `max_response_bytes` fails with `response_too_large()`
(`is_response_too_large` tells it from other I/O errors). The real
implementation (`env/real/authorized.rs`) shares its admission and dispatch
with `http_authorized`, sends a streamed body chunk by chunk with its
`content-length`, and returns hyper's `Incoming` as a `BodySource` that owns
the request's original authority until the body ends. The simulator's
service (`kronik-sim/src/service.rs`, the M26 simulation slice) streams both
ways in chunks of seeded sizes and delays and can cut a response in its
body; `ForeignHost` keeps the buffering default, and foreign responses stay
inline.

### 7.2 A blob request body

In `TurnFx::fetch` (`kronik-sched/src/effects.rs`), for `FetchBody::Blob(m)`:

- `m` not in `T`: a `DENIED` effect with error `BLOB_NOT_HELD`, noted
  without fsync like a missing capability; the guest gets
  `fetch-error::denied("BLOB_NOT_HELD")`.
- A held blob sent to `foreign://` traps the turn with `NOT_IMPLEMENTED`
  before dispatch, in production and in both replay modes. Foreign actors
  accept only inline bodies. The turn record keeps any earlier effects.
- The recorded `HttpEffectRequest` has an empty `body` and `body_blob = m`;
  `EffectRecord.blobs` lists `m`. The fingerprint's body component is the
  identity digest where an inline body's is BLAKE3 of the bytes: for `b3:`
  that is the same value, so the same bytes sent inline or as a blob match
  exactly; for `b3s:` they differ (and match approximately).
- The wire request streams the blob from the store (`HttpBody::Stream`, the
  blob's size as `content-length`), decrypting a sealed one. A
  `content-length` the guest set is not sent: it counts the bytes the guest
  wrote, and scrubbing may have changed them (#1478).
- A blob's bytes were scrubbed when it was written (§5.2, §7.4); the request
  record holds no bytes to scrub.

### 7.3 A response above the threshold

For a kind that reads blobs, the gate reads up to `threshold + 1` bytes of
the response. A response that ends there is inline, exactly as today
(`prepare_inline_fetch_response`). A longer one, under the effect timeout
that covers the whole exchange:

1. Opens a writer in the turn's space with the request's subject
   (`FetchRequest.subject`) and its keys, under the turn's lease.
2. Writes the buffered bytes and the rest of the stream through the stream
   scrubber (§7.4), stopping with `TooLarge` past `effect_response_bytes`
   (the part file is deleted, `TOO_LARGE` is recorded as today).
3. `finish`, `ensure_durable`.
4. Records `HttpEffectResponse { status, headers, body: empty, body_blob }`,
   lists the reference in `EffectRecord.blobs`, appends the `EffectResult`
   (fsync), and only then returns `FetchOutcome::Ok` with `FetchBody::Blob`.

For a kind that does not read blobs, nothing changes: inline up to
`effect_response_bytes`.

### 7.4 Scrubbing a stream

`kronik_effects::http::StreamScrubber` wraps a `CompiledScrubber` (the
leftmost-longest Aho-Corasick matcher of today) for data that arrives in
chunks. It keeps the last `longest pattern - 1` bytes back; a match is
replaced as soon as it starts before that tail, since every longer
alternative starting there is then visible. Its output equals
`scrub(whole input)` for every way of splitting the input, which a property
test checks with random splits, matches across chunk borders and overlapping
patterns. Without patterns it passes chunks through without copying. The
blob's identity and size are those of the scrubbed bytes.

### 7.5 Recording and re-runs

- A re-run (an open turn after a crash) and a fork read the recorded
  `body_blob` back (`outcome_of_fetch`) and give the guest the same
  reference; a blob the store does not have is `BLOB_MISSING`, a host
  failure, never another result.
- A crash after the blob was written and before the `EffectResult` leaves a
  loose blob; the re-run applies the delivery class as for any effect without
  a recorded result (I17).
- An `EffectResult` is never appended before its blobs are durable.

### 7.6 Standard `fetch` (`wasi:http`)

As [ADR 0121](../adr/0121-blob-interface-and-wasi-0-3.md) §6, in
`kronik-runtime/src/host/wasi_http.rs`, for a turn with a blob host whose
component reads blobs:

- `answer()` maps a `FetchResponseBody::Blob` response to an incoming body
  backed by the store and adds the reference to `T`, as `http-client.fetch`
  does. Its frames are read only at the guest's waits, and only on demand:
  when the body's stream finds nothing to take (a non-blocking read, a
  `ready`, a wait), the body wants a frame, and the next wait reads exactly
  its next frame (at most 64 KiB, charged to the blob budget like a `get`).
  A wait that is not ready because it found such a body empty reads that
  frame and looks again; only `poll`, `block` and the blocking reads, skips
  and splices do, as they change nothing before they are ready. A
  non-blocking read returns only what an earlier wait read. What a read
  returns therefore depends only on the guest's calls; the host holds at
  most one frame of a body (`wasmtime-wasi-http`'s stream holds the frame
  it took, and the body is read again only once that is used up), reads
  nothing of a body the guest does not read, and waiting for the trailers
  of a body read in part reads the rest within that wait. This relies on
  `wasmtime-wasi-http` 50 polling an incoming body only from the guest's
  calls, with no worker task.
- `drive` spools a request body that passes the threshold
  (`TurnLimits::blob_threshold`, the kind's `KindLimits::blob_threshold`)
  into a writer of the turn's subject instead of growing `Pending.bytes`; a
  body of exactly the threshold stays inline. The subject is the one the
  turn has when the body passes the threshold, and it is also the effect's
  `FetchRequest.subject`: a `set-subject` later in the body changes neither.
  An inline body's effect has the subject the turn has when the effect
  runs. The spooled bytes the store
  accepts are the turn's created bytes, against `TurnLimits::blob_bytes`
  (past it the request is not sent and the guest gets
  `HTTP-request-body-size` with the quota), and count against its blob
  budget; a refusal does not. Nor does a body whose request is not sent
  (the quota refuses the rest of it, the store refuses its finish, the
  effect will not send a header, or the guest drops its future): it keeps
  no blob, so the bytes the store had kept of it stop counting against
  both, as for a refused writer `finish` (§5.2, #1682). A refusal past the
  I/O budget still runs the turn out of fuel. The writer is one of the
  turn's open writers and is discarded when the request is not sent. The
  effect's request is then `FetchBody::Blob`, whose reference is not added
  to `T`: the guest never received it. The blob is scrubbed like any
  writer's (§5.2), so a secret value the turn revealed goes out as its
  placeholder, and the turn's log gets a warning with the count
  (`BlobHost::replaced`); secrets belong in `{{secret:NAME}}` headers.
  Without a blob host, or for a component that does not read blobs, a body
  stays inline up to `message_bytes`. (`wasi:http` reaches only `http` and
  `https` URLs, so never a foreign actor, whose bodies stay inline.)
- The determinism test of ADR 0070 (100 runs, jittered latency) runs again
  with a 3 MiB request body, streamed through `check-write`, `write` and
  `poll`, and its echo, a 3 MiB response read with non-blocking reads of
  mixed lengths, blocking reads and polls, while the blob store's reads and
  writes are jittered too (`crates/kronik-runtime/tests/wasi_http.rs`, guest
  `counter-wasi-http-blobs`). Every run has the same transcript and the same
  store operations: each response frame is read once, in order.

## 8. Log format

### 8.1 Changes

All additive in log format v1 (I16: added fields need no new reader); no new
envelope kind. The numbers M24 takes are listed so both stay apart.

| Message | Field | Milestone |
| --- | --- | --- |
| `BlobRef` (common.proto) | `optional string subject = 3`, `uint32 key_version = 4` | M25 |
| `EffectRecord` (turn.proto) | `repeated BlobRef blobs = 14`: every blob its request and response reference, outside the sealed payloads | M25 |
| `HttpEffectRequest` (effects.proto) | `BlobRef body_blob = 8` (6 and 7 are ADR 0134's) | M25 |
| `HttpEffectResponse` (effects.proto) | `BlobRef body_blob = 4` | M25 |
| `Limits` (config.proto) | `optional uint64 blob_threshold_bytes = 13`, `upload_bytes = 14`, `blob_bytes_per_actor = 15`; 16–17 reserved (11 and 12 are ADR 0134's) | M25 |
| `TurnRecord` | `blob_refs = 19` (exists) used; 24–29 reserved | M26 |
| `HttpInput.request_hash` | version byte 4 (§6.3) | M25 |
| reserved for M24 | `Input` case 5, `TurnRecord` 30–34, `Outcome.output` case 6, `EffectStatus` 12, envelope kind 18 if ever | M24 |
| reserved for blobs | envelope kind 19 (ADR 0118, if review prefers a record of its own) | — |

### 8.2 Validation

`kronik_proto` gains `blobs::refs(&Record) -> Vec<&BlobRef>` (every
reference outside sealed payloads: input body, outcome bodies, messages,
timers, compensations, `blob_refs`, `EffectRecord.blobs`, rebased turns)
and `Record::decode` validates them:

- `hash` is `b3:` or `b3s:` followed by 64 lowercase hex characters;
- `b3:` has no subject and key version 0; `b3s:` has a valid subject
  (`valid_subject`, the one rule the keystore also uses) and key version ≥ 1;
- one identity has one size, subject and key version throughout a record;
- `BlobRefOp.kind` 0 or unknown, or a `BlobRefOp` without its blob, is
  `STORAGE_CORRUPT` (as the brief says).

An `HttpEffectRequest` or `HttpEffectResponse` sits inside a `Sealable` that
may be sealed, so decoding the record cannot see it. Where the payload is
decoded (the effect gate, replay), `blobs::check_http_payload_blob` refuses
one with both `body` and `body_blob`, or whose `body_blob` is not listed in
`EffectRecord.blobs`.

### 8.3 Fixtures

`crates/kronik-proto/tests/fixtures/`: a `TurnRecord` with an uploaded
`Body.blob` (`b3:`) and a blob response, an `EffectResult` with a `b3s:`
request and response blob, and a `Limits` record with the new fields; each
decodes with this version, and a v0.4.1 record decodes unchanged. The
compatibility corpus (`tests/compatibility`) gets a v0.5 directory with
blobs when v0.5.0 is frozen. Blob file fixtures (a plain and a sealed file
with a fixed test key) live in `crates/kronik-blob/tests/fixtures/`.

### 8.4 What the log holds for a large body

A body above the threshold leaves only its reference in the log:
`{hash, size, subject, key_version}`, about 80 to 350 bytes. Turn records,
effect results and the API's turn JSON show the reference, never the bytes.

## 9. Replay and forks

- **Recorded responses.** An exact or approximate match returns the
  recorded `body_blob`; the fork's guest reads it lazily from main's store.
  A live allowlisted GET (`[fork] live_allowlist`) that answers above the
  threshold is spooled into the fork's space. Stub rules stay inline.
- **New blobs** go to the fork's space or an isolated tree's scratch space
  (§4.5). Identities are computed as in production, so equal bytes give equal
  references and no difference. The first B10 commit writes an isolated
  tree's blobs to the fork's space too: a tree can only use the references it
  received, so sharing the space changes no result, only when the bytes are
  deleted (with the fork rather than with the tree).
- **Request bodies.** A blob request body is recorded as its reference, as in
  production, so the fingerprints agree; a reference the turn may not use is
  matched to production's recorded denial, or denied in production's words.
- **Keys.** A fork's blob takes its key as the fork's record that names it
  does (`Sealer::fork_blob_keys`, after the record's provenance tombstones
  and `keep_erased_without_keys`):
  with privacy on, the subject's existing key, else a new one when the
  subject was never erased, and none for an erased subject without a newer
  key, whose blob the fork refuses (`erased` to the guest, `SUBJECT_ERASED`
  to a preview's upload: a fork never makes a key version for an erased
  subject, M8 §6.8); with privacy off, the existing key, else a fork-local
  test key, never sealed and never in the keystore. (As built: an earlier
  rule, that a fork never creates a key, left a preview's blobs of a new
  subject plain on disk while the preview's record created the subject's
  key anyway; review P-1.)
- **Prepared bodies.** The disclosure guards that check prepared inline
  bodies for secret values (`prepared_outcome_safe`,
  `disclose_neighbor`) treat `Body.blob` and `body_blob` as prepared when
  their blob was written (§5.2, §7.4) and never read the blob; they no
  longer refuse a blob body as unavailable.
- **The diff.** Bodies compare by reference: equal identity and size is
  unchanged; otherwise `responses` and `effects` show
  `{"op": "replace", "path": "", "prod": {"blob": "b3:…", "size": N}, "fork": …}`.
  `docs/reference/diff-v1.schema.json` allows that value next to text and
  base64 (additive, `kronik.diff/v1`).
- **Erased blobs.** A fork read of an erased subject's blob returns
  `erased` and marks the turn erased: unverifiable, not divergent
  (ADR 0109).
- **`--no-pii` forks.** A read of a subject's blob returns, at offset 0, its
  pseudonym (`Pseudonyms::of(subject, identity digest)`, 16 bytes), and
  nothing after; the turn counts as `pii-masked`.
- **Leases.** A replay holds a floor lease at its fork point, renewed per
  root input (ADR 0120 §4).

## 10. Keeping borrowed blobs

A borrowed blob is kept while a record within retention references it, a
saved idempotent response or an open turn pins it, a snapshot indexes it, or
a lease covers it. The index, the floor, the leases, the sweep, the snapshot
index and the shipping order are specified in
[M26 §5–§8](m26-blobs.md#5-materialized-state), and the slices that build
them for borrowed blobs (B11, B12) are part of M25: no slice that creates
blobs is released without them (§18.2).

## 11. Memory

| Path | Bound per request or turn |
| --- | --- |
| upload | `threshold` + one 64 KiB chunk, plus hyper's read buffer |
| fetch response | `threshold` + one chunk + the scrubber's tail (longest secret) |
| fetch request from a blob | one frame |
| response to a client | one frame (hyper's write buffer aside) |
| `blobs.get`, `write` | 1 MiB per call (the guest's own memory aside) |
| `wasi:http` body | one frame per response body, read on demand; a request body up to `threshold` before it is spooled |
| shipping a blob | one 8 MiB part |

Concurrency is bounded by what already bounds it: gateway connections and the
turn permits.

## 12. Configuration and limits

`kronik.toml`:

| Key | Default | Meaning |
| --- | --- | --- |
| `[blobs] disk_reserve` | `"2x"` | A multiple of `[log] disk_reserve`, or a size. Below it, bodies that would become blobs are refused with 503 `BLOB_STORE_FULL`, and blob writes in turns wait (§4.7) |
| `[blobs] gc_interval` | `"1h"` | The collector's interval (M26 §6); `"0s"` leaves only passes after retention and on `kronik blobs gc` |
| `[blobs] lease_ttl` | `"5m"` | How long a lease lives without renewal. Must be greater than zero |
| `[gateway] upload_min_rate` | `"8KiB"` | Once `upload_rate_grace` (`"30s"`) has passed, a body read as it arrives must average this per second over the last `upload_rate_window` (`"30s"`), else 408 `UPLOAD_TOO_SLOW` (review I-1); `"0B"` turns it off |
| `[fork] preview_blob_bytes` | `"256MiB"` | What a preview's blob space holds: its uploads and its turns' blobs; past it an upload is 409 `PREVIEW_FULL`, a turn's write `quota-exceeded` (review M-1) |

(As built: the gateway's body limits are fixed, not keys. For a kind that
does not read blobs a body is at most 1 MiB (`max_body`), and an upload
that sends nothing for 30 s (`body_idle_timeout`) is refused.)

Limits per kind (history, `kronik limits set`, `POST /v1/limits`):

| Field | Flag | Default | Meaning |
| --- | --- | --- | --- |
| `blob_threshold_bytes` | `--blob-threshold` | 1 MiB | Bodies above it become blobs; setting it above `message_bytes` is `BAD_REQUEST`, and a `message_bytes` set below it lowers the effective threshold with it (`KindLimits::blob_threshold`), so lowering the message size never needs the threshold changed first |
| `upload_bytes` | `--upload-size` | 64 MiB | The largest request body for a kind that reads blobs |
| `blob_bytes_per_actor` | `--blob-size-per-actor` | 1 GiB | Held bytes per actor, and created bytes per turn (§5.2) |
| `effect_response_bytes` | `--effect-response-size` | 10 MiB | Unchanged; now also bounds blob responses |
| `effect_timeout_ms` | `--effect-timeout` | 10 s | Unchanged; covers a blob response's whole transfer |

## 13. Metrics

Added to the metrics catalog (`kronik-metrics`), without subject or hash
labels:

| Metric | Type | Labels |
| --- | --- | --- |
| `kronik_blob_objects`, `kronik_blob_bytes` | gauge | |
| `kronik_blob_written_bytes_total` | counter | `source`: `upload`, `effect`, `guest` |
| `kronik_blob_read_bytes_total` | counter | `reader`: `guest`, `gateway`, `ship`, `api` |
| `kronik_blob_store_below_reserve` | gauge | |
| `kronik_blob_turn_retries_total` | counter | |
| `kronik_blob_missing_total` | counter | |

(As built: there is no counter of uploads by outcome. An upload's answer
is counted in `kronik_gateway_requests_total` by status, and the bytes it
stores in `kronik_blob_written_bytes_total` with `source` `upload`.)

`/v1/health` and `/healthz` add `"blobs_low_disk": true` below the blob
reserve.

## 14. Error codes

| Code | Status | Milestone | When |
| --- | --- | --- | --- |
| `BLOB_NOT_HELD` | 403 | M25 | A reference outside the turn's references (outcome code, effect error, API) |
| `BLOB_STORE_FULL` | 503 | M25 | The blob store is below `[blobs] disk_reserve` or its file system is full |
| `UPLOAD_TOO_SLOW` | 408 | M25 | A body read as it arrives fell below `[gateway] upload_min_rate` after the grace |
| `BLOB_MISSING` | 500 | M25 | A committed reference's bytes are not in the store (never expected; a restore with `--allow-missing-blobs` can cause it) |
| `BLOB_NOT_FOUND` | 404 | M25 | The API knows no such blob (`/v1/blobs/{hash}`) |
| `BLOB_QUOTA_EXCEEDED` | 409 | M26 | Over `blob_bytes_per_actor` |

Each gets its catalog entry (status, title, hint) in `kronik-core` and an
explanation in `crates/kronik-core/explain/codes/`, and `docs/errors.md` is
regenerated in the same commit. `PAYLOAD_TOO_LARGE` (413) also covers
uploads, and `SUBJECT_ERASED` (410) erased blobs. A concept page
`kronik explain blob` explains blobs, borrowing and holding.

## 15. API, CLI and MCP

| Surface | Scope | M25 |
| --- | --- | --- |
| `GET /v1/turns/{id}`, `kronik history`, `trace` | `read` | A blob body renders as `{"blob": {"hash", "size", "subject"}}` (subject only with `pii:read`); history summaries show `blob b3:4f1c09ab77e9 (300.0 MB)`. `docs/reference/turn.schema.json` grows the alternative |
| `GET /v1/blobs/{hash}` / `kronik blobs inspect <hash> [--verify]` | `read` | Size, subject (with `pii:read`), sealed, first and last referencing LSN, roots (M26), state (`live`, `erased`, `missing`); `--verify` checks the whole file |
| `GET /v1/blobs/{hash}/content?offset=&len=` / `kronik blobs get <hash> [-o FILE]` | `read`, and `pii:read` for a subject's blob | The bytes, streamed through the current secret output matcher; `BLOB_NOT_FOUND`, `SUBJECT_ERASED` |
| `GET /v1/blobs` / `kronik blobs status` | `read` | Objects, bytes, free disk, reserve, below reserve, per space |
| `POST /v1/limits` / `kronik limits set` | `operate` | The three new fields and flags |
| MCP `inspect_blob` | `read` | As `GET /v1/blobs/{hash}` |

As built for v0.5.0 (2026-11-14): `GET /v1/turns/{id}` renders a blob body
as above, and a message's blobs as `blobs`. `kronik history` and `kronik
trace` left the references out in v0.5.0; they now read the same log
format. `kronik history` shows a turn's references in a `BLOBS` column
when a page has any, and `kronik trace` appends them to the turn's line, as
`blob b3:4f1c09ab77e9 (300.0 MiB)`; both carry the same list as `blobs` in
their JSON, and the MCP history tools expose it unchanged. The full hash
is in the JSON, `kronik blobs list --actor`, `kronik blobs inspect` and the
turn JSON.

Every command has `--json`; the CLI, JSON and OpenAPI references and their
examples are regenerated in the slice that adds the route (the
documentation-surface gate checks it).

## 16. SDKs

The same names in all four SDKs; reading a body never changes for small
bodies.

| Need | Rust | TypeScript | Python | Go |
| --- | --- | --- | --- | --- |
| whole body, inline or blob | `req.read_body()?` | `req.body` (lazy) | `req.body` (lazy) | `req.Body()` |
| is it a blob | `req.body_blob()` | `req.blob` | `req.blob` | `req.Blob()` |
| read a range | `ctx.blobs().get(&b, off, len)` | `ctx.blobs.get(b, off, len)` | `ctx.blobs.get(b, off, n)` | `ctx.Blobs.Get(b, off, n)` |
| read in chunks | `ctx.blobs().reader(&b)` (`Read + Seek`) | `ctx.blobs.stream(b)` (`ReadableStream`) | `ctx.blobs.reader(b)` (`io.RawIOBase`) | `ctx.Blobs.Reader(b)` (`io.ReaderAt`, `io.Reader`, `io.Seeker`) |
| write a large body | `ctx.blobs().writer()` (`Write`), `.finish()` | `ctx.blobs.writer()`, `.write()`, `.finish()` | `ctx.blobs.writer()` | `ctx.Blobs.Writer()` (`io.Writer`), `.Finish()` |
| respond with a blob | `HttpResponse::blob(200, &b, "application/pdf")` | `ctx.blob(200, b, 'application/pdf')` | `ctx.blob(200, b, ...)` | `kronik.BlobResponse(200, b, ...)` |
| fetch with a blob body | `Request::post(url).body_blob(&b)` | `ctx.http.fetch({ url, method: 'POST', body: b })` | `ctx.http.fetch(url, method="POST", body=b)` | `kronik.FetchRequest{Body: …, BodyBlob: &b}` |
| fetch response | `res.read_body()?`, `res.blob()` | `res.body` (lazy), `res.blob` | `res.body`, `res.blob` | `res.Body()`, `res.Blob()` |

Rust keeps `body_bytes()` (inline only) and makes `text()` and `json()` on a
blob body return `Error::BlobBody` ("the body is a blob of N bytes; read it
with `read_body()` or a reader"), pointing to `kronik explain blob`; the
other SDKs read lazily. A whole-body read is bounded by the guest's memory
limit (64 MiB by default). Blob errors map to errors with the codes of §14.
The test kits implement the interface in memory with the same `T` rules.
`docs/guides/actors.md` gets a section on large bodies.

## 17. Acceptance plan

Tests use the test guest `tests/guests/media`, a crate of its own like M24's
`room` (kind `media`, built by `scripts/build-test-guests.sh` into
`tests/guests/media.wasm`), so the committed `test-actor` builds keep their
bytes: operations to describe, sum and read ranges of a body, echo it, write
a blob of a requested size, fetch and post blobs, and store a hash string
and use it in a later turn.
Memory is the daemon's peak RSS (`VmHWM` from `/proc/<pid>/status`,
sampled every 50 ms); "constant" means two sizes a factor of ten apart grow
the peak by the same amount within 16 MiB, and neither by more than
`threshold` + 48 MiB over a warm-up request. CI runs the scaled sizes; the
full sizes run on the test VPS (2 vCPU, about 4 GiB of RAM, NVMe) through
`scripts/acceptance-m25.sh`, which prints the peaks for `docs/perf.md`.

| # | Test (crate, file) | What it does | CI size / VPS size |
| --- | --- | --- | --- |
| 1 | `kronik`, `tests/blobs_streaming.rs` `an_upload_is_a_blob_with_constant_memory` | `kronik serve`; `limits set media --upload-size 512MiB`; the client streams seeded bytes; the actor answers `{hash, size}` of its `blob` body; compares with the client's BLAKE3; memory as above | 8 and 80 MB / 30 and 300 MB |
| 2 | same file, `a_fetched_pdf_is_a_blob_and_replays_to_the_same_hash` | a local server streams a generated `%PDF-1.7` file; `grant media http:127.0.0.1`; the actor fetches it and answers the reference; then `fork create` and `replay` (both modes): empty diff, and the fork turn's recorded response has the same hash; the server saw one request | 4 and 40 MB / 40 MB |
| 3 | same file, `the_log_holds_only_the_hash_above_the_threshold` | after 1 and 2: no 4 KiB window of the seeded bodies occurs in any segment file; the records decode to `Body.blob` and `body_blob` with the hash and size; a body of `threshold` bytes stays inline, one byte more does not; an identity replay of a turn that reads three ranges and answers their BLAKE3 has an empty diff | as 1 and 2 |
| 4 | same file, `a_large_response_streams_with_constant_memory` | the actor fetches a blob from the local server and responds with it; the client streams and hashes it; memory as above; a second variant writes 16 MiB with `writer` (raised fuel) and responds with it | 12 and 120 MB / 100 MB and 1 GB (the VPS sizes with `KRONIK_M25_FULL=1`, which the script sets) |
| 5 | `kronik-sched`, `tests/blobs.rs` `a_reference_from_an_earlier_turn_is_not_held` | turn 1 gets an upload and stores the hash string in state; turn 2 builds the `blob-ref` and calls `get` (`not-held`), responds with it (outcome code `BLOB_NOT_HELD`) and fetches with it as body (a `DENIED` effect with `BLOB_NOT_HELD`); a fork replay gives the same | in-process |

Further tests by slice (§18): the store's crash behaviour under the
simulated disk (`kronik-sim/tests/blob_store.rs`: every crash point between
`write` and `ensure_durable` leaves either nothing referenced or the whole
blob), the stream scrubber's property test, the `wasi:http` transcript test,
the idempotent retry of an upload (one turn, the same response, no second
spool), previews, and the format fixtures.

## 18. Implementation plan

### 18.1 Slices

Each slice is one commit or a short series, keeps `scripts/ci.sh fmt clippy
hygiene test docs book` green, and updates the docs, the error catalog and
the references it touches. "M24" says whether it can run in parallel with
M24's slices.

| Slice | Touches | Proven by | M24 |
| --- | --- | --- | --- |
| **B1** store core | new `crates/kronik-blob` (layout, format v1, identity type, writer, reader, `ensure_durable`, claims, start sweep, reserve, leases), workspace `Cargo.toml` | unit tests on a temporary directory; `kronik-sim/tests/blob_store.rs` crash tests; fixtures; nothing else changes | parallel |
| **B2** subject keys for blobs | `kronik-privacy` (`identity_key`, `blob_keys`, `blob_key_access`); the sealed frames themselves landed with B1's format | keystore tests (off mode creates the key once; erase gives `Erased`; a restored backup covers it); a sealed fixture | parallel |
| **B3** log format | `proto/kronik/log/v1/{common,turn,effects,config}.proto`, `kronik-proto` (`blobs::refs`, validation), fixtures, `docs/design/m1-core.md` note | decode fixtures; v0.4.1 fixtures unchanged | rebase on M24's proto edits (different fields) |
| **B4** WIT 0.1.1 and `blobs` | `wit/kronik-actor.wit`, SDK WIT copies, `allowlist.rs` (+ its test), host stubs (`NOT_IMPLEMENTED`), `docs/reference/wit.md`, `wit-examples.md` | allowlist tests; a v0.4 component still runs; the doc-surface gate | **serialize** with M24's WIT slice: the first bumps to 0.1.1 |
| **B5** runtime blob host | `kronik-runtime` (`BlobHost`, `reads_blobs`, bodies in and out, `FetchBody`, budget, trap codes) | runtime tests with an in-memory `BlobHost` | parallel (textual edits in `host.rs`) |
| **B6** node wiring | `kronik-sched` (store in `Node`, `TurnBlobs`, leases, `ensure_durable` in commit, worker retry, limits in `Config`), `kronik-effects` (`KindLimits`), `kronik` (`[blobs]`, `limits set` flags), `kronik-api` (limits), error codes `BLOB_NOT_HELD`, `BLOB_STORE_FULL`, `BLOB_MISSING`, metrics; the `blobs` and `blob_pins` tables move to B11, which first reads them | `kronik-sched/tests/blobs.rs`: a writer's blob in a response; a crash before commit leaves it loose; a record never precedes its blob; criterion 5 | parallel |
| **B7** effects | `kronik-core` (`http_stream_authorized`, real and default), `kronik-sim` (streaming `SimNet`), `kronik-effects` (`StreamScrubber`), `kronik-sched/src/effects.rs` (§7.2–§7.5), `ForeignHost` | property test; effects tests with a blob response and request in the simulator; re-run after a crash between blob and `EffectResult` | parallel |
| **B8** gateway | `kronik-gateway` (`body.rs`, `server.rs`, body phase, response streaming, previews), `kronik-sched` (`ingress_peek`, version 4 hash, upload lease in `Job`), `kronik` (`body_idle_timeout`) | gateway tests; idempotent retry of an upload; criterion 1 at CI size | **coordinate** with M24's gateway slices (`body.rs` either order, agreed) |
| **B9** `wasi:http` bodies | `kronik-runtime/src/host/wasi_http.rs` | the 100-run transcript test with 3 MiB bodies | parallel |
| **B10** replay and forks | `kronik-fork` (gate, spaces, scratch, disclosure guards, diff, erased and `--no-pii` reads), `diff-v1.schema.json` | identity replay with blob bodies (criterion 2's replay half); `--no-pii` fork test | **coordinate**: M24 edits `replay.rs` and `diff.rs` too |
| **B11** index, floor, leases, sweep, snapshot index | `kronik-blob` (sweep), `kronik-store` (compaction of `blobs`), `kronik-sched/src/snapshots.rs` (`blobs.idx`, manifest field, sweep after retention), fork `blobs.roots`, replay leases, API/CLI `kronik blobs status`, `inspect`, `get`, `gc` (M26 §12), error code `BLOB_NOT_FOUND` | sweep tests; snapshot fixture with `blobs.idx`; dry run | parallel |
| **B12** shipping and restore | `kronik-ship` (order of ADR 0122, `ship-blobs.db`, multipart, restore), `kronik` (`restore --allow-missing-blobs`) | S3 test (`scripts/s3.sh`): restore of uploaded and fetched blobs; a round stopped between steps | parallel |
| **B13** SDKs and acceptance | `sdk/{rust,ts,python,go}` (§16), test kits, `tests/guests/media` (M25 operations), `crates/kronik/tests/blobs_streaming.rs`, `scripts/acceptance-m25.sh`, `docs/perf.md`, `docs/guides/{actors,operations}.md` | criteria 1–5; `scripts/ci.sh ts sdks examples` | textual conflicts in SDK files |

### 18.2 Keeping `main` releasable

Between B4 and the last slice of M26, `main` could otherwise run components
that create blobs while collection, privacy or shipping are incomplete. B4
lands the interface with every function trapping `NOT_IMPLEMENTED`, so the
allowlist accepts `kronik:actor/blobs` from then on, as it accepts
`connections` (refusing the import would also refuse components whose SDK
imports it without using it). From B6, `NodeConfig::blobs` decides whether
blobs work: tests set it, and `kronik serve` sets it from an undocumented
`[blobs] enabled = true` that defaults to false. While it is off, every
component behaves as one that does not import `blobs` (inline bodies and
their limits), and the functions keep trapping. M26's last slice (B20)
removes the switch and the key. (As built: B20 did; a `kronik.toml` that
still sets `[blobs] enabled` fails to load as an unknown key.)

### 18.3 Order

B1, B2 and B3 first (in parallel), then B4, then B5 and B6, then B7, B8,
B9, B10 and B11 (largely in parallel), then B12 and B13. M26's slices
(B14–B20) follow B6 and B11; [M26 §18.2](m26-blobs.md#182-order-and-parallel-work)
has the full dependency table.

Parallel work with M24 is development order only. The brief's rule for the
road to v1.0 ("within a track the milestones' order applies") still decides
when a milestone is closed: M25 is closed after M24, and M26 after M25, each
when all its criteria pass.

## 19. Risks

| Risk | Mitigation |
| --- | --- |
| A blob-backed `wasi:http` body makes `poll` results depend on disk timing | Frames are read only at waits, one per body that asked for it (§7.6); the 100-run transcript test, with the store's latency jittered too |
| Memory grows with body size somewhere unexpected (hyper buffers, the scrubber, `object_store` parts) | Measured by criteria 1, 2 and 4 at two sizes; bounds in §11 |
| Anyone can fill the disk with uploads that retention keeps for 7 days | `upload_bytes` defaults to 64 MiB; the blob reserve stops blobs before the log; docs recommend an authenticating proxy in front of upload routes |
| The stream scrubber differs from whole-buffer scrubbing at chunk borders | Property test over random splits (§7.4) |
| The turn-record ceiling of issue #26 and the open-turn fix of #35 (other branches) change the same code paths | References count toward the ceiling; open-turn pins follow #35's stored `TurnBegin` |
| A subject's request body sent as a blob matches its inline form only approximately | Documented; the same bytes inline or as a `b3:` blob match exactly |
| Decrypting 64 KiB frames costs CPU on sealed blobs | Measured in `docs/perf.md`; XChaCha20-Poly1305 runs at several hundred MB/s per core |

Outside this design: answering `Range` requests in the gateway (an actor can
answer 206 itself with `get`), operator messages and uploads with blobs
through the API, compressing blobs, and blobs in a cluster (M16: a blob must
be on a majority of the shard's replicas before the record that references
it commits; the self-describing references allow it).

## 20. Open questions

Decided on 2026-11-13: the maintainers accepted both recommendations below
and those of M26 §20, and ADRs 0117–0122 are Accepted.

Two questions decide defaults; the rest are in [M26 §20](m26-blobs.md#20-open-questions).

1. **The default upload limit.** Recommendation: 64 MiB per kind, raised
   with `kronik limits set --upload-size`. A larger default (1 GiB) suits
   media apps but lets anyone who reaches an upload route keep gigabytes on
   disk for the retention window.
2. **The default effect response limit for components that read blobs.**
   Recommendation: keep 10 MiB for every component, so nothing changes
   without an operator's decision; criterion 2's 40 MB PDF then needs
   `--effect-response-size 64MiB`. The alternative is a higher default
   (256 MiB) for components that read blobs only, which makes one limit mean
   two things.
