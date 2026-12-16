//! The host side of `kronik:actor/blobs` (M25/M26, ADR 0121,
//! docs/design/m25-streaming-bodies.md §5).
//!
//! The rules live here, so production and replay apply the same ones: the
//! turn's references `T` (ADR 0119 §2), the 1 MiB limit of one call, the
//! bytes a turn may create (`TurnLimits::blob_bytes`) and the bytes it may
//! move (fuel × [`BLOB_BYTES_PER_FUEL`]). Storage is behind [`BlobHost`],
//! which the scheduler and the fork engine implement. Without a blob host
//! (a node with blobs off, `describe`), every function traps with
//! `NOT_IMPLEMENTED`. M26 adds what an actor holds: `put`, `retain` and
//! `release` buffer net hold changes that the turn's record carries
//! (`TurnRecord.blob_refs`), within `blob_bytes_per_actor`.

use std::collections::BTreeMap;

use kronik_core::env::BoxFuture;
use kronik_core::error::ErrorCode;
use kronik_proto::log::v1 as pb;
use wasmtime::component::Resource;
use wasmtime::{Trap, bail};

use super::bindings::kronik::actor::blobs as wit;
use super::bindings::kronik::actor::types::BlobRef;
use super::{CodedTrap, TurnHost};
use crate::turn::RunError;

/// The most data one `get`, `put` or `write` call moves.
pub const MAX_BLOB_CALL_BYTES: usize = 1 << 20;
/// Blob bytes a turn may move per unit of its fuel limit (ADR 0121 §4): host
/// calls are not metered by Wasm fuel, so this bounds a turn's disk I/O.
pub const BLOB_BYTES_PER_FUEL: u64 = 64;
/// The frame size of the blob format (`kronik_blob::format::FRAME_SIZE`):
/// a read is charged for every frame it touches, as the store reads and
/// checks whole frames.
pub const BLOB_FRAME_BYTES: u64 = 65_536;
/// The blob I/O each blob the store finishes costs on top of the bytes it
/// keeps (#1482): the store writes the blob's header and syncs its file even
/// when the blob is empty or already stored, and a host call is not metered
/// by Wasm fuel. A frame, as a one-byte read is charged.
pub const BLOB_FINISH_BYTES: u64 = BLOB_FRAME_BYTES;
/// The writers one turn may hold open at once: each holds a part file and
/// up to a frame of data. Constructing another traps; finished and dropped
/// writers do not count.
pub const MAX_OPEN_WRITERS: usize = 64;
/// The hold changes one turn may make (M26 §3): its record carries one
/// operation for each.
pub const MAX_HOLD_CHANGES: usize = 1024;
/// The references one message may carry (M26 §3).
pub const MAX_MESSAGE_BLOBS: usize = 256;

/// The bytes a read of `blob_size` bytes at `offset`, `len` bytes long,
/// is charged: every frame it touches, whole.
pub fn read_charge(blob_size: u64, offset: u64, len: u32) -> u64 {
    let end = blob_size.min(offset.saturating_add(u64::from(len)));
    if end <= offset {
        return 0;
    }
    ((end - 1) / BLOB_FRAME_BYTES - offset / BLOB_FRAME_BYTES + 1) * BLOB_FRAME_BYTES
}

/// Why the blob host could not do what the turn asked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BlobHostError {
    /// The blob belonged to an erased subject: `blob-error::erased`.
    Erased,
    /// A sealed blob's key is not in this node's keystore: the turn is
    /// abandoned (`KEYSTORE_INCOMPLETE`).
    KeyMissing(String),
    /// The blob store is below its disk reserve or full: the turn attempt
    /// is abandoned without a record and runs again later (ADR 0117 §9).
    StoreFull(String),
    /// The blob would pass its size limit, for instance once secrets are
    /// scrubbed from it: `blob-error::quota-exceeded`.
    TooLarge,
    /// A `write` or `finish` would store this many bytes, once the turn's
    /// secrets are scrubbed, more than the room the turn gave it: nothing
    /// was stored, and a `write` leaves its writer as it was.
    Over(u64),
    /// [`BlobHostError::Over`] from a `write` whose writer scrubs: the
    /// scrubber has taken the chunk in, so the writer cannot go on. The store
    /// has discarded it, with its part file and the bytes its earlier writes
    /// stored there; its later writes and its finish answer `TooLarge`.
    Discarded(u64),
    /// A committed reference's bytes are not in the store (`BLOB_MISSING`):
    /// the turn fails.
    Missing(String),
    /// The blob store's disk failed (an I/O error, a failed sync): what is
    /// durable there is unknown, so the node stops, as for a failure of its
    /// log, and the restart runs the turn again.
    Io(String),
    /// A host failure (a missing or damaged blob, I/O): the turn is
    /// abandoned without a record.
    Host(String),
}

/// The blob store as one turn sees it. The scheduler's implementation
/// writes to main's store or a fork's space and keeps the turn's lease.
pub trait BlobHost: Send + Sync {
    /// Up to `len` bytes of `blob` from `offset`: fewer only at its end.
    fn read(
        &self,
        blob: &pb::BlobRef,
        offset: u64,
        len: u32,
    ) -> BoxFuture<'static, Result<Vec<u8>, BlobHostError>>;
    /// Starts a blob of `subject`; returns the writer's id.
    fn create(&self, subject: Option<String>) -> BoxFuture<'static, Result<u64, BlobHostError>>;
    /// Appends `chunk`, scrubbed of the turn's secrets, to writer `writer`
    /// when what that stores is at most `room` bytes, else `Over`, or
    /// `Discarded` for a writer that scrubs. Returns the bytes it stored: a
    /// scrubber may hold some back for its next call or replace a value by a
    /// longer placeholder.
    fn write(
        &self,
        writer: u64,
        chunk: Vec<u8>,
        room: u64,
    ) -> BoxFuture<'static, Result<u64, BlobHostError>>;
    /// Ends writer `writer` and names its blob: a complete reference, and
    /// the bytes the end stored (what a scrubber held back), at most `room`,
    /// else `Over`.
    fn finish(
        &self,
        writer: u64,
        room: u64,
    ) -> BoxFuture<'static, Result<(pb::BlobRef, u64), BlobHostError>>;
    /// Drops an unfinished writer and its bytes.
    fn discard(&self, writer: u64);
    /// How many secret values the turn revealed were replaced by their
    /// placeholders in writer `writer`'s bytes (§5.2); after `finish`, the
    /// final count, readable until the turn ends. A `wasi:http` request body
    /// spooled into a blob warns the guest with it (§7.6).
    fn replaced(&self, _writer: u64) -> u64 {
        0
    }
    /// The complete reference of `hash` when the turn's actor held it when
    /// the turn started (M26 §2): held references are in `T`.
    fn held(&self, _hash: &str) -> Result<Option<pb::BlobRef>, BlobHostError> {
        Ok(None)
    }
    /// The bytes charged to the actor when the turn started, for its quota
    /// (ADR 0117 §8, ADR 0119 as amended 2026-11-14): the distinct blobs it
    /// holds, and those its earlier turns keep in rows: its timers, the
    /// messages and compensations it sent that wait in a mailbox, the dead
    /// letters of its messages and timers.
    fn charged_bytes(&self) -> Result<u64, BlobHostError> {
        Ok(0)
    }
    /// Whether a row of the actor's earlier turns (a timer, a queued message
    /// or compensation, a dead letter) carried `hash` when the turn started:
    /// it is charged to the actor without a hold.
    fn charged_by_pin(&self, _hash: &str) -> Result<bool, BlobHostError> {
        Ok(false)
    }
    /// Whether `hash`'s subject was erased before the actor's last turn: the
    /// blob then counts for nothing in its quota, as in
    /// [`BlobHost::charged_bytes`] (ADR 0119 as amended 2026-11-14).
    fn erased_for_charge(&self, _hash: &str) -> Result<bool, BlobHostError> {
        Ok(false)
    }
}

/// The host's state of a guest's `writer` resource.
pub struct GuestWriter {
    id: u64,
    /// What its accepted chunks counted against the turn's create quota and
    /// I/O budget, refunded on discard or a refused `finish`.
    charged: u64,
    /// The store discarded the part file during a scrubbed `write`.
    /// A live writer with zero charged bytes still has a file to sync.
    discarded: bool,
}

/// The turn's blob state.
#[derive(Default)]
pub(crate) struct TurnBlobs {
    /// `T`: every reference the turn may use, complete, by (hash, size).
    refs: BTreeMap<(String, u64), pb::BlobRef>,
    /// Ids of writers not yet finished or dropped, a `wasi:http` request
    /// body's spool writer included.
    pub(super) open: Vec<u64>,
    /// Bytes the store accepted for `get` and `write`, against fuel × 64.
    /// A guest-visible refusal does not add to this.
    pub(super) moved: u64,
    /// Bytes the store accepted into blobs, against `TurnLimits::blob_bytes`.
    pub(super) created: u64,
    /// Whether the actor held a blob when the turn started, by hash, as
    /// the blob host answered (looked up when first needed).
    held_start: BTreeMap<String, Option<pb::BlobRef>>,
    /// The bytes charged to the actor when the turn started, once asked.
    charged_bytes_start: Option<u64>,
    /// Whether a row of the actor's earlier turns carried a blob when the
    /// turn started, by hash, as the blob host answered.
    pinned_start: BTreeMap<String, bool>,
    /// Whether a blob counts for nothing in the actor's quota (its subject
    /// was erased before the actor's last turn), by hash, as the blob host
    /// answered.
    erased_start: BTreeMap<String, bool>,
    /// The blobs this turn's timers, sent messages and compensations carry:
    /// charged to the actor once the turn commits.
    sent: BTreeMap<String, pb::BlobRef>,
    /// The blobs whose hold this turn changed: their reference, and
    /// whether the actor holds them now.
    holds: BTreeMap<String, (pb::BlobRef, bool)>,
}

impl TurnBlobs {
    /// Adds a reference that entered the turn (its input, a fetch
    /// response, a finished writer) to `T`.
    pub(crate) fn admit(&mut self, blob: pb::BlobRef) {
        self.refs.insert((blob.hash.clone(), blob.size), blob);
    }

    /// The complete reference of a guest's `blob-ref`, when the turn may use
    /// it.
    pub(crate) fn complete(&self, blob: &BlobRef) -> Option<pb::BlobRef> {
        self.refs.get(&(blob.hash.clone(), blob.size)).cloned()
    }

    /// The writers still open, which the turn's end discards.
    pub(crate) fn take_open(&mut self) -> Vec<u64> {
        std::mem::take(&mut self.open)
    }

    /// Whether the actor holds `hash` now, after this turn's operations so
    /// far; `None` when the turn did not change it (its start decides).
    fn held_now(&self, hash: &str) -> Option<bool> {
        self.holds.get(hash).map(|(_, now)| *now)
    }

    /// The hold changes that differ from the turn's start.
    fn changes(&self) -> usize {
        self.holds
            .iter()
            .filter(|(hash, (_, now))| {
                let start = self.held_start.get(*hash).is_some_and(Option::is_some);
                *now != start
            })
            .count()
    }

    /// The net hold operations of the turn (M26 §3): `RETAIN` for what it
    /// holds now and did not at its start, `RELEASE` for the reverse,
    /// sorted by identity.
    pub(crate) fn ops(&self) -> Vec<pb::BlobRefOp> {
        self.holds
            .iter()
            .filter_map(|(hash, (blob, now))| {
                let start = self.held_start.get(hash).is_some_and(Option::is_some);
                (*now != start).then(|| pb::BlobRefOp {
                    kind: if *now {
                        pb::blob_ref_op::Kind::Retain as i32
                    } else {
                        pb::blob_ref_op::Kind::Release as i32
                    },
                    blob: Some(blob.clone()),
                })
            })
            .collect()
    }
}

/// The trap of a guest that uses a reference it may not: the turn's outcome
/// code becomes `BLOB_NOT_HELD`.
pub(crate) fn not_held(blob: &BlobRef) -> CodedTrap {
    CodedTrap::new(
        ErrorCode::BlobNotHeld,
        format!(
            "the turn neither holds nor received the blob {} ({} bytes)",
            blob.hash, blob.size
        ),
    )
}

/// The trap of a message that carries blobs in a turn without a blob host.
pub(crate) fn no_message_blobs() -> CodedTrap {
    CodedTrap::new(
        ErrorCode::NotImplemented,
        "blobs in messages are not available in this turn",
    )
}

/// The trap of a blob body in a turn without a blob host.
pub(crate) fn no_blob_bodies() -> CodedTrap {
    CodedTrap::new(
        ErrorCode::NotImplemented,
        "blob bodies are not available in this turn",
    )
}

/// The guest's view of a complete reference.
pub(crate) fn to_wit(blob: &pb::BlobRef) -> BlobRef {
    BlobRef {
        hash: blob.hash.clone(),
        size: blob.size,
    }
}

impl TurnHost {
    fn blob_host(&self, what: &str) -> wasmtime::Result<std::sync::Arc<dyn BlobHost>> {
        self.deny_in_describe("blobs")?;
        match &self.blobs {
            Some(host) => Ok(host.clone()),
            None => bail!(CodedTrap::new(
                ErrorCode::NotImplemented,
                format!("{what} is not available in this turn")
            )),
        }
    }

    /// The turn's blob I/O budget (ADR 0121 §4): fuel × 64.
    fn blob_io_budget(&self) -> u64 {
        self.limits.fuel.saturating_mul(BLOB_BYTES_PER_FUEL)
    }

    /// Refuses `bytes` of blob I/O before the store is called, without
    /// counting them. [`charge_blob_bytes`] counts them once the store
    /// accepts the call, so a guest-visible refusal leaves the counter as
    /// it was and a chunk the budget cannot hold is not read or written.
    pub(super) fn ensure_blob_io(&self, bytes: u64) -> wasmtime::Result<()> {
        if self.blob_state.moved.saturating_add(bytes) > self.blob_io_budget() {
            return Err(wasmtime::Error::from(Trap::OutOfFuel));
        }
        Ok(())
    }

    /// Counts `bytes` the store accepted against the turn's blob I/O budget;
    /// past it the turn runs out of fuel.
    pub(super) fn charge_blob_bytes(&mut self, bytes: u64) -> wasmtime::Result<()> {
        self.blob_state.moved = self.blob_state.moved.saturating_add(bytes);
        if self.blob_state.moved > self.blob_io_budget() {
            return Err(wasmtime::Error::from(Trap::OutOfFuel));
        }
        Ok(())
    }

    /// The most bytes the store may keep from one `write` or `finish`: what
    /// is left of the turn's create quota, and of its blob I/O budget less
    /// `reserved` (a finish's [`BLOB_FINISH_BYTES`]).
    pub(super) fn blob_room(&self, reserved: u64) -> u64 {
        let quota = self
            .limits
            .blob_bytes
            .saturating_sub(self.blob_state.created);
        let io = self
            .blob_io_budget()
            .saturating_sub(self.blob_state.moved)
            .saturating_sub(reserved);
        quota.min(io)
    }

    /// Counts `bytes` the store kept, after scrubbing, against the turn's
    /// create quota and its blob I/O budget.
    pub(super) fn charge_stored(&mut self, bytes: u64) -> wasmtime::Result<()> {
        self.blob_state.created = self.blob_state.created.saturating_add(bytes);
        self.charge_blob_bytes(bytes)
    }

    /// Counts a blob the store finished: the `kept` bytes the call stored,
    /// as [`Self::charge_stored`], and [`BLOB_FINISH_BYTES`] of I/O for its
    /// header and sync (#1482), which the caller checked with
    /// [`Self::ensure_blob_io`] and kept out of the room it gave the store.
    pub(super) fn charge_finished(&mut self, kept: u64) -> wasmtime::Result<()> {
        self.charge_stored(kept)?;
        self.charge_blob_bytes(BLOB_FINISH_BYTES)
    }

    /// A store's [`BlobHostError::Over`]: `Ok` when the `needed` bytes pass
    /// the create quota, which the caller refuses; otherwise they passed the
    /// I/O budget, and the turn runs out of fuel.
    pub(super) fn over(&self, needed: u64) -> wasmtime::Result<()> {
        if self.blob_state.created.saturating_add(needed) > self.limits.blob_bytes {
            return Ok(());
        }
        Err(wasmtime::Error::from(Trap::OutOfFuel))
    }

    /// A storage failure that is not guest-visible.
    pub(super) fn blob_failure(&mut self, error: BlobHostError) -> wasmtime::Error {
        match error {
            BlobHostError::Erased => {
                self.host_failure("an erased blob where nothing was read".into())
            }
            BlobHostError::KeyMissing(subject) => {
                self.fatal = Some(RunError::KeyMissing(subject.clone()));
                wasmtime::format_err!("KEYSTORE_INCOMPLETE: a blob of subject {subject}")
            }
            BlobHostError::StoreFull(message) => {
                self.fatal = Some(RunError::BlobStoreFull(message.clone()));
                wasmtime::format_err!("BLOB_STORE_FULL: {message}")
            }
            BlobHostError::Missing(message) => {
                self.fatal = Some(RunError::BlobMissing(message.clone()));
                wasmtime::format_err!("BLOB_MISSING: {message}")
            }
            BlobHostError::TooLarge | BlobHostError::Over(_) | BlobHostError::Discarded(_) => {
                self.host_failure("a blob too large where nothing was written".into())
            }
            BlobHostError::Io(message) => {
                self.fatal = Some(RunError::BlobIo(message.clone()));
                wasmtime::format_err!("the blob store failed: {message}")
            }
            BlobHostError::Host(message) => self.host_failure(message),
        }
    }

    fn writer_id(&self, writer: &Resource<GuestWriter>) -> wasmtime::Result<u64> {
        Ok(self.table.get(writer)?.id)
    }

    /// Whether the actor held `hash` when the turn started, and its
    /// complete reference then; asked of the blob host once per blob.
    fn held_at_start(&mut self, hash: &str) -> wasmtime::Result<Option<pb::BlobRef>> {
        if let Some(known) = self.blob_state.held_start.get(hash) {
            return Ok(known.clone());
        }
        let answer = match &self.blobs {
            Some(host) => host.held(hash),
            None => Ok(None),
        };
        let held = answer.map_err(|error| self.blob_failure(error))?;
        self.blob_state
            .held_start
            .insert(hash.to_owned(), held.clone());
        Ok(held)
    }

    /// The complete reference of a guest's `blob-ref` when it is in `T`:
    /// it entered the turn, or the actor held it when the turn started
    /// (then it joins `T`).
    pub(crate) fn complete_ref(&mut self, blob: &BlobRef) -> wasmtime::Result<Option<pb::BlobRef>> {
        if let Some(full) = self.blob_state.complete(blob) {
            return Ok(Some(full));
        }
        if self.blobs.is_none() {
            return Ok(None);
        }
        Ok(match self.held_at_start(&blob.hash)? {
            Some(full) if full.size == blob.size => {
                self.blob_state.admit(full.clone());
                Some(full)
            }
            _ => None,
        })
    }

    /// Whether the actor holds `hash` now.
    fn holds_now(&mut self, hash: &str) -> wasmtime::Result<bool> {
        if let Some(now) = self.blob_state.held_now(hash) {
            return Ok(now);
        }
        Ok(self.held_at_start(hash)?.is_some())
    }

    /// Whether a row of the actor's earlier turns carried `hash` when the
    /// turn started; asked of the blob host once per blob.
    fn pinned_at_start(&mut self, hash: &str) -> wasmtime::Result<bool> {
        if let Some(known) = self.blob_state.pinned_start.get(hash) {
            return Ok(*known);
        }
        let answer = match &self.blobs {
            Some(host) => host.charged_by_pin(hash),
            None => Ok(false),
        };
        let pinned = answer.map_err(|error| self.blob_failure(error))?;
        self.blob_state.pinned_start.insert(hash.to_owned(), pinned);
        Ok(pinned)
    }

    /// The bytes `blob` adds to the actor's quota: none when its subject was
    /// erased before the actor's last turn, which the actor cannot release
    /// any more; asked of the blob host once per blob.
    fn charge_of(&mut self, hash: &str, size: u64) -> wasmtime::Result<u64> {
        let erased = match self.blob_state.erased_start.get(hash) {
            Some(known) => *known,
            None => {
                let answer = match &self.blobs {
                    Some(host) => host.erased_for_charge(hash),
                    None => Ok(false),
                };
                let erased = answer.map_err(|error| self.blob_failure(error))?;
                self.blob_state.erased_start.insert(hash.to_owned(), erased);
                erased
            }
        };
        Ok(if erased { 0 } else { size })
    }

    /// Whether `hash` was charged to the actor when the turn started.
    fn charged_at_start(&mut self, hash: &str) -> wasmtime::Result<bool> {
        Ok(self.held_at_start(hash)?.is_some() || self.pinned_at_start(hash)?)
    }

    /// The bytes charged to the actor after the turn's changes so far and
    /// `extra`: what was charged at the turn's start, plus each blob the
    /// turn retained, put, or put into a timer, message or compensation that
    /// was not charged then, minus each hold it released that nothing else
    /// of the actor keeps. Each blob counts once.
    fn would_charge(&mut self, extra: &[pb::BlobRef]) -> wasmtime::Result<u64> {
        let start = match self.blob_state.charged_bytes_start {
            Some(bytes) => bytes,
            None => {
                let answer = match &self.blobs {
                    Some(host) => host.charged_bytes(),
                    None => Ok(0),
                };
                let bytes = answer.map_err(|error| self.blob_failure(error))?;
                self.blob_state.charged_bytes_start = Some(bytes);
                bytes
            }
        };
        // What the turn charges now: held now, or carried by its edges.
        let mut now: BTreeMap<String, u64> = BTreeMap::new();
        let mut released: Vec<(String, u64)> = Vec::new();
        for (hash, (blob, held)) in &self.blob_state.holds {
            if *held {
                now.insert(hash.clone(), blob.size);
            } else {
                released.push((hash.clone(), blob.size));
            }
        }
        for (hash, blob) in &self.blob_state.sent {
            now.insert(hash.clone(), blob.size);
        }
        for blob in extra {
            now.insert(blob.hash.clone(), blob.size);
        }
        // A blob whose subject was erased before the actor's last turn adds
        // nothing, and its release takes nothing off: `start` left it out.
        let mut total = start;
        for (hash, size) in now.clone() {
            if !self.charged_at_start(&hash)? {
                total = total.saturating_add(self.charge_of(&hash, size)?);
            }
        }
        for (hash, size) in released {
            if now.contains_key(&hash) {
                continue;
            }
            if self.held_at_start(&hash)?.is_some() && !self.pinned_at_start(&hash)? {
                total = total.saturating_sub(self.charge_of(&hash, size)?);
            }
        }
        Ok(total)
    }

    /// Charges the blobs a timer, sent message or compensation of the turn
    /// carries to the actor (ADR 0119 as amended 2026-11-14): past
    /// `blob_bytes_per_actor` the turn traps with `BLOB_QUOTA_EXCEEDED`, as
    /// these calls have no error to answer with. Returns the hashes no edge
    /// of the turn carried before, for [`Self::uncharge_edge`].
    pub(crate) fn charge_edge(&mut self, blobs: &[pb::BlobRef]) -> wasmtime::Result<Vec<String>> {
        if blobs.is_empty() {
            return Ok(Vec::new());
        }
        let total = self.would_charge(blobs)?;
        if total > self.limits.blob_bytes {
            bail!(CodedTrap::new(
                ErrorCode::BlobQuotaExceeded,
                format!(
                    "the actor would keep {total} blob bytes in its holds, timers and messages, \
                     more than its quota of {} (blob_bytes_per_actor)",
                    self.limits.blob_bytes
                )
            ));
        }
        let mut added = Vec::new();
        for blob in blobs {
            if !self.blob_state.sent.contains_key(&blob.hash) {
                self.blob_state.sent.insert(blob.hash.clone(), blob.clone());
                added.push(blob.hash.clone());
            }
        }
        Ok(added)
    }

    /// Takes back what [`Self::charge_edge`] added for an edge that pins
    /// nothing: a call that was never enqueued (#1480). A blob that is
    /// held, or that another edge of the turn carries, still counts.
    pub(crate) fn uncharge_edge(&mut self, added: &[String]) {
        for hash in added {
            self.blob_state.sent.remove(hash);
        }
    }

    /// Holds `blob`, which is in `T`: `quota-exceeded` past
    /// `blob_bytes_per_actor`, and an error past [`MAX_HOLD_CHANGES`].
    fn hold(&mut self, blob: pb::BlobRef) -> wasmtime::Result<Result<(), wit::BlobError>> {
        if self.holds_now(&blob.hash)? {
            return Ok(Ok(()));
        }
        // A release frees its bytes at once, including one held at the
        // start: another hold may already have taken them.
        if self.would_charge(std::slice::from_ref(&blob))? > self.limits.blob_bytes {
            return Ok(Err(wit::BlobError::QuotaExceeded));
        }
        let was = self.held_at_start(&blob.hash)?.is_some();
        // Re-holding undoes this turn's release, so it is not another change.
        if !was && self.blob_state.changes() >= MAX_HOLD_CHANGES {
            return Ok(Err(invalid(format!(
                "a turn changes at most {MAX_HOLD_CHANGES} holds"
            ))));
        }
        self.blob_state
            .holds
            .insert(blob.hash.clone(), (blob, true));
        Ok(Ok(()))
    }
}

fn invalid(message: String) -> wit::BlobError {
    wit::BlobError::Invalid(message)
}

impl wit::Host for TurnHost {
    async fn get(
        &mut self,
        blob: BlobRef,
        offset: u64,
        len: u32,
    ) -> wasmtime::Result<Result<Vec<u8>, wit::BlobError>> {
        let host = self.blob_host("blobs.get")?;
        if len as usize > MAX_BLOB_CALL_BYTES {
            return Ok(Err(invalid(format!(
                "get reads at most {MAX_BLOB_CALL_BYTES} bytes, not {len}"
            ))));
        }
        let Some(full) = self.complete_ref(&blob)? else {
            return Ok(Err(wit::BlobError::NotHeld));
        };
        if len == 0 {
            return Ok(Ok(Vec::new()));
        }
        if offset >= full.size {
            return Ok(Ok(Vec::new()));
        }
        let charge = read_charge(full.size, offset, len);
        self.ensure_blob_io(charge)?;
        match host.read(&full, offset, len).await {
            Ok(bytes) => {
                self.charge_blob_bytes(charge)?;
                Ok(Ok(bytes))
            }
            Err(BlobHostError::Erased) => Ok(Err(wit::BlobError::Erased)),
            Err(error) => Err(self.blob_failure(error)),
        }
    }

    async fn put(&mut self, bytes: Vec<u8>) -> wasmtime::Result<Result<BlobRef, wit::BlobError>> {
        let host = self.blob_host("blobs.put")?;
        if bytes.len() > MAX_BLOB_CALL_BYTES {
            return Ok(Err(invalid(format!(
                "put stores at most {MAX_BLOB_CALL_BYTES} bytes, not {}",
                bytes.len()
            ))));
        }
        if self.blob_state.created.saturating_add(bytes.len() as u64) > self.limits.blob_bytes {
            return Ok(Err(wit::BlobError::QuotaExceeded));
        }
        // The holds' quota is checked with the blob's identity once it is
        // written (`hold`): a blob the actor holds already adds nothing.
        if self.blob_state.open.len() >= MAX_OPEN_WRITERS {
            bail!(
                "too many open blob writers: a turn holds at most {MAX_OPEN_WRITERS} at once \
                 (finish or drop one first)"
            );
        }
        // The store syncs a file even for an empty blob (#1482).
        self.ensure_blob_io((bytes.len() as u64).saturating_add(BLOB_FINISH_BYTES))?;
        let id = match host.create(self.subject.clone()).await {
            Ok(id) => id,
            Err(error) => return Err(self.blob_failure(error)),
        };
        self.blob_state.open.push(id);
        // What the store keeps, once scrubbed, is counted, not `bytes`.
        let room = self.blob_room(BLOB_FINISH_BYTES);
        let kept = match host.write(id, bytes, room).await {
            Ok(head) => {
                self.blob_state.open.retain(|open| *open != id);
                match host.finish(id, room.saturating_sub(head)).await {
                    Ok((blob, tail)) => Ok((blob, head.saturating_add(tail))),
                    Err(BlobHostError::Over(tail)) => {
                        Err(BlobHostError::Over(head.saturating_add(tail)))
                    }
                    Err(error) => Err(error),
                }
            }
            Err(error) => {
                self.blob_state.open.retain(|open| *open != id);
                host.discard(id);
                Err(error)
            }
        };
        let (blob, kept) = match kept {
            Ok(kept) => kept,
            // `put` counts nothing before its finish.
            Err(BlobHostError::Over(needed) | BlobHostError::Discarded(needed)) => {
                self.over(needed)?;
                return Ok(Err(wit::BlobError::QuotaExceeded));
            }
            Err(BlobHostError::Erased) => return Ok(Err(wit::BlobError::Erased)),
            Err(BlobHostError::TooLarge) => return Ok(Err(wit::BlobError::QuotaExceeded)),
            Err(error) => return Err(self.blob_failure(error)),
        };
        self.charge_finished(kept)?;
        // `put` holds what it stored (M26 §3). Over the quota, the blob is
        // neither held nor in `T`: the collector takes it.
        let wit_ref = to_wit(&blob);
        match self.hold(blob.clone())? {
            Ok(()) => {
                self.blob_state.admit(blob);
                Ok(Ok(wit_ref))
            }
            Err(error) => Ok(Err(error)),
        }
    }

    async fn retain(&mut self, blob: BlobRef) -> wasmtime::Result<Result<(), wit::BlobError>> {
        self.blob_host("blobs.retain")?;
        let Some(full) = self.complete_ref(&blob)? else {
            return Ok(Err(wit::BlobError::NotHeld));
        };
        self.hold(full)
    }

    async fn release(&mut self, blob: BlobRef) -> wasmtime::Result<Result<(), wit::BlobError>> {
        self.blob_host("blobs.release")?;
        // Only the actor's own hold: at the turn's start, or retained since.
        let Some(full) = self.complete_ref(&blob)? else {
            return Ok(Err(wit::BlobError::NotHeld));
        };
        if !self.holds_now(&full.hash)? {
            return Ok(Err(wit::BlobError::NotHeld));
        }
        let was = self.held_at_start(&full.hash)?.is_some();
        if was && self.blob_state.changes() >= MAX_HOLD_CHANGES {
            return Ok(Err(invalid(format!(
                "a turn changes at most {MAX_HOLD_CHANGES} holds"
            ))));
        }
        // `T` only grows: a released blob stays readable in this turn.
        self.blob_state
            .holds
            .insert(full.hash.clone(), (full, false));
        Ok(Ok(()))
    }
}

impl wit::HostWriter for TurnHost {
    async fn new(&mut self) -> wasmtime::Result<Resource<GuestWriter>> {
        let host = self.blob_host("blobs.writer")?;
        if self.blob_state.open.len() >= MAX_OPEN_WRITERS {
            bail!(
                "too many open blob writers: a turn holds at most {MAX_OPEN_WRITERS} at once \
                 (finish or drop one first)"
            );
        }
        let id = match host.create(self.subject.clone()).await {
            Ok(id) => id,
            Err(error) => return Err(self.blob_failure(error)),
        };
        self.blob_state.open.push(id);
        Ok(self.table.push(GuestWriter {
            id,
            charged: 0,
            discarded: false,
        })?)
    }

    async fn write(
        &mut self,
        writer: Resource<GuestWriter>,
        chunk: Vec<u8>,
    ) -> wasmtime::Result<Result<(), wit::BlobError>> {
        let host = self.blob_host("blobs.writer")?;
        let id = self.writer_id(&writer)?;
        if !self.blob_state.open.contains(&id) {
            return Ok(Err(invalid("the writer is finished".into())));
        }
        if chunk.len() > MAX_BLOB_CALL_BYTES {
            return Ok(Err(invalid(format!(
                "write takes at most {MAX_BLOB_CALL_BYTES} bytes, not {}",
                chunk.len()
            ))));
        }
        let created = self.blob_state.created.saturating_add(chunk.len() as u64);
        if created > self.limits.blob_bytes {
            return Ok(Err(wit::BlobError::QuotaExceeded));
        }
        self.ensure_blob_io(chunk.len() as u64)?;
        // What the store keeps, once scrubbed, is counted, not `chunk`.
        match host.write(id, chunk, self.blob_room(0)).await {
            Ok(stored) => {
                self.charge_stored(stored)?;
                let state = self.table.get_mut(&writer)?;
                state.charged = state.charged.saturating_add(stored);
                Ok(Ok(()))
            }
            Err(BlobHostError::Over(needed)) => {
                self.over(needed)?;
                Ok(Err(wit::BlobError::QuotaExceeded))
            }
            // The store deleted the part file, with what the writer's
            // earlier chunks stored: they stop counting here, as for a
            // refused `finish` (#1481), since a guest may drop the writer
            // instead, and a later `finish` has nothing left to give back
            // (#1683). `over` decides quota against fuel before the refund.
            Err(BlobHostError::Discarded(needed)) => {
                self.over(needed)?;
                let state = self.table.get_mut(&writer)?;
                state.discarded = true;
                let charged = std::mem::take(&mut state.charged);
                self.blob_state.created = self.blob_state.created.saturating_sub(charged);
                self.blob_state.moved = self.blob_state.moved.saturating_sub(charged);
                Ok(Err(wit::BlobError::QuotaExceeded))
            }
            Err(BlobHostError::Erased) => Ok(Err(wit::BlobError::Erased)),
            Err(BlobHostError::TooLarge) => Ok(Err(wit::BlobError::QuotaExceeded)),
            Err(error) => Err(self.blob_failure(error)),
        }
    }

    async fn finish(
        &mut self,
        writer: Resource<GuestWriter>,
    ) -> wasmtime::Result<Result<BlobRef, wit::BlobError>> {
        let host = self.blob_host("blobs.writer")?;
        let state = self.table.get(&writer)?;
        let id = state.id;
        if !self.blob_state.open.contains(&id) {
            return Ok(Err(invalid("the writer is finished".into())));
        }
        // Only the store's refused slot remains. Close it without reserving
        // a sync or refunding the writes again (#1773).
        if state.discarded {
            self.blob_state.open.retain(|open| *open != id);
            host.discard(id);
            return Ok(Err(wit::BlobError::QuotaExceeded));
        }
        // The store syncs a file even for a writer that wrote nothing
        // (#1482); past the budget the writer stays open for the turn's end.
        self.ensure_blob_io(BLOB_FINISH_BYTES)?;
        self.blob_state.open.retain(|open| *open != id);
        let charged = state.charged;
        let refused = match host.finish(id, self.blob_room(BLOB_FINISH_BYTES)).await {
            Ok((blob, tail)) => {
                self.charge_finished(tail)?;
                let wit_ref = to_wit(&blob);
                self.blob_state.admit(blob);
                return Ok(Ok(wit_ref));
            }
            Err(BlobHostError::Over(needed)) => {
                self.over(needed)?;
                wit::BlobError::QuotaExceeded
            }
            Err(BlobHostError::Erased) => wit::BlobError::Erased,
            Err(BlobHostError::TooLarge) => wit::BlobError::QuotaExceeded,
            Err(error) => return Err(self.blob_failure(error)),
        };
        // The store kept nothing, as for a refused `put`: the writer's
        // chunks no longer count against the turn's budgets (#1481).
        self.blob_state.created = self.blob_state.created.saturating_sub(charged);
        self.blob_state.moved = self.blob_state.moved.saturating_sub(charged);
        Ok(Err(refused))
    }

    async fn drop(&mut self, writer: Resource<GuestWriter>) -> wasmtime::Result<()> {
        let id = self.table.delete(writer)?.id;
        if self.blob_state.open.contains(&id) {
            self.blob_state.open.retain(|open| *open != id);
            if let Some(host) = &self.blobs {
                host.discard(id);
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use std::sync::{Arc, Mutex};

    use pb::blob_ref_op::Kind;

    use super::*;
    use crate::host::bindings::kronik::actor::{messaging, types};
    use crate::host::{
        CallOutcome, CryptoAlgorithm, CryptoOutcome, EffectGate, FetchOutcome, FetchRequest,
        GateError,
    };
    use messaging::Host as Messaging;

    fn blob(n: u8) -> pb::BlobRef {
        pb::BlobRef {
            hash: format!("b3:{}", format!("{n:02x}").repeat(32)),
            size: u64::from(n),
            subject: None,
            key_version: 0,
        }
    }

    /// The record gets the net change of each hold against the turn's
    /// start, sorted by identity: a hold taken and let go in the turn, or
    /// let go and taken again, is no operation.
    #[test]
    fn the_record_gets_the_net_hold_changes() {
        let mut state = TurnBlobs::default();
        for n in [1, 2] {
            state.held_start.insert(blob(n).hash, Some(blob(n)));
        }
        for n in [3, 4, 5] {
            state.held_start.insert(blob(n).hash, None);
        }
        // 1 released; 2 released and retained again; 3 retained; 4
        // retained and released; 5 untouched.
        state.holds.insert(blob(1).hash, (blob(1), false));
        state.holds.insert(blob(2).hash, (blob(2), true));
        state.holds.insert(blob(3).hash, (blob(3), true));
        state.holds.insert(blob(4).hash, (blob(4), false));
        assert_eq!(state.changes(), 2);
        let ops: Vec<(i32, String)> = state
            .ops()
            .into_iter()
            .map(|op| (op.kind, op.blob.unwrap().hash))
            .collect();
        assert_eq!(
            ops,
            [
                (pb::blob_ref_op::Kind::Release as i32, blob(1).hash),
                (pb::blob_ref_op::Kind::Retain as i32, blob(3).hash),
            ]
        );
    }

    /// Holds named at the start of the turn, and the writers `put` uses.
    struct QuotaBlobs {
        held: Mutex<BTreeMap<String, pb::BlobRef>>,
        writers: Mutex<BTreeMap<u64, Vec<u8>>>,
        next: AtomicU64,
    }

    impl QuotaBlobs {
        fn new(held: impl IntoIterator<Item = pb::BlobRef>) -> Self {
            Self {
                held: Mutex::new(held.into_iter().map(|b| (b.hash.clone(), b)).collect()),
                writers: Mutex::new(BTreeMap::new()),
                next: AtomicU64::new(1),
            }
        }

        fn charged(&self) -> u64 {
            self.held.lock().unwrap().values().map(|b| b.size).sum()
        }

        /// Applies the turn's net hold ops, as the scheduler does at commit.
        fn commit(&self, host: &crate::host::TurnHost) {
            let mut held = self.held.lock().unwrap();
            for op in host.blob_state.ops() {
                let blob = op.blob.unwrap();
                if op.kind == Kind::Release as i32 {
                    held.remove(&blob.hash);
                } else {
                    assert_eq!(op.kind, Kind::Retain as i32);
                    held.insert(blob.hash.clone(), blob);
                }
            }
        }
    }

    impl BlobHost for QuotaBlobs {
        fn read(
            &self,
            _: &pb::BlobRef,
            _: u64,
            _: u32,
        ) -> BoxFuture<'static, Result<Vec<u8>, BlobHostError>> {
            Box::pin(async { Err(BlobHostError::Host("unread".into())) })
        }
        fn create(&self, _: Option<String>) -> BoxFuture<'static, Result<u64, BlobHostError>> {
            let id = self.next.fetch_add(1, Ordering::Relaxed);
            self.writers.lock().unwrap().insert(id, Vec::new());
            Box::pin(async move { Ok(id) })
        }
        fn write(
            &self,
            writer: u64,
            chunk: Vec<u8>,
            _: u64,
        ) -> BoxFuture<'static, Result<u64, BlobHostError>> {
            let stored = chunk.len() as u64;
            self.writers
                .lock()
                .unwrap()
                .get_mut(&writer)
                .unwrap()
                .extend_from_slice(&chunk);
            Box::pin(async move { Ok(stored) })
        }
        fn finish(
            &self,
            writer: u64,
            _: u64,
        ) -> BoxFuture<'static, Result<(pb::BlobRef, u64), BlobHostError>> {
            let bytes = self.writers.lock().unwrap().remove(&writer).unwrap();
            let blob = pb::BlobRef {
                hash: format!("b3:{}", blake3::hash(&bytes).to_hex()),
                size: bytes.len() as u64,
                subject: None,
                key_version: 0,
            };
            Box::pin(async move { Ok((blob, 0)) })
        }
        fn discard(&self, writer: u64) {
            self.writers.lock().unwrap().remove(&writer);
        }
        fn held(&self, hash: &str) -> Result<Option<pb::BlobRef>, BlobHostError> {
            Ok(self.held.lock().unwrap().get(hash).cloned())
        }
        fn charged_bytes(&self) -> Result<u64, BlobHostError> {
            Ok(self.charged())
        }
    }

    fn sized(tag: u8, size: u64) -> pb::BlobRef {
        pb::BlobRef {
            hash: format!("b3:{}", format!("{tag:02x}").repeat(32)),
            size,
            subject: None,
            key_version: 0,
        }
    }

    fn turn(quota: u64, blobs: Arc<QuotaBlobs>) -> crate::host::TurnHost {
        host_with(quota, blobs, None)
    }

    fn host_with(
        quota: u64,
        blobs: Arc<dyn BlobHost>,
        gate: Option<Arc<dyn crate::host::EffectGate>>,
    ) -> crate::host::TurnHost {
        host_budget(quota, crate::engine::DEFAULT_FUEL, blobs, gate)
    }

    fn host_budget(
        quota: u64,
        fuel: u64,
        blobs: Arc<dyn BlobHost>,
        gate: Option<Arc<dyn crate::host::EffectGate>>,
    ) -> crate::host::TurnHost {
        crate::host::TurnHost::new(crate::host::HostInit {
            actor: kronik_core::ids::ActorRef {
                kind: "media".into(),
                key: "a".into(),
            },
            causal_key: kronik_core::causal::root("rehold".into()),
            now_ms: 0,
            seed: [2; 32],
            limits: crate::host::TurnLimits {
                blob_bytes: quota,
                fuel,
                ..crate::host::TurnLimits::default()
            },
            subject: None,
            state: None,
            sql: None,
            gate,
            blobs: Some(blobs),
            describe_only: false,
        })
    }

    async fn release(host: &mut crate::host::TurnHost, blob: &pb::BlobRef) {
        wit::Host::release(host, to_wit(blob))
            .await
            .unwrap()
            .unwrap();
    }

    async fn retain(
        host: &mut crate::host::TurnHost,
        blob: &pb::BlobRef,
    ) -> Result<(), wit::BlobError> {
        wit::Host::retain(host, to_wit(blob)).await.unwrap()
    }

    /// The next turn is charged what the committed ops leave held.
    fn assert_next_charge(blobs: &QuotaBlobs, quota: u64) {
        let charged = blobs.charged();
        assert!(charged <= quota, "kept {charged}, quota {quota}");
        assert_eq!(charged, quota);
    }

    /// Issue #1309: a blob held at the turn's start is not free to take
    /// back once its bytes were given to another hold. A release and a
    /// re-hold with nothing else in between still charges it once.
    #[tokio::test]
    async fn a_rehold_after_its_bytes_were_used_is_over_the_quota() {
        let quota = 8u64;
        let old = sized(1, quota);
        let blobs = Arc::new(QuotaBlobs::new([old.clone()]));
        let mut host = turn(quota, blobs.clone());
        release(&mut host, &old).await;
        let put = wit::Host::put(&mut host, vec![9; quota as usize])
            .await
            .unwrap()
            .unwrap();
        assert!(
            matches!(
                retain(&mut host, &old).await,
                Err(wit::BlobError::QuotaExceeded)
            ),
            "re-hold after the freed bytes were used"
        );
        let ops: Vec<(i32, String)> = host
            .blob_state
            .ops()
            .into_iter()
            .map(|op| (op.kind, op.blob.unwrap().hash))
            .collect();
        assert_eq!(
            ops,
            [
                (Kind::Release as i32, old.hash.clone()),
                (Kind::Retain as i32, put.hash),
            ]
        );
        blobs.commit(&host);
        assert!(!blobs.held.lock().unwrap().contains_key(&old.hash));
        assert_next_charge(&blobs, quota);
        // The following turn sees that charge and cannot grow past it.
        let mut next = turn(quota, blobs);
        assert!(matches!(
            wit::Host::put(&mut next, vec![1]).await.unwrap(),
            Err(wit::BlobError::QuotaExceeded)
        ));

        let parts = [sized(2, 3), sized(3, 3), sized(4, 2)];
        let blobs = Arc::new(QuotaBlobs::new(parts.clone()));
        let mut host = turn(quota, blobs.clone());
        for part in &parts {
            release(&mut host, part).await;
        }
        wit::Host::put(&mut host, vec![7; quota as usize])
            .await
            .unwrap()
            .unwrap();
        for part in &parts {
            assert!(matches!(
                retain(&mut host, part).await,
                Err(wit::BlobError::QuotaExceeded)
            ));
        }
        blobs.commit(&host);
        for part in &parts {
            assert!(!blobs.held.lock().unwrap().contains_key(&part.hash));
        }
        assert_next_charge(&blobs, quota);

        // A release and a re-hold, with no other hold, charges the blob once
        // and records no net change.
        let blobs = Arc::new(QuotaBlobs::new([old.clone()]));
        let mut host = turn(quota, blobs.clone());
        release(&mut host, &old).await;
        assert!(retain(&mut host, &old).await.is_ok());
        assert!(host.blob_state.ops().is_empty());
        blobs.commit(&host);
        assert!(blobs.held.lock().unwrap().contains_key(&old.hash));
        assert_next_charge(&blobs, quota);

        // The re-hold does not spend a change when the turn is already at
        // the cap: it undoes the release.
        let blobs = Arc::new(QuotaBlobs::new([old.clone()]));
        let mut host = turn(1 << 30, blobs);
        release(&mut host, &old).await;
        for i in 0..MAX_HOLD_CHANGES - 1 {
            let hash = format!("b3:{i:064x}");
            host.blob_state.holds.insert(
                hash.clone(),
                (
                    pb::BlobRef {
                        hash,
                        size: 1,
                        subject: None,
                        key_version: 0,
                    },
                    true,
                ),
            );
        }
        assert_eq!(host.blob_state.changes(), MAX_HOLD_CHANGES);
        assert!(retain(&mut host, &old).await.is_ok());
    }

    /// Counts `call`s and answers `not-found`, or `answer` when set, so a
    /// trap before the gate is an enqueue that did not happen.
    #[derive(Default)]
    struct CallGate {
        calls: Mutex<u32>,
        answer: Option<CallOutcome>,
    }

    impl CallGate {
        fn calls(&self) -> u32 {
            *self.calls.lock().unwrap()
        }
    }

    impl EffectGate for CallGate {
        fn fetch(
            &self,
            _: u32,
            _: FetchRequest,
        ) -> BoxFuture<'static, Result<FetchOutcome, GateError>> {
            Box::pin(async { Ok(FetchOutcome::Network("none".into())) })
        }
        fn call(
            &self,
            _: u32,
            _: kronik_core::ids::ActorRef,
            _: pb::Message,
            _: Option<pb::Message>,
        ) -> BoxFuture<'static, Result<CallOutcome, GateError>> {
            *self.calls.lock().unwrap() += 1;
            let answer = self.answer.clone().unwrap_or(CallOutcome::NotFound);
            Box::pin(async move { Ok(answer) })
        }
        fn crypto(
            &self,
            _: u32,
            _: CryptoAlgorithm,
            _: String,
            _: Vec<u8>,
        ) -> BoxFuture<'static, Result<CryptoOutcome, GateError>> {
            Box::pin(async { Ok(CryptoOutcome::Unsupported("none".into())) })
        }
        fn reveal(
            &self,
            _: u32,
            _: String,
        ) -> BoxFuture<'static, Result<Result<String, String>, GateError>> {
            Box::pin(async { Ok(Err("none".into())) })
        }
    }

    fn calling(
        quota: u64,
        held: impl IntoIterator<Item = pb::BlobRef>,
    ) -> (crate::host::TurnHost, Arc<CallGate>) {
        calling_with(quota, held, None)
    }

    fn calling_with(
        quota: u64,
        held: impl IntoIterator<Item = pb::BlobRef>,
        answer: Option<CallOutcome>,
    ) -> (crate::host::TurnHost, Arc<CallGate>) {
        let gate = Arc::new(CallGate {
            answer,
            ..CallGate::default()
        });
        let host = host_with(quota, Arc::new(QuotaBlobs::new(held)), Some(gate.clone()));
        (host, gate)
    }

    fn guest_msg(blobs: &[BlobRef]) -> types::Message {
        types::Message {
            name: "ping".into(),
            content_type: String::new(),
            body: Vec::new(),
            blobs: blobs.to_vec(),
        }
    }

    fn assert_quota(err: wasmtime::Error) {
        let code = err.downcast_ref::<crate::host::CodedTrap>().map(|t| t.code);
        assert_eq!(code, Some(ErrorCode::BlobQuotaExceeded), "{err}");
    }

    async fn finish_writer(host: &mut crate::host::TurnHost, bytes: &[u8]) -> BlobRef {
        let writer = wit::HostWriter::new(host).await.unwrap();
        let rep = writer.rep();
        wit::HostWriter::write(
            host,
            wasmtime::component::Resource::new_borrow(rep),
            bytes.to_vec(),
        )
        .await
        .unwrap()
        .unwrap();
        let blob = wit::HostWriter::finish(host, wasmtime::component::Resource::new_borrow(rep))
            .await
            .unwrap()
            .unwrap();
        wit::HostWriter::drop(host, writer).await.unwrap();
        blob
    }

    async fn call_blobs(
        host: &mut crate::host::TurnHost,
        msg: &[BlobRef],
        compensate: Option<&[BlobRef]>,
    ) -> wasmtime::Result<Result<Option<types::Message>, messaging::CallError>> {
        Messaging::call(
            host,
            types::ActorRef {
                kind: "media".into(),
                key: "b".into(),
            },
            guest_msg(msg),
            compensate.map(guest_msg),
        )
        .await
    }

    fn reached_the_gate(
        res: wasmtime::Result<Result<Option<types::Message>, messaging::CallError>>,
    ) {
        assert!(matches!(res.unwrap(), Err(messaging::CallError::NotFound)));
    }

    /// Issue #1311: a call charges its request and its compensation as one
    /// set before the gate runs. A finished writer is in `T` and not held.
    /// A hash already held, or named twice, counts once.
    #[tokio::test]
    async fn a_call_charges_its_request_before_it_enqueues() {
        let quota = 8u64;

        // Holding the quota, a blob this turn only finished still traps,
        // and the gate is not asked to enqueue.
        let (mut host, gate) = calling(quota, [sized(1, quota)]);
        let fresh = finish_writer(&mut host, &vec![7; quota as usize]).await;
        assert_quota(call_blobs(&mut host, &[fresh], None).await.unwrap_err());
        assert_eq!(gate.calls(), 0);
        assert!(host.blob_state.sent.is_empty());

        // The request alone fits; together with the held compensation it
        // does not. Charging only the compensation would let this through.
        let held = sized(2, 3);
        let (mut host, gate) = calling(quota, [held.clone()]);
        let fresh = finish_writer(&mut host, &[9; 6]).await;
        assert_quota(
            call_blobs(&mut host, &[fresh], Some(&[to_wit(&held)]))
                .await
                .unwrap_err(),
        );
        assert_eq!(gate.calls(), 0);
        assert!(host.blob_state.sent.is_empty());

        let held = sized(3, quota);
        let (mut host, gate) = calling(quota, [held.clone()]);
        let extra = finish_writer(&mut host, &[4]).await;
        assert_quota(
            call_blobs(&mut host, &[to_wit(&held)], Some(&[extra]))
                .await
                .unwrap_err(),
        );
        assert_eq!(gate.calls(), 0);
        assert!(host.blob_state.sent.is_empty());

        // The same hash in the request and the compensation counts once.
        // The call was not enqueued, so it gives the charge back (#1480).
        let (mut host, gate) = calling(quota, []);
        let blob = finish_writer(&mut host, &vec![5; quota as usize]).await;
        reached_the_gate(
            call_blobs(
                &mut host,
                std::slice::from_ref(&blob),
                Some(std::slice::from_ref(&blob)),
            )
            .await,
        );
        assert_eq!(gate.calls(), 1);
        assert!(host.blob_state.sent.is_empty());

        // Already held: the call adds nothing.
        let held = sized(4, quota);
        let (mut host, gate) = calling(quota, [held.clone()]);
        reached_the_gate(call_blobs(&mut host, &[to_wit(&held)], None).await);
        assert_eq!(gate.calls(), 1);

        // Already on an edge of this turn: the send charged it.
        let (mut host, gate) = calling(quota, []);
        let blob = finish_writer(&mut host, &vec![6; quota as usize]).await;
        Messaging::send(
            &mut host,
            types::ActorRef {
                kind: "media".into(),
                key: "c".into(),
            },
            guest_msg(std::slice::from_ref(&blob)),
        )
        .await
        .unwrap();
        reached_the_gate(call_blobs(&mut host, &[blob], None).await);
        assert_eq!(gate.calls(), 1);
        assert_eq!(host.blob_state.sent.len(), 1);

        let (mut host, gate) = calling(quota, []);
        let request = finish_writer(&mut host, &[1; 3]).await;
        let compensate = finish_writer(&mut host, &[2; 3]).await;
        reached_the_gate(call_blobs(&mut host, &[request], Some(&[compensate])).await);
        assert_eq!(gate.calls(), 1);
    }

    async fn send_blobs(
        host: &mut crate::host::TurnHost,
        blobs: &[BlobRef],
    ) -> wasmtime::Result<()> {
        Messaging::send(
            host,
            types::ActorRef {
                kind: "media".into(),
                key: "c".into(),
            },
            guest_msg(blobs),
        )
        .await
    }

    /// A reference that entered the turn without a hold, as an input's or
    /// a fetch response's does: in `T`, charged to nobody.
    fn borrowed(host: &mut crate::host::TurnHost, blob: pb::BlobRef) -> BlobRef {
        host.blob_state.admit(blob.clone());
        to_wit(&blob)
    }

    /// Issue #1480: a call that was never enqueued (`not-found`,
    /// `reentrant`, a policy denial, the turn's effect bytes) pins nothing,
    /// so its blobs stop counting in the turn at once. Every other outcome
    /// keeps them charged until the sender's next turn.
    #[tokio::test]
    async fn a_call_that_was_not_enqueued_gives_back_its_charge() {
        let quota = 8u64;
        let not_sent = [
            (CallOutcome::NotFound, messaging::CallError::NotFound),
            (CallOutcome::Reentrant, messaging::CallError::Reentrant),
            (
                CallOutcome::NotSent("POLICY_DENIED".into()),
                messaging::CallError::Failed("POLICY_DENIED".into()),
            ),
            (
                CallOutcome::NotSent("EFFECT_BYTES_EXCEEDED".into()),
                messaging::CallError::Failed("EFFECT_BYTES_EXCEEDED".into()),
            ),
        ];
        for (answer, error) in not_sent {
            // A blob the turn only finished: the call answers, keeps
            // nothing, and another blob of the whole quota can be sent.
            let (mut host, gate) = calling_with(quota, [], Some(answer.clone()));
            let fresh = finish_writer(&mut host, &vec![1; quota as usize]).await;
            let res = call_blobs(&mut host, &[fresh], None).await.unwrap();
            assert_eq!(format!("{:?}", res.unwrap_err()), format!("{error:?}"));
            assert_eq!(gate.calls(), 1);
            assert!(host.blob_state.sent.is_empty(), "{answer:?}");
            let other = borrowed(&mut host, sized(2, quota));
            send_blobs(&mut host, &[other]).await.unwrap();

            // A hold released after such a call makes room at once.
            let held = sized(3, quota);
            let (mut host, _) = calling_with(quota, [held.clone()], Some(answer.clone()));
            let fresh = finish_writer(&mut host, &vec![4; quota as usize]).await;
            assert!(
                call_blobs(&mut host, &[to_wit(&held)], None)
                    .await
                    .unwrap()
                    .is_err()
            );
            release(&mut host, &held).await;
            assert!(wit::Host::retain(&mut host, fresh).await.unwrap().is_ok());

            // Still held: the refund takes off nothing the hold keeps.
            let held = sized(5, quota);
            let (mut host, _) = calling_with(quota, [held.clone()], Some(answer.clone()));
            assert!(
                call_blobs(&mut host, &[to_wit(&held)], None)
                    .await
                    .unwrap()
                    .is_err()
            );
            let other = borrowed(&mut host, sized(6, 1));
            assert_quota(send_blobs(&mut host, &[other]).await.unwrap_err());

            // Already on another edge of the turn: the send still keeps it.
            let (mut host, _) = calling_with(quota, [], Some(answer.clone()));
            let blob = finish_writer(&mut host, &vec![7; quota as usize]).await;
            send_blobs(&mut host, std::slice::from_ref(&blob))
                .await
                .unwrap();
            assert!(call_blobs(&mut host, &[blob], None).await.unwrap().is_err());
            assert_eq!(host.blob_state.sent.len(), 1);
            let other = borrowed(&mut host, sized(8, 1));
            assert_quota(send_blobs(&mut host, &[other]).await.unwrap_err());
        }

        // A call that was enqueued keeps its blobs charged for the turn.
        for answer in [
            CallOutcome::Timeout,
            CallOutcome::Ok(None),
            CallOutcome::Rejected("no".into()),
            CallOutcome::Failed("callee failed".into()),
            CallOutcome::Erased("erased".into()),
        ] {
            let (mut host, _) = calling_with(quota, [], Some(answer.clone()));
            let fresh = finish_writer(&mut host, &vec![9; quota as usize]).await;
            call_blobs(&mut host, &[fresh], None).await.unwrap().ok();
            assert_eq!(host.blob_state.sent.len(), 1, "{answer:?}");
            let other = borrowed(&mut host, sized(10, 1));
            assert_quota(send_blobs(&mut host, &[other]).await.unwrap_err());
        }
    }

    /// A store whose next answers are scripted, then succeed. Like a
    /// scrubbing writer, it can store `grow` bytes for each byte written,
    /// and `tail` more at the finish, within the room it is given. With
    /// `scrubs`, a write past its room ends its writer, as the store ends
    /// one whose scrubber took the chunk in: its part goes, and its later
    /// writes and its finish are `TooLarge`.
    struct Scripted {
        writes: Mutex<Vec<Result<(), BlobHostError>>>,
        reads: Mutex<Vec<Result<Vec<u8>, BlobHostError>>>,
        finishes: Mutex<Vec<Result<(), BlobHostError>>>,
        grow: AtomicU64,
        tail: AtomicU64,
        scrubs: AtomicBool,
        ended: Mutex<BTreeSet<u64>>,
        write_calls: AtomicU64,
        create_calls: AtomicU64,
        read_calls: AtomicU64,
        finish_calls: AtomicU64,
        parts: Mutex<BTreeMap<u64, Vec<u8>>>,
        next: AtomicU64,
    }

    impl Scripted {
        fn new() -> Arc<Self> {
            Arc::new(Self {
                writes: Mutex::new(Vec::new()),
                reads: Mutex::new(Vec::new()),
                finishes: Mutex::new(Vec::new()),
                grow: AtomicU64::new(1),
                tail: AtomicU64::new(0),
                scrubs: AtomicBool::new(false),
                ended: Mutex::new(BTreeSet::new()),
                write_calls: AtomicU64::new(0),
                create_calls: AtomicU64::new(0),
                read_calls: AtomicU64::new(0),
                finish_calls: AtomicU64::new(0),
                parts: Mutex::new(BTreeMap::new()),
                next: AtomicU64::new(1),
            })
        }

        fn fail_write(&self, error: BlobHostError) {
            self.writes.lock().unwrap().push(Err(error));
        }

        fn fail_finish(&self, error: BlobHostError) {
            self.finishes.lock().unwrap().push(Err(error));
        }
    }

    impl BlobHost for Scripted {
        fn read(
            &self,
            _: &pb::BlobRef,
            _: u64,
            _: u32,
        ) -> BoxFuture<'static, Result<Vec<u8>, BlobHostError>> {
            self.read_calls.fetch_add(1, Ordering::Relaxed);
            let answer = {
                let mut queued = self.reads.lock().unwrap();
                if queued.is_empty() {
                    Ok(vec![0])
                } else {
                    queued.remove(0)
                }
            };
            Box::pin(async move { answer })
        }
        fn create(&self, _: Option<String>) -> BoxFuture<'static, Result<u64, BlobHostError>> {
            self.create_calls.fetch_add(1, Ordering::Relaxed);
            let id = self.next.fetch_add(1, Ordering::Relaxed);
            self.parts.lock().unwrap().insert(id, Vec::new());
            Box::pin(async move { Ok(id) })
        }
        fn write(
            &self,
            writer: u64,
            chunk: Vec<u8>,
            room: u64,
        ) -> BoxFuture<'static, Result<u64, BlobHostError>> {
            self.write_calls.fetch_add(1, Ordering::Relaxed);
            let refused = {
                let mut queued = self.writes.lock().unwrap();
                if queued.is_empty() {
                    None
                } else {
                    Some(queued.remove(0))
                }
            };
            let grow = self.grow.load(Ordering::Relaxed) as usize;
            let stored: Vec<u8> = chunk
                .iter()
                .flat_map(|b| std::iter::repeat_n(*b, grow))
                .collect();
            let answer = match refused {
                _ if self.ended.lock().unwrap().contains(&writer) => Err(BlobHostError::TooLarge),
                Some(Err(error)) => Err(error),
                _ if stored.len() as u64 > room && self.scrubs.load(Ordering::Relaxed) => {
                    self.parts.lock().unwrap().remove(&writer);
                    self.ended.lock().unwrap().insert(writer);
                    Err(BlobHostError::Discarded(stored.len() as u64))
                }
                _ if stored.len() as u64 > room => Err(BlobHostError::Over(stored.len() as u64)),
                _ => {
                    let n = stored.len() as u64;
                    self.parts
                        .lock()
                        .unwrap()
                        .entry(writer)
                        .or_default()
                        .extend_from_slice(&stored);
                    Ok(n)
                }
            };
            Box::pin(async move { answer })
        }
        fn finish(
            &self,
            writer: u64,
            room: u64,
        ) -> BoxFuture<'static, Result<(pb::BlobRef, u64), BlobHostError>> {
            self.finish_calls.fetch_add(1, Ordering::Relaxed);
            let refused = {
                let mut queued = self.finishes.lock().unwrap();
                if queued.is_empty() {
                    None
                } else {
                    Some(queued.remove(0))
                }
            };
            let mut bytes = self
                .parts
                .lock()
                .unwrap()
                .remove(&writer)
                .unwrap_or_default();
            if self.ended.lock().unwrap().remove(&writer) {
                return Box::pin(async { Err(BlobHostError::TooLarge) });
            }
            if let Some(Err(error)) = refused {
                return Box::pin(async move { Err(error) });
            }
            let tail = self.tail.load(Ordering::Relaxed);
            if tail > room {
                return Box::pin(async move { Err(BlobHostError::Over(tail)) });
            }
            bytes.extend(std::iter::repeat_n(b't', tail as usize));
            let blob = pb::BlobRef {
                hash: format!("b3:{}", blake3::hash(&bytes).to_hex()),
                size: bytes.len() as u64,
                subject: None,
                key_version: 0,
            };
            Box::pin(async move { Ok((blob, tail)) })
        }
        fn discard(&self, writer: u64) {
            self.parts.lock().unwrap().remove(&writer);
            self.ended.lock().unwrap().remove(&writer);
        }
    }

    /// The fuel whose I/O budget pays for one finish (#1482).
    const FINISH_FUEL: u64 = BLOB_FINISH_BYTES / BLOB_BYTES_PER_FUEL;

    fn spent(host: &crate::host::TurnHost) -> (u64, u64) {
        (host.blob_state.created, host.blob_state.moved)
    }

    fn assert_refusal(err: &wit::BlobError, fail: &BlobHostError) {
        match fail {
            BlobHostError::TooLarge => {
                assert!(matches!(err, wit::BlobError::QuotaExceeded), "{err:?}")
            }
            BlobHostError::Erased => assert!(matches!(err, wit::BlobError::Erased), "{err:?}"),
            other => panic!("not a guest refusal: {other:?}"),
        }
    }

    async fn open_writer(host: &mut crate::host::TurnHost) -> Resource<GuestWriter> {
        wit::HostWriter::new(host).await.unwrap()
    }

    async fn write_to(
        host: &mut crate::host::TurnHost,
        writer: &Resource<GuestWriter>,
        bytes: Vec<u8>,
    ) -> Result<(), wit::BlobError> {
        wit::HostWriter::write(
            host,
            wasmtime::component::Resource::new_borrow(writer.rep()),
            bytes,
        )
        .await
        .unwrap()
    }

    /// Issue #1314: a store refusal does not spend the create quota or the
    /// I/O budget, so a later write that fits the original budget succeeds.
    /// A chunk the remaining create quota cannot hold is refused before the
    /// store is called.
    #[tokio::test]
    async fn a_refused_blob_does_not_spend_the_turn_budget() {
        // One 64-byte chunk fills both budgets (with a finish's I/O for
        // `put`). A refusal that counted would make the following chunk
        // quota-exceeded or out of fuel.
        let chunk = vec![1u8; 64];
        for fail in [BlobHostError::TooLarge, BlobHostError::Erased] {
            let blobs = Scripted::new();
            blobs.fail_write(fail.clone());
            let mut host = host_budget(64, 1, blobs.clone(), None);
            let writer = open_writer(&mut host).await;
            let refused = write_to(&mut host, &writer, chunk.clone())
                .await
                .unwrap_err();
            assert_refusal(&refused, &fail);
            assert_eq!(spent(&host), (0, 0));
            assert_eq!(blobs.write_calls.load(Ordering::Relaxed), 1);
            write_to(&mut host, &writer, chunk.clone()).await.unwrap();
            assert_eq!(spent(&host), (64, 64));
            wit::HostWriter::drop(&mut host, writer).await.unwrap();

            let blobs = Scripted::new();
            blobs.fail_write(fail.clone());
            let mut host = host_budget(64, 1 + FINISH_FUEL, blobs.clone(), None);
            let refused = wit::Host::put(&mut host, chunk.clone())
                .await
                .unwrap()
                .unwrap_err();
            assert_refusal(&refused, &fail);
            assert_eq!(spent(&host), (0, 0));
            wit::Host::put(&mut host, chunk.clone())
                .await
                .unwrap()
                .unwrap();
            assert_eq!(spent(&host), (64, 64 + BLOB_FINISH_BYTES));
        }

        // `put` can also refuse at finish, after the write was accepted.
        let blobs = Scripted::new();
        blobs.fail_finish(BlobHostError::TooLarge);
        let mut host = host_budget(64, 1 + FINISH_FUEL, blobs, None);
        let refused = wit::Host::put(&mut host, chunk.clone())
            .await
            .unwrap()
            .unwrap_err();
        assert!(matches!(refused, wit::BlobError::QuotaExceeded));
        assert_eq!(spent(&host), (0, 0));
        wit::Host::put(&mut host, chunk).await.unwrap().unwrap();
        assert_eq!(spent(&host), (64, 64 + BLOB_FINISH_BYTES));

        // One refused read of a frame must not exhaust a budget of one frame.
        let blobs = Scripted::new();
        blobs.reads.lock().unwrap().push(Err(BlobHostError::Erased));
        let fuel = BLOB_FRAME_BYTES / BLOB_BYTES_PER_FUEL;
        let mut host = host_budget(1, fuel, blobs.clone(), None);
        let blob = sized(9, BLOB_FRAME_BYTES);
        host.blob_state.admit(blob.clone());
        let refused = wit::Host::get(&mut host, to_wit(&blob), 0, 1)
            .await
            .unwrap()
            .unwrap_err();
        assert!(matches!(refused, wit::BlobError::Erased));
        assert_eq!(spent(&host), (0, 0));
        assert_eq!(blobs.read_calls.load(Ordering::Relaxed), 1);
        let writer = open_writer(&mut host).await;
        write_to(&mut host, &writer, vec![1]).await.unwrap();
        assert_eq!(spent(&host), (1, 1));
        wit::HostWriter::drop(&mut host, writer).await.unwrap();

        // Over the create quota: the store is not asked, and nothing is counted.
        let blobs = Scripted::new();
        let mut host = host_budget(64, 10, blobs.clone(), None);
        let writer = open_writer(&mut host).await;
        let refused = write_to(&mut host, &writer, vec![0; 65]).await.unwrap_err();
        assert!(matches!(refused, wit::BlobError::QuotaExceeded));
        assert_eq!(blobs.write_calls.load(Ordering::Relaxed), 0);
        assert_eq!(spent(&host), (0, 0));
        wit::HostWriter::drop(&mut host, writer).await.unwrap();
        let creates = blobs.create_calls.load(Ordering::Relaxed);
        let refused = wit::Host::put(&mut host, vec![0; 65])
            .await
            .unwrap()
            .unwrap_err();
        assert!(matches!(refused, wit::BlobError::QuotaExceeded));
        assert_eq!(blobs.create_calls.load(Ordering::Relaxed), creates);
        assert_eq!(blobs.write_calls.load(Ordering::Relaxed), 0);
        assert_eq!(spent(&host), (0, 0));

        let blobs = Scripted::new();
        let mut host = host_budget(1 << 20, 1, blobs.clone(), None);
        let writer = open_writer(&mut host).await;
        let over = wit::HostWriter::write(
            &mut host,
            wasmtime::component::Resource::new_borrow(writer.rep()),
            vec![0; 65],
        )
        .await
        .unwrap_err();
        assert_eq!(over.downcast_ref::<Trap>(), Some(&Trap::OutOfFuel));
        assert_eq!(blobs.write_calls.load(Ordering::Relaxed), 0);
        assert_eq!(spent(&host), (0, 0));
        wit::HostWriter::drop(&mut host, writer).await.unwrap();
    }

    async fn finish_to(
        host: &mut crate::host::TurnHost,
        writer: &Resource<GuestWriter>,
    ) -> Result<BlobRef, wit::BlobError> {
        wit::HostWriter::finish(
            host,
            wasmtime::component::Resource::new_borrow(writer.rep()),
        )
        .await
        .unwrap()
    }

    /// Issue #1479: the create quota and the I/O budget count the bytes the
    /// store kept, once the turn's secrets are scrubbed, not the guest's
    /// buffer. A call whose stored bytes would pass either is refused and
    /// stores nothing, and the refusal leaves both meters where they were.
    #[tokio::test]
    async fn the_turn_budget_counts_the_scrubbed_bytes_the_store_kept() {
        // Each byte written stores ten, as a one-byte secret becomes a
        // ten-byte placeholder.
        let grown = |tail: u64| {
            let blobs = Scripted::new();
            blobs.grow.store(10, Ordering::Relaxed);
            blobs.tail.store(tail, Ordering::Relaxed);
            blobs
        };
        let blobs = grown(0);
        let mut host = host_budget(100, crate::engine::DEFAULT_FUEL, blobs.clone(), None);
        let writer = open_writer(&mut host).await;
        for _ in 0..10 {
            write_to(&mut host, &writer, vec![1]).await.unwrap();
        }
        assert_eq!(spent(&host), (100, 100));
        let refused = write_to(&mut host, &writer, vec![1]).await.unwrap_err();
        assert!(matches!(refused, wit::BlobError::QuotaExceeded));
        assert_eq!(spent(&host), (100, 100));
        assert_eq!(finish_to(&mut host, &writer).await.unwrap().size, 100);
        wit::HostWriter::drop(&mut host, writer).await.unwrap();

        // The finish stores what the scrubber held back, and counts it; the
        // I/O budget also pays for the finish itself (#1482).
        let blobs = grown(5);
        let mut host = host_budget(100, crate::engine::DEFAULT_FUEL, blobs.clone(), None);
        let writer = open_writer(&mut host).await;
        write_to(&mut host, &writer, vec![1; 9]).await.unwrap();
        assert_eq!(spent(&host), (90, 90));
        assert_eq!(finish_to(&mut host, &writer).await.unwrap().size, 95);
        assert_eq!(spent(&host), (95, 95 + BLOB_FINISH_BYTES));
        wit::HostWriter::drop(&mut host, writer).await.unwrap();
        let writer = open_writer(&mut host).await;
        assert_eq!(finish_to(&mut host, &writer).await.unwrap().size, 5);
        assert_eq!(spent(&host), (100, 100 + 2 * BLOB_FINISH_BYTES));
        wit::HostWriter::drop(&mut host, writer).await.unwrap();
        let writer = open_writer(&mut host).await;
        let refused = finish_to(&mut host, &writer).await.unwrap_err();
        assert!(matches!(refused, wit::BlobError::QuotaExceeded));
        assert_eq!(spent(&host), (100, 100 + 2 * BLOB_FINISH_BYTES));
        wit::HostWriter::drop(&mut host, writer).await.unwrap();

        // `put` counts its write and its finish together.
        let blobs = grown(6);
        let mut host = host_budget(100, crate::engine::DEFAULT_FUEL, blobs.clone(), None);
        let blob = wit::Host::put(&mut host, vec![1; 4])
            .await
            .unwrap()
            .unwrap();
        assert_eq!(blob.size, 46);
        assert_eq!(spent(&host), (46, 46 + BLOB_FINISH_BYTES));
        // Of the 54 bytes left, 60 do not fit; 50 do, but not their tail.
        for bytes in [6, 5] {
            let refused = wit::Host::put(&mut host, vec![1; bytes])
                .await
                .unwrap()
                .unwrap_err();
            assert!(matches!(refused, wit::BlobError::QuotaExceeded));
            assert_eq!(spent(&host), (46, 46 + BLOB_FINISH_BYTES));
        }
        let blob = wit::Host::put(&mut host, vec![1; 4])
            .await
            .unwrap()
            .unwrap();
        assert_eq!(blob.size, 46);
        assert_eq!(spent(&host), (92, 92 + 2 * BLOB_FINISH_BYTES));

        // Past the I/O budget (fuel 1: 64 bytes), the turn runs out of fuel
        // and the chunk is not stored.
        let blobs = grown(0);
        let mut host = host_budget(1 << 20, 1, blobs.clone(), None);
        let writer = open_writer(&mut host).await;
        write_to(&mut host, &writer, vec![1; 6]).await.unwrap();
        assert_eq!(spent(&host), (60, 60));
        let over = wit::HostWriter::write(
            &mut host,
            wasmtime::component::Resource::new_borrow(writer.rep()),
            vec![1],
        )
        .await
        .unwrap_err();
        assert_eq!(over.downcast_ref::<Trap>(), Some(&Trap::OutOfFuel));
        assert_eq!(spent(&host), (60, 60));
        assert_eq!(blobs.parts.lock().unwrap()[&1].len(), 60);
        wit::HostWriter::drop(&mut host, writer).await.unwrap();
    }

    /// Issue #1481: a `finish` the store refuses keeps nothing, so it gives
    /// back what the writer's chunks counted against the create quota and
    /// the I/O budget, as a refused `put` spends nothing. The writer stays
    /// finished, and a writer that fits the budget from before it runs.
    #[tokio::test]
    async fn a_refused_finish_gives_back_its_writes() {
        // One 64-byte chunk and a finish fill both budgets.
        let chunk = vec![1u8; 64];
        for fail in [BlobHostError::TooLarge, BlobHostError::Erased] {
            let blobs = Scripted::new();
            let mut host = host_budget(64, 1 + FINISH_FUEL, blobs.clone(), None);
            let writer = open_writer(&mut host).await;
            write_to(&mut host, &writer, chunk.clone()).await.unwrap();
            assert_eq!(spent(&host), (64, 64));
            blobs.fail_finish(fail.clone());
            let refused = finish_to(&mut host, &writer).await.unwrap_err();
            assert_refusal(&refused, &fail);
            assert_eq!(spent(&host), (0, 0));
            assert!(host.blob_state.open.is_empty());
            assert!(blobs.parts.lock().unwrap().is_empty());
            for refused in [
                write_to(&mut host, &writer, vec![1]).await.unwrap_err(),
                finish_to(&mut host, &writer).await.unwrap_err(),
            ] {
                assert!(matches!(refused, wit::BlobError::Invalid(_)), "{refused:?}");
            }
            assert_eq!(spent(&host), (0, 0));
            wit::HostWriter::drop(&mut host, writer).await.unwrap();

            let writer = open_writer(&mut host).await;
            write_to(&mut host, &writer, chunk.clone()).await.unwrap();
            assert_eq!(finish_to(&mut host, &writer).await.unwrap().size, 64);
            assert_eq!(spent(&host), (64, 64 + BLOB_FINISH_BYTES));
            wit::HostWriter::drop(&mut host, writer).await.unwrap();
        }

        // What the scrubber held back passes the quota at the finish.
        let blobs = Scripted::new();
        blobs.tail.store(10, Ordering::Relaxed);
        let mut host = host_budget(64, 1 + FINISH_FUEL, blobs.clone(), None);
        let writer = open_writer(&mut host).await;
        write_to(&mut host, &writer, vec![1; 60]).await.unwrap();
        assert_eq!(spent(&host), (60, 60));
        let refused = finish_to(&mut host, &writer).await.unwrap_err();
        assert!(matches!(refused, wit::BlobError::QuotaExceeded));
        assert_eq!(spent(&host), (0, 0));
        wit::HostWriter::drop(&mut host, writer).await.unwrap();
        let writer = open_writer(&mut host).await;
        write_to(&mut host, &writer, vec![1; 54]).await.unwrap();
        assert_eq!(finish_to(&mut host, &writer).await.unwrap().size, 64);
        assert_eq!(spent(&host), (64, 64 + BLOB_FINISH_BYTES));
        wit::HostWriter::drop(&mut host, writer).await.unwrap();
    }

    /// Issue #1683: a scrubbed `write` whose bytes pass its room ends the
    /// writer, and the store deletes its part file with what the earlier
    /// writes stored. Those bytes stop counting against the create quota and
    /// the I/O budget at that write, and only once, whether the guest then
    /// drops the writer or finishes it, as for a refused `finish` (#1481). A
    /// writer that does not scrub keeps its part file and its charge.
    #[tokio::test]
    async fn a_scrubbed_write_that_ends_its_writer_gives_back_its_charge() {
        // Each byte written stores ten, as a one-byte secret becomes a
        // ten-byte placeholder.
        let store = |scrubs: bool| {
            let blobs = Scripted::new();
            blobs.grow.store(10, Ordering::Relaxed);
            blobs.scrubs.store(scrubs, Ordering::Relaxed);
            blobs
        };
        for finish in [false, true] {
            let blobs = store(true);
            let mut host = host_budget(1_000, crate::engine::DEFAULT_FUEL, blobs.clone(), None);
            // Another writer's 100 bytes keep their charge throughout.
            let kept = open_writer(&mut host).await;
            write_to(&mut host, &kept, vec![1; 10]).await.unwrap();
            let writer = open_writer(&mut host).await;
            write_to(&mut host, &writer, vec![1; 60]).await.unwrap();
            assert_eq!(spent(&host), (700, 700));
            // 400 bytes pass the 300 left, not the quota from before the
            // writer: `over` decides quota against fuel before the refund.
            let refused = write_to(&mut host, &writer, vec![1; 40]).await.unwrap_err();
            assert!(matches!(refused, wit::BlobError::QuotaExceeded));
            assert_eq!(spent(&host), (100, 100));
            let parts: Vec<u64> = blobs.parts.lock().unwrap().keys().copied().collect();
            assert_eq!(parts, [1], "only the kept writer's part is left");
            // The writer stores nothing more, and gives nothing more back.
            let refused = write_to(&mut host, &writer, vec![1]).await.unwrap_err();
            assert!(matches!(refused, wit::BlobError::QuotaExceeded));
            if finish {
                let refused = finish_to(&mut host, &writer).await.unwrap_err();
                assert!(matches!(refused, wit::BlobError::QuotaExceeded));
            }
            wit::HostWriter::drop(&mut host, writer).await.unwrap();
            assert_eq!(spent(&host), (100, 100));
            let writer = open_writer(&mut host).await;
            write_to(&mut host, &writer, vec![1; 60]).await.unwrap();
            assert_eq!(spent(&host), (700, 700));
        }

        // Past the I/O budget (fuel 1: 64 bytes) rather than the quota, the
        // turn still runs out of fuel.
        let mut host = host_budget(1 << 20, 1, store(true), None);
        let writer = open_writer(&mut host).await;
        write_to(&mut host, &writer, vec![1; 6]).await.unwrap();
        let over = wit::HostWriter::write(
            &mut host,
            wasmtime::component::Resource::new_borrow(writer.rep()),
            vec![1],
        )
        .await
        .unwrap_err();
        assert_eq!(over.downcast_ref::<Trap>(), Some(&Trap::OutOfFuel));

        // A writer that does not scrub keeps its part file past a refused
        // write, and what it stored keeps its charge, also once dropped.
        let blobs = store(false);
        let mut host = host_budget(1_000, crate::engine::DEFAULT_FUEL, blobs.clone(), None);
        let writer = open_writer(&mut host).await;
        write_to(&mut host, &writer, vec![1; 60]).await.unwrap();
        let refused = write_to(&mut host, &writer, vec![1; 50]).await.unwrap_err();
        assert!(matches!(refused, wit::BlobError::QuotaExceeded));
        assert_eq!(spent(&host), (600, 600));
        assert_eq!(blobs.parts.lock().unwrap()[&1].len(), 600);
        wit::HostWriter::drop(&mut host, writer).await.unwrap();
        assert_eq!(spent(&host), (600, 600));
    }

    /// Issue #1773: after a scrubbed write discards its writer, the store
    /// has no file to sync. Only live writers need a frame to finish.
    #[tokio::test]
    async fn a_discarded_writer_needs_no_io_to_finish() {
        let blobs = Scripted::new();
        let mut host = host_budget(100_000, 2_000, blobs.clone(), None);
        let kept = open_writer(&mut host).await;
        write_to(&mut host, &kept, vec![1; 80_000]).await.unwrap();
        let writer = open_writer(&mut host).await;
        write_to(&mut host, &writer, vec![2; 10_000]).await.unwrap();
        assert_eq!(spent(&host), (90_000, 90_000));

        // The chunk fits until scrubbing grows it to 50,000 bytes.
        blobs.scrubs.store(true, Ordering::Relaxed);
        blobs.grow.store(5, Ordering::Relaxed);
        let refused = write_to(&mut host, &writer, vec![3; 10_000])
            .await
            .unwrap_err();
        assert!(matches!(refused, wit::BlobError::QuotaExceeded));
        assert_eq!(spent(&host), (80_000, 80_000));

        // Only 48,000 bytes of I/O remain. Finish closes the writer without
        // spending a frame or refunding the discarded bytes a second time.
        let refused = finish_to(&mut host, &writer).await.unwrap_err();
        assert!(matches!(refused, wit::BlobError::QuotaExceeded));
        assert_eq!(spent(&host), (80_000, 80_000));
        assert!(blobs.ended.lock().unwrap().is_empty());
        let again = finish_to(&mut host, &writer).await.unwrap_err();
        assert!(matches!(again, wit::BlobError::Invalid(_)));
        wit::HostWriter::drop(&mut host, writer).await.unwrap();

        let empty = open_writer(&mut host).await;
        for live in [&kept, &empty] {
            let over = wit::HostWriter::finish(&mut host, Resource::new_borrow(live.rep()))
                .await
                .unwrap_err();
            assert_eq!(over.downcast_ref::<Trap>(), Some(&Trap::OutOfFuel));
        }
        assert_eq!(blobs.finish_calls.load(Ordering::Relaxed), 0);
        assert_eq!(host.blob_state.open.len(), 2);
        assert_eq!(spent(&host), (80_000, 80_000));
    }

    /// Issue #1482: the store writes a header and syncs a file for every
    /// blob it finishes, even an empty one or one it already has, so each
    /// finish costs [`BLOB_FINISH_BYTES`] of the I/O budget on top of the
    /// bytes it keeps, and not the create quota. A finish or `put` the
    /// budget cannot pay for runs out of fuel before the store is asked.
    #[tokio::test]
    async fn every_finished_blob_pays_for_its_sync() {
        const FIN: u64 = BLOB_FINISH_BYTES;
        let fuel = (2 * FIN + 10) / BLOB_BYTES_PER_FUEL + 1;
        let budget = fuel * BLOB_BYTES_PER_FUEL;

        let blobs = Scripted::new();
        let mut host = host_budget(1 << 20, fuel, blobs.clone(), None);
        for n in 1..=2 {
            let writer = open_writer(&mut host).await;
            assert_eq!(finish_to(&mut host, &writer).await.unwrap().size, 0);
            assert_eq!(spent(&host), (0, n * FIN));
            wit::HostWriter::drop(&mut host, writer).await.unwrap();
        }
        let writer = open_writer(&mut host).await;
        let over = wit::HostWriter::finish(
            &mut host,
            wasmtime::component::Resource::new_borrow(writer.rep()),
        )
        .await
        .unwrap_err();
        assert_eq!(over.downcast_ref::<Trap>(), Some(&Trap::OutOfFuel));
        assert_eq!(blobs.finish_calls.load(Ordering::Relaxed), 2);
        assert_eq!(spent(&host), (0, 2 * FIN));
        // Still open, so the turn's end discards it.
        assert_eq!(host.blob_state.open.len(), 1);

        // Empty `put`s: the second finds the blob stored and still pays.
        let blobs = Scripted::new();
        let mut host = host_budget(1 << 20, fuel, blobs.clone(), None);
        for n in 1..=2 {
            let blob = wit::Host::put(&mut host, Vec::new())
                .await
                .unwrap()
                .unwrap();
            assert_eq!(blob.size, 0);
            assert_eq!(spent(&host), (0, n * FIN));
        }
        let over = wit::Host::put(&mut host, Vec::new()).await.unwrap_err();
        assert_eq!(over.downcast_ref::<Trap>(), Some(&Trap::OutOfFuel));
        assert_eq!(blobs.create_calls.load(Ordering::Relaxed), 2);
        assert_eq!(spent(&host), (0, 2 * FIN));

        // Bytes are charged on top of the finish, by `put` and by a writer.
        let blobs = Scripted::new();
        let mut host = host_budget(1 << 20, fuel, blobs.clone(), None);
        let blob = wit::Host::put(&mut host, vec![1; 4])
            .await
            .unwrap()
            .unwrap();
        assert_eq!(blob.size, 4);
        assert_eq!(spent(&host), (4, 4 + FIN));
        let writer = open_writer(&mut host).await;
        write_to(&mut host, &writer, vec![1; 6]).await.unwrap();
        assert_eq!(finish_to(&mut host, &writer).await.unwrap().size, 6);
        assert_eq!(spent(&host), (10, 10 + 2 * FIN));
        wit::HostWriter::drop(&mut host, writer).await.unwrap();

        // The finish's I/O is kept out of the room the store gets: a tail
        // that would leave less than it is not stored, and the turn runs
        // out of fuel.
        let blobs = Scripted::new();
        let mut host = host_budget(1 << 20, fuel, blobs.clone(), None);
        let writer = open_writer(&mut host).await;
        write_to(&mut host, &writer, vec![1; (budget - FIN) as usize])
            .await
            .unwrap();
        blobs.tail.store(1, Ordering::Relaxed);
        let over = wit::HostWriter::finish(
            &mut host,
            wasmtime::component::Resource::new_borrow(writer.rep()),
        )
        .await
        .unwrap_err();
        assert_eq!(over.downcast_ref::<Trap>(), Some(&Trap::OutOfFuel));
        assert_eq!(blobs.finish_calls.load(Ordering::Relaxed), 1);
        assert_eq!(spent(&host), (budget - FIN, budget - FIN));
    }
}
