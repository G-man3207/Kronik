//! The export cursors, `<data>/export.json` (m28-otel §4.6, ADR 0084).
//! A manifest selects acknowledged positions and resume state. Every replacement
//! uses a fresh inode, file fsync, rename and directory fsync before publication.
//! Changes queued while one replacement runs share the next (ADR 0208).

use std::collections::BTreeMap;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use bytes::Bytes;
use kronik_core::env::{Env, OpenMode};
use kronik_core::ids::Lsn;
use kronik_core::sync::lock;
use serde::{Deserialize, Serialize};
use tokio::sync::oneshot::{self, error::TryRecvError};

/// Delivery identity; zero is the legacy generation, before any rewind.
pub type Generation = [u8; 16];

/// A durable rewind intent, retained until replay reaches the old head.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rewind {
    pub generation: Generation,
    pub to: Lsn,
    pub through: Lsn,
}

/// Versioned delivery control, independent of the sink's opaque resume state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "ControlWire")]
pub struct Control {
    pub version: u8,
    /// Generation whose state and LSN have actually been checkpointed.
    pub generation: Generation,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rewind: Option<Rewind>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ControlWire {
    version: u8,
    generation: Generation,
    #[serde(default)]
    rewind: Option<Rewind>,
}

impl Control {
    pub const VERSION: u8 = 1;

    pub fn new(generation: Generation) -> Self {
        Self {
            version: Self::VERSION,
            generation,
            rewind: None,
        }
    }

    fn validate(self) -> Result<(), &'static str> {
        if self.version != Self::VERSION {
            return Err("unsupported export control version");
        }
        if let Some(rewind) = self.rewind
            && (rewind.generation == [0; 16] || rewind.to > rewind.through)
        {
            return Err("invalid export rewind generation or range");
        }
        Ok(())
    }
}

impl TryFrom<ControlWire> for Control {
    type Error = &'static str;

    fn try_from(wire: ControlWire) -> Result<Self, Self::Error> {
        let control = Self {
            version: wire.version,
            generation: wire.generation,
            rewind: wire.rewind,
        };
        control.validate()?;
        Ok(control)
    }
}

/// One stream's position. Real legacy `{lsn,state}` entries remain readable.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Entry {
    /// The last LSN delivered; the stream resumes after it.
    pub lsn: Lsn,
    /// The stream's own resume state (`null` for none).
    #[serde(default)]
    pub state: serde_json::Value,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub control: Option<Control>,
}

impl Entry {
    pub fn generation(&self) -> Generation {
        self.control.map_or([0; 16], |control| control.generation)
    }

    pub fn pending_rewind(&self) -> Option<Rewind> {
        self.control.and_then(|control| control.rewind)
    }

    fn validate(&self) -> Result<(), &'static str> {
        if let Some(control) = self.control {
            control.validate()?;
            if let Some(rewind) = control.rewind
                && rewind.to > self.lsn
            {
                return Err("export rewind cut exceeds acknowledged position");
            }
        }
        Ok(())
    }

    /// This entry with a rewind intent to `to` merged into its pending one,
    /// without changing the applied generation or resume state.
    fn rewound(&self, generation: Generation, to: Lsn) -> Result<(Entry, Rewind), &'static str> {
        if generation == [0; 16] || generation == self.generation() {
            return Err("rewind requires a new nonzero generation");
        }
        if to > self.lsn {
            return Err("rewind cut exceeds durable cursor");
        }
        let old = self.pending_rewind();
        let rewind = Rewind {
            generation,
            to: old.map_or(to, |old| old.to.min(to)),
            through: old.map_or(self.lsn, |old| old.through.max(self.lsn)),
        };
        let mut control = Control::new(self.generation());
        control.rewind = Some(rewind);
        let entry = Entry {
            control: Some(control),
            ..self.clone()
        };
        Ok((entry, rewind))
    }

    /// `next` as the follower checkpoint after this entry, with its pending
    /// rewind intent merged in ([`Cursors::advance`]).
    fn advanced(&self, mut next: Entry) -> Result<Entry, &'static str> {
        next.validate()?;
        let generation = next.generation();
        let mut pending = self.pending_rewind();
        if generation != self.generation() {
            if !pending
                .is_some_and(|rewind| rewind.generation == generation && rewind.to == next.lsn)
            {
                return Err("stale export generation or checkpoint outside rewind cut");
            }
        } else if next.lsn < self.lsn {
            return Err("stale export checkpoint");
        }
        if let Some(rewind) = &mut pending {
            if generation != rewind.generation {
                rewind.through = rewind.through.max(next.lsn);
            } else if next.lsn >= rewind.through {
                pending = None;
            }
        }
        if next.control.is_some() || self.control.is_some() {
            let mut control = Control::new(generation);
            control.rewind = pending;
            next.control = Some(control);
        }
        Ok(next)
    }
}

#[derive(Clone, Copy, Serialize)]
struct EntryRef<'a> {
    lsn: Lsn,
    state: &'a serde_json::Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    control: Option<Control>,
}

impl<'a> From<&'a Entry> for EntryRef<'a> {
    fn from(entry: &'a Entry) -> Self {
        Self {
            lsn: entry.lsn,
            state: &entry.state,
            control: entry.control,
        }
    }
}

type Reply<T> = oneshot::Sender<io::Result<T>>;

/// A change waiting for the manifest replacement that makes it durable.
enum Change {
    Save(String, Entry, Reply<()>),
    Advance(String, Entry, Reply<Entry>),
    Rewind(String, Generation, Lsn, Reply<Rewind>),
    Stabilize(Reply<()>),
}

impl Change {
    /// Its caller stopped waiting before a round took it: it is not applied.
    fn withdrawn(&self) -> bool {
        match self {
            Change::Save(_, _, reply) | Change::Stabilize(reply) => reply.is_closed(),
            Change::Advance(_, _, reply) => reply.is_closed(),
            Change::Rewind(_, _, _, reply) => reply.is_closed(),
        }
    }
}

/// The answer to a staged change, sent once its round's replacement ends.
enum Ack {
    Done(Reply<()>),
    Entry(Reply<Entry>, Entry),
    Rewind(Reply<Rewind>, Rewind),
}

impl Ack {
    fn send(self, result: &io::Result<()>) {
        let result = result
            .as_ref()
            .copied()
            .map_err(|error| io::Error::new(error.kind(), error.to_string()));
        match self {
            Ack::Done(reply) => {
                let _ = reply.send(result);
            }
            Ack::Entry(reply, entry) => {
                let _ = reply.send(result.map(|()| entry));
            }
            Ack::Rewind(reply, rewind) => {
                let _ = reply.send(result.map(|()| rewind));
            }
        }
    }
}

/// The cursor file, shared by every stream of one data directory.
pub struct Cursors {
    env: Env,
    path: PathBuf,
    entries: Mutex<BTreeMap<String, Entry>>,
    /// Changes not yet taken by a round, in arrival order.
    queue: Mutex<Vec<Change>>,
    /// Held by the writer whose round replaces the manifest.
    write: tokio::sync::Mutex<()>,
    active: bool,
}

impl Cursors {
    pub const FILE: &'static str = "export.json";

    /// Reads `<data>/export.json`; a missing file is no cursors. An
    /// unreadable one is an error rather than a silent restart from 0.
    pub async fn load(env: Env, data_dir: &Path) -> io::Result<Cursors> {
        let path = data_dir.join(Self::FILE);
        let entries: BTreeMap<String, Entry> = if env.fs.exists(path.clone()).await? {
            let f = env.fs.open(path.clone(), OpenMode::Read).await?;
            let len = f.len().await?;
            if len > u64::from(kronik_log::MAX_RECORD) {
                return Err(io::Error::new(
                    io::ErrorKind::FileTooLarge,
                    "export cursor manifest exceeds the log record byte budget",
                ));
            }
            let bytes = f
                .read_at(0, usize::try_from(len).unwrap_or(usize::MAX))
                .await?;
            serde_json::from_slice(&bytes).map_err(|e| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("{}: {e}", path.display()),
                )
            })?
        } else {
            BTreeMap::new()
        };
        for entry in entries.values() {
            entry
                .validate()
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        }
        Ok(Cursors {
            env,
            path,
            entries: Mutex::new(entries),
            queue: Mutex::new(Vec::new()),
            write: tokio::sync::Mutex::new(()),
            active: true,
        })
    }

    /// Empty, read-only cursors when disabled exporters cannot read their file.
    /// The unknown file is never replaced, even by an accidental writer.
    pub fn inactive(env: Env, data_dir: &Path) -> Self {
        Self {
            env,
            path: data_dir.join(Self::FILE),
            entries: Mutex::new(BTreeMap::new()),
            queue: Mutex::new(Vec::new()),
            write: tokio::sync::Mutex::new(()),
            active: false,
        }
    }

    pub fn is_active(&self) -> bool {
        self.active
    }

    /// The stream's saved position, if it has one.
    pub fn get(&self, stream: &str) -> Option<Entry> {
        self.lock().get(stream).cloned()
    }

    /// Exact durable replacement for startup, configuration and restore.
    /// Followers use `advance` so concurrent rewind intents cannot be lost.
    pub async fn save(&self, stream: &str, entry: Entry) -> io::Result<()> {
        self.submit(|reply| Change::Save(stream.to_owned(), entry, reply))
            .await
    }

    /// Durably reselects cached entries on a fresh inode before metadata files
    /// are reopened or reused after an indeterminate manifest replacement.
    pub async fn stabilize(&self) -> io::Result<()> {
        self.submit(Change::Stabilize).await
    }

    /// Persists intent without changing the applied generation or resume state.
    pub async fn request_rewind(
        &self,
        stream: &str,
        generation: Generation,
        to: Lsn,
    ) -> io::Result<Rewind> {
        self.submit(|reply| Change::Rewind(stream.to_owned(), generation, to, reply))
            .await
    }

    /// Saves a follower checkpoint, merging the latest durable rewind intent.
    /// A new generation may first be saved only at its pending cut. Old acks
    /// can extend the replay head, but cannot satisfy or erase the intent.
    pub async fn advance(&self, stream: &str, entry: Entry) -> io::Result<Entry> {
        self.submit(|reply| Change::Advance(stream.to_owned(), entry, reply))
            .await
    }

    /// Queues a change and returns once a durable replacement holds it: the
    /// round of a writer that took it first, or else a round of its own with
    /// every change queued since the last one.
    async fn submit<T>(&self, change: impl FnOnce(Reply<T>) -> Change) -> io::Result<T> {
        self.writable()?;
        let (reply, mut answer) = oneshot::channel();
        lock(&self.queue).push(change(reply));
        let _writer = self.write.lock().await;
        let mut answered = answer.try_recv();
        if matches!(answered, Err(TryRecvError::Empty)) {
            let round = std::mem::take(&mut *lock(&self.queue));
            self.flush(round).await;
            answered = answer.try_recv();
        }
        answered.unwrap_or_else(|_| {
            Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "the export cursor replacement was interrupted",
            ))
        })
    }

    /// Applies `round` in order over the published entries and replaces the
    /// manifest once for all of it. A change that fails validation is
    /// answered alone; a failed replacement fails the round and publishes
    /// nothing.
    async fn flush(&self, round: Vec<Change>) {
        let mut staged = BTreeMap::new();
        let mut acks = Vec::with_capacity(round.len());
        let mut stabilize = false;
        let bytes = {
            let entries = self.lock();
            let empty = Entry::default();
            for change in round {
                if change.withdrawn() {
                    continue;
                }
                match change {
                    Change::Stabilize(reply) => {
                        stabilize = true;
                        acks.push(Ack::Done(reply));
                    }
                    Change::Save(stream, entry, reply) => match entry.validate() {
                        Ok(()) => {
                            staged.insert(stream, entry);
                            acks.push(Ack::Done(reply));
                        }
                        Err(error) => {
                            let _ = reply.send(Err(invalid_input(error)));
                        }
                    },
                    Change::Advance(stream, entry, reply) => {
                        let current = staged.get(&stream).or_else(|| entries.get(&stream));
                        match current.unwrap_or(&empty).advanced(entry) {
                            Ok(entry) => {
                                staged.insert(stream, entry.clone());
                                acks.push(Ack::Entry(reply, entry));
                            }
                            Err(error) => {
                                let _ = reply.send(Err(invalid_input(error)));
                            }
                        }
                    }
                    Change::Rewind(stream, generation, to, reply) => {
                        let current = staged.get(&stream).or_else(|| entries.get(&stream));
                        match current.unwrap_or(&empty).rewound(generation, to) {
                            Ok((entry, rewind)) => {
                                staged.insert(stream, entry);
                                acks.push(Ack::Rewind(reply, rewind));
                            }
                            Err(error) => {
                                let _ = reply.send(Err(invalid_input(error)));
                            }
                        }
                    }
                }
            }
            (stabilize || !staged.is_empty()).then(|| Self::serialize(&entries, &staged))
        };
        let result = match bytes {
            None => Ok(()),
            Some(Ok(bytes)) => self.replace(bytes).await,
            Some(Err(error)) => Err(error),
        };
        if result.is_ok() {
            self.lock().extend(staged);
        }
        for ack in acks {
            ack.send(&result);
        }
    }

    fn writable(&self) -> io::Result<()> {
        if self.active {
            Ok(())
        } else {
            Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "export cursors are inactive and read-only",
            ))
        }
    }

    /// The published entries with the `staged` ones in their place.
    fn serialize(
        entries: &BTreeMap<String, Entry>,
        staged: &BTreeMap<String, Entry>,
    ) -> io::Result<Vec<u8>> {
        let mut manifest: BTreeMap<&str, EntryRef<'_>> = entries
            .iter()
            .map(|(name, entry)| (name.as_str(), EntryRef::from(entry)))
            .collect();
        manifest.extend(
            staged
                .iter()
                .map(|(name, entry)| (name.as_str(), EntryRef::from(entry))),
        );
        let mut bytes = crate::trace_state::LimitedVec::new(kronik_log::MAX_RECORD as usize);
        manifest
            .serialize(&mut serde_json::Serializer::new(&mut bytes))
            .map_err(io::Error::from)?;
        Ok(bytes.into_vec())
    }

    async fn replace(&self, bytes: Vec<u8>) -> io::Result<()> {
        let tmp = self.path.with_extension("json.tmp");
        // Unlink first: an indeterminate rename must never leave us modifying
        // an inode that may still be the manifest selected after a crash.
        match self.env.fs.remove_file(tmp.clone()).await {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
        let f = self
            .env
            .fs
            .open(tmp.clone(), OpenMode::ReadWriteCreate)
            .await?;
        f.set_len(0).await?;
        f.write_at(0, Bytes::from(bytes)).await?;
        f.sync_data().await?;
        self.env.fs.rename(tmp, self.path.clone()).await?;
        if let Some(dir) = self.path.parent() {
            self.env.fs.sync_dir(dir.to_owned()).await?;
        }
        Ok(())
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, BTreeMap<String, Entry>> {
        lock(&self.entries)
    }
}

fn invalid_input(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}
