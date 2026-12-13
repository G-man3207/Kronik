//! The existing cache's physical-write interval, never caller authority.
use super::*;
use kronik_privacy::{PrivacyError, SecretStoreData};

pub(super) struct FileMutation {
    pub ticket: u64,
    pub physical: u64,
    pub running: bool,
    pub sql_committed: bool,
    pub current_unknown: bool,
    pub corpus_unknown: bool,
}

pub(super) struct ReadStamp {
    publisher: std::sync::Weak<SecretCache>,
    file_ticket: Option<u64>,
}
pub(super) struct StampedFetched {
    pub value: Zeroizing<Vec<u8>>,
    pub source_version: String,
    pub canonical_ref: String,
    pub stamp: ReadStamp,
}

impl SecretCache {
    pub(super) fn is_current_view(&self, state: &CacheState) -> bool {
        std::ptr::eq(state.bound_cache.as_ptr(), self)
    }
    pub(super) fn read_stamp(&self, scope: &Scope) -> Result<ReadStamp, BackendError> {
        let state = lock(&self.state);
        if !self.is_current_view(&state) {
            return Err(BackendError::Unavailable);
        }
        let pending = (scope.backend == "file")
            .then(|| {
                state
                    .names
                    .get(&scope.canonical)
                    .and_then(|slot| slot.file_mutation.as_ref())
            })
            .flatten();
        if pending.is_some_and(|pending| pending.running || !pending.sql_committed) {
            return Err(BackendError::Unavailable);
        }
        Ok(ReadStamp {
            publisher: state.bound_cache.clone(),
            file_ticket: pending.map(|pending| pending.ticket),
        })
    }
    pub(super) fn read_matches(
        &self,
        state: &CacheState,
        backend: &str,
        physical: &str,
        stamp: &ReadStamp,
    ) -> bool {
        if !self.is_current_view(state) || !stamp.publisher.ptr_eq(&state.bound_cache) {
            return false;
        }
        if backend != "file" {
            return true;
        }
        let pending = state
            .names
            .get(physical)
            .and_then(|slot| slot.file_mutation.as_ref());
        pending.is_none_or(|pending| !pending.running && pending.sql_committed)
            && pending.map(|pending| pending.ticket) == stamp.file_ticket
    }
}

/// Construct before exposing a mutable Store; each runtime reuses these SAME facts.
pub struct SecretCacheData {
    pub(super) state: Arc<Mutex<CacheState>>,
    pub(super) changed: Arc<tokio::sync::Notify>,
}
impl SecretCacheData {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            state: Arc::new(Mutex::new(CacheState::default())),
            changed: Arc::new(tokio::sync::Notify::new()),
        })
    }
}
impl SecretStoreData for SecretCacheData {
    fn begin(&self, name: &str, physical: u64) -> Result<u64, PrivacyError> {
        let mut state = self
            .state
            .lock()
            .map_err(|_| PrivacyError::SecretStoreUnknown)?;
        if state
            .names
            .get(name)
            .and_then(|slot| slot.file_mutation.as_ref())
            .is_some_and(|pending| pending.running)
        {
            return Err(PrivacyError::SecretStoreBusy);
        }
        let ticket = state
            .revision
            .checked_add(1)
            .ok_or(PrivacyError::SecretStoreUnknown)?;
        let mutation = FileMutation {
            ticket,
            physical,
            running: true,
            sql_committed: false,
            current_unknown: true,
            corpus_unknown: true,
        };
        match state.names.get_mut(name) {
            Some(slot) => slot.file_mutation = Some(mutation),
            None => {
                state.names.insert(
                    name.to_owned(),
                    SecretName {
                        file_mutation: Some(mutation),
                        ..Default::default()
                    },
                );
            }
        }
        for slot in state.names.values() {
            if let Some(current) = &slot.current
                && current
                    .binding
                    .as_ref()
                    .is_some_and(|(scope, _)| scope.backend == "file" && scope.canonical == name)
            {
                current.live.store(false, Ordering::Release);
            }
        }
        let CacheState {
            registry, values, ..
        } = &mut *state;
        for (key, held) in values {
            if registry
                .get(key)
                .is_some_and(|row| row.backend == "file" && row.canonical_ref == name)
            {
                held.operational = false;
            }
        }
        state.revision = ticket;
        let retired = (
            SecretCache::retire_certificate(&mut state),
            state.native_catalogue_capture.take(),
        );
        drop(state);
        drop(retired);
        self.changed.notify_waiters();
        Ok(ticket)
    }
    fn sql_committed(&self, name: &str, physical: u64, ticket: u64) -> Result<(), PrivacyError> {
        let mut state = self
            .state
            .lock()
            .map_err(|_| PrivacyError::SecretStoreUnknown)?;
        let pending = state
            .names
            .get_mut(name)
            .and_then(|slot| slot.file_mutation.as_mut())
            .filter(|pending| {
                pending.ticket == ticket && pending.physical == physical && pending.running
            })
            .ok_or(PrivacyError::SecretStoreUnknown)?;
        pending.running = false;
        pending.sql_committed = true;
        drop(state);
        self.changed.notify_waiters();
        Ok(())
    }
    fn sql_aborted(&self, name: &str, physical: u64, ticket: u64) {
        let mut state = lock(&self.state);
        let drop_pending = state
            .names
            .get(name)
            .and_then(|slot| slot.file_mutation.as_ref())
            .is_some_and(|pending| {
                pending.ticket == ticket && pending.physical == physical && !pending.sql_committed
            });
        if drop_pending && let Some(slot) = state.names.get_mut(name) {
            // Nothing was committed, so a later certification reads the store
            // as it stands. Leaving current_unknown set cannot be cleared.
            slot.file_mutation = None;
        }
        drop(state);
        self.changed.notify_waiters();
    }
}

impl SecretCache {
    pub(super) fn bind_physical(
        &self,
        physical: &Arc<crate::native_execution::Lifecycle>,
        runtime: &Arc<SecretRuntime>,
    ) -> Result<(), PrivacyError> {
        match (runtime.file.data_ownership(), physical.data_ownership()) {
            (Ok(file), Some(owner))
                if Arc::ptr_eq(file.directory_resource(), owner.directory_resource()) => {}
            // Runtime construction already excluded read-only and fixture custody via its actual DATA adapter.
            (Err(PrivacyError::SecretStoreUnowned), None) => {}
            (Err(error), _) => return Err(error),
            _ => return Err(PrivacyError::SecretStoreUnowned),
        }
        let (previous, previous_runtime, native) = {
            let state = lock(&self.state);
            (
                state.physical.clone(),
                state.bound_runtime.clone(),
                state.native_owner.clone(),
            )
        };
        let native_live = native
            .as_ref()
            .map_or(previous_runtime.strong_count() != 0, |native| {
                native
                    .upgrade()
                    .is_some_and(|native| native.source_is_live_under_publication())
            });
        let live = previous
            .as_ref()
            .and_then(std::sync::Weak::upgrade)
            .is_some_and(|previous| previous.data_is_alive_under_publication() && native_live);
        let next = Arc::downgrade(physical);
        let mut state = lock(&self.state);
        let unchanged = match (&state.physical, &previous) {
            (Some(current), Some(previous)) => current.ptr_eq(previous),
            (None, None) => true,
            _ => false,
        };
        if !unchanged
            || !state.bound_runtime.ptr_eq(&previous_runtime)
            || live
            || state.names.values().any(|slot| {
                slot.file_mutation
                    .as_ref()
                    .is_some_and(|pending| pending.running)
            })
        {
            return Err(PrivacyError::SecretStoreBusy);
        }
        for slot in state.names.values() {
            if let Some(current) = &slot.current {
                current.live.store(false, Ordering::Release);
            }
        }
        for held in state.values.values_mut() {
            held.operational = false;
        }
        let retired = (
            SecretCache::retire_certificate(&mut state),
            state.native_catalogue_capture.take(),
        );
        state.physical = Some(next);
        state.bound_runtime = Arc::downgrade(runtime);
        state.bound_cache = Arc::downgrade(&runtime.cache);
        state.native_owner = None;
        drop(state);
        drop(retired);
        self.revision_changed.notify_waiters();
        Ok(())
    }
    pub(super) fn file_current_pending(state: &CacheState, row: &pb::SecretVersion) -> bool {
        row.backend == "file"
            && state
                .names
                .get(&row.canonical_ref)
                .and_then(|slot| slot.file_mutation.as_ref())
                .is_some_and(|pending| pending.running || pending.current_unknown)
    }
}

impl SecretRuntime {
    pub(super) fn owns_data_state(&self, state: &CacheState) -> bool {
        std::ptr::eq(state.bound_runtime.as_ptr(), self)
    }
    pub(crate) async fn bind_native_current_execution(
        self: &Arc<Self>,
        native: &Arc<crate::native_execution::NativeExecution>,
        store: &kronik_store::Store,
        reader: &kronik_log::LogReader,
        initial_epoch: u64,
    ) -> Result<(), PrivacyError> {
        {
            let mut state = lock(&self.cache.state);
            if !self.owns_data_state(&state) {
                return Err(PrivacyError::SecretStoreUnowned);
            }
            state.native_owner = Some(Arc::downgrade(native));
        }
        self.verify_native_current_source(reader)
            .await
            .map_err(|_| PrivacyError::SecretStoreUnknown)?;
        let mut state = lock(&self.cache.state);
        if !self.owns_data_state(&state)
            || state
                .native_owner
                .as_ref()
                .is_none_or(|owner| !owner.ptr_eq(&Arc::downgrade(native)))
        {
            return Err(PrivacyError::SecretStoreUnowned);
        }
        state.native_current.bind_epoch(initial_epoch);
        if !state
            .native_current
            .complete_replay(&self.cache, store.applied.get(), initial_epoch)
        {
            return Err(PrivacyError::SecretStoreUnknown);
        }
        Ok(())
    }
}

impl SecretCache {
    pub(super) fn capture_file_changes(&self) -> Result<Vec<(String, u64)>, ApiError> {
        // Unsettled mutations do not fail the capture: the strict
        // applied-LSN CAS at publish is the concurrency authority, and
        // finish_file_corpus reconciles only settled captured tickets (a
        // superseding write owns its own reconciliation). Failing here would
        // starve rebuilds under concurrent same-name writes.
        let state = lock(&self.state);
        Ok(state
            .names
            .iter()
            .filter_map(|(name, slot)| {
                slot.file_mutation
                    .as_ref()
                    .filter(|pending| pending.current_unknown || pending.corpus_unknown)
                    .map(|pending| (name.clone(), pending.ticket))
            })
            .collect())
    }
    pub(super) fn finish_file_corpus(state: &mut CacheState, captured: &[(String, u64)]) -> bool {
        // Reconcile exactly the mutations captured at build start. A later
        // write superseding a captured ticket owns its own reconciliation —
        // it must not fail this publish (the staging swap builds under
        // concurrent same-name writes; the strict applied-LSN CAS is the
        // concurrency authority).
        for (name, ticket) in captured {
            let Some(slot) = state.names.get_mut(name) else {
                return false;
            };
            let Some(pending) = slot.file_mutation.as_mut() else {
                return false;
            };
            if pending.ticket == *ticket {
                if pending.running || !pending.sql_committed || pending.current_unknown {
                    return false;
                }
                pending.corpus_unknown = false;
            }
        }
        true
    }
}

impl SecretRuntime {
    /// Only the actual admitted owned mutation calls this after its ACTIVE acknowledgement.
    pub(super) async fn finish_owned_file_change(
        &self,
        row: &pb::SecretVersion,
    ) -> Result<ReadStamp, ApiError> {
        let physical = row
            .source_version
            .parse::<u64>()
            .map_err(|_| unavailable())?;
        let ticket = {
            let state = lock(&self.cache.state);
            state
                .names
                .get(&row.canonical_ref)
                .and_then(|slot| slot.file_mutation.as_ref())
                .filter(|pending| {
                    pending.physical == physical && !pending.running && pending.sql_committed
                })
                .map(|pending| pending.ticket)
                .ok_or_else(unavailable)?
        };
        self.finish_current_file_change(row, ticket).await
    }
    /// After `secret restore` (ADR 0177): settles the name's write against
    /// `newest`, the log's newest active built-in row, as `secret set` and
    /// `secret delete` settle theirs. When the store's current version is
    /// another one, as when an older version comes back while a newer one is
    /// still missing, this fails and the rebuild settles the write with that
    /// version's row.
    pub(super) async fn finish_restored_file_change(
        &self,
        newest: &pb::SecretVersion,
    ) -> Result<(), ApiError> {
        let ticket = lock(&self.cache.state)
            .names
            .get(&newest.canonical_ref)
            .and_then(|slot| slot.file_mutation.as_ref())
            .filter(|pending| !pending.running && pending.sql_committed)
            .map(|pending| pending.ticket)
            .ok_or_else(unavailable)?;
        self.finish_current_file_change(newest, ticket)
            .await
            .map(drop)
    }
    async fn finish_current_file_change(
        &self,
        row: &pb::SecretVersion,
        ticket: u64,
    ) -> Result<ReadStamp, ApiError> {
        if !active(row)
            || row.backend != "file"
            || row.binding != "file"
            || row.r#ref != row.canonical_ref
        {
            return Err(unavailable());
        }
        let physical = row
            .source_version
            .parse::<u64>()
            .map_err(|_| unavailable())?;
        if physical.to_string() != row.source_version {
            return Err(unavailable());
        }
        {
            let state = lock(&self.cache.state);
            if !self.owns_data_state(&state)
                || !state
                    .names
                    .get(&row.canonical_ref)
                    .and_then(|slot| slot.file_mutation.as_ref())
                    .is_some_and(|pending| {
                        pending.ticket == ticket && !pending.running && pending.sql_committed
                    })
            {
                return Err(unavailable());
            }
        }
        let file = self.file.clone();
        let expected = row.clone();
        let matches = self
            .env
            .blocking("reconcile-owned-current-secret", move || {
                match file.data_ownership() {
                    Ok(_) => file.sync_parent_directory().map_err(|_| unavailable())?,
                    Err(PrivacyError::SecretStoreUnowned) => {}
                    Err(_) => return Err(unavailable()),
                }
                let current = file
                    .current(&expected.canonical_ref)
                    .map_err(|_| unavailable())?
                    .map(|current| (current.meta, Zeroizing::new(current.value)));
                let floor = file
                    .stored_deletion_floor(&expected.canonical_ref)
                    .map_err(|_| unavailable())?;
                if expected.deleted {
                    return Ok::<_, ApiError>(
                        floor.is_some_and(|floor| floor.through_version >= physical)
                            && current.is_none_or(|(meta, _)| meta.version > physical),
                    );
                }
                let Some((meta, value)) = current else {
                    return Ok(false);
                };
                Ok(meta.version == physical
                    && floor.is_none_or(|floor| physical > floor.through_version)
                    && file
                        .version_hash(&expected.name, expected.version, &value)
                        .map_err(|_| unavailable())?
                        == expected.version_hash)
            })
            .await
            .ok_or_else(unavailable)??;
        if !matches {
            return Err(unavailable());
        }
        let mut state = lock(&self.cache.state);
        if !self.owns_data_state(&state) {
            return Err(unavailable());
        }
        let pending = state
            .names
            .get_mut(&row.canonical_ref)
            .and_then(|slot| slot.file_mutation.as_mut())
            .filter(|pending| pending.ticket == ticket && !pending.running && pending.sql_committed)
            .ok_or_else(unavailable)?;
        pending.current_unknown = false;
        let stamp = ReadStamp {
            publisher: state.bound_cache.clone(),
            file_ticket: Some(ticket),
        };
        drop(state);
        self.cache.revision_changed.notify_waiters();
        Ok(stamp)
    }
    /// Standalone native WAL plus the SAME actual current store; never a member COPY qualifier.
    pub(super) async fn reconcile_native_file_changes(
        &self,
        captured: &[(String, u64)],
        required: &BTreeMap<(String, u64), pb::SecretVersion>,
    ) -> Result<(), ApiError> {
        // A committed delete still RESERVED leaves the previous version
        // active in the ledger, which the store no longer reads, whatever
        // write of the name came after it. The secret cycle publishes it
        // (#1469, #1671); until then, or until an active deletion covers it,
        // no certificate. One that the store's floor does not cover never
        // landed, and is not in the way.
        let through = |row: &pb::SecretVersion| row.source_version.parse::<u64>().ok();
        for reserved in required.values().filter(|row| {
            row.phase == Phase::Reserved as i32 && row.deleted && row.backend == "file"
        }) {
            let Some(reserved_through) = through(reserved) else {
                continue;
            };
            if required.values().any(|row| {
                active(row)
                    && row.deleted
                    && row.backend == "file"
                    && row.canonical_ref == reserved.canonical_ref
                    && through(row).is_some_and(|published| published >= reserved_through)
            }) {
                continue;
            }
            let file = self.file.clone();
            let name = reserved.canonical_ref.clone();
            let floor = self
                .env
                .blocking("native-reserved-deletion-floor", move || {
                    file.stored_deletion_floor(&name).map_err(|_| unavailable())
                })
                .await
                .ok_or_else(unavailable)??;
            if floor.is_some_and(|floor| floor.through_version >= reserved_through) {
                return Err(unavailable());
            }
        }
        for (name, ticket) in captured {
            let pending = {
                let state = lock(&self.cache.state);
                state
                    .names
                    .get(name)
                    .and_then(|slot| slot.file_mutation.as_ref())
                    .filter(|pending| pending.ticket == *ticket)
                    .map(|pending| {
                        (
                            pending.physical,
                            pending.running,
                            pending.sql_committed,
                            pending.current_unknown,
                        )
                    })
            };
            let Some((physical, running, sql_committed, current_unknown)) = pending else {
                continue;
            };
            if !current_unknown {
                continue;
            }
            if running || !sql_committed {
                return Err(unavailable());
            }
            let file = self.file.clone();
            let physical_name = name.clone();
            let (current, floor, present) = self
                .env
                .blocking("native-file-current-source", move || {
                    let current = file
                        .current_meta(&physical_name)
                        .map_err(|_| unavailable())?;
                    let floor = file
                        .stored_deletion_floor(&physical_name)
                        .map_err(|_| unavailable())?;
                    let present = file
                        .has_version(&physical_name, physical)
                        .map_err(|_| unavailable())?;
                    Ok::<_, ApiError>((current, floor, present))
                })
                .await
                .ok_or_else(unavailable)??;
            if let Some(current) = current.as_ref()
                && let Some(row) = required.values().find(|row| {
                    active(row)
                        && !row.deleted
                        && row.backend == "file"
                        && row.canonical_ref == *name
                        && row.source_version.parse::<u64>().ok() == Some(current.version)
                })
            {
                self.finish_current_file_change(row, *ticket).await?;
                continue;
            }
            // Committed, but the command never published an active row (the
            // directory sync failed). Settle from the store; do not sync.
            if !committed_write_landed(physical, current.as_ref(), floor.as_ref(), present) {
                return Err(unavailable());
            }
            let mut state = lock(&self.cache.state);
            let pending = state
                .names
                .get_mut(name)
                .and_then(|slot| slot.file_mutation.as_mut())
                .filter(|pending| {
                    pending.ticket == *ticket && !pending.running && pending.sql_committed
                })
                .ok_or_else(unavailable)?;
            pending.current_unknown = false;
        }
        Ok(())
    }
}

/// A committed built-in write is visible: it is the current row, a newer row
/// is current and this version is stored, or a deletion floor covers it.
fn committed_write_landed(
    physical: u64,
    current: Option<&kronik_privacy::SecretMeta>,
    floor: Option<&kronik_privacy::SecretDeletionFloor>,
    present: bool,
) -> bool {
    if floor.is_some_and(|floor| floor.through_version >= physical) {
        return current.is_none_or(|meta| meta.version > physical);
    }
    match current {
        Some(meta) if meta.version == physical => true,
        Some(meta) if meta.version > physical && present => true,
        _ => false,
    }
}
