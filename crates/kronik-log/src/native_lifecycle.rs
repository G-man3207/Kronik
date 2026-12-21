//! Native writer liveness is published synchronously in the physical admission domain.
use super::*;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, OnceLock};

use kronik_core::sync::lock;
use tokio::sync::Notify;

struct Binding {
    publication: Arc<Mutex<()>>,
    // The SAME original ownership File, never a duplicated descriptor.
    _ownership: Option<Arc<std::fs::File>>,
}

pub struct NativeWriterState {
    open: AtomicBool,
    /// Why the writer closed, set before `open` is false. A writer that
    /// panicked leaves none.
    stop: OnceLock<Stop>,
    changed: Notify,
    binding: Mutex<Option<Binding>>,
}

impl NativeWriterState {
    pub(super) fn new() -> Self {
        Self {
            open: AtomicBool::new(true),
            stop: OnceLock::new(),
            changed: Notify::new(),
            binding: Mutex::new(None),
        }
    }
    pub fn is_open(&self) -> bool {
        self.open.load(Ordering::Acquire)
    }
    /// Why the writer closed: known as soon as it is closed, before the
    /// `fatal` of [`Log::open`] gets it (#2029).
    pub fn stop(&self) -> Option<&Stop> {
        self.stop.get()
    }
    pub async fn closed(&self) {
        loop {
            let changed = self.changed.notified();
            tokio::pin!(changed);
            changed.as_mut().enable();
            if !self.is_open() {
                return;
            }
            changed.await;
        }
    }
}

impl Log {
    /// Bind before any native execution capability is activated. The binding mutex
    /// serializes with an UNBOUND writer close, so no close publisher can escape
    /// into an unfenced store after binding and activation.
    pub fn bind_native_execution(
        &self,
        publication: Arc<Mutex<()>>,
        ownership: Option<Arc<std::fs::File>>,
    ) -> Result<Arc<NativeWriterState>, LogError> {
        let mut binding = lock(&self.native_writer.binding);
        if !self.native_writer.is_open() {
            return Err(LogError::Stopped("native writer already ended".into()));
        }
        match binding.as_mut() {
            Some(bound) if !Arc::ptr_eq(&bound.publication, &publication) => {
                return Err(LogError::Stopped(
                    "native writer has a different physical publication domain".into(),
                ));
            }
            Some(bound) => match (&bound._ownership, ownership) {
                (Some(original), Some(owner)) if !Arc::ptr_eq(original, &owner) => {
                    return Err(LogError::Stopped(
                        "native writer has a different ownership file".into(),
                    ));
                }
                (None, owner) => bound._ownership = owner,
                _ => {}
            },
            None => {
                *binding = Some(Binding {
                    publication,
                    _ownership: ownership,
                })
            }
        }
        Ok(self.native_writer.clone())
    }

    /// Identity of the original WAL writer, not a live execution permission.
    pub fn has_native_writer(&self, original: &Arc<NativeWriterState>) -> bool {
        Arc::ptr_eq(&self.native_writer, original)
    }
}

/// The log writer's task. Dropped before the writer stopped on its own, it
/// records [`Stop::Shutdown`] before the writer's appends and inbox go, so
/// that no append waiting on them takes the drop for a storage failure
/// (#2448). A writer that panicked records nothing: its appends fail.
pub(super) struct WriterTask {
    pub(super) life: Arc<NativeWriterState>,
    pub(super) writer: kronik_core::env::BoxFuture<'static, ()>,
}

impl Future for WriterTask {
    type Output = ();

    fn poll(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<()> {
        self.writer.as_mut().poll(cx)
    }
}

impl Drop for WriterTask {
    fn drop(&mut self) {
        if !std::thread::panicking() {
            let why = "its task was dropped: the process or the shard's node is stopping";
            let _ = self.life.stop.set(Stop::Shutdown(why.into()));
        }
    }
}

/// This owns the receiver BEFORE the Env task is spawned. Cancellation before
/// its first poll still runs Drop, publishing closure BEFORE receiver destruction.
pub(super) struct NativeInbox<T> {
    receiver: mpsc::UnboundedReceiver<T>,
    life: Arc<NativeWriterState>,
    closed: bool,
}

impl<T> NativeInbox<T> {
    pub(super) fn new(receiver: mpsc::UnboundedReceiver<T>, life: Arc<NativeWriterState>) -> Self {
        Self {
            receiver,
            life,
            closed: false,
        }
    }
    pub(super) async fn recv(&mut self) -> Option<T> {
        self.receiver.recv().await
    }
    pub(super) fn try_recv(&mut self) -> Result<T, mpsc::error::TryRecvError> {
        self.receiver.try_recv()
    }
    pub(super) fn close_for(&mut self, stop: &Stop) {
        let _ = self.life.stop.set(stop.clone());
        self.close();
    }
    fn close(&mut self) {
        if self.closed {
            return;
        }
        let binding = lock(&self.life.binding);
        let mut publish = || {
            self.life.open.store(false, Ordering::Release);
            self.receiver.close();
            self.life.changed.notify_waiters();
        };
        if let Some(bound) = binding.as_ref() {
            let _publication = lock(&bound.publication);
            publish();
        } else {
            // Keep the binding mutex through this store. A later binder observes
            // CLOSED, never activates, and cannot race an unfenced close.
            publish();
        }
        self.closed = true;
    }
}

impl<T> Drop for NativeInbox<T> {
    fn drop(&mut self) {
        self.close();
    }
}
