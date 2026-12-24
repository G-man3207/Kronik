//! An environment that can be stopped as a crash stops a process: the node
//! of a shard runs on one, and a member that loses the shard stops it
//! (docs/design/m16-cluster.md §8). Stopping drops every task the node
//! spawned at its next await, refuses every later file operation and
//! blocking job, and waits for the ones already running, so nothing the
//! node started writes after [`Scope::stop`] returns.

use std::io;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use bytes::Bytes;
use kronik_core::env::{BoxFuture, Env, File, FileRevision, Fs, OpenMode, Spawner};
use tokio::sync::Notify;

struct State {
    stopped: AtomicBool,
    stop: Notify,
    running: AtomicUsize,
    idle: Notify,
}

/// One file operation or blocking job that has started; [`Scope::stop`] waits for it.
struct Running(Arc<State>);

impl Drop for Running {
    fn drop(&mut self) {
        if self.0.running.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.0.idle.notify_waiters();
        }
    }
}

impl State {
    fn enter(self: &Arc<Self>) -> io::Result<Running> {
        self.running.fetch_add(1, Ordering::AcqRel);
        let running = Running(self.clone());
        if self.stopped.load(Ordering::Acquire) {
            return Err(stopped());
        }
        Ok(running)
    }
}

fn stopped() -> io::Error {
    io::Error::other("the shard's node was stopped")
}

/// Stops an environment made by [`scoped`].
#[derive(Clone)]
pub struct Scope(Arc<State>);

impl Scope {
    /// Drops the environment's tasks and waits until no file operation or
    /// blocking job of it runs; later ones fail.
    pub async fn stop(&self) {
        self.0.stopped.store(true, Ordering::Release);
        self.0.stop.notify_waiters();
        loop {
            let idle = self.0.idle.notified();
            tokio::pin!(idle);
            idle.as_mut().enable();
            if self.0.running.load(Ordering::Acquire) == 0 {
                return;
            }
            idle.await;
        }
    }
}

/// `env` with a spawner and a file system that [`Scope::stop`] ends.
pub fn scoped(env: &Env) -> (Env, Scope) {
    let state = Arc::new(State {
        stopped: AtomicBool::new(false),
        stop: Notify::new(),
        running: AtomicUsize::new(0),
        idle: Notify::new(),
    });
    let mut scoped = env.clone();
    scoped.spawner = Arc::new(ScopedSpawner {
        inner: env.spawner.clone(),
        state: state.clone(),
    });
    scoped.fs = Arc::new(ScopedFs {
        inner: env.fs.clone(),
        spawner: env.spawner.clone(),
        state: state.clone(),
    });
    (scoped, Scope(state))
}

struct ScopedSpawner {
    inner: Arc<dyn Spawner>,
    state: Arc<State>,
}

impl Spawner for ScopedSpawner {
    fn spawn(&self, name: &'static str, fut: BoxFuture<'static, ()>) {
        let state = self.state.clone();
        self.inner.spawn(
            name,
            Box::pin(async move {
                let stopped = async {
                    loop {
                        let stop = state.stop.notified();
                        tokio::pin!(stop);
                        stop.as_mut().enable();
                        if state.stopped.load(Ordering::Acquire) {
                            return;
                        }
                        stop.await;
                    }
                };
                tokio::select! {
                    biased;
                    () = stopped => {}
                    () = fut => {}
                }
            }),
        );
    }

    fn spawn_blocking(&self, name: &'static str, f: Box<dyn FnOnce() + Send + 'static>) {
        // Held until the job returns. Dropping an unrun job ends the JoinHandle.
        let Ok(running) = self.state.enter() else {
            return;
        };
        self.inner.spawn_blocking(
            name,
            Box::new(move || {
                let _running = running;
                f();
            }),
        );
    }
}

/// Runs `op` to its end on the inner spawner, whatever happens to its
/// caller: a write a dropped task started still finishes before
/// [`Scope::stop`] returns.
fn guarded<T: Send + 'static>(
    state: &Arc<State>,
    spawner: &Arc<dyn Spawner>,
    op: impl FnOnce() -> BoxFuture<'static, io::Result<T>>,
) -> BoxFuture<'static, io::Result<T>> {
    let running = match state.enter() {
        Ok(r) => r,
        Err(e) => return Box::pin(async move { Err(e) }),
    };
    let fut = op();
    let (tx, rx) = tokio::sync::oneshot::channel();
    spawner.spawn(
        "scoped-io",
        Box::pin(async move {
            let out = fut.await;
            drop(running);
            let _ = tx.send(out);
        }),
    );
    Box::pin(async move { rx.await.unwrap_or_else(|_| Err(stopped())) })
}

struct ScopedFs {
    inner: Arc<dyn Fs>,
    spawner: Arc<dyn Spawner>,
    state: Arc<State>,
}

impl ScopedFs {
    fn run<T: Send + 'static>(
        &self,
        op: impl FnOnce(&Arc<dyn Fs>) -> BoxFuture<'static, io::Result<T>>,
    ) -> BoxFuture<'static, io::Result<T>> {
        guarded(&self.state, &self.spawner, || op(&self.inner))
    }
}

impl Fs for ScopedFs {
    fn create_dir_all(&self, path: PathBuf) -> BoxFuture<'static, io::Result<()>> {
        self.run(|fs| fs.create_dir_all(path))
    }

    fn open(&self, path: PathBuf, mode: OpenMode) -> BoxFuture<'static, io::Result<Arc<dyn File>>> {
        let opened = self.run(|fs| fs.open(path, mode));
        let (spawner, state) = (self.spawner.clone(), self.state.clone());
        Box::pin(async move {
            let inner = opened.await?;
            Ok(Arc::new(ScopedFile {
                inner,
                spawner,
                state,
            }) as Arc<dyn File>)
        })
    }

    fn exists(&self, path: PathBuf) -> BoxFuture<'static, io::Result<bool>> {
        self.run(|fs| fs.exists(path))
    }

    fn read_dir(&self, dir: PathBuf) -> BoxFuture<'static, io::Result<Vec<String>>> {
        self.run(|fs| fs.read_dir(dir))
    }

    fn rename(&self, from: PathBuf, to: PathBuf) -> BoxFuture<'static, io::Result<()>> {
        self.run(|fs| fs.rename(from, to))
    }

    fn remove_file(&self, path: PathBuf) -> BoxFuture<'static, io::Result<()>> {
        self.run(|fs| fs.remove_file(path))
    }

    fn sync_dir(&self, dir: PathBuf) -> BoxFuture<'static, io::Result<()>> {
        self.run(|fs| fs.sync_dir(dir))
    }

    fn available(&self, path: PathBuf) -> BoxFuture<'static, io::Result<u64>> {
        self.run(|fs| fs.available(path))
    }

    fn read_secure(
        &self,
        path: PathBuf,
        max_bytes: usize,
    ) -> BoxFuture<'static, io::Result<Vec<u8>>> {
        self.run(|fs| fs.read_secure(path, max_bytes))
    }

    fn write_secure(&self, path: PathBuf, bytes: Vec<u8>) -> BoxFuture<'static, io::Result<()>> {
        self.run(|fs| fs.write_secure(path, bytes))
    }

    fn write_secure_new(&self, path: PathBuf, bytes: Bytes) -> BoxFuture<'static, io::Result<()>> {
        self.run(|fs| fs.write_secure_new(path, bytes))
    }
}

struct ScopedFile {
    inner: Arc<dyn File>,
    spawner: Arc<dyn Spawner>,
    state: Arc<State>,
}

impl ScopedFile {
    fn run<T: Send + 'static>(
        &self,
        op: impl FnOnce(&Arc<dyn File>) -> BoxFuture<'static, io::Result<T>>,
    ) -> BoxFuture<'static, io::Result<T>> {
        guarded(&self.state, &self.spawner, || op(&self.inner))
    }
}

impl File for ScopedFile {
    fn len(&self) -> BoxFuture<'static, io::Result<u64>> {
        self.run(|f| f.len())
    }

    fn extent(
        &self,
        previous: Option<FileRevision>,
    ) -> BoxFuture<'static, io::Result<(u64, Option<FileRevision>)>> {
        self.run(|f| f.extent(previous))
    }

    fn read_at(&self, offset: u64, len: usize) -> BoxFuture<'static, io::Result<Vec<u8>>> {
        self.run(|f| f.read_at(offset, len))
    }

    fn write_at(&self, offset: u64, data: Bytes) -> BoxFuture<'static, io::Result<()>> {
        self.run(|f| f.write_at(offset, data))
    }

    fn write_tracked(
        &self,
        offset: u64,
        data: Bytes,
        previous: Option<FileRevision>,
    ) -> BoxFuture<'static, io::Result<Option<(FileRevision, FileRevision)>>> {
        self.run(|f| f.write_tracked(offset, data, previous))
    }

    fn set_len(&self, len: u64) -> BoxFuture<'static, io::Result<()>> {
        self.run(|f| f.set_len(len))
    }

    fn sync_data(&self) -> BoxFuture<'static, io::Result<()>> {
        self.run(|f| f.sync_data())
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    #[tokio::test]
    async fn a_stopped_scope_runs_and_writes_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let env = Env::real(tokio::runtime::Handle::current());
        let (scoped_env, scope) = scoped(&env);
        let path = dir.path().join("f");
        let file = scoped_env
            .fs
            .open(path.clone(), OpenMode::ReadWriteCreate)
            .await
            .unwrap();
        file.write_at(0, Bytes::from_static(b"one")).await.unwrap();
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let clock = env.clock.clone();
        drop(scoped_env.spawn("ticker", async move {
            loop {
                let _ = tx.send(());
                clock.sleep(std::time::Duration::from_millis(5)).await;
            }
        }));
        rx.recv().await.unwrap();
        scope.stop().await;
        assert!(file.write_at(3, Bytes::from_static(b"two")).await.is_err());
        assert!(scoped_env.fs.exists(path.clone()).await.is_err());
        while rx.recv().await.is_some() {}
        assert_eq!(std::fs::read(&path).unwrap(), b"one");
    }

    #[tokio::test]
    async fn stop_waits_for_a_blocking_write_and_starts_no_later_one() {
        let dir = tempfile::tempdir().unwrap();
        let env = Env::real(tokio::runtime::Handle::current());
        let (scoped_env, scope) = scoped(&env);
        let path = dir.path().join("f");

        let (entered_tx, entered_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let during = path.clone();
        let started = scoped_env.blocking("during-stop", move || {
            let _ = entered_tx.send(());
            let _ = release_rx.recv();
            std::fs::write(&during, b"during").unwrap();
        });
        entered_rx.await.unwrap();

        let stop = scope.stop();
        tokio::pin!(stop);
        std::future::poll_fn(|cx| match stop.as_mut().poll(cx) {
            std::task::Poll::Ready(()) => {
                panic!("stop returned while a blocking write was still gated")
            }
            std::task::Poll::Pending => std::task::Poll::Ready(()),
        })
        .await;

        // Stop is requested. A job from here must not write, and must not
        // leave its JoinHandle waiting.
        let late = path.clone();
        let refused = scoped_env.blocking("after-request", move || {
            std::fs::write(&late, b"late").unwrap();
        });
        assert!(
            scoped_env
                .timeout(std::time::Duration::from_secs(2), refused)
                .await
                .expect("a blocking job after stop was requested never finished")
                .is_none()
        );
        assert!(!path.exists());

        release_tx.send(()).unwrap();
        scoped_env
            .timeout(std::time::Duration::from_secs(5), stop)
            .await
            .expect("stop did not return after the blocking write");
        assert!(
            scoped_env
                .timeout(std::time::Duration::from_secs(2), started)
                .await
                .expect("the in-progress blocking job did not finish")
                .is_some()
        );
        assert_eq!(std::fs::read(&path).unwrap(), b"during");

        let after = path.clone();
        let later = scoped_env.blocking("after-stop", move || {
            std::fs::write(&after, b"after").unwrap();
        });
        assert!(
            scoped_env
                .timeout(std::time::Duration::from_secs(2), later)
                .await
                .expect("a blocking job after stop returned never finished")
                .is_none()
        );
        assert_eq!(std::fs::read(&path).unwrap(), b"during");
    }
}
