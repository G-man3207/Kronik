//! Production implementations of the `Env` traits on tokio and std.
//!
//! Threading model: daemon tasks run on tokio's multi-threaded runtime.
//! Every blocking syscall (file I/O, `fdatasync`, directory sync) runs on
//! tokio's blocking pool via `spawn_blocking`, so an fsync never stalls an
//! async worker. The log writer is one task, so its writes and fsyncs are
//! naturally serialized. Enabled by feature `real` (the `kronik` binary and
//! integration tests).
//
// The production Env is where ambient time, entropy and tokio live.
#![allow(clippy::disallowed_methods)]

use std::io;
use std::os::unix::fs::FileExt;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use tokio::runtime::Handle;

use crate::env::{
    BoxFuture, Clock, EntropyError, EntropySource, File, Fs, HttpRequest, HttpResponse, Net,
    NetError, OpenMode, Process, ProcessRunner, ProcessSpec, Spawner,
};

#[cfg(target_os = "linux")]
use super::FileRevision;

#[cfg(target_os = "linux")]
mod exchange;

mod authorized;

mod private_files;
mod websocket;

pub use private_files::{create_private_file, write_private_file};

pub struct RealClock {
    origin: tokio::time::Instant,
}

impl Default for RealClock {
    fn default() -> Self {
        Self {
            origin: tokio::time::Instant::now(),
        }
    }
}

impl Clock for RealClock {
    fn wall_ms(&self) -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0)
    }
    fn monotonic(&self) -> Duration {
        self.origin.elapsed()
    }
    fn sleep(&self, d: Duration) -> BoxFuture<'static, ()> {
        Box::pin(tokio::time::sleep(d))
    }
}

pub struct RealSpawner(pub Handle);

impl Spawner for RealSpawner {
    fn spawn(&self, _name: &'static str, fut: BoxFuture<'static, ()>) {
        self.0.spawn(fut);
    }
    fn spawn_blocking(&self, _name: &'static str, f: Box<dyn FnOnce() + Send + 'static>) {
        self.0.spawn_blocking(f);
    }
}

pub struct RealEntropy;

impl EntropySource for RealEntropy {
    fn fill(&self, buf: &mut [u8]) -> Result<(), EntropyError> {
        getrandom::fill(buf).map_err(|_| EntropyError)
    }
    fn sign_rs256(&self, pkcs8: &[u8], message: &[u8]) -> Result<Vec<u8>, String> {
        let key =
            ring::signature::RsaKeyPair::from_pkcs8(pkcs8).map_err(|_| "invalid RSA PKCS#8 key")?;
        let mut signature = vec![0; key.public().modulus_len()];
        key.sign(
            &ring::signature::RSA_PKCS1_SHA256,
            &ring::rand::SystemRandom::new(),
            message,
            &mut signature,
        )
        .map_err(|_| "RSA signing failed")?;
        Ok(signature)
    }
}

/// Filesystem jobs start on first poll, after their caller can admit and own them.
pub struct RealFs(pub Handle);

fn blocking<T: Send + 'static>(
    h: &Handle,
    f: impl FnOnce() -> io::Result<T> + Send + 'static,
) -> BoxFuture<'static, io::Result<T>> {
    let h = h.clone();
    Box::pin(async move {
        match h.spawn_blocking(f).await {
            Ok(result) => result,
            // Only the runtime's shutdown cancels a job, before it starts:
            // nothing else holds its handle. The shutdown drops the task that
            // awaits it, so the job waits for that instead of failing with an
            // I/O error that did not happen, which a background task would
            // log as a storage fault (#1011).
            Err(e) if e.is_cancelled() => std::future::pending().await,
            Err(e) => Err(io::Error::other(e)),
        }
    })
}

impl RealFs {
    /// Run [`write_private_file`] on the blocking pool and clear the buffer.
    pub fn write_private_file(
        &self,
        path: PathBuf,
        bytes: Vec<u8>,
    ) -> BoxFuture<'static, io::Result<()>> {
        let bytes = zeroize::Zeroizing::new(bytes);
        blocking(&self.0, move || write_private_file(&path, &bytes))
    }
}

impl Fs for RealFs {
    fn create_dir_all(&self, path: PathBuf) -> BoxFuture<'static, io::Result<()>> {
        blocking(&self.0, move || std::fs::create_dir_all(path))
    }
    fn open(&self, path: PathBuf, mode: OpenMode) -> BoxFuture<'static, io::Result<Arc<dyn File>>> {
        let h = self.0.clone();
        blocking(&self.0, move || {
            let f = match mode {
                OpenMode::Read => std::fs::File::open(path)?,
                OpenMode::ReadWriteCreate => std::fs::OpenOptions::new()
                    .read(true)
                    .write(true)
                    .create(true)
                    .truncate(false)
                    .open(path)?,
            };
            Ok(Arc::new(RealFile { f: Arc::new(f), h }) as Arc<dyn File>)
        })
    }
    fn exists(&self, path: PathBuf) -> BoxFuture<'static, io::Result<bool>> {
        blocking(&self.0, move || path.try_exists())
    }
    fn read_dir(&self, dir: PathBuf) -> BoxFuture<'static, io::Result<Vec<String>>> {
        blocking(&self.0, move || {
            let mut v = Vec::new();
            for e in std::fs::read_dir(dir)? {
                v.push(e?.file_name().to_string_lossy().into_owned());
            }
            v.sort();
            Ok(v)
        })
    }
    fn rename(&self, from: PathBuf, to: PathBuf) -> BoxFuture<'static, io::Result<()>> {
        blocking(&self.0, move || std::fs::rename(from, to))
    }
    fn remove_file(&self, path: PathBuf) -> BoxFuture<'static, io::Result<()>> {
        blocking(&self.0, move || std::fs::remove_file(path))
    }
    fn sync_dir(&self, dir: PathBuf) -> BoxFuture<'static, io::Result<()>> {
        blocking(&self.0, move || std::fs::File::open(dir)?.sync_all())
    }
    fn available(&self, path: PathBuf) -> BoxFuture<'static, io::Result<u64>> {
        blocking(&self.0, move || {
            let s = rustix::fs::statvfs(&path).map_err(io::Error::from)?;
            Ok(s.f_bavail.saturating_mul(s.f_frsize))
        })
    }
    fn read_secure(
        &self,
        path: PathBuf,
        max_bytes: usize,
    ) -> BoxFuture<'static, io::Result<Vec<u8>>> {
        blocking(&self.0, move || {
            private_files::read_secure_file(&path, max_bytes)
        })
    }
    fn write_secure(&self, path: PathBuf, bytes: Vec<u8>) -> BoxFuture<'static, io::Result<()>> {
        let bytes = zeroize::Zeroizing::new(bytes);
        blocking(&self.0, move || {
            private_files::write_secure_file(&path, &bytes, true)
        })
    }
    fn write_secure_new(&self, path: PathBuf, bytes: Bytes) -> BoxFuture<'static, io::Result<()>> {
        blocking(&self.0, move || {
            private_files::write_secure_file(&path, &bytes, false)
        })
    }
}

struct RealFile {
    f: Arc<std::fs::File>,
    h: Handle,
}

#[cfg(target_os = "linux")]
fn identity(m: &std::fs::Metadata) -> (u64, u64, i64, i64, i64, i64) {
    use std::os::unix::fs::MetadataExt;
    (
        m.dev(),
        m.ino(),
        m.mtime(),
        m.mtime_nsec(),
        m.ctime(),
        m.ctime_nsec(),
    )
}

#[cfg(target_os = "linux")]
impl FileRevision {
    fn current(&self, m: &std::fs::Metadata) -> bool {
        if rustix::io::ioctl_fionread(self.0.watch.as_ref()) != Ok(0) {
            return false;
        }
        self.0.size == m.len() && self.0.identity == identity(m)
    }

    fn watch(file: &std::fs::File, m: &std::fs::Metadata) -> Option<Self> {
        use rustix::fs::inotify::{self, CreateFlags, WatchFlags};
        use std::os::fd::AsRawFd;
        let fd = inotify::init(CreateFlags::NONBLOCK | CreateFlags::CLOEXEC).ok()?;
        let path = format!("/proc/self/fd/{}", file.as_raw_fd());
        inotify::add_watch(&fd, path, WatchFlags::MODIFY).ok()?;
        Some(Self(Arc::new(super::FileStamp {
            size: m.len(),
            identity: identity(m),
            watch: Arc::new(fd),
        })))
    }

    fn after_write(&self, file: &std::fs::File) -> Option<Self> {
        use rustix::fs::inotify::{ReadFlags, Reader};
        let mut buffer = [std::mem::MaybeUninit::uninit(); 64];
        let mut events = Reader::new(self.0.watch.as_ref(), &mut buffer);
        if events.next().ok()?.events() != ReadFlags::MODIFY || !events.is_buffer_empty() {
            return None;
        }
        let m = file.metadata().ok()?;
        Some(Self(Arc::new(super::FileStamp {
            size: m.len(),
            identity: identity(&m),
            watch: self.0.watch.clone(),
        })))
    }
}

impl File for RealFile {
    fn len(&self) -> BoxFuture<'static, io::Result<u64>> {
        let f = self.f.clone();
        blocking(&self.h, move || Ok(f.metadata()?.len()))
    }
    #[cfg(target_os = "linux")]
    fn extent(
        &self,
        previous: Option<FileRevision>,
    ) -> BoxFuture<'static, io::Result<(u64, Option<FileRevision>)>> {
        let f = self.f.clone();
        blocking(&self.h, move || {
            let m = f.metadata()?;
            let rev = previous
                .filter(|rev| rev.current(&m))
                .or_else(|| FileRevision::watch(&f, &m));
            Ok((m.len(), rev))
        })
    }
    fn read_at(&self, offset: u64, len: usize) -> BoxFuture<'static, io::Result<Vec<u8>>> {
        let f = self.f.clone();
        blocking(&self.h, move || {
            let mut buf = vec![0u8; len];
            let mut done = 0;
            while done < len {
                let n = f.read_at(&mut buf[done..], offset + done as u64)?;
                if n == 0 {
                    break;
                }
                done += n;
            }
            buf.truncate(done);
            Ok(buf)
        })
    }
    fn write_at(&self, offset: u64, data: Bytes) -> BoxFuture<'static, io::Result<()>> {
        let f = self.f.clone();
        blocking(&self.h, move || f.write_all_at(&data, offset))
    }
    #[cfg(target_os = "linux")]
    fn write_tracked(
        &self,
        offset: u64,
        data: Bytes,
        previous: Option<FileRevision>,
    ) -> BoxFuture<'static, io::Result<Option<(FileRevision, FileRevision)>>> {
        let f = self.f.clone();
        blocking(&self.h, move || {
            let before = f.metadata().ok().and_then(|m| match previous {
                Some(rev) => rev.current(&m).then_some(rev),
                None => FileRevision::watch(&f, &m),
            });
            f.write_all_at(&data, offset)?;
            Ok(before.and_then(|rev| rev.after_write(&f).map(|after| (rev, after))))
        })
    }
    fn set_len(&self, len: u64) -> BoxFuture<'static, io::Result<()>> {
        let f = self.f.clone();
        blocking(&self.h, move || f.set_len(len))
    }
    fn sync_data(&self) -> BoxFuture<'static, io::Result<()>> {
        let f = self.f.clone();
        blocking(&self.h, move || f.sync_data())
    }
}

pub struct RealProcs;

/// Waits up to `limit` until every sensitive exchange's supervisor has
/// killed and reaped its helper, also one whose caller was cancelled; false
/// if one has not. Call it before the process exits.
pub fn settle_exchanges(limit: Duration) -> bool {
    #[cfg(target_os = "linux")]
    {
        exchange::settle(limit)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = limit;
        true
    }
}

struct RealProcess {
    id: Option<u32>,
    child: Arc<tokio::sync::Mutex<tokio::process::Child>>,
}

impl Process for RealProcess {
    fn id(&self) -> Option<u32> {
        self.id
    }
    fn wait(&self) -> BoxFuture<'static, io::Result<Option<i32>>> {
        let c = self.child.clone();
        Box::pin(async move { Ok(c.lock().await.wait().await?.code()) })
    }
    fn kill(&self) -> BoxFuture<'static, io::Result<()>> {
        let c = self.child.clone();
        Box::pin(async move { c.lock().await.kill().await })
    }
}

fn child_stdio(s: &crate::env::Stdio) -> io::Result<std::process::Stdio> {
    use std::os::unix::fs::OpenOptionsExt as _;
    Ok(match s {
        crate::env::Stdio::Null => std::process::Stdio::null(),
        crate::env::Stdio::Append(path) => std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .mode(0o600)
            .open(path)?
            .into(),
        crate::env::Stdio::Log { path, max_bytes } => log_pipe(path, *max_bytes)?.into(),
    })
}

/// The write end of a pipe whose bytes a thread appends to `path`, moving
/// the file to `<path>.1` when it would grow past `max_bytes`.
fn log_pipe(path: &std::path::Path, max_bytes: u64) -> io::Result<std::io::PipeWriter> {
    let (reader, writer) = std::io::pipe()?;
    let path = path.to_owned();
    // A plain thread, not a tokio task: it blocks on the pipe for as long
    // as the child (and whatever inherits its output) keeps it open, and
    // only copies bytes.
    std::thread::Builder::new()
        .name("kronik-child-log".into())
        .spawn(move || copy_capped(reader, &path, max_bytes))?;
    Ok(writer)
}

/// Copies `from` to `path` until EOF. Write errors (a full disk) drop the
/// bytes but keep reading, so the child never blocks on its output.
fn copy_capped(mut from: impl std::io::Read, path: &std::path::Path, max: u64) {
    use std::io::Write as _;
    use std::os::unix::fs::OpenOptionsExt as _;
    let open = || {
        std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .mode(0o600)
            .open(path)
            .ok()
    };
    let mut file = open();
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = match from.read(&mut buf) {
            Ok(0) => return,
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => return,
        };
        // The length on disk, not a count: other writers append too.
        let len = file
            .as_ref()
            .and_then(|f| f.metadata().ok())
            .map_or(0, |m| m.len());
        if file.is_none() || (len > 0 && len + n as u64 > max) {
            let mut rotated = path.as_os_str().to_owned();
            rotated.push(".1");
            if file.is_some() {
                let _ = std::fs::rename(path, &rotated);
            }
            file = open();
        }
        let keep = n.min(usize::try_from(max).unwrap_or(usize::MAX));
        if let Some(f) = file.as_mut() {
            let _ = f.write_all(&buf[..keep]);
        }
    }
}

impl ProcessRunner for RealProcs {
    fn spawn(&self, spec: ProcessSpec) -> BoxFuture<'static, io::Result<Arc<dyn Process>>> {
        Box::pin(async move {
            let mut cmd = tokio::process::Command::new(&spec.program);
            // One pipe when both streams go to the same capped log, so the
            // cap holds for their sum.
            let (stdout, stderr) = match (&spec.stdout, &spec.stderr) {
                (
                    crate::env::Stdio::Log { path, max_bytes },
                    crate::env::Stdio::Log { path: other, .. },
                ) if path == other => {
                    let w = log_pipe(path, *max_bytes)?;
                    let w2 = w.try_clone()?;
                    (w.into(), w2.into())
                }
                (out, err) => (child_stdio(out)?, child_stdio(err)?),
            };
            cmd.args(&spec.args)
                .env_clear()
                .envs(spec.env.iter().map(|(k, v)| (k, v)))
                .stdin(std::process::Stdio::null())
                .stdout(stdout)
                .stderr(stderr)
                .kill_on_drop(true);
            if let Some(cwd) = &spec.cwd {
                cmd.current_dir(cwd);
            }
            let child = cmd.spawn()?;
            Ok(Arc::new(RealProcess {
                id: child.id(),
                child: Arc::new(tokio::sync::Mutex::new(child)),
            }) as Arc<dyn Process>)
        })
    }

    fn exchange(
        &self,
        request: crate::env::SensitiveProcessRequest,
    ) -> BoxFuture<'static, io::Result<zeroize::Zeroizing<Vec<u8>>>> {
        #[cfg(target_os = "linux")]
        {
            exchange::exchange(request)
        }
        #[cfg(not(target_os = "linux"))]
        {
            drop(request);
            Box::pin(std::future::ready(Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "sensitive helper exchange requires Linux",
            ))))
        }
    }
}

/// Outbound HTTP(S): hyper over rustls with the system's root
/// certificates, HTTP/1.1. Connection failures before the request is sent
/// are `NetError::Connect`; anything later is `NetError::Io` (the request may
/// have been delivered, I17).
pub struct RealNet {
    connector: Result<Connector, String>,
    tls: Result<Arc<rustls::ClientConfig>, String>,
}

type Connector = hyper_rustls::HttpsConnector<hyper_util::client::legacy::connect::HttpConnector>;

impl RealNet {
    pub fn new() -> RealNet {
        use hyper_rustls::ConfigBuilderExt as _;
        let tls = rustls::ClientConfig::builder()
            .with_native_roots()
            .map(|builder| Arc::new(builder.with_no_client_auth()))
            .map_err(|error| format!("loading the system root certificates: {error}"));
        let connector = tls.clone().map(|config| {
            hyper_rustls::HttpsConnectorBuilder::new()
                .with_tls_config((*config).clone())
                .https_or_http()
                .enable_http1()
                .build()
        });
        RealNet { connector, tls }
    }
    fn scoped(tls: crate::env::TlsConfig, pinned: bool) -> Result<Self, NetError> {
        let bad = |_| NetError::Connect("invalid provider TLS configuration".into());
        if pinned && tls.ca.is_empty() {
            return Err(NetError::Connect(
                "pinned TLS requires a CA certificate".into(),
            ));
        }
        let mut roots = rustls::RootCertStore::empty();
        if !pinned {
            for cert in rustls_native_certs::load_native_certs().certs {
                roots.add(cert).map_err(bad)?;
            }
        }
        for cert in tls.ca {
            roots.add(cert.into()).map_err(bad)?;
        }
        let builder = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .map_err(bad)?
        .with_root_certificates(roots);
        let config = match tls.identity {
            Some((chain, key)) => builder
                .with_client_auth_cert(
                    chain.into_iter().map(Into::into).collect(),
                    rustls::pki_types::PrivatePkcs8KeyDer::from(key).into(),
                )
                .map_err(bad)?,
            None => builder.with_no_client_auth(),
        };
        let connector = hyper_rustls::HttpsConnectorBuilder::new()
            .with_tls_config(config.clone())
            .https_or_http()
            .enable_http1()
            .build();
        Ok(RealNet {
            connector: Ok(connector),
            tls: Ok(Arc::new(config)),
        })
    }
}

impl Default for RealNet {
    fn default() -> Self {
        RealNet::new()
    }
}

impl Net for RealNet {
    fn with_tls(&self, tls: crate::env::TlsConfig) -> Result<Arc<dyn Net>, NetError> {
        Ok(Arc::new(Self::scoped(tls, false)?))
    }

    fn with_pinned_tls(&self, tls: crate::env::TlsConfig) -> Result<Arc<dyn Net>, NetError> {
        Ok(Arc::new(Self::scoped(tls, true)?))
    }

    fn websocket(
        &self,
        req: crate::env::WebSocketRequest,
    ) -> BoxFuture<'static, Result<Arc<dyn crate::env::WebSocket>, NetError>> {
        websocket::connect(self.tls.clone(), req)
    }

    fn http_authorized(
        &self,
        req: HttpRequest,
        original: crate::authority::AuthLease,
    ) -> BoxFuture<'static, Result<HttpResponse, NetError>> {
        authorized::send(self.connector.clone(), req, original)
    }

    fn http_stream_authorized(
        &self,
        req: crate::env::HttpStreamRequest,
        original: crate::authority::AuthLease,
    ) -> BoxFuture<'static, Result<crate::env::HttpStreamResponse, NetError>> {
        authorized::send_stream(self.connector.clone(), req, original)
    }

    fn http(&self, req: HttpRequest) -> BoxFuture<'static, Result<HttpResponse, NetError>> {
        authorized::send(self.connector.clone(), req, Arc::new(authorized::Unscoped))
    }
}

impl crate::env::Env {
    /// The production environment on the current tokio runtime.
    pub fn real(handle: Handle) -> crate::env::Env {
        crate::env::Env {
            clock: Arc::new(RealClock::default()),
            spawner: Arc::new(RealSpawner(handle.clone())),
            entropy: Arc::new(RealEntropy),
            fs: Arc::new(RealFs(handle)),
            net: Arc::new(RealNet::new()),
            procs: Arc::new(RealProcs),
        }
    }
}

#[cfg(test)]
mod filesystem_tests {
    use super::*;

    #[test]
    fn unpolled_filesystem_creates_do_not_touch_disk() {
        let directory = tempfile::tempdir().unwrap();
        let unpolled_path = directory.path().join("unpolled");
        let polled_path = directory.path().join("polled");
        let runtime = tokio::runtime::Builder::new_current_thread()
            .max_blocking_threads(1)
            .build()
            .unwrap();
        let fs = RealFs(runtime.handle().clone());
        let unpolled = fs.open(unpolled_path.clone(), OpenMode::ReadWriteCreate);
        let file = runtime
            .block_on(fs.open(polled_path.clone(), OpenMode::ReadWriteCreate))
            .unwrap();
        drop(unpolled);
        drop(file);
        drop(fs);
        drop(runtime);

        assert!(!unpolled_path.try_exists().unwrap());
        assert!(polled_path.try_exists().unwrap());
    }

    #[test]
    fn a_job_cancelled_by_a_shutdown_does_not_fail() {
        // The blocking pool of a runtime that shut down cancels every job
        // before it starts, as during a stop (#1011).
        let stopped = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        let handle = stopped.handle().clone();
        drop(stopped);
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        let waited = runtime.block_on(async {
            let job = blocking(&handle, || Ok(()));
            tokio::time::timeout(std::time::Duration::from_millis(100), job).await
        });
        assert!(waited.is_err(), "a cancelled job resolved: {waited:?}");
        let failed = runtime.block_on(blocking(runtime.handle(), || {
            Err::<(), _>(io::Error::from(io::ErrorKind::PermissionDenied))
        }));
        assert_eq!(failed.unwrap_err().kind(), io::ErrorKind::PermissionDenied);
    }
}
