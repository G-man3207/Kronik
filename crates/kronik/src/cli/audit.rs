//! `kronik audit show` and `kronik audit verify` (docs/design/m28-otel.md
//! §4.5, §6.2). `show` asks the daemon (scope `admin`: the lines name
//! tokens and callers). `verify` needs no daemon: it reads the log and the
//! export cursor of the data directory and the sink's lines, and compares
//! them by §4.5's definition.

use std::fmt::Write as _;
use std::io;
use std::os::unix::fs::FileExt as _;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;

use bytes::Bytes;
use kronik_api::types::AuditResponse;
use kronik_core::env::{BoxFuture, Env, File, Fs, OpenMode};
use kronik_core::error::{ApiError, ErrorCode};
use kronik_core::ids::SourcePos;
use kronik_otel::audit::{Ctx as LineCtx, Item, Line, Report};
use kronik_otel::sink::Sink;
use kronik_otel::spans::ActorKeys;
use kronik_privacy::key_source::{KeySource, Keys};
use kronik_ship::{RemoteCredentials, ShipError};

use super::render::{next, table};
use super::{Ctx, Error, units};

#[derive(Debug, clap::Subcommand)]
pub enum AuditCommand {
    /// The audit lines of main's log, as an audit sink receives them, also
    /// when the export is off. Needs `admin`.
    Show {
        /// Lines of records at this LSN and after [default: the first
        /// retained record].
        #[arg(long)]
        from: Option<u64>,
        /// At most this many lines (1–1000) [default: 100].
        #[arg(long)]
        limit: Option<u64>,
    },
    /// Compare a sink's lines with the log: missing, extra and conflicting
    /// lines. Needs no daemon. Exits 1 unless the sink is complete.
    Verify(VerifyArgs),
}

#[derive(Debug, clap::Args)]
pub struct VerifyArgs {
    /// `file:///dir/` or `s3://bucket/prefix` [default: `[audit] sink`]. A
    /// webhook cannot be read back. For s3://, `[audit] endpoint` and the
    /// `AWS_*` variables apply.
    #[arg(long, value_name = "URL")]
    sink: Option<String>,
    /// Check records after this LSN [default: the one before the first
    /// retained record].
    #[arg(long, value_name = "LSN")]
    from: Option<u64>,
    /// Check records through this LSN [default: the audit export's cursor,
    /// else the end of the log].
    #[arg(long, value_name = "LSN")]
    to: Option<u64>,
    /// The configuration file [default: /etc/kronik/kronik.toml if it exists].
    #[arg(long, value_name = "PATH", env = "KRONIK_CONFIG")]
    config: Option<PathBuf>,
    /// The data directory [default: server.data_dir in the configuration
    /// file, else /var/lib/kronik].
    #[arg(long, env = "KRONIK_DATA_DIR")]
    data_dir: Option<PathBuf>,
}

pub(super) fn audit(ctx: &Ctx, command: AuditCommand) -> Result<ExitCode, Error> {
    match command {
        AuditCommand::Show { from, limit } => show(ctx, from, limit),
        AuditCommand::Verify(a) => verify(ctx, a),
    }
}

fn show(ctx: &Ctx, from: Option<u64>, limit: Option<u64>) -> Result<ExitCode, Error> {
    let target = format!(
        "/v1/audit{}",
        super::query(&[
            ("from", from.map(|f| f.to_string())),
            ("limit", limit.map(|l| l.to_string())),
        ])
    );
    let body = ctx.get(&target)?;
    let r: AuditResponse = ctx.decode(&body)?;
    if ctx.json {
        ctx.print_raw(&body);
        return Ok(ExitCode::SUCCESS);
    }
    ctx.print(&render_show(&r));
    Ok(ExitCode::SUCCESS)
}

fn render_show(r: &AuditResponse) -> String {
    let (lines, next_page) = match r {
        AuditResponse::Native(page) => (&page.lines, page.next),
        AuditResponse::Member(page) => (&page.lines, page.next),
    };
    let mut out = if lines.is_empty() {
        "No audit lines.\n".to_owned()
    } else {
        table(
            &["lsn", "action", "at", "token", "reason"],
            lines
                .iter()
                .map(|l| {
                    vec![
                        position(&l.branch, l.source, l.lsn, l.effect),
                        l.action.clone(),
                        units::utc(l.at_wall_ms),
                        l.token_id.clone(),
                        l.reason.clone(),
                    ]
                })
                .collect(),
        )
    };
    if let Some(n) = next_page {
        out.push_str(&next(&[format!("kronik audit show --from {n}")]));
    }
    out
}

fn verify(ctx: &Ctx, a: VerifyArgs) -> Result<ExitCode, Error> {
    let bad = |m: String| ApiError::new(ErrorCode::BadRequest, m);
    let (config, _) = crate::config::Config::find(a.config.as_deref())
        .map_err(|e| bad(format!("the configuration file is invalid: {e}")))?;
    let data_dir = a.data_dir.unwrap_or(config.server.data_dir.clone());
    let url = a.sink.or_else(|| config.audit.sink()).ok_or_else(|| {
        bad("no sink to verify".into()).with_hint(
            "Pass --sink file:///dir/ or --sink s3://bucket/prefix, or set [audit] sink.",
        )
    })?;
    let endpoint = config
        .audit
        .endpoint
        .as_deref()
        .filter(|_| url.starts_with("s3://"));
    let sink = Sink::parse(&url, endpoint).map_err(bad)?;
    // Run as root over the data directory of the nonroot service, root reads
    // the master key and the credentials of an s3:// sink, and nothing in
    // that user's tree: the log, `export.json`, the stores and a file://
    // sink are read after the drop, by the directory's owner, as `upgrade
    // check` does (ADR 0062). A root installation's directory is read as
    // root, as before.
    let (master, credentials) = if crate::cli::userns::data_dir_owner(&data_dir)?.is_some() {
        let runtime = crate::restore::runtime()?;
        let (master, credentials) =
            runtime.block_on(read_as_root(&data_dir, config.keys.clone(), &sink))?;
        drop(runtime);
        (Some(master), credentials)
    } else {
        (None, RemoteCredentials::none())
    };
    let dropped = crate::cli::userns::as_data_dir_owner(&data_dir);
    kronik_privacy::key_source::protect_process().map_err(|e| e.api_error())?;
    dropped?;
    let report = crate::restore::runtime()?.block_on(compare(
        &data_dir,
        &config.keys,
        master,
        &sink,
        &credentials,
        a.from,
        a.to,
    ))?;
    if ctx.json {
        ctx.print(&format!(
            "{}\n",
            serde_json::to_string(&report).unwrap_or_default()
        ));
    } else {
        ctx.print(&render_verify(&report, &sink.shown()));
    }
    Ok(if report.complete {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    })
}

/// What `verify` reads as root over a data directory that another user owns:
/// the master key (by name, through descriptors, if it lies in that tree)
/// and the credentials of an s3:// sink, which may come from a file only root
/// can read. Nothing else.
async fn read_as_root(
    data_dir: &Path,
    keys: Keys,
    sink: &Sink,
) -> Result<(kronik_privacy::MasterKey, RemoteCredentials), ApiError> {
    let env = Env::real(tokio::runtime::Handle::current());
    let master = KeySource::load_master(&env, keys, data_dir)
        .await
        .map_err(|e| e.api_error())?;
    let credentials = match sink {
        Sink::S3 { url, endpoint } => kronik_ship::Remote::open_existing(url, endpoint.as_deref())
            .map_err(|e| unavailable(format!("opening the audit bucket: {}", e.code())))?
            .resolve_credentials()
            .await
            .map_err(|e| {
                unavailable(format!(
                    "reading the credentials of the audit bucket: {}",
                    e.code()
                ))
            })?,
        Sink::File(_) | Sink::Webhook(_) => RemoteCredentials::none(),
    };
    Ok((master, credentials))
}

/// Reads main's log in `(from, to]` and the sink's lines, and compares them.
/// `master` is the key that root read before the drop, if it gave up root.
async fn compare(
    data_dir: &Path,
    keys: &Keys,
    master: Option<kronik_privacy::MasterKey>,
    sink: &Sink,
    credentials: &RemoteCredentials,
    from: Option<u64>,
    to: Option<u64>,
) -> Result<Report, ApiError> {
    let real = Env::real(tokio::runtime::Handle::current());
    let env = Env {
        fs: Arc::new(RegularFiles(real.clone())),
        ..real.clone()
    };
    let corrupt = |e: kronik_log::LogError| ApiError::new(ErrorCode::StorageCorrupt, e.to_string());
    let reader =
        kronik_log::LogReader::new(env.clone(), data_dir.join("branches/main/log"), "main");
    let starts = reader.starts().await.map_err(corrupt)?;
    let first = starts.first().copied().unwrap_or(1);
    let from = from.unwrap_or(first.saturating_sub(1));
    if from + 1 < first {
        return Err(ApiError::new(
            ErrorCode::AuditRangeGone,
            format!("LSN {from} is before the first retained record, LSN {first}"),
        )
        .with_hint(format!(
            "Pass --from {} or later; retention deleted what came before.",
            first - 1
        )));
    }
    let to = match to {
        Some(t) => t,
        None => {
            let cursors = kronik_otel::cursor::Cursors::load(env.clone(), data_dir)
                .await
                .map_err(|e| {
                    ApiError::new(ErrorCode::Internal, format!("reading export.json: {e}"))
                })?;
            match cursors.get(kronik_otel::sink::STREAM) {
                Some(e) => e.lsn,
                None => u64::MAX,
            }
        }
    };
    // Verification identities come only from retained records. Historical v1
    // hashes stay internal; all newly projected lines use the v2 hash domain.
    // The master key is needed for keyed subject and actor labels. A key that
    // root read is checked against the stores here, by their owner.
    let source;
    let master = match &master {
        Some(master) => {
            kronik_privacy::key_source::validate_staged_stores(master, &data_dir.join("keys"))
                .map_err(|e| e.api_error())?;
            master
        }
        None => {
            source = KeySource::load(real, keys.clone(), data_dir, false)
                .await
                .map_err(|e| e.api_error())?;
            source.master()
        }
    };
    let sealer = kronik_privacy::sealer::Sealer::plain().with_pseudonyms(
        kronik_privacy::keystore::Pseudonyms::new(master)
            .map_err(|e| kronik_privacy::key_source::KeySourceError::Key(e).api_error())?,
    );
    let keys = ActorKeys::Omit;
    let subject = |s: &str| kronik_otel::audit::subject_label(&sealer, s);
    let line_ctx = LineCtx {
        branch: "main",
        keys: &keys,
        subject: &subject,
        scrubber: &kronik_sched::scrub::LogScrubber::new(&[]),
        sealer: &sealer,
    };
    let mut expected = Vec::new();
    let mut last = from;
    if to > from {
        let mut identity_error = None;
        let read = reader
            .read(from + 1, to, |c| {
                last = c.lsn;
                match kronik_otel::audit::expected(c.lsn, &c.record, &line_ctx) {
                    Ok(items) => expected.extend(items),
                    Err(error) => {
                        identity_error = Some(error);
                        return Err(kronik_log::LogError::Corrupt(
                            "audit identity unavailable".into(),
                        ));
                    }
                }
                Ok(())
            })
            .await;
        if let Some(error) = identity_error {
            return Err(error);
        }
        read.map_err(corrupt)?;
    }
    let lines = read_sink(sink, credentials).await?;
    Ok(kronik_otel::audit::verify(
        &expected,
        &lines,
        from,
        to.min(last.max(from)),
    ))
}

/// The largest segment, `export.json`, sink file or S3 object that `verify`
/// reads. A segment closes after `[log] segment_max_mb` (default 64 MiB)
/// plus the batch that crossed it. A sink file closes after `[audit]
/// file_max_bytes` (at most 1 GiB) plus one batch. An S3 object holds one
/// batch. The cap limits how much a single file or object can make the
/// command buffer.
const MAX_FILE: u64 = 1 << 32;

/// The file system as `verify` and `cluster init --dry-run` read the data
/// directory: a file is opened for reading only if it is a regular file with
/// one link, at most [`MAX_FILE`] bytes, without following a symbolic link or
/// waiting on a FIFO ([`kronik_privacy::owned_tree::Dir::open_regular`]). The
/// service user can put anything in a segment's place (#1391, #1534).
pub(crate) struct RegularFiles(pub(crate) Env);

impl Fs for RegularFiles {
    fn open(&self, path: PathBuf, mode: OpenMode) -> BoxFuture<'static, io::Result<Arc<dyn File>>> {
        if mode != OpenMode::Read {
            return self.0.fs.open(path, mode);
        }
        let env = self.0.clone();
        let opened = self.0.blocking("audit-open", move || {
            let dir = match path.parent() {
                Some(dir) if !dir.as_os_str().is_empty() => dir,
                _ => Path::new("."),
            };
            let name = path.file_name().ok_or(io::ErrorKind::InvalidInput)?;
            kronik_privacy::owned_tree::Dir::open(dir)?.open_regular(name, MAX_FILE)
        });
        Box::pin(async move {
            let file = opened.await.ok_or_else(stopped)??;
            Ok(Arc::new(Regular {
                file: Arc::new(file),
                env,
            }) as Arc<dyn File>)
        })
    }
    fn create_dir_all(&self, path: PathBuf) -> BoxFuture<'static, io::Result<()>> {
        self.0.fs.create_dir_all(path)
    }
    fn exists(&self, path: PathBuf) -> BoxFuture<'static, io::Result<bool>> {
        self.0.fs.exists(path)
    }
    fn read_dir(&self, dir: PathBuf) -> BoxFuture<'static, io::Result<Vec<String>>> {
        self.0.fs.read_dir(dir)
    }
    fn rename(&self, from: PathBuf, to: PathBuf) -> BoxFuture<'static, io::Result<()>> {
        self.0.fs.rename(from, to)
    }
    fn remove_file(&self, path: PathBuf) -> BoxFuture<'static, io::Result<()>> {
        self.0.fs.remove_file(path)
    }
    fn sync_dir(&self, dir: PathBuf) -> BoxFuture<'static, io::Result<()>> {
        self.0.fs.sync_dir(dir)
    }
}

/// A file [`RegularFiles`] opened: read only, and never more than
/// [`MAX_FILE`] bytes at once.
struct Regular {
    file: Arc<std::fs::File>,
    env: Env,
}

impl File for Regular {
    fn len(&self) -> BoxFuture<'static, io::Result<u64>> {
        let file = self.file.clone();
        Box::pin(async move { Ok(file.metadata()?.len()) })
    }
    fn read_at(&self, offset: u64, len: usize) -> BoxFuture<'static, io::Result<Vec<u8>>> {
        if len as u64 > MAX_FILE {
            return Box::pin(async move {
                Err(io::Error::new(
                    io::ErrorKind::FileTooLarge,
                    format!("a read of {len} bytes is larger than {MAX_FILE}"),
                ))
            });
        }
        let file = self.file.clone();
        let read = self.env.blocking("audit-read", move || {
            let mut buf = vec![0; len];
            let mut done = 0;
            while done < len {
                match file.read_at(&mut buf[done..], offset + done as u64)? {
                    0 => break,
                    n => done += n,
                }
            }
            buf.truncate(done);
            Ok(buf)
        });
        Box::pin(async move { read.await.ok_or_else(stopped)? })
    }
    fn write_at(&self, _offset: u64, _data: Bytes) -> BoxFuture<'static, io::Result<()>> {
        read_only()
    }
    fn set_len(&self, _len: u64) -> BoxFuture<'static, io::Result<()>> {
        read_only()
    }
    fn sync_data(&self) -> BoxFuture<'static, io::Result<()>> {
        read_only()
    }
}

fn stopped() -> io::Error {
    io::Error::other("the runtime stopped during a read")
}

fn read_only() -> BoxFuture<'static, io::Result<()>> {
    Box::pin(async { Err(io::ErrorKind::ReadOnlyFilesystem.into()) })
}

fn unavailable(m: String) -> ApiError {
    ApiError::new(ErrorCode::Unavailable, m)
        .with_hint("Check the URL, the endpoint and the AWS_* credentials.")
}

/// A sink's lines in the order they were written. A last line without its
/// `\n` is an append in progress, and skipped. An s3:// sink is signed with
/// `credentials` when they were read before the drop.
async fn read_sink(sink: &Sink, credentials: &RemoteCredentials) -> Result<Vec<Line>, ApiError> {
    let mut bodies = Vec::new();
    match sink {
        Sink::File(dir) => {
            let unreadable = |path: &Path, e: io::Error| {
                ApiError::new(
                    ErrorCode::BadRequest,
                    format!("reading {}: {e}", path.display()),
                )
            };
            let files = kronik_otel::sink::files(dir).map_err(|e| unreadable(dir, e))?;
            // By name, as the log is read: an entry swapped since the listing
            // for a link or a FIFO is not followed or waited on, and a file
            // over `MAX_FILE` is refused before it is read (#1536).
            let opened =
                kronik_privacy::owned_tree::Dir::open(dir).map_err(|e| unreadable(dir, e))?;
            for f in files {
                let body = f
                    .file_name()
                    .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidInput))
                    .and_then(|name| opened.read_regular(name, MAX_FILE))
                    .map_err(|e| unreadable(&f, e))?;
                bodies.push(body);
            }
        }
        Sink::S3 { url, endpoint } => {
            let remote = kronik_ship::Remote::open_with(url, endpoint.as_deref(), credentials)
                .map_err(|e| unavailable(format!("opening the audit bucket: {}", e.code())))?;
            for prefix in ["audit", kronik_otel::sink::OBJECT_PREFIX] {
                let (mut names, directories) = remote
                    .list(prefix)
                    .await
                    .map_err(|e| unavailable(format!("listing the audit bucket: {}", e.code())))?;
                let ordered = prefix == kronik_otel::sink::OBJECT_PREFIX;
                if directories.iter().any(|name| ordered || name != "v2")
                    || (ordered
                        && names
                            .iter()
                            .any(|name| kronik_otel::sink::object_sequence(name).is_none()))
                {
                    return Err(ApiError::new(
                        ErrorCode::BadRequest,
                        "unsupported audit object namespace or noncanonical sequence",
                    ));
                }
                // Historical wall-time objects precede the create-only numeric namespace.
                names.sort_unstable();
                for name in names {
                    let key = format!("{prefix}/{name}");
                    let body = remote
                        .get_bounded(&key, MAX_FILE)
                        .await
                        .map_err(|e| match e {
                            ShipError::Restore(message) => {
                                ApiError::new(ErrorCode::BadRequest, message)
                                    .with_hint("Check the named object in the audit bucket.")
                            }
                            _ => unavailable(format!("reading the audit bucket: {}", e.code())),
                        })?;
                    bodies.push(body);
                }
            }
        }
        Sink::Webhook(_) => {
            return Err(ApiError::new(
                ErrorCode::BadRequest,
                "a webhook cannot be read back",
            )
            .with_hint("Verify the store the webhook writes to with --sink file:///dir/ or --sink s3://bucket/prefix."));
        }
    }
    let mut lines = Vec::new();
    for body in bodies {
        let whole = body.iter().rposition(|b| *b == b'\n').map_or(0, |i| i + 1);
        for (i, raw) in body[..whole].split(|b| *b == b'\n').enumerate() {
            if raw.is_empty() {
                continue;
            }
            let line = serde_json::from_slice::<Line>(raw).map_err(|_| {
                ApiError::new(
                    ErrorCode::BadRequest,
                    format!("audit sink line {}: invalid audit line", i + 1),
                )
            })?;
            lines.push(line);
        }
    }
    Ok(lines)
}

fn render_verify(r: &Report, sink: &str) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "{} {sink}: {} audited items in ({}, {}], {} distinct lines{}",
        if r.complete {
            "Complete:"
        } else {
            "NOT complete:"
        },
        r.expected,
        r.from,
        r.to,
        r.lines,
        if r.superseded > 0 {
            format!(", {} superseded by a restore", r.superseded)
        } else {
            String::new()
        }
    );
    for (what, items) in [
        ("Missing", &r.missing),
        ("Extra", &r.extra),
        ("Conflicting", &r.conflicting),
    ] {
        if items.is_empty() {
            continue;
        }
        let _ = writeln!(out, "{what} ({}):", items.len());
        out.push_str(&table(
            &["lsn", "effect", "kind", "action", "record_hash"],
            items.iter().map(item_row).collect(),
        ));
    }
    out
}

fn position(
    branch: &str,
    source: Option<SourcePos>,
    lsn: Option<u64>,
    effect: Option<u32>,
) -> String {
    let value = match source {
        Some(SourcePos::Metadata { index }) => format!("metadata:{index}"),
        Some(SourcePos::Actor {
            shard: Some(shard),
            lsn,
        }) => {
            if branch.is_empty() {
                format!("actor:{shard}:{lsn}")
            } else {
                format!("{branch}:{shard}:{lsn}")
            }
        }
        Some(SourcePos::Actor { shard: None, lsn }) => lsn.to_string(),
        None => lsn.map_or_else(|| "-".to_owned(), |lsn| lsn.to_string()),
    };
    match effect {
        Some(effect) => format!("{value}#{effect}"),
        None => value,
    }
}

fn item_row(i: &Item) -> Vec<String> {
    vec![
        position(&i.branch, i.source, i.lsn, None),
        i.effect.map_or_else(|| "-".to_owned(), |e| e.to_string()),
        i.kind.clone(),
        i.action.clone(),
        i.record_hash.clone(),
    ]
}

#[cfg(test)]
mod tests {

    // The remote-mode fixtures drive real sockets, threads and wall-clock
    // deadlines: the direct std/tokio calls are the harness, not daemon paths.
    #![allow(clippy::disallowed_methods)]

    use super::*;

    #[test]
    fn audit_show_rejects_mixed_domains_in_json_and_human_output_but_accepts_legacy_native() {
        use super::super::http;
        use kronik_api::types::{MemberAuditResponse, NativeAuditResponse};
        use std::io::{self, Write as _};
        use std::os::unix::net::UnixListener;
        use std::time::{Duration, Instant};

        let native = NativeAuditResponse {
            lines: Vec::new(),
            next: None,
            applied_lsn: 7,
        };
        let legacy = serde_json::to_vec(&native).unwrap();
        let mut mixed = serde_json::to_value(&native).unwrap();
        let serde_json::Value::Object(member) = serde_json::to_value(MemberAuditResponse {
            source: SourcePos::Metadata { index: 7 },
            covered_from: 1,
            next: None,
            lines: Vec::new(),
        })
        .unwrap() else {
            unreachable!()
        };
        mixed.as_object_mut().unwrap().extend(member);
        let mixed = serde_json::to_vec(&mixed).unwrap();

        for (body, valid) in [(legacy.as_slice(), true), (mixed.as_slice(), false)] {
            for json in [false, true] {
                let directory = tempfile::tempdir().unwrap();
                let socket = directory.path().join("audit.sock");
                let listener = UnixListener::bind(&socket).unwrap();
                listener.set_nonblocking(true).unwrap();
                std::thread::scope(|scope| {
                    let receiver = scope.spawn(|| {
                        let deadline = Instant::now() + Duration::from_secs(5);
                        let stream = loop {
                            match listener.accept() {
                                Ok((stream, _)) => break stream,
                                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                                    assert!(Instant::now() < deadline, "audit response receiver accept deadline");
                                    std::thread::sleep(Duration::from_millis(2));
                                }
                                Err(error) => panic!("audit response receiver accept failed: {error}"),
                            }
                        };
                        stream.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
                        stream.set_write_timeout(Some(Duration::from_secs(5))).unwrap();
                        let mut stream = io::BufReader::new(stream);
                        loop {
                            let line = http::bounded_line(&mut stream, 8192).unwrap().unwrap();
                            if line == b"\r\n" { break; }
                        }
                        write!(stream.get_mut(),
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            body.len()).unwrap();
                        stream.get_mut().write_all(body).unwrap();
                        stream.get_mut().flush().unwrap();
                    });
                    let ctx = Ctx {
                        endpoint: Ok(http::Endpoint::Unix(socket)),
                        json,
                        token: Ok(None),
                        explicit_endpoint: false,
                    };
                    let result = audit(
                        &ctx,
                        AuditCommand::Show {
                            from: None,
                            limit: None,
                        },
                    );
                    receiver.join().unwrap();
                    if valid {
                        assert!(
                            result.is_ok(),
                            "legacy Native response must remain consumable: {result:?}"
                        );
                    } else {
                        assert!(
                            result.is_err(),
                            "mixed audit domains must not bypass decoding in either output mode"
                        );
                    }
                });
            }
        }
    }

    #[test]
    fn a_report_names_what_is_missing() {
        let item = Item {
            branch: "main".into(),
            lsn: Some(7),
            source: None,
            effect: None,
            kind: "grant".into(),
            action: "grant".into(),
            record_hash: "b3:00".into(),
        };
        let r = Report {
            complete: false,
            from: 0,
            to: 9,
            expected: 3,
            lines: 2,
            missing: vec![item],
            ..Report::default()
        };
        let text = render_verify(&r, "file://");
        assert!(text.starts_with("NOT complete: file://"), "{text}");
        assert!(text.contains("Missing (1)"), "{text}");
        assert!(text.contains("b3:00"), "{text}");
    }

    /// Run as root over another user's data directory, `verify` reads the
    /// key (and an s3:// sink's credentials) as root, and gives up root
    /// before anything opens the log, `export.json`, the stores or the sink,
    /// which only `compare` opens (#1391). The root tests in
    /// `crates/kronik/tests/restore_drop.rs` rehearse the drop; this is the
    /// tripwire for a developer without root, as `upgrade check` has.
    #[test]
    fn the_drop_comes_before_another_users_log_and_stores_are_opened() {
        let source = include_str!("audit.rs");
        let body = |name: &str| {
            source
                .split(&format!("fn {name}("))
                .nth(1)
                .and_then(|rest| rest.split("\n}\n").next())
                .unwrap_or_else(|| panic!("the source of {name}"))
        };
        let verify = body("verify");
        let at = |needle: &str| {
            verify
                .find(needle)
                .unwrap_or_else(|| panic!("`{needle}` is not in verify"))
        };
        let drop_call = at("as_data_dir_owner(&data_dir)");
        assert!(
            at("read_as_root(") < drop_call,
            "the key is read before the drop"
        );
        assert!(
            drop_call < at("compare("),
            "the data directory is read after it"
        );
        for opener in [
            "LogReader",
            "Cursors::load",
            "KeySource::load(",
            "validate_staged_stores",
            "read_sink(",
        ] {
            assert!(!verify.contains(opener), "verify itself uses {opener}");
            assert!(!body("read_as_root").contains(opener), "root uses {opener}");
        }
        for checked in ["LogReader::new(env.clone()", "Cursors::load(env.clone()"] {
            assert!(body("compare").contains(checked), "{checked}");
        }
    }

    /// A segment is read only if it is a regular file with one link and at
    /// most `MAX_FILE` bytes: a symbolic link (to a file root could read), a
    /// FIFO (at once, with no writer), a second link and a larger file fail
    /// the read (#1391).
    #[test]
    fn a_segment_that_is_not_a_regular_file_with_one_link_is_not_read() {
        let dir = tempfile::tempdir().unwrap();
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap();
        let real = Env::real(runtime.handle().clone());
        let env = Env {
            fs: Arc::new(RegularFiles(real.clone())),
            ..real
        };
        let plain = dir.path().join("plain");
        std::fs::write(&plain, b"a regular file").unwrap();
        let file = runtime
            .block_on(env.fs.open(plain.clone(), OpenMode::Read))
            .unwrap();
        assert_eq!(runtime.block_on(file.read_at(2, 7)).unwrap(), b"regular");
        assert!(
            runtime
                .block_on(file.read_at(0, MAX_FILE as usize + 1))
                .is_err()
        );

        let segment = |case: &str| {
            let log = dir.path().join(case);
            std::fs::create_dir(&log).unwrap();
            log.join(kronik_log::segment_name(1))
        };
        let link = segment("link");
        std::os::unix::fs::symlink(&plain, &link).unwrap();
        let fifo = segment("fifo");
        rustix::fs::mkfifoat(
            rustix::fs::CWD,
            &fifo,
            rustix::fs::Mode::RUSR | rustix::fs::Mode::WUSR,
        )
        .unwrap();
        let linked = segment("linked");
        std::fs::hard_link(&plain, &linked).unwrap();
        let large = segment("large");
        std::fs::File::create(&large)
            .unwrap()
            .set_len(MAX_FILE + 1)
            .unwrap();
        for (path, why) in [
            (link, "symbolic link"),
            (fifo, "FIFO"),
            (linked, "2 hard links"),
            (large, "larger than"),
        ] {
            let reader = kronik_log::LogReader::new(
                env.clone(),
                path.parent().unwrap().to_path_buf(),
                "main",
            );
            let read = runtime.block_on(async {
                tokio::time::timeout(
                    std::time::Duration::from_secs(10),
                    reader.read(1, u64::MAX, |_| Ok(())),
                )
                .await
            });
            let error = read
                .unwrap_or_else(|_| panic!("the read of {} waited", path.display()))
                .expect_err(why)
                .to_string();
            assert!(error.contains(why), "{why}: {error}");
        }
    }
}
