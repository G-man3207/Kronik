//! A fake OpenBao for the tests that run a real `kronik serve` with an
//! external secret backend: a local HTTP server that speaks the KV v2 shape of
//! the OpenBao client (`lookup-self`, `data/<path>?version=N`,
//! `metadata/<path>`).

// Each test binary uses only part of this module.
#![allow(dead_code)]

use std::collections::BTreeMap;
use std::io::{BufRead as _, BufReader, Read as _, Write as _};
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use serde_json::{Value, json};

/// The token the fake backend accepts.
pub const BAO_TOKEN: &str = "bao-token-for-the-tests";

// ------------------------------------------------------------- small servers

#[derive(Debug, Clone)]
pub struct Req {
    pub method: String,
    /// The path and the query.
    pub target: String,
    pub headers: BTreeMap<String, String>,
    pub body: Vec<u8>,
}

pub struct Resp {
    pub status: u16,
    pub body: Vec<u8>,
}

impl Resp {
    pub fn json(status: u16, body: &Value) -> Resp {
        Resp {
            status,
            body: serde_json::to_vec(body).unwrap(),
        }
    }
}

pub type Handler = Arc<dyn Fn(&Req) -> Resp + Send + Sync>;

/// Serves `handler` on a free loopback port, one request per connection, on
/// threads that live until the test process exits. Returns the address.
pub fn serve(handler: Handler) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let handler = handler.clone();
            std::thread::spawn(move || connection(stream, &*handler));
        }
    });
    addr
}

fn connection(stream: TcpStream, handler: &(dyn Fn(&Req) -> Resp + Send + Sync)) {
    let mut writer = stream.try_clone().unwrap();
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    if reader.read_line(&mut line).unwrap_or(0) == 0 {
        return;
    }
    let mut parts = line.split_whitespace();
    let method = parts.next().unwrap_or("").to_owned();
    let target = parts.next().unwrap_or("").to_owned();
    let mut headers = BTreeMap::new();
    loop {
        let mut header = String::new();
        if reader.read_line(&mut header).unwrap_or(0) == 0 {
            return;
        }
        let header = header.trim_end();
        if header.is_empty() {
            break;
        }
        if let Some((name, value)) = header.split_once(':') {
            headers.insert(name.trim().to_ascii_lowercase(), value.trim().to_owned());
        }
    }
    let length: usize = headers
        .get("content-length")
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    let mut body = vec![0; length];
    if reader.read_exact(&mut body).is_err() {
        return;
    }
    let response = handler(&Req {
        method,
        target,
        headers,
        body,
    });
    let reason = match response.status {
        200 => "OK",
        403 => "Forbidden",
        404 => "Not Found",
        _ => "Service Unavailable",
    };
    let head = format!(
        "HTTP/1.1 {} {reason}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
        response.status,
        response.body.len()
    );
    let _ = writer.write_all(head.as_bytes());
    let _ = writer.write_all(&response.body);
}

// -------------------------------------------------------------- fake OpenBao

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Mode {
    /// Answers.
    Up,
    /// Answers 503 to everything.
    Unavailable,
    /// Answers 403 to everything, as a backend does for credentials it refuses.
    Forbidden,
    /// Holds every request until the mode changes.
    Hang,
}

struct Version {
    fields: BTreeMap<String, String>,
    destroyed: bool,
    /// KV v2's `deletion_time`: empty, [`DELETED_AT`] or [`DELETES_AT`].
    deletion_time: &'static str,
}

/// The `deletion_time` of a version that [`Bao::soft_delete`] deleted: in the
/// past, with nanoseconds as OpenBao writes it.
const DELETED_AT: &str = "2021-06-01T12:34:56.789012345Z";
/// The `deletion_time` that [`Bao::delete_later`] gives a version: in the
/// future, so the version is still served.
const DELETES_AT: &str = "9999-01-01T00:00:00Z";

struct BaoState {
    mode: Mode,
    /// The versions of each path of the `secret` mount, oldest first.
    kv: BTreeMap<String, Vec<Version>>,
    /// Every request, as `METHOD target`.
    seen: Vec<String>,
}

/// A local server with the wire shape of OpenBao's KV v2 engine at the mount
/// `secret`, with token authentication.
pub struct Bao {
    addr: String,
    state: Arc<(Mutex<BaoState>, Condvar)>,
}

impl Bao {
    pub fn start() -> Bao {
        let state = Arc::new((
            Mutex::new(BaoState {
                mode: Mode::Up,
                kv: BTreeMap::new(),
                seen: Vec::new(),
            }),
            Condvar::new(),
        ));
        let shared = state.clone();
        let addr = serve(Arc::new(move |request: &Req| Bao::answer(&shared, request)));
        Bao { addr, state }
    }

    fn answer(state: &(Mutex<BaoState>, Condvar), request: &Req) -> Resp {
        let (mutex, changed) = state;
        let mut g = mutex.lock().unwrap();
        g.seen
            .push(format!("{} {}", request.method, request.target));
        let deadline = Instant::now() + Duration::from_secs(120);
        while g.mode == Mode::Hang {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                break;
            }
            g = changed.wait_timeout(g, left).unwrap().0;
        }
        if g.mode == Mode::Unavailable {
            return Resp::json(503, &json!({"errors": ["Vault is sealed"]}));
        }
        if g.mode == Mode::Forbidden {
            return Resp::json(403, &json!({"errors": ["permission denied"]}));
        }
        if request.headers.get("x-vault-token").map(String::as_str) != Some(BAO_TOKEN) {
            return Resp::json(403, &json!({"errors": ["permission denied"]}));
        }
        let (path, query) = request
            .target
            .split_once('?')
            .unwrap_or((request.target.as_str(), ""));
        if path == "/v1/auth/token/lookup-self" {
            return Resp::json(200, &json!({"data": {"ttl": 0, "renewable": false}}));
        }
        if let Some(secret) = path.strip_prefix("/v1/secret/metadata/") {
            let Some(versions) = g.kv.get(secret) else {
                return Resp::json(404, &json!({"errors": []}));
            };
            let listed: serde_json::Map<String, Value> = versions
                .iter()
                .enumerate()
                .map(|(i, v)| {
                    (
                        (i + 1).to_string(),
                        json!({"destroyed": v.destroyed, "deletion_time": v.deletion_time}),
                    )
                })
                .collect();
            return Resp::json(
                200,
                &json!({"data": {
                    "current_version": versions.len(),
                    "oldest_version": 1,
                    "versions": listed
                }}),
            );
        }
        if let Some(secret) = path.strip_prefix("/v1/secret/data/") {
            let Some(versions) = g.kv.get(secret) else {
                return Resp::json(404, &json!({"errors": []}));
            };
            let wanted: usize = query
                .strip_prefix("version=")
                .map_or(versions.len(), |v| v.parse().unwrap_or(0));
            let Some(version) = wanted.checked_sub(1).and_then(|i| versions.get(i)) else {
                return Resp::json(404, &json!({"errors": []}));
            };
            // OpenBao answers 404, with the metadata, for a version that is
            // destroyed or whose deletion time has passed.
            if version.destroyed || version.deletion_time == DELETED_AT {
                return Resp::json(
                    404,
                    &json!({"data": {"data": null, "metadata": {
                        "version": wanted, "destroyed": version.destroyed,
                        "deletion_time": version.deletion_time
                    }}}),
                );
            }
            return Resp::json(
                200,
                &json!({"data": {"data": version.fields, "metadata": {
                    "version": wanted, "destroyed": false,
                    "deletion_time": version.deletion_time
                }}}),
            );
        }
        Resp::json(404, &json!({"errors": []}))
    }

    /// Writes a new KV version of `secret/<path>` holding `field`; returns
    /// its number.
    pub fn put(&self, path: &str, field: &str, value: &str) -> usize {
        let mut g = self.state.0.lock().unwrap();
        let versions = g.kv.entry(path.to_owned()).or_default();
        versions.push(Version {
            fields: BTreeMap::from([(field.to_owned(), value.to_owned())]),
            destroyed: false,
            deletion_time: "",
        });
        versions.len()
    }

    /// `vault kv destroy -versions=N`: the value is gone for good.
    pub fn destroy(&self, path: &str, version: usize) {
        let mut g = self.state.0.lock().unwrap();
        let v = &mut g.kv.get_mut(path).unwrap()[version - 1];
        v.destroyed = true;
        v.fields.clear();
    }

    /// `vault kv delete -versions=N`: the version is no longer served, but
    /// the metadata still lists it, with its deletion time ([`DELETED_AT`]).
    pub fn soft_delete(&self, path: &str, version: usize) {
        self.state.0.lock().unwrap().kv.get_mut(path).unwrap()[version - 1].deletion_time =
            DELETED_AT;
    }

    /// `delete_version_after`: the version has a deletion time in the future
    /// ([`DELETES_AT`]) and is served until then.
    pub fn delete_later(&self, path: &str, version: usize) {
        self.state.0.lock().unwrap().kv.get_mut(path).unwrap()[version - 1].deletion_time =
            DELETES_AT;
    }

    pub fn set_mode(&self, mode: Mode) {
        self.state.0.lock().unwrap().mode = mode;
        self.state.1.notify_all();
    }

    /// How many requests so far had a target that contains `part`.
    pub fn count(&self, part: &str) -> usize {
        let g = self.state.0.lock().unwrap();
        g.seen.iter().filter(|s| s.contains(part)).count()
    }

    pub fn requests(&self) -> usize {
        self.state.0.lock().unwrap().seen.len()
    }

    /// The `[secrets.backends.bao]` table the daemon is given.
    pub fn config(&self, token_file: &Path) -> String {
        format!(
            "[secrets.backends.bao]\ntype = \"openbao\"\naddress = \"http://{}\"\n\
             allowed_refs = [\"secret/\"]\nauth = \"token\"\ntoken_file = {:?}\n",
            self.addr, token_file
        )
    }
}
