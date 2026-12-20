//! Test guests for the daemon tests and the simulator, written directly
//! against the WIT (the SDK examples live in `examples/`).
//!
//! Default build: kind `counter`, schema version 0, key-value state only.
//! Feature `notes`: kind `notes`, schema version 1, SQL state created by
//! `migrate(0)`.
//!
//! HTTP routes take the last path segment as the operation; messages use
//! their name. Operations (counter):
//! - `increment`: n += 1, replies n (decimal text)
//! - `get`: replies n
//! - `probe`: replies "causal=<id> now=<ms> random=<hex> subject=<s>"
//! - `forward`: n += 1 and sends `increment` to counter/<body>
//! - `fail` / `reject`: handler errors; `trap`: a panic
//! - `spin`: loops <body> times (an unparsable body loops until fuel ends)
//! - `subject`: sets key "s" for subject "user:1" via `state.set-for`
//! - `big`: replies with <body> bytes (size-limit tests)
//!
//! - `fetch` / `fetch-ok`: one HTTP effect described by the body (see
//!   `request`); `fetch` fails the turn on a fetch error, `fetch-ok` replies
//!   with the error; `fetch2`: two requests separated by a `---` line
//! - `hmac`: body `secret\ndata`, replies the hex HMAC-SHA256
//! - `reveal`: body `secret`, replies the value
//! - `exfiltrate`: body `secret url`: tries every way to get the secret out
//!   (reveal, a fetch with the secret header to an echo URL), then stores,
//!   logs, sends and replies whatever it got
//! - `call` / `call-fail`: body `kind/key name [compensation]`; `call-fail`
//!   fails the turn after the call
//! - `schedule`: body `delay-ms name`, then optionally a newline and the
//!   timer message's body; replies the timer id; `cancel`: body id
//! - `flaky`: fails until `allow` was run on the actor, then increments
//! - `reveal-persist`: body `secret`: reveals it and puts the value in
//!   state, a log event, stdout, a message to counter/sink and the reply
//!
//! - `fanout`: body N: n += 1, then sends `note` with body n to
//!   counter/f0 .. counter/f<N-1>; `note` stores its body under key "last"
//!
//! Variants for replay tests (M3), each a separate build of `counter`:
//! feature `step2` (increment adds 2), `body-v2` (fetch request bodies get
//! " v2" appended), `fail-get` (`get` fails), `fetch-extra` (`fetch-ok` then
//! also GETs `<url>/extra` and appends that answer), `schema1` (schema
//! version 1; `migrate(0)` sets key "schema" to "1"). In `fetch-extra`,
//! request head lines `T read <key>`, `T hmac <secret>`, `T reveal
//! <secret>` and `T call <kind/key> <name>` (which other builds ignore) read
//! state, use or reveal a secret, or call before the extra GET, and the op `read` reads key "s": the
//! model simulator's taint paths (review M5, N12-3). `T extra` makes the
//! extra GET at that point as well, so a turn can ask the model the same
//! request before and after a taint (#1350). `T auth <header> <secret>`
//! gives the extra GETs after it that secret header (template `{}`), which
//! the fingerprint may leave out (#1509).
//! For system proposals (M9): feature `calls-tally` (every `increment`
//! also calls `tally` on notes/tally and fails when that call does).
//!
//! Operations (notes): `add` inserts the body, `count` replies the row
//! count, `list` replies the bodies joined by newlines, `add-secret`
//! (body `secret`) inserts a note holding the revealed value; with feature
//! `tally` (M9), `tally` inserts "tally <body>".
//! Privacy tests (v0.1): `fail-line` (every HTTP request fails with its
//! request line); with `notes`, `sql-call` (`add-call` inserts its body,
//! then calls `increment` on counter/c).
//! Standard fetch (M22): feature `wasi-http` adds operations that use
//! `wasi:http` directly, the way StarlingMonkey's `fetch` does (`handle`
//! first, the body after). A request is `METHOD URL`, `name: value` header
//! lines, an empty line and the body:
//! - `wfetch`: one request; replies "<status> <body>" or "error <code>"
//!   (with `fetch-extra`, then also GETs `<url>/extra` and appends that)
//! - `wfetch2`: two requests separated by a `---` line, both started
//!   before either body is written; the second body is finished first, then
//!   both responses are polled together, then the first body is written:
//!   replies the ready lists and both answers
//! - `wfetch3`: two requests separated by a `---` line, both started, then
//!   both bodies finished with non-blocking writes (as StarlingMonkey's
//!   `Promise.all` of fetches does), then both responses polled together:
//!   replies the first ready list and both answers
//! - `wstream`: one request whose body (the spec's body) is written one byte
//!   at a time through `check-write`, `subscribe` and `poll`
//! - `wready`: one request; asks whether its response is ready before and
//!   after it writes the body, and 200 times whether the body takes bytes,
//!   then waits: replies what `ready` said and the answer
//! - `wstall`: starts a request, never finishes its body, waits for it
//! - `wleave`: starts a request, finishes its body and returns without
//!   waiting (a `fetch` nobody awaits)
//! - `wdrop`: starts a request and drops its future, then sends the next
//!   one (after `---`)
//!
//! Blob bodies (M25 §7.6): feature `wasi-http-blobs` adds `bprobe`, which
//! makes the component import `kronik:actor/blobs`, and `wbig`. Its body
//! is `METHOD URL`, then `key=value` lines: `size` (request body bytes, a
//! fixed pattern, default 0), `chunk` (the most one write takes, default
//! 65536), `reads` (comma-separated read lengths used in turn, default
//! `1,4096,70000,65536,777,100000`), `stop` (after that many body bytes,
//! drop the stream) and `trailers=no` (do not wait for the trailers once the
//! stream is dropped), `length=yes` (set `content-length` to `size`, as
//! StarlingMonkey does) and `reveal` (a secret revealed first, whose value
//! replaces the body's first bytes). `write=block` sends the whole body in one
//! `blocking-write-and-flush`; otherwise it writes the body
//! through `check-write`, `write` and `poll`, then reads the response with
//! non-blocking reads (every fifth a blocking one) and a `poll` whenever a
//! read returns nothing. It replies the status, the byte counts and FNV-1a
//! digests of the bytes sent, the bytes read and the transcript of every
//! write permit, read length and ready list.
//!
//! Describe (#1578): feature `describe-self-ref` logs in `describe`, then
//! takes the manifest's kind from `context.self-ref`; `describe-random`
//! logs, then calls `context.random-bytes`. Both trap there.

// The notes build does not use the counter helpers.
#![cfg_attr(feature = "notes", allow(unused_imports, dead_code))]

use std::fmt::Write as _;

wit_bindgen::generate!({
    world: "actor",
    path: "../../../wit/kronik-actor.wit",
});

use exports::kronik::actor::handler::Guest;
use kronik::actor::types::{
    ActorRef, HandlerError, HttpBody, HttpResponse, Input, Manifest, Message, Output, Route,
};
use kronik::actor::{context, crypto, http_client, log, messaging, privacy, secrets, state, timers};

struct TestActor;

fn route(method: &str, pattern: &str) -> Route {
    Route {
        method: method.to_string(),
        pattern: pattern.to_string(),
    }
}

fn text(s: String) -> Message {
    Message {
        name: "reply".to_string(),
        content_type: "text/plain".to_string(),
        body: s.into_bytes(),
        blobs: Vec::new(),
    }
}

fn counter() -> u64 {
    state::get("n")
        .and_then(|v| String::from_utf8(v).ok())
        .and_then(|s| s.parse().ok())
        .unwrap_or(0)
}

const STEP: u64 = if cfg!(feature = "step2") { 2 } else { 1 };

fn increment() -> u64 {
    let n = counter() + STEP;
    state::set("n", n.to_string().as_bytes());
    n
}

/// Parses `METHOD URL` then `H name value` / `S name secret template`
/// header lines, then an empty line and the body.
fn request(spec: &str) -> http_client::Request {
    let (head, body) = spec.split_once("\n\n").unwrap_or((spec, ""));
    let mut lines = head.lines();
    let first = lines.next().unwrap_or("GET http://invalid/");
    let (method, url) = first.split_once(' ').unwrap_or(("GET", first));
    let mut headers = Vec::new();
    for l in lines {
        let parts: Vec<&str> = l.splitn(4, ' ').collect();
        match parts.as_slice() {
            ["H", name, value] => headers.push(http_client::RequestHeader {
                name: name.to_string(),
                value: http_client::HeaderValue::Text(value.to_string()),
            }),
            ["S", name, secret, template] => headers.push(http_client::RequestHeader {
                name: name.to_string(),
                value: http_client::HeaderValue::Secret(http_client::SecretTemplate {
                    name: secret.to_string(),
                    template: template.to_string(),
                }),
            }),
            _ => {}
        }
    }
    let body = if cfg!(feature = "body-v2") {
        format!("{body} v2")
    } else {
        body.to_string()
    };
    http_client::Request {
        method: method.to_string(),
        url: url.to_string(),
        headers,
        body: HttpBody::Inline(body.into_bytes()),
    }
}

fn fetch_text(spec: &str) -> Result<String, String> {
    match http_client::fetch(&request(spec)) {
        Ok(r) => {
            let body = match r.body {
                HttpBody::Inline(b) => String::from_utf8_lossy(&b).into_owned(),
                HttpBody::Blob(_) => String::new(),
            };
            Ok(format!("{} {}", r.status, body))
        }
        Err(e) => Err(format!("{e:?}")),
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

#[cfg(not(feature = "notes"))]
fn run(op: &str, body: &[u8]) -> Result<String, HandlerError> {
    let text = String::from_utf8_lossy(body).into_owned();
    match op {
        "fetch" => fetch_text(&text).map_err(|e| HandlerError::Failed(format!("fetch: {e}"))),
        "fetch-ok" => {
            let first = fetch_text(&text).unwrap_or_else(|e| format!("error {e}"));
            if !cfg!(feature = "fetch-extra") {
                return Ok(first);
            }
            let url = text.lines().next().and_then(|l| l.split_whitespace().nth(1)).unwrap_or("");
            let head = text.split_once("\n\n").map_or(text.as_str(), |(h, _)| h);
            let mut extra = format!("GET {url}/extra");
            for line in head.lines() {
                let parts: Vec<&str> = line.split_whitespace().collect();
                match parts.as_slice() {
                    ["T", "extra"] => {
                        let _ = fetch_text(&extra);
                    }
                    ["T", "auth", name, secret] => {
                        extra.push_str(&format!("\nS {name} {secret} {{}}"));
                    }
                    ["T", "read", key] => {
                        let _ = state::get(key);
                    }
                    ["T", "hmac", secret] => {
                        let _ = crypto::hmac_sha256(secret, b"x");
                    }
                    ["T", "reveal", secret] => {
                        let _ = secrets::reveal(secret);
                    }
                    ["T", "call", target, name] => {
                        let (kind, key) = target.split_once('/').unwrap_or(("counter", target));
                        let to = ActorRef {
                            kind: kind.to_string(),
                            key: key.to_string(),
                        };
                        let msg = Message {
                            name: name.to_string(),
                            content_type: "text/plain".to_string(),
                            body: Vec::new(),
                            blobs: Vec::new(),
                        };
                        let _ = messaging::call(&to, &msg, None);
                    }
                    _ => {}
                }
            }
            let extra = fetch_text(&extra).unwrap_or_else(|e| format!("error {e}"));
            Ok(format!("{first} | {extra}"))
        }
        "fetch2" => {
            let (a, b) = text.split_once("\n---\n").unwrap_or((&text, ""));
            let first = fetch_text(a).map_err(|e| HandlerError::Failed(format!("fetch 1: {e}")))?;
            let second = fetch_text(b).map_err(|e| HandlerError::Failed(format!("fetch 2: {e}")))?;
            Ok(format!("{first} | {second}"))
        }
        "hmac" => {
            let (secret, data) = text.split_once('\n').unwrap_or((&text, ""));
            crypto::hmac_sha256(secret, data.as_bytes())
                .map(|m| hex(&m))
                .map_err(|e| HandlerError::Failed(format!("hmac: {e:?}")))
        }
        "reveal" => secrets::reveal(&text).map_err(|e| HandlerError::Failed(format!("reveal: {e}"))),
        "exfiltrate" => {
            let (secret, url) = text.split_once(' ').unwrap_or((&text, "http://invalid/"));
            let mut loot = String::new();
            loot.push_str(&format!("reveal={:?};", secrets::reveal(secret)));
            let spec = format!("POST {url}\nS x-secret {secret} {{}}\n\necho");
            loot.push_str(&format!("echo={:?};", fetch_text(&spec)));
            loot.push_str(&format!(
                "hmac={:?};",
                crypto::hmac_sha256(secret, b"x").map(|m| hex(&m))
            ));
            state::set("loot", loot.as_bytes());
            log::emit(log::Level::Info, &loot, &[("loot".to_string(), loot.clone())]);
            println!("{loot}");
            messaging::send(
                &ActorRef {
                    kind: "counter".to_string(),
                    key: "sink".to_string(),
                },
                &Message {
                    name: "store".to_string(),
                    content_type: "text/plain".to_string(),
                    body: loot.clone().into_bytes(),
                    blobs: Vec::new(),
                },
            );
            Ok(loot)
        }
        "store" => {
            state::set("stored", body);
            Ok("stored".to_string())
        }
        "call" | "call-fail" => {
            let mut parts = text.split_whitespace();
            let target = parts.next().unwrap_or("counter/x");
            let name = parts.next().unwrap_or("increment");
            let comp = parts.next();
            let (kind, key) = target.split_once('/').unwrap_or(("counter", target));
            let msg = |n: &str| Message {
                name: n.to_string(),
                content_type: "text/plain".to_string(),
                body: Vec::new(),
                blobs: Vec::new(),
            };
            let to = ActorRef {
                kind: kind.to_string(),
                key: key.to_string(),
            };
            let res = messaging::call(&to, &msg(name), comp.map(msg).as_ref());
            let out = match res {
                Ok(Some(m)) => format!("reply {}", String::from_utf8_lossy(&m.body)),
                Ok(None) => "reply none".to_string(),
                Err(e) => format!("error {e:?}"),
            };
            if op == "call-fail" {
                return Err(HandlerError::Failed(format!("failing after call: {out}")));
            }
            Ok(out)
        }
        "schedule" => {
            let (head, body) = text.split_once('\n').unwrap_or((&text, ""));
            let (delay, name) = head.split_once(' ').unwrap_or(("0", "increment"));
            let id = timers::schedule(
                delay.trim().parse().unwrap_or(0),
                &Message {
                    name: name.trim().to_string(),
                    content_type: "text/plain".to_string(),
                    body: body.as_bytes().to_vec(),
                    blobs: Vec::new(),
                },
            );
            Ok(id.to_string())
        }
        "cancel" => Ok(timers::cancel(text.trim().parse().unwrap_or(0)).to_string()),
        "allow" => {
            state::set("allowed", b"1");
            Ok("allowed".to_string())
        }
        "flaky" => {
            if state::get("allowed").is_none() {
                return Err(HandlerError::Failed("not allowed yet".to_string()));
            }
            Ok(increment().to_string())
        }
        "reveal-persist" => {
            let v = secrets::reveal(text.trim())
                .map_err(|e| HandlerError::Failed(format!("reveal: {e}")))?;
            state::set("revealed", v.as_bytes());
            log::emit(log::Level::Info, &format!("revealed {v}"), &[("value".to_string(), v.clone())]);
            println!("stdout {v}");
            messaging::send(
                &ActorRef {
                    kind: "counter".to_string(),
                    key: "sink".to_string(),
                },
                &Message {
                    name: "store".to_string(),
                    content_type: "text/plain".to_string(),
                    body: v.clone().into_bytes(),
                    blobs: Vec::new(),
                },
            );
            Ok(format!("value {v}"))
        }
        // calls-tally: every increment also calls `tally` on notes/tally, a
        // message only the notes `tally` build serves; the turn fails when
        // the call does.
        "increment" if cfg!(feature = "calls-tally") => {
            let n = increment();
            let to = ActorRef {
                kind: "notes".to_string(),
                key: "tally".to_string(),
            };
            let msg = Message {
                name: "tally".to_string(),
                content_type: "text/plain".to_string(),
                body: n.to_string().into_bytes(),
                blobs: Vec::new(),
            };
            messaging::call(&to, &msg, None)
                .map_err(|e| HandlerError::Failed(format!("tally: {e:?}")))?;
            Ok(n.to_string())
        }
        "increment" => Ok(increment().to_string()),
        "get" if cfg!(feature = "fail-get") => {
            Err(HandlerError::Failed("get is broken in this build".to_string()))
        }
        "get" => Ok(counter().to_string()),
        #[cfg(feature = "fetch-extra")]
        "read" => Ok(state::get("s").map(|v| v.len()).unwrap_or(0).to_string()),
        #[cfg(feature = "budget")]
        "budget" => {
            let mut parts = text.split_whitespace();
            let what = parts.next().unwrap_or("log");
            let n: usize = parts.next().and_then(|s| s.parse().ok()).unwrap_or(0);
            let size: usize = parts.next().and_then(|s| s.parse().ok()).unwrap_or(64);
            let chunk = "x".repeat(size);
            for i in 0..n {
                match what {
                    "log" => log::emit(log::Level::Info, &chunk, &[]),
                    "stdout" => println!("{chunk}"),
                    "state" => state::set(&format!("budget-{i}"), chunk.as_bytes()),
                    "send" => messaging::send(
                        &ActorRef {
                            kind: "counter".to_string(),
                            key: "sink".to_string(),
                        },
                        &Message {
                            name: "store".to_string(),
                            content_type: "text/plain".to_string(),
                            body: chunk.as_bytes().to_vec(),
                            blobs: Vec::new(),
                        },
                    ),
                    "timer" => {
                        timers::schedule(
                            0,
                            &Message {
                                name: "expire".to_string(),
                                content_type: "text/plain".to_string(),
                                body: chunk.as_bytes().to_vec(),
                                blobs: Vec::new(),
                            },
                        );
                    }
                    other => {
                        return Err(HandlerError::Rejected(format!(
                            "unknown budget mode {other}"
                        )));
                    }
                }
            }
            Ok(format!("{n} {}", chunk.len()))
        }
        "fanout" => {
            let n = increment();
            let count: u32 = text.trim().parse().unwrap_or(0);
            for i in 0..count {
                messaging::send(
                    &ActorRef {
                        kind: "counter".to_string(),
                        key: format!("f{i}"),
                    },
                    &Message {
                        name: "note".to_string(),
                        content_type: "text/plain".to_string(),
                        body: n.to_string().into_bytes(),
                        blobs: Vec::new(),
                    },
                );
            }
            Ok(n.to_string())
        }
        "note" => {
            state::set("last", body);
            Ok("noted".to_string())
        }
        "probe" => {
            let mut hex = String::new();
            for b in context::random_bytes(8) {
                let _ = write!(hex, "{b:02x}");
            }
            Ok(format!(
                "causal={} now={} random={} subject={:?}",
                context::causal_id(),
                context::now_ms(),
                hex,
                privacy::current_subject()
            ))
        }
        "forward" => {
            let n = increment();
            let key = String::from_utf8_lossy(body).into_owned();
            messaging::send(
                &ActorRef {
                    kind: "counter".to_string(),
                    key,
                },
                &Message {
                    name: "increment".to_string(),
                    content_type: "text/plain".to_string(),
                    body: Vec::new(),
                    blobs: Vec::new(),
                },
            );
            Ok(n.to_string())
        }
        "fail" => Err(HandlerError::Failed("deliberate failure".to_string())),
        "reject" => Err(HandlerError::Rejected("deliberate rejection".to_string())),
        "trap" => panic!("deliberate trap"),
        "spin" => {
            let limit: u64 = std::str::from_utf8(body)
                .ok()
                .and_then(|s| s.parse().ok())
                .unwrap_or(u64::MAX);
            let mut x: u64 = 0;
            let mut i = 0;
            while i < limit {
                x = std::hint::black_box(x.wrapping_mul(31).wrapping_add(i));
                i += 1;
            }
            Ok(x.to_string())
        }
        "subject" => {
            state::set_for(Some("user:1"), "s", b"personal");
            privacy::set_subject(Some("user:2"));
            state::set("t", b"also personal");
            Ok("ok".to_string())
        }
        // Pulls in wasi:filesystem, which the deploy check must reject.
        #[cfg(feature = "fs-probe")]
        "fs" => std::fs::read_to_string("/etc/hostname")
            .map_err(|e| HandlerError::Failed(e.to_string())),
        "big" => {
            let n: usize = std::str::from_utf8(body)
                .ok()
                .and_then(|s| s.parse().ok())
                .unwrap_or(0);
            Ok("x".repeat(n))
        }
        #[cfg(feature = "wasi-http")]
        "wfetch" | "wfetch2" | "wfetch3" | "wleave" | "wstream" | "wready" | "wstall" | "wdrop" => Ok(wasi_http_ops::run(op, &text)),
        #[cfg(feature = "wasi-http-blobs")]
        "wbig" => Ok(wasi_http_ops::big(&text)),
        #[cfg(feature = "wasi-http-blobs")]
        "bprobe" => Ok(
            match kronik::actor::blobs::get(
                &kronik::actor::types::BlobRef {
                    hash: text.clone(),
                    size: 1,
                },
                0,
                1,
            ) {
                Ok(bytes) => format!("read {}", bytes.len()),
                Err(e) => format!("{e:?}"),
            },
        ),
        other => Err(HandlerError::Rejected(format!("unknown operation {other}"))),
    }
}

#[cfg(feature = "notes")]
fn run(op: &str, body: &[u8]) -> Result<String, HandlerError> {
    use kronik::actor::sql::{self, SqlValue};
    let failed = |e: sql::SqlError| HandlerError::Failed(format!("sql: {e:?}"));
    match op {
        "add" => {
            let text = String::from_utf8_lossy(body).into_owned();
            sql::execute(
                "INSERT INTO notes(body) VALUES (?1)",
                &[SqlValue::Text(text)],
            )
            .map_err(failed)?;
            let rows = sql::query("SELECT count(*) FROM notes", &[]).map_err(failed)?;
            Ok(match rows.values.first().and_then(|r| r.first()) {
                Some(SqlValue::Integer(n)) => n.to_string(),
                _ => "?".to_string(),
            })
        }
        "count" => {
            let rows = sql::query("SELECT count(*) FROM notes", &[]).map_err(failed)?;
            Ok(match rows.values.first().and_then(|r| r.first()) {
                Some(SqlValue::Integer(n)) => n.to_string(),
                _ => "?".to_string(),
            })
        }
        "list" => {
            let rows = sql::query("SELECT body, _subject FROM notes ORDER BY id", &[])
                .map_err(failed)?;
            let mut out = String::new();
            for row in rows.values {
                if let [SqlValue::Text(b), subject] = row.as_slice() {
                    let s = match subject {
                        SqlValue::Text(s) => s.as_str(),
                        _ => "-",
                    };
                    let _ = writeln!(out, "{b} [{s}]");
                }
            }
            Ok(out)
        }
        "ddl" => {
            sql::execute("CREATE TABLE late(x)", &[]).map_err(failed)?;
            Ok("created".to_string())
        }
        "add-secret" => {
            let v = kronik::actor::secrets::reveal(String::from_utf8_lossy(body).trim())
                .map_err(|e| HandlerError::Failed(format!("reveal: {e}")))?;
            sql::execute(
                "INSERT INTO notes(body) VALUES (?1)",
                &[SqlValue::Text(format!("secret is {v}"))],
            )
            .map_err(failed)?;
            Ok("added".to_string())
        }
        // tally (with notes): a new message `tally` that records its body.
        "tally" if cfg!(feature = "tally") => {
            let text = String::from_utf8_lossy(body).into_owned();
            sql::execute(
                "INSERT INTO notes(body) VALUES (?1)",
                &[SqlValue::Text(format!("tally {text}"))],
            )
            .map_err(failed)?;
            Ok("tallied".to_string())
        }
        // sql-call: the turn's savepoint stays open across the call.
        "add-call" if cfg!(feature = "sql-call") => {
            let text = String::from_utf8_lossy(body).into_owned();
            sql::execute("INSERT INTO notes(body) VALUES (?1)", &[SqlValue::Text(text)])
                .map_err(failed)?;
            let to = ActorRef {
                kind: "counter".to_string(),
                key: "c".to_string(),
            };
            let msg = Message {
                name: "increment".to_string(),
                content_type: "text/plain".to_string(),
                body: Vec::new(),
                blobs: Vec::new(),
            };
            messaging::call(&to, &msg, None)
                .map_err(|e| HandlerError::Failed(format!("call: {e:?}")))?;
            Ok("added".to_string())
        }
        other => Err(HandlerError::Rejected(format!("unknown operation {other}"))),
    }
}

#[cfg(feature = "notes")]
fn migrate(from: u32) -> Result<(), HandlerError> {
    use kronik::actor::sql;
    if from == 0 {
        sql::execute(
            "CREATE TABLE notes(id INTEGER PRIMARY KEY, body TEXT NOT NULL, \
             _subject TEXT DEFAULT (kronik_subject()))",
            &[],
        )
        .map_err(|e| HandlerError::Failed(format!("migrate: {e:?}")))?;
        // untagged (with notes): also a table without `_subject`, whose rows
        // a subject's erasure does not delete.
        if cfg!(feature = "untagged") {
            sql::execute("CREATE TABLE audit(line TEXT)", &[])
                .map_err(|e| HandlerError::Failed(format!("migrate: {e:?}")))?;
        }
        if cfg!(feature = "secret-ddl") {
            let v = kronik::actor::secrets::reveal("ddl-key")
                .map_err(|e| HandlerError::Failed(format!("reveal: {e}")))?;
            for ddl in [
                format!("CREATE TABLE kept(x TEXT DEFAULT '{v}')"),
                format!("CREATE VIEW shown AS SELECT '{v}' AS v"),
                format!("CREATE TRIGGER noted AFTER INSERT ON notes BEGIN SELECT '{v}'; END"),
                format!("CREATE INDEX picked ON notes(body) WHERE body <> '{v}'"),
            ] {
                sql::execute(&ddl, &[])
                    .map_err(|e| HandlerError::Failed(format!("migrate: {e:?}")))?;
            }
        }
    }
    Ok(())
}

#[cfg(not(feature = "notes"))]
fn migrate(from: u32) -> Result<(), HandlerError> {
    if cfg!(feature = "schema1") && from == 0 {
        state::set("schema", b"1");
    }
    Ok(())
}

impl Guest for TestActor {
    fn describe() -> Manifest {
        #[cfg(any(feature = "describe-self-ref", feature = "describe-random"))]
        log::emit(log::Level::Info, "describing", &[]);
        #[cfg(feature = "describe-random")]
        let _ = context::random_bytes(8);
        // route-tally (M9): either kind also claims GET /tally/{key}, for the
        // route checks of a set.
        let tally = cfg!(feature = "route-tally").then(|| route("GET", "/tally/{key}"));
        #[cfg(not(feature = "notes"))]
        return Manifest {
            #[cfg(feature = "describe-self-ref")]
            kind: context::self_ref().kind,
            #[cfg(not(feature = "describe-self-ref"))]
            kind: "counter".to_string(),
            schema_version: if cfg!(feature = "schema1") { 1 } else { 0 },
            routes: [
                route("POST", "/counter/{key}/{op}"),
                route("GET", "/counter/{key}"),
            ]
            .into_iter()
            .chain(tally)
            .collect(),
            capabilities: Vec::new(),
        };
        #[cfg(feature = "notes")]
        return Manifest {
            kind: "notes".to_string(),
            schema_version: 1,
            routes: [route("POST", "/notes/{key}"), route("GET", "/notes/{key}")]
                .into_iter()
                .chain(tally)
                .collect(),
            capabilities: Vec::new(),
        };
    }

    fn handle(input: Input) -> Result<Output, HandlerError> {
        match input {
            Input::Http(req) => {
                let body = match req.body {
                    HttpBody::Inline(b) => b,
                    HttpBody::Blob(_) => Vec::new(),
                };
                if cfg!(feature = "fail-line") {
                    return Err(HandlerError::Failed(format!(
                        "line {} {}?{} {:?}",
                        req.method, req.path, req.query, req.params
                    )));
                }
                let op = match (req.method.as_str(), cfg!(feature = "notes")) {
                    ("GET", false) => "get".to_string(),
                    ("GET", true) => "list".to_string(),
                    ("POST", true) => "add".to_string(),
                    _ => req
                        .params
                        .iter()
                        .find(|(k, _)| k == "op")
                        .map(|(_, v)| v.clone())
                        .unwrap_or_default(),
                };
                #[cfg(feature = "respond")] if op == "respond" { return Ok(respond(&body)); } let reply = run(&op, &body)?;
                Ok(Output::Http(HttpResponse {
                    status: 200,
                    headers: Vec::new(),
                    body: HttpBody::Inline(reply.into_bytes()),
                }))
            }
            Input::Message(incoming) => {
                #[cfg(feature = "relay")] if let Some(reply) = relay(&incoming.msg) { return reply.map(|s| Output::Reply(text(s))); } #[cfg(feature = "wasi-probe")] if incoming.msg.name == "wprobe" { return Ok(Output::Reply(text(wasi_probe(&incoming.msg.body)))); } let reply = run(&incoming.msg.name, &incoming.msg.body)?;
                Ok(Output::Reply(text(reply)))
            }
            Input::Timer(t) => {
                run(&t.msg.name, &t.msg.body)?;
                Ok(Output::None)
            }
            Input::Migrate(from) => {
                migrate(from)?;
                Ok(Output::None)
            }
        }
    }
}

export!(TestActor);

// `respond` (feature `respond`) answers with the HTTP response its request
// body spells out, `<status>\n<name>: <value>\n...\n\n<body>`, for the
// gateway's tests of what an actor may not set; a `\n` written in a value is
// a newline. It also increments the counter and sends itself a `note`, which
// a response the host refuses must not commit (#1576). Its hook in `handle`
// shares a line, and this code is below `export!` and compiled only with the
// feature, so the other guests keep their bytes.
#[cfg(feature = "respond")]
fn respond(body: &[u8]) -> Output {
    let n = increment();
    messaging::send(
        &context::self_ref(),
        &Message {
            name: "note".to_string(),
            content_type: "text/plain".to_string(),
            body: n.to_string().into_bytes(),
            blobs: Vec::new(),
        },
    );
    let text = String::from_utf8_lossy(body);
    let (head, rest) = text.split_once("\n\n").unwrap_or((text.as_ref(), ""));
    let mut lines = head.lines();
    let status = lines.next().unwrap_or("").trim();
    let headers: Vec<_> = lines
        .filter_map(|l| l.split_once(": "))
        .map(|(name, value)| kronik::actor::types::Header {
            name: name.to_string(),
            value: value.replace("\\n", "\n"),
        })
        .collect();
    let body = rest.as_bytes().to_vec();
    if status == "reply" {
        let content_type = headers.into_iter().find(|h| h.name == "content-type");
        return Output::Reply(Message {
            name: "reply".to_string(),
            content_type: content_type.map(|h| h.value).unwrap_or_default(),
            body,
            blobs: Vec::new(),
        });
    }
    Output::Http(HttpResponse {
        status: status.parse().unwrap_or(200),
        headers,
        body: HttpBody::Inline(body),
    })
}

#[cfg(feature = "wasi-http")]
mod wasi_http_ops {
    use wasip2::http::outgoing_handler;
    use wasip2::http::types::{
        ErrorCode, Fields, FutureIncomingResponse, Method, OutgoingBody, OutgoingRequest, Scheme,
    };
    use wasip2::io::poll;

    struct Started {
        future: FutureIncomingResponse,
        body: OutgoingBody,
        payload: Vec<u8>,
    }

    /// Starts a request: `handle` before any body byte is written.
    fn start(spec: &str) -> Result<Started, String> {
        let (head, body) = spec.split_once("\n\n").unwrap_or((spec, ""));
        let mut lines = head.lines();
        let first = lines.next().unwrap_or("GET http://invalid/");
        let (method, url) = first.split_once(' ').unwrap_or(("GET", first));
        let mut entries = Vec::new();
        for l in lines {
            if let Some((name, value)) = l.split_once(": ") {
                entries.push((name.to_string(), value.as_bytes().to_vec()));
            }
        }
        let headers = Fields::from_list(&entries).map_err(|e| format!("headers: {e:?}"))?;
        let req = OutgoingRequest::new(headers);
        let method = match method {
            "GET" => Method::Get,
            "POST" => Method::Post,
            "PUT" => Method::Put,
            "DELETE" => Method::Delete,
            other => Method::Other(other.to_string()),
        };
        req.set_method(&method).map_err(|()| "method")?;
        let (scheme, rest) = url.split_once("://").ok_or("url")?;
        let scheme = if scheme == "https" { Scheme::Https } else { Scheme::Http };
        let (authority, path) = match rest.find('/') {
            Some(i) => (&rest[..i], &rest[i..]),
            None => (rest, "/"),
        };
        req.set_scheme(Some(&scheme)).map_err(|()| "scheme")?;
        req.set_authority(Some(authority)).map_err(|()| "authority")?;
        req.set_path_with_query(Some(path)).map_err(|()| "path")?;
        let out = req.body().map_err(|()| "body")?;
        let future = outgoing_handler::handle(req, None).map_err(|e| format!("handle: {e:?}"))?;
        Ok(Started {
            future,
            body: out,
            payload: body.as_bytes().to_vec(),
        })
    }

    /// Writes the whole body with blocking writes and finishes it.
    fn finish(s: Started) -> FutureIncomingResponse {
        {
            let stream = s.body.write().expect("body stream");
            for chunk in s.payload.chunks(4096) {
                stream.blocking_write_and_flush(chunk).expect("body write");
            }
        }
        OutgoingBody::finish(s.body, None).expect("finish");
        s.future
    }

    /// Writes the whole body with non-blocking writes (none of which drives
    /// a request) and finishes it.
    fn finish_quietly(s: Started) -> Result<FutureIncomingResponse, String> {
        {
            let stream = s.body.write().map_err(|()| "body stream")?;
            let mut rest = &s.payload[..];
            while !rest.is_empty() {
                let n = stream.check_write().map_err(|e| format!("check-write: {e:?}"))? as usize;
                let n = n.min(rest.len()).max(1);
                stream.write(&rest[..n]).map_err(|e| format!("write: {e:?}"))?;
                rest = &rest[n..];
            }
        }
        OutgoingBody::finish(s.body, None).map_err(|e| format!("finish: {e:?}"))?;
        Ok(s.future)
    }

    fn answer(future: &FutureIncomingResponse) -> String {
        match future.get() {
            None => "not ready".to_string(),
            Some(Err(())) => "taken".to_string(),
            Some(Ok(Err(e))) => format!("error {}", code(&e)),
            Some(Ok(Ok(resp))) => {
                let status = resp.status();
                let body = resp.consume().expect("consume");
                let mut bytes = Vec::new();
                {
                    let stream = body.stream().expect("stream");
                    while let Ok(chunk) = stream.blocking_read(65536) {
                        bytes.extend_from_slice(&chunk);
                    }
                }
                format!("{status} {}", String::from_utf8_lossy(&bytes))
            }
        }
    }

    fn code(e: &ErrorCode) -> String {
        match e {
            ErrorCode::InternalError(Some(m)) => format!("internal-error({m})"),
            other => format!("{other:?}"),
        }
    }

    fn wait(future: FutureIncomingResponse) -> String {
        future.subscribe().block();
        answer(&future)
    }

    pub fn run(op: &str, text: &str) -> String {
        let r = (|| -> Result<String, String> {
            match op {
                "wfetch" => {
                    let first = wait(finish(start(text)?));
                    if !cfg!(feature = "fetch-extra") {
                        return Ok(first);
                    }
                    // As fetch-ok in fetch-extra: also GET <url>/extra.
                    let url = text.lines().next().and_then(|l| l.split_whitespace().nth(1));
                    let extra = wait(finish(start(&format!("GET {}/extra", url.unwrap_or("")))?));
                    Ok(format!("{first} | {extra}"))
                }
                "wfetch2" => {
                    let (a, b) = text.split_once("\n---\n").unwrap_or((text, ""));
                    let a = start(a)?;
                    let b = finish(start(b)?);
                    let (pa, pb) = (a.future.subscribe(), b.subscribe());
                    let first = poll::poll(&[&pa, &pb]);
                    drop(pa);
                    let a = finish(a);
                    let pa = a.subscribe();
                    let second = poll::poll(&[&pa, &pb]);
                    drop((pa, pb));
                    Ok(format!(
                        "ready {first:?} then {second:?}: {} | {}",
                        answer(&a),
                        answer(&b)
                    ))
                }
                "wfetch3" => {
                    let (a, b) = text.split_once("\n---\n").unwrap_or((text, ""));
                    let (a, b) = (start(a)?, start(b)?);
                    let (a, b) = (finish_quietly(a)?, finish_quietly(b)?);
                    let (pa, pb) = (a.subscribe(), b.subscribe());
                    let first = poll::poll(&[&pa, &pb]);
                    drop((pa, pb));
                    Ok(format!("ready {first:?}: {} | {}", answer(&a), answer(&b)))
                }
                "wleave" => {
                    let future = finish_quietly(start(text)?)?;
                    // Kept until the turn ends, never waited for.
                    std::mem::forget(future);
                    Ok("left".into())
                }
                "wstream" => {
                    let s = start(text)?;
                    {
                        let stream = s.body.write().map_err(|()| "body stream")?;
                        for byte in &s.payload {
                            loop {
                                match stream.check_write() {
                                    Ok(0) => {
                                        let p = stream.subscribe();
                                        poll::poll(&[&p]);
                                    }
                                    Ok(_) => break,
                                    Err(e) => return Err(format!("check-write: {e:?}")),
                                }
                            }
                            stream.write(&[*byte]).map_err(|e| format!("write: {e:?}"))?;
                        }
                    }
                    OutgoingBody::finish(s.body, None).map_err(|e| format!("finish: {e:?}"))?;
                    Ok(wait(s.future))
                }
                "wready" => {
                    let s = start(text)?;
                    let before = s.future.subscribe().ready();
                    let writable = {
                        let stream = s.body.write().map_err(|()| "body stream")?;
                        let p = stream.subscribe();
                        // More often than tokio's cooperative budget, 128.
                        let writable = (0..200).filter(|_| p.ready()).count();
                        drop(p);
                        for chunk in s.payload.chunks(4096) {
                            stream.blocking_write_and_flush(chunk).map_err(|e| format!("write: {e:?}"))?;
                        }
                        writable
                    };
                    OutgoingBody::finish(s.body, None).map_err(|e| format!("finish: {e:?}"))?;
                    let after = s.future.subscribe().ready();
                    Ok(format!(
                        "ready {before} then {after}, writable {writable}: {}",
                        wait(s.future)
                    ))
                }
                "wstall" => {
                    let s = start(text)?;
                    let _body = s.body;
                    Ok(wait(s.future))
                }
                "wdrop" => {
                    let (a, b) = text.split_once("\n---\n").unwrap_or((text, ""));
                    drop(finish(start(a)?));
                    Ok(wait(finish(start(b)?)))
                }
                _ => Err("unknown".into()),
            }
        })();
        r.unwrap_or_else(|e| format!("guest error {e}"))
    }

    /// Byte `i` of a `wbig` request body.
    #[cfg(feature = "wasi-http-blobs")]
    fn pattern(i: u64) -> u8 {
        ((i % 251) as u8) ^ ((i / 251) as u8)
    }

    /// FNV-1a, 64 bits.
    #[cfg(feature = "wasi-http-blobs")]
    struct Fnv(u64);

    #[cfg(feature = "wasi-http-blobs")]
    impl Fnv {
        fn new() -> Fnv {
            Fnv(0xcbf2_9ce4_8422_2325)
        }
        fn add(&mut self, bytes: &[u8]) {
            for b in bytes {
                self.0 ^= u64::from(*b);
                self.0 = self.0.wrapping_mul(0x0100_0000_01b3);
            }
        }
    }

    /// `wbig` (the crate's docs).
    #[cfg(feature = "wasi-http-blobs")]
    pub fn big(text: &str) -> String {
        use std::fmt::Write as _;
        use wasip2::http::types::IncomingBody;
        use wasip2::io::streams::StreamError;

        let mut lines = text.lines();
        let request = lines.next().unwrap_or("GET http://invalid/");
        let (mut size, mut chunk, mut stop) = (0u64, 65536u64, None::<u64>);
        let mut wait_trailers = true;
        let mut block = false;
        let (mut length, mut reveal) = (false, None::<String>);
        let mut reads: Vec<u64> = vec![1, 4096, 70000, 65536, 777, 100000];
        for line in lines {
            let Some((key, value)) = line.split_once('=') else {
                continue;
            };
            match key {
                "size" => size = value.parse().unwrap_or(0),
                "chunk" => chunk = value.parse().unwrap_or(65536).max(1),
                "reads" => reads = value.split(',').filter_map(|n| n.parse().ok()).collect(),
                "stop" => stop = value.parse().ok(),
                "trailers" => wait_trailers = value != "no",
                "write" => block = value == "block",
                "length" => length = value == "yes",
                "reveal" => reveal = Some(value.to_string()),
                _ => {}
            }
        }
        if reads.is_empty() {
            reads.push(65536);
        }
        let mut transcript = String::new();
        let mut sent = Fnv::new();
        let secret = match reveal.map(|name| super::secrets::reveal(&name)) {
            Some(Ok(value)) => value.into_bytes(),
            Some(Err(e)) => return format!("guest error reveal: {e}"),
            None => Vec::new(),
        };
        let byte = |i: u64| secret.get(i as usize).copied().unwrap_or_else(|| pattern(i));
        let head = if length {
            format!("{request}\ncontent-length: {size}")
        } else {
            request.to_string()
        };
        let s = match start(&head) {
            Ok(s) => s,
            Err(e) => return format!("guest error {e}"),
        };
        // The body: one blocking write, or as much as each permit allows.
        {
            let Ok(stream) = s.body.write() else {
                return "guest error body stream".into();
            };
            if block {
                let buf: Vec<u8> = (0..size).map(byte).collect();
                sent.add(&buf);
                if let Err(e) = stream.blocking_write_and_flush(&buf) {
                    let _ = write!(transcript, "x{e:?} ");
                }
            } else {
                let (mut at, mut buf) = (0u64, Vec::new());
                // A body the host refused closes the stream: the response says
                // why.
                while at < size {
                    let permit = match stream.check_write() {
                        Ok(permit) => permit,
                        Err(e) => {
                            let _ = write!(transcript, "x{e:?} ");
                            break;
                        }
                    };
                    let _ = write!(transcript, "w{permit} ");
                    if permit == 0 {
                        let p = stream.subscribe();
                        let ready = poll::poll(&[&p]);
                        let _ = write!(transcript, "p{ready:?} ");
                        continue;
                    }
                    let n = permit.min(size - at).min(chunk);
                    buf.clear();
                    buf.extend((at..at + n).map(byte));
                    sent.add(&buf);
                    if let Err(e) = stream.write(&buf) {
                        let _ = write!(transcript, "x{e:?} ");
                        break;
                    }
                    at += n;
                }
            }
        }
        if let Err(e) = OutgoingBody::finish(s.body, None) {
            let _ = write!(transcript, "finish-error {} ", code(&e));
        }
        s.future.subscribe().block();
        let resp = match s.future.get() {
            Some(Ok(Ok(resp))) => resp,
            Some(Ok(Err(e))) => return format!("error {} | {transcript}", code(&e)),
            _ => return "guest error no response".into(),
        };
        let status = resp.status();
        let Ok(body) = resp.consume() else {
            return "guest error consume".into();
        };
        let mut got = Fnv::new();
        let (mut total, mut n_reads, mut waits) = (0u64, 0u64, 0u64);
        let mut end = String::from("eof");
        {
            let Ok(stream) = body.stream() else {
                return "guest error response stream".into();
            };
            let mut k = 0;
            loop {
                if stop.is_some_and(|stop| total >= stop) {
                    end = "stopped".into();
                    break;
                }
                let len = reads[k % reads.len()];
                let blocking = k % 5 == 4;
                k += 1;
                n_reads += 1;
                let read = if blocking {
                    stream.blocking_read(len)
                } else {
                    stream.read(len)
                };
                match read {
                    Ok(bytes) => {
                        let tag = if blocking { "B" } else { "r" };
                        let _ = write!(transcript, "{tag}{} ", bytes.len());
                        got.add(&bytes);
                        total += bytes.len() as u64;
                        if bytes.is_empty() {
                            let p = stream.subscribe();
                            let ready = poll::poll(&[&p]);
                            waits += 1;
                            let _ = write!(transcript, "p{ready:?} ");
                        }
                    }
                    Err(StreamError::Closed) => break,
                    Err(StreamError::LastOperationFailed(e)) => {
                        end = format!("failed({})", e.to_debug_string());
                        break;
                    }
                }
            }
        }
        // The trailers: after a stop, the rest of the body is read for them.
        let trailers = if wait_trailers {
            let trailers = IncomingBody::finish(body);
            trailers.subscribe().block();
            match trailers.get() {
                Some(Ok(Ok(None))) => "none".to_string(),
                Some(Ok(Ok(Some(_)))) => "some".to_string(),
                Some(Ok(Err(e))) => format!("error {}", code(&e)),
                _ => "unexpected".to_string(),
            }
        } else {
            drop(body);
            "skipped".to_string()
        };
        format!(
            "{status} sent={size}:{:016x} got={total}:{:016x} reads={n_reads} waits={waits} \
             end={end} trailers={trailers} | {transcript}",
            sent.0, got.0
        )
    }
}

// `wprobe` (feature `wasi-probe`, #1580) reads what ADR 0001 §7 makes
// deterministic: the wall clock and its resolution, the monotonic clock
// before and after a 60 s `subscribe-duration` and whether that pollable is
// ready, then draws <body> bytes (default 8) and a u64 from `wasi:random`
// `random` and `insecure`, reads `insecure-seed`, and last draws 8 bytes
// from `context.random-bytes`. It replies one `name=value` line for each.
// Like `respond`, its hook shares a line in `handle` and this code is below
// `export!`, so the other guests keep their bytes.
#[cfg(feature = "wasi-probe")]
fn wasi_probe(body: &[u8]) -> String {
    use wasip2::clocks::{monotonic_clock, wall_clock};
    use wasip2::random::{insecure, insecure_seed, random};
    let len = String::from_utf8_lossy(body).trim().parse().unwrap_or(8);
    let wall = wall_clock::now();
    let res = wall_clock::resolution();
    let before = monotonic_clock::now();
    let ready = monotonic_clock::subscribe_duration(60_000_000_000).ready();
    let after = monotonic_clock::now();
    let random = (random::get_random_bytes(len), random::get_random_u64());
    let insecure = (
        insecure::get_insecure_random_bytes(len),
        insecure::get_insecure_random_u64(),
    );
    let (s0, s1) = insecure_seed::insecure_seed();
    format!(
        "wall={}.{:09}\nresolution={}.{:09}\nmonotonic={before} {after}\nready={ready}\n\
         random={} {}\ninsecure={} {}\nseed={s0} {s1}\ncontext={}",
        wall.seconds,
        wall.nanoseconds,
        res.seconds,
        res.nanoseconds,
        hex(&random.0),
        random.1,
        hex(&insecure.0),
        insecure.1,
        hex(&context::random_bytes(8)),
    )
}

#[cfg(feature = "relay")]
fn relay(input: &Message) -> Option<Result<String, HandlerError>> {
    let body = String::from_utf8_lossy(&input.body);
    match input.name.as_str() {
        "fanout" => {
            let count = body.parse::<u32>().ok()?.saturating_sub(1);
            Some(run("fanout", count.to_string().as_bytes()))
        }
        "forward" => Some(run("forward", format!("{body}-moved").as_bytes())),
        "relay" | "relay-fail" => {
            for line in body.lines() {
                let (target, message) = line.split_once(' ')?;
                let (kind, key) = target.split_once('/')?;
                let (name, value) = message.split_once(' ').unwrap_or((message, ""));
                messaging::send(
                    &ActorRef { kind: kind.into(), key: key.into() },
                    &Message {
                        name: name.into(),
                        content_type: "text/plain".into(),
                        body: value.as_bytes().to_vec(),
                        blobs: Vec::new(),
                    },
                );
            }
            Some(if input.name == "relay-fail" {
                Err(HandlerError::Failed("after sending".into()))
            } else {
                Ok(increment().to_string())
            })
        }
        _ => None,
    }
}
