//! Effect simulators (brief, "Simulator-trait"): where an effect's result
//! comes from when it is not performed live. Crash re-runs and forks ask a
//! simulator first; v0.1 has `RecordedMatch`, and `FailClosed` here is only a
//! test-only illustration (`StubRules` arrives with forks in M3). Forks fail
//! closed in `kronik-fork`'s replay gate, not through this type. M12 adds
//! `ContractFake` and `RecordedNeighbor` here; the model simulator, which
//! needs the network, is in `kronik-fork` (docs/design/m12-simulators.md).

use kronik_proto::log::v1 as pb;
use prost::Message as _;

use crate::config::http_capability_host;
use crate::contract::Contract;
use crate::http::{parse_url, target_of};

/// The labels of synthetic answers (`EffectRecord.simulator`).
pub mod label {
    pub const STUB: &str = "stub";
    pub const CONTRACT: &str = "contract";
    pub const NEIGHBOR: &str = "neighbor";
    pub const MODEL: &str = "model";
    pub const FAIL_CLOSED: &str = "fail-closed";
    /// A fork's `secret.reveal` where production revealed nothing at that
    /// point: the placeholder `[secret:<name>]`, never the value.
    pub const PLACEHOLDER: &str = "placeholder";
    /// A fork's `connection.send-now` without a recording at its ordinal
    /// (M24 §7.3): the connection model's answer, `ok` on a live connection
    /// of the turn's actor that is not closing, else `closed`.
    pub const CONNECTION: &str = "connection";
}

/// An effect as seen by a simulator.
#[derive(Debug, Clone, PartialEq)]
pub struct EffectRequest {
    pub ordinal: u32,
    pub kind: String,
    pub target: String,
    pub fingerprint: Vec<u8>,
    /// The HTTP request, for simulators that answer from its content
    /// (forks); `None` for crash re-runs and non-HTTP effects.
    pub http: Option<pb::HttpEffectRequest>,
}

/// A simulated result: the record to hand to the guest.
#[derive(Debug, Clone, PartialEq)]
pub struct EffectResponse {
    pub record: pb::EffectRecord,
}

/// What the simulator may look at: the recorded effects of the matching
/// turn.
pub struct ReplayContext<'a> {
    pub recorded: &'a [pb::EffectRecord],
}

/// The answer when a recorded effect exists at the ordinal but its
/// fingerprint differs: the replay diverged.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Diverged {
    pub ordinal: u32,
}

pub trait EffectSimulator: Send + Sync {
    fn respond(&self, req: &EffectRequest, ctx: &ReplayContext<'_>) -> Option<EffectResponse>;
}

/// Answers with the recorded result for the same ordinal and fingerprint,
/// marked with `grounding` (`LIVE` for crash re-runs of the same execution,
/// `EXACT` in forks).
pub struct RecordedMatch {
    pub grounding: pb::Grounding,
}

impl RecordedMatch {
    /// Like `respond`, but tells a fingerprint mismatch apart from a missing
    /// record.
    pub fn lookup(
        &self,
        req: &EffectRequest,
        ctx: &ReplayContext<'_>,
    ) -> Result<Option<EffectResponse>, Diverged> {
        let Some(rec) = ctx.recorded.iter().find(|r| r.ordinal == req.ordinal) else {
            return Ok(None);
        };
        if rec.kind != req.kind || rec.fingerprint != req.fingerprint {
            return Err(Diverged {
                ordinal: req.ordinal,
            });
        }
        let mut record = rec.clone();
        record.grounding = self.grounding as i32;
        Ok(Some(EffectResponse { record }))
    }
}

impl EffectSimulator for RecordedMatch {
    fn respond(&self, req: &EffectRequest, ctx: &ReplayContext<'_>) -> Option<EffectResponse> {
        self.lookup(req, ctx).ok().flatten()
    }
}

/// Never answers: an effect without a recording is denied (forks, I7).
#[cfg(test)]
struct FailClosed;

#[cfg(test)]
impl EffectSimulator for FailClosed {
    fn respond(&self, _req: &EffectRequest, _ctx: &ReplayContext<'_>) -> Option<EffectResponse> {
        None
    }
}

/// The largest OpenAPI document a `SimulatorConfig` may carry.
pub const MAX_CONTRACT_BYTES: usize = 1 << 20;

/// Validates a `SimulatorConfig` before it is written
/// (docs/design/m12-simulators.md §2).
pub fn check_config(m: &pb::SimulatorConfig) -> Result<(), String> {
    let (scheme, host) = m
        .target
        .split_once(':')
        .filter(|(s, h)| matches!(*s, "http" | "foreign") && !h.is_empty())
        .ok_or_else(|| {
            format!(
                "{:?} is not a target (http:<host> or foreign:<name>)",
                m.target
            )
        })?;
    if host.contains('*') || host.contains('/') || host != host.to_ascii_lowercase() {
        return Err(format!(
            "target host {host:?} must be one lowercase host name, without wildcards"
        ));
    }
    let schemes: &[&str] = if scheme == "http" {
        &["http://", "https://"]
    } else {
        &["foreign://"]
    };
    for r in &m.stubs {
        let rest = schemes
            .iter()
            .find_map(|s| r.url_prefix.strip_prefix(s))
            .ok_or_else(|| {
                format!(
                    "stub url_prefix {:?} must start with {}{host}",
                    r.url_prefix, schemes[0]
                )
            })?;
        let on_host = rest
            .strip_prefix(host)
            .is_some_and(|after| after.is_empty() || after.starts_with(['/', ':', '?']))
            || prefix_host(rest).is_some_and(|h| h == http_capability_host(host));
        if !on_host {
            return Err(format!(
                "stub url_prefix {:?} is not on the target's host {host}",
                r.url_prefix
            ));
        }
        if !r.error.is_empty()
            && !matches!(
                r.error.as_str(),
                "network" | "timeout" | "too-large" | "denied"
            )
        {
            return Err(format!(
                "stub error must be network, timeout, too-large or denied, not {:?}",
                r.error
            ));
        }
        if r.error.is_empty() && !(100..=599).contains(&r.status) {
            return Err(format!("stub status {} is not an HTTP status", r.status));
        }
    }
    if m.contract.len() > MAX_CONTRACT_BYTES {
        return Err(format!(
            "the contract is {} bytes; at most {MAX_CONTRACT_BYTES}",
            m.contract.len()
        ));
    }
    if !m.contract.is_empty() {
        Contract::parse(&m.contract)?;
    }
    Ok(())
}

/// The host of a stub's URL prefix, `rest` after its scheme, spelled as an
/// `http:` grant spells it: an IPv6 literal without its brackets, so
/// `http://[::1]/` is on `http:::1` (#1329). `None` without one host.
fn prefix_host(rest: &str) -> Option<String> {
    let authority = rest.split(['/', '?']).next()?;
    let parsed: http::uri::Authority = authority.parse().ok()?;
    (!authority.contains('@')).then(|| http_capability_host(parsed.host()))
}

/// A synthetic OK answer with an HTTP response, labeled `simulator`.
fn synthetic_http(
    req: &EffectRequest,
    simulator: &str,
    response: pb::HttpEffectResponse,
) -> EffectResponse {
    EffectResponse {
        record: pb::EffectRecord {
            ordinal: req.ordinal,
            kind: req.kind.clone(),
            target: req.target.clone(),
            fingerprint: req.fingerprint.clone(),
            status: pb::EffectStatus::Ok as i32,
            grounding: pb::Grounding::Synthetic as i32,
            simulator: simulator.into(),
            response: Some(pb::Sealable::new_plain(None, response.encode_to_vec())),
            ..Default::default()
        },
    }
}

/// Schema-valid answers from a target's OpenAPI document, the same bytes
/// for the same request (docs/design/m12-simulators.md §3.1, ADR 0016).
pub struct ContractFake {
    pub contract: Contract,
}

impl EffectSimulator for ContractFake {
    fn respond(&self, req: &EffectRequest, _ctx: &ReplayContext<'_>) -> Option<EffectResponse> {
        let http = req.http.as_ref()?;
        let mut seed = req.target.as_bytes().to_vec();
        seed.push(0);
        seed.extend_from_slice(&req.fingerprint);
        let a = self.contract.answer(&http.method, &http.url, &seed)?;
        Some(synthetic_http(
            req,
            label::CONTRACT,
            pb::HttpEffectResponse {
                status: u32::from(a.status),
                headers: vec![pb::HeaderPair {
                    name: "content-type".into(),
                    value: "application/json".into(),
                }],
                body: a.body,
                body_blob: None,
            },
        ))
    }
}

/// One recorded exchange `RecordedNeighbor` may reuse.
struct Neighbor {
    lsn: u64,
    target: (String, String, String),
    items: std::collections::BTreeSet<Vec<u8>>,
    source: pb::EffectRecord,
    response: pb::HttpEffectResponse,
    /// Genuine secret-use prefix through the source ordinal. `None` means
    /// it could not be taken from that turn. A version-2 hit is then
    /// refused; inventory and later effects must not fill this in.
    prefix: Option<std::sync::Arc<[pb::SecretRef]>>,
}

/// A production effect a neighbor may reuse, with the prefix taken through
/// its ordinal. `prefix: None` is not an empty scope.
pub struct NeighborSource {
    pub lsn: u64,
    pub effect: pb::EffectRecord,
    pub prefix: Option<std::sync::Arc<[pb::SecretRef]>>,
}

/// The selected source answer. The response is the recorded one; identity
/// is the source effect, not the fork request that matched it.
#[derive(Debug, Clone, Copy)]
pub struct NeighborHit<'a> {
    pub lsn: u64,
    pub source: &'a pb::EffectRecord,
    pub response: &'a pb::HttpEffectResponse,
    /// `None` is unknown, never a proved empty prefix.
    pub prefix: Option<&'a [pb::SecretRef]>,
}

/// The recorded answer of the most similar recorded request to the same
/// route (docs/design/m12-simulators.md §3.2). The hit keeps the source
/// effect. Disclosure of that hit is the fork's, so the trait method does
/// not mint a fresh record.
#[derive(Default)]
pub struct RecordedNeighbor {
    candidates: Vec<Neighbor>,
}

/// A plain value without a subject, else `None`: the model never sees a
/// value with a subject, sealed or not.
pub fn plain_bytes(s: Option<&pb::Sealable>) -> Option<&[u8]> {
    s.filter(|s| s.subject.is_none())?.plain()
}

/// The comparable items of a request: path segments by position, query
/// parameters, and the JSON body's leaves (or the body's hash).
fn items(req: &pb::HttpEffectRequest) -> std::collections::BTreeSet<Vec<u8>> {
    fn leaves(v: &serde_json::Value, path: &str, out: &mut std::collections::BTreeSet<Vec<u8>>) {
        match v {
            serde_json::Value::Object(m) => {
                for (k, x) in m {
                    leaves(x, &format!("{path}/{k}"), out);
                }
            }
            serde_json::Value::Array(a) => {
                for (i, x) in a.iter().enumerate() {
                    leaves(x, &format!("{path}/{i}"), out);
                }
            }
            leaf => {
                out.insert(format!("b{path}={leaf}").into_bytes());
            }
        }
    }
    let mut out = std::collections::BTreeSet::new();
    if let Ok(t) = parse_url(&req.url) {
        for (i, seg) in t.path.split('/').enumerate() {
            out.insert(format!("p{i}={seg}").into_bytes());
        }
        for q in t.query.split('&').filter(|q| !q.is_empty()) {
            out.insert(format!("q{q}").into_bytes());
        }
    }
    match serde_json::from_slice::<serde_json::Value>(&req.body) {
        Ok(v) => leaves(&v, "", &mut out),
        Err(_) if !req.body.is_empty() => {
            let mut h = b"h".to_vec();
            h.extend_from_slice(blake3::hash(&req.body).as_bytes());
            out.insert(h);
        }
        Err(_) => {}
    }
    out
}

impl RecordedNeighbor {
    /// Candidates from recorded effects `(lsn, record)` whose source prefix
    /// was not supplied. A version-2 hit on one of these is refused.
    pub fn new(records: impl IntoIterator<Item = (u64, pb::EffectRecord)>) -> RecordedNeighbor {
        Self::from_sources(records.into_iter().map(|(lsn, effect)| NeighborSource {
            lsn,
            effect,
            prefix: None,
        }))
    }

    /// Candidates from recorded effects. HTTP effects with status OK whose
    /// request and response are plain and without a subject. The prefix is
    /// stored as given; this does not invent one.
    pub fn from_sources(records: impl IntoIterator<Item = NeighborSource>) -> RecordedNeighbor {
        let mut candidates = Vec::new();
        for source in records {
            let e = source.effect;
            if !matches!(e.kind.as_str(), "http.fetch" | "foreign.http")
                || e.status != pb::EffectStatus::Ok as i32
            {
                continue;
            }
            let Some(req) =
                plain_bytes(e.request.as_ref()).and_then(|b| pb::HttpEffectRequest::decode(b).ok())
            else {
                continue;
            };
            let Some(response) = plain_bytes(e.response.as_ref())
                .and_then(|b| pb::HttpEffectResponse::decode(b).ok())
            else {
                continue;
            };
            let Some(target) = target_of(&req) else {
                continue;
            };
            candidates.push(Neighbor {
                lsn: source.lsn,
                target,
                items: items(&req),
                source: e,
                response,
                prefix: source.prefix,
            });
        }
        RecordedNeighbor { candidates }
    }

    /// The most similar candidate: most equal items, then the highest LSN,
    /// then the lowest ordinal. The hit is that source effect, not a new
    /// fingerprint of `req`.
    pub fn find(&self, req: &pb::HttpEffectRequest) -> Option<NeighborHit<'_>> {
        let target = target_of(req)?;
        let mine = items(req);
        self.candidates
            .iter()
            .filter(|c| c.target == target)
            .max_by(|a, b| {
                let sa = a.items.intersection(&mine).count();
                let sb = b.items.intersection(&mine).count();
                sa.cmp(&sb)
                    .then(a.lsn.cmp(&b.lsn))
                    .then(b.source.ordinal.cmp(&a.source.ordinal))
            })
            .map(|c| NeighborHit {
                lsn: c.lsn,
                source: &c.source,
                response: &c.response,
                prefix: c.prefix.as_deref(),
            })
    }
}

impl EffectSimulator for RecordedNeighbor {
    fn respond(&self, _req: &EffectRequest, _ctx: &ReplayContext<'_>) -> Option<EffectResponse> {
        // A neighbor answer is not a synthetic record of the fork request.
        // The fork discloses `find`'s source effect with its prefix, or
        // refuses the hit. Contract fakes stay on `synthetic_http`.
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recorded_match_by_ordinal_and_fingerprint() {
        let rec = pb::EffectRecord {
            ordinal: 2,
            kind: "http.fetch".into(),
            fingerprint: vec![1],
            grounding: pb::Grounding::Live as i32,
            ..Default::default()
        };
        let ctx = ReplayContext {
            recorded: std::slice::from_ref(&rec),
        };
        let m = RecordedMatch {
            grounding: pb::Grounding::Exact,
        };
        let req = |ordinal, fp: u8| EffectRequest {
            ordinal,
            kind: "http.fetch".into(),
            target: "http:x".into(),
            fingerprint: vec![fp],
            http: None,
        };
        let hit = m.lookup(&req(2, 1), &ctx).unwrap().unwrap();
        assert_eq!(hit.record.grounding, pb::Grounding::Exact as i32);
        assert!(m.lookup(&req(3, 1), &ctx).unwrap().is_none());
        assert_eq!(m.lookup(&req(2, 9), &ctx), Err(Diverged { ordinal: 2 }));
        assert!(FailClosed.respond(&req(2, 1), &ctx).is_none());
    }

    fn recorded(lsn: u64, url: &str, body: &str, answer: &str) -> (u64, pb::EffectRecord) {
        let plain = |b: Vec<u8>| Some(pb::Sealable::new_plain(None, b));
        (
            lsn,
            pb::EffectRecord {
                ordinal: 1,
                kind: "http.fetch".into(),
                status: pb::EffectStatus::Ok as i32,
                request: plain(
                    pb::HttpEffectRequest {
                        method: "POST".into(),
                        url: url.into(),
                        headers: vec![],
                        body: body.as_bytes().to_vec(),
                        ..Default::default()
                    }
                    .encode_to_vec(),
                ),
                response: plain(
                    pb::HttpEffectResponse {
                        status: 200,
                        headers: vec![],
                        body: answer.as_bytes().to_vec(),
                        body_blob: None,
                    }
                    .encode_to_vec(),
                ),
                ..Default::default()
            },
        )
    }

    #[test]
    fn neighbor_picks_the_most_similar_request_on_the_route() {
        let mut sealed = recorded(9, "http://a/v1/charges/1", r#"{"amount": 5}"#, "sealed");
        sealed.1.response = Some(pb::Sealable::new_plain(Some("user:1".into()), b"x"));
        let n = RecordedNeighbor::new([
            recorded(
                1,
                "http://a/v1/charges/1",
                r#"{"amount": 5, "currency": "sek"}"#,
                "five-sek",
            ),
            recorded(
                2,
                "http://a/v1/charges/2",
                r#"{"amount": 7, "currency": "eur"}"#,
                "seven",
            ),
            recorded(
                3,
                "http://a/v1/refunds/2",
                r#"{"amount": 5, "currency": "sek"}"#,
                "refund",
            ),
            sealed,
        ]);
        let req = |url: &str, body: &str| pb::HttpEffectRequest {
            method: "POST".into(),
            url: url.into(),
            headers: vec![],
            body: body.as_bytes().to_vec(),
            ..Default::default()
        };
        let body = |r: Option<NeighborHit<'_>>| {
            r.map(|r| String::from_utf8_lossy(&r.response.body).into_owned())
        };
        assert_eq!(
            body(n.find(&req(
                "http://a/v1/charges/3",
                r#"{"amount": 5, "currency": "sek"}"#
            ))),
            Some("five-sek".into())
        );
        assert_eq!(
            body(n.find(&req(
                "http://a/v1/charges/3",
                r#"{"amount": 7, "currency": "eur"}"#
            ))),
            Some("seven".into())
        );
        // Ties: the latest recording.
        assert_eq!(
            body(n.find(&req("http://a/v1/charges/3", "{}"))),
            Some("seven".into())
        );
        assert!(n.find(&req("http://b/v1/charges/3", "{}")).is_none());
        let hit = n
            .find(&req(
                "http://a/v1/charges/3",
                r#"{"amount": 5, "currency": "sek"}"#,
            ))
            .unwrap();
        assert_eq!(hit.source.ordinal, 1);
        assert!(hit.prefix.is_none(), "new() does not invent a prefix");
    }

    #[test]
    fn neighbor_trait_respond_does_not_mint_a_fresh_effect_record() {
        let n = RecordedNeighbor::new([recorded(
            1,
            "http://a/v1/charges/1",
            r#"{"amount": 5}"#,
            "five",
        )]);
        let http = pb::HttpEffectRequest {
            method: "POST".into(),
            url: "http://a/v1/charges/3".into(),
            body: br#"{"amount": 5}"#.to_vec(),
            ..Default::default()
        };
        let req = EffectRequest {
            ordinal: 9,
            kind: "http.fetch".into(),
            target: "http:a".into(),
            fingerprint: vec![4, 5, 6],
            http: Some(http.clone()),
        };
        assert!(EffectSimulator::respond(&n, &req, &ReplayContext { recorded: &[] }).is_none());
        let hit = n.find(&http).unwrap();
        assert_eq!(hit.source.ordinal, 1);
        assert_ne!(hit.source.fingerprint, req.fingerprint);
    }

    #[test]
    fn contract_fake_stays_synthetic_and_is_not_labeled_neighbor() {
        let doc = br#"{
          "openapi": "3.0.3",
          "info": {"title": "Charges", "version": "1"},
          "paths": {
            "/v1/charges/{id}": {"post": {"responses": {
              "200": {"description": "ok", "content": {"application/json": {"schema": {
                "type": "object", "properties": {"ok": {"type": "boolean"}}
              }}}}
            }}}
          }
        }"#;
        let fake = ContractFake {
            contract: Contract::parse(doc).unwrap(),
        };
        let req = EffectRequest {
            ordinal: 1,
            kind: "http.fetch".into(),
            target: "http:pay.example".into(),
            fingerprint: vec![7, 7, 7],
            http: Some(pb::HttpEffectRequest {
                method: "POST".into(),
                url: "https://pay.example/v1/charges/3".into(),
                ..Default::default()
            }),
        };
        let answer = fake
            .respond(&req, &ReplayContext { recorded: &[] })
            .unwrap();
        assert_eq!(answer.record.simulator, label::CONTRACT);
        assert_ne!(answer.record.simulator, label::NEIGHBOR);
        assert_eq!(answer.record.grounding, pb::Grounding::Synthetic as i32);
        assert_eq!(answer.record.fingerprint, req.fingerprint);
        assert_eq!(answer.record.ordinal, req.ordinal);
    }

    /// A stub is on its target by host, IPv6 brackets or not (#1329).
    #[test]
    fn a_stub_is_on_the_target_by_its_host() {
        let config = |target: &str, prefix: &str| pb::SimulatorConfig {
            target: target.into(),
            stubs: vec![pb::StubRuleSpec {
                url_prefix: prefix.into(),
                status: 200,
                ..Default::default()
            }],
            ..Default::default()
        };
        for (target, prefix) in [
            ("http:::1", "http://[::1]/v1/"),
            ("http:::1", "http://[::1]:8080/x"),
            ("http:::1", "http://[::1]"),
            ("http:2001:db8::1", "https://[2001:db8::1]/v1/"),
            // The form the check accepted before stays accepted.
            ("http:::1", "http://::1/"),
            ("http:api.example.com", "https://api.example.com/v1/"),
            ("http:api.example.com", "https://api.example.com:8443/v1/"),
            ("http:api.example.com", "https://api.example.com?q"),
            ("foreign:billing", "foreign://billing/charges"),
        ] {
            let r = check_config(&config(target, prefix));
            assert!(r.is_ok(), "{target} {prefix}: {r:?}");
        }
        for (target, prefix) in [
            ("http:::1", "http://127.0.0.1/"),
            ("http:::1", "http://[::2]/"),
            ("http:2001:db8::1", "https://[2001:db8::2]/"),
            ("http:2001:db8::1", "https://[2001:db8::1:2]/"),
            ("http:api.example.com", "https://api.example.com.evil/"),
            ("http:api.example.com", "https://api.example.community/"),
            ("http:api.example.com", "https://elsewhere.example.com/"),
            ("http:api.example.com", "https://[api.example.com]/"),
            ("http:api.example.com", "https://user@api.example.com/"),
            ("http:api.example.com", "https://api.example.com.evil/"),
            ("foreign:billing", "foreign://billing2/"),
        ] {
            let r = check_config(&config(target, prefix));
            assert!(
                r.as_ref()
                    .is_err_and(|e| e.contains("is not on the target's host")),
                "{target} {prefix}: {r:?}"
            );
        }
    }
}
