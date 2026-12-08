//! Capabilities, grants and limits as of a configuration epoch (I5, I6).

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use kronik_proto::Record;
use kronik_proto::log::v1 as pb;

/// A delivery class (I17).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Delivery {
    ReplaySafe,
    IdempotencyKeyed,
    Unsafe,
}

impl Delivery {
    pub fn as_str(self) -> &'static str {
        match self {
            Delivery::ReplaySafe => "replay-safe",
            Delivery::IdempotencyKeyed => "idempotency-keyed",
            Delivery::Unsafe => "unsafe",
        }
    }

    pub fn parse(s: &str) -> Option<Delivery> {
        match s {
            "replay-safe" => Some(Delivery::ReplaySafe),
            "idempotency-keyed" => Some(Delivery::IdempotencyKeyed),
            "unsafe" => Some(Delivery::Unsafe),
            _ => None,
        }
    }

    pub fn from_pb(v: i32) -> Option<Delivery> {
        match pb::Delivery::try_from(v).ok()? {
            pb::Delivery::ReplaySafe => Some(Delivery::ReplaySafe),
            pb::Delivery::IdempotencyKeyed => Some(Delivery::IdempotencyKeyed),
            pb::Delivery::Unsafe => Some(Delivery::Unsafe),
            pb::Delivery::Unspecified => None,
        }
    }

    pub fn to_pb(self) -> i32 {
        (match self {
            Delivery::ReplaySafe => pb::Delivery::ReplaySafe,
            Delivery::IdempotencyKeyed => pb::Delivery::IdempotencyKeyed,
            Delivery::Unsafe => pb::Delivery::Unsafe,
        }) as i32
    }

    /// The default when the grant names none: replay-safe for GET, HEAD and
    /// OPTIONS, unsafe otherwise.
    pub fn default_for(method: &str) -> Delivery {
        match method.to_ascii_uppercase().as_str() {
            "GET" | "HEAD" | "OPTIONS" => Delivery::ReplaySafe,
            _ => Delivery::Unsafe,
        }
    }
}

/// At most `count` calls per `per`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rate {
    pub count: u32,
    pub per: Duration,
}

impl Rate {
    /// The largest `count` a grant may ask for: the limiter keeps the last
    /// `count` send times of a window, so this bounds one window's memory.
    pub const MAX_COUNT: u32 = 10_000;

    /// `N/s`, `N/m` or `N/h`, with `N` from 1 to [`Rate::MAX_COUNT`].
    pub fn parse(s: &str) -> Option<Rate> {
        let (n, unit) = s.trim().split_once('/')?;
        let count: u32 = n
            .trim()
            .parse()
            .ok()
            .filter(|c| (1..=Rate::MAX_COUNT).contains(c))?;
        let per = match unit.trim() {
            "s" => Duration::from_secs(1),
            "m" => Duration::from_secs(60),
            "h" => Duration::from_secs(3600),
            _ => return None,
        };
        Some(Rate { count, per })
    }

    pub fn render(&self) -> String {
        let unit = match self.per.as_secs() {
            1 => "s",
            60 => "m",
            3600 => "h",
            _ => return format!("{}/{}ms", self.count, self.per.as_millis()),
        };
        format!("{}/{unit}", self.count)
    }

    pub fn to_pb(&self) -> pb::Rate {
        pb::Rate {
            count: self.count,
            per_ms: self.per.as_millis() as u64,
        }
    }

    pub fn from_pb(r: &pb::Rate) -> Option<Rate> {
        (r.count > 0 && r.per_ms > 0).then(|| Rate {
            count: r.count,
            per: Duration::from_millis(r.per_ms),
        })
    }
}

/// A parsed capability string.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Capability {
    /// `http:<host>` or `http:*.<suffix>`. An IPv6 literal is stored without
    /// brackets. A port is not part of the capability.
    Http(String),
    Foreign(String),
    Secret(String),
    SecretReveal(String),
    /// `connection:send-now` (M24): sending on a connection before the turn
    /// commits. Always delivery class unsafe, never rate-limited.
    ConnectionSendNow,
}

impl Capability {
    /// The capability of `connections.send-now` (M24).
    pub const SEND_NOW: &'static str = "connection:send-now";

    pub fn parse(s: &str) -> Option<Capability> {
        let (kind, target) = s.split_once(':')?;
        if target.is_empty() {
            return None;
        }
        match kind {
            "http" => http_target(target).ok().map(Capability::Http),
            "foreign" => {
                let name = target.to_ascii_lowercase();
                crate::foreign::valid_name(&name).then_some(Capability::Foreign(name))
            }
            "secret" => {
                kronik_privacy::valid_name(target).then(|| Capability::Secret(target.to_owned()))
            }
            "secret-reveal" => kronik_privacy::valid_name(target)
                .then(|| Capability::SecretReveal(target.to_owned())),
            "connection" => (target == "send-now").then_some(Capability::ConnectionSendNow),
            _ => None,
        }
    }

    pub fn render(&self) -> String {
        match self {
            Capability::Http(h) => format!("http:{h}"),
            Capability::Foreign(n) => format!("foreign:{n}"),
            Capability::Secret(n) => format!("secret:{n}"),
            Capability::SecretReveal(n) => format!("secret-reveal:{n}"),
            Capability::ConnectionSendNow => Capability::SEND_NOW.into(),
        }
    }
}

/// How specifically an `http:` pattern matches `host`: `None` for no match,
/// higher is more specific (exact beats any wildcard, longer suffixes beat
/// shorter ones). A wildcard never matches its apex. Brackets on an IPv6
/// literal are ignored, so a grant and a fetch name the same host.
pub fn http_match(pattern: &str, host: &str) -> Option<usize> {
    let host = http_capability_host(host);
    match pattern.strip_prefix("*.") {
        Some(suffix) => {
            let suffix = http_capability_host(suffix);
            (host.len() > suffix.len() + 1
                && host.ends_with(suffix.as_str())
                && host.as_bytes()[host.len() - suffix.len() - 1] == b'.')
                .then_some(suffix.len())
        }
        None => (http_capability_host(pattern) == host).then_some(usize::MAX),
    }
}

/// Host spelling of an `http:` grant. `Authority::host` keeps the brackets of
/// an IPv6 literal; grants and denials do not, so both spell the host the same way.
pub fn http_capability_host(host: &str) -> String {
    let host = host.to_ascii_lowercase();
    match host
        .strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'))
    {
        // `[example.com]` is not an IPv6 literal; stripping it would widen `http:example.com`.
        Some(inner) if ipv6_literal(inner) => inner.to_owned(),
        _ => host,
    }
}

/// `Some` when `capability` is an `http:` target a grant must refuse because
/// it names a port. The message says ports are not part of the capability.
pub fn http_capability_rejection(capability: &str) -> Option<String> {
    let target = capability.strip_prefix("http:")?;
    matches!(http_target(target), Err(HttpReject::Port))
        .then(|| format!("{capability:?} includes a port; ports are not part of the capability"))
}

enum HttpReject {
    Port,
    Invalid,
}

/// `http:` target, lowercased, with IPv6 brackets removed. A `:port` suffix
/// on a hostname or a bracketed literal is [`HttpReject::Port`].
fn http_target(target: &str) -> Result<String, HttpReject> {
    let host = target.to_ascii_lowercase();
    let (wildcard, body) = if let Some(rest) = host.strip_prefix("*.") {
        if rest.is_empty() {
            return Err(HttpReject::Invalid);
        }
        (true, rest)
    } else {
        (false, host.as_str())
    };
    if let Some(inner) = body.strip_prefix('[') {
        if wildcard {
            return Err(HttpReject::Invalid);
        }
        let Some((inner, after)) = inner.split_once(']') else {
            return Err(HttpReject::Invalid);
        };
        if !after.is_empty() {
            return Err(if port_suffix(after) {
                HttpReject::Port
            } else {
                HttpReject::Invalid
            });
        }
        if !ipv6_literal(inner) {
            return Err(HttpReject::Invalid);
        }
        return Ok(inner.to_owned());
    }
    if body.contains(['[', ']']) {
        return Err(HttpReject::Invalid);
    }
    if host_port(body) {
        return Err(HttpReject::Port);
    }
    if !host_body(body) {
        return Err(HttpReject::Invalid);
    }
    if wildcard {
        Ok(format!("*.{body}"))
    } else {
        Ok(body.to_owned())
    }
}

fn port_suffix(after: &str) -> bool {
    after
        .strip_prefix(':')
        .is_some_and(|port| !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()))
}

/// A hostname or IPv4 address with one `:` and a numeric port. An IPv6
/// literal has more than one colon, so it is not a port.
fn host_port(body: &str) -> bool {
    let Some((name, port)) = body.split_once(':') else {
        return false;
    };
    !name.is_empty()
        && !name.contains(':')
        && !port.is_empty()
        && port.bytes().all(|b| b.is_ascii_digit())
}

fn host_body(body: &str) -> bool {
    if body.contains('%') {
        return ipv6_literal(body);
    }
    !body.is_empty()
        && body
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':'))
}

// Zone id kept as the http crate spells it (`%25eth0`), not decoded.
fn ipv6_literal(body: &str) -> bool {
    let (addr, zone) = match body.split_once('%') {
        Some((addr, zone)) => (addr, Some(zone)),
        None => (body, None),
    };
    addr.parse::<std::net::Ipv6Addr>().is_ok()
        && zone.is_none_or(|z| {
            !z.is_empty()
                && z.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b'%'))
        })
}

/// What a fork does with an unmatched `crypto.hmac-sha256` or
/// `crypto.sign-ed25519` of a granted secret (ADR 0112).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum InForks {
    /// Sign on the host. The wire field is absent on grants written before
    /// the mode existed, and that absence means this.
    #[default]
    Compute,
    /// Return a matching recording, or deny the call. Do not compute.
    Recorded,
}

impl InForks {
    pub fn as_str(self) -> &'static str {
        match self {
            InForks::Compute => "compute",
            InForks::Recorded => "recorded",
        }
    }

    /// `compute` or `recorded`. Anything else is not a mode.
    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "compute" => Some(InForks::Compute),
            "recorded" => Some(InForks::Recorded),
            _ => None,
        }
    }

    /// The mode of a stored grant. An empty field is an older record and
    /// stays compute.
    pub fn from_record(text: &str) -> Option<Self> {
        match text {
            "" => Some(InForks::Compute),
            other => Self::parse(other),
        }
    }
}

/// One active grant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Grant {
    pub kind: String,
    pub capability: String,
    pub delivery: Option<Delivery>,
    pub rate: Option<Rate>,
    pub epoch: u64,
    pub reason: String,
    /// Unmatched fork crypto of this secret. Empty wire values are compute.
    pub in_forks: InForks,
}

/// Per-kind limits; the defaults are the brief's.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KindLimits {
    pub fuel: u64,
    pub memory_bytes: u64,
    pub message_bytes: u64,
    pub state_value_bytes: u64,
    pub sql_bytes_per_actor: u64,
    pub effect_timeout: Duration,
    pub effect_response_bytes: u64,
    /// HTTP bodies and effect responses above it become blobs, for a kind
    /// whose code reads blobs (M25); at most `message_bytes`.
    pub blob_threshold_bytes: u64,
    /// The largest HTTP request body of a kind whose code reads blobs (M25).
    pub upload_bytes: u64,
    /// The blob bytes one actor may hold (M26), and one turn may create.
    pub blob_bytes_per_actor: u64,
    /// The bytes one turn's effects may record inline (ADR 0145): their
    /// requests and responses as recorded, a blob body counting only its
    /// reference.
    pub effect_bytes_per_turn: u64,
}

impl Default for KindLimits {
    fn default() -> Self {
        KindLimits {
            fuel: 50_000_000,
            memory_bytes: 64 << 20,
            message_bytes: 1 << 20,
            state_value_bytes: 1 << 20,
            sql_bytes_per_actor: 1 << 30,
            effect_timeout: Duration::from_secs(10),
            effect_response_bytes: 10 << 20,
            blob_threshold_bytes: 1 << 20,
            upload_bytes: 64 << 20,
            blob_bytes_per_actor: 1 << 30,
            effect_bytes_per_turn: 32 << 20,
        }
    }
}

impl KindLimits {
    /// The size above which a body becomes a blob: `blob_threshold_bytes`,
    /// or the message size when that is smaller (a body at the threshold
    /// stays inline, so it must fit a message).
    pub fn blob_threshold(&self) -> u64 {
        self.blob_threshold_bytes.min(self.message_bytes)
    }

    fn apply(&mut self, l: &pb::Limits) {
        let set = |dst: &mut u64, v: Option<u64>| {
            if let Some(v) = v {
                *dst = v;
            }
        };
        set(&mut self.fuel, l.fuel);
        set(&mut self.memory_bytes, l.memory_bytes);
        set(&mut self.message_bytes, l.message_bytes);
        set(&mut self.state_value_bytes, l.state_value_bytes);
        set(&mut self.sql_bytes_per_actor, l.sql_bytes_per_actor);
        set(&mut self.effect_response_bytes, l.effect_response_bytes);
        set(&mut self.blob_threshold_bytes, l.blob_threshold_bytes);
        set(&mut self.upload_bytes, l.upload_bytes);
        set(&mut self.blob_bytes_per_actor, l.blob_bytes_per_actor);
        set(&mut self.effect_bytes_per_turn, l.effect_bytes_per_turn);
        if let Some(ms) = l.effect_timeout_ms {
            self.effect_timeout = Duration::from_millis(ms);
        }
    }
}

/// Grants, limits, declared foreign actors and the privacy mode as of one
/// epoch.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Config {
    pub epoch: u64,
    grants: BTreeMap<(String, String), Grant>,
    limits: BTreeMap<String, KindLimits>,
    /// HTTP fingerprint rules by kind (ADR 0134), set by `Limits` records.
    fingerprint: BTreeMap<String, crate::http::FingerprintRules>,
    /// `ForeignActor` add records by name (docs/design/m7-foreign.md §2).
    foreign: BTreeMap<String, pb::ForeignActor>,
    /// The latest `PrivacyMode` record's epoch and mode
    /// (docs/design/m8-privacy.md §3).
    privacy: Option<(u64, pb::PrivacyState)>,
    /// Simulator configuration by target (M12): the latest
    /// `SimulatorConfig` record of each.
    simulators: BTreeMap<String, pb::SimulatorConfig>,
    /// Links are configuration: even unlink retains its admitted generation.
    secret_links: BTreeMap<String, pb::SecretLink>,
    /// The newest built-in version of each secret that is an epoch: in a
    /// cluster of several shards, every version written (ADR 0178).
    secret_versions: BTreeMap<String, pb::SecretVersion>,
    /// Installation default for `sql_bytes_per_actor` when a kind has no
    /// value in a `Limits` record. `None` keeps [`KindLimits::default`]
    /// (1 GiB), which DST and tests rely on.
    sql_default: Option<u64>,
}

impl Config {
    /// Folds one configuration record in.
    pub fn apply(&mut self, record: &Record) {
        match record {
            Record::Grant(g) => {
                self.epoch = self.epoch.max(g.epoch);
                let key = (g.kind.clone(), g.capability.clone());
                if g.op == pb::GrantOp::Revoke as i32 {
                    self.grants.remove(&key);
                } else {
                    self.grants.insert(
                        key,
                        Grant {
                            kind: g.kind.clone(),
                            capability: g.capability.clone(),
                            delivery: g.delivery.and_then(Delivery::from_pb),
                            rate: g.rate.as_ref().and_then(Rate::from_pb),
                            epoch: g.epoch,
                            reason: g
                                .audit
                                .as_ref()
                                .map(|a| a.reason.clone())
                                .unwrap_or_default(),
                            // Empty is compute (an older record). An unknown value
                            // cannot pass Record::validate; if one is applied
                            // in memory, do not sign with it.
                            in_forks: InForks::from_record(&g.in_forks)
                                .unwrap_or(InForks::Recorded),
                        },
                    );
                }
            }
            Record::Limits(l) => {
                self.epoch = self.epoch.max(l.epoch);
                let base = self.installation_limits();
                self.limits.entry(l.kind.clone()).or_insert(base).apply(l);
                self.apply_fingerprint_rules(l);
            }
            Record::Deployment(d) => self.epoch = self.epoch.max(d.epoch),
            Record::PrivacyMode(p) => {
                self.epoch = self.epoch.max(p.epoch);
                let mode = pb::PrivacyState::try_from(p.mode).unwrap_or(pb::PrivacyState::Off);
                self.privacy = Some((p.epoch, mode));
            }
            Record::ForeignActor(f) => {
                self.epoch = self.epoch.max(f.epoch);
                if f.op == pb::ForeignOp::Remove as i32 {
                    self.foreign.remove(&f.name);
                } else {
                    self.foreign.insert(f.name.clone(), f.clone());
                }
            }
            Record::SimulatorConfig(m) => {
                self.epoch = self.epoch.max(m.epoch);
                if simulator_config_empty(m) {
                    self.simulators.remove(&m.target);
                } else {
                    self.simulators.insert(m.target.clone(), m.clone());
                }
            }
            Record::SecretLink(link) => {
                self.epoch = self.epoch.max(link.epoch);
                self.secret_links.insert(link.name.clone(), link.clone());
            }
            Record::SecretVersion(v) if v.epoch > 0 => {
                self.epoch = self.epoch.max(v.epoch);
                self.secret_versions.insert(v.name.clone(), v.clone());
            }
            _ => {}
        }
    }

    pub fn secret_link(&self, name: &str) -> Option<&pb::SecretLink> {
        self.secret_links.get(name)
    }

    /// Whether `name` is linked to an external backend in this
    /// configuration. An unlink keeps its record, with no backend: the name
    /// is the built-in store's again.
    pub fn secret_is_linked(&self, name: &str) -> bool {
        self.secret_link(name)
            .is_some_and(|link| !link.backend.is_empty())
    }

    /// The built-in version of `name` in force on every shard of a cluster;
    /// `None` outside one, and for a version that is not an epoch.
    pub fn secret_version(&self, name: &str) -> Option<&pb::SecretVersion> {
        self.secret_versions.get(name)
    }

    pub fn secret_links(&self) -> impl Iterator<Item = &pb::SecretLink> {
        self.secret_links.values()
    }

    pub fn grants(&self) -> impl Iterator<Item = &Grant> {
        self.grants.values()
    }

    pub fn grant(&self, kind: &str, capability: &str) -> Option<&Grant> {
        self.grants.get(&(kind.to_owned(), capability.to_owned()))
    }

    /// The most specific `http:` grant of `kind` matching `host`.
    pub fn http_grant(&self, kind: &str, host: &str) -> Option<&Grant> {
        self.grants
            .range((kind.to_owned(), String::new())..)
            .take_while(|((k, _), _)| k == kind)
            .filter_map(|((_, cap), g)| {
                let pattern = cap.strip_prefix("http:")?;
                Some((http_match(pattern, host)?, g))
            })
            .max_by_key(|(score, _)| *score)
            .map(|(_, g)| g)
    }

    /// The privacy mode, `Off` until a `PrivacyMode` record says otherwise,
    /// with that record's epoch.
    pub fn privacy(&self) -> (pb::PrivacyState, Option<u64>) {
        match self.privacy {
            Some((epoch, pb::PrivacyState::On)) => (pb::PrivacyState::On, Some(epoch)),
            Some((epoch, _)) => (pb::PrivacyState::Off, Some(epoch)),
            None => (pb::PrivacyState::Off, None),
        }
    }

    /// The kind's HTTP fingerprint rules (ADR 0134): none until a `Limits`
    /// record sets some.
    pub fn fingerprint_rules(&self, kind: &str) -> crate::http::FingerprintRules {
        self.fingerprint.get(kind).cloned().unwrap_or_default()
    }

    /// A `Limits` record's lists replace the kind's, each one it sets. The
    /// node checked them before writing the record; a name that does not
    /// check out leaves that list as it was.
    fn apply_fingerprint_rules(&mut self, l: &pb::Limits) {
        if l.fingerprint_exclude_headers.is_none() && l.fingerprint_exclude_query.is_none() {
            return;
        }
        let rules = self.fingerprint.entry(l.kind.clone()).or_default();
        if let Some(list) = &l.fingerprint_exclude_headers {
            let _ = rules.set_headers(&list.names);
        }
        if let Some(list) = &l.fingerprint_exclude_query {
            let _ = rules.set_query(&list.names);
        }
        if rules.is_empty() {
            self.fingerprint.remove(&l.kind);
        }
    }

    pub fn limits(&self, kind: &str) -> KindLimits {
        self.limits
            .get(kind)
            .copied()
            .unwrap_or_else(|| self.installation_limits())
    }

    /// `sql_bytes_per_actor` from the installation, else 1 GiB.
    pub fn with_sql_default(mut self, bytes: u64) -> Config {
        self.sql_default = Some(bytes);
        self
    }

    fn installation_limits(&self) -> KindLimits {
        let mut limits = KindLimits::default();
        if let Some(bytes) = self.sql_default {
            limits.sql_bytes_per_actor = bytes;
        }
        limits
    }

    /// The declared foreign actor `name` (its add record).
    pub fn foreign(&self, name: &str) -> Option<&pb::ForeignActor> {
        self.foreign.get(name)
    }

    /// Every declared foreign actor, by name.
    /// The simulator configuration of every target that has one (M12).
    pub fn simulators(&self) -> &BTreeMap<String, pb::SimulatorConfig> {
        &self.simulators
    }

    pub fn foreign_actors(&self) -> impl Iterator<Item = &pb::ForeignActor> {
        self.foreign.values()
    }
}

/// Whether a `SimulatorConfig` record clears its target.
pub fn simulator_config_empty(m: &pb::SimulatorConfig) -> bool {
    m.stubs.is_empty() && m.contract.is_empty() && !m.neighbor && !m.model
}

/// Every configuration record with its epoch, so the configuration of any
/// epoch can be rebuilt (re-runs use the epoch of their `TurnBegin`).
#[derive(Debug)]
pub struct ConfigHistory {
    records: Vec<Record>,
    snapshots: BTreeMap<u64, Arc<Config>>,
    sql_default: u64,
}

impl Default for ConfigHistory {
    fn default() -> Self {
        ConfigHistory {
            records: Vec::new(),
            snapshots: BTreeMap::new(),
            sql_default: KindLimits::default().sql_bytes_per_actor,
        }
    }
}

impl ConfigHistory {
    /// Installation default for a kind with no `sql_bytes_per_actor` in a
    /// `Limits` record (`[sql] max_size_per_actor`).
    pub fn with_sql_default(mut self, bytes: u64) -> ConfigHistory {
        self.sql_default = bytes;
        self.snapshots.clear();
        self
    }

    pub fn push(&mut self, record: Record) {
        self.records.push(record);
        self.snapshots.clear();
    }

    /// The configuration after every record with epoch <= `epoch`.
    pub fn at(&mut self, epoch: u64) -> Arc<Config> {
        if let Some(c) = self.snapshots.get(&epoch) {
            return c.clone();
        }
        let mut c = Config::default().with_sql_default(self.sql_default);
        for r in &self.records {
            let e = match r {
                Record::Grant(g) => g.epoch,
                Record::Limits(l) => l.epoch,
                Record::Deployment(d) => d.epoch,
                Record::ForeignActor(f) => f.epoch,
                Record::PrivacyMode(p) => p.epoch,
                Record::SimulatorConfig(m) => m.epoch,
                Record::SecretLink(link) => link.epoch,
                Record::SecretVersion(v) if v.epoch > 0 => v.epoch,
                _ => continue,
            };
            if e <= epoch {
                c.apply(r);
            }
        }
        let c = Arc::new(c);
        self.snapshots.insert(epoch, c.clone());
        c
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn grant(epoch: u64, cap: &str, op: pb::GrantOp, delivery: Option<pb::Delivery>) -> Record {
        Record::Grant(pb::Grant {
            epoch,
            op: op as i32,
            kind: "billing".into(),
            capability: cap.into(),
            delivery: delivery.map(|d| d as i32),
            rate: None,
            audit: None,
            in_forks: String::new(),
        })
    }

    /// ADR 0134: a `Limits` record's lists replace a kind's, each one it
    /// sets; an unset list keeps, an empty one clears, and other kinds and
    /// the other limits are untouched.
    #[test]
    fn limits_records_set_a_kinds_fingerprint_rules() {
        let names = |n: &[&str]| {
            Some(pb::NameList {
                names: n.iter().map(|s| (*s).to_owned()).collect(),
            })
        };
        let limits = |epoch, headers, query, fuel| {
            Record::Limits(pb::Limits {
                epoch,
                kind: "billing".into(),
                fuel,
                fingerprint_exclude_headers: headers,
                fingerprint_exclude_query: query,
                ..Default::default()
            })
        };
        let mut c = Config::default();
        assert!(c.fingerprint_rules("billing").is_empty());
        c.apply(&limits(1, names(&["X-Api-Key"]), names(&["ts"]), None));
        let r = c.fingerprint_rules("billing");
        assert_eq!(
            (r.headers(), r.query()),
            (&["x-api-key".to_owned()][..], &["ts".to_owned()][..])
        );
        assert!(c.fingerprint_rules("other").is_empty());
        // Another limit alone keeps the lists.
        c.apply(&limits(2, None, None, Some(7)));
        assert_eq!(c.fingerprint_rules("billing"), r);
        assert_eq!(c.limits("billing").fuel, 7);
        // One list replaced, the other kept; then cleared.
        c.apply(&limits(3, None, names(&["nonce"]), None));
        assert_eq!(c.fingerprint_rules("billing").headers(), ["x-api-key"]);
        assert_eq!(c.fingerprint_rules("billing").query(), ["nonce"]);
        c.apply(&limits(4, names(&[]), names(&[]), None));
        assert!(c.fingerprint_rules("billing").is_empty());
        assert_eq!(c.limits("billing").fuel, 7);
    }

    #[test]
    fn wildcards_and_specificity() {
        assert_eq!(
            http_match("api.example.com", "API.example.com"),
            Some(usize::MAX)
        );
        assert!(http_match("*.example.com", "a.example.com").is_some());
        assert!(http_match("*.example.com", "a.b.example.com").is_some());
        assert!(http_match("*.example.com", "example.com").is_none());
        assert!(http_match("*.example.com", "badexample.com").is_none());
        let mut c = Config::default();
        c.apply(&grant(1, "http:*.example.com", pb::GrantOp::Grant, None));
        c.apply(&grant(
            2,
            "http:api.example.com",
            pb::GrantOp::Grant,
            Some(pb::Delivery::IdempotencyKeyed),
        ));
        assert_eq!(
            c.http_grant("billing", "api.example.com")
                .unwrap()
                .capability,
            "http:api.example.com"
        );
        assert_eq!(
            c.http_grant("billing", "x.example.com").unwrap().capability,
            "http:*.example.com"
        );
        assert!(c.http_grant("other", "api.example.com").is_none());
        assert!(c.http_grant("billing", "example.org").is_none());
    }

    #[test]
    fn history_rebuilds_any_epoch() {
        let mut h = ConfigHistory::default();
        h.push(grant(1, "http:a.com", pb::GrantOp::Grant, None));
        h.push(grant(2, "http:a.com", pb::GrantOp::Revoke, None));
        h.push(Record::Limits(pb::Limits {
            epoch: 3,
            kind: "billing".into(),
            fuel: Some(7),
            ..Default::default()
        }));
        assert!(h.at(1).http_grant("billing", "a.com").is_some());
        assert!(h.at(2).http_grant("billing", "a.com").is_none());
        assert_eq!(h.at(2).limits("billing").fuel, 50_000_000);
        assert_eq!(h.at(3).limits("billing").fuel, 7);
        assert_eq!(
            h.at(3).limits("billing").effect_timeout,
            Duration::from_secs(10)
        );
    }

    #[test]
    fn blob_limits_follow_their_records_and_the_threshold_fits_a_message() {
        let mut h = ConfigHistory::default();
        h.push(Record::Limits(pb::Limits {
            epoch: 1,
            kind: "media".into(),
            blob_threshold_bytes: Some(256 << 10),
            upload_bytes: Some(512 << 20),
            blob_bytes_per_actor: Some(4 << 30),
            ..Default::default()
        }));
        h.push(Record::Limits(pb::Limits {
            epoch: 2,
            kind: "media".into(),
            message_bytes: Some(64 << 10),
            ..Default::default()
        }));
        let defaults = h.at(0).limits("media");
        assert_eq!(
            (
                defaults.blob_threshold_bytes,
                defaults.upload_bytes,
                defaults.blob_bytes_per_actor,
                defaults.blob_threshold()
            ),
            (1 << 20, 64 << 20, 1 << 30, 1 << 20)
        );
        let set = h.at(1).limits("media");
        assert_eq!(
            (
                set.upload_bytes,
                set.blob_bytes_per_actor,
                set.blob_threshold()
            ),
            (512 << 20, 4 << 30, 256 << 10)
        );
        // A smaller message size lowers the effective threshold; the setting
        // is kept for when the message size grows again.
        let lowered = h.at(2).limits("media");
        assert_eq!(
            (lowered.blob_threshold_bytes, lowered.blob_threshold()),
            (256 << 10, 64 << 10)
        );
    }

    #[test]
    fn foreign_actors_follow_their_records() {
        let foreign = |epoch, op: pb::ForeignOp, name: &str| {
            Record::ForeignActor(pb::ForeignActor {
                epoch,
                op: op as i32,
                name: name.into(),
                port: 8080,
                ..Default::default()
            })
        };
        let mut h = ConfigHistory::default();
        h.push(foreign(1, pb::ForeignOp::Add, "echo"));
        h.push(foreign(2, pb::ForeignOp::Add, "payments.internal"));
        h.push(foreign(3, pb::ForeignOp::Remove, "echo"));
        assert!(h.at(0).foreign("echo").is_none());
        assert_eq!(h.at(1).foreign("echo").map(|f| f.port), Some(8080));
        assert_eq!(h.at(2).foreign_actors().count(), 2);
        assert!(h.at(3).foreign("echo").is_none());
        assert_eq!(h.at(3).epoch, 3);
        let at3 = h.at(3);
        let names: Vec<&str> = at3.foreign_actors().map(|f| f.name.as_str()).collect();
        assert_eq!(names, ["payments.internal"]);
    }

    #[test]
    fn parsing() {
        assert_eq!(
            Rate::parse("2/s"),
            Some(Rate {
                count: 2,
                per: Duration::from_secs(1)
            })
        );
        assert_eq!(Rate::parse("2/s").unwrap().render(), "2/s");
        assert!(Rate::parse("0/s").is_none());
        assert!(Rate::parse("2/d").is_none());
        assert_eq!(
            Rate::parse("10000/h").map(|r| r.count),
            Some(Rate::MAX_COUNT)
        );
        assert!(Rate::parse("10001/s").is_none());
        assert!(Rate::parse("4294967295/s").is_none());
        assert_eq!(
            Capability::parse("http:*.Example.com"),
            Some(Capability::Http("*.example.com".into()))
        );
        assert_eq!(
            Capability::parse("secret:stripe-key"),
            Some(Capability::Secret("stripe-key".into()))
        );
        assert!(Capability::parse("http:").is_none());
        assert!(Capability::parse("ftp:x").is_none());
        assert_eq!(
            Capability::parse("connection:send-now"),
            Some(Capability::ConnectionSendNow)
        );
        assert_eq!(
            Capability::ConnectionSendNow.render(),
            "connection:send-now"
        );
        assert!(Capability::parse("connection:send").is_none());
        assert_eq!(Delivery::default_for("get"), Delivery::ReplaySafe);
        assert_eq!(Delivery::default_for("POST"), Delivery::Unsafe);
    }

    /// An IPv6 literal is the same capability with or without brackets, and
    /// a port is not a capability. Lookup uses the fetch host, brackets included.
    #[test]
    fn ipv6_literals_match_and_ports_are_rejected() {
        assert_eq!(
            Capability::parse("http:[::1]").map(|c| c.render()),
            Some("http:::1".into())
        );
        assert_eq!(
            Capability::parse("http:[2001:DB8::1]").map(|c| c.render()),
            Some("http:2001:db8::1".into())
        );
        assert_eq!(
            Capability::parse("http:::1").map(|c| c.render()),
            Some("http:::1".into())
        );
        assert_eq!(
            Capability::parse("http:[fe80::1%25eth0]").map(|c| c.render()),
            Some("http:fe80::1%25eth0".into())
        );
        for cap in [
            "http:example.com:8443",
            "http:[::1]:8443",
            "http:127.0.0.1:9",
            "http:*.example.com:443",
        ] {
            assert!(Capability::parse(cap).is_none(), "{cap}");
            let why = http_capability_rejection(cap).unwrap_or_default();
            assert!(
                why.contains("ports are not part of the capability"),
                "{cap}: {why}"
            );
        }
        assert!(Capability::parse("http:[example.com]").is_none());
        assert!(Capability::parse("http:[foo:bar]").is_none());
        assert!(Capability::parse("http:foo%bar").is_none());
        assert_eq!(
            Capability::parse("http:[::ffff:127.0.0.1]").map(|c| c.render()),
            Some("http:::ffff:127.0.0.1".into())
        );
        assert_eq!(http_capability_host("[example.com]"), "[example.com]");
        assert!(http_match("example.com", "[example.com]").is_none());
        assert!(http_capability_rejection("http:ftp").is_none());
        let fetched = crate::http::parse_url("http://[::1]/").unwrap().host;
        assert_eq!(http_capability_host(&fetched), "::1");
        let zone = crate::http::parse_url("http://[fe80::1%25eth0]/")
            .unwrap()
            .host;
        assert_eq!(http_capability_host(&zone), "fe80::1%25eth0");
        assert_eq!(http_match("fe80::1%25eth0", &zone), Some(usize::MAX));
        assert_eq!(http_match("::1", &fetched), Some(usize::MAX));
        assert_eq!(http_match("[::1]", "::1"), Some(usize::MAX));
        let mut c = Config::default();
        c.apply(&grant(1, "http:::1", pb::GrantOp::Grant, None));
        assert_eq!(
            c.http_grant("billing", &fetched).unwrap().capability,
            "http:::1"
        );
        assert!(c.http_grant("billing", "[2001:db8::1]").is_none());
    }

    #[test]
    fn the_privacy_mode_follows_its_records_by_epoch() {
        let mode = |epoch, mode: pb::PrivacyState| {
            Record::PrivacyMode(pb::PrivacyMode {
                epoch,
                mode: mode as i32,
                audit: None,
                reseal_requested: false,
            })
        };
        let mut h = ConfigHistory::default();
        assert_eq!(h.at(0).privacy(), (pb::PrivacyState::Off, None));
        h.push(mode(2, pb::PrivacyState::On));
        h.push(mode(4, pb::PrivacyState::Off));
        assert_eq!(h.at(1).privacy(), (pb::PrivacyState::Off, None));
        assert_eq!(h.at(2).privacy(), (pb::PrivacyState::On, Some(2)));
        assert_eq!(h.at(3).privacy(), (pb::PrivacyState::On, Some(2)));
        assert_eq!(h.at(4).privacy(), (pb::PrivacyState::Off, Some(4)));
        assert_eq!(h.at(4).epoch, 4);
    }
}

#[cfg(test)]
mod secret_link_tests {
    use super::*;

    #[test]
    fn admitted_epoch_keeps_its_link_and_unlink_keeps_the_new_generation() {
        let mut history = ConfigHistory::default();
        let link = |epoch, generation, backend: &str, reference: &str| {
            Record::SecretLink(pb::SecretLink {
                name: "service-token".into(),
                backend: backend.into(),
                r#ref: reference.into(),
                binding: if backend.is_empty() {
                    "file"
                } else {
                    "trusted-provider"
                }
                .into(),
                canonical_ref: reference.into(),
                epoch,
                generation,
                audit: None,
            })
        };
        history.push(link(1, 1, "bao", "secret/old#token"));
        let admitted = history.at(1);
        history.push(link(2, 2, "bao", "secret/new#token"));
        history.push(link(3, 3, "", ""));
        let old = admitted.secret_link("service-token").unwrap();
        assert_eq!(
            (old.generation, old.r#ref.as_str()),
            (1, "secret/old#token")
        );
        let changed = history.at(2);
        let changed = changed.secret_link("service-token").unwrap();
        assert_eq!(
            (changed.generation, changed.r#ref.as_str()),
            (2, "secret/new#token")
        );
        let unlinked = history.at(3);
        let unlinked = unlinked.secret_link("service-token").unwrap();
        assert!(unlinked.backend.is_empty());
        assert_eq!(unlinked.generation, 3);
        assert_eq!(history.at(1).secret_link("service-token"), Some(old));
    }

    /// A name is linked from its link to its unlink, at the epoch asked for;
    /// the record an unlink leaves is not a link, and a name that was never
    /// linked is not one either.
    #[test]
    fn a_name_is_linked_between_its_link_and_its_unlink() {
        let mut history = ConfigHistory::default();
        let link = |epoch, generation, backend: &str| {
            Record::SecretLink(pb::SecretLink {
                name: "service-token".into(),
                backend: backend.into(),
                r#ref: if backend.is_empty() {
                    ""
                } else {
                    "secret/a#token"
                }
                .into(),
                epoch,
                generation,
                ..Default::default()
            })
        };
        history.push(link(2, 1, "bao"));
        history.push(link(3, 2, ""));
        history.push(link(4, 3, "bao"));
        let mut linked = |epoch: u64, name: &str| history.at(epoch).secret_is_linked(name);
        assert!(!linked(1, "service-token"), "before the link");
        assert!(linked(2, "service-token"), "linked");
        assert!(!linked(3, "service-token"), "unlinked again");
        assert!(linked(4, "service-token"), "linked again");
        assert!(!linked(4, "other-token"), "never linked");
        assert!(history.at(3).secret_link("service-token").is_some());
    }

    /// An older grant has no `in_forks` field. Applying it keeps compute.
    /// A later grant that writes `recorded` replaces that mode.
    #[test]
    fn an_older_grant_without_in_forks_stays_compute() {
        let mut config = Config::default();
        config.apply(&Record::Grant(pb::Grant {
            epoch: 1,
            op: pb::GrantOp::Grant as i32,
            kind: "counter".into(),
            capability: "secret:signing-key".into(),
            ..Default::default()
        }));
        assert_eq!(
            config
                .grant("counter", "secret:signing-key")
                .unwrap()
                .in_forks,
            InForks::Compute
        );
        config.apply(&Record::Grant(pb::Grant {
            epoch: 2,
            op: pb::GrantOp::Grant as i32,
            kind: "counter".into(),
            capability: "secret:signing-key".into(),
            in_forks: "recorded".into(),
            ..Default::default()
        }));
        assert_eq!(
            config
                .grant("counter", "secret:signing-key")
                .unwrap()
                .in_forks,
            InForks::Recorded
        );
        assert_eq!(InForks::parse("compute"), Some(InForks::Compute));
        assert_eq!(InForks::parse("recorded"), Some(InForks::Recorded));
        assert_eq!(InForks::parse("sandbox"), None);
        assert_eq!(InForks::from_record(""), Some(InForks::Compute));
    }
}
