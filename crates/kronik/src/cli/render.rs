//! Human output: short, in English, and ending with the exact next
//! commands. `--json` bypasses all of this.

mod shell;

pub use shell::shell_quote;

use std::fmt::Write as _;

use kronik_api::types::{
    ActorsResponse, BlobReference, Connection, ConnectionCloseResponse, ConnectionsResponse,
    DeadLettersResponse, DeployResponse, DeploymentsResponse, EffectSecret, EffectSummary,
    ForkTurnResponse, GrantResponse, GrantsResponse, HistoryResponse, InspectResponse,
    LimitsListResponse, LimitsResponse, LimitsView, OrphansResponse, Outcome, Payload, Reply,
    RevokeResponse, Route, SecretBackendsResponse, SecretDeleteResponse, SecretHistoryResponse,
    SecretLinkResponse, SecretResponse, SecretRestoreResponse, SecretVersionPhase, SecretsResponse,
    TimersResponse, TraceBound, TraceNode, TraceResponse, TurnResponse, TurnSummary,
};
use kronik_core::error::{ApiError, ErrorCode};
use kronik_core::explain::{Topic, TopicKind};

use super::units;

/// What a turn response answers.
pub enum TurnContext {
    /// `kronik send` to `actor`; `rerun` is the command without `--dry-run`.
    Send { actor: String, rerun: String },
    /// `kronik dead-letters resend` of dead letter `id`.
    Resend { id: String, rerun: String },
}

/// Code, message, hint and docs of an error.
pub fn error(e: &ApiError) -> String {
    let mut out = format!("error: {}: {}\n", e.code, e.message);
    if let Some(hint) = &e.hint {
        let _ = writeln!(out, "hint:  {hint}");
    }
    let _ = writeln!(out, "docs:  {}", e.code.docs());
    out
}

fn grant_command(hint: &str) -> Option<String> {
    let (kind, capability) = hint
        .strip_prefix("kronik grant ")?
        .strip_suffix(" --reason '...'")?
        .split_once(' ')?;
    Some(format!(
        "kronik grant {} {} --reason '...'",
        shell_quote(kind),
        shell_quote(capability)
    ))
}

pub fn deploy(r: &DeployResponse, rerun: &str, gateway: impl FnOnce() -> Option<String>) -> String {
    let d = &r.deployment;
    let mut out = String::new();
    let _ = match (r.dry_run, r.unchanged) {
        (true, true) => writeln!(
            out,
            "Dry run: {} already runs {}; deploying it again changes nothing",
            d.kind, d.code_hash
        ),
        (true, false) => writeln!(
            out,
            "Dry run: {} {} (schema {}) can be deployed; nothing was written",
            d.kind, d.code_hash, d.schema_version
        ),
        (false, true) => writeln!(
            out,
            "{} already runs {}; nothing changed",
            d.kind, d.code_hash
        ),
        (false, false) => writeln!(
            out,
            "Deployed {} {} (schema {}) at lsn {}, epoch {}",
            d.kind, d.code_hash, d.schema_version, d.lsn, d.epoch
        ),
    };
    let routes: Vec<String> = d
        .routes
        .iter()
        .map(|r| format!("{} {}", r.method, r.pattern))
        .collect();
    field(&mut out, "Routes", &routes, "none");
    field(&mut out, "Capabilities", &d.capabilities, "none");
    // The API's warnings end with the exact command for each capability that
    // the manifest asks for and that has no grant yet; the commands go to
    // `Next`.
    let mut warnings = Vec::new();
    let mut grants = Vec::new();
    for w in &r.warnings {
        if let Some((text, hint)) = w.split_once("; run: ")
            && let Some(grant) = grant_command(hint)
        {
            warnings.push(text.to_owned());
            grants.push(grant);
        } else {
            warnings.push(w.clone());
        }
    }
    field(&mut out, "Warnings", &warnings, "");
    let next_cmds = match (r.dry_run, r.unchanged) {
        (true, false) => [vec![rerun.to_owned()], grants].concat(),
        (_, true) => [grants, vec!["kronik actors list".to_owned()]].concat(),
        (false, false) => {
            let mut cmds = grants;
            if let Some(route) = d.routes.first()
                && let Some(url) = gateway()
            {
                cmds.push(curl(route, &url));
            }
            let kind = shell_quote(&d.kind);
            cmds.push(format!("kronik send {kind}/<key> <name> --reason \"...\""));
            cmds.push(format!("kronik history {kind}/<key>"));
            cmds
        }
    };
    out.push_str(&next(&next_cmds));
    out
}

/// A curl command for a route, with `{param}` shown as `<param>`.
fn curl(route: &Route, gateway: &str) -> String {
    let url = shell_quote(&format!(
        "{gateway}{}",
        route.pattern.replace('{', "<").replace('}', ">")
    ));
    match route.method.as_str() {
        "GET" => format!("curl {url}"),
        "HEAD" => format!("curl -I {url}"),
        method => format!("curl -X {} {url}", shell_quote(method)),
    }
}

fn reply_lines(reply: &Reply) -> Vec<String> {
    let mut lines = match &reply.blob {
        Some(blob) => vec![format!("Blob {} ({} bytes)", blob.hash, blob.size)],
        None => payload_lines(&reply.body),
    };
    lines.extend(
        reply
            .blobs
            .iter()
            .map(|blob| format!("Attachment {} ({} bytes)", blob.hash, blob.size)),
    );
    lines
}

pub fn turn(t: &TurnResponse, ctx: &TurnContext) -> String {
    let mut out = String::new();
    let unknown = ErrorCode::EffectOutcomeUnknown;
    let Some(outcome) = &t.outcome else {
        let (what, rerun) = match ctx {
            TurnContext::Send { rerun, .. } => ("the message is valid; nothing was sent", rerun),
            TurnContext::Resend { rerun, .. } => {
                ("the dead letter can be resent; nothing was sent", rerun)
            }
        };
        let _ = writeln!(out, "Dry run: {what}");
        if matches!(ctx, TurnContext::Resend { .. }) {
            let _ = writeln!(
                out,
                "If the original error was {unknown}: {}",
                unknown.hint()
            );
        }
        out.push_str(&next(std::slice::from_ref(rerun)));
        return out;
    };
    let id = t.turn_id.as_deref().unwrap_or("-");
    let committed = outcome.kind == "committed";
    let _ = match ctx {
        TurnContext::Send { actor, .. } => {
            writeln!(out, "Turn {id} {} on {actor}", verb(&outcome.kind))
        }
        TurnContext::Resend { id: dead, .. } => writeln!(
            out,
            "Resent {dead} as turn {id}, which {}",
            verb(&outcome.kind)
        ),
    };
    if let Some(reply) = &t.reply {
        field(&mut out, "Reply", &reply_lines(reply), "");
    }
    if committed {
        let cmds = match ctx {
            TurnContext::Send { actor, .. } => vec![history_command(actor), inspect_command(actor)],
            TurnContext::Resend { .. } => vec!["kronik dead-letters list".to_owned()],
        };
        out.push_str(&next(&cmds));
        return out;
    }
    field(&mut out, "Error", &[failure(outcome)], "");
    let mut cmds = Vec::new();
    let advice = if outcome.kind == "effect_outcome_unknown"
        || outcome.error_code.as_deref() == Some(unknown.as_str())
    {
        cmds.push(unknown.docs());
        unknown.hint()
    } else {
        if let TurnContext::Send { .. } = ctx {
            cmds.push(format!(
                "kronik dead-letters resend {} --reason \"...\"",
                shell_quote(id)
            ));
        }
        if let Some(code) = &outcome.error_code {
            cmds.push(format!("kronik explain {}", shell_quote(code)));
        }
        "fix the cause, then resend it"
    };
    field(&mut out, "Dead letter", &[format!("{id}: {advice}")], "");
    cmds.push(match ctx {
        TurnContext::Send { actor, .. } => history_command(actor),
        TurnContext::Resend { .. } => "kronik dead-letters list".to_owned(),
    });
    out.push_str(&next(&cmds));
    out
}

/// How a turn ended, as a verb phrase.
fn verb(kind: &str) -> &str {
    match kind {
        "committed" => "committed",
        "rejected" => "was rejected",
        "failed" => "failed",
        "trap" => "trapped",
        "fuel_exhausted" => "ran out of fuel",
        "memory_limit" => "hit the memory limit",
        "effect_outcome_unknown" => "has an uncertain effect outcome",
        other => other,
    }
}

/// `CODE: message` of a failed outcome.
fn failure(o: &Outcome) -> String {
    match (&o.error_code, &o.message) {
        (Some(code), Some(m)) => coded(code, m),
        (Some(code), None) => code.clone(),
        (None, Some(m)) => m.clone(),
        (None, None) => verb(&o.kind).to_owned(),
    }
}

/// `CODE: message`, with the code once: the message of an error the host
/// raised already starts with its code (`BLOB_NOT_HELD: the turn neither
/// holds nor received the blob …`), and the log keeps it so.
fn coded(code: &str, message: &str) -> String {
    if message.is_empty() || message == code {
        code.to_owned()
    } else if code.is_empty()
        || message
            .strip_prefix(code)
            .is_some_and(|rest| rest.starts_with(": "))
    {
        message.to_owned()
    } else {
        format!("{code}: {message}")
    }
}

fn history_command(actor: &str) -> String {
    format!("kronik history {}", shell_quote(actor))
}

fn inspect_command(actor: &str) -> String {
    format!("kronik actors inspect {}", shell_quote(actor))
}

pub fn actors(r: &ActorsResponse, more: &str) -> String {
    if r.actors.is_empty() {
        let mut out = String::from("No actors yet; an actor appears with its first turn.\n");
        out.push_str(&next(&[
            "kronik deploy <wasm> --reason \"...\"".to_owned(),
            "kronik send <kind/key> <name> --reason \"...\"".to_owned(),
        ]));
        return out;
    }
    let rows = r
        .actors
        .iter()
        .map(|a| {
            vec![
                format!("{}/{}", a.kind, a.key),
                a.schema_version.to_string(),
                a.turns.to_string(),
                a.last_turn_id.clone(),
                if a.sql { "yes" } else { "no" }.to_owned(),
            ]
        })
        .collect();
    let mut out = table(&["ACTOR", "SCHEMA", "TURNS", "LAST TURN", "SQL"], rows);
    let mut cmds = Vec::new();
    if let Some(a) = r.actors.first() {
        let actor = format!("{}/{}", a.kind, a.key);
        cmds.push(inspect_command(&actor));
        cmds.push(history_command(&actor));
    }
    if let Some(after) = &r.next {
        cmds.push(format!("{more} --after {}", shell_quote(after)));
    }
    out.push_str(&next(&cmds));
    out
}

pub fn inspect(r: &InspectResponse) -> String {
    let a = &r.actor;
    let actor = format!("{}/{}", a.kind, a.key);
    let mut out = String::new();
    let turns = if a.turns == 1 { "turn" } else { "turns" };
    field8(
        &mut out,
        "Actor",
        &[format!(
            "{actor} (schema {}, {} {turns}, last turn {})",
            a.schema_version, a.turns, a.last_turn_id
        )],
    );
    let mut state: Vec<String> = r
        .state
        .iter()
        .map(|s| {
            let mut line = format!("{} = {}  (lsn {}", s.key, value(&s.value), s.lsn);
            if let Some(subject) = &s.subject {
                let _ = write!(line, ", subject {subject}");
            }
            line.push(')');
            line
        })
        .collect();
    if state.is_empty() {
        state.push("(none)".to_owned());
    }
    field8(&mut out, "State", &state);
    if let Some(sql) = &r.sql {
        let mut tables: Vec<String> = sql
            .tables
            .iter()
            .map(|t| {
                let rows = if t.rows == 1 { "row" } else { "rows" };
                format!("{}: {} {rows}", t.name, t.rows)
            })
            .collect();
        if tables.is_empty() {
            tables.push("(no tables)".to_owned());
        }
        field8(&mut out, "SQL", &tables);
    }
    if let Some(blobs) = r.blobs.filter(|b| b.held > 0) {
        let noun = if blobs.held == 1 { "blob" } else { "blobs" };
        field8(
            &mut out,
            "Blobs",
            &[format!(
                "{} {noun} held, {}; kronik blobs list --actor {}",
                blobs.held,
                units::size(blobs.bytes),
                shell_quote(&actor)
            )],
        );
    }
    out.push_str(&next(&[
        history_command(&actor),
        format!("kronik actors timers {}", shell_quote(&actor)),
    ]));
    out
}

/// A blob's hash as the CLI shows it: its scheme and first 12 hex
/// characters, as `CodeHash::short` does. `--json` has the whole hash.
fn short_blob_hash(hash: &str) -> String {
    match hash.split_once(':') {
        Some((scheme, hex)) if hex.len() > 12 => format!("{scheme}:{}", &hex[..12]),
        _ => hash.to_owned(),
    }
}

/// A turn's blob references as `blob b3:4f1c09ab77e9 (300.0 MiB)`, several
/// separated by a comma; `-` when it carries none.
fn blobs_cell(blobs: &[BlobReference]) -> String {
    if blobs.is_empty() {
        return "-".to_owned();
    }
    blobs
        .iter()
        .map(|b| {
            format!(
                "blob {} ({})",
                short_blob_hash(&b.hash),
                units::rounded_size(b.size)
            )
        })
        .collect::<Vec<_>>()
        .join(", ")
}

fn history_tables(r: &HistoryResponse) -> String {
    let with_blobs = r.turns.iter().any(|t| !t.blobs.is_empty());
    let rows = r
        .turns
        .iter()
        .map(|t| {
            let mut row = vec![
                t.turn_id.clone(),
                t.input.kind.clone(),
                clip(&short_connection_ids(&t.input.summary), 40),
                clip(&outcome(&t.outcome), 60),
                clip(&changes(t), 40),
            ];
            if with_blobs {
                row.push(clip(&blobs_cell(&t.blobs), 60));
            }
            row.push(t.code_hash.clone());
            row
        })
        .collect();
    let mut header = vec!["TURN", "TYPE", "INPUT", "OUTCOME", "CHANGES"];
    if with_blobs {
        header.push("BLOBS");
    }
    header.push("CODE");
    let mut out = table(&header, rows);
    // An HTTP effect's target is its request; a denied one has no request.
    // The secret versions the effects used (M23) are one more column, there
    // only when some effect used a secret.
    let with_secrets = r
        .turns
        .iter()
        .flat_map(|t| &t.effects)
        .any(|e| !e.secrets.is_empty());
    let effects: Vec<Vec<String>> = r
        .turns
        .iter()
        .flat_map(|t| {
            t.effects.iter().map(move |e| {
                let mut row = vec![
                    t.turn_id.clone(),
                    e.kind.clone(),
                    clip(e.request.as_ref().unwrap_or(&e.target), 60),
                    e.delivery.clone().unwrap_or_else(|| "-".to_owned()),
                    e.status.clone(),
                    clip(e.error.as_deref().unwrap_or("-"), 60),
                ];
                if with_secrets {
                    row.push(secrets_cell(&e.secrets));
                }
                row
            })
        })
        .collect();
    if !effects.is_empty() {
        out.push('\n');
        let mut header = vec!["TURN", "EFFECT", "TARGET", "DELIVERY", "STATUS", "ERROR"];
        if with_secrets {
            header.push("SECRETS");
        }
        out.push_str(&table(&header, effects));
    }
    let ops: Vec<Vec<String>> = r
        .turns
        .iter()
        .flat_map(|t| {
            t.connection_ops.iter().map(move |op| {
                let what = match (&op.kind, op.bytes, op.code) {
                    (Some(kind), Some(bytes), _) => format!("{kind} {bytes} B"),
                    (_, _, Some(code)) => code.to_string(),
                    _ => "-".to_owned(),
                };
                let first = op.connections.first().map_or("-", String::as_str);
                let targets = if op.targets > 1 {
                    format!("{first} and {} more", op.targets - 1)
                } else {
                    first.to_owned()
                };
                let fates = op.fates.as_ref().map_or_else(
                    || "-".to_owned(),
                    |f| {
                        format!(
                            "{} written, {} queued, {} dropped, {} unknown",
                            f.written, f.queued, f.dropped, f.unknown
                        )
                    },
                );
                vec![t.turn_id.clone(), op.op.clone(), targets, what, fates]
            })
        })
        .collect();
    if !ops.is_empty() {
        out.push('\n');
        out.push_str(&table(
            &["TURN", "CONNECTION OP", "TO", "FRAME", "FATES"],
            ops,
        ));
    }
    out
}

pub fn history(
    actor: &str,
    r: &HistoryResponse,
    limit: Option<u32>,
    connection: Option<&str>,
) -> String {
    let mut out = if !r.turns.is_empty() {
        history_tables(r)
    } else if r.next.is_some() || connection.is_some() {
        format!("No matching turns in this scan of {actor}.\n")
    } else {
        return format!("{actor} has no turns.\n");
    };
    // A denied effect's hint is the exact command that grants it.
    let mut cmds: Vec<String> = Vec::new();
    for hint in r
        .turns
        .iter()
        .flat_map(|t| &t.effects)
        .filter_map(|e| grant_command(e.hint.as_deref()?))
    {
        if !cmds.contains(&hint) {
            cmds.push(hint);
        }
    }
    if let Some(before) = r.next {
        let mut more = history_command(actor);
        if let Some(id) = connection {
            let _ = write!(more, " --connection {}", shell_quote(id));
        }
        let _ = write!(more, " --before {before}");
        if let Some(l) = limit {
            let _ = write!(more, " --limit {l}");
        }
        cmds.push(more);
    }
    if r.turns.iter().any(|t| t.outcome.kind != "committed") {
        cmds.push("kronik dead-letters list".to_owned());
    }
    if cmds.is_empty() {
        cmds.push(inspect_command(actor));
    }
    out.push_str(&next(&cmds));
    out
}

fn outcome(o: &Outcome) -> String {
    if o.kind == "committed" {
        "committed".to_owned()
    } else {
        format!("{} ({})", verb(&o.kind), failure(o))
    }
}

/// The secret versions an effect used, as `secret:<name>@v<N> (<hash>)`
/// with the first 8 hex characters of the version hash, several separated
/// by a comma; `-` for an effect that used none. Never clipped: the version
/// is the point.
fn secrets_cell(secrets: &[EffectSecret]) -> String {
    if secrets.is_empty() {
        return "-".to_owned();
    }
    secrets
        .iter()
        .map(|s| format!("secret:{}@v{} ({})", s.name, s.version, s.version_hash))
        .collect::<Vec<_>>()
        .join(", ")
}

/// The header of [`effect_rows`]: the columns of a fork turn's effects.
fn effect_header(with_secrets: bool) -> Vec<&'static str> {
    let mut header = vec!["EFFECT", "TARGET", "DELIVERY", "STATUS", "ERROR"];
    if with_secrets {
        header.push("SECRETS");
    }
    header
}

/// The effects of a turn as table rows: effect, target, delivery class,
/// status and the guest's error, and the secret versions the effect used
/// when `with_secrets` (M23).
fn effect_rows(effects: &[EffectSummary], with_secrets: bool) -> Vec<Vec<String>> {
    effects
        .iter()
        .map(|e| {
            let mut row = vec![
                e.kind.clone(),
                e.target.clone(),
                e.delivery.clone().unwrap_or_else(|| "-".to_owned()),
                match (&e.grounding, &e.simulator) {
                    (Some(g), Some(s)) => format!("{} ({g}: {s})", e.status),
                    (Some(g), None) => format!("{} ({g})", e.status),
                    _ => e.status.clone(),
                },
                clip(e.error.as_deref().unwrap_or("-"), 60),
            ];
            if with_secrets {
                row.push(secrets_cell(&e.secrets));
            }
            row
        })
        .collect()
}

/// A turn run in a fork (`kronik send --fork`).
pub fn fork_turn(t: &ForkTurnResponse, actor: &str) -> String {
    let mut out = format!(
        "Turn {} {} on {actor} in fork {}\n",
        t.turn_id,
        verb(&t.outcome.kind),
        t.fork
    );
    if let Some(reply) = &t.reply {
        field(&mut out, "Reply", &reply_lines(reply), "");
    }
    if t.outcome.kind != "committed" {
        field(&mut out, "Error", &[failure(&t.outcome)], "");
    }
    if !t.effects.is_empty() {
        let with_secrets = t.effects.iter().any(|e| !e.secrets.is_empty());
        out.push('\n');
        out.push_str(&table(
            &effect_header(with_secrets),
            effect_rows(&t.effects, with_secrets),
        ));
    }
    out.push_str(&next(&[
        format!("kronik diff show {}", shell_quote(&t.fork)),
        "kronik fork list".to_owned(),
    ]));
    out
}

/// The blob references after a trace line's outcome, or nothing.
fn blob_suffix(blobs: &[BlobReference]) -> String {
    if blobs.is_empty() {
        String::new()
    } else {
        format!("  {}", clip(&blobs_cell(blobs), 60))
    }
}

/// One turn of a causal tree on one line.
fn trace_line(
    turn_id: &str,
    actor: Option<&str>,
    input: &str,
    o: &Outcome,
    blobs: &[BlobReference],
) -> String {
    let actor = actor.map(|a| format!("  {a}")).unwrap_or_default();
    format!(
        "{turn_id}{actor}  {}  {}{}",
        clip(input, 50),
        clip(&outcome(o), 60),
        blob_suffix(blobs)
    )
}

/// `kronik trace`: the root input, the turns from it down to the traced
/// one, and what that one caused, as a tree.
pub fn trace(r: &TraceResponse) -> String {
    let mut out = format!("Trace of {} on {}\n", r.turn.turn_id, r.actor);
    if let Some(root) = &r.root {
        let _ = writeln!(
            out,
            "Root     {} {} at lsn {} (root id {}){}",
            root.input.kind,
            root.input.summary,
            root.lsn,
            clip(&root.root_id, 13),
            blob_suffix(&root.blobs)
        );
    }
    out.push('\n');
    let summary = |t: &TurnSummary| format!("{} {}", t.input.kind, t.input.summary);
    let prefix = |depth: usize| match depth {
        0 => String::new(),
        d => format!("{}└─ ", "   ".repeat(d - 1)),
    };
    for (depth, t) in r.ancestors.iter().enumerate() {
        let _ = writeln!(
            out,
            "{}{}",
            prefix(depth),
            trace_line(&t.turn_id, None, &summary(t), &t.outcome, &t.blobs)
        );
    }
    let depth = r.ancestors.len();
    let _ = writeln!(
        out,
        "{}{}   <- this turn",
        prefix(depth),
        trace_line(
            &r.turn.turn_id,
            Some(&r.actor),
            &summary(&r.turn),
            &r.turn.outcome,
            &r.turn.blobs
        )
    );
    tree(&mut out, &r.descendants, &"   ".repeat(depth));
    let hit = |bound| r.truncated_by.contains(&bound);
    if hit(TraceBound::Descendants) || r.truncated && r.truncated_by.is_empty() {
        out.push_str("… more than 1000 turns follow from it; the tree stops here\n");
    }
    if hit(TraceBound::Turns) {
        out.push_str(
            "… the causal tree has more turns than a trace reads: it shows the 2000 \
             nearest this one in the log and the root input\n",
        );
    }
    out.push_str(&next(&[history_command(&r.actor)]));
    out
}

fn tree(out: &mut String, nodes: &[TraceNode], indent: &str) {
    for (i, n) in nodes.iter().enumerate() {
        let last = i + 1 == nodes.len();
        let _ = writeln!(
            out,
            "{indent}{}{}",
            if last { "└─ " } else { "├─ " },
            trace_line(
                &n.turn_id,
                Some(&n.actor),
                &format!("{} {}", n.input.kind, n.input.summary),
                &n.outcome,
                &n.blobs
            )
        );
        let deeper = format!("{indent}{}", if last { "   " } else { "│  " });
        tree(out, &n.children, &deeper);
    }
}

/// What a turn changed, briefly.
fn changes(t: &TurnSummary) -> String {
    let mut parts: Vec<String> = t
        .writes
        .iter()
        .map(|w| {
            let erased = if w.erased { " [erased]" } else { "" };
            format!("{} {}{erased}", w.op, w.key)
        })
        .collect();
    match t.messages.len() {
        0 => {}
        1 => parts.push(format!("message to {}", t.messages[0].to)),
        n => parts.push(format!("{n} messages")),
    }
    match t.sql_changes {
        0 => {}
        1 => parts.push("1 SQL change".to_owned()),
        n => parts.push(format!("{n} SQL changes")),
    }
    match t.effects.len() {
        0 => {}
        1 => parts.push("1 effect".to_owned()),
        n => parts.push(format!("{n} effects")),
    }
    if parts.is_empty() {
        "-".to_owned()
    } else {
        parts.join(", ")
    }
}

/// `more` is `Some(limit)` when the page has a `next`, so more follow.
pub fn dead_letters(r: &DeadLettersResponse, more: Option<Option<u32>>) -> String {
    if r.dead_letters.is_empty() {
        return "No dead letters.\n".to_owned();
    }
    let rows = r
        .dead_letters
        .iter()
        .map(|d| {
            vec![
                d.id.clone(),
                d.actor.clone(),
                clip(&format!("{} {}", d.input.kind, d.input.summary), 40),
                clip(&coded(&d.error_code, &d.message), 60),
                d.resent_as.clone().unwrap_or_else(|| "-".to_owned()),
            ]
        })
        .collect();
    let mut out = table(&["ID", "ACTOR", "INPUT", "ERROR", "RESENT AS"], rows);
    let unknown = ErrorCode::EffectOutcomeUnknown;
    if r.dead_letters
        .iter()
        .any(|d| d.resent_as.is_none() && d.error_code == unknown.as_str())
    {
        let _ = writeln!(out, "Warning  {unknown}: {}", unknown.hint());
    }
    let mut cmds = Vec::new();
    if let Some(d) = r.dead_letters.iter().find(|d| d.resent_as.is_none()) {
        if d.error_code != unknown.as_str() {
            cmds.push(format!(
                "kronik dead-letters resend {} --reason \"...\"",
                shell_quote(&d.id)
            ));
        }
        cmds.push(format!("kronik explain {}", shell_quote(&d.error_code)));
    }
    if let (Some(limit), Some(last)) = (more, r.dead_letters.last()) {
        let mut more = format!("kronik dead-letters list --after {}", shell_quote(&last.id));
        if let Some(l) = limit {
            let _ = write!(more, " --limit {l}");
        }
        cmds.push(more);
    }
    out.push_str(&next(&cmds));
    out
}

/// A summary with each connection id (`c-` and 32 hex digits) cut to its
/// first 8 digits, as git shortens hashes, so that the 40 characters of the
/// INPUT column keep what the input was: `frame c-3f9a0d1c… #3 text 27 B`.
/// `--json` and `kronik connections list` have the whole id.
fn short_connection_ids(summary: &str) -> String {
    summary
        .split(' ')
        .map(|word| match word.strip_prefix("c-") {
            Some(hex)
                if hex.len() == 32
                    && hex
                        .bytes()
                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) =>
            {
                format!("c-{}…", &hex[..8])
            }
            _ => word.to_owned(),
        })
        .collect::<Vec<_>>()
        .join(" ")
}

/// `kronik connections list`; `again` is the command with the same
/// filters, for the next page.
pub fn connections(r: &ConnectionsResponse, again: &str) -> String {
    if r.connections.is_empty() {
        return "No connections.\n".to_owned();
    }
    let rows = r
        .connections
        .iter()
        .map(|c| {
            vec![
                c.id.clone(),
                c.actor.clone(),
                c.protocol.clone(),
                clip(&c.route, 30),
                c.state.clone(),
                c.opened.turn_id.clone(),
                format!("{}/{}", c.frames.incoming, c.frames.out),
                c.closed.as_ref().map_or_else(
                    || "-".to_owned(),
                    |x| format!("{} {} ({})", x.initiator, x.code, x.cause),
                ),
            ]
        })
        .collect();
    let mut out = table(
        &[
            "ID",
            "ACTOR",
            "PROTOCOL",
            "ROUTE",
            "STATE",
            "OPENED",
            "FRAMES IN/OUT",
            "CLOSED",
        ],
        rows,
    );
    let mut cmds = Vec::new();
    if let Some(c) = r.connections.first() {
        cmds.push(format!("kronik connections inspect {}", shell_quote(&c.id)));
    }
    if let Some(after) = &r.next {
        cmds.push(format!("{again} --after {}", shell_quote(after)));
    }
    out.push_str(&next(&cmds));
    out
}

/// `kronik connections inspect`.
pub fn connection(c: &Connection) -> String {
    let f = &c.frames;
    let mut out = format!("Connection {}\n", c.id);
    let mut line = |k: &str, v: String| {
        let _ = writeln!(out, "  {k:<10} {v}");
    };
    line("Actor", c.actor.clone());
    line("Protocol", format!("{} {}", c.protocol, c.route));
    line("State", c.state.clone());
    line(
        "Opened",
        match c.opened.logical_time_ms {
            Some(ms) => format!("{} at {}", c.opened.turn_id, units::utc(ms)),
            None => c.opened.turn_id.clone(),
        },
    );
    if let Some(x) = &c.closed {
        line(
            "Closed",
            format!(
                "{} by the {}: {} ({})",
                x.turn_id, x.initiator, x.code, x.cause
            ),
        );
    }
    line(
        "Frames",
        format!(
            "{} in; {} out: {} written, {} queued, {} dropped, {} unknown",
            f.incoming, f.out, f.written, f.queued, f.dropped, f.unknown
        ),
    );
    if let Some(l) = &c.live {
        line("Queued", units::size(l.queued_bytes));
    }
    if let Some(s) = &c.subject {
        line("Subject", s.clone());
    }
    let id = shell_quote(&c.id);
    let mut cmds = vec![format!("{} --connection {id}", history_command(&c.actor))];
    if c.state == "open" {
        cmds.push(format!("kronik connections close {id} --reason \"...\""));
    }
    out.push_str(&next(&cmds));
    out
}

/// `kronik connections close`.
pub fn connection_close(r: &ConnectionCloseResponse, code: u16) -> String {
    let c = &r.connection;
    let mut out = if r.dry_run {
        format!(
            "Would close {} of {} with {code} (dry run)\n",
            c.id, c.actor
        )
    } else {
        format!(
            "Closing {} of {} with {code}: its close input records the reason\n",
            c.id, c.actor
        )
    };
    let id = shell_quote(&c.id);
    let cmd = if r.dry_run {
        format!("kronik connections close {id} --code {code} --reason \"...\"")
    } else {
        format!("kronik connections inspect {id}")
    };
    out.push_str(&next(&[cmd]));
    out
}

pub fn deployments(r: &DeploymentsResponse) -> String {
    let Some(last) = r.deployments.last() else {
        let mut out = String::from("No deployments yet.\n");
        out.push_str(&next(&["kronik deploy <wasm> --reason \"...\"".to_owned()]));
        return out;
    };
    let rows = r
        .deployments
        .iter()
        .map(|d| {
            vec![
                d.epoch.to_string(),
                d.lsn.to_string(),
                d.cause.clone(),
                d.kinds
                    .iter()
                    .map(|k| format!("{} {}", k.kind, k.code_hash))
                    .collect::<Vec<_>>()
                    .join(", "),
                d.token_id.clone(),
                clip(&d.reason, 40),
            ]
        })
        .collect();
    let mut out = table(&["EPOCH", "LSN", "CAUSE", "CODE", "BY", "REASON"], rows);
    // The first deployment has nothing before it to roll back to.
    let cmds = if r.deployments.len() > 1 {
        vec![format!("kronik rollback {} --reason \"...\"", last.epoch)]
    } else {
        vec!["kronik actors list".to_owned()]
    };
    out.push_str(&next(&cmds));
    out
}

pub fn grant(r: &GrantResponse, rerun: &str) -> String {
    let g = &r.grant;
    let mut out = String::new();
    let _ = if r.dry_run {
        writeln!(
            out,
            "Dry run: {} can be granted {} at epoch {}; nothing was written",
            g.kind, g.capability, g.epoch
        )
    } else {
        writeln!(
            out,
            "Granted {} to {} at lsn {}, epoch {}",
            g.capability, g.kind, g.lsn, g.epoch
        )
    };
    if g.capability.starts_with("http:") {
        field(&mut out, "Delivery", &[delivery(g.delivery.as_deref())], "");
        field(
            &mut out,
            "Rate",
            &[g.rate.clone().unwrap_or_else(|| "no limit".to_owned())],
            "",
        );
    }
    if g.capability.starts_with("secret:") {
        field(&mut out, "In forks", std::slice::from_ref(&g.in_forks), "");
    }
    let cmds = if r.dry_run {
        vec![rerun.to_owned()]
    } else {
        vec![
            format!("kronik grants list --kind {}", shell_quote(&g.kind)),
            format!(
                "kronik revoke {} {} --reason \"...\"",
                shell_quote(&g.kind),
                shell_quote(&g.capability)
            ),
        ]
    };
    out.push_str(&next(&cmds));
    out
}

/// An `http:` grant's delivery class; none means the method decides.
fn delivery(d: Option<&str>) -> String {
    d.map_or_else(
        || "by method: replay-safe for GET, HEAD and OPTIONS, unsafe otherwise".to_owned(),
        str::to_owned,
    )
}

pub fn revoke(r: &RevokeResponse, rerun: &str) -> String {
    let v = &r.revoked;
    let mut out = String::new();
    if r.dry_run {
        let _ = writeln!(
            out,
            "Dry run: {} can be revoked from {} at epoch {}; nothing was written",
            v.capability, v.kind, v.epoch
        );
        out.push_str(&next(&[rerun.to_owned()]));
    } else {
        let _ = writeln!(
            out,
            "Revoked {} from {} at lsn {}, epoch {}",
            v.capability, v.kind, v.lsn, v.epoch
        );
        out.push_str(&next(&[format!(
            "kronik grants list --kind {}",
            shell_quote(&v.kind)
        )]));
    }
    out
}

pub fn grants(r: &GrantsResponse) -> String {
    let Some(first) = r.grants.first() else {
        let mut out = String::from("No grants: every external effect is denied.\n");
        out.push_str(&next(&[
            "kronik grant <kind> <capability> --reason \"...\"".to_owned(),
        ]));
        return out;
    };
    let rows = r
        .grants
        .iter()
        .map(|g| {
            let http = g.capability.starts_with("http:");
            vec![
                g.kind.clone(),
                g.capability.clone(),
                match (&g.delivery, http) {
                    (Some(d), _) => d.clone(),
                    (None, true) => "by method".to_owned(),
                    (None, false) => "-".to_owned(),
                },
                g.rate.clone().unwrap_or_else(|| "-".to_owned()),
                g.in_forks.clone(),
                g.epoch.to_string(),
                clip(&g.reason, 40),
            ]
        })
        .collect();
    let mut out = table(
        &[
            "KIND",
            "CAPABILITY",
            "DELIVERY",
            "RATE",
            "IN-FORKS",
            "EPOCH",
            "REASON",
        ],
        rows,
    );
    out.push_str(&next(&[format!(
        "kronik revoke {} {} --reason \"...\"",
        shell_quote(&first.kind),
        shell_quote(&first.capability)
    )]));
    out
}

pub fn limits_set(r: &LimitsResponse, rerun: &str) -> String {
    let l = &r.limits;
    let epoch = l.epoch.unwrap_or_default();
    let mut out = String::new();
    let _ = if r.dry_run {
        writeln!(
            out,
            "Dry run: {} would get these limits at epoch {epoch}; nothing was written",
            l.kind
        )
    } else {
        writeln!(
            out,
            "Set the limits of {} at lsn {}, epoch {epoch}",
            l.kind,
            l.lsn.unwrap_or_default()
        )
    };
    for (label, value) in limit_values(l) {
        let _ = writeln!(out, "  {label:<18}{value}");
    }
    let cmds = if r.dry_run {
        vec![rerun.to_owned()]
    } else {
        vec![format!(
            "kronik limits show --kind {}",
            shell_quote(&l.kind)
        )]
    };
    out.push_str(&next(&cmds));
    out
}

/// Every limit, labelled, in human units.
fn limit_values(l: &LimitsView) -> [(&'static str, String); 12] {
    [
        ("Fuel", l.fuel.to_string()),
        ("Memory", units::size(l.memory_bytes)),
        ("Message size", units::size(l.message_bytes)),
        ("State value size", units::size(l.state_value_bytes)),
        ("SQL size", units::size(l.sql_bytes_per_actor)),
        ("Effect timeout", units::duration(l.effect_timeout_ms)),
        ("Effect response", units::size(l.effect_response_bytes)),
        ("Effect bytes", units::size(l.effect_bytes_per_turn)),
        ("Not fingerprinted", not_fingerprinted(l)),
        ("Blob threshold", units::size(l.blob_threshold_bytes)),
        ("Upload size", units::size(l.upload_bytes)),
        ("Blobs per actor", units::size(l.blob_bytes_per_actor)),
    ]
}

/// The header and query-parameter names left out of the type's HTTP
/// fingerprints besides the six default headers (ADR 0134), or `-`.
fn not_fingerprinted(l: &LimitsView) -> String {
    let mut parts = Vec::new();
    if !l.fingerprint_exclude_headers.is_empty() {
        parts.push(format!(
            "headers {}",
            l.fingerprint_exclude_headers.join(",")
        ));
    }
    if !l.fingerprint_exclude_query.is_empty() {
        parts.push(format!("query {}", l.fingerprint_exclude_query.join(",")));
    }
    if parts.is_empty() {
        "-".to_owned()
    } else {
        parts.join("; ")
    }
}

pub fn limits(r: &LimitsListResponse) -> String {
    let Some(first) = r.limits.first() else {
        let mut out = String::from("No actor types yet; limits apply per actor type.\n");
        out.push_str(&next(&["kronik deploy <wasm> --reason \"...\"".to_owned()]));
        return out;
    };
    let rows = r
        .limits
        .iter()
        .map(|l| {
            let mut row = vec![l.kind.clone()];
            row.extend(limit_values(l).into_iter().map(|(_, v)| v));
            row
        })
        .collect();
    let mut out = table(
        &[
            "KIND",
            "FUEL",
            "MEMORY",
            "MESSAGE",
            "STATE VALUE",
            "SQL",
            "EFFECT TIMEOUT",
            "EFFECT RESPONSE",
            "EFFECT BYTES",
            "NOT FINGERPRINTED",
            "BLOB THRESHOLD",
            "UPLOAD",
            "BLOBS PER ACTOR",
        ],
        rows,
    );
    out.push_str(&next(&[format!(
        "kronik limits set {} --fuel <n> --reason \"...\"",
        shell_quote(&first.kind)
    )]));
    out
}

pub fn secret_set(name: &str, r: &SecretResponse, rerun: &str) -> String {
    let mut out = String::new();
    let Some(s) = &r.secret else {
        let _ = writeln!(
            out,
            "Dry run: secret {name} can be stored; nothing was written"
        );
        out.push_str(&next(&[format!("{rerun}   (value on stdin)")]));
        return out;
    };
    let _ = writeln!(out, "Stored secret {}, version {}", s.name, s.version);
    field(
        &mut out,
        "Version hash",
        std::slice::from_ref(&s.version_hash),
        "",
    );
    out.push_str(&next(&[
        format!(
            "kronik grant <kind> {} --reason \"...\"",
            shell_quote(&format!("secret:{}", s.name))
        ),
        "kronik secret list".to_owned(),
    ]));
    out
}

pub fn secrets(r: &SecretsResponse) -> String {
    if r.secrets.is_empty() && r.links.is_empty() {
        let mut out = String::from("No secrets.\n");
        out.push_str(&next(&[
            "kronik secret set <name> --reason \"...\"   (value on stdin)".to_owned(),
        ]));
        return out;
    }
    let rows = r
        .secrets
        .iter()
        .map(|s| {
            vec![
                s.name.clone(),
                s.version.to_string(),
                s.version_hash.clone(),
                units::utc(s.created_wall_ms),
            ]
        })
        .collect();
    let mut out = if r.secrets.is_empty() {
        String::from("No observed secret versions.\n")
    } else {
        table(&["NAME", "VERSION", "VERSION HASH", "CREATED"], rows)
    };
    if !r.links.is_empty() {
        let _ = writeln!(out, "\nBindings");
        out.push_str(&table(
            &["NAME", "BACKEND", "REFERENCE", "GENERATION", "EPOCH"],
            r.links
                .iter()
                .map(|link| {
                    vec![
                        link.name.clone(),
                        if link.backend.is_empty() {
                            "built-in".into()
                        } else {
                            link.backend.clone()
                        },
                        link.r#ref.clone(),
                        link.generation.to_string(),
                        link.epoch.to_string(),
                    ]
                })
                .collect(),
        ));
    }
    if let Some(first) = r.secrets.first() {
        out.push_str(&next(&[format!(
            "kronik grant <kind> {} --reason \"...\"",
            shell_quote(&format!("secret:{}", first.name))
        )]));
    } else if let Some(first) = r.links.first() {
        out.push_str(&next(&[format!(
            "kronik secret refresh {} --reason \"...\"",
            shell_quote(&first.name)
        )]));
    }
    out
}

pub fn secret_deleted(r: &SecretDeleteResponse, rerun: &str) -> String {
    let d = &r.deleted;
    let mut out = String::new();
    if r.dry_run {
        let _ = writeln!(
            out,
            "Dry run: secret {} can be deleted; nothing was written",
            d.name
        );
        out.push_str(&next(&[rerun.to_owned()]));
    } else {
        let versions = if d.versions == 1 {
            "version"
        } else {
            "versions"
        };
        let _ = writeln!(out, "Deleted secret {}: {} {versions}", d.name, d.versions);
        out.push_str(&next(&["kronik secret list".to_owned()]));
    }
    out
}

pub fn secret_link(r: &SecretLinkResponse, rerun: &str) -> String {
    let link = &r.link;
    let mut out = String::new();
    if r.dry_run {
        let _ = writeln!(
            out,
            "Dry run: binding {} can change; nothing was written",
            link.name
        );
        out.push_str(&next(&[rerun.to_owned()]));
        return out;
    }
    if link.backend.is_empty() {
        let _ = writeln!(
            out,
            "Secret {} now uses the built-in store, generation {}",
            link.name, link.generation
        );
    } else {
        let _ = writeln!(
            out,
            "Linked {} to {} {}, generation {}",
            link.name, link.backend, link.r#ref, link.generation
        );
    }
    out.push_str(&next(&[
        format!(
            "kronik secret refresh {} --reason \"...\"",
            shell_quote(&link.name)
        ),
        format!("kronik secret history {}", shell_quote(&link.name)),
    ]));
    out
}

pub fn secret_restored(r: &SecretRestoreResponse, rerun: &str) -> String {
    let secret = &r.secret;
    if r.dry_run {
        let mut out = format!(
            "Dry run: this node lacks version {} of secret {}, which can be restored; \
             the value was not checked and nothing was written\n",
            secret.version, secret.name
        );
        out.push_str(&next(&[rerun.to_owned()]));
        return out;
    }
    let mut out = format!(
        "Restored the value of secret {}, version {}\n",
        secret.name, secret.version
    );
    field(
        &mut out,
        "Version hash",
        std::slice::from_ref(&secret.version_hash),
        "",
    );
    if r.inventory_complete {
        out.push_str("The secret inventory is complete again.\n");
    } else {
        out.push_str(
            "The secret inventory is not complete yet. The daemon's log names a version \
             that is still missing (failed_version): restore it too.\n",
        );
    }
    out.push_str(&next(&["kronik secret backends".to_owned()]));
    out
}

pub fn secret_refreshed(name: &str, r: &SecretResponse, rerun: &str) -> String {
    let mut out = String::new();
    if r.dry_run {
        let _ = writeln!(
            out,
            "Dry run: secret {name} can be refreshed; no version or value was cached"
        );
        out.push_str(&next(&[rerun.to_owned()]));
    } else if let Some(secret) = &r.secret {
        let _ = writeln!(
            out,
            "Observed secret {}, version {}",
            secret.name, secret.version
        );
        field(
            &mut out,
            "Version hash",
            std::slice::from_ref(&secret.version_hash),
            "",
        );
        out.push_str(&next(&[format!(
            "kronik secret history {}",
            shell_quote(name)
        )]));
    } else {
        let _ = writeln!(out, "Secret {name} has no committed observation");
        out.push_str(&next(&[format!(
            "kronik secret history {}",
            shell_quote(name)
        )]));
    }
    out
}

pub fn secret_history(r: &SecretHistoryResponse) -> String {
    if r.versions.is_empty() {
        return format!(
            "No committed versions for {}.\n{}",
            r.name,
            next(&[format!(
                "kronik secret refresh {} --reason \"...\"",
                shell_quote(&r.name)
            )])
        );
    }
    let rows = r
        .versions
        .iter()
        .map(|version| {
            let phase = match version.phase {
                SecretVersionPhase::Reserved => "reserved",
                SecretVersionPhase::Active => "active",
                SecretVersionPhase::Failed => "failed",
            };
            vec![
                version.version.to_string(),
                phase.into(),
                version.version_hash.clone(),
                version.backend.clone(),
                version.r#ref.clone(),
                version.source_version.clone(),
                version.link_generation.to_string(),
                version.deleted.to_string(),
                units::utc(version.created_wall_ms),
                version.token_id.clone(),
                version.reason.clone(),
            ]
        })
        .collect();
    let mut out = table(
        &[
            "VERSION",
            "PHASE",
            "HASH",
            "BACKEND",
            "REFERENCE",
            "SOURCE VERSION",
            "GENERATION",
            "DELETED",
            "OBSERVED",
            "WHO",
            "REASON",
        ],
        rows,
    );
    out.push_str(&next(&[format!(
        "kronik secret refresh {} --reason \"...\"",
        shell_quote(&r.name)
    )]));
    out
}

pub fn secret_backends(r: &SecretBackendsResponse) -> String {
    let when = |ms: Option<u64>| ms.map_or_else(|| "-".to_owned(), crate::cli::units::utc);
    let rows = r
        .backends
        .iter()
        .map(|backend| {
            vec![
                backend.id.clone(),
                backend.kind.clone(),
                backend.binding.clone(),
                backend.configured.to_string(),
                backend.inventory_complete.to_string(),
                when(backend.last_success_ms),
                match (&backend.last_error, backend.last_error_ms) {
                    (Some(error), at) => format!("{error} {}", when(at)),
                    _ => "-".to_owned(),
                },
                if backend.uncached.is_empty() {
                    "-".to_owned()
                } else {
                    backend.uncached.join(",")
                },
            ]
        })
        .collect();
    let mut out = table(
        &[
            "BACKEND",
            "KIND",
            "BINDING",
            "CONFIGURED",
            "INVENTORY COMPLETE",
            "LAST SUCCESS",
            "LAST ERROR",
            "UNCACHED",
        ],
        rows,
    );
    out.push_str(&next(&["kronik secret list".to_owned()]));
    out
}

pub fn orphans(r: &OrphansResponse, all: bool) -> String {
    if r.orphans.is_empty() {
        if all {
            return "No orphaned changes.\n".to_owned();
        }
        let mut out = String::from("No unresolved orphaned changes.\n");
        out.push_str(&next(&["kronik history --orphans --all".to_owned()]));
        return out;
    }
    let rows = r
        .orphans
        .iter()
        .map(|o| {
            vec![
                o.actor.clone(),
                o.turn_id.clone(),
                o.caller.clone(),
                o.caller_turn_id.clone(),
                o.compensation
                    .as_ref()
                    .map_or_else(|| "none".to_owned(), |c| c.state.replace('_', " ")),
                o.resolved_turn_id.clone().unwrap_or_else(|| "-".to_owned()),
            ]
        })
        .collect();
    let mut out = table(
        &[
            "ACTOR",
            "TURN",
            "CALLER",
            "CALLER TURN",
            "COMPENSATION",
            "RESOLVED BY",
        ],
        rows,
    );
    let mut cmds = Vec::new();
    if let Some(o) = r.orphans.iter().find(|o| o.resolved_turn_id.is_none()) {
        cmds.push(history_command(&o.actor));
    }
    if r.orphans.iter().any(|o| {
        o.compensation
            .as_ref()
            .is_some_and(|c| c.state == "dead_letter")
    }) {
        cmds.push("kronik dead-letters list".to_owned());
    }
    if cmds.is_empty() {
        cmds.push(history_command(&r.orphans[0].actor));
    }
    out.push_str(&next(&cmds));
    out
}

pub fn timers(actor: &str, r: &TimersResponse) -> String {
    if r.timers.is_empty() {
        let mut out = format!("{actor} has no pending timers.\n");
        out.push_str(&next(&[history_command(actor)]));
        return out;
    }
    let rows = r
        .timers
        .iter()
        .map(|t| vec![t.id.clone(), units::utc(t.due_ms), t.name.clone()])
        .collect();
    let mut out = table(&["ID", "DUE", "MESSAGE"], rows);
    out.push_str(&next(&[history_command(actor)]));
    out
}

pub fn topics(topics: &[Topic]) -> String {
    let mut out = String::new();
    for (kind, heading) in [
        (TopicKind::Concept, "Concepts"),
        (TopicKind::Guide, "Guides"),
        (TopicKind::ErrorCode, "Error codes"),
    ] {
        let _ = writeln!(out, "{heading}");
        let rows = topics
            .iter()
            .filter(|t| t.kind == kind)
            .map(|t| {
                let mut row = vec![format!("  {}", t.name)];
                if let Some(status) = t.http_status {
                    row.push(status.to_string());
                }
                row.push(t.title.to_owned());
                row
            })
            .collect();
        out.push_str(&table_rows(rows));
    }
    out.push_str(&next(&["kronik explain <topic>".to_owned()]));
    out
}

/// The lines of a payload: its text, or a note about binary bytes.
fn payload_lines(p: &Payload) -> Vec<String> {
    const MAX_LINES: usize = 20;
    match &p.text {
        Some(t) if t.is_empty() => vec!["(empty)".to_owned()],
        Some(t) => {
            let lines: Vec<&str> = t.lines().collect();
            let mut out: Vec<String> = lines.iter().take(MAX_LINES).map(|l| clip(l, 200)).collect();
            if lines.len() > MAX_LINES {
                out.push(format!(
                    "… {} more lines; --json shows all of it",
                    lines.len() - MAX_LINES
                ));
            }
            out
        }
        None => vec![format!(
            "({} bytes, not UTF-8; --json shows them as base64)",
            base64_len(p)
        )],
    }
}

/// A state value on one line.
fn value(p: &Payload) -> String {
    match &p.text {
        Some(t) => clip(t, 60),
        None => format!("<{} bytes>", base64_len(p)),
    }
}

fn base64_len(p: &Payload) -> usize {
    p.base64.as_deref().map_or(0, |b| {
        let pad = b.bytes().rev().take_while(|&c| c == b'=').count();
        (b.len() / 4 * 3).saturating_sub(pad)
    })
}

/// Shortens text to `max` characters on one line.
pub fn clip(s: &str, max: usize) -> String {
    let flat: String = s
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    if flat.chars().count() <= max {
        flat
    } else {
        let mut cut: String = flat.chars().take(max.saturating_sub(1)).collect();
        cut.push('…');
        cut
    }
}

/// `Next` and the commands, one per line, aligned like the brief's sample
/// output.
pub(crate) fn next(cmds: &[String]) -> String {
    let mut out = String::new();
    field8(&mut out, "Next", cmds);
    out
}

/// An indented field with one value per line, or `empty` (nothing if
/// `empty` is "") when there are none.
pub(crate) fn field(out: &mut String, label: &str, values: &[String], empty: &str) {
    if values.is_empty() {
        if !empty.is_empty() {
            let _ = writeln!(out, "  {label:<14}{empty}");
        }
        return;
    }
    for (i, v) in values.iter().enumerate() {
        let label = if i == 0 { label } else { "" };
        let _ = writeln!(out, "  {label:<14}{v}");
    }
}

/// A top-level field in the `Next` column layout.
pub(crate) fn field8(out: &mut String, label: &str, values: &[String]) {
    for (i, v) in values.iter().enumerate() {
        let label = if i == 0 { label } else { "" };
        let _ = writeln!(out, "{label:<8} {v}");
    }
}

/// A table with a header; columns are separated by two spaces.
pub(super) fn table(header: &[&str], rows: Vec<Vec<String>>) -> String {
    let mut all = vec![header.iter().map(|h| (*h).to_owned()).collect()];
    all.extend(rows);
    table_rows(all)
}

fn table_rows(rows: Vec<Vec<String>>) -> String {
    let columns = rows.iter().map(Vec::len).max().unwrap_or(0);
    let mut widths = vec![0; columns];
    for row in &rows {
        for (i, cell) in row.iter().enumerate() {
            widths[i] = widths[i].max(cell.chars().count());
        }
    }
    let mut out = String::new();
    for row in &rows {
        let mut line = String::new();
        for (i, cell) in row.iter().enumerate() {
            if i + 1 < row.len() {
                let _ = write!(line, "{cell:<w$}  ", w = widths[i]);
            } else {
                line.push_str(cell);
            }
        }
        out.push_str(line.trim_end());
        out.push('\n');
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn connection_view(id: &str, state: &str) -> Connection {
        use kronik_api::types::{ConnectionFrames, ConnectionLive, ConnectionOpened};
        Connection {
            id: id.into(),
            actor: "chat/lobby".into(),
            protocol: "websocket".into(),
            route: "/chat/{key}/ws".into(),
            state: state.into(),
            opened: ConnectionOpened {
                turn_id: "main:14".into(),
                logical_time_ms: Some(1_767_225_601_000),
            },
            closed: None,
            frames: ConnectionFrames {
                incoming: 12,
                out: 40,
                written: 39,
                queued: 1,
                dropped: 0,
                unknown: 0,
            },
            live: Some(ConnectionLive { queued_bytes: 212 }),
            subject: Some("user:ada".into()),
        }
    }

    /// A turn `id` at `lsn` that committed on `b3:0123456789ab` from an input
    /// of `kind` with `summary`, and did nothing else.
    fn turn_summary(id: &str, lsn: u64, kind: &str, summary: &str) -> TurnSummary {
        TurnSummary {
            turn_id: id.into(),
            lsn,
            logical_time_ms: 0,
            code_hash: "b3:0123456789ab".into(),
            input: kronik_api::types::InputSummary {
                kind: kind.into(),
                summary: summary.into(),
            },
            outcome: Outcome {
                kind: "committed".into(),
                error_code: None,
                message: None,
            },
            writes: Vec::new(),
            messages: Vec::new(),
            sql_changes: 0,
            fuel_used: 1,
            effects: Vec::new(),
            blobs: Vec::new(),
            connection_ops: Vec::new(),
        }
    }

    const ADA: &str = "c-3f9a0d1c4b2e4f6a8d7c5b1e0a9f8e7d";
    const BOB: &str = "c-7b1e0a9f8e7d3f9a0d1c4b2e4f6a8d7c";

    #[test]
    fn connections_list_with_their_next_page() {
        let mut bob = connection_view(BOB, "closed");
        bob.closed = Some(kronik_api::types::ConnectionClosed {
            turn_id: "main:31".into(),
            initiator: "client".into(),
            cause: "client".into(),
            code: 1001,
        });
        bob.live = None;
        let r = ConnectionsResponse {
            connections: vec![connection_view(ADA, "open"), bob],
            next: Some(BOB.into()),
        };
        let out = connections(&r, "kronik connections list --state all --limit 2");
        println!("{out}");
        let lines: Vec<&str> = out.lines().collect();
        assert!(lines[0].starts_with("ID "), "{out}");
        assert!(
            lines[1].starts_with(ADA) && lines[1].contains("  open  "),
            "{out}"
        );
        assert!(
            lines[1].contains("12/40") && lines[1].ends_with(" -"),
            "{out}"
        );
        assert!(lines[2].ends_with("client 1001 (client)"), "{out}");
        assert_eq!(
            lines[3],
            format!("Next     kronik connections inspect {ADA}")
        );
        assert_eq!(
            lines[4],
            format!("         kronik connections list --state all --limit 2 --after {BOB}")
        );
        assert_eq!(
            connections(
                &ConnectionsResponse {
                    connections: vec![],
                    next: None
                },
                ""
            ),
            "No connections.\n"
        );
    }

    #[test]
    fn a_connection_shows_its_counts_and_what_to_do_next() {
        let out = connection(&connection_view(ADA, "open"));
        println!("{out}");
        assert!(
            out.contains("  Opened     main:14 at 2026-01-01T00:00:01Z\n"),
            "{out}"
        );
        assert!(
            out.contains(
                "  Frames     12 in; 40 out: 39 written, 1 queued, 0 dropped, 0 unknown\n"
            ),
            "{out}"
        );
        assert!(out.contains("  Queued     212 bytes\n"), "{out}");
        assert!(out.contains("  Subject    user:ada\n"), "{out}");
        assert!(
            out.contains(&format!("kronik history chat/lobby --connection {ADA}")),
            "{out}"
        );
        assert!(
            out.contains(&format!("kronik connections close {ADA} --reason")),
            "{out}"
        );
        let mut closed = connection_view(ADA, "closed");
        closed.actor = "chat/$room".into();
        closed.closed = Some(kronik_api::types::ConnectionClosed {
            turn_id: "main:40".into(),
            initiator: "host".into(),
            cause: "operator".into(),
            code: 4001,
        });
        closed.live = None;
        closed.subject = None;
        let out = connection(&closed);
        assert!(
            out.contains("  Closed     main:40 by the host: 4001 (operator)\n"),
            "{out}"
        );
        assert!(!out.contains("Queued") && !out.contains("Subject"), "{out}");
        assert!(
            out.ends_with(&format!(
                "Next     kronik history 'chat/$room' --connection {ADA}\n"
            )),
            "{out}"
        );
        assert!(!out.contains("connections close"), "{out}");
    }

    #[test]
    fn an_operator_close_says_what_it_did() {
        let r = ConnectionCloseResponse {
            dry_run: true,
            connection: connection_view(ADA, "open"),
        };
        let out = connection_close(&r, 4001);
        println!("{out}");
        assert!(out.starts_with(&format!(
            "Would close {ADA} of chat/lobby with 4001 (dry run)\n"
        )));
        assert!(out.contains(&format!(
            "kronik connections close {ADA} --code 4001 --reason"
        )));
        let r = ConnectionCloseResponse {
            dry_run: false,
            connection: connection_view(ADA, "closing"),
        };
        let out = connection_close(&r, 4001);
        println!("{out}");
        assert!(out.starts_with(&format!("Closing {ADA} of chat/lobby with 4001")));
        assert!(out.contains(&format!("Next     kronik connections inspect {ADA}")));
    }

    #[test]
    fn empty_connection_history_continues_from_the_scan_cursor() {
        use clap::Parser as _;

        let mut page = HistoryResponse {
            turns: vec![],
            next: Some(42),
        };
        let shown = history("chat/lobby", &page, Some(7), Some(ADA));
        let (message, more) = shown.split_once("\nNext     ").unwrap();
        assert_eq!(message, "No matching turns in this scan of chat/lobby.");
        assert_eq!(
            more.trim_end(),
            format!("kronik history chat/lobby --connection {ADA} --before 42 --limit 7")
        );
        crate::Cli::try_parse_from(more.split_whitespace()).unwrap();

        page.next = None;
        let done = history("chat/lobby", &page, Some(7), Some(ADA));
        assert!(done.contains("No matching turns"), "{done}");
        assert!(!done.contains("--before"), "{done}");
    }

    #[test]
    fn history_lists_what_turns_sent_on_connections() {
        use kronik_api::types::{ConnectionFates, ConnectionOpSummary};
        let t = TurnSummary {
            sql_changes: 1,
            connection_ops: vec![
                ConnectionOpSummary {
                    op: "send".into(),
                    targets: 2,
                    connections: vec![ADA.into(), BOB.into()],
                    kind: Some("text".into()),
                    bytes: Some(96),
                    code: None,
                    fates: Some(ConnectionFates {
                        written: 1,
                        queued: 0,
                        dropped: 1,
                        unknown: 0,
                    }),
                },
                ConnectionOpSummary {
                    op: "close".into(),
                    targets: 1,
                    connections: vec![BOB.into()],
                    kind: None,
                    bytes: None,
                    code: Some(1000),
                    fates: None,
                },
            ],
            ..turn_summary(
                "main:17",
                17,
                "connection",
                &format!("frame {ADA} #3 text 27 B"),
            )
        };
        let out = history(
            "chat/lobby",
            &HistoryResponse {
                turns: vec![t],
                next: None,
            },
            None,
            Some(ADA),
        );
        println!("{out}");
        assert!(out.contains("frame c-3f9a0d1c… #3 text 27 B"), "{out}");
        assert!(out.contains("CONNECTION OP"), "{out}");
        assert!(
            out.contains(&format!("send           {ADA} and 1 more  text 96 B  1 written, 0 queued, 1 dropped, 0 unknown")),
            "{out}"
        );
        assert!(out.contains(&format!("close          {BOB}")), "{out}");
    }

    #[test]
    fn history_and_trace_show_a_turns_blobs() {
        use kronik_api::types::{BlobReference, InputSummary, TraceNode, TraceRoot};
        let hash = format!("b3:4f1c09ab77e9{}", "ab".repeat(26));
        let blob = BlobReference {
            hash: hash.clone(),
            size: 300 << 20,
        };
        let summary = |id: &str| TurnSummary {
            blobs: vec![blob.clone()],
            ..turn_summary(id, 9, "message", "fanout from operator")
        };
        let shown = history(
            "counter/a",
            &HistoryResponse {
                turns: vec![summary("main:9")],
                next: None,
            },
            None,
            None,
        );
        println!("{shown}");
        assert!(
            words(&shown)
                .iter()
                .any(|l| l == "TURN TYPE INPUT OUTCOME CHANGES BLOBS CODE"),
            "{shown}"
        );
        assert!(
            words(&shown).iter().any(|l| l
                == "main:9 message fanout from operator committed - blob \
                    b3:4f1c09ab77e9 (300.0 MiB) b3:0123456789ab"),
            "{shown}"
        );

        let descendant = summary("main:10");
        let shown = trace(&TraceResponse {
            turn: summary("main:9"),
            actor: "counter/a".into(),
            root: Some(TraceRoot {
                lsn: 2,
                root_id: format!("4c3568017ff1{}", "ab".repeat(22)),
                input: InputSummary {
                    kind: "message".into(),
                    summary: "fanout from operator".into(),
                },
                blobs: vec![blob.clone()],
            }),
            ancestors: Vec::new(),
            descendants: vec![TraceNode {
                turn_id: "main:10".into(),
                actor: "counter/b".into(),
                input: InputSummary {
                    kind: "message".into(),
                    summary: "note from counter/a".into(),
                },
                outcome: descendant.outcome,
                blobs: vec![blob],
                children: Vec::new(),
            }],
            truncated: false,
            truncated_by: Vec::new(),
        });
        println!("{shown}");
        assert_eq!(
            shown.matches("blob b3:4f1c09ab77e9 (300.0 MiB)").count(),
            3,
            "{shown}"
        );
    }

    #[test]
    fn a_trace_names_each_bound_that_cut_it() {
        let shown = |truncated, truncated_by| {
            trace(&TraceResponse {
                turn: turn_summary("main:9", 9, "message", "tick from counter/a"),
                actor: "counter/a".into(),
                root: None,
                ancestors: Vec::new(),
                descendants: Vec::new(),
                truncated,
                truncated_by,
            })
        };
        let descendants = "more than 1000 turns follow from it";
        let turns = "it shows the 2000 nearest this one in the log and the root input";
        for (truncated, by, lines) in [
            (false, vec![], [false, false]),
            (true, vec![TraceBound::Descendants], [true, false]),
            (true, vec![TraceBound::Turns], [false, true]),
            (
                true,
                vec![TraceBound::Descendants, TraceBound::Turns],
                [true, true],
            ),
            (true, vec![], [true, false]),
        ] {
            let out = shown(truncated, by);
            assert_eq!(
                [out.contains(descendants), out.contains(turns)],
                lines,
                "{out}"
            );
        }
    }

    #[test]
    fn connection_ids_are_short_in_summaries() {
        assert_eq!(
            short_connection_ids(&format!("close {ADA} client 1000")),
            "close c-3f9a0d1c… client 1000"
        );
        for s in [
            "c-xyz",
            "c-3F9A0D1C4B2E4F6A8D7C5B1E0A9F8E7D",
            "message say from operator",
        ] {
            assert_eq!(short_connection_ids(s), s);
        }
    }

    #[test]
    fn quotes_only_what_the_shell_needs() {
        assert_eq!(shell_quote("counter/a"), "counter/a");
        assert_eq!(shell_quote("./dist/x.wasm"), "./dist/x.wasm");
        assert_eq!(shell_quote("first deploy"), "'first deploy'");
        assert_eq!(shell_quote("it's"), r"'it'\''s'");
        assert_eq!(shell_quote(""), "''");
        assert_eq!(shell_quote("$HOME"), "'$HOME'");
    }

    #[test]
    fn actor_commands_quote_the_whole_id_but_not_the_display_name() {
        use kronik_api::types::{Actor, ActorBlobsSummary};

        for (key, word) in [
            ("a", "counter/a"),
            ("a;b", "'counter/a;b'"),
            ("$key", "'counter/$key'"),
            ("it's", r"'counter/it'\''s'"),
            ("a\"b", "'counter/a\"b'"),
            ("`key`", "'counter/`key`'"),
            ("$(key)", "'counter/$(key)'"),
        ] {
            let actor = Actor {
                kind: "counter".into(),
                key: key.into(),
                schema_version: 0,
                turns: 1,
                last_turn_id: "main:5".into(),
                sql: false,
            };
            let page = ActorsResponse {
                actors: vec![actor.clone()],
                next: Some(format!("counter/{key}")),
            };
            let list = actors(&page, "kronik actors list --limit 1");
            assert!(list.contains(&format!("\ncounter/{key} ")), "{list}");
            let commands = next(&[
                format!("kronik actors inspect {word}"),
                format!("kronik history {word}"),
                format!("kronik actors list --limit 1 --after {word}"),
            ]);
            assert!(list.ends_with(&commands), "{list}");
            let view = inspect(&InspectResponse {
                actor,
                state: Vec::new(),
                sql: None,
                blobs: Some(ActorBlobsSummary { held: 1, bytes: 42 }),
            });
            assert!(
                view.starts_with(&format!("Actor    counter/{key} ")),
                "{view}"
            );
            assert!(
                view.contains(&format!("kronik blobs list --actor {word}\n")),
                "{view}"
            );
            let commands = next(&[
                format!("kronik history {word}"),
                format!("kronik actors timers {word}"),
            ]);
            assert!(view.ends_with(&commands), "{view}");
        }
    }

    /// The output of `kronik limits set` and `limits show` as the CLI
    /// reference shows it (docs/reference/cli.md).
    #[test]
    fn limits_render_as_documented() {
        let view = LimitsView {
            kind: "counter".into(),
            fuel: 100_000_000,
            memory_bytes: 128 << 20,
            message_bytes: 1 << 20,
            state_value_bytes: 1 << 20,
            sql_bytes_per_actor: 1 << 30,
            effect_timeout_ms: 2000,
            effect_response_bytes: 10 << 20,
            blob_threshold_bytes: 1 << 20,
            upload_bytes: 64 << 20,
            blob_bytes_per_actor: 1 << 30,
            effect_bytes_per_turn: 32 << 20,
            fingerprint_exclude_headers: vec![],
            fingerprint_exclude_query: vec![],
            epoch: Some(4),
            lsn: Some(5),
        };
        let reference = include_str!("../../../../docs/reference/cli.md");
        let set = limits_set(
            &LimitsResponse {
                dry_run: false,
                limits: view.clone(),
            },
            "",
        );
        assert!(reference.contains(&set), "{set}");
        let show = limits(&LimitsListResponse { limits: vec![view] });
        assert!(reference.contains(&show), "{show}");
    }

    #[test]
    fn clips_to_one_line() {
        assert_eq!(clip("a\nb", 10), "a b");
        assert_eq!(clip("abcdef", 4), "abc…");
        assert_eq!(clip("äöü", 3), "äöü");
    }

    #[test]
    fn tables_align_columns() {
        let t = table(
            &["A", "BB"],
            vec![
                vec!["long cell".into(), "x".into()],
                vec!["s".into(), "".into()],
            ],
        );
        assert_eq!(t, "A          BB\nlong cell  x\ns\n");
    }

    #[test]
    fn next_aligns_commands() {
        assert_eq!(
            next(&["kronik a".into(), "kronik b".into()]),
            "Next     kronik a\n         kronik b\n"
        );
    }

    #[test]
    fn counts_base64_bytes() {
        for n in 0..10 {
            let bytes = vec![0xff_u8; n];
            let p = Payload::from_bytes(&bytes);
            assert_eq!(base64_len(&p), n);
        }
    }

    #[test]
    fn deploy_turns_capability_warnings_into_grant_commands() {
        let r = DeployResponse {
            dry_run: false,
            unchanged: false,
            deployment: kronik_api::types::Deployment {
                epoch: 3,
                lsn: 9,
                kind: "relay".into(),
                code_hash: "b3:0123456789ab".into(),
                schema_version: 0,
                routes: Vec::new(),
                capabilities: vec!["http:api.example.com".into()],
            },
            warnings: vec![
                "capability http:api.example.com is not granted; run: kronik grant relay \
                 http:api.example.com --reason '...'"
                    .into(),
                "capability http:*.example.com is not granted; run: kronik grant relay \
                 http:*.example.com --reason '...'"
                    .into(),
                "unexpected warning; run: not a grant".into(),
            ],
        };
        let shown = deploy(&r, "unused", || panic!("no routes"));
        assert!(
            shown.contains("  Warnings      capability http:api.example.com is not granted\n"),
            "{shown}"
        );
        assert!(
            shown.contains("Next     kronik grant relay http:api.example.com --reason '...'\n"),
            "{shown}"
        );
        let (_, commands) = shown.split_once("Next     ").unwrap();
        assert!(commands.contains("kronik grant relay 'http:*.example.com' --reason '...'\n"));
        assert!(!commands.contains("not a grant"));
    }

    #[test]
    fn history_lists_code_effects_and_the_grant_for_a_denied_one() {
        let turn = |id: &str, effects| TurnSummary {
            effects,
            ..turn_summary(id, 7, "message", "fetch")
        };
        let denied = kronik_api::types::EffectSummary {
            ordinal: 0,
            kind: "http.fetch".into(),
            target: "http:api.example.com".into(),
            status: "denied".into(),
            delivery: None,
            error: Some("CAPABILITY_NOT_GRANTED: http:api.example.com".into()),
            hint: Some("kronik grant billing http:api.example.com --reason '...'".into()),
            request: None,
            secrets: Vec::new(),
            grounding: None,
            simulator: None,
        };
        let sent = kronik_api::types::EffectSummary {
            status: "ok".into(),
            delivery: Some("idempotency-keyed".into()),
            error: None,
            hint: None,
            request: Some("POST api.example.com/hooks/acme".into()),
            ..denied.clone()
        };
        let r = HistoryResponse {
            turns: vec![
                turn("main:9", vec![sent]),
                turn("main:8", vec![denied.clone()]),
                turn("main:7", vec![denied]),
            ],
            next: None,
        };
        let shown = history("billing/a", &r, None, None);
        let lines: Vec<String> = shown
            .lines()
            .map(|l| l.split_whitespace().collect::<Vec<_>>().join(" "))
            .collect();
        for want in [
            "TURN TYPE INPUT OUTCOME CHANGES CODE",
            "main:9 message fetch committed 1 effect b3:0123456789ab",
            "TURN EFFECT TARGET DELIVERY STATUS ERROR",
            "main:9 http.fetch POST api.example.com/hooks/acme idempotency-keyed ok -",
            "main:8 http.fetch http:api.example.com - denied CAPABILITY_NOT_GRANTED: http:api.example.com",
        ] {
            assert!(lines.iter().any(|l| l == want), "{want}: {shown}");
        }
        assert!(
            shown.ends_with("Next     kronik grant billing http:api.example.com --reason '...'\n"),
            "the hint once: {shown}"
        );
    }

    fn used(name: &str, version: u64, hash: &str) -> EffectSecret {
        EffectSecret {
            name: name.into(),
            version,
            version_hash: hash.into(),
        }
    }

    /// The lines of `shown` with their columns joined by single spaces.
    fn words(shown: &str) -> Vec<String> {
        shown
            .lines()
            .map(|l| l.split_whitespace().collect::<Vec<_>>().join(" "))
            .collect()
    }

    #[test]
    fn a_secret_is_shown_as_its_name_version_and_hash() {
        assert_eq!(secrets_cell(&[]), "-");
        assert_eq!(
            secrets_cell(&[used("stripe-key", 2, "8b705664")]),
            "secret:stripe-key@v2 (8b705664)"
        );
        assert_eq!(
            secrets_cell(&[
                used("stripe-key", 2, "8b705664"),
                used("signing", 9_007_199_254_740_991, "00112233"),
            ]),
            "secret:stripe-key@v2 (8b705664), secret:signing@v9007199254740991 (00112233)"
        );
    }

    #[test]
    fn history_shows_a_rotation_as_a_new_secret_version() {
        let turn = |id: &str, lsn, effects| TurnSummary {
            effects,
            ..turn_summary(id, lsn, "message", "charge")
        };
        let effect = |kind: &str, request: Option<&str>, secrets| EffectSummary {
            ordinal: 0,
            kind: kind.into(),
            target: "http:api.example.com".into(),
            status: "ok".into(),
            delivery: Some("idempotency-keyed".into()),
            error: None,
            hint: None,
            request: request.map(str::to_owned),
            secrets,
            grounding: None,
            simulator: None,
        };
        let post = Some("POST api.example.com/hooks/acme");
        let r = HistoryResponse {
            turns: vec![
                // After the rotation of stripe-key; the signing key was not rotated.
                turn(
                    "main:9",
                    9,
                    vec![
                        effect(
                            "http.fetch",
                            post,
                            vec![
                                used("stripe-key", 2, "3fa9c1d2"),
                                used("signing", 1, "00112233"),
                            ],
                        ),
                        effect("actor.call", None, Vec::new()),
                    ],
                ),
                turn(
                    "main:5",
                    5,
                    vec![effect(
                        "http.fetch",
                        post,
                        vec![
                            used("stripe-key", 1, "8b705664"),
                            used("signing", 1, "00112233"),
                        ],
                    )],
                ),
            ],
            next: None,
        };
        let lines = words(&history("billing/acme", &r, None, None));
        for want in [
            "TURN EFFECT TARGET DELIVERY STATUS ERROR SECRETS",
            "main:9 http.fetch POST api.example.com/hooks/acme idempotency-keyed ok - \
             secret:stripe-key@v2 (3fa9c1d2), secret:signing@v1 (00112233)",
            "main:9 actor.call http:api.example.com idempotency-keyed ok - -",
            "main:5 http.fetch POST api.example.com/hooks/acme idempotency-keyed ok - \
             secret:stripe-key@v1 (8b705664), secret:signing@v1 (00112233)",
        ] {
            assert!(lines.iter().any(|l| l == want), "{want}: {lines:#?}");
        }

        // Without a secret in the page the table is what it was.
        let plain = HistoryResponse {
            turns: vec![turn(
                "main:7",
                7,
                vec![effect("http.fetch", post, Vec::new())],
            )],
            next: None,
        };
        let lines = words(&history("billing/acme", &plain, None, None));
        assert!(lines.contains(&"TURN EFFECT TARGET DELIVERY STATUS ERROR".to_owned()));
        assert!(!lines.iter().any(|l| l.contains("SECRETS")), "{lines:#?}");
    }

    #[test]
    fn a_turn_in_a_fork_shows_the_secret_versions_its_effects_used() {
        let effect = |secrets| EffectSummary {
            ordinal: 0,
            kind: "crypto.hmac-sha256".into(),
            target: "secret:signing".into(),
            status: "ok".into(),
            delivery: None,
            error: None,
            hint: None,
            request: None,
            secrets,
            grounding: Some("exact".into()),
            simulator: None,
        };
        let fork = |effects| ForkTurnResponse {
            fork: "try".into(),
            turn_id: "try:7".into(),
            outcome: Outcome {
                kind: "committed".into(),
                error_code: None,
                message: None,
            },
            reply: None,
            effects,
        };
        let lines = words(&fork_turn(
            &fork(vec![effect(vec![used("signing", 2, "00112233")])]),
            "billing/acme",
        ));
        for want in [
            "EFFECT TARGET DELIVERY STATUS ERROR SECRETS",
            "crypto.hmac-sha256 secret:signing - ok (exact) - secret:signing@v2 (00112233)",
        ] {
            assert!(lines.iter().any(|l| l == want), "{want}: {lines:#?}");
        }
        let lines = words(&fork_turn(&fork(vec![effect(Vec::new())]), "billing/acme"));
        assert!(lines.contains(&"EFFECT TARGET DELIVERY STATUS ERROR".to_owned()));
    }

    #[test]
    fn history_marks_writes_of_erased_subjects() {
        let write = |key: &str, subject: &str, erased| kronik_api::types::WriteSummary {
            op: "set".into(),
            key: key.into(),
            subject: Some(subject.into()),
            erased,
        };
        let t = TurnSummary {
            writes: vec![write("s", "user:1", true), write("t", "user:2", false)],
            ..turn_summary("main:9", 9, "message", "subject from operator")
        };
        assert_eq!(changes(&t), "set s [erased], set t");
    }

    /// A host error's message starts with its code, as the log keeps it:
    /// history, a send and the dead letters show the code once, and every
    /// other outcome as before.
    #[test]
    fn an_outcome_shows_its_code_once() {
        let o = |kind: &str, code: Option<&str>, message: Option<&str>| Outcome {
            kind: kind.into(),
            error_code: code.map(str::to_owned),
            message: message.map(str::to_owned),
        };
        let not_held = "BLOB_NOT_HELD: the turn neither holds nor received the blob \
                        b3:4f1c09ab77e9d0c3b2a1f0e9d8c7b6a5f4e3d2c1b0a9f8e7d6c5b4a3f2e1d0c9 (10 bytes)";
        for (given, want) in [
            (
                o("trap", Some("BLOB_NOT_HELD"), Some(not_held)),
                format!("trapped ({not_held})"),
            ),
            (
                o(
                    "trap",
                    Some("NOT_IMPLEMENTED"),
                    Some("NOT_IMPLEMENTED: blob bodies are not available in this turn"),
                ),
                "trapped (NOT_IMPLEMENTED: blob bodies are not available in this turn)".into(),
            ),
            (
                o(
                    "trap",
                    Some("TURN_FAILED"),
                    Some("wasm trap: wasm `unreachable` instruction executed"),
                ),
                "trapped (TURN_FAILED: wasm trap: wasm `unreachable` instruction executed)".into(),
            ),
            (
                o("trap", Some("HOST_REDACTION_FAILURE"), None),
                "trapped (HOST_REDACTION_FAILURE)".into(),
            ),
            (
                o("failed", Some("TURN_FAILED"), Some("deliberate failure")),
                "failed (TURN_FAILED: deliberate failure)".into(),
            ),
            (
                o("rejected", Some("TURN_FAILED"), Some("unknown op x")),
                "was rejected (TURN_FAILED: unknown op x)".into(),
            ),
            (
                o(
                    "fuel_exhausted",
                    Some("FUEL_EXHAUSTED"),
                    Some("the turn ran out of fuel"),
                ),
                "ran out of fuel (FUEL_EXHAUSTED: the turn ran out of fuel)".into(),
            ),
            (
                o(
                    "memory_limit",
                    Some("TURN_FAILED"),
                    Some("memory limit reached, then: BLOB_NOT_HELD: no"),
                ),
                "hit the memory limit (TURN_FAILED: memory limit reached, then: BLOB_NOT_HELD: no)"
                    .into(),
            ),
            // Another code before the message's: both stay.
            (
                o(
                    "effect_outcome_unknown",
                    Some("EFFECT_OUTCOME_UNKNOWN"),
                    Some(not_held),
                ),
                format!("has an uncertain effect outcome (EFFECT_OUTCOME_UNKNOWN: {not_held})"),
            ),
            // A code that only begins the message's first word is another one.
            (
                o("trap", Some("BLOB"), Some("BLOB_NOT_HELD: no")),
                "trapped (BLOB: BLOB_NOT_HELD: no)".into(),
            ),
            (
                o("trap", Some("TURN_FAILED"), Some("TURN_FAILED")),
                "trapped (TURN_FAILED)".into(),
            ),
            (o("trap", None, Some("no code")), "trapped (no code)".into()),
            (o("committed", None, None), "committed".into()),
        ] {
            assert_eq!(outcome(&given), want);
        }

        // In history's OUTCOME column, clipped to 60 characters.
        let trapped = TurnSummary {
            outcome: o("trap", Some("BLOB_NOT_HELD"), Some(not_held)),
            ..turn_summary("main:12", 12, "http", "POST /media/a/forged-echo")
        };
        let shown = history(
            "media/a",
            &HistoryResponse {
                turns: vec![trapped],
                next: None,
            },
            None,
            None,
        );
        assert!(
            words(&shown).contains(
                &"main:12 http POST /media/a/forged-echo trapped (BLOB_NOT_HELD: the turn \
                  neither holds nor received… - b3:0123456789ab"
                    .to_owned()
            ),
            "{shown}"
        );

        let shown = turn(
            &TurnResponse {
                dry_run: false,
                turn_id: Some("main:12".into()),
                outcome: Some(o("trap", Some("BLOB_NOT_HELD"), Some(not_held))),
                reply: None,
            },
            &TurnContext::Send {
                actor: "media/a".into(),
                rerun: String::new(),
            },
        );
        assert!(
            shown.contains(&format!("  Error         {not_held}\n")),
            "{shown}"
        );
        assert!(shown.contains("kronik explain BLOB_NOT_HELD\n"), "{shown}");
        let dead = |code: &str, message: &str| kronik_api::types::DeadLetter {
            id: "main:12".into(),
            actor: "media/a".into(),
            input: kronik_api::types::InputSummary {
                kind: "message".into(),
                summary: "forged-echo from operator".into(),
            },
            error_code: code.into(),
            message: message.into(),
            resent_as: None,
        };
        let shown = dead_letters(
            &DeadLettersResponse {
                dead_letters: vec![
                    dead("BLOB_NOT_HELD", not_held),
                    dead("TURN_FAILED", "deliberate failure"),
                    dead("HOST_REDACTION_FAILURE", ""),
                ],
                next: None,
            },
            None,
        );
        let lines = words(&shown);
        for want in [
            "main:12 media/a message forged-echo from operator BLOB_NOT_HELD: the turn neither \
             holds nor received the blob… -",
            "main:12 media/a message forged-echo from operator TURN_FAILED: deliberate failure -",
            "main:12 media/a message forged-echo from operator HOST_REDACTION_FAILURE -",
        ] {
            assert!(lines.iter().any(|l| l == want), "{want}: {shown}");
        }
    }

    #[test]
    fn an_uncertain_effect_needs_verification_not_a_resend_command() {
        let response = TurnResponse {
            dry_run: false,
            turn_id: Some("main:12".into()),
            outcome: Some(Outcome {
                kind: "effect_outcome_unknown".into(),
                error_code: Some("EFFECT_OUTCOME_UNKNOWN".into()),
                message: None,
            }),
            reply: None,
        };
        let send = TurnContext::Send {
            actor: "billing/a".into(),
            rerun: String::new(),
        };
        let resend = TurnContext::Resend {
            id: "main:7".into(),
            rerun: String::new(),
        };
        for shown in [turn(&response, &send), turn(&response, &resend)] {
            assert!(shown.contains("Check the target system"), "{shown}");
            assert!(shown.contains("resend the dead letter only if"), "{shown}");
            assert!(shown.contains("Next     kronik explain EFFECT_OUTCOME_UNKNOWN"));
            assert!(!shown.contains("fix the cause"), "{shown}");
            assert!(!shown.contains("kronik dead-letters resend"), "{shown}");
        }
    }

    #[test]
    fn a_mixed_page_warns_even_when_the_uncertain_letter_is_not_first() {
        let letter = |id: &str, code: &str| kronik_api::types::DeadLetter {
            id: id.into(),
            actor: "billing/a".into(),
            input: kronik_api::types::InputSummary {
                kind: "message".into(),
                summary: "charge".into(),
            },
            error_code: code.into(),
            message: String::new(),
            resent_as: None,
        };
        let mut page = DeadLettersResponse {
            dead_letters: vec![
                letter("main:7", "TURN_FAILED"),
                letter("main:12", "EFFECT_OUTCOME_UNKNOWN"),
            ],
            next: Some("main:12".into()),
        };
        let shown = dead_letters(&page, Some(Some(2)));
        assert!(shown.contains("Check the target system"), "{shown}");
        assert!(
            shown.contains("kronik dead-letters resend main:7 "),
            "{shown}"
        );
        page.dead_letters[0].resent_as = Some("main:12".into());
        let shown = dead_letters(&page, Some(Some(2)));
        assert!(shown.contains("Check the target system"), "{shown}");
        assert!(!shown.contains("kronik dead-letters resend"), "{shown}");
        assert!(shown.contains("Next     kronik explain EFFECT_OUTCOME_UNKNOWN"));
        assert!(shown.contains("kronik dead-letters list --after main:12 --limit 2"));
    }

    #[test]
    fn turn_views_show_body_and_attachment_identities_instead_of_empty_replies() {
        let body = kronik_api::types::BlobReference {
            hash: format!("b3:{}", "11".repeat(32)),
            size: 1073741824,
        };
        let attachment = kronik_api::types::BlobReference {
            hash: format!("b3:{}", "22".repeat(32)),
            size: 29,
        };
        let response = TurnResponse {
            dry_run: false,
            turn_id: Some("main:9".into()),
            outcome: Some(Outcome {
                kind: "committed".into(),
                error_code: None,
                message: None,
            }),
            reply: Some(Reply::blob("http 200".into(), String::new(), body.clone())),
        };
        let shown = turn(
            &response,
            &TurnContext::Send {
                actor: "kind/key".into(),
                rerun: String::new(),
            },
        );
        assert!(shown.contains(&body.hash));
        assert!(shown.contains(&body.size.to_string()));
        let fork = ForkTurnResponse {
            fork: "preview".into(),
            turn_id: "preview:9".into(),
            outcome: response.outcome.unwrap(),
            reply: Some(Reply::inline(
                "reply".into(),
                "text/plain".into(),
                Payload::from_bytes(b"actual inline body"),
                vec![attachment.clone()],
            )),
            effects: Vec::new(),
        };
        let shown = fork_turn(&fork, "kind/key");
        assert!(shown.contains("actual inline body"));
        assert!(shown.contains(&attachment.hash));
        assert!(shown.contains(&attachment.size.to_string()));
    }
}
