//! The published JSON Schema of every command's `--json` output (M5):
//! `docs/reference/json.md`. The table maps commands to API responses,
//! local results (per line for `events tail`) or no JSON output.
//!
//! The tests check that every command is listed here and that the page is
//! current. To write it again:
//!
//! ```sh
//! KRONIK_UPDATE_DOCS=1 cargo test -p kronik --bin kronik json_output
//! ```

use std::collections::BTreeMap;
use std::fmt::Write as _;

use kronik_api::openapi::{self, Answer};
use schemars::{Schema, SchemaGenerator};
use serde_json::{Value, json};

/// Where a command's `--json` output comes from.
enum Output {
    /// The response body of API operations: `(when, method, path)`, `when`
    /// empty for the default.
    Api(&'static [(&'static str, &'static str, &'static str)]),
    /// Answered by the CLI itself.
    Local(fn(&mut SchemaGenerator) -> Schema),
    Conditional(&'static str),
    /// No `--json`: why.
    None(&'static str),
}

/// Every command, as `kronik <command>`, in the order of the CLI reference.
const COMMANDS: &[(&str, Output)] = &[
    ("serve", Output::None("the daemon; it refuses --json")),
    ("doctor", Output::Local(of::<crate::doctor::Report>)),
    ("serve --init", Output::Local(of::<crate::init::InitOutput>)),
    (
        "userns pin",
        Output::Local(of::<super::userns::UsernsReport>),
    ),
    (
        "userns unpin",
        Output::Local(of::<super::userns::UsernsReport>),
    ),
    (
        "userns status",
        Output::Local(of::<super::userns::UsernsReport>),
    ),
    (
        "restore",
        Output::Local(of::<crate::restore::RestoreOutput>),
    ),
    (
        "upgrade check",
        Output::Local(of::<crate::upgrade::UpgradeCheckOutput>),
    ),
    (
        "upgrade roll",
        Output::Local(of::<crate::cluster::roll::RollOutput>),
    ),
    (
        "cluster init",
        Output::None("it prints the new cluster's id and refuses --json"),
    ),
    (
        "cluster token",
        Output::None("it prints the token and refuses --json"),
    ),
    (
        "cluster join",
        Output::None("it prints the member id it joined as and refuses --json"),
    ),
    (
        "cluster status",
        Output::Api(&[("", "GET", "/v1/cluster/status")]),
    ),
    (
        "cluster leave",
        Output::None("it prints the member that left and refuses --json"),
    ),
    (
        "node drain",
        Output::Local(of::<crate::cluster::drain::DrainOutput>),
    ),
    ("init", Output::Local(of::<crate::project::init::Created>)),
    (
        "build",
        Output::Local(of::<crate::project::build::BuildOutput>),
    ),
    ("deploy", Output::Api(&[("", "POST", "/v1/deployments")])),
    (
        "deployments list",
        Output::Api(&[("", "GET", "/v1/deployments")]),
    ),
    (
        "send",
        Output::Api(&[
            ("", "POST", "/v1/actors/{kind}/{key}/messages"),
            (
                "--fork",
                "POST",
                "/v1/forks/{name}/actors/{kind}/{key}/messages",
            ),
        ]),
    ),
    ("actors list", Output::Api(&[("", "GET", "/v1/actors")])),
    (
        "actors inspect",
        Output::Api(&[("", "GET", "/v1/actors/{kind}/{key}")]),
    ),
    (
        "actors timers",
        Output::Api(&[("", "GET", "/v1/actors/{kind}/{key}/timers")]),
    ),
    (
        "history",
        Output::Api(&[
            ("", "GET", "/v1/actors/{kind}/{key}/history"),
            ("--orphans", "GET", "/v1/orphans"),
            ("--operations", "GET", "/v1/audit"),
        ]),
    ),
    ("trace", Output::Api(&[("", "GET", "/v1/turns/{id}/trace")])),
    (
        "dead-letters list",
        Output::Api(&[("", "GET", "/v1/dead-letters")]),
    ),
    (
        "dead-letters resend",
        Output::Api(&[("", "POST", "/v1/dead-letters/{id}/resend")]),
    ),
    (
        "connections list",
        Output::Api(&[("", "GET", "/v1/connections")]),
    ),
    (
        "connections inspect",
        Output::Api(&[("", "GET", "/v1/connections/{id}")]),
    ),
    (
        "connections close",
        Output::Api(&[("", "POST", "/v1/connections/{id}/close")]),
    ),
    ("grant", Output::Api(&[("", "POST", "/v1/grants")])),
    ("revoke", Output::Api(&[("", "POST", "/v1/grants/revoke")])),
    ("grants list", Output::Api(&[("", "GET", "/v1/grants")])),
    ("limits set", Output::Api(&[("", "POST", "/v1/limits")])),
    ("limits show", Output::Api(&[("", "GET", "/v1/limits")])),
    (
        "secret set",
        Output::Api(&[("", "PUT", "/v1/secrets/{name}")]),
    ),
    ("secret list", Output::Api(&[("", "GET", "/v1/secrets")])),
    (
        "secret delete",
        Output::Api(&[("", "DELETE", "/v1/secrets/{name}")]),
    ),
    (
        "secret link",
        Output::Api(&[("", "PUT", "/v1/secrets/{name}/link")]),
    ),
    (
        "secret unlink",
        Output::Api(&[("", "DELETE", "/v1/secrets/{name}/link")]),
    ),
    (
        "secret refresh",
        Output::Api(&[("", "POST", "/v1/secrets/{name}/refresh")]),
    ),
    (
        "secret restore",
        Output::Api(&[("", "POST", "/v1/secrets/{name}/restore")]),
    ),
    (
        "secret history",
        Output::Api(&[("", "GET", "/v1/secrets/{name}/history")]),
    ),
    (
        "secret backends",
        Output::Api(&[("", "GET", "/v1/secrets/backends")]),
    ),
    ("keys status", Output::Api(&[("", "GET", "/v1/keys")])),
    (
        "keys rewrap",
        Output::Api(&[("", "POST", "/v1/keys/rewrap")]),
    ),
    (
        "keys wrap",
        Output::Local(of::<kronik_api::types::KeysChangeResponse>),
    ),
    (
        "keys enroll",
        Output::Local(of::<kronik_privacy::key_source::config::Probe>),
    ),
    ("fork create", Output::Api(&[("", "POST", "/v1/forks")])),
    ("fork list", Output::Api(&[("", "GET", "/v1/forks")])),
    (
        "fork deploy",
        Output::Api(&[("", "POST", "/v1/forks/{name}/deployments")]),
    ),
    (
        "fork delete",
        Output::Api(&[("", "DELETE", "/v1/forks/{name}")]),
    ),
    (
        "replay",
        Output::Api(&[("", "POST", "/v1/forks/{name}/replay")]),
    ),
    (
        "diff show",
        Output::Api(&[
            ("a proposal", "GET", "/v1/proposals/{id}/diff"),
            ("a fork", "GET", "/v1/forks/{name}/diff"),
        ]),
    ),
    ("propose", Output::Api(&[("", "POST", "/v1/proposals")])),
    (
        "proposals list",
        Output::Api(&[("", "GET", "/v1/proposals")]),
    ),
    (
        "proposals show",
        Output::Api(&[("", "GET", "/v1/proposals/{id}")]),
    ),
    (
        "proposal status",
        Output::Api(&[("", "GET", "/v1/proposals/{id}")]),
    ),
    (
        "proposal wait",
        Output::Api(&[("", "GET", "/v1/proposals/{id}")]),
    ),
    (
        "approve",
        Output::Api(&[("", "POST", "/v1/proposals/{id}/approve")]),
    ),
    (
        "promote",
        Output::Api(&[("", "POST", "/v1/proposals/{id}/promote")]),
    ),
    (
        "rollback",
        Output::Api(&[
            ("", "POST", "/v1/deployments/{epoch}/rollback"),
            ("--by-replay", "POST", "/v1/deployments/{epoch}/rebase"),
        ]),
    ),
    (
        "watch",
        Output::Api(&[
            ("", "GET", "/v1/watches/{id}"),
            (
                "with --async or --dry-run",
                "POST",
                "/v1/deployments/{epoch}/watch",
            ),
        ]),
    ),
    ("watches list", Output::Api(&[("", "GET", "/v1/watches")])),
    (
        "watches show",
        Output::Api(&[("", "GET", "/v1/watches/{id}")]),
    ),
    (
        "watches stop",
        Output::Api(&[("", "POST", "/v1/watches/{id}/stop")]),
    ),
    ("policy show", Output::Api(&[("", "GET", "/v1/policy")])),
    ("policy set", Output::Api(&[("", "PUT", "/v1/policy")])),
    (
        "policy test",
        Output::Api(&[("", "POST", "/v1/policy/test")]),
    ),
    (
        "preview create",
        Output::Api(&[("", "POST", "/v1/previews")]),
    ),
    ("preview list", Output::Api(&[("", "GET", "/v1/previews")])),
    (
        "preview delete",
        Output::Api(&[("", "DELETE", "/v1/previews/{id}")]),
    ),
    ("token create", Output::Api(&[("", "POST", "/v1/tokens")])),
    ("token list", Output::Api(&[("", "GET", "/v1/tokens")])),
    (
        "token revoke",
        Output::Api(&[("", "POST", "/v1/tokens/{name}/revoke")]),
    ),
    ("foreign add", Output::Api(&[("", "POST", "/v1/foreign")])),
    ("foreign list", Output::Api(&[("", "GET", "/v1/foreign")])),
    (
        "foreign logs",
        Output::Api(&[("", "GET", "/v1/foreign/{name}/logs")]),
    ),
    (
        "foreign remove",
        Output::Api(&[("", "DELETE", "/v1/foreign/{name}")]),
    ),
    (
        "foreign cleanup",
        Output::Local(of::<super::foreign::CleanupOutput>),
    ),
    (
        "stubs set",
        Output::Api(&[("", "PUT", "/v1/simulators/{target}")]),
    ),
    (
        "simulators list",
        Output::Api(&[("", "GET", "/v1/simulators")]),
    ),
    (
        "privacy mode",
        Output::Api(&[("", "POST", "/v1/privacy/mode")]),
    ),
    ("privacy status", Output::Api(&[("", "GET", "/v1/privacy")])),
    (
        "privacy erase",
        Output::Api(&[("", "POST", "/v1/privacy/erase")]),
    ),
    (
        "privacy reseal",
        Output::Api(&[("", "POST", "/v1/privacy/reseal")]),
    ),
    (
        "snapshot list",
        Output::Api(&[("", "GET", "/v1/snapshots")]),
    ),
    (
        "snapshot create",
        Output::Api(&[("", "POST", "/v1/snapshots")]),
    ),
    ("integrity", Output::Api(&[("", "GET", "/v1/integrity")])),
    ("blobs status", Output::Api(&[("", "GET", "/v1/blobs")])),
    (
        "blobs inspect",
        Output::Api(&[("", "GET", "/v1/blobs/{hash}")]),
    ),
    (
        "blobs list",
        Output::Api(&[("", "GET", "/v1/actors/{kind}/{key}/blobs")]),
    ),
    (
        "blobs get",
        Output::Conditional(
            "with `-o FILE`: `hash`, `path` and `bytes` written; without `-o`: `BAD_REQUEST`",
        ),
    ),
    (
        "blobs gc",
        Output::Api(&[
            ("", "POST", "/v1/blobs/gc"),
            ("--dry-run without --reason", "GET", "/v1/blobs/gc"),
        ]),
    ),
    ("export status", Output::Api(&[("", "GET", "/v1/export")])),
    (
        "export rewind",
        Output::Api(&[("", "POST", "/v1/export/{stream}/rewind")]),
    ),
    ("audit show", Output::Api(&[("", "GET", "/v1/audit")])),
    (
        "audit verify",
        Output::Local(of::<kronik_otel::audit::Report>),
    ),
    (
        "fleet enroll",
        Output::Api(&[("", "POST", "/v1/fleet/enroll")]),
    ),
    ("fleet status", Output::Api(&[("", "GET", "/v1/fleet")])),
    (
        "fleet revoke",
        Output::Api(&[("", "POST", "/v1/fleet/revoke")]),
    ),
    ("events list", Output::Api(&[("", "GET", "/v1/events")])),
    ("events tail", Output::Local(super::events::tail_schema)),
    (
        "events schemas",
        Output::Api(&[("", "GET", "/v1/events/schemas")]),
    ),
    (
        "events webhooks status",
        Output::Api(&[("", "GET", "/v1/events/webhooks")]),
    ),
    (
        "events webhooks replay",
        Output::Api(&[("", "POST", "/v1/events/webhooks/{name}/replay")]),
    ),
    (
        "mcp",
        Output::None("MCP's JSON-RPC on stdout instead; a failure to start is the error JSON"),
    ),
    ("explain", Output::Local(explain_schema)),
];

const REF: &str = "#/components/schemas/";

/// `kronik explain --json`: a topic, or `{"topics": [...]}` with `--list`.
fn explain_schema(g: &mut SchemaGenerator) -> Schema {
    let topic = json!({
        "description": "A `kronik explain` topic.",
        "type": "object",
        "required": ["name", "kind", "title", "milestone", "text"],
        "properties": {
            "name": {"type": "string", "description": "A concept, a guide or an error code."},
            "kind": {"type": "string", "enum": ["concept", "guide", "error_code"]},
            "title": {"type": "string"},
            "http_status": {"type": "integer", "description": "Error codes only."},
            "milestone": {"type": "string"},
            "text": {"type": "string", "description": "Markdown."}
        }
    });
    let list = json!({
        "description": "`kronik explain --list`.",
        "type": "object",
        "required": ["topics"],
        "properties": {"topics": {"type": "array", "items": {"$ref": format!("{REF}Topic")}}}
    });
    g.definitions_mut().insert("Topic".into(), topic);
    g.definitions_mut().insert("TopicList".into(), list);
    to_schema(json!({"oneOf": [
        {"$ref": format!("{REF}Topic")},
        {"$ref": format!("{REF}TopicList")}
    ]}))
}

/// The schema of a local command's output type.
fn of<T: schemars::JsonSchema>(g: &mut SchemaGenerator) -> Schema {
    g.subschema_for::<T>()
}

fn to_schema(v: Value) -> Schema {
    match v {
        Value::Object(map) => Schema::from(map),
        _ => Schema::default(),
    }
}

/// The schema an API operation answers with, or `None` for one that is not
/// in the API's table.
fn api_schema(g: &mut SchemaGenerator, method: &str, path: &str) -> Option<Schema> {
    let op = openapi::OPERATIONS
        .iter()
        .find(|op| op.method == method && op.path == path)?;
    Some(match &op.answer {
        Answer::Json(body) => body(g),
        Answer::Diff => openapi::diff(g),
        Answer::EventsSse | Answer::EventsWebSocket => {
            g.subschema_for::<kronik_fleet::events::Event>()
        }
        Answer::Redirect | Answer::Asset(_) | Answer::Bytes => return None,
    })
}

/// A link to a schema, by its name when it has one.
fn describe(schema: &Schema, anonymous: &mut Vec<(String, Value)>, label: &str) -> String {
    match schema.get("$ref").and_then(Value::as_str) {
        Some(r) => {
            let name = r.trim_start_matches(REF);
            format!("[`{name}`](#{})", name.to_ascii_lowercase())
        }
        None => {
            let name = format!("{label} output");
            anonymous.push((name.clone(), schema.clone().to_value()));
            format!("[{name}](#{})", anchor(&name))
        }
    }
}

/// mdBook's heading id for `text`.
fn anchor(text: &str) -> String {
    text.to_ascii_lowercase()
        .chars()
        .filter_map(|c| match c {
            'a'..='z' | '0'..='9' | '-' | '_' => Some(c),
            ' ' => Some('-'),
            _ => None,
        })
        .collect()
}

/// The names `schema` refers to, directly or through other definitions.
fn reachable(
    schema: &Value,
    defs: &serde_json::Map<String, Value>,
    out: &mut BTreeMap<String, Value>,
) {
    match schema {
        Value::Object(map) => {
            if let Some(r) = map.get("$ref").and_then(Value::as_str)
                && let Some(name) = r.strip_prefix(REF)
                && !out.contains_key(name)
                && let Some(def) = defs.get(name)
            {
                out.insert(name.to_owned(), def.clone());
                reachable(def, defs, out);
            }
            for v in map.values() {
                reachable(v, defs, out);
            }
        }
        Value::Array(items) => {
            for v in items {
                reachable(v, defs, out);
            }
        }
        _ => {}
    }
}

/// `docs/reference/json.md`.
pub(crate) fn page() -> String {
    let mut g = openapi::generator();
    let mut rows = Vec::new();
    let mut roots = Vec::new();
    let mut anonymous = Vec::new();
    for (command, output) in COMMANDS {
        let text = match output {
            Output::None(why) => format!("no JSON: {why}"),
            Output::Conditional(description) => (*description).to_owned(),
            Output::Local(schema) => {
                let s = schema(&mut g);
                roots.push(s.clone().to_value());
                format!(
                    "{}, from the CLI itself",
                    describe(&s, &mut anonymous, command)
                )
            }
            Output::Api(ops) => {
                let mut parts = Vec::new();
                for (when, method, path) in *ops {
                    let s = api_schema(&mut g, method, path).unwrap_or_default();
                    roots.push(s.clone().to_value());
                    let link = describe(&s, &mut anonymous, &format!("kronik {command}"));
                    parts.push(if when.is_empty() {
                        format!("{link} (`{method} {path}`)")
                    } else {
                        format!("with {when}: {link} (`{method} {path}`)")
                    });
                }
                parts.join("; ")
            }
        };
        rows.push(format!("| `kronik {command}` | {text} |"));
    }
    let error = g
        .definitions()
        .get("Error")
        .cloned()
        .unwrap_or_else(|| openapi::document()["components"]["schemas"]["Error"].clone());
    let defs = g.take_definitions(true);
    let mut shown = BTreeMap::new();
    shown.insert("Error".to_owned(), error);
    for root in &roots {
        reachable(root, &defs, &mut shown);
    }
    for (_, schema) in &anonymous {
        reachable(schema, &defs, &mut shown);
    }

    let mut out = String::from(
        "# JSON output\n\n\
         <!-- Generated from crates/kronik/src/cli/schemas.rs and the API's types by\n\
         `KRONIK_UPDATE_DOCS=1 cargo test -p kronik --bin kronik json_output`.\n\
         Edit those, not this file; the test fails when it is out of date. -->\n\n\
         Most commands with `--json` print one object on stdout: the API response\n\
         unchanged or a result from the CLI itself. The table below lists the\n\
         schemas and commands without JSON output. API responses use the schemas\n\
         in [openapi.json](openapi.json), served at `GET /v1/openapi.json`.\n\n\
         **`events tail` is a stream.** Read newline-delimited JSON (NDJSON),\n\
         one object per line. Expect zero or more [`Event`](#event) lines\n\
         (`schema: kronik.event/v1`), then a [`ResumeCursor`](#resumecursor)\n\
         checkpoint (`schema: kronik.events-cursor/v1`) if available. The\n\
         [line schema](#events-tail-output) covers both, but only events count\n\
         toward `--limit`. On failure a final [`Error`](#error) can follow the\n\
         checkpoint or appear alone. Save the cursor by `schema`, not by line\n\
         number, and check the exit code. See the [partial event stream](cli.md#partial-event-stream).\n\n\
         **Exit 1 does not identify the schema.** A standalone [`Error`](#error)\n\
         has `error.code` and `error.message`. Do not test just for `error`:\n\
         some results contain an `Error` themselves. Check the command's result\n\
         fields. These commands can exit 1 with their own results:\n\n\
         - `upgrade check`: its report, when a verified difference remains (`code`\n  \
         is `ENGINE_UPGRADE_DIVERGED`);\n\
         - `upgrade roll`: [`RollOutput`](#rolloutput) when a step failed. Keep\n  \
         `members` and `steps`. With `outcome: rolled_back`, rollback succeeded;\n  \
         with `outcome: stopped`, rollback also failed. Read `error.error.code`\n  \
         for the original failure and `rollback_error.error.code` for a failed\n  \
         rollback. A refusal before the roll starts is a standalone `Error`.\n  \
         See the [failed rollout](cli.md#failed-rollout);\n\
         - `audit verify`: its report, when it is not `complete`;\n\
         - `doctor`: its report, when a check failed;\n\
         - `proposal status` and `proposals show`: the proposal, when its `status`\n  \
         is `failed`;\n\
         - `watch` (when it ends) and `watches show`: the watch, when it is\n  \
         `rolled_back` or `failed`, or a guard's rollback was refused or failed;\n\
         - `integrity`: its answer, when `keys_missing_count` is above 0;\n\
         - `blobs inspect --verify`: its report, when `verified` is false;\n\
         - `blobs gc --dry-run --verify` without `--reason`: its plan, when\n  \
         `drift` is not empty;\n\
         - `foreign cleanup`: its counts, when `failed` is above 0;\n\
         - `send` (also with `--fork`) and `dead-letters resend`: the turn, when it\n  \
         ran and did not commit.\n\n\
         If a client command cannot write or flush stdout, it exits 1 and reports\n\
         the failure on stderr. Discard any partial JSON and check whether the\n\
         daemon applied the change before repeating a mutation.\n\n\
         A usage error, such as an unknown flag, exits 2 with a message on\n\
         standard error and prints no JSON. The schemas are JSON Schema 2020-12;\n\
         `$ref`s name the definitions below.\n\n\
         Two bodies are not generated from types but written by hand, and also\n\
         stand alone for validators: the behavior diff,\n\
         [diff-v1.schema.json](diff-v1.schema.json) (`kronik diff show --json`,\n\
         [`Diff`](#diff) below), and the turn JSON of `GET /v1/turns/{id}`,\n\
         [turn.schema.json](turn.schema.json). Tests validate real diffs and turns\n\
         against both.\n\n\
         In the turn JSON of a connection's close, `input.close.restart_after_lsn` is\n\
         a number only when `cause` is `restart`, and null otherwise. Its connection\n\
         was lost with the process that held it: the daemon restarted or, in a\n\
         cluster, the leader of shard 0 changed. A frame in a record of the actor's\n\
         shard above that LSN was never written to the client; whether one at or\n\
         below it was is unknown, and `frames_written` is null.\n\n\
         | Command | `--json` prints |\n| --- | --- |\n",
    );
    for row in rows {
        out.push_str(&row);
        out.push('\n');
    }
    out.push_str("\n## Schemas\n");
    for (name, schema) in anonymous
        .iter()
        .map(|(n, s)| (n.clone(), s.clone()))
        .chain(shown)
    {
        let pretty = serde_json::to_string_pretty(&schema).unwrap_or_default();
        let _ = write!(out, "\n### {name}\n\n```json\n{pretty}\n```\n");
    }
    out
}

/// Every visible leaf command under `cmd` that `keep` accepts, as
/// `actors list`.
pub(super) fn leaves(
    cmd: &clap::Command,
    prefix: &str,
    keep: &dyn Fn(&clap::Command) -> bool,
    out: &mut std::collections::BTreeSet<String>,
) {
    for sub in cmd.get_subcommands() {
        if sub.is_hide_set() || sub.get_name() == "help" {
            continue;
        }
        let name = if prefix.is_empty() {
            sub.get_name().to_owned()
        } else {
            format!("{prefix} {}", sub.get_name())
        };
        if sub.has_subcommands() {
            leaves(sub, &name, keep, out);
        } else if keep(sub) {
            out.insert(name);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use clap::CommandFactory as _;

    use super::*;

    #[test]
    fn every_command_has_its_json_output_listed() {
        let mut commands = BTreeSet::new();
        leaves(&crate::Cli::command(), "", &|_| true, &mut commands);
        // Host initialization is a flag mode with its own JSON result.
        commands.insert("serve --init".into());
        let listed: BTreeSet<String> = COMMANDS.iter().map(|(c, _)| (*c).to_owned()).collect();
        assert_eq!(
            commands, listed,
            "crates/kronik/src/cli/schemas.rs COMMANDS must list every command"
        );
        for (command, output) in COMMANDS {
            if let Output::Api(ops) = output {
                for (_, method, path) in *ops {
                    assert!(
                        api_schema(&mut openapi::generator(), method, path).is_some(),
                        "kronik {command}: no API operation {method} {path}"
                    );
                }
            }
        }
    }

    #[test]
    fn json_output_page_is_current() {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../docs/reference/json.md");
        let current = page();
        if std::env::var_os("KRONIK_UPDATE_DOCS").is_some() {
            std::fs::write(path, &current).unwrap();
        }
        let committed = std::fs::read_to_string(path).unwrap_or_default();
        assert!(
            committed == current,
            "docs/reference/json.md is out of date: run \
             `KRONIK_UPDATE_DOCS=1 cargo test -p kronik --bin kronik json_output`"
        );
    }
}
