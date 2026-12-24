//! The tools of the brief's MCP table. Each is an API request made as the
//! caller: the same result, or the same stable error JSON, as the CLI gets,
//! and the API checks the caller's scope. `explain` is answered here, after
//! the same check.

use std::sync::{Arc, LazyLock};

use rmcp::ErrorData;
use rmcp::RoleServer;
use rmcp::model::{CallToolResult, JsonObject, MetaObject, Tool, ToolAnnotations};
use rmcp::service::RequestContext;
use serde_json::{Map, Value, json};

use crate::{KronikMcp, bad_request};
use kronik_core::http::percent_encode;

/// A tool, with the scope it needs.
struct Spec {
    name: &'static str,
    title: &'static str,
    scope: &'static str,
    description: &'static str,
    /// Changes something: requires `reason` (I12).
    mutates: bool,
    /// Accepts `dry_run`: check the call and change nothing.
    dry_run: bool,
    /// Switches what production runs.
    destructive: bool,
    input: fn() -> Value,
    output: fn() -> Value,
}

const SPECS: &[Spec] = &[
    Spec {
        name: "list_actors",
        title: "List actors",
        scope: "read",
        description: "List actors in kind/key order, with their schema version, number of \
            turns, last turn id and whether they have SQL tables. To page, pass the previous \
            result's `next` as `after`.",
        mutates: false,
        dry_run: false,
        destructive: false,
        input: || {
            object(
                json!({
                    "kind": {"type": "string", "description": "Only actors of this kind."},
                    "after": {"type": "string", "description": "Start after this actor (`kind/key`): the previous result's `next`."},
                    "limit": {"type": "integer", "minimum": 1, "description": "At most this many actors."}
                }),
                &[],
            )
        },
        output: || {
            result(json!({
                "actors": {"type": "array", "items": {"type": "object", "description": "{kind, key, schema_version, turns, last_turn_id, sql}"}},
                "next": {"type": ["string", "null"], "description": "Pass as `after` for the next page; null at the end."}
            }))
        },
    },
    Spec {
        name: "inspect_actor",
        title: "Inspect an actor",
        scope: "read",
        description: "An actor's metadata, its key-value state (values as text and base64, \
            with their subject and LSN; without pii:read a sealed value reads [sealed] and the \
            subject is null) and its SQL tables with row counts.",
        mutates: false,
        dry_run: false,
        destructive: false,
        input: || object(json!({"actor": actor_property()}), &["actor"]),
        output: || {
            result(json!({
                "actor": {"type": "object"},
                "state": {"type": "array", "items": {"type": "object", "description": "{key, text, base64, subject, lsn}"}},
                "sql": {"type": ["object", "null"], "description": "{tables: [{name, rows}]} or null if the actor has no SQL state."}
            }))
        },
    },
    Spec {
        name: "query_history",
        title: "Query an actor's history",
        scope: "read",
        description: "An actor's turns: turn id, LSN, logical time, code hash, input, outcome, \
            state writes, messages sent, SQL changes, effects, the \
            blob references the turn carries (`blobs`, each with its hash and size), and \
            fuel. To find turns that did not commit, check `outcome.kind` for more than \
            just `failed`. An effect that used a secret lists it in `secrets` (name, version \
            and the first 8 hex characters of the version hash, never a value), so a rotation shows \
            as a new version. A connection turn's `connection_ops` are its sends and closes \
            on WebSocket and SSE connections, with the frames' fates; `connection` limits \
            the history to one connection's turns. To page, pass the previous result's \
            `next` as `before`.",
        mutates: false,
        dry_run: false,
        destructive: false,
        input: || {
            object(
                json!({
                    "actor": actor_property(),
                    "before": {"type": "integer", "minimum": 0, "description": "Only turns before this LSN: the previous result's `next`."},
                    "connection": {"type": "string", "description": "Only this connection's inputs and the turns that sent to it or closed it."},
                    "limit": {"type": "integer", "minimum": 1, "description": "At most this many turns."}
                }),
                &["actor"],
            )
        },
        output: || {
            result(json!({
                "turns": {"type": "array", "items": turn_summary()},
                "next": {"type": ["integer", "null"], "description": "Pass as `before` for the next page; null at the end."}
            }))
        },
    },
    Spec {
        name: "trace_turn",
        title: "Trace a turn's causal tree",
        scope: "read",
        description: "A turn's causal tree: the root input that started it, the turns from \
            the root down to it (`ancestors`), and every turn it caused (`descendants`, a tree, \
            at most 1000 turns). Of a tree of more than 2000 other turns it reads those nearest \
            the turn and the root input; `truncated_by` names each bound that cut the answer. \
            Each turn has its own `outcome.kind`, as in query_history, and carries its \
            `blobs`: the hash and size of every blob \
            reference its input, effects, messages, holds and reply carry. Turn ids come from \
            query_history, trace results and a diff's `samples`; fork turns have ids such as \
            `try:7` or `p-7h3k2a9c1d0e:r12.0`.",
        mutates: false,
        dry_run: false,
        destructive: false,
        input: || {
            object(
                json!({"turn_id": {"type": "string", "description": "The turn id, `<branch>:<lsn>`, e.g. main:42."}}),
                &["turn_id"],
            )
        },
        output: || {
            result(json!({
                "turn": turn_summary(),
                "actor": {"type": "string", "description": "kind/key"},
                "root": {"type": ["object", "null"], "description": "{lsn, root_id, input}; null when outside the log"},
                "ancestors": {"type": "array", "items": {"type": "object"}, "description": "From the root input down to the turn's parent. Each has the same fields as `turn`."},
                "descendants": {"type": "array", "items": {"type": "object"}, "description": "{turn_id, actor, input, outcome, children}; `outcome` has the same fields as `turn.outcome`."},
                "truncated": {"type": "boolean"}
            }))
        },
    },
    Spec {
        name: "list_dead_letters",
        title: "List dead letters",
        scope: "read",
        description: "Inputs that failed and effects whose outcome is uncertain: id, actor, \
            input, error code and message, and the id of the resend if there was one.",
        mutates: false,
        dry_run: false,
        destructive: false,
        input: || {
            object(
                json!({
                    "after": {"type": "string", "description": "Start after this dead letter id."},
                    "limit": {"type": "integer", "minimum": 1, "description": "At most this many."}
                }),
                &[],
            )
        },
        output: || {
            result(json!({
                "dead_letters": {"type": "array", "items": {"type": "object", "description": "{id, actor, input, error_code, message, resent_as}"}},
                "next": {"type": ["string", "null"], "description": "Pass as `after` for the next page; null at the end."}
            }))
        },
    },
    Spec {
        name: "inspect_blob",
        title: "Inspect a blob",
        scope: "read",
        description: "A blob of the blob store by its hash (`b3:` or `b3s:`, as history, \
            a trace, the API's turn JSON and `kronik blobs list --actor` show it): \
            its state (live, erased, missing, or loose: in the store and never referenced), \
            size, the first and last LSN that referenced it, whether its file is sealed, and \
            what keeps it (`roots`: a `log` record within retention, `held` by an actor, a \
            `pin` of a row that carries it, a `snapshot`, a `fork` or a `lease` of the \
            daemon). Its subject is null without pii:read. With `verify`, the whole file is \
            read and checked. Never its bytes: `kronik blobs get` downloads them.",
        mutates: false,
        dry_run: false,
        destructive: false,
        input: || {
            object(
                json!({
                    "hash": {"type": "string", "pattern": "^b3s?:[0-9a-f]{64}$", "description": "The blob's identity, e.g. b3:4f1c…"},
                    "verify": {"type": "boolean", "description": "Read the whole file and check it (frames, body digest, identity)."}
                }),
                &["hash"],
            )
        },
        output: || {
            result(json!({
                "hash": {"type": "string"},
                "state": {"type": "string", "description": "live, erased, missing or loose"},
                "size": {"type": ["integer", "null"]},
                "subject": {"type": ["string", "null"], "description": "Null without pii:read, and for a blob without a subject."},
                "first_ref_lsn": {"type": ["integer", "null"]},
                "last_ref_lsn": {"type": ["integer", "null"]},
                "sealed": {"type": ["boolean", "null"]},
                "roots": {"type": "array", "items": {"type": "object", "description": "What keeps the blob: {kind (log, held, pin, snapshot, fork or lease), actor (held: the holder, kind/key), lsn, floor, source (a pin's row: message, timer, dead-letter, saved-response, saved-call, open-turn or open-effect), owner, fork}; empty for a blob the collector deletes"}},
                "verified": {"type": ["boolean", "null"], "description": "With verify: whether the whole file checked out."},
                "verify_error": {"type": ["string", "null"]}
            }))
        },
    },
    Spec {
        name: "blob_gc_plan",
        title: "Plan the blob collection",
        scope: "read",
        description: "The blob files of main's store that nothing keeps now and that the \
            collector would delete, each with why: `loose` (no committed record ever \
            referenced it), `released` (its last holder released it, and that record left \
            retention; `released_by` names the actor), `out-of-retention` (its last \
            reference left retention) or `erased` (its subject was erased). `candidate`: a \
            pass already found it without a root, so the next pass deletes it. Deletes \
            nothing. With `verify`, also recomputes the index's pins from the rows they \
            mirror and lists any difference in `drift`, which should be empty.",
        mutates: false,
        dry_run: false,
        destructive: false,
        input: || {
            object(
                json!({
                    "verify": {"type": "boolean", "description": "Also check the index's pins against the rows they mirror (drift)."}
                }),
                &[],
            )
        },
        output: || {
            result(json!({
                "enabled": {"type": "boolean", "description": "Whether the node has a blob store."},
                "blobs": {"type": "array", "items": {"type": "object", "description": "{hash, reason (loose, released, out-of-retention or erased), released_by, size, bytes, subject (null without pii:read), last_ref_lsn, candidate}"}},
                "count": {"type": "integer"},
                "bytes": {"type": "integer"},
                "floor": {"type": ["integer", "null"], "description": "Records at or after this LSN keep their blobs."},
                "kept": {"type": "integer", "description": "Files with a root."},
                "drift": {"type": "array", "items": {"type": "object", "description": "{hash, source, owner, problem (missing or extra)}"}}
            }))
        },
    },
    Spec {
        name: "list_connections",
        title: "List connections",
        scope: "read",
        description: "Long-lived WebSocket and SSE connections (M24), in id order: their \
            owner, protocol, route, state, open turn, close (initiator, cause, code) and frame \
            counts by fate (written, queued, dropped, unknown); the subject only with pii:read. \
            Open ones by default. With `id`, the one connection. To page, pass the previous \
            result's `next` as `after`. Closing a connection is an operator's command \
            (`kronik connections close`), not a tool.",
        mutates: false,
        dry_run: false,
        destructive: false,
        input: || {
            object(
                json!({
                    "id": {"type": "string", "description": "One connection: `c-` and 32 hex characters."},
                    "actor": {"type": "string", "description": "Only the connections this actor (`kind/key`) accepted."},
                    "kind": {"type": "string", "description": "Only the connections of actors of this kind."},
                    "state": {"type": "string", "enum": ["open", "closed", "all"], "description": "`open` (the default; also closing), `closed` or `all`."},
                    "after": {"type": "string", "description": "Start after this connection id: the previous result's `next`."},
                    "limit": {"type": "integer", "minimum": 1, "description": "At most this many connections."}
                }),
                &[],
            )
        },
        output: || {
            result(json!({
                "connections": {"type": "array", "items": {"type": "object", "description": "{id, actor, protocol, route, state, opened, closed, frames, live, subject}"}},
                "next": {"type": ["string", "null"], "description": "Pass as `after` for the next page; null at the end."},
                "id": {"type": "string", "description": "With `id`: the connection itself, not a list."}
            }))
        },
    },
    Spec {
        name: "create_fork",
        title: "Create a fork",
        scope: "fork",
        description: "Fork main at a point in its history. Only a GET without secret \
            headers to a host in `[fork] live_allowlist` whose grant is `replay-safe` \
            can reach the guest's HTTP service. The model simulator can separately POST \
            request data and examples to its provider. Multi-shard replay uses recordings only. \
            A token without the pii:read scope always gets a fork without personal data.",
        mutates: true,
        dry_run: true,
        destructive: false,
        input: || {
            object(
                json!({
                    "at": {"type": ["integer", "string"], "description": "The fork point: an LSN (shard 0 in a cluster), \"now\", or an RFC 3339 logical time on all shards."},
                    "name": {"type": "string", "description": "The fork's name; generated when omitted."},
                    "no_pii": {"type": "boolean", "description": "Fork without personal data."}
                }),
                &["at"],
            )
        },
        output: || {
            result(json!({
                "dry_run": {"type": "boolean"},
                "fork": with_coverage("{name, fork_lsn, no_pii, proposal_id, cluster?}. Before replay, each shard is verified only through its fork point.")
            }))
        },
    },
    Spec {
        name: "send_to_fork",
        title: "Send a message into a fork",
        scope: "fork",
        description: "Run one message against a fork's code and state, and get its outcome, \
            reply and effects. A successful call can return a turn that did not commit: check \
            `outcome.kind`. Only allowlisted replay-safe GETs without secret headers \
            can reach the guest's HTTP service. Even with an empty allowlist, the model \
            simulator can POST request data and examples to its provider. Main is untouched. \
            Messages into a fork have no dry run and are refused on a multi-shard replay fork. \
            A fork made without no_pii needs the pii:read \
            scope; in a no_pii fork, the values of a turn that used SQL read [sql].",
        mutates: true,
        dry_run: false,
        destructive: false,
        input: || {
            object(
                json!({
                    "fork": {"type": "string", "description": "The fork's name, from create_fork or a proposal's `fork`."},
                    "actor": actor_property(),
                    "name": {"type": "string", "minLength": 1, "description": "The message name the actor handles, e.g. increment."},
                    "text": {"type": "string", "description": "The body as text."},
                    "base64": {"type": "string", "description": "The body as base64, instead of text."},
                    "content_type": {"type": "string", "description": "application/octet-stream when omitted."},
                    "subject": {"type": "string", "description": "Whose data the body is, e.g. user:123."}
                }),
                &["fork", "actor", "name"],
            )
        },
        output: || {
            result(json!({
                "fork": {"type": "string"},
                "turn_id": {"type": "string"},
                "outcome": outcome_property(),
                "reply": {"type": ["object", "null"], "description": "{name, content_type, text/base64 or blob:{hash,size}, optional blobs:[{hash,size}]}; blob identities do not grant reads"},
                "effects": {"type": "array", "items": {"type": "object", "description": "{ordinal, kind, target, status, delivery, error, secrets, grounding}; secrets, when the effect used any: [{name, version, version_hash}], never a value"}}
            }))
        },
    },
    Spec {
        name: "propose_change",
        title: "Propose a change",
        scope: "propose",
        description: "Propose new code: Kronik forks, replays the window's real root inputs \
            through the component and evaluates the policy against the behavior diff. Pass the \
            components of every actor kind the change touches in one list: they are replayed \
            together in one fork and `promote` switches them as one. The diff reports each kind \
            under `kinds`. If the change adds a new kind, Kronik refuses rollback of the whole \
            deployment, even by replay. A guard that attempts automatic rollback reports \
            `rollback_failed`. A component whose code already runs is skipped and \
            listed in `proposal.unchanged`. Review `proposal.cluster.windows` on a cluster: the \
            scalar LSNs describe shard 0 only. Tell the reviewer about any shortened window \
            and any `proposal.warnings`. Multi-shard replay uses recordings only. On one shard, \
            the model simulator can POST request data and examples to its provider even with \
            an empty live allowlist, except in a dry run. \
            Returns the proposal with its diff summary and policy outcome, and in `next` the exact \
            commands that follow: keep `--diff-hash` on the human's approval command. \
            Without pii:read, turns that ran on pseudonyms are counted in `summary.pii_masked` \
            (differing) and `summary.pii_unverified` (identical, of changed code): they are not \
            verified, so the policy then requires approval (rule pii-masked-needs-approval).",
        mutates: true,
        dry_run: true,
        destructive: false,
        input: || {
            object(
                json!({
                    "wasm_base64": {
                        "description": "The component (.wasm), base64: one, or a list with one per actor kind of the change.",
                        "oneOf": [
                            {"type": "string", "minLength": 1},
                            {"type": "array", "minItems": 1, "items": {"type": "string", "minLength": 1}}
                        ]
                    },
                    "window_ms": {"type": "integer", "minimum": 1, "description": "How much logical time back from the newest root input on any shard to replay; one hour when omitted."},
                    "at": {"type": ["integer", "null"], "description": "Replay from this LSN (shard 0 in a cluster) instead of a window."},
                    "mode": {"type": "string", "enum": ["isolated", "continuous", "both"], "description": "Replay mode; both when omitted."},
                    "sample": {"type": "number", "exclusiveMinimum": 0, "maximum": 1, "description": "The share of root inputs replayed in isolation; 1.0 when omitted."},
                    "ignore_headers": {"type": "array", "items": {"type": "string"}, "description": "Response headers the diff ignores."},
                    "ignore_json_paths": {"type": "array", "items": {"type": "string"}, "description": "JSON paths in bodies the diff ignores, such as $.requestId."}
                }),
                &["wasm_base64"],
            )
        },
        output: || {
            result(json!({
                "dry_run": {"type": "boolean"},
                "proposal": with_coverage("{id, fork, status, verified_through_lsn, cluster?, diff_hash, policy: {outcome, fired, errors}, summary, kinds, unchanged, warnings}"),
                "next": {"type": "array", "items": {"type": "string"}, "description": "The exact commands that follow, in order. A dry run saves nothing, so its id names no proposal: then the one step is to call propose_change again without dry_run."}
            }))
        },
    },
    Spec {
        name: "get_diff",
        title: "Get a behavior diff",
        scope: "read",
        description: "The whole behavior diff (kronik.diff/v1) of a proposal or a fork: \
            summary, each actor kind on its own, causes, grounding per target, responses, \
            effects, state, errors, resources and sample turn ids. `base.cluster` reports the \
            window and verification on every shard. `base.shards` means partial coverage.",
        mutates: false,
        dry_run: false,
        destructive: false,
        input: || {
            let mut schema = object(
                json!({
                    "proposal": {"type": "string", "description": "A proposal id."},
                    "fork": {"type": "string", "description": "A fork name."}
                }),
                &[],
            );
            schema["oneOf"] = json!([{"required": ["proposal"]}, {"required": ["fork"]}]);
            schema
        },
        output: || {
            result(json!({
                "schema": {"type": "string", "const": "kronik.diff/v1"},
                "base": with_coverage("Whole-cluster replay has cluster. A saved partial replay has shards: {count, replayed} instead. A single-shard replay has neither marker."),
                "summary": {"type": "object"},
                "grounding": {"type": "array", "items": {"type": "object"}}
            }))
        },
    },
    Spec {
        name: "request_approval",
        title: "Ask a human to approve a proposal",
        scope: "propose",
        description: "Record a pending request for a human's approval of a proposal, with your \
            reason as the evidence. Check `request.diff_hash` against the diff you reviewed \
            before giving the human `request.command` and a summary. If it changed, review again.",
        mutates: true,
        dry_run: true,
        destructive: false,
        input: || {
            object(
                json!({"proposal": {"type": "string", "description": "The proposal id, e.g. p-7h3k2a9c1d0e."}}),
                &["proposal"],
            )
        },
        output: || {
            result(json!({
                "dry_run": {"type": "boolean"},
                "request": with_coverage("{proposal_id, diff_hash, verified_through_lsn, cluster?, lsn, command}. Give the human the hash and windows you reviewed.")
            }))
        },
    },
    Spec {
        name: "promote",
        title: "Promote a proposal",
        scope: "promote",
        description: "Switch production to a proposal's code. Catch-up runs first: traffic \
            since the proposal goes through the new code and the policy is evaluated again. \
            On a cluster this covers every shard; `unverified_inputs` counts shard 0 only.",
        mutates: true,
        dry_run: true,
        destructive: true,
        input: || {
            object(
                json!({"proposal": {"type": "string", "description": "The proposal id."}}),
                &["proposal"],
            )
        },
        output: || {
            result(json!({
                "dry_run": {"type": "boolean"},
                "deployment": with_coverage("{epoch, lsn, effective_lsn, verified_through_lsn, unverified_inputs, kinds, cluster?, diff_hash?}. On a cluster, diff_hash identifies the catch-up diff and unverified_inputs is shard 0's gap only."),
                "policy": {"type": "object", "description": "{outcome, fired, errors}"},
                "warnings": {"type": "array", "items": {"type": "string"}, "description": "What to know about the switch, such as open connections the new code cannot handle; absent when there is nothing."}
            }))
        },
    },
    Spec {
        name: "rollback",
        title: "Roll back a deployment",
        scope: "promote",
        description: "Switch back to the code that ran before a deployment, all kinds or none. \
            If the deployment added a kind, rollback returns `BAD_REQUEST` even with \
            `by_replay: true`. Pass the previous components of the existing kinds together to \
            `propose_change` and promote that proposal. The added kind keeps running. \
            A plain rollback that would lower any schema version fails with \
            `ROLLBACK_SCHEMA_CHANGED`. Only for main's newest deployment, `by_replay: true` \
            creates a rebase proposal `r-...` even after a schema change. Its diff shows \
            the old code's state and the irreversible effects; a \
            human approves it, then `promote` switches main. A switch back requires the \
            `promote` scope. `by_replay` requires the `propose` and `pii:read` scopes instead: it \
            replays on full data. With several shards, review every window in `proposal.cluster`.",
        mutates: true,
        dry_run: true,
        destructive: true,
        input: || {
            object(
                json!({
                    "deployment": {"type": "integer", "minimum": 0, "description": "The deployment's epoch."},
                    "by_replay": {"type": "boolean", "description": "Roll back via replay (kronik rollback --by-replay)."},
                    "mode": {"type": "string", "enum": ["continuous", "both"], "description": "With by_replay: the replay mode (default continuous)."},
                    "threads": {"type": "integer", "minimum": 1, "description": "With by_replay: replay workers."}
                }),
                &["deployment"],
            )
        },
        output: || {
            result(json!({
                "dry_run": {"type": "boolean"},
                "deployment": {"type": "object"},
                "proposal": {"type": "object", "description": "With by_replay: the rebase proposal, with `rebase` {rolled_back_epoch, base_lsn, irreversible_effects}."}
            }))
        },
    },
    Spec {
        name: "explain",
        title: "Explain a concept or an error code",
        scope: "read",
        description: "Kronik's built-in documentation, as `kronik explain`: a concept such as \
            `fork` or `causal-key`, an error code such as `POLICY_DENIED`, or `agent`, the \
            agent guide (also the resource kronik://agent-guide). Without a topic, lists every \
            topic.",
        mutates: false,
        dry_run: false,
        destructive: false,
        input: || {
            object(
                json!({
                    "topic": {"type": "string", "description": "A concept or an error code; omit to list the topics."}
                }),
                &[],
            )
        },
        output: || {
            result(json!({
                "topics": {"type": "array", "items": {"type": "object"}, "description": "Every topic, when no topic was given."},
                "name": {"type": "string"},
                "kind": {"type": "string", "enum": ["concept", "guide", "error_code"]},
                "title": {"type": "string"},
                "http_status": {"type": "integer"},
                "milestone": {"type": "string"},
                "text": {"type": "string", "description": "The explanation, in Markdown."}
            }))
        },
    },
];

/// The `actor` argument.
fn actor_property() -> Value {
    json!({"type": "string", "pattern": "^[^/]+/.+$", "description": "The actor as `kind/key`."})
}

fn outcome_property() -> Value {
    json!({
        "type": "object",
        "description": "Check `kind`: only `committed` means local changes took effect. \
            `rejected` means the actor rejected the input, `failed` a turn failure and `trap` \
            a Wasm or host trap. `fuel_exhausted` and `memory_limit` indicate resource limits. \
            With `effect_outcome_unknown`, check with the target before retrying: the effect \
            may have happened. `unspecified` means a missing or unrecognized outcome. \
            `error_code` and `message` may be null."
    })
}

fn turn_summary() -> Value {
    json!({
        "type": "object",
        "description": "{turn_id, lsn, logical_time_ms, code_hash, input, outcome, ...}",
        "properties": {"outcome": outcome_property()}
    })
}

/// An input schema: an object with these properties.
fn object(properties: Value, required: &[&str]) -> Value {
    json!({
        "type": "object",
        "properties": properties,
        "required": required,
        "additionalProperties": false
    })
}

fn with_coverage(description: &str) -> Value {
    let count = json!({"type": "integer", "minimum": 0});
    let window = object(
        json!({
            "shard": count,
            "fork_lsn": count,
            "to_lsn": count,
            "verified_through_lsn": count,
        }),
        &["shard", "fork_lsn", "to_lsn", "verified_through_lsn"],
    );
    let mut cluster = object(
        json!({
            "start_shortened": {"type": "boolean"},
            "end_shortened": {"type": "boolean"},
            "windows": {"type": "array", "minItems": 1, "items": window},
        }),
        &["start_shortened", "end_shortened", "windows"],
    );
    cluster["description"] = json!(
        "Every shard including idle ones, in shard order. Each interval is (fork_lsn, to_lsn]. Check verified_through_lsn separately. Scalar LSNs outside cluster describe shard 0 only."
    );
    json!({"type": "object", "description": description, "properties": {"cluster": cluster}})
}

/// An output schema: the API's response, or the stable error JSON.
fn result(mut properties: Value) -> Value {
    properties["error"] = json!({
        "type": "object",
        "description": "Instead of the result when the call failed: the stable error, as from the API and the CLI.",
        "properties": {
            "code": {"type": "string", "description": "Stable; see the error catalog resource or explain."},
            "message": {"type": "string"},
            "hint": {"type": "string", "description": "What to do next, often the exact command."},
            "docs": {"type": "string"}
        },
        "required": ["code", "message"]
    });
    json!({"type": "object", "properties": properties})
}

fn json_object(value: Value) -> Arc<JsonObject> {
    match value {
        Value::Object(map) => Arc::new(map),
        _ => Arc::new(JsonObject::new()),
    }
}

static TOOLS: LazyLock<Vec<(&Spec, Tool)>> = LazyLock::new(|| {
    SPECS
        .iter()
        .map(|spec| {
            let mut input = (spec.input)();
            if spec.mutates {
                input["properties"]["reason"] = json!({
                    "type": "string",
                    "minLength": 1,
                    "description": "Why: recorded with the change, with your token id."
                });
                if let Some(required) = input["required"].as_array_mut() {
                    required.push(json!("reason"));
                }
            }
            if spec.dry_run {
                input["properties"]["dry_run"] = json!({
                    "type": "boolean",
                    "description": "Return what would be done, and write nothing."
                });
            }
            let mut meta = JsonObject::new();
            meta.insert("kronik/scope".into(), json!(spec.scope));
            let annotations = ToolAnnotations::with_title(spec.title)
                .read_only(!spec.mutates)
                .destructive(spec.destructive)
                .idempotent(!spec.mutates)
                .open_world(false);
            let description = match spec.name {
                "rollback" => spec.description.to_owned(),
                _ => format!("{} Requires the `{}` scope.", spec.description, spec.scope),
            };
            let tool = Tool::new(spec.name, description, json_object(input))
                .with_title(spec.title)
                .with_raw_output_schema(json_object((spec.output)()))
                .with_annotations(annotations)
                .with_meta(MetaObject(meta));
            (spec, tool)
        })
        .collect()
});

/// Every tool, with its schemas and its scope in `_meta`.
pub(crate) fn list() -> Vec<Tool> {
    TOOLS.iter().map(|(_, tool)| tool.clone()).collect()
}

/// Runs a tool. An unknown tool is a protocol error; anything the call
/// itself rejects is a tool result with `isError` and the stable error JSON.
pub(crate) async fn call(
    mcp: &KronikMcp,
    context: &RequestContext<RoleServer>,
    name: &str,
    args: Map<String, Value>,
) -> Result<CallToolResult, ErrorData> {
    let Some((spec, tool)) = TOOLS.iter().find(|(spec, _)| spec.name == name) else {
        return Err(ErrorData::invalid_params(format!("no tool {name:?}"), None));
    };
    let properties = tool.input_schema.get("properties");
    if let Some(key) = args
        .keys()
        .find(|key| properties.and_then(|p| p.get(*key)).is_none())
    {
        return Ok(CallToolResult::structured_error(bad_request(
            format!("unknown argument `{key}` for `{name}`"),
            "Use the argument names in the tool's input schema from tools/list.",
        )));
    }
    let args = Args(args);
    let request = match spec.name {
        "list_actors" => args
            .query(&["kind", "after", "limit"])
            .map(|q| Request::get("/v1/actors".into(), q)),
        "inspect_actor" => args
            .actor()
            .map(|(kind, key)| Request::get(format!("/v1/actors/{kind}/{key}"), String::new())),
        "query_history" => args.actor().and_then(|(kind, key)| {
            let q = args.query(&["before", "connection", "limit"])?;
            Ok(Request::get(format!("/v1/actors/{kind}/{key}/history"), q))
        }),
        "trace_turn" => args
            .segment("turn_id")
            .map(|id| Request::get(format!("/v1/turns/{id}/trace"), String::new())),
        "list_dead_letters" => args
            .query(&["after", "limit"])
            .map(|q| Request::get("/v1/dead-letters".into(), q)),
        "blob_gc_plan" => args
            .query(&["verify"])
            .map(|q| Request::get("/v1/blobs/gc".to_owned(), q)),
        "inspect_blob" => args.segment("hash").and_then(|hash| {
            let q = args.query(&["verify"])?;
            Ok(Request::get(format!("/v1/blobs/{hash}"), q))
        }),
        "list_connections" => match args.0.get("id") {
            Some(_) => args
                .segment("id")
                .map(|id| Request::get(format!("/v1/connections/{id}"), String::new())),
            None => args
                .query(&["actor", "kind", "state", "after", "limit"])
                .map(|q| Request::get("/v1/connections".into(), q)),
        },
        "create_fork" => Ok(args.post("/v1/forks".into(), &["at", "name", "no_pii"])),
        "send_to_fork" => args.segment("fork").and_then(|fork| {
            let (kind, key) = args.actor()?;
            Ok(args.post(
                format!("/v1/forks/{fork}/actors/{kind}/{key}/messages"),
                &["name", "text", "base64", "content_type", "subject"],
            ))
        }),
        "propose_change" => args.propose(),
        "get_diff" => args.diff(),
        "request_approval" => args
            .segment("proposal")
            .map(|id| args.post(format!("/v1/proposals/{id}/request-approval"), &[])),
        "promote" => args
            .segment("proposal")
            .map(|id| args.post(format!("/v1/proposals/{id}/promote"), &[])),
        "rollback" => args.rollback(),
        "explain" => {
            return Ok(match mcp.refused(context, spec.scope)? {
                Some(error) => CallToolResult::structured_error(error),
                None => explain(&args),
            });
        }
        _ => {
            return Err(ErrorData::internal_error(
                format!("tool {name:?} has no handler"),
                None,
            ));
        }
    };
    let request = match request {
        Ok(request) => request,
        Err(error) => return Ok(CallToolResult::structured_error(error)),
    };
    let response = mcp
        .api(
            context,
            request.method,
            &request.path,
            request.query,
            request.body,
        )
        .await?;
    let value = serde_json::from_slice(&response.body)
        .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&response.body).into_owned()));
    if response.status >= 400 {
        return Ok(CallToolResult::structured_error(value));
    }
    Ok(CallToolResult::structured(match spec.name {
        "propose_change" => with_next_commands(value),
        _ => value,
    }))
}

/// An API request a tool makes.
struct Request {
    method: &'static str,
    path: String,
    query: String,
    body: Vec<u8>,
}

impl Request {
    fn get(path: String, query: String) -> Request {
        Request {
            method: "GET",
            path,
            query,
            body: Vec::new(),
        }
    }
}

/// A tool's arguments.
struct Args(Map<String, Value>);

impl Args {
    /// A query string of the given arguments that are present.
    fn query(&self, keys: &[&str]) -> Result<String, Value> {
        let mut pairs = Vec::new();
        for key in keys {
            match self.0.get(*key) {
                None | Some(Value::Null) => {}
                Some(Value::String(s)) => pairs.push(format!("{key}={}", percent_encode(s))),
                Some(Value::Number(n)) => pairs.push(format!("{key}={n}")),
                Some(Value::Bool(b)) => pairs.push(format!("{key}={b}")),
                Some(_) => {
                    return Err(bad_request(
                        format!("`{key}` must be a string, a number or a boolean"),
                        "See the tool's input schema.",
                    ));
                }
            }
        }
        Ok(pairs.join("&"))
    }

    /// A required string argument, encoded as a path segment.
    fn segment(&self, key: &str) -> Result<String, Value> {
        match self.0.get(key) {
            Some(Value::String(s)) if !s.is_empty() => Ok(percent_encode(s)),
            _ => Err(bad_request(
                format!("`{key}` is required and must be a non-empty string"),
                "See the tool's input schema.",
            )),
        }
    }

    /// The `actor` argument, `kind/key`, as two path segments.
    fn actor(&self) -> Result<(String, String), Value> {
        let actor = self
            .0
            .get("actor")
            .and_then(Value::as_str)
            .unwrap_or_default();
        match actor.split_once('/') {
            Some((kind, key)) if !kind.is_empty() && !key.is_empty() => {
                Ok((percent_encode(kind), percent_encode(key)))
            }
            _ => Err(bad_request(
                format!("`actor` must be `kind/key`, got {actor:?}"),
                "List the actors with the list_actors tool.",
            )),
        }
    }

    /// The given arguments plus `reason` and `dry_run`; an absent reason is
    /// sent empty, so that the API answers with its `REASON_REQUIRED` rather
    /// than a generic malformed-body error.
    fn mutation_body(&self, keys: &[&str]) -> Map<String, Value> {
        let mut body: Map<String, Value> = keys
            .iter()
            .chain(&["reason", "dry_run"])
            .filter_map(|key| Some((key.to_string(), self.0.get(*key)?.clone())))
            .collect();
        body.entry("reason").or_insert_with(|| json!(""));
        body
    }

    fn post(&self, path: String, keys: &[&str]) -> Request {
        Request {
            method: "POST",
            path,
            query: String::new(),
            body: Value::Object(self.mutation_body(keys))
                .to_string()
                .into_bytes(),
        }
    }

    fn propose(&self) -> Result<Request, Value> {
        let mut body = self.mutation_body(&[
            "window_ms",
            "at",
            "mode",
            "sample",
            "ignore_headers",
            "ignore_json_paths",
        ]);
        let wasm = match self.0.get("wasm_base64") {
            Some(Value::String(one)) => json!([one]),
            Some(Value::Array(list)) => Value::Array(list.clone()),
            _ => {
                return Err(bad_request(
                    "`wasm_base64` is required: the component as base64, or a list of them",
                    "Build the component with `kronik build` and pass dist/<name>.wasm as base64.",
                ));
            }
        };
        body.insert("wasm_base64".into(), wasm);
        Ok(Request {
            method: "POST",
            path: "/v1/proposals".into(),
            query: String::new(),
            body: Value::Object(body).to_string().into_bytes(),
        })
    }

    /// `rollback`: a switch back, or with `by_replay` a rebase proposal.
    /// Only a JSON `true` chooses the proposal, and any other non-boolean is
    /// refused rather than read as false: false switches production back,
    /// with only the `promote` scope, for a caller who asked for a proposal
    /// (#1357). The rebase body's arguments are checked the same way, and
    /// without `by_replay` true they are refused, not dropped from a switch
    /// back (#1718), as the CLI's `--mode` and `--threads` need `--by-replay`.
    fn rollback(&self) -> Result<Request, Value> {
        let Some(epoch) = self.0.get("deployment").and_then(Value::as_u64) else {
            return Err(bad_request(
                "`deployment` must be a deployment epoch (an integer)",
                "List the deployments with `kronik deployments list` or the kronik://config resource.",
            ));
        };
        for (key, is, what) in [
            (
                "by_replay",
                Value::is_boolean as fn(&Value) -> bool,
                "a boolean",
            ),
            ("mode", Value::is_string, "a string"),
            ("threads", Value::is_u64, "a non-negative integer"),
        ] {
            if self.0.get(key).is_some_and(|value| !is(value)) {
                return Err(bad_request(
                    format!("`{key}` must be {what}"),
                    "See the tool's input schema.",
                ));
            }
        }
        const REBASE: [&str; 2] = ["mode", "threads"];
        let by_replay = self.0.get("by_replay") == Some(&Value::Bool(true));
        if !by_replay && let Some(key) = REBASE.into_iter().find(|key| self.0.contains_key(*key)) {
            return Err(bad_request(
                format!(
                    "`{key}` is an argument of the rollback via replay: it needs `by_replay` true"
                ),
                "Set `by_replay` to true for a rollback via replay, or leave out `mode` and `threads` to switch back.",
            ));
        }
        Ok(if by_replay {
            self.post(format!("/v1/deployments/{epoch}/rebase"), &REBASE)
        } else {
            self.post(format!("/v1/deployments/{epoch}/rollback"), &[])
        })
    }

    fn diff(&self) -> Result<Request, Value> {
        let (kind, key) = match (self.0.get("proposal"), self.0.get("fork")) {
            (Some(_), None) => ("proposals", "proposal"),
            (None, Some(_)) => ("forks", "fork"),
            _ => {
                return Err(bad_request(
                    "give exactly one of `proposal` and `fork`",
                    "See the tool's input schema.",
                ));
            }
        };
        let id = self.segment(key)?;
        Ok(Request::get(
            format!("/v1/{kind}/{id}/diff"),
            "format=json".into(),
        ))
    }
}

/// A proposal with `next`: the exact commands that follow its policy outcome.
fn with_next_commands(mut value: Value) -> Value {
    let proposal = &value["proposal"];
    let id = proposal["id"].as_str();
    let outcome = proposal["policy"]["outcome"].as_str();
    let next = match (id, outcome) {
        _ if value["dry_run"] == true => {
            vec!["call propose_change again with the same arguments, without dry_run".to_owned()]
        }
        (Some(id), Some(outcome)) => {
            let mut next = vec![format!("kronik diff show {id} --md")];
            match (outcome, proposal["diff_hash"].as_str()) {
                ("allow", _) => next.push(format!("kronik promote {id} --reason '...'")),
                ("require_approval", Some(hash)) if !hash.is_empty() => {
                    let summary = &proposal["summary"];
                    let masked = ["pii_masked", "pii_unverified"]
                        .iter()
                        .map(|k| summary[*k].as_u64().unwrap_or(0))
                        .sum::<u64>();
                    let mut approve =
                        format!("kronik approve {id} --diff-hash {hash} --reason '...'");
                    if masked > 0 {
                        approve.push_str(&format!("  # {masked} pii-masked turns were not verified: re-run the proposal with a pii:read token first"));
                    }
                    next.push(approve);
                    next.push(format!("kronik promote {id} --reason '...'"));
                }
                _ => {}
            }
            next
        }
        _ => Vec::new(),
    };
    if let Value::Object(map) = &mut value {
        map.insert("next".into(), json!(next));
    }
    value
}

/// The `explain` tool: `kronik explain`, in-process.
fn explain(args: &Args) -> CallToolResult {
    let Some(topic) = args.0.get("topic").and_then(Value::as_str) else {
        let topics: Vec<_> = kronik_core::explain::list().collect();
        return CallToolResult::structured(json!({ "topics": topics }));
    };
    match kronik_core::explain::lookup(topic) {
        Some(found) => CallToolResult::structured(json!(found)),
        None => CallToolResult::structured_error(bad_request(
            format!("no topic {topic:?}"),
            "Call explain without a topic to list them, or run `kronik explain --list`.",
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(value: Value) -> Args {
        Args(value.as_object().unwrap().clone())
    }

    #[test]
    fn guide_and_tools_describe_every_turn_outcome() {
        let schema: Value = serde_json::from_str(kronik_api::openapi::TURN_SCHEMA).unwrap();
        let kinds = schema["$defs"]["TurnOutcome"]["properties"]["kind"]["enum"]
            .as_array()
            .unwrap();
        let guide = kronik_core::explain::lookup("agent").unwrap().text;
        for kind in kinds {
            let row = format!("| `{}` |", kind.as_str().unwrap());
            assert!(guide.contains(&row), "guide misses {kind}");
        }
        let tools = list();
        for (name, path) in [
            ("query_history", "/turns/items/properties/outcome"),
            ("trace_turn", "/turn/properties/outcome"),
            ("send_to_fork", "/outcome"),
        ] {
            let tool = tools.iter().find(|t| t.name == name).unwrap();
            let outcome = tool.output_schema.as_ref().unwrap()["properties"]
                .pointer(path)
                .unwrap();
            let description = outcome["description"].as_str().unwrap();
            for kind in kinds {
                let label = format!("`{}`", kind.as_str().unwrap());
                assert!(description.contains(&label), "{name} misses {label}");
            }
        }
    }

    #[test]
    fn approval_command_names_the_cluster_diff_that_was_reviewed() {
        let diff: Value = serde_json::from_str(include_str!(
            "../../../docs/design/fixtures/diff-cluster.json"
        ))
        .unwrap();
        let hash = format!("b3:{}", "ab".repeat(32));
        let result = with_next_commands(json!({
            "dry_run": false,
            "proposal": {
                "id": "p-0123456789ab", "policy": {"outcome": "require_approval"},
                "summary": diff["summary"], "cluster": diff["base"]["cluster"], "diff_hash": hash
            }
        }));
        assert_eq!(
            result["next"][1],
            format!("kronik approve p-0123456789ab --diff-hash {hash} --reason '...'")
        );
        assert_eq!(
            result["proposal"]["cluster"]["windows"][1]["verified_through_lsn"],
            1
        );
    }

    #[test]
    fn mutation_body_omits_path_arguments() {
        let body = args(json!({
            "proposal": "p-0123456789ab",
            "dry_run": true,
            "reason": "a test"
        }))
        .mutation_body(&[]);
        assert_eq!(
            Value::Object(body),
            json!({"reason": "a test", "dry_run": true})
        );
    }

    #[test]
    fn mutation_body_sends_an_absent_reason_empty() {
        let body = args(json!({"name": "increment"})).mutation_body(&["name"]);
        assert_eq!(
            Value::Object(body),
            json!({"name": "increment", "reason": ""})
        );
    }

    #[test]
    fn propose_builds_and_serializes_its_body_once() {
        let request = args(json!({
            "wasm_base64": "wa",
            "window_ms": 60_000,
            "reason": "a test"
        }))
        .propose()
        .unwrap();
        assert_eq!(request.method, "POST");
        assert_eq!(request.path, "/v1/proposals");
        assert_eq!(request.query, "");
        assert_eq!(
            serde_json::from_slice::<Value>(&request.body).unwrap(),
            json!({
                "wasm_base64": ["wa"],
                "window_ms": 60_000,
                "reason": "a test"
            })
        );
    }

    #[test]
    fn rollback_switches_back_only_without_by_replay_or_with_false() {
        let path = |value: Value| args(value).rollback().map(|request| request.path);
        let back = Ok("/v1/deployments/3/rollback".to_owned());
        assert_eq!(path(json!({"deployment": 3})), back);
        assert_eq!(path(json!({"deployment": 3, "by_replay": false})), back);
        let rebase = args(json!({
            "deployment": 3, "by_replay": true, "mode": "both", "threads": 2, "reason": "r"
        }))
        .rollback()
        .unwrap();
        assert_eq!(rebase.path, "/v1/deployments/3/rebase");
        assert_eq!(
            serde_json::from_slice::<Value>(&rebase.body).unwrap(),
            json!({"mode": "both", "threads": 2, "reason": "r"})
        );
        for (key, wrong) in [
            ("by_replay", json!("true")),
            ("by_replay", json!(1)),
            ("by_replay", json!(null)),
            ("mode", json!(1)),
            ("threads", json!("2")),
            ("threads", json!(-1)),
        ] {
            let mut value = json!({"deployment": 3, "by_replay": true});
            value[key] = wrong;
            let error = path(value.clone()).unwrap_err();
            assert_eq!(error["error"]["code"], "BAD_REQUEST", "{value}");
            let message = error["error"]["message"].as_str().unwrap();
            assert!(message.contains(&format!("`{key}`")), "{value}: {message}");
        }
    }

    /// #1718: `mode` and `threads` are the rebase's. Without `by_replay`
    /// true they are a tool error before any route, not dropped from a
    /// switch back of production.
    #[test]
    fn rollback_refuses_rebase_arguments_without_by_replay() {
        for (key, value) in [
            (
                "mode",
                json!({"deployment": 3, "mode": "both", "reason": "r"}),
            ),
            (
                "mode",
                json!({"deployment": 3, "by_replay": false, "mode": "continuous", "dry_run": true}),
            ),
            (
                "threads",
                json!({"deployment": 3, "by_replay": false, "threads": 4, "reason": "r"}),
            ),
            ("threads", json!({"deployment": 3, "threads": 1})),
        ] {
            let error = args(value.clone())
                .rollback()
                .map(|request| request.path)
                .unwrap_err();
            assert_eq!(error["error"]["code"], "BAD_REQUEST", "{value}");
            let message = error["error"]["message"].as_str().unwrap();
            assert!(message.contains(&format!("`{key}`")), "{value}: {message}");
        }
    }

    #[test]
    fn guide_and_tools_explain_rollback_limits_before_promotion() {
        let guide = kronik_core::explain::lookup("agent").unwrap().text;
        let guide = guide.split_whitespace().collect::<Vec<_>>().join(" ");
        let (review, recovery) = guide.split_once("kronik promote ").unwrap();
        let tools = list();
        let description = |name: &str| {
            let tool = tools.iter().find(|t| t.name == name).unwrap();
            tool.description.as_deref().unwrap()
        };
        for text in [review, description("propose_change")] {
            assert!(text.contains("new kind"));
            assert!(text.contains("refuses rollback of the whole deployment"));
            assert!(text.contains("`rollback_failed`"));
        }
        for text in [recovery, description("rollback")] {
            assert!(text.contains("`BAD_REQUEST` even with `by_replay: true`"));
            assert!(text.contains("newest deployment"));
            assert!(text.contains("previous components"));
            assert!(text.contains("added kind keeps running"));
        }
    }

    /// #1625: `by_replay` is the rebase route, which needs `propose` and
    /// `pii:read`, not `promote`: the tool text names the scopes of both
    /// branches and does not say that `promote` covers the tool.
    #[test]
    fn rollback_names_the_scopes_of_both_branches() {
        let tools = list();
        let tool = tools.iter().find(|t| t.name == "rollback").unwrap();
        let text = tool.description.as_deref().unwrap();
        assert!(!text.contains("Requires the `promote` scope."), "{text}");
        assert!(
            text.contains("A switch back requires the `promote` scope."),
            "{text}"
        );
        assert!(
            text.contains("`by_replay` requires the `propose` and `pii:read` scopes"),
            "{text}"
        );
        assert_eq!(tool.meta.as_ref().unwrap().0["kronik/scope"], "promote");
        for tool in tools.iter().filter(|t| t.name != "rollback") {
            let scope = tool.meta.as_ref().unwrap().0["kronik/scope"]
                .as_str()
                .unwrap();
            let text = tool.description.as_deref().unwrap();
            assert!(
                text.ends_with(&format!(" Requires the `{scope}` scope.")),
                "{}: {text}",
                tool.name
            );
        }
    }

    /// #1719: a dry run saved no proposal, so its id names nothing to show,
    /// approve or promote: whatever its outcome, `next` is the same call
    /// without `dry_run`. A saved proposal's commands are unchanged.
    #[test]
    fn a_dry_run_proposal_is_proposed_again_not_promoted() {
        let id = "p-7h3k2a9c1d0e";
        let hash = format!("b3:{}", "ab".repeat(32));
        let next = |dry_run: bool, outcome: &str| {
            with_next_commands(json!({
                "dry_run": dry_run,
                "proposal": {"id": id, "policy": {"outcome": outcome}, "summary": {}, "diff_hash": hash}
            }))["next"]
                .clone()
        };
        for outcome in ["allow", "require_approval", "deny"] {
            let steps = next(true, outcome);
            let [step] = steps.as_array().unwrap().as_slice() else {
                panic!("{outcome}: {steps}");
            };
            let step = step.as_str().unwrap();
            assert!(
                step.contains("propose_change") && step.contains("without dry_run"),
                "{outcome}: {step}"
            );
            assert!(!step.contains(id), "{outcome}: {step}");
        }
        let show = format!("kronik diff show {id} --md");
        let approve = format!("kronik approve {id} --diff-hash {hash} --reason '...'");
        let promote = format!("kronik promote {id} --reason '...'");
        assert_eq!(next(false, "allow"), json!([show, promote]));
        assert_eq!(
            next(false, "require_approval"),
            json!([show, approve, promote])
        );
        assert_eq!(next(false, "deny"), json!([show]));
    }

    #[test]
    fn no_approval_command_without_a_reviewable_diff_hash() {
        for hash in [Value::Null, json!("")] {
            let result = with_next_commands(json!({
                "proposal": {"id": "p-1", "policy": {"outcome": "require_approval"}, "diff_hash": hash}
            }));
            assert_eq!(result["next"], json!(["kronik diff show p-1 --md"]));
        }
    }
}
