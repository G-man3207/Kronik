//! The client commands of the `kronik` binary. They talk to the daemon's
//! JSON API over its Unix socket (docs/design/m1-core.md §4 and
//! docs/design/m2-effects.md §8); `explain` works without a daemon. Human
//! output is short and ends with the exact next commands. With
//! `$KRONIK_TOKEN` set, every request carries that token and acts as it,
//! with its scopes.

pub(crate) mod audit;
mod blobs;
mod events;
mod export;
mod fleet;
mod foreign;
mod fork;
pub(crate) mod http;
mod keys;
mod preview;
mod privacy;
mod prompt_signals;
mod render;
#[cfg(test)]
mod schemas;
mod simulators;
mod snapshot;
mod token;
pub(crate) mod units;
pub(crate) mod userns;

use std::fmt::Write as _;
use std::io::{self, BufRead as _, IsTerminal as _, Read as _, Write as _};
use std::os::fd::{AsFd as _, BorrowedFd};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use clap::{ArgGroup, Args, Subcommand};
use kronik_api::types::{
    ActorsResponse, Connection, ConnectionCloseRequest, ConnectionCloseResponse,
    ConnectionsResponse, DeadLettersResponse, DeployRequest, DeployResponse, DeploymentsResponse,
    ForkTurnResponse, GrantRequest, GrantResponse, GrantsResponse, HistoryResponse,
    InspectResponse, LimitsListResponse, LimitsRequest, LimitsResponse, OrphansResponse, Payload,
    ResendRequest, RevokeRequest, RevokeResponse, SecretBackendsResponse, SecretDeleteRequest,
    SecretDeleteResponse, SecretHistoryResponse, SecretLinkRequest, SecretLinkResponse,
    SecretRefreshRequest, SecretResponse, SecretRestoreRequest, SecretRestoreResponse,
    SecretSetRequest, SecretsResponse, SendRequest, TimersResponse, TraceResponse, TurnResponse,
};
use kronik_core::error::{ApiError, ErrorCode};
use kronik_core::explain;
use kronik_core::http::percent_encode;
use kronik_core::ids::ActorRef;
use rustix::termios::{LocalModes, OptionalActions, Termios, tcgetattr, tcsetattr};
use serde::Serialize;
use serde::de::DeserializeOwned;

use render::TurnContext;

/// Options of every client command.
#[derive(Debug, Args)]
pub struct Global {
    /// The daemon's API socket. Overrides $KRONIK_URL. Local default:
    /// $KRONIK_API_SOCKET, else server.api_socket in $KRONIK_CONFIG
    /// or /etc/kronik/kronik.toml, else /run/kronik/api.sock.
    /// Not for `serve`, which takes --api-socket.
    #[arg(long, global = true, value_name = "PATH", conflicts_with = "url")]
    pub socket: Option<PathBuf>,
    /// A remote API, `https://host:port` [default: $KRONIK_URL]; plain
    /// `http://` only to this machine. Needs a token.
    #[arg(long, global = true, value_name = "URL")]
    pub url: Option<String>,
    /// The bearer token [default: $KRONIK_TOKEN, which is preferred: a flag
    /// shows in the shell history and the process list].
    #[arg(long, global = true, value_name = "TOKEN")]
    pub token: Option<String>,
    /// Print JSON on stdout (newline-delimited for `events tail`). Exit 1
    /// can return a command result, not just an error; see
    /// docs/reference/json.md for the schemas. Not for daemon `serve`
    /// (accepted by `serve --init`), nor for `cluster init`, `token`,
    /// `join` and `leave`, which refuse it.
    #[arg(long, global = true)]
    pub json: bool,
}

impl Global {
    /// Whether any client option was given, which `serve` does not take.
    pub fn given(&self) -> bool {
        self.socket.is_some() || self.url.is_some() || self.token.is_some() || self.json
    }

    /// Refuses `--url` and `--token` for a command that does not talk to
    /// the daemon's API, rather than ignoring them: 2, like a usage error.
    pub fn refuse_remote(&self, command: &str) -> Option<ExitCode> {
        let flag = match (&self.url, &self.token) {
            (Some(_), _) => "--url",
            (None, Some(_)) => "--token",
            (None, None) => return None,
        };
        eprintln!(
            "error: kronik {command} does not talk to the daemon's API, so it takes no {flag}; \
             --url and --token are for the client commands (see kronik --help)"
        );
        Some(ExitCode::from(2))
    }
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Enroll, inspect or revoke this installation's fleet membership.
    #[command(subcommand)]
    #[command(arg(clap::Arg::new("token").long("api-token").global(true).value_name("TOKEN").help("The ordinary API bearer (prefer $KRONIK_TOKEN)")))]
    Fleet(fleet::FleetCommand),
    /// Read operational events, follow SSE or replay configured webhooks.
    #[command(subcommand)]
    Events(events::EventsCommand),
    /// Deploy a component as a new actor type (a kind without history).
    Deploy(DeployArgs),
    /// List the deployments: the code switches, with their epochs.
    #[command(subcommand)]
    Deployments(DeploymentsCommand),
    /// Send an operator message to an actor and wait for its turn.
    Send(SendArgs),
    /// List actors, show one actor's state, or list its timers.
    #[command(subcommand)]
    Actors(ActorsCommand),
    /// Show an actor's turns, newest first, or the orphaned changes.
    History(HistoryArgs),
    /// Show a turn's causal tree: from its root input down to everything it
    /// caused.
    Trace {
        /// The turn id, e.g. main:12.
        turn_id: String,
    },
    /// List failed inputs, or resend one as a new root input.
    #[command(subcommand)]
    DeadLetters(DeadLettersCommand),
    /// List, inspect or close long-lived WebSocket and SSE connections.
    #[command(subcommand)]
    Connections(ConnectionsCommand),
    /// Grant an actor type a capability: permission for an effect against a
    /// target.
    Grant(GrantArgs),
    /// Revoke a capability from an actor type.
    Revoke(RevokeArgs),
    /// List the capabilities granted to actor types.
    #[command(subcommand)]
    Grants(GrantsCommand),
    /// Set or show the limits of actor types.
    #[command(subcommand)]
    Limits(LimitsCommand),
    /// Store, list or delete secrets. Values are read from stdin and never
    /// shown.
    #[command(subcommand)]
    Secret(SecretCommand),
    /// Show the key source, migrate a seed to a KMS, or rewrap it.
    #[command(subcommand)]
    Keys(keys::KeysCommand),
    /// Create, list, deploy to or delete forks: branches of the history.
    #[command(subcommand)]
    Fork(fork::ForkCommand),
    /// Replay root inputs through a fork's code and write its behavior diff.
    Replay(fork::ReplayArgs),
    /// Show the behavior diff of a fork or a proposal.
    #[command(subcommand)]
    Diff(fork::DiffCommand),
    /// Propose new code: fork, replay recent traffic through it, write the
    /// behavior diff and evaluate the policy.
    Propose(fork::ProposeArgs),
    /// List proposals, or show one.
    #[command(subcommand)]
    Proposals(fork::ProposalsCommand),
    /// Follow a proposal whose replay runs in the daemon: its status, or
    /// wait until it is done (M10).
    #[command(subcommand)]
    Proposal(fork::ProposalCommand),
    /// Approve a proposal's diff when the policy requires an approval.
    Approve(fork::ApproveArgs),
    /// Switch to a proposal's code, after replaying the traffic since it.
    Promote(fork::ProposalArgs),
    /// Switch back to the code in force before a deployment.
    Rollback(fork::RollbackArgs),
    /// Watch a deployment's error rate and latency against the window
    /// before it; the policy's guards alert or roll back (M11).
    /// Not available with more than one shard.
    Watch(fork::WatchArgs),
    /// List the watches, or show one.
    #[command(subcommand)]
    Watches(fork::WatchesCommand),
    /// Show, set or test the policy rules.
    #[command(subcommand)]
    Policy(fork::PolicyCommand),
    /// Preview a proposal: a fork of HEAD with its code that takes new
    /// requests at its own URL, without live effects, until it expires.
    #[command(subcommand)]
    Preview(preview::PreviewCommand),
    /// Create, list or revoke API tokens: bearer credentials with scopes.
    #[command(subcommand)]
    Token(token::TokenCommand),
    /// Foreign actors: Linux programs from OCI images in gVisor, reached
    /// with foreign://<name>/... (add, list, logs, remove).
    #[command(subcommand)]
    Foreign(foreign::ForeignCommand),
    /// Set up or inspect the stable daemon's pinned user namespace.
    #[command(subcommand)]
    Userns(userns::UsernsCommand),
    /// Set a target's effect simulators: stub rules, a contract, neighbor,
    /// model (how forks answer effects without a recording).
    #[command(subcommand)]
    Stubs(simulators::StubsCommand),
    /// List the effect simulators and each target's configuration.
    #[command(subcommand)]
    Simulators(simulators::SimulatorsCommand),
    /// Privacy mode: turn sealing of personal data on or off, or show it.
    #[command(subcommand)]
    Privacy(privacy::PrivacyCommand),
    /// List snapshots of main, or take one now.
    #[command(subcommand)]
    Snapshot(snapshot::SnapshotCommand),
    /// The blob store: its status, one blob and its bytes, and the
    /// collector.
    #[command(subcommand)]
    Blobs(blobs::BlobsCommand),
    /// The applied LSN, the state hash and a hash of the log, to compare
    /// after a restore.
    Integrity(snapshot::IntegrityArgs),
    /// The export streams: spans over OTLP and the audit log (M28).
    #[command(subcommand)]
    Export(export::ExportCommand),
    /// The audit log: its lines, or a sink compared with the log (M28).
    #[command(subcommand)]
    Audit(audit::AuditCommand),
    /// Explain a concept or an error code. Needs no daemon.
    Explain(ExplainArgs),
}

/// `--reason` and `--dry-run`, which every mutation takes (I12).
#[derive(Debug, Args)]
pub struct Mutation {
    /// Why: recorded in the history with the change. Required.
    #[arg(long)]
    pub(crate) reason: Option<String>,
    /// Check the request and show what would happen; write nothing.
    #[arg(long)]
    pub(crate) dry_run: bool,
}

#[derive(Debug, Args)]
pub struct DeployArgs {
    /// The component, a .wasm file.
    wasm: PathBuf,
    #[command(flatten)]
    mutation: Mutation,
}

#[derive(Debug, Args)]
pub struct SendArgs {
    /// The actor, as kind/key.
    actor: String,
    /// The message name.
    name: String,
    /// The message body as text.
    #[arg(long, conflicts_with = "file")]
    text: Option<String>,
    /// Read the message body from a file.
    #[arg(long, value_name = "PATH")]
    file: Option<PathBuf>,
    /// The body's content type [default: text/plain with --text, otherwise
    /// application/octet-stream].
    #[arg(long)]
    content_type: Option<String>,
    /// Send the message to the actor in this fork instead of main: it runs
    /// under the fork's code. Only allowlisted replay-safe GETs without
    /// secret headers can reach the guest's HTTP service. The model simulator
    /// can separately POST request data and examples to its provider.
    /// No dry run. Not available on a multi-shard replay fork.
    #[arg(long, conflicts_with = "dry_run")]
    fork: Option<String>,
    #[command(flatten)]
    mutation: Mutation,
}

#[derive(Debug, Subcommand)]
pub enum ActorsCommand {
    /// List actors, ordered by kind and key.
    List(ListActorsArgs),
    /// Show an actor's state and SQL tables.
    Inspect {
        /// The actor, as kind/key.
        actor: String,
    },
    /// List an actor's pending timers, by due time.
    Timers {
        /// The actor, as kind/key.
        actor: String,
    },
}

#[derive(Debug, Args)]
pub struct ListActorsArgs {
    /// Only actors of this kind.
    #[arg(long)]
    kind: Option<String>,
    /// Start after this actor (kind/key), for the next page.
    #[arg(long, value_name = "KIND/KEY")]
    after: Option<String>,
    /// At most this many actors (1-1000) [default: 100].
    #[arg(long, value_parser = clap::value_parser!(u32).range(1..=1000))]
    limit: Option<u32>,
}

#[derive(Debug, Args)]
pub struct HistoryArgs {
    /// The actor, as kind/key.
    #[arg(required_unless_present_any = ["orphans", "operations"])]
    actor: Option<String>,
    /// At most this many turns or audit lines (1-1000) [default: 100].
    #[arg(long, value_parser = clap::value_parser!(u32).range(1..=1000))]
    limit: Option<u32>,
    /// Only turns before this LSN, for the next page.
    #[arg(long, value_name = "LSN")]
    before: Option<u64>,
    /// Only this connection's inputs and the turns that sent to it or
    /// closed it.
    #[arg(long, value_name = "ID", conflicts_with_all = ["orphans", "operations"])]
    connection: Option<String>,
    /// List the orphaned changes instead: changes that a called actor
    /// committed in a `call` whose caller then failed, until a compensation
    /// succeeds.
    #[arg(long, conflicts_with_all = ["actor", "limit", "before"])]
    orphans: bool,
    /// Show operator audit history through the existing audit consumer.
    #[arg(long, conflicts_with_all = ["actor", "orphans", "all", "before"])]
    operations: bool,
    /// With --orphans: also the resolved ones.
    #[arg(long, requires = "orphans")]
    all: bool,
}

/// Which connections `kronik connections list` shows.
#[derive(Debug, Clone, Copy, clap::ValueEnum)]
pub enum ConnectionStateArg {
    /// Open or closing.
    Open,
    /// Closed, until retention passes their close.
    Closed,
    All,
}

#[derive(Debug, Subcommand)]
pub enum ConnectionsCommand {
    /// List connections in id order: the open ones by default.
    List {
        /// Only the connections this actor (kind/key) accepted.
        #[arg(long, value_name = "KIND/KEY", conflicts_with = "kind")]
        actor: Option<String>,
        /// Only the connections of actors of this kind.
        #[arg(long)]
        kind: Option<String>,
        /// Open (also closing), closed or all [default: open].
        #[arg(long, value_enum)]
        state: Option<ConnectionStateArg>,
        /// Start after this connection id, for the next page.
        #[arg(long, value_name = "ID")]
        after: Option<String>,
        /// At most this many connections (1-1000) [default: 100].
        #[arg(long, value_parser = clap::value_parser!(u32).range(1..=1000))]
        limit: Option<u32>,
    },
    /// Show a connection: its owner, open turn, close and frame counts.
    Inspect {
        /// The connection id, c- and 32 hex characters.
        id: String,
    },
    /// Close an open connection as the operator.
    Close {
        /// The connection id.
        id: String,
        /// The close code: 1000, 1001, 1003, 1007, 1008, 1009, 1011, or
        /// 3000-4999 [default: 1008].
        #[arg(long)]
        code: Option<u16>,
        /// The close frame's reason, which the client gets (at most 123
        /// bytes).
        #[arg(long)]
        message: Option<String>,
        #[command(flatten)]
        mutation: Mutation,
    },
}

#[derive(Debug, Subcommand)]
pub enum DeadLettersCommand {
    /// List dead letters, oldest first.
    List {
        /// Start after this dead letter id, for the next page.
        #[arg(long, value_name = "ID")]
        after: Option<String>,
        /// At most this many dead letters (1-1000) [default: 100].
        #[arg(long, value_parser = clap::value_parser!(u32).range(1..=1000))]
        limit: Option<u32>,
    },
    /// Resend a dead letter's input as a new root input and wait for its
    /// turn.
    Resend {
        /// The dead letter id: the turn id of the failed turn, e.g. main:12.
        id: String,
        #[command(flatten)]
        mutation: Mutation,
    },
}

#[derive(Debug, Args)]
#[command(group(ArgGroup::new("what").required(true).args(["topic", "list"])))]
pub struct ExplainArgs {
    /// A concept or an error code, e.g. fork or ACTOR_NOT_FOUND. Case does
    /// not matter.
    topic: Option<String>,
    /// List every topic.
    #[arg(long)]
    list: bool,
}

/// What a fork does with an unmatched crypto call of a granted secret.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
enum InForks {
    /// Sign on the host. The key does not enter the guest.
    Compute,
    /// Return a matching recording, or deny the call. Do not compute.
    Recorded,
}

/// How a target tolerates retries: the delivery class of an `http:` grant.
#[derive(Debug, Clone, Copy, clap::ValueEnum)]
pub enum Delivery {
    /// The request can be repeated without consequences.
    ReplaySafe,
    /// The target respects `Idempotency-Key`.
    IdempotencyKeyed,
    /// Neither: after a crash the request is not repeated.
    Unsafe,
}

#[derive(Debug, Args)]
pub struct GrantArgs {
    /// The actor type, e.g. billing.
    kind: String,
    /// The capability: http:<host>, http:*.<domain>, foreign:<name>,
    /// secret:<name>, secret-reveal:<name> or connection:send-now.
    /// For foreign:// calls grant the exact foreign:<name>, not http:<name>.
    /// An IPv6 host may include brackets (`http:[::1]`). A port is not
    /// part of an http: capability.
    capability: String,
    /// How an http: or foreign: target tolerates retries [default:
    /// replay-safe for GET, HEAD and OPTIONS, unsafe otherwise].
    #[arg(long, value_enum)]
    delivery: Option<Delivery>,
    /// At most this many requests per second, minute or hour, for http:
    /// or foreign: capabilities, e.g. 2/s. N is at most 10000.
    #[arg(long, value_name = "N/s|N/m|N/h")]
    rate: Option<String>,
    /// Unmatched crypto.hmac-sha256 and crypto.sign-ed25519 in a fork:
    /// recorded denies the call, compute signs on the host. The default for
    /// a new grant is recorded. An older grant with no mode stays compute.
    #[arg(long, value_enum, default_value = "recorded")]
    in_forks: InForks,
    #[command(flatten)]
    mutation: Mutation,
}

#[derive(Debug, Args)]
pub struct RevokeArgs {
    /// The actor type, e.g. billing.
    kind: String,
    /// The granted capability, e.g. http:api.example.com.
    capability: String,
    #[command(flatten)]
    mutation: Mutation,
}

#[derive(Debug, Subcommand)]
pub enum GrantsCommand {
    /// List the grants in force, by actor type and capability.
    List {
        /// Only grants of this actor type.
        #[arg(long)]
        kind: Option<String>,
    },
}

#[derive(Debug, Subcommand)]
pub enum LimitsCommand {
    /// Change an actor type's limits; limits not named keep their value.
    Set(Box<LimitsSetArgs>),
    /// Show the limits in force for every deployed actor type.
    Show {
        /// Only this actor type (deployed or not).
        #[arg(long)]
        kind: Option<String>,
    },
}

#[derive(Debug, Args)]
#[command(group(
    ArgGroup::new("limit")
        .required(true)
        .multiple(true)
        .args([
            "fuel",
            "memory",
            "message_size",
            "state_value_size",
            "sql_size",
            "effect_timeout",
            "effect_response_size",
            "fingerprint_exclude_header",
            "fingerprint_exclude_query",
            "blob_threshold",
            "upload_size",
            "blob_size_per_actor",
            "effect_bytes_per_turn",
        ])
))]
pub struct LimitsSetArgs {
    /// The actor type, e.g. billing.
    kind: String,
    /// Fuel per turn, e.g. 100000000 or 100M.
    #[arg(long, value_name = "N", value_parser = units::parse_count)]
    fuel: Option<u64>,
    /// Memory per instance, and the host bytes one turn may buffer
    /// (guest logs, stdout/stderr, state writes, messages, timers), e.g.
    /// 128Mi.
    #[arg(long, value_name = "SIZE", value_parser = units::parse_size)]
    memory: Option<u64>,
    /// Largest message body, e.g. 2Mi.
    #[arg(long, value_name = "SIZE", value_parser = units::parse_size)]
    message_size: Option<u64>,
    /// Largest state value, e.g. 2Mi.
    #[arg(long, value_name = "SIZE", value_parser = units::parse_size)]
    state_value_size: Option<u64>,
    /// Largest SQL database per actor, e.g. 2Gi.
    #[arg(long, value_name = "SIZE", value_parser = units::parse_size)]
    sql_size: Option<u64>,
    /// How long an effect may take, e.g. 10s or 500ms.
    #[arg(long, value_name = "DURATION", value_parser = units::parse_duration_ms)]
    effect_timeout: Option<u64>,
    /// Largest effect response, e.g. 10Mi.
    #[arg(long, value_name = "SIZE", value_parser = units::parse_size)]
    effect_response_size: Option<u64>,
    /// Header names to leave out of this type's HTTP fingerprints besides
    /// the six defaults, e.g. x-api-key (comma-separated); replaces the
    /// type's list, and '' clears it.
    #[arg(long, value_name = "NAMES", value_delimiter = ',')]
    fingerprint_exclude_header: Option<Vec<String>>,
    /// Query-parameter names to leave out of them, as the URL writes them,
    /// e.g. ts,nonce; replaces the type's list, and '' clears it.
    #[arg(long, value_name = "NAMES", value_delimiter = ',')]
    fingerprint_exclude_query: Option<Vec<String>>,
    /// Bodies above this become blobs for code that reads blobs, except
    /// on foreign:// calls. At most the message size, e.g. 1Mi.
    #[arg(long, value_name = "SIZE", value_parser = units::parse_size)]
    blob_threshold: Option<u64>,
    /// Largest HTTP request body for code that reads blobs, e.g. 512Mi.
    #[arg(long, value_name = "SIZE", value_parser = units::parse_size)]
    upload_size: Option<u64>,
    /// Blob bytes one actor may keep alive (holds, timers, waiting messages,
    /// dead letters) and one turn may create, e.g. 2Gi.
    #[arg(long, value_name = "SIZE", value_parser = units::parse_size)]
    blob_size_per_actor: Option<u64>,
    /// Bytes one turn's effects may record in the log: their requests and
    /// responses, a body stored as a blob counting only its reference, e.g.
    /// 64Mi.
    #[arg(long, value_name = "SIZE", value_parser = units::parse_size)]
    effect_bytes_per_turn: Option<u64>,
    #[command(flatten)]
    mutation: Mutation,
}

#[derive(Debug, Subcommand)]
pub enum SecretCommand {
    /// Store a secret, or a new version of it, from stdin: one hidden line
    /// from a terminal, otherwise everything up to the end of input.
    Set {
        /// The secret's name: up to 64 of a-z, 0-9, `_`, `.` and `-`,
        /// starting with a letter or a digit.
        name: String,
        #[command(flatten)]
        mutation: Mutation,
    },
    /// List secrets: names, versions and version hashes, never values.
    List,
    /// Disable every version of a built-in secret without erasing its
    /// encrypted values.
    ///
    /// Kronik keeps the values in keys/secrets.db so it can still redact
    /// them from history and other output. See
    /// https://github.com/G-man3207/Kronik/blob/main/docs/guides/operations.md#secret-retention
    Delete {
        /// The secret's name.
        name: String,
        #[command(flatten)]
        mutation: Mutation,
    },
    /// Link a name to an allowed external secret manager reference (admin).
    Link {
        name: String,
        #[arg(long)]
        backend: String,
        #[arg(long = "ref")]
        reference: String,
        #[command(flatten)]
        mutation: Mutation,
    },
    /// Return future turns to the built-in store (admin).
    Unlink {
        name: String,
        #[command(flatten)]
        mutation: Mutation,
    },
    /// Observe the current external version without replacing historical identities.
    Refresh {
        name: String,
        #[command(flatten)]
        mutation: Mutation,
    },
    /// Put back the exact value of a recorded version that this node lacks,
    /// from stdin as for `set` (admin); a linked secret's version comes back
    /// as its scrub-only copy. The value must match the version hash in the
    /// log; a node restored from a snapshot older than the version needs it.
    /// A dry run does not check the value.
    Restore {
        /// The secret's name.
        name: String,
        /// The version, as the daemon's log names it (`failed_version`).
        #[arg(long)]
        version: u64,
        #[command(flatten)]
        mutation: Mutation,
    },
    /// Show committed immutable versions and their provenance, never values.
    History { name: String },
    /// List configured secret managers without contacting them.
    Backends,
}

/// Runs a client command and returns the process exit code: 0 on success,
/// 1 on an error or a failed turn.
pub fn run(command: Command, global: &Global) -> ExitCode {
    // Host setup and key custody are local operations: a remote API cannot
    // pin a namespace or wrap a key on the machine that runs the CLI.
    let offline = match &command {
        Command::Userns(_) => Some("userns"),
        Command::Keys(keys::KeysCommand::Wrap(_)) => Some("keys wrap"),
        Command::Keys(keys::KeysCommand::Enroll { .. }) => Some("keys enroll"),
        _ => None,
    };
    if let Some(name) = offline
        && let Some(exit) = global.refuse_remote(name)
    {
        return exit;
    }
    let remind_socket = global.socket.is_some()
        && offline.is_none()
        && !matches!(
            command,
            Command::Explain(_) | Command::Audit(audit::AuditCommand::Verify(_))
        );
    let ctx = Ctx {
        explicit_endpoint: global.url.is_some() || remind_socket,
        endpoint: client_endpoint(global),
        json: global.json,
        token: client_token_from(global.token.as_deref()),
    };
    let result = match command {
        Command::Fleet(command) => fleet::fleet(&ctx, command),
        Command::Events(command) => events::events(&ctx, command),
        Command::Deploy(a) => deploy(&ctx, a),
        Command::Deployments(DeploymentsCommand::List) => deployments(&ctx),
        Command::Send(a) => send(&ctx, a),
        Command::Actors(ActorsCommand::List(a)) => actors(&ctx, a),
        Command::Actors(ActorsCommand::Inspect { actor }) => inspect(&ctx, &actor),
        Command::Actors(ActorsCommand::Timers { actor }) => timers(&ctx, &actor),
        Command::History(a) if a.orphans => orphans(&ctx, a.all),
        Command::History(a) if a.operations => audit::audit(
            &ctx,
            audit::AuditCommand::Show {
                from: None,
                limit: a.limit.map(u64::from),
            },
        ),
        Command::History(a) => history(&ctx, a),
        Command::Trace { turn_id } => trace(&ctx, &turn_id),
        Command::DeadLetters(DeadLettersCommand::List { after, limit }) => {
            dead_letters(&ctx, after, limit)
        }
        Command::Connections(ConnectionsCommand::List {
            actor,
            kind,
            state,
            after,
            limit,
        }) => connections_list(&ctx, actor, kind, state, after, limit),
        Command::Connections(ConnectionsCommand::Inspect { id }) => connection_inspect(&ctx, &id),
        Command::Connections(ConnectionsCommand::Close {
            id,
            code,
            message,
            mutation,
        }) => connection_close(&ctx, &id, code, message, mutation),
        Command::DeadLetters(DeadLettersCommand::Resend { id, mutation }) => {
            resend(&ctx, &id, mutation)
        }
        Command::Grant(a) => grant(&ctx, a),
        Command::Revoke(a) => revoke(&ctx, a),
        Command::Grants(GrantsCommand::List { kind }) => grants(&ctx, kind),
        Command::Limits(LimitsCommand::Set(a)) => limits_set(&ctx, *a),
        Command::Limits(LimitsCommand::Show { kind }) => limits_show(&ctx, kind),
        Command::Secret(SecretCommand::Set { name, mutation }) => secret_set(&ctx, &name, mutation),
        Command::Secret(SecretCommand::List) => secrets(&ctx),
        Command::Secret(SecretCommand::Delete { name, mutation }) => {
            secret_delete(&ctx, &name, mutation)
        }
        Command::Secret(SecretCommand::Link {
            name,
            backend,
            reference,
            mutation,
        }) => secret_link(&ctx, &name, &backend, &reference, mutation),
        Command::Secret(SecretCommand::Unlink { name, mutation }) => {
            secret_unlink(&ctx, &name, mutation)
        }
        Command::Secret(SecretCommand::Refresh { name, mutation }) => {
            secret_refresh(&ctx, &name, mutation)
        }
        Command::Secret(SecretCommand::Restore {
            name,
            version,
            mutation,
        }) => secret_restore(&ctx, &name, version, mutation),
        Command::Secret(SecretCommand::History { name }) => secret_history(&ctx, &name),
        Command::Secret(SecretCommand::Backends) => secret_backends(&ctx),
        Command::Keys(c) => keys::keys(&ctx, c),
        Command::Fork(c) => fork::fork(&ctx, c),
        Command::Replay(a) => fork::replay(&ctx, a),
        Command::Diff(c) => fork::diff(&ctx, c),
        Command::Propose(a) => fork::propose(&ctx, a),
        Command::Proposals(c) => fork::proposals(&ctx, c),
        Command::Proposal(c) => fork::proposal(&ctx, c),
        Command::Approve(a) => fork::approve(&ctx, a),
        Command::Promote(a) => fork::promote(&ctx, a),
        Command::Rollback(a) => fork::rollback(&ctx, a),
        Command::Watch(a) => fork::watch(&ctx, a),
        Command::Watches(c) => fork::watches(&ctx, c),
        Command::Policy(c) => fork::policy(&ctx, c),
        Command::Preview(c) => preview::preview(&ctx, c),
        Command::Privacy(c) => privacy::privacy(&ctx, c),
        Command::Token(c) => token::token(&ctx, c),
        Command::Foreign(c) => foreign::foreign(&ctx, c),
        Command::Userns(c) => userns::userns(&ctx, c),
        Command::Stubs(c) => simulators::stubs(&ctx, c),
        Command::Simulators(c) => simulators::simulators(&ctx, c),
        Command::Snapshot(c) => snapshot::snapshot(&ctx, c),
        Command::Blobs(c) => blobs::blobs(&ctx, c),
        Command::Integrity(a) => snapshot::integrity(&ctx, a),
        Command::Export(c) => export::export(&ctx, c),
        Command::Audit(c) => audit::audit(&ctx, c),
        Command::Explain(a) => explain_topic(&ctx, a),
    };
    result.unwrap_or_else(|e| {
        ctx.fail(e);
        ExitCode::FAILURE
    })
}

/// Why a command failed.
#[derive(Debug)]
enum Error {
    /// An error found by the CLI itself.
    Local(ApiError),
    /// The daemon's error response, as it was sent.
    Remote { status: u16, body: Vec<u8> },
    /// The output destination failed, so even `--json` must use stderr.
    Stdout(ApiError),
}

impl From<ApiError> for Error {
    fn from(e: ApiError) -> Error {
        Error::Local(e)
    }
}

impl Error {
    /// The API's error this stands for; a daemon answer that is not a
    /// Kronik error is [`foreign_answer`].
    fn api_error(&self) -> ApiError {
        match self {
            Error::Local(e) | Error::Stdout(e) => e.clone(),
            Error::Remote { status, body } => {
                serde_json::from_slice(body).unwrap_or_else(|_| foreign_answer(*status, body))
            }
        }
    }
}

const UNKNOWN_OUTCOME_HINT: &str = "Check the API endpoint and the daemon's history before repeating a mutation. Do not retry automatically.";

fn stdout_error(e: io::Error) -> Error {
    Error::Stdout(
        ApiError::new(
            ErrorCode::Unavailable,
            format!("writing to stdout failed: {e}"),
        )
        .with_hint(
            "Check the output destination. A change may already have succeeded; \
             check its result before repeating it. Do not retry automatically.",
        ),
    )
}

fn invalid_response() -> Error {
    ApiError::new(
        ErrorCode::Unavailable,
        "the API did not return the expected JSON object; the request outcome is unknown",
    )
    .with_hint(UNKNOWN_OUTCOME_HINT)
    .into()
}

struct Ctx {
    /// The API, or why the options and the configuration do not give one.
    endpoint: Result<http::Endpoint, ApiError>,
    json: bool,
    /// `--token` or `$KRONIK_TOKEN`, sent as `Authorization: Bearer`, or why
    /// it is not a token.
    token: Result<Option<String>, ApiError>,
    /// Whether to remind the operator of an explicit API target under `Next`.
    explicit_endpoint: bool,
}

/// The API to talk to: `--url`, else `--socket`, else `$KRONIK_URL`, else
/// the socket of `$KRONIK_API_SOCKET` or the configuration file.
fn client_endpoint(global: &Global) -> Result<http::Endpoint, ApiError> {
    let url = global.url.clone().or_else(|| {
        if global.socket.is_some() {
            return None;
        }
        std::env::var("KRONIK_URL")
            .ok()
            .filter(|u| !u.trim().is_empty())
    });
    if let Some(url) = url {
        return http::Endpoint::parse_url(url.trim()).map_err(|m| {
            ApiError::new(ErrorCode::BadRequest, m).with_hint(
                "Use https://<host>:<port> of the daemon's api_listen (plain http:// only to localhost), in --url or $KRONIK_URL.",
            )
        });
    }
    // A broken configuration file fails the commands that need the
    // daemon; `explain` still works.
    crate::config::client_api_socket(global.socket.clone())
        .map(http::Endpoint::Unix)
        .map_err(|e| {
            ApiError::new(
                ErrorCode::BadRequest,
                format!("the configuration file is invalid: {e}"),
            )
            .with_hint(
                "Fix the file, or name the socket with --socket <path> or $KRONIK_API_SOCKET.",
            )
        })
}

/// `--token` when given, else `$KRONIK_TOKEN`: an absent or empty variable
/// means none, but a blank `--token` is refused (an unset variable in a
/// client's config, say): over the socket no token means every scope.
/// Anything but printable ASCII is refused rather than sent as a header.
pub(crate) fn client_token_from(flag: Option<&str>) -> Result<Option<String>, ApiError> {
    let (value, source, hint) = match flag {
        Some(t) => (
            Some(t.to_owned()),
            "--token",
            "Pass the token that `kronik token create` printed to --token (or better, in $KRONIK_TOKEN).",
        ),
        None => (
            std::env::var_os("KRONIK_TOKEN").map(|v| v.to_string_lossy().into_owned()),
            "$KRONIK_TOKEN",
            "Set KRONIK_TOKEN to the token that `kronik token create` printed, or unset it.",
        ),
    };
    let Some(value) = value else {
        return Ok(None);
    };
    match value.trim() {
        "" if flag.is_some() => Err(ApiError::new(ErrorCode::BadRequest, "--token is empty")
            .with_hint("Pass the token that `kronik token create` printed, or omit --token.")),
        "" => Ok(None),
        token if token.bytes().all(|b| b.is_ascii_graphic()) => Ok(Some(token.to_owned())),
        _ => Err(ApiError::new(
            ErrorCode::BadRequest,
            format!(
                "{source} is not a token: it has spaces, control characters or non-ASCII bytes"
            ),
        )
        .with_hint(hint)),
    }
}

impl Ctx {
    fn get(&self, target: &str) -> Result<Vec<u8>, Error> {
        self.request("GET", target, None, None)
    }

    fn post<B: Serialize>(&self, target: &str, body: &B) -> Result<Vec<u8>, Error> {
        self.send_json("POST", target, body)
    }

    /// Sends a request with a JSON body.
    fn send_json<B: Serialize>(
        &self,
        method: &str,
        target: &str,
        body: &B,
    ) -> Result<Vec<u8>, Error> {
        let body = serde_json::to_vec(body).map_err(|e| {
            ApiError::new(
                ErrorCode::Internal,
                format!("encoding the request failed: {e}"),
            )
        })?;
        self.request(method, target, Some(&body), None)
    }

    /// Sends a request; a 2xx response gives its body, any other status an
    /// [`Error::Remote`].
    fn request(
        &self,
        method: &str,
        target: &str,
        body: Option<&[u8]>,
        cursor: Option<&str>,
    ) -> Result<Vec<u8>, Error> {
        self.request_within(method, target, body, cursor, REQUEST_TIMEOUT)
    }

    /// [`Ctx::request`] with the daemon silent for at most `timeout`.
    fn request_within(
        &self,
        method: &str,
        target: &str,
        body: Option<&[u8]>,
        cursor: Option<&str>,
        timeout: std::time::Duration,
    ) -> Result<Vec<u8>, Error> {
        let endpoint = self
            .endpoint
            .as_ref()
            .map_err(|e| Error::Local(e.clone()))?;
        let token = self.token.as_ref().map_err(|e| Error::Local(e.clone()))?;
        let r = http::request(
            endpoint,
            method,
            target,
            body,
            token.as_deref(),
            cursor,
            timeout,
        )
        .map_err(|f| {
            let uncertain = !matches!(method, "GET" | "HEAD" | "OPTIONS" | "TRACE")
                && matches!(f, http::Failure::Io(_) | http::Failure::Timeout);
            let mut error = failure_error(
                endpoint,
                f,
                &format!(
                    "within {}",
                    units::duration(u64::try_from(timeout.as_millis()).unwrap_or(u64::MAX))
                ),
            );
            if uncertain {
                error.message.push_str("; the request outcome is unknown");
                error = error.with_hint(UNKNOWN_OUTCOME_HINT);
            }
            error
        })?;
        if (200..300).contains(&r.status) {
            Ok(r.body)
        } else {
            Err(Error::Remote {
                status: r.status,
                body: r.body,
            })
        }
    }

    /// Opens a streamed GET (a blob's bytes): the status, and the body read
    /// as it arrives. The daemon may be silent for [`REQUEST_TIMEOUT`] at a
    /// time, as for any request, however long the whole body takes.
    fn download(&self, target: &str) -> Result<http::StreamResponse, Error> {
        let endpoint = self
            .endpoint
            .as_ref()
            .map_err(|e| Error::Local(e.clone()))?;
        let token = self.token.as_ref().map_err(|e| Error::Local(e.clone()))?;
        http::download(endpoint, target, token.as_deref(), REQUEST_TIMEOUT).map_err(|f| {
            let ms = u64::try_from(REQUEST_TIMEOUT.as_millis()).unwrap_or(u64::MAX);
            Error::Local(failure_error(
                endpoint,
                f,
                &format!("within {}", units::duration(ms)),
            ))
        })
    }

    /// Requires an API object: serde also accepts arrays for structs.
    fn decode<T: DeserializeOwned>(&self, body: &[u8]) -> Result<T, Error> {
        if !body.trim_ascii_start().starts_with(b"{") {
            return Err(invalid_response());
        }
        serde_json::from_slice(body).map_err(|_| invalid_response())
    }

    /// Prints a response body unchanged, for `--json`.
    fn print_raw(&self, body: &[u8]) -> Result<(), Error> {
        let mut out = io::stdout().lock();
        out.write_all(body).map_err(stdout_error)?;
        if !body.ends_with(b"\n") {
            out.write_all(b"\n").map_err(stdout_error)?;
        }
        out.flush().map_err(stdout_error)
    }

    /// Prints human output, including the API target for the next commands.
    fn print(&self, text: &str) -> Result<(), Error> {
        let mut out = io::stdout().lock();
        out.write_all(text.as_bytes()).map_err(stdout_error)?;
        if self.explicit_endpoint
            && let Ok(endpoint) = &self.endpoint
            && text.lines().any(|l| l.starts_with("Next "))
        {
            match endpoint {
                http::Endpoint::Unix(path) => match path.to_str() {
                    Some(path) => {
                        writeln!(out, "         (each with --socket {})", shell_quote(path))
                    }
                    None => writeln!(out, "         (each with the same --socket path)"),
                },
                http::Endpoint::Tcp { .. } => {
                    let url = shell_quote(&endpoint.shown());
                    writeln!(
                        out,
                        "         (each with --url {url}, or export KRONIK_URL={url})"
                    )
                }
            }
            .map_err(stdout_error)?;
        }
        out.flush().map_err(stdout_error)
    }

    fn print_response(&self, body: &[u8], render: impl FnOnce() -> String) -> Result<(), Error> {
        if self.json {
            self.print_raw(body)
        } else {
            self.print(&render())
        }
    }

    fn show<T: DeserializeOwned>(
        &self,
        body: &[u8],
        render: impl FnOnce(T) -> String,
    ) -> Result<ExitCode, Error> {
        let response = self.decode(body)?;
        self.print_response(body, || render(response))?;
        Ok(ExitCode::SUCCESS)
    }

    /// `GET target`, shown as [`Self::show`] does.
    fn get_show<T: DeserializeOwned>(
        &self,
        target: &str,
        render: impl FnOnce(T) -> String,
    ) -> Result<ExitCode, Error> {
        let body = self.get(target)?;
        self.show(&body, render)
    }

    /// Reports an error: the error JSON on stdout with `--json`, otherwise
    /// code, message, hint and docs on stderr. As under `Next`, when the
    /// command was given `--url` and the hint names a command, a reminder
    /// that it needs `--url` too.
    fn fail(&self, mut e: Error) {
        if self.json && !matches!(e, Error::Stdout(_)) {
            match self.print_raw(&error_json(&e)) {
                Ok(()) => return,
                Err(write_error) => e = write_error,
            }
        }
        let mut text = error_text(&e);
        if self.explicit_endpoint
            && let Ok(endpoint @ http::Endpoint::Tcp { .. }) = &self.endpoint
            && text
                .lines()
                .any(|l| l.starts_with("hint:") && l.contains("kronik "))
        {
            let url = endpoint.shown();
            text.push_str(&format!(
                "       (the hint's command with --url {url}, or export KRONIK_URL={url})\n"
            ));
        }
        let mut err = io::stderr().lock();
        let _ = err.write_all(text.as_bytes());
        let _ = err.flush();
    }
}

/// How long a request may wait for the daemon to say anything: long
/// enough for a sync replay or a promote's catch-up, short enough that a
/// dead connection does not hang a CI job for hours.
const REQUEST_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(3600);

/// The error JSON for `--json`: the daemon's error as it sent it, and an
/// UNAVAILABLE error for an answer that is not the API's (a proxy's HTML
/// page, an empty body), so stdout is always the error JSON.
fn error_json(e: &Error) -> Vec<u8> {
    let local = match e {
        Error::Local(e) | Error::Stdout(e) => e.clone(),
        Error::Remote { body, .. } if serde_json::from_slice::<ApiError>(body).is_ok() => {
            return body.clone();
        }
        Error::Remote { status, body } => foreign_answer(*status, body),
    };
    serde_json::to_vec(&local).unwrap_or_else(|_| local.to_json().to_string().into_bytes())
}

/// The human text of an error: code, message, hint and docs, the same error
/// as [`error_json`] prints, so an answer that is not the API's is
/// `UNAVAILABLE` with its hint in both (#41).
fn error_text(e: &Error) -> String {
    render::error(&e.api_error())
}

/// How much of an answer that is not the API's goes into the error message.
const FOREIGN_EXCERPT_CHARS: usize = 200;

/// The error of an answer that is not a Kronik error (a proxy's HTML page,
/// an empty body): `UNAVAILABLE`, with the start of the body on one line.
fn foreign_answer(status: u16, body: &[u8]) -> ApiError {
    let text = String::from_utf8_lossy(body);
    let excerpt = render::clip(
        &text.split_whitespace().collect::<Vec<_>>().join(" "),
        FOREIGN_EXCERPT_CHARS,
    );
    let message = if excerpt.is_empty() {
        format!("the API answered HTTP {status} without a Kronik error")
    } else {
        format!("the API answered HTTP {status} without a Kronik error: {excerpt}")
    };
    ApiError::new(ErrorCode::Unavailable, message).with_hint(
        "Something between the CLI and the daemon (a proxy or a load balancer) answered; check that the URL is the daemon's server.api_listen.",
    )
}

/// Whether a failed request may succeed when repeated: the daemon was not
/// reached or did not answer, or a proxy said it is down (502, 503, 504).
/// A TLS failure (a certificate not trusted or for another name) is not.
fn transient(e: &Error) -> bool {
    match e {
        Error::Local(e) => e.code == ErrorCode::Unavailable && e.hint.as_deref() != Some(TLS_HINT),
        Error::Remote { status, .. } => matches!(status, 502..=504),
        Error::Stdout(_) => false,
    }
}

/// The hint of a TLS failure, which also marks it as not [`transient`].
const TLS_HINT: &str = "Check the URL's host against the daemon's certificate; for a private CA, point SSL_CERT_FILE at its bundle.";

/// The error for an API that cannot be connected to.
fn connect_error(endpoint: &http::Endpoint, e: &io::Error) -> ApiError {
    let shown = endpoint.shown();
    let socket = match endpoint {
        http::Endpoint::Unix(socket) => socket,
        http::Endpoint::Tcp { .. } => {
            return ApiError::new(
                ErrorCode::Unavailable,
                format!("cannot connect to the Kronik API at {shown}: {e}"),
            )
            .with_hint(
                "Check --url or $KRONIK_URL against the daemon's server.api_listen, and that a firewall lets it through.",
            );
        }
    };
    let start = format!(
        "Start the daemon with `kronik serve --api-socket {}`, or pass its socket with `--socket <path>`.",
        shell_quote(&socket.to_string_lossy())
    );
    let (message, hint) = match e.kind() {
        io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused => {
            (format!("no Kronik daemon is listening on {shown}"), start)
        }
        // The root check of `http::connect_unix` refuses with its reason; a
        // denial by connect(2) itself carries an OS error code instead.
        io::ErrorKind::PermissionDenied if e.raw_os_error().is_none() => (
            e.to_string(),
            "Use a socket on a path that only root controls, or run the command as the user that owns the socket's directory."
                .to_owned(),
        ),
        io::ErrorKind::PermissionDenied => (
            format!("permission denied on {shown}"),
            "Run as root or as a member of the socket's group, or pass another socket with `--socket <path>`."
                .to_owned(),
        ),
        _ => (format!("cannot connect to {shown}: {e}"), start),
    };
    ApiError::new(ErrorCode::Unavailable, message).with_hint(hint)
}

/// An [`http::Failure`] as the error the CLI reports. `timeout` completes
/// "did not answer …": a request names its deadline, a streamed GET only
/// says "in time".
fn failure_error(endpoint: &http::Endpoint, failure: http::Failure, timeout: &str) -> ApiError {
    let shown = endpoint.shown();
    match failure {
        http::Failure::Connect(e) => connect_error(endpoint, &e),
        http::Failure::Tls(m) => ApiError::new(
            ErrorCode::Unavailable,
            format!("TLS to {shown} failed: {m}"),
        )
        .with_hint(TLS_HINT),
        http::Failure::Io(e) => ApiError::new(
            ErrorCode::Unavailable,
            format!("the connection to the daemon on {shown} broke: {e}"),
        ),
        http::Failure::Timeout => ApiError::new(
            ErrorCode::Unavailable,
            format!("the daemon on {shown} did not answer {timeout}"),
        ),
        http::Failure::Malformed(m) => ApiError::new(ErrorCode::Internal, m)
            .with_hint(format!("Check that {shown} is a Kronik API.")),
    }
}

/// The reason of a mutation; a missing or blank one fails before anything
/// is sent.
fn reason(m: &Mutation) -> Result<&str, Error> {
    required_reason(m.reason.as_deref())
}

/// A required `--reason`, also for commands without `--dry-run`.
fn required_reason(reason: Option<&str>) -> Result<&str, Error> {
    Ok(nonblank_reason(reason)?)
}

/// `--reason`, or `REASON_REQUIRED` when it is missing or blank. The
/// `kronik cluster` commands, which report errors of their own, use it too.
pub(crate) fn nonblank_reason(reason: Option<&str>) -> Result<&str, ApiError> {
    match reason {
        Some(r) if !r.trim().is_empty() => Ok(r),
        _ => Err(ApiError::new(
            ErrorCode::ReasonRequired,
            "every mutation needs a reason, which the history records with it",
        )
        .with_hint("Add --reason with a short explanation, e.g. --reason \"first deploy\".")),
    }
}

fn actor_ref(s: &str) -> Result<ActorRef, Error> {
    ActorRef::parse(s).map_err(|e| {
        ApiError::new(ErrorCode::BadRequest, e.to_string())
            .with_hint("Name the actor as kind/key, for example counter/a.")
            .into()
    })
}

fn read_file(path: &Path, what: &str) -> Result<Vec<u8>, Error> {
    std::fs::read(path).map_err(|e| {
        ApiError::new(
            ErrorCode::BadRequest,
            format!("cannot read {what} {}: {e}", path.display()),
        )
        .with_hint("Check the path.")
        .into()
    })
}

/// [`read_file`] as UTF-8 text.
fn read_text(path: &Path, what: &str) -> Result<String, Error> {
    String::from_utf8(read_file(path, what)?).map_err(|_| {
        ApiError::new(
            ErrorCode::BadRequest,
            format!("{} is not UTF-8 text", path.display()),
        )
        .into()
    })
}

/// A `value_enum` flag's value as the API and a rerun command spell it:
/// the variant's kebab-case name, as clap derives it.
fn arg_value<E: clap::ValueEnum>(e: E) -> String {
    e.to_possible_value()
        .map(|v| v.get_name().to_owned())
        .unwrap_or_default()
}

/// `?k=v&…` with the given values, encoded; empty without any.
fn query(pairs: &[(&str, Option<String>)]) -> String {
    let mut out = String::new();
    for (k, v) in pairs {
        if let Some(v) = v {
            out.push(if out.is_empty() { '?' } else { '&' });
            out.push_str(k);
            out.push('=');
            out.push_str(&percent_encode(v));
        }
    }
    out
}

fn actor_path(a: &ActorRef) -> String {
    format!(
        "/v1/actors/{}/{}",
        percent_encode(&a.kind),
        percent_encode(&a.key)
    )
}

fn gateway(ctx: &Ctx) -> Option<String> {
    let body = ctx.get("/v1/health").ok()?;
    let health: kronik_api::types::HealthResponse = ctx.decode(&body).ok()?;
    let url = health.gateway_url?;
    if matches!(ctx.endpoint, Ok(http::Endpoint::Tcp { .. })) {
        let host = kronik_otel::http::host(&url)?.trim_end_matches('.');
        let local = match host.parse::<std::net::IpAddr>() {
            Ok(ip) => ip.to_canonical().is_loopback(),
            Err(_) => host.rsplit('.').next()?.eq_ignore_ascii_case("localhost"),
        };
        if local {
            return None;
        }
    }
    Some(url)
}

fn turn_exit(id: &str, kind: &str) -> Result<ExitCode, Error> {
    if id.trim().is_empty() {
        return Err(invalid_response());
    }
    match kind {
        "committed" => Ok(ExitCode::SUCCESS),
        "rejected"
        | "failed"
        | "trap"
        | "fuel_exhausted"
        | "memory_limit"
        | "effect_outcome_unknown" => Ok(ExitCode::FAILURE),
        _ => Err(invalid_response()),
    }
}

fn show_turn(
    ctx: &Ctx,
    raw: &[u8],
    dry_run: bool,
    context: impl FnOnce() -> TurnContext,
) -> Result<ExitCode, Error> {
    let t: TurnResponse = ctx.decode(raw)?;
    let exit = match (t.turn_id.as_deref(), &t.outcome) {
        (None, None) if dry_run && t.dry_run && t.reply.is_none() => ExitCode::SUCCESS,
        (Some(id), Some(outcome)) if !dry_run && !t.dry_run => turn_exit(id, &outcome.kind)?,
        _ => return Err(invalid_response()),
    };
    ctx.print_response(raw, || render::turn(&t, &context()))?;
    Ok(exit)
}

#[derive(Debug, Subcommand)]
pub enum DeploymentsCommand {
    /// List every deployment, oldest first: deploys, promotes and rollbacks.
    List,
}

fn deployments(ctx: &Ctx) -> Result<ExitCode, Error> {
    ctx.get_show("/v1/deployments", |r: DeploymentsResponse| {
        render::deployments(&r)
    })
}

fn deploy(ctx: &Ctx, a: DeployArgs) -> Result<ExitCode, Error> {
    let reason = reason(&a.mutation)?;
    let wasm = read_file(&a.wasm, "the component")?;
    // Compiling a large component takes a while; say so on a terminal.
    if !ctx.json && io::stderr().is_terminal() {
        let _ = writeln!(
            io::stderr(),
            "Compiling {} ({} bytes) in the daemon; this can take a while...",
            a.wasm.display(),
            wasm.len()
        );
    }
    let body = ctx.post(
        "/v1/deployments",
        &DeployRequest {
            wasm_base64: STANDARD.encode(&wasm),
            reason: reason.to_owned(),
            dry_run: a.mutation.dry_run,
        },
    )?;
    let r: DeployResponse = ctx.decode(&body)?;
    if r.dry_run != a.mutation.dry_run || (!r.dry_run && !r.unchanged && r.deployment.lsn == 0) {
        return Err(invalid_response());
    }
    ctx.print_response(&body, || {
        let rerun = format!(
            "kronik deploy {} --reason {}",
            shell_quote(&a.wasm.to_string_lossy()),
            shell_quote(reason)
        );
        render::deploy(&r, &rerun, || gateway(ctx))
    })?;
    Ok(ExitCode::SUCCESS)
}

fn send(ctx: &Ctx, a: SendArgs) -> Result<ExitCode, Error> {
    let actor = actor_ref(&a.actor)?;
    let reason = reason(&a.mutation)?;
    let (body, default_type) = match (&a.text, &a.file) {
        (Some(t), _) => (
            Payload {
                text: Some(t.clone()),
                base64: None,
            },
            "text/plain",
        ),
        (None, Some(path)) => (
            Payload {
                text: None,
                base64: Some(STANDARD.encode(read_file(path, "the message body")?)),
            },
            "",
        ),
        (None, None) => (Payload::default(), ""),
    };
    let content_type = a
        .content_type
        .clone()
        .unwrap_or_else(|| default_type.to_owned());
    let request = SendRequest {
        name: a.name.clone(),
        content_type: content_type.clone(),
        body,
        subject: None,
        reason: reason.to_owned(),
        dry_run: a.mutation.dry_run,
    };
    if let Some(fork) = &a.fork {
        let raw = ctx.post(
            &format!(
                "/v1/forks/{}/actors/{}/{}/messages",
                percent_encode(fork),
                percent_encode(&actor.kind),
                percent_encode(&actor.key)
            ),
            &request,
        )?;
        let t: ForkTurnResponse = ctx.decode(&raw)?;
        if request.dry_run || t.fork != *fork {
            return Err(invalid_response());
        }
        let exit = turn_exit(&t.turn_id, &t.outcome.kind)?;
        ctx.print_response(&raw, || render::fork_turn(&t, &actor.to_string()))?;
        return Ok(exit);
    }
    let raw = ctx.post(&format!("{}/messages", actor_path(&actor)), &request)?;
    show_turn(ctx, &raw, request.dry_run, || {
        let actor = actor.to_string();
        let mut rerun = format!(
            "kronik send {} {}",
            shell_quote(&actor),
            shell_quote(&a.name)
        );
        if let Some(text) = &a.text {
            rerun.push_str(&format!(" --text {}", shell_quote(text)));
        }
        if let Some(path) = &a.file {
            rerun.push_str(&format!(" --file {}", shell_quote(&path.to_string_lossy())));
        }
        if let Some(ct) = &a.content_type {
            rerun.push_str(&format!(" --content-type {}", shell_quote(ct)));
        }
        rerun.push_str(&format!(" --reason {}", shell_quote(reason)));
        TurnContext::Send { actor, rerun }
    })
}

fn trace(ctx: &Ctx, turn_id: &str) -> Result<ExitCode, Error> {
    ctx.get_show(
        &format!("/v1/turns/{}/trace", percent_encode(turn_id)),
        |r: TraceResponse| render::trace(&r),
    )
}

fn actors(ctx: &Ctx, a: ListActorsArgs) -> Result<ExitCode, Error> {
    let body = ctx.get(&format!(
        "/v1/actors{}",
        query(&[
            ("kind", a.kind.clone()),
            ("after", a.after.clone()),
            ("limit", a.limit.map(|l| l.to_string())),
        ])
    ))?;
    ctx.show(&body, |r: ActorsResponse| {
        let mut more = String::from("kronik actors list");
        if let Some(k) = &a.kind {
            more.push_str(&format!(" --kind {}", shell_quote(k)));
        }
        if let Some(l) = a.limit {
            more.push_str(&format!(" --limit {l}"));
        }
        render::actors(&r, &more)
    })
}

fn inspect(ctx: &Ctx, actor: &str) -> Result<ExitCode, Error> {
    let actor = actor_ref(actor)?;
    ctx.get_show(&actor_path(&actor), |r: InspectResponse| {
        render::inspect(&r)
    })
}

fn history(ctx: &Ctx, a: HistoryArgs) -> Result<ExitCode, Error> {
    let name = a.actor.as_deref().unwrap_or_default();
    let actor = actor_ref(name)?;
    let body = ctx.get(&format!(
        "{}/history{}",
        actor_path(&actor),
        query(&[
            ("before", a.before.map(|b| b.to_string())),
            ("connection", a.connection.clone()),
            ("limit", a.limit.map(|l| l.to_string())),
        ])
    ))?;
    ctx.show(&body, |r: HistoryResponse| {
        render::history(name, &r, a.limit, a.connection.as_deref())
    })
}

fn connections_list(
    ctx: &Ctx,
    actor: Option<String>,
    kind: Option<String>,
    state: Option<ConnectionStateArg>,
    after: Option<String>,
    limit: Option<u32>,
) -> Result<ExitCode, Error> {
    let state = state.map(arg_value);
    let body = ctx.get(&format!(
        "/v1/connections{}",
        query(&[
            ("actor", actor.clone()),
            ("kind", kind.clone()),
            ("state", state.clone()),
            ("after", after),
            ("limit", limit.map(|l| l.to_string())),
        ])
    ))?;
    ctx.show(&body, |r: ConnectionsResponse| {
        let mut again = String::from("kronik connections list");
        for (flag, value) in [("--actor", &actor), ("--kind", &kind), ("--state", &state)] {
            if let Some(v) = value {
                let _ = write!(again, " {flag} {}", shell_quote(v));
            }
        }
        if let Some(l) = limit {
            let _ = write!(again, " --limit {l}");
        }
        render::connections(&r, &again)
    })
}

fn connection_inspect(ctx: &Ctx, id: &str) -> Result<ExitCode, Error> {
    ctx.get_show(
        &format!("/v1/connections/{}", percent_encode(id)),
        |c: Connection| render::connection(&c),
    )
}

fn connection_close(
    ctx: &Ctx,
    id: &str,
    code: Option<u16>,
    message: Option<String>,
    mutation: Mutation,
) -> Result<ExitCode, Error> {
    let reason = reason(&mutation)?;
    let raw = ctx.post(
        &format!("/v1/connections/{}/close", percent_encode(id)),
        &ConnectionCloseRequest {
            code,
            message: message.unwrap_or_default(),
            reason: reason.to_owned(),
            dry_run: mutation.dry_run,
        },
    )?;
    ctx.show(&raw, |r: ConnectionCloseResponse| {
        render::connection_close(&r, code.unwrap_or(1008))
    })
}

fn orphans(ctx: &Ctx, all: bool) -> Result<ExitCode, Error> {
    let body = ctx.get(&format!(
        "/v1/orphans{}",
        query(&[("all", all.then(|| "true".to_owned()))])
    ))?;
    ctx.show(&body, |r: OrphansResponse| render::orphans(&r, all))
}

fn timers(ctx: &Ctx, actor: &str) -> Result<ExitCode, Error> {
    let actor = actor_ref(actor)?;
    ctx.get_show(
        &format!("{}/timers", actor_path(&actor)),
        |r: TimersResponse| render::timers(&actor.to_string(), &r),
    )
}

fn dead_letters(ctx: &Ctx, after: Option<String>, limit: Option<u32>) -> Result<ExitCode, Error> {
    let body = ctx.get(&format!(
        "/v1/dead-letters{}",
        query(&[("after", after), ("limit", limit.map(|l| l.to_string())),])
    ))?;
    ctx.show(&body, |r: DeadLettersResponse| {
        render::dead_letters(&r, r.next.is_some().then_some(limit))
    })
}

fn resend(ctx: &Ctx, id: &str, mutation: Mutation) -> Result<ExitCode, Error> {
    let reason = reason(&mutation)?;
    let raw = ctx.post(
        &format!("/v1/dead-letters/{}/resend", percent_encode(id)),
        &ResendRequest {
            reason: reason.to_owned(),
            dry_run: mutation.dry_run,
        },
    )?;
    show_turn(ctx, &raw, mutation.dry_run, || TurnContext::Resend {
        id: id.to_owned(),
        rerun: format!(
            "kronik dead-letters resend {} --reason {}",
            shell_quote(id),
            shell_quote(reason)
        ),
    })
}

fn grant(ctx: &Ctx, a: GrantArgs) -> Result<ExitCode, Error> {
    let reason = reason(&a.mutation)?;
    let body = ctx.post(
        "/v1/grants",
        &GrantRequest {
            kind: a.kind.clone(),
            capability: a.capability.clone(),
            delivery: a.delivery.map(arg_value),
            rate: a.rate.clone(),
            in_forks: Some(arg_value(a.in_forks)),
            reason: reason.to_owned(),
            dry_run: a.mutation.dry_run,
        },
    )?;
    ctx.show(&body, |r: GrantResponse| {
        let mut rerun = format!(
            "kronik grant {} {}",
            shell_quote(&a.kind),
            shell_quote(&a.capability)
        );
        if let Some(d) = a.delivery {
            rerun.push_str(&format!(" --delivery {}", arg_value(d)));
        }
        if let Some(rate) = &a.rate {
            rerun.push_str(&format!(" --rate {}", shell_quote(rate)));
        }
        if a.in_forks == InForks::Compute {
            rerun.push_str(" --in-forks compute");
        }
        rerun.push_str(&format!(" --reason {}", shell_quote(reason)));
        render::grant(&r, &rerun)
    })
}

fn revoke(ctx: &Ctx, a: RevokeArgs) -> Result<ExitCode, Error> {
    let reason = reason(&a.mutation)?;
    let body = ctx.post(
        "/v1/grants/revoke",
        &RevokeRequest {
            kind: a.kind.clone(),
            capability: a.capability.clone(),
            reason: reason.to_owned(),
            dry_run: a.mutation.dry_run,
        },
    )?;
    ctx.show(&body, |r: RevokeResponse| {
        let rerun = format!(
            "kronik revoke {} {} --reason {}",
            shell_quote(&a.kind),
            shell_quote(&a.capability),
            shell_quote(reason)
        );
        render::revoke(&r, &rerun)
    })
}

fn grants(ctx: &Ctx, kind: Option<String>) -> Result<ExitCode, Error> {
    ctx.get_show(
        &format!("/v1/grants{}", query(&[("kind", kind)])),
        |r: GrantsResponse| render::grants(&r),
    )
}

fn limits_set(ctx: &Ctx, a: LimitsSetArgs) -> Result<ExitCode, Error> {
    let reason = reason(&a.mutation)?;
    // '' (or only commas) is an empty list: it clears the type's list.
    let names = |v: &Option<Vec<String>>| {
        v.as_ref().map(|names| {
            names
                .iter()
                .map(|n| n.trim().to_owned())
                .filter(|n| !n.is_empty())
                .collect::<Vec<_>>()
        })
    };
    let exclude_headers = names(&a.fingerprint_exclude_header);
    let exclude_query = names(&a.fingerprint_exclude_query);
    let body = ctx.post(
        "/v1/limits",
        &LimitsRequest {
            kind: a.kind.clone(),
            fuel: a.fuel,
            memory_bytes: a.memory,
            message_bytes: a.message_size,
            state_value_bytes: a.state_value_size,
            sql_bytes_per_actor: a.sql_size,
            effect_timeout_ms: a.effect_timeout,
            effect_response_bytes: a.effect_response_size,
            fingerprint_exclude_headers: exclude_headers.clone(),
            fingerprint_exclude_query: exclude_query.clone(),
            blob_threshold_bytes: a.blob_threshold,
            upload_bytes: a.upload_size,
            blob_bytes_per_actor: a.blob_size_per_actor,
            effect_bytes_per_turn: a.effect_bytes_per_turn,
            reason: reason.to_owned(),
            dry_run: a.mutation.dry_run,
        },
    )?;
    ctx.show(&body, |r: LimitsResponse| {
        let mut rerun = format!("kronik limits set {}", shell_quote(&a.kind));
        for (flag, value) in [
            ("--fuel", a.fuel.map(|n| n.to_string())),
            ("--memory", a.memory.map(units::size_flag)),
            ("--message-size", a.message_size.map(units::size_flag)),
            (
                "--state-value-size",
                a.state_value_size.map(units::size_flag),
            ),
            ("--sql-size", a.sql_size.map(units::size_flag)),
            ("--effect-timeout", a.effect_timeout.map(units::duration)),
            (
                "--effect-response-size",
                a.effect_response_size.map(units::size_flag),
            ),
            (
                "--fingerprint-exclude-header",
                exclude_headers.map(|names| shell_quote(&names.join(","))),
            ),
            (
                "--fingerprint-exclude-query",
                exclude_query.map(|names| shell_quote(&names.join(","))),
            ),
            ("--blob-threshold", a.blob_threshold.map(units::size_flag)),
            ("--upload-size", a.upload_size.map(units::size_flag)),
            (
                "--blob-size-per-actor",
                a.blob_size_per_actor.map(units::size_flag),
            ),
            (
                "--effect-bytes-per-turn",
                a.effect_bytes_per_turn.map(units::size_flag),
            ),
        ] {
            if let Some(v) = value {
                rerun.push_str(&format!(" {flag} {v}"));
            }
        }
        rerun.push_str(&format!(" --reason {}", shell_quote(reason)));
        render::limits_set(&r, &rerun)
    })
}

fn limits_show(ctx: &Ctx, kind: Option<String>) -> Result<ExitCode, Error> {
    ctx.get_show(
        &format!("/v1/limits{}", query(&[("kind", kind)])),
        |r: LimitsListResponse| render::limits(&r),
    )
}

fn secret_path(name: &str) -> String {
    format!("/v1/secrets/{}", percent_encode(name))
}

fn secret_set(ctx: &Ctx, name: &str, mutation: Mutation) -> Result<ExitCode, Error> {
    let reason = reason(&mutation)?;
    let value = read_secret(name)?;
    let body = ctx.send_json(
        "PUT",
        &secret_path(name),
        &SecretSetRequest {
            value: Payload {
                text: None,
                base64: Some(STANDARD.encode(&value)),
            },
            reason: reason.to_owned(),
            dry_run: mutation.dry_run,
        },
    )?;
    ctx.show(&body, |r: SecretResponse| {
        let rerun = format!(
            "kronik secret set {} --reason {}",
            shell_quote(name),
            shell_quote(reason)
        );
        render::secret_set(name, &r, &rerun)
    })
}

fn secrets(ctx: &Ctx) -> Result<ExitCode, Error> {
    ctx.get_show("/v1/secrets", |r: SecretsResponse| render::secrets(&r))
}

fn secret_delete(ctx: &Ctx, name: &str, mutation: Mutation) -> Result<ExitCode, Error> {
    let reason = reason(&mutation)?;
    let body = ctx.send_json(
        "DELETE",
        &secret_path(name),
        &SecretDeleteRequest {
            reason: reason.to_owned(),
            dry_run: mutation.dry_run,
        },
    )?;
    ctx.show(&body, |r: SecretDeleteResponse| {
        let rerun = format!(
            "kronik secret delete {} --reason {}",
            shell_quote(name),
            shell_quote(reason)
        );
        render::secret_deleted(&r, &rerun)
    })
}

fn secret_link(
    ctx: &Ctx,
    name: &str,
    backend: &str,
    reference: &str,
    mutation: Mutation,
) -> Result<ExitCode, Error> {
    let body = ctx.send_json(
        "PUT",
        &format!("{}/link", secret_path(name)),
        &SecretLinkRequest {
            backend: backend.to_owned(),
            r#ref: reference.to_owned(),
            reason: reason(&mutation)?.to_owned(),
            dry_run: mutation.dry_run,
        },
    )?;
    ctx.show(&body, |response: SecretLinkResponse| {
        let rerun = format!(
            "kronik secret link {} --backend {} --ref {} --reason \"...\"",
            shell_quote(name),
            shell_quote(backend),
            shell_quote(reference)
        );
        render::secret_link(&response, &rerun)
    })
}

fn secret_unlink(ctx: &Ctx, name: &str, mutation: Mutation) -> Result<ExitCode, Error> {
    let body = ctx.send_json(
        "DELETE",
        &format!("{}/link", secret_path(name)),
        &SecretDeleteRequest {
            reason: reason(&mutation)?.to_owned(),
            dry_run: mutation.dry_run,
        },
    )?;
    ctx.show(&body, |response: SecretLinkResponse| {
        let rerun = format!(
            "kronik secret unlink {} --reason \"...\"",
            shell_quote(name)
        );
        render::secret_link(&response, &rerun)
    })
}

fn secret_refresh(ctx: &Ctx, name: &str, mutation: Mutation) -> Result<ExitCode, Error> {
    let body = ctx.send_json(
        "POST",
        &format!("{}/refresh", secret_path(name)),
        &SecretRefreshRequest {
            reason: reason(&mutation)?.to_owned(),
            dry_run: mutation.dry_run,
        },
    )?;
    ctx.show(&body, |response: SecretResponse| {
        let rerun = format!(
            "kronik secret refresh {} --reason \"...\"",
            shell_quote(name)
        );
        render::secret_refreshed(name, &response, &rerun)
    })
}

fn secret_restore(
    ctx: &Ctx,
    name: &str,
    version: u64,
    mutation: Mutation,
) -> Result<ExitCode, Error> {
    let reason = reason(&mutation)?;
    let value = if mutation.dry_run {
        Payload::default()
    } else {
        Payload {
            text: None,
            base64: Some(STANDARD.encode(read_secret(name)?)),
        }
    };
    let body = ctx.send_json(
        "POST",
        &format!("{}/restore", secret_path(name)),
        &SecretRestoreRequest {
            version,
            value,
            reason: reason.to_owned(),
            dry_run: mutation.dry_run,
        },
    )?;
    ctx.show(&body, |r: SecretRestoreResponse| {
        let rerun = format!(
            "kronik secret restore {} --version {version} --reason {}",
            shell_quote(name),
            shell_quote(reason)
        );
        render::secret_restored(&r, &rerun)
    })
}

fn secret_history(ctx: &Ctx, name: &str) -> Result<ExitCode, Error> {
    ctx.get_show(
        &format!("{}/history", secret_path(name)),
        |response: SecretHistoryResponse| render::secret_history(&response),
    )
}

fn secret_backends(ctx: &Ctx) -> Result<ExitCode, Error> {
    ctx.get_show(
        "/v1/secrets/backends",
        |response: SecretBackendsResponse| render::secret_backends(&response),
    )
}

/// Reads a secret's value from stdin, never from the command line: one line
/// with echo off when stdin is a terminal, otherwise everything up to the
/// end of input. One trailing newline is removed from a value that is text,
/// so `echo "$VALUE" | kronik secret set …` stores the value without it;
/// other bytes are kept exactly.
fn read_secret(name: &str) -> Result<Vec<u8>, Error> {
    let failed = |e: io::Error| {
        Error::from(
            ApiError::new(
                ErrorCode::BadRequest,
                format!("reading the secret from stdin failed: {e}"),
            )
            .with_hint("Give the value on stdin, e.g. printf %s \"$VALUE\" | kronik secret set <name> --reason \"...\"."),
        )
    };
    let stdin = io::stdin();
    let mut value = Vec::new();
    if stdin.is_terminal() {
        let tty = stdin.as_fd();
        let saved = tcgetattr(tty).map_err(|e| failed(e.into()))?;
        let signals = prompt_signals::install(saved.local_modes.contains(LocalModes::ECHO))
            .map_err(failed)?;
        let echo = EchoOff::new(tty, saved)?;
        prompt(&format!("Value of secret {name} (not shown): "));
        let read = stdin.lock().read_until(b'\n', &mut value);
        drop(echo);
        drop(signals);
        prompt("\n");
        read.map_err(failed)?;
    } else {
        stdin.lock().read_to_end(&mut value).map_err(failed)?;
    }
    if std::str::from_utf8(&value).is_ok() {
        if value.ends_with(b"\r\n") {
            value.truncate(value.len() - 2);
        } else if value.ends_with(b"\n") {
            value.truncate(value.len() - 1);
        }
    }
    if value.is_empty() {
        return Err(ApiError::new(ErrorCode::BadRequest, "the secret value is empty")
            .with_hint("Give the value on stdin, e.g. printf %s \"$VALUE\" | kronik secret set <name> --reason \"...\".")
            .into());
    }
    Ok(value)
}

/// Writes a prompt to stderr, so stdout stays the command's output.
fn prompt(text: &str) {
    let mut err = io::stderr().lock();
    let _ = err.write_all(text.as_bytes());
    let _ = err.flush();
}

/// Turns a terminal's echo off while a secret is typed, and restores the
/// previous settings when dropped.
struct EchoOff<'a> {
    tty: BorrowedFd<'a>,
    saved: Termios,
}

impl<'a> EchoOff<'a> {
    fn new(tty: BorrowedFd<'a>, saved: Termios) -> Result<Self, Error> {
        let failed = |e: rustix::io::Errno| {
            Error::from(
                ApiError::new(
                    ErrorCode::BadRequest,
                    format!("cannot turn off echo on the terminal: {e}"),
                )
                .with_hint("Give the value on stdin instead, e.g. printf %s \"$VALUE\" | kronik secret set <name> --reason \"...\"."),
            )
        };
        let mut quiet = saved.clone();
        quiet.local_modes -= LocalModes::ECHO;
        tcsetattr(tty, OptionalActions::Now, &quiet).map_err(failed)?;
        Ok(EchoOff { tty, saved })
    }
}

impl Drop for EchoOff<'_> {
    fn drop(&mut self) {
        let _ = tcsetattr(self.tty, OptionalActions::Now, &self.saved);
    }
}

/// `{"topics":[…]}` for `explain --list --json`.
#[derive(Serialize)]
struct Topics {
    topics: Vec<explain::Topic>,
}

fn explain_topic(ctx: &Ctx, a: ExplainArgs) -> Result<ExitCode, Error> {
    if a.list {
        let topics: Vec<explain::Topic> = explain::list().collect();
        if ctx.json {
            print_json(ctx, &Topics { topics })?;
        } else {
            ctx.print(&render::topics(&topics))?;
        }
        return Ok(ExitCode::SUCCESS);
    }
    let name = a.topic.unwrap_or_default();
    let Some(topic) = explain::lookup(&name) else {
        return Err(
            ApiError::new(ErrorCode::BadRequest, format!("no topic {name:?}"))
                .with_hint("List the topics with `kronik explain --list`.")
                .into(),
        );
    };
    if ctx.json {
        print_json(ctx, &topic)?;
    } else {
        ctx.print(&format!("{topic}\n"))?;
    }
    Ok(ExitCode::SUCCESS)
}

/// Prints a value as JSON, for output that does not come from the API.
fn print_json<T: Serialize>(ctx: &Ctx, v: &T) -> Result<(), Error> {
    let body = serde_json::to_vec(v)
        .map_err(|e| ApiError::new(ErrorCode::Internal, format!("encoding JSON failed: {e}")))?;
    ctx.print_raw(&body)
}

/// Prints a local error the way a client command does, for commands that
/// do not talk to the daemon.
pub(crate) fn report_error(json: bool, e: &kronik_core::error::ApiError) -> ExitCode {
    if json {
        println!(
            "{}",
            serde_json::to_string(e).unwrap_or_else(|_| e.to_json().to_string())
        );
    } else {
        eprint!("{}", render::error(e));
    }
    ExitCode::FAILURE
}

#[cfg(test)]
pub(crate) use render::error as render_error;
pub(crate) use render::{field, next, shell_quote};
pub(crate) use units::parse_duration_ms;

#[cfg(test)]
mod tests {
    use super::*;

    use std::collections::BTreeSet;
    use std::os::fd::AsFd;

    use clap::CommandFactory as _;
    use rustix::fs::{Mode, OFlags};
    use rustix::pty::{OpenptFlags, grantpt, openpt, ptsname, unlockpt};

    /// L2: with --json, stdout is the error JSON even when a proxy answered.
    #[test]
    fn a_non_api_error_answer_becomes_unavailable_json() {
        for body in [&b"<html>502 Bad Gateway</html>"[..], b""] {
            let e = Error::Remote {
                status: 502,
                body: body.to_vec(),
            };
            let v: serde_json::Value = serde_json::from_slice(&error_json(&e)).unwrap();
            assert_eq!(v["error"]["code"], "UNAVAILABLE", "{v}");
            assert!(
                v["error"]["message"].as_str().unwrap().contains("HTTP 502"),
                "{v}"
            );
            assert!(transient(&e));
        }
        let api = ApiError::new(ErrorCode::ScopeMissing, "no")
            .to_json()
            .to_string();
        let e = Error::Remote {
            status: 403,
            body: api.clone().into_bytes(),
        };
        assert_eq!(error_json(&e), api.into_bytes());
        assert!(!transient(&e));
    }

    /// #41: the human error for an answer that is not the API's is the same
    /// UNAVAILABLE error as the JSON one: code, message, hint and docs.
    #[test]
    fn a_non_api_error_answer_becomes_unavailable_text() {
        let e = Error::Remote {
            status: 502,
            body: b"<html>\n<body>Bad   Gateway</body>\n</html>".to_vec(),
        };
        let text = error_text(&e);
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 3, "{text}");
        assert!(
            lines[0].starts_with("error: UNAVAILABLE: the API answered HTTP 502")
                && lines[0].ends_with("<html> <body>Bad Gateway</body> </html>"),
            "{text}"
        );
        assert!(
            lines[1].starts_with("hint:") && lines[1].contains("proxy"),
            "{text}"
        );
        assert_eq!(lines[2], "docs:  kronik explain UNAVAILABLE", "{text}");
        let v: serde_json::Value = serde_json::from_slice(&error_json(&e)).unwrap();
        assert_eq!(
            format!(
                "error: UNAVAILABLE: {}",
                v["error"]["message"].as_str().unwrap()
            ),
            lines[0]
        );
        let long = Error::Remote {
            status: 504,
            body: "x".repeat(10_000).into_bytes(),
        };
        let first = error_text(&long);
        let first = first.lines().next().unwrap();
        assert!(
            first.ends_with(&format!(": {}…", "x".repeat(FOREIGN_EXCERPT_CHARS - 1))),
            "{first}"
        );
        let empty = Error::Remote {
            status: 503,
            body: Vec::new(),
        };
        assert!(
            error_text(&empty).starts_with(
                "error: UNAVAILABLE: the API answered HTTP 503 without a Kronik error\n"
            ),
            "{}",
            error_text(&empty)
        );
        let api = ApiError::new(ErrorCode::ScopeMissing, "no");
        let e = Error::Remote {
            status: 403,
            body: api.to_json().to_string().into_bytes(),
        };
        assert_eq!(error_text(&e), render::error(&api));
    }

    #[test]
    fn a_bad_token_flag_is_named_in_the_hint() {
        let e = client_token_from(Some("bad token")).unwrap_err();
        assert!(e.message.starts_with("--token "), "{e:?}");
        assert!(e.hint.unwrap().contains("--token"));
    }

    /// N2: a blank --token is refused, not taken as no token (every scope
    /// over the socket).
    #[test]
    fn a_blank_token_flag_is_refused() {
        for blank in ["", "  "] {
            let e = client_token_from(Some(blank)).unwrap_err();
            assert_eq!(e.code, ErrorCode::BadRequest);
            assert_eq!(e.message, "--token is empty");
        }
    }

    #[test]
    fn operations_history_rejects_actor_paging_or_orphan_selectors_and_invalid_limits() {
        use clap::Parser as _;
        for args in [
            vec!["kronik", "history", "--operations", "counter/a"],
            vec!["kronik", "history", "--operations", "--orphans"],
            vec!["kronik", "history", "--operations", "--all"],
            vec!["kronik", "history", "--operations", "--before", "7"],
            vec!["kronik", "history", "--operations", "--limit", "0"],
            vec!["kronik", "history", "--operations", "--limit", "1001"],
            vec!["kronik", "history"],
        ] {
            assert!(crate::Cli::try_parse_from(args).is_err());
        }
    }

    /// `audit show`, `blobs list` and `events` build their targets with
    /// `query`: what was not given is left out, the rest keeps its order,
    /// and the values are encoded.
    #[test]
    fn query_leaves_out_what_was_not_given_and_encodes_the_values() {
        assert_eq!(query(&[]), "");
        assert_eq!(query(&[("a", None)]), "");
        assert_eq!(
            query(&[
                ("from", None),
                ("source", Some("actor-native".to_owned())),
                ("after", Some("a b&c=d".to_owned())),
            ]),
            "?source=actor-native&after=a%20b%26c%3Dd"
        );
    }

    /// #320: a `value_enum` flag reaches the API and the rerun command as
    /// the kebab-case name clap derives from its variant, for every
    /// variant of the six enums.
    #[test]
    fn value_enum_flags_send_the_names_clap_derives() {
        fn names<E: clap::ValueEnum>() -> Vec<String> {
            E::value_variants()
                .iter()
                .map(|v| arg_value(v.clone()))
                .collect()
        }
        assert_eq!(names::<InForks>(), ["compute", "recorded"]);
        assert_eq!(
            names::<Delivery>(),
            ["replay-safe", "idempotency-keyed", "unsafe"]
        );
        assert_eq!(names::<ConnectionStateArg>(), ["open", "closed", "all"]);
        assert_eq!(names::<fork::Mode>(), ["isolated", "continuous", "both"]);
        assert_eq!(
            names::<foreign::Isolation>(),
            ["gvisor", "trusted", "microvm"]
        );
        assert_eq!(names::<foreign::ForkMode>(), ["recorded", "sandbox"]);
    }

    /// A file at the repository root, such as docs/reference/cli.md.
    fn repo_doc(relative: &str) -> String {
        let path = format!("{}/../../{relative}", env!("CARGO_MANIFEST_DIR"));
        std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {path}: {e}"))
    }

    /// The text of one `##` section, without the heading.
    fn section<'a>(text: &'a str, heading: &str) -> &'a str {
        let heading_line = format!("\n## {heading}\n");
        let start = text
            .find(&heading_line)
            .unwrap_or_else(|| panic!("missing section {heading}"))
            + heading_line.len();
        let rest = &text[start..];
        rest.find("\n## ").map_or(rest, |end| &rest[..end])
    }

    /// The text with every whitespace run collapsed to one space.
    fn flat(text: &str) -> String {
        text.split_whitespace().collect::<Vec<_>>().join(" ")
    }

    /// Every `name` in backticks, in order.
    fn backticked(text: &str) -> Vec<String> {
        text.split('`')
            .skip(1)
            .step_by(2)
            .map(str::to_owned)
            .collect()
    }

    /// The leaf commands that take `--reason` and `--dry-run`, as
    /// `actors list`. `replay` carries its own `--reason` without a dry run
    /// and `restore`, `upgrade check` and `serve` take only `--dry-run`, so
    /// both flags together mean the command takes Mutation (I12).
    fn mutations() -> BTreeSet<String> {
        let takes = |sub: &clap::Command, flag: &str| {
            sub.get_arguments().any(|a| a.get_long() == Some(flag))
        };
        let mut commands = BTreeSet::new();
        super::schemas::leaves(
            &crate::Cli::command(),
            "",
            &|sub| takes(sub, "reason") && takes(sub, "dry-run"),
            &mut commands,
        );
        commands
    }

    /// #296: the overview names every command that takes Mutation, and no
    /// others, straight from the clap tree instead of a source parser.
    #[test]
    fn overview_names_every_mutation_command_and_no_others() {
        let text = repo_doc("docs/reference/cli.md");
        let list = text
            .find("Every mutation (")
            .and_then(|start| {
                text[start..]
                    .find(") requires `--reason`")
                    .map(|end| &text[start + "Every mutation (".len()..start + end])
            })
            .unwrap_or_else(|| panic!("missing exhaustive mutation overview sentence"));
        let named = backticked(list);
        assert!(
            !named.is_empty() && named.len() == named.iter().collect::<BTreeSet<_>>().len(),
            "overview mutation list is empty or repeated: {named:?}"
        );
        let documented: BTreeSet<String> = named.into_iter().collect();
        let commands = mutations();
        assert_eq!(
            documented,
            commands,
            "overview mutation list differs from commands that take Mutation:\n\
             missing {}\nextra {}",
            commands
                .difference(&documented)
                .cloned()
                .collect::<Vec<_>>()
                .join(", "),
            documented
                .difference(&commands)
                .cloned()
                .collect::<Vec<_>>()
                .join(", "),
        );
    }

    #[test]
    fn secret_delete_help_and_reference_distinguish_disabling_from_erasure() {
        let help = crate::Cli::command()
            .try_get_matches_from(["kronik", "secret", "delete", "--help"])
            .unwrap_err();
        let reference = repo_doc("docs/reference/cli.md");
        let delete = section(&reference, "kronik secret delete");
        for text in [flat(&help.to_string()), flat(delete)] {
            assert!(
                text.contains("every version of a built-in secret"),
                "{text}"
            );
            assert!(
                text.contains("without erasing its encrypted values"),
                "{text}"
            );
            assert!(text.contains("operations.md#secret-retention"), "{text}");
        }
    }

    /// #1521: the daemon registers each webhook once per source, as
    /// `<name>:<source>` (crate::events), and replay looks that name up,
    /// so the documented replay names such a stream, not the bare
    /// configured name the API refuses with "unknown event webhook".
    #[test]
    fn webhook_docs_name_the_streams_that_status_lists() {
        let text = repo_doc("docs/reference/cli.md");
        let status = flat(section(&text, "kronik events webhooks status"));
        let replay = section(&text, "kronik events webhooks replay");
        for body in [status.as_str(), &flat(replay)] {
            assert!(body.contains("`<name>:<source>`"), "{body}");
        }
        let name = replay
            .lines()
            .find_map(|line| line.strip_prefix("kronik events webhooks replay "))
            .and_then(|args| args.split_whitespace().next())
            .unwrap_or_else(|| panic!("no replay example: {replay}"));
        let (configured, source) = name
            .split_once(':')
            .unwrap_or_else(|| panic!("{name} is not <name>:<source>"));
        assert!(kronik_api::tokens::valid_name(configured), "{name}");
        // The streams' sources: shard 0, then each shard above it.
        let shard = (source != "actor-native").then(|| {
            source
                .strip_prefix("actor-")
                .and_then(|s| s.parse::<u32>().ok())
                .filter(|&s| s > 0)
                .unwrap_or_else(|| panic!("{name} names no stream source"))
        });
        let domain =
            kronik_fleet::events::domain(kronik_core::ids::SourcePos::Actor { shard, lsn: 1 });
        assert_eq!(source, domain, "{name}");
    }

    /// `keys wrap` and `keys enroll` name the same sources the parser
    /// accepts.
    #[test]
    fn keys_wrap_synopsis_and_enroll_name_the_same_sources() {
        let text = repo_doc("docs/reference/cli.md");
        let wrap = section(&text, "kronik keys wrap");
        let enroll = section(&text, "kronik keys enroll");
        let synopsis = wrap.trim().lines().next().unwrap();
        assert!(
            synopsis.contains("`kronik keys wrap --source <openbao|aws|gcp|azure|pkcs11>"),
            "{synopsis}"
        );
        let sources = "openbao|aws|gcp|azure|pkcs11";
        assert!(
            flat(enroll).contains(sources),
            "keys enroll names other sources"
        );
        assert!(flat(enroll).contains("`kronik keys wrap --source pkcs11`"));
        let cli = crate::Cli::command();
        let wrap_cmd = cli
            .find_subcommand("keys")
            .and_then(|keys| keys.find_subcommand("wrap"))
            .expect("the keys wrap command");
        let source = wrap_cmd
            .get_arguments()
            .find(|a| a.get_long() == Some("source"))
            .expect("keys wrap --source");
        let accepted: Vec<String> = source
            .get_possible_values()
            .iter()
            .map(|value| value.get_name().to_owned())
            .collect();
        assert_eq!(accepted, ["openbao", "aws", "gcp", "azure", "pkcs11"]);
    }

    #[test]
    fn only_a_mutation_that_could_have_reached_the_daemon_has_an_unknown_outcome() {
        let silent = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = silent.local_addr().unwrap();
        let timeout = std::time::Duration::from_millis(50);
        for (scheme, method, uncertain) in [
            ("http", "GET", false),
            ("https", "PUT", false),
            ("http", "POST", true),
            ("http", "PUT", true),
            ("http", "DELETE", true),
        ] {
            let ctx = Ctx {
                endpoint: Ok(http::Endpoint::parse_url(&format!("{scheme}://{addr}")).unwrap()),
                token: Ok(None),
                json: false,
                explicit_endpoint: true,
            };
            let error = ctx
                .request_within(method, "/", None, None, timeout)
                .unwrap_err()
                .api_error();
            assert_eq!(error.code, ErrorCode::Unavailable, "{error:?}");
            assert_eq!(
                error.message.contains("outcome is unknown"),
                uncertain,
                "{error:?}"
            );
            assert_eq!(
                error.hint.as_deref() == Some(UNKNOWN_OUTCOME_HINT),
                uncertain,
                "{error:?}"
            );
        }
    }

    /// A request that times out says within how long the daemon had to
    /// answer; the streamed GET only says "in time".
    #[test]
    fn a_timeout_names_the_wait_that_was_requested() {
        let endpoint = http::Endpoint::Unix(std::path::PathBuf::from("/none/kronik.sock"));
        let message =
            |timeout: &str| failure_error(&endpoint, http::Failure::Timeout, timeout).message;
        assert_eq!(
            message("in time"),
            "the daemon on /none/kronik.sock did not answer in time"
        );
        assert_eq!(
            message("within 30s"),
            "the daemon on /none/kronik.sock did not answer within 30s"
        );
    }

    /// #321: while a secret is typed the terminal does not echo it, nothing
    /// else about the terminal changes, and dropping the guard restores it.
    #[test]
    fn echo_off_clears_only_the_echo_and_its_drop_restores_the_terminal() {
        let user = openpt(OpenptFlags::RDWR | OpenptFlags::NOCTTY).unwrap();
        grantpt(&user).unwrap();
        unlockpt(&user).unwrap();
        let name = ptsname(&user, Vec::new()).unwrap();
        let tty = rustix::fs::open(&name, OFlags::RDWR, Mode::empty()).unwrap();
        let modes = |t: &Termios| {
            (
                t.input_modes,
                t.output_modes,
                t.control_modes,
                t.local_modes,
            )
        };

        // Not the state a new terminal starts in, so a restore is no coincidence.
        let mut before = tcgetattr(&tty).unwrap();
        before.local_modes |= LocalModes::ECHO;
        before.local_modes -= LocalModes::ICANON;
        tcsetattr(&tty, OptionalActions::Now, &before).unwrap();

        let echo = EchoOff::new(tty.as_fd(), before.clone()).unwrap();
        before.local_modes -= LocalModes::ECHO;
        assert_eq!(modes(&tcgetattr(&tty).unwrap()), modes(&before));
        drop(echo);
        before.local_modes |= LocalModes::ECHO;
        assert_eq!(modes(&tcgetattr(&tty).unwrap()), modes(&before));
    }

    /// #1041: a refusal by the root check says why; a denial by connect(2)
    /// keeps the message and hint it had.
    #[test]
    fn a_root_refusal_shows_its_reason_and_an_os_denial_keeps_its_hint() {
        let endpoint = http::Endpoint::Unix(PathBuf::from("/srv/x/api.sock"));
        let refusal = io::Error::new(
            io::ErrorKind::PermissionDenied,
            "refusing, as root, to connect to the API socket /srv/x/api.sock: the path passes through /srv, which uid 1001 owns",
        );
        let shown = connect_error(&endpoint, &refusal);
        assert_eq!(shown.code, ErrorCode::Unavailable);
        assert_eq!(shown.message, refusal.to_string());
        let hint = shown.hint.unwrap_or_default();
        assert!(
            hint.starts_with("Use a socket on a path that only root controls"),
            "{hint}"
        );

        let denied = io::Error::from_raw_os_error(libc::EACCES);
        let shown = connect_error(&endpoint, &denied);
        assert_eq!(shown.message, "permission denied on /srv/x/api.sock");
        let hint = shown.hint.unwrap_or_default();
        assert!(
            hint.starts_with("Run as root or as a member of the socket's group"),
            "{hint}"
        );
    }
}
