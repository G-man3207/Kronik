//! The `kronik` binary: the CLI and `serve`.

mod admin;
mod cli;
mod cluster;
mod config;
mod doctor;
mod events;
mod fleet;
mod init;
mod mcp;
mod otel;
mod project;
mod restore;
mod serve;
mod upgrade;

use std::process::ExitCode;
use std::sync::LazyLock;

use clap::{CommandFactory as _, FromArgMatches as _, Parser, Subcommand};
use kronik_log::Stop;
use kronik_runtime::{ENGINE_VERSION, KRONIK_VERSION, WASMTIME_VERSION};

/// Printed by `kronik --version`: the Kronik, Wasmtime and engine versions.
static LONG_VERSION: LazyLock<String> = LazyLock::new(|| {
    format!("{KRONIK_VERSION}\nwasmtime {WASMTIME_VERSION}\nengine {ENGINE_VERSION}")
});

/// A runtime that verifies every change against real production traffic
/// before it goes live.
#[derive(Debug, Parser)]
#[command(
    version = KRONIK_VERSION,
    long_version = LONG_VERSION.as_str(),
    arg_required_else_help = true
)]
struct Cli {
    #[command(flatten)]
    client: cli::Global,
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Run the daemon: the gateway (HTTP) and the API (Unix socket).
    Serve(serve::ServeArgs),
    /// Create an actor project (TypeScript, Rust, Python or Go) with the SDK
    /// vendored.
    Init(project::InitArgs),
    /// Build the actor project into dist/<name>.wasm and check its imports.
    Build(project::BuildArgs),
    /// Run a project in an in-memory node, driven by JSON lines on stdin:
    /// the host of the SDK testkits.
    #[command(hide = true)]
    TestHost(project::TestHostArgs),
    /// Serve MCP on stdio, forwarding to the daemon's MCP endpoint over the
    /// API socket.
    Mcp,
    /// Check what this host can run: gVisor, KVM, cgroups, disk, clock, TLS
    /// and object storage. Needs no daemon; --json for a report.
    Doctor(doctor::DoctorArgs),
    /// Restore a data directory from object storage. Needs no daemon, and
    /// writes no log record.
    Restore(restore::RestoreArgs),
    /// Check this binary against a data directory before switching to it,
    /// or roll a new binary over the members of a cluster.
    #[command(subcommand)]
    Upgrade(upgrade::UpgradeCommand),
    /// Kronik as a cluster of members (M16).
    #[command(subcommand)]
    Cluster(cluster::ClusterCommand),
    /// Maintenance of one member of a cluster (M17).
    #[command(subcommand)]
    Node(cluster::drain::NodeCommand),
    #[command(flatten)]
    Client(cli::Command),
}

fn main() -> ExitCode {
    let code = run();
    // A PKCS#11 exchange that a deadline cancelled is still killing and
    // reaping its helper: exiting first would leave the helper running.
    if !kronik_core::env::real::settle_exchanges(std::time::Duration::from_secs(5)) {
        tracing::warn!("a PKCS#11 helper was still being stopped when kronik exited");
    }
    code
}

fn run() -> ExitCode {
    let matches = Cli::command().get_matches();
    let cli = match Cli::from_arg_matches(&matches) {
        Ok(cli) => cli,
        Err(e) => e.format(&mut Cli::command()).exit(),
    };
    let refused = match &cli.command {
        Command::Serve(_) | Command::Mcp | Command::Client(_) => None,
        Command::Init(_) => cli.client.refuse_remote("init"),
        Command::Build(_) => cli.client.refuse_remote("build"),
        Command::TestHost(_) => cli.client.refuse_remote("test-host"),
        Command::Doctor(_) => cli.client.refuse_remote("doctor"),
        Command::Restore(_) => cli.client.refuse_remote("restore"),
        Command::Upgrade(_) => cli.client.refuse_remote("upgrade"),
        Command::Cluster(_) => cli.client.refuse_remote("cluster"),
        Command::Node(_) => cli.client.refuse_remote("node"),
    };
    if let Some(code) = refused {
        return code;
    }
    let args = match cli.command {
        Command::Serve(args) => args,
        Command::Init(args) => return project::init(args, cli.client.json),
        Command::Build(args) => return project::build(args, cli.client.json),
        Command::TestHost(args) => return project::test_host(args),
        Command::Mcp => return mcp::run(&cli.client),
        Command::Doctor(args) => return doctor::run(args, cli.client.json),
        Command::Restore(args) => return restore::run(args, cli.client.json),
        Command::Upgrade(upgrade::UpgradeCommand::Check(args)) => {
            return upgrade::check(args, cli.client.json);
        }
        Command::Upgrade(upgrade::UpgradeCommand::Roll(args)) => {
            return cluster::roll::run(args, cli.client.json);
        }
        Command::Cluster(command) => return cluster::run(command, cli.client.json),
        Command::Node(command) => return cluster::drain::run(command, cli.client.json),
        Command::Client(command) => return cli::run(command, &cli.client),
    };
    if let Some((init, config, master_key_file)) = matches
        .subcommand_matches("serve")
        .and_then(|serve| args.init_args(serve))
    {
        if let Some(exit) = cli.client.refuse_remote("serve --init") {
            return exit;
        }
        if cli.client.socket.is_some() {
            eprintln!("error: kronik serve --init takes no --socket");
            return ExitCode::from(2);
        }
        return init::run(&init, config, master_key_file, cli.client.json);
    }
    if cli.client.given() {
        eprintln!(
            "error: kronik serve takes none of --socket, --url, --token and --json, which are for the client commands; its own API socket is --api-socket (see kronik serve --help)"
        );
        return ExitCode::from(2);
    }
    let result = serve::run(args);
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            let error = format_args!("{e:#}");
            if e.downcast_ref::<Stop>()
                .is_some_and(Stop::is_lost_leadership)
                || matches!(
                    e.downcast_ref::<kronik_sched::StartError>(),
                    Some(kronik_sched::StartError::Fatal(Stop::LostLeadership(_)))
                )
            {
                tracing::info!(%error, "kronik serve stopped");
            } else {
                tracing::error!(%error, "kronik serve stopped");
            }
            ExitCode::FAILURE
        }
    }
}
