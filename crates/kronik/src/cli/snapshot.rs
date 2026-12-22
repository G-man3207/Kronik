//! `kronik snapshot list`, `kronik snapshot create` and `kronik integrity`
//! (docs/design/m6-storage.md §2, §8). They talk to the daemon: list and
//! integrity need `read`, create needs `operate`.

use std::fmt::Write as _;
use std::process::ExitCode;

use kronik_api::types::{
    IntegrityResponse, SnapshotCreateRequest, SnapshotCreateResponse, SnapshotEntry,
    SnapshotsResponse,
};

use super::render::{field, next, shell_quote, table};
use super::{Ctx, Error, Mutation, reason, units};

#[derive(Debug, clap::Subcommand)]
pub enum SnapshotCommand {
    /// List snapshots of main, newest first.
    List,
    /// Take a snapshot now: state, actor databases and secrets at one LSN.
    Create(CreateArgs),
}

#[derive(Debug, clap::Args)]
pub struct CreateArgs {
    #[command(flatten)]
    mutation: Mutation,
}

pub(super) fn snapshot(ctx: &Ctx, command: SnapshotCommand) -> Result<ExitCode, Error> {
    match command {
        SnapshotCommand::List => list(ctx),
        SnapshotCommand::Create(a) => create(ctx, a),
    }
}

#[derive(Debug, clap::Args)]
pub struct IntegrityArgs {
    /// Hash the log only through this LSN: compare a restored node with
    /// the source's applied LSN (the restored node's first start adds its
    /// `restore` event after it).
    #[arg(long, value_name = "LSN")]
    pub through: Option<u64>,
}

pub(super) fn integrity(ctx: &Ctx, a: IntegrityArgs) -> Result<ExitCode, Error> {
    let path = match a.through {
        Some(t) => format!("/v1/integrity?through={t}"),
        None => "/v1/integrity".to_owned(),
    };
    let body = ctx.get(&path)?;
    let r: IntegrityResponse = ctx.decode(&body)?;
    // Sealed values nobody can read are a failed check, not a detail. A
    // caller without `pii:read` gets the count and no ids (#1518); an older
    // daemon sends the ids and no count.
    let missing = r.keys_missing_count.max(r.keys_missing.len() as u64);
    let status = if missing == 0 {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    };
    if ctx.json {
        ctx.print_raw(&body)?;
        return Ok(status);
    }
    let mut out = String::new();
    let _ = writeln!(out, "Applied LSN   {}", r.applied_lsn);
    let _ = writeln!(out, "State hash    {}", r.state_hash);
    if r.through_lsn != 0 && r.through_lsn != r.applied_lsn {
        let _ = writeln!(
            out,
            "Log hash      {} (through lsn {})",
            r.log_hash, r.through_lsn
        );
    } else {
        let _ = writeln!(out, "Log hash      {}", r.log_hash);
    }
    let _ = writeln!(out, "Log first LSN {}", r.log_first_lsn);
    let _ = writeln!(
        out,
        "Window        {} back from logical time {} (cutoff {})",
        history_label(r.retention_history_ms),
        r.newest_logical_time_ms,
        r.retention_cutoff_ms
    );
    if missing == 0 {
        out.push_str(&next(&["kronik snapshot list".to_owned()]));
    } else {
        let subjects = if r.keys_missing.is_empty() {
            let noun = if missing == 1 { "subject" } else { "subjects" };
            format!("{missing} {noun} (pii:read names them)")
        } else {
            r.keys_missing.join(", ")
        };
        let _ = writeln!(
            out,
            "Keystore      KEYSTORE_INCOMPLETE: no key for the sealed values of {subjects}"
        );
        out.push_str(&next(&["kronik explain KEYSTORE_INCOMPLETE".to_owned()]));
    }
    ctx.print(&out)?;
    Ok(status)
}

fn list(ctx: &Ctx) -> Result<ExitCode, Error> {
    ctx.get_show("/v1/snapshots", |r: SnapshotsResponse| render_list(&r))
}

fn create(ctx: &Ctx, a: CreateArgs) -> Result<ExitCode, Error> {
    let why = reason(&a.mutation)?;
    let body = ctx.post(
        "/v1/snapshots",
        &SnapshotCreateRequest {
            reason: why.to_owned(),
            dry_run: a.mutation.dry_run,
        },
    )?;
    let rerun = format!("kronik snapshot create --reason {}", shell_quote(why));
    ctx.show(&body, |r: SnapshotCreateResponse| render_create(&r, &rerun))
}

fn render_list(r: &SnapshotsResponse) -> String {
    if r.snapshots.is_empty() {
        let mut out = String::from("No snapshots yet.\n");
        out.push_str(&next(&[
            "kronik snapshot create --reason \"...\"".to_owned()
        ]));
        return out;
    }
    let rows = r.snapshots.iter().map(row).collect();
    let mut out = table(
        &[
            "id",
            "lsn",
            "state hash",
            "bytes",
            "reason",
            "shipped",
            "created",
        ],
        rows,
    );
    out.push_str(&next(&[
        "kronik snapshot create --reason \"...\"".to_owned()
    ]));
    out
}

fn row(s: &SnapshotEntry) -> Vec<String> {
    vec![
        s.id.clone(),
        s.lsn.to_string(),
        s.state_hash.clone(),
        units::size(s.bytes),
        s.reason.clone(),
        if s.shipped { "yes" } else { "no" }.to_owned(),
        units::utc(s.created_wall_ms),
    ]
}

/// The retention window in English. Days when they divide evenly; otherwise
/// the shared duration helper (`168h`, `10s`, `0ms`).
fn history_label(ms: u64) -> String {
    const DAY: u64 = 86_400_000;
    if ms >= DAY && ms.is_multiple_of(DAY) {
        let n = ms / DAY;
        if n == 1 {
            "1 day".to_owned()
        } else {
            format!("{n} days")
        }
    } else {
        units::duration(ms)
    }
}

fn render_create(r: &SnapshotCreateResponse, rerun: &str) -> String {
    let mut out = String::new();
    if r.dry_run {
        let _ = writeln!(
            out,
            "Dry run: a snapshot of main at lsn {} would be taken; nothing was written",
            r.lsn
        );
        out.push_str(&next(&[rerun.to_owned()]));
        return out;
    }
    let Some(s) = &r.snapshot else {
        let _ = writeln!(
            out,
            "No snapshot was taken (nothing applied since the last one); applied lsn {}",
            r.lsn
        );
        out.push_str(&next(&["kronik snapshot list".to_owned()]));
        return out;
    };
    let _ = writeln!(out, "Snapshot {} at lsn {}", s.id, s.lsn);
    field(
        &mut out,
        "State hash",
        std::slice::from_ref(&s.state_hash),
        "",
    );
    field(&mut out, "Bytes", &[units::size(s.bytes)], "");
    out.push_str(&next(&["kronik snapshot list".to_owned()]));
    out
}
