# 0005. Per-actor SQL state: sessions, changesets and one file per actor

- **Status:** Accepted
- **Date:** 2026-10-25
- **Updated:** 2026-12-23 (SQL actor file identity and initialization)

## Current decision

- A turn runs in `SAVEPOINT kronik_turn` with a session, which `end_turn`
  rolls back after capturing the changeset; once the turn record is durable,
  the single LSN-ordered applier replays the DDL, combines the record's
  per-subject changesets and applies that once, aborting on any conflict, and
  sets `_kronik_meta.applied_lsn`, in one savepoint, on the live path and on a
  rebuild (§1; amendment 2026-11-13; amendment 2026-11-19).
- DDL is allowed only in `migrate` and only before the first DML of the
  `migrate` turn; a statement that is both DDL and DML, such as
  `CREATE TABLE … AS SELECT`, is denied; and DDL text is recorded exactly as
  executed and replayed before the turn's changesets, so a `migrate` turn
  whose DDL holds the value of a secret it used or revealed fails (§2;
  amendment 2026-12-20).
- Each connection's VFS clock returns the turn's logical time, which covers
  `datetime/date/time/julianday/strftime`, `unixepoch()`,
  `CURRENT_TIMESTAMP/DATE/TIME` and `DEFAULT CURRENT_TIMESTAMP`, and
  `random()` and `randomblob(N)` draw from ChaCha20 stream 4 of the turn seed
  (§4).
- Every denial returns `sql-error::denied(reason)`, and the deny list covers
  `load_extension()`, `ATTACH`/`DETACH`, `VACUUM` (also `VACUUM INTO`),
  `ANALYZE`, a standalone `REINDEX`,
  `BEGIN`/`COMMIT`/`ROLLBACK`/`SAVEPOINT`/`RELEASE`, TEMP objects,
  `CREATE VIRTUAL TABLE`, `changes()`, `total_changes()`, the `dbstat` table,
  `_kronik*` tables, `UPDATE … SET _subject` and every pragma except a
  read-only allowlist (§5).
- Exceeding the per-actor `max_page_count` (1 GiB / page size) gives
  `too-large`, discards the turn and leaves the state unchanged; a value over
  `SQLITE_LIMIT_LENGTH` (1 MiB) gives `too-large`; each statement's VM steps
  are charged to the turn, and a statement is interrupted with
  `FUEL_EXHAUSTED` once the turn's SQL budget is spent (§5).
- A row's subject is its `_subject` value (new value for INSERT, old value
  for DELETE, looked up by key for an UPDATE), and changes are grouped into
  one changeset per subject, preserving their order (§6).
- Moving a row between subjects is not allowed: an `UPDATE` of `_subject` is
  denied when the statement runs, and a `REPLACE`, or a `DELETE` and an
  `INSERT` of the same key in one turn, that moves the row to another subject
  is detected at the end of the turn and fails it with
  `subjects/move-detected`, while deleting the row in one turn and inserting
  it in a later one moves it (§6).
- Erasure is a recorded erasure operation in the log, not a changeset: the
  host runs `DELETE FROM t WHERE _subject = ?` on every table that has a
  `_subject` column, with guest triggers off, and a rebuild skips the erased
  subject's unreadable changesets and replays the erasure operation (§6).
  Secret scrub also runs with guest triggers off (amendment 2026-12-07).
- A turn that has a default subject may only write tables that have a
  `_subject` column, and a write to any other table fails the turn with
  `subjects/table-without-subject`; turns without a subject may still write
  anywhere; and old rows in tables without `_subject`, or with a NULL
  `_subject`, belong to nobody and survive erasure (§6).
- Each actor's SQL state is one SQLite file at
  `branches/<b>/sql/<first 2 hex of blake3(actor)>/<64 hex>.db`, which
  is derived (I4) and must stay consistent, but not durable, after power loss:
  `_kronik_meta.applied_lsn` sits in the same transaction as the changes, and
  recovery re-applies the log from there (§7).
- Closing a connection does not checkpoint; a database that no record changed
  for a `[retention] snapshot_interval` is checkpointed with
  `wal_checkpoint(TRUNCATE)`, outside the apply lock (§7; amendment
  2026-12-03).
- The engine version does not name the SQLite version: the lockfile of a
  Kronik version pins it, a test pins `kronik_runtime::SQLITE_VERSION` to it,
  and the determinism checks of a SQLite upgrade are tests (§4; amendment
  2026-12-03).

## Context

The brief ("SQL-tillstånd per aktör", M0 spike E) gives every actor its own
SQLite database, owned by the host.

- **Turn mechanism:** a turn's statements run in a savepoint; the session
  extension captures them as a changeset; the savepoint is rolled back; the
  changeset is applied. Production, recovery and replay therefore build the
  database the same way.
- **DDL** is recorded separately and allowed only in `migrate`, before the
  first DML.
- **Determinism:** `random()`, `datetime('now')` and similar follow the
  turn's seed and logical time.
- **Denied:** extensions, `ATTACH`, `VACUUM`, `ANALYZE` and pragmas that
  affect storage.
- **Subjects:** changesets are split per subject via `_subject`.
- **Size:** capped per actor (1 GiB).
- **Open questions:** whether tables without `PRIMARY KEY` can be tracked
  safely, and how the databases are stored.
- **M3 and M6 needs:** forks need every actor's SQL state at the fork LSN;
  isolated replay needs an actor's production state at any LSN in the
  retention window, with a throw-away overlay; snapshots must be consistent;
  privacy-mode erasure must delete a subject's rows physically; the
  simulator opens SQLite in memory (ADR 0004, the `SqliteOpener` seam).

Spike E is the prototype. It uses `rusqlite =0.41.0`
with bundled SQLite 3.54.0 (`libsqlite3-sys =0.39.0`).

- **`SqlActor`** wraps one actor database.
- **`ffi.rs`** is the only module with `unsafe` code.
- **`check`** runs 30 checks. All pass on the development machine (AMD EPYC
  9354P) and on the test VPS (Intel Skylake, 2 vCPUs).
- **`bench`** does the measurements, on real disk (`/var/tmp`, not tmpfs).

## Decision

### 1. The turn mechanism

1. **`begin_turn`** sets the turn's logical time and seed and resets
   `last_insert_rowid()`. It then opens `SAVEPOINT kronik_turn` and a
   session on all tables except `_kronik*`. Rowid tables are tracked (see 3).
2. **Each guest statement:**
   - It is authorized (section 5).
   - It runs inside `SAVEPOINT kronik_stmt`, so a statement that a
     post-check rejects can be undone alone.
   - Its VM steps are added to the turn's SQL fuel.
3. **`end_turn`:**
   - Capture the changeset and split it per subject (section 6).
   - Then `ROLLBACK TO kronik_turn; RELEASE kronik_turn`.
   - If SQLite rolled the whole transaction back itself (`SQLITE_FULL`,
     `INSERT OR ROLLBACK`, `RAISE(ROLLBACK)`), the turn is *poisoned*: later
     SQL calls fail and the turn fails.
4. **The turn record** stores `sql_schema` (the DDL text, in order) and
   `sql_changes` (one `Sealable` changeset per subject).
5. **Apply** happens after the record is durable, in the single LSN-ordered
   applier (ADR 0004). In one savepoint it does three things:
   - replays the DDL;
   - applies the changeset with `sqlite3changeset_apply_v2(...,
     SQLITE_CHANGESETAPPLY_FKNOACTION)`, aborting on any conflict;
   - sets `_kronik_meta.applied_lsn`.

   Details:
   - The live apply was to use the unsplit changeset in one call, and
     rebuilds, forks and replay the per-subject changesets from the log. As
     built, every apply uses the per-subject changesets (see the amendment
     at the end).
   - Triggers are disabled during apply (their effects are already in the
     changeset), but only when the schema has triggers, because toggling the
     flag expires every prepared statement.
   - A conflict during apply means the database is not in the state the log
     says it is: `STORAGE_CORRUPT` on recovery, `REPLAY_DIVERGED` in replay.

**Verified** (`changesets/memory`, `changesets/file`): 60 mixed turns, with
118 inserts, 1,059 updates and 15 deletes in 56 KB of changesets. The
canonical hash (schema plus every row in key order, type-tagged, BLAKE3) of
the savepoint/changeset database equals that of a database built by direct
execution, and equals a clean copy rebuilt from the log. The memory and file
openers give identical hashes. Trigger effects and `ON DELETE CASCADE`
effects rebuild exactly (`apply/triggers-and-cascades`).

### 2. DDL: only in `migrate`, only before the first DML

A changeset is a per-row *net* result at the end of the turn, not an ordered
log. The recorded DDL is replayed as a separate list *before* it. Measured
with DML, then DDL, then DML in one session (`ddl/mid-turn-breaks-rebuild`):

| Mid-turn DDL | Result |
| --- | --- |
| DDL first (`ADD COLUMN`, then `INSERT`) | rebuild == direct |
| `INSERT`, `ADD COLUMN`, `UPDATE` | rebuild == direct (works in 3.54) |
| `INSERT`, `RENAME COLUMN`, `UPDATE` | rebuild == direct (works in 3.54) |
| `UPDATE`, `DROP COLUMN` | `sqlite3session_changeset` fails (`SQLITE_SCHEMA`) |
| `INSERT`, `RENAME TO`, `UPDATE` | `sqlite3session_changeset` fails |
| `INSERT`, `DROP TABLE` + `CREATE TABLE`, `INSERT` | `sqlite3session_changeset` fails |

The rule ensures capture can never fail, and it does not depend on which
`ALTER` variants a given SQLite version can handle. It is enforced through
the authorizer:

- A statement is DDL if it writes to the schema table or uses a
  CREATE/DROP/ALTER action.
- DDL outside `migrate` is denied with `denied("DDL is only allowed in
  migrate")`.
- DDL after the first DML of the `migrate` turn is denied with
  `denied("DDL must come before the first DML statement of the migrate
  turn")`.
- A statement that is both DDL and DML is denied, which covers `CREATE TABLE
  … AS SELECT`.
- DDL text is recorded exactly as executed and replayed before the turn's
  changesets (`ddl/recorded-and-replayed`: `ALTER TABLE … ADD COLUMN … NOT
  NULL DEFAULT`, then `CREATE INDEX`, then DML; the rebuild matches).

### 3. Tables without `PRIMARY KEY`: allowed

`SQLITE_SESSION_OBJCONFIG_ROWID` (SQLite ≥ 3.45) tracks tables without a
primary key as if they had a leading `_rowid_ INTEGER PRIMARY KEY`.

- **With it:** duplicate rows, `INSERT … SELECT`, and `UPDATE`/`DELETE` by
  rowid all rebuild exactly (`rowid/tracked-with-objconfig-rowid`).
- **Without it** (the default), sessions record nothing for such tables,
  and the turn's writes are silently lost (`rowid/ignored-without-it`).

What makes this safe:

- Applies carry explicit rowids.
- `VACUUM`, which could renumber rowids, is denied.
- The canonical hash includes the rowid for tables without a primary key.
- SQLite picks a *random* rowid once `max(rowid)` is `i64::MAX`. Storing
  rowid 9223372036854775807 is therefore denied (detected by an update hook,
  then the statement is undone), which makes that random path unreachable
  (`rowid/max-denied`).

So the brief's condition is met, and `PRIMARY KEY` is not required.

### 4. Determinism of time and randomness

- **`'now'` everywhere.** Each connection gets a clone of the default VFS
  (same I/O, locking and `pAppData`) whose `xCurrentTimeInt64` returns the
  turn's logical time. This covers `datetime/date/time/julianday/strftime`,
  `unixepoch()`, `CURRENT_TIMESTAMP/DATE/TIME` and `DEFAULT
  CURRENT_TIMESTAMP`. SQLite caches the value per statement, and Kronik's
  time is constant per turn anyway. It works for `:memory:` databases too,
  which the simulator needs.
- **`localtime` and `utc` modifiers.** A process-wide alternative
  `localtime()` that calls `gmtime_r`, installed with
  `SQLITE_TESTCTRL_LOCALTIME_FAULT`. Child processes with `TZ=UTC`,
  `Pacific/Kiritimati` and `America/Los_Angeles` produce identical output
  (`determinism/localtime-is-utc`). This is a test-control interface; it is
  acceptable because SQLite is bundled and pinned, and a check runs on every
  SQLite upgrade.
- **`random()` and `randomblob(N)`** are overridden per connection
  (`SQLITE_INNOCUOUS`, so they still work in schema defaults under
  `trusted_schema=OFF`). They draw from ChaCha20 stream 4 of the turn seed;
  streams 0-3 are ADR 0001's. `randomblob` above the length limit gives
  `too-large`.
- **SQLite's global PRNG.** I went through every use of
  `sqlite3_randomness` in 3.54.0 and made each guest-visible one
  unreachable:
  - the random-rowid fallback (section 3);
  - random column-name suffixes once a select has six or more columns with
    the same name. This really is random (two prepares gave `a:3610558715`
    and `a:1169484310`). The statement is prepared a second time whenever a
    result column name ends in `:digits`, and denied if the names differ.
    `CREATE TABLE AS` is denied.
  - FTS5's locale header: virtual tables are denied.
  - temp, vacuum and super-journal file names: `temp_store=MEMORY`, and
    `VACUUM` and `ATTACH` are denied.

  We do *not* seed the PRNG per turn: it is process-global, so seeding it
  would mean a global lock around all guest SQL.
- **Connection history.** `changes()` and `total_changes()` are denied.
  `last_insert_rowid()` is reset at turn start
  (`determinism/last-insert-rowid-turn-local`). `sqlite_offset()` is not
  compiled in. TEMP objects are denied, because they would outlive the turn
  on the connection.
- **Query plans.** `ANALYZE` is denied, `sqlite_stat*` cannot be written,
  and pragmas that affect plans are denied. SQLite is pinned (it is part of
  the engine version, like Wasmtime).
- **Proof:** re-executing the probe turn gives identical results and
  identical changeset bytes; a different seed changes only the random
  values, and a different logical time changes only the time values
  (`determinism/*`).
- **`unsafe`** lives only in `ffi.rs` (about 500 lines; each block has a
  `SAFETY` comment): the time VFS, the localtime override, sessions with
  `OBJCONFIG_ROWID`, `changegroup_add_change`, `changeset_apply_v2`, invert,
  and the `last_insert_rowid` reset. It is allowlisted in M1 as
  `kronik-store::sql::ffi`.

### 5. Deny list, allow list and limits

The pinned SQLite 3.54.0 registration references `walstatFunc` under `SQLITE_ENABLE_FILESTAT`, so `SQLITE_ENABLE_WALSTAT` is paired with it; both SQL diagnostics are denied before actor host/probe bypasses.

The public `FILESTAT` 45 ABI was exercised separately against that exact
amalgamation: borrowed Unix fd `h=4` matched directory-relative `fstatat`, the
builder error/finish/free path worked, and fresh-process `BEGIN IMMEDIATE`
remained `BUSY` before and after the diagnostics, then succeeded after the
parent's rollback. Both diagnostic callbacks returned valid JSON. This was a
bounded C-only immutable-read-only-input check (build/run exit 0, 4.990776 s),
not a Rust FFI, Keystore, guest-authorizer or current-product test.

All checks go through the authorizer unless noted. Every denial returns
`sql-error::denied(reason)`. The 31 denied statements (`deny/list`):

- **Extensions:** `load_extension()` (also disabled at runtime and removed
  from the VFS).
- **Attach:** `ATTACH`/`DETACH`; `SQLITE_LIMIT_ATTACHED` is 0.
- **Storage and plan maintenance:** `VACUUM` and `VACUUM INTO` (detected by
  first keyword, because `VACUUM` is not visible to the authorizer),
  `ANALYZE`, and a standalone `REINDEX`. The `REINDEX` that `CREATE INDEX`
  authorizes internally is allowed.
- **Transactions:** `BEGIN`, `COMMIT`, `ROLLBACK`, `SAVEPOINT` and
  `RELEASE`, so a guest cannot end the host's savepoints.
- **Objects:** TEMP objects (a TEMP table, view, trigger or index), because
  they would outlive the turn on the connection (§4); `CREATE VIRTUAL
  TABLE` (FTS and R-tree are a later decision). A non-TEMP index, view or
  trigger is allowed in `migrate` (§2). A trigger runs on ordinary turns and
  its effects are captured in the changeset, which apply replays with
  triggers off (§1); scrub and erasure run with guest triggers off
  (amendment 2026-12-07).
- **Functions and tables:** `changes()`, `total_changes()`, the `dbstat`
  table, and `_kronik*` tables.
- **Subjects:** `UPDATE … SET _subject`.
- **Pragmas:** every pragma except a read-only allowlist. The table-valued
  `pragma_*` forms go through the same check.
  - Allowed: `table_info`, `table_xinfo`, `table_list`, `index_list`,
    `index_info`, `index_xinfo`, `foreign_key_list`, `foreign_key_check`,
    `collation_list`, `function_list`, `pragma_list` and `compile_options`.
  - Read only (no value): `user_version`, `schema_version`,
    `application_id` and `encoding`.
  - Denied: everything else, including `journal_mode`, `synchronous`,
    `foreign_keys`, `cache_size`, `writable_schema`, `user_version = N` (a
    header field the session cannot capture), `reverse_unordered_selects`,
    `automatic_index` and `page_count`.

Host-fixed connection settings:

- `DEFENSIVE` on, `TRUSTED_SCHEMA` off, `DQS_DML`/`DQS_DDL` off.
- `foreign_keys=ON` (the bundled default), `recursive_triggers=OFF`,
  `temp_store=MEMORY`.
- `SQLITE_LIMIT_WORKER_THREADS=0`, `SQL_LENGTH=1 MiB`, `TRIGGER_DEPTH=32`.

Limits:

- **Size per actor:** `max_page_count` = 1 GiB / page size. Exceeding it
  gives `too-large`, the turn is discarded, and the state is unchanged
  (`limits/size-cap`).
- **Value size:** `SQLITE_LIMIT_LENGTH` = 1 MiB, giving `too-large`
  (`limits/value-size`).
- **CPU:** guest SQL runs in the host, outside Wasm fuel.
  `sqlite3_stmt_status(VM_STEP)` per statement is charged to the turn,
  and a progress handler interrupts a statement once the turn's SQL budget
  is spent, giving `FUEL_EXHAUSTED`. An infinite recursive CTE stopped
  after 2,001,006 VM steps in two runs (`limits/sql-fuel`). VM step counts
  are deterministic for the same SQLite version, data and plan.
- **Memory per statement** has no per-connection limit in SQLite; the VM
  step budget bounds sort and CTE growth indirectly. This remains an open
  item for M31 hardening.

### 6. Per-subject changesets and erasure

- **Splitting.** The row's subject is its `_subject` value (new value for
  INSERT, old value for DELETE). For an UPDATE, whose record carries only
  changed columns, the subject is looked up by key. Tables without
  `_subject` use the turn's default subject. Changes are grouped into one
  changeset per subject with `sqlite3changegroup_add_change`, preserving
  their order. If no changed table has `_subject`, the split is skipped.
- **Moving a row between subjects is not allowed.** An `UPDATE` of
  `_subject` is denied when the statement runs, also an upsert's
  `DO UPDATE SET _subject`. A `REPLACE`, or a `DELETE` and an `INSERT` of
  the same key in one turn, is recorded as one UPDATE whose old values are
  one subject's and new values another's: it is detected at the end of the
  turn, and the turn fails with `subjects/move-detected`. Otherwise the
  moved row's old values (one subject's data) would sit in the other
  subject's changeset. Deleting the row in one turn and inserting it in a
  later one moves it.
- **Verified** by the tests in `crates/kronik-store/src/sql/tests.rs`:
  `subjects_split_one_turn_into_a_changeset_per_row_subject` (one turn with
  default subject `user:1` writes rows for `user:2` and `user:3`, each in
  its own changeset that holds only its rows and applies on its own),
  `subjects_row_subject_wins_over_the_turns_default_subject` (an update and
  a delete of `user:2`'s row in a turn whose default subject is `user:3` go
  to `user:2`) and `subjects_move_detected`. Each of them fails if every row
  is filed under the turn's default subject.
- **Erasure** is a recorded erasure operation in the log, not a changeset,
  because a changeset's old values would be the erased data. The host runs
  `DELETE FROM t WHERE _subject = ?` on every table that has a `_subject`
  column. On rebuild, the erased subject's changesets are unreadable and
  skipped, and the erasure operation is replayed. The result equals the
  live database. Rows that already have a `_subject` value are erased that
  way; this decision does not change that. Verified by
  `crates/kronik-store/tests/sql_subjects.rs`: after one turn wrote rows of
  two subjects and one subject is erased, the other's rows stay, live and
  rebuilt from the log; the changeset that still opens holds nothing of
  the erased subject; and a rebuild that stops before the erasure record
  has no row of it either. In a fork,
  `a_replay_treats_each_row_of_a_turn_under_its_own_subject`
  (`crates/kronik-fork/src/privacy.rs`) checks that a `--no-pii` replay
  pseudonymizes each row under its own subject and that the erased
  subject's row is not in the fork.
- **Tables without `_subject` (decided: option B).** A turn that has a
  default subject may only write tables that have a `_subject` column. A
  write to a table without that column fails the turn with
  `subjects/table-without-subject` and names the table
  (`a_subject_turn_cannot_write_a_table_without_subject_column`). Turns
  without a subject may still write anywhere, so configuration tables stay
  possible. `rows_without_subject_column` stays a no-op because new writes
  are refused. Existing rows written before this decision are not rewritten.
  Old rows in tables without `_subject`, or with a NULL `_subject`, belong
  to nobody and survive erasure. Option A, a host-side row-owner table, is
  not implemented.

### 7. Storage: one SQLite file per actor

- **Path:** `branches/<b>/sql/<first 2 hex of blake3(actor)>/<64 hex>.db`.
  The file name uses the full hash of `kind/key`. Shard directories keep
  directory sizes bounded.
- **Pragmas:** `journal_mode=WAL`, `locking_mode=EXCLUSIVE` (no `-shm`
  file), `synchronous=NORMAL`, `SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE`.
  - The SQL databases are derived (I4). They must stay *consistent* after
    power loss, which WAL commits are, but not *durable*:
    `_kronik_meta.applied_lsn` sits in the same transaction as the changes,
    and recovery re-applies the log from there.
  - Without `NO_CKPT_ON_CLOSE`, every LRU eviction checkpointed and
    fsynced. An LRU miss then cost 4.7 ms at p50 (187 turns/s over 10k
    actors on the development machine), against 0.94 ms with it (1,052 turns/s).
- **Connections** sit in an LRU, sized by file descriptors (2 per open
  actor, db + wal) and memory (`cache_size=-512`). The prototype kept 256.
  The live pool now grows from that floor with the actors it has opened,
  up to the open-file budget (ADR 0156).
- **Footprint:** 24 KiB per actor for the database file, 68 KiB including
  the WAL that stays when there is no checkpoint on close. A periodic
  `wal_checkpoint(TRUNCATE)` of idle actors reclaims the WAL part. 10,000
  actors take 668 MiB and 20,000 files.
- **Rejected: a shared store with renamed tables.** It would mean
  rewriting guest SQL; parsing every statement and isolating actors by name
  is fragile.
- **Deferred: a page-store VFS** that keeps actor pages in a shared store,
  like Durable Objects. It would make snapshots atomic and could version
  pages for forks, but it is a large build. Revisit if actor counts reach
  100k+ or snapshots of many changed actors dominate.

Measured (warm page cache, real disk):

| | Development machine (EPYC 9354P) | Test VPS (Skylake, 2 vCPU) |
| --- | --- | --- |
| Direct execution of a turn (BEGIN; INSERT, UPSERT, DELETE/5; COMMIT), file WAL, p50 | 19 µs | 24 µs |
| Kronik turn, file WAL, p50 (p99) | 220 µs (430 µs) | 326 µs (4.6 ms) |
| - execute in savepoint + session | 32 µs | 48 µs |
| - changeset + split + rollback | 47 µs | 65 µs |
| - apply (DDL, changeset, `applied_lsn`) | 139 µs | 202 µs |
| Kronik turn, in memory, p50 | 170 µs | 280 µs |
| Open + configure an existing actor, p50 | 386 µs | 442 µs |
| First read turn after open | 19 µs | 26 µs |
| Close (no checkpoint) | 35 µs | 46 µs |
| Create a new actor database | 4.8–6.2 ms | 7.0 ms |
| 20,000 turns over 256 actors, LRU 256 (98.7% hits) | 3,346 turns/s | 1,991 turns/s |
| 20,000 turns over 10,000 actors, LRU 256 (2.6% hits) | 1,052 turns/s, p50 0.94 ms | 392 turns/s, p50 2.0 ms |

- **Cost of the brief's approach.** The savepoint/changeset approach costs
  about 10x direct execution per turn (about 200 µs). Most of that is
  `sqlite3changeset_apply`, which re-reads table info and prepares its
  statements on every call. At 3,000 turns/s per core this is well inside
  the brief's targets. If it ever matters, the optimization is our own
  applier that decodes the changeset and runs cached INSERT/UPDATE/DELETE
  statements with old-value checks.
- **Where file-per-actor starts to hurt.** Throughput holds while the
  working set fits in the LRU. It drops to about the cost of one open per
  turn once the working set is much larger: about 1 ms per cold actor on
  the development machine, 2 ms on the VPS. The real limits are file descriptors
  for the LRU and around 70 KiB of disk per actor; the number of actors
  itself is not a limit. Creating 10k actors took 62–70 s, dominated by
  the fsyncs during creation.

### 8. SQL state at an LSN (M3) and snapshots (M6)

- **The building block** is to copy a database, then apply that actor's
  changesets from the log in LSN order. Each database carries its own
  `applied_lsn`, so a copy is self-describing. A per-actor index
  `sql_changes(actor, lsn)` in `state.db` (derived) or the segment footer
  index (actor → offsets) finds the changesets.
- **(a) Fork at L:** take the nearest snapshot S ≤ L. A fork's actor
  database is materialized lazily on first access as a copy of S's file
  plus the actor's changesets in (S, L]. The prototype's fork at 150 =
  snapshot@100 + 50 changesets, equal to production@150
  (`at-lsn/fork-roll-forward`). The cost is linear in the number of
  changesets (110 µs each on the development machine, 241 µs on the VPS, for
  this workload).
- **(b) Isolated replay:**
  - Per actor, keep a *production cursor*: a copy rolled forward
    monotonically through the window. Each production changeset is applied
    once per actor, not once per root input.
  - For a root input at L, roll the cursor to L−1, open `SAVEPOINT
    kronik_overlay`, and run the fork's turn (its own savepoint, session and
    apply nest inside). Diff, then `ROLLBACK TO kronik_overlay`.
  - Verified over 10 root inputs: the fork's state differed as intended,
    and after each rollback the cursor equalled production at L−1
    (`at-lsn/isolated-replay-overlay`). Parallel workers each own a cursor
    for a contiguous LSN range.
- **Near HEAD** (catch-up, short windows): copy HEAD and apply the inverted
  changesets (`sqlite3changeset_invert`; the changesets keep full old
  values) of (L, HEAD] in reverse. 50 inverted changesets from HEAD@200
  gave production@150 (`at-lsn/inverted-from-head`), at 76 µs each on the
  development machine. Inversion cannot cross a `migrate` with DDL; such
  ranges use the snapshot path.
- **(c) Consistent snapshots without pausing the applier** (M6 built exact
  copies instead: amendment 2026-12-04).
  - Copy `state.db` and every SQL database changed since the previous
    snapshot with the backup API (205 µs for a 104 KiB database in memory).
    Unchanged files are hard-linked from the previous snapshot, since
    snapshot files are immutable.
  - The manifest records the snapshot LSN L. Each copy may sit at its own
    `applied_lsn` ≤ L, a "fuzzy" snapshot. Restore rolls each database
    forward from its own `applied_lsn` to L.
  - Verified with copies at 120 and 130 rolled forward to 200: both equal
    the live databases (`at-lsn/fuzzy-snapshot`). Shipping packs the
    changed files into the snapshot archive.
- **(d) Erasure:** see 6. Snapshots taken after an erasure no longer
  contain the rows. Older snapshots and segments become unreadable for the
  subject through key deletion and are resealed by compaction, as the brief
  describes for the rest of state.
- **(e) Simulator:** `MemOpener` opens `:memory:` with the same time VFS.
  The identical code passes the same checks in memory and on files with
  identical hashes. Crash modelling of in-memory SQL databases follows ADR
  0004 (`sqlite3_serialize` images).

### 9. Build: no libclang

rusqlite's `session` feature turns on `libsqlite3-sys/buildtime_bindgen`,
which needs libclang on every build machine (the first build failed with
"Unable to find libclang"). The pre-generated bundled bindings already
declare the session API, so `ffi.rs` calls it directly. The workspace's
`.cargo/config.toml` forces `LIBSQLITE3_FLAGS` to enable `SQLITE_ENABLE_SESSION`,
`SQLITE_ENABLE_PREUPDATE_HOOK`, `SQLITE_ENABLE_FILESTAT` and
`SQLITE_ENABLE_WALSTAT` (§5). Cargo replaces any inherited value rather than
letting it change the bundled SQLite build. The `test` step runs the suite
with `-USQLITE_ENABLE_SESSION` in the environment to check that override.

## Alternatives

- **Executing the statements directly and recording statements instead of
  changesets.** Cheaper per turn (19 µs vs 220 µs), but rebuild would then
  depend on re-executing SQL, including plans and functions. The brief
  chose changesets precisely to remove that dependency. Rejected.
- **Seeding SQLite's PRNG per statement** (`SQLITE_TESTCTRL_PRNG_SEED`)
  under a global lock. It would make every PRNG use deterministic, but it
  serializes all guest SQL in the process. Rejected; the guest-visible uses
  are unreachable instead (4).
- **Overriding the date functions** instead of the VFS clock. That means
  reimplementing every modifier. Rejected.
- **Requiring `PRIMARY KEY` or `WITHOUT ROWID`.** Unnecessary given
  `OBJCONFIG_ROWID` (3). `WITHOUT ROWID` would also break the common
  `INTEGER PRIMARY KEY` auto-id pattern.
- **A shared store** (7): table renaming was rejected; a page-store VFS is
  deferred.
- **rusqlite's `session` feature:** see 9.

## Consequences

- **`kronik-store`** gets a `sql` module modelled on `SqlActor`, with
  `ffi.rs` allowlisted for `unsafe`. Its API: `open(opener, actor)`,
  `begin_turn`, `query`/`execute`, `end_turn -> TurnSql { ddl,
  changesets, vm_steps }`, `apply(turn_sql, lsn, erased)`,
  `erase_subject`, `canonical_hash`.
- **`kronik-proto`:**
  - `SqlChangeset` stays one `Sealable` per subject.
  - `SqlSchemaChange` stays the DDL text.
  - Add an erasure operation for SQL, a recorded `DELETE … WHERE _subject =
    ?` without a changeset.
- **WIT / SDK:** `sql-error::too-large` also covers values over 1 MiB, and
  SQL CPU exhaustion fails the turn with `FUEL_EXHAUSTED`. The SDK should
  document that DDL belongs in `migrate`, that `_subject` cannot be changed,
  and that `changes()` is unavailable (use `execute`'s return value or
  `RETURNING`).
- **M1:**
  - The applier applies SQL changesets in the same LSN-ordered stream as KV
    writes.
  - Per-actor `applied_lsn` lets recovery skip already-applied work.
  - The SQL-fuel conversion (VM steps to fuel units) is chosen together
    with Wasm fuel.
  - `max_page_count` should get a small margin during apply, so an apply
    can never fail where the turn passed.
- **M3:** needs the per-actor changeset index, production cursors and
  overlays as in 8.
- **M6:** fuzzy snapshots and hard links for unchanged actors, as in 8
  (M6 built exact copies instead: amendment 2026-12-04).
- **M8:** the `_subject` gap is decided (6): option B. A turn with a
  default subject cannot write a table that has no `_subject` column.
- **SQLite upgrades** go through `kronik upgrade check`, plus re-running the
  spike's determinism checks: `localtime` test-control, column-name
  randomness, `OBJCONFIG_ROWID`, the authorizer action list.

### Verification

The M0 spike notes are in the project wiki:
https://github.com/G-man3207/Kronik/wiki/Spikes.

## Amendment (2026-11-13): every apply uses the per-subject changesets

§1 had the live apply use the unsplit changeset in one call, and only
rebuilds, forks and replay apply the per-subject changesets from the log. M1
built one path instead (`docs/design/m1-core.md` §7): the applier reads the
turn record and applies its per-subject changesets, one
`sqlite3changeset_apply_v2` call each, live as on a rebuild, so a live apply
and a rebuild cannot differ. The unsplit changeset is not written to the log,
and nothing applies it. The one-call-each part is superseded by the amendment
below.

## Amendment (2026-11-19): one apply sees every subject's changes

Applying each subject's changeset on its own fails a foreign key that
crosses subjects: the child is applied before the parent when its subject
sorts first, and the delete fails the other way. The record is already
durable, so every restart dies on it. Apply now combines those changesets
and applies that once, on the live path and on a rebuild
([ADR 0160](0160-cross-subject-foreign-key-apply.md)). The log is unchanged.

## Amendment (2026-12-03): idle actors give their WAL back, and what pins SQLite

**Idle actors.** The periodic checkpoint that §7 names did not exist (#1117).
Only the retention pass emptied a WAL, of the databases that had not changed
for longer than `history` (7 days;
[m6-storage](../design/m6-storage.md) §5). Now the snapshot task of a node
runs `wal_checkpoint(TRUNCATE)` after each `snapshot_interval` (60 minutes) on
every actor database whose applied LSN is at or below what was applied an
interval before. So an actor gives its WAL back one to two intervals after its
last change.

- The pass takes no apply lock and holds one database at a time. A turn of
  that actor, and the applier if it has a record for it, waits for one
  checkpoint, as in the retention pass.
- A database that a turn has open is left for a later pass, and an error is
  logged and leaves that database as it was: its WAL is part of it.
- A pass is skipped when nothing was applied since the one before it, so an
  idle node does not open its databases every interval. An eviction still does
  not checkpoint (§7).
- The first turn after the pass begins a new WAL, and SQLite syncs its header:
  under `synchronous=NORMAL` the applier waits for that once per actor and
  pass. A burst over 10,000 such actors had 16 to 41 percent fewer turns per
  second than one over actors that kept their WAL
  ([docs/perf.md](../perf.md#the-footprint-of-idle-sql-actors)). An actor that
  has not changed for an interval pays it at most once for that interval.

§7's 68 KiB is an actor of a few small turns. An actor that stays active keeps
more: its WAL is checkpointed by size, at 1,000 pages, and keeps that size, so
from a few hundred turns on it is 4 MiB until the actor is idle.
[docs/perf.md](../perf.md#the-footprint-of-idle-sql-actors) has the figures at
10,000 actors. The two files per actor stay.

**SQLite.** §4 says that SQLite is "part of the engine version". The engine
version, `kronik-<version>+wasmtime-<version>`, does not name it. It covers the
SQLite of a release all the same: a Kronik version has one lockfile, which pins
`libsqlite3-sys` and with it the bundled SQLite, so another SQLite is another
Kronik version, and its `kronik upgrade check` replays with it. Two development
builds of one version with different lockfiles have one engine version, and
nothing at run time tells them apart, as for every other change of the code
between them.

`kronik_runtime::SQLITE_VERSION` records the version beside the engine version.
A test of `kronik-runtime` fails when the linked SQLite is another one, so a
bump of `libsqlite3-sys` cannot pass unnoticed. The determinism checks are
tests of `kronik-store` and fail on their own when SQLite changes under them:

| Check of "SQLite upgrades" | Test |
| --- | --- |
| `localtime` test-control | `localtime_is_utc_in_every_time_zone` |
| column-name randomness | `random_column_names_are_denied` |
| `OBJCONFIG_ROWID` | `a_table_without_a_primary_key_rebuilds_exactly` |
| the authorizer action list | `statements_raise_the_authorizer_actions_they_did`, `an_unknown_authorizer_action_is_denied` |

An upgrade changes the constant after these pass and after the reading that no
test does: the uses of `sqlite3_randomness` (§4), and the functions, pragmas
and virtual tables that the new version adds (§5).

## Amendment (2026-12-04): a snapshot copies every database at the applied LSN

§8 (c) planned fuzzy snapshots: each copy at its own `applied_lsn` ≤ L,
rolled forward to L on restore, with the files of unchanged actors
hard-linked from the previous snapshot. M6 built neither
([the M6 design](../design/m6-storage.md), §2, "Consistency").

`Store::snapshot_to` (`crates/kronik-store/src/snapshot.rs`) reads the
applied LSN L under the store's apply lock, then copies `state.db` and every
actor database with `VACUUM INTO`, each copy under the apply lock and only
while the applied LSN is still L. When an apply has moved it, the pass
deletes its copies and starts again, at most 128 times. So every file of a
snapshot is at exactly L, a restore rolls no copy forward to L, and every
actor database is copied again, changed or not. `VACUUM INTO` copies live
rows only, so pages that an erasure freed never reach a snapshot (M8).
Turns keep running during a snapshot; an apply waits for the copy in
progress.

## Amendment (2026-12-07): a case-variant `_kronik` name

§5 reserves names starting with `_kronik`. The authorizer compared that
prefix as bytes, and the catalog queries used `LIKE`, which folds ASCII
case. `CREATE TABLE "_KRONIK_notes"` was allowed, then left out of scrub,
erasure and the state hash, while the session still recorded its rows.

The prefix is reserved in any ASCII case: create, read, write and rename.
SQLite does not tell the authorizer the new name of a rename, so the
statement is refused if it stores one. A table already stored under another
spelling stays a guest table: the session records it, and scrub, erasure and
the hash include it. `_kronik_meta` and `_kronik_scrubbed` stay internal.
Issue #1276.

## Amendment (2026-12-07): scrub and erasure do not run guest triggers

Apply already disables triggers, because their effects are in the changeset.
Scrub and erasure did not. An `AFTER UPDATE` trigger can insert the old
secret into a table the scan has finished, and an `AFTER DELETE` trigger can
insert an erased row into a table with no `_subject`. Both passes now turn
`SQLITE_DBCONFIG_ENABLE_TRIGGER` off and back on, including when the
statement fails. A rebuild of the erasure runs the same delete, so it does
not copy the row either. Issue #1275.

## Amendment (2026-12-07): a deferred erasure is not a published cut

An erasure applied while an actor's savepoint is open waits for the turn
to end (ADR 0123). Until then the actor file still holds the subject's
rows and its applied LSN trails the erasure. Publishing that pair, or
raising the file's marker to the snapshot LSN, makes replay skip the
erasure and keep the rows. `snapshot_to` and `state_hash` retry until the
deletes have run, or fail; `install` refuses a snapshot whose actor file
is still behind the erasure and still holds the subject. A subject who writes
again after the erasure is not that case. Issue #1277.

## Amendment (2026-12-10): a deferred delete that fails stays queued

When the turn ends and the deferred delete fails, `state.db` already has the
erasure and the actor file still has the rows. The erasure, and the ones
queued after it, stay queued on the connection. They run again before the
next turn of the actor begins and when the retention pass raises idle
actors, each time outside the apply lock as at a turn's end. Until they
succeed, the raise does not stamp that file, so retention keeps the log it
still needs; a snapshot and a state hash wait as for an open turn; and the
pool does not close that connection, because the queue lives only there.
A failure on every try leaves the actor's turns failing and retention
stopped, and a restart replays the record. A rebase switch or a restore that
replaces the file drops the queue: the new file has its own applied LSN, and
the old entry would lower it. Issue #1452.

## Amendment (2026-12-10): a guest table that takes an internal name

SQLite compares names without ASCII case, so a table that v0.6.5 let a guest
create as `"_KRONIK_scrubbed"` or `"_KRONIK_omitted"` is the table every
statement means by `_kronik_scrubbed` or `_kronik_omitted`. The host's
`CREATE TABLE IF NOT EXISTS` was a no-op on it and the insert failed, after
the turn record was durable, so apply failed at every start.

The guest table keeps its name. Renaming it would change the guest schema
outside the log: a rebuild would create it again under the old name, the
state hash of the live actor and of its rebuild would differ (I1), and a
later changeset that names the new table would not apply to the rebuild.
The host keeps its table under the first of `_kronik_scrubbed`,
`_kronik_scrubbed_1`, … stored under exactly that name, or else the first
that no name in the schema matches in any case, and the same for
`_kronik_omitted`. Those names keep the exact `_kronik` prefix, so they stay
out of the session, scrub, erasure and the hash. `_kronik_meta` is created
at the first open, before any guest statement, so only a file Kronik did not
write has another case of it. Opening that file fails with an error that
names the table. Issue #1456.

## Amendment (2026-12-13): the snapshot interval retries a failed deferred delete

The amendment of 2026-12-10 runs a failed deferred delete again before the
actor's next turn and in the raise before a compaction. That raise runs only
after a snapshot is published, and no snapshot is cut while the delete is
queued, so on an actor that took no new turn nothing ran it again until a
restart replayed the record: the subject's rows stayed readable, and every
snapshot and state hash failed, saying that an open turn held the delete.
Every snapshot interval, and the snapshot of a stop, now first runs the
queued deletes of every open actor that no turn or overlay holds, outside
the apply lock as at a turn's end, whether or not a snapshot follows, and
logs one that fails again. A snapshot and a state hash that wait for such a
delete say that it failed, has not committed and is retried; one that waits
for a turn's open savepoint still says to retry once that turn has ended.

A full disk fails the delete, and it can fail the turn's end first: releasing
the turn's savepoint commits, and the commit can need the disk with nothing
left to write. SQLite then leaves the transaction open. The deferred deletes
ran inside it, so they left the queue without committing, the subject index
forgot the actor, and the transaction's rollback brought the rows back:
nothing ran them again, and every snapshot failed. When that release fails,
the turn's end now rolls the transaction back, so the turn still fails, and
the deferred delete runs in a transaction of its own, fails on the full disk
and stays queued for the interval's retry. Nested in an overlay, the release
does not commit. Issue #1662.

## Amendment (2026-12-14) on erasure order after a failed delete

A later erasure on the same actor used to advance the file's applied LSN
past a failed deferred delete. A crash lost the queue and replay skipped
the delete. Retrying it before the crash could instead move the marker
backwards (#1757).

Once the turn ends, any later erasure drains the queue in order before
running its own delete. A failure stops it there. Each delete takes the
greater of the file's applied LSN and the erasure's in the same savepoint.
The caller checkpoints the WAL after releasing the apply lock (ADR 0157).

For files an older writer already stamped past a delete, the subject
index still names the actor (#1562). A returning subject can have the
same index entry (ADR 0123), so deleting every indexed subject with an
erasure would lose new rows. The store checks whether the actor's last
turn predates the erasure or the retained turn index covers the interval
and shows only unsuccessful turns since. A failed turn can itself be the
one that held the delete. A snapshot that still has such rows is refused.

On open, the store repeats those deletes whose markers already cover
the erasure. It checkpoints the actor before removing the index entry.
An actor behind the erasure needs ordinary replay first. An actor ahead
of `state.db` may have newer writes, so the node checks again after replay
has caught up. This uses the existing index and log, with no second
persistent queue.

## Amendment (2026-12-20): views, indexes and triggers under a `_kronik` name

The amendments of 2026-12-07 and 2026-12-10 reserved the prefix for tables
only. A guest could create a view, index or trigger named `_kronik_scrubbed`
or `_kronik_omitted`, and the host took it for its own table. The insert
into the scrub memory then failed after the turn record was durable, so
apply failed at every start, and a delete from `_kronik_omitted` failed an
erasure. A trigger named `"_KRONIK_meta"` failed the next open.

The prefix is reserved, in any ASCII case, for every object a guest can
create: a table, view, index or trigger. An index or trigger on a `_kronik`
table is refused too. The check after a DDL statement reads every object
type. An object a guest created before stays the guest's, as a case-variant
table does: the host's table is the first candidate stored as a table under
exactly that name, or else the first that no name in the schema matches in
any case, and the check of `_kronik_meta` at open reads tables only. Issue
#2133.

## Amendment (2026-12-20): DDL may not hold a secret's value

Secret scrub replaced a used or revealed value in the cells a turn wrote,
not in its DDL, which is recorded and replayed as written. A migration that
revealed a secret could put the value in a table default, a view, a trigger
or an index, and it stayed in the turn record, the actor's schema, snapshots
and backups after the secret was deleted.

When a committed turn used or revealed a secret, scrub first checks its DDL
for the exact bytes of each value it scrubs (4 bytes or more). A statement
that holds one fails the scrub, and with it the turn: the savepoint rolls
back and the record has no schema change. The error names the secret, not
the value. A fork replays the same check.

Rewriting the DDL with the marker and running it again was not chosen: a
marker in a default, a view or an index expression changes what the schema
does. Issue #2134.

## Amendment (2026-12-21): duplicate result names in the SDKs

For `SELECT 1 AS id, 2 AS id`, Rust and Go read `1` by name, TypeScript
and Python read `2`, and Go wrote both keys into JSON (#2388). All four
now take the first exact match, including a NULL, as the two explicit
getters already did. Go writes each name once, in first occurrence order.

Rejecting the query in the host would also break actors that read both
columns by position. The host still returns all columns and still denies
unstable names (§4). Only actors rebuilt with the updated SDKs pick up
the new mapping.

## Amendment (2026-12-21): a snapshot under steady applies

The amendment of 2026-12-04 lets turns run during a snapshot: each copy takes
the apply lock on its own, and a pass whose LSN an apply moved starts again.
Under steady load an apply was nearly always waiting when the copy of
`state.db` released the lock, so every one of the 128 passes failed with
"the applied LSN kept moving during copy". No scheduled snapshot was taken,
and retention, which deletes only segments behind a snapshot, never ran: the
nightly crash test under retention saw no compaction in 60 cycles (#2406).

The first eight passes still release the lock between databases. A later
pass holds it from the LSN read through the copy of the last actor database,
so applies wait for the whole copy once instead of starving it. The hash of
the copies stays off the lock. A deferred SQL erasure still ends a pass, and
the lock is released before the pass waits for it.

## Amendment (2026-12-22): copy a snapshot's SQL actors before their next write

The fallback of 2026-12-21 guaranteed progress by stopping all applies for
the whole copy. With many SQL actors that brought back the pause of #128
and still copied `state.db` up to nine times (#2459).

Instead, under the apply lock, expire ingress at the current mark, copy
`state.db` once and register one copy slot per SQL actor at that LSN. The
snapshot walks the slots. Before applying a batch, a writer fills or waits
for the slots of the actors it can change, including erasures, rebase
copies and idle marker raises. It takes the apply lock again and checks
that a different cut did not start meanwhile. Both paths use the same
committed `VACUUM INTO` copy, under the actor mutex, not the apply lock.
New actors need no copy. An erasure already waiting for a turn still
prevents the cut.

The first write of an actor can pay for its copy. This costs one slot per
actor rather than an open transaction and connection per actor, and keeps
the exact-LSN restore and snapshot format. A copy failure belongs to the
snapshot, never to the durable batch. The snapshot joins every slot even
on failure, before the caller can remove its staging directory.

## Amendment (2026-12-22): pin the state reader at the snapshot cut

Copying `state.db` under the apply lock still stopped all commits for
the largest database (#2558). After ingress expiry and before releasing
the lock, a second connection now starts a read transaction and reads
`applied_lsn`. That read, not `BEGIN`, pins the WAL at the same LSN as
the actor slots. SQLite's online backup copies that view outside both
the apply lock and the live connection's mutex. An in-memory store has
no second connection and still copies under the lock.

`VACUUM INTO` cannot run in that transaction. Instead it compacts the
backup after the reader closes. Only the compact file is published:
shipping the backup itself could include free pages. The private backup
costs one extra `state.db` on disk while compacting. It lives inside the
partial snapshot, so the startup sweep removes it after a crash. A
failed backup still joins the actor copies before cleanup.

Writes can grow the WAL during backup. A truncate for erasure or reseal
would wait for the reader while holding the writer's mutex. It runs
instead when the reader closes, even if the backup failed. Snapshot
workers keep the node's snapshot lock through their file operations even
if their caller stops waiting.

## Amendment (2026-12-23): identify actor files by the full hash

The old readable name replaced punctuation and non-ASCII characters
with `~` and usually kept only eight hex digits of the hash (#2606).
Neither the spelling nor that prefix identifies an actor. A digest alone
fits even with SQLite's journal suffix and cannot be an old name, which
always contains a hyphen.

Only the SQL actors indexed in the same `state.db` can claim old files.
Before opening any live actor, check for shared files, checkpoint each
old WAL, rename the database in its directory and sync that directory.
Record `sql_file_version = 2` in `meta` only after all renames. A retry
can pick up a partly renamed tree. The live opener never falls back to
an old name, even for an actor first seen during recovery.

Older snapshots keep their names and manifest hashes. Replay and
upgrade checks read them in place; a restore converts the staged copy.
File names and the layout marker are not part of the state hash.

## Amendment (2026-12-23): initialize the actor's replay position atomically

The first open creates `_kronik_meta` and inserts `applied_lsn = 0` in one
transaction. Older versions could commit just the table (#2672). Opening
such a file completes the insert only if the table is empty, its original
definition is the only DDL in `sqlite_schema` and the schema version is
still 1. This also rules out a database whose guest tables were dropped.
Otherwise a missing or unreadable marker stops the open: starting at zero
could apply the same changes twice.
