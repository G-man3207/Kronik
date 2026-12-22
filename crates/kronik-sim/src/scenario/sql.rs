use std::sync::Arc;
use std::time::Duration;

use kronik_core::sync::lock;
use kronik_store::Store;
use kronik_store::sql::{MemOpener, SqlPool};
use rusqlite::Connection;
use rusqlite::backup::Backup;
use rusqlite::types::Value;

use super::World;

pub(super) const NOTES: &[u8] = include_bytes!("../../../../tests/guests/notes.wasm");

impl World {
    async fn sql_store(&self) -> Result<Arc<Store>, String> {
        for _ in 0..1_000 {
            if let Some(node) = &self.st().node {
                return Ok(node.store().clone());
            }
            self.sleep(Duration::from_millis(10)).await;
        }
        Err("node did not start within 10 virtual seconds".into())
    }

    pub(super) async fn sql_crashes(
        self: &Arc<Self>,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let mut actors = ["notes/a", "notes/b"];
        if self.work.chance(0.5) {
            actors.swap(0, 1);
        }
        let mut acknowledged: [Vec<Vec<Value>>; 2] = Default::default();
        let mut live = self.sql_store().await?;
        for state_ahead in [true, false] {
            let checkpoint = 1 + self.work.below(3);
            let middle = checkpoint + 1 + self.work.below(3);
            let last = middle + 1 + self.work.below(3);
            let (state_at, actor_at) = if state_ahead {
                (last, [checkpoint, middle])
            } else {
                (checkpoint, [last, middle])
            };
            let mut state = Connection::open_in_memory()?;
            let sql = SqlPool::new(Arc::new(MemOpener), usize::MAX);
            for round in 1..=last {
                for (i, actor) in actors.iter().enumerate() {
                    let id = acknowledged[i].len() as i64 + 1;
                    let note = format!("{actor}-{id}");
                    let reply = self
                        .ask(format!("/{actor}"), &note, note.as_bytes().to_vec())
                        .await;
                    if !matches!(&reply, Some((200, body)) if *body == id.to_string()) {
                        return Err(format!("{note}: expected count {id}, got {reply:?}").into());
                    }
                    self.st().requests += 1;
                    self.event(format!("acknowledged {note}"));
                    acknowledged[i].push(vec![Value::Integer(id), Value::Text(note), Value::Null]);
                    if round == actor_at[i] {
                        let src = live.sql.get(actor)?;
                        let dst = sql.get(actor)?;
                        lock(&dst).copy_from(&lock(&src))?;
                    }
                }
                if round == state_at {
                    Backup::new(live.db().conn(), &mut state)?.run_to_completion(
                        1024,
                        Duration::ZERO,
                        None,
                    )?;
                }
            }
            drop(live);
            self.crash();
            let image = Store::open(state, sql)?;
            let state = image.applied.get();
            let first = lock(image.sql.get(actors[0])?.as_ref()).applied_lsn()?;
            let second = lock(image.sql.get(actors[1])?.as_ref()).applied_lsn()?;
            let positions = format!(
                "state.db={state}, {}={first}, {}={second}",
                actors[0], actors[1]
            );
            let (low, high) = if state_ahead {
                (first, state)
            } else {
                (state, first)
            };
            if !(0 < low && low < second && second < high) {
                return Err(format!("wrong surviving LSN order: {positions}").into());
            }
            self.event(format!("surviving LSNs: {positions}"));
            self.st().store = Some(image);
            self.start_node();
            live = self.sql_store().await?;
            for (actor, expected) in actors.iter().zip(&acknowledged) {
                let db = live.sql.get(actor)?;
                let tables = lock(&db).canonical_rows()?;
                if !matches!(&tables[..], [t] if t.name == "notes" && t.rows == *expected) {
                    return Err(format!(
                        "{actor} after {positions}: expected {expected:?}, got {tables:?}"
                    )
                    .into());
                }
            }
            self.event("recovered every acknowledged note exactly once");
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use crate::scenario::{ScenarioConfig, run};

    #[test]
    fn both_sql_crashes_recover_and_repeat() {
        let seed = 42;
        let simulate = || run(seed, ScenarioConfig::sql_for_seed(seed));
        let first = simulate();
        let second = simulate();
        for report in [&first, &second] {
            assert!(report.ok(), "{:?}", report.violations);
            assert_eq!(report.crashes, 2);
        }
        assert_eq!(first.trace_hash, second.trace_hash);
    }
}
