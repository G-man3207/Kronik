//! The `pb::Sealable` values stored in `state.db` (docs/design/m8-privacy.md
//! §6.5, §10): which subjects still have a plain value, and which subject
//! keys the sealed ones need.

use kronik_proto::Record;
use kronik_proto::log::v1 as pb;
use prost::Message as _;
use rusqlite::{Connection, params};

use super::corrupt;
use crate::StoreError;

/// The subject keys sealed values need: (subject, key version), each with
/// one value sealed under it, so a check can try the key on it.
pub type SubjectKeys = std::collections::BTreeMap<(String, u32), pb::Sealed>;

/// Notes `sealed` under (subject, version), keeping a value with
/// ciphertext over a tombstone as the sample.
pub fn note_key(keys: &mut SubjectKeys, subject: &str, sealed: &pb::Sealed) {
    let slot = keys
        .entry((subject.to_owned(), sealed.key_version))
        .or_insert_with(|| sealed.clone());
    if slot.ciphertext.is_empty() && !sealed.ciphertext.is_empty() {
        *slot = sealed.clone();
    }
}

/// Notes every sealed value in `s`.
pub fn note_sealed(keys: &mut SubjectKeys) -> impl FnMut(&mut pb::Sealable) + '_ {
    |s: &mut pb::Sealable| {
        if let (Some(subject), Some(pb::sealable::Value::Sealed(x))) = (&s.subject, &s.value) {
            note_key(keys, subject, x);
        }
    }
}

pub(super) fn plain_subject(value: Option<&pb::Sealable>) -> Option<&str> {
    value.filter(|v| v.plain().is_some())?.subject.as_deref()
}

pub(super) fn update_effect(
    conn: &Connection,
    id: &str,
    ordinal: impl rusqlite::ToSql,
    effect: &pb::EffectRecord,
) -> Result<(), StoreError> {
    conn.prepare_cached(
        "UPDATE open_effects SET record = ?3, request_subject = ?4, response_subject = ?5 \
         WHERE execution_id = ?1 AND ordinal = ?2",
    )?
    .execute(params![
        id,
        ordinal,
        effect.encode_to_vec(),
        plain_subject(effect.request.as_ref()),
        plain_subject(effect.response.as_ref())
    ])?;
    Ok(())
}

pub(super) fn index_effects(conn: &Connection, refill: bool) -> Result<(), StoreError> {
    let has: bool = conn.query_row(
        "SELECT count(*) > 0 FROM pragma_table_info('open_effects') WHERE name = 'request_subject'",
        [],
        |r| r.get(0),
    )?;
    let tx = conn.unchecked_transaction()?;
    if !has {
        tx.execute_batch(
            "ALTER TABLE open_effects ADD COLUMN request_subject TEXT;
             ALTER TABLE open_effects ADD COLUMN response_subject TEXT;",
        )?;
    }
    if !has || refill {
        let mut st = tx.prepare("SELECT execution_id, ordinal, record FROM open_effects")?;
        let mut rows = st.query([])?;
        while let Some(row) = rows.next()? {
            let bytes: Vec<u8> = row.get(2)?;
            let effect: pb::EffectRecord = super::decode(&bytes, "open effect")?;
            tx.execute(
                "UPDATE open_effects SET request_subject = ?3, response_subject = ?4 \
                 WHERE execution_id = ?1 AND ordinal = ?2",
                params![
                    row.get::<_, String>(0)?,
                    row.get::<_, i64>(1)?,
                    plain_subject(effect.request.as_ref()),
                    plain_subject(effect.response.as_ref())
                ],
            )?;
        }
    }
    tx.execute_batch(
        "CREATE INDEX IF NOT EXISTS plain_requests ON open_effects (request_subject)
           WHERE request_subject IS NOT NULL;
         CREATE INDEX IF NOT EXISTS plain_responses ON open_effects (response_subject)
           WHERE response_subject IS NOT NULL;",
    )?;
    tx.commit()?;
    Ok(())
}

/// The state tables whose rows hold a `pb::Sealable`, and the name a
/// decode error reports for each.
const STORED_SEALABLES: [(&str, &str); 6] = [
    (
        "SELECT outcome FROM deliveries WHERE outcome IS NOT NULL",
        "outcome",
    ),
    ("SELECT outcome FROM ingress_keys", "outcome"),
    ("SELECT input FROM mailbox", "input"),
    ("SELECT input FROM dead_letters", "input"),
    ("SELECT msg FROM timers", "message"),
    ("SELECT record FROM open_effects", "effect"),
];

/// Visits every `pb::Sealable` stored in the rows of `tables`.
fn each_stored_sealable(
    conn: &Connection,
    tables: &[(&str, &str)],
    subject: Option<&str>,
    f: kronik_proto::sealables::Visit<'_>,
) -> Result<(), StoreError> {
    use kronik_proto::sealables;
    for &(sql, what) in tables {
        let mut st = conn.prepare_cached(sql)?;
        let mut q = st.query(rusqlite::params_from_iter(subject))?;
        while let Some(r) = q.next()? {
            let b: Vec<u8> = r.get(0)?;
            let bad = |e: prost::DecodeError| corrupt(format!("a stored {what}: {e}"));
            match what {
                "outcome" => sealables::outcome_mut(
                    Some(&mut pb::Outcome::decode(b.as_slice()).map_err(bad)?),
                    f,
                ),
                "input" => sealables::input_mut(
                    Some(&mut pb::Input::decode(b.as_slice()).map_err(bad)?),
                    f,
                ),
                "message" => sealables::message_mut(
                    Some(&mut pb::Message::decode(b.as_slice()).map_err(bad)?),
                    f,
                ),
                "approval" => sealables::record_mut(
                    &mut Record::Approval(pb::Approval::decode(b.as_slice()).map_err(bad)?),
                    f,
                ),
                _ => sealables::effect_mut(
                    &mut pb::EffectRecord::decode(b.as_slice()).map_err(bad)?,
                    f,
                ),
            }
        }
    }
    Ok(())
}

const SUBJECT_ROWS: [(&str, &str); 5] = [
    (
        "SELECT outcome FROM deliveries WHERE subject = ?1 AND outcome IS NOT NULL",
        "outcome",
    ),
    (
        "SELECT outcome FROM ingress_keys WHERE subject = ?1",
        "outcome",
    ),
    ("SELECT input FROM mailbox WHERE subject = ?1", "input"),
    ("SELECT input FROM dead_letters WHERE subject = ?1", "input"),
    ("SELECT msg FROM timers WHERE subject = ?1", "message"),
];

impl super::StateDb {
    /// Erased subjects with plaintext in the retained log or current stored values.
    pub fn pending_plain(
        &self,
        erased: &std::collections::HashSet<String>,
    ) -> Result<std::collections::HashSet<String>, StoreError> {
        let mut pending = std::collections::HashSet::new();
        let mut indexed = self.conn.prepare_cached(
            "SELECT EXISTS(SELECT 1 FROM plain_log WHERE subject = ?1) \
             OR EXISTS(SELECT 1 FROM kv WHERE subject = ?1 AND NOT sealed) \
             OR EXISTS(SELECT 1 FROM open_effects WHERE request_subject = ?1) \
             OR EXISTS(SELECT 1 FROM open_effects WHERE response_subject = ?1)",
        )?;
        for subject in erased {
            let mut found: bool = indexed.query_row([subject], |r| r.get(0))?;
            if !found {
                each_stored_sealable(&self.conn, &SUBJECT_ROWS, Some(subject), &mut |s| {
                    found |= plain_subject(Some(s)) == Some(subject);
                })?;
            }
            if found {
                pending.insert(subject.clone());
            }
        }
        Ok(pending)
    }
}

/// Every subject that still has a plain value in this state database:
/// written in `off` mode and not resealed since (docs/design/m8-privacy.md
/// §6.5, §8). The user data a reseal fixes, and an erasure deletes or
/// tombstones: kv values, queued timer and message bodies, saved call and
/// ingress responses, dead-letter inputs, and the recorded effects of turns
/// still open. This full scan is independent of the subject indexes used
/// by [`super::StateDb::pending_plain`].
pub fn plain_subjects(conn: &Connection) -> Result<std::collections::BTreeSet<String>, StoreError> {
    let mut out = std::collections::BTreeSet::new();
    let mut st =
        conn.prepare("SELECT DISTINCT subject FROM kv WHERE NOT sealed AND subject IS NOT NULL")?;
    for s in st.query_map([], |r| r.get::<_, String>(0))? {
        out.insert(s?);
    }
    let mut note = |s: &mut pb::Sealable| {
        if let (Some(subject), Some(pb::sealable::Value::Plain(_))) = (&s.subject, &s.value) {
            out.insert(subject.clone());
        }
    };
    each_stored_sealable(conn, &STORED_SEALABLES, None, &mut note)?;
    Ok(out)
}

/// Every subject key that a sealed value in this state database needs: kv
/// values, call outcomes, saved responses, mailbox and dead-letter inputs,
/// timer messages, open effects and protected approval identities. A restore checks them against the
/// keystore it installs, and `kronik integrity` against the live one
/// (m8-privacy §10).
pub fn sealed_keys(conn: &Connection) -> Result<SubjectKeys, StoreError> {
    let mut keys = SubjectKeys::new();
    let mut st =
        conn.prepare("SELECT subject, value FROM kv WHERE sealed AND subject IS NOT NULL")?;
    let mut q = st.query([])?;
    while let Some(r) = q.next()? {
        let subject: String = r.get(0)?;
        let bytes: Vec<u8> = r.get(1)?;
        let s = pb::Sealed::decode(bytes.as_slice())
            .map_err(|e| corrupt(format!("a sealed state value: {e}")))?;
        note_key(&mut keys, &subject, &s);
    }
    {
        let mut f = note_sealed(&mut keys);
        each_stored_sealable(conn, &STORED_SEALABLES, None, &mut f)?;
        each_stored_sealable(
            conn,
            &[("SELECT record FROM approvals", "approval")],
            None,
            &mut f,
        )?;
    }
    Ok(keys)
}
