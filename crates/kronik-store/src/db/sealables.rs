//! The `pb::Sealable` values stored in `state.db` (docs/design/m8-privacy.md
//! §6.5, §10): which subjects still have a plain value, and which subject
//! keys the sealed ones need.

use kronik_proto::Record;
use kronik_proto::log::v1 as pb;
use prost::Message as _;
use rusqlite::Connection;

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
    f: kronik_proto::sealables::Visit<'_>,
) -> Result<(), StoreError> {
    use kronik_proto::sealables;
    for &(sql, what) in tables {
        let mut st = conn.prepare(sql)?;
        let mut q = st.query([])?;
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

/// Every subject that still has a plain value in this state database:
/// written in `off` mode and not resealed since (docs/design/m8-privacy.md
/// §6.5, §8). The user data a reseal fixes, and an erasure deletes or
/// tombstones: kv values, queued timer and message bodies, saved call and
/// ingress responses, dead-letter inputs, and the recorded effects of turns
/// still open. `privacy status` counts an erasure as pending while its
/// subject has one here, as it does for one in the log (issue #31).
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
    each_stored_sealable(conn, &STORED_SEALABLES, &mut note)?;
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
        each_stored_sealable(conn, &STORED_SEALABLES, &mut f)?;
        each_stored_sealable(
            conn,
            &[("SELECT record FROM approvals", "approval")],
            &mut f,
        )?;
    }
    Ok(keys)
}
