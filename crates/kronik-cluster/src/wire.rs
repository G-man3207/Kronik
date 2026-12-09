//! What members send each other and what a replica persists beside its log,
//! in Protobuf through prost's derive (no schema file: neither leaves the
//! cluster, and both carry a version).

use std::path::Path;

use bytes::Bytes;
use kronik_core::env::{Env, OpenMode};

use crate::raft::{Envelope, Index, Membership, Msg, NodeId, Persistent, Term};

/// A Raft group: the metadata group or a shard.
pub type GroupId = u32;
/// The metadata group.
pub const META: GroupId = u32::MAX;

#[derive(Clone, PartialEq, prost::Message)]
pub struct WireMembership {
    #[prost(uint64, tag = "1")]
    pub index: u64,
    #[prost(uint64, repeated, tag = "2")]
    pub voters: Vec<u64>,
    #[prost(uint64, repeated, tag = "3")]
    pub learners: Vec<u64>,
}

/// One Raft message. Which fields mean what depends on `kind`.
#[derive(Clone, PartialEq, prost::Message)]
pub struct WireMessage {
    #[prost(uint32, tag = "1")]
    pub group: u32,
    #[prost(uint64, tag = "2")]
    pub to: u64,
    #[prost(uint64, tag = "3")]
    pub term: u64,
    #[prost(uint32, tag = "4")]
    pub kind: u32,
    /// last_index, prev_index or the replied index. An older leader's
    /// `TimeoutNow` has none, which is 0: its target campaigns as before.
    #[prost(uint64, tag = "5")]
    pub index: u64,
    /// last_term, prev_term, the hint or a heartbeat's commit_term. An older
    /// leader's heartbeat has none, which is 0: it commits only history of
    /// term 0, and its followers take the rest of the commit index from
    /// appends.
    #[prost(uint64, tag = "6")]
    pub term2: u64,
    /// granted, ok or force.
    #[prost(bool, tag = "7")]
    pub flag: bool,
    #[prost(uint64, tag = "8")]
    pub commit: u64,
    #[prost(uint64, repeated, tag = "9")]
    pub terms: Vec<u64>,
    #[prost(message, repeated, tag = "10")]
    pub configs: Vec<WireMembership>,
    /// The envelopes of the entries an append carries.
    #[prost(bytes = "bytes", tag = "11")]
    pub entries: Bytes,
    /// The sender's privacy keystore revision when it sent an append with
    /// entries (0: none): a follower brings its keystore up to it before it
    /// writes them, so a committed sealed value's key is on a majority.
    #[prost(uint64, tag = "12")]
    pub keystore_revision: u64,
    /// The keystore of that revision among those the sender's processes have
    /// opened: the revisions of two are not comparable.
    #[prost(uint64, tag = "13")]
    pub keystore: u64,
    /// An append's probe, echoed in the reply. Zero is every reply: a leader
    /// sets it when it drops a follower's match point, and then ignores a
    /// reply that carries an older one. Absent on a message from an older
    /// member, which is the same as zero.
    #[prost(uint64, tag = "14")]
    pub probe: u64,
    /// The leader's match point for this follower when it sent the append,
    /// echoed in the reply. A refusal of a later index is a follower that
    /// has not caught up; a refusal at or below this point is a follower
    /// that does not have the prefix. Zero is no match point, which is also
    /// an older member that does not set it.
    #[prost(uint64, tag = "15")]
    pub matched: u64,
}

/// Messages from one member to another. The receiver takes the sender from
/// the connection's certificate, never from the frame.
#[derive(Clone, PartialEq, prost::Message)]
pub struct Frame {
    #[prost(uint32, tag = "1")]
    pub version: u32,
    #[prost(message, repeated, tag = "2")]
    pub messages: Vec<WireMessage>,
}

pub const FRAME_VERSION: u32 = 1;
/// The largest `POST /raft` body: one [`kronik_log::MAX_RECORD`] entry, its
/// envelope, and framing. A frame is cut below this. One message still goes
/// when it alone is over it, so a refusal does not take other groups'
/// heartbeats (#1173). A group's append holds such an entry alone (#1413).
pub const RAFT_MAX_BODY: usize =
    kronik_log::MAX_RECORD as usize + kronik_log::ENVELOPE_LEN + (1 << 20);

fn wire_membership(index: Index, m: &Membership) -> WireMembership {
    WireMembership {
        index,
        voters: m.voters.iter().copied().collect(),
        learners: m.learners.iter().copied().collect(),
    }
}

fn membership(w: &WireMembership) -> (Index, Membership) {
    (
        w.index,
        Membership {
            voters: w.voters.iter().copied().collect(),
            learners: w.learners.iter().copied().collect(),
        },
    )
}

pub fn encode(group: GroupId, env: &Envelope, entries: Bytes) -> WireMessage {
    let mut w = WireMessage {
        group,
        to: env.to,
        term: env.term,
        entries,
        ..Default::default()
    };
    match &env.msg {
        Msg::PreVote {
            last_index,
            last_term,
        } => (w.kind, w.index, w.term2) = (1, *last_index, *last_term),
        Msg::PreVoteReply { granted } => (w.kind, w.flag) = (2, *granted),
        Msg::Vote {
            last_index,
            last_term,
            force,
        } => (w.kind, w.index, w.term2, w.flag) = (3, *last_index, *last_term, *force),
        Msg::VoteReply { granted } => (w.kind, w.flag) = (4, *granted),
        Msg::Append {
            prev_index,
            prev_term,
            terms,
            configs,
            commit,
            probe,
            matched,
        } => {
            (w.kind, w.index, w.term2, w.commit) = (5, *prev_index, *prev_term, *commit);
            w.terms = terms.clone();
            w.configs = configs
                .iter()
                .map(|(i, m)| wire_membership(*i, m))
                .collect();
            (w.probe, w.matched) = (*probe, *matched);
        }
        Msg::AppendReply {
            ok,
            index,
            hint,
            probe,
            matched,
        } => {
            (w.kind, w.flag, w.index, w.term2, w.probe, w.matched) =
                (6, *ok, *index, *hint, *probe, *matched);
        }
        Msg::Heartbeat {
            commit,
            commit_term,
        } => (w.kind, w.commit, w.term2) = (7, *commit, *commit_term),
        Msg::HeartbeatReply => w.kind = 8,
        Msg::TimeoutNow { last_index } => (w.kind, w.index) = (9, *last_index),
    }
    w
}

/// The envelope `w` carries from `from`, with its entries.
pub fn decode(from: NodeId, w: WireMessage) -> Option<(GroupId, Envelope, Bytes)> {
    let msg = match w.kind {
        1 => Msg::PreVote {
            last_index: w.index,
            last_term: w.term2,
        },
        2 => Msg::PreVoteReply { granted: w.flag },
        3 => Msg::Vote {
            last_index: w.index,
            last_term: w.term2,
            force: w.flag,
        },
        4 => Msg::VoteReply { granted: w.flag },
        5 => Msg::Append {
            prev_index: w.index,
            prev_term: w.term2,
            terms: w.terms,
            configs: w.configs.iter().map(membership).collect(),
            commit: w.commit,
            probe: w.probe,
            matched: w.matched,
        },
        6 => Msg::AppendReply {
            ok: w.flag,
            index: w.index,
            hint: w.term2,
            probe: w.probe,
            matched: w.matched,
        },
        7 => Msg::Heartbeat {
            commit: w.commit,
            commit_term: w.term2,
        },
        8 => Msg::HeartbeatReply,
        9 => Msg::TimeoutNow {
            last_index: w.index,
        },
        _ => return None,
    };
    Some((
        w.group,
        Envelope {
            from,
            to: w.to,
            term: w.term,
            msg,
        },
        w.entries,
    ))
}

#[derive(Clone, PartialEq, prost::Message)]
struct Run {
    #[prost(uint64, tag = "1")]
    index: u64,
    #[prost(uint64, tag = "2")]
    term: u64,
}

#[derive(Clone, PartialEq, prost::Message)]
struct StateFile {
    #[prost(uint64, tag = "1")]
    term: u64,
    /// 0: no vote.
    #[prost(uint64, tag = "2")]
    vote: u64,
    #[prost(message, repeated, tag = "3")]
    runs: Vec<Run>,
    #[prost(message, repeated, tag = "4")]
    configs: Vec<WireMembership>,
    #[prost(uint64, tag = "5")]
    base_index: u64,
    #[prost(uint64, tag = "6")]
    base_term: u64,
}

const STATE_MAGIC: &[u8; 4] = b"KRST";
const STATE_VERSION: u32 = 1;

pub fn encode_state(p: &Persistent) -> Vec<u8> {
    use prost::Message as _;
    let body = StateFile {
        term: p.term,
        vote: p.vote.unwrap_or(0),
        runs: p
            .runs
            .iter()
            .map(|(index, term)| Run {
                index: *index,
                term: *term,
            })
            .collect(),
        configs: p
            .configs
            .iter()
            .map(|(i, m)| wire_membership(*i, m))
            .collect(),
        base_index: p.base.0,
        base_term: p.base.1,
    }
    .encode_to_vec();
    let mut out = Vec::with_capacity(body.len() + 12);
    out.extend_from_slice(STATE_MAGIC);
    out.extend_from_slice(&STATE_VERSION.to_le_bytes());
    out.extend_from_slice(&crc32c::crc32c(&body).to_le_bytes());
    out.extend_from_slice(&body);
    out
}

pub fn decode_state(bytes: &[u8]) -> Result<Persistent, String> {
    use prost::Message as _;
    let (Some(magic), Some(version), Some(crc), Some(body)) = (
        bytes.get(..4),
        bytes.get(4..8),
        bytes.get(8..12),
        bytes.get(12..),
    ) else {
        return Err("raft.state is truncated".into());
    };
    if magic != STATE_MAGIC {
        return Err("raft.state has another format".into());
    }
    let version = u32::from_le_bytes(version.try_into().map_err(|_| "raft.state version")?);
    if version != STATE_VERSION {
        return Err(format!("raft.state has version {version}"));
    }
    let crc = u32::from_le_bytes(crc.try_into().map_err(|_| "raft.state crc")?);
    if crc32c::crc32c(body) != crc {
        return Err("raft.state fails its CRC".into());
    }
    let s = StateFile::decode(body).map_err(|e| format!("raft.state: {e}"))?;
    Ok(Persistent {
        term: s.term,
        vote: (s.vote != 0).then_some(s.vote),
        runs: s.runs.iter().map(|r| (r.index, r.term as Term)).collect(),
        configs: s.configs.iter().map(membership).collect(),
        base: (s.base_index, s.base_term),
    })
}

/// Reads `raft.state`; `None` when there is none.
pub async fn load_state(env: &Env, path: &Path) -> Result<Option<Persistent>, String> {
    if !env
        .fs
        .exists(path.to_path_buf())
        .await
        .map_err(|e| e.to_string())?
    {
        return Ok(None);
    }
    let file = env
        .fs
        .open(path.to_path_buf(), OpenMode::Read)
        .await
        .map_err(|e| e.to_string())?;
    let len = file.len().await.map_err(|e| e.to_string())?;
    let bytes = file
        .read_at(0, len as usize)
        .await
        .map_err(|e| e.to_string())?;
    decode_state(&bytes)
        .map(Some)
        .map_err(|e| format!("STORAGE_CORRUPT: {}: {e}", path.display()))
}

/// Writes `raft.state` durably.
pub async fn save_state(env: &Env, path: &Path, p: &Persistent) -> std::io::Result<()> {
    save_file(env, path, &encode_state(p)).await
}

/// Writes `bytes` to `path` durably: a temporary file, fsynced, renamed over
/// it, and the directory fsynced.
pub async fn save_file(env: &Env, path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let tmp = path.with_extension("tmp");
    let file = env.fs.open(tmp.clone(), OpenMode::ReadWriteCreate).await?;
    file.set_len(0).await?;
    file.write_at(0, Bytes::copy_from_slice(bytes)).await?;
    file.sync_data().await?;
    env.fs.rename(tmp, path.to_path_buf()).await?;
    let dir = path
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| ".".into());
    env.fs.sync_dir(dir).await
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture(name: &str) -> Vec<u8> {
        let path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/v0.6.5")
            .join(format!("{name}.hex"));
        kronik_proto::unhex(std::fs::read_to_string(path).unwrap().trim()).unwrap()
    }

    fn members() -> Membership {
        Membership {
            voters: [1, 2].into(),
            learners: [3].into(),
        }
    }

    /// Every kind of message, with the fields a v0.6.5 member does not set
    /// (0 in its frames) given.
    fn messages(
        probe: u64,
        matched: Index,
        commit_term: Term,
        transfer_index: Index,
    ) -> [(&'static str, Msg); 9] {
        [
            (
                "pre-vote",
                Msg::PreVote {
                    last_index: 4,
                    last_term: 2,
                },
            ),
            ("pre-vote-reply", Msg::PreVoteReply { granted: true }),
            (
                "vote",
                Msg::Vote {
                    last_index: 4,
                    last_term: 2,
                    force: true,
                },
            ),
            ("vote-reply", Msg::VoteReply { granted: true }),
            (
                "append",
                Msg::Append {
                    prev_index: 9,
                    prev_term: 3,
                    terms: vec![5, 5],
                    configs: vec![(11, members())],
                    commit: 8,
                    probe,
                    matched,
                },
            ),
            (
                "append-reply",
                Msg::AppendReply {
                    ok: true,
                    index: 9,
                    hint: 5,
                    probe,
                    matched,
                },
            ),
            (
                "heartbeat",
                Msg::Heartbeat {
                    commit: 7,
                    commit_term,
                },
            ),
            ("heartbeat-reply", Msg::HeartbeatReply),
            (
                "timeout-now",
                Msg::TimeoutNow {
                    last_index: transfer_index,
                },
            ),
        ]
    }

    fn envelope(msg: Msg) -> Envelope {
        Envelope {
            from: 2,
            to: 1,
            term: 5,
            msg,
        }
    }

    #[test]
    fn every_message_survives_the_wire() {
        for (_, msg) in messages(7, 6, 4, 12) {
            let env = envelope(msg);
            let w = encode(7, &env, Bytes::from_static(b"x"));
            let (g, back, entries) = decode(2, w).unwrap();
            assert_eq!((g, &back, &entries[..]), (7, &env, &b"x"[..]));
        }
    }

    #[test]
    fn reads_the_v0_6_5_frames() {
        use kronik_proto::{Record, log::v1 as pb};
        use prost::Message as _;

        let mut entries = Vec::new();
        kronik_log::encode_entry(
            10,
            &Record::ClusterTerm(pb::ClusterTerm {
                term: 5,
                leader: 2,
                wall_time_ms: 123,
            }),
            &mut entries,
        );
        kronik_log::encode_entry(
            11,
            &Record::ClusterConfig(pb::ClusterConfig {
                voters: vec![1, 2],
                learners: vec![3],
            }),
            &mut entries,
        );
        for (name, msg) in messages(0, 0, 0, 0) {
            let frame = Frame::decode(&fixture(&format!("frame-{name}"))[..]).unwrap();
            assert_eq!(frame.version, FRAME_VERSION, "{name}");
            let [w] = <[_; 1]>::try_from(frame.messages).unwrap();
            let (keys, payload) = if matches!(msg, Msg::Append { .. }) {
                ((17, 23), entries.as_slice())
            } else {
                ((0, 0), [].as_slice())
            };
            assert_eq!((w.keystore_revision, w.keystore), keys, "{name}");
            let (group, env, bytes) = decode(2, w).unwrap();
            assert_eq!(
                (group, env, &bytes[..]),
                (7, envelope(msg), payload),
                "{name}"
            );
        }
    }

    #[test]
    fn reads_the_v0_6_5_raft_state() {
        let base = 1 << 32;
        let expected = Persistent {
            term: 9,
            vote: Some(2),
            runs: vec![(base, 7), (base + 10, 9)],
            configs: vec![(base, Membership::voters([1])), (base + 11, members())],
            base: (base, 7),
        };
        let bytes = fixture("raft-state");
        assert_eq!(decode_state(&bytes).unwrap(), expected);
        assert_eq!(decode_state(&encode_state(&expected)).unwrap(), expected);
    }

    #[test]
    fn refuses_another_state_version_or_a_bad_crc() {
        let mut bytes = fixture("raft-state");
        *bytes.last_mut().unwrap() ^= 1;
        assert_eq!(
            decode_state(&bytes).unwrap_err(),
            "raft.state fails its CRC"
        );
        let mut bytes = fixture("raft-state");
        bytes[4..8].copy_from_slice(&2_u32.to_le_bytes());
        assert_eq!(
            decode_state(&bytes).unwrap_err(),
            "raft.state has version 2"
        );
    }
}
