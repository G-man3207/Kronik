#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::disallowed_methods,
    reason = "test harness code"
)]

mod common;
#[path = "support/members.rs"]
mod members;
#[path = "../../kronik-sched/tests/common/revocable.rs"]
mod revocable;

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::Engine as _;
use kronik_api::auth::Scope;
use kronik_api::tokens::TokenCopy;
use kronik_cluster::transport::{self, Identity};
use kronik_core::env::Env;
use kronik_core::ids::{ActorRef, TurnId, shard_of};
use kronik_fork::cluster::{ClusterHistory, Point, Start};
use kronik_fork::diff::Mode;
use kronik_fork::privacy::ForkPrivacy;
use kronik_fork::replay::cluster::distributed::{PATH, Pool, Work};
use kronik_fork::{ForkKind, ReplayError};
use kronik_proto::log::v1 as pb;
use kronik_runtime::{CodeStore, PoolSize, build_engine};
use members::{Member, three_members, until};
use serde_json::{Value, json};

fn identity(member: &Member) -> Arc<rustls::ClientConfig> {
    let read =
        |file: &str| std::fs::read_to_string(member.dir.join("data/cluster").join(file)).unwrap();
    transport::client_config(&Identity {
        ca: read("ca.pem"),
        cert: read("node.pem"),
        key: read("node.key"),
    })
    .unwrap()
}

fn guest(name: &str) -> Vec<u8> {
    let guests = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/guests");
    std::fs::read(guests.join(format!("{name}.wasm"))).unwrap()
}

fn inputs(members: &mut [Member]) -> (Value, [u64; 2]) {
    let socket = members[0].dir.join("api.sock");
    until(
        members,
        "the preferred leaders serve two replicated shards",
        |m| {
            let status = m[0].status()?;
            let ready = [0, 1].into_iter().all(|i| {
                let shard = &status["shards"][i];
                shard["leader_member_id"] == i + 1 && shard["local"]["voters"] == json!([1, 2, 3])
            });
            ready.then_some(()).ok_or_else(|| status.to_string())
        },
    );
    for (name, scopes) in [
        ("replayer", json!(["propose", "pii:read"])),
        ("masked", json!(["fork"])),
    ] {
        let token = json!({"name":name, "scopes":scopes, "reason":"test"});
        let (status, _) = common::try_api(&socket, "POST", "/v1/tokens", &token, None).unwrap();
        assert_eq!(status, 200);
    }
    let wasm = base64::engine::general_purpose::STANDARD.encode(guest("counter"));
    let deploy = json!({"wasm_base64":wasm, "reason":"test"});
    let (status, reply) =
        common::try_api(&socket, "POST", "/v1/deployments", &deploy, None).unwrap();
    assert_eq!(status, 200, "{reply}");
    let heads = [0, 1].map(|shard| {
        let actor = (0..)
            .map(|i| ActorRef::new("counter", format!("k{i}")).unwrap())
            .find(|a| shard_of(a, 2) == shard)
            .unwrap();
        let path = format!("/v1/actors/counter/{}/messages", actor.key);
        let input = json!({"name":"increment", "reason":"test"});
        until(
            members,
            "one increment on each shard",
            |_| match common::try_api(&socket, "POST", &path, &input, None) {
                Some((200, reply)) => {
                    let turn = TurnId::parse(reply["turn_id"].as_str().unwrap()).unwrap();
                    assert_eq!(turn.shard, shard);
                    Ok(turn.lsn)
                }
                other => Err(format!("send: {other:?}")),
            },
        )
    });
    let leader = until(members, "both turns committed on all members", |m| {
        for member in m {
            let status = member.status()?;
            if status["metadata"]["leader_member_id"] != 1
                || heads.iter().enumerate().any(|(i, head)| {
                    status["shards"][i]["local"]["commit_index"]
                        .as_u64()
                        .unwrap_or(0)
                        < *head
                })
            {
                return Err(status.to_string());
            }
        }
        m[0].status()
    });
    (leader, heads)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn member_port_replays_the_same_proposal_on_one_or_several_members() {
    let root = tempfile::Builder::new()
        .prefix("kronik-replay-")
        .tempdir_in("/var/tmp")
        .unwrap();
    let mut members = three_members(root.path(), "2", "");
    let (leader, heads) = inputs(&mut members);
    let env = Env::real(tokio::runtime::Handle::current());
    let data = members[0].dir.join("data");
    let history = ClusterHistory {
        env: &env,
        data: &data,
        cluster_id: leader["cluster_id"].as_str().unwrap(),
        shards: 2,
        pinned: &BTreeSet::new(),
        history: Duration::from_secs(7 * 86400),
        privacy: &ForkPrivacy::plain(),
        committed: &|s| heads.get(s as usize).copied(),
    };
    history
        .capture(Start::Window(86_400_000), Point::Head)
        .await
        .unwrap()
        .save(root.path())
        .unwrap();
    let code = CodeStore::new(build_engine(PoolSize::instances(8)).unwrap(), None).unwrap();
    code.add(&guest("counter")).unwrap();
    let (hash, program) = code.add(&guest("counter-step2")).unwrap();
    let proposal = ForkKind {
        hash,
        program,
        schema_version: 0,
    };
    let replay = history
        .reopen(root.path())
        .await
        .unwrap()
        .into_replay(
            "trial",
            &code,
            &[("counter".into(), proposal)],
            None,
            |_| None,
        )
        .unwrap();

    let tokens = Arc::new(TokenCopy::new(data.join("keys/tokens.db")));
    tokens.reload().unwrap();
    let owner = tokens
        .authority("replayer", Scope::Propose, revocable::lease())
        .unwrap();
    let term = leader["metadata"]["local"]["term"].as_u64().unwrap();
    let socket = members[0].dir.join("api.sock");
    let pool = Pool {
        env: &env,
        leader: 1,
        term,
        members: &[1],
        authority: &owner,
        current: &|| {
            common::try_api(&socket, "GET", "/v1/cluster/status", &Value::Null, None).is_some_and(
                |(code, status)| {
                    code == 200
                        && status["metadata"]["leader_member_id"] == 1
                        && status["metadata"]["local"]["term"] == term
                },
            )
        },
    };
    let addresses: BTreeMap<_, _> = leader["members"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| {
            (
                m["member_id"].as_u64().unwrap(),
                m["advertise"].as_str().unwrap(),
            )
        })
        .collect();
    let tls = identity(&members[0]);
    let received = Mutex::new(BTreeMap::new());
    let call = |id, body: Vec<u8>, client| {
        let address = addresses[&id];
        let received = &received;
        async move {
            let work = Work::decode(&body)?;
            let (status, reply) = transport::call(address, client, PATH, body.into())
                .await
                .unwrap();
            if status != 200 {
                return Err(ReplayError::Unavailable(format!("{status}: {reply:?}")));
            }
            assert_eq!(work.member(), id);
            if !work.shards().is_empty() {
                received.lock().unwrap().insert(id, work.shards().to_vec());
            }
            Ok(reply.to_vec())
        }
    };
    let rpc = |id, body| call(id, body, tls.clone());
    let one = replay
        .distributed(&pool, &code, Mode::Both, rpc)
        .await
        .unwrap();
    let workers = Pool {
        members: &[2, 3],
        ..pool
    };
    let two = replay
        .distributed(&workers, &code, Mode::Both, rpc)
        .await
        .unwrap();
    let placement = std::mem::take(&mut *received.lock().unwrap());
    assert_eq!(placement[&1], [0, 1]);
    let mut assigned = [placement[&2].as_slice(), placement[&3].as_slice()];
    assigned.sort_unstable();
    assert_eq!(assigned, [&[0][..], &[1][..]]);
    let (one, two, original, parallel) = (
        one.continuous.unwrap(),
        two.continuous.unwrap(),
        one.isolated.unwrap(),
        two.isolated.unwrap(),
    );
    assert_eq!(
        (one.len(), two.len(), original.len(), parallel.len()),
        (2, 2, 2, 2)
    );
    for (a, b) in one.iter().zip(&two) {
        assert_eq!(a.turns, b.turns);
        assert_eq!(a.store.state_hash().unwrap(), b.store.state_hash().unwrap());
        assert_eq!(b.turns.len(), 1);
        let outcome = b.turns[0].record.outcome.as_ref().unwrap();
        let Some(pb::outcome::Output::Reply(m)) = &outcome.output else {
            panic!("{outcome:?}")
        };
        assert_eq!(
            m.body.as_ref().unwrap().value,
            Some(pb::sealable::Value::Plain(b"2".to_vec()))
        );
    }
    for (a, b) in original.iter().zip(parallel) {
        assert_eq!(a.root, b.root);
        assert_eq!(a.shards, b.shards);
    }
    for (member, shards) in placement {
        eprintln!(
            "member {member} {}: replayed shards {shards:?}; turns and state match",
            addresses[&member]
        );
    }

    let target = Pool {
        members: &[3],
        ..workers
    };
    let wrong = identity(&members[1]);
    let result = replay
        .distributed(&target, &code, Mode::Continuous, |id, body| {
            call(id, body, wrong.clone())
        })
        .await;
    assert!(matches!(result, Err(ReplayError::Unavailable(e)) if e.starts_with("403:")));
    let result = replay
        .distributed(&target, &code, Mode::Continuous, |_, body| rpc(2, body))
        .await;
    assert!(matches!(result, Err(ReplayError::Unavailable(e)) if e.starts_with("403:")));
    let stale = Pool {
        term: term - 1,
        ..target
    };
    let result = replay
        .distributed(&stale, &code, Mode::Continuous, rpc)
        .await;
    assert!(matches!(result, Err(ReplayError::Unavailable(e)) if e.starts_with("409:")));
    let masked = tokens
        .authority("masked", Scope::Fork, revocable::lease())
        .unwrap();
    let limited = Pool {
        authority: &masked,
        ..target
    };
    let result = replay
        .distributed(&limited, &code, Mode::Continuous, rpc)
        .await;
    assert!(matches!(result, Err(ReplayError::Unavailable(e)) if e.starts_with("403:")));
    let (status, _) = common::try_api(
        &socket,
        "POST",
        "/v1/tokens/replayer/revoke",
        &json!({"reason":"test"}),
        None,
    )
    .unwrap();
    assert_eq!(status, 200);
    let result = replay
        .distributed(&pool, &code, Mode::Continuous, rpc)
        .await;
    assert!(matches!(result, Err(ReplayError::Unavailable(e)) if e.starts_with("403:")));
}
