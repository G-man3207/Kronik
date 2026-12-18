//! Native event startup uses the same M28 streams, actual Node and immutable M23 signer.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use kronik_core::authority::AuthLease;
use kronik_core::error::{ApiError, ErrorCode};
use kronik_core::ids::SourcePos;
use kronik_fleet::{
    events::Identity,
    webhook::{Resolver, SecretVersion, Settings, Webhook},
};
use kronik_otel::{
    audit::{Keys, Mapper},
    cursor::{Cursors, Entry},
    follow::{self, Options, Stream},
};
use kronik_proto::log::v1 as pb;
use kronik_sched::Node;

/// Each webhook gets a stream of each source the event feed has: the node's
/// own log, and (M16) each shard above 0 of a cluster's, with a cursor of
/// its own, made here with this node's keys and secrets as the feed's pages
/// of that shard are (ADR 0176). The cursors are this member's: another one
/// that led shard 0 before can have left events undelivered, so a stream
/// without a cursor starts at LSN 0 on a cluster, shard 0's too, and what
/// retention deleted is a gap (#1996).
pub async fn start(
    node: Arc<Node>,
    installation: &str,
    config: &crate::config::Events,
    cursors: Arc<Cursors>,
    execution: AuthLease,
    shards: Option<Arc<dyn kronik_api::ApiShards>>,
) -> Result<BTreeMap<String, (Option<u32>, Arc<Stream>)>, ApiError> {
    execution.check()?;
    if config.webhook.len() > 64 {
        return Err(ApiError::new(
            ErrorCode::BadRequest,
            "at most 64 event webhooks may start per shard",
        ));
    }
    let identity = Identity {
        installation: installation.into(),
        branch: node.branch().into(),
    };
    identity.validate().map_err(config_error)?;
    let count = shards.as_ref().map_or(1, |shards| shards.count());
    let sources: Vec<Option<u32>> = std::iter::once(None).chain((1..count).map(Some)).collect();
    for &shard in &sources {
        kronik_fleet::events::ResumeCursor::new(identity.clone())
            .rewind(kronik_fleet::events::Position {
                source: SourcePos::Actor { shard, lsn: 1 },
                subindex: 0,
            })
            .map_err(config_error)?;
    }
    let mut streams = BTreeMap::new();
    let mapper = Arc::new(Mapper {
        keys: Keys::Omit,
        sealer: node.sealer().clone(),
        branch: node.branch().into(),
    });
    let signer = signer(node.clone());
    let initialized: Result<(), ApiError> = async {
        for webhook in &config.webhook {
            kronik_fleet::webhook::validate_url(&webhook.url).map_err(|_| {
                config_error("event webhook endpoint is invalid")
                    .with_hint("Use HTTPS or loopback HTTP without credentials or fragments.")
            })?;
            let committed = node
                .secret_identity(node.branch(), &webhook.secret, webhook.version)
                .await?;
            let secret = pin_version(node.branch(), committed)?;
            for &shard in &sources {
                let domain = kronik_fleet::events::domain(SourcePos::Actor { shard, lsn: 1 });
                let public_name = format!("{}:{domain}", webhook.name);
                if streams.contains_key(&public_name) {
                    return Err(ApiError::new(
                        ErrorCode::BadRequest,
                        "event webhook names must be unique",
                    ));
                }
                let label = format!("events-{}:{domain}", webhook.name);
                if label.len() > 128 {
                    return Err(config_error("event webhook stream identity is too long"));
                }
                let name: Arc<str> = label.into();
                // Another shard's log is followed from its start: its
                // retention shows in the first batch, as a gap.
                let first = match (shard, node.storage_config()) {
                    (None, Some(storage)) if !node.is_cluster_member() => {
                        node.log_first(storage)?
                    }
                    _ => 1,
                };
                let cursor = cursors
                    .get(name.as_ref())
                    .map_or(first.saturating_sub(1), |entry| entry.lsn);
                let stream = Stream::new(
                    name,
                    true,
                    kronik_otel::http::scheme_host(&webhook.url),
                    cursor,
                    cursors.clone(),
                );
                // The initial cursor is checked against this node's log, so
                // another shard's starts at 0; one it already has stays.
                let initial = if shard.is_none() { cursor } else { 0 };
                stream
                    .initialize_native_cursor(
                        &node,
                        Entry {
                            lsn: initial,
                            ..Entry::default()
                        },
                        execution.clone(),
                    )
                    .await?;
                let (factory_node, factory_mapper, factory_identity) =
                    (node.clone(), mapper.clone(), identity.clone());
                let (factory_stream, factory_cursors, factory_signer) =
                    (stream.clone(), cursors.clone(), signer.clone());
                let factory_execution = execution.clone();
                let settings = Settings {
                    url: webhook.url.clone(),
                    secret: secret.clone(),
                };
                let make = move |_entry| {
                    Webhook::open(
                        factory_node.clone(),
                        factory_mapper.clone(),
                        factory_identity.clone(),
                        shard,
                        factory_stream.clone(),
                        factory_cursors.clone(),
                        settings.clone(),
                        factory_signer.clone(),
                        factory_execution.clone(),
                    )
                };
                let log = shard.zip(shards.clone()).map(|(shard, shards)| {
                    Arc::new(kronik_api::events::ShardSource { shards, shard })
                        as Arc<dyn follow::ShardLog>
                });
                stream.own_task(node.env().spawn(
                    "events-webhook",
                    follow::supervise(
                        node.clone(),
                        log,
                        stream.clone(),
                        Options {
                            batch: 1,
                            interval: Duration::from_millis(100),
                        },
                        make,
                        execution.clone(),
                    ),
                ));
                streams.insert(public_name, (shard, stream));
            }
        }
        Ok(())
    }
    .await;
    if let Err(mut error) = initialized {
        for (_, stream) in streams.into_values() {
            if let Err(cleanup) = stream.stop_and_join().await {
                error.message.push_str("; cleanup ");
                error.message.push_str(cleanup.code.as_str());
                error.message.push_str(": ");
                error.message.push_str(&cleanup.message);
            }
        }
        return Err(error);
    }
    Ok(streams)
}

pub(crate) async fn start_native(
    node: Arc<Node>,
    installation: &str,
    config: &crate::config::Events,
    cursors: Arc<Cursors>,
    execution: AuthLease,
    shards: Option<Arc<dyn kronik_api::ApiShards>>,
) -> Result<(Arc<kronik_api::events::Events>, Vec<Arc<Stream>>), ApiError> {
    let streams = start(
        node.clone(),
        installation,
        config,
        cursors,
        execution,
        shards.clone(),
    )
    .await?;
    let identity = Identity {
        installation: installation.to_owned(),
        branch: node.branch().to_owned(),
    };
    match kronik_api::events::Events::native(identity, node) {
        Ok(events) => {
            let mut events = events.with_webhooks(streams.clone());
            if let Some(shards) = shards {
                events = events.with_shards(shards);
            }
            // `kronik export status` and `kronik doctor` measure an export's
            // lag against this node's log: another shard's stream shows in
            // the webhooks' status only, with its shard.
            let native = streams.into_values().filter(|(shard, _)| shard.is_none());
            Ok((Arc::new(events), native.map(|(_, stream)| stream).collect()))
        }
        Err(mut error) => {
            for (_, stream) in streams.into_values() {
                if let Err(cleanup) = stream.stop_and_join().await {
                    error.message.push_str("; cleanup ");
                    error.message.push_str(cleanup.code.as_str());
                    error.message.push_str(": ");
                    error.message.push_str(&cleanup.message);
                }
            }
            Err(error)
        }
    }
}

pub(crate) fn signer(node: Arc<Node>) -> Arc<Resolver> {
    Arc::new(move |pin, message, original| {
        let node = node.clone();
        Box::pin(async move {
            let expected = expected_version(&pin);
            node.secret_hmac(&pin.branch, &expected, &message, original)
                .await
                .map_err(|error| error.code.as_str().to_owned())
        })
    })
}

fn config_error(message: impl Into<String>) -> ApiError {
    ApiError::new(ErrorCode::BadRequest, message)
}

pub(crate) fn pin_version(
    branch: &str,
    version: pb::SecretVersion,
) -> Result<SecretVersion, ApiError> {
    let version_hash: [u8; 16] = version.version_hash.try_into().map_err(|_| {
        ApiError::new(
            ErrorCode::SecretUnavailable,
            "secret version identity is invalid",
        )
    })?;
    Ok(SecretVersion {
        name: version.name,
        version: version.version,
        branch: branch.into(),
        version_hash,
        hash_revision: version.hash_revision,
        backend: version.backend,
        binding: version.binding,
        reference: version.r#ref,
        canonical_ref: version.canonical_ref,
        link_generation: version.link_generation,
        source_version: version.source_version,
    })
}

fn expected_version(pin: &SecretVersion) -> pb::SecretVersion {
    pb::SecretVersion {
        name: pin.name.clone(),
        version: pin.version,
        version_hash: pin.version_hash.to_vec(),
        hash_revision: pin.hash_revision,
        backend: pin.backend.clone(),
        binding: pin.binding.clone(),
        r#ref: pin.reference.clone(),
        canonical_ref: pin.canonical_ref.clone(),
        link_generation: pin.link_generation,
        source_version: pin.source_version.clone(),
        phase: pb::secret_version::Phase::Active as i32,
        deleted: false,
        audit: None,
        epoch: 0,
        superseded: false,
    }
}
