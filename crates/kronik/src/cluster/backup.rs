use std::sync::Arc;
use std::time::Duration;

use anyhow::Context as _;
use kronik_sched::Node;
use kronik_ship::{Remote, cluster};
use serde_json::{Value, json};

use super::{Config, Ctx, unix_ms};

pub(super) struct Backup {
    remote: Remote,
    cluster_id: String,
    shards: u32,
    release: u64,
}

impl Backup {
    pub(super) fn open(config: &Config, id: &str, shards: u32) -> anyhow::Result<Option<Self>> {
        let ship = &config.ship;
        if !ship.enabled || shards == 1 {
            return Ok(None);
        }
        let url = ship.url.as_deref().context("[ship] enabled needs url")?;
        Ok(Some(Self {
            remote: Remote::open(url, ship.endpoint.as_deref())?,
            cluster_id: id.to_owned(),
            shards,
            release: ship.hold_release_bytes(config.log.disk_reserve.0),
        }))
    }

    pub(super) fn start(&self, ctx: &Ctx, node: &Arc<Node>, term: u64) {
        let shard = node.shard();
        let member = ctx.member.clone();
        let data = ctx.data.clone();
        let remote = self.remote.clone();
        let mut manifest = cluster::Manifest {
            version: 1,
            cluster_id: self.cluster_id.clone(),
            shards: self.shards,
            pinned: Vec::new(),
        };
        node.ship_hold().configure(self.release, Duration::ZERO);
        node.ship_hold().set(0, node.env().clock.wall_ms());
        let env = node.env().clone();
        let weak = Arc::downgrade(node);
        drop(node.env().spawn("ship", async move {
            if shard == 0 {
                manifest.pinned = member.committed_pins().await;
                let status = member.status();
                if !status.leads() || status.term != term {
                    return;
                }
            }
            cluster::ship_loop(env, remote, data, manifest, shard, term, weak).await;
        }));
    }

    pub(super) async fn report(&self, status: &mut Value) {
        report(status, Some(&self.remote), &self.cluster_id, self.shards).await;
    }
}

pub(super) async fn report(status: &mut Value, remote: Option<&Remote>, id: &str, shards: u32) {
    let inspection = tokio::time::timeout(Duration::from_secs(10), async {
        let remote = remote.ok_or(())?;
        cluster::inspect(remote, unix_ms()).await.map_err(|_| ())
    })
    .await;
    let message = match inspection {
        Ok(Ok(Some(set))) if set.manifest.cluster_id == id && set.manifest.shards == shards => {
            status["backup"] = json!({
                "version": set.manifest.version,
                "inventory_complete": set.complete(),
                "shards": set.shards,
            });
            if set.shards.iter().any(|s| s.first_lsn > 1) {
                status["backup"]["warning"] =
                    json!("compacted histories: verify causal evidence with restore --dry-run");
            }
            return;
        }
        Ok(Ok(Some(_))) => "the bucket belongs to a different cluster or shard map",
        Ok(Ok(None)) => "no cluster manifest; a legacy backup covers shard 0 only",
        Ok(Err(_)) => "cannot verify the cluster backup; check the store and manifest",
        Err(_) => "checking cluster backup coverage timed out",
    };
    status["backup"] = json!({
        "version": 1,
        "inventory_complete": false,
        "error": message,
        "shards": [],
    });
}
