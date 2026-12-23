//! Reconcile lost calls on the callee's actor queue. Only a durable fence
//! can turn a missing delivery into a decision that the call did not run.

use super::*;
use pb::call_receipt::State;

pub(in crate::node) struct CallProbe {
    id: String,
    epoch: u64,
    reply: oneshot::Sender<RemoteDone>,
}

#[derive(Default)]
struct Recovery {
    through: Lsn,
    pending: BTreeMap<u32, Vec<Pending>>,
}

struct Pending {
    callee: ActorRef,
    id: String,
    compensation: String,
    previous: Lsn,
}

impl Pending {
    fn job(&self, rebase_epoch: u64) -> RemoteJob {
        RemoteJob {
            to: Some(self.callee.to_pb()),
            probe_call: self.id.clone(),
            probe_compensation: self.compensation.clone(),
            rebase_epoch,
            ..Default::default()
        }
    }

    fn accepts(&self, shard: u32, r: &pb::CallReceipt) -> bool {
        r.shard == shard
            && r.lsn > self.previous
            && r.call_message_id == self.id
            && r.callee
                .as_ref()
                .is_some_and(|a| a.kind == self.callee.kind && a.key == self.callee.key)
            && match r.state() {
                State::NotRun | State::Committed | State::Failed => self.compensation.is_empty(),
                State::Compensated | State::DeadLetter => !self.compensation.is_empty(),
                _ => false,
            }
    }
}

impl Node {
    fn probe_result(
        &self,
        actor: &ActorRef,
        id: &str,
        compensation: &str,
    ) -> Result<RemoteDone, ApiError> {
        let result = self
            .store
            .db()
            .probe_call(id, compensation)
            .map_err(store_err)?;
        Ok(RemoteDone {
            receipt: result.map(|(lsn, state)| {
                Box::new(pb::CallReceipt {
                    call_message_id: id.to_owned(),
                    callee: Some(actor.to_pb()),
                    shard: self.shard(),
                    lsn,
                    state: state as i32,
                })
            }),
            ..Default::default()
        })
    }

    pub(super) fn start_call_probe(
        &self,
        actor: ActorRef,
        id: String,
        compensation: String,
    ) -> Result<Started, ApiError> {
        let answer = self.probe_result(&actor, &id, &compensation)?;
        if answer.receipt.is_some() || !compensation.is_empty() {
            return Ok(Started::Done(answer));
        }
        let (reply, rx) = oneshot::channel();
        self.enqueue_local(
            actor,
            Job {
                probe: Some(CallProbe {
                    id,
                    epoch: self.delivery_epoch(),
                    reply,
                }),
                input: Default::default(),
                causal_key: Default::default(),
                parent_time: 0,
                subject: None,
                reply: None,
                rerun: None,
                origin: OperationOrigin::Internal,
                born: self.born_now(),
            },
        );
        Ok(Started::Probe(rx))
    }

    pub(in crate::node) async fn answer_call_probe(&self, actor: &ActorRef, probe: CallProbe) {
        let result = async {
            self.check_alive()?;
            let _guard = self.incoming_delivery(probe.epoch)?;
            let answer = self.probe_result(actor, &probe.id, "")?;
            if answer.receipt.is_some() {
                return Ok(answer);
            }
            let fence = pb::CallReceipt {
                call_message_id: probe.id,
                callee: Some(actor.to_pb()),
                shard: self.shard(),
                lsn: 0,
                state: State::Fence as i32,
            };
            let lsn = self.commit(Record::CallReceipt(fence.clone())).await?;
            Ok(RemoteDone {
                receipt: Some(Box::new(pb::CallReceipt {
                    lsn,
                    state: State::NotRun as i32,
                    ..fence
                })),
                ..Default::default()
            })
        }
        .await;
        let _ = probe
            .reply
            .send(result.unwrap_or_else(|e| RemoteDone::failed(&e)));
    }

    /// One wake covers all callers that failed before the next scan. Neither
    /// startup nor the actor that timed out waits on another shard's leader.
    pub(crate) fn wake_call_recovery(&self) {
        let Some(link) = self.sharded() else {
            return;
        };
        let mut calls = lock(&self.outboxes.calls);
        let tx = calls.get_or_insert_with(|| {
            let (tx, mut rx) = mpsc::channel(1);
            let weak = self.me.clone();
            let clock = self.env.clock.clone();
            let epoch = self.delivery_epoch();
            self.env.spawn("call-recovery", async move {
                let initial = Duration::from_millis(50);
                let mut delay = initial;
                let mut recovery = Recovery::default();
                if rx.recv().await.is_none() {
                    return;
                }
                while let Some(node) = weak.upgrade() {
                    let pending = tokio::select! {
                        biased;
                        _ = node.fatal.wait() => return,
                        () = node.outboxes.replaced(epoch) => return,
                        result = node.reconcile_calls(&link, &mut recovery, epoch) => match result {
                            Ok(pending) => pending,
                            Err(e) => {
                                node.stop(format!("reading pending calls: {e}"));
                                return;
                            }
                        },
                    };
                    drop(node);
                    tokio::select! {
                        biased;
                        wake = rx.recv() => {
                            if wake.is_none() { return; }
                            delay = initial;
                        }
                        () = clock.sleep(delay), if pending => {
                            delay = (delay * 2).min(Duration::from_secs(2));
                        }
                    }
                }
            });
            tx
        });
        let _ = tx.try_send(());
    }

    async fn reconcile_calls(
        &self,
        link: &Arc<dyn ClusterLink>,
        recovery: &mut Recovery,
        epoch: u64,
    ) -> Result<bool, StoreError> {
        let Some(scan) = self.delivery(epoch).await else {
            return Ok(false);
        };
        let pending = &mut recovery.pending;
        let waiting = self.store.db().waiting_timed_out_calls()?;
        for call in waiting {
            let actor = match call.callee {
                Some(actor) => actor,
                None => match self.lost_call(&call).await {
                    Some((actor, ..)) => actor,
                    None => continue,
                },
            };
            let shard = link.shard_of(&actor);
            if shard != self.shard() {
                pending.entry(shard).or_default().push(Pending {
                    callee: actor,
                    id: call.call_message_id,
                    compensation: String::new(),
                    previous: 0,
                });
            }
        }
        recovery.through = self.store.db().scan_compensations(
            recovery.through,
            |callee, id, compensation, attempt| {
                let shard = link.shard_of(&callee);
                if shard != self.shard() {
                    pending.entry(shard).or_default().push(Pending {
                        callee,
                        id,
                        compensation,
                        previous: attempt
                            .as_deref()
                            .and_then(TurnId::parse)
                            .map_or(0, |t| t.lsn),
                    });
                }
            },
        )?;
        drop(scan);
        let mut retry = false;
        for (&shard, calls) in pending.iter_mut() {
            for batch in calls.chunks_mut(BATCH) {
                let Some(guard) = self.delivery(epoch).await else {
                    return Ok(false);
                };
                let jobs = batch.iter().map(|call| call.job(epoch)).collect();
                let request = link.run(shard, jobs);
                drop(guard);
                let Ok(Ok(answers)) = self.env.timeout(Duration::from_secs(5), request).await
                else {
                    retry = true;
                    continue;
                };
                retry |= answers.len() != batch.len();
                for (call, done) in batch.iter_mut().zip(answers) {
                    let Some(r) = done.receipt.filter(|r| call.accepts(shard, r)) else {
                        retry = true;
                        continue;
                    };
                    let Some(_guard) = self.delivery(epoch).await else {
                        return Ok(false);
                    };
                    let state = r.state();
                    let lsn = r.lsn;
                    if let Err(e) = self
                        .commit_origin(Record::CallReceipt(*r), OperationOrigin::Internal)
                        .await
                    {
                        tracing::warn!(shard, error = %e.message, "recording a remote call outcome failed");
                        retry = true;
                        continue;
                    }
                    if state == State::Committed {
                        self.wake_outbox(link.clone(), shard);
                        retry = true;
                    } else if state == State::DeadLetter {
                        call.previous = lsn;
                        retry = true;
                    } else if state == State::Compensated {
                        call.compensation.clear();
                    }
                }
            }
            calls.retain(|call| !call.compensation.is_empty());
        }
        pending.retain(|_, calls| !calls.is_empty());
        Ok(retry)
    }
}
