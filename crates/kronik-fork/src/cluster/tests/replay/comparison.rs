use super::*;

fn rules() -> RuleSet {
    RuleSet::parse_toml(
        r#"
        [[rule]]
        name = "partial"
        when = "has(diff.base.shards)"
        action = "deny"
        [[rule]]
        name = "review-deliveries"
        when = "diff.summary.inter_shard_messages_changed > 0"
        action = "require_approval"
    "#,
    )
    .unwrap()
}

async fn colliding(code: &CodeStore) -> ClusterReplay {
    let h = history(
        vec![
            input(&actor(2), 5, "fanout", "1"),
            input(&actor(1), 10, "fanout", "1"),
        ],
        &[ActorRef::new("counter", "f0").unwrap()],
        code,
    )
    .await;
    replay(&h, code, "counter-step2", Point::Lsn(0)).await
}

#[tokio::test]
async fn one_distribution_and_one_causal_diff_regardless_of_completion_order() {
    let code = code();
    let replay = colliding(&code).await;
    let rules = rules();
    let result = replay.diff(Default::default(), &rules).await.unwrap();
    let mut shards = replay.continuous().await.unwrap();
    let mut trees = replay.isolated().await.unwrap();
    let mut fuel: Vec<_> = trees
        .iter()
        .flat_map(|t| t.shards.iter().flatten())
        .map(|t| t.record.fuel_used)
        .collect();
    fuel.sort_unstable();
    shards.reverse();
    trees.reverse();
    let other = replay
        .compare(Default::default(), &rules, trees, shards)
        .unwrap();
    assert_eq!(result.bytes, other.bytes);
    assert_eq!(result.hash, other.hash);
    assert_eq!(result.hash, crate::diff::diff_hash(&result.bytes));
    assert_eq!(result.policy, other.policy);
    assert_eq!(result.policy.outcome, Action::RequireApproval);
    assert!(result.policy.errors.is_empty());
    let d = &result.diff;
    let s = &d.summary;
    assert_eq!(
        (s.root_inputs, s.replayed, s.turns_prod, s.turns_fork),
        (2, 2, 4, 4)
    );
    assert_eq!((s.origins, s.consequences, s.divergent_turns), (2, 2, 4));
    assert_eq!(s.inter_shard_messages_changed, Some(2));
    assert_eq!(d.causes.len(), 1);
    assert_eq!(d.causes[0].root_inputs, 2);
    assert_eq!(d.kinds[0].actors_changed, 3);
    assert_eq!(d.kinds[0].root_inputs, 2);
    assert_eq!(d.cumulative.actors_changed, 1);
    assert_eq!(d.cumulative.items[0].actor, "counter/f0");
    assert_eq!(d.resources.fuel.fork.p50, fuel[1]);
    assert_eq!(d.resources.fuel.fork.p99, fuel[3]);
    assert_eq!(d.samples.origins, ["trial:1:r1-1.0", "trial:2:r2-1.0"]);
    assert_eq!(d.samples.consequences, ["trial:0:r1-1.0", "trial:0:r2-1.0"]);
    let summary = crate::markdown::summary(d, None, &[]);
    assert!(summary.contains("Shard 0: LSN (0, 2], verified through 2"));
    assert!(summary.contains("Shard 2: LSN (0, 1], verified through 1"));
    assert!(!summary.contains("counter/f0"));
    assert!(!summary.contains("kronik diff show"));
    let details = crate::markdown::render(d, None);
    assert!(details.contains("trial:1:r1-1.0"));
    assert!(!details.contains("kronik trace"));
    let turns = replay.isolated().await.unwrap();
    for sample in d.samples.origins.iter().chain(&d.samples.consequences) {
        let matches = turns
            .iter()
            .flat_map(|t| t.shards.iter().flatten())
            .filter(|turn| &turn.id == sample);
        assert_eq!(matches.count(), 1, "{sample}");
    }
}

#[tokio::test]
async fn incomplete_results_cannot_claim_full_cluster_coverage() {
    let code = code();
    let replay = colliding(&code).await;
    let mut shards = replay.continuous().await.unwrap();
    shards[2].shard = 1;
    let options = DiffOptions {
        mode: Mode::Continuous,
        ..Default::default()
    };
    assert!(matches!(
        replay.compare(options, &rules(), vec![], shards),
        Err(ReplayError::Unavailable(_))
    ));
    let mut trees = replay.isolated().await.unwrap();
    trees.pop();
    let options = DiffOptions {
        mode: Mode::Isolated,
        ..Default::default()
    };
    assert!(matches!(
        replay.compare(options, &rules(), trees, vec![]),
        Err(ReplayError::Unavailable(_))
    ));
}

#[tokio::test]
async fn sampling_stratifies_across_shards_and_only_full_replay_verifies_the_vector() {
    let code = code();
    let replay = colliding(&code).await;
    let rules = RuleSet::parse_toml(
        r#"
        [[rule]]
        name = "both-senders"
        when = "diff.summary.inter_shard_messages_changed > 1"
        action = "deny"
    "#,
    )
    .unwrap();
    let mut selected = None;
    for mode in [Mode::Isolated, Mode::Both, Mode::Continuous] {
        let result = replay
            .diff(
                DiffOptions {
                    mode,
                    sample: 0.5,
                    ..Default::default()
                },
                &rules,
            )
            .await
            .unwrap();
        let d = result.diff;
        let s = &d.summary;
        let (sends, verdict) = if mode.continuous() {
            (2, Action::Deny)
        } else {
            (1, Action::Allow)
        };
        assert_eq!(s.inter_shard_messages_changed, Some(sends));
        assert!(result.policy.errors.is_empty());
        assert_eq!(result.policy.outcome, verdict);
        assert_eq!(s.replayed, if mode.isolated() { 1 } else { 2 });
        assert_eq!(s.turns_prod, s.replayed * 2);
        assert_eq!(s.turns_fork, s.turns_prod);
        if mode.isolated() {
            assert_eq!(s.sample, 0.5);
            let sample = &d.samples.origins[0];
            assert_eq!(sample, selected.get_or_insert_with(|| sample.clone()));
        } else {
            assert_eq!(d.samples.origins.len(), 2);
            assert!(
                d.samples
                    .origins
                    .iter()
                    .all(|id| id == "trial:1:1" || id == "trial:2:1")
            );
        }
        let coverage = d.base.cluster.unwrap();
        assert_eq!(coverage.windows.len(), 3);
        for window in coverage.windows {
            assert_eq!(
                window.verified_through_lsn,
                if mode.continuous() {
                    window.to_lsn
                } else {
                    window.fork_lsn
                }
            );
        }
    }
}

#[tokio::test]
async fn policy_sees_remote_errors_and_sends_even_when_shard_zero_is_idle() {
    let code = code();
    let h = history(vec![input(&actor(2), 5, "get", "")], &[], &code).await;
    let replay_get = replay(&h, &code, "counter-fail-get", Point::Lsn(0)).await;
    let result = replay_get
        .diff(Default::default(), &RuleSet::defaults())
        .await
        .unwrap();
    assert_eq!(result.policy.outcome, Action::Deny);
    assert!(result.policy.errors.is_empty());
    assert_eq!(result.diff.summary.verified_through_lsn, 0);
    assert_eq!(result.diff.errors.introduced, 1);
    assert_eq!(
        result.diff.errors.items[0].turn_prod.as_deref(),
        Some("main:2:1")
    );
    let h = history(vec![input(&actor(1), 10, "fanout", "1")], &[], &code).await;
    assert_eq!(h.heads, [0, 1, 1]);
    for (name, action) in [
        ("counter", Action::Allow),
        ("counter-step2", Action::RequireApproval),
    ] {
        let fork = replay(&h, &code, name, Point::Lsn(0)).await;
        let result = fork.diff(Default::default(), &rules()).await.unwrap();
        assert_eq!(result.diff.base.to_lsn, 0);
        assert_eq!(result.policy.outcome, action);
        assert!(result.policy.errors.is_empty());
        if action == Action::RequireApproval {
            assert_eq!(result.policy.fired[0].name, "review-deliveries");
            assert_eq!(result.diff.summary.inter_shard_messages_changed, Some(1));
            assert_eq!(result.diff.causes[0].consequences, 1);
        }
    }
}
