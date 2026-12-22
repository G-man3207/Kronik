//! Rule sets: parsing, the default rules, outcomes and their JSON form
//! (docs/design/m3-fork.md §7).

#![allow(clippy::unwrap_used, clippy::expect_used)]

use kronik_policy::{
    Action, DEFAULT_GUARDS_TOML, DEFAULT_RULES_TOML, Evaluation, Fired, FiredGuard, GuardAction,
    MAX_POLICY_BYTES, MAX_POLICY_ENTRIES, PII_MASKED_RULE, PolicyError, Rule, RuleSet,
};
use serde_json::{Value, json};
use std::path::{Path, PathBuf};

fn repo_path(relative: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join(relative)
}

/// A fixture diff, and its `expected_policy` removed from it.
fn fixture(path: &Path) -> (Value, Value) {
    let text = std::fs::read_to_string(path).unwrap();
    let mut diff: Value = serde_json::from_str(&text).unwrap();
    let expected = diff
        .as_object_mut()
        .unwrap()
        .remove("expected_policy")
        .unwrap();
    (diff, expected)
}

fn fixture_named(name: &str) -> Value {
    fixture(&repo_path("docs/design/fixtures").join(name)).0
}

/// A rules file with one `[[rule]]` per `(name, when, action)`.
fn rules_toml(rules: &[(&str, &str, &str)]) -> String {
    rules
        .iter()
        .map(|(name, when, action)| {
            let when = serde_json::to_string(when).unwrap();
            format!("[[rule]]\nname = \"{name}\"\nwhen = {when}\naction = \"{action}\"\n\n")
        })
        .collect()
}

fn rule_set(rules: &[(&str, &str, &str)]) -> RuleSet {
    RuleSet::parse_toml(&rules_toml(rules)).unwrap()
}

fn parse_error(text: &str) -> PolicyError {
    RuleSet::parse_toml(text).unwrap_err()
}

fn fired(evaluation: &Evaluation) -> Vec<(&str, Action)> {
    evaluation
        .fired
        .iter()
        .map(|f| (f.name.as_str(), f.action))
        .collect()
}

#[test]
fn every_fixture_gives_its_expected_policy_under_the_default_rules() {
    let mut names = Vec::new();
    for entry in std::fs::read_dir(repo_path("docs/design/fixtures")).unwrap() {
        let path = entry.unwrap().path();
        let name = path.file_name().unwrap().to_str().unwrap().to_owned();
        if !(name.starts_with("diff-") && name.ends_with(".json")) {
            continue;
        }
        let (diff, expected) = fixture(&path);
        let evaluation = RuleSet::defaults().evaluate(&diff);
        let got = serde_json::to_value(&evaluation).unwrap();
        assert_eq!(
            got["outcome"], expected["outcome"],
            "{name}: {evaluation:?}"
        );
        assert_eq!(got["fired"], expected["fired"], "{name}: {evaluation:?}");
        assert_eq!(evaluation.errors, [], "{name}");
        names.push(name);
    }
    names.sort();
    assert_eq!(
        names,
        [
            "diff-approximate-payments.json",
            "diff-blob-holds.json",
            "diff-cluster.json",
            "diff-connections.json",
            "diff-counter-plus-2.json",
            "diff-forked-postgres.json",
            "diff-identity.json",
            "diff-introduced-error.json",
            "diff-sampled-payments.json",
            "diff-synthetic-v01.json",
            "diff-system-caller-alone.json",
        ]
    );
}

#[test]
fn the_default_rules_match_the_documented_fixture() {
    let block = include_str!("fixtures/default-rules.toml");
    assert_eq!(DEFAULT_RULES_TOML, block);

    let defaults = RuleSet::defaults();
    assert_eq!(RuleSet::parse_toml(DEFAULT_RULES_TOML).unwrap(), defaults);
    let names: Vec<(&str, Action)> = defaults
        .rules
        .iter()
        .map(|rule| (rule.name.as_str(), rule.action))
        .collect();
    assert_eq!(
        names,
        [
            ("no-new-errors", Action::Deny),
            ("no-new-orphans", Action::RequireApproval),
            ("low-grounding-needs-approval", Action::RequireApproval),
            ("payments-must-be-exact", Action::RequireApproval),
            ("payments-full-coverage", Action::Deny),
            ("fuel-regression", Action::Deny),
        ]
    );
}

/// M5: "The rule `payments-must-be-exact` triggers on grounding per target
/// even when the total confidence is above 0.99."
#[test]
fn payments_must_be_exact_fires_on_one_target_when_total_confidence_is_above_99_percent() {
    let mut diff = fixture_named("diff-approximate-payments.json");
    diff["grounding"].as_array_mut().unwrap().insert(
        0,
        json!({"kind": "http.fetch", "method": "GET", "host": "api.example.com",
               "route": "/items/{}", "exact": 20000, "approximate": 0, "synthetic": 0,
               "confidence": 1.0}),
    );
    let summary = &mut diff["summary"];
    summary["exact"] = json!(20120);
    summary["approximate"] = json!(4);
    summary["confidence"] = json!(0.999801);
    assert!(diff["summary"]["confidence"].as_f64().unwrap() > 0.99);

    let evaluation = RuleSet::defaults().evaluate(&diff);
    assert_eq!(evaluation.outcome, Action::RequireApproval);
    assert_eq!(
        fired(&evaluation),
        [("payments-must-be-exact", Action::RequireApproval)]
    );
    assert_eq!(evaluation.errors, []);

    diff["grounding"][1]["exact"] = json!(124);
    diff["grounding"][1]["approximate"] = json!(0);
    assert_eq!(RuleSet::defaults().evaluate(&diff).outcome, Action::Allow);
}

/// ADR 0147: a payment call the fork no longer makes has no grounding row.
/// The default payment rule stays quiet; the effect counts see it, and a
/// same-kind successor leaves no `removed` item for a target-specific rule.
#[test]
fn a_removed_payment_call_needs_the_effects_section() {
    let mut diff = fixture_named("diff-identity.json");
    diff["summary"]["changed"] = json!(true);
    diff["summary"]["confidence"] = json!(1.0);
    diff["grounding"] = json!([]);
    diff["effects"] = json!({
        "added": 0,
        "removed": 1,
        "changed": 0,
        "items": [{
            "change": "removed",
            "kind": "http.fetch",
            "method": "POST",
            "host": "payments.internal",
            "route": "/v1/charges/{}",
            "grounding": "live",
            "turn_prod": "main:1300",
            "turn_fork": "p-000000000003:r1300.0",
            "fields": [{
                "field": "url",
                "prod": "https://payments.internal/v1/charges/42",
                "fork": null
            }]
        }]
    });
    assert_eq!(RuleSet::defaults().evaluate(&diff).outcome, Action::Allow);

    let rules = rule_set(&[
        (
            "external-effects-need-review",
            "diff.effects.added + diff.effects.removed + diff.effects.changed > 0",
            "require_approval",
        ),
        (
            "payments-not-removed",
            "diff.effects.items.exists(e, e.host.endsWith('payments.internal') && e.change == 'removed')",
            "require_approval",
        ),
    ]);
    let evaluation = rules.evaluate(&diff);
    assert_eq!(evaluation.errors, []);
    assert_eq!(
        fired(&evaluation),
        [
            ("external-effects-need-review", Action::RequireApproval),
            ("payments-not-removed", Action::RequireApproval),
        ]
    );

    diff["effects"] = json!({
        "added": 0,
        "removed": 0,
        "changed": 1,
        "items": [{
            "change": "changed",
            "kind": "http.fetch",
            "method": "POST",
            "host": "ledger.internal",
            "route": "/v1/entries/{}",
            "grounding": "exact",
            "turn_prod": "main:1300",
            "turn_fork": "p-000000000003:r1300.0",
            "fields": [{
                "field": "url",
                "prod": "https://payments.internal/v1/charges/42",
                "fork": "https://ledger.internal/v1/entries/42"
            }]
        }]
    });
    let evaluation = rules.evaluate(&diff);
    assert_eq!(evaluation.errors, []);
    assert_eq!(
        fired(&evaluation),
        [("external-effects-need-review", Action::RequireApproval)]
    );
}

/// M9: a rule can single out one actor kind of a system proposal through
/// the diff's per-kind `kinds` entries.
#[test]
fn a_rule_can_judge_one_kind_of_a_system_diff() {
    let diff = fixture_named("diff-system-caller-alone.json");
    let rules = rule_set(&[(
        "notes-untouched",
        "diff.kinds.exists(k, k.kind == 'notes' && k.code == 'unchanged' && k.errors.introduced > 0)",
        "require_approval",
    )]);
    let evaluation = rules.evaluate(&diff);
    assert_eq!(evaluation.errors, []);
    assert_eq!(
        fired(&evaluation),
        [("notes-untouched", Action::RequireApproval)]
    );
    let old = fixture_named("diff-identity.json");
    let evaluation = rules.evaluate(&old);
    assert_eq!(evaluation.outcome, Action::RequireApproval);
    assert_eq!(evaluation.errors.len(), 1);
}

#[test]
fn a_rule_can_require_review_for_lost_blob_holds() {
    let rules = rule_set(&[(
        "lost-hold",
        "diff.state.continuous.exists(a, has(a.blobs) && a.blobs.exists(b, b.op == 'held' && b.prod && !b.fork))",
        "require_approval",
    )]);
    let evaluation = rules.evaluate(&fixture_named("diff-blob-holds.json"));
    assert_eq!(evaluation.errors, []);
    assert_eq!(fired(&evaluation), [("lost-hold", Action::RequireApproval)]);
    let old = rules.evaluate(&fixture_named("diff-counter-plus-2.json"));
    assert_eq!(old.errors, []);
    assert_eq!(old.outcome, Action::Allow);
}

/// M14: a rule can single out answers from a copy of a foreign actor
/// (`forked`), per target; on a diff from before M14 `has()` keeps it quiet.
#[test]
fn a_rule_can_judge_forked_answers_per_target() {
    let diff = fixture_named("diff-forked-postgres.json");
    let rules = rule_set(&[(
        "copies-need-review",
        "diff.grounding.exists(t, t.host == 'pg' && has(t.forked) && t.forked > 0)",
        "require_approval",
    )]);
    let evaluation = rules.evaluate(&diff);
    assert_eq!(evaluation.errors, []);
    assert_eq!(
        fired(&evaluation),
        [("copies-need-review", Action::RequireApproval)]
    );
    let old = fixture_named("diff-approximate-payments.json");
    let evaluation = rules.evaluate(&old);
    assert_eq!(evaluation.errors, []);
    assert_eq!(evaluation.outcome, Action::Allow);
}

#[test]
fn the_strictest_action_among_fired_rules_wins() {
    let diff = fixture_named("diff-identity.json");
    let cases: &[(&[&str], Action)] = &[
        (&["allow"], Action::Allow),
        (&["require_approval"], Action::RequireApproval),
        (&["deny"], Action::Deny),
        (&["allow", "require_approval"], Action::RequireApproval),
        (&["require_approval", "allow"], Action::RequireApproval),
        (&["deny", "require_approval", "allow"], Action::Deny),
        (&["allow", "allow", "deny"], Action::Deny),
    ];
    for (actions, outcome) in cases {
        let names: Vec<String> = (0..actions.len()).map(|i| format!("rule-{i}")).collect();
        let rules: Vec<(&str, &str, &str)> = actions
            .iter()
            .zip(&names)
            .map(|(action, name)| (name.as_str(), "true", *action))
            .collect();
        let evaluation = rule_set(&rules).evaluate(&diff);
        assert_eq!(evaluation.outcome, *outcome, "{actions:?}");
        assert_eq!(evaluation.fired.len(), actions.len(), "{actions:?}");
    }
    let evaluation =
        rule_set(&[("off", "false", "deny"), ("on", "true", "require_approval")]).evaluate(&diff);
    assert_eq!(evaluation.outcome, Action::RequireApproval);
    assert_eq!(fired(&evaluation), [("on", Action::RequireApproval)]);
}

#[test]
fn no_rule_firing_and_no_rules_both_allow() {
    let diff = fixture_named("diff-counter-plus-2.json");
    let quiet = rule_set(&[("never", "diff.summary.changed && false", "deny")]);
    let evaluation = quiet.evaluate(&diff);
    assert_eq!(evaluation.outcome, Action::Allow);
    assert_eq!(evaluation.fired, []);

    let empty = RuleSet::parse_toml("").unwrap();
    assert_eq!(empty.rules, []);
    assert_eq!(
        empty.evaluate(&diff),
        Evaluation {
            outcome: Action::Allow,
            fired: vec![],
            errors: vec![],
        }
    );
}

#[test]
fn fired_rules_are_listed_in_rule_order() {
    let diff = fixture_named("diff-introduced-error.json");
    let set = rule_set(&[
        ("c", "true", "allow"),
        ("a", "diff.errors.introduced == 1", "deny"),
        ("skipped", "false", "deny"),
        ("b", "diff.errors.new_orphans == 1", "require_approval"),
    ]);
    assert_eq!(
        fired(&set.evaluate(&diff)),
        [
            ("c", Action::Allow),
            ("a", Action::Deny),
            ("b", Action::RequireApproval),
        ]
    );
}

#[test]
fn a_rule_that_fails_to_evaluate_fires_with_at_least_require_approval() {
    let diff = fixture_named("diff-identity.json");
    let set = rule_set(&[
        ("missing-field", "diff.summary.no_such_field > 0", "allow"),
        ("type-error", "diff.base.branch > 1", "require_approval"),
        ("not-a-bool", "diff.summary.root_inputs", "deny"),
        ("fine", "diff.summary.root_inputs == 100", "allow"),
        ("quiet", "diff.summary.changed", "deny"),
    ]);
    let evaluation = set.evaluate(&diff);
    assert_eq!(
        fired(&evaluation),
        [
            ("missing-field", Action::RequireApproval),
            ("type-error", Action::RequireApproval),
            ("not-a-bool", Action::Deny),
            ("fine", Action::Allow),
        ]
    );
    assert_eq!(evaluation.outcome, Action::Deny);
    let errors: Vec<(&str, &str)> = evaluation
        .errors
        .iter()
        .map(|e| (e.name.as_str(), e.message.as_str()))
        .collect();
    assert_eq!(
        errors,
        [
            ("missing-field", "No such key: no_such_field"),
            (
                "type-error",
                "found no matching overload for '_>_' applied to '(string, int)'"
            ),
            (
                "not-a-bool",
                "the expression evaluated to a int, not a bool"
            ),
        ]
    );

    let evaluation = rule_set(&[("broken", "diff.nope", "allow")]).evaluate(&diff);
    assert_eq!(evaluation.outcome, Action::RequireApproval);

    let evaluation = RuleSet::defaults().evaluate(&Value::Null);
    assert_eq!(evaluation.outcome, Action::Deny);
    assert_eq!(evaluation.errors.len(), 6);
}

#[test]
fn an_evaluation_renders_as_the_specified_json() {
    let diff = fixture_named("diff-identity.json");
    let set = rule_set(&[
        ("needs-ok", "true", "require_approval"),
        ("broken", "diff.nope", "allow"),
    ]);
    let evaluation = set.evaluate(&diff);
    assert_eq!(
        serde_json::to_string(&evaluation).unwrap(),
        r#"{"outcome":"require_approval","fired":[{"name":"needs-ok","action":"require_approval"},{"name":"broken","action":"require_approval"}],"errors":[{"name":"broken","message":"No such key: nope"}]}"#
    );
    let back: Evaluation =
        serde_json::from_value(serde_json::to_value(&evaluation).unwrap()).unwrap();
    assert_eq!(back, evaluation);

    for (action, name) in [
        (Action::Allow, "allow"),
        (Action::RequireApproval, "require_approval"),
        (Action::Deny, "deny"),
    ] {
        assert_eq!(serde_json::to_value(action).unwrap(), json!(name));
        assert_eq!(action.as_str(), name);
        assert_eq!(action.to_string(), name);
    }
    assert_eq!(
        serde_json::to_value(Fired {
            name: "x".into(),
            action: Action::Deny,
            reason: None,
        })
        .unwrap(),
        json!({"name": "x", "action": "deny"})
    );
}

/// ADR 0031: a diff with pii-masked turns is never `allow`, whatever the
/// rules: not with the defaults, not with no rules at all; a `deny` stays.
#[test]
fn pii_masked_turns_need_at_least_an_approval() {
    let (mut diff, _) = fixture(&repo_path("docs/design/fixtures/diff-identity.json"));
    assert_eq!(RuleSet::defaults().evaluate(&diff).outcome, Action::Allow);
    diff["summary"]["pii_masked"] = json!(8);
    for rules in [RuleSet::defaults(), rule_set(&[])] {
        let e = rules.evaluate(&diff);
        assert_eq!(e.outcome, Action::RequireApproval, "{e:?}");
        let floor = e.fired.last().unwrap();
        assert_eq!(
            (floor.name.as_str(), floor.action),
            (PII_MASKED_RULE, Action::RequireApproval)
        );
        let reason = floor.reason.as_deref().unwrap();
        assert!(
            reason.starts_with("8 turns could not be verified"),
            "{reason}"
        );
        assert!(reason.contains("pii:read"), "{reason}");
    }
    let denied = rule_set(&[("no", "true", "deny")]).evaluate(&diff);
    assert_eq!(denied.outcome, Action::Deny);
    diff["summary"]["pii_masked"] = json!(0);
    assert_eq!(rule_set(&[]).evaluate(&diff).fired, []);
    diff["summary"]["pii_masked"] = json!(1);
    diff["summary"]["pii_unverified"] = json!(2);
    let e = rule_set(&[]).evaluate(&diff);
    assert_eq!(e.outcome, Action::RequireApproval);
    let reason = e.fired[0].reason.as_deref().unwrap();
    assert!(
        reason.starts_with("3 turns could not be verified"),
        "{reason}"
    );
}

#[test]
fn parsing_keeps_names_expressions_and_actions() {
    let text = r#"
# Comments and multi-line strings are TOML as usual.
[[rule]]
name = "big-fuel-regression-2"
when = """
diff.resources.fuel_p99_change > 2.0
"""
action = "deny"

[[rule]]
action = "allow"
when = 'diff.summary.changed'
name = "changed"
"#;
    let set = RuleSet::parse_toml(text).unwrap();
    assert_eq!(
        set.rules,
        [
            Rule {
                name: "big-fuel-regression-2".into(),
                when: "diff.resources.fuel_p99_change > 2.0\n".into(),
                action: Action::Deny,
            },
            Rule {
                name: "changed".into(),
                when: "diff.summary.changed".into(),
                action: Action::Allow,
            },
        ]
    );
    let diff = fixture_named("diff-introduced-error.json");
    assert_eq!(fired(&set.evaluate(&diff)), [("changed", Action::Allow)]);
}

#[test]
fn policy_size_is_checked_in_bytes_before_parsing_toml() {
    let mut text = format!("#{}\n", "é".repeat(MAX_POLICY_BYTES / 2 - 1));
    assert_eq!(text.len(), MAX_POLICY_BYTES);
    assert!(RuleSet::parse_toml(&text).unwrap().rules.is_empty());
    text.push('[');
    let error = parse_error(&text);
    assert!(error.limit_exceeded, "{error}");
    assert!(
        error
            .message
            .contains(&format!("at most {MAX_POLICY_BYTES}"))
    );
}

#[test]
fn rules_and_guards_share_one_limit_checked_before_the_first_when() {
    let rules: String = (0..MAX_POLICY_ENTRIES)
        .map(|i| format!("[[rule]]\nname = 'r{i}'\nwhen = 'true'\naction = 'deny'\n"))
        .collect();
    let set = RuleSet::parse_toml(&rules).unwrap();
    assert_eq!(set.evaluate(&json!({})).fired.len(), MAX_POLICY_ENTRIES);

    let invalid = rules.replacen("'true'", "'('", 1);
    assert!(parse_error(&invalid).message.starts_with("invalid `when`"));
    let guard = "guard = [{ name = 'g', when = 'true', action = 'alert' }]\n";
    let error = parse_error(&format!("{guard}{invalid}"));
    assert!(error.limit_exceeded, "{error}");
    assert!(
        error
            .message
            .contains(&format!("at most {MAX_POLICY_ENTRIES}"))
    );
}

#[test]
fn unknown_keys_are_errors() {
    let error = parse_error(
        "[[rule]]\nname = \"a\"\nwhen = \"true\"\naction = \"deny\"\nreason = \"why\"\n",
    );
    assert_eq!(error.name.as_deref(), Some("a"));
    assert_eq!(
        error.message,
        "unknown key `reason`: a rule has only `name`, `when` and `action`"
    );
    assert_eq!(
        error.to_string(),
        "rule `a`: unknown key `reason`: a rule has only `name`, `when` and `action`"
    );

    let error = parse_error("[[rules]]\nname = \"a\"\nwhen = \"true\"\naction = \"deny\"\n");
    assert_eq!(error.name, None);
    assert_eq!(
        error.message,
        "unknown key `rules`: a rules file has only [[rule]] and [[guard]] tables"
    );

    let error = parse_error("version = 1\n");
    assert_eq!(error.name, None);
    assert!(
        error.message.starts_with("unknown key `version`"),
        "{error}"
    );
}

#[test]
fn duplicate_names_are_errors() {
    let error = parse_error(&rules_toml(&[
        ("same", "true", "allow"),
        ("other", "true", "allow"),
        ("same", "false", "deny"),
    ]));
    assert_eq!(error.name.as_deref(), Some("same"));
    assert_eq!(
        error.message,
        "duplicate name: an earlier rule has the same name"
    );
}

fn guard_metrics(after_turns: u64, after_failed: u64, before_p99: f64, after_p99: f64) -> Value {
    let window = |turns: u64, failed: u64, p99: f64| {
        let rate = if turns == 0 {
            0.0
        } else {
            failed as f64 / turns as f64
        };
        json!({"turns": turns, "failed": failed, "error_rate": rate,
               "latency_p50_ms": p99 / 2.0, "latency_p99_ms": p99})
    };
    json!({"epoch": 3, "kinds": ["counter"], "schema_changed": false, "observed_ms": 60_000,
           "before": window(20, 0, before_p99), "after": window(after_turns, after_failed, after_p99)})
}

#[test]
fn guards_parse_next_to_rules_and_default_when_absent() {
    let set = RuleSet::parse_toml(
        "[[rule]]\nname = \"r\"\nwhen = \"true\"\naction = \"deny\"\n\n\
         [[guard]]\nname = \"any-failure\"\nwhen = \"guard.after.failed > 0\"\naction = \"rollback\"\n\n\
         [[guard]]\nname = \"r\"\nwhen = \"guard.after.latency_p99_ms > 100.0\"\naction = \"alert\"\n",
    )
    .unwrap();
    assert_eq!(set.rules.len(), 1);
    let names: Vec<_> = set
        .effective_guards()
        .iter()
        .map(|g| (g.name.as_str(), g.action))
        .collect();
    assert_eq!(
        names,
        [
            ("any-failure", GuardAction::Rollback),
            ("r", GuardAction::Alert)
        ]
    );
    let eval = set.evaluate_guards(&guard_metrics(10, 1, 10.0, 200.0));
    assert_eq!(
        eval.fired,
        [
            FiredGuard {
                name: "any-failure".into(),
                action: GuardAction::Rollback
            },
            FiredGuard {
                name: "r".into(),
                action: GuardAction::Alert
            },
        ]
    );
    assert!(eval.errors.is_empty());

    let defaults = RuleSet::parse_toml(DEFAULT_GUARDS_TOML).unwrap();
    assert_eq!(
        RuleSet::defaults().effective_guards(),
        defaults.guards.as_slice()
    );
    let rules = RuleSet::defaults();
    let fired = rules
        .evaluate_guards(&guard_metrics(20, 5, 10.0, 10.0))
        .fired;
    assert_eq!(
        fired,
        [FiredGuard {
            name: "error-rate-up".into(),
            action: GuardAction::Rollback
        }]
    );
    let fired = rules
        .evaluate_guards(&guard_metrics(10, 0, 10.0, 100.0))
        .fired;
    assert_eq!(
        fired,
        [FiredGuard {
            name: "latency-p99-up".into(),
            action: GuardAction::Alert
        }]
    );
}

/// Review W-M4: one failure in a small window is not a breach; the default
/// rollback needs 20 turns and 3 failures after the deployment.
#[test]
fn the_default_error_guard_needs_20_turns_and_3_failures() {
    let rules = RuleSet::defaults();
    for (turns, failed) in [(10, 1), (19, 1), (19, 9), (40, 2)] {
        assert!(
            rules
                .evaluate_guards(&guard_metrics(turns, failed, 10.0, 10.0))
                .fired
                .is_empty(),
            "{turns} turns, {failed} failed"
        );
    }
    let fired = rules
        .evaluate_guards(&guard_metrics(20, 3, 10.0, 10.0))
        .fired;
    assert_eq!(fired.len(), 1, "{fired:?}");
}

/// Review W-M3: before a measured p99 (records from before M11 have no
/// duration), the default latency guard does not fire.
#[test]
fn the_default_latency_guard_needs_a_measured_p99_before() {
    let rules = RuleSet::defaults();
    assert!(
        rules
            .evaluate_guards(&guard_metrics(10, 0, 0.0, 100.0))
            .fired
            .is_empty()
    );
}

/// Review W-M5: a `guard` key, even `guard = []`, replaces the defaults.
#[test]
fn an_empty_guard_list_means_no_guards() {
    let set = RuleSet::parse_toml(
        "guard = []\n\n[[rule]]\nname = \"r\"\nwhen = \"true\"\naction = \"allow\"\n",
    )
    .unwrap();
    assert!(set.has_guard_key);
    assert!(set.effective_guards().is_empty());
    assert!(
        set.evaluate_guards(&guard_metrics(100, 100, 10.0, 1000.0))
            .fired
            .is_empty()
    );
    let set = RuleSet::parse_toml("[[rule]]\nname = \"r\"\nwhen = \"true\"\naction = \"allow\"\n")
        .unwrap();
    assert!(!set.has_guard_key);
    assert_eq!(set.effective_guards().len(), 2);
}

#[test]
fn a_guard_that_errors_does_not_fire_and_guard_errors_name_the_guard() {
    let set = RuleSet::parse_toml(
        "[[guard]]\nname = \"broken\"\nwhen = \"guard.after.nope > 0\"\naction = \"rollback\"\n",
    )
    .unwrap();
    let eval = set.evaluate_guards(&guard_metrics(10, 0, 1.0, 1.0));
    assert!(eval.fired.is_empty(), "{eval:?}");
    assert_eq!(eval.errors.len(), 1);
    assert_eq!(eval.errors[0].name, "broken");

    let error = parse_error(
        "[[guard]]\nname = \"g\"\nwhen = \"diff.summary.turns > 0\"\naction = \"alert\"\n",
    );
    assert_eq!(
        error.to_string(),
        "guard `g`: invalid `when`: a guard sees the variable `guard`, not `diff`"
    );
    let error = parse_error("[[guard]]\nname = \"g\"\nwhen = \"true\"\naction = \"deny\"\n");
    assert_eq!(
        error.to_string(),
        "guard `g`: unknown action `deny`: use alert or rollback"
    );
    let error = parse_error("guard = 1\n");
    assert_eq!(
        error.message,
        "`guard` must be an array of tables ([[guard]])"
    );
}

#[test]
fn names_must_match_lowercase_digits_and_dashes() {
    for name in [
        "Payments",
        "no_new_errors",
        "with space",
        "",
        "ümlaut",
        "a.b",
    ] {
        let error = parse_error(&rules_toml(&[(name, "true", "deny")]));
        assert_eq!(error.name.as_deref(), Some(name));
        assert_eq!(
            error.message,
            "invalid name: use lowercase letters, digits and `-` ([a-z0-9-]+)"
        );
    }
    for name in ["a", "0", "-", "payments-2-must-be-exact"] {
        assert!(RuleSet::parse_toml(&rules_toml(&[(name, "true", "deny")])).is_ok());
    }
}

#[test]
fn actions_must_be_allow_require_approval_or_deny() {
    for action in ["block", "Deny", "require-approval", "requireApproval", ""] {
        let error = parse_error(&rules_toml(&[("r", "true", action)]));
        assert_eq!(error.name.as_deref(), Some("r"));
        assert_eq!(
            error.message,
            format!("unknown action `{action}`: use allow, require_approval or deny")
        );
    }
}

#[test]
fn missing_and_mistyped_fields_are_errors() {
    let cases = [
        (
            "[[rule]]\nwhen = \"true\"\naction = \"deny\"\n",
            None,
            "rule 1 has no `name`",
        ),
        (
            "[[rule]]\nname = 7\nwhen = \"true\"\naction = \"deny\"\n",
            None,
            "rule 1: `name` must be a string",
        ),
        (
            "[[rule]]\nname = \"r\"\naction = \"deny\"\n",
            Some("r"),
            "missing `when`",
        ),
        (
            "[[rule]]\nname = \"r\"\nwhen = true\naction = \"deny\"\n",
            Some("r"),
            "`when` must be a string",
        ),
        (
            "[[rule]]\nname = \"r\"\nwhen = \"true\"\n",
            Some("r"),
            "missing `action`",
        ),
        (
            "[[rule]]\nname = \"r\"\nwhen = \"true\"\naction = [\"deny\"]\n",
            Some("r"),
            "`action` must be a string",
        ),
        (
            "rule = \"x\"\n",
            None,
            "`rule` must be an array of tables ([[rule]])",
        ),
        ("rule = [1]\n", None, "rule 1 is not a table"),
    ];
    for (text, name, message) in cases {
        let error = parse_error(text);
        assert_eq!(error.name.as_deref(), name, "{text}");
        assert_eq!(error.message, message, "{text}");
    }
}

#[test]
fn cel_syntax_errors_surface_when_parsing() {
    let error = parse_error(&rules_toml(&[
        ("fine", "true", "allow"),
        ("broken", "diff.errors.introduced >", "deny"),
    ]));
    assert_eq!(error.name.as_deref(), Some("broken"));
    assert!(
        error.message.starts_with("invalid `when`: Syntax error: "),
        "{error}"
    );
    assert!(error.message.ends_with("at line 1, column 25"), "{error}");

    for when in [
        "diff.grounding.exists(t, )",
        "diff..errors",
        "'unterminated",
        "diff.errors introduced",
        "has(diff)",
        "[1].exists(1, true)",
        "",
    ] {
        let error = parse_error(&rules_toml(&[("r", when, "deny")]));
        assert_eq!(error.name.as_deref(), Some("r"), "{when}");
        assert!(
            error.message.starts_with("invalid `when`: "),
            "{when}: {error}"
        );
    }
}

#[test]
fn toml_syntax_errors_carry_their_position() {
    let error = parse_error("[[rule]]\nname = \"a\"\nwhen = \"true\"\naction = deny\n");
    assert_eq!(error.name, None);
    assert!(
        error
            .message
            .starts_with("invalid TOML at line 4, column 10: "),
        "{error}"
    );

    let error = parse_error("[[rule]]\nname = \"a\"\nname = \"b\"\n");
    assert!(
        error.message.starts_with("invalid TOML at line 3"),
        "{error}"
    );
}

#[test]
fn rules_changed_after_parsing_are_evaluated_as_changed() {
    let diff = fixture_named("diff-identity.json");
    let mut set = rule_set(&[("r", "false", "deny")]);
    assert_eq!(set.evaluate(&diff).outcome, Action::Allow);

    set.rules[0].when = "diff.summary.root_inputs == 100".into();
    assert_eq!(fired(&set.evaluate(&diff)), [("r", Action::Deny)]);

    set.rules[0].when = "diff.summary.root_inputs ==".into();
    let evaluation = set.evaluate(&diff);
    assert_eq!(fired(&evaluation), [("r", Action::Deny)]);
    assert!(
        evaluation.errors[0]
            .message
            .starts_with("invalid `when`: Syntax error"),
        "{evaluation:?}"
    );

    set.rules.push(Rule {
        name: "added".into(),
        when: "true".into(),
        action: Action::RequireApproval,
    });
    set.rules.remove(0);
    assert_eq!(
        fired(&set.evaluate(&diff)),
        [("added", Action::RequireApproval)]
    );
}

#[test]
fn evaluation_is_pure_and_rule_sets_are_shareable() {
    fn shareable<T: Send + Sync + Clone + 'static>() {}
    shareable::<RuleSet>();
    shareable::<Evaluation>();
    shareable::<PolicyError>();

    let diff = fixture_named("diff-introduced-error.json");
    let before = diff.clone();
    let set = RuleSet::defaults();
    let first = set.evaluate(&diff);
    assert_eq!(set.evaluate(&diff), first);
    assert_eq!(set.clone().evaluate(&diff), first);
    assert_eq!(diff, before);

    let shared = std::sync::Arc::new(set);
    let threads: Vec<_> = (0..4)
        .map(|_| {
            let shared = std::sync::Arc::clone(&shared);
            let diff = diff.clone();
            std::thread::Builder::new()
                .spawn(move || shared.evaluate(&diff))
                .unwrap()
        })
        .collect();
    for thread in threads {
        assert_eq!(thread.join().unwrap(), first);
    }
}
