//! Metrics over OTLP (m28-otel §3.7): every `[otel] metrics_interval`, the
//! `kronik-metrics` registry as one `ExportMetricsServiceRequest` to
//! `<endpoint>/v1/metrics`, cumulative since the daemon's start. Each push
//! replaces the last, so a failed one is only logged. Label values are
//! scrubbed for secrets, and without a certified secret inventory the push
//! is skipped (ADR 0082).

use std::sync::Arc;
use std::time::Duration;

use kronik_core::authority::AuthLease;
use kronik_core::error::ApiError;
use kronik_metrics::{BUCKETS, Sample, SampleValue, Type};
use kronik_sched::Node;
use prost::Message as _;

use crate::follow::{Delivery, Stream};
use crate::otlp::collector::metrics::v1::{
    ExportMetricsServiceRequest, ExportMetricsServiceResponse,
};
use crate::otlp::common::v1::KeyValue;
use crate::otlp::metrics::v1::{
    AggregationTemporality, Gauge, Histogram, HistogramDataPoint, Metric, NumberDataPoint,
    ResourceMetrics, ScopeMetrics, Sum, metric, number_data_point,
};
use crate::spans::{self, Resource};

/// The samples as OTLP metrics: counters as monotonic cumulative sums,
/// gauges as gauges, histograms as cumulative explicit-bound histograms.
/// One metric per catalog entry, one data point per label set.
pub fn request(
    resource: &Resource,
    samples: &[Sample],
    start_unix_nano: u64,
    now_unix_nano: u64,
) -> ExportMetricsServiceRequest {
    let mut metrics: Vec<Metric> = Vec::new();
    for s in samples {
        if metrics.last().is_none_or(|m| m.name != s.def.name) {
            let cumulative = AggregationTemporality::Cumulative as i32;
            metrics.push(Metric {
                name: s.def.name.into(),
                description: s.def.help.into(),
                unit: if s.def.kind == Type::Histogram {
                    "s".into()
                } else {
                    String::new()
                },
                data: Some(match s.def.kind {
                    Type::Counter => metric::Data::Sum(Sum {
                        data_points: Vec::new(),
                        aggregation_temporality: cumulative,
                        is_monotonic: true,
                    }),
                    Type::Gauge => metric::Data::Gauge(Gauge::default()),
                    Type::Histogram => metric::Data::Histogram(Histogram {
                        data_points: Vec::new(),
                        aggregation_temporality: cumulative,
                    }),
                }),
                ..Default::default()
            });
        }
        let attributes: Vec<KeyValue> = s.labels.iter().map(|(k, v)| spans::s(k, v)).collect();
        let number = |value| NumberDataPoint {
            attributes: attributes.clone(),
            start_time_unix_nano: start_unix_nano,
            time_unix_nano: now_unix_nano,
            value: Some(value),
            ..Default::default()
        };
        let Some(data) = metrics.last_mut().and_then(|m| m.data.as_mut()) else {
            continue;
        };
        match (data, &s.value) {
            (metric::Data::Sum(sum), SampleValue::Counter(c)) => sum.data_points.push(number(
                number_data_point::Value::AsInt(i64::try_from(*c).unwrap_or(i64::MAX)),
            )),
            (metric::Data::Gauge(g), SampleValue::Gauge(v)) => g
                .data_points
                .push(number(number_data_point::Value::AsDouble(*v))),
            (
                metric::Data::Histogram(h),
                SampleValue::Histogram {
                    buckets,
                    sum,
                    count,
                },
            ) => {
                // The registry's buckets are cumulative (`le`); OTLP's
                // count each bucket on its own, with one past the last bound.
                let mut counts = Vec::with_capacity(BUCKETS.len() + 1);
                let mut below = 0;
                for &b in buckets {
                    counts.push(b.saturating_sub(below));
                    below = b;
                }
                counts.push(count.saturating_sub(below));
                h.data_points.push(HistogramDataPoint {
                    attributes,
                    start_time_unix_nano: start_unix_nano,
                    time_unix_nano: now_unix_nano,
                    count: *count,
                    sum: Some(*sum),
                    bucket_counts: counts,
                    explicit_bounds: BUCKETS.to_vec(),
                    ..Default::default()
                });
            }
            _ => {}
        }
    }
    ExportMetricsServiceRequest {
        resource_metrics: vec![ResourceMetrics {
            resource: Some(resource.otlp()),
            scope_metrics: vec![ScopeMetrics {
                scope: Some(resource.scope()),
                metrics,
                schema_url: String::new(),
            }],
            schema_url: String::new(),
        }],
    }
}

/// A push's encoded request: the registry with each label value scrubbed as
/// span attributes and audit lines are, by one scrubber (ADR 0082), the one
/// the node keeps for its certified inventory (#1938). While the node's
/// secret inventory is not certified, its error, and nothing is pushed.
fn body(
    node: &Node,
    resource: &Resource,
    start_unix_nano: u64,
    now_unix_nano: u64,
) -> Result<Vec<u8>, ApiError> {
    let scrubber = node.secret_scrubber()?;
    let samples = kronik_metrics::snapshot_with(|value| scrubber.text(value));
    Ok(request(resource, &samples, start_unix_nano, now_unix_nano).encode_to_vec())
}

/// Pushes the registry every `interval`, forever. `before` sets the
/// scrape-time gauges first, as the admin endpoint does.
#[allow(clippy::too_many_arguments)]
pub async fn push_loop(
    node: Arc<Node>,
    endpoint: String,
    headers: Vec<(String, String)>,
    service_name: String,
    branch: String,
    interval: Duration,
    before: impl Fn() + Send,
    stop: Arc<Stream>,
    original: AuthLease,
) {
    let env = node.env().clone();
    let start = env.clock.wall_ms().saturating_mul(1_000_000);
    let url = format!("{endpoint}/v1/metrics");
    loop {
        if stop.is_stopping() {
            return;
        }
        tokio::select! {
            biased;
            () = stop.stopped() => return,
            () = original.cancelled() => return,
            () = env.clock.sleep(interval) => {}
        }
        before();
        let resource = Resource {
            service_name: &service_name,
            service_version: kronik_runtime::KRONIK_VERSION,
            node: &branch,
            engine: kronik_runtime::ENGINE_VERSION,
        };
        let now = env.clock.wall_ms().saturating_mul(1_000_000);
        let body = match body(&node, &resource, start, now) {
            Ok(body) => body,
            Err(error) => {
                tracing::warn!(
                    code = %error.code,
                    "otel: no certified secret inventory to scrub metric labels with; this push is skipped"
                );
                continue;
            }
        };
        let resp = crate::http::post(
            &node,
            url.clone(),
            headers.clone(),
            "application/x-protobuf",
            body.into(),
            original.clone(),
        )
        .await;
        let delivery = crate::traces::otlp_delivery(resp, node.env().clock.wall_ms(), |b| {
            ExportMetricsServiceResponse::decode(b)
                .ok()
                .and_then(|r| r.partial_success)
                .map(|p| p.rejected_data_points)
        });
        if let Delivery::Dropped { code } | Delivery::Retry { code, .. } = delivery {
            tracing::warn!(
                code,
                "otel: pushing metrics failed; the next push replaces it"
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counters_gauges_and_histograms_map_to_otlp() {
        // The registry is process-global and other tests in this binary record
        // log fsyncs through their stores; assert on the delta this test adds
        // rather than assuming exclusivity (the runner's parallel schedule
        // otherwise leaves counts from earlier observations here).
        let before = kronik_metrics::snapshot();
        let counts_before = histogram_counts(before.as_slice());
        kronik_metrics::inc(
            "kronik_turns_total",
            &[("kind", "counter"), ("outcome", "committed")],
        );
        kronik_metrics::set("kronik_applied_lsn", &[], 12.0);
        kronik_metrics::observe(
            "kronik_log_fsync_duration_seconds",
            &[],
            Duration::from_millis(3),
        );
        kronik_metrics::observe(
            "kronik_log_fsync_duration_seconds",
            &[],
            Duration::from_secs(60),
        );
        let counts_after = histogram_counts(&kronik_metrics::snapshot());
        let pick = |rows: &[HistogramSeries]| {
            rows.iter()
                .find(|(name, labels, _)| {
                    *name == "kronik_log_fsync_duration_seconds" && labels.is_empty()
                })
                .map(|(_, _, counts)| counts.clone())
                .unwrap_or_default()
        };
        let after = pick(&counts_after);
        let before = pick(&counts_before);
        let delta: Vec<u64> = after
            .iter()
            .enumerate()
            .map(|(i, after)| after - before.get(i).copied().unwrap_or(0))
            .collect();
        let resource = Resource {
            service_name: "kronik",
            service_version: "v",
            node: "main",
            engine: "e",
        };
        let req = request(&resource, &kronik_metrics::snapshot(), 1, 2);
        // Spans and metrics leave the node as one resource under one scope.
        let traces = spans::request(&resource, Vec::new()).resource_spans;
        assert_eq!(req.resource_metrics[0].resource, traces[0].resource);
        assert_eq!(
            req.resource_metrics[0].scope_metrics[0].scope,
            traces[0].scope_spans[0].scope
        );
        let metrics = &req.resource_metrics[0].scope_metrics[0].metrics;
        let find = |n: &str| metrics.iter().find(|m| m.name == n).unwrap();
        let Some(metric::Data::Sum(sum)) = &find("kronik_turns_total").data else {
            panic!()
        };
        assert!(sum.is_monotonic);
        assert_eq!(
            sum.aggregation_temporality,
            AggregationTemporality::Cumulative as i32
        );
        let p = &sum.data_points[0];
        assert_eq!((p.start_time_unix_nano, p.time_unix_nano), (1, 2));
        assert_eq!(p.value, Some(number_data_point::Value::AsInt(1)));
        assert_eq!(p.attributes[0].key, "kind");
        let Some(metric::Data::Gauge(g)) = &find("kronik_applied_lsn").data else {
            panic!()
        };
        assert_eq!(
            g.data_points[0].value,
            Some(number_data_point::Value::AsDouble(12.0))
        );
        let Some(metric::Data::Histogram(h)) = &find("kronik_log_fsync_duration_seconds").data
        else {
            panic!()
        };
        let p = &h.data_points[0];
        assert_eq!(p.explicit_bounds.len() + 1, p.bucket_counts.len());
        assert_eq!(p.count, p.bucket_counts.iter().sum::<u64>());
        // 3 ms falls in (2.5 ms, 5 ms]; 60 s past the last bound. The registry
        // is process-global and other tests keep recording through their
        // stores while this test runs, so the observations show up as lower
        // bounds at the mapped buckets: exact equality would race them.
        assert!(
            delta[3] >= 1,
            "3 ms must land in the (2.5 ms, 5 ms] bucket: {delta:?}"
        );
        assert!(
            *delta.last().unwrap() >= 1,
            "60 s must land past the last bound: {delta:?}"
        );
        assert!(delta.iter().sum::<u64>() >= 2, "{delta:?}");
    }

    #[tokio::test]
    async fn a_push_scrubs_label_values_and_is_not_made_without_the_inventory() {
        use crate::otlp::common::v1::any_value;
        use kronik_core::error::ErrorCode;
        use kronik_proto::log::v1 as pb;

        let data = tempfile::tempdir().unwrap();
        let node = kronik_sched::start_local(
            kronik_core::env::Env::real(tokio::runtime::Handle::current()),
            data.path(),
            kronik_sched::NodeConfig::default(),
        )
        .await
        .unwrap();
        let audit = pb::Audit {
            token_id: "unix:uid=0".into(),
            reason: "metrics".into(),
            wall_time_ms: node.env().clock.wall_ms(),
        };
        // A secret whose value is part of its name, and a token-shaped
        // foreign actor name.
        let (name, value) = ("db-hunter22", "hunter22");
        let original = node.local_operator_authority().unwrap();
        node.secret_set(name, value.into(), &audit, false, original)
            .await
            .unwrap()
            .unwrap();
        let token = format!("kronik_{}", "A-_9".repeat(10) + "abc");
        kronik_metrics::set("kronik_secret_stale", &[("name", name)], 1.0);
        let foreign = [("isolation", "gvisor"), ("name", token.as_str())];
        kronik_metrics::set("kronik_foreign_pids", &foreign, 3.0);
        let clock = &node.env().clock;
        let deadline = clock.monotonic() + Duration::from_secs(10);
        let inventory = loop {
            match node.secret_values() {
                Ok(values) if values.iter().any(|(n, _)| n == name) => break values,
                _ => {
                    assert!(clock.monotonic() < deadline, "no certified inventory");
                    clock.sleep(Duration::from_millis(10)).await;
                }
            }
        };
        let secrets = kronik_sched::effects::secret_patterns(&inventory);
        let scrubbed = |text: &str| kronik_sched::scrub::for_log(text, Some(&secrets));
        let resource = Resource {
            service_name: "kronik",
            service_version: "v",
            node: "main",
            engine: "e",
        };
        use kronik_effects::http::output_compiles_on_thread;
        let before = output_compiles_on_thread();
        for _ in 1..50 {
            body(&node, &resource, 1, 2).unwrap();
        }
        let pushed = body(&node, &resource, 1, 2).unwrap();
        assert_eq!(output_compiles_on_thread() - before, 1);
        assert!(!pushed.windows(token.len()).any(|w| w == token.as_bytes()));
        let req = ExportMetricsServiceRequest::decode(pushed.as_slice()).unwrap();
        let names = |metric: &str| -> Vec<String> {
            let metrics = &req.resource_metrics[0].scope_metrics[0].metrics;
            let Some(metric::Data::Gauge(g)) =
                &metrics.iter().find(|m| m.name == metric).unwrap().data
            else {
                panic!("{metric}")
            };
            g.data_points
                .iter()
                .flat_map(|p| &p.attributes)
                .filter(|a| a.key == "name")
                .filter_map(|a| match a.value.as_ref()?.value.as_ref()? {
                    any_value::Value::StringValue(s) => Some(s.clone()),
                    _ => None,
                })
                .collect()
        };
        assert_ne!(scrubbed(name), name);
        assert_eq!(names("kronik_secret_stale"), [scrubbed(name)]);
        assert_eq!(names("kronik_foreign_pids"), [scrubbed(&token)]);
        // Without a certified inventory there is nothing to push.
        let _window = node.hold_secret_rebuild_window().await.unwrap();
        assert_eq!(
            body(&node, &resource, 1, 2).unwrap_err().code,
            ErrorCode::SecretUnavailable
        );
    }

    /// A histogram series: definition name, rendered label set, bucket counts.
    type HistogramSeries = (&'static str, Vec<(String, String)>, Vec<u64>);

    /// The histogram samples keyed by their definition name and label set:
    /// the delta a test adds is independent of observations other tests made
    /// first.
    fn histogram_counts(samples: &[kronik_metrics::Sample]) -> Vec<HistogramSeries> {
        samples
            .iter()
            .filter_map(|sample| match &sample.value {
                kronik_metrics::SampleValue::Histogram { buckets, .. } => Some((
                    sample.def.name,
                    sample
                        .labels
                        .iter()
                        .map(|(name, value)| ((*name).to_owned(), value.clone()))
                        .collect(),
                    buckets.to_vec(),
                )),
                _ => None,
            })
            .collect()
    }
}
