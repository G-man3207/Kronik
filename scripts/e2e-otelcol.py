#!/usr/bin/env python3
"""M28: what a real `kronik serve` exports arrives in an OpenTelemetry
Collector (ADR 0081), pinned by digest, in a container on 127.0.0.1.

Usage: [KRONIK_BIN=target/release/kronik] python3 scripts/e2e-otelcol.py
       python3 scripts/e2e-otelcol.py --capture

- Traces and metrics go to the Collector's `otlp` receiver (http), with the
  turns of two calls through three actors, one with a `traceparent`, and of a
  turn that fails. The audit lines are JSON, not OTLP (ADR 0083): they go to
  its `webhook_event` receiver, as the webhook sink.
- What arrived is read from the Collector's `file` exporter: the spans, the
  metrics, and the audit lines, which `kronik audit verify` compares with the
  log. Its `debug` exporter and its own counters must show the same batches
  and no refused item, and Kronik no failed delivery.
- The Collector's encoding of a fixed request must still be the golden sample
  of crates/kronik-otel/tests/spans.rs. `--capture` writes that sample and
  does nothing else.

Needs Python 3, Docker and the release build of kronik; builds nothing. The
container and the scratch directory under /var/tmp are removed at the end. The
`nightly` workflow's `otel-jaeger` job runs it.
"""
import argparse
import http.client
import json
import os
from pathlib import Path
import re
import sys
import tempfile
import urllib.error
import urllib.request

sys.dont_write_bytecode = True  # no __pycache__ in scripts/
from kronikd import Daemon, ROOT, artifact, command, docker_image, free_port, wait_for, write  # noqa: E402

# otel/opentelemetry-collector-contrib 0.166.0: the core distribution has no
# webhook_event receiver.
IMAGE = ("otel/opentelemetry-collector-contrib:0.166.0"
         "@sha256:3e18fe04181de50bdd72e23ad4a4d6214b54351e63d496f1c58127cc4541ad7f")
GOLDEN = ROOT / "crates/kronik-otel/tests/golden/otelcol-traces.binpb"
COUNTER = ROOT / "tests/guests/counter.wasm"
TRACEPARENT = "00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01"
REASON = "OpenTelemetry Collector proof"

CONFIG = """\
receivers:
  otlp:
    protocols:
      http: {endpoint: "0.0.0.0:4318"}
  webhook_event: {endpoint: "0.0.0.0:8088", path: /audit, split_logs_at_newline: true}
exporters:
  debug: {verbosity: basic}
  file/json: {path: /out/otlp.jsonl}
  file/proto: {path: /out/traces.binpb, format: proto}
service:
  telemetry:
    metrics:
      readers:
        - pull: {exporter: {prometheus: {host: "0.0.0.0", port: 8888}}}
  pipelines:
    traces: {receivers: [otlp], exporters: [debug, file/json, file/proto]}
    metrics: {receivers: [otlp], exporters: [debug, file/json]}
    logs: {receivers: [webhook_event], exporters: [debug, file/json]}
"""

# The golden sample's request, with every field that spans.rs fills in. As
# JSON its fields go by name: the Collector, not Kronik, knows their numbers.
SAMPLE_TRACE = "4b" * 16
SAMPLE = {"resourceSpans": [{
    "resource": {"attributes": [{"key": "service.name", "value": {"stringValue": "kronik"}}]},
    "scopeSpans": [{
        "scope": {"name": "kronik", "version": "0.1.0-dev"},
        "spans": [{
            "traceId": SAMPLE_TRACE, "spanId": "01" * 8, "parentSpanId": "02" * 8,
            "name": "counter message get", "kind": 2,
            "startTimeUnixNano": "1761500000123000000", "endTimeUnixNano": "1761500000124000000",
            "attributes": [{"key": "kronik.actor.kind", "value": {"stringValue": "counter"}},
                           {"key": "kronik.fuel_used", "value": {"intValue": "42"}}],
            "links": [{"traceId": SAMPLE_TRACE, "spanId": "03" * 8,
                       "attributes": [{"key": "kronik.link", "value": {"stringValue": "call"}}]}],
            "status": {"message": "TURN_FAILED", "code": 2},
        }],
    }],
}]}


def attrs(item):
    """The attributes of a span, link, resource or data point, by key."""
    return {a["key"]: next(iter(a["value"].values())) for a in item.get("attributes", [])}


class Collector:
    """The pinned Collector, its files in `root`/out."""

    def __init__(self, root):
        self.out = root / "out"
        self.out.mkdir()
        write(root / "otelcol.yaml", CONFIG)
        docker_image(IMAGE, 600)
        self.name = f"kronik-otelcol-{os.getpid()}"
        # The container's user is the caller, so that it can write the files.
        command("docker", "run", "--detach", "--name", self.name, "--user", f"{os.getuid()}:{os.getgid()}",
                "--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
                "--pids-limit", "256", "--memory", "512m",
                "--publish", "127.0.0.1::4318", "--publish", "127.0.0.1::8088", "--publish", "127.0.0.1::8888",
                "--volume", f"{root / 'otelcol.yaml'}:/etc/otelcol-contrib/config.yaml:ro",
                "--volume", f"{self.out}:/out", IMAGE)

    def start(self):
        self.otlp, self.webhook, self.telemetry = (
            "http://" + command("docker", "port", self.name, f"{port}/tcp").stdout.decode().split()[0]
            for port in (4318, 8088, 8888))
        wait_for("the Collector answers", lambda: self.post(b"", "application/x-protobuf")[0] == 200, 60,
                 retry=(OSError, http.client.HTTPException))

    def post(self, body, content_type):
        request = urllib.request.Request(self.otlp + "/v1/traces", body, {"content-type": content_type})
        try:
            with urllib.request.urlopen(request, timeout=10) as response:
                return response.status, response.read()
        except urllib.error.HTTPError as error:
            return error.code, error.read()

    def exported(self, kind):
        """The resource items of one kind that the JSON file holds so far."""
        path = self.out / "otlp.jsonl"
        lines = path.read_text().split("\n")[:-1] if path.exists() else []
        return [item for line in lines for item in json.loads(line).get(kind, [])]

    def spans(self):
        return [(s, rs) for rs in self.exported("resourceSpans") for ss in rs["scopeSpans"] for s in ss["spans"]]

    def metrics(self):
        """Every pushed metric of the last push of each name."""
        return {m["name"]: m for rm in self.exported("resourceMetrics")
                for sm in rm["scopeMetrics"] for m in sm["metrics"]}

    def audit_lines(self):
        """The audit lines: one log record each. The receiver makes one more,
        empty, of the newline that ends a delivery."""
        bodies = [r["body"].get("stringValue", "") for rl in self.exported("resourceLogs")
                  for sl in rl["scopeLogs"] for r in sl["logRecords"]]
        return [b for b in bodies if b]

    def requests(self):
        """The trace requests as the Collector encodes them: the `file`
        exporter writes each after its length, 4 bytes big-endian."""
        path, requests = self.out / "traces.binpb", []
        data = path.read_bytes() if path.exists() else b""
        while len(data) >= 4:
            end = 4 + int.from_bytes(data[:4], "big")
            if len(data) < end:
                break  # still being written
            requests.append(data[4:end])
            data = data[end:]
        return requests

    def counters(self):
        """The Collector's own counters of items, summed over their labels."""
        with urllib.request.urlopen(self.telemetry + "/metrics", timeout=10) as response:
            text = response.read().decode()
        totals = {}
        for name, value in re.findall(r"^(otelcol_(?:receiver|exporter)_\w+?)(?:_total)?(?:\{.*\})? (\S+)$", text, re.M):
            totals[name] = totals.get(name, 0) + float(value)
        return totals

    def logs(self):
        r = command("docker", "logs", self.name)
        return (r.stdout + r.stderr).decode(errors="replace")

    def remove(self):
        command("docker", "rm", "--force", "--volumes", self.name)


def capture(collector):
    """The Collector's encoding of SAMPLE."""
    status, body = collector.post(json.dumps(SAMPLE).encode(), "application/json")
    assert status == 200, (status, body)
    return wait_for("the sample is written", collector.requests, 30)[0]


def check_strictness(collector, sample):
    """What the Collector does with a request it does not understand."""
    # Field 1000, length-delimited: no OTLP message has it.
    status, body = collector.post(sample + b"\xc2\x3e\x03abc", "application/x-protobuf")
    assert status == 200, (status, body)
    both = wait_for("the request with an unknown field", lambda: collector.requests()[1:2], 30)
    assert both == [sample], "the Collector kept the unknown field"
    # A partial success that is present and empty: nothing was rejected.
    assert body == b"\x0a\x00", body
    status, body = collector.post(b"\xff\xff\xff", "application/x-protobuf")
    assert status == 400, (status, body)
    print("ok: an unknown field is dropped without a warning, a malformed request is refused with 400")


def three_actors(port, headers):
    """counter/a calls counter/b, which calls counter/x; the root turn's id."""
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=30)
    connection.request("POST", "/counter/a/call", b"counter/b call", {"content-type": "text/plain", **headers})
    response = connection.getresponse()
    body = response.read().decode()
    assert response.status == 200 and "reply reply " in body, (response.status, body)
    return response.getheader("kronik-turn-id")


def failing_turn(port):
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=30)
    connection.request("POST", "/counter/f/trap", b"")
    response = connection.getresponse()
    body = response.read().decode()
    assert response.status >= 500, (response.status, body)


def check_trace(collector, trace, turn, traceparent):
    """One connected trace of three actors, as the Collector received it."""
    spans = [s for s, rs in collector.spans() if s["traceId"] == trace]
    by_id = {s["spanId"]: s for s in spans}
    names = [s["name"] for s in spans]
    assert len(spans) == len(by_id) == 5, names
    turns = sorted(f'{attrs(s)["kronik.actor.kind"]}/{attrs(s)["kronik.actor.key"]}'
                   for s in spans if "kronik.turn_id" in attrs(s))
    assert turns == ["counter/a", "counter/b", "counter/x"], turns
    assert names.count("actor.call") == 2, names
    (root,) = [s for s in spans if not s.get("parentSpanId")]
    assert attrs(root)["kronik.turn_id"] == turn, attrs(root)
    for s in spans:
        assert int(s["startTimeUnixNano"]) <= int(s["endTimeUnixNano"]), s
        if s is not root:
            parent = by_id[s["parentSpanId"]]
            assert (int(parent["startTimeUnixNano"]) <= int(s["startTimeUnixNano"])
                    and int(s["endTimeUnixNano"]) <= int(parent["endTimeUnixNano"])), (parent, s)
    for s in spans:
        links = [(link["traceId"], link["spanId"], attrs(link)["kronik.link"]) for link in s.get("links", [])]
        if attrs(s).get("kronik.message.source") == "call":
            assert s["kind"] == 2 and by_id[s["parentSpanId"]]["name"] == "actor.call", s
            assert links == [(trace, s["parentSpanId"], "call")], links
        elif s is root and traceparent:
            _, theirs, parent, _ = traceparent.split("-")
            assert links == [(theirs, parent, "traceparent")], links
        else:
            assert not links, links


def check_traces(daemon, collector, calls):
    for turn, traceparent in calls:
        root = daemon.api("GET", f"/v1/turns/{turn}")[1]["causal_key"]["root"]
        wait_for(f"the trace {root}",
                 lambda: sum(s["traceId"] == root for s, _ in collector.spans()) >= 5, 30)
        check_trace(collector, root, turn, traceparent)
    failed = wait_for("the failed turn's span",
                      lambda: [s for s, _ in collector.spans()
                               if attrs(s).get("kronik.actor.key") == "f"], 30)
    assert [s["status"]["code"] for s in failed] == [2] and failed[0]["status"]["message"], failed
    ours = [(s, rs) for s, rs in collector.spans() if s["traceId"] != SAMPLE_TRACE]
    ids = {(s["traceId"], s["spanId"]) for s, _ in ours}
    assert len(ids) == len(ours), "a span arrived twice"
    for _, rs in ours:
        resource = attrs(rs["resource"])
        assert resource["service.name"] == "kronik" and resource["kronik.engine"], resource
    print(f"ok: traces: {len(ours)} spans, {len(calls)} traces of three actors, one failed turn "
          f"({failed[0]['status']['message']})")


def check_metrics(collector):
    def turns():
        points = collector.metrics().get("kronik_turns_total", {}).get("sum", {}).get("dataPoints", [])
        return {attrs(p)["outcome"]: int(p["asInt"]) for p in points if attrs(p).get("kind") == "counter"}
    # The turns of the two calls, and the one that failed.
    wait_for("the counter of turns", lambda: turns().get("committed") == 6 and sum(turns().values()) == 7, 30)
    metrics = collector.metrics()
    kinds = {kind: [m for m in metrics.values() if kind in m] for kind in ("sum", "gauge", "histogram")}
    assert all(kinds.values()) and sum(map(len, kinds.values())) == len(metrics), {k: len(v) for k, v in kinds.items()}
    for m in kinds["sum"]:
        assert m["sum"]["isMonotonic"] and m["sum"]["aggregationTemporality"] == 2, m
    for m in kinds["histogram"]:
        assert m["histogram"]["aggregationTemporality"] == 2, m
        for p in m["histogram"]["dataPoints"]:
            counts = [int(c) for c in p["bucketCounts"]]
            assert len(counts) == len(p["explicitBounds"]) + 1 and sum(counts) == int(p["count"]), m
    for name in ("kronik_export_dropped_total", "kronik_export_gaps_total"):
        points = metrics.get(name, {}).get("sum", {}).get("dataPoints", [])
        assert not any(int(p["asInt"]) for p in points), metrics[name]
    print("ok: metrics: " + ", ".join(f"{len(v)} {k}s" for k, v in kinds.items()))


def exported_all(daemon):
    streams = daemon.cli("export", "status")["streams"]
    return streams if all(s["enabled"] and s["cursor"] == s["applied_lsn"] for s in streams) else None


def check_audit(daemon, collector, config, root, expected):
    """The lines that `audit show` printed, each once and in order; then
    complete by m28-otel's definition (§4.5), which leaves the reasons out."""
    wait_for(f"{len(expected)} audit lines", lambda: len(collector.audit_lines()) >= len(expected), 30)
    lines = collector.audit_lines()
    assert [json.loads(line) for line in lines] == expected, (lines, expected)
    # `audit verify` reads a directory sink: the lines become one.
    write(root / "audit" / f"audit-v2-{1:020}.jsonl", "".join(line + "\n" for line in lines), 0o640)
    report = command(daemon.bin, "--json", "audit", "verify", "--sink", f"file://{root / 'audit'}/",
                     "--config", config, "--data-dir", daemon.data)
    report = json.loads(report.stdout)
    assert report["complete"] and report["expected"] == report["lines"] == len(lines), report
    print(f"ok: audit: {len(lines)} lines, complete compared with the log")


def check_collector(collector):
    """The Collector's log shows every item it accepted, its files hold them,
    and it refused none."""
    def counts():
        log, counters = collector.logs(), collector.counters()
        points = [p for rm in collector.exported("resourceMetrics") for sm in rm["scopeMetrics"]
                  for m in sm["metrics"] for kind in ("sum", "gauge", "histogram")
                  for p in m.get(kind, {}).get("dataPoints", [])]
        records = [r for rl in collector.exported("resourceLogs") for sl in rl["scopeLogs"] for r in sl["logRecords"]]
        return {kind: (int(counters.get("otelcol_receiver_accepted_" + kind, 0)),
                       sum(map(int, re.findall(rf'"{field}": (\d+)', log))), len(items))
                for kind, field, items in (("spans", "spans", collector.spans()),
                                           ("metric_points", "data points", points),
                                           ("log_records", "log records", records))}
    # The files are written within a second.
    wait_for("the accepted, logged and written items are the same",
             lambda: all(len(set(c)) == 1 and c[0] for c in counts().values()), 10)
    lost = {name: n for name, n in collector.counters().items() if n and re.search("refused|failed", name)}
    assert not lost, lost
    bad = [line for line in collector.logs().splitlines()
           if re.match(r"\S+Z\t(warn|error|dpanic|panic|fatal)\t", line)]
    assert not bad, bad
    print("ok: the Collector accepted, logged and wrote "
          + ", ".join(f"{c[0]} {kind.replace('_', ' ')}" for kind, c in counts().items()) + ", and refused none")


def prove(collector, binary, root):
    check_strictness(collector, capture(collector))
    config = root / "kronik.toml"
    # An admin listener and a run directory of its own: the host may run
    # another daemon.
    write(config, f"""\
[server]
admin_listen = "127.0.0.1:{free_port()}"

[foreign]
run_dir = "{root / 'run'}"

[otel]
endpoint = "{collector.otlp}"
# Test data only: real deployments keep the default, hashed.
actor_keys = "plain"
interval = "200ms"
metrics_interval = "500ms"

[audit]
sink = "{collector.webhook}/audit"
interval = "200ms"
""")
    log = root / "serve.log"
    daemon = Daemon(str(binary), str(root / "data"), str(root / "api.sock"), free_port(), log, config=str(config))
    try:
        daemon.start(env={"KRONIK_LOG": "warn"})
        daemon.cli("deploy", str(COUNTER), "--reason", REASON)
        calls = [(three_actors(daemon.port, {}), None),
                 (three_actors(daemon.port, {"traceparent": TRACEPARENT}), TRACEPARENT)]
        failing_turn(daemon.port)
        # A configuration record (the deploy) and an AuditEvent.
        daemon.cli("snapshot", "create", "--reason", REASON)
        streams = wait_for("both streams are exported", lambda: exported_all(daemon), 60)
        assert {s["name"] for s in streams} == {"traces", "audit"}, streams
        check_traces(daemon, collector, calls)
        check_metrics(collector)
        audited = daemon.cli("audit", "show", "--limit", "1000")["lines"]
        daemon.stop()
        check_audit(daemon, collector, config, root, audited)
        # Each delivery that fails or that the Collector rejects, whole or in
        # part, is a warning of the exporter. One retry is the node's own: its
        # secret inventory changed while a batch was on its way.
        warnings = [line for line in log.read_text().splitlines()
                    if "kronik_otel" in line and not re.search(r'code="?(SECRET_)?UNAVAILABLE\b', line)]
        assert not warnings, warnings
    except BaseException:
        print(f"--- serve log ---\n{log.read_text()[-4000:]}", file=sys.stderr)
        raise
    finally:
        if daemon.proc and daemon.proc.poll() is None:
            daemon.kill9()
    check_collector(collector)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--capture", action="store_true", help="write the golden sample and exit")
    parser.add_argument("--bin", type=Path, default=artifact("KRONIK_BIN", "release", "kronik"))
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="kronik-otelcol-", dir="/var/tmp") as scratch:
        collector = Collector(Path(scratch))
        try:
            collector.start()
            if args.capture:
                GOLDEN.write_bytes(capture(collector))
                print(f"wrote {GOLDEN.relative_to(ROOT)}")
                return
            prove(collector, args.bin.resolve(), Path(scratch))
            assert collector.requests()[0] == GOLDEN.read_bytes(), \
                f"the Collector's encoding of the sample is not {GOLDEN.name}; see --capture"
            print("ok: the golden sample is still the Collector's encoding")
        except BaseException:
            print(f"--- Collector log ---\n{collector.logs()[-4000:]}", file=sys.stderr)
            raise
        finally:
            collector.remove()
    print("PASS: traces, metrics and the audit export reach an OpenTelemetry Collector")


if __name__ == "__main__":
    main()
