"""Parser boundary tests; actual CLI/API/WIT inventories use the built binary."""
import getopt
import json
import re
import runpy
import shlex
import tomllib
import unittest
from pathlib import Path

SURFACE = runpy.run_path(str(Path(__file__).resolve().parents[1] / "check-doc-surface.py"))


class DocumentationSurfaceTest(unittest.TestCase):
    def test_duplicate_sections_are_not_silently_overwritten(self):
        with self.assertRaises(SURFACE["InvalidSurface"]):
            SURFACE["sections"]("## state\nfirst\n## state\nsecond\n")

    def test_nested_headings_remain_inside_their_interface(self):
        result = SURFACE["sections"]("## state\ntext\n### example\nusage\n## sql\nnext\n")
        self.assertIn("usage", result["state"])
        self.assertNotIn("next", result["state"])

    def test_config_inventory_reads_exact_top_level_fields(self):
        source = '''
        /// pub struct Config { hidden: bool }
        pub struct Config {
            /// pub documented: Docs,
            pub server: Server,
            #[serde(deserialize_with = "events")]
            pub events: Events,
            fleet: Option<Fleet>,
        }
        pub struct ConfigError {
            pub message: String,
        }
        '''
        self.assertEqual(
            ["server", "events", "fleet"],
            SURFACE["config_fields"](source),
        )

    def test_config_inventory_fails_closed_without_fields(self):
        for source in ("pub struct ConfigError { message: String }",
                       "pub struct Config { }"):
            with self.subTest(source=source), self.assertRaises(SURFACE["InvalidSurface"]):
                SURFACE["config_fields"](source)

    def test_config_reference_reads_only_tables_of_the_config_section(self):
        guide = '''
## kronik.toml

### [server]
### [oidc] and the embedded UI
#### [ignored.nested]
### [simulators.model]
### Memory

## systemd

### [not-config]
'''
        self.assertEqual(
            {"server", "oidc", "simulators.model"},
            SURFACE["config_tables"](guide),
        )

    def test_config_reference_fails_closed_without_tables(self):
        for guide in ("## systemd\n", "## kronik.toml\n### Memory\n"):
            with self.subTest(guide=guide), self.assertRaises(SURFACE["InvalidSurface"]):
                SURFACE["config_tables"](guide)

    def test_new_top_level_config_table_requires_a_reference_table(self):
        source = '''
        pub struct Config {
            pub server: Server,
            pub simulators: Simulators,
            pub fleet: Option<Fleet>,
            pub events: Events,
        }
        '''
        guide = "## kronik.toml\n### [server]\n### [simulators.model]\n"
        self.assertEqual(
            ["fleet", "events"],
            SURFACE["undocumented_config"](source, guide),
        )

    def test_operations_guide_documents_every_top_level_config_table(self):
        root = Path(__file__).resolve().parents[2]
        self.assertEqual([], SURFACE["undocumented_config"](
            (root / "crates/kronik/src/config.rs").read_text(),
            (root / "docs/guides/operations.md").read_text(),
        ))

    def test_gateway_credentials_are_private_and_readable_by_the_service(self):
        root = Path(__file__).resolve().parents[2]
        unit = (root / "deploy/systemd/kronik.service").read_text()
        user, = re.findall(r"^User=(\S+)$", unit, re.MULTILINE)
        guide = (root / "docs/guides/operations.md").read_text()
        examples = SURFACE["fences"](SURFACE["sections"](guide)["TLS"])
        files = {}
        shell = "\n".join(body for lang, body in examples if lang == "sh")
        for line in shell.replace("\\\n", "").splitlines():
            if not line.startswith("install "):
                continue
            options, paths = getopt.getopt(shlex.split(line)[1:], "o:g:m:")
            flags = dict(options)
            for src in paths[:-1]:
                files[Path(paths[-1]) / Path(src).name] = flags["-o"], int(flags["-m"], 8)
        tls = next(tomllib.loads(body)["tls"] for lang, body in examples
                   if lang == "toml" and 'mode = "files"' in body)
        env, = re.findall(r"^\. (\S+)$", shell, re.MULTILINE)
        for name in (tls["cert_file"], tls["key_file"], env):
            with self.subTest(name=name):
                owner, mode = files[Path(name)]
                self.assertEqual(owner, user)
                self.assertIn(mode, (0o400, 0o600))

    def test_openbao_service_and_offline_commands_use_the_same_token(self):
        guide = (Path(__file__).resolve().parents[2] / "docs/guides/operations.md").read_text()
        keys = SURFACE["sections"](guide)["The master key"]
        kms = SURFACE["sections"](keys, 3)["KMS sources"]
        examples = SURFACE["fences"](kms)
        provider = next(tomllib.loads(body)["keys"]["openbao"] for lang, body in examples
                        if lang == "toml" and "[keys.openbao]" in body)
        (name, source), = re.findall(r"^LoadCredential=([^:]+):(\S+)$", kms, re.MULTILINE)
        directory, = re.findall(r"export CREDENTIALS_DIRECTORY=([^`]+)`", kms)
        self.assertEqual(provider["token_file"], name)
        self.assertEqual(Path(directory) / provider["token_file"], Path(source))

    def test_struct_inventory_reads_only_the_named_struct(self):
        source = '''
        pub struct GatewayConfig { pub max_body: usize }
        #[serde(deny_unknown_fields, default)]
        pub struct Gateway {
            /// Reverse proxies: their connections are exempt.
            pub timeout: Dur,
            pub upload_min_rate: Size,
        }
        '''
        self.assertEqual(["timeout", "upload_min_rate"], SURFACE["struct_fields"](source, "Gateway"))

    def test_gateway_keys_must_be_fields_of_the_gateway_struct(self):
        source = '''
        pub struct Gateway {
            pub timeout: Dur,
            pub upload_min_rate: Size,
        }
        '''
        guide = '''
## kronik.toml

### [gateway]

| Key | Default |
|---|---|
| `timeout` | `"30s"` |
| `max_body` | `"1MiB"` |

### [log]

| `group_commit_ms` | `2` |
'''
        documents = [
            ("guide.md", guide + "Bodies wait `[gateway] timeout` under `[gateway] upload_min_rate`.\n"),
            ("design.md", "| `[gateway] body_idle_timeout` | `\"30s\"` |\n`[gateway] timeout = \"60s\"`\n"),
        ]
        self.assertEqual(
            ["operations guide [gateway] table: max_body", "design.md: body_idle_timeout"],
            SURFACE["unknown_gateway_keys"](source, guide, documents),
        )

    def test_gateway_key_check_fails_closed_without_its_reference_table(self):
        source = "pub struct Gateway { pub timeout: Dur }"
        for guide in ("## kronik.toml\n### [log]\n| `timeout` | x |\n",
                      "## kronik.toml\n### [gateway]\nNo table.\n"):
            with self.subTest(guide=guide), self.assertRaises(SURFACE["InvalidSurface"]):
                SURFACE["unknown_gateway_keys"](source, guide, [])

    def test_the_documentation_names_only_real_gateway_keys(self):
        root = Path(__file__).resolve().parents[2]
        self.assertEqual([], SURFACE["unknown_gateway_keys"](
            (root / "crates/kronik/src/config.rs").read_text(),
            (root / "docs/guides/operations.md").read_text(),
            SURFACE["documentation"](root),
        ))

    def test_metrics_must_be_in_the_catalog_and_crates_are_not_metrics(self):
        catalog = '''
        pub const METRICS: &[Def] = &[
            Def { name: "kronik_blob_bytes", help: "Unlike kronik_blob_gone.", kind: Type::Gauge },
        ];
        '''
        note = '''
| `kronik_blob_bytes` | gauge |
| `kronik_gateway_uploads_total` | counter |
`kronik_blob_gone` and `kronik_proto` gains `kronik_runtime::Engine`.
'''
        self.assertEqual(
            ["kronik_blob_gone", "kronik_gateway_uploads_total"],
            SURFACE["unknown_metrics"](note, catalog, {"kronik_proto", "kronik_runtime"}),
        )

    def test_metric_check_fails_closed_without_a_catalog(self):
        with self.assertRaises(SURFACE["InvalidSurface"]):
            SURFACE["unknown_metrics"]("`kronik_blob_bytes`", "pub const METRICS: &[Def] = &[];", set())

    def test_the_metric_table_must_match_the_catalog(self):
        catalog = '''
        pub const METRICS: &[Def] = &[
            Def { name: "kronik_blob_bytes", help: "Bytes of blobs.", kind: Type::Gauge },
            Def {
                name: "kronik_turns_total",
                help: "Turns recorded.",
                kind: Type::Counter,
            },
            Def { name: "kronik_blob_objects", help: "Blob files.", kind: Type::Gauge },
            Def { name: "kronik_effects_total", help: "Effects.", kind: Type::Counter },
        ];
        '''
        reference = '''
| Metric | Type | What it counts |
| --- | --- | --- |
| `kronik_blob_bytes` | gauge | Bytes of blobs. |
| `kronik_turns_total` | gauge | Turns recorded. |
| `kronik_blob_objects` | gauge | Blob files on disk. |
| `kronik_blob_gone` | counter | Not exported. |
'''
        self.assertEqual(
            ["kronik_blob_gone", "kronik_blob_objects", "kronik_effects_total", "kronik_turns_total"],
            SURFACE["metric_table_drift"](reference, catalog),
        )

    def test_metric_table_check_fails_closed_on_an_unread_catalog(self):
        for catalog in ("pub const METRICS: &[Def] = &[];",
                        'Def { name: "kronik_a_total", help: "A \\"quoted\\" count.", kind: Type::Counter },'):
            with self.subTest(catalog=catalog), self.assertRaises(SURFACE["InvalidSurface"]):
                SURFACE["metric_table_drift"]("| `kronik_a_total` | counter | A count. |", catalog)

    def test_the_cli_reference_lists_every_catalog_metric(self):
        root = Path(__file__).resolve().parents[2]
        self.assertEqual([], SURFACE["metric_table_drift"](
            (root / "docs/reference/cli.md").read_text(),
            (root / "crates/kronik-metrics/src/lib.rs").read_text(),
        ))

    def test_the_m25_note_names_only_catalog_metrics(self):
        root = Path(__file__).resolve().parents[2]
        self.assertEqual([], SURFACE["unknown_metrics"](
            (root / "docs/design/m25-streaming-bodies.md").read_text(),
            (root / "crates/kronik-metrics/src/lib.rs").read_text(),
            SURFACE["workspace_crates"](root),
        ))

    def test_flags_must_be_listed_by_the_actual_cli_help(self):
        helps = [
            "Usage: kronik [OPTIONS] <COMMAND>\n\nOptions:\n      --json  Print JSON\n",
            "Usage: kronik limits set [OPTIONS] <KIND>\n      --upload-size <SIZE>  Largest body\n",
        ]
        note = '''
| --- | --- |
<!-- an aside -- not a flag -->
`kronik limits set <kind> --upload-size <size>`, with --json.
| `kronik upgrade check` | `Scratch` under `--scratch-dir` |
'''
        self.assertEqual(["--scratch-dir"], SURFACE["unknown_flags"](note, helps))

    def test_recovery_checks_each_hint_and_explanation_command(self):
        helps = {
            ("preview", "create"): "Usage: kronik preview create [OPTIONS] <PROPOSAL>\n  --reason <REASON>",
            ("preview", "delete"): "Usage: kronik preview delete [OPTIONS] <ID>\n  --reason <REASON>",
            ("fork", "create"): "Usage: kronik fork create [OPTIONS] --at <LSN>\n  --at <LSN>\n  --reason <REASON>",
            ("replay",): "Usage: kronik replay [OPTIONS] <FORK>\n  --reason <REASON>",
        }
        body = """Default hint: `kronik preview delete <id>` then `kronik preview create <proposal> --reason 'ok'`.

    kronik preview create <proposal>
    kronik fork create --reason "..." then kronik replay <fork> --reason "..."
    kronik preview delete --reason "  "
"""
        errors = list(SURFACE["explain_errors"](body, helps))
        self.assertIn("kronik preview delete <id>: missing --reason", errors)
        self.assertIn("kronik preview create <proposal>: missing --reason", errors)
        self.assertIn('kronik fork create --reason "...": missing --at', errors)
        self.assertIn('kronik preview delete --reason "  ": missing value for --reason', errors)
        self.assertIn('kronik preview delete --reason "  ": missing <ID>', errors)

    def test_recovery_accepts_complete_commands_and_prose_references(self):
        helps = {
            ("fork", "create"): "Usage: kronik fork create [OPTIONS] --at <LSN>\n  --at <LSN>\n  --reason <REASON>",
            ("blobs", "gc"): "Usage: kronik blobs gc [OPTIONS]\n  --reason <REASON>",
        }
        body = """Default hint: Run `kronik blobs gc --dry-run`.
The `kronik fork create` command starts a fork:

    kronik fork create --at <lsn> --reason "replay inputs"
"""
        self.assertEqual(list(SURFACE["explain_errors"](body, helps)), [])

    def test_concept_examples_need_reasons_even_without_placeholders(self):
        helps = {
            ("secret", "set"): "Usage: kronik secret set [OPTIONS] <NAME>\n  --reason <REASON>",
            ("privacy", "reseal"): "Usage: kronik privacy reseal [OPTIONS]\n  --reason <REASON>",
            ("upgrade", "roll"): "Usage: kronik upgrade roll [OPTIONS] --binary <PATH>\n  --binary <PATH>\n  --reason <REASON>",
        }
        body = """`kronik secret set` reads the value from stdin:

    kronik secret set <name>
    kronik privacy reseal

Run `kronik upgrade roll --binary <PATH>` on the leader.
"""
        self.assertCountEqual(SURFACE["explain_errors"](body, helps), [
            "kronik secret set <name>: missing --reason",
            "kronik privacy reseal: missing --reason",
            "kronik upgrade roll --binary <PATH>: missing --reason",
        ])

    def test_agent_guide_checks_wrapped_inline_and_fenced_commands(self):
        helps = {
            ("replay",): "Usage: kronik replay [OPTIONS] <FORK>\n  --reason <REASON>",
            ("promote",): "Usage: kronik promote [OPTIONS] <PROPOSAL>\n  --reason <REASON>",
        }
        body = """Run `kronik replay
<name>` or `kronik replay trial` to see the diff.

```text
kronik replay trial --reason 'review changes'
kronik promote p-1
```
"""
        self.assertCountEqual(SURFACE["explain_errors"](body, helps), [
            "kronik replay <name>: missing --reason",
            "kronik replay trial: missing --reason",
            "kronik promote p-1: missing --reason",
        ])

    def test_recovery_requires_one_limit_not_every_limit(self):
        helps = {("limits", "set"): """Usage: kronik limits set [OPTIONS] <--fuel <N>|--memory <SIZE>> <KIND>
  --fuel <N>
  --memory <SIZE>
  --reason <REASON>"""}
        valid = '    kronik limits set billing --memory 64Mi --reason "larger reports"'
        self.assertEqual(list(SURFACE["explain_errors"](valid, helps)), [])
        invalid = valid.replace(" --memory 64Mi", "")
        self.assertEqual(list(SURFACE["explain_errors"](invalid, helps)),
                         [f"{invalid.strip()}: missing --fuel|--memory"])

    def test_cluster_security_guide_identifies_credentials_written_at_join(self):
        root = Path(__file__).resolve().parents[2]
        guide = SURFACE["sections"]((root / "docs/guides/security.md").read_text())
        source = (root / "crates/kronik/src/cluster.rs").read_text()
        join, writer = (source.split(f"\nfn {name}(", 1)[1].split("\n}", 1)[0]
                        for name in ("join", "write_member_keys"))
        self.assertIn("write_member_keys(", join)
        files = re.findall(r'"([\w./-]+)"', writer)
        self.assertTrue(files, "no cluster credential files found in write_member_keys")
        files += re.findall(r'"([\w./-]+\.(?:pem|key))"', join)
        for name in files:
            with self.subTest(name=name):
                self.assertIn(f"`{name}`", guide["Cluster members"])

    def test_markdown_output_heading_inside_example_does_not_cut_real_section(self):
        text = "## kronik diff show\n```text\n$ kronik diff show sample\n## Responses\nchanged\n```\n## next\n"
        body = SURFACE["sections"](text)["kronik diff show"]
        self.assertTrue(SURFACE["command_example"](body, ["diff", "show"]))
        self.assertNotIn("Responses", SURFACE["sections"](text))

    def test_declaration_is_not_a_command_usage_example(self):
        self.assertFalse(SURFACE["command_example"]("`kronik actors list`", ["actors", "list"]))
        self.assertFalse(SURFACE["command_example"]("```sh\nkronik actors inspect counter/a\n```\n", ["actors", "list"]))

    def test_global_options_and_pipeline_do_not_hide_real_examples(self):
        body = "```sh\nprintf '%s' text | \\\n  kronik --socket /owned/api.sock --json secret set fixture-key --reason 'known fixture'\n```\n"
        self.assertTrue(SURFACE["command_example"](body, ["secret", "set"]))

    def test_unbalanced_shell_quotes_do_not_count_as_examples(self):
        self.assertFalse(SURFACE["command_example"]("```sh\nkronik deploy 'broken\n```\n", ["deploy"]))

    def test_wit_records_comments_and_exports_do_not_confuse_function_inventory(self):
        text = """
        // interface not-real { ignored: func(); }
        interface state {
          record item { key: string, value: list<u8> }
          get: func(key: string) -> option<list<u8>>;
        }
        interface handler { handle: func(); }
        world actor { import state; export handler; }
        """
        self.assertEqual([("handler", "handle"), ("state", "get")], SURFACE["wit_functions"](text))

    def test_resource_methods_are_listed_on_their_resource(self):
        text = """
        interface blobs {
          get: func(len: u32) -> list<u8>;
          resource writer {
            constructor();
            write: func(chunk: list<u8>);
            finish: func() -> string;
          }
          put: func(bytes: list<u8>);
        }
        """
        self.assertEqual(
            [("blobs", "get"), ("blobs", "put"), ("blobs", "writer.finish"), ("blobs", "writer.write")],
            SURFACE["wit_functions"](text),
        )
        with self.assertRaises(SURFACE["InvalidSurface"]):
            SURFACE["wit_functions"]("interface x { resource r { m: func(); }")

    def test_empty_unterminated_or_duplicate_wit_inventory_fails_closed(self):
        for text in ("world actor {}", "interface x { get: func();", "interface x { get: func(); get: func(); }"):
            with self.subTest(text=text), self.assertRaises(SURFACE["InvalidSurface"]):
                SURFACE["wit_functions"](text)

    def test_actual_api_dispatch_not_scope_patterns_defines_operations(self):
        source = '''
        fn required_scope(method, segs) { match (method, segs) { ("POST", ["v1", "not-a-route"]) => Admin } }
        async fn route(req, segs) {
            match (req.method.as_str(), segs.as_slice()) {
                ("GET", ["v1", "actors", kind, key]) => self.inspect(kind, key),
                _ => Err("not found"),
            }
        }
        '''
        self.assertEqual({"GET /v1/actors/{}/{}"}, SURFACE["routed_api"](source))

    def test_rust_literals_and_nested_comments_cannot_invent_api_routes(self):
        source = '''
        const EXAMPLE: &str = "fn route_fake() { not actual code }";
        /* outer { /* nested } */ ignored } */
        fn route(req, segs) {
            // ("POST", ["v1", "commented"]) => fake(),
            match (req.method.as_str(), segs) {
                ("GET", ["v1", "real"]) => handler(r###"{ literal }"###, '}'),
                _ => None,
            }
        }
        '''
        self.assertEqual({"GET /v1/real"}, SURFACE["routed_api"](source))

    def test_alternative_method_and_path_patterns_are_all_covered(self):
        source = '''
        fn route(req, segs) {
            match (req.method.as_str(), segs) {
                ("GET" | "HEAD", ["v1", "health"]) | ("POST", ["v1", "probe"]) => handler(),
                _ => None,
            }
        }
        '''
        self.assertEqual({"GET /v1/health", "HEAD /v1/health", "POST /v1/probe"}, SURFACE["routed_api"](source))

    def test_unsupported_path_patterns_cannot_silently_narrow_the_inventory(self):
        source = '''
        fn route(req, segs) {
            match (req.method.as_str(), segs) {
                ("GET", ["v1", remaining @ ..]) => handler(remaining),
                _ => None,
            }
        }
        '''
        with self.assertRaisesRegex(SURFACE["InvalidSurface"], "unsupported API path segment"):
            SURFACE["routed_api"](source)

    def test_new_dispatch_convention_requires_an_explicit_inventory_update(self):
        for source in (
            'fn route(req, segs) { if req.method == "GET" { handler() } }',
            'fn route_paths(req, segs) { match segs { ["v1", "paths"] => handler(req), _ => None } }',
            'fn route_named(request, segs) { match (request.method.as_str(), segs) { ("GET", ["v1", "named"]) => handler() } }',
        ):
            with self.subTest(source=source):
                with self.assertRaisesRegex(SURFACE["InvalidSurface"], "unsupported API route dispatch"):
                    SURFACE["routed_api"](source)

    def test_route_named_helper_without_request_or_method_is_not_a_dispatch(self):
        source = '''
        fn route_segments(decoded: &[String]) -> Vec<&str> {
            let mut segments: Vec<_> = decoded.iter().map(String::as_str).collect();
            if let ["v1", "actors", _, key, "history"] = segments.as_mut_slice() {
                *key = match *key { "/." => ".", other => other };
            }
            segments
        }
        async fn route(&self, req: &AuthorizedRequest) -> Result<ApiResponse> {
            let segs = route_segments(&decoded);
            match (req.method.as_str(), segs.as_slice()) {
                ("GET", ["v1", "health"]) => self.health(),
                ("GET", ["v1", "actors", kind, key, "history"]) => self.history(kind, key),
                _ => Err(not_found()),
            }
        }
        '''
        self.assertEqual({"GET /v1/health", "GET /v1/actors/{}/{}/history"}, SURFACE["routed_api"](source))

    def test_duplicate_real_routes_are_not_silently_deduplicated(self):
        source = '''
        fn route(req, segs) {
            match (req.method.as_str(), segs) {
                ("GET", ["v1", "same", first]) => handler(),
                ("GET", ["v1", "same", second]) => other(),
                _ => None,
            }
        }
        '''
        with self.assertRaisesRegex(SURFACE["InvalidSurface"], "duplicate actual API route"):
            SURFACE["routed_api"](source)

    def test_block_arms_without_commas_do_not_hide_following_real_routes(self):
        source = '''
        fn route(req, segs) {
            match (req.method.as_str(), segs) {
                ("GET", ["v1", "first"]) => { handler() }
                ("GET", ["v1", "second"]) => { another() }
                ("POST", ["v1", "third"]) => final_handler(),
                _ => None,
            }
        }
        '''
        self.assertEqual({"GET /v1/first", "GET /v1/second", "POST /v1/third"}, SURFACE["routed_api"](source))

    def test_real_prebody_stream_style_counts_both_get_operations(self):
        server = '''
        if matches!(req.path.as_str(), "/v1/events/stream" | "/v1/events/ws") {
            return Ok(crate::event_stream::serve(api, req, captured, incoming).await);
        }
        '''
        handler = '''
        if request.method != "GET" || req.headers().contains_key(TRANSFER_ENCODING) {
            return Err(ApiError::new(BadRequest, "GET without a body"));
        }
        '''
        self.assertEqual({"GET /v1/events/stream", "GET /v1/events/ws"}, SURFACE["event_stream_api"](server, handler))

    def test_captured_stream_call_is_the_same_dispatch_shape(self):
        server = '''
        if matches!(req.path.as_str(), "/v1/events/stream" | "/v1/events/ws") {
            let incoming = hyper::Request::from_parts(parts, body);
            return Ok(crate::event_stream::serve_captured(api, req, captured, incoming).await);
        }
        '''
        handler = '''
        if request.method != "GET" || req.headers().contains_key(TRANSFER_ENCODING) {
            return Err(ApiError::new(BadRequest, "GET without a body"));
        }
        '''
        self.assertEqual({"GET /v1/events/stream", "GET /v1/events/ws"}, SURFACE["event_stream_api"](server, handler))

    def test_captured_stream_call_outside_the_literal_guard_is_rejected(self):
        server = '''
        if req.path == "/v1/events/stream" {
            return Ok(crate::event_stream::serve_captured(api, req, captured, incoming).await);
        }
        '''
        with self.assertRaisesRegex(SURFACE["InvalidSurface"], "unsupported server event-stream dispatch"):
            SURFACE["event_stream_api"](server, "")

    def test_ui_asset_literal_arms_become_get_and_head_routes(self):
        root = self.temporary_ui_mapping('''
        pub fn asset(path: &str) -> Option<Asset> {
            match path {
                "/ui" | "/ui/" => (("text/html; charset=utf-8"), include_bytes!("../ui/index.html")),
                "/ui/app.css" => (("text/css"), include_bytes!("../ui/app.css")),
                _ => None,
            }
        }
        ''')
        self.assertEqual(
            {"GET /ui", "HEAD /ui", "GET /ui/", "HEAD /ui/", "GET /ui/app.css", "HEAD /ui/app.css"},
            SURFACE["ui_asset_api"](root),
        )

    def test_ui_asset_mapping_without_literal_arms_is_rejected(self):
        root = self.temporary_ui_mapping('''
        pub fn asset(path: &str) -> Option<Asset> {
            builtins().get(path).copied()
        }
        ''')
        with self.assertRaisesRegex(SURFACE["InvalidSurface"], "no literal path arms"):
            SURFACE["ui_asset_api"](root)

    def temporary_ui_mapping(self, source):
        import tempfile
        root = Path(tempfile.mkdtemp()) / "crates" / "kronik-ui" / "src"
        root.mkdir(parents=True)
        (root / "lib.rs").write_text(source)
        return root.parents[2]

    def test_special_stream_method_must_be_proved_by_the_handler(self):
        server = '''
        if matches!(req.path.as_str(), "/v1/events/stream") {
            return Ok(crate::event_stream::serve(api, req, captured, incoming).await);
        }
        '''
        with self.assertRaisesRegex(SURFACE["InvalidSurface"], "explicit GET rejection"):
            SURFACE["event_stream_api"](server, "fn serve() { arbitrary() }")

    def test_changed_special_dispatch_is_not_silently_omitted(self):
        server = '''
        if req.path == "/v1/events/stream" {
            return Ok(crate::event_stream::serve(api, req, captured, incoming).await);
        }
        '''
        with self.assertRaisesRegex(SURFACE["InvalidSurface"], "unsupported server event-stream dispatch"):
            SURFACE["event_stream_api"](server, "")

    def test_conditional_method_rejection_is_not_a_get_only_contract(self):
        server = '''
        if matches!(req.path.as_str(), "/v1/events/stream") {
            return Ok(crate::event_stream::serve(api, req, captured, incoming).await);
        }
        '''
        handler = 'if request.method != "GET" && body_present { return Err(error); }'
        with self.assertRaisesRegex(SURFACE["InvalidSurface"], "unsupported event-stream method rejection"):
            SURFACE["event_stream_api"](server, handler)

    def test_http_example_matches_actual_parameter_position_and_query(self):
        body = "```http\nGET /v1/turns/main:0:1?format=json HTTP/1.1\nHost: kronik\n```\n"
        self.assertTrue(SURFACE["api_example"](body, "GET", "/v1/turns/{id}"))
        self.assertFalse(SURFACE["api_example"](body, "GET", "/v1/turns/{id}/trace"))

    def test_cursor_pipeline_counts_its_explicit_post_not_the_first_get(self):
        body = ("```sh\n"
                "curl --request GET --url 'http://kronik/v1/events?source=actor-native&limit=1' |\n"
                "curl --request POST --data-binary @- --url http://kronik/v1/events/webhooks/owned/replay\n```\n")
        self.assertTrue(SURFACE["api_example"](body, "POST", "/v1/events/webhooks/{name}/replay"))
        self.assertFalse(SURFACE["api_example"](body, "POST", "/v1/events"))

    def test_payload_url_is_not_the_documented_transport_target(self):
        body = "```sh\ncurl --request POST --url http://kronik/v1/health --data '{\"url\":\"http://kronik/v1/fleet/enroll\"}'\n```\n"
        self.assertFalse(SURFACE["api_example"](body, "POST", "/v1/fleet/enroll"))

    def test_wrong_method_or_bare_endpoint_mention_is_not_usage(self):
        for verb in ("GET", "post"):
            body = f"```sh\ncurl --request {verb} --url http://kronik/v1/fleet/enroll\n```\n"
            with self.subTest(verb=verb):
                self.assertFalse(SURFACE["api_example"](body, "POST", "/v1/fleet/enroll"))
        self.assertFalse(SURFACE["api_example"]("`POST /v1/fleet/enroll`", "POST", "/v1/fleet/enroll"))

    def test_session_examples_distinguish_bearers_from_browser_sessions(self):
        reference = Path(__file__).resolve().parents[2] / "docs/reference/api-examples.md"
        body = SURFACE["sections"](reference.read_text())["GET /v1/auth/session"]
        cases = {}
        for section in SURFACE["sections"](body, level=3).values():
            example = dict(SURFACE["fences"](section))
            request = example["http"]
            mode = ("bearer" if "Authorization: Bearer " in request else
                    "browser" if "Cookie: __Host-kronik-session=" in request else "anonymous")
            cases[mode] = json.loads(example["json"])

        anonymous, bearer, browser = (cases[mode] for mode in ("anonymous", "bearer", "browser"))
        self.assertIs(anonymous["authenticated"], False)
        self.assertIsNone(anonymous["principal"])
        self.assertEqual(anonymous["scopes"], [])
        for response in (bearer, browser):
            self.assertIs(response["authenticated"], True)
            self.assertTrue(response["principal"])
            self.assertTrue(response["scopes"])
        for field in ("identity", "csrf_token", "expires_at_ms"):
            self.assertIsNone(anonymous[field])
            self.assertIsNone(bearer[field])
        self.assertTrue(browser["identity"]["issuer"])
        self.assertTrue(browser["identity"]["subject"])
        self.assertTrue(browser["csrf_token"])
        self.assertGreater(browser["expires_at_ms"], 0)

    def test_real_public_dispatch_and_schema_have_the_same_method_path_shapes(self):
        root = Path(__file__).resolve().parents[2]
        actual = SURFACE["actual_api"](root)
        schema = json.loads((root / "docs/reference/openapi.json").read_text())
        declared = {SURFACE["normalized_operation"](method.upper() + " " + path)
                    for path, item in schema["paths"].items() for method in item
                    if method.lower() in ("get", "post", "put", "patch", "delete", "head", "options")}
        self.assertTrue(actual)
        self.assertEqual(declared, actual)


class ReleaseStatusTest(unittest.TestCase):
    README = """Kronik is pre-alpha.

The latest release is **v0.5.0** (15 November 2026), the "Isolation,
standards and web" line: WebSocket and SSE connections, streaming bodies and
blob storage, external secret backends, and the opt-in nonroot and microVM
levels.
"""

    CHANGELOG = """# Changelog

## Unreleased

- **Isolation, opt-in (M27):** a future level.

## v0.5.0 — 2026-11-15

- **Isolation, opt-in (M20, M21):** the nonroot daemon and the microVM level,
  both proven on disposable hosted runners.

## v0.4.1 — 2026-11-01

- A patch release.
"""

    SECURITY = """# Security Policy

## Security model

The status page lists the tracks that are still absent or partial: the
cluster (M16–M19), the UI, fleet and hardening tracks, fuzzing and an
independent external security review. Isolation is not on that list: since
v0.5.0 the nonroot service (M21) and the microVM level (M20) are shipped,
opt-in levels.

- **Root and isolation.** The root service remains the default.
  `kronik serve --init --rootless` installs the opt-in nonroot service
  instead. The opt-in microVM level (M20) runs a foreign actor under a VMM.
"""

    OLD_SECURITY = """# Security Policy

## Security model

The controls below are implemented. The project status page lists the tracks
that are still absent or partial, among them the cluster, microVM isolation,
the rootless daemon, fuzzing and an external security review.

- **Root.** The daemon and `runsc` run as root under systemd, with the
  hardening that systemd allows. A rootless daemon (M21) is not implemented
  yet.
"""

    def test_released_opt_in_levels_must_not_be_absent_or_unimplemented(self):
        problems = SURFACE["release_status"](
            self.README, self.OLD_SECURITY, self.CHANGELOG
        )
        self.assertTrue(any("nonroot" in problem for problem in problems), problems)
        self.assertTrue(any("microVM" in problem for problem in problems), problems)
        for problem in problems:
            self.assertIn("absent or not implemented", problem)

    def test_a_shipped_opt_in_level_must_say_so(self):
        security = """# Security Policy

## Security model

The status page lists the tracks that are still absent or partial: the
cluster, fuzzing and an external security review.

- **Root and isolation.** The root service remains the default. The nonroot
  service and the microVM level exist.
"""
        problems = SURFACE["release_status"](self.README, security, self.CHANGELOG)
        self.assertTrue(any("opt-in" in problem for problem in problems), problems)

    def test_unreleased_changelog_entries_do_not_count_as_shipped(self):
        self.assertEqual(
            {"nonroot", "microVM"},
            SURFACE["shipped_isolation_levels"](self.CHANGELOG),
        )
        unreleased = """# Changelog

## Unreleased

- **Isolation, opt-in (M20, M21):** the nonroot daemon and the microVM level.

## v0.5.0 — 2026-11-15

- A release without isolation changes.
"""
        self.assertEqual(set(), SURFACE["shipped_isolation_levels"](unreleased))

    def test_an_unimplemented_bullet_is_a_failure_without_an_absent_list(self):
        security = """# Security Policy

## Security model

The root service remains the default.

- **Root.** The daemon runs as root under systemd. A rootless daemon (M21) is
  not implemented yet.
- **MicroVM.** The microVM level is shipped and opt-in.
"""
        problems = SURFACE["release_status"](self.README, security, self.CHANGELOG)
        self.assertTrue(
            any("nonroot" in problem and "absent or not implemented" in problem
                for problem in problems),
            problems,
        )

    def test_a_qualified_negation_is_not_an_absence_claim(self):
        security = """# Security Policy

## Security model

- **Root and isolation.** The root service remains the default. The nonroot
  service and the microVM level are shipped, opt-in levels; the nonroot
  service is not shipped as the default.
"""
        self.assertEqual(
            [], SURFACE["release_status"](self.README, security, self.CHANGELOG)
        )

    def test_cluster_release_wording(self):
        changelog = "## v0.6.5\n\nThe cluster (M16 of the build brief), not yet accepted.\n"
        readme = "The latest release is **v0.6.5**"
        model = "## Security model\n\n"
        shipped = "The cluster (M16) first shipped in `v0.6.5`; M16 is not yet accepted."
        stale = "The cluster (M16 is on `main`, in no\nrelease and not accepted yet)."
        self.assertEqual([], SURFACE["release_status"](readme, model + shipped, changelog))
        for text in (stale, shipped + "\n\n" + stale, "The UI shipped in `v0.6.5`.",
                     shipped.replace("v0.6.5", "v0.6.1")):
            with self.subTest(text=text):
                problems = SURFACE["release_status"](readme, model + text, changelog)
                self.assertTrue(any("cluster" in p for p in problems), problems)

    def test_unreleased_cluster_does_not_change_the_security_model(self):
        changelog = self.CHANGELOG.replace("## Unreleased", "## Unreleased\n\n- Cluster (M16)")
        changelog += "\n## v0.4.0\n\nThe cluster (M16) is planned.\n"
        self.assertEqual([], SURFACE["release_status"](self.README, self.SECURITY, changelog))

    def test_a_missing_security_model_is_a_failure(self):
        with self.assertRaisesRegex(SURFACE["InvalidSurface"], "Security model"):
            SURFACE["release_status"](self.README, "# Security Policy\n", self.CHANGELOG)

    def test_a_missing_release_section_is_a_failure(self):
        problems = SURFACE["release_status"](
            self.README.replace("v0.5.0", "v0.6.0"), self.SECURITY, self.CHANGELOG
        )
        self.assertTrue(any("v0.6.0" in problem for problem in problems), problems)

    def test_the_repository_security_model_matches_its_releases(self):
        root = Path(__file__).resolve().parents[2]
        problems = SURFACE["release_status"](
            (root / "README.md").read_text(),
            (root / "SECURITY.md").read_text(),
            (root / "CHANGELOG.md").read_text(),
        )
        self.assertEqual([], problems)


if __name__ == "__main__":
    unittest.main()
