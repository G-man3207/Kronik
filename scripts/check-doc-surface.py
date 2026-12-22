#!/usr/bin/env python3
"""Require examples for the actual CLI, routed API, WIT and error catalog, that
the CLI reference's /metrics table matches the metrics catalog, and that the
security model matches the released isolation levels and cluster."""
import argparse
import json
import re
import shlex
import subprocess
import sys
import tempfile
from pathlib import Path
from urllib.parse import urlsplit

sys.path.insert(0, str(Path(__file__).resolve().parent))
from source_tokens import rust_tokens


class InvalidSurface(ValueError):
    pass


def sections(text, level=2):
    pattern = re.compile(r"^" + "#" * level + r" ([^\n]+)\n?$")
    headings = []
    offset = 0
    fence = None
    for line in text.splitlines(keepends=True):
        marker = re.match(r"^ {0,3}(`{3,}|~{3,})([^\n]*)", line)
        if fence is not None:
            if marker and marker.group(1)[0] == fence[0] and len(marker.group(1)) >= len(fence) and not marker.group(2).strip():
                fence = None
        elif marker:
            fence = marker.group(1)
        else:
            heading = pattern.match(line)
            if heading:
                headings.append((heading.group(1), offset, offset + len(line)))
        offset += len(line)
    if fence is not None:
        raise InvalidSurface("unterminated fenced documentation example")
    result = {}
    for index, (title, start, end) in enumerate(headings):
        if title in result:
            raise InvalidSurface(f"duplicate documentation section: {title}")
        result[title] = text[end:headings[index + 1][1] if index + 1 < len(headings) else len(text)]
    return result


def fences(text):
    return [(match.group(1).strip(), match.group(2))
            for match in re.finditer(r"^```([^\n]*)\n(.*?)^```\s*$", text, re.MULTILINE | re.DOTALL)]


ISOLATION_LEVELS = {
    "nonroot": ("nonroot", "non-root", "rootless"),
    "microVM": ("microvm",),
}


def release_sections(changelog):
    """The released changelog sections by version, from `## vX.Y.Z` headings."""
    return {
        match.group(1): match.group(2)
        for match in re.finditer(
            r"^## v([0-9]+\.[0-9]+\.[0-9]+)\b[^\n]*\n(.*?)(?=^## |\Z)",
            changelog,
            re.MULTILINE | re.DOTALL,
        )
    }


def shipped_isolation_levels(changelog):
    """The opt-in isolation levels that a released changelog section records."""
    shipped = set()
    for body in release_sections(changelog).values():
        lowered = body.lower()
        if "opt-in" not in lowered or "isolation" not in lowered:
            continue
        for name, aliases in ISOLATION_LEVELS.items():
            if any(alias in lowered for alias in aliases):
                shipped.add(name)
    return shipped


def statements(text):
    """The paragraphs and top-level bullets of `text`."""
    result = []
    for paragraph in re.split(r"\n[ \t]*\n", text):
        block = []
        for line in paragraph.splitlines():
            if block and re.match(r"^[-*+]\s+", line):
                result.append("\n".join(block))
                block = []
            block.append(line)
        if block:
            result.append("\n".join(block))
    return [block for block in result if block.strip()]


def sentences(text):
    """The sentences of `text`, with its line breaks unfolded."""
    flat = " ".join(line.strip() for line in text.splitlines())
    return [sentence for sentence in re.split(r"(?<=[.!?])\s+", flat) if sentence.strip()]


def cluster_release_status(model: str, released: dict[str, str]) -> list[str]:
    first = "0.6.5"
    if first not in released:
        return []
    claims = [s for block in statements(model.lower()) for s in sentences(block)
              if re.search(r"\b(?:cluster|m16)\b", s)]
    if any(re.search(r"\bin no release\b|\bnot (?:yet )?(?:shipped|released|in a release)\b", s)
           for s in claims):
        return ["Security model describes the shipped cluster as unreleased"]
    if not any(re.search(rf"\b(?:shipped in|released in|since) `?v{re.escape(first)}\b", s)
               for s in claims):
        return [f"Security model does not state that the cluster shipped in v{first}"]
    return []


def release_status(readme, security, changelog):
    """Check release claims in the security model against the released changelog sections."""
    problems = []
    latest = re.search(r"The latest release is \*\*v([0-9]+\.[0-9]+\.[0-9]+)\*\*", readme)
    released = release_sections(changelog)
    if latest is None:
        problems.append("README names no latest release")
    elif latest.group(1) not in released:
        problems.append(f"CHANGELOG has no section for README's latest release v{latest.group(1)}")
    model = sections(security).get("Security model")
    if model is None:
        raise InvalidSurface("SECURITY.md has no 'Security model' section")
    problems.extend(cluster_release_status(model, released))
    shipped = shipped_isolation_levels(changelog)
    absent = re.compile(
        r"\babsent or partial\b"
        r"|\b(?:is|are|remains?|was|were)\s+(?:still\s+)?not\s+(?:yet\s+)?"
        r"(?:implemented|shipped|released)\b(?!\s+(?:as|by|for|in|on|to|with|unless)\b)",
        re.IGNORECASE,
    )
    for name, aliases in ISOLATION_LEVELS.items():
        if name not in shipped:
            continue
        matching = [block for block in statements(model)
                    if any(alias in block.lower() for alias in aliases)]
        if not matching:
            problems.append(f"Security model does not state the shipped {name} isolation level")
        elif any(absent.search(sentence)
                 for block in matching
                 for sentence in sentences(block)
                 if any(alias in sentence.lower() for alias in aliases)):
            problems.append(
                f"Security model lists the shipped {name} isolation level as absent or not implemented"
            )
        elif not any(re.search(r"\bopt[- ]in\b|\bshipped\b", block, re.IGNORECASE)
                     for block in matching):
            problems.append(f"Security model does not say the {name} isolation level is opt-in")
    return problems


def help_output(binary, arguments):
    with tempfile.TemporaryFile() as output, tempfile.TemporaryFile() as errors:
        result = subprocess.run([str(binary), *arguments, "--help"], check=False, stdout=output, stderr=errors, timeout=5)
        output.seek(0)
        help_bytes = output.read(131073)
        errors.seek(0)
        if result.returncode or len(help_bytes) > 131072 or errors.read(1):
            raise InvalidSurface(f"cannot parse actual CLI {' '.join(arguments)} --help")
        return help_bytes.decode("utf-8")


CLI_FENCES = ("", "sh", "bash", "shell", "text", "console")


def command_example(body, command, binary=None):
    for language, example in fences(body):
        if language not in CLI_FENCES:
            continue
        for line in example.replace("\\\n", " ").splitlines():
            try:
                words = shlex.split(line.lstrip("$ "))
            except ValueError:
                continue
            if "kronik" not in words:
                continue
            words = words[words.index("kronik") + 1:]
            arguments = words.copy()
            for index, word in enumerate(arguments):
                if word in ("|", "&&", ";", ">", "2>"):
                    arguments = arguments[:index]
                    break
            while words and words[0].startswith("--"):
                flag = words.pop(0)
                if flag in ("--socket", "--url", "--token") and words:
                    words.pop(0)
                elif flag != "--json":
                    break
            if words[:len(command)] == command:
                if binary is not None:
                    try:
                        help_output(binary, arguments)
                    except InvalidSurface:
                        continue
                return True
    return False


def cli_leaves(binary, root):
    hidden = re.findall(r"#\[command\([^)]*\bhide\s*=\s*true[^)]*\)\]\s*([A-Z][A-Za-z0-9]*)",
                        (root / "crates/kronik/src/main.rs").read_text())
    queue = [[], *[[re.sub(r"(?<!^)(?=[A-Z])", "-", name).lower()] for name in hidden]]
    leaves = []
    while queue:
        prefix = queue.pop()
        if len(prefix) > 8 or len(queue) + len(leaves) > 256:
            raise InvalidSurface("CLI tree exceeds its finite inventory bounds")
        help_text = help_output(binary, prefix)
        commands = []
        in_commands = False
        for line in help_text.splitlines():
            if line == "Commands:":
                in_commands = True
            elif in_commands and line and not line.startswith(" "):
                in_commands = False
            elif in_commands:
                match = re.match(r"^  ([a-z][a-z0-9-]*)\s+", line)
                if match and match.group(1) != "help":
                    commands.append(match.group(1))
        if commands:
            queue.extend([*prefix, command] for command in commands)
        elif prefix:
            leaves.append(prefix)
    if not leaves:
        raise InvalidSurface("actual CLI yielded no commands")
    return sorted(leaves)


def wit_functions(text):
    text = re.sub(r"//[^\n]*", "", text)
    result = []
    for interface in re.finditer(r"\binterface\s+([a-z][a-z0-9-]*)\s*\{", text):
        depth = 1
        end = interface.end()
        while depth and end < len(text):
            depth += (text[end] == "{") - (text[end] == "}")
            end += 1
        if depth:
            raise InvalidSurface("unterminated WIT interface")
        body = text[interface.end():end - 1]
        resources = []
        for resource in re.finditer(r"\bresource\s+([a-z][a-z0-9-]*)\s*\{", body):
            inner = 1
            stop = resource.end()
            while inner and stop < len(body):
                inner += (body[stop] == "{") - (body[stop] == "}")
                stop += 1
            if inner:
                raise InvalidSurface("unterminated WIT resource")
            resources.append((resource.start(), stop, resource.group(1)))
        for function in re.finditer(r"\b([a-z][a-z0-9-]*)\s*:\s*func\s*\(", body):
            owner = next((name for start, stop, name in resources if start < function.start() < stop), None)
            name = function.group(1) if owner is None else owner + "." + function.group(1)
            result.append((interface.group(1), name))
    if not result or len(result) > 512 or len(result) != len(set(result)):
        raise InvalidSurface("invalid or empty WIT function inventory")
    return sorted(result)


def rust_views(text):
    """Keep literal code plus delimiter layout, masking comments and literals."""
    code, layout = [], []
    position = 0
    try:
        for start, end, comment in rust_tokens(text):
            code.extend((text[position:start], " " * (end - start) if comment else text[start:end]))
            layout.extend((text[position:start], " " * (end - start)))
            position = end
    except ValueError as error:
        raise InvalidSurface(str(error)) from error
    code.append(text[position:])
    layout.append(text[position:])
    return "".join(code), "".join(layout)


def delimited_end(layout, start):
    opener = layout[start]
    closer = {"{": "}", "(": ")", "[": "]"}[opener]
    depth = 1
    for index in range(start + 1, len(layout)):
        depth += (layout[index] == opener) - (layout[index] == closer)
        if depth == 0:
            return index
    raise InvalidSurface("unterminated Rust API dispatch delimiter")


def split_rust(text, layout, separator=","):
    stack, start, parts = [], 0, []
    for index, character in enumerate(layout):
        if character in "({[":
            stack.append(character)
        elif character in ")}]":
            if not stack or stack.pop() != {")": "(", "}": "{", "]": "["}[character]:
                raise InvalidSurface("unbalanced Rust API dispatch")
        elif character == separator and not stack:
            parts.append(text[start:index].strip())
            start = index + 1
    if stack:
        raise InvalidSurface("unbalanced Rust API dispatch")
    parts.append(text[start:].strip())
    return [part for part in parts if part]


def match_patterns(text, layout):
    """Rust block match arms may omit the comma after their closing brace."""
    stack, start = [], 0
    index = 0
    while index < len(layout):
        character = layout[index]
        if character in "({[":
            stack.append(character)
        elif character in ")}]":
            if not stack or stack.pop() != {")": "(", "}": "{", "]": "["}[character]:
                raise InvalidSurface("unbalanced Rust API match arm")
            if character == "}" and not stack:
                start = index + 1
        elif not stack:
            if character == ",":
                start = index + 1
            elif layout[index:index + 2] == "=>":
                yield text[start:index].strip()
                index += 1
        index += 1
    if stack:
        raise InvalidSurface("unbalanced Rust API match arm")


def routed_api(text):
    """Read the existing literal method/segment dispatch convention, not its docs."""
    code, layout = rust_views(text)
    operations = set()
    function = re.compile(r"\bfn\s+route(?:_[A-Za-z0-9_]+)?\s*\(")
    request_or_method = re.compile(r"\b(?:req|method)\b")
    dispatch = re.compile(r"\bmatch\s*\(\s*req\.method\.as_str\(\)\s*,\s*segs(?:\.as_slice\(\))?\s*\)\s*\{")
    pattern = re.compile(r'\(\s*("[A-Z]+"(?:\s*\|\s*"[A-Z]+")*)\s*,\s*\[(.*)\]\s*\)', re.DOTALL)
    for route in function.finditer(layout):
        start = layout.find("{", route.end())
        if start < 0:
            raise InvalidSurface("API route function has no body")
        end = delimited_end(layout, start)
        if not request_or_method.search(layout, route.start(), end):
            continue
        matches = list(dispatch.finditer(layout, start, end))
        if not matches:
            raise InvalidSurface("unsupported API route dispatch: " + layout[route.start():route.end()].strip())
        for match in matches:
            body_end = delimited_end(layout, match.end() - 1)
            for arm_pattern in match_patterns(code[match.end():body_end], layout[match.end():body_end]):
                if arm_pattern == "_":
                    continue
                _, arm_layout = rust_views(arm_pattern)
                for alternative in split_rust(arm_pattern, arm_layout, "|"):
                    parsed = pattern.fullmatch(alternative)
                    if not parsed:
                        raise InvalidSurface("unsupported API method/path pattern: " + alternative)
                    segments = []
                    segment_code, segment_layout = rust_views(parsed.group(2))
                    for segment in split_rust(segment_code, segment_layout):
                        if re.fullmatch(r'"(?:\\.|[^"\\])*"', segment):
                            segments.append(json.loads(segment))
                        elif re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", segment):
                            segments.append("{}")
                        else:
                            raise InvalidSurface("unsupported API path segment: " + segment)
                    for method in re.findall(r'"([A-Z]+)"', parsed.group(1)):
                        operation = method + " /" + "/".join(segments)
                        if operation in operations:
                            raise InvalidSurface("duplicate actual API route: " + operation)
                        operations.add(operation)
                        if len(operations) > 2048:
                            raise InvalidSurface("API route inventory exceeds its finite bound")
    return operations


def event_stream_api(server, handler):
    """Inventory the server's real pre-body stream dispatch and GET rejection."""
    code, layout = rust_views(server)
    calls = {match.start() for match in re.finditer(
        r"\bcrate::event_stream::serve(?:_captured)?\s*\(", layout)}
    if not calls:
        return set()
    dispatch = re.compile(r'if\s+matches!\(\s*req\.path\.as_str\(\)\s*,\s*("(?:\\.|[^"\\])*"(?:\s*\|\s*"(?:\\.|[^"\\])*")*)\s*\)\s*\{')
    covered, paths = set(), set()
    for match in dispatch.finditer(code):
        if layout[match.start():match.start() + 2] != "if":
            continue
        end = delimited_end(layout, match.end() - 1)
        reached = {position for position in calls if match.end() <= position < end}
        if reached:
            covered.update(reached)
            paths.update(json.loads(value) for value in re.findall(r'"(?:\\.|[^"\\])*"', match.group(1)))
    if covered != calls or not paths:
        raise InvalidSurface("unsupported server event-stream dispatch")
    handler_code, handler_layout = rust_views(handler)
    guard = re.search(r'\bif\s+request\.method\s*!=\s*"GET"', handler_code)
    if guard is None or handler_layout[guard.start():guard.start() + 2] != "if":
        raise InvalidSurface("event-stream handler has no explicit GET rejection")
    start = handler_layout.find("{", guard.end())
    if start < 0:
        raise InvalidSurface("event-stream method rejection has no body")
    condition = handler_code[guard.end():start].strip()
    body = handler_code[start + 1:delimited_end(handler_layout, start)].strip()
    if (condition and not condition.startswith("||")) or not re.match(r"return\s+Err\s*\(", body):
        raise InvalidSurface("unsupported event-stream method rejection")
    return {"GET " + path for path in paths}


def ui_asset_api(root):
    """Inventory the admin listener's embedded UI asset mapping.

    The assets are served by a Mount closure on the admin listener
    (crates/kronik/src/admin.rs), which maps paths through kronik-ui's
    `asset()` literal arms. The mapping is the surface of record: every
    literal path it serves is a real GET/HEAD route.
    """
    source = root / "crates/kronik-ui/src/lib.rs"
    code, layout = rust_views(source.read_text())
    function = re.search(r"\bpub\s+fn\s+asset\s*\(\s*path\s*:\s*&str\s*\)", layout)
    if function is None:
        raise InvalidSurface("kronik-ui has no asset mapping")
    start = layout.find("{", function.end())
    if start < 0:
        raise InvalidSurface("UI asset mapping has no body")
    body = code[start + 1:delimited_end(layout, start)]
    paths = set()
    for arm in re.finditer(r'((?:"(?:\\.|[^"\\])*"\s*\|\s*)*"(?:\\.|[^"\\])*")\s*=>', body):
        paths.update(json.loads(value) for value in re.findall(r'"(?:\\.|[^"\\])*"', arm.group(1)))
    if not paths:
        raise InvalidSurface("UI asset mapping has no literal path arms")
    operations = set()
    for path in paths:
        operations.add("GET " + path)
        operations.add("HEAD " + path)
    return operations


def struct_fields(text, name):
    """The fields of the Rust struct `name`, for a `kronik.toml` struct its keys.

    The body is read with the Rust delimiter layout, so braces in comments and
    literals cannot move its end.
    """
    code, layout = rust_views(text)
    declaration = re.search(r"\bpub\s+struct\s+" + re.escape(name) + r"\s*\{", layout)
    if declaration is None:
        raise InvalidSurface(f"no {name} struct")
    body = code[declaration.end():delimited_end(layout, declaration.end() - 1)]
    fields = re.findall(r"^\s*(?:pub\s+)?([a-z][a-z0-9_]*)\s*:", body, re.MULTILINE)
    if not fields or len(fields) != len(set(fields)):
        raise InvalidSurface(f"invalid or empty {name} field inventory")
    return fields


def config_fields(text):
    """The top-level TOML tables of the server's `Config` struct: a field's
    name is its table, `events: Events` is `[events]`."""
    return struct_fields(text, "Config")


def config_tables(guide):
    """The `[table]` headings of the guide's `kronik.toml` reference."""
    body = sections(guide).get("kronik.toml")
    if body is None:
        raise InvalidSurface("operations guide has no kronik.toml section")
    tables = set()
    for title in sections(body, level=3):
        match = re.match(r"\[([A-Za-z][A-Za-z0-9_.-]*)\]", title)
        if match:
            tables.add(match.group(1))
    if not tables:
        raise InvalidSurface("kronik.toml reference documents no tables")
    return tables


def undocumented_config(source, guide):
    """The `Config` fields without a `[field]` or `[field.sub]` reference table."""
    documented = config_tables(guide)
    return [field for field in config_fields(source)
            if not any(table == field or table.startswith(field + ".")
                       for table in documented)]


def documentation(root):
    """Every Markdown document under docs/, as (path, text) pairs."""
    return [(str(path.relative_to(root)), path.read_text())
            for path in sorted((root / "docs").rglob("*.md"))]


def unknown_gateway_keys(source, guide, documents):
    """The `[gateway]` keys that the `Gateway` struct lacks, named by the
    operations guide's `[gateway]` table or a document's `[gateway] key`.

    `kronik serve` refuses an unknown key, so such a name stops the start.
    """
    fields = set(struct_fields(source, "Gateway"))
    table = sections(sections(guide).get("kronik.toml", ""), level=3).get("[gateway]")
    if table is None:
        raise InvalidSurface("kronik.toml reference has no [gateway] table")
    named = [("operations guide [gateway] table", key)
             for key in re.findall(r"^\|\s*`([a-z][a-z0-9_]*)`\s*\|", table, re.MULTILINE)]
    if not named:
        raise InvalidSurface("[gateway] reference table lists no keys")
    named += [(name, key) for name, text in documents
              for key in re.findall(r"`\[gateway\]\s+([a-z][a-z0-9_]*)", text)]
    return [f"{name}: {key}" for name, key in named if key not in fields]


def workspace_crates(root):
    """The workspace's crate names as Rust paths: `kronik_proto` is no metric."""
    return {path.name.replace("-", "_") for path in (root / "crates").iterdir()
            if (path / "Cargo.toml").is_file()}


def unknown_metrics(text, catalog, crates):
    """The `kronik_*` names in code spans of `text` that are neither metrics of
    the catalog (`kronik-metrics`' `METRICS`) nor workspace crates."""
    metrics = set(re.findall(r'\bname:\s*"(kronik_[a-z0-9_]+)"', catalog))
    if not metrics:
        raise InvalidSurface("empty metrics catalog")
    return sorted(set(re.findall(r"`(kronik_[a-z0-9_]+)", text)) - metrics - crates)


def metric_table_drift(reference, catalog):
    """The metrics whose `/metrics` table row in `reference` is missing, not in
    the catalog, or has another type or meaning than the catalog's kind and help."""
    defined = re.findall(r'\bname:\s*"(kronik_[a-z0-9_]+)",\s*help:\s*"([^"\\]*)",\s*kind:\s*Type::([A-Z][a-z]+)',
                         catalog)
    if not defined or len(defined) != len(re.findall(r'\bname:\s*"kronik_', catalog)):
        raise InvalidSurface("empty or unparsed metrics catalog")
    rows = re.findall(r"^\|\s*`(kronik_[a-z0-9_]+)`\s*\|\s*([a-z]+)\s*\|\s*(.*?)\s*\|\s*$", reference, re.MULTILINE)
    expected = {(name, kind.lower(), help) for name, help, kind in defined}
    return sorted({name for name, _, _ in set(rows) ^ expected})


FLAG = re.compile(r"(?<![\w-])--[a-z][a-z0-9-]*")


def unknown_flags(text, helps):
    """The `--flags` of `text` that no help text of the actual CLI lists."""
    known = {flag for help_text in helps for flag in FLAG.findall(help_text)}
    return sorted(set(FLAG.findall(text)) - known)


def explain_commands(body):
    """Yield each command and whether it is a code span in prose rather than a hint or block."""
    body = body.replace("\\\n", " ")
    for line in body.splitlines():
        if line.startswith("    kronik "):
            for example in re.split(r" then (?=kronik )", line.strip()):
                yield example, False
    for language, block in fences(body):
        if language in CLI_FENCES:
            for line in block.splitlines():
                command = line.strip().removeprefix("$ ")
                if command.startswith("kronik "):
                    yield command, False
    for span in re.finditer(r"`(kronik\s+[^`]+)`", body):
        start = body.rfind("\n", 0, span.start()) + 1
        yield span[1].replace("\n", " "), not body.startswith("Default hint: ", start)


def explain_errors(body, helps):
    """Check CLI usage plus the runtime reason requirement (GC dry runs are reads)."""
    for example, prose in explain_commands(body):
        try:
            words = shlex.split(example)
        except ValueError as error:
            yield f"{example}: {error}"
            continue
        if words == ["kronik", "--version"]:
            continue
        command = next((name for name in helps if tuple(words[1:1 + len(name)]) == name), None)
        if not command:
            yield f"{example}: unknown command"
            continue
        arguments = words[1 + len(command):]
        if prose and all(FLAG.fullmatch(arg) for arg in arguments):
            continue
        help_text = helps[command]
        usage = re.search(r"^Usage: (.+)$", help_text, re.MULTILINE)
        if not usage:
            raise InvalidSurface(f"missing CLI usage for {' '.join(command)}")
        syntax = re.sub(r"(--[\w-]+) <[^>]+>", r"\1", usage[1])
        required = [word.strip("<>") for word in syntax.split() if word.startswith(("--", "<--"))]
        positional = re.findall(r"<(?!-)[^>]+>", syntax)
        options = set(re.findall(r"^ +(--[\w-]+) <", help_text, re.MULTILINE))
        if "--reason" in options and not (command == ("blobs", "gc") and "--dry-run" in words):
            required.append("--reason")
        supplied = set()
        args = iter(arguments)
        for arg in args:
            flag, equals, value = arg.partition("=")
            if flag in options:
                if not equals:
                    value = next(args, "")
                if not value.strip() or value.startswith("--"):
                    yield f"{example}: missing value for {flag}"
            elif not arg.startswith("-") and arg.strip() and positional:
                positional.pop(0)
            supplied.add(flag)
        for option in required:
            if supplied.isdisjoint(option.split("|")):
                yield f"{example}: missing {option}"
        for argument in positional:
            yield f"{example}: missing {argument}"


def actual_api(root):
    source_root = root / "crates/kronik-api/src"
    operations = set()
    server, handler = "", ""
    for source in sorted(source_root.rglob("*.rs")):
        text = source.read_text()
        operations.update(routed_api(text))
        if source == source_root / "server.rs":
            server = text
        elif source == source_root / "event_stream.rs":
            handler = text
    operations.update(event_stream_api(server, handler))
    operations.update(ui_asset_api(root))
    return operations


def normalized_operation(operation):
    return re.sub(r"\{[^{}]*\}", "{}", operation)


def api_example(body, method, path):
    method = method.upper()
    path_pattern = "".join(r"[^\s/?]+" if part.startswith("{") else re.escape(part)
                           for part in re.split(r"(\{[^}]+\})", path))
    request = re.compile(r"^\s*" + re.escape(method) + " " + path_pattern +
                         r"(?:\?[^\s]*)?\s+HTTP/[0-9.]+\s*$", re.MULTILINE)
    for language, example in fences(body):
        if language in ("http", "text") and request.search(example):
            return True
        if language not in ("sh", "bash", "shell", "console", "text"):
            continue
        for line in example.replace("\\\n", " ").splitlines():
            try:
                words = shlex.split(line.lstrip("$ "))
            except ValueError:
                continue
            for index, word in enumerate(words):
                if word != "curl":
                    continue
                args = words[index + 1:]
                end = next((offset for offset, value in enumerate(args) if value in ("|", "&&", ";")), len(args))
                args = args[:end]
                verb = next((args[offset + 1] for offset, value in enumerate(args[:-1]) if value in ("--request", "-X")), None)
                url = next((args[offset + 1] for offset, value in enumerate(args[:-1]) if value == "--url"), None)
                if verb != method or url is None:
                    continue
                try:
                    parsed = urlsplit(url)
                except ValueError:
                    continue
                if parsed.scheme in ("http", "https") and re.fullmatch(path_pattern, parsed.path):
                    return True
    return False


def check(root, binary):
    missing = []
    missing.extend(release_status(
        (root / "README.md").read_text(),
        (root / "SECURITY.md").read_text(),
        (root / "CHANGELOG.md").read_text(),
    ))
    config_source = (root / "crates/kronik/src/config.rs").read_text()
    guide = (root / "docs/guides/operations.md").read_text()
    missing.extend("kronik.toml table: " + field for field in undocumented_config(config_source, guide))
    missing.extend("Unknown [gateway] key: " + key
                   for key in unknown_gateway_keys(config_source, guide, documentation(root)))
    cli_text = (root / "docs/reference/cli.md").read_text()
    cli_doc = sections(cli_text)
    cli = cli_leaves(binary, root)
    catalog = (root / "crates/kronik-metrics/src/lib.rs").read_text()
    missing.extend("CLI reference /metrics row: " + name for name in metric_table_drift(cli_text, catalog))
    m25 = (root / "docs/design/m25-streaming-bodies.md").read_text()
    missing.extend("Unknown M25 metric: " + name for name in unknown_metrics(
        m25, catalog, workspace_crates(root)))
    helps = {tuple(command): help_output(binary, command) for command in cli}
    missing.extend("Unknown M25 flag: " + flag for flag in unknown_flags(
        m25, [help_output(binary, []), *helps.values()]))
    examples = set()
    for command in cli:
        name = " ".join(command)
        body = cli_doc.get("kronik " + name, "")
        if not body or not command_example(body, command, binary):
            missing.append("CLI example: " + name)
        else:
            examples.add(name)
    json_doc = (root / "docs/reference/json.md").read_text()
    additional = (root / "docs/reference/api-examples.md").read_text()
    api = json.loads((root / "docs/reference/openapi.json").read_text())
    operations = []
    for path, item in api["paths"].items():
        for method, operation in item.items():
            if method.lower() not in ("get", "post", "put", "patch", "delete", "head", "options"):
                continue
            name = method.upper() + " " + path
            operations.append(name)
            mapped = False
            for line in json_doc.splitlines():
                if f"`{name}`" in line:
                    command = re.search(r"\| `kronik ([^`]+)`", line)
                    if command and command.group(1) in examples:
                        mapped = True
            explicit = sections(additional).get(name, "")
            explicit_example = api_example(explicit, method, path)
            if not operation.get("summary") or not operation.get("responses") or not (mapped or explicit_example):
                missing.append("API example/schema: " + name)
    if not operations:
        raise InvalidSurface("OpenAPI declared no operations")
    actual_operations = actual_api(root)
    if not actual_operations:
        raise InvalidSurface("actual API dispatch yielded no operations")
    declared = {normalized_operation(operation) for operation in operations}
    if len(declared) != len(operations):
        raise InvalidSurface("OpenAPI declares ambiguous duplicate method/path shapes")
    missing.extend("API route missing OpenAPI: " + operation for operation in sorted(actual_operations - declared))
    missing.extend("OpenAPI has no API route: " + operation for operation in sorted(declared - actual_operations))
    wit_doc = sections((root / "docs/reference/wit.md").read_text())
    wit_examples = sections((root / "docs/reference/wit-examples.md").read_text())
    wit = wit_functions((root / "wit/kronik-actor.wit").read_text())
    for interface, function in wit:
        body = wit_doc.get(interface, "") + "\n" + wit_examples.get(interface, "")
        if interface in ("handler", "connection-handler"):
            token = r"\bfn\s+" + re.escape(function.replace("-", "_")) + r"\s*\("
        elif "." in function:
            resource, method = function.split(".", 1)
            token = r"(?i)\b" + re.escape(resource.replace("-", "_")) + r"\w*(?:::|\.)" + re.escape(method.replace("-", "_")) + r"\s*\("
        else:
            token = re.escape(interface.replace("-", "_")) + r"(?:::|\.)" + re.escape(function.replace("-", "_")) + r"\s*\("
        if not any(language != "wit" and re.search(token, example) for language, example in fences(body)):
            missing.append("WIT usage example: " + interface + "." + function)
    for document in ("docs/concepts/glossary.md", "docs/AGENT_GUIDE.md"):
        missing.extend(f"{document}: {problem}" for problem in explain_errors(
            (root / document).read_text(), helps))
    error_source = (root / "crates/kronik-core/src/error.rs").read_text()
    errors = re.findall(r'^\s+[A-Za-z][A-Za-z0-9]*\s*=\s*"([A-Z][A-Z0-9_]*)",\s*\d+,', error_source, re.MULTILINE)
    if not errors or len(errors) != len(set(errors)):
        raise InvalidSurface("invalid or empty authoritative error catalog")
    error_docs = sections((root / "docs/errors.md").read_text())
    error_examples = sections((root / "docs/reference/error-examples.md").read_text())
    for error in errors:
        body = error_docs.get(error, "")
        missing.extend(f"Error recovery {error}: {problem}" for problem in explain_errors(body, helps))
        example_body = error_examples.get(error, "")
        action = any(command != ["explain"] and command_example(example_body, command, binary)
                     for command in cli)
        action = action or any(re.search(r"\bcurl |^(?:GET|POST|PUT|DELETE|PATCH) /", example, re.MULTILINE)
                               for language, example in fences(example_body)
                               if language in ("sh", "bash", "text", "http", "console"))
        if not body or not example_body or not action:
            missing.append("Error cause/remediation example: " + error)
    return {"format": "kronik.documentation-surface/v1", "cli_commands": len(cli),
            "api_operations": len(operations), "routed_api_operations": len(actual_operations),
            "wit_functions": len(wit), "error_codes": len(errors),
            "missing": missing, "passed": not missing}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path,
                        help="the kronik binary to inventory (default: ROOT/target/debug/kronik)")
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[1])
    args = parser.parse_args()
    binary = args.binary or args.root / "target/debug/kronik"
    if not binary.is_file():
        parser.error(f"no kronik binary at {binary}: build it (cargo build -p kronik) or pass --binary")
    result = check(args.root.resolve(strict=True), binary.resolve(strict=True))
    print(json.dumps(result, allow_nan=False))
    return 0 if result["passed"] else 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, ValueError, KeyError, subprocess.SubprocessError) as error:
        print(f"documentation surface: {error}", file=sys.stderr)
        sys.exit(2)
