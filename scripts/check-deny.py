import argparse
import json
import re
import subprocess
import sys
import tempfile
import tomllib
from pathlib import Path

HOST_ADVISORIES = {"RUSTSEC-2026-0542", "RUSTSEC-2026-0543"}
WASM = "wasm32-wasip2"
TEST_ACTOR = Path("tests/guests/test-actor")
ACTOR_SKIP = '''
[[bans.skip]]
crate = "wit-bindgen@=0.57.1"
reason = "wasip2 1.0.4 needs 0.57 for the WASI features; the actor uses 0.63 directly"
'''


def shared_policy(text: str) -> tuple[str, list[str]]:
    policy = tomllib.loads(text)
    advisories, bans = policy["advisories"], policy["bans"]
    if advisories.get("unmaintained") != "all":
        sys.exit('error: deny.toml must keep unmaintained = "all"')
    if bans.get("multiple-versions") != "deny":
        sys.exit('error: deny.toml must keep multiple-versions = "deny"')
    ignored = advisories.pop("ignore", [])
    if (any(not isinstance(item, dict) or len(item.get("reason", "").strip()) < 20 for item in ignored)
            or {item.get("id") for item in ignored} != HOST_ADVISORIES):
        sys.exit("error: deny.toml must justify both host advisory exceptions (ADR 0154)")
    skips = bans.pop("skip", [])
    if not skips:
        sys.exit("error: deny.toml has no duplicate-version baseline")
    for item in skips:
        if (not isinstance(item, dict) or not re.fullmatch(r"[\w-]+@=\d+\.\d+\.\d+", item.get("crate", ""))
                or len(item.get("reason", "").strip()) < 20):
            sys.exit(f"error: duplicate skip {item!r} needs an exact version and a reason")

    shared = re.sub(r"(?ms)^(?:ignore|skip)\s*=\s*\[.*?^\]", "", text)
    if tomllib.loads(shared) != policy:
        sys.exit("error: could not remove only advisories.ignore and bans.skip from deny.toml")
    return shared, policy["graph"]["targets"]


def projects(hosts: list[str]) -> dict[Path, list[str]]:
    return {
        Path("examples"): [*hosts, WASM],
        Path("examples/fake-payments"): hosts,
        Path("examples/foreign-echo"): hosts,
        Path("examples/foreign-pg"): [target for target in hosts if target.endswith("-linux-musl")],
        Path("examples/foreign-probe"): [target for target in hosts if "-linux-" in target],
        Path("tests/guests/leaky"): [WASM],
        Path("tests/guests/media"): [WASM],
        Path("tests/guests/room"): [WASM],
        TEST_ACTOR: [WASM],
        Path("tools/loadgen"): hosts,
    }


def project_policy(shared: str, project: Path, targets: list[str]) -> str:
    text, count = re.subn(r"(?ms)^targets\s*=\s*\[.*?^\]", "targets = " + json.dumps(targets), shared)
    if count != 1:
        sys.exit("error: expected one graph.targets array in deny.toml")
    return text + ACTOR_SKIP if project == TEST_ACTOR else text


DENY = ["cargo", "deny", "--workspace", "--locked", "--all-features"]
STRICT_SKIPS = ["-D", "unmatched-skip", "-D", "unnecessary-skip"]


def check_host(shared: Path) -> None:
    subprocess.run([*DENY, "check", *STRICT_SKIPS], check=True)
    result = subprocess.run([*DENY, "--config", shared, "--offline", "check", "advisories"],
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, check=False)
    if result.returncode == 0 or not all(code in result.stdout for code in HOST_ADVISORIES):
        sys.exit(f"error: expected both host advisories without exceptions\n{result.stdout}")


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--github-flow", type=Path, help="check the generated example instead")
    args = parser.parse_args()
    shared, hosts = shared_policy(Path("deny.toml").read_text())
    with tempfile.TemporaryDirectory() as work:
        config = Path(work) / "deny.toml"
        if args.github_flow:
            graphs = {args.github_flow: [*hosts, WASM]}
        else:
            config.write_text(shared)
            check_host(config)
            graphs = projects(hosts)
        for project, targets in graphs.items():
            print(f"cargo deny: {project} ({', '.join(targets)})", flush=True)
            config.write_text(project_policy(shared, project, targets))
            manifest = project / "Cargo.toml"
            command: list[str | Path] = [*DENY, "--manifest-path", manifest, "--config", config]
            if not args.github_flow:
                subprocess.run(["cargo", "fetch", "--locked", "--manifest-path", manifest], check=True)
                command.append("--offline")
            subprocess.run([*command, "check", *STRICT_SKIPS, "-A", "license-not-encountered"], check=True)


if __name__ == "__main__":
    try:
        main()
    except subprocess.CalledProcessError as error:
        sys.exit(error.returncode)
