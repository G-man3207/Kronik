//! `kronik build`: a TypeScript, Rust, Python or Go project to
//! `dist/<name>.wasm` (Python and Go: `build_sdk.rs`, ADR 0030).
//!
//! TypeScript (ADR 0002): `tsc --noEmit`, then `jco componentize` with
//! `--disable fetch-event stdio` (`http` stays on for standard `fetch`, ADR
//! 0070) on an entry that exports the module's default export as `handler`
//! and, for the world `actor-connections` (ADR 0113), its connection
//! handler as `connectionHandler`. ComponentizeJS builds are not reproducible,
//! so the hash of every input goes into a custom section of the component,
//! and a build whose inputs are unchanged keeps the previous component.
//!
//! Rust: `cargo build --release --target wasm32-wasip2 --package <name>`,
//! with the project and Cargo home paths remapped so the component's hash
//! does not depend on where the sources are.
//!
//! Both check the component's imports against the deploy allowlist, as
//! `kronik deploy` does (`IMPORT_NOT_ALLOWED`).

use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::Instant;

use kronik_core::error::ErrorCode;
use kronik_runtime::KRONIK_VERSION;
use kronik_runtime::allowlist;
use schemars::JsonSchema;
use serde::Serialize;
use wasmparser::{Parser, Payload};

use super::{Failure, Lang};

/// The custom section that records the build's input hash.
pub(super) const INPUT_SECTION: &str = "kronik-build-input";

/// ComponentizeJS features Kronik's allowlist needs off (ADR 0002); `http`
/// (standard `fetch`) is the `http.fetch` effect since M22 (ADR 0070).
const DISABLED_FEATURES: [&str; 2] = ["fetch-event", "stdio"];

/// The world an SDK's WIT builds: `actor-connections` from v0.5, whose
/// components also export `kronik:actor/connection-handler` (ADR 0113), or
/// `actor` for an SDK that an older `kronik init` vendored.
pub(super) fn sdk_world(wit: &Path) -> Result<&'static str, Failure> {
    let text = std::fs::read_to_string(wit).map_err(|e| {
        Failure::new(if e.kind() == std::io::ErrorKind::NotFound {
            format!(
                "the SDK has no WIT file {}: it is incomplete, or older than this kronik",
                wit.display()
            )
        } else {
            format!("cannot read the SDK's WIT {}: {e}", wit.display())
        })
    })?;
    Ok(
        if text
            .lines()
            .any(|line| line.trim_start().starts_with("world actor-connections"))
        {
            "actor-connections"
        } else {
            "actor"
        },
    )
}

/// The TypeScript entry `kronik build` writes: the exports of `world` from
/// the module's default export.
fn ts_entry(entry: &str, world: &str) -> String {
    if world == "actor" {
        return format!(
            "// Written by kronik build: the actor's handler export.
export {{ default as handler }} from '../{entry}';
"
        );
    }
    format!(
        "// Written by kronik build: the actor's handler and connection-handler exports.
         import actor from '../{entry}';
         import {{ connectionHandlerOf }} from '@kronik/sdk';
         export const handler = actor;
         export const connectionHandler = connectionHandlerOf(actor);
"
    )
}

/// The oldest Node.js that runs the pinned TypeScript toolchain: every
/// package's `engines` admits it (the strictest, `@napi-rs/lzma`, asks for
/// `^22.20 || ^24.12 || >=25`). The installation guide on the wiki gives
/// the same.
const MIN_NODE: (u32, u32) = (22, 20);

impl From<serde_json::Error> for Failure {
    fn from(e: serde_json::Error) -> Self {
        Failure::new(e.to_string())
    }
}

/// A built component.
pub struct Built {
    pub path: PathBuf,
    /// The inputs were unchanged, so the previous component was kept.
    pub cached: bool,
}

/// What `kronik build --json` prints.
#[derive(Debug, Serialize, JsonSchema)]
pub struct BuildOutput {
    /// The component, relative to the current directory when it is inside
    /// it.
    pub wasm: String,
    /// `b3:` and 12 hex characters of the component's BLAKE3 hash, as
    /// `kronik deploy` and `kronik deployments list` show it.
    pub code_hash: String,
    pub bytes: u64,
    /// The inputs were unchanged since the last build, so the previous
    /// component was kept.
    pub cached: bool,
    /// The interfaces the component imports, all within the allowlist.
    pub imports: Vec<String>,
}

/// The `--json` output for a built component.
pub fn output(built: &Built) -> Result<BuildOutput, Failure> {
    let bytes = std::fs::read(&built.path)?;
    let imports = allowlist::component_imports(&bytes)
        .map_err(|e| Failure::new(format!("not a component: {e}")))?;
    let cwd = std::env::current_dir()
        .and_then(|d| d.canonicalize())
        .unwrap_or_default();
    Ok(BuildOutput {
        wasm: built
            .path
            .strip_prefix(&cwd)
            .unwrap_or(&built.path)
            .display()
            .to_string(),
        code_hash: kronik_core::ids::CodeHash::of(&bytes).short(),
        bytes: bytes.len() as u64,
        cached: built.cached,
        imports,
    })
}

/// Builds the project in `dir`. One build runs at a time per project (tests
/// may start several at once). Progress goes to stderr: `kronik test-host`
/// answers on stdout. `entry` builds another TypeScript entry than
/// package.json's, as a variant.
pub fn component(dir: &Path, force: bool, entry: Option<&str>) -> Result<Built, Failure> {
    let dir = dir
        .canonicalize()
        .map_err(|e| Failure::new(format!("{}: {e}", dir.display())))?;
    let is_rust = dir.join("Cargo.toml").is_file();
    let is_python = dir.join("pyproject.toml").is_file();
    let is_go = dir.join("go.mod").is_file();
    if !is_rust && !is_python && !is_go && !dir.join("package.json").is_file() {
        return Err(Failure::new(format!(
            "{} has no Cargo.toml, package.json, pyproject.toml or go.mod",
            dir.display()
        ))
        .hint("create a project with: kronik init --lang ts|rust|python|go <name>"));
    }
    let work = dir.join(".kronik");
    std::fs::create_dir_all(&work)?;
    let lock = std::fs::File::create(work.join("build.lock"))?;
    lock.lock()?;
    if is_rust {
        if let Some(entry) = entry {
            return Err(Failure::new(format!(
                "--entry {entry} is for TypeScript, Python and Go projects"
            ))
            .hint("build Rust variants with Cargo features"));
        }
        rust(&dir).map(|path| Built {
            path,
            cached: false,
        })
    } else if is_python {
        super::build_sdk::python(&dir, force, entry)
    } else if is_go {
        super::build_sdk::go(&dir, force, entry)
    } else {
        typescript(&dir, force, entry)
    }
}

fn typescript(dir: &Path, force: bool, entry: Option<&str>) -> Result<Built, Failure> {
    let package: serde_json::Value =
        serde_json::from_slice(&std::fs::read(dir.join("package.json"))?)?;
    let package_name = package["name"]
        .as_str()
        .map(|n| n.rsplit('/').next().unwrap_or(n).to_string())
        .filter(|n| !n.is_empty())
        .ok_or_else(|| Failure::new("package.json has no name"))?;
    let default_entry = package["kronik"]["entry"]
        .as_str()
        .unwrap_or("src/actor.ts");
    // Another entry is a variant, named after its file: `--entry src/step2.ts`
    // builds dist/<name>-step2.wasm.
    let (entry, name) = match entry {
        Some(e) if e != default_entry => {
            let stem = Path::new(e)
                .file_stem()
                .and_then(|s| s.to_str())
                .filter(|s| !s.is_empty())
                .ok_or_else(|| Failure::new(format!("--entry {e:?} names no file")))?;
            (e.to_string(), format!("{package_name}-{stem}"))
        }
        _ => (default_entry.to_string(), package_name),
    };
    if !dir.join(&entry).is_file() {
        return Err(Failure::new(format!(
            "the entry {entry} is not a file in {}",
            dir.display()
        ))
        .hint("set package.json's kronik.entry, or pass --entry"));
    }
    let modules = find_up(dir, "node_modules/.bin/jco")
        .map(|bin| {
            bin.parent()
                .and_then(Path::parent)
                .map(Path::to_path_buf)
                .unwrap_or_default()
        })
        .ok_or_else(|| {
            Failure::new("the TypeScript toolchain is not installed (no node_modules/.bin/jco)")
                .hint(format!("run: (cd {} && npm install)", dir.display()))
        })?;
    let sdk = find_up(dir, "node_modules/@kronik/sdk")
        .and_then(|p| p.canonicalize().ok())
        .ok_or_else(|| {
            Failure::new("@kronik/sdk is not installed")
                .hint(format!("run: (cd {} && npm install)", dir.display()))
        })?;
    let wit = sdk.join("wit/kronik-actor.wit");
    let mut versions = Vec::new();
    for package in [
        "@bytecodealliance/jco",
        "@bytecodealliance/componentize-js",
        "typescript",
    ] {
        let json: serde_json::Value = serde_json::from_slice(
            &std::fs::read(modules.join(package).join("package.json"))
                .map_err(|e| Failure::new(format!("{package} is not installed: {e}")))?,
        )?;
        versions.push(format!(
            "{package}@{}",
            json["version"].as_str().unwrap_or("?")
        ));
    }
    eprintln!("building {name} (TypeScript, {})", versions.join(", "));

    check_node()?;
    let world = sdk_world(&wit).map_err(|f| {
        f.hint(format!(
            "install it again: (cd {} && npm install)",
            dir.display()
        ))
    })?;
    let mut tsc = Command::new(modules.join(".bin/tsc"));
    tsc.args(["--noEmit", "-p", "tsconfig.json"])
        .current_dir(dir);
    step("tsc --noEmit", || tool(&mut tsc).map(drop))?;
    let config = tool(tsc.arg("--showConfig"))?;
    let mut hasher = blake3::Hasher::new();
    hasher.update(
        format!(
            "kronik build ts\0{KRONIK_VERSION}\0{}\0{}\0{entry}\0",
            versions.join(","),
            DISABLED_FEATURES.join(",")
        )
        .as_bytes(),
    );
    hasher.update(blake3::hash(&std::fs::read(&wit)?).as_bytes());
    hasher.update(&config.stdout);
    hash_sources(&mut hasher, dir, &sdk, Lang::Ts)?;

    let out = dir.join("dist").join(format!("{name}.wasm"));
    let previous = if force {
        None
    } else {
        std::fs::read(&out).ok()
    };
    let expected = previous
        .as_deref()
        .and_then(|bytes| custom_section(bytes, INPUT_SECTION))
        .filter(|key| key.len() == 64 && key.iter().all(u8::is_ascii_hexdigit))
        .and_then(|key| String::from_utf8(key).ok())
        .unwrap_or_default();
    let work = dir.join(".kronik");
    std::fs::write(work.join("entry.ts"), ts_entry(&entry, world))?;
    let build = tempfile::tempdir_in(&work)?;
    let plugin = build.path().join("cache.mjs");
    std::fs::write(&plugin, include_str!("cache.mjs"))?;
    let input = build.path().join("input");
    let built = build.path().join("component.wasm");
    step("jco componentize", || {
        tool(
            Command::new(modules.join(".bin/jco"))
                .arg("componentize")
                .arg(work.join("entry.ts"))
                .arg("--bundle-config")
                .arg(&plugin)
                .env("KRONIK_BUILD_OPTIONS", hasher.finalize().to_hex().as_str())
                .env("KRONIK_BUILD_INPUT", &input)
                .env("KRONIK_BUILD_PREVIOUS", &expected)
                .arg("--wit")
                .arg(&wit)
                .args(["--world-name", world, "--disable"])
                .args(DISABLED_FEATURES)
                .arg("-o")
                .arg(&built)
                .current_dir(dir),
        )
        .map(drop)
    })?;
    let input = std::fs::read_to_string(input)?;
    if let Some(previous) = previous
        && input == expected
    {
        return keep(&out, &previous, "sha256", &input);
    }
    finish(out, std::fs::read(&built)?, &input)
}

/// Node.js is on PATH and at least [`MIN_NODE`]. tsc and jco need it, and
/// an older one fails later with errors that blame npm.
fn check_node() -> Result<(), Failure> {
    let (major, minor) = MIN_NODE;
    let hint = format!(
        "install Node.js {major}.{minor} or later, from https://nodejs.org/en/download \
         or NodeSource's packages; Ubuntu 24.04's own nodejs is 18"
    );
    let out = Command::new("node")
        .arg("--version")
        .output()
        .map_err(|e| Failure::new(format!("Node.js is not installed: node: {e}")).hint(&hint))?;
    let version = String::from_utf8_lossy(&out.stdout).trim().to_owned();
    match node_version(&version) {
        Some(v) if v >= MIN_NODE => Ok(()),
        _ => Err(Failure::new(format!(
            "Node.js {version} is too old for the TypeScript toolchain, which needs \
             {major}.{minor} or later"
        ))
        .hint(hint)),
    }
}

/// `(major, minor)` of `node --version`, such as `v22.20.0`.
fn node_version(version: &str) -> Option<(u32, u32)> {
    let mut parts = version.strip_prefix('v')?.split('.');
    Some((parts.next()?.parse().ok()?, parts.next()?.parse().ok()?))
}

fn rust(dir: &Path) -> Result<PathBuf, Failure> {
    let manifest = dir.join("Cargo.toml");
    let metadata = tool(
        Command::new("cargo")
            .args(["metadata", "--format-version", "1", "--no-deps"])
            .current_dir(dir),
    )?;
    let metadata: serde_json::Value = serde_json::from_slice(&metadata.stdout)?;
    let package = metadata["packages"]
        .as_array()
        .and_then(|packages| {
            packages
                .iter()
                .find(|p| p["manifest_path"].as_str().map(Path::new) == Some(manifest.as_path()))
        })
        .ok_or_else(|| Failure::new(format!("{} defines no package", manifest.display())))?;
    let name = package["name"].as_str().unwrap_or_default().to_string();
    let lib = package["targets"]
        .as_array()
        .and_then(|targets| {
            targets.iter().find(|t| {
                t["kind"]
                    .as_array()
                    .is_some_and(|kinds| kinds.iter().any(|k| k == "cdylib"))
            })
        })
        .and_then(|t| t["name"].as_str())
        .map(|n| n.replace('-', "_"))
        .ok_or_else(|| {
            Failure::new(format!("{name} has no cdylib library"))
                .hint("add to Cargo.toml: [lib] crate-type = [\"cdylib\"]")
        })?;
    let target_dir = metadata["target_directory"]
        .as_str()
        .map(Path::new)
        .ok_or_else(|| Failure::new("cargo metadata returned no target directory"))?;
    let workspace_root = metadata["workspace_root"]
        .as_str()
        .map(Path::new)
        .ok_or_else(|| Failure::new("cargo metadata returned no workspace root"))?;
    eprintln!("building {name} (Rust, wasm32-wasip2)");

    let cargo_home = std::env::var_os("CARGO_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".cargo")))
        .and_then(|p| p.canonicalize().ok());
    let mut rustflags = std::env::var("RUSTFLAGS").unwrap_or_default();
    rustflags.push_str(&format!(" --remap-path-prefix={}=/project", dir.display()));
    if let Some(home) = cargo_home {
        rustflags.push_str(&format!(" --remap-path-prefix={}=/cargo", home.display()));
    }
    let mut cargo = Command::new("cargo");
    cargo
        .args(["build", "--release", "--target", "wasm32-wasip2"])
        .args(["--package", &name])
        .env("RUSTFLAGS", rustflags.trim_start())
        .stdout(Stdio::from(std::io::stderr()))
        .current_dir(dir);
    if workspace_root.join("Cargo.lock").try_exists()? {
        cargo.arg("--locked");
    }
    step("cargo build --release --target wasm32-wasip2", || {
        let status = cargo.status().map_err(|e| {
            Failure::new(format!("cargo: {e}")).hint("install Rust: https://rustup.rs")
        })?;
        if status.success() {
            Ok(())
        } else {
            Err(Failure::new("cargo build failed"))
        }
    })?;
    let built = target_dir
        .join("wasm32-wasip2/release")
        .join(format!("{lib}.wasm"));
    let bytes =
        std::fs::read(&built).map_err(|e| Failure::new(format!("{}: {e}", built.display())))?;
    check_imports(&bytes)?;
    let out = dir.join("dist").join(format!("{name}.wasm"));
    write_output(&out, &bytes)?;
    summary(&out, &bytes);
    Ok(out)
}

/// Runs a step and prints how long it took.
// `kronik build` is a CLI command, not daemon code: its wall-clock step
// timings are only printed.
#[allow(clippy::disallowed_methods)]
pub(super) fn step(what: &str, f: impl FnOnce() -> Result<(), Failure>) -> Result<(), Failure> {
    let start = Instant::now();
    f()?;
    eprintln!("  {what:<45} {:>6.1} s", start.elapsed().as_secs_f64());
    Ok(())
}

/// Runs a tool and captures its output; on failure the output is printed.
pub(super) fn tool(command: &mut Command) -> Result<Output, Failure> {
    let program = command.get_program().to_string_lossy().into_owned();
    let output = command
        .stdin(Stdio::null())
        .output()
        .map_err(|e| Failure::new(format!("{program}: {e}")))?;
    if output.status.success() {
        return Ok(output);
    }
    eprint!("{}", String::from_utf8_lossy(&output.stdout));
    eprint!("{}", String::from_utf8_lossy(&output.stderr));
    Err(Failure::new(format!(
        "{} failed ({})",
        Path::new(&program)
            .file_name()
            .map_or(program.clone(), |f| f.to_string_lossy().into_owned()),
        output.status
    )))
}

/// The deploy-time import check (ADR 0001 §8).
pub(super) fn check_imports(bytes: &[u8]) -> Result<(), Failure> {
    let imports = allowlist::component_imports(bytes)
        .map_err(|e| Failure::new(format!("not a component: {e}")))?;
    let denied = allowlist::disallowed_imports(bytes)
        .map_err(|e| Failure::new(format!("not a component: {e}")))?;
    if !denied.is_empty() {
        // The message keeps the code prefix so `--json` stays as it was.
        // The human printer strips that prefix rather than repeating it.
        return Err(Failure::new(format!(
            "{}: the component imports interfaces outside the allowlist: {}",
            ErrorCode::ImportNotAllowed.as_str(),
            denied.join(", ")
        ))
        .code(ErrorCode::ImportNotAllowed)
        .hint("remove the code that uses them (std::fs, std::net, fetch, ...)"));
    }
    eprintln!("  imports: {}, all within the allowlist", imports.len());
    Ok(())
}

/// The component at `out`, kept, when `force` is off and it was built
/// from `input`: its imports are checked and its summary printed again.
pub(super) fn cached(out: &Path, input: &str, force: bool) -> Result<Option<Built>, Failure> {
    if force {
        return Ok(None);
    }
    match std::fs::read(out) {
        Ok(previous)
            if custom_section(&previous, INPUT_SECTION).as_deref() == Some(input.as_bytes()) =>
        {
            keep(out, &previous, "b3", input).map(Some)
        }
        _ => Ok(None),
    }
}

fn keep(out: &Path, previous: &[u8], algorithm: &str, input: &str) -> Result<Built, Failure> {
    eprintln!(
        "  inputs unchanged since the last build (input {algorithm}:{}), kept the component",
        &input[..12]
    );
    check_imports(previous)?;
    summary(out, previous);
    Ok(Built {
        path: out.to_path_buf(),
        cached: true,
    })
}

/// Checks the new component `bytes`, records `input` in it and writes it
/// to `out`.
pub(super) fn finish(out: PathBuf, mut bytes: Vec<u8>, input: &str) -> Result<Built, Failure> {
    check_imports(&bytes)?;
    append_custom_section(&mut bytes, INPUT_SECTION, input.as_bytes());
    write_output(&out, &bytes)?;
    summary(&out, &bytes);
    Ok(Built {
        path: out,
        cached: false,
    })
}

pub(super) fn summary(out: &Path, bytes: &[u8]) {
    let hash = blake3::hash(bytes).to_hex();
    let cwd = std::env::current_dir()
        .and_then(|d| d.canonicalize())
        .unwrap_or_default();
    let shown = out.strip_prefix(&cwd).unwrap_or(out);
    eprintln!(
        "{}  b3:{}  {} bytes",
        shown.display(),
        &hash[..12],
        bytes.len()
    );
}

/// Writes `bytes` to `out` through `<out>.tmp` and a rename, creating the
/// parent directory.
pub(crate) fn write_output(out: &Path, bytes: &[u8]) -> std::io::Result<()> {
    if let Some(parent) = out.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let tmp = out.with_added_extension("tmp");
    std::fs::write(&tmp, bytes)?;
    std::fs::rename(&tmp, out)
}

/// The nearest `path` in `dir` or one of its parents.
fn find_up(dir: &Path, path: &str) -> Option<PathBuf> {
    dir.ancestors().map(|d| d.join(path)).find(|p| p.exists())
}

pub(super) fn hash_sources(
    hasher: &mut blake3::Hasher,
    project: &Path,
    sdk: &Path,
    lang: Lang,
) -> Result<(), Failure> {
    let skip = |path: &Path| {
        let name = path.file_name().unwrap_or_default();
        path == project
            || path == sdk
            || (path.parent() == Some(project) && (name == "dist" || name == ".kronik"))
            || name == ".git"
            || (lang == Lang::Ts && name == "node_modules")
            || (lang == Lang::Python && name == "__pycache__")
    };
    hash_tree(hasher, project, project, &skip)?;
    if sdk != project {
        hash_tree(hasher, sdk, sdk, &skip)?;
    }
    Ok(())
}

fn hash_tree(
    hasher: &mut blake3::Hasher,
    root: &Path,
    dir: &Path,
    skip: &impl Fn(&Path) -> bool,
) -> Result<(), Failure> {
    let mut entries: Vec<_> = std::fs::read_dir(dir)?.collect::<Result<_, _>>()?;
    entries.sort_by_key(std::fs::DirEntry::file_name);
    for entry in entries {
        let path = entry.path();
        if path.is_dir() {
            if !skip(&path) {
                hash_tree(hasher, root, &path, skip)?;
            }
        } else if path.is_file() {
            let contents = std::fs::read(&path)?;
            let rel = path.strip_prefix(root).unwrap_or(&path);
            hasher.update(rel.to_string_lossy().as_bytes());
            hasher.update(&(contents.len() as u64).to_le_bytes());
            hasher.update(&contents);
        }
    }
    Ok(())
}

fn leb128(mut n: usize, out: &mut Vec<u8>) {
    loop {
        let byte = (n & 0x7f) as u8;
        n >>= 7;
        if n == 0 {
            out.push(byte);
            return;
        }
        out.push(byte | 0x80);
    }
}

/// Appends a custom section (id 0) to a component or module.
pub(super) fn append_custom_section(bytes: &mut Vec<u8>, name: &str, payload: &[u8]) {
    let mut body = Vec::new();
    leb128(name.len(), &mut body);
    body.extend_from_slice(name.as_bytes());
    body.extend_from_slice(payload);
    bytes.push(0);
    leb128(body.len(), bytes);
    bytes.extend_from_slice(&body);
}

/// The payload of the top-level custom section `name`, if there is one;
/// `None` when wasmparser cannot read the file.
pub(super) fn custom_section(bytes: &[u8], name: &str) -> Option<Vec<u8>> {
    // Only the outer component's sections count: the core modules nested
    // in it have their own, which `parse_all` yields too.
    let mut depth = 0usize;
    for payload in Parser::new(0).parse_all(bytes) {
        match payload.ok()? {
            Payload::Version { .. } => depth += 1,
            Payload::End(_) => depth = depth.saturating_sub(1),
            Payload::CustomSection(section) if depth == 1 && section.name() == name => {
                return Some(section.data().to_vec());
            }
            _ => {}
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_project_outputs_and_language_caches_are_skipped() {
        let tmp = tempfile::tempdir().unwrap();
        let sdk = tmp.path();
        let project = sdk.join("example");
        std::fs::create_dir(&project).unwrap();
        let digest = |lang| {
            let mut hasher = blake3::Hasher::new();
            hash_sources(&mut hasher, &project, sdk, lang).unwrap();
            hasher.finalize()
        };
        let write = |file: &str| {
            let path = project.join(file);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, "input").unwrap();
        };
        let clean = digest(Lang::Python);
        write("dist/example.wasm");
        write(".kronik/build.lock");
        write("src/__pycache__/actor.pyc");
        assert_eq!(digest(Lang::Python), clean);
        assert_ne!(digest(Lang::Go), clean);
        let ts = digest(Lang::Ts);
        write("node_modules/helper/index.js");
        assert_eq!(digest(Lang::Ts), ts);
        assert_ne!(digest(Lang::Python), clean);
        for file in ["src/target/helper.py", "src/dist/data", "src/other/dist"] {
            let before = digest(Lang::Python);
            write(file);
            assert_ne!(digest(Lang::Python), before, "{file}");
        }
    }

    #[test]
    fn custom_sections_round_trip() {
        // An empty component: magic, version 0x0d, layer 1.
        let mut bytes = b"\0asm\x0d\x00\x01\x00".to_vec();
        assert_eq!(custom_section(&bytes, INPUT_SECTION), None);
        append_custom_section(&mut bytes, "other", b"x");
        append_custom_section(&mut bytes, INPUT_SECTION, &[b'a'; 200]);
        assert_eq!(custom_section(&bytes, INPUT_SECTION), Some(vec![b'a'; 200]));
        assert_eq!(custom_section(&bytes, "other"), Some(b"x".to_vec()));
        assert_eq!(
            custom_section(&bytes[..bytes.len() - 1], INPUT_SECTION),
            None
        );
        // A section that declares fewer bytes than its own name.
        let mut short = b"\0asm\x0d\x00\x01\x00".to_vec();
        append_custom_section(&mut short, INPUT_SECTION, b"x");
        short[9] = 5; // its size, where its name alone needs 18
        assert_eq!(custom_section(&short, INPUT_SECTION), None);
    }

    #[test]
    fn a_nested_custom_section_does_not_count() {
        // A component whose core module carries the section too.
        let mut module = b"\0asm\x01\0\0\0".to_vec();
        append_custom_section(&mut module, INPUT_SECTION, b"nested");
        let mut bytes = b"\0asm\x0d\x00\x01\x00".to_vec();
        bytes.push(1); // the core module section
        leb128(module.len(), &mut bytes);
        bytes.extend_from_slice(&module);
        assert_eq!(custom_section(&bytes, INPUT_SECTION), None);
        append_custom_section(&mut bytes, INPUT_SECTION, b"top");
        assert_eq!(custom_section(&bytes, INPUT_SECTION), Some(b"top".to_vec()));
    }

    #[test]
    fn the_world_follows_the_sdks_wit() {
        let dir = tempfile::tempdir().unwrap();
        let wit = dir.path().join("kronik-actor.wit");
        std::fs::write(&wit, "package kronik:actor@0.1.0;\nworld actor {\n}\n").unwrap();
        assert_eq!(sdk_world(&wit).unwrap(), "actor");
        std::fs::write(
            &wit,
            "package kronik:actor@0.1.1;\nworld actor {\n}\n\
             @since(version = 0.1.1)\nworld actor-connections {\n  include actor;\n}\n",
        )
        .unwrap();
        assert_eq!(sdk_world(&wit).unwrap(), "actor-connections");
        assert!(sdk_world(&dir.path().join("missing.wit")).is_err());
        // The repository's own WIT is the v0.5 one.
        let repo = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../wit/kronik-actor.wit");
        assert_eq!(sdk_world(&repo).unwrap(), "actor-connections");
    }

    #[test]
    fn the_typescript_entry_exports_the_worlds_interfaces() {
        let old = ts_entry("src/index.ts", "actor");
        assert!(old.contains("export { default as handler } from '../src/index.ts';"));
        assert!(!old.contains("connectionHandler"));
        let new = ts_entry("src/index.ts", "actor-connections");
        assert!(new.contains("import actor from '../src/index.ts';"));
        assert!(new.contains("export const handler = actor;"));
        assert!(new.contains("export const connectionHandler = connectionHandlerOf(actor);"));
    }

    #[test]
    fn reads_node_versions() {
        assert_eq!(node_version("v22.20.0"), Some((22, 20)));
        assert_eq!(node_version("v18.19.1"), Some((18, 19)));
        assert!(node_version("v18.19.1").unwrap() < MIN_NODE);
        assert!(node_version("v24.12.0").unwrap() >= MIN_NODE);
        assert_eq!(node_version("22.20.0"), None);
        assert_eq!(node_version(""), None);
    }
}
