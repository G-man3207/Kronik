# 0093. PKCS#11 through an optional helper process

- **Status:** Accepted narrow exception for M23 B6. The signed helper ships in every release since v0.5.0, and its SoftHSM2 proof passes with the shipping, staged-restore and migration drills and the failure cases of #1105; a physical or cloud HSM, a glibc floor, other distributions and ARM remain unproven (amendment 2026-12-04).
- **Updated:** 2026-12-04 (what the integrated proof covers), 2026-12-20 (one definition of the protocol)
- **Supersedes:** the parked approval gate, label/slot identity assumptions and unpatched cryptoki 0.10 recommendation.

## Context

The authoritative M23 requirement includes an HSM through PKCS#11. Vendor modules are C shared libraries with platform-specific dependencies. Loading them into the daemon would violate the static-musl core boundary and expose its address space to vendor code. A non-exportable AES key also cannot replace the master seed's six local derivations.

The reviewed exception is one optional glibc helper outside the daemon. The core remains one static-musl binary with unchanged file/env defaults and no vendor C/dlopen. This is not approval of any particular vendor module, a physical-HSM assurance or a general subprocess framework.

## Decision

### One bounded exchange

Extend the existing `ProcessRunner` with one managed, one-shot sensitive exchange. Reuse its program/cwd/explicit-environment conventions; leave ordinary foreign spawning intact. The exchange owns zeroizing request/response buffers, private stdin/stdout pipes and one trusted PIN-file descriptor mapped only to fd3. Request and response are bounded to 4 KiB. Send one request and EOF; discard helper stderr. No PIN/seed in argv, environment, protocol files, diagnostics or inherited daemon log streams, and no arbitrary global inherited-FD API.

Open the PIN with the existing trusted credential ownership/no-follow checks. Keep the child owned by a supervisor until it is reaped. Deadline, output overflow, malformed response, crash, caller cancellation and errors converge on kill **and** wait; kill-on-drop alone is insufficient. A wait future holding the existing Child mutex must be dropped before kill. Deterministic simulation uses Env time and sticky lifecycle state, not a lossy notification as reap evidence.

Make unrelated descriptors close-on-exec rather than blindly closing an unknown range in pre-exec: the standard process exec-error pipe must survive failed exec. Handle an already-fd3 PIN without invalid duplication, preserve standard-I/O/error reporting, and exercise nonexistent/bad executable behavior. Privilege transitions must reapply the required process protections. No helper launch changes host services, namespaces or device policy globally.

### Trusted module and key identity

The helper reads one request, disables dumps before reading sensitive input, loads only the administrator-configured validated module, opens the selected session, performs one operation, finalizes and exits. Bound its memory, output and runtime. The daemon never loads the module.

Select exactly one token by trusted manufacturer, model and serial, not a slot index or display label. Select exactly one `CKO_SECRET_KEY`/`CKK_AES` object by an enrolled ID and version. Check AES256 size, sensitive/nonextractable/nonmodifiable attributes and the required mechanism permissions. Reject duplicate matches, wrong identity/attributes and automatic same-label replacement.

Serials and `CKA_ID` are identifiers, **not** cryptographic fingerprints: an administrator or compromised module can recreate them. Trusted enrollment therefore retains a nonsecret key-possession probe, bound to canonical purpose AAD and the enrolled identity. Before authorizing a new wrap, decrypt and verify that probe. Envelopes cannot choose another module, token, key or untrusted historical version. Retained wrapping versions require trusted enrollment/binding, not arbitrary IDs supplied by stored metadata.

Use AES-GCM byte `C_Encrypt`/`C_Decrypt` for the seed envelope, with a fresh 12-byte IV, authenticated canonical purpose/binding and a 128-bit tag. Do not require `C_WrapKey`/`C_UnwrapKey`: the actual SoftHSM AES-GCM mechanism exposes encrypt/decrypt flags, not key-object wrap flags. The nonextractable object is the KEK; the plaintext being encrypted is Kronik's 32-byte seed.

Reuse ADR 0092's verified fresh-wrap, offline ownership, rewrap, shipping and staged-restore lifecycle. Wrong key/probe/AAD/tag, disabled versions or provider failure never create a fresh seed, replace a valid target envelope or fall back to file/env. Preserve the old raw file unless removal is explicit. No master-seed rotation is introduced.

### Dependency and memory scope

The optional helper uses exact `cryptoki = 0.12.1` with default features disabled. Its reviewed normal path uses pregenerated bindings and no bindgen/clang/vendor link in the daemon. The parked 0.10.0 line has RUSTSEC-2026-0286; patched 0.10.1 still introduces unmaintained paste, contrary to existing deny policy. Add no advisory exception. The final locked helper graph, features, licenses and target builds must still pass the normal checks.

Immediately zeroize successful returned buffers and controlled request/response/PIN material. Do not claim every failed cryptoki/vendor internal allocation is zeroized: the reviewed decrypt wrapper allocates an ordinary Vec and can return on module error before the caller receives it. Non-dumpability, bounded one-shot lifetime and process isolation reduce that exposure but are not a physical-memory or swap-exclusion guarantee for all transient buffers. Preserve the daemon's separately documented long-lived protected-key mappings.

### Separate release artifact

The existing release producer adds the optional
`kronik-keyhelper-x86_64-unknown-linux-gnu.tar.gz` only when
`KRONIK_RELEASE_KEYHELPER=yes`. Its root is `kronik-keyhelper`, with its own
target-specific CycloneDX SBOM, actual normal-dependency and Rust notices,
project LICENSE/NOTICE, checksum and standard Sigstore sidecar. The default
musl daemon artifacts and their cryptoki-free normal closure remain unchanged.
No vendor module or GNU system shared library is bundled.

The same exact repository/workflow/tag/issuer/numeric-ID verification applies
when the standalone installer explicitly selects it with
`KRONIK_INSTALL_KEYHELPER=yes`; no unsigned helper fallback is permitted.
GNU ELF metadata and owned SoftHSM tests do not establish a supported glibc
floor, ARM/Ubuntu execution, a physical HSM or a public signed release (the
helper is one since v0.5.0; amendment 2026-12-04).

## Observed capability evidence, not product acceptance

An owned, network-disabled, read-only-container spike exercised authenticated Debian SoftHSM2 2.6.1-3: AES256 sensitive/nonextractable/nonmodifiable keys, real AES-GCM encrypt/decrypt, wrong-key/AAD/tag rejection, finalize/reinitialize and exact serial/ID recovery. Duplicate labels returned two objects; slots changed; `CKA_UNIQUE_ID` was unsupported. The mechanism reported ENCRYPT/DECRYPT only. No host module/package/service installation or physical HSM was used.

This proves the exercised software module capability, not an integrated helper, release ABI floor, daemon lifecycle, IAM, vendor hardware or complete no-plaintext/no-orphan claim. Exact command/package/module digests and source-review caveats are retained on [the project status page](https://github.com/G-man3207/Kronik/wiki/Project-status); only actually exercised integrated checks may be claimed.

## Acceptance evidence required

Build the unchanged musl daemon and optional glibc helper from the final locked graph. Exercise real helper enrollment/probe, fresh wrap, restart, rewrap, shipping, staged restore and migration against owned SoftHSM fixtures; duplicate/replaced token/key/module and wrong version/AAD/tag must fail closed. Exercise private stdin EOF/fd3, same-fd3, bad exec, timeout/overflow/malformed output/crash/cancellation with kill-and-reap/no orphan, resource bounds and scoped secret/PIN needle checks. Verify the actual release ABI/license bundle and root/helper deny paths. Do not substitute mock echo crypto or a module-only spike for product acceptance. The amendment of 2026-12-04 says which of these have run.

## Amendment (2026-12-04): what the integrated proof covers

The status said that integrated helper and release acceptance was not yet claimed, and "Separate release artifact" that the tests do not establish a public signed release. Part of that has run since; the decision is unchanged.

- **The release asset.** v0.5.0 is the first release that carries the signed `kronik-keyhelper-x86_64-unknown-linux-gnu.tar.gz` with its own SBOM, notices, checksum and Sigstore sidecar, and v0.6.0 and v0.6.1 carry it too. The release workflow builds it when its `keyhelper` input is set (`KRONIK_RELEASE_KEYHELPER=yes`) and installs it through the standalone installer's verification (`KRONIK_INSTALL_KEYHELPER=yes`), comparing the installed helper with the archive's.
- **The integrated proof.** `scripts/e2e-pkcs11.py` runs the real helper against SoftHSM2: enrollment with its probe, and an extractable key refused; a fresh wrap by `kronik serve` on an empty data directory, a restart that unwraps the seed, and `kronik keys rewrap`; the seed, the PIN and a secret's value searched for in the data and configuration directories, the daemon's output and the token directory; and a wrong PIN that fails the start closed. It passed all 9 checks with the `v0.6.1` release assets (the musl `kronik` and the glibc helper) on a clean Debian 13 host on 2026-11-30 ([the project status page](https://github.com/G-man3207/Kronik/wiki/Project-status)). The `pkcs11` job of the `nightly` workflow runs it with a release build from source.
- **The drills (#1105).** The same script, in the same job, goes on with the real helper and SoftHSM2:
  - *Shipping and staged restore:* the daemon ships `master.wrapped` with the keystore and a snapshot to a `file://` bucket; `kronik restore --force` of a shipped envelope with a wrong tag fails in the helper (`PKCS11_AUTHENTICATION`) and leaves its target as it was; a restore into a new directory installs the shipped envelope and no key file, and the restored daemon unwraps it and reads the secret.
  - *Migration:* from a `file` seed, `kronik keys wrap --source pkcs11 --dry-run` writes nothing; `keys wrap` writes an envelope that the helper unwraps to the old file's seed and keeps the old file; the daemon starts from the envelope, and `keys rewrap` and a restart follow.
  - *Wrong version, AAD and tag:* the helper refuses an unwrap under another key version, of the probe's ciphertext (sealed under the enrollment domain of the AAD), and with a changed tag (`authentication`); a start with a wrong tag in `master.wrapped` fails closed.
  - *Replaced and duplicate token, key and module:* a module with one byte appended to an accepted copy (`PKCS11_MODULE`), a duplicate key with the same `CKA_ID` (`PKCS11_KEY`), a replaced key with the same ID and label (`PKCS11_AUTHENTICATION`: the identity matches, the key does not) and a token re-initialized under the same label, which gets a new serial (`PKCS11_TOKEN`), each fail the start closed. A copy of the token's directory (the same serial) makes SoftHSM2 abort in `C_Initialize`, as its slot IDs come from the serial: the helper dies and the start fails closed (`PKCS11_UNAVAILABLE`).
  - *A helper that hangs:* the script holds the locks of the token's files, so SoftHSM2 waits in `C_Initialize`. A `start_timeout` of 3 s cancels the exchange (`KEY_SOURCE_UNAVAILABLE` after 3.1 s); with 60 s the exchange's own 10 s ends it (`KEY_HELPER_FAILED`, `PKCS11_UNAVAILABLE`, after 10.1 s).

  Every refused start leaves the key directory byte for byte as it was and no helper process behind. The first run found that a cancelled exchange could leave one: `kronik` exited before the exchange's supervisor had killed the helper, which ran until its own 10 s alarm. With the `v0.6.1` release assets in a clean `debian:trixie` container the helper was left in 3 of 6 runs, after every earlier check had passed. `kronik` now waits, for at most 5 s, until every supervisor has killed and reaped its helper before it exits (`settle_exchanges`). All 15 checks passed on Debian 13 with SoftHSM2 2.6.1-3 on 2026-12-04, with development builds of `kronik` and `kronik-keyhelper`, and in 6 of 6 runs in that container with this change's static musl `kronik` and the `v0.6.1` helper asset.
- **Unit tests only.** The exchange's fd3 cases, an untrusted PIN file, a bad exec, an overflow and a malformed response are tested with scripted helpers in `crates/kronik-core/src/env/real/exchange.rs`, as are the timeout, crash and cancellation that the drills also run; the helper's protocol in `crates/kronik-keyhelper` (the `keyhelper` step of `scripts/ci.sh`); the envelope's binding to the enrolled identity in `crates/kronik-privacy/src/key_source/pkcs11/tests.rs`.
- **Not run against SoftHSM2:** the helper's own refusal of two tokens with one manufacturer, model and serial (SoftHSM2 cannot present them), its resource bounds, and the root/helper deny paths of the list above. The `keyhelper` step now tests duplicate identities, the 256-slot limit and duplicate key matches with synthetic provider results. It checks the module's path, owner, permissions, size and digest before loading, and runs the fd 3 PIN checks, resource limits and output redirection in a child process (#2706).
- **Outside every proof here:** a physical or cloud HSM, a supported glibc floor, other distributions and ARM.

## Amendment (2026-12-20): one definition of the protocol

The daemon (`kronik-privacy`) and the helper each defined `kronik.pkcs11/v1`:
the schema and purpose strings, the 4 KiB limit, the request, response and
probe types, the field checks and the refusal codes. The copies had already
diverged: the daemon refused a module path with a `..` component, and the
helper accepted it ([#2139](https://github.com/G-man3207/Kronik/issues/2139)).

They are now in one crate, `kronik-keyhelper-protocol`, which both import.
It depends on serde, serde_json and zeroize only, so it brings no PKCS#11 code
into the daemon and no daemon code into the helper. The helper parses a
request with the same checks the daemon applies to its configuration, and the
daemon maps the helper's typed refusal code to its `PKCS11_*` error by an
exhaustive match. Fixtures of an enroll, a wrap and an unwrap request sit in
the crate: its tests parse them, and a daemon test checks that the request a
scripted helper reads for each operation is that fixture, byte for byte. The
helper keeps the hex, the AES-GCM associated data and its bounded reads.

The protocol is unchanged on the wire, except that the helper now refuses a
module path with a `..` component, or `/` alone, as the daemon's configuration
check always has; the daemon never sends one.
