#!/usr/bin/env python3
"""M23 B6: the PKCS#11 master-key flow of ADR 0093 against SoftHSM2.

Usage: [KRONIK_BIN=target/debug/kronik] [KRONIK_KEYHELPER=target/debug/kronik-keyhelper]
       python3 scripts/e2e-pkcs11.py [--dir DIR]
Needs root (the helper and the daemon run as the user that owns the token),
Linux, Python 3.11+, and the Debian packages softhsm2 and opensc. Does not
build or install anything: KRONIK_BIN is an already-built kronik and
KRONIK_KEYHELPER a kronik-keyhelper built with `--features pkcs11` (a
development or a release build; the results record which files ran).

The helper runs with an empty environment, as the daemon starts it, so
SoftHSM reads its system configuration (/etc/softhsm/softhsm2.conf): the
run creates one token with a random label in the system token directory
and deletes it at the end, also when the run fails. No other token is
touched. Writes its evidence to results.json in the run directory.

1. A SoftHSM token with a random label; in it an AES-256 key that is
   sensitive, not extractable and not modifiable (made through PKCS#11 itself,
   as pkcs11-tool cannot set CKA_MODIFIABLE), and a second, extractable key.
2. `kronik keys enroll` verifies the key through `kronik-keyhelper` and
   prints the probe; the extractable key is refused.
3. `kronik serve` on an empty data directory with `[keys] source = "pkcs11"`:
   the seed is made in memory and only its envelope is written. A secret is
   set and used by a turn; the daemon stops and starts again (the helper
   unwraps the seed) and the secret still works. `kronik keys rewrap`
   replaces the envelope with one that unwraps to the same seed.
4. The test learns the seed from outside the daemon: it runs the helper
   itself with the envelope's ciphertext, and proves the seed right by
   opening a copy of the data directory with it as an `env` key. It then
   searches the data directory, the configuration directory, the daemon's
   output and SoftHSM's token directory for the seed (raw, hex, base64), the
   PIN and the secret's value. None may match (the PIN file excepted).
5. A wrong PIN fails the start closed: no new envelope, no key file.
6. Shipping and a staged restore: the daemon ships the envelope with the
   keystore to a `file://` bucket; a `kronik restore --force` of a shipped
   envelope with a wrong tag fails in the helper and leaves its target
   alone; a restore into a new directory installs the envelope (no key
   file), and the restored daemon unwraps it and reads the secret.
7. Migration from a `file` seed: `kronik keys wrap --source pkcs11` with
   --dry-run writes nothing; without it, it writes an envelope that the
   helper unwraps to the old file's seed and keeps the old file; the daemon
   starts from the envelope, and `kronik keys rewrap` and a restart follow.
8. The helper refuses a wrong key version, a wrong AAD (the probe's
   ciphertext, bound to the enrollment domain) and a wrong tag; a start
   with a wrong tag in `master.wrapped` fails closed.
9. The helper hangs (the test holds SoftHSM's locks on the token's files):
   the daemon kills it at the start's deadline and at the exchange's own
   10 s, reaps it and stops; no helper process is left.
10. A replaced module, a copy of the token (SoftHSM2 aborts: its slot IDs
    come from the serial, so the helper dies), a duplicate key (a second
    key with the ID), a replaced key (the same ID, new material) and a
    replaced token (the same label, a new serial) each fail the start
    closed, with nothing written.

Every start that must fail is checked for its error code in the daemon's
output, for the key directory unchanged and for no helper left running.
"""
import argparse
import base64
import contextlib
import ctypes
import fcntl
import functools
import hashlib
import hmac
import http.client
import json
import os
from pathlib import Path
import secrets as random
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import uuid

sys.dont_write_bytecode = True  # no __pycache__ in scripts/
from kronikd import artifact, command, stop_process, unix_api, write  # noqa: E402
from kronikd import wait_for as kronik_wait_for  # noqa: E402

# A daemon or API that is not answering yet is a wait, not a failure.
wait_for = functools.partial(kronik_wait_for, retry=(OSError, http.client.HTTPException, ValueError, KeyError))

ROOT = Path(__file__).resolve().parent.parent
GUESTS = ROOT / "tests/guests"
TOKEN_DIR = Path("/var/lib/softhsm/tokens")
MODULE_CANDIDATES = ["/usr/lib/x86_64-linux-gnu/softhsm/libsofthsm2.so", "/usr/lib/softhsm/libsofthsm2.so"]
REASON = "M23 PKCS#11 acceptance"
GATEWAY = 47180


# ------------------------------------------------------------------ PKCS#11

CK_ULONG = ctypes.c_ulong
CKF_RW_SESSION, CKF_SERIAL_SESSION = 0x2, 0x4
CKU_USER = 1
CKM_AES_KEY_GEN, CKM_AES_GCM = 0x1080, 0x1087
CKO_SECRET_KEY, CKK_AES = 4, 0x1F
CKA = {"class": 0x0, "token": 0x1, "private": 0x2, "label": 0x3, "key_type": 0x100, "id": 0x102,
       "sensitive": 0x103, "encrypt": 0x104, "decrypt": 0x105, "wrap": 0x106, "unwrap": 0x107,
       "sign": 0x108, "verify": 0x10A, "value_len": 0x161, "extractable": 0x162, "modifiable": 0x170,
       "allowed_mechanisms": 0x40000600}


class Attribute(ctypes.Structure):
    _fields_ = [("type", CK_ULONG), ("value", ctypes.c_void_p), ("length", CK_ULONG)]


class Mechanism(ctypes.Structure):
    _fields_ = [("mechanism", CK_ULONG), ("parameter", ctypes.c_void_p), ("length", CK_ULONG)]


class Version(ctypes.Structure):
    _fields_ = [("major", ctypes.c_ubyte), ("minor", ctypes.c_ubyte)]


class TokenInfo(ctypes.Structure):
    _fields_ = [("label", ctypes.c_char * 32), ("manufacturer", ctypes.c_char * 32), ("model", ctypes.c_char * 16),
                ("serial", ctypes.c_char * 16), ("flags", CK_ULONG)] + \
               [(name, CK_ULONG) for name in ("max_sessions", "sessions", "max_rw", "rw", "max_pin", "min_pin",
                                              "public_total", "public_free", "private_total", "private_free")] + \
               [("hardware", Version), ("firmware", Version), ("time", ctypes.c_char * 16)]


class Pkcs11:
    """The few PKCS#11 calls the setup needs, straight from the module."""

    def __init__(self, module):
        self.lib = ctypes.CDLL(module)
        self.call("C_Initialize", None)

    def call(self, name, *args):
        rv = getattr(self.lib, name)(*args)
        if rv != 0:
            raise AssertionError(f"{name} returned 0x{rv:x}")

    def token(self, label):
        count = CK_ULONG(0)
        self.call("C_GetSlotList", ctypes.c_ubyte(1), None, ctypes.byref(count))
        slots = (CK_ULONG * count.value)()
        self.call("C_GetSlotList", ctypes.c_ubyte(1), slots, ctypes.byref(count))
        found = []
        for slot in slots[:count.value]:
            info = TokenInfo()
            self.call("C_GetTokenInfo", CK_ULONG(slot), ctypes.byref(info))
            if info.label.decode().rstrip() == label:
                found.append((slot, info.manufacturer.decode().rstrip(), info.model.decode().rstrip(),
                              info.serial.decode().rstrip()))
        assert len(found) == 1, found
        return found[0]

    def login(self, slot, pin):
        session = CK_ULONG()
        self.call("C_OpenSession", CK_ULONG(slot), CK_ULONG(CKF_SERIAL_SESSION | CKF_RW_SESSION), None, None,
                  ctypes.byref(session))
        self.call("C_Login", session, CK_ULONG(CKU_USER), pin, CK_ULONG(len(pin)))
        return session

    def logout(self, session):
        self.call("C_Logout", session)
        self.call("C_CloseSession", session)

    def destroy(self, slot, pin, key_id):
        """Destroys every secret key with the ID; returns how many there were."""
        session = self.login(slot, pin)
        values = [bytes(CK_ULONG(CKO_SECRET_KEY)), key_id]
        buffers = [ctypes.create_string_buffer(v, len(v)) for v in values]
        template = (Attribute * 2)(*[Attribute(CKA[name], ctypes.cast(b, ctypes.c_void_p), len(v))
                                     for name, b, v in zip(("class", "id"), buffers, values)])
        self.call("C_FindObjectsInit", session, template, CK_ULONG(2))
        handles, count = (CK_ULONG * 16)(), CK_ULONG(0)
        self.call("C_FindObjects", session, handles, CK_ULONG(16), ctypes.byref(count))
        self.call("C_FindObjectsFinal", session)
        for handle in handles[:count.value]:
            self.call("C_DestroyObject", session, CK_ULONG(handle))
        self.logout(session)
        return count.value

    def generate(self, slot, pin, key_id, label, extractable):
        session = self.login(slot, pin)
        keep = []

        def value(data):
            buffer = ctypes.create_string_buffer(data, len(data))
            keep.append(buffer)
            return ctypes.cast(buffer, ctypes.c_void_p), len(data)

        def ulong(n):
            return value(bytes(CK_ULONG(n)))

        def flag(b):
            return value(bytes([1 if b else 0]))

        template = [("class", ulong(CKO_SECRET_KEY)), ("key_type", ulong(CKK_AES)), ("value_len", ulong(32)),
                    ("token", flag(True)), ("private", flag(True)), ("sensitive", flag(True)),
                    ("extractable", flag(extractable)), ("modifiable", flag(extractable)),
                    ("encrypt", flag(True)), ("decrypt", flag(True)), ("wrap", flag(False)),
                    ("unwrap", flag(False)), ("sign", flag(False)), ("verify", flag(False)),
                    ("id", value(key_id)), ("label", value(label.encode())),
                    ("allowed_mechanisms", ulong(CKM_AES_GCM))]
        attributes = (Attribute * len(template))(*[Attribute(CKA[name], pointer, length)
                                                   for name, (pointer, length) in template])
        handle = CK_ULONG()
        mechanism = Mechanism(CKM_AES_KEY_GEN, None, 0)
        self.call("C_GenerateKey", session, ctypes.byref(mechanism), attributes, CK_ULONG(len(template)),
                  ctypes.byref(handle))
        self.logout(session)

    def close(self):
        self.call("C_Finalize", None)


# ------------------------------------------------------------------- daemon


class Daemon:
    def __init__(self, binary, config, data, socket_path, log, env):
        self.binary, self.config, self.data, self.socket, self.log = binary, config, data, socket_path, log
        self.env, self.process = env, None

    def launch(self):
        output = self.log.open("ab")
        self.process = subprocess.Popen(
            [str(self.binary), "serve", "--config", str(self.config), "--http-listen", f"127.0.0.1:{GATEWAY}",
             "--api-socket", str(self.socket)], stdin=subprocess.DEVNULL, stdout=output, stderr=output,
            env=self.env)
        output.close()

    def start(self, expect_ok=True, seconds=120):
        self.launch()
        if not expect_ok:
            self.process.wait(timeout=seconds)
            return self.process.returncode

        def healthy():
            if self.process.poll() is not None:
                raise SystemExit("daemon exited: " + self.log.read_text(errors="replace")[-4000:])
            return self.api("GET", "/v1/health", status=None)[0] == 200
        wait_for("healthy", healthy, seconds, 0.2)
        return 0

    def stop(self):
        stop_process(self.process)

    def api(self, method, path, data=None, status=200):
        return unix_api(self.socket, method, path, data, status=status)

    def mutate(self, method, path, data):
        def ok():
            status, value = self.api(method, path, data, status=None)
            if status == 200:
                return [value]
            assert status == 503 and value["error"]["code"] == "SECRET_UNAVAILABLE", (path, status, value)
            return None
        return wait_for(method + " " + path, ok, 120, 0.2)[0]

    def cli(self, *args):
        return command(self.binary, "--socket", self.socket, *args, env=self.env).stdout.decode()


def hmac_hex(key, data):
    return hmac.new(key.encode(), data.encode(), hashlib.sha256).hexdigest()


def forms(raw):
    return [raw, raw.hex().encode(), raw.hex().upper().encode(), base64.b64encode(raw),
            base64.urlsafe_b64encode(raw).rstrip(b"=")]


def run_helper(helper, pin_file, request):
    """One exchange as the daemon makes it: an empty environment, the request on stdin, the PIN on fd 3."""
    fd = os.open(pin_file, os.O_RDONLY)
    try:
        if fd != 3:
            os.dup2(fd, 3)
            os.close(fd)
        answer = subprocess.run([str(helper)], input=json.dumps(request).encode(), capture_output=True,
                                env={}, pass_fds=(3,), timeout=30)
    finally:
        with contextlib.suppress(OSError):
            os.close(3)
    return json.loads(answer.stdout)


def running(program):
    """The PIDs of the processes whose argv[0] is `program`. Not by /proc/PID/exe: the helper makes itself not
    dumpable, and then reading that link needs CAP_SYS_PTRACE, which root in a container lacks."""
    pids = []
    for proc in Path("/proc").iterdir():
        with contextlib.suppress(OSError):
            if proc.name.isdigit() and (proc / "cmdline").read_bytes().split(b"\0")[0] == str(program).encode():
                pids.append(int(proc.name))
    return pids


@contextlib.contextmanager
def locked(token_dir):
    """Write locks on the token's files: SoftHSM's C_Initialize waits for them, so a helper hangs."""
    fds = []
    try:
        for path in sorted(token_dir.iterdir()):
            fds.append(os.open(path, os.O_RDWR))
            fcntl.lockf(fds[-1], fcntl.LOCK_EX)
        yield
    finally:
        for fd in fds:
            os.close(fd)


def payload_of(envelope):
    """The nonce and the ciphertext (with its tag) inside a master.wrapped."""
    return json.loads(base64.b64decode(json.loads(envelope)["ciphertext"]))


def wrong_tag(envelope):
    """The master.wrapped, still well-formed, with the last byte of its GCM tag changed."""
    outer, payload = json.loads(envelope), payload_of(envelope)
    sealed = bytearray.fromhex(payload["ciphertext"])
    sealed[-1] ^= 1
    payload["ciphertext"] = sealed.hex()
    outer["ciphertext"] = base64.b64encode(json.dumps(payload, separators=(",", ":")).encode()).decode()
    return json.dumps(outer).encode()


def files(directory):
    """Everything under `directory`: each file's bytes, None for a directory."""
    return {str(p.relative_to(directory)): p.read_bytes() if p.is_file() else None for p in directory.rglob("*")}


def hits(paths, needles, skip=()):
    found = []
    for root in paths:
        files = [root] if root.is_file() else [p for p in root.rglob("*") if p.is_file() and not p.is_socket()]
        for path in files:
            if path in skip:
                continue
            data = path.read_bytes()
            for name, values in needles.items():
                if any(v in data for v in values):
                    found.append(f"{name} in {path}")
    return found


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--bin", type=Path, default=artifact("KRONIK_BIN", "debug", "kronik"),
                        help="an already-built kronik (default: KRONIK_BIN, else the repository's debug build)")
    parser.add_argument("--helper", type=Path, default=artifact("KRONIK_KEYHELPER", "debug", "kronik-keyhelper"),
                        help="a kronik-keyhelper built with --features pkcs11 (default: KRONIK_KEYHELPER, else "
                             "the repository's debug build)")
    parser.add_argument("--dir", type=Path)
    args = parser.parse_args()
    assert os.geteuid() == 0, "run as root: the token, the helper and the daemon share one user"
    module = next((m for m in MODULE_CANDIDATES if Path(m).is_file()), None)
    assert module, "install softhsm2 (Debian: apt-get install softhsm2 opensc)"
    module = str(Path(module).resolve())
    os.umask(0o077)
    root = args.dir.resolve() if args.dir else Path(tempfile.mkdtemp(prefix="kronik-m23-pkcs11.", dir="/var/tmp"))
    if args.dir:
        root.mkdir(mode=0o700)
    print("Artifacts:", root, flush=True)
    binary, helper_source = args.bin.resolve(), args.helper.resolve()
    # The helper is copied into a root-owned directory of this run.
    tools = root / "bin"
    tools.mkdir(mode=0o755)
    helper = tools / "kronik-keyhelper"
    shutil.copy2(helper_source, helper)
    helper.chmod(0o755)
    results = {"schema": "kronik.m23-pkcs11-acceptance/v1", "directory": str(root),
               "binary": str(binary), "binary_sha256": hashlib.sha256(binary.read_bytes()).hexdigest(),
               "binary_version": command(binary, "--version").stdout.decode().strip(),
               "helper": str(helper_source), "helper_sha256": hashlib.sha256(helper.read_bytes()).hexdigest(),
               "module": module, "module_sha256": hashlib.sha256(Path(module).read_bytes()).hexdigest(),
               "packages": command("dpkg-query", "-W", "softhsm2", "opensc").stdout.decode().split("\n"),
               "checks": []}
    checks = results["checks"]
    label = "kronik-m23-" + random.token_hex(6)
    pin = random.token_hex(12)
    so_pin = random.token_hex(12)
    before = set(TOKEN_DIR.iterdir()) if TOKEN_DIR.exists() else set()
    token_dir = None
    daemon = None
    passed = False
    try:
        command("softhsm2-util", "--init-token", "--free", "--label", label, "--so-pin", so_pin, "--pin", pin)
        created = set(TOKEN_DIR.iterdir()) - before
        assert len(created) == 1, created
        token_dir = created.pop()
        p11 = Pkcs11(module)
        slot, manufacturer, model, serial = p11.token(label)
        key_id, bad_id = random.token_bytes(8), random.token_bytes(8)
        p11.generate(slot, pin.encode(), key_id, "kronik-master", extractable=False)
        p11.generate(slot, pin.encode(), bad_id, "kronik-extractable", extractable=True)
        p11.close()
        results["token"] = {"label": label, "manufacturer": manufacturer, "model": model, "serial": serial,
                            "key_id": key_id.hex()}
        checks.append("token and keys made through PKCS#11: AES-256, sensitive, not extractable, not modifiable, "
                      "AES-GCM only; a second, extractable and modifiable key")

        config_dir = root / "etc"
        config_dir.mkdir(mode=0o700)
        pin_file = config_dir / "pin"
        write(pin_file, pin)
        data = root / "data"
        sock = root / "api.sock"
        config = config_dir / "kronik.toml"

        def write_config(key, probe=None, timeout="15s", path=None, data_dir=None, ship=None, file_mode=False,
                         **fields):
            """A configuration (`config` unless `path`); `fields` change entries of [keys.pkcs11]."""
            path = path or config
            text = (f'[server]\ndata_dir = "{data_dir or data}"\n\n[log]\ndisk_reserve = "0B"\n\n'
                    f'[foreign]\nrun_dir = "{root / "foreign-run"}"\n')
            if not file_mode:
                entries = {"helper_path": str(helper), "module": module, "module_sha256": results["module_sha256"],
                           "pin_file": str(pin_file), "manufacturer": manufacturer, "model": model,
                           "serial": serial, "key_id": key.hex(), "key_version": "1", **fields}
                text += (f'\n[keys]\nsource = "pkcs11"\nstart_timeout = "{timeout}"\n\n[keys.pkcs11]\n' +
                         "".join(f"{name} = {json.dumps(value)}\n" for name, value in entries.items()))
                if probe:
                    text += (f'\n[keys.pkcs11.probe]\nnonce = "{probe["nonce"]}"\n'
                             f'ciphertext = "{probe["ciphertext"]}"\n')
            if ship:
                text += f'\n[ship]\nenabled = true\nurl = "file://{ship}"\n'
            write(path, text)
            return path

        env = {k: v for k, v in os.environ.items() if not k.startswith("KRONIK_")}
        env["KRONIK_LOG"] = "info"
        # The extractable key is refused by the helper.
        write_config(bad_id)
        refused = command(binary, "keys", "enroll", "--config", config, "--json", check=False, env=env)
        assert refused.returncode != 0 and b"nonce" not in refused.stdout, refused
        results["refused_enrollment"] = (refused.stdout + refused.stderr).decode(errors="replace")[-600:]
        checks.append("keys enroll refuses the extractable, modifiable key")
        write_config(key_id)
        enrolled = command(binary, "keys", "enroll", "--config", config, "--json", env=env)
        probe = json.loads(enrolled.stdout)
        assert set(probe) == {"nonce", "ciphertext"}, probe
        write_config(key_id, probe)
        checks.append("keys enroll verifies the key through the helper and prints the probe")

        daemon = Daemon(binary, config, data, sock, root / "serve.log", env)
        daemon.start()
        keys = data / "keys"
        wrapped_path = keys / "master.wrapped"
        wrapped = json.loads(wrapped_path.read_text())
        assert wrapped["source"] == "pkcs11" and wrapped["schema"] == "kronik.wrapped-key/v1", wrapped
        assert not (keys / "master.key").exists(), sorted(p.name for p in keys.iterdir())
        status = daemon.api("GET", "/v1/keys")
        assert status["source"] == "pkcs11" and status["check_ok"] is True, status
        value = "pkcs11-needle-" + random.token_hex(12)
        daemon.mutate("PUT", "/v1/secrets/signing", {"text": value, "reason": REASON})
        wasm = base64.b64encode((GUESTS / "counter.wasm").read_bytes()).decode()
        daemon.mutate("POST", "/v1/deployments", {"wasm_base64": wasm, "reason": REASON})
        daemon.mutate("POST", "/v1/grants", {"kind": "counter", "capability": "secret:signing", "reason": REASON})
        turn = daemon.api("POST", "/v1/actors/counter/h/messages",
                          {"name": "hmac", "text": "signing\npayload", "reason": REASON})
        assert turn["reply"]["text"] == hmac_hex(value, "payload"), turn
        checks.append("a fresh start with [keys] source = \"pkcs11\" writes only master.wrapped (no master.key); "
                      "keys status: pkcs11, check ok; a secret is set and a turn's HMAC uses it")

        daemon.stop()
        daemon.start()
        again = daemon.api("POST", "/v1/actors/counter/h/messages",
                           {"name": "hmac", "text": "signing\npayload", "reason": REASON})
        assert again["reply"]["text"] == turn["reply"]["text"], again
        history = daemon.cli("history", "counter/h")
        assert "secret:signing@v1" in history, history
        checks.append("a restart unwraps the seed through the helper: the secret decrypts and the history reads")

        envelope = wrapped_path.read_bytes()
        daemon.cli("keys", "rewrap", "--reason", REASON)
        rewrapped = wrapped_path.read_bytes()
        assert rewrapped != envelope, "rewrap left the envelope as it was"
        daemon.stop()
        daemon.start()
        third = daemon.api("POST", "/v1/actors/counter/h/messages",
                           {"name": "hmac", "text": "signing\npayload", "reason": REASON})
        assert third["reply"]["text"] == turn["reply"]["text"], third
        daemon.stop()
        checks.append("keys rewrap replaces the envelope (a new nonce); a restart unwraps the new one")

        def unwrap(envelope, **change):
            """The helper's answer to an unwrap of the envelope's payload, with `change` in the request."""
            payload = payload_of(envelope)
            return run_helper(helper, pin_file, {
                "schema": "kronik.pkcs11/v1", "op": "unwrap", "module": module,
                "module_sha256": results["module_sha256"], "manufacturer": manufacturer, "model": model,
                "serial": serial, "key_id": key_id.hex(), "key_version": "1", "purpose": "kronik master v1",
                "nonce": payload["nonce"], "ciphertext": payload["ciphertext"], **change})

        def seed_of(envelope):
            reply = unwrap(envelope)
            assert reply.get("ok") is True and len(reply.get("plaintext", "")) == 64, {
                k: v for k, v in reply.items() if k != "plaintext"}
            return bytes.fromhex(reply["plaintext"])

        # The seed, learned outside the daemon: the helper unwraps the envelope.
        seed = seed_of(rewrapped)
        # Proof that it is the seed: a copy of the data directory opens with it.
        copy = root / "copy"
        shutil.copytree(data, copy / "data", symlinks=True)
        (copy / "data/keys/master.wrapped").unlink()
        write(copy / "kronik.toml", f'[server]\ndata_dir = "{copy / "data"}"\n\n[log]\ndisk_reserve = "0B"\n\n'
                                    f'[foreign]\nrun_dir = "{copy / "foreign-run"}"\n')
        proof = Daemon(binary, copy / "kronik.toml", copy / "data", copy / "api.sock", copy / "serve.log",
                       {**env, "KRONIK_MASTER_KEY": seed.hex()})
        proof.start()
        checked = proof.api("POST", "/v1/actors/counter/h/messages",
                            {"name": "hmac", "text": "signing\npayload", "reason": REASON})
        proof.stop()
        assert checked["reply"]["text"] == turn["reply"]["text"], checked
        shutil.rmtree(copy)
        checks.append("the seed learned by running the helper on the envelope opens a copy of the data directory as "
                      "an env key (the same HMAC)")

        needles = {"the seed": forms(seed), "the PIN": [pin.encode()], "the secret": [value.encode()]}
        found = hits([data, config_dir, token_dir, root / "serve.log"], needles, skip={pin_file})
        assert not found, found
        checks.append("needle: neither the seed (raw, hex, base64), the PIN nor the secret's value is in the data "
                      "directory, the configuration directory (the PIN file excepted), the daemon's output or "
                      "SoftHSM's token directory")

        # A wrong PIN fails the start closed.
        before_files = sorted(p.name for p in keys.iterdir())
        write(pin_file, "0" * len(pin))
        write_config(key_id, probe, timeout="3s")
        code = daemon.start(expect_ok=False, seconds=120)
        assert code != 0, "the daemon started with a wrong PIN"
        assert wrapped_path.read_bytes() == rewrapped and sorted(p.name for p in keys.iterdir()) == before_files
        tail = (root / "serve.log").read_text(errors="replace")[-3000:]
        results["wrong_pin"] = {"exit": code, "codes": sorted({c for c in ("KEY_SOURCE_UNAVAILABLE",
                                                                          "KEY_HELPER_FAILED") if c in tail})}
        assert results["wrong_pin"]["codes"], tail
        write(pin_file, pin)
        daemon.start()
        last = daemon.api("POST", "/v1/actors/counter/h/messages",
                          {"name": "hmac", "text": "signing\npayload", "reason": REASON})
        assert last["reply"]["text"] == turn["reply"]["text"], last
        daemon.stop()
        checks.append("a wrong PIN fails the start closed (" + ", ".join(results["wrong_pin"]["codes"]) +
                      "): no new envelope or key file; the right PIN starts again")

        def hmac_turn(node):
            reply = node.api("POST", "/v1/actors/counter/h/messages",
                             {"name": "hmac", "text": "signing\npayload", "reason": REASON})
            return reply["reply"]["text"]

        # Shipping, and a staged restore of what was shipped.
        bucket = root / "bucket"
        shipped_path = bucket / "wrapped/current.wrapped"
        write_config(key_id, probe, ship=bucket)
        daemon.start()
        snapshot = daemon.mutate("POST", "/v1/snapshots", {"reason": REASON})["snapshot"]["lsn"]
        wait_for("the envelope, the keystore and the snapshot in the bucket",
                 lambda: shipped_path.is_file() and list((bucket / "keystore").glob("*.bin")) and
                 snapshot in json.loads((data / "ship.json").read_text()).get("snapshots", []), 120, 0.5)
        daemon.stop()
        shipped = shipped_path.read_bytes()
        assert json.loads(shipped) == json.loads(wrapped_path.read_bytes()), "the bucket has another envelope"
        checks.append("shipping: the daemon ships master.wrapped with the keystore and a snapshot to a file:// "
                      "bucket")

        victim = root / "victim"
        write(victim / "sentinel", "a refused restore leaves this directory alone\n")
        victim_config = write_config(key_id, probe, path=config_dir / "victim.toml", data_dir=victim)
        before_victim = files(victim)
        shipped_path.write_bytes(wrong_tag(shipped))
        try:
            out = command(binary, "restore", "--from", f"file://{bucket}", "--config", victim_config,
                          "--data-dir", victim, "--force", check=False, env=env)
        finally:
            shipped_path.write_bytes(shipped)
        output = (out.stdout + out.stderr).decode(errors="replace")
        assert out.returncode != 0 and "PKCS11_AUTHENTICATION" in output, output[-3000:]
        assert files(victim) == before_victim, "a refused restore changed its target"
        restored = root / "restored"
        restored_config = write_config(key_id, probe, path=config_dir / "restored.toml", data_dir=restored)
        report = json.loads(command(binary, "--json", "restore", "--from", f"file://{bucket}", "--config",
                                    restored_config, "--data-dir", restored, env=env).stdout)
        assert report["keystore"] == "installed", report
        assert json.loads((restored / "keys/master.wrapped").read_bytes()) == json.loads(shipped)
        assert not (restored / "keys/master.key").exists(), "the restore wrote a key file"
        node = Daemon(binary, restored_config, restored, root / "restored.sock", root / "restored.log", env)
        node.start()
        status = node.api("GET", "/v1/keys")
        assert status["source"] == "pkcs11" and status["check_ok"] is True, status
        assert hmac_turn(node) == turn["reply"]["text"]
        node.stop()
        checks.append("restore: a restore --force of a shipped envelope with a wrong tag fails in the helper "
                      "(PKCS11_AUTHENTICATION) and leaves its target as it was; a staged restore into a new "
                      "directory installs the shipped envelope and no key file, and the restored daemon unwraps "
                      "it through the helper (keys check ok, the same HMAC)")

        # Migration from a file seed: keys wrap, then rewrap.
        legacy = root / "legacy"
        legacy_config = write_config(key_id, path=config_dir / "legacy.toml", data_dir=legacy, file_mode=True)
        node = Daemon(binary, legacy_config, legacy, root / "legacy.sock", root / "legacy.log", env)
        node.start()
        node.mutate("PUT", "/v1/secrets/signing", {"text": value, "reason": REASON})
        node.mutate("POST", "/v1/deployments", {"wasm_base64": wasm, "reason": REASON})
        node.mutate("POST", "/v1/grants", {"kind": "counter", "capability": "secret:signing", "reason": REASON})
        assert node.api("GET", "/v1/keys")["source"] == "file"
        assert hmac_turn(node) == turn["reply"]["text"]
        node.stop()
        key_file = legacy / "keys/master.key"
        old_key = key_file.read_bytes()
        target = write_config(key_id, probe, path=config_dir / "migrated.toml", data_dir=legacy)
        wrap = [binary, "--json", "keys", "wrap", "--source", "pkcs11", "--config", target, "--reason", REASON]
        dry = json.loads(command(*wrap, "--dry-run", env=env).stdout)
        assert dry["dry_run"] is True and not (legacy / "keys/master.wrapped").exists(), dry
        assert key_file.read_bytes() == old_key, "a dry run changed the old key file"
        done = json.loads(command(*wrap, env=env).stdout)
        assert done["dry_run"] is False and done["keys"]["source"] == "pkcs11" and done["keys"]["check_ok"], done
        assert key_file.read_bytes() == old_key, "keys wrap removed or changed the old key file"
        migrated = (legacy / "keys/master.wrapped").read_bytes()
        assert seed_of(migrated) == bytes.fromhex(old_key.decode().strip()), "the envelope holds another seed"
        node = Daemon(binary, target, legacy, root / "legacy.sock", root / "legacy.log", env)
        node.start()
        assert node.api("GET", "/v1/keys")["source"] == "pkcs11"
        assert hmac_turn(node) == turn["reply"]["text"]
        node.cli("keys", "rewrap", "--reason", REASON)
        rewrapped_migrated = (legacy / "keys/master.wrapped").read_bytes()
        assert rewrapped_migrated != migrated and seed_of(rewrapped_migrated) == seed_of(migrated)
        node.stop()
        node.start()
        assert hmac_turn(node) == turn["reply"]["text"]
        node.stop()
        checks.append("migration from a file seed: keys wrap --source pkcs11 --dry-run writes nothing; keys wrap "
                      "writes an envelope that the helper unwraps to the old file's seed and keeps master.key; the "
                      "daemon starts from the envelope (the same HMAC); keys rewrap replaces it with one of the same "
                      "seed, and a restart reads it")

        def refused(*codes, hang=False):
            """A start on the data directory that must stop with `codes` in its output, change nothing in its
            key directory and leave no helper running. With `hang`, the token's files are locked and the helper
            hangs until the daemon kills it. Returns the seconds the start took."""
            log, before = root / "serve.log", files(keys)
            offset = log.stat().st_size
            with locked(token_dir) if hang else contextlib.nullcontext():
                started = time.monotonic()
                daemon.launch()
                hung = wait_for("the helper hangs", lambda: running(helper), 30, 0.02) if hang else []
                code = daemon.process.wait(timeout=120)
                seconds = time.monotonic() - started
                # Still under the locks: a helper the daemon had left would still be waiting.
                left = running(helper) + [pid for pid in hung if Path("/proc", str(pid)).exists()]
            output = log.read_bytes()[offset:].decode(errors="replace")
            assert code != 0 and all(c in output for c in codes), (codes, code, output[-3000:])
            assert not left, f"helper processes left: {left}"
            assert files(keys) == before, "a refused start changed the key directory"
            return round(seconds, 1)

        # A wrong key version, AAD or tag, refused by the helper's AES-GCM.
        current = wrapped_path.read_bytes()
        answers = {"key version": unwrap(current, key_version="2"), "AAD": unwrap(current, **probe),
                   "tag": unwrap(wrong_tag(current))}
        assert all(a == {"schema": "kronik.pkcs11/v1", "ok": False, "code": "authentication"}
                   for a in answers.values()), answers
        write_config(key_id, probe)
        wrapped_path.write_bytes(wrong_tag(current))
        try:
            refused("KEY_HELPER_FAILED", "PKCS11_AUTHENTICATION")
        finally:
            wrapped_path.write_bytes(current)
        checks.append("the helper refuses an unwrap with a wrong key version, a wrong AAD (the probe's ciphertext, "
                      "bound to the enrollment domain) and a wrong tag (authentication); a start with a wrong tag in "
                      "master.wrapped fails closed (KEY_HELPER_FAILED, PKCS11_AUTHENTICATION)")

        # A helper that hangs is killed at the start's deadline, or at the exchange's own 10 s, and reaped.
        write_config(key_id, probe, timeout="3s")
        cancelled = refused("KEY_SOURCE_UNAVAILABLE", hang=True)
        write_config(key_id, probe, timeout="60s")
        timed_out = refused("KEY_HELPER_FAILED", "PKCS11_UNAVAILABLE", hang=True)
        results["hanging_helper_seconds"] = {"start_timeout 3s": cancelled, "start_timeout 60s": timed_out}
        assert cancelled < 9 and 9 < timed_out < 30, results["hanging_helper_seconds"]
        checks.append(f"a hanging helper (the token's files locked): the start's deadline of 3 s cancels the "
                      f"exchange and the daemon stops with KEY_SOURCE_UNAVAILABLE ({cancelled} s); with a deadline "
                      f"of 60 s the exchange's own 10 s stops it with KEY_HELPER_FAILED, PKCS11_UNAVAILABLE "
                      f"({timed_out} s); the helper is killed and reaped before the daemon exits, none is left")

        # A replaced module, token or key, and a duplicate token or key, fail the start closed.
        module_copy = root / "module" / Path(module).name
        module_copy.parent.mkdir(mode=0o755)
        shutil.copy2(module, module_copy)
        write_config(key_id, probe, module=str(module_copy))
        command(binary, "keys", "enroll", "--config", config, "--json", env=env)  # the same bytes: accepted
        with module_copy.open("ab") as appended:
            appended.write(b"\0")
        refused("KEY_HELPER_FAILED", "PKCS11_MODULE")
        write_config(key_id, probe)
        twin = token_dir.parent / str(uuid.uuid4())
        shutil.copytree(token_dir, twin)
        try:
            refused("KEY_HELPER_FAILED", "PKCS11_UNAVAILABLE")
        finally:
            shutil.rmtree(twin)
        p11 = Pkcs11(module)
        p11.generate(slot, pin.encode(), key_id, "kronik-master", extractable=False)
        p11.close()
        refused("KEY_HELPER_FAILED", "PKCS11_KEY")
        p11 = Pkcs11(module)
        assert p11.destroy(slot, pin.encode(), key_id) == 2
        p11.generate(slot, pin.encode(), key_id, "kronik-master", extractable=False)
        p11.close()
        refused("KEY_HELPER_FAILED", "PKCS11_AUTHENTICATION")
        command("softhsm2-util", "--delete-token", "--token", label)
        known = set(TOKEN_DIR.iterdir())
        command("softhsm2-util", "--init-token", "--free", "--label", label, "--so-pin", so_pin, "--pin", pin)
        (token_dir,) = set(TOKEN_DIR.iterdir()) - known
        p11 = Pkcs11(module)
        new_slot, _, _, new_serial = p11.token(label)
        p11.generate(new_slot, pin.encode(), key_id, "kronik-master", extractable=False)
        p11.close()
        assert new_serial != serial, "the new token has the old serial"
        refused("KEY_HELPER_FAILED", "PKCS11_TOKEN")
        checks.append("each fails the start closed, with the key directory unchanged and no helper left: a replaced "
                      "module (a byte appended to a copy that was accepted; PKCS11_MODULE); a copy of the token "
                      "(SoftHSM2 aborts in C_Initialize, its slot IDs come from the serial, so the helper dies; "
                      "PKCS11_UNAVAILABLE); a duplicate key (a second key with the ID; PKCS11_KEY); a replaced key "
                      "(the same ID and label, new material; PKCS11_AUTHENTICATION); a replaced token (the same "
                      "label, a new serial; PKCS11_TOKEN)")
        passed = True
    except BaseException as error:  # noqa: BLE001 - every failure is evidence
        results["error"] = repr(error)[:4000]
        raise
    finally:
        if daemon:
            daemon.stop()
        if token_dir is not None:
            deleted = command("softhsm2-util", "--delete-token", "--token", label, check=False)
            results["token_deleted"] = deleted.returncode == 0 and not token_dir.exists()
        results["passed"] = passed and results.get("token_deleted", False)
        write(root / "results.json", json.dumps(results, indent=2, sort_keys=True) + "\n", 0o644)
        print(f"{len(checks)} checks passed:", *checks, sep="\n- ")
        print("Evidence:", root / "results.json", flush=True)
    return 0 if results["passed"] else 1


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(143))
    sys.exit(main())
