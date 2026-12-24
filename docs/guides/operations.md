# Operating Kronik

This guide is for whoever runs `kronik serve` on a server: a single Linux
host, normally a small VPS. It covers the first start, every setting in
`kronik.toml`, the systemd unit, TLS, `kronik doctor`, metrics and logs, the
master key, foreign actors, and what to do about each error. Installing the
binary is in [Installing Kronik](https://github.com/G-man3207/Kronik/wiki/Installing). The commands are in the
[CLI reference](../reference/cli.md), and the trust boundaries are in the
[security model](security.md).

Kronik is one process. It keeps its state in one data directory
(`/var/lib/kronik` by default), answers clients on a Unix socket, serves
HTTP to the world through the gateway, and serves `/metrics` and `/healthz`
on a local admin port.

## The first start

As root, on a host with systemd:

```sh
kronik serve --init --dry-run                                  # print the plan, change nothing
kronik serve --init --domain api.example.com --acme-email ops@example.com
kronik doctor --rootless
```

`kronik serve --init` installs the [nonroot service](#the-nonroot-service),
the default from 0.7.0: the daemon runs as the `kronik` user. It needs
systemd 255 or newer, cgroup v2 and user namespaces, and on a host without
them it stops and names `--init --root`. `kronik serve --init --root`
installs the root service, the one of v0.1 to v0.4 and the default before
0.7.0, and sets up a host in six steps:

1. It writes `/etc/kronik/kronik.toml` (mode 0644, in `/etc/kronik` mode
   0755, under any umask), or the file `--config` names. With `--domain`
   (which can be repeated) the gateway listens on `0.0.0.0:443` with a
   certificate from Let's Encrypt. Without it, the gateway listens on
   `0.0.0.0:80` without TLS.
2. It creates the data directory `/var/lib/kronik` (mode 0700). It gives an
   existing one to root, and stops while something in it belongs to another
   user: see [who owns the data
   directory](security.md#who-owns-the-data-directory).
3. It creates or loads the master key through `[keys] source`. The default
   is `/etc/kronik/master.key` (mode 0600); a KMS source stores only a
   wrapped key. See [the master key](#the-master-key). The daemon runs as
   root and reads the key file named by `[keys] master_key_file` itself; the
   unit carries no key path or credential. For that reason `--master-key-file`
   is accepted only for the file the configuration already names: another one
   would be created or read by the key step while the daemon used the
   configured file, two different keys, so it is refused with
   `--master-key-file <file> would not reach the root service: its unit starts
   the daemon with the configuration alone, and the configuration names
   <configured file>`. Set `[keys] master_key_file` in `/etc/kronik/kronik.toml`
   and run `--init --root` again, or use `--rootless`, whose unit hands the
   file to the daemon as a credential.
4. It creates the system group `kronik`.
5. It installs `/etc/systemd/system/kronik.service`, whose `ExecStart` and
   `ExecStopPost` point at the binary you ran and the configuration file,
   and which is otherwise the unit of v0.4.1, byte for byte: running
   `--init --root` again on a host that v0.4.1 set up changes nothing
   (v0.4.0's unit differs in one comment line, which it rewrites). With the default
   configuration path, the installed unit is v0.4.1's exactly. The unit's
   sandbox hides `/home`, `/root` and `/run/user` (`ProtectHome=yes`) and
   `/tmp` and `/var/tmp` (`PrivateTmp=yes`), so the service could not start a
   binary there: `--init`, with `--rootless` too, refuses one before any
   step (`--dry-run` still prints the plan). Run it from the installed
   binary, such as the install script's `/usr/local/bin/kronik`. Nor could
   the service read a configuration there, so a `--config` that names one,
   or a link to one, gets a warning on stderr before the first step, with
   `--dry-run` and `--rootless` too. `--init` still writes that file and the
   unit, and then fails, because the service does not start (without a
   drop-in that makes the directory visible): run it again with a path
   outside those directories. `/etc/kronik/kronik.toml` is the
   documented location.
6. It runs `systemctl daemon-reload` and `systemctl enable --now
   kronik.service`, waits for the service to answer, and runs `kronik doctor`
   against it (see [what the install proves](#what-the-install-proves)).

Every step checks before it acts, so running `--init --root` again changes
nothing that is already in place, and it never overwrites an existing config
file or key. Edit the configuration file afterwards and run `systemctl
restart kronik`. Rerun a root installation with `--root`, also one that a
plain `--init` set up before 0.7.0: without the flag, `--init` asks for the
nonroot service and refuses the root installation it finds before it changes
anything ([Moving between the two
installations](#moving-between-the-two-installations)). `--dry-run` shows the
plan, as text or with `--json` (`{dry_run, mode, steps}`), and changes
nothing.

With either service, `--init` resolves a relative `--config` from the directory
where you run the command, even if the file does not exist yet. For example,
from `/opt/site`, `--config ./kronik.toml` puts `/opt/site/kronik.toml` in
both `ExecStart` and `ExecStopPost`. `--dry-run` uses the same path.

The configuration's directory is created with mode 0755 explicitly, whatever
the caller's umask is, and an older one is brought to 0755: the nonroot
service reads the file inside it as `kronik`, so a hardened `umask 077` must
not leave a root-only directory behind.

The configuration flags of `serve` - `--data-dir`, `--api-socket`,
`--http-listen`, `--admin-listen`, `--api-listen`, `--gateway-timeout-ms`,
`--master-key-file`, `--disk-reserve` and `--otel-endpoint` - are written into
a configuration that `--init` generates, so the service starts on what the
command said. Their environment variables are not persisted: the installed
unit does not inherit the installer's environment, so a value that came only
from there would name something the service cannot keep. An existing
configuration is installed as it is and never rewritten: a flag that
contradicts it stops with the file's value rather than being silently lost.

### The nonroot service

`kronik serve --init`, or `--init --rootless`, uses root for the setup and
installs the nonroot service (M21, the default from 0.7.0 and an opt-in
before; see
[ADR 0060](../adr/0060-non-root-daemon-user-namespace.md) and
[ADR 0062](../adr/0062-non-root-systemd-units.md)). It needs systemd 255 or
newer, cgroup v2 and user namespaces. Its installed proofs passed on Ubuntu
24.04 (GitHub-hosted runners, virtual machines on AMD and Intel hosts,
2026-11-14), with AppArmor's restriction on unprivileged user namespaces
active and with it lifted; Kronik does nothing
about that restriction. It has not run on other distributions. Missing prerequisites never select the root service: the command
stops and names `--init --root`. Its steps check before they act, like the
root service's:

1. It writes `/etc/kronik/kronik.toml` (mode 0644, in `/etc/kronik` mode
   0755, under any umask). With `--domain` (which
   can be repeated) the gateway listens on `0.0.0.0:443` with a certificate
   from Let's Encrypt. Without it, the gateway listens on `0.0.0.0:80`
   without TLS.
2. It creates the system group and user `kronik`, and a range of 65,536
   subordinate ids for it in `/etc/subuid` and `/etc/subgid` with the shadow
   tools, which lock those files. The user is never root and never maps
   host root.
3. It creates the data directory `/var/lib/kronik` (mode 0700, owned by
   `kronik`). Root changes the owner of what is in it, so no component of
   its path may be a symbolic link and every directory above it must be owned
   by root and closed to others: use a bind mount, not a link (a
   `/var/lib/kronik -> /data/kronik` layout is refused), or set
   `server.data_dir` to the real path. The directory is root's and private
   while the next step writes into it, and is handed over to `kronik` only
   after that step has succeeded; if the step fails (a KMS that cannot be
   reached, say), the command stops with that error and the directory stays
   root's, so that running the command again continues from there. Once it
   belongs to `kronik`, running the command again reads nothing in it but the
   KMS envelope and changes nothing in it.
4. It creates or loads the master key through `[keys] source`. The default
   is `/etc/kronik/master.key` (mode 0600); a KMS source stores only a
   wrapped key. See [the master key](#the-master-key). A file key stays
   root-only on disk: the unit hands it to the daemon as a systemd
   credential (`LoadCredential=`) and starts the daemon with
   `--master-key-file` pointing at that credential. The file must be outside
   the data directory, which `kronik` owns: the service manager reads it as
   root, and `--init --rootless` refuses a key file under the data directory.
   It refuses one under any other place that others can change as well: every
   directory on the way to the key must belong to root with no write access for
   the group or others, and none may be a symbolic link. A sticky directory such
   as `/tmp` may be on the way, but not the directory that holds the key or in
   which the installer creates the missing ones, so a key under `/tmp`,
   `/var/tmp` or `/dev/shm` is refused. An environment or KMS source gets
   neither.
5. It installs `/etc/systemd/system/kronik.service`, whose `ExecStart`
   points at the binary you ran, and `kronik-userns.service`, a one-shot
   unit that runs `kronik userns pin` before the daemon starts. With
   `[foreign] platform = "kvm"` or an installed microVM tool bundle it also
   writes a drop-in that lets the service open `/dev/kvm` through that
   device's own nonroot group.
6. It runs `systemctl daemon-reload` and `systemctl enable --now
   kronik.service`, then checks the running service: its host uid and gid,
   that it keeps no capability in the host namespace, that it is in the
   owned pinned namespace with the expected maps, and `kronik doctor
   --rootless` (see [what the install proves](#what-the-install-proves)).

The same rules apply: running it again changes nothing that is already in
place, it never overwrites an existing config file or key, and `--dry-run`
shows the plan.

Clients (`kronik deploy`, `kronik actors`, `kronik mcp` and the rest) talk to
the daemon over `/run/kronik/api.sock`. The socket's mode is 0660 for group
`kronik`, so to let a user run them:

```sh
usermod -aG kronik alice        # takes effect at alice's next login
```

### What the install proves

`serve --init` ends by running `kronik doctor` against the running service.
To repeat the checks, run the command under `Next`. It includes `--config`
with the file the installer checked, even at the default path, and `--rootless`
for the nonroot service.

A failed check stops the installation. A warning does not: the service runs
and answers, but a check could not confirm, for example, that a sandbox runs
under the service's identity or that the service has a delegated cgroup.
`serve --init` prints those warnings at the end, with their hints
(`warnings`, a list of `{check, message, hint}`, with `--json`). Nothing in the
install proves that sandboxes work. The first foreign actor you add, in gVisor
or in a microVM, is the real proof: add one that you can afford to remove, and
read `kronik foreign list` and its logs.

### Moving between the two installations

`--init` does not convert an installation in place, and it checks before it
changes anything, in `--dry-run` as well (ADR 0063). A data directory that does
not exist, or that is root's and empty or holds only `keys` (a first run of
`--rootless` that stopped early), is adopted by the nonroot service. One owned
by root is a root installation: `--init --root` reruns it, and a plain
`--init` or `--init --rootless` is refused with `ROOTLESS_UNAVAILABLE`, whose
hint names `--init --root`. One owned by the `kronik` user is a nonroot
installation, even when it is empty, with the same rule the other way round:
a plain `--init` or `--init --rootless` reruns it, and `--init --root` is
refused. Beyond that the root service is rerun as in v0.4.0, so that an
installation can always be repaired: a directory behind a symbolic link (a
mounted volume) is followed, and one that another user owns is given to root,
with a warning that names the owner. That user could have put an `admin` token
of their own in it, so the run stops with `BAD_REQUEST` while anything
directly in it belongs to another user, or others could have written the token
store: see [who owns the data
directory](security.md#who-owns-the-data-directory). The nonroot service
accepts only a directory that root owns (a first run) or the `kronik` user
owns, reached without a symbolic link in its path, because root changes the
owner of what is in it; any other owner is refused.

**`serve --init` starts the new service.** It keeps the configuration, so
the first shipping round could replace the old log in the bucket with an
empty installation's log. Turn shipping off **before** `--init`. Even with
shipping off, that start creates `state.db` and holds the directory lock.
Do not restore over it, even with `--force`.

The following moves a single node in either direction, on the same host
and binary. Run the blocks in order in one root shell, stopping on any
failure. They assume the default paths, ordinary directories (not links or
mount points), `jq` and [shipping](#shipping-to-object-storage) already
working to `file:///var/backups/kronik` or S3. Adapt the paths and the
example actor to your installation. Keep traffic off and let pending work
finish; timers and queued messages can still change state. Back up the
[master key](#the-master-key) separately. Keep `/etc/kronik/master.key`
in place, root-only, outside the data directory. For an environment or KMS
source keep the same configuration, provider keys and credentials available
to the installer, restore and service. Review unit drop-ins for the new user.

**1. Record the recovery point.** A local snapshot alone is not a restore
source. Ship the snapshot, log, code, blobs and keystore. Read the actor
without sending it another turn.

```sh
set -eu
unset KRONIK_URL KRONIK_TOKEN frozen
conf=/etc/kronik/kronik.toml
data=/var/lib/kronik
save=$(mktemp -d /var/lib/kronik-move.XXXXXXXX)
echo "Keep $save for recovery"
actor=counter/alice
local_api() { kronik --socket /run/kronik/api.sock --json "$@"; }
local_api snapshot create --reason "move installation"
local_api actors inspect "$actor" > "$save/actor.json"
local_api integrity > "$save/before.json"
lsn=$(jq -er .applied_lsn "$save/before.json")
local_api snapshot list
```

Wait for the newest snapshot to show `shipped: true` and a successful
shipping round after the last write, including the snapshot's audit event.
Check the journal for shipping errors. If the node is still changing,
repeat the measurements before stopping it.

**2. Stop and preserve the source.** Choose `target=nonroot` to move from
root, or `target=root` to move from nonroot. Keep the old unit, drop-ins,
configuration and entire data directory, not just `state.db`.

```sh
target=nonroot
case "$target" in
    nonroot) owner=kronik; mode=--rootless ;;
    root)    owner=root;   mode=--root ;;
    *) exit 1 ;;
esac
systemctl disable --now kronik.service
cp -a "$conf" /etc/systemd/system/kronik*.service* "$save/"
if [ "$target" = root ]; then
    systemctl stop kronik-userns.service
    kronik userns unpin
fi
mv "$data" "$save/original"
```

**3. Protect the backup before installing.** For a directory target, move
the whole bucket out of the service's writable path. Leave an empty directory
at the old name for the unit's `ReadWritePaths=` and, later, new uploads.

```sh
frozen=$(mktemp -d /var/backups/kronik-source.XXXXXXXX)
mv /var/backups/kronik "$frozen/bucket"
mkdir -m 0700 /var/backups/kronik
backup=file://$frozen/bucket
```

For S3 **instead**, deny writes and deletes to the source prefix, keep
list and read access for restore, and set `backup=s3://my-bucket/kronik/prod`
to that prefix. Supply `--endpoint` on restore for a custom endpoint.

In **both** cases edit `/etc/kronik/kronik.toml` now: set `enabled = false`
under `[ship]`. For S3 also change `url` to a new, empty prefix. Check the
file before continuing. Do not change `[keys]` or the data path.

**4. Install, then stop the new unit.** Disable it again so a reboot cannot
start it during restore. Keep the data created by that first start separate
from both the old data and the restore destination.

```sh
if ! kronik serve --init "$mode" --config "$conf"; then
    systemctl disable --now kronik.service
    exit 1
fi
systemctl disable --now kronik.service
mv "$data" "$save/bootstrap"
install -d -o "$owner" -g kronik -m 0700 "$data"
```

For the directory example, grant the nonroot destination read and search
access to the frozen copy only for the restore (`setfacl` from `acl`).
Do not make the backup public or change ownership of the old data.

```sh
if [ "$target" = nonroot ] && [ -n "${frozen:-}" ]; then
    trap 'setfacl -x u:kronik "$frozen"' EXIT
    setfacl -R -m u:kronik:rX "$frozen"
fi
kronik --json restore --from "$backup" --config "$conf" \
    --data-dir "$data" > "$save/restore.json"
test "$(jq -er .log_last_lsn "$save/restore.json")" = "$lsn"
if [ "$target" = nonroot ] && [ -n "${frozen:-}" ]; then
    setfacl -x u:kronik "$frozen"
    trap - EXIT
fi
systemctl start kronik.service
```

**5. Verify before resuming shipping.** Wait for the socket to answer.
The first start after restore appends a `restore` audit event, so compare
the log through the source's applied LSN and the current state and actor:

```sh
local_api integrity --through "$lsn" > "$save/after.json"
jq -e --slurpfile before "$save/before.json" \
    '.log_hash == $before[0].log_hash and .state_hash == $before[0].state_hash' "$save/after.json"
local_api actors inspect "$actor" > "$save/restored-actor.json"
cmp "$save/actor.json" "$save/restored-actor.json"
```

On any mismatch, stop the new unit, keep shipping off and investigate with
the saved installation and protected backup intact. Only after the checks
pass, give the new service write access to the **empty** target
(`chown "$owner:kronik" /var/backups/kronik` for the directory example),
set `[ship] enabled = true`, run `systemctl restart kronik.service` and
`systemctl enable kronik.service`. Confirm a new snapshot ships to the new
target before reopening traffic. Keep the old backup private and apply
your retention and erasure policy to it.

**How restore runs as root.** Against a nonroot
   data directory it first does what needs root: it reads the master key (a
   root-only file, or a KMS provider's) and the credentials of an `s3://`
   remote, and decrypts the keystore backup. Then it gives up root for good
   and finishes as the directory's owner: the downloads, the checks of the
   directory's own stores and the install. As root it writes nothing, and the
   only things it reads in the directory are the key file and the envelope of
   a KMS source, if they are there, by name through descriptors; nothing in the
   directory ends up owned by root. Two consequences:
   a `file://` target is read by the owner after root has been given up, so
   it must be readable by the `kronik` user (make the directory readable by
   that user, or restore from an `s3://` remote); and the credentials of an
   `s3://` remote are read once, by root and before that (a token file or an
   instance's endpoint can be root-only; the service user does not need to
   read it), and cannot be refreshed, so temporary ones (a web identity, a pod
   or instance role) must last as long as the restore takes. A restore that
   outlives them stops with the provider's answer and a hint, and installs
   nothing. Two more things to know. The directory's own stores are checked
   against the key on copies that the owner makes in `$TMPDIR`, so a `TMPDIR`
   that only root can write fails the restore after the root phase, with
   nothing installed: point it at a directory the `kronik` user can write.
   And `--dry-run` as root asks the remote as root: it opens a `file://`
   target by descriptor, without following a link or creating the
   directory, so it cannot tell whether the owner can read it; the real run
   says so before it writes anything. The work is staged in `<data-dir>/.restore`, which a
   failed restore removes; one that is killed leaves it, nothing reads it,
   and the next restore removes it first.
   Where root reads the key file or the envelope in the data directory, and
   in `keys wrap`, which cannot give up root because it needs the provider's
   credentials to the end, the path to the data directory is opened from `/`
   without following a symbolic link and only through directories that root
   alone can change; any other path is refused, naming the directory (a data
   directory under an operator's home is such a path: run the command as that
   operator, or put the directory under a path that root controls).

What is not shipped is not restored. Foreign actors' declarations are in the
log, so the actors are declared again, but their data directories and
checkpoints are local: copy a data directory over yourself (its numeric owners
differ between the two kinds, and a nonroot installation's foreign files use
the subordinate range) or accept that the actor starts empty. Keep the master
key, or its KMS key, through the move.

### Undoing a nonroot installation on a throwaway machine

There is no uninstall command, and `--init` is not a journal: a run that stops
half way leaves what it made, and the next run continues from there. On a
machine you care about, `kronik serve --init --rootless --dry-run` is the only
safe preview. On a throwaway machine, undo `--init --rootless` by hand, in this
order (it follows what the installer creates; the installed proofs clean up
their own fixture instead, so these steps themselves have not been run):

1. `systemctl disable --now kronik.service kronik-userns.service`
2. `kronik userns unpin`, while the `kronik` user still exists: it removes the
   pinned namespace, and only one that its creation record still describes.
3. Remove the unit files and the drop-in directory the installer wrote:
   `rm -f /etc/systemd/system/kronik.service /etc/systemd/system/kronik-userns.service`
   and `rm -rf /etc/systemd/system/kronik.service.d` (the `/dev/kvm` drop-in is
   in it), then `systemctl daemon-reload`.
4. Remove the user's subordinate ranges before the user: `grep '^kronik:'
   /etc/subuid /etc/subgid` shows them as `kronik:<first>:65536`, and
   `usermod --del-subuids <first>-<last> --del-subgids <first>-<last> kronik`
   removes them (`<last>` is `<first>` plus 65535). Then `userdel kronik`, and
   `groupdel kronik` if the group is still there.
5. Remove `/etc/kronik` (the configuration and the master key: ship the data
   first if you may want it back), the data directory (`/var/lib/kronik` unless
   `server.data_dir` says otherwise) and `/run/kronik`.

### Undoing a root installation on a throwaway machine

The root installation, from `install.sh` and `serve --init --root` (a plain
`serve --init` before 0.7.0), is undone by hand as well; `kronik serve --init
--root --dry-run` shows the paths it used. Undo it in
this order (these steps have been run on a v0.6.0 installation without the key
helper):

1. `systemctl disable --now kronik.service`. It stops the daemon and removes
   the unit's `multi-user.target.wants` link, and systemd removes `/run/kronik`
   with the service.
2. `rm /etc/systemd/system/kronik.service`, then `systemctl daemon-reload`.
3. `groupdel kronik`. The service runs as root in the group `kronik`, and the
   root installation makes no `kronik` user.
4. Remove `/etc/kronik` (the configuration and the master key: ship the data
   first if you may want it back, and remove the file that
   `[keys] master_key_file` names if it is elsewhere), the data directory
   (`/var/lib/kronik` unless `server.data_dir` says otherwise) and
   `/var/log/kronik`.
5. Remove what `install.sh` put in its directory (`/usr/local/bin` as root,
   unless `KRONIK_INSTALL_DIR` named another): `kronik` and the directory
   `kronik-licenses`, and `kronik-keyhelper` and `kronik-keyhelper-licenses`
   if it installed the helper.

## kronik.toml

`kronik serve` reads `/etc/kronik/kronik.toml`, or the file named by
`--config` or `KRONIK_CONFIG`. Without a file it uses the defaults below.
Flags (and their environment variables) override the file, and the file
overrides the defaults. An unknown key or a bad value stops the start with
the file, the line and the reason, for example `kronik.toml:3: unknown field
"http_lisen"`. `kronik doctor` checks the file the same way.

Durations are written like `"30s"`, `"5m"`, `"24h"` or `"7d"` (also `ms`).
Sizes are written like `"512MiB"` or `"1GiB"` (`B`, `KiB`, `MiB`, `GiB`,
`TiB`, or `Ki`, `Mi`, `Gi`, `Ti` as on the command line), and percentages
like `"10%"`.

The file holds only the server's basics. Grants, limits, policy, privacy
mode and foreign actors are part of the recorded history and are set with
the CLI or the API, not here.

Every key in the tables below is applied. A file written for a later
release still parses; unknown keys are errors.

### [server]

| Key | Default | Meaning | Flag |
|---|---|---|---|
| `data_dir` | `"/var/lib/kronik"` | The data directory: the log, the materialized state, actor databases, code, keys and the ACME cache | `--data-dir`, `KRONIK_DATA_DIR` |
| `api_socket` | `"/run/kronik/api.sock"` | The Unix socket of the JSON API, for the CLI and `kronik mcp` | `--api-socket`, `KRONIK_API_SOCKET` |
| `http_listen` | `"0.0.0.0:443"` with TLS, `"127.0.0.1:8080"` without | The gateway's address. Both defaults accept IPv4 only; `"[::]:443"` accepts IPv6 and IPv4 (see [TLS](#tls)) | `--http-listen`, `KRONIK_HTTP_LISTEN` |
| `admin_listen` | `"127.0.0.1:9464"` | With TLS: embedded `/ui/`, same-origin public `/v1`, `/metrics` and `/healthz`, using the gateway certificate. Plain loopback HTTP serves only metrics/health. A bind failure is fatal when OIDC is configured; otherwise the daemon warns and runs without this listener | `--admin-listen`, `KRONIK_ADMIN_LISTEN` |
| `api_listen` | none (off) | The JSON API and MCP over TCP, where every request needs a bearer token (`kronik token`). Without TLS only a loopback address is accepted, so tokens never cross a network in the clear; with TLS the API uses the gateway's certificate. A remote CLI (CI, the [GitHub Action](https://github.com/G-man3207/Kronik/wiki/GitHub-Action)) reaches it with `--url https://<name>:<port>` or `KRONIK_URL`, and `KRONIK_TOKEN` | `--api-listen`, `KRONIK_API_LISTEN` |

Keep each listener's port below the kernel's ephemeral range
(`net.ipv4.ip_local_port_range`, 32768 to 60999 by default), as the
defaults are. A client on the same host that reconnects while the daemon
restarts, such as a reverse proxy, can be handed a port inside the range as
its own source port, and connect to itself. The restarted daemon then fails
with `Address in use` until that connection and its `TIME_WAIT` are gone,
up to a minute later.

### [tls]

| Key | Default | Meaning |
|---|---|---|
| `mode` | `"off"` | `"off"`, `"files"` or `"acme"`; see [TLS](#tls) |
| `domains` | `[]` | The names to get a certificate for (`acme`) |
| `acme_email` | none | The ACME account's contact address (`acme`) |
| `acme_directory` | Let's Encrypt's production directory | The ACME server's directory URL, for example Let's Encrypt's staging directory while testing |
| `acme_ca_file` | none | A PEM CA certificate to trust for the ACME server, besides the system's roots (a private ACME server) |
| `cert_file` | none | The certificate chain, PEM, the server's certificate first (`files`) |
| `key_file` | none | The private key of the first certificate in `cert_file`, PEM (`files`) |
| `dns01_hook` | none | The executable that publishes DNS-01 TXT records for the `*.<preview_domain>` certificate (`acme`); see [Preview forks: a wildcard certificate by DNS-01](#preview-forks-a-wildcard-certificate-by-dns-01) |
| `dns01_propagation` | `"60s"` | How long to wait after the hook publishes a record before the CA checks it |

`acme` needs `domains` and `acme_email`, and `files` needs `cert_file` and
`key_file`. `dns01_hook` needs `acme` and `[gateway] preview_domain`.

### [oidc] and the embedded UI

Open `/ui/` on the TLS `server.admin_listen`, never on the application gateway.
There is no frontend build/install or additional UI service. The embedded app
uses the same published API, scopes, PII projection and policy as CLI and MCP.
It shows actor history, turn details/causal trees, proposal response, frame,
effect and state differences, grounding per target, approvals, dead letters,
deployments and cluster observations. A native node reports `member: false`;
the leader of a cluster (M16 phase A, [A cluster](#a-cluster)) reports its
member's view.

Register an OIDC **public authorization-code + S256 PKCE client**, with one
exact redirect URI. The admin certificate must cover its hostname. Provision
an ordinary scoped token, then map the provider's stable subject, not an email
or display name, to that token name:

```sh
kronik token create --name ui-reviewer --scopes read,approve,promote \
  --reason "Allow the explicitly bound reviewer to inspect and approve changes"
```

The raw token is not put in the browser or OIDC configuration:

```toml
[oidc]
issuer = "https://login.example.com"
client_id = "kronik-ui"
redirect_uri = "https://admin.example.com:9464/v1/auth/callback"
# ca_file = "/etc/kronik/issuer-ca.pem"  # Optional private CA for this provider only.

[[oidc.bindings]]
subject = "the-provider-assigned-stable-subject"
token = "ui-reviewer"
```

No binding, missing token or revoked token means no access. Provider `scope`,
email, groups and roles grant nothing. Sessions use the mapped token's live
scopes; revoking that token revokes its sessions. Add `pii:read` only when
required; neither UI nor OIDC grants it implicitly. Without an installed
active Fleet authority, managed Fleet credentials remain denied.

Issuer authority and bindings require ordinary durable configuration admission.
Typed `AuthConfig` stores protected principal hashes, not raw subjects or
serialized private configuration. Startup reads its durable admission and
never replaces it merely because a file changed. Ordinary admin-scoped
`GET /v1/auth/config` and `PUT /v1/auth/config` inspect/admit it. PUT accepts
`{"config":{...the private OIDC profile...},"reason":"...","dry_run":true}`;
`config: null` disables OIDC. Dry-run does not contact the provider or publish
an epoch change. A real change preflights under the original administrator,
then uses the sole typed publisher and actual committed source. Member
publication requires its real metadata authority and barrier.

An unreachable provider, wrong exclusive CA or valid startup-profile mismatch
leaves OIDC inactive with a sanitized status reason. A browser that opens
login while OIDC is inactive is redirected to `/ui/?sign_in=refused`; the
session endpoint still says why. Ordinary
bearer and verified Unix administration remain available to admit a corrected
profile through the same PUT; an explicit unchanged-profile PUT can reinitialize
a recovered provider. There is no repair endpoint, anonymous fallback or
automatic file-based replacement. Pending callbacks and sessions retain their
original source/epoch and cannot upgrade to a new one. Corrupt durable
authority, missing required master keys and invalid global configuration remain
fatal as appropriate.

Discovery must return the exact configured issuer and HTTPS authorization,
token and JWKS URLs on its authority. Redirects and token-directed key URLs
are not followed. The public-client profile requires RS256, S256 PKCE and nonce.
Another endpoint authority is rejected instead of silently widening trust.

Cookies are host-only, Secure, HttpOnly and SameSite=Lax. Login state is
single-use and browser-bound. A sign-in stays pending until its callback, for
at most five minutes, and at most 256 are pending at once. When all are in
use, a new sign-in replaces the oldest pending one of the client address
(IPv4, or IPv6 /64) that holds the most, so one client cannot keep the others
from signing in ([security model](security.md#api-access)). Users behind one
NAT or proxy share an address. Sessions expire by the verified ID token or one
hour and disappear on restart/logout. Cookie-authenticated writes require
exact Origin and `X-Kronik-CSRF` from `GET /v1/auth/session`; the UI sends both.
A cookie-authenticated `/v1/events/ws` handshake requires the exact Origin too.
Do not copy raw tokens or authorization codes into logs; proxies must not log
the callback query. A refused login or callback redirects the browser to
`/ui/?sign_in=refused`. The page says that sign-in failed and links to sign-in
again. For a turn or dead letter, the link keeps the selected ID if login
could not start or the callback matched the pending login in this browser.
The authorization code and state are not left in the address bar. The
daemon logs the cause class (`no_binding`, `expired_or_reused`,
`provider_error` or `unavailable`) and not the code, state, cookie or subject.
Responses are no-store/no-referrer. Logout clears the UI.

If the admin UI cannot check your session when it opens, choose **Retry
session check** under the view heading. You can change views first without
reloading the page. A successful retry loads the selected view and moves
focus to its heading unless you moved focus elsewhere while waiting.
You can also sign in with OIDC if available or use a bearer token.

Activity does not extend an OIDC session. Five minutes before expiry (or
immediately for a shorter session), the UI announces the deadline. To keep
working without losing a draft:

1. Choose **Extend session (new tab)** before expiry.
2. Sign in with the same account. When Kronik opens, close the new tab.
3. In the original tab choose **Continue here**. The UI checks the session
   and returns focus to the last reason you edited or the view heading.
   Check the new deadline under **Authentication**. Cancelling sign-in does
   not extend it.

The original tab keeps your view, typed reasons and checkboxes in memory.
Nothing is submitted. The displayed diff is still the one you reviewed.
If the session check cannot reach the daemon, choose **Continue here** to
retry. If authentication fails or your account or scopes changed, the UI
clears the old work instead.

**Sign in again** after expiry and **Sign in with OIDC** in the header
reload the selected proposal, turn or dead letter after a successful sign-in.
Only generated fork IDs are preserved, not custom fork names. These links
discard drafts and checkbox settings. Review the freshly loaded data before
acting: it may have changed. The UI never retries a refused action.

Cookies are scoped to a hostname, **not a port**. Use a dedicated trusted admin
hostname; do not share it with untrusted services on another port. Gateway
ingress removes `__Host-kronik-session` and `__Host-kronik-login` before guest
input/WAL, and response delivery filters guest attempts to set these names.
Ordinary application cookies and Authorization remain intact. This does not
isolate unrelated processes sharing the admin hostname.

Ordinary OIDC caller/approval IDs are opaque `oidc:<protected binding HMAC hex>`,
never Base64 issuer/subject. An approval additionally stores the exact original
verified pair in optional `Approval.verified_identity` field 7, authenticated
and encrypted under that principal's existing subject key even with Actor
privacy off. Only `pii:read` reveals the stored historical pair; no-read responses
omit it, erased keys produce `ERASED`, and unknown/unreadable keys fail closed.
A current session is not historical proof. Native approvals keep this field absent.

Bearer tokens keep working. The optional password field holds a bearer only in
memory and sends Authorization without cookies; clearing it does not revoke it.
Paste just the token from `kronik token create`. A trailing newline is fine.
If the field contains a space, a control character or a non-ASCII character,
the UI asks you to copy the token again. It sends no request and leaves your
current session in place.

**Use token** checks the new bearer before switching sessions. If the check
cannot reach the daemon, gets a server error or cannot read the answer, your
current view, session and typed token stay in place. Retry **Use token**
without reloading. Once the check succeeds, the view reloads under the new
bearer's scopes. If that first load fails, **Refresh view** uses the new bearer.
HTTP 401, an unreadable 401 or 403, and `SCOPE_MISSING` clear the session,
the bearer and the displayed data.
`APPROVAL_REQUIRED`, `POLICY_DENIED` and any other non-authentication 403 leave
them in place, show the code, hint and docs line, and move focus to that error.
Such a failure clears only the sign-in its request was sent with: a 401 to a
request started before a new bearer was connected is shown as that request's
failure and leaves the new bearer signed in.
No credential is stored in localStorage, sessionStorage or offline caches.

Enter in **Logout reason** moves focus to **Sign out** without ending the
session or discarding a bearer token. Press Enter or Space on **Sign out**
to submit. **Dry run** starts unchecked for logout; check it to stay signed in.

For approval, promotion, resend and logout, enter a non-blank reason of
at most 4096 UTF-8 bytes. If the reason is invalid, the UI sends no request
and returns focus to that field. The message beside it clears when you
correct the reason.

**Use token** and **Sign out** announce their progress on the status line.
If you submit from the button, focus moves to **Authentication** while you
wait, then to the error on failure or the view heading when a session loads.
After sign-out, focus stays on **Authentication** so you can sign in again.
A logout dry run returns focus to **Sign out**. If you move focus elsewhere
while waiting, the result does not move it back.

Mutations retain reason/dry-run, proposal hashes, catch-up and required approvals.
Approve, promote and resend start as dry runs. Enter in the reason field does not
submit it; it moves focus to the button. Press Enter on the button to
submit. Focus moves to the form heading while you wait, then back to the
button after a dry run or to the result heading after a successful change.
If you move focus elsewhere while waiting, success leaves it there.
After a real change, the button stays disabled so Enter cannot send it
again, and the note under it says what was done. After a refusal, you
can retry if the action is still available.

If a resend ran but its reply could not be returned, the API includes
`Kronik-Turn-Id` on the error response. The UI announces the new turn and
the reply problem, marks the letter resent in the list and removes the
form. Do not resend. Inspect the new turn or check `kronik history` if the
reply is too large to display.

A resend that succeeds also reloads the Dead letters list,
which then shows its new turn. When that reload fails, its error is shown and
takes focus, and the resend stays done: its result, its note and the status
line still say that it completed, and nothing says that it failed or may have
been sent. Refresh during that reload cancels it and shows no error. With
Dry run unchecked, the button's name says what the click commits:
`Promote p-…: production will change`, `Approve p-…: record my approval`
or `Resend <id>: production effects may run`. The form's warning is part
of the button's description.
For `EFFECT_OUTCOME_UNKNOWN`, the warning asks you to check the target
system first. A real resend could repeat a charge or another external
effect. Resend only if you confirm the effect did not happen.

The UI offers neither Approve nor Promote while replay is running or after
it fails: there is no completed diff. A promoted, stale or rejected proposal
shows its diff and approval history with a notice instead of the two forms.
If a real promotion marks the proposal stale or rejected, the UI reloads it
and removes both forms. A dry-run promote that policy denies still returns
`POLICY_DENIED` and leaves the proposal and its fork as they were.

When someone requests approval, the proposal shows the requester, the
request LSN and the full reason above **Completed approvals**, subject to
the API's redactions. **Pending** means no approval has followed that
request. **Answered** means one has, not necessarily for the current diff.

For an evaluated or approved proposal, the UI offers Promote. It also offers
Approve if the policy requires approval and no recorded approval matches
the current diff hash. An approval of an earlier diff does not hide Approve
after catch-up changes the diff. A rollback via replay needs approval even
when policy says `allow`; in that case, review the diff and use
`kronik approve <proposal> --diff-hash <hash> --reason "..."`.

For a multi-shard proposal, the LSNs in the list and proposal details
refer to shard 0 only. Before approving, read **Replay coverage by shard**
in **Diff summary**. Compare each shard's verified position with its
target, even if shard 0 was idle. Check the notices for a shortened start
or end. **Completed approvals** shows a separate table for each approval
whose replay windows are still available. If they are unavailable, the
current diff cannot tell you what that earlier approval covered.

While an approve, promote or resend is in flight, dry run or real, the
status line says Working… and the form clears its previous result and
marks the result area busy, so assistive technology waits for it.
A dry-run promote replays the proposal
on a copy of its own, so it can take a while. The busy mark ends when the
answer is shown, when the request fails, or when Refresh or a view change
cancels a dry run. A real approve, promote, or resend is not cancelled by
Refresh or a view change. If the form is gone when it settles, the status
line says the action completed, failed, or may have been sent. If the new
view fails to load, the UI shows that error alongside the action's outcome.
A failed load does not mean the action failed. Check the proposal or Dead
letters before repeating an unconfirmed action. A failure moves focus to
the error. For a background approval or promotion, the status line and any
error identify the proposal you submitted, even if another one is open.
A background resend announcement names the original dead letter, even if
you have since selected another one.

The UI checks that each receipt matches the requested dry-run mode.
For a real change, it also checks:

- **Approve:** the proposal ID, diff hash and verified-through LSN match
  the proposal you reviewed, and the approval LSN is positive.
- **Promote:** the deployment epoch and LSN are positive.
- **Resend:** the receipt identifies a new turn and reports its outcome.
  A completed resend does not mean the actor succeeded. Inspect the new
  turn to see what happened.

An empty or mismatched receipt for a real change means the request **may
have been sent**. Refresh the proposal or Dead letters before deciding
whether to try again. A dry-run approval has an approval LSN of zero, a
dry-run promotion can have a deployment LSN of zero, and a dry-run resend
has no new turn or outcome.

A connection that closes before the answer, as when a proxy times out while
a promotion catches up or the daemon restarts, is one whose request may have
reached the server: the browser reports it like a refused connection, and the
UI cannot tell the two apart. A success status (2xx) whose body is not JSON,
such as a proxy's page or a body cut short, is an answer that cannot be read
and says no more. A real mutation with either answer is reported
as one that **may have been sent**, never as not sent and never with "try
again". The status line and the error tell you what to refresh: the original
proposal for an approval or a promotion, or the Dead letters view for a
resend, where a resent letter is marked and shows its new turn.
A dry run changes nothing and keeps its retry.

If another shard's reply to a real resend is lost, the API returns
`NOT_LEADER` with `Kronik-Resend-Outcome: unknown`. The UI warns that
the resend may have been sent and keeps the button disabled. A refusal
before the resend started also returns `NOT_LEADER`, but without that
header, and you can retry once the leader is reachable.

Selecting the same dead letter again does not let you resend it while the
first request is pending or its answer is missing. If the answer was lost,
choose **Refresh view** after the warning appears. A list loaded while you
were waiting cannot confirm the outcome. If the new list shows a turn in
**Resent as**, inspect that turn. Only a fresh read of the letter with no
recorded resend makes the form available again.

If you open another letter, refresh the view or leave Dead letters and
come back, a successful resend still updates the view. The Dead letters list
on screen is reloaded and shows the new turn, and the letter, if it is the
one open, shows that turn instead of Resend; when focus was inside it, focus
moves to its section. A reload that fails then is shown as its own failure,
not as the resend's. Opening a dead letter replaces the previous form.
If its dry run is still pending, the UI clears its Working… message and
ignores the result or error without moving focus from the new selection.

In **History**, enter a kind such as `cart` in **Actor kind or kind/key**
and press Enter to filter the list. Leave the field empty to list all kinds.
If you know the actor, enter `cart/u-4821` and press Enter or choose **Open
history**. This reads its turns directly, without paging through the actors
or changing the list filter. Focus moves to the actor's history unless you
move it elsewhere while the turns load. The key stays out of the page URL.
An exact lookup clears the previous selection even if the actor is not found.

Paging the actor list or the dead-letter list replaces that section. Only
the latest filter, page or reload fills it: an answer to an earlier one that
arrives later is ignored, so the list matches the last filter, and a page
requested before a resend does not undo the reload that shows it. The
section is marked busy until that latest load ends, so assistive technology
waits for its content to settle. A filter, Next or First then says in the
status line how many entries it loaded, such as "Loaded 50 actors." or
"Loaded 1 dead letters.". The first load of a view says that the view loaded
instead, and the reload after a resend leaves the status line saying that
the resend completed. When keyboard focus was inside the section, focus
moves to the section. Choosing a row moves focus to its detail unless you
move to another control while the actor's turns load. Opening a view moves
focus to the view heading. The page title names the view and, when it shows one
proposal, turn or dead letter, its id, such as "Kronik · Proposals ·
p-0123456789ab" or "Kronik · Turn & causal tree · main:12", so browser tabs,
history entries and screen-reader window announcements tell them apart. Each
section of a view, apart from the state changes of a proposal's diff, is a
region named by its heading, such as "Actors" or "Dead letter" and the
letter's id, so assistive technology says where focus went,
not only the text it holds, and lists the section among the page's
landmarks. An earlier filter, page or reload that fails is ignored too: its
error is not shown and the status line does not change. So is a failed load
of an actor's turns once a filter, another actor or another page of turns
has replaced it. A failure of the latest load is still shown, and focus
moves to it.

In **Turn & causal tree**, the selected turn is level 1. Each child is one
level deeper than its parent. The level numbers continue where indentation
stops, so you can follow a long chain on a narrow screen. Press Tab to
move between turn links.

Choosing a dead letter puts its id in the address, for example
`#deadletters/main%3A52` for `main:52`. You can bookmark the address or
use Back and Forward to revisit a selection. Opening the link or refreshing
the view loads a page of up to 50 starting at that letter and shows its
details. **Next dead letters** continues from there. **First dead letters**
returns to the start of the list. If the letter is missing, the UI names
it and shows the first page so you can choose another. Focus moves to the
missing letter's notice unless you moved to a control while the link was
loading. In that case the status line announces the missing letter instead.

While an actor's turns load, the status line says "Loading turns…" and the
history section is marked busy, so assistive technology waits for its
content to settle. A load that fails puts back what the section showed
before, the turns that were read or the prompt to select an actor, with a
note that names the actor and a **Retry loading turns** button for the page
that failed; it never keeps saying that the turns are loading. A load that
succeeds afterwards hides that error, and the status line says how many
turns were loaded. Only the failure of a history load is hidden: an error
of something else stays on screen, for example one that says a real
mutation may have been sent. A filter submitted while the turns load ends
that load: the section shows the prompt again, is no longer busy, and the
status line says what it said before the load until the filtered list has
loaded and says how many actors it holds. A Next or First on the actor list
that loads while the turns load replaces "Loading turns…" with what it
loaded.

The actor list's Next and First keep the kind of the last filter: an edit of
the kind field applies only when the filter is submitted.

The actor list, an actor's turns and the dead-letter list offer a next or
older page only when another entry follows the one on screen: the API's
`next` is null on the last page, also when the list's length is a multiple
of the page. If the list changes between requests and the next page is
empty, the entries stay on screen with a note that no further entries
follow. In actor history, paging or retrying a load returns focus to the
history section unless you moved it elsewhere while waiting. For example,
you can keep typing in **Actor kind or kind/key** when the turns appear.
The status line announces how many turns were loaded
or, if the older page was empty, "No further turns." Next on the actor
list or the dead-letter list says "No further actors." or "No further dead
letters." in that case.

Check **replay mode** in a proposal's **Diff summary**. Isolated replay
compares state changes for each root input. Continuous replay compares
each actor's final state and measures **Cumulative drift**. The mode `both`
runs both comparisons. **Not run** means the proposal skipped that pass,
not that the states matched. In `isolated` mode, drift is unmeasured,
not zero.

A proposal's diff groups its responses, effects and state changes by what
changed, not by the values. A response's change is its route, its status,
the headers that were added, removed or changed and the body operations
with their paths, with a path segment that is a number, such as a list
index, as `*` (`/items/*/price`). An effect's change is whether it was
added, removed or changed, its target, its grounding and simulator, and for
a changed effect the fields that changed. A state change is the actor kind
and the keys and tables that changed: in the isolated replay, one for each
actor a root input changed, and in the continuous replay, one for each
actor. Each group shows its count, its change and its first turns or
actors, and every item's full card is behind a disclosure under it. The
heading names the first six parts of a change and how many more there are,
and when there are more, the disclosure names them all. When a list holds
fewer items than the counts above it cover, the section says so, and the
groups count only the listed items. The isolated replay's state changes
have no count, and their section says so when they reach the 200 a diff
lists at most.

Open a group's card to compare **Production** and **Fork** as JSON. Strings
keep their quotes and spaces, so `false` differs from `"false"` and `null`
from `""` or `"  "`. In a body operation, a dash (`—`) marks the missing
side of an addition or removal. Without `pii:read`, the server redacts
body paths and values before the UI displays them.

In **SQL row changes** and **Full diff JSON**, the UI shows all digits of
64-bit integers, including primary keys. For example, `9007199254740993`
is a number and `"9007199254740993"` is text. If your browser cannot
display a large integer exactly, the UI asks you to update it before you
can review, approve or promote that proposal.

A diff whose window has connection inputs or sent frames (M24) has a Frames
section after the responses, as the Markdown diff has: the counts, then the
changed root inputs, grouped the same way. An input's change is its label,
the open's answer when that changed, and each changed operation's change
and kind, with `send-now` when it went out that way. For a changed
operation it adds what in it changed: the SSE `event:` and `id:` fields,
the close code and the data operations, with their paths as a response
body's. Each input's card lists its changed operations with the
connections they name, and their changed contents with the values.

The sample turns, up to 20 for each of the diff's categories, take one row
per category, with the turn ids on wrapping lines. A preview request's turn
keeps a line of its own, with its route, status and outcome.

A turn of a fork built with personal data opens only with `pii:read`, and
the refusal, `SCOPE_MISSING`, would clear the session. Without that scope,
the diff shows the fork's turn ids as text and links its production turns
only; a `--no-pii` fork's turns stay links.

The proposals list shows a policy evaluation as its outcome and the rules
that fired. The proposal also shows each rule's action, the reason of the
`pii-masked-needs-approval` floor and the rules that could not be evaluated.

`scripts/e2e-ui-oidc.py` runs the finite owned TLS/code/JWT fixture. Its browser
observes actual network operations against generated OpenAPI, axe-core WCAG 2.2 AA
and keyboard/focus semantics. Run it only in its documented OS-enforced sandbox.
`scripts/e2e-ui-oidc-sandbox.sh` runs it in one, a transient systemd service,
as the `nightly` workflow does; on a single node it stops at the cluster gate,
which needs M16.
Dummy subjects and automated clicks are not real-human review, public M10 flow
or healthy-cluster acceptance. See ADRs [0103](../adr/0103-oidc-principals-and-browser-sessions.md)
and [0104](../adr/0104-admin-ui-as-a-public-api-client.md).

### [gateway]

| Key | Default | Meaning | Flag |
|---|---|---|---|
| `timeout` | `"30s"` | After this, the client gets `504 GATEWAY_TIMEOUT` while the turn still completes | `--gateway-timeout-ms` |
| `idempotency_header` | `"Idempotency-Key"` | The HTTP header the gateway reads for the key, ignoring case. Use just the name, such as `"X-Idem"`. An invalid name (empty, or containing spaces, a colon or non-ASCII characters) stops startup with `BAD_REQUEST` | |
| `idempotency_ttl` | `"24h"` | How long the gateway keeps a response for retries with the same key in the configured header | |
| `trusted_proxies` | `[]` | Reverse proxies, as addresses or CIDR blocks (`["127.0.0.1", "10.0.0.0/8"]`). One client address may hold a quarter of the gateway's connections; a trusted proxy, which carries many users' traffic, may hold all of them. A connection over its client's share gets `503 UNAVAILABLE` with `connection: close`. Only these peers may set the request's subject (`privacy.subject_from`). An empty list trusts nobody, and `kronik serve` refuses to start when `subject_from` is set and the list is empty: otherwise any client could choose the subject and replay that subject's saved response. A subject header or `jwt:` claim from a peer that is not listed gets `400 BAD_REQUEST`. IPv4-mapped entries (`::ffff:10.0.0.0/104`) mean their IPv4 block. Cluster members are not listed here: a follower's forward is a hop of its own (see [A cluster](#a-cluster)) | |
| `websocket_origins` | `[]` | Additional page origins allowed to open WebSockets on all routes, e.g. `["https://app.example", "http://localhost:8080"]`. Use the exact HTTP or HTTPS origin, without a path or trailing slash. `["*"]` accepts any origin and is unsafe with cookies. By default the host and port must match `Host`; a missing `Origin` is allowed. See [WebSocket security](security.md#websocket-and-sse-connections) | |
| `preview_domain` | none | The domain whose subdomains serve preview forks (`<id>.<domain>`), best a separate registrable domain; see [previews](#previews). With it, previews answer only there, not under `/__preview/`. With `[tls] mode = "acme"` it needs `dns01_hook` (the `*.<domain>` certificate); with `mode = "files"` the certificate must cover `*.<domain>`. It must not be, or be a parent of, a `[tls] domains` name. Lowercase, without scheme or port | |
| `upload_min_rate` | `"8KiB"` | Bytes per second a request body read as it arrives (one a kind whose code reads blobs may turn into a blob) must average over the last `upload_rate_window`, once `upload_rate_grace` has passed; slower is `408 UPLOAD_TOO_SLOW`. Such a body has no whole-body timeout, only the idle timeout between chunks, so without this a client sending a byte now and then holds its connection and its upload indefinitely. `"0B"` turns the check off | |
| `upload_rate_window` | `"30s"` | The window `upload_min_rate` averages over | |
| `upload_rate_grace` | `"30s"` | How long a body is read before `upload_min_rate` applies | |

For HTTP requests to main, a node admits up to 4,096 unfinished turns
and 256 MiB of inputs at once, with at most 256 turns and 128 MiB for
one actor. A cluster member shares the limits across the shards it leads.
The input includes the headers and inline body; for a spooled upload only
the blob reference counts toward the body size. A `504` ends the client
wait, not the turn or its share of these limits.

After `GATEWAY_TIMEOUT`, repeat an ordinary HTTP request to main only if
the original carried a nonempty key in `idempotency_header` and the key
is still valid. Keep the input and key identical. The hint names the
header, for example `X-Idem`. A repeat waits for the running turn or gets
its saved response. Without that protection, check `kronik history <actor>`
first: even adding a key now can run the operation twice. WebSocket and
SSE opens and preview requests are never deduplicated. For a preview,
check its request count and samples with `kronik diff show <preview> --json`.

A new request over either limit, or for an actor parked until restart,
gets `503 UNAVAILABLE` with `Retry-After: 1`. No turn was queued. Retry
after the indicated delay, keeping the input and any key in the configured header.
A retry that joins a pending turn or reads a saved response needs no free slot.

### [connections]

WebSocket and SSE connections (M24). The gateway holds them, and the actor
that accepted one sends on it; see
[the design](../design/m24-connections.md). These are admission and
transport settings: replay never reads them.

| Key | Default | Meaning |
|---|---|---|
| `max_open` | `4096` | Live connections in total, besides the gateway's HTTP connections. The open-file limit lowers it: `kronik serve` keeps descriptors for the node and its [listeners](security.md#cluster-members) first (with the shipped unit's `LimitNOFILE=65536`, about 63,000 remain), and `kronik doctor` warns when the limit leaves fewer than `max_open` |
| `max_per_actor` | `2048` | Live connections per owner |
| `max_per_client` | `256` | Live connections per client address: the peer's, or behind a `[gateway] trusted_proxies` peer the rightmost `X-Forwarded-For` address that is no trusted proxy (a proxy that forwards none is exempt); IPv6 addresses count per /64. Over any of the three caps an open gets `503 CONNECTION_LIMIT` with `retry-after: 5`, before any turn |
| `max_frame_bytes` | `65536` | The largest incoming message, never above the owner kind's message limit. A larger one closes the connection with `too-large` (1009) |
| `inflight_frames` | `16` | Incoming frames per connection admitted and not finished. While they are in flight the gateway stops reading the socket, so a fast client cannot outrun its actor |
| `inbound_rate` | `"50/s"` | Reads per connection are paced to this |
| `outbound_queue_bytes` | `1048576` | Outgoing bytes a connection may queue. A client that does not read is closed as a slow consumer (1008) instead of holding memory |
| `total_queue_bytes` | `268435456` | Outgoing bytes all connections may queue together (256 MiB); a frame that would pass it closes its connection as a slow consumer |
| `total_inflight_bytes` | `67108864` | Incoming frame bytes in flight on all connections together (64 MiB); past it, the gateway stops reading until frames finish |
| `ping_interval` | `"30s"` | An idle WebSocket gets a ping this often |
| `ping_timeout` | `"30s"` | A WebSocket that answers nothing within this after a ping is closed with `ping-timeout` (1001). A WebSocket or SSE client that takes no frame for this long is closed as a slow consumer (1008), and any gateway connection whose client takes no bytes for this long is dropped |
| `sse_heartbeat` | `"15s"` | An SSE stream gets a `: keep-alive` comment this often |
| `close_timeout` | `"5s"` | How long a close waits for the client's close frame |
| `shutdown_grace` | `"2s"` | On SIGTERM every WebSocket gets the close code 1012 `kronik: restart`; the daemon waits this long for the writers. A cluster member following shard 0 gives forwarded gateway requests this long to finish |

An SSE stream does not hold one of `[gateway]`'s HTTP connections: it
counts against these caps, and its TCP connection ends with it. A failed
frame or close turn is a dead letter, like a failed message; state.db
keeps the newest 10,000 of them, node-wide, since any client can make its
actor fail (the turns stay in history).

After any restart, graceful or not, every connection the last process held
gets a close input with the reason `restart` (1012) before the gateway takes
new traffic, and clients reconnect: reconnect with jittered backoff.

### [log]

| Key | Default | Meaning |
|---|---|---|
| `group_commit_ms` | `2` | How long the log writer gathers records into one fsync |
| `segment_max_mb` | `64` | The size at which a log segment is closed: at least `1`, and at most `17592186044415`, whose bytes still fit in 64 bits. `0` cannot turn it off and does not start. A segment closes once it holds this and the batch that crossed it, and restore refuses a segment that decodes to more than 4 GiB as damaged, as `kronik audit verify` reads none larger: keep it well below `4096` |
| `segment_max_age_s` | `60` | The age at which a log segment is closed: at least `1`. `0` cannot turn it off and does not start |
| `disk_reserve` | `"512MiB"` | Below this much free space on the data directory's file system, new inputs, deployments, grants, `foreign add`, forks, proposals, approval requests and replays are refused with `UNAVAILABLE`, so new work does not drive the disk full. With a nonzero reserve, `foreign add` and actor starts take turns writing images. Before fetching layers, each checks the free space left on the image store's file system and refuses layers that would not fit above the reserve. A start also stops and removes the partial bundle if the unpacked image would not fit. Turns already running finish, and timers, queued messages, foreign actors and the catch-up of a promote keep writing, so on a shared file system a log write can still fail: give `<data_dir>/foreign` its own file system. Idempotent retries still get their saved response; rollback, promote, approvals, `foreign remove`, revoke, `limits set` and erasure still work. No snapshot is taken (`kronik snapshot create` fails with `UNAVAILABLE`), but retention still deletes old segments, the snapshots it no longer needs and partial copies. `/v1/health` and `/healthz` add `"low_disk": true`, and `kronik_disk_below_reserve` is 1. `"0B"` turns it off; `--disk-reserve` (`KRONIK_DISK_RESERVE`) overrides it |

### [retention]

| Key | Default | Meaning |
|---|---|---|
| `history` | `"7d"` | How far back forks, replays and proposals can go: the log keeps every segment that holds a record inside this window, and a snapshot from which any point in it can start. See [snapshots and retention](#snapshots-and-retention) |
| `snapshot_interval` | `"60m"` | How often the daemon takes a snapshot if anything has changed since the last one. Must be greater than zero; `"0s"` prevents startup rather than disabling snapshots |
| `snapshots_kept` | `48` | How many of the newest snapshots are kept; older ones are thinned to about one per seventh of `history` |

### [sql]

| Key | Default | Meaning |
|---|---|---|
| `max_size_per_actor` | `"1GiB"` | The SQL size limit for a kind that has no `sql_bytes_per_actor` in a `Limits` record. `kronik limits set --sql-size` still wins for that kind |

The daemon keeps one open connection per SQL actor, starting at 256 and
growing with the actors it has opened. Each connection is the database file
and its WAL, and a 512 KiB page cache. Growth stops when two descriptors per
actor would leave fewer than 1024 for the log, `state.db` and the listeners.
Past that cap the daemon closes the least recently used connection that is
neither in use nor waiting for an erasure. That actor's next turn opens it
again before the apply lock. `kronik serve` raises the soft open-file
limit to the hard one first; the shipped unit sets `LimitNOFILE=65536`. A
deployment with more SQL actors than the cap holds needs a higher limit, not
a larger page cache.

On disk, the WAL of an active actor grows to about 4 MiB and keeps that size.
After each `[retention] snapshot_interval` the daemon moves the WAL of every
actor that did not change in that interval into the database file and empties
it, and logs `emptied the WAL of idle actor databases` with their number and
the bytes. This pass skips missing or empty WALs and does not displace
recently used connections. An actor therefore takes the size of its data
one to two intervals after its last change; a deployment whose actors all
stay active needs 4 MiB more per actor.

### [blobs]

The blob store, `<data_dir>/blobs`, is always on; see [blobs](#blobs).

| Key | Default | Meaning |
|---|---|---|
| `disk_reserve` | `"2x"` | Below this much free space on the data directory's file system no new blob is written: uploads that would become blobs get `503 BLOB_STORE_FULL`, and turns that write blobs wait and run again. A multiple of `[log] disk_reserve` (`"2x"`), or a size such as `"4GiB"` |
| `lease_ttl` | `"5m"` | How long a lease (an upload, a streamed answer, a running turn, a replay) keeps its blobs without being renewed. Must be greater than zero |
| `gc_interval` | `"1h"` | How often the blob collector runs, besides after every retention pass; `"0s"` leaves only those and `kronik blobs gc` |

### [ship]

| Key | Default | Meaning |
|---|---|---|
| `enabled` | `false` | Ship the log, snapshots and code to object storage; see [shipping](#shipping-to-object-storage) |
| `url` | none | `"s3://bucket/prefix"`, or `"file:///dir"` for a directory on this machine (a demo, not a backup); `enabled = true` requires it |
| `endpoint` | none | An S3-compatible server instead of AWS, such as `"http://127.0.0.1:9000"` for one on this machine |
| `hold_release` | `"2x"` | Below this much free disk retention deletes segments that the bucket lacks: a multiple of `[log] disk_reserve` (of its default, 512 MiB, when it is `"0B"`), or a size. With `enabled = true` it must be above `disk_reserve`. See [a bucket out of reach](#a-bucket-out-of-reach) |

### [keys]

| Key | Default | Meaning | Flag |
|---|---|---|---|
| `master_key_file` | `<data_dir>/keys/master.key` (`--init` writes `/etc/kronik/master.key`) | The file source's 64 hex characters. Conflicts with `KRONIK_MASTER_KEY` and with KMS sources | `--master-key-file`, `KRONIK_MASTER_KEY_FILE` |
| `source` | `"file"` | `"file"`, `"env"`, `"openbao"`, `"aws"`, `"gcp"`, `"azure"` or `"pkcs11"`; see [the master key](#the-master-key) | |
| `wrapped_file` | `"keys/master.wrapped"` | KMS ciphertext, relative to `data_dir`; absolute paths, `.` and `..` are refused | |
| `start_timeout` | `"60s"` | Total retry/timeout budget for one high-level KMS load, wrap or rewrap, including encrypt and verification decrypt; a positive duration in `ms`, `s` or `m` | |

### [secrets]

| Key | Default | Meaning |
|---|---|---|
| `refresh` | `"5m"` | How long an inventory of the secret values that the views remove from what they show stays valid after its rebuild began. The node reads every secret's current version from its source and rebuilds the inventory 70% to 90% of `refresh` after the last rebuild began, a random share so that nodes do not refresh together; a value read from a backend is also used for up to `refresh` without another request. The inventory in use serves while a rebuild builds the next one, which replaces it when the rebuild ends; a rebuild that fails, as one does while a backend is down, leaves the one in use to expire. In v0.6.0 and earlier a rebuild retired the inventory when it began, and the reads that remove secret values answered 503 `SECRET_UNAVAILABLE` for the `elapsed_ms` of its `secret inventory certified` log line, also on a node without secrets ([#990](https://github.com/G-man3207/Kronik/issues/990)). A change to a secret retires the inventory at once, and those reads answer 503 `SECRET_UNAVAILABLE` until the rebuild it starts ends, usually milliseconds: retry such a read; a mutation waits for the rebuild instead. A configuration change, such as a grant or an erasure, retires it too, until the node certifies it again from the catalogue its last rebuild read, also usually milliseconds. That inventory expires when the one built from that catalogue would have, so a rebuild that was running when the change came, and whose inventory the change refused, is followed by another at once (the log says `the configuration epoch changed during a secret rebuild`); in v0.6.5 and earlier the node logged `secret rebuild failed` and waited twice `fetch_timeout` first, which could leave the inventory expired for that long ([#2126](https://github.com/G-man3207/Kronik/issues/2126)). **Keep `refresh` well above the `elapsed_ms` of the `secret inventory certified` log line:** a rebuild that takes longer than `refresh` never installs its certificate, and once the inventory in use expires, the reads that remove secret values answer 503 `SECRET_UNAVAILABLE` for as long as that holds. The daemon logs a warning, `the catalogue the secret inventory was built from is older than [secrets] refresh`, when that is the cause |
| `max_stale` | `"24h"` | How long a value that was authorized stays in use while its backend is unavailable (a timeout or a 5xx answer). A definitive refusal, a missing version or a binding that no longer matches ends its use at once |
| `fetch_timeout` | `"2s"` | The longest a request to a backend, or a secret change waiting for the inventory to be published again, takes; at most `"60s"`. When the wait for the inventory runs out, `kronik secret set`, `delete`, `link`, `unlink` and `refresh` answer 503 `SECRET_UNAVAILABLE` saying that the change is already committed: it is made, so do not repeat it. A mutation that begins while the inventory is retired and a rebuild is restoring it, as right after a change to a secret, waits for that rebuild for this long plus 5 s before its reason is recorded |

External backends are defined in `[secrets.backends.<id>]` tables; see the
[M23 design](../design/m23-secret-backends.md). Each
`[secrets.backends.<id>]` table needs a non-empty `allowed_refs` prefix
list. The field defaults to an empty list, and an empty list denies every
link (`SECRET_REF_NOT_ALLOWED`). A prefix covers a ref that equals it or
continues it with `/` or `#`, and everything after a prefix that ends in
`/` or `#`: `secret/payments` admits `secret/payments#stripe` and
`secret/payments/child#field`, not `secret/payments-evil#field`. GCP and
Azure secret names and environment variable names cannot contain `/`, so
list each name; a GCP or Azure prefix that ends in `/secrets/` admits every
secret in that project or vault. An `env` backend never captures
`KRONIK_MASTER_KEY` or `KRONIK_TOKEN`. Effects, foreign actors'
starts and `foreign add --secret` all read a linked name through the same
in-memory cache, and a fork uses only a value the cache already holds for
the fork point's link. `kronik secret backends` shows each backend's last
answer and last error and the linked names that have no cached value; the
doctor check `secrets` warns about the same, and the metrics
`kronik_secret_fetch_total`, `kronik_secret_fetch_seconds`,
`kronik_secret_stale` and `kronik_secret_versions_total` count them. The
end-to-end runs against OpenBao, moto, and the GCP and Azure emulators, and
the script for the real clouds, are described in the design's §9.

### [privacy]

| Key | Default | Meaning |
|---|---|---|
| `subject_from` | none | Where HTTP root inputs get their subject: `"header:<name>"` or `"jwt:<claim>"` (normally `"jwt:sub"`). **The JWT's signature is not verified**; the claim is only read. Requires a non-empty `[gateway] trusted_proxies`; an empty list is refused at start. See [Privacy mode](https://github.com/G-man3207/Kronik/wiki/Privacy) |
| `keystore_backup_retention` | `"30d"` | How long shipped keystore backups of an erasure are kept. `kronik serve` applies the file's value |

### [replay]

| Key | Default | Meaning |
|---|---|---|
| `default_mode` | `"both"` | Replay mode when `kronik propose` or `kronik replay` omits `--mode`: `isolated`, `continuous` or `both`. An explicit `--mode` wins |
| `sample` | `"100%"` | Isolated-replay sample when those commands omit `--sample`. An explicit `--sample` wins |

On a single node, Kronik keeps up to **four** completed proposal replays
ready for catch-up, including rollbacks by replay. A rejected proposal
keeps none. Making room discards the oldest cached replay and stops its
foreign actor copies, not the proposal, diff, trace samples or approvals.
The next `kronik promote` for it replays the verified window once before
catch-up, as after a restart. Allow time for that extra replay. The usual
retention, policy and approval checks still apply.

This bounds the number of cached windows, not their size or the number
of running jobs. Plain forks and previews have their own state. Sending
a message into a proposal's fork makes it interactive: its state stays
outside the cache because replaying production would lose the message.

### [fork]

| Key | Default | Meaning |
|---|---|---|
| `live_allowlist` | `[]` | Hosts a guest may call live from a fork. Only an unrecorded `GET` without secret headers qualifies, and the grant's effective delivery class must be `replay-safe`. This list does not control [model simulator calls](#simulatorsmodel). A host is matched as an `http:` grant names it, in any letter case and with or without an IPv6 literal's brackets. A URL beyond loopback with a non-default port is denied `HTTP_PORT_REFUSED`, as in production |
| `preview_ttl` | `"24h"` | How long a preview fork lives unless `kronik preview create --ttl` says otherwise; see [previews](#previews) |
| `preview_blob_bytes` | `"256MiB"` | What a preview's blob space holds, in bytes of blob files on disk (each file's 512-byte header and frame overhead included): its uploads and the blobs its turns write, which no collector sweeps while it lives (the space is deleted with the preview). Past it an upload is `409 PREVIEW_FULL` and a turn's write answers `quota-exceeded`. `"0B"`: no cap |

### [simulators.model]

**To prevent model calls, omit `[simulators.model]` from `kronik.toml`**
and restart the daemon if it was configured. Keep `[fork] live_allowlist`
empty as well to prevent live guest GETs. These are independent settings.

The model simulator (M12, [ADR 0015](../adr/0015-model-simulator.md)) needs
both this table and `model = true` in the target's `kronik stubs set` rules
at the fork point. `kronik simulators list` shows the daemon's model and
main's **current** rules. Changing a rule on main does not revoke an older
fork's permission. A [replay override](../reference/cli.md#kronik-replay)
can disable the model for a target, never enable it without that permission.

On one shard, if an eligible fetch reaches the model and has no cached
answer, Kronik sends a **POST to `endpoint`**, not the guest request to
its original service. The prompt includes the target and route, the
prepared method and URL, text headers other than credential headers, and
the text body. It can include recorded requests to the same target and
their response status, `content-type` and text body. Each body is limited
to 4,096 characters. `max_examples = 0` omits examples, not the request.

Kronik declines requests with secret headers or from turns that have
seen subject data, used a secret or run SQL. It excludes tagged and sealed
values from examples. Untagged text can still contain personal data;
choose a provider you trust with it. The model's answers are synthetic
and cached per proposal (`branches/<id>/simulator-cache.json`). Previews,
multi-shard replay and dry runs do not call the model.

| Key | Default | Meaning |
|---|---|---|
| `endpoint` | required | An OpenAI-compatible chat completions URL, e.g. `"http://127.0.0.1:11434/v1/chat/completions"` |
| `model` | required | The model name sent with each request |
| `api_key_env` | none | The environment variable holding the API key (sent as a bearer token); the key never appears in the file or the log. `kronik serve` refuses to start when the variable is unset |
| `timeout` | `"20s"` | How long one call may take; a timeout is a refusal (the effect fails closed) |
| `max_examples` | `5` | Maximum number of eligible recorded exchanges with the target sent as examples |
| `examples_under_privacy` | `false` | Send recorded examples even while privacy mode is or was on in the replayed window. Off: no examples then, because a turn's state reads are not recorded and it may have copied personal data into an untagged request |

### [promote]

| Key | Default | Meaning |
|---|---|---|
| `max_gap` | `"2s"` | Promotion first lets the fork's replay catch up with production until it is at most this far behind in logical time on each shard. On a cluster each catch-up round rebuilds the window from the proposal's start, so under steady traffic a round ends about as far behind as it took, a few seconds to tens of seconds: give `max_gap` more than that, or promotion fails with `PROPOSAL_STALE` and the gap as soon as a round gets no closer than the one before |
| `catch_up_timeout` | `"300s"` | If it hasn't caught up by then, promotion fails with `PROPOSAL_STALE` |

### [rebase]

| Key | Default | Meaning |
|---|---|---|
| `max_pause` | `"2s"` | `kronik rollback --by-replay` ([M13](../design/m13-rebase.md)): how long the switch can hold new requests while it drains running turns and replays the last inputs. Long windows may need more. A known failure to catch up returns `PROPOSAL_STALE` without switching. The replay stops before a call whose caller has not finished, so if calls overlap for longer than `[promote] max_gap`, raise that too. |

With several shards, a participant that has voted to switch cannot safely
resume on a timeout. At the deadline it returns `UNAVAILABLE` for requests
it has not started. It keeps turns, timers and deliveries stopped until it
learns the decision. Restore quorum and connectivity; check `kronik
deployments list` and `kronik proposal status <id>` before retrying. An
abort resumes the original state. A committed switch finishes on all
shards, even if a leader changed or the client lost the reply.

### [foreign]

| Key | Default | Meaning |
|---|---|---|
| `runsc_path` | `"/usr/local/bin/runsc"` | gVisor's `runsc` |
| `microvm_dir` | `"/usr/local/lib/kronik/microvm"` | The protected, offline bundle for `isolation = "microvm"`: the pinned Firecracker, guest kernel, guest init and filesystem tools, with a digest manifest (ADR 0095). The daemon never downloads or builds it; `scripts/build-microvm-tools.sh` makes one. The files, the directory and every directory above it must be real directories (no symbolic link) owned by root or by the daemon's user, with no write access for group or others, because the files are checked and then executed; a bundle that someone else could replace is refused. Some distributions make `/usr/local` and `/usr/local/lib` group-writable (`root:staff`, mode 2775), and the default path is then refused with the directory it objects to named: put the bundle where only root writes, such as `/opt/kronik/microvm`, and set `microvm_dir` to it |
| `platform` | `"auto"` | `"auto"`, `"systrap"` or `"kvm"`: gVisor's platform. `auto` is systrap; `kvm` needs a `/dev/kvm` the daemon can open |
| `run_dir` | `"/run/kronik"` | Runtime state of the sandboxes: runsc's root, network namespaces and bridge sockets. Best on a tmpfs; nothing in it survives a reboot. One daemon per directory: a second daemon runs without foreign actors |
| `layout_dirs` | `[]` | Absolute directories whose `oci-layout:` images an `operate` token may add; any other directory needs `admin` |
| `pull_timeout` | `"10m"` | How long an image pull or layout import may take |
| `start_timeout` | `"30s"` | How long a started sandbox or microVM may take to answer on its port before the start counts as failed and is retried with a backoff (1s to 1h). It only lengthens the wait for readiness and changes nothing that is recorded. A database's first start, or a microVM on a host without hardware virtualization of its own (nested), can need more |
| `checkpoints_kept` | `3` | Checkpoints kept per `fork_mode = "sandbox"` actor ([M14](../design/m14-foreign-forks.md)); one is taken with every snapshot, and a fork's copy starts from the newest at or before its fork point |

### [otel]

| Key | Default | Meaning | Flag |
|---|---|---|---|
| `endpoint` | none (off) | An OTLP/HTTP collector, `"http://127.0.0.1:4318"` or `"https://…"`; spans and metrics go to `<endpoint>/v1/traces` and `/v1/metrics`. See [OpenTelemetry](#opentelemetry) | `--otel-endpoint`, `KRONIK_OTEL_ENDPOINT` |
| `traces` | `true` | Export a span per committed turn and its effects | |
| `metrics` | `true` | Push the metrics of `/metrics` | |
| `service_name` | `"kronik"` | The `service.name` backends group by | |
| `actor_keys` | `"hashed"` | How actor keys leave the node: `"hashed"` (`kh:` + 12 hex of a keyed hash), `"plain"` or `"none"` | |
| `interval` | `"5s"` | A batch smaller than `batch_spans` waits this long for more | |
| `metrics_interval` | `"60s"` | How often metrics are pushed | |
| `batch_spans` | `512` | At most this many log records per request (and at most 4 MiB of them; a larger record goes alone) | |
| `headers_env` | none | The environment variable holding extra headers, `key=value,…` (as `OTEL_EXPORTER_OTLP_HEADERS`: each value is percent-decoded, so a comma in a value is `%2C` and a `%` is `%25`); with it, `http://` is refused unless the host is loopback | |

### [audit]

| Key | Default | Meaning | Flag |
|---|---|---|---|
| `sink` | none (off) | Where the audit lines go: `"file:///var/log/kronik/audit/"`, `"https://…"` (a webhook; `http://` only to loopback) or `"s3://bucket/prefix"`. See [the audit log](#the-audit-log) | `KRONIK_AUDIT_SINK` |
| `endpoint` | none | An S3-compatible server, as `[ship] endpoint`; `s3://` only | |
| `batch_records` | `500` | At most this many log records per delivery (and at most 4 MiB of them; a larger record goes alone) | |
| `interval` | `"1s"` | A smaller batch waits this long for more | |
| `file_max_bytes` | `"64MiB"` | A directory sink starts a new file at this size | |
| `headers_env` | none | The environment variable holding a webhook's extra headers, `key=value,…` with percent-decoded values, as `[otel] headers_env` | |
| `from` | `"start"` | Where a first export starts: `"start"` (the first retained record) or `"now"` | |
| `max_hold` | `"0s"` | Retention ignores the audit hold once it is older (`"0s"`: no cap) | |
| `hold_release` | `"2x"` | Retention ignores the hold below this much free disk: a multiple of `[log] disk_reserve`, or a size. With a sink it must be above `disk_reserve` unless `max_hold` is set (so `disk_reserve = "0B"` needs a size here) | |

### [fleet]

Outbound enrollment with a fleet controller (M29, [ADR
0105](../adr/0105-fleet-ordinary-authority.md)); off when the table is absent.
`kronik fleet enroll` uses this section and refuses a `<URL>` argument other
than `url`. The controller cannot replace the CA, identity or scopes in a
reply: they are pinned here and in the durable enrollment plan. While the
table is absent, `kronik --json fleet status` answers `configured: false` and
`kronik fleet enroll` and `kronik fleet revoke` answer `UNAVAILABLE`. M29 is
accepted since v0.7.0.

| Key | Default | Meaning |
|---|---|---|
| `url` | required | The controller's canonical origin, `https://host[:port]`: no path, user info, query, fragment or trailing slash. The `<URL>` of `kronik fleet enroll` must be this exact string, or the command refuses it |
| `ca_file` | required | An absolute path to the PEM CA bundle that verifies the controller's server certificate. It is read as a private file: a singly linked regular file owned by the daemon's effective user with no group or other permissions (for example `0600`), not a symbolic link. Its SHA-256 is part of the enrollment plan |
| `installation` | required | The installation identity in the plan, at most 256 ASCII letters, digits, `-`, `_`, `.` and `:`. On a node without a durable installation identity, the first start records this value; afterwards it must equal the durable one |
| `node` | none | The node identity in the plan, with the same characters and bound as `installation` |
| `cluster` | none | The cluster identity in the plan, with the same characters and bound as `installation` |
| `scopes` | required | The ordinary scopes the enrollment asks for, as a TOML array such as `["read", "fork", "propose"]`: `read`, `fork`, `propose`, `approve`, `promote`, `operate`, `pii:read` and/or `admin`, at least one. The daemon sorts and de-duplicates them. The controller cannot add one, and the enrolled bearer gets no more than these |

`kronik fleet enroll` does not edit this file: edit the section, restart, and
run the command with a one-time credential. The enrollment itself is durable
in the log; changing a pinned value after it is active does not silently
re-enroll the node, so revoke first and then enroll with the new values.
Until the node is enrolled again it admits no fleet request, and it says so:
`kronik --json fleet status` reports `admitting: false` with
`admission_error: "BAD_REQUEST"` and a `recovery_hint`, and the daemon logs
one warning at start that names the parts of the plan that differ
(`controller_url`, `identity`, `scopes` or `ca_sha256`). Restoring the
previous values and restarting admits again.

```toml
[fleet]
url = "https://controller.example.com:7443"
ca_file = "/etc/kronik/fleet-controller-ca.pem"
installation = "acme-prod"
node = "node-1"
cluster = "payments"
scopes = ["read", "fork", "propose"]
```

**If the dry run works but enrollment cannot read or create the local
client key**, check the daemon's paths before contacting the controller.
`fleet enroll --dry-run` reads `ca_file` and checks the plan. It does not
test the client key path, create credentials, consume a one-time token or
contact the controller.

Kronik refuses symbolic links **anywhere** in `ca_file` and in the paths to
`<data_dir>/keys/fleet/client.key` and `bearer`, including in `data_dir`
itself. The same private-file rules as for the CA apply to both local files.
The daemon creates `fleet/` if missing; to write there it must own that
directory and nobody else may have access (`0700`).

With systemd, inspect the paths in the running service's mount namespace.
Substitute the configured paths below. `namei -ln` shows owners and modes
without following links or printing file contents. A missing `fleet/` or
`client.key` is normal before the first enrollment.

```sh
pid=$(systemctl show kronik.service -p MainPID --value)
ps -p "$pid" -o euid=
sudo nsenter --target "$pid" --mount -- namei -ln \
  /etc/kronik/fleet-controller-ca.pem /var/lib/kronik/keys/fleet/client.key
```

For example, with `DynamicUser=yes` and `StateDirectory=kronik`,
`/var/lib/kronik` can be a link. If the service sees the same private state
directory at `/var/lib/private/kronik` without links, set `[server] data_dir`
to that real path and restart. Verify the directory and owner first. Keep
the service isolation and private modes; do not copy the keys. On an initial
local key failure the controller received nothing: retry with the same
one-time token. A controller refusal instead says the controller rejected
the request. Follow the [retry instruction](../reference/cli.md#kronik-fleet-enroll)
in the error.

On a [cluster](#a-cluster) the member that leads shard 0 holds the
enrollment and its outbound connection. Give every member the same `[fleet]`
table, and its own private copy of `ca_file`: a member that starts to lead
shard 0 with an active enrollment and cannot read that file stops at startup.
Set `cluster`, and leave `node` out: a `node` of its own gives each member
another plan, and the next leader then reports `BAD_REQUEST`.

Every member has the enrollment's record and scopes from shard 0's log. The
client key and the bearer stay in `keys/fleet/` under the data directory of
the member that enrolled. Do not copy them to another member. So when another
member takes shard 0:

- The former leader's connection closes when it finds that it no longer
  leads. What it admitted before that may finish. A request that it forwards
  to another shard after that shard's leader knows the new leader of shard 0
  is refused before it is queued.
- The new leader opens no connection and admits no fleet request. `kronik
  --json fleet status` there shows the enrollment as `active` with
  `admitting: false`, `admission_error: "UNAVAILABLE"` and a `recovery_hint`.
  The local API and CLI work as before.

Shard 0 does not go back by itself. If the member that enrolled leads it
again, the same enrollment connects again with its identity and scopes. To
restore fleet control without waiting for that, enroll the new leader, with a
new one-time credential from the controller:

```sh
# On the member that leads shard 0 (metadata.leader_member_id):
kronik cluster status --config /etc/kronik/kronik.toml
kronik fleet status
kronik fleet revoke --reason "shard 0 moved to this member"
kronik fleet enroll https://controller.example.com:7443 \
  --token-file /run/secrets/fleet-enrollment --reason "shard 0 moved to this member"
kronik fleet status   # Local admission: allowed, at the next epoch
```

The revocation ends the former member's bearer on the whole cluster. If that
member leads shard 0 again later, it reports `UNAVAILABLE` in its turn, and
the same steps apply there.

### [events]

Operational event webhooks (M30, [ADR
0106](../adr/0106-operational-events.md)). They deliver the same committed
records as `GET /v1/events` and `kronik events tail`, through the M28
follower and cursor. The feed itself is served without entries: `webhook`
defaults to `[]`, which configures no delivery. M30 is accepted since
v0.7.0.

| Key | Default | Meaning |
|---|---|---|
| `webhook` | `[]` | The webhook targets, at most 64, each an `[[events.webhook]]` table (not `[events.webhook]`) |

Each `[[events.webhook]]` entry has these keys:

| Key | Default | Meaning |
|---|---|---|
| `name` | required | The target's name: a lowercase letter, then up to 62 lowercase letters, digits and dashes, unique in the file. The target has a stream of each source, named `<name>:<source>`: `billing-events:actor-native` for shard 0, the only source on one node, and on a cluster also `billing-events:actor-<s>` for each shard `s` above 0. `kronik events webhooks status` lists those names, and `replay` takes one of them |
| `url` | required | Where each event is POSTed: `https://…`, or `http://…` only on a loopback address. User info (`user@`) and fragments (`#…`) are refused |
| `secret` | required | The M23 secret's name, whose value is the HMAC-SHA256 key; never the value itself. It may live in the built-in store or an external backend |
| `version` | required | The secret's immutable version to pin, a positive integer. `kronik secret list` shows the current version. To rotate the signing key, set the new version here and restart; an event already prepared for a retry keeps the old version until it is acknowledged |

Startup resolves every `secret` and `version` through the M23 registry and
fails if one is missing or no longer served. Each POST carries one
`kronik.event/v1` envelope as `application/json`, the same envelope
`GET /v1/events` returns and `GET /v1/events/schemas` publishes (a copy is
[`events.schema.json`](../reference/events.schema.json)). The signature is
HMAC-SHA256 over

```text
kronik.webhook/v1\n<kronik-timestamp-ms>\n<kronik-event-id>\n<body>
```

where each `\n` is one LF byte and `<body>` is the exact POST body.
`Kronik-Signature-Version: v1`; `Kronik-Signature` is `v1=` followed by
lowercase hex; `Kronik-Timestamp-Ms` and `Kronik-Event-Id` are the values
that were signed; and `Idempotency-Key` equals the event id. Delivery is at
least once: a non-2xx answer or a transport failure keeps the prepared event
and retries it with bounded backoff, and only an acknowledged delivery
advances the durable cursor. A lost acknowledgement can therefore produce a
duplicate with the same `Kronik-Event-Id` and `Idempotency-Key`.

A record's events are prepared at most 1 MiB at a time, the byte limit of
a `GET /v1/events` page. A record with more events than that, such as a
turn with a few thousand `secret.reveal` effects, is delivered in those
pages. When a page is acknowledged, the durable cursor keeps the record's
next event, so a restart resumes at the first page not yet acknowledged,
not at the record's first event. Until the last page is acknowledged, the
stream's cursor stays at the record before it.

On a cluster of more than one shard (M16), each target has a stream of each
source the feed lists, with a cursor of its own: `<name>:actor-native` for
shard 0, and `<name>:actor-<s>` for each shard `s` above 0. A stream that
stalls on one shard holds only that shard's events. The leader of shard 0
reads each shard's records from that shard's leader, and makes and signs
the events with its own keys and secrets, as it makes the pages of
`GET /v1/events` ([ADR 0176](../adr/0176-lists-ask-every-shard.md)).

A new target's stream starts at the oldest record the log keeps. On a
cluster, with any number of shards, it starts at the shard's first record
instead, so records that retention already deleted count as a gap, with an
`audit.gap` line. A crash between that line and the stream's checkpoint can
write the line again.

**When another member takes shard 0 over**, it delivers the webhooks from
then on. The cursors and the prepared event are in each member's own
`<data_dir>/export.json` and do not move with the shard:

- A member that never led shard 0 sends every event that the logs still
  keep, from the oldest one on. That includes the event the old leader had
  not got acknowledged, and repeats those it had. A repeated event has the
  same `Kronik-Event-Id` and body, so a receiver that deduplicates by event
  id handles each event once. Expect a burst of up to `[retention] history`
  of events from every shard.
- A member that led shard 0 before goes on from its own last checkpoint,
  with the event it had prepared, and repeats what other members delivered
  since.
- Events that retention deleted before the new leader could send them are
  not delivered. The stream shows a gap in `kronik events webhooks status`,
  and the `audit.gap` line in `kronik audit show` names the stream and the
  range. The range can include events that another member delivered; compare
  it with what the receiver has. A replay cannot bring deleted events back,
  so keep `[retention] history` longer than the longest outage of the
  receiver you want to survive.

No replay is needed after a transfer. Give every member the same
`[[events.webhook]]` entries: a leader without them delivers nothing.

`kronik events webhooks status` shows each stream's cursor (with its shard),
last error and gaps. A stream of another shard whose next record is too
large to cross the cluster port shows `PAYLOAD_TOO_LARGE` and waits at that
record until a replay or a restart, instead of asking for it again. A
stream whose next record holds one event larger than 1 MiB, which no page
can carry, shows `webhook_limit` and waits at that record the same way.
`kronik export status`, which measures lag against
shard 0's log, lists a target's stream of shard 0 only. `kronik events webhooks replay` rewinds one stream with
a reason and the ordinary audit and authorization; its cursor holds a
position of that stream's own source (`actor-native` or `actor-<s>`).

```toml
[[events.webhook]]
name = "billing-events"
url = "https://hooks.example.com/kronik"
secret = "billing-webhook-signing-key"
version = 1
```

### Other settings of kronik serve

| Flag | Default | Meaning |
|---|---|---|
| `--concurrency` | 8 per CPU, 8 to 64 | Turns that run at the same time; the default follows the CPUs the daemon may use (its CPU affinity and a cgroup's CPU quota count), and `kronik is serving` logs it |
| `--log-format` (`KRONIK_LOG_FORMAT`) | `text` | `text` or `json`; see [logs](#logs) |
| `KRONIK_LOG` | `info` | The log filter: a level, or per target like `info,kronik::guest=debug` |
| `--disk-reserve` (`KRONIK_DISK_RESERVE`) | `[log] disk_reserve` | Overrides `[log] disk_reserve`, e.g. `0B` for a test machine with little free space |

### Memory

One daemon has one Wasm instance pool. A turn holds an instance while it
runs, so the daemon's turns hold at most `--concurrency` of them. Forks,
replays (`kronik replay`, proposals, promote catch-up) and previews run on
the same pool without taking a turn's place, and a replay runs the callee
of a `call` while its caller keeps its instance, so a chain of calls holds
one per link. The pool therefore has room for `--concurrency` instances and
for at least 8 per CPU (at least 16, at most 128): 8 for each of the
replay workers a proposal gets by default, one per CPU. `kronik upgrade
check` is its own process; its pool has room for 8 instances per worker
(`--workers`), at least 16, and at least the default concurrency of the
machine. A replayed turn that still finds the pool full did not run: the
replay, the preview or the check stops with `UNAVAILABLE` (`replay could not
run`) and compares nothing, so the pool's size never shows up as a
difference.

Each instance has room for two linear memories. After an instance ends, its
memory slot keeps up to 2 MiB resident (zeroed), so the next instance does
not fault those pages back in. That bounds what the pool holds on top of
running instances, at the default concurrency:

| CPUs | `--concurrency` | Instances | Memory slots | Kept resident, worst case |
|---|---|---|---|---|
| 1 | 8 | 16 | 32 | 64 MiB |
| 2 | 16 | 16 | 32 | 64 MiB |
| 4 | 32 | 32 | 64 | 128 MiB |
| 8 | 64 | 64 | 128 | 256 MiB |
| 16 or more | 64 | 128 | 256 | 512 MiB |

A higher `--concurrency` raises the pool to it: `--concurrency 128` on 8
CPUs has 128 instances, 256 slots and 512 MiB at worst. A lower one leaves
the pool as large as the table says.

A slot keeps only what its instances used, so a small Rust guest (about
1 MiB of linear memory) holds little; large guests such as TypeScript ones
reach the 2 MiB per slot. Measured on a 2 vCPU, 4 GB VPS after 30 s of 256
clients on 256 actors (`docs/perf.md`): the daemon used 66 MiB with the Rust
counter and 563 MiB with the TypeScript counter, which needs about 330 MiB
for its compiled code alone. The default grows with the CPUs because more
turns at once than the CPUs can run only add warm slots and waiting: on 2
CPUs, 1,000 WebSocket clients ran with about 90 MiB less memory and a p99
latency of 170 ms instead of 250 to 320 ms at a concurrency of 8 than at
64 ([ADR 0140](../adr/0140-default-concurrency-follows-the-cpus.md)).
Raise `--concurrency` only with the worst case above in mind.

### Record size

Everything one turn records goes into one log record of at most 128 MiB:
its input, the request and result of every HTTP request and `call`, its
state writes, messages, timers, SQL changes and output. This limit is fixed;
it is not a setting, and `kronik limits set` does not raise it. A turn that
would need more fails with `TURN_TOO_LARGE` instead (its writes and messages
are discarded, its effects are recorded, a message input becomes a dead
letter, and an HTTP client gets `TURN_FAILED`), and an HTTP response larger
than what is left for the turn is `too-large` for the actor. The per-kind
limits (`effect_response_bytes`, `message_bytes`, `state_value_bytes`,
`sql_bytes_per_actor`) apply within it.

On a cluster, a record of that size replicates. Members send Raft frames
under a body limit of 128 MiB plus 1 MiB of framing, so a follower can
receive one such record, and a member catching up a backlog of several
gigabytes is not refused a frame for its size. A message that alone fills
a frame does not carry other groups' heartbeats. The records of a shard
that another member leads, which shard 0's leader reads for
`GET /v1/events` and the webhooks, have the same limit, so that record
reaches the events and the webhooks too. Other traffic on the cluster port
stays at 64 MiB.

What the host buffers for a turn besides its record is bounded too: its
guest logs and stdout/stderr, state writes, messages and timers share one
per-turn budget, the kind's memory limit (64 MiB by default, at most 1 GiB),
counting 128 bytes of bookkeeping for each buffered entry, plus the subject
copied onto each message, timer, response header and open accept header.
A handle response is also limited to 64 headers of 16 KiB together, the
same bound as an open accept; past that the turn fails with `TURN_FAILED`.
One `state.keys` call returns at most 100,000 keys of 16 MiB together,
whatever the memory limit; a prefix that matches more fails the turn with
`TURN_TOO_LARGE`. A turn that passes that budget fails with
`TURN_TOO_LARGE` and commits none of its writes, messages or timers; the
entries logged up to the budget remain for diagnosis. Raise the kind's
memory limit to raise both budgets, or split the work over several turns
([ADR 0149](../adr/0149-bounded-host-buffers-per-turn.md)).

What a turn's effects record as they happen is bounded per actor type by
`effect_bytes_per_turn`, 32 MiB by default ([ADR
0145](../adr/0145-effect-bytes-per-turn.md)). It counts the requests and
responses the turn's effect results hold inline: HTTP bodies with their
headers, `call` messages and replies, frames sent now. A body stored as a
blob counts only its reference. An effect that would pass it fails with
`EFFECT_BYTES_EXCEEDED`, recorded as its result, and the turn goes on.
A request that does not fit is not sent; a response that does not fit was
sent and is not recorded; the actor gets `too-large` for a fetch and an
error with the code for the other kinds. So one turn writes at most about
that limit plus 128 MiB of log. Raise it for a kind that needs more:

```sh
kronik limits set billing --effect-bytes-per-turn 64Mi --reason "monthly export fetches large pages"
```

Moving large bodies into blobs, or splitting the work over several turns,
is usually better than a larger limit.

Releases up to v0.4.1 had no such check: a turn could commit a record over
128 MiB, which their own `history` then refused (`STORAGE_CORRUPT: entry
length ...`), and after a crash their start cut the record off as if it were
a torn write and then stopped with "state.db has applied lsn N, but the log
ends at M". v0.5 reads such a record again, and a start never cuts off an
applied record. A data directory whose log a release before v0.5 already
cut cannot get the record back from itself: restore it from a shipped copy
(`kronik restore --from ...`) taken before the crash, or keep it as it is
and ask for help.

An open turn that such a release began is closed at the next start under
this release's budget instead of running again for ever. Its closing
`TURN_TOO_LARGE` record keeps the input and leaves out what the earlier
release recorded past the budget, in this order: the requests and responses
of its effects, then the compensations of its calls, then the
effects themselves. The committed changes of the omitted calls stay
uncompensated. When their effects stay in the closing record, they are listed
as orphans with no compensation; when only the input fits, the effects go
too and the orphans list does not name them, although their `EffectResult`
records and the callee's own history still hold them. Only an input that
alone exceeds the log's 128 MiB record limit cannot be written back into a
closing record; that turn stays open, its segment stays pinned from
retention, and every start logs it (a 0.5 release never accepts such an
input).

## systemd

`kronik serve --init` (or `--init --rootless`) installs the nonroot unit
(`deploy/systemd/kronik.service` in the source) as `kronik.service`, with
`kronik-userns.service` before it: the default from 0.7.0. `kronik serve
--init --root` installs `deploy/systemd/kronik-root.service` in the source as
`kronik.service` instead: the unit of v0.1 to v0.4, unchanged, with no
delegated cgroup and no key credential, and `--config` naming the
configuration this installation writes (`/etc/kronik/kronik.toml` by
default, as in v0.4.0). A custom `--config` reaches `ExecStart` and
`ExecStopPost`, so the service reads the file the installer wrote; with the
default path the unit is v0.4.1's byte for byte. A microVM needs a delegated
cgroup, which a drop-in adds (see [MicroVM actors on the root
service](#microvm-actors-on-the-root-service)). The list below describes the
nonroot unit and says where the root unit differs:

- `ExecStart=<binary> serve --rootless --config /etc/kronik/kronik.toml` (and,
  for a file key, `--master-key-file` pointing at the unit's credential; the
  root unit has neither `--rootless` nor a key argument), `Restart=on-failure`
  after 2 s, `LimitNOFILE=65536`, and `LimitCORE=0`:
  no core dumps, since the process holds the master key, secrets and
  unsealed subject data. `kronik serve` also marks itself non-dumpable
  (`PR_SET_DUMPABLE` 0), which keeps it from dumping core and from being
  traced by other users outside systemd too; the same flag makes its
  `/proc/<pid>/exe` and `cmdline` unreadable to processes of its own uid that
  lack `CAP_SYS_PTRACE` (a monitoring tool that wants the command line needs
  the capability, or reads `/proc/<pid>/status` and `comm`, which stay
  world-readable).
- `User=kronik`, `Group=kronik` and `UMask=0007`. The group owns the API
  socket. The daemon holds `CAP_NET_BIND_SERVICE` (ambient, and the whole
  bounding set) only until it has bound its ports and entered its user
  namespace; it then empties all capability sets and sets `no_new_privs`.
  The sandboxes' root is namespace-local: the root-owned one-shot
  `kronik-userns.service` pins a user namespace owned by `kronik`, and the
  daemon enters it (`kronik userns status` shows it). `Delegate=yes` gives it
  a cgroup subtree for the sandboxes, and `ProtectControlGroups=private`
  (systemd 257 or newer) a private view of it. Repair the namespace or the
  delegation rather than adding host capabilities or removing `User=` (ADR
  0060 and 0061). The root installation (`serve --init --root`)
  keeps the unit of v0.1, with no `User=`, for the reason in
  [ADR 0027](../adr/0027-systemd-unit-hardening.md). The nonroot daemon
  refuses to start, with `ROOTLESS_UNAVAILABLE`, where it cannot report its
  API callers' real uids: in a rootless container or a nested user namespace
  (the uid map is not the host's), or when its real, effective and saved user
  ids differ. Those hosts are not supported for the nonroot unit; use
  `--root`. `kronik doctor --rootless` shows the same condition as `uid_view`.
- `RuntimeDirectory=kronik` (`/run/kronik`, mode 0750 with group `kronik`,
  kept across restarts) holds the socket and the sandboxes' runtime state.
  The daemon keeps the runtimes' state directories in it (`runsc/`,
  `runc/`) at mode 0700: their state files hold resolved secret values.
  `ExecStopPost=` runs `kronik foreign cleanup`, so sandboxes and their
  `config.json` (secret values) are removed even when the daemon was
  killed.
  The data directory (`/var/lib/kronik`, or `server.data_dir`, which
  `serve --init --rootless` writes into `ReadWritePaths=`) is created by
  `serve --init --rootless` with mode 0700, owned by `kronik`; the nonroot unit has no
  `StateDirectory=`, because systemd would change the owner of the whole tree
  to `User=` and hand foreign actors' data, owned by the subordinate range,
  to `kronik`. The root unit keeps `StateDirectory=kronik`; [the security
  guide](security.md#who-owns-the-data-directory) says what that means for a
  directory that another user owned.
  `LogsDirectory=kronik` (`/var/log/kronik`, mode 0750) makes the default
  audit sink, `file:///var/log/kronik/audit/`, writable.
- Hardening of the nonroot unit: `ProtectSystem=strict`, `ProtectHome`,
  `PrivateTmp`, `PrivateDevices`, `PrivateIPC`, `RemoveIPC`,
  `ProtectHostname`, `ProtectClock`, `ProtectKernelTunables`,
  `ProtectKernelModules`, `ProtectKernelLogs`, `RestrictRealtime`,
  `LockPersonality`, `NoNewPrivileges`, `SystemCallArchitectures=native`,
  `RestrictAddressFamilies` (Unix, IPv4, IPv6 and netlink) and a
  `SystemCallFilter` that denies the clock, CPU-emulation, module,
  obsolete, raw-I/O, reboot and swap groups.
- Left out on purpose: `MemoryDenyWriteExecute`, because Wasmtime compiles
  code at run time, and `RestrictSUIDSGID`, because it also makes `openat2`
  fail, which `runsc restore` needs for sandbox copies in forks and which the
  daemon needs to connect to a microVM's sockets
  ([ADR 0027](../adr/0027-systemd-unit-hardening.md)); a drop-in that adds it
  makes a microVM refuse to start with a message that names the setting. The root unit,
  which is the unit of v0.4.1 byte for byte, also leaves out `PrivateDevices`,
  `PrivateIPC`, `RemoveIPC`, `ProtectHostname`, `ProtectKernelTunables`,
  `ProtectControlGroups`, `RestrictAddressFamilies`, the `SystemCallFilter`
  and a `CapabilityBoundingSet`. [ADR 0027](../adr/0027-systemd-unit-hardening.md#the-root-unit-next-to-the-nonroot-unit)
  says why for each; `systemd-analyze security` rates the root unit 7.4 and
  the nonroot unit 3.2.

`ProtectSystem=strict` makes the whole file system read-only for the daemon
except its runtime and state directories. `serve --init` writes the
directories that the configuration names elsewhere into the unit
([ADR 0210](../adr/0210-init-makes-configured-directories-writable.md)):
`server.data_dir` with `ReadWritePaths=`, and the directory of
`server.api_socket` and `[foreign] run_dir`, when neither `/run/kronik` nor
the data directory holds them, with `RuntimeDirectory=` below `/run` and
`ReadWritePaths=` elsewhere. systemd creates a runtime directory at every
start and deletes it when the service stops, so `--init` refuses one that
exists and does not belong to the group `kronik`; a directory outside `/run`
must exist, or `--init` refuses it. Run `serve --init` again after changing
one of these settings. Any other directory the daemon writes, a `file://`
ship target say, goes into a drop-in (`systemctl edit kronik`) with
`ReadWritePaths=`.

Day-to-day:

```sh
systemctl status kronik
journalctl -u kronik -f                     # the daemon's log
systemctl restart kronik                    # after editing kronik.toml
systemd-analyze security kronik.service     # what the sandboxing covers
```

## TLS

The gateway serves HTTPS in two ways, or plain HTTP when `mode = "off"`.

**`mode = "files"`** loads `cert_file` and `key_file` at start: a missing or
bad file stops the start, and so does a key that is not the certificate's.
The key must be the one the first certificate in `cert_file` was issued
for, so write the chain with the server's certificate first and replace the
two files together. It reloads them every 12 hours, so a renewal by another
tool (certbot, say) is picked up without a restart; a pair that cannot be
read or does not match leaves the certificate in use in place, and the log
says why. An unreadable or mismatched pair fails `kronik doctor`'s `tls`
check.

The default service reads both files as `kronik`. Give that user search
permission on every parent directory. For example, use the installer's
`/etc/kronik` (`root:root`, mode 0755) rather than opening up certbot's
private directories:

```toml
[tls]
mode = "files"
cert_file = "/etc/kronik/fullchain.pem"
key_file = "/etc/kronik/privkey.pem"
```

Once `serve --init` has created the `kronik` user, run this as root before
enabling `files`, with `RENEWED_LINEAGE` set to the certificate's directory
(for example `/etc/letsencrypt/live/api.example.com`). Use it as that
certificate's certbot deploy hook too: certbot sets `RENEWED_LINEAGE` on
renewal and may replace the key with a new root-only file.

```sh
#!/bin/sh
set -eu
install -o kronik -g kronik -m 0600 \
    "$RENEWED_LINEAGE/fullchain.pem" "$RENEWED_LINEAGE/privkey.pem" /etc/kronik/
```

For the root service (`--init --root`), use `-o root -g root` instead,
still mode 0600. Never give the whole `kronik` group access to the key:
it can include API clients.

**`mode = "acme"`** gets and renews a certificate by itself, with the
TLS-ALPN-01 challenge on the gateway's own port (no port 80 needed; see
[ADR 0009](../adr/0009-acme-instant-acme.md)). A real domain needs:

- a DNS `A` record for every name in `domains`, pointing at this host, and
  an `AAAA` record only if the gateway listens on IPv6 (next item);
- the gateway listening on port 443 and reachable from the internet: open
  the firewall and the provider's security group. The default,
  `http_listen = "0.0.0.0:443"`, which `serve --init --domain` also writes,
  accepts IPv4 only: a connection to the `AAAA` address is refused, and
  clients try that address first. On a host with IPv6, listen on
  `"[::]:443"` (`serve --init --http-listen '[::]:443'` writes it). On Linux
  that one socket accepts IPv6 and IPv4, unless `net.ipv6.bindv6only` is 1;
  IPv4 clients then arrive IPv4-mapped (`::ffff:192.0.2.7`), and
  `trusted_proxies` and `max_per_client` treat them as their IPv4 address;
- `acme_email`, and a correct clock (`kronik doctor` checks NTP).

Try it first against Let's Encrypt's staging directory, whose rate limits
are generous. Its certificates are not trusted by browsers:

```toml
[tls]
mode = "acme"
domains = ["api.example.com"]
acme_email = "ops@example.com"
acme_directory = "https://acme-staging-v02.api.letsencrypt.org/directory"
```

The account and the certificate are cached in
`<data_dir>/tls/acme/<one directory per ACME server>/`. On restart, if the
cached certificate does not cover every name in `[tls] domains`, the gateway
immediately orders one for the full list. Names the old certificate covers
keep working during the order. If it covers none of the configured names,
the gateway does not serve it. Reordering the list or removing a name does
not by itself trigger a new order.

The gateway renews a certificate 30 days before it expires. For a certificate
that lives less than 90 days (a private CA's certificate, or a public CA's
short-lived profile), it renews when the last third of its life begins.
After a failure the gateway keeps serving any certificate in use and retries
after 1 minute, doubling up to 1 hour. Until the first certificate arrives,
TLS handshakes fail; the daemon log says why the order failed.

The cache contains private keys. The gateway creates directories with mode
0700 and replaces each file atomically with mode 0600. It accepts an older
cache directory owned by the service user if nobody else can write to it.
Use regular files owned by that user, with no hard links or permissions
for group or others. The gateway refuses symlinks anywhere in the cache
path. Each entry must fit in 1 MiB.

If an older version left `account.json` empty or cut off mid-write, the
next order logs a warning and registers a new account. It replaces the
file only after registration succeeds. Other read or decoding errors stop
the order: check the path and permissions in the log and restore the
account file from a trusted backup if needed.

`kronik doctor` checks the main and preview wildcard certificates only
in the cache for the configured `acme_directory`. After a switch from
staging to production, it warns for each certificate that production
has not issued yet, even if a valid staging certificate is still cached.
It fails with `CERTIFICATE_INVALID` when a certificate (from the files
or the cache) has expired, cannot be read or does not match its key,
and warns 30 days before expiry.

### Preview forks: a wildcard certificate by DNS-01

Preview forks answer at `<id>.<preview_domain>`. One certificate,
`*.<preview_domain>`, covers them all, and ACME issues wildcards only by
DNS-01: the CA looks up a TXT record at `_acme-challenge.<preview_domain>`.
Kronik has no DNS provider built in. The operator provides a hook, a program
that writes and deletes that TXT record through the DNS host's API (see
[ADR 0026](../adr/0026-dns01-exec-hook.md)). Without a hook there is no
wildcard certificate, so `mode = "acme"` with `preview_domain` and no hook
is refused at start; leave `preview_domain` unset and preview forks use the
path prefix `/__preview/<id>` on the main name.

The operator provides:

- a DNS zone they can write to through an API, with a wildcard record
  `*.preview.example.com` (`A`, and `AAAA` when the gateway listens on
  `[::]`, as in [TLS](#tls)) pointing at this host;
- the hook, executable by the daemon's user, with its API credentials
  wherever it reads them (not in `kronik.toml`);
- `[tls] mode = "acme"` with the main certificate's `domains` as above.

```toml
[gateway]
preview_domain = "preview.example.com"

[tls]
mode = "acme"
domains = ["api.example.com"]
acme_email = "ops@example.com"
dns01_hook = "/usr/local/bin/kronik-dns01"
dns01_propagation = "60s"
```

The gateway runs the hook as:

```
/usr/local/bin/kronik-dns01 present _acme-challenge.preview.example.com. <value>
/usr/local/bin/kronik-dns01 cleanup _acme-challenge.preview.example.com. <value>
```

The name ends with a dot, and `value` is the TXT record's text. Exit 0 is
success; a non-zero exit, or no exit within two minutes, is a failure. A
failed `present` fails the order, which is retried like any ACME failure
(after 1 minute, doubling up to 1 hour); a failed `cleanup` is a warning
in the log. The hook's output goes to the daemon log. It runs in its own
process group, and on timeout the whole group is killed, so whatever it
started dies with it. It inherits the daemon's environment except
`KRONIK_MASTER_KEY` and `KRONIK_TOKEN`. After a successful
`present` the gateway waits `dns01_propagation` before the CA looks; a hook
that waits for propagation itself can set `"0s"`. These are the arguments
of lego's `exec` provider, so a lego script works with little or no change.

For Cloudflare, put `CF_API_TOKEN=...` (allowed to edit the zone's DNS)
and `CF_ZONE_ID=...` in a private `cloudflare.env` outside your Git checkout.
The hook runs as the daemon, not as the installer. As root, install the file
for the default service and check that `kronik` can read it:

```sh
install -o kronik -g kronik -m 0600 ./cloudflare.env /etc/kronik/
sudo -u kronik test -r /etc/kronik/cloudflare.env
```

For the root service use `-o root -g root` with mode 0600 and check as
root. The hook sources this file as shell code: never run it as root with
a file another user controls. Install the hook itself as
`/usr/local/bin/kronik-dns01` (`root:root`, mode 0755). It needs `curl`
and `jq`:

```sh
#!/bin/sh
# /usr/local/bin/kronik-dns01 present|cleanup <fqdn> <value>
set -eu
. /etc/kronik/cloudflare.env
api="https://api.cloudflare.com/client/v4/zones/$CF_ZONE_ID/dns_records"
auth="Authorization: Bearer $CF_API_TOKEN"
name="${2%.}"
case "$1" in
present)
    curl -fsS -X POST "$api" -H "$auth" -H "Content-Type: application/json" \
        --data "{\"type\":\"TXT\",\"name\":\"$name\",\"content\":\"$3\",\"ttl\":60}" ;;
cleanup)
    # Every TXT record at the challenge name: only ACME challenges live there.
    for id in $(curl -fsS -G "$api" -H "$auth" --data-urlencode "type=TXT" \
        --data-urlencode "name=$name" | jq -r '.result[].id'); do
        curl -fsS -X DELETE "$api/$id" -H "$auth"
    done ;;
*) echo "usage: $0 present|cleanup <fqdn> <value>" >&2; exit 2 ;;
esac
```

The wildcard certificate is cached as `wildcard.<preview_domain>.pem` next
to the main one and renewed the same way. The gateway serves it for every
name exactly one label below `preview_domain`, and the main certificate for
everything else. `kronik doctor`'s `dns01_hook` check fails with
`BAD_REQUEST` when the hook is missing or not executable. It does not run
the hook or check its token. It checks the cached wildcard certificate's
expiry like `tls` does for the main one
(`CERTIFICATE_INVALID` when it has expired).

## A cluster

M16 (design: [m16-cluster](../design/m16-cluster.md)) replicates the node's
log to two or more other members over Raft, split into shards (256 by
default): actors are placed by a hash of `kind/key`, every member keeps a
copy of every shard, and a majority of that shard's voters must fsync each
turn before it is acknowledged. The member that leads a shard runs its turns. The
leaderships spread over the members, and another member takes a shard over
within a few seconds when its leader fails. Messages between actors of
different shards arrive once, and a grant's `--rate` holds for the whole
cluster. A cluster of more than one shard refuses
[deployment watches](#watching-a-deployment) (`NOT_IMPLEMENTED`).

Budget for one receipt (message ID and turn position) in the receiving
shard's state and snapshots per cross-shard message. History retention
does not remove these receipts: if a reply is lost or exceeds the 64 MiB
member limit, the sender can retry even after the turn leaves history.
Receipts already deleted before upgrading cannot be recovered by the upgrade.

Each member needs:

- the same engine as the other members, except while its binary changes
  (see [Cluster members](#cluster-members));
- the same `kronik.toml` apart from its addresses, with
  `[keys] source = "file"` (a joiner receives the master key and writes it
  to `master_key_file`) and the gateway listening on an address the others
  can reach;
- the cluster port (default 7480/tcp) open between the members, and not to
  anyone else: it is mutually authenticated TLS 1.3, but only members need
  it, and the gateway port between them as well (a follower of shard 0
  forwards its gateway to the leader's);
- with a fleet controller, the same `[fleet]` table and its own copy of
  `ca_file`; see [\[fleet\]](#fleet) for what happens when another member
  takes shard 0;
- a service manager that restarts the daemon on failure (the systemd unit
  above does): a member that loses its leadership of shard 0 exits non-zero,
  logs `kronik serve stopped` at INFO and comes back as a follower.
  Losing the leadership of another shard does not end the process: that
  shard's node stops, and the member follows the shard in place while it
  goes on serving.

```sh
# On the first member, with the daemon stopped. Its log and history stay,
# and its actors stay on shard 0.
# --dry-run first prints the plan and writes nothing.
kronik cluster init --config /etc/kronik/kronik.toml --advertise 192.0.2.1:7480 --listen 192.0.2.1:7480 --shards 256 --reason "first member"
systemctl start kronik
kronik cluster token --config /etc/kronik/kronik.toml > token   # a secret
# On each other member, with an empty data directory and the daemon stopped
# (--dry-run checks the token against its member without using it):
kronik cluster join --config /etc/kronik/kronik.toml --advertise 192.0.2.2:7480 --listen 192.0.2.2:7480 --reason "second member" "$(cat token)"
systemctl start kronik
kronik cluster status --config /etc/kronik/kronik.toml
```

If `join` reports that shard 0 has no leader ready to add the member after
three minutes (`UNAVAILABLE`), check `kronik cluster status` on a running
member. Restore communication between a majority of shard 0's voters. Once
they elect a leader, retry `join` with a valid token. This timeout does not
reserve the joining member's address.

Since `v0.7.0`, `init`, `join` and `leave` require `--reason`. The record
that adds or removes the member keeps it and the caller's `unix:uid=<n>`.
`kronik audit` shows the change as `cluster.init`, `cluster.join` or
`cluster.leave`. Each command supports `--dry-run`, which writes nothing and
asks nothing to change. `join` refuses a `master_key_file` that holds another
key, after the leader has added the member. If a failed join reserved an
address but left no usable member, retire that id as for a [lost disk](#replacing-a-lost-disk)
before retrying. A member that `serve --init` set up has a key of its own, and a data
directory with a log: stop its daemon, empty the data directory and remove
the key before `join`. Members can join at the same time, with one token:
the leader of shard 0 takes one join at a time and gives each address a
member id of its own.

To place votes in separate failure zones, include `--zone` from the first
`init` and on each `join` (see [Placing voters across failure zones](#placing-voters-across-failure-zones)).

Before promoting a learner, each shard's leader waits for an acknowledgement
in its current term. The learner must have the log through the latest
membership change and be within 64 entries of the commit. Answering heartbeats while it fetches
code or blobs is not enough.

When a shard grows from one voter to two, the first waits one election
interval (about a second) for the second to acknowledge the promotion.
Writes can pause during the wait. Without the acknowledgement, the first
continues alone in a new term and waits for the learner to catch up again.
**After the promotion commits, both voters are needed for a majority.**
Add a third voter to tolerate the loss of one.

Send gateway traffic to any member: a follower of shard 0 forwards it to
that shard's leader, which hands each request to the member that leads its
actor's shard. The API socket and `admin_listen` answer only on the leader
of shard 0. A request that fails with `NOT_LEADER` during an election
may have run. Follow the [gateway retry guidance](#gateway): repeat the
same input and key in the configured header if protected, otherwise check
history first.

A request's body gets its actor type's limits on every shard: 1 MiB, a
fixed limit of the gateway, or for a type whose code imports
`kronik:actor/blobs` its upload size, under the gateway's fixed 30 s idle
timeout and `[gateway] upload_min_rate`. For a
shard that the leader of shard 0 also leads, the body streams to that
shard's node, as on one node. For a shard another member leads, the leader
of shard 0 reads the body into memory and sends it over the cluster port,
which carries at most 63 MiB: a larger body is `PAYLOAD_TOO_LARGE`, even
below the type's upload size. The response comes back the same way, under
64 MiB with its headers: a larger one, such as a blob that the actor answers
with, is `PAYLOAD_TOO_LARGE` with the turn's id in `kronik-turn-id`. The
request ran there. Repeating the same input with the same unexpired key in
the configured header gets the same error. An unkeyed retry can run it again.

A follower forwards plain HTTP only. A WebSocket upgrade, or a GET of an SSE
route, is `NOT_LEADER`: connect those clients to the member that leads shard
0. A follower's gateway holds as many connections as the leader's gateway
does under the same open-file limit, and a connection past that waits until
another one closes. A request head must arrive within 10 seconds, or the
connection is closed.

The follower checks the client's upload before contacting the leader. A
gap of 30 seconds stops any request body with `400 BAD_REQUEST`. An inline
body (up to 1 MiB) must also finish within 30 seconds in total. For a
larger body, the follower checks `[gateway] upload_min_rate` over
`upload_rate_window` after `upload_rate_grace`. A slow upload gets
`408 UPLOAD_TOO_SLOW`. Use the same settings on every member.

Send `Content-Length` when you know the size. For a chunked body, the
follower measures the rate from the start. At the inline deadline, a
body still within the inline limit can continue only if it keeps pace
and ultimately exceeds that limit. The follower buffers at most 64 MiB
per request or response. A larger body gets `PAYLOAD_TOO_LARGE`.

If the leader's gateway sends no response headers within `[gateway] timeout` plus 5
seconds, or its body stalls for 10 seconds, the forward is `NOT_LEADER` even
while this member still hears the leader on the cluster port.

When `[tls]` is not `off`, that forward dials the leader's gateway with TLS
and checks the leader's member certificate: the name `kronik-cluster`, signed
by the cluster CA ([ADR 0182](../adr/0182-a-followers-gateway-hop-speaks-tls.md)).
The address `cluster init` records is that TLS port, and it is not dialed as
plaintext. A handshake that fails is `UNAVAILABLE`, not `NOT_LEADER`: the
leader is still leading. When `[tls]` is `off` and the gateway listens on an
address the other members can reach, the forward is plaintext HTTP and
carries the request, including its body and headers, in the clear. Turn TLS
on to protect it. The cluster port stays mutually authenticated TLS either way.

A follower's forward is a hop, not another client
([ADR 0183](../adr/0183-a-member-forward-is-not-the-client.md)). It drops
the headers of the client's connection: `Connection`, `Keep-Alive`,
`Transfer-Encoding`, `TE`, `Trailer`, `Upgrade` and every `Proxy-*` header,
such as `Proxy-Authorization`. It sends the body it read with a
`Content-Length` of its own. It appends the address it accepted and sets
`X-Kronik-Forward`, which the leader checks
with the cluster key against the TCP source it sees and that appended
address. On a match, the appended address is the peer: the subject is
accepted only when that address is in `trusted_proxies`. The hop is exempt
from the gateway's per-client connection share: it is not counted as the
follower, and it is not counted as the appended client. That exemption
starts with the connection's first request. Until then, the connection
counts against the follower's address like any other, so a follower that
opens more than a quarter of the connections at once gets `503` with
`retry-after: 1` on the extra ones. Do not add members to
`trusted_proxies`. The default stays empty. A request that is not a matching
hop is still the TCP peer's, so a client cannot set the subject or the
client address by writing the header. A NAT between members changes the
source the leader sees, the check fails, and the hop is an ordinary client:
the address a member dials from has to be the one the leader accepts.

`kronik send` to an actor of another shard waits through an election as
well. If that shard's leader refuses before it queues the turn, the command
returns that error: `NOT_LEADER` is retried until a leader of the actor's
shard accepts it, and a node that has already stopped answers `UNAVAILABLE`
with its stop text. Neither says the message may have run. A leader that loses
the shard before the message's turn began answers `NOT_LEADER` as well, and the
message goes to the next leader, unless the sender's member hears from that
leader first. If it fails and says the message may have run, that shard's
leader may have committed the turn although its answer was lost: run
`kronik history <KIND/KEY>` before sending again, since a new `send` is a new
message, not a retry of the first.

To take a member out, run `kronik cluster leave --reason <REASON>` on it
while its daemon runs. Stop the daemon only after the command succeeds. A
member that comes back does not leave: [drain it](#maintenance-of-one-member).
Each shard's leader must confirm that its committed voters and learners
no longer include the member. An empty or lagging replica can omit a
member the shard still needs. A leader can also show a removal before a
majority of the new voters holds it. The command waits for confirmation
in both cases. If it times out, keep the daemon running, check `kronik
cluster status` on the remaining members and retry. A leader running an
older version that omits `configuration_index` cannot confirm a removal.

With `--dry-run` the command asks the local daemon which shards include
the member and which it leads. The member hands over the shards it leads
before leaving. If the daemon fails to answer the first request, the
command reports `UNAVAILABLE` within a few seconds and names the address.
After a first answer it waits through the restart that handing over
shard 0 causes and prints what it is waiting for.

API tokens made or revoked through the leader of shard 0, and
the blobs the log refers to, are on a majority of members before the request
that made them is answered, so they outlast a failover: a token keeps
working, and a revoked token stays refused, through any member that becomes
the leader. A send to another shard's actor, and a resend of another shard's
dead letter, carry the token's name; that shard's leader looks it up in its
member's copy of the token store before it queues the turn, so revoking the
token stops one that has not started there too (ADR 0186). If the leader
loses shard 0 during `kronik token create` or `revoke`, the command fails
with `UNAVAILABLE`; run `kronik token list` on the new leader to see whether
the change is there.

The leader of shard 0's API lists every shard (ADR 0176): `kronik actors
list` in `kind/key` order, and `kronik dead-letters list` with shard 0's
dead letters first, then shard 1's, and so on, each page going on after
the id `--after` names.

`kronik dead-letters resend` runs on the dead letter's shard. If
`NOT_LEADER` reports a connection failure or a refusal before the resend
started, retry once the leader is reachable. If the message says the
resend may have run, check `kronik dead-letters list` first. The `RESENT AS`
column gives the new turn id if the resend ran. A dry run never sends the
letter, so you can repeat it even if the reply was lost.

The events of shard `s` above 0 are the
source `actor-<s>` (`kronik events list --source actor-3`); without
`--source`, a page is the first shard's, in order, with events at the
cursor, so paging with the returned cursor reads them all, and `kronik
events tail` follows every shard. A list fails with `NOT_LEADER` while a
shard it needs has no leader.

`kronik trace main:1:42` reads the causal tree for turn 42 on shard 1.
Use the full turn id from history. The same LSN on shard 0 (`main:42`)
can name a different turn. The trace shows only the turns indexed on
the requested shard, so a call to another shard can have its caller
and callee in separate traces.

**Reviewing a change on several shards.** `kronik fork create`, `replay`
and `propose` choose a position on every shard. `--at now` uses each
shard's head. An RFC 3339 time bounds each shard's logical time. A number
(`--at` or `replay --to`) bounds shard 0 and uses its logical time to
bound the others: it does **not** mean the same LSN everywhere.
`propose --window` counts back from the newest root input on any shard.
Kronik moves the boundaries back where necessary so they do not split a
call or include receipt of a message without its send. Traffic between
shards is not counted again as new root inputs. Multi-shard replay uses
recordings, not live GETs, stubs, simulators or copies of foreign actors.
You cannot send a manual message into a multi-shard replay fork.

With privacy mode on, a new subject can receive a key while members
replay a proposal. The new input stays outside the saved window. An
erasure, a change of privacy mode or a different pseudonym key for
`--no-pii` invalidates the replay. Run `kronik propose` again once the
members agree.

Read **every** `Shard` line in `kronik proposal status <id>` or `kronik
diff show <id>`. The JSON proposal's `cluster` and the diff's
`base.cluster` give the same `windows`, in shard order, including idle
shards. For instance:

```text
  Shard 0       lsn (40, 40], verified through 40
  Shard 1       lsn (19, 26], verified through 26
```

Shard 0 had no traffic here. Shard 1 was checked after LSN 19 through 26.
Each window has `shard`, `fork_lsn`, `to_lsn` and `verified_through_lsn`.
The scalar LSNs outside `cluster` describe **shard 0 only**. Check
`start_shortened` and `end_shortened`: consistency can move either cut,
and retention can shorten the requested window. Before replay completes,
the verified positions are the starts. If isolated replay alone skips a
root, they stay there on **all** shards. For promotion use `--mode both`,
`--mode continuous` or an unsampled isolated replay.

If the client disconnects, find the job with `kronik proposals list` and
resume following it with `kronik proposal wait <id>`. Review the saved
diff and pass its hash to `kronik approve <id> --diff-hash <hash> --reason
"..."`. `kronik promote <id> --dry-run --reason "..."` checks catch-up
and policy without saving the result or switching code. A real promotion
checks every shard again, even if shard 0 has not moved. Review the new
diff if approval is required again. If history has expired, the gap did
not close in time or the proposal is stale, resolve the cause and propose
again. Never treat missing shard evidence as an empty diff.

If a member misses shard 0's heartbeats, it refuses replay and logs the
leader and term it sees at WARN. While the same leader still holds the
same term, `replay` and `propose` retry the refused work once after one
second, on the same window. If they return `UNAVAILABLE`, check the named
member's log and `kronik cluster status` before retrying.

Each catch-up round rebuilds the window from the proposal's start through
the current heads on every shard, so it ends about as far behind the heads
as it took: on three members and 16 shards under 20 requests per second,
5 to 10 seconds per round with a few minutes of history, more with a
longer window. Under steady traffic `[promote] max_gap` must exceed one
round. A round that ends no closer than the one before fails promotion at
once with `PROPOSAL_STALE`, naming the shard furthest behind, its gap and
`max_gap`. A round that a member or a shard's leadership could not run,
because a leadership moved or a member was copying a snapshot, runs again
within `catch_up_timeout`; the member logs why it refused at WARN.

One epoch switches the cluster. Each shard's `Deployment` records its
own verified position and count of root inputs between that position
and the switch. `Shard 0 gap` (`deployment.unverified_inputs` in JSON)
is **not** the cluster total. `deployment.cluster.windows` gives all
verified positions and `deployment.diff_hash` identifies the diff the
policy checked. For `rollback --by-replay`, approve the full cluster diff,
including irreversible effects. Its actual starts may precede the deployment
to include both sides of a call. A switch replaces every shard's state and
pending messages together. New messages without a matching production turn
run live after the switch, not during replay.

Saved partial diffs still have `base.shards` (`count`, `replayed`), not
`base.cluster`. The warning that the replay covers only shard 0 still
applies: other actors were omitted, and traffic across shards can show
differences the code did not make. An old approval is not proof of
whole-cluster coverage. Promotion refuses a partial proposal with
`PROPOSAL_STALE`; propose again. The existing policy test for partial
coverage still works:

```toml
[[rule]]
name = "whole-cluster"
when = "has(diff.base.shards)"
action = "require_approval"
```

Replication does not protect against losing every member. Configure
[shipping](#shipping-to-object-storage) to a common off-host prefix on
**every** member. With multiple shards each leader ships its own shard.
See [Recovering a cluster](#recovering-a-cluster) before relying on it.
`--shards 1` keeps the single-node layout. After a leadership change check for
[overlapping segments](#missing-or-overlapping-log-segments) in a single-shard
bucket and repeat the [restore drill](https://github.com/G-man3207/Kronik/wiki/Restore).

A message, a call or a `kronik send` for an actor of another shard goes to
that shard's leader, which answers once its turn has committed (ADR 0173).
The wait has no timeout of its own, so a busy shard is waited for as the
sender's own would be: a call until the caller's `--effect-timeout`, a message
until its turn has committed, a `kronik send` until its client stops waiting.
Meanwhile the sender pings the connection every 5 s (HTTP/2). The attempt
fails when the connection breaks, when a ping has no answer within 5 s, or
when the sender's member has not heard from the shard's leader for an election
timeout (about a second) or hears from another one. A message or a call is
then sent again until the shard answers, and the input runs once. A
connection that died without a word is given up within 10 s, and an input
that waits longer on a live one is behind other turns of its shard. A
`kronik send` whose leader refused before queueing the turn, other than
`NOT_LEADER`, is returned as that error instead. One that says the message
may have run is not sent again either.

A call that the caller's timeout ends is recorded as a timeout in both cases.
To tell them apart, look at the shard in `kronik cluster status` on the
sender's member: the shard is slow while `leader_member_id` names a member,
and has no leader that this member hears from while it is null.

Resends of dead letters, calls to foreign actors and the shards' parts of
`kronik privacy erase`, `status` and `reseal` wait with the same pings, but
are not sent again. The other requests between members keep the cluster port's
timeout of 10 s (reads of another shard, copies of code, keys and secrets),
and a gateway request for another shard's actor waits for `[gateway] timeout`
and 5 s more.

Secrets work on every shard (ADR 0178). `kronik secret set`, `delete`,
`link` and `unlink` are configuration of the whole cluster, like a grant:
the command answers once every shard has the change, at most 10 s later
while a shard has no leader. An actor on a shard above 0 gets a built-in
secret from its member's copy of `keys/secrets.db`; a secret of an external
backend it gets from the leader of shard 0, the only member that asks the
backends, so `[secrets.backends]` and their credentials must be there on
every member that can lead shard 0. While shard 0 has no leader, such an
effect waits for `[secrets] fetch_timeout` and then answers
`SECRET_UNAVAILABLE`.

On a cluster of several shards, `kronik secret unlink` returns the name to
its built-in version, if any. Reading or refreshing it does not create a new
version. A turn on a shard that has not yet copied the first `secret set`
for that name sees the value from before the cluster had several shards,
or no secret if there was none.

Before setting the first secret on a cluster of several shards, make sure
all members support secret epochs (ADR 0178). Earlier development builds
ignore the epoch and can use the wrong version for a turn. A `0.7.0-dev`
build from before ADR 0178 (2026-12-02) that made a cluster from a node
with linked secrets did not copy their links to the other shards. A later
build does not copy them either: make such a cluster again.

Privacy mode and erasure work on every shard (ADR 0181). `kronik privacy mode`
and `privacy erase` are configuration of the whole cluster and answer once
every shard has the change, at most 10 s later while a shard has no leader.
`erase` first asks every shard, and with a shard that cannot be asked
(`UNAVAILABLE`) or that cannot delete the subject's rows (`ERASURE_BLOCKED`)
it erases nothing. If it fails because the leader of shard 0 went away, run
it again on the new leader. `privacy status` counts an erasure as pending
until every shard has finished it, and `privacy reseal` reseals every shard.
A member that was away when a subject was erased copies the keystore without
its keys. A follower syncs the erasure to its log, then deletes stale state
and the subject's blobs before acknowledging the write. A restart finishes
an interrupted delete. A refused append deletes nothing. If a new leader
replaces an uncommitted erasure, the follower fetches the blobs the retained
history still needs before it cuts the log (ADR 0190).

A shard's first value of a subject waits for shard 0's leader, which makes the
key. A shard's later `ERASURE_BLOCKED` (a row written between the check and
the erasure, or a turn that runs and changes such rows) stops new turns until
that row goes or the turn ends: look for `a row keeps this
shard from copying an erasure` in the log of the shard's leader. Turn on
privacy mode only if every member supports the cluster messages of ADR 0181.

WebSocket and SSE connections reach the actors of every shard (ADR 0180). The
member that leads shard 0 holds them all, within its `[connections]` caps, and
clients must connect to that member: a follower forwards plain requests only,
and answers a WebSocket upgrade or an SSE route with `NOT_LEADER`.
A connection stays open while the leader of its actor's shard changes; its
frames wait until the new one runs. When the leader of shard 0 changes, every
connection closes, the actors get a close with the cause `restart`, and
clients connect again. An actor's frame that gets no answer from shard 0's
leader is sent again from the log; a `send-now` whose answer is lost has an
unknown outcome. `kronik connections list`, `inspect` and `close` cover every
shard. Foreign actors run on the member that leads shard 0, so any member that
can lead it needs `runsc`; calls from actors on every shard go there, and
answer `FOREIGN_UNAVAILABLE` while shard 0 has no leader. A foreign actor's
`/data` does not move with it. These features require support on every
member (ADR 0180): a shard leader running an earlier development build
can accept a frame without answering the gateway.

Each shard's leader takes the shard's snapshots and deletes its log past
`[retention] history`, with the same settings as a single node (ADR 0179).
Its followers copy the snapshots that a start within the window can need,
about one per seventh of `history`, and trim their own logs behind the
leader's, so plan a member's disk for the window and those snapshots of every
shard. A copy that would take the disk below `[log] disk_reserve` is not
fetched, with a warning, until there is room. A member that was stopped for longer than `history`, or that joins a
cluster whose logs no longer reach back to their start, needs nothing from
you: it fetches a snapshot of each shard from the shard's leader and goes on
with the log after it (`installed a snapshot` in its log). While one does,
`shards[].local.backfilling` is true in `kronik cluster status` on **that
shard's leader**. A follower reports `false` even during a transfer.
With `--shards` above 1, `kronik cluster init` refuses a node whose retention
has already deleted the start of its log. Followers of a leader running a
development build from before ADR 0179 keep their whole log because the
leader cannot supply snapshots.

A member that was stopped for less than `history` gets the entries it lacks
from each shard's leader: from the leader's memory, which holds the shard's
newest 64 MiB (shard 0) or 64 MiB divided by the number of shards and at
least 1 MiB (the others), and before those from its log files. Those frames
are cut below the `/raft` body limit in [record size](#record-size) (128 MiB
plus 1 MiB of framing), so a backlog of several gigabytes is not one refused
body. While a voter
of a shard lacks a committed entry or is not heard from, `under_replicated`
is true for the shard in `kronik cluster status` on its leader. If it stays
true while every member runs, look in the log of the shard's leader. `dropped
an append: its entries are not in the log` says that it found the entries it
has to send neither in memory nor in its log files; the line names the shard
(`group`), the member (`to`) and the first of them (`first`), and is logged
once for each entry that a member waits at. `reading entries for a follower`
says that reading them failed, with the error. A checksum failure or a hole
in that range is `STORAGE_CORRUPT` on that line, not the dropped-append
line: the entries are in the file and do not check.

During a handover the member that loses the shard logs `raft group stopped`
at INFO, with the shard number in `group` and the reason in `error`. This
is expected even if the shard's node was still starting. At ERROR the same
message means the group failed. Check the reported cause.

If the journal says `starting a shard's node failed; refusing leadership`,
check the `shard` and `error` on that line. The member still replicates and
votes for that shard but will not lead it until the daemon restarts. Other
shards are unaffected. Check `shards[].leader_member_id` in `kronik cluster
status` for a new leader. Even with a majority online, the shard needs a
voter that can run its node. Fix the reported problem before restarting the
member. If its disk is lost, [replace the member](#replacing-a-lost-disk)
rather than starting it from an older copy. A member that refuses a shard
for its engine logs `ENGINE_VERSION_MISMATCH` without `refusing leadership`
and [leads the shard again without a restart](#cluster-members).

### Leadership follows the load

A shard's leader runs its turns, so a member's work is that of the shards it
leads. Each shard above 0 prefers one of its voters by its number, which
gives the members equal numbers of shards. Members also even out what the
shards carry (M17, [ADR 0206](../adr/0206-balance-leadership-by-committed-records.md)):

- A shard's load is the log records it committed in the last 60 seconds.
  A member's load is the sum over the shards it leads.
- A busy shard, one that commits a record a second or more, does not move
  to its preferred leader while that member, with it, would carry more
  than the shard's leader does now.
- The most loaded member hands one busy shard a second to the least loaded
  voter that can lead it, while that one carries more than 10 % less and
  the move leaves it at least 5 % below. Shard 0 never moves this way.
  Where no shard is small enough, the two exchange a heavy one for a light
  one.

So a member that joins gets shards without anybody assigning them, until
the members are within the brief's 20 % of each other. A cluster without
work keeps every shard with its preferred leader, and one whose work
stopped returns to that within about a minute. Each handover interrupts the
shard's turns in flight, which the next leader resumes.

To see it, read the gauge `kronik_cluster_member_load` at
[`/metrics`](#metrics-and-healthz) of the member that leads shard 0 (under
the root service the others do not serve it): one series per member, as
that member's replicas saw it. The share that the lowest is below the
highest is the figure to hold against 20 %. The same numbers follow from
`kronik cluster status --json` alone: read `local.commit_index` of every
shard twice, 60 seconds apart, and sum the advances by `leader_member_id`.
Each move is logged by the member that gives the shard away, as `moving the
shard to a less loaded member` with the shard, the member that takes it,
the load it moved and the giver's own.

Limits. A member gives no shard away in the minute after it first leads
one: it starts its figures then, because its replicas were catching up
before. Two members can hand a new member a shard in the same second, so it
can carry more than they do for that minute, and then gives one back. A
member gives the same shard away at most once a minute. One shard that
carries most of a member's load cannot be split, so the members stay apart.
The measure counts records, not what a turn costs to run. A drain or a leave
hands a shard over whatever it carries.

### Placing voters across failure zones

Use the same placement-aware build on every member. Give each a label for
its actual failure zone, for example `--zone a` on `cluster init`, then
`--zone b`, `--zone c` and `--zone a` on three `cluster join` commands.
Names take 1 to 63 lowercase ASCII letters, digits or internal hyphens.
Kronik cannot check that the zones fail independently. A label stays with
its member id; to change it, join a replacement and retire the old id.
Older leaders may ignore a joiner's zone; check the recorded labels.

With fewer than three distinct zones, all members are eligible to vote,
as in an unlabeled cluster. There is **no three-zone protection**. With at
least three, every shard selects three voters, one per zone. In the example
above, after convergence, even shards vote with members 1, 2 and 3, odd
shards with 2, 3 and 4. Every other member, including any without a zone,
keeps that shard as a nonvoting learner. This changes neither the shard
count nor the storage needed. A drain does not change the selection.

After a join or leave, wait for the configurations to settle before the
next change. A replacement catches up and takes a vote before the old voter
steps down, so a shard may have extra voters temporarily. A handover of
shard 0 restarts the old leader. Check `kronik cluster status --json` on
the members:

1. For **each** `shard_id`, find its leader's entry in `shards[]`:
   `local.role` is `LEADER` and `leader_member_id` is `local_member_id`.
   Wait for `local.configuration_index <= local.commit_index`; an appended
   configuration alone is not proof.
2. Look up each of the three ids in `local.voters` by `members[].member_id`.
   Check three different `labels.zone` values on members that are not
   `REMOVED`. Do not count `local.learners` or infer placement from leaders.
3. Check `under_replicated: false` on each leader. An offline voter still
   counts toward its shard's majority; silence does not change placement.

Without `--json`, status warns on stderr about too few labeled zones or
shards whose local view does not yet show three committed voting zones.
An entirely unlabeled cluster keeps its previous behavior without warnings.

### Maintenance of one member

Drain a member before you reboot or repair its host (M17). Stopping a member
that leads leaves each of its shards without a leader for an election. A
drain hands them over first, and the member keeps its id, data and votes: do
not use `kronik cluster leave` for it, which retires the id for good.

`systemctl stop`, SIGTERM and Ctrl-C stop the member even when it follows
shard 0. Its forwarding gateway stops accepting connections and gives
requests in progress up to `[connections] shutdown_grace` to finish. The
member takes a shutdown snapshot of each shard it leads that has changed
since its last snapshot. This does not transfer leadership: drain first
and keep a majority available so the snapshots can commit.

1. Check that the cluster can do without the member. Each shard needs a
   majority of its voters: one of three voters may be away, and none of two.
   In `kronik cluster status` on the leader of shard 0, every other member
   must be `live`, and no member may show a shard that it leads as
   `under_replicated`.
2. Drain the member, from any member whose daemon runs. `--dry-run` shows
   what would move:

   ```sh
   kronik node drain 2 --reason "kernel update" --dry-run
   kronik node drain 2 --reason "kernel update"
   ```

   The command succeeds once member 2 leads no shard. Its daemon restarts
   when it hands over shard 0. A request in progress on a shard that moves
   can fail or get no answer. Follow the [gateway retry guidance](#gateway)
   as after a failover.
3. Stop the daemon, do the work and start the daemon again, as often as it
   takes. The drain outlives restarts, and the member gets no shard back.
4. Wait until the member has caught up. The leader of shard 0 shows it as
   `live` with `metadata_lag: 0`, and no leader shows a shard as
   `under_replicated`.
5. End the drain. The member may lead shards from then on, and those that
   prefer it return within seconds. A busy one stays with its leader once
   the member carries as much ([Leadership follows the load](#leadership-follows-the-load)):

   ```sh
   kronik node drain 2 --reason "kernel updated" --end
   ```

Take one member at a time, and end its drain before you drain the next. A
drained member takes no shard from another, so the command refuses a drain
with `UNAVAILABLE` when a shard would have nobody to take it over. It names
the shards and what is wrong with each other member, and writes nothing.

Every member must run a version that knows drains. The command refuses a
drain while one that answers does not. A drain is the first step of changing
one member's binary: see [Cluster members](#cluster-members).

`kronik cluster status` shows `drained: true` for the member until the drain
ends, so look there for one that was forgotten. If other members fail, a
drained member can still be elected, so that the shard has a leader. It
hands the shard over again when another member is ready.

### Replacing a lost disk

Restart a member only on its **intact, current disk**. Never start a member
from an older copy or copy its identity onto an empty disk. It could vote
twice in a term or elect a leader missing an acknowledged turn. A rolled-back
disk can look like an ordinary restart; the daemon cannot tell them apart.

1. Stop the member, disable automatic restarts and fence every copy of its
   disk so the old id cannot run. Keep it fenced. Check `kronik cluster
   status` on the survivors for the old `member_id` and the leaders. Each
   shard needs a surviving majority. Without one, stop: do not recreate a
   voter to make up the numbers.
2. On the leader of shard 0, wait for the old id's `live` to become `false`.
   Silence is not proof of fencing. With all members upgraded to a build
   that supports `--lost`, run `kronik cluster leave --lost <MEMBER_ID>
   --reason "lost disk"`. The command waits for every shard to commit the
   removal. If interrupted, retry with the same id on the current leader
   of shard 0. Do not start the old daemon to complete a removal.
3. After success, use a current token and `kronik cluster join` as above
   with an **empty data directory**. The address can be the same; the id
   must be new. Supply its `--zone` if using zones. Start the new daemon.
   It joins each shard as a learner.
4. Check `kronik cluster status` on **each shard's leader**. Look for the
   new id in `shards[].local.voters` or, on a shard that does not select it,
   `local.learners`. Check `commit_index` at least `configuration_index`,
   `under_replicated: false` and, with zones, [the placement](#placing-voters-across-failure-zones).
   `under_replicated` covers voters only. Check the replacement's own
   `local.persisted_index` against a commit index observed on each leader.
   `metadata_lag` on shard 0's leader covers shard 0 only.

What a cluster does not do yet (the features refused above) is listed in the
design's §9.

The scripts `scripts/cluster-*.py` check a running cluster: partitions, a
slow call, failover, the lists, secrets, connections, retention, privacy, a
member that leaves or is drained under load, and a member that joins uneven
work and gets its share (`cluster-balance.py`, which also takes the machine
that joins). Each takes the members as
`--hosts`, SSH targets, or `docker:CONTAINER` for a member in a container on
the machine that runs it. The `cluster` job of the `nightly` workflow runs each
of the eleven against a cluster of its own, three members in containers on one
runner (`scripts/cluster-docker.py`); each run
keeps their output and every member's configuration, cluster status and
journal as its `cluster` artifact, for 30 days (`docs/perf.md`, "Nightly
checks"). That covers the checks, not real hosts: the members share one
kernel, clock and disk.

### Members under the nonroot service

Members can run the [nonroot service](#the-nonroot-service)
(`serve --init --rootless`). Run the `kronik cluster` commands as root, as
above. `cluster init` and `cluster join` give up root for the data
directory's owner, `kronik`, before they write in it, as `kronik restore`
does, so nothing in it is root's. `join` writes the cluster's master key first, as root, to `[keys]
master_key_file`; that must be a path only root controls, as
`--init --rootless` requires, because the unit hands the file to the daemon
as a credential. `token`, `status` and `leave` only read the member's
files. On each member that joins:

```sh
kronik serve --init --rootless     # the user, the unit, a data directory and a key of its own
systemctl stop kronik
find /var/lib/kronik -mindepth 1 -delete    # keep the directory, which belongs to kronik
rm /etc/kronik/master.key                   # join writes the cluster's
kronik cluster join --config /etc/kronik/kronik.toml --advertise 192.0.2.2:7480 --listen 192.0.2.2:7480 --reason "second member" "$(cat token)"
systemctl start kronik
```

The nonroot service binds its gateway, API socket, API TCP listener and
admin listener as it starts, before it gives up its privileges. While a
member follows shard 0, its gateway forwards to the leader on that
listener. Its API socket answers `NOT_LEADER` at once (a root follower has
no socket, which the CLI reports). Connections to its API TCP listener and
to `admin_listen` are closed at once, so a health check of a follower fails
at once with either kind of service. The cluster port is above 1024 and
needs nothing from the unit. Three nonroot members (Debian 13 and Ubuntu
24.04, systemd 257 and 255, 16 shards) passed `scripts/cluster-partition.py`,
a rolling restart, `kill -9` of the leader of shard 0 under load, and a
rejoin from an emptied data directory, and `scripts/cluster-failover.py`:
blobs and tokens made through the leader of shard 0, read and used after
`kill -9` of that member.

## kronik doctor

`kronik doctor` checks what this host can run. It needs no running daemon
and reads the same `kronik.toml`. It exits 1 if any check fails, and `--json`
gives `{checks: [{name, status, code, message, hint}], pass, warn, fail}`.
Some checks need root (`sudo kronik doctor`) and are skipped otherwise.
With `--rootless` (M21) it also checks the nonroot service's boundary
(`userns`, `uid_view`, `subid`, `pin`, `delegate`), and the sandbox checks then
run under the identity the daemon would have: an ordinary user enters the
pinned Kronik user namespace, and `sudo kronik doctor --rootless` becomes the
`kronik` user first (`service_identity`), with the groups the service manager
gives the unit (the user's memberships in `/etc/group` and the unit's
`SupplementaryGroups=`, such as the group of `/dev/kvm` that the managed KVM
drop-in grants), instead of counting a root smoke as proof for the service.
When that identity cannot be established the `netns` and `sandbox` checks
warn that they are not proven. Without `--rootless` the nonroot boundary
checks and `service_identity` are left out and the sandbox checks run as
the caller, as in v0.4.0. Every other check
runs either way, among them `export`, `key_source`, `secrets`, `retention`,
`ship_lag` and `connections`.

`sudo kronik doctor --rootless` checks `key_source` **before** it gives
up root. If the daemon answers `GET /v1/keys`, the check reports the key
already loaded. Otherwise it loads the key as root, leaving the service's
own stores for the service to check at startup. This matches how systemd
reads the file source's master key, but **neither result proves that the
service can read KMS credentials at the next start**. Check the
[provider files and unit](#kms-sources), then verify the source with
`kronik keys status` after the service starts.

Foreign actors are optional, so the checks of what only they need warn
rather than fail, unless `kronik.toml` asks for what is missing
(`platform = "kvm"`).

| Check | Fails or warns when | What to do |
|---|---|---|
| `config` | The file has an unknown key or a bad value (`BAD_REQUEST`). Without a file it passes and says that the defaults apply | Fix the line it names; `kronik serve --init` writes a file |
| `kernel` | Linux older than 5.6 (warning) | Only foreign actors need 5.6 |
| `runsc` | `runsc` is missing, not executable, lacks `gvisor-bin/gvisor_sentry` next to it, or is older than the tested `release-20261019.0` (`RUNSC_MISSING`, warning) | Only foreign actors need it. As root, run `KRONIK_INSTALL_RUNSC=yes sh ./install.sh` from your Kronik release. This reinstalls Kronik and repairs `/usr/local/bin/runsc` and its `gvisor-bin/` helpers regardless of `PATH`. For a custom `[foreign] runsc_path`, restore the files there instead. |
| `kvm` | `/dev/kvm` is missing or can't be opened read-write (`KVM_UNAVAILABLE`): a warning, or a failure with `platform = "kvm"` | Most hosts are fine with systrap: set `platform = "auto"`. For `kvm` when it exists but is denied, give the daemon's user access (the `kvm` group) |
| `cgroup` | cgroup v2 or its `cpu`, `memory` or `pids` controllers are missing (warning) | Foreign actors' resource limits need them |
| `microvm` | Where a microVM tool bundle is installed and the root service runs: the daemon is not in a delegated cgroup leaf, so microVM actors cannot start (`FOREIGN_UNAVAILABLE`, warning). Passes when it is. Not shown without a tool bundle or with the nonroot service (`delegate` covers that) | Add the drop-in of [MicroVM actors on the root service](#microvm-actors-on-the-root-service); it needs systemd 254 or newer |
| `userns` | User namespaces are off: `user.max_user_namespaces` is 0 or `kernel.unprivileged_userns_clone` is 0 (`ROOTLESS_UNAVAILABLE`, warning; `--rootless` only). Nothing else, such as a distribution's own restriction on unprivileged user namespaces, is checked | Allow them, or keep the root daemon with `sudo kronik serve --init --root` |
| `uid_view` | The nonroot service would refuse to start here (`ROOTLESS_UNAVAILABLE`, failure; `--rootless` only): this process is in a user namespace whose uid map is not the host's identity map (a rootless container, a nested user namespace), or its real, effective and saved user ids differ. The kernel would translate every API caller's uid, so audit records and token attribution would name the wrong users. As root, the check is skipped: `sudo kronik doctor --rootless` becomes the `kronik` user and then runs it | The nonroot unit is not supported there: use the root service, `sudo kronik serve --init --root` |
| `subid` | The `kronik` user (as root) or the current user has no safe subordinate id range in `/etc/subuid` and `/etc/subgid` (`ROOTLESS_UNAVAILABLE`, warning; `--rootless` only) | `sudo kronik serve --init --rootless` creates the user and its ranges |
| `pin` | Nothing is pinned at `/run/kronik-userns/user`, or its maps are unreadable (`ROOTLESS_UNAVAILABLE`, warning); it has another owner or other maps than the user's ranges give, or this user cannot enter it (`ROOTLESS_UNAVAILABLE`, failure; `--rootless` only) | Start `kronik-userns.service`. For a mismatch, stop `kronik.service`, run `sudo kronik userns unpin` and restart `kronik-userns.service`, which pins the namespace the user's ranges give |
| `delegate` | The cgroup this user runs in is not delegated to it (warning); skipped as root (`--rootless` only) | The daemon gets one in `kronik.service` (`Delegate=yes`); outside it foreign actors are unavailable |
| `service_identity` | With `--rootless` as root: the `kronik` user cannot be proven (warning) or not become (`ROOTLESS_UNAVAILABLE`, failure) | Without the user, run `sudo kronik serve --init --rootless`, then doctor again. When it exists and cannot be become, run doctor as root with `CAP_SETUID` and `CAP_SETGID`, or as that user (`sudo -u kronik kronik doctor --rootless`) |
| `root` | Not running as root (warning). With `--rootless` it names the identity the checks ran as instead: the service's host user, or root of a user namespace; host root, when `sudo kronik doctor --rootless` could not become the `kronik` user, is a warning | The root daemon runs as root under systemd, so run doctor with `sudo` for the root-only checks. The nonroot service has no root of its own: use `doctor --rootless` for its boundary |
| `runc` | `runc` is missing (`RUNC_MISSING`, warning) | Only foreign actors with `--isolation trusted` need it: `apt install runc` |
| `netns` | A network namespace can't be created (`FOREIGN_UNAVAILABLE`, warning), or a new one has more than `lo` (`FOREIGN_UNAVAILABLE`, failure); skipped without namespace-root authority, and not proven when the service identity is unavailable | Check the kernel and any container runtime around the host; foreign actors would run without network isolation |
| `run_dir` | `[foreign] run_dir` can't be created or written (warning) | Point it at a writable directory, ideally on a tmpfs |
| `caps` | The running root `kronik.service` (or, without one, `kronik doctor` itself) lacks `CAP_SETUID`, which `runsc` needs: no foreign actor can start (`FOREIGN_UNAVAILABLE`, failure); skipped without runsc. A nonroot `kronik.service` is not examined, because it holds no host capability by design: doctor then looks at itself, and with `--rootless` an ordinary user's missing namespace-local `CAP_SETUID` is a warning instead of a failure. With `--rootless`, a process that cannot clear its own host capabilities fails (`ROOTLESS_UNAVAILABLE`): the nonroot service would refuse to start | For a root unit, remove `User=` from it and its drop-ins ([ADR 0027](../adr/0027-systemd-unit-hardening.md)). For the nonroot service, check the pinned namespace and the delegated unit with `doctor --rootless` |
| `sandbox` | `runsc ... do /bin/true` fails (`FOREIGN_UNAVAILABLE`): a warning, or a failure with `platform = "kvm"`; skipped without runsc or namespace-root authority, and not proven when the service identity is unavailable | See gVisor's compatibility notes and the host's seccomp/AppArmor setup |
| `data_dir` | The data directory belongs to a user that is neither root nor the `kronik` user (`BAD_REQUEST`, failure; a warning when it is the user who runs doctor, whose own daemon may use it). Its owner could have written the tokens that the daemon accepts | Check what is in it and give it to the user the service runs as: see [who owns the data directory](security.md#who-owns-the-data-directory) |
| `disk` | Under 1 GiB free in the data directory (`UNAVAILABLE`, failure) or under 5 GiB (warning) | Free space or move `server.data_dir` |
| `clock` | The clock is not synchronized by NTP (warning) | `timedatectl set-ntp true` |
| `tls` | The certificate has expired, can't be read or doesn't match its key (`CERTIFICATE_INVALID`, failure), or expires within 30 days (warning). With `acme` and no certificate cached yet, it warns | Renew the files, as a certificate with its key; for ACME see [TLS](#tls): the gateway orders a certificate when it starts |
| `dns01_hook` | `[tls] dns01_hook` is set and is not an executable file (`BAD_REQUEST`, failure); the cached `*.<preview_domain>` certificate has expired (`CERTIFICATE_INVALID`, failure), expires within 30 days or isn't cached yet (warning) | `chmod +x` the hook, or fix the path; for the certificate, read the hook's output in the daemon log; see [Preview forks](#preview-forks-a-wildcard-certificate-by-dns-01) |
| `ship` | `[ship] endpoint` is not an `http://` or `https://` URL (`BAD_REQUEST`, failure) or is not reachable over TCP (`UNAVAILABLE`, failure); for a `file://` URL, `kronik.service` cannot write the directory (`UNAVAILABLE`, failure: its `ProtectSystem=strict` without the directory in `ReadWritePaths=`, or the directory under `/root`, `/home` or `/tmp`); passes when shipping is off | Set an `http://` or `https://` endpoint, and check DNS and the firewall; for a directory, add it with `ReadWritePaths=` in a drop-in (see [shipping](#shipping-to-object-storage)) |
| `export` | With `[otel]` or `[audit]` on and the daemon answering on `server.api_socket`: a stream with lag has not delivered for 10 × its `interval`, or the audit export has held retention for longer than `[retention] history` (warnings); passes without a daemon | `kronik export status` shows the sink's last error code; fix the sink, or see [the audit log](#the-audit-log) |
| `key_source` | The configured master-key source cannot load the key (its error code, such as `KEY_SOURCE_UNAVAILABLE` or `KEY_HELPER_FAILED`, failure), or a bootstrap credential lies under the data directory (warning). With a running daemon it asks `GET /v1/keys` instead | Check the provider, the credentials, the key version and the memory-lock limit; see [the master key](#the-master-key) |
| `secrets` | With the daemon answering on `server.api_socket`: an external secret backend's last request failed after its last answer, or a linked name has no cached value (`SECRET_UNAVAILABLE`, warning); passes without a daemon or without external backends | `kronik secret backends` shows each backend's last answer and error; the log's `secret fetch failed` lines say why. See [a turn whose effect cannot get its secret](#a-turn-whose-effect-cannot-get-its-secret) |
| `retention` | With the daemon answering on `server.api_socket`: the last retention pass kept log segments past `[retention] history` for an open turn, which it names (warning); passes without a daemon | See [an open turn that keeps the log](#an-open-turn-that-keeps-the-log) |
| `ship_lag` | With the daemon answering on `server.api_socket`: no shipping round has completed for 10 minutes (warning); passes without a daemon or without shipping | The log's `shipping failed` lines say why; see [a bucket out of reach](#a-bucket-out-of-reach) |
| `connections` | The hard open-file limit leaves room for fewer WebSocket and SSE connections than `[connections] max_open` (`CONNECTION_LIMIT`, warning) | Raise the daemon's open-file limit (`LimitNOFILE=65536` in the shipped unit), or lower `max_open` |

## Metrics and logs

### /metrics and /healthz

On `admin_listen` (`127.0.0.1:9464` by default; keep it local or restrict
operator access). With TLS, scrape HTTPS using the certificate hostname;
with OIDC, Host must match the configured admin origin. Both probes accept
only `GET`. Other methods, including `HEAD`, return 405 `METHOD_NOT_ALLOWED`
with `Allow: GET`. A `HEAD` response has no body.

- `GET /healthz` answers `200 {"status": "ok", "applied_lsn": N}` while the
  node runs (with `"low_disk": true` below `[log] disk_reserve`, and
  `"blobs_low_disk": true` below `[blobs] disk_reserve`), and `503`
  with the error JSON after a storage failure, when the daemon must be
  restarted (systemd does this).
- `GET /metrics` answers in Prometheus' text format:

| Metric | Type | Labels | Meaning |
|---|---|---|---|
| `kronik_build_info` | gauge | `version`, `engine` | Always 1; the build |
| `kronik_applied_lsn` | gauge | | The newest log record applied to the state |
| `kronik_disk_free_bytes` | gauge | | Free bytes on the log's file system, when `[log] disk_reserve` is set |
| `kronik_disk_below_reserve` | gauge | | 1 while free space is below `[log] disk_reserve` (also `"low_disk": true` in `/v1/health` and `/healthz`) |
| `kronik_key_source_up` | gauge | | 1 when the master key was loaded through its source, 0 on a node without a secret store. A KMS or HSM outage stops only a start, and a daemon that did not start exports nothing: alert on the scrape failing (Prometheus `up == 0`); `kronik doctor`'s `key_source` check then names the code |
| `kronik_secret_recovery_stalled` | gauge | | Re-runs of open turns waiting for a recorded secret value or an unavailable prerequisite |
| `kronik_retention_open_turn_segments` | gauge | `source` | Closed log segments that the last retention pass kept only for an open turn: `live` (open in the running state) or `snapshot` (held open by a kept snapshot). See [an open turn that keeps the log](#an-open-turn-that-keeps-the-log) |
| `kronik_ship_behind_seconds` | gauge | | With `[ship] enabled`: the time since the start of the last round that left nothing to ship (since the daemon started, before one). What the node held then is in the bucket |
| `kronik_secret_fetch_total` | counter | `backend`, `result` | Requests to external secret backends: `ok`, `unavailable`, `denied`, `not_found`, `version_gone`, `invalid` or `cancelled` |
| `kronik_secret_fetch_seconds` | histogram | `backend` | How long a backend took to answer, or until the request gave up |
| `kronik_secret_stale` | gauge | `name` | 1 while effects use a secret's cached value past `[secrets] refresh` because its backend does not answer (until `max_stale`) |
| `kronik_secret_versions_total` | counter | `backend` | Secret versions this node recorded (`file` for the built-in store) |
| `kronik_turns_total` | counter | `kind`, `outcome` | Turns by actor type and outcome: `committed`, `rejected` or `failed` |
| `kronik_turn_duration_seconds` | histogram | `kind` | Turn duration |
| `kronik_log_records_appended_total` | counter | | Records written to the log |
| `kronik_log_fsync_duration_seconds` | histogram | | Duration of the log's fsyncs (group commit) |
| `kronik_effects_total` | counter | `kind`, `status` | Effects by kind and status |
| `kronik_gateway_requests_total` | counter | `status` | Gateway requests by HTTP status |
| `kronik_gateway_request_duration_seconds` | histogram | `status` | Gateway request duration |
| `kronik_replay_runs_total` | counter | `mode` | Fork replays by mode |
| `kronik_fork_crypto_computations_total` | counter | `algorithm` | Unmatched crypto effects a fork computed on the host. The key is not a label |
| `kronik_guard_triggered_total` | counter | `action`, `outcome` | Guards of `kronik watch` that fired |
| `kronik_export_records_total` | counter | `stream` | Log records an export stream (`traces`, `audit`) delivered or skipped |
| `kronik_export_lag_records` | gauge | `stream` | Committed records the stream has not delivered yet |
| `kronik_export_errors_total` | counter | `stream` | Failed attempts, retried with backoff |
| `kronik_export_dropped_total` | counter | `stream` | Records in batches the sink refused for good (OTLP 400) |
| `kronik_export_gaps_total` | counter | `stream` | Ranges retention deleted before the stream read them |
| `kronik_connections_open` | gauge | `kind`, `protocol` | WebSocket and SSE connections open on this node (M24) |
| `kronik_connections_opened_total` | counter | `kind`, `protocol`, `result` | Opens: `accepted`, `refused`, `failed` or `limit` |
| `kronik_connections_closed_total` | counter | `kind`, `protocol`, `cause` | Closes: `client`, `actor` or the host's reason |
| `kronik_connection_frames_total` | counter | `kind`, `protocol`, `direction` | Frames `in` and `out` |
| `kronik_connection_frame_bytes_total` | counter | `kind`, `protocol`, `direction` | Frame payload bytes `in` and `out` |
| `kronik_connection_frames_dropped_total` | counter | `kind`, `protocol` | Outgoing frames never written (closed or closing connection) |
| `kronik_connection_send_now_total` | counter | `kind`, `result` | `connection.send-now` effects: `ok`, `closed`, `timeout`, `denied` or `outcome_unknown` |
| `kronik_connection_queued_bytes` | gauge | | Bytes all outgoing connection queues hold |
| `kronik_foreign_cpu_seconds` | gauge | `isolation`, `name` | CPU time the foreign actor's sandbox has used since it started. It starts again at 0 with every start, so use `rate()` |
| `kronik_foreign_memory_bytes` | gauge | `isolation`, `name` | Memory of the foreign actor's sandbox, as its memory limit counts it |
| `kronik_foreign_pids` | gauge | `isolation`, `name` | Processes and threads of the foreign actor's sandbox on the host |
| `kronik_cluster_member_load` | gauge | `member` | On a cluster member: the log records that the shards each member leads committed in the last 60 seconds, as this member's replicas saw them. See [Leadership follows the load](#leadership-follows-the-load) |

Label values are scrubbed as span attributes are (ADR 0082): a secret value
or a token spelling in a secret's name, an actor kind or a foreign actor's
name leaves as `[secret:<name>]`, and series whose labels are then the same
are added together. While the secret inventory is not certified (right after
a start or a secret change, usually for milliseconds), `/metrics` answers
`503` with `SECRET_UNAVAILABLE` and the OTLP push skips its turn.

A Prometheus scrape job:

```yaml
scrape_configs:
  - job_name: kronik
    static_configs:
      - targets: ["127.0.0.1:9464"]
```

### OpenTelemetry

With `[otel] endpoint` set, `kronik serve` sends every committed turn as a
span, and each of its effects as a child span, to an OpenTelemetry
collector over OTLP/HTTP with protobuf (no gRPC), and pushes the metrics
above every `metrics_interval` (counters as cumulative sums, histograms
with their bounds). Spans are built from the log after commit, off the turn
path: a slow or absent collector never slows a turn. Delivery is at least
once, in log order, from a cursor in `<data_dir>/export.json`, so a restart
or a collector outage resumes where it stopped (spans of a turn are the
same spans when sent twice). A first start exports from the current end of
the log, not the history. Retention does not wait for the collector: spans
of deleted segments are skipped and counted in
`kronik_export_gaps_total{stream="traces"}`. `kronik export status` shows
the cursor, the lag, the last success and the last error's code;
`kronik_export_lag_records` also counts up while the collector is down. An
exporter that died (a bug) is started again from its saved cursor after a
backoff, with last error `panic`. `kronik export rewind traces --to <lsn>`
resends the spans after `<lsn>` as they were first sent: the exporter
first rebuilds which turns were open there from the retained log.

A trace is one root input (an HTTP request, an operator send, a resend)
and the calls it makes: a call through three actors is one connected
trace. A message sent to another actor and a timer start traces of their
own, with a link (`kronik.link = "message"` or `"timer"`) to the turn that
caused them, so two actors messaging each other do not make one endless
trace. The trace id is the turn's causal root. An incoming W3C
`traceparent` header becomes a link on the root span (`kronik.link =
"traceparent"`), not its parent, so a callee always computes the same
trace. A message, timer or compensation sent by a callee links to that
callee's span in its caller's trace; a callee whose call timed out still
joins its caller's trace when it runs.

- **A collector:** point `endpoint` at the OpenTelemetry Collector's
  `otlp` receiver (`http` protocol, port 4318) and forward from there. It
  receives the spans and the metrics. The [audit lines](#the-audit-log) are
  JSON, not OTLP: to send them through a Collector too, point `[audit] sink`
  at its `webhook_event` receiver (in the contrib distribution, with
  `split_logs_at_newline: true`), which makes one log record per line, and an
  empty one per delivery.
- **Jaeger** (v2) takes OTLP/HTTP on 4318 itself:
  `docker run --rm -p 127.0.0.1:4318:4318 -p 127.0.0.1:16686:16686
  jaegertracing/jaeger`, then `endpoint = "http://127.0.0.1:4318"` and the
  UI on port 16686.
- **Grafana Tempo** takes OTLP/HTTP on its distributor (4318 when the
  `otlp` receiver's `http` protocol is on); metrics go to a collector or
  Mimir's OTLP endpoint.
- **A vendor:** `endpoint = "https://otlp.vendor.example"` and
  `headers_env = "KRONIK_OTEL_HEADERS"`, with
  `KRONIK_OTEL_HEADERS=authorization=Bearer …` in the unit's environment
  (`systemctl edit kronik`), so the credential stays out of the file.

**Try it with Jaeger.** From a checkout, `scripts/jaeger.sh COMMAND` runs a
throwaway Jaeger v2 in docker (pinned by digest, in-memory, removed
afterwards) on free loopback ports and gives COMMAND
`KRONIK_TEST_OTLP_ENDPOINT` (for `[otel] endpoint`) and
`KRONIK_TEST_JAEGER_QUERY` (the UI). `scripts/jaeger.sh demo/vps-otel.sh`
serves with that endpoint, calls through three actors, with and without a
`traceparent`, and checks in Jaeger's API that each call is one connected
trace (`KRONIK_BIN` picks the binary). To look around yourself,
`scripts/jaeger.sh bash` and start `kronik serve` from that shell.

**What leaves the node** (ADR 0082): actor kinds, keys (hashed by
default), route patterns and methods, status codes, outcome kinds and error
codes, effect kinds, statuses and target hosts, secret names, code hashes,
epochs and turn ids. Never a request or message body, a header, a path or
query string, a reply, state, `Outcome.message`, an effect's error text, a
subject id or a secret. With `actor_keys = "hashed"` a key such as
`counter/carol@example.com` leaves as `kh:` plus 12 hex of a keyed hash:
the same key always gives the same label, and without the node's key it
cannot be reversed. The hash key derives from the master key, or on a node
without one from `<data_dir>/otel.key` (created at first use, mode 0600).
`"plain"` exports keys as they are (test data); `"none"` leaves them out.
Span attributes and metric labels are scrubbed for secret values and token
spellings; without a certified secret inventory the spans wait and the
metrics push is skipped.

### The audit log

The log is the audit trail: every mutation writes a log record with its
token and reason (`kronik history` and the diff read them). With
`[audit] sink` set, `kronik serve` also writes one JSON line
(`kronik.audit/v3`) per audited record to the sink, in log order, at least
once, from the `audit` cursor in `<data_dir>/export.json`: configuration
changes, operator sends and resends (of a message, or of a connection's
frame or close), each `secret.reveal`, guards that
fired (`watch.guard`), the switch of a rollback via replay
(`rollback.rebase`), cluster membership changes since `v0.7.0`
(`cluster.init`, `cluster.join` and `cluster.leave`), the drain of a
member and its end (`node.drain` and `node.drain.end`), and the mutations
recorded as `AuditEvent`s
(secrets, tokens, forks, proposals, a rollback via replay's proposal
(`rebase.create`), watch start and stop, preview create and delete,
snapshots, reseal, export rewinds, and the node's own `restore`,
`audit.gap` and `audit.config`). `kronik audit show` prints the same lines
from the log, also when no sink is set (scope `admin`). A consumer
deduplicates by `lsn`, `effect` and `record_hash`; after `kronik restore`
from an older ship point, new records reuse the lost tail's LSNs, and a
`restore` line marks the point. The first start after restore durably
clamps or initializes both export cursors (including absent/from-now
entries), drops lost-tail trace resume state, resets the lost-tail
audit-configuration hash, preserves/clamps pending replay and assigns a
new applied generation. Only then is the restore marker removed and its
parent synced, with exports on or off.

**Cluster membership in `v0.6.5`.** A membership change made with that
release has no audit line, even after an upgrade. Neither `kronik audit show`
nor the sink can tell you who made the change, when or why.

- **A directory** (`file:///var/log/kronik/audit/`): lines go to
  `audit-v2-<sequence:020>.jsonl` files (mode 0640; the `v2` names the
  numbering scheme, the lines are v3), fsynced before the cursor
  moves; `file_max_bytes` (1 B–1 GiB, default 64 MiB) is a soft
  whole-batch rotation threshold, not an oversized-record drop limit.
  Exclusive-create names use an increasing sequence, independent of LSNs
  and file mtimes. Recovery and verification read numbered files by sequence,
  after historical LSN-named files; historical ordering is not repaired.
  A fixed-buffer tail scan truncates a crash's partial line at start.
  Files must be no-follow, regular and uniquely linked. Kronik never deletes
  them. Rotate sealed older files to cold storage, keeping the newest
  numbered file across writer restarts; do not renumber the archive.
  When the newest file is moved away, replaced by another (logrotate's `create`) or
  truncated (`copytruncate`), the next batch starts a new file. Keep what
  `kronik audit verify` should still check. The unit's
  `LogsDirectory=kronik` makes `/var/log/kronik` writable; another
  directory needs `ReadWritePaths=`.
  Removed directories are recreated and recoverable open/write errors
  retry. Any sync failure or EIO latches that writer as `storage_sync`:
  no later filesystem attempts or cursor acknowledgements occur, but the
  node remains usable. Repair or quarantine the storage, create a new
  writer and safely rewind from retained records. Restart alone is not
  proof that durability was repaired; no automatic COW repair is promised.
- **A webhook** (`https://…`): one POST per batch,
  `application/x-ndjson`, with `kronik-audit-range: <first>-<last>` and
  `idempotency-key: <generation>-<first>-<last>-<body hash>` headers.
  Retries retain the key; intentional replay changes generation and cannot
  reuse the receiver's old ACK. Credentials come through `headers_env`.
  Anything but
  a 2xx is retried with backoff (a 4xx other than 408 and 429 also logs a
  warning): audit lines are never dropped on the sink's say-so.
- **Object storage** (`s3://bucket/prefix`, with `endpoint` and the
  `AWS_*` variables as for shipping): one create-only object per successful
  delivery at `<prefix>/audit/v2/<sequence:020>.jsonl`. Recovery streams the
  tail once, not once per batch. Collisions prove occupation but never ACK
  this delivery; unknown failures do not advance the candidate, and lost
  ACKs may yield duplicates. Legacy top-level objects are read first, then
  numbered v2 objects. Keep the v2 namespace append-only: disable bucket
  lifecycle deletion there and do not remove/renumber objects during
  publication or recovery. Ordering assumes the backend's conditional
  create is atomic and its ACK durable; arbitrary deletion plus stale
  listing is not safe. Historical ordering is not retroactively repaired.
  A backend without conditional create stalls with `s3_unsupported` and no
  cursor advance; fix the backend/configuration rather than bypass it.

**Retention waits for the audit export, production does not.** Retention
keeps every segment the export has not delivered, until free disk falls
below `hold_release` (or the hold is older than `max_hold`): then it
deletes as before, and the export writes an `audit.gap` event naming the
lost range and counts `kronik_export_gaps_total{stream="audit"}`. Free
disk is measured for this with `[log] disk_reserve = "0B"` too. A sink
that stays down shows in `kronik export status`, in
`kronik_export_lag_records{stream="audit"}`, and in `kronik doctor`. An
export that died (a bug) is started again from its saved cursor after a
backoff, with last error `panic`. Until the new export moves the hold, it
stays where the dead one left it, and a writer latched as `storage_sync`
stays latched.

**Checking a sink.** `kronik audit verify` reads the data directory and
the master key without needing a running daemon. As root against a nonroot
installation it reads the key as root and the rest as the data directory's
owner. It compares a `file://` or `s3://` sink with the log. Every
audited record must have its line, with no extra or conflicting line. It
checks up to the audit cursor by default, prints what is missing, extra or
conflicting, and exits 1 unless the sink is complete. A webhook cannot be
read back; verify the store behind it. After a sink lost data,
`kronik export rewind audit --to <lsn> --reason …` sends the records after
`<lsn>` again (scope `operate`); retention keeps them from the moment you
ask.

Replay requests are durable and processed by an owned task, so cancelling
the API call does not lose the request. Audit intent precedes the effect;
failures leave an event and stable code. A newer request survives older
in-flight acknowledgements: its generation first checkpoints the earliest
cut and clears pending replay only on reaching that generation's head.
The retention hold is restored before export starts and moves only after
durable checkpoints. Requests wake retry loops; webhook keys bind generation
and S3 replay creates new ordered objects. Authoritative source gaps are
recorded during remote retries,
deduplicated across checkpoint failure/restart, and the skipped range is
durably saved before preparing later data.

Trace resume metadata is a small checksummed `kronik.trace-state/v1`
reference into two fixed snapshot/delta files plus scratch. Legacy
open-pair/`{open,kept}` state migrates once; corrupt selected modern state
stalls trace export rather than silently resetting it. Oversized metadata
reports `trace_state_limit`, not truncated state. Entry-count limits alone
are not a heap bound. With both cursor exporters off, unreadable
`export.json` is left untouched; configuration changes remain
source-audited even if the cache is unavailable.

The current exporter integration suite and actual binary restore/S3 checks
exercise these control/checkpoint contracts. They do not prove physical
fsync repair.

**What leaves the node** (ADR 0082): the line's action, token id, reason,
wall time, epoch, record hash and plain facts (kinds and code hashes,
capabilities, limits, policy rule names and hash, secret and token names,
fork and proposal ids, a foreign image's digest). Never a secret value, a
token, a message body, a subject id or a sealed value: a subject is `s:`
plus 12 hex of its keyed hash, actor keys follow `[otel] actor_keys`.
Free text, names and spans are scrubbed for secret values and token
spellings. Subject masking handles case, percent encoding and identifier
boundaries. Never put personal data in `--reason`.

In `kronik.audit/v3`, `record_hash` starts with `b3k:v3:`. This keyed
BLAKE3 hash covers the record kind byte and the canonical record,
including the scrubbed free text in reasons and details. The node derives
the hash key from the master key, so the hash cannot confirm a guess
about private text. `kronik audit verify` needs the master key to check
each v3 line.

Verification accepts legacy v1 and v2 lines alongside v3, checks each
schema, hash and identity against the source record, and counts mixed
retries as one logical item. Only trusted source restores authorize
superseding cuts, never sink-provided lines. `restore.through_lsn` and
`audit.gap.from`/`to` are validated action-specific `u64` positions.
They are JSON numbers in v3 and v2 and decimal strings in v1. Other text
gets no key-name exemption.

### Secret retention

Since v0.5.0 the node can certify the inventory of every secret version
the retained log, state and snapshots can hold, even after a restart.
To redact those values from history and other output, the node keeps
deleted built-in versions encrypted in `keys/secrets.db`. It also keeps
an encrypted, scrub-only copy of each recorded external version there
([ADR 0082, amended 2026-12-04](../adr/0082-what-leaves-the-node.md#amendment-2026-12-04-the-retained-secret-inventory-is-complete)).

While the inventory is uncertified, privacy-sensitive API projections
return 503 `SECRET_UNAVAILABLE` and both exporters stall without advancing
their cursors. A mutation waits up to `[secrets] fetch_timeout` plus 5 s
for a rebuild in progress, for example just after a secret changes.
If the wait expires, it records `[withheld: secrets could not be loaded]`
in place of its reason. If a backend outage keeps rebuilds from succeeding,
mutations record the placeholder without waiting once the previous
inventory expires. Unrelated node work remains usable.

### Logs

The daemon logs to stderr, which systemd sends to the journal. With
`--log-format json` (or `KRONIK_LOG_FORMAT=json`), every line is one JSON
object with `timestamp`, `level`, `target` and `fields`, ready for a log
shipper. `KRONIK_LOG` filters by level and target, for example
`KRONIK_LOG=warn` or `KRONIK_LOG=info,kronik::guest=debug`. The MCP
library's targets (`rmcp`) stay at `info` whatever it says: at `debug` they
log tool arguments and results. To set it under systemd, use
`systemctl edit kronik` and add `Environment=` lines.

Actors' own log lines come out with target `kronik::guest`, carrying
`execution_id` and `causal_id` fields that tie them to a turn
(`kronik trace`, `kronik history`). Kronik doesn't filter what actors log:
actors should not log personal data or secrets. Exact occurrences of
revealed secret values are replaced with `[secret:<name>]`.

## Watching a deployment

**With more than one shard**, monitor traffic across all shards separately.
The watch can see only shard 0, which can be idle while other shards fail.
`kronik watch` (including `--dry-run`) returns `NOT_IMPLEMENTED`. At
restart, an unfinished watch becomes `failed` with that error and no
metrics. It cannot alert or roll back. Check `kronik watches show <id>`;
a `done` result from an older version covered only shard 0 on such a cluster.

On a standalone node or a one-shard cluster, watch the new code after
`kronik promote` against the traffic before it:

```sh
kronik watch <epoch> --for 10m --reason "after promote"
```

The watch compares the error rate (turns the code or the host failed, and
committed HTTP 5xx responses; not `REJECTED`, which is the client's bad
input) and the p50 and p99 turn latency of the deployment's actor kinds
in the `--for` window after it (at most 24h) with an equally long window
before it, every 5 seconds. It runs in the daemon: the CLI can go away
(`--async`), and a restart resumes it from the log
(`<data_dir>/watches/<id>.json`). `kronik watches list` and
`kronik watches show <id>` follow it; `kronik watches stop <id> --reason
"..."` ends it without further alerts or rollbacks. `kronik watch
--dry-run` shows the metrics now and which guards would fire.

Keep enough `[retention] history` for **both** windows so the watch can
rebuild them after a restart. For `--for 10m`, that means at least 20
minutes through the end of the watch, plus any delay before the restart.
If the log cannot establish complete windows, `watch` and `--dry-run`
return `BAD_REQUEST`. Try a shorter `--for` or a newer deployment.
Increasing retention cannot restore deleted turns.

A running watch keeps measurements it has already read. If retention
passes its next unread record, or a restart finds a gap, the watch fails
without evaluating guards or showing partial metrics. A rollback that
already happened still shows as `rolled_back`. A complete window with
no traffic still counts as zero failures.

A missing `watches` directory means there are no watches. If the daemon
cannot list the directory or read a watch record, it stops at startup
and names the path. Restore access and restart so the guards can resume.

Only the latest deployment of its kinds can be watched. A later promote,
deploy or rollback of any of them ends the watch `superseded`: nothing
acts on code that no longer runs, so a hotfix is never rolled back by an
older watch.

The policy's guards decide what a breach does. Add `[[guard]]` tables to
the rules file (`kronik policy set`):

```toml
[[guard]]
name = "error-rate-up"
when = "guard.after.turns >= 20 && guard.after.failed >= 3 && guard.after.error_rate > guard.before.error_rate + 0.05"
action = "rollback"

[[guard]]
name = "slow"
when = "guard.after.turns >= 50 && guard.after.latency_p99_ms > 500.0"
action = "alert"
```

Without a `guard` key, two defaults apply: `error-rate-up` as above
(rollback) and `latency-p99-up` (alert when p99 more than doubles and
rises by over 50 ms, with at least 10 turns on both sides and a measured
p99 before). `guard = []` means no guards: the watch only measures.
`kronik policy show` prints the guards in force. Guards are evaluated once
a turn ran after the deployment. A guard that fires writes a
`GuardTriggered` record with the metrics, logs an error (`a guard fired
after a deployment`) and counts in `kronik_guard_triggered_total`. A
`rollback` guard rolls back like `kronik rollback` does, with audit token
`kronik`; when the deployment raised a schema version it alerts instead
(`rollback_refused_schema`). Each guard fires at most once per watch; a
guard that cannot be evaluated alerts once (`the guard could not be
evaluated: ...`) and is tried again. `kronik watch` exits 1 when a
rollback guard fired but the rollback did not happen. Alert on the
metric, or on the log line, to page someone.

## The master key

The master key is a 32-byte seed. It protects the secret store
(`<data_dir>/keys/secrets.db`), the privacy keystore
(`<data_dir>/keys/keystore.db`) and their derived keys. Init, start,
shipping, restore, upgrade checks and audit verification use the same
checked `[keys]` configuration.

### File and environment sources

`source = "file"` is the default. `[keys] master_key_file` holds 64 hex
characters, mode 0600: `/etc/kronik/master.key` after `serve --init`, or
`<data_dir>/keys/master.key` otherwise. A first start creates it only when
there are no encrypted stores.

With `source = "env"`, `KRONIK_MASTER_KEY` must hold the 64 hex characters
themselves, not a filename. For existing configurations, the default file
source also accepts that variable when no key file was explicitly
configured. No key file is then read or created. Setting the material
together with `master_key_file`, `--master-key-file` or a KMS source is an
error; unset the variable before starting a KMS-backed node. Child
processes, including the DNS-01 hook, do not inherit it.

Back a file/env key up separately, offline, not beside the data directory's
backup. Losing it loses every secret and sealed value. A missing key over
existing stores is `MASTER_KEY_MISSING`, never permission to generate a
replacement; a key that does not match the stores is
`MASTER_KEY_MISMATCH`.

### KMS sources

`source = "openbao"`, `"aws"`, `"gcp"` or `"azure"` keeps the provider's
key outside Kronik. Kronik generates a seed in memory and asks that key to
wrap it. Only the ciphertext envelope is written, mode 0600, at
`<data_dir>/<wrapped_file>`. At start the provider unwraps it; no plaintext
master-key file or temporary key file is created. The envelope's source,
key, version, format and purpose are checked against the node's
configuration. An envelope cannot choose an endpoint or a credential.

Configure exactly the table matching `source`. Credentials are file paths
or the supported environment/instance identity, never inline TOML values.
Relative credential and CA paths require `$CREDENTIALS_DIRECTORY`; they
are not relative to `kronik.toml`. A provider's
`ca_file` adds a private PEM CA to its own TLS client, not to guest HTTP
effects. OpenBao certificate authentication uses that provider's client
certificate and key. Plain HTTP is accepted only on loopback.

For the **default service**, keep each cloud KMS or OpenBao credential
file outside the data directory, owned by `root:root` with mode 0600.
Give `kronik` a read-only copy through systemd. For `/etc/kronik/bao-token`, add this
drop-in with `systemctl edit kronik.service` (add `--force` before the
first install):

```ini
[Service]
LoadCredential=bao-token:/etc/kronik/bao-token
```

Use the name `bao-token` in the configuration below. The unit gets its
own credentials directory at start; restart it after replacing a secret.
Outside the unit, `export CREDENTIALS_DIRECTORY=/etc/kronik` in the root
shell that runs `keys wrap`, `serve --init`, `restore` or offline `doctor`.
This lets the same configuration find the original file. Add one
`LoadCredential=` per secret file, using its name in the same way.
Keep public CA certificates like `/etc/kronik/bao-ca.pem` readable at
their absolute paths (`root:root`, mode 0644).

For the **root service**, keep the same owners and modes and use absolute
paths such as `token_file = "/etc/kronik/bao-token"` instead. Neither the
drop-in nor the export is then needed.

**OpenBao transit** (Vault-compatible API):

```toml
[keys]
source = "openbao"
wrapped_file = "keys/master.wrapped"
start_timeout = "60s"

[keys.openbao]
address = "https://bao.internal:8200"
mount = "transit"
key = "kronik"
auth = "token"
token_file = "bao-token"
ca_file = "/etc/kronik/bao-ca.pem"
```

Create a dedicated derived transit key in OpenBao, for example
`bao secrets enable transit` then
`bao write transit/keys/kronik derived=true type=aes256-gcm96`. Kronik
binds the purpose `kronik master v1` through the transit `context`.
`mount` defaults to `transit`. Authentication is exactly one of:

- `auth = "token"` with `token_file`;
- `auth = "approle"` with `role_id_file` and `secret_id_file`, optionally
  `auth_mount`;
- `auth = "cert"` with `cert_file` and `key_file`, optionally `auth_mount`
  and `role`.

**AWS KMS:**

```toml
[keys]
source = "aws"

[keys.aws]
region = "eu-north-1"
key_id = "arn:aws:kms:eu-north-1:123456789012:key/01234567-89ab-cdef-0123-456789abcdef"
auth = "auto"
```

`key_id` must be the full immutable key ARN in `region`, not an alias or
bare id. `auth` is `auto` (environment, then IMDSv2), `env` or `imds`.
Environment credentials are `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`
and, for temporary credentials, `AWS_SESSION_TOKEN`. Profiles, SSO and web
identity are not credential providers. `endpoint` selects a KMS-compatible
endpoint, such as loopback moto for tests; `ca_file` is optional. The
provider's encryption context binds the purpose.

**Google Cloud KMS:**

```toml
[keys]
source = "gcp"

[keys.gcp]
key = "projects/my-project/locations/global/keyRings/kronik/cryptoKeys/master"
# service_account_file = "service-account.json"
```

`key` is the full unversioned `cryptoKeys` resource. A
`service_account_file` supplies an RSA service-account key for an RS256 JWT
exchanged for an OAuth token; without it, the provider uses the instance
metadata service. Workload identity federation is not supported. `endpoint`
and `ca_file` are optional. Authenticated additional data binds the purpose.

**Azure Key Vault:**

```toml
[keys]
source = "azure"

[keys.azure]
key = "https://my-vault.vault.azure.net/keys/kronik"
# tenant_id = "00000000-0000-0000-0000-000000000000"
# client_id = "11111111-1111-1111-1111-111111111111"
# client_secret_file = "azure-client-secret"
```

`key` is an unversioned Key Vault key URL. Set all three client-credential
fields together, or omit `tenant_id` and `client_secret_file` to use
managed identity; `client_id` may select a managed identity. `ca_file` is
optional. Kronik resolves the current version and uses RSA-OAEP-256
wrap/unwrap. Unlike the other providers, this operation has no AAD; the
envelope's format and checked key reference identify its purpose.

For isolated tests, AWS `imds_endpoint` and Azure `authority_endpoint` may
override a loopback origin; GCP `token_endpoint`/`metadata_endpoint` and
Azure `metadata_endpoint` may name a full loopback URL. These overrides
are never read from the envelope, cannot target a non-loopback host and
contain no inline credentials. Normal deployments leave them unset.

**PKCS#11 (an HSM, or SoftHSM2 for tests):**

```toml
[keys]
source = "pkcs11"

[keys.pkcs11]
helper_path = "/usr/local/libexec/kronik-keyhelper"
module = "/usr/lib/x86_64-linux-gnu/softhsm/libsofthsm2.so"
module_sha256 = "<sha256 of the module file>"
pin_file = "/etc/kronik/hsm.pin"
manufacturer = "SoftHSM project"
model = "SoftHSM v2"
serial = "<the token's serial>"
key_id = "<the key's CKA_ID in hex>"
key_version = "1"
```

The daemon never loads the module: the optional `kronik-keyhelper` (ADR
0093, a separate glibc build with `--features pkcs11`) does, once per
operation, with an empty environment and the PIN on a private descriptor.
The token is chosen by manufacturer, model and serial, the key by its
`CKA_ID`; it must be an AES-256 secret key that is sensitive, not
extractable and not modifiable, with AES-GCM allowed. Because the helper's
environment is empty, SoftHSM2 reads its system configuration
(`/etc/softhsm/softhsm2.conf`). `kronik keys enroll --config FILE` checks the
key through the helper and prints a probe to add as `[keys.pkcs11.probe]`;
a key with other attributes is refused (`KEY_HELPER_FAILED`). After that a
start on an empty data directory makes the seed in memory and writes only
its envelope, and later starts unwrap it through the helper. A wrong PIN, a
missing helper or a token that does not answer stops the start with
`KEY_HELPER_FAILED` and writes nothing. `scripts/e2e-pkcs11.py` runs this
flow against SoftHSM2 (the design's §9 has what it showed); no physical HSM
has been tried.

### Migration and rewrap

`kronik keys status` (scope `read`) shows the source, key reference,
provider version and store-check result; never seed bytes.

To move an existing file/env seed into a KMS, **keep the old key until
the running daemon confirms the new source**. `keys wrap` writes the
envelope, not the configuration or `kronik.service`. The examples use
OpenBao, the default paths and a root shell for an installed service.

1. Copy the service's current configuration (see `ExecStart` in
   `systemctl cat kronik.service`) to `/etc/kronik/kronik-kms.toml`. Keep
   the same `server.data_dir` and `server.api_socket`. Replace `[keys]`
   with the [KMS settings](#kms-sources), **without** `master_key_file`.
   Keep the original configuration for recovery.

   Make the new configuration readable by the service. Set up the provider
   files as in [KMS sources](#kms-sources), including the drop-in and the
   root shell's `CREDENTIALS_DIRECTORY` for relative paths.

2. Stop the daemon. For an installed service, run `systemctl disable --now
   kronik.service` so it cannot start on the old configuration at boot.
   Run the following first with `--dry-run`, then without it. **Do not use
   `--remove-file`**: it deletes the file before the service has switched.
   For an environment seed, supply `KRONIK_MASTER_KEY` to these two
   commands instead of `--master-key-file`.

   ```sh
   kronik keys wrap --source openbao --config /etc/kronik/kronik-kms.toml \
     --data-dir /var/lib/kronik --master-key-file /etc/kronik/master.key \
     --reason "move the existing seed into OpenBao" --dry-run
   ```

3. `unset KRONIK_MASTER_KEY KRONIK_MASTER_KEY_FILE` and remove any old
   key overrides from service drop-ins and environment files. Choose
   **one** way to start:

   - **Installed service:** rerun the installed binary as root, keeping
     the existing service mode. For the default nonroot service:

     ```sh
     kronik serve --init --rootless --config /etc/kronik/kronik-kms.toml
     ```

     For an existing root service, use `--root` **instead of** `--rootless`.
     `--init` renders the unit again with the new `--config` path, reloads
     systemd and enables and starts the service. Check `systemctl cat
     kronik.service`: `ExecStart` and `ExecStopPost` must name the KMS
     file. The nonroot unit must no longer have `LoadCredential=master-key:…`
     or `--master-key-file %d/master-key`. A restart alone would keep
     the old unit. Use the new path for future `--init` runs too.
   - **Foreground only:** as the data directory owner, run
     `kronik serve --config /etc/kronik/kronik-kms.toml`. Do not run
     this as root on the nonroot service's directory.

4. Ask the running daemon on the target configuration's socket (in
   another shell for a foreground daemon):

   ```sh
   kronik --socket /run/kronik/api.sock keys status
   ```

   Require `openbao`, `transit/keys/kronik`, the expected version and
   `key check ok`. The offline wrap's check alone is not enough. If the
   start or check fails, keep the old key, stop the service and correct
   the configuration or credentials before rerunning `--init`, not
   `keys wrap`. Retire the old key file only after the check passes.

Removing a file does not erase it from snapshots or backups. A migrated
file seed *was* on disk once. A seed that has never been persisted requires a new
KMS-backed node. `keys wrap` does not rotate the seed or re-encrypt stores.
New daemons and `keys wrap` use a cooperative lock on the directory itself;
no writable sibling or parent lock file is needed. Released v0.3 daemons
do not hold this lock: stop an older daemon explicitly before migration.

After rotating the provider's wrapping-key version, run:

```sh
kronik keys rewrap --reason "use the current wrapping-key version" --dry-run
kronik keys rewrap --reason "use the current wrapping-key version"
```

This is online, requires `admin`, checks that old and new envelopes unwrap
to the node's existing seed, and atomically replaces only the ciphertext.
The API records `keys.rewrap`; offline migration leaves a marker which the
next start records as `keys.source`. Neither operation records key bytes
or credentials. Rewrap is not master-seed rotation.

### Outages, backup and restore

The running node shares its loaded key with the shipper. A KMS outage
does not stop turns or require another unwrap for a keystore backup.
Start and commands that load or rewrap a key do need the provider:
unavailability is `KEY_SOURCE_UNAVAILABLE` after retries within
`start_timeout`. A missing envelope over encrypted stores is
`MASTER_KEY_MISSING`, not a new seed.

For KMS sources, shipping publishes the ciphertext with the keystore
backup, before marking the pair complete, and publishes a changed
envelope after rewrap even when the keystore has not changed. On a fresh
machine use the same KMS configuration and provider credentials as above.
Keep traffic off and set `[ship] enabled = false` until you have checked
the restore; do not let a fresh node write to the source bucket.

**Installed service.** As root, install with the KMS file first, so that
the unit names it and the data directory has the right owner. The first
start creates an unrelated seed and empty state. Stop the service and
set that entire directory aside before restoring. This example assumes
the default paths, an ordinary directory and the nonroot service. For a
root service set `mode=--root` and `owner=root` instead. Prepare the
empty `keys` directory too: root checks for a destination envelope
before giving up root. If you changed `wrapped_file`, prepare its parent
directory instead, with the same owner and permissions.

```sh
set -eu
mode=--rootless
owner=kronik
conf=/etc/kronik/kronik-kms.toml
data=/var/lib/kronik
test ! -e "$data"
kronik serve --init "$mode" --config "$conf"
systemctl disable --now kronik.service
save=$(mktemp -d /var/lib/kronik-restore.XXXXXXXX)
mv "$data" "$save/bootstrap"
install -d -o "$owner" -g kronik -m 0700 "$save/empty" "$save/empty/keys"
mv "$save/empty" "$data"
kronik restore --from s3://my-bucket/kronik/prod --config "$conf" --data-dir "$data"
systemctl start kronik.service
```

Wait for the socket and check `kronik --socket /run/kronik/api.sock keys
status` as above. Verify the [restored state](#moving-between-the-two-installations)
before `systemctl enable kronik.service`. Resume shipping to an empty target.

**Foreground instead.** As the intended data directory owner, restore
into an empty directory and start with the same configuration:

```sh
kronik restore --from s3://my-bucket/kronik/prod \
  --config /etc/kronik/kronik-kms.toml --data-dir /var/lib/kronik
kronik serve --config /etc/kronik/kronik-kms.toml --data-dir /var/lib/kronik
```

Restore stages the shipped envelope and encrypted stores, unwraps and
checks them before installation, and never replaces an existing target
key on failed validation. File/env restores still need their original
key supplied separately. `--allow-missing-keys` and `--without-keystore`
keep their explicitly destructive meanings for subject keys.

Keep every provider key version needed by a retained backup enabled for
that backup's lifetime. Losing the KMS key loses the encrypted data.
The envelope protects a stolen data directory or bucket only when its
bootstrap credential is not stolen too: prefer instance identity, or keep
credential files outside the data/backup tree. `doctor` warns about
credential files under the data directory.

The seed and long-lived derived keys live in locked mappings, shared by
reference rather than copied when cloned. On Linux those mappings are
also excluded from core dumps (`MADV_DONTDUMP`), and key-loading processes
are non-dumpable. macOS locks the mappings and disables standard core
dumps with `RLIMIT_CORE=0`; it has no per-mapping `MADV_DONTDUMP`. Failure
to protect a key is `KEY_PROTECTION_UNAVAILABLE`, never an unprotected
fallback. Give the process enough `LimitMEMLOCK` for its key mappings.

### Free emulator acceptance

`scripts/e2e-keys.py` exercises an already-built Linux binary against pinned
OpenBao, Moto KMS, GCP KMS and Azure Key Vault emulator images. It builds and
installs nothing, uses dummy credentials, and needs Linux root, Python 3.12+
(`os.setns`), Docker, OpenSSL and the host public CA bundle at
`/etc/ssl/certs/ca-certificates.crt` (the Debian test VPS path). The checked-in
counter component supplies the secret-HMAC and sealed-value workload.

```sh
KRONIK_BIN=target/x86_64-unknown-linux-musl/release/kronik \
  flock -w 20 /var/tmp/kronik-vps.lock python3 scripts/e2e-keys.py
```

The `nightly` workflow's `kms` job runs it too. The VPS lock is the existing
convention on the shared test VPS: do not run another suite concurrently. Each run creates a fresh private directory beneath
`/var/tmp`, prints its `results.json` path and retains logs/test data there.
On exit the driver removes only its owned containers, reports removal
failures and records a filtered post-cleanup observation. Existing services
and data are not touched. Containers have read-only root filesystems,
explicit resource limits and no external network. Only the trusted driver
enters their private network namespace for loopback API/OAuth calls.

`--probe-only` checks emulator capabilities without claiming product
acceptance; `--only openbao,gcp` selects a subset while iterating. A full B1
proof needs all four providers and a release-musl run, not a probe-only or
subset success. The fixtures verify actual OpenBao HTTPS client-certificate
authentication and GCP RS256 JWT signatures/claims; they do not prove real
cloud IAM. Moto does not enforce SigV4; the separate published AWS signing
vectors cover the signer. Azure's emulator validates JWT form, not live
Entra authorization. Do not use these emulator credentials or certificates
outside the disposable tests.


## Snapshots and retention

A snapshot is a consistent copy of the materialized state as of one log
position: `state.db`, every actor's SQL database, and the secret store
(`keys/secrets.db`, still encrypted under the master key, with the scrub-only
copies of the external secret versions the node recorded, [ADR
0142](../adr/0142-scrub-only-copies-of-external-secret-versions.md)). It is
not taken while an erasure is waiting for an open SQL turn: the actor file
would still hold the rows the erasure deletes. `kronik snapshot create` and
`kronik integrity` then answer `UNAVAILABLE`, saying that an open SQL turn
holds the erasure's deletes: run them again once that turn has ended. When
those deletes fail as the turn ends, for example on a full disk, they say
instead that the deferred delete has not committed: the daemon log has the
error, and the daemon runs the delete again at every `snapshot_interval`,
before the actor's next turn and at a start (#1662). A later erasure on
the same actor also retries the pending deletes first. If an older build
advanced past a delete, startup removes the remaining rows when the
indexes show that the actor could not have written them after the erasure.
Kronik refuses to install a snapshot that still holds those rows (#1757).

Writes can continue while the daemon copies `state.db` and the SQL actor
databases. The first write to an actor the snapshot has not reached yet
waits for that actor's copy, not for the remaining databases. The snapshot
keeps the log position at which the copy started, even if the live node
has advanced by the time `kronik snapshot create` returns.

Allow space for one temporary copy of `state.db` in addition to the
snapshot. The write-ahead log can grow while that copy is made. The daemon
removes the temporary copy before publishing the snapshot, or at the next
start if the process stopped during the copy.

A snapshot lives in
`<data_dir>/snapshots/main/<lsn>/`, with a `manifest.json` listing every
file's size and BLAKE3 hash. The daemon takes one:

- every `[retention] snapshot_interval` (60 minutes by default), when
  something changed since the last one;
- when it stops on SIGTERM or Ctrl-C (`systemctl stop` and `restart`
  included), unless nothing happened since the newest snapshot;
- when you ask: `kronik snapshot create --reason "..."`;
- after `kronik secret set`, when the node ships (`[ship] enabled`): a
  built-in secret's value reaches the bucket only inside a snapshot (see
  [Shipping to object storage](#shipping-to-object-storage)).

In v0.6.1 and v0.6.5 a snapshot could record an erasure while an open SQL
turn still held up the deletion of the subject's rows. If the newest
snapshot still holds those rows, the next interval or stop takes a new
one once the deletes have committed (#1661). After publishing a snapshot,
the daemon removes all such copies from the local list, even if more
turns have run since the erasure (#1761). It also checks older copies
at startup and whenever it reuses a clean snapshot. If a check or delete
fails, the daemon retries at the next snapshot interval, shutdown or
start, even on an idle node (#1858). The shipper removes the corresponding
remote copies on its next round.

`kronik snapshot list` shows them, newest first. `kronik integrity` prints
the applied LSN and the state and log hashes at that LSN, even if the
node keeps taking writes. `--through` changes only the log hash's upper
bound, not the state hash or the reported applied LSN.

A client does not inherit `serve --config`. In a [restore drill](https://github.com/G-man3207/Kronik/wiki/Restore#procedure),
use the recovered node's `server.api_socket` even if both daemons run on
the same machine. With `source_lsn` set to the source's recorded applied
LSN, run these checks before sending any traffic to the recovered node:

```sh
kronik --socket /owned/recovery/api.sock --json integrity --through "${source_lsn:?}"
kronik --socket /owned/recovery/api.sock --json audit show --from "$((source_lsn + 1))"
```

Compare the current state hash and the log hash through that LSN with the
source's. The first start records a `restore` audit event after the
source's last record. Check that line too: the source itself would give
you matching hashes.

After each snapshot the daemon applies retention. It keeps the newest
`snapshots_kept` snapshots (48 by default), the window's base (the newest
snapshot from before the start of the `[retention] history` window, 7 days
by default), and between them about one snapshot a day (a seventh of
`history`). A snapshot that the log no longer continues is deleted, and so
is one from before an erasure once a snapshot after the erasure exists,
however few snapshots remain (#1941). It deletes closed log segments older than the window whose
records the base already covers, so every point inside the window can
still be forked, replayed and read: the log on disk reaches back at most
about a day further than `history`, and a node keeps about 48 + 6
snapshots. Until a snapshot is old enough to be the base (on a young node
for its first `history`; after an upgrade from v0.4.1 or older for up to
about 5 days with the defaults), retention deletes no segment. A record
without a logical time of its own, such as a deployment, counts as old as
the next turn after it, so
a segment is kept until a later turn has aged out of the window too. A
segment that holds the begin of a turn still open (in the running state or
in a kept snapshot) is kept too, with every later one, because a start
from that snapshot runs the turn again from it; when that keeps a segment
the pass would otherwise delete, the daemon says so (see [an open turn that
keeps the log](#an-open-turn-that-keeps-the-log)). Before it deletes, it
records on every actor database that has not changed for longer than the
window that the database is complete through the snapshot, so that the
next start does not look for a log that has been deleted.

When a proposal's `--window` reaches back before the oldest point still
kept, or before the history window, the fork starts at the oldest point it
may take and the proposal says so: `Warning: retention cut the window ...`
in `kronik propose`, `warnings` in its JSON and `base.window_cut` in the
diff. With several shards, check `base.cluster.start_shortened` and the
individual `fork_lsn` values in `base.cluster.windows`.

The same window is how far back a fork, a replay or a proposal may start:
`history` of logical time back from the newest record. A fork point older
than that is `BAD_REQUEST` ("outside retention") from `kronik fork create`,
`kronik propose` and `kronik replay`, and `PROPOSAL_STALE` from `kronik
promote`. `kronik integrity` prints the window, the newest logical time
and the cutoff. A turn whose LSN is below the log's first LSN is
`TURN_NOT_FOUND`; the message says the turn is outside retention and
names `log_first_lsn`.

`kronik snapshot list` shows whether each snapshot has been shipped
(`shipped` in the JSON; yes or no in the table). A yes requires both the
LSN and the current manifest's digest in `<data_dir>/ship.json`. After an
upgrade from a version that recorded only LSNs, expect no until the shipper
checks the bucket's manifests.

At start, when `state.db` is missing, or older than the first record the
log still holds, the daemon installs the newest snapshot that the log
continues and replays the log from there. A data directory therefore
recovers from a lost or deleted `state.db`.

The privacy keystore (`keys/keystore.db`) is not part of snapshots. The
shipper uploads it separately, encrypted, within a minute of a change. A
restore installs the newest of those backups and refuses
(`KEYSTORE_INCOMPLETE`) when it lacks the key of a sealed value in the
restored data, for example a restore made within a minute of a new
subject's first value. If the source still runs, let it ship again and
restore again. If it is gone, `kronik restore --allow-missing-keys`
installs the backup anyway and names the subjects whose sealed values stay
unreadable; every other subject stays readable. (`--without-keystore`
drops every key, so use it only without the master key.) `kronik integrity`
lists subjects whose sealed values have no key, and exits 1; a token
without `pii:read` gets only how many.

## Shipping to object storage

With shipping on, the daemon copies the log, its snapshots and the deployed
code to an S3 bucket every 10 seconds. A standalone node and a cluster
with `--shards 1` use the same single-shard layout.

In a multi-shard cluster, `v0.7.1` shipped only shard 0. Upgrading does
not add the other shards to that backup. On `main`, each shard's leader
ships its committed log, snapshots, code and blobs. Set `ship.url` to the
same **new, empty prefix** on every member. Shard 0 creates `cluster.json`
there and refuses to reuse a legacy prefix. Before relying on the backup,
check `backup.inventory_complete` and `backup.shards[]` with
`kronik cluster status --json` as described in
[Recovering a cluster](#recovering-a-cluster).

```toml
[ship]
enabled = true
url = "s3://my-bucket/kronik/prod"
# endpoint = "http://127.0.0.1:9000"   # an S3-compatible server instead of AWS
```

`url` may also be `file:///dir`: the daemon then ships to a directory on
the same machine, and `kronik restore --from file:///dir` reads it back (into
a nonroot installation's directory the `kronik` user reads it, so the
directory must be readable by that user). Each object, and the directory
that names it, is synced to disk before the round records it as shipped,
as an S3 upload is durable when it returns, so a power loss cannot leave a
recorded segment out of the directory.
That runs the whole flow without a bucket, as the
[quickstart](https://github.com/G-man3207/Kronik/wiki/Quickstart)'s step 9 does, but it is not a backup: the
copy does not leave the machine.

The root service's unit makes the file system read-only for the daemon
(`ProtectSystem=strict`) except its own directories, and hides `/root`,
`/home` and `/tmp` from it (`ProtectHome`, `PrivateTmp`). A directory
elsewhere must be added to the unit in a drop-in (`systemctl edit kronik`),
then the daemon restarted:

```ini
[Service]
ReadWritePaths=/var/backups/kronik
```

Without it every round fails, and the daemon's log says `shipping failed`
with the code `file_unwritable`, the directory and this way out.
`kronik doctor`'s `ship` check reads the unit and says so before a round
does.

- **Credentials and region** come from the standard variables
  `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, optionally
  `AWS_SESSION_TOKEN`, and `AWS_REGION` (default `us-east-1`). Under
  systemd, put them in a root-only file and point the unit at it with
  `systemctl edit kronik`:

  ```ini
  [Service]
  EnvironmentFile=/etc/kronik/ship.env
  ```

- **What is uploaded:** each closed log segment once, the active segment
  again whenever it has grown, each snapshot (its files, then its manifest),
  and the code. On a cluster only records committed by a majority leave
  the leader. A commit makes them eligible for the next round even if
  nothing else is written. The shipper uploads a component before the first
  segment or snapshot that needs it. If it cannot list `<data_dir>/code` or
  read or upload a new component, the round fails and the next round retries.
  Everything but manifests is compressed with zstd. A snapshot file
  is compressed as it is read and goes up in 8 MiB parts, so the shipper's
  memory does not grow with the size of `state.db` or an actor database.
  As it reads each file, the shipper checks its size and BLAKE3 digest
  against the snapshot manifest. If either differs or the manifest changes
  during upload, the round fails without publishing that snapshot or
  removing older backups. If retries keep failing, check the local
  snapshot files against `manifest.json`.
  When an erasure repair replaces a snapshot at the same LSN, the shipper
  keeps a complete replacement under `.replacement/` while it updates the
  normal files. If interrupted after removing the old manifest, `restore`
  can use that copy. The next round retries. The snapshot shows as shipped
  only after obsolete files, including old actor databases, are removed.
  Retention removes expired segments and snapshots from the bucket too.
  The shipper publishes the snapshot that covers the expired records
  before removing the old log segments, oldest first. If the upload
  fails, the bucket keeps the log the previous snapshot needs for restore.
  The shipper deletes a snapshot's manifest first, then all its files,
  including the actor databases. It also clears files left by earlier
  rounds under a snapshot LSN that has no manifest in the bucket and is
  no longer kept locally. A snapshot with a manifest survives this cleanup
  even if `<data_dir>/ship.json` has lost track of it.
  If the shipper cannot list the local snapshots or read and parse every
  snapshot's `manifest.json`, the round fails before it deletes any remote
  snapshot or clears leftover files. The next round tries again. If the
  failure persists, check `<data_dir>/snapshots/main` and its manifests.
  `<data_dir>/ship.json` records what is already up. A round does not
  open a closed segment that file already lists, unless a privacy reseal
  marked the segment to be uploaded again. It checks the active segment
  when the file is longer than the uploaded prefix or the shipper is
  replacing the log. If retention removes a segment during upload, the
  round retries rather than leave a gap in an existing backup.
  A closed segment that does not decode to
  its end is not uploaded: the round fails with `closed segment … is
  invalid at offset …`. On a single shard, `restore` accepts a partial
  record only on the highest published segment, which `kronik serve`
  truncates when it starts. Multi-shard backups ship only complete records.
- **What is never uploaded:** the plaintext master key or its bootstrap
  credentials. File/env keys need a separate backup; KMS sources ship
  their ciphertext envelope with the encrypted keystore backup (see
  [the master key](#the-master-key)). Forks and proposals, with their
  diffs (`<data_dir>/branches/<name>/`), stay in the old data directory.
- `kronik doctor`'s `ship` check opens a TCP connection to the endpoint.
  Put IPv6 addresses in brackets, as in `https://[::1]` or
  `http://[::1]:9000`. If you omit the port, the check uses 443 for HTTPS
  and 80 for HTTP. An invalid address gives `BAD_REQUEST`. If the host
  cannot be resolved or the connection fails, the check gives `UNAVAILABLE`.
  The separate `ship_lag` check tells whether the bucket follows the node.

### A bucket out of reach

A round that fails is tried again 10 seconds later, and turns never wait for
it. Retention keeps a log segment until the bucket has it, also past
`[retention] history`: when the bucket is back it gets every record, the
oldest first, and its log has no hole. The blobs that the kept records
reference stay too. `<data_dir>/ship.json` remembers what the bucket has
across restarts.

The log grows meanwhile. Below `[ship] hold_release` free disk the hold gives
way, before `[log] disk_reserve` refuses work: retention deletes as without
shipping, and the daemon logs `retention released the ship hold` for each
segment that the bucket does not have. What the node still has is shipped when
the bucket is back.

If the first segment left on a single shard starts beyond the backup,
the shipper records the previous log range in `main/segment-window.json`
before uploading. Keep that file with the bucket. Until the new log and
a covering snapshot are published together, `restore` still recovers
the previous backup. It checks the whole published range for gaps. The
shipper removes the file after pruning the old segments. Older restore
binaries may refuse a bucket while that file is present.

How far the bucket is behind shows in `kronik_ship_behind_seconds`, in `ship`
of `GET /v1/health` (`behind_ms`, and `through_lsn`: the bucket has the closed
segments through it) and in `kronik doctor`, whose `ship_lag` check warns after
10 minutes. It is normally below 20 seconds, and more while a round uploads
large snapshots or blobs; a restart of the daemon starts it at 0. Alert on it:
what the bucket lacks is lost with the machine. On a cluster of more than one
shard, all three describe shard 0 only. Monitor `cluster status` instead.

### Recovering a cluster

This is for the loss of **all** copies of a multi-shard cluster. If a
majority is still available, [replace the lost disk](#replacing-a-lost-disk)
instead. Before relying on backups:

1. Use the same new, empty `ship.url` on all members. A legacy bucket
   contains only shard 0. Keep the master key separately, or keep access
   to the KMS key. Neither a member disk nor a copy of the bucket alone
   is a recovery plan. If `cluster init` converted a populated node,
   `cluster.json` lists its existing actors under `pinned` so they stay
   on shard 0 after restore. If an earlier backup omitted any of them,
   use a new prefix. Do not edit the manifest: each shard head records
   its hash.
2. Check `kronik cluster status --json` for `backup.inventory_complete`
   and `backup.shards[]`. Check each `shipped_lsn` against that shard's
   commit index, and alert on its `age_ms` and `error`. A leader change
   starts another upload. A missing object, a bucket that cannot be
   checked or a different cluster does not count as complete coverage.
   If `first_lsn` is above 1, the inventory can be intact but recovery
   impossible: a snapshot alone cannot prove the other side of a call
   in expired history. Run a dry run before relying on such a backup.
3. Drill `kronik restore --from "$BUCKET" --data-dir "$EMPTY" --master-key-file "$KEY" --dry-run --json`.
   A cluster dry run temporarily downloads and verifies **every** shard;
   allow room for the entire restore in temporary storage. Check the
   `cluster.shards` positions. Shipping is asynchronous: acknowledged
   writes may be lost. If an upload extends the active segment but stops
   before publishing the shard head, restore verifies the segment but
   recovers at most the published `shipped_lsn`. Later records do not
   count toward `trimmed`. An erasure among them stops recovery.
   There is no global LSN. A receive without its send, an acknowledgement
   without delivery or an unfinished call can move the recovery point
   back further. `trimmed` counts the records dropped from that shard's
   shipped prefix. Missing causal evidence or a cut that would undo an
   erasure stops recovery.

For a real recovery, fence every old member. Restore without `--dry-run`
into an empty data directory (only `keys/master.key` may be present).
Do not pass `--force` or allow missing keys or blobs. If installation
was interrupted, use another empty directory. Point the replacement's
configuration at the restored data and key and use a **new** backup
prefix. Run `kronik cluster init --config "$CONFIG" --shards "$COUNT" --advertise "$ADDRESS" --reason 'recover cluster'`
with the original shard count, then `kronik serve --config "$CONFIG"`.
Join fresh members normally. Do not copy back old member credentials,
reuse votes or start the old cluster. Check actor state, retained histories
and inter-shard outcomes before admitting traffic.

An unacknowledged message goes out again with its original ID. The
receiver deduplicates deliveries it remembers. A request may have
succeeded in history that never reached the bucket. For pending work
and its descendants, an unsafe effect with no surviving result returns
`outcome-unknown` instead of sending, even if this would have been the
first attempt. Reconcile with the external system before retrying.

### Restoring from the bucket

These steps are for the single-shard layout. For a multi-shard backup,
follow [Recovering a cluster](#recovering-a-cluster) instead.

For a replacement server, follow [Restoring onto a new
machine](#restoring-onto-a-new-machine). For an isolated check without a
service, use the [Restore runbook](https://github.com/G-man3207/Kronik/wiki/Restore).
In either case the daemon must not be running on the destination.

`restore` reads the bucket's log first and reports its first and last LSN.
It installs the newest snapshot the log reaches. Under `main/snapshots/`,
it considers only directories named by an LSN padded to 20 decimal digits.
It lists newer LSNs under `Skipped` without downloading anything from
those directories, including their manifests.

For directories the log reaches, a snapshot with a matching manifest
remains eligible even if the source lost `ship.json`. If the manifest's `lsn`
differs from the directory's LSN, `restore` stops with `STORAGE_CORRUPT`
before replacing any files.

Each `manifest.json` that restore reads may be at most 256 MiB. Each deployed
component may be at most 64 MiB after decompression. If either exceeds
its limit, `restore` names the object and the limit in bytes and stops
before replacing any files, even with `--force`.

#### Restoring onto a new machine

This recovers a **single node** under systemd. Install the same binary as
on the lost host, for example in `/usr/local/bin`. Keep the old host
offline, traffic blocked and the source prefix read-only. If you ran the
isolated check, stop that daemon and leave its directory alone. Restore
again from the verified backup, not from the drill's working files.

**1. Put the original key in place before `--init`.** Otherwise it can
generate a different key. These commands assume the default file key and
ordinary directories, not mounts or links. For a [KMS source](#outages-backup-and-restore)
use its service procedure instead. For an environment source, configure
`[keys] source = "env"` instead of `master_key_file` and supply the
original `KRONIK_MASTER_KEY` to the installer, restore and systemd service.

Run the blocks in one clean root shell without `KRONIK_*` overrides. Stop
on any failure. Substitute your separate key backup and the read-only S3
source. Give the shell [credentials](#shipping-to-object-storage) that
last through the restore.

```sh
set -eu
conf=/etc/kronik/kronik.toml
data=/var/lib/kronik
backup=s3://my-bucket/kronik/prod
test ! -e /etc/kronik
test ! -e "$data"
install -d -m 0755 /etc/kronik
install -m 0600 /mnt/recovery/master.key /etc/kronik/master.key
```

Create `/etc/kronik/kronik.toml` (root-owned, mode 0644). Keep the
gateway on loopback and **shipping off before the first start**. Restore
the site's other required settings, including retention, before serving
the recovered data. Do not copy back a configuration that ships to the
original prefix.

```toml
[server]
http_listen = "127.0.0.1:8080"

[keys]
master_key_file = "/etc/kronik/master.key"

[ship]
enabled = false
```

**2. Choose one service.**

- **[Nonroot service](#the-nonroot-service) (default since v0.7.0):**
  use `mode=--rootless` and `owner=kronik`. The explicit flag is necessary
  for this service on v0.6.5.
- **Root service instead (default on v0.6.5):** use `mode=--root` and
  `owner=root` in place of the first two lines below. The daemon then
  runs as root, not as the `kronik` user.

`--init` enables and starts the service. Disable it again so a reboot
cannot start it during recovery. Set aside the **whole** directory it
created: it already holds `state.db`. Restoring as root *before* installing
would leave a root installation that the nonroot service refuses to adopt
(`ROOTLESS_UNAVAILABLE`). Neither `--force` nor a recursive `chown` is
needed.

```sh
mode=--rootless
owner=kronik
if ! kronik serve --init "$mode" --config "$conf"; then
    systemctl disable --now kronik.service
    exit 1
fi
systemctl disable --now kronik.service
save=$(mktemp -d /var/lib/kronik-restore.XXXXXXXX)
mv "$data" "$save/bootstrap"
install -d -o "$owner" -g kronik -m 0700 "$data"
```

**3. Restore with the installed configuration.** Add `--endpoint` for
an S3-compatible server. For the nonroot service, restore reads the key
and S3 credentials as root, then finishes as `kronik`. A `file://` copy
must be readable by that user.

```sh
kronik restore --from "$backup" --config "$conf" --data-dir "$data"
```

Check `Log last LSN` against the [backup record](https://github.com/G-man3207/Kronik/wiki/Backup).
Stop on a mismatch or a [skipped snapshot](#missing-or-overlapping-log-segments).
Set `lsn` to that verified decimal LSN, **not** the snapshot LSN. Use the
unit, not the foreground `serve` command printed by restore:

```sh
systemctl start kronik.service
```

**4. Check the service while shipping is still off.** Wait for the local
socket to answer. Compare before sending even a test request to the gateway.

```sh
local_api() { kronik --socket /run/kronik/api.sock --json "$@"; }
local_api integrity --through "${lsn:?set lsn to the verified Log last LSN}"
local_api audit show --from "$((lsn + 1))"
```

Require the recorded `log_first_lsn`, `log_hash` and `state_hash`, the
requested `through_lsn` and no missing keys. On a quiet node the only
additional record is the `restore` audit event at `lsn + 1`. Check known
actor data too. On any discrepancy, stop the unit and investigate with
the backup intact. `--through` limits the log hash, not the current state:
timers and queued work can run even with traffic blocked.

**5. Resume shipping to a new, empty prefix.** Only after the checks
pass, give the unit [shipping credentials](#shipping-to-object-storage)
for the new path, not write access to the old one. Set `[ship] url` to
that path (for example `s3://my-bucket/kronik/recovered`), set `endpoint`
if needed, then set `enabled = true`. Restore the intended gateway and
TLS settings while traffic is still blocked.

```sh
systemctl restart kronik.service
systemctl enable kronik.service
systemctl is-enabled kronik.service
systemctl is-active kronik.service
```

Once the socket answers again:

```sh
local_api snapshot create --reason "first backup after recovery"
local_api snapshot list
```

Wait for that snapshot to show `shipped: true` and check its manifest
at the new path before reopening traffic. Protect the old backup and
`$save` under your retention and erasure policy.

#### Missing or overlapping log segments

A `Skipped` line (`snapshots_skipped` in the JSON) means that the bucket is
incomplete: it may hold less than the source acknowledged, and the restored
node has nothing after `Log last LSN`. Do not restore the same bucket
again. Nothing is added to it by restoring it, and a source that goes on
shipping to it uploads its newer segments but none that the bucket has
lost: the next restore then refuses the gap. When the log reaches no
snapshot at all, or has a gap or an overlap, restore refuses and writes
nothing, also with `--force`. Put missing segment objects back from a copy
of the bucket. For an overlap, or if you cannot replace missing segments,
ship to a fresh path if the source or its data directory is still there:

1. Stop the source's daemon.
2. Move `ship.json` and every `ship-blobs.db*` out of its data directory.
   They record what the old path has. With them in place, the daemon does
   not upload that again, and the fresh path cannot be restored.
3. Set `[ship] url` to a path that holds nothing, and start the daemon.
4. Wait until `kronik snapshot list` shows its newest snapshot as shipped,
   and restore from the new path.

The node then deletes nothing from the old path, neither what retention
removes nor an erased subject's blobs: delete that path once the new one
has been restored. If the source is gone, what is not in the bucket is lost,
unless another copy of it has the missing segments.

The error `a segment starts at lsn 74, expected 62` says that the records from
62 to 73 are missing: the object `main/segments/00000000000000000062.seg.zst`
and any others before `00000000000000000074.seg.zst`. When the segment starts
below the LSN expected, two segments overlap instead. In a single-shard
cluster, each leader ships the segments it cut itself, so a change of leader
can leave overlaps in the bucket. Restore refuses gaps and overlaps. A
node with such a log answers reads with `SECRET_UNAVAILABLE`, if it starts.

If the source is gone as well, make a copy of the bucket and remove the broken
part of the log from the copy's `main/segments/`. Compare the LSN where the
segment starts with that of the newest snapshot the log reaches (a directory
with a `manifest.json` under `main/snapshots/`):

- If it is at most one higher, keep the newest segment that starts at most
  one above the snapshot's LSN, and all later ones. Delete the earlier ones.
  The node restored from the copy has the whole state, but no history from
  before that segment.
- If it is higher still, delete that segment and all later ones. The node
  restored from the copy ends right before the break.

Set that node's `[ship] url` to a fresh path before it starts. The old path
keeps its break, so what the node shipped there could not be restored.

#### Restore options and interrupted installs

`--endpoint` is the same URL as `[ship] endpoint` when the bucket is not
AWS. Restore writes no log record, so it takes no `--reason`.

For the single-shard layout, `--dry-run` checks only that the bucket can
be listed. It reads no manifest, chooses no snapshot and writes nothing,
not even a missing `file://` directory.

For a multi-shard backup, point `--from` at the prefix containing
`cluster.json`. `--dry-run` downloads and verifies every shard in temporary
storage, so allow room for **all shards at once**. It computes a consistent
recovery point but does not install it. See [Recovering a
cluster](#recovering-a-cluster) for the key and destination requirements.

Only a single-shard restore accepts `--force` to replace an existing
`state.db`. Each staged file is fsynced before it is renamed into place;
a failure before that leaves the previous file. A forced restore replaces
the branch's snapshots as a whole, keeping only the ones it downloaded.
A live directory (the log, the actor databases, the
branch's snapshots, the blob store) is moved aside into `<data-dir>/.restore/previous`
before the staged one takes its name, and is deleted with `.restore` only
after that: a failure puts it back, and after a kill the next restore puts it
back before it deletes `.restore`. An interrupt after the log has moved
and before the new `state.db` is in place leaves that previous file beside the new log: do
not start the daemon, and run the restore again with `--force`. The hint of
a failed restore's I/O error says which case it is: before the new log has
its name, nothing was replaced and a node that served the directory can be
started again; after it, the previous copy of each replaced tree went with
`.restore`, so do not start the daemon and run the restore again; only when
a tree could not be put back does it name `.restore/previous`.

Forks, previews, proposals and their diffs are local, not shipped. When
restoring `main` into a used directory, even with `--force`, restore moves
them to a new private `<data-dir>/pre-restore-forks-<number>/` and prints
the path on stderr. A dry run or a failed backup check leaves them in place.
On the restored node, `kronik proposals list` shows only proposals made
after the restore, and an earlier ID answers `PROPOSAL_NOT_FOUND`.
Deployments and approvals in the recovered log remain history, each
approval with the hash of the diff it was given for (`diff_hash`).

Treat the files set aside as sensitive backups. They are outside the
daemon's retention and erasure passes. Keep them only as long as needed;
do not copy them back into `branches/`. Propose again against the restored
history. To keep the old installation intact, stop it and restore into a
new, empty `--data-dir` without `--force`. Supply the original master key
for file/env sources before restore; KMS sources install the shipped
wrapped key and unwrap it using the supplied configuration. For a service,
follow [Restoring onto a new machine](#restoring-onto-a-new-machine) from
the start. For a foreground check, run `kronik serve` as the directory's
owner with the same configuration and `--data-dir`.

A built-in secret's value is in the bucket only inside a snapshot: the log
records each version's name, number and keyed hash, never the value. So a
node that ships takes a snapshot after each `kronik secret set`, and the
shipper sends it within a round (10 s). If the source machine is lost
before then, the restored node's log records a version whose value it does
not have. Every read that scrubs then answers 503 `SECRET_UNAVAILABLE`, and
the daemon log repeats `secret rebuild failed` with `failed_version` naming
the version, `on file: the retained file value cannot be read`. Neither
`secret set` nor `secret delete` repairs that (#979). If you still have the
value, give it back to the node, with an admin token:

```sh
printf %s "$VALUE" | kronik secret restore api-key --version 3 \
  --reason "lost with the old host"
```

The version is the `N` of `failed_version` (`api-key@v3`). The node checks
the value against the version's keyed hash in the log, so only the exact
value is accepted, never a substitute, and it accepts one only for a version
whose value it lacks. It writes the value to `keys/secrets.db` (deleted, if a
`secret delete` came after it), rebuilds the inventory and answers whether
the inventory is complete; the reads come back without a restart. While
`inventory_complete` is `false`, the log names the next missing version.
Each attempt is an audit event, `secret.restore` or `secret.restore.failed`,
whose reason is withheld while the inventory cannot be certified; a dry run
checks the version, not the value
([ADR 0177](../adr/0177-restore-a-secret-versions-value.md)).
Without the value nothing repairs the node, so after changing a secret on a
node you may have to restore, check that `kronik snapshot list` shows yes
for a snapshot taken after the change. A version of a linked secret
recorded after the newest shipped snapshot has no scrub-only copy on the
restored node: the node fetches it from its backend, and `kronik secret
restore` repairs it the same
way when the backend no longer serves it (see [Secrets that an external
backend no longer serves](#secrets-that-an-external-backend-no-longer-serves)).
Recording such a version takes no snapshot, so its copy reaches the bucket
with the next one. In a checkout,
`demo/vps-restore.sh` does this with two directories of one machine and one
bucket (`scripts/s3.sh demo/vps-restore.sh` uses a local S3 server, moto's,
in Docker). With `--hosts SOURCE RESTORED` it does it on two machines that
it reaches by SSH, with a bucket that both reach: it keeps the source's
hashes and its master key, kills the source's daemon and deletes its
directory, restores on the other machine, and compares the state, the log
and reads of the history that replace a secret's values
(`demo/vps-restore.sh --help`).

**Starts that replay a long stretch of the log, up to v0.0.8.** A start
that replays 8,192 or more records in one
go uses a bulk replay: after a restore, after `state.db` was moved away or
lost, or when `state.db` is that far behind the log. Up to v0.0.8, such a
start could re-run turns that had already finished, when a turn's first
and last records fell in different segments or replay batches. The re-run
sent an idempotency-keyed or replay-safe request again, recorded an unsafe
one as `EFFECT_OUTCOME_UNKNOWN` (a dead letter), and applied the turn's
writes and messages a second time. If you restored or rebuilt `state.db`
with such a binary, look in that start's daemon log for `re-running an
unfinished turn` lines; each names an actor and an execution id. For each,
`kronik history <actor>` shows whether that turn ended twice, and
`kronik dead-letters list` shows outcome-unknown dead letters from that
start.

## Blobs

Large bodies travel as blobs. Examples are an upload of hundreds of
megabytes, a fetched document, or an image an actor renders. A blob is a
file of the node's blob store, `<data_dir>/blobs`, kept apart from the log.
A log record names it by its identity, `b3:<hex>` (BLAKE3 of the content),
or `b3s:<hex>` for a subject's blob (keyed per subject; see
[the privacy guide](https://github.com/G-man3207/Kronik/wiki/Privacy)), together with its size. The bytes are
written once and never change; the daemon's memory stays flat whatever
their size.

### Which bodies become blobs

Only kinds whose code imports `kronik:actor/blobs` (the SDKs' blob API)
get blobs. Every other kind works as before. For those kinds, the kind's
limits (`kronik limits set <kind> ...`) decide:

| Flag | Default | What |
| --- | --- | --- |
| `--blob-threshold` | 1 MiB | A gateway request or an HTTP or HTTPS response above this becomes a blob; `foreign://` bodies stay inline. Never above the message size |
| `--upload-size` | 64 MiB | The largest request body. Above it the gateway answers 413 `PAYLOAD_TOO_LARGE`, at once when `Content-Length` says so |
| `--effect-response-size` | as before | The largest `fetch` response, blob or not |
| `--blob-size-per-actor` | 1 GiB | What one actor may keep alive, and what one turn may write ([below](#holds-and-the-quota)) |

An upload streams into the store as it arrives. It may pause at most 30
seconds between bytes, and once `[gateway] upload_rate_grace` (30 s) has
passed it must average `upload_min_rate` (8 KiB/s) over `upload_rate_window`
(30 s), else it ends with `408 UPLOAD_TOO_SLOW`; there is no limit on the
whole body's time. A repeat with the same key in the configured header while
the request runs or its answer is saved is only hashed, not stored again. A
preview's uploads, and the blobs its turns write, go to the preview fork's
space, `<data_dir>/branches/<fork>/blobs`, up to `[fork] preview_blob_bytes`
(256 MiB; past it `409 PREVIEW_FULL`), and are deleted with it.

### Holds and the quota

A turn can use a blob in three cases:
- it received a reference: the upload, a `fetch` response, a message's
  `blobs`, a timer's, a call's reply;
- it created the blob;
- its actor holds the blob.

A hash learned some other way, as text in a message or a value in state,
is not a reference: using it fails with `BLOB_NOT_HELD`. An actor takes a
hold with `blobs.retain` (or `blobs.put`, which stores bytes and holds
them) and lets it go with `blobs.release`. Holds change only when the turn
commits.

`--blob-size-per-actor` bounds the bytes one actor keeps alive: the
distinct blobs it holds, and those of its timers, of the messages and
compensations it sent while they wait, and of the dead letters of its
messages and timers, each blob once. A blob that two actors keep counts for
each. `kronik actors inspect <kind/key>` shows the count and bytes
(`blobs`), and `kronik blobs list --actor <kind/key>` lists what it holds.
A `retain` or `put` that would pass the quota answers `quota-exceeded` to
the guest. The SDKs
raise `BLOB_QUOTA_EXCEEDED`, and the turn goes on without the hold. The
same number bounds what one turn writes into blobs. Raise it for a kind
that keeps originals:

```sh
kronik limits set media --blob-size-per-actor 4Gi --reason "media keeps originals"
```

### What keeps a blob

A blob's file stays as long as something keeps it:
- a hold;
- a queued message, a scheduled timer, a dead letter not yet resent;
- a saved idempotent response, until its key expires (`[gateway]
  idempotency_ttl`);
- a call's saved outcome;
- a turn that is running, and the effects it has recorded;
- a log record within retention (`[retention] history`);
- a snapshot;
- a fork;
- a lease.

Leases are what the daemon is using right now: uploads, streamed answers,
running turns and replays. A replay leases everything from its fork point
on. A lease ends after `[blobs] lease_ttl` (5 minutes) unless it is
renewed; the daemon renews the leases it holds while it uses them. Nothing
else keeps a blob, and no actor or operator deletes one directly, except
that erasing a subject deletes its blobs' files whatever keeps them (see
[the privacy guide](https://github.com/G-man3207/Kronik/wiki/Privacy#blobs)).

`kronik blobs inspect <hash>` lists what keeps one blob (MCP `inspect_blob`
answers the same). `kronik blobs status` shows the store as a whole:
- how many blobs records and state reference, and their bytes;
- the floor: records at or after it keep their blobs;
- the leases;
- free disk and the reserve;
- the collector's last pass.

```sh
kronik blobs status
kronik blobs inspect b3:4f1c09ab77e9d0c3b2a1f0e9d8c7b6a5f4e3d2c1b0a9f8e7d6c5b4a3f2e1d0c9
kronik blobs get b3:4f1c09ab77e9d0c3b2a1f0e9d8c7b6a5f4e3d2c1b0a9f8e7d6c5b4a3f2e1d0c9 -o report.pdf
```

`kronik blobs get` needs `pii:read` for a subject's blob. Its bytes pass
through the secret output matcher like every answer of the daemon.

### Collection

The collector deletes the files that nothing keeps. It runs after every
retention pass and every `[blobs] gc_interval` (an hour; `"0s"` leaves only
the retention passes and `kronik blobs gc`). A pass deletes a file only if
the previous pass also found it without a root, so a file goes within two
passes after its last root does. A blob's bytes therefore last about
`[retention] history`, plus the time until a snapshot lets compaction drop
its records, plus up to two collector intervals.

```sh
kronik blobs gc --dry-run                                  # what has no root now, and why
kronik blobs gc --reason "free the disk after the import"  # a pass now
kronik blobs gc --reason "..." --immediate                 # delete everything without a root at once
```

The dry run names a reason for each file:
- `loose`: no record ever referenced it. Examples are a turn that failed or
  did not keep what it wrote, an upload whose turn never ran, and a crash
  before a commit.
- `released`: its last holder released it, and the record that did is
  below the floor now.
- `out-of-retention`: its last record is below the floor, and nothing in
  the state keeps it.
- `erased`: its subject was erased.

`--immediate` skips the second pass's grace. It stays safe, because leases
and running turns keep what they use. If the collector cannot list the
local snapshots or forks, read a snapshot manifest or verify the blob
roots, it stops before sweeping blobs, even with `--immediate`. A malformed
fork `blobs.roots` or a missing or damaged `blobs.idx` declared by a snapshot
is `STORAGE_CORRUPT`. Snapshots without blob roots need no index. Check the
reported path and recover damaged files from an intact copy before retrying
with `--dry-run`.

An operator's pass records `blobs.gc` before deleting anything. If the
pass fails, `blobs.gc.failed` records the error code. Revoking the caller's
access stops further deletions; a deletion already admitted can finish.
Run `kronik blobs gc --dry-run` to see what remains.

The metrics:
- `kronik_blob_objects` and `kronik_blob_bytes`: what the store holds;
- `kronik_blob_gc_candidates`: what the next pass deletes;
- `kronik_blob_gc_deleted_total`, `kronik_blob_gc_freed_bytes_total` and
  `kronik_blob_gc_runs_total`;
- `kronik_blob_gc_duration_seconds`;
- `kronik_blob_leases`;
- `kronik_blob_written_bytes_total{source}` (`guest`, `upload`, `effect`)
  and `kronik_blob_read_bytes_total{reader}`: the traffic.

To reclaim space sooner:
- shorten `[retention] history` and `[retention] snapshots_kept`;
- delete forks that are no longer needed;
- release what actors no longer need;
- then run a pass.

### Disk space

Size the volume for the sum of these:
- what actors hold;
- the blobs of the records within retention: the upload and fetch traffic
  of `[retention] history`, which `kronik_blob_written_bytes_total` shows;
- what snapshots, forks and saved responses keep beyond that;
- up to two collector intervals of deleted traffic;
- the reserve.

On disk, a file is its content, plus a 512-byte header, plus 4 bytes per
64 KiB frame, or 16 bytes per frame when sealed.

`[blobs] disk_reserve` keeps free space for the rest of the node. It
defaults to twice `[log] disk_reserve` (`"2x"`, or a size). The daemon reads
free space every second and subtracts each frame it writes in between.
Below the reserve, uploads that would become blobs get 503 `BLOB_STORE_FULL`.
A turn whose blob write hits the reserve runs again later, backing off
from 100 ms to 30 s (`kronik_blob_turn_retries_total`).

`kronik_blob_store_below_reserve` is 1 meanwhile, and `/v1/health` and
`/healthz` say `"blobs_low_disk": true`. Turns without blobs are not affected.

If the file system fills up between readings, an upload can also get
`BLOB_STORE_FULL` before the low-disk flag changes. The message names the
failed operation and the file system error. Free space on the volume that
holds the blobs; lowering the reserve cannot help a full file system.

If five attempts in a row each start with room above the reserve and
still fill the store, the worker stops retrying and returns
`BLOB_STORE_FULL`. No `TurnRecord` is written. A mailbox message or timer
stays queued. For a request, check the error message.

- If the turn was not recorded, retry the request after making room.
- If the turn is open, its `TurnBegin` is already in the log. Do not resend
  the request. Make room and restart the node. It runs the open turn again
  with its recorded effects before that actor's later inputs.

Memory does not grow with a blob's size. In the M25 acceptance a 300 MB
upload, a 40 MB fetch and a 1 GB response each raised the release build's
peak RSS by less than 2 MiB
([performance](../perf.md#streaming-bodies-and-blobs-m25)).

### Failures

- **An I/O failure of the blob store** (a failed write, sync or rename)
  stops the daemon, as a log failure does. The restart runs the open turns
  again.
- **`BLOB_MISSING`** means a record or the state references a blob whose
  file is gone, which should never happen. Its causes are a file removed
  by hand, a disk that lost it, or a restore with `--allow-missing-blobs`.
  In a cluster, another member may still have the file
  (`kronik explain BLOB_MISSING`).
  `kronik_blob_missing_total` counts it, and shipping goes on without it
  (below). `kronik blobs inspect <hash> --verify` checks a file whole.

### Shipping and restoring blobs

With [shipping](#shipping-to-object-storage) on, blobs go to the bucket
too, as `<prefix>/blobs/<2 hex>/<name>`. Each object holds the file's bytes
as stored: sealed blobs stay sealed, and the shipper does not compress
them. Files above 8 MiB go up as multipart uploads, read from disk part by
part.

A round uploads every blob a segment or snapshot references before that
segment or snapshot, so the bucket never holds a record whose blob the node
has and did not upload. A blob whose file the node has lost (above) does
not stop the round: its reference ships without it, as the node holds it,
and the shipper records it in `ship-blobs.db` and in
`kronik_blob_missing_total`, logs it once, and uploads it if a later round
finds the file again ([ADR 0122](../adr/0122-shipping-and-restoring-blobs.md),
amended). A blob of an erased subject is never uploaded. A blob's object is
deleted only after its local file has been collected, at the end of a
round, after the segments and snapshots that referenced it have left the
bucket.

Shipping and restore check each snapshot's `blobs.idx` against its manifest
(size, BLAKE3 and number of blob IDs). An invalid index stops the round
before it deletes remote blobs. `--allow-missing-blobs` does not allow a
damaged index: without it, restore cannot tell which blobs are needed.

`<data_dir>/ship-blobs.db` records what was uploaded. If it is lost, the
next rounds ask the bucket before uploading again, and take an object
already there only when its header's digest matches the file. A blob that `kronik
privacy reseal` sealed in place replaces its plain object in the next
round. `kronik_blob_ship_pending` counts the blobs not yet uploaded.

`kronik restore` checks the size the bucket reports for each blob the
snapshot or log references. Before creating a staged file, it rejects an
object larger than a sealed file for that many plaintext bytes. It also
rejects a reference whose file length would overflow. For each downloaded
blob it checks the header, size, body digest, frames and identity before
installing anything, using the subject's key for a subject's blob.
Blobs of erased subjects are not downloaded. A blob missing from the
bucket, or one that fails its check, fails the restore with `BLOB_MISSING`,
and nothing is installed. With `--allow-missing-blobs`, restore lists those
blobs in `blobs.missing` and installs the rest. The node answers
`BLOB_MISSING` for the listed blobs. `blobs.restored` and `blobs.bytes`
count only installed blobs and their plaintext bytes. `blobs.erased`
counts blobs of erased subjects separately.

## Upgrading to a new release

Each release has its own engine version, `kronik-<version>+wasmtime-<version>`
(`kronik --version` prints it). Even a patch release changes the engine.

### Cluster members

`kronik upgrade roll` (M19,
[ADR 0212](../adr/0212-roll-an-engine-change-member-by-member.md)) changes
the binary of every member, one at a time, and rolls back if a check or a
health check fails. It needs:

- every member installed by `kronik serve --init`, running as
  `kronik.service` from the same path on every host, with its configuration
  at the same path;
- the new binary copied to one path on every member's host, for example
  `/usr/local/lib/kronik/kronik-<version>`;
- on the member where you run the roll, root's ssh to every other member's
  host, at the host of the address it advertises, without a password and
  with the host's key known (`ssh <host> true` as root must succeed);
- a healthy cluster: every member answers and none is drained, and every
  shard has a leader with every voter caught up.

Look at the plan first, then roll:

```sh
sudo kronik upgrade roll --binary /usr/local/lib/kronik/kronik-0.8.0 \
  --reason "upgrade to 0.8.0" --dry-run
sudo kronik upgrade roll --binary /usr/local/lib/kronik/kronik-0.8.0 \
  --reason "upgrade to 0.8.0"
```

The roll takes the members in the order of their ids, the member that leads
shard 0 last. It drains each one, runs `kronik upgrade check` with the new
binary on it, installs that binary in place of the old one, which it keeps
as `<binary>.before-roll`, restarts the service, waits for the member and
every shard to be healthy, and ends the drain, before it begins the next
member. A check that does not pass, or a member that is not healthy within
three minutes, stops the roll. The roll then puts back the old binary on the
members it switched, the last first, by the same steps, after the members
still on the old engine have checked the shards that switched, and exits 1
with the failure. If the new daemon fails to start on the host running the
roll, the command can still confirm the drain with the other members. It
must find a leader for every shard and verify the restored daemon's health
before it ends the drain. The [CLI reference](../reference/cli.md#kronik-upgrade-roll)
has the details.

If the rollback also fails, the roll stops and lists each member's engine
and drain state. `unverified` means the roll attempted a switch but did not
confirm the running engine. The switch may not have started, or it may have
stopped the service or replaced its binary. **Keep the member drained.**

1. Restore access to the host. Check `systemctl status kronik` and
   `journalctl -u kronik`. If the service is down, there is no running
   engine to query. Use `systemctl cat kronik` to find the executable and
   configuration. `--version` identifies a file, not a running daemon.
   Do not assume `.before-roll` was saved by this roll.
2. If the service is down, run `upgrade check` on this member with the
   binary you intend to run, even when going back. Only after it passes,
   install that binary at the service path if necessary, then run
   `systemctl reset-failed kronik` and `systemctl start kronik`.
3. On **that member**, run `kronik cluster status` with the roll's
   `--config`. Read `engine_version` in the `members[]` row whose
   `member_id` equals `local_member_id`. Other members cannot report it.
4. Once the engine is correct and the member has caught up on every shard,
   end its drain with `kronik node drain <member> --end --reason "..."`.
   When all members are healthy and no drains remain, retry the roll with
   the intended binary (members already on it are skipped), or continue
   by hand as below.

What the roll and the steps below rely on is the admission of an engine by
each shard
([ADR 0203](../adr/0203-each-shard-admits-an-engine-on-its-own-check.md)).

On a member of a cluster of several shards, `kronik upgrade check` replays
the member's copy of every shard and writes one report for each:
`<data-dir>/upgrade/<engine>.json` for shard 0 and
`<data-dir>/shards/<shard>/upgrade/<engine>.json` for the others. It prints
one line for each shard, and `--json` has them in `shards`. The command
exits 0 only when no shard has a verified difference. A shard whose check
cannot run fails the command. A shard that has no log on this member yet is
listed as not checked (`shards_without_log`) and gets no report.

A shard's check replays that shard's own log. A message or a call that an
actor of another shard sent is replayed from its recording, and counts
among the root inputs. A call to an actor of another shard gets its
recorded answer. The other shard's own check replays the turn it ran.

A member checks the shards it follows as well as those it leads. Only a
shard's leader keeps the shard's `state.db`, so on a member that follows
the shard the check starts from the newest snapshot it holds of it. While
the shard's log has an erasure newer than all of those snapshots, the check
replays the log from its first record instead; once retention has deleted
that record, the check of that shard fails as outside retention until the
member has fetched the leader's snapshot after the erasure, which it does
on its own.

A report is local to the member that ran the check, and is of one shard
and one log: it names the shard, and the record that it replayed through.
It is not replicated. Do not copy it to another member or another shard:
the start refuses a report of another shard or of another log.

Each shard's node starts on its own report. When a member comes to lead a
shard whose history another engine wrote, it needs the passing report of
that shard for that pair of engines. It then writes an `EngineUpgrade`
record into that shard's log, before the shard's first turn on the new
engine. Without the report:

- on shard 0 the member stops with `ENGINE_VERSION_MISMATCH`, as a single
  node does;
- on another shard the member logs `ENGINE_VERSION_MISMATCH` with the
  shard and the command to run, gives the shard's leadership up and goes
  on with its other shards. It asks again each time it leads the shard. Run
  the check, which may run while the daemon does, and the member takes the
  report then, without a restart. Until a member leads the shard on its
  engine, requests for the shard's actors answer 503.

A shard that has switched can be led only by members on the new engine. A
member on the old binary refuses it in the same way, and one that is
elected to a switched shard 0 stops. So until every member runs the new
binary, a switched shard has fewer members that can lead it. A member that
has refused a shard above 0 does not take it when its leader hands it over,
so the shard stays with that leader. It takes such a shard again once a
check run after the refusal has written its report, and an election still
gives it the shard when no other member can lead it.

A report allows one change of engines. Once a shard's log holds an engine
change after the record that a report replayed through, the start refuses
that report. So going back needs the old binary's own check of every
shard, run after the change, and a report that is left from an earlier
change allows nothing.

To change the members' binary by hand, as the roll does, take one member at
a time, and the member that leads shard 0 (`metadata.leader_member_id` in
`kronik cluster status`) last, so that shard 0 stays on the old engine while
a member on the old binary could be elected to it:

1. `kronik node drain <member> --reason "..."`: a drained member is given no
   shard, so it refuses none while its binary changes (see [Maintenance of
   one member](#maintenance-of-one-member)).
2. Stage, check and switch the binary on that member as in steps 1 and 2
   of [Single node](#single-node). The check must pass for every shard
   before you replace the service executable.
3. Restart the member, and end its drain with `kronik node drain <member>
   --end --reason "..."` once it follows every shard.
4. `kronik cluster status` shows who leads each shard. A shard that comes to
   the member is switched there: its log says `engine upgrade` with the two
   engines.

The check covers the log through the record it names. The turns that the
old engine runs between the check and the switch are not replayed, as on
a single node; the `EngineUpgrade` record names where the check ended
(`checked_through_lsn`). A report stops being its log's when that record
changes or goes: an erasure or `kronik privacy reseal` rewrote it,
retention deleted it, or a new leader replaced the end of this member's
copy. The refusal says which, and the check has to run again.

With `--shards 1` the cluster has one shard, and the check and the start
are a single node's, on shard 0's leader.

### Single node

The new binary must check data written by another engine before it can
serve it. Without a passing check, startup stops with `ENGINE_VERSION_MISMATCH`
before serving anything. No data is lost, but on data from v0.3.0 or older
the database tables have already changed (see [Upgrading from v0.3.0 or
older](#upgrading-from-v030-or-older)).

Keep a [backup](https://github.com/G-man3207/Kronik/wiki/Upgrade#procedure)
that the new release cannot write to. Check `systemctl cat kronik.service`
for the executable and configuration it actually uses. The steps below
assume the default paths and a regular file at `/usr/local/bin/kronik`.
Run them in order in one root shell, stopping on any failure.

**1. Stage the signed release.** Get the standalone `install.sh` from the
[exact release you trust](https://github.com/G-man3207/Kronik/wiki/Installing)
and run it from its directory. Leave the old daemon running. Without
`KRONIK_INSTALL_DIR` the installer would replace the executable systemd
uses on the next restart, even if the check then failed.

```sh
bin=/usr/local/bin
conf=/etc/kronik/kronik.toml
stage=$(mktemp -d "$bin/.kronik-upgrade.XXXXXXXX") &&
  echo "Upgrade directory: $stage" &&
  KRONIK_INSTALL_DIR="$stage" KRONIK_INSTALL_RUNSC=no sh ./install.sh &&
  "$stage/kronik" --version
```

**2. Check and switch.** Confirm the version. Use the service's data
directory and [key source](#the-master-key): if the unit overrides the
configuration, add the matching `--data-dir` or `--master-key-file` to the
check (for `LoadCredential=`, use the source file). Supply any environment
key or KMS credentials to the check as well. Choose a window that covers
real traffic. Do not use `--dry-run`: the start needs the report.
The report covers completed work. Messages still queued are not run
early. If a caller is still running after its callee committed, the
checked prefix ends before that call. Run the check again after the
caller finishes to include the rest.

```sh
"$stage/kronik" upgrade check --window 6h --config "$conf" &&
  ln "$bin/kronik" "$stage/kronik.previous" &&
  cp -a "$stage/kronik-licenses" "$bin/" &&
  mv -fT "$stage/kronik" "$bin/kronik"
```

If the check fails or is interrupted, **stop**. The service path still
names the old binary, even after a reboot. Otherwise the commands keep
the old binary at `$stage/kronik.previous` and rename the checked file
over the service executable on the same filesystem. Do not run the
installer again.

**3. Restart only after the switch succeeds.** Run `systemctl restart
kronik.service`. Once the API answers, check that `engine` in
`curl -fsS --unix-socket /run/kronik/api.sock http://localhost/v1/health`
matches the candidate's `--version`. The first start writes an
`EngineUpgrade` record to the log and compiles every deployed component
again for the new engine, so it takes longer than usual. The old engine's
compiled code stays in `<data-dir>/code/` (`*.<old engine>.cwasm`); delete
those files once the new binary runs.

The check replays the last `--window` of logical time with the new engine
and the same code. It reads the data directory, its privacy keystore and
the same key-source configuration as `kronik serve`. A KMS-backed check
needs the provider and its credentials, even while the old daemon keeps
running. A diff with no verified difference writes
`<data-dir>/upgrade/<engine>.json` and exits 0. A diff with a verified
difference writes that report and the diff next
to it (`<engine>.diff.json`) and exits 1 with `ENGINE_UPGRADE_DIVERGED`:
keep the current binary. `--dry-run` prints the result and writes neither
file. A bad window or a directory with no log is `BAD_REQUEST`.

If a subject was **erased**, the turn that read it is **unverifiable**: the
erased values cannot be opened again, so the replay cannot be compared with the
recording the way other turns are. v0.5.0 and later say so instead of calling it a
difference. So is every turn the erased data reached: one an unverifiable turn sent
a message, call or timer that production did not send the same way, one that read
state such a turn left different (or that production wrote in a turn the replay
could not run), one that used an actor's SQL database while it lacked the erased
subject's rows production still had (until that subject's erasure, which deletes
them on both sides), and a production turn missing below an unverifiable one
([ADR 0109](../adr/0109-erased-input-is-unverifiable.md)). A turn that only
*wrote* a value of a subject erased later is not unverifiable: it is compared
like any other, without that subject's values. A state key that turns read and
write back stays unverified to the end of the window once an unverifiable turn
left it different, so every later reader of it is unverifiable too. The
check serves such a turn's effects from their recording, counts the turns, and
passes when nothing else differs; the line under the verdict reads `Unverifiable
N turns met erased data and were not verified` (`0 turns` when none did) and
the same count is in `--json` as `unverifiable`. A diverging report
from v0.5.0 therefore means a real change (or an unreadable recording), and
`serve` starts from it as from any other passing report. The count is also how many
turns the upgrade did not verify: look at the diff when it is non-zero, and re-run the
check with a window that starts after them if you want a fully verified tail.

On **v0.4.1 and older** the same directory diverges for a reason that is not a
behaviour change: the erased turn's sealed request can no longer be opened, so a
replay produces a failed turn where the recorded turn succeeded. The fork point is
chosen from the **root inputs**, not from snapshots: `snapshot create` does not move
it, and on an idle node no window value ages the erased turn out. Make one new turn
after the erasure, then run the check with `--window` shorter than the time since
that erasure (for example `--window 1m`), and let that report be the last one written
- `serve` reads the last report, not the newest check. v0.5.0 records the erased
turn as unverifiable instead.

The check also asks the question the start asks of the data directory: the
databases (`state.db` and the actor databases) must be reached by the log
that retention kept. It prints a note when the start will repair that by
installing a snapshot, and stops with `STORAGE_CORRUPT` and the start's own
message when it cannot ([A start that stops at the log's
start](#a-start-that-stops-at-the-logs-start)). An actor database a running
daemon holds is read from a private temporary copy of that file and its WAL,
without taking the lock; the copy is deleted after the read. If it cannot be
read, the check does not pass. Run it before every restart after an upgrade.

After the restart the data is the new engine's. Going back to the old
binary is the same procedure the other way: its own `kronik upgrade check`
first. That works between builds that write the same kinds of record; v0.3.0
could not start on data that a newer build had served (see [Upgrading from
v0.3.0 or older](#upgrading-from-v030-or-older)). A restore from a bucket that
an older binary shipped also needs the check before the restored directory's
first start.

### Upgrading from v0.7.0

Wasmtime stays at 50.0.5 but the engine changes to
`kronik-0.7.1+wasmtime-50.0.5`. Follow the [single-node
procedure](#single-node) or, for a cluster, use
[`kronik upgrade roll`](#cluster-members). Before either:

- Keep a backup from before the first start. The [SQL file
  migration](#sql-actor-files-from-v070-and-earlier) is automatic and
  v0.7.0 cannot read the new names. Do not rely on switching binaries
  back after conversion. For a cluster, keep copies of **every member**:
  in v0.7.0 and v0.7.1 the bucket covers only shard 0.
- Check that `[retention] snapshot_interval` is positive and `[gateway]
  idempotency_header` is a valid HTTP header name. Invalid settings now
  stop startup. Replace policies larger than 64 KiB or with more than
  64 rules and guards combined before upgrading.
- If browsers open WebSockets from a different host or port, list the
  trusted page origins in `[gateway] websocket_origins` on the new
  version. A reverse proxy should preserve the original `Host` and
  `Origin`. See [WebSocket security](security.md#websocket-and-sse-connections).

### SQL actor files from v0.7.0 and earlier

The first start automatically moves each SQL actor's database to a file
named by the full hash of `kind/key`. Allow time for a checkpoint of each
old database. Do not rename the files by hand: committed rows may still
be in their write-ahead logs. An interrupted migration resumes on restart.
Existing snapshots and backups remain readable without conversion.

If two actors already share a file, Kronik stops rather than give either
actor the other's rows. Restore a backup from before they shared it.
An older binary does not know the new names. To go back, use the backup
taken before the upgrade, not the converted data directory.

### Upgrading from v0.6.5

v0.7.0 changes the engine from `kronik-0.6.5+wasmtime-50.0.3` to
`kronik-0.7.0+wasmtime-50.0.5`: Wasmtime moves to 50.0.5 for its security
fixes. So the data of v0.6.5 needs the procedure above: `kronik upgrade
check` with the new binary, then the restart. It was drilled with a release
build of `0.7.0-dev` on a node in a scratch directory whose data the
published v0.6.5 binary had written with privacy mode on: turns of each
kind, a key-backed effect, a message between actors, SQL actors, blobs,
WebSocket and SSE connections, a snapshot, two subjects, idempotency keys,
pending timers, a fork with a replay and an evaluated proposal. A start
before the check stopped with `ENGINE_VERSION_MISMATCH`. The check passed
with 49 root inputs and 54 turns, none of them unverifiable. The first start
appended one `engine.upgrade` and the second none; the log's hash through
v0.6.5's last record and the state hash were unchanged; isolated and
continuous replays of the 49 root inputs showed no change; retried
idempotency keys got their saved responses; and a timer that v0.6.5 had
scheduled fired. The v0.7.0 release build passed the same drill
([#2406](https://github.com/G-man3207/Kronik/issues/2406)): the check covered
LSN 12 through 90 with 49 root inputs and 54 turns, none unverifiable, and an
erasure removed the values that v0.6.5 had written for one subject.

- **The service stays as it is.** An upgrade replaces the binary and does
  not run `serve --init`, so a root service that v0.6.5 or older installed
  keeps running as root. From 0.7.0, `serve --init` installs the [nonroot
  service](#the-nonroot-service). Rerun or repair a root installation with
  `kronik serve --init --root`: a plain `--init` refuses it with
  `ROOTLESS_UNAVAILABLE` before it changes anything. [Moving between the two
  installations](#moving-between-the-two-installations) says how to move.
- **The configuration.** A `kronik.toml` of v0.6.5 stays valid, but a start
  now refuses, and names, a zero `[blobs] lease_ttl`, a zero `[log]
  segment_max_mb` or `segment_max_age_s`, and a `[tls]` key that is not the
  certificate's. It also refuses a data directory or `keys/` that belongs to
  another user than the daemon's, and a `keys/tokens.db` that is a link,
  another user's, or readable by the group or others: `chmod 600` one that
  a copy gave a wider mode ([who owns the data
  directory](security.md#who-owns-the-data-directory)).
- **Subject requests' idempotency keys.** v0.6.5 also logged a subject
  request's `Idempotency-Key` in the clear; 0.7.0 keeps only the sealed copy
  ([#1658](https://github.com/G-man3207/Kronik/issues/1658)). Until `kronik
  privacy reseal` has run once after the upgrade, an erasure of a subject
  that sent such a key stays pending: `kronik privacy status` counts the
  plain copy. In the drill the reseal removed it.
- **The components.** The actor WIT stays `kronik:actor@0.1.1`, so
  components run unchanged.
- **Going back.** v0.6.5 takes a single node's data back through its own
  `kronik upgrade check`. In the drill, after an erasure on the new release,
  its check passed with 64 root inputs and 71 turns, 19 of them
  unverifiable (those that met the erased subject's data), and v0.6.5 served
  the data. v0.6.5 drops fields that it does not know from what it hashes,
  so `GET /v1/integrity?through=` agrees between the two releases only for
  records that v0.6.5 wrote.
- **A cluster.** Members of v0.6.5 know neither drains nor a check of each
  shard, so neither `kronik upgrade roll` nor the roll by hand above applies:
  the roll refuses a member of v0.6.5 as one "seen by a version of kronik
  that does not know drains", and `kronik node drain`, which the roll by
  hand uses, as one that "runs a version of kronik that does not know
  drains"; neither changes anything. Change every member at once, with the
  cluster stopped: stop the service on every member, run the new binary's
  `kronik upgrade check` on each (it checks every shard that the member
  holds), put the new binary in place on each, and start them all. Run
  every check before the first start: a member started without its check
  refuses each shard whose copy it has not seen switched, and one elected
  to shard 0 stops with `ENGINE_VERSION_MISMATCH`. This was drilled with
  three members of the published v0.6.5 binary on one machine and 16
  shards, with traffic on every shard, messages and calls between shards
  and two subjects: each member's check covered all 16 shards with about
  450 root inputs and none unverifiable, and after the start every shard
  had a leader, each member's copy of each shard held one `EngineUpgrade`,
  retries of v0.6.5's requests got their saved responses, and every counter
  was kept. With the v0.7.0 release build, each member's check covered 737
  root inputs and 741 turns, none unverifiable, and no shard was left
  without a leader and no member exited, also when one member started on the
  new binary after the other two led every shard. A cluster cannot go back
  to v0.6.5: a call between shards
  writes a record that v0.6.5 does not know. A backup from v0.7.0 covers
  shard 0 only; use a new prefix for [cluster recovery](#recovering-a-cluster).
  Try the upgrade on a copy of the members first.

### Upgrading from v0.5.0

v0.6.0 changes the engine from `kronik-0.5.0+wasmtime-50.0.1` to
`kronik-0.6.0+wasmtime-50.0.3`: Wasmtime moves to 50.0.3 for its security
fixes. So the data of v0.5.0 needs the procedure above: `kronik upgrade
check` with the new binary, then the restart. It was checked with a
`0.6.0-dev` build on the v0.5.0 data directory of the compatibility corpus
(`tests/compatibility/v0.5.0`), with the verification that `scripts/ci.sh
ts` runs on every released corpus: the check passed with 32 root inputs and
35 turns, none of them unverifiable; the daemon started on the directory
with the log's hash and the state hash of v0.5.0 unchanged, and isolated
and continuous replays of the same root inputs showed no change.

It was also drilled on a test host. The v0.5.0 release binary ran as the
root service with privacy mode on, and served counters with idempotency
keys, an actor's SQL database, a retained blob, a room with an open
WebSocket, pending timers, a dead letter and a subject that was then erased.
A `0.6.0-dev` build's check passed with 302 turns, none of them
unverifiable. After the restart the node served within a second. The open
WebSocket closed with `1012` (`kronik: restart`), a retried idempotency key
got its saved response without a new turn, and a fork at the last LSN
before the upgrade replayed on the new engine. A timer that v0.5.0 had
scheduled three hours earlier fired after the upgrade.

- **The configuration.** A `kronik.toml` of v0.5.0 stays valid, with one
  exception. `[privacy] subject_from` is refused when `[gateway]
  trusted_proxies` is empty or absent
  ([ADR 0155](../adr/0155-subject-from-requires-a-trusted-proxy.md)),
  because an empty list let any client choose the subject and replay that
  subject's saved response. The check catches it before the restart: it
  exits 1 with `BAD_REQUEST` and a message that names the fix (list the
  authenticating proxy's address as it connects, or unset `subject_from`),
  and `kronik doctor` fails its `config` check. No section or key is new.
- **The fetch gate** ([#269](https://github.com/G-man3207/Kronik/issues/269)).
  An `http:` grant names only a host. Beyond loopback, a fetch to a URL with
  a non-default port is now denied `HTTP_PORT_REFUSED`, and a secret header on
  a cleartext `http` URL is denied `SECRET_CLEARTEXT_REFUSED`. The check
  does not catch this, because it serves the recorded fetches of its window
  from their recording. This was drilled: v0.5.0 recorded three fetches to
  a non-loopback address with an explicit port, the check passed (3 root
  inputs, 3 turns, none of them unverifiable), and after the restart the
  same fetch was denied. A turn that is still open when you restart, and so
  runs again, is also denied. Before you upgrade, look for such fetches in
  your actors' code (`kronik history` shows each recorded effect's URL),
  and serve those services on their scheme's default port. A grant that
  names a port (`http:example.com:8443`) was accepted by v0.5.0 and never
  matched a fetch, because the gate compares the host without its port. It
  stays in force and still matches nothing; `kronik revoke` removes it, and
  a new one is refused with `BAD_REQUEST`. This was checked with the v0.5.0
  release binary and a `0.6.0-dev` build.
- **The components.** The actor WIT stays `kronik:actor@0.1.1`, so
  components run unchanged.
- **Going back.** v0.5.0 takes the data back only through its own `kronik
  upgrade check`, and only while the log holds nothing it cannot read. This
  was drilled on the same host after the upgrade: v0.5.0's check passed with
  484 turns, none of them unverifiable, the v0.5.0 daemon served within a
  second with the counters, the SQL database, the retained blob and the room
  as the new release had left them; after its own check (525 turns) the new
  release took the data over again. Its start indexes the subjects of what
  v0.5.0 wrote in between, so that an erasure also reaches those rows
  ([#1005](https://github.com/G-man3207/Kronik/issues/1005)). v0.5.0 cannot
  read one record that v0.6.0 writes: a call whose callee committed but
  whose answer an erasure replaced with its tombstone ([ADR
  0124](../adr/0124-an-erased-answer-keeps-the-callees-commit.md)). The
  record carries `observed_callee_status`, which v0.5.0's validation refuses
  ("requires a withheld committed callee outcome"). v0.5.0 decodes every
  turn of the log when it opens it, so while a retained segment holds such a
  record, its check and its start stop with `STORAGE_CORRUPT`. The record is
  newer, not damaged. Only an erasure that meets a call in flight writes
  one. Going back then means restoring the backup that [the upgrade
  runbook](https://github.com/G-man3207/Kronik/wiki/Upgrade) asks for. On
  its first start, v0.6.0 also changes `state.db`: a generated `owner`
  column on `timers`, `ingress_keys` and `dead_letters`, a `subject` column
  on `timers` and `mailbox`, a `sql_subjects` table and indexes. v0.5.0
  works with them in place: in the drill it wrote an idempotency key (and
  answered its retry from the saved response), a dead letter and a timer
  that fired, and v0.6.0 kept all three when it took the data over again.
- **The backup for going back** must be one that v0.6.0 does not write
  into. Make it and restore it as for v0.4.1 below: create a snapshot
  right before the restart, wait until it is `shipped`, and copy the
  bucket's prefix. To go back, restore that copy with v0.5.0's `kronik
  restore --from <the copy> --force`, on a `[ship] url` that v0.6.0 has not
  written. The copy is the same privacy liability as described there.

### Upgrading from v0.4.1

v0.5.0 changes the engine from `kronik-0.4.1+wasmtime-50.0.1` to
`kronik-0.5.0+wasmtime-50.0.1`; Wasmtime is the same. So the data of v0.4.1
needs the procedure above: `kronik upgrade check` with the new binary, then the
restart. It was checked with a `0.5.0-dev` build on the v0.4.1 data directory of
the compatibility corpus (`tests/compatibility/v0.4.1`), with the verification
that `scripts/ci.sh ts` runs on every released corpus: the check passed with 9
root inputs and 10 turns, none of them unverifiable, and wrote its report; the
daemon started on the directory with the log's hash and the state hash of
v0.4.1 unchanged, isolated and continuous replays of the same root inputs
showed no change, and a key-backed effect gave its recorded result.

- **With privacy mode on.** Sealed values stay sealed under the same keys.
  Older versions also logged subject requests' `Idempotency-Key` in plain
  text, even with privacy mode on (#1658). After upgrading, run
  `kronik privacy reseal --reason 'remove old ingress keys'` to remove
  these copies from closed segments. If the active segment holds any,
  repeat after it closes. `kronik privacy status` now counts an erased
  subject as pending while any of these copies remain. Turns that met an
  erased subject's data are not verified: the check passes and counts them
  (`Unverifiable N
  turns`), and the identity replays of the runbook count them the same way
  (`Unverifiable` in their summary, `summary.unverifiable` in the diff),
  however the replay is authorized. Those are expected; read the count, and
  look at the diff when it is larger than the turns of erased subjects in
  the window. A pending timer that an erased subject's turn scheduled fires
  after the upgrade as a `SUBJECT_ERASED` dead letter, and another subject's
  fires as scheduled. This was drilled with the v0.4.1 release binary and
  privacy mode on: subjects' state, SQL rows, saved responses, operator
  messages, pending timers and dead letters, an erasure, a reseal and
  shipping, then the check (14 turns, 9 of them unverifiable), the restart,
  and a restore of the bucket with the new binary.
- **The configuration.** A `kronik.toml` of v0.4.1 stays valid. The new
  `[connections]` section and the `[foreign]` keys `microvm_dir` and
  `start_timeout` are optional, with the defaults this guide gives.
- **The components.** The actor WIT is now `kronik:actor@0.1.1`. It only adds
  interfaces, so components built against `0.1.0` run unchanged and replay
  the same; rebuild a component with this release's SDK only to use
  connections ([ADR 0113](../adr/0113-v05-actor-abi.md)).
- **The service.** The root service stays the default before 0.7.0, and the
  nonroot service of `kronik serve --init --rootless` is an opt-in there;
  from 0.7.0 the nonroot service is the default ([The first
  start](#the-first-start)). Its installed proofs
  passed on 2026-11-14, on GitHub-hosted Ubuntu 24.04 runners only, not on
  another distribution and not on hardware. An existing installation moves
  to it only through a restore ([Moving between the two
  installations](#moving-between-the-two-installations)).
- **`kronik doctor`** gains the checks `secrets`, `retention` and
  `connections` (the open-file limit against `[connections] max_open`), and
  with `--rootless` the checks of the nonroot service.
- **Going back.** v0.4.1 takes the data back only through its own `kronik
  upgrade check`, and only while the log holds nothing it cannot read. It
  cannot read the turns of WebSocket and SSE connections: on a log with one
  it stops with `STORAGE_CORRUPT` ("no input case set": the records are
  newer, not damaged), and going back means restoring the backup that [the
  upgrade runbook](https://github.com/G-man3207/Kronik/wiki/Upgrade) asks for. Keep it until you are
  sure.
- **The backup for going back** must be one that v0.5.0 does not write
  into. v0.5.0 ships to the same `[ship] url`, and the log segment that was
  active at the restart goes up again with v0.5.0's records in it: once one
  of them is a connection's turn, v0.4.1's `kronik restore` stops on that
  bucket with the same error. So, right before the restart, create a
  snapshot, wait until `kronik --json snapshot list` shows it `shipped`, and
  copy the bucket's prefix to another prefix (or give v0.5.0 a new `[ship]
  url`). Going back is then: stop the service, put the v0.4.1 binary back,
  `kronik restore --from <the copy> --force`, point `[ship] url` at a prefix
  that v0.5.0 has not written (that one holds another history under the
  same LSNs), and start the service. Everything after the copy is lost.
  This was drilled on a test host from the v0.4.1 release to a `0.5.0-dev`
  build and back: the restored node's log hash and state hash through the
  copy's last LSN were the ones recorded before the upgrade.
- **The copy is a privacy liability.** It is personal data like the
  bucket, and the shipper does not look after it. It holds the keystore
  backups of its time: a subject erased after the copy was made keeps its
  key there, so its sealed values in the copy stay readable with the master
  key, and the erasure is not complete while the copy exists
  (`complete_after_ms` does not cover it). Going back restores the copy as
  it was: every subject erased after it comes back. So record every subject
  you erase while the copy exists (no command lists them by name: the
  audit's `privacy.erase` lines carry a keyed hash), erase each of them
  again after going back, before the restored node serves requests, and
  delete the copy as soon as you stay on v0.5.0. The privacy drill of this
  upgrade showed it: a subject erased on v0.5.0 was readable again on the
  restored v0.4.1 node until it was erased once more.

### Upgrading from v0.3.0 or older

Data directories that v0.3.0 or older wrote need the points below. They were
checked with the data directories of v0.3.0 and v0.1.0 under
`tests/compatibility/`: the check and going back with a build of `kronik
0.4.1-dev` and the published v0.4.0 binary, the start with a release build of
`kronik 0.6.0-dev`. Each point says what was checked.

**Before you upgrade.** Make the backup that [the upgrade
runbook](https://github.com/G-man3207/Kronik/wiki/Upgrade) asks for, and keep it for as long as you may
want to go back:

- Once a newer binary has served the data, the older one cannot start on it.
  The published v0.3.0 binary stopped on a copy that a build of `kronik
  0.4.1-dev` had served, with `STORAGE_CORRUPT: record at lsn 19: unknown record
  kind 45`. Nothing was corrupt: the log holds records of kinds that v0.3.0 does
  not know. Going back to v0.3.0 means restoring the backup.
- Between binaries that write the same kinds of record, going back is the
  procedure above. The published v0.4.0 binary refused data that a build of
  `kronik 0.4.1-dev` had served with `ENGINE_VERSION_MISMATCH`, passed its own
  `kronik upgrade check`, started, and recorded a second `engine upgrade`. Only
  that pair was tried.

**The check.** Run it with the new binary before its first start, as above, with
`--config` or with `--data-dir` and `--master-key-file`. On the data of v0.3.0
and v0.1.0 it exited 0 with an empty diff (9 root inputs and 10 turns in the
compatibility data) and wrote `<data-dir>/upgrade/<engine>.json`, here
`kronik-0.4.1-dev+wasmtime-50.0.1.json` for the engines
`kronik-0.3.0+wasmtime-50.0.0` and `kronik-0.1.0-dev+wasmtime-50.0.0`. These
errors exited 1, and none of them wrote a report:

- `MASTER_KEY_MISSING`: no key where the node looks (`--master-key-file`,
  `[keys] master_key_file`, else `<data-dir>/keys/master.key`) and no
  `KRONIK_MASTER_KEY`, while `keys/` holds encrypted stores;
- `MASTER_KEY_MISMATCH`: a key was found, but `keys/secrets.db` was encrypted
  under another one;
- `BAD_REQUEST`: `KRONIK_MASTER_KEY` is set and a key file is configured as well
  (the message says that they conflict). A `--window` that is not a duration and
  a directory with no log gave `BAD_REQUEST` too.

The key, given in each of four ways (the environment variable, `[keys]
master_key_file`, `--master-key-file`, the default path), gave the same report
on v0.4.0 data; the first two were also tried on v0.3.0 and v0.1.0. The check
changed no file that existed. It added SQLite `-shm` and `-wal` files, a
compiled-code cache named for the new engine in `code/`, and the report.

**A start without a passing check.** The new binary stopped with exit 1 and
`ENGINE_VERSION_MISMATCH: the data was last written by engine … and this binary
is …; check the upgrade first with this binary: kronik upgrade check …`, before
it served anything and without creating `upgrade/`. On the data of v0.3.0 and
v0.1.0 it had by then already changed the databases: it added tables to
`keys/secrets.db`, `keys/keystore.db` and `branches/main/state.db`, rewrote
`state.db` and created `foreign/actors/.layout`. (On v0.4.0 data only an SQLite
`-shm` file changed.) The published v0.3.0 binary still started on one such copy
and answered `history` and a send. That was tried once; it is not a promise that
going back after a refused start is safe. Start the new binary only after the
check has passed.

**What happens.** After a passing check the start succeeds and records the
upgrade. A snapshot that v0.3.0 or older wrote has no `secret_versions` table,
the version ledger (the snapshots in the v0.3.0 and v0.1.0 data lack it). The
node certifies such a snapshot from the log, which it reads anyway before it
scrubs: the snapshot is the state after the log's records up to its LSN, and
each record that used a secret names the version it used (ADR 0164). On copies
of both data directories, with a release build:

- The node was healthy after 0.14 s, and the log showed `secret inventory
  certified from=1 through=20 records=20`, with no `certification retry` and
  no `secret rebuild failed` line. After a restart it was healthy after 0.07 s
  and certified again.
- `kronik history`, `actors inspect`, `grants list`, `dead-letters list`,
  `token list`, `audit show`, `proposals list`, `foreign list`, `secret
  history` and `deployments list` answered, with every reason shown.
- `kronik snapshot create`, `token create` and `fork create` took 0.01 to
  0.03 s.

v0.4.x and v0.5 refused such a snapshot. For as long as retention kept one,
those reads answered 503 `SECRET_UNAVAILABLE`, `deployments list` withheld
every reason, and `snapshot create`, `token create`, `fork create` and `replay`
waited about 7 s each. [The guide of
v0.5.0](https://github.com/G-man3207/Kronik/blob/v0.5.0/docs/guides/operations.md#upgrading-from-v030-or-older)
describes what was measured then and how retention ended it.

**When the node cannot certify.** The log stands in for the missing ledger only
while the node can account for its records. This concerns a node whose ledger
was imported from v0.3.0 or older and on which a `secret-reveal` grant or a
foreign actor's secret was ever configured. Such a node certifies while its log
still starts at LSN 1 (`kronik integrity` prints `Log first LSN`). Once
retention has compacted the log, it certifies if a finished certification had
read the records that retention removed: each one notes how far it read in
`secret-coverage.json` in the data directory, so a node that certified before
the records were removed keeps certifying. Otherwise the records that showed
which versions reached an actor are gone, and the node cannot certify. That is
the case when the log was compacted before the node first certified under
v0.4.1 or later, when `secret-coverage.json` was deleted, when certification
kept failing (for example while an external backend was unreachable) until
retention had removed records past the last finished certification, and on a
restored node, since the file is never shipped. Every read that scrubs then
answers 503 `SECRET_UNAVAILABLE`, and every operator mutation that carries a
reason is refused with it. Without such a grant the node certifies whatever the
start of its log. A test checks both outcomes on such a store (ADR 0164,
amendment of 2026-11-29); on an installation it was not measured.

**What was not tried.** KMS key sources, sealed (privacy-mode) values, secrets
linked to an external backend, `[ship]`, and a check that finds a behavior
change (`ENGINE_UPGRADE_DIVERGED`). A data directory whose log was compacted
before the upgrade, and states larger than a few hundred KiB; every timing here
comes from small states. v0.2.0 (never published) and development builds.

## Foreign actors

Foreign actors are ordinary programs (OCI images) that run in gVisor
sandboxes next to the daemon, or, with the opt-in `--isolation microvm`
(M20), in a Firecracker microVM. Kronik reaches them only through its bridge (vsock for a
microVM), and they record their calls like other effects
([M7 design](../design/m7-foreign.md), [ADR 0003](../adr/0003-gvisor-bridge.md),
[ADR 0095](../adr/0095-pinned-firecracker-guest.md)). They need:

- in the nonroot installation (M21, `serve --init --rootless`), the `kronik`
  service identity, the pinned user namespace and a delegated cgroup, so that
  sandboxes run as root inside the namespace and not on the host (systemd 255
  or newer); in the root installation (`serve --init --root`), root. When the
  namespace or the delegation is missing the daemon still serves Wasm actors
  and foreign actors report `FOREIGN_UNAVAILABLE` with the reason;
- `runsc` at `[foreign] runsc_path`, from `install.sh` or gVisor's
  instructions; `kronik doctor`'s `runsc`, `kvm`, `cgroup`, `netns`,
  `run_dir` and `sandbox` checks tell whether the host can run them;
- Linux 5.6 or newer with cgroup v2;
- `runc`, only for `--isolation trusted`;
- for `--isolation microvm`: a usable `/dev/kvm`, and the pinned tool bundle
  in `[foreign] microvm_dir` (`scripts/build-microvm-tools.sh` builds one, and
  takes `--command-timeout` and `--kernel-jobs` for a slow machine;
  the daemon never downloads or builds it). Without KVM the add is refused
  with `KVM_UNAVAILABLE`, which suggests `gvisor`. gVisor stays the default.
  The microVM level's proofs passed on 2026-11-14 on GitHub-hosted Ubuntu
  24.04 runners, which are virtual machines with nested KVM, on an AMD host and
  on an Intel host; they have not run on bare metal or on aarch64.

Know two things before you enable `--isolation microvm`
([ADR 0095](../adr/0095-pinned-firecracker-guest.md),
[ADR 0096](../adr/0096-microvm-snapshot-and-vsock-lifecycle.md)):

- **The VMM runs as the daemon's own user, not as a user of its own.**
  Firecracker's upstream jailer gives each VMM a distinct uid; it needs root,
  and Kronik replaces it with a launcher of its own, which no one outside the
  project has reviewed. The launcher empties every capability set and the
  bounding set, locks the `NOROOT` secure bits, sets `no_new_privs`, denies
  io_uring, and gives the VMM private mount, network, IPC, UTS, PID and cgroup
  namespaces and a root that holds only its inputs. On the root service the
  VMM's user is still host root, so a guest that escapes Firecracker acts as
  root without capabilities; on the nonroot service it is the `kronik` user's
  namespace root.
- **Forks of a microVM actor repeat its memory.** With `fork_mode = sandbox`,
  every fork resumes the same snapshot: random state and keys a program holds
  in memory, a stored random seed and `/proc/sys/kernel/random/boot_id` are the
  same in the original and in every fork, and the guest's clock lags the
  host's by the age of the checkpoint. The guest kernel reseeds its own
  random generator on resume; nothing tells the program that it was
  restored. An actor whose forks must not repeat a value has to reseed
  itself.

### MicroVM actors on the root service

A microVM's cgroup, with its CPU, memory and process limits, goes next to the
daemon's, so the daemon has to run in a delegated cgroup leaf. The nonroot
service has one by design. The root service is the unit of v0.1 to v0.4,
unchanged, and has none: delegating a cgroup would change where an existing
installation's gVisor sandboxes get theirs. A host that runs microVM actors
adds the delegation itself, with a drop-in; it needs systemd 254 or newer,
because older versions ignore `DelegateSubgroup=` with a warning and leave the
daemon in the unit's own cgroup:

```ini
# /etc/systemd/system/kronik.service.d/microvm.conf
[Service]
Delegate=yes
DelegateSubgroup=daemon
```

```sh
sudo systemctl daemon-reload
sudo systemctl restart kronik.service
```

Without it `kronik foreign add --isolation microvm` is refused with
`FOREIGN_UNAVAILABLE` and the advice above, and `kronik doctor` warns that
microVM actors need the leaf (the `microvm` check, shown only where a tool
bundle is installed and the root service runs). With it, gVisor sandboxes
also get their cgroups under the unit's cgroup, as they do in the nonroot
service, and not under `/kronik/<hash>` as in v0.4.0, so stopping the service
stops them too; their limits are enforced either way. Add it only if you use
microVMs.

They are managed with `kronik foreign add`, `list`, `logs` and `remove`
(see the [CLI reference](../reference/cli.md)). Declaring and removing them
is recorded history, like deployments. Once the change is recorded,
disconnecting the client does not cancel it. `kronik foreign list` shows
the declarations, so an actor can disappear from the list before the
daemon finishes stopping its sandbox and deleting its bundle and
checkpoints. The actor's persistent data stays.

Without systemd, run `kronik foreign cleanup` after the daemon crashed or
was killed.

Where things are:

| Path | |
|---|---|
| `<data_dir>/foreign/blobs/` | Verified image layers, shared by all actors |
| `<data_dir>/foreign/actors/<name>/data/` | The actor's persistent `/data` for gVisor and trusted actors, never replayed. A microVM uses a separate fixed, fully allocated 1 GiB ext4 drive instead |
| `<data_dir>/foreign/actors/<name>/output.log` | The program's and the runtime's stdout and stderr (`kronik foreign logs <name>`); the previous 8 MiB are in `output.log.1` |
| `<data_dir>/foreign/actors/<name>/checkpoints/<lsn>/` | `fork_mode = "sandbox"`: the gVisor checkpoint and a copy of `/data`, or a Firecracker full memory and state snapshot with its own copies of the drive and root backing, at a snapshot's LSN (0700; local, never shipped). It holds the secret values the actor was given (its memory and `config.json`); rotating a secret does not change kept checkpoints |
| `<data_dir>/branches/<fork>/foreign/<name>/` | A fork's copy of the actor: its disk and runtime spec, deleted with the fork and at daemon start |
| `<run_dir>/runsc/`, `<run_dir>/netns/`, `<run_dir>/sock/` | runsc's state, the network namespaces and the bridge sockets |

The daemon starts every declared actor before it serves, and waits up to 30
seconds for them. An actor counts as running once its port accepts a
connection through the bridge. After an exit it restarts with a backoff of
0.5 s, doubling up to 60 s. An actor killed for exceeding its memory limit
shows as `oom` in `kronik foreign list` and in the daemon log. Sandboxes
never outlive the daemon: at start, the daemon removes whatever an earlier
run left behind.

If a gVisor actor cannot resume after a checkpoint, `kronik foreign list`
shows `stopping` and the result of the attempt to kill it. If `runsc` is
unavailable, restore it at `[foreign] runsc_path`. The supervisor retries
forced removal with backoff and starts a replacement only after the old
sandbox exits. Calls return `FOREIGN_UNAVAILABLE` while it is stopping.
If the daemon warns `removing temporary config.json failed`, the private
bundle file may still contain injected secrets. The warning names the actor
(`foreign`), the operation (`readiness`, `failed_launch`, `teardown` or
`copy_start`) and the kind of file system error, never the contents. Check
the file system and permissions without printing the file. The supervisor
tries again at teardown if the actor is running.

What each started actor costs is in [`/metrics`](#metrics-and-healthz):
`kronik_foreign_cpu_seconds`, `kronik_foreign_memory_bytes` and
`kronik_foreign_pids`, by `isolation` and `name`, read from the sandbox's cgroup
at each scrape. For gVisor that is gVisor's own processes with the program
inside, for a microVM the VMM with the guest's memory. An actor in backoff, a
removed one and a fork's copy have no series. In a cluster the member that leads
shard 0 has them.

Limits to know: no outbound network at all, inbound only through Kronik's
bridge; some syscalls and `/proc` files are missing in gVisor; file I/O is
slower than native; registry pulls are anonymous, so private images must be
copied into a local layout first (`skopeo copy` into `oci-layout:`). A
gVisor or trusted program can fill the disk through `/data`, which has no
quota: put `<data_dir>/foreign` on its own file system (or give it a quota)
so the log keeps its room. `[log] disk_reserve` refuses new work before the
log's disk is full, but sandboxes and running work keep writing, so on a
shared file system it only narrows the risk; `kronik foreign remove` still
works below it. A microVM instead has the fixed 1 GiB drive, whose ext4
metadata takes some of it; its read-only root has a guest-memory overlay.
Guest RAM is at least 128Mi and is floored to MiB, the host cgroup adds a
fixed 128Mi for the VMM, the CPU quota is exact in thousandths of a CPU, and
the vCPU topology is one or an even number (at most 32). These sizes were
measured on the nested KVM of GitHub-hosted runners, with AMD and Intel CPUs,
and not on bare metal: a 128Mi, a 256Mi and a 512Mi VM had the declared sizes
and stayed below their limits, but none of them used all of its RAM, so
whether the 128Mi allowance then suffices is unmeasured
([ADR 0095](../adr/0095-pinned-firecracker-guest.md) has the figures). In the rootless installation an image whose
files or user lie outside the namespace's mapped ids (0 to 65535) cannot be
unpacked: `foreign add` accepts it, and the actor then fails to start with
"owner U:G is outside the ids this installation maps", which says to rebuild the
image with ids up to 65535 (there is no admission check yet). `--isolation trusted` is not a security
boundary. An image's setuid and setgid bits are cleared when it is unpacked
(the sticky bit stays): a program that needs another user's rights through
them won't get them. A program in a sandbox that runs as root can still set
them on files in its persistent directory: in the nonroot installation they
belong to the service user's mapped range, in a root installation to root,
beneath mode 0700 directories. Checkpoints and fork copies of the
directory-backed backends clear them; the actor's own data keeps them, so
don't copy that tree with modes kept (`cp -a`, `tar -p`) to where others can
reach it ([ADR 0027](../adr/0027-systemd-unit-hardening.md)). A microVM's
guest file modes stay inside its drive and are not setid files on the host.
The [M7 design](../design/m7-foreign.md) lists the rest.

## Previews

`kronik preview create <proposal>` starts a preview fork: main's HEAD with
the proposal's code, taking new requests at its own URL
([M11 design](../design/m11-preview.md),
[ADR 0025](../adr/0025-preview-forks.md)). The gateway sends a request to
a preview one way or the other, never both:

- **Host**, with `[gateway] preview_domain = "example-preview.com"`:
  `https://<id>.example-preview.com/<path>`, and only there. Point a
  wildcard DNS record (`*.example-preview.com`) at the gateway and give it
  a wildcard certificate for that name (ACME with `dns01_hook`, or a
  `files` certificate that covers it). The paths are the app's own, so
  absolute links in its pages work. Use a registrable domain of its own,
  not a subdomain of the production site: a sibling such as
  `preview.example.com` is the same site as `app.example.com`, so cookies
  for `Domain=example.com` reach the preview's code (see the
  [security model](security.md#api-access)). Host names match in any case,
  with or without a trailing dot; any host under the domain that is not a
  live preview answers `404 PREVIEW_NOT_FOUND`, never main.
- **Path prefix**, only without `preview_domain`:
  `<gateway>/__preview/<id>/<path>` goes to `<path>` of preview `<id>`.
  Nothing to set up; the prefix shadows any route of the actors that
  starts with `/__preview/`. The preview answers on the production origin,
  so Kronik drops the request's `Cookie`, `Authorization` and `Proxy-Authorization` headers
  (main's credentials) before the preview sees them, keeps only safe
  response headers (content type and length, caching, the turn id; no
  `Set-Cookie`, HSTS, `Clear-Site-Data`, NEL/Report-To or `Location`, so
  no redirects), and adds `Content-Security-Policy: sandbox`, which also
  blocks scripts and forms: single-page apps need a preview domain. Its
  pages' absolute links point at main. The URL names the
  first `[tls] domains` name, else the gateway's address (`0.0.0.0` as
  `127.0.0.1`).

An unknown or expired id answers `404 PREVIEW_NOT_FOUND`. A preview makes
no live effects but one: a fetch without a stub is denied, except a `GET`
without secret headers to a `[fork] live_allowlist` host whose grant's
effective delivery class is `replay-safe`, which goes out live. Its
`crypto.*` calls answer `no recording` (it gets no production
key), and `secrets.reveal` the placeholder. Its requests are never
deduplicated, even with a key. Timers its requests set never fire, and
neither do the timers pending at its fork point. The URL is reachable by
whoever reaches the gateway, so a preview that may read personal data (the
proposal's fork reads it, and the creator holds `pii:read`) shows the new
code's answers on real data to them; use `--no-pii` when that matters.
`kronik privacy erase` makes every preview start again from its fork
point at its next request, without the erased values.

Every request is a turn in `<data_dir>/branches/<id>/log/`, sealed like
main's, and shows as a preview input in `kronik diff show <id>`. A preview
takes one request at a time; requests to other previews and most operator
commands do not wait for it, but `kronik diff show <id>` and `kronik
preview delete <id>` wait for its request in flight. Once logged, a request's turns leave memory
(the diff keeps its count and its first 20 samples). A preview takes at
most 10,000 requests, then answers `409 PREVIEW_FULL` until it is deleted
(or restarted from its fork point after a restart or an erasure). At most 16 previews
live at once: the next `kronik preview create` answers `PREVIEW_LIMIT`.
Preview create and requests are refused below `[log] disk_reserve`, like
any new input. A preview is not a fork to change: `deploy --fork`,
`replay`, `send --fork` and `fork delete` refuse it. The daemon deletes a
preview (directory and routes) within a minute after `[fork] preview_ttl`
or `--ttl`, also after a restart. `kronik preview delete` does it at once.

At startup the daemon removes an unfinished `branches/v-*` directory only
if `proposal.json` is missing. If it cannot list `branches` or read an
existing fork's `proposal.json`, it stops and names the path. Restore
access rather than deleting the record. After a restart a preview's state
starts again from its fork point, and its next request replaces the log
of the requests before the restart.

## Troubleshooting

Every error names a code, and `kronik explain <CODE>` prints what it means
and what to do; the [error codes](../errors.md) list them all. The ones an
operator meets:

| Code | When | What to do |
|---|---|---|
| `BAD_REQUEST` at start | `kronik.toml` has an unknown key or a bad value | Fix the line the message names (`kronik doctor` checks the file too) |
| `CERTIFICATE_INVALID` | The TLS certificate has expired, cannot be parsed, its private key is not the one it was issued for, or its files cannot be read (`kronik doctor`'s `tls` or `dns01_hook` check) | Renew it, replace the certificate and its key together, or fix the path and permissions of the PEM files; see [TLS](#tls) |
| `STORAGE_CORRUPT` | The data directory is inconsistent: `state.db` is ahead of the log or its applied LSN can't be read, a log record can't be read, an applied record in the active segment is damaged (nothing is truncated), or an open turn's begin is in a deleted segment. "state is at lsn N, but the log starts at M (compacted)": see [A start that stops at the log's start](#a-start-that-stops-at-the-logs-start). "state.db has applied lsn N, but the log ends at M": see [record size](#record-size) | Keep the data directory and look at the message; do not edit the log and do not delete segments. For "state.db has applied lsn N, but the log ends at M", the log lost records that were acknowledged: `kronik restore --from <url>` into a new data directory. Moving `state.db` aside and starting again rebuilds it only when the log still holds every acknowledged record |
| `UNAVAILABLE` | The node stopped after a storage failure (also `/healthz` 503), or an open turn's re-run could not get its recorded prerequisite on three starts | For a storage failure, the daemon exits and systemd restarts it; check the disk (`kronik doctor`'s `disk` check) and the journal. If `SQL apply of <kind/key> at lsn N` reports a full database or an I/O error, free space or fix the I/O problem and restart. The turn is already in the log; do not resend it. For the third start, `history` names the turn and a message or timer input is a dead letter: fix what the turn needs, then resend it (a keyed HTTP request needs a new key in the configured header) |
| `UNAVAILABLE` with `OS entropy unavailable` at turn setup | The operating system could not supply a new id or random seed. The turn did not start. | Check that the daemon can use the operating system's random source. Retry the request when it is available, keeping the same idempotency key. The node retries setup for pending mailbox messages and timers in order. |
| `GATEWAY_TIMEOUT` | A turn took longer than `[gateway] timeout` | The turn still completes. For [keyed HTTP on main](#gateway), repeat the original input and key in the configured header before expiry. Otherwise, including previews and connection opens, check history first |
| `WEBSOCKET_ORIGIN_REFUSED` | The gateway rejected a WebSocket `Origin` before the open turn | Have the proxy preserve the client's `Host` and a single `Origin`, or add the trusted page's exact origin to [`websocket_origins`](#gateway) |
| `PAYLOAD_TOO_LARGE` | A message over the kind's message size (1 MiB by default), or a request body over the limit. A kind whose code imports `kronik:actor/blobs` may accept a body up to its upload size (64 MiB by default); a larger body is this code, at once when `Content-Length` says so | Send less data, or raise the limit with `kronik limits set <kind> --upload-size` or `--message-size` |
| `TURN_TOO_LARGE` | In `history` or a dead letter: a turn needed more than one log record (128 MiB) for its effects, writes, messages, SQL changes and output, or buffered more host data (guest logs, stdout/stderr, state writes, messages, timers) than the kind's memory limit allows, so it failed instead of committing; an HTTP client got `TURN_FAILED` | Split the work over several turns; see [record size](#record-size). The record limit is fixed, but `kronik limits set <kind> --memory <size>` raises the host-buffer budget (ADR 0149) |
| `ERASURE_BLOCKED` | `kronik privacy erase` would delete a row that another subject's row references, or a turn that runs changes such rows | Nothing was erased. Remove the reference, or let the turn end, and erase again: see [An erasure that a row blocks](#an-erasure-that-a-row-blocks) |
| `REASON_REQUIRED` | A change without `--reason` | Every mutation is audited and needs a reason. `restore` and `upgrade check` write no log record, so they take no `--reason` |
| `ENGINE_UPGRADE_DIVERGED` | `kronik upgrade check` found a behavior change | Keep the current binary. The diff is next to the report in `<data-dir>/upgrade/`, or in `<data-dir>/shards/<shard>/upgrade/` for a shard above 0, which the message names |
| `ENGINE_VERSION_MISMATCH` | A new binary started against data written by another engine, without a passing check; in a member's log, for a shard it does not run for that reason | Start the recorded engine version, or run `kronik upgrade check --window 6h` with the new binary; on a cluster member see [Cluster members](#cluster-members). For data from v0.3.0 or older read [Upgrading from v0.3.0 or older](#upgrading-from-v030-or-older) first |
| `UNAUTHENTICATED`, `SCOPE_MISSING`, `TOKEN_NOT_FOUND` | A bearer token is missing, lacks the scope, or was revoked | `kronik token list`, `kronik token create --name <name> --scopes <scope>,... --reason ...`, on the socket as root or a member of `kronik` |
| `SECRET_NOT_FOUND` | An effect uses a secret that isn't set, or was deleted | `kronik secret set <name> --reason ...` |
| `SECRET_UNAVAILABLE` | A read answered 503 while the secret inventory was needed, or an effect failed inside a turn because its secret could not be fetched | For a read after a restart: the provider no longer serves a version that Kronik recorded and holds no copy of, or a name with a `secret-reveal` grant whose provider does not answer, see [Secrets that an external backend no longer serves](#secrets-that-an-external-backend-no-longer-serves). For data written by v0.3.0 or older whose log no longer starts at LSN 1: see [Upgrading from v0.3.0 or older](#upgrading-from-v030-or-older). Or the rebuild of the inventory takes longer than `[secrets] refresh` and the daemon logs that it did not install its certificate: raise `refresh` above the `elapsed_ms` of the `secret inventory certified` line ([`[secrets]`](#secrets)). For an effect: the backend did not answer in time or refused, see [A turn whose effect cannot get its secret](#a-turn-whose-effect-cannot-get-its-secret) |
| `SECRET_VERSION_GONE` | A turn needed a secret version that its provider no longer serves, for example the re-run of a `secret.reveal` after the version was destroyed | The turn is recorded as failed before the guest runs, and no other version's value is used, nor the version's scrub-only copy, which is for scrubbing only. See [the same section](#secrets-that-an-external-backend-no-longer-serves) |
| `RUNSC_MISSING`, `KVM_UNAVAILABLE`, `RUNC_MISSING`, `FOREIGN_UNAVAILABLE` | Foreign actors can't run | `kronik doctor` names the cause; see [Foreign actors](#foreign-actors) |
| `IMAGE_INVALID` | `kronik foreign add` got an image it can't verify or unpack | Check the reference; private images need a local layout |

If the daemon won't start, `journalctl -u kronik` shows why: the config
error with its line, a port already in use (another process on 443 or 80),
or `STORAGE_CORRUPT`. If `/metrics` is missing, the admin port was taken
(the log has a warning); set `admin_listen` to a free port.

### A start that stops at the log's start

`kronik serve` stops with `STORAGE_CORRUPT: state is at lsn N, but the log
starts at M (compacted); install a snapshot that reaches it or restore one`.
Nothing is lost: the data directory is as it was.

**What it means.** The start replays the log from the lowest applied LSN of
`state.db` and of every actor database, and an actor database's applied LSN
is where that actor's last change was. Retention deletes log older than
`[retention] history` (7 days by default). An actor with an SQL database that
has not changed for longer than that, for example one actor instance per
customer key that is idle for a week, is behind the log that is left, and the
start refuses. Releases up to and including v0.4.0 do this; a release with the
fix raises those databases before it deletes, and repairs a directory an older
release compacted, at the next start, from the newest snapshot (it logs
`installed a snapshot as the branch's state`).

**What to do on a release without the fix.**
- `kronik upgrade check` passes on such a directory; do not read it as a
  promise that the start works.
- A full restore from a backup or a shipped bucket that still has the
  records ([Restore](https://github.com/G-man3207/Kronik/wiki/Restore)), or the release with the fix.
- Before it happens: an actor with a single instance and an SQL database can
  be kept current by a heartbeat, a turn that changes its SQL more often than
  `history`. That does not scale to one instance per key.
- `snapshots_kept` does not help: more snapshots do not change what the actor
  databases say.
- Do not edit the databases or the log by hand: a wrong edit discards
  changes without a message. Keep a copy of the data directory and ask for
  help.

### An open turn that keeps the log

The log on disk grows past `[retention] history`, and the daemon logs
`an open turn keeps log segments past [retention] history` (a warning) or
`a kept snapshot holds an open turn and keeps log segments` (info, and a
warning once it lasts longer than a snapshot stays the window's base,
about a day). `kronik doctor` warns in its `retention` check,
`/v1/health` has `retention_pin`, and
`kronik_retention_open_turn_segments` is above 0. The line comes again
every hour while the same turn holds.

**What it means.** A turn that wrote its `TurnBegin` (before its first
effect) and has no record yet is open: a start runs it again from that
begin, so retention keeps the segment that holds it, and every later one.
Normally a turn ends in seconds and this keeps nothing. The message names
what holds the log:

- `live`: a turn open in the running state, with its execution id, its
  actor and the LSN of its begin. It has been open for longer than
  `history`. A re-run that waits for what it needs (a secret version whose
  backend does not answer: `kronik_secret_recovery_stalled`, and the log's
  `the re-run of an open turn is waiting for what it needs` with the same
  execution id) ends when that is back. If the re-run ends `UNAVAILABLE`
  instead, the daemon retries it twelve times (about 36 s) and then logs
  `the re-run of an open turn is still UNAVAILABLE after this start's
  retries`; the next start tries again. While a start leaves the re-run
  open, that actor's later inputs do not run. It does that on three starts in
  all. On the third it logs `... after its last allowed start: the turn is
  closed as failed`, and the closing record is in `kronik history` as a
  failed `UNAVAILABLE` turn, with its input and recorded effects. A message
  or timer input other than a `call`'s is then in `kronik dead-letters
  list`: fix what the turn needs and resend it. An HTTP input keeps its
  `Idempotency-Key`; use a new key for a new attempt. A `SECRET_UNAVAILABLE`
  wait is not counted and not closed this way; it lasts as long as its
  backend does. A re-run or close that stops on another error (its
  recorded effects cannot be read from `state.db`, or its closing record
  cannot be written) is not counted either: the log has `input not
  processed` with that error, the turn stays open, and that actor's later
  inputs wait until a later start runs it. A turn that does not end and does not wait is a defect: keep
  a copy of the data directory and report it with the execution id and the
  log around it.
- `snapshot`: a kept snapshot was taken while a turn was open, and a start
  from it would run that turn again; the turn itself may have ended long
  since. Retention keeps the segment until the snapshot is deleted, which
  happens when a newer snapshot becomes the window's base (within about a
  day, a seventh of `history`). It lasting longer means that snapshots are
  not being taken or deleted: check `kronik snapshot list` and the log's
  snapshot and compaction lines.

`kronik history <actor>` shows the turn's begin under its execution id. Do
not delete segments or edit `state.db` by hand: a start needs the begin.

### An erasure that a row blocks

`kronik privacy erase`, also with `--dry-run`, fails with `ERASURE_BLOCKED`:
the subject's rows cannot be deleted without deleting, changing or orphaning a
row that is not theirs ([ADR 0159](../adr/0159-erasure-defers-foreign-keys.md)).
**Nothing was erased**: the subject's keys and rows are there, no record was
written, and the node serves as before. The data subject's request is still
open, so run the erasure again once the cause is gone. The message names the
actor and the cause:

- **A row of another subject, or of none, references a row of the subject.**
  Delete that row, or point it at a row that stays, through the application.
  A turn that is running may have written it: then there is no such row yet.
  If such rows are normal there, the schema has to change: give the
  referencing row the same `_subject`, or drop the reference.
- **`a turn that is running ...`.** A turn of that actor has deleted or
  changed rows that take part in such a reference, or migrates the schema, and
  it is not recorded yet. It may still fail, and then those rows are as they
  were. Wait until it has ended (`kronik history <actor>` then shows it) and
  erase again. It may be a turn that waits for a slow effect.

The check is made twice: first while turns run, and then again while every
turn's record is held back, right before the keys are deleted. A dry run makes
the first one only, so an erasure can fail after its dry run succeeded. There
is no pending erasure to look after: once the command has answered that the
subject is erased, its rows are deleted and no turn can bring back a reference
to them.

A failure after the keys were deleted is not `ERASURE_BLOCKED`. The keys
are gone, the rows are already hidden, and the daemon stops so no turn can
read them. `privacy status` still counts the erasure. Restart the daemon:
the start records it. Do not erase the subject again before that restart.

A turn that was running when the subject was erased, and whose SQL no longer
applies without the subject's rows, fails instead of being recorded as
committed. Its error in `kronik history` is `SUBJECT_ERASED` ("a row the
turn's SQL depends on belonged to a subject erased while it ran") and the log
has the warning `the turn's SQL depends on rows of a subject erased while it
ran: it fails`, with the execution id. What it wrote, sent and scheduled is
dropped, its effects have happened and are recorded, and its compensations
run. An HTTP client gets 500 `TURN_FAILED`, and a message or timer becomes a
dead letter. Look at the effects before you resend it: the rows that it read
the first time are gone.

v0.6.1 and older did not make the second check. A node that such a race left
unable to start (`erasure in ... at lsn N: constraint: ...` or `SQL apply of
... FOREIGN_KEY ...` in the journal, after an erasure) is not repaired by an
upgrade: keep the data directory and report it.

### Secrets that an external backend no longer serves

Kronik records each version of a linked secret that it observes, with the
provider's own id for it (`kronik secret history NAME`, column SOURCE
VERSION). The views that remove secret values from what they show
(`history`, `actors inspect`, turns, traces, dead letters, the audit log and
others) need the value of every recorded version, also after a restart. The
node keeps an encrypted, scrub-only copy of each version it records in
`keys/secrets.db` ([ADR 0142](../adr/0142-scrub-only-copies-of-external-secret-versions.md)),
and a restart takes the values from these copies. So a version that the
provider has since destroyed, disabled, soft-deleted, removed by a version
limit, or no longer serves because an `env` variable was changed is still
scrubbed when the node has its copy, and the reads answer as usual. A
disabled, destroyed, or soft-deleted version on an otherwise readable
catalogue does not revoke the current value. A copy never answers an effect:
the crash re-run of a turn that needs such a version still fails with
`SECRET_VERSION_GONE`.

**When the reads still fail closed.** A recorded version that has no copy
and that the provider no longer serves:

- a version recorded by an earlier release that the provider stopped serving
  before this release first started (that start copies every version the
  provider still serves, so start it before you destroy old versions);
- on a node restored from a bucket, a version recorded after the newest
  shipped snapshot: its copy was on the source machine only;
- a copy that does not open (a damaged store): the log says `the scrub-only
  copy of a secret version does not open`.

Then, from the first start on, every read that scrubs (`kronik history`,
`actors inspect`, `trace`, `dead-letters list`, `grants list`, `audit show`,
`proposals list`, `foreign list`, `secret history`, a turn by id) answers 503
`SECRET_UNAVAILABLE`; sending messages and running turns still work, but
`kronik send` and `kronik dead-letters resend` run the turn and then answer
503 rather than show its reply (`kronik history` shows it; do not send it
again); `kronik send --fork` and `kronik foreign add` are refused with 503
and change nothing (repeat them once the reads come back); `kronik secret
refresh` and `kronik secret unlink` commit and then answer 503 "already
committed" (do not repeat them); `kronik secret backends` shows
`false` in INVENTORY COMPLETE; and the daemon log repeats `secret rebuild
failed code=SECRET_UNAVAILABLE` with `failed_version` naming the first such
version, as `NAME@vN on BACKEND: reason`. If the provider serves the version
again, the reads come back without a restart, and the node keeps its copy
then, in place of a copy that did not open. If you still have the version's
value, give it back to the node, with an admin token, as for a built-in
version:

```sh
printf %s "$VALUE" | kronik secret restore stripe-key --version 4 \
  --reason "destroyed in the provider after the last snapshot"
```

The node checks the value against the version's keyed hash in the log and
writes it as the version's scrub-only copy, so only the exact value is
accepted, and only while the node has no copy of the version: a copy that is
there but does not open is not replaced. The copy scrubs and does nothing
else: an effect that needs the version still fails as the provider answers.
The inventory is rebuilt, and the reads come back without a restart
([ADR 0177](../adr/0177-restore-a-secret-versions-value.md), amendment of
2026-12-05). Without the value, no other repair is known.

A name with a `secret-reveal` grant needs its provider at a restart in any
case: the inventory also lists the versions the provider holds for it, so its
reads answer 503 while the provider does not answer.

### A turn whose effect cannot get its secret

This is intended behavior. An effect that needs a secret from an external
backend fails with `SECRET_UNAVAILABLE` inside its turn when the node holds no
value for it and cannot get one: the backend does not answer within
`[secrets] fetch_timeout` (default 2 s), or it refuses (bad credentials, an
answer that Kronik cannot use), or the configuration no longer has the backend
that the link names. The guest is told the same in every case; the log says
which.

- The error is recorded in the turn before the guest sees it, as for a network
  error: the turn is in `kronik history ACTOR`, and its effect carries the
  status (`network` for `http.fetch`, `denied` for `crypto.*` and
  `secrets.reveal`) and the error. Nothing was sent to the target.
- The guest decides. A handler that fails ends the turn as failed: an HTTP
  client gets 500 `TURN_FAILED`, `kronik send` reports the failed outcome, and
  a failed message or timer is a dead letter. A handler that handles the error
  commits and answers as it chooses. The request is not answered 503, and the
  secret no longer leaves a turn open to run again at the next start.
- Repeating the same HTTP request to main with the same key in the configured
  header gets the recorded answer until `[gateway] idempotency_ttl` has
  passed, and nothing is sent. To try again, use a new key. For a dead
  letter, wait until the backend
  answers, then `kronik dead-letters resend ID --reason "..."`.
- The log has one warning, `secret fetch failed`, with the name of the secret,
  the id of the backend, the version asked for (`current`, or the provider's
  own id of a recorded one) and a reason: `unavailable` (no answer in time),
  `denied` (the backend refused: check the credentials and the policy),
  `invalid` (an answer that Kronik cannot use) or `binding` (the configuration
  no longer has the backend, or not the same). It comes once for each 5 s in
  which the failure is remembered, whoever asked, a turn or the background
  refresh, and never has a body, a credential or a value. Fix the cause, then
  resend the dead letters.
- Turns that need no external secret, or whose secret the node holds, run as
  usual during the outage. After a crash, a turn that had not yet got its
  secret waits for an outage to end and then runs, except an effect of an
  `unsafe` grant, which a re-run ends as outcome unknown whatever the secret
  does; one that had recorded the error ends with it. A refusal does not pass
  while a turn waits, so a turn that met one after a crash records it like a
  live turn does.
- A failure is remembered for 5 s, so that a burst of turns does not queue on
  a dead backend. Right after the backend is back, effects can still fail for
  up to 5 s. A dead letter that is resent in that window can fail again and
  then makes one more dead letter; nothing is lost, resend that one.
- A failed timer's turn is a failed turn like any other: what it buffered is
  discarded, the next timer it set included. A timer that sets its next timer
  stops after such a failure until the dead letter is resent; a handler that
  handles the error and commits keeps the chain going.
