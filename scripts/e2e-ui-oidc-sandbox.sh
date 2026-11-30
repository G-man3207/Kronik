#!/usr/bin/env bash
# Runs M27's browser acceptance (scripts/e2e-ui-oidc.py) in the sandbox its
# usage asks for: a transient systemd service with a private loopback-only
# network, a read-only system, home and code, a minimal environment, a fresh
# 512 MiB filesystem as the only sizeable writable path (/tmp and /var/tmp are
# small private tmpfs), a private /dev, 2 GiB of memory, 256 tasks and two
# CPUs, for at most 660 s.
#
# Usage: sudo [PYTHON=...] [NODE=...] [KRONIK_CHROME=...] [ARTIFACTS=DIR] \
#            scripts/e2e-ui-oidc-sandbox.sh KRONIK_BIN [runner flags...]
#
# PYTHON is a Python 3.11+ with cryptography; the default is the pinned OIDC
# test runtime of CONTRIBUTING.md, target/oidc-test-python/bin/python3. NODE
# defaults to the node on PATH and KRONIK_CHROME to /usr/bin/google-chrome.
# ui/node_modules must hold @playwright/test and axe-core (`npm ci` in ui/).
# KRONIK_BIN, PYTHON and NODE must be outside /tmp and /var/tmp, which the
# service does not see. ARTIFACTS, if set, receives a copy of the runner's
# artifacts. Needs root and systemd. The scratch filesystem is removed at exit.
#
# A single node has no cluster (M16), so the runner's last gate, a cluster
# member in the cluster view, fails. With KRONIK_M27_SINGLE_NODE=1 the script
# accepts exactly that failure, and only when everything before it passed: the
# browser driver's checks up to the gate (browser-native-result.json) and the
# approval and cookie proofs the runner requires after the browser.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
repo=$PWD

[ "$#" -ge 1 ] || { echo "usage: sudo $0 KRONIK_BIN [runner flags...]; see its header" >&2; exit 2; }
bin=$(readlink -f "$1")
shift
# Not resolved: a virtual environment's python3 is a link to its base.
python=$(realpath -s "${PYTHON:-target/oidc-test-python/bin/python3}")
node=$(readlink -f "${NODE:-$(command -v node)}")
chrome=${KRONIK_CHROME:-/usr/bin/google-chrome}
for path in "$bin" "$python" "$node"; do
    [ -x "$path" ] || { echo "missing executable $path" >&2; exit 2; }
    case "$path" in
        /tmp/* | /var/tmp/*) echo "$path is under /tmp or /var/tmp, which the sandbox hides" >&2; exit 2 ;;
    esac
done

unit="kronik-m27-ui-$$"
work=$(mktemp -d "${TMPDIR:-/var/tmp}/kronik-m27-ui.XXXXXX")
# Outside /tmp and /var/tmp, which the service replaces with tmpfs.
mnt="/mnt/$unit"
cleanup() {
    systemctl stop "$unit" 2>/dev/null || true
    mountpoint -q "$mnt" && umount "$mnt"
    rmdir "$mnt" 2>/dev/null || true
    rm -rf "$work"
}
trap cleanup EXIT

truncate -s 512M "$work/scratch.img"
mkfs.ext4 -q -F "$work/scratch.img"
mkdir "$mnt"
mount -o loop,nodev,nosuid "$work/scratch.img" "$mnt"
install -d -m 0700 "$mnt/home" "$mnt/tmp" "$mnt/fixture"

set +e
systemd-run --unit="$unit" --wait --collect --pipe --quiet \
    -p PrivateNetwork=yes -p ProtectSystem=strict -p ProtectHome=read-only -p PrivateDevices=yes \
    -p "TemporaryFileSystem=/tmp:size=64M,mode=1777 /var/tmp:size=16M,mode=1777" \
    -p ReadWritePaths="$mnt" -p MemoryMax=2G -p MemorySwapMax=0 -p TasksMax=256 -p AllowedCPUs=0-1 \
    -p RuntimeMaxSec=660 -p WorkingDirectory="$repo" -E HOME="$mnt/home" -E TMPDIR="$mnt/tmp" \
    "$python" -I -B "$repo/scripts/e2e-ui-oidc.py" --sandboxed --binary "$bin" \
    --node "$node" --chrome "$chrome" \
    --playwright "$repo/ui/node_modules/@playwright/test" \
    --axe "$repo/ui/node_modules/axe-core/axe.min.js" \
    --fixture-root "$mnt/fixture" --artifacts "$mnt/artifacts" --timeout 600 "$@"
status=$?
set -e
echo "runner exit $status"
if [ "$status" -ne 0 ] && [ "${KRONIK_M27_SINGLE_NODE:-}" = 1 ] &&
    "$python" -I -c '
import json, pathlib, sys
artifacts = pathlib.Path(sys.argv[1])
for name in ["browser-native-result.json", "approval-protection-result.json",
             "gateway-cookie-protection-result.json", "browser-failure-result.json"]:
    if not (artifacts / name).is_file():
        sys.exit(1)
failure = json.loads((artifacts / "browser-failure-result.json").read_text())
if failure.get("failed_stage") != "cluster-membership-required-not-standalone":
    sys.exit(1)
print("PASS: M27 on a single node:", len(failure["passed_checks"]), "checks up to the cluster gate, which needs M16")
' "$mnt/artifacts"; then
    status=0
fi
if [ -n "${ARTIFACTS:-}" ] && [ -d "$mnt/artifacts" ]; then
    mkdir -p "$ARTIFACTS"
    cp -r "$mnt/artifacts/." "$ARTIFACTS/"
    # Readable by the user who ran sudo.
    [ -z "${SUDO_UID:-}" ] || chown -R "$SUDO_UID:${SUDO_GID:-$SUDO_UID}" "$ARTIFACTS"
fi
exit "$status"
