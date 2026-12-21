#!/usr/bin/env bash
# End-to-end ACME (ADR 0009): kronik's gateway gets a certificate from
# Pebble, Let's Encrypt's test CA, by TLS-ALPN-01 on its own port, serves
# HTTPS with it, and after a restart serves the cached certificate without a
# new order. pebble-challtestsrv answers DNS so that the test name resolves
# to 127.0.0.1. With `[gateway] preview_domain` and a `[tls] dns01_hook`
# (ADR 0026) it also gets `*.preview.kronik.test` by DNS-01: the hook sets
# the TXT records through challtestsrv's management API. Last, a second
# Pebble issues certificates that live five minutes: one order per certificate
# lifetime, a renewal at two thirds of the life, not one a minute (#1906).
#
# Usage: scripts/e2e-acme-pebble.sh [path/to/kronik]   (Linux x86_64)
# Downloads (pinned, checked) are cached in $KRONIK_PEBBLE_CACHE, by default
# /var/tmp/kronik-pebble.
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.."
bin="$(realpath "${1:-target/debug/kronik}")"
cache="${KRONIK_PEBBLE_CACHE:-/var/tmp/kronik-pebble}"
version=v2.10.1
release="https://github.com/letsencrypt/pebble/releases/download/$version"
raw="https://raw.githubusercontent.com/letsencrypt/pebble/$version"

fetch() { # url sha256 file
    if [ ! -f "$cache/$3" ] || ! echo "$2  $cache/$3" | sha256sum -c --quiet 2>/dev/null; then
        curl -fsSL -o "$cache/$3" "$1"
        echo "$2  $cache/$3" | sha256sum -c --quiet
    fi
}
mkdir -p "$cache"
fetch "$release/pebble-linux-amd64.tar.gz" \
    4f2fcb5bca8c85c9cf73ad140fccfc0d2be40bd81ab99879c79b7b8a0b4f70ed pebble.tar.gz
fetch "$release/pebble-challtestsrv-linux-amd64.tar.gz" \
    e93a5aa25ecdf3af2f9fbb2de32b0173e64a2eae81002a4ccfe35fa6f4f60b92 challtestsrv.tar.gz
fetch "$raw/test/certs/pebble.minica.pem" \
    0c502e52627ff7de972c7e9e065640103b4589b4e2d23d3fcf21bef1e3c8c67c minica.pem
fetch "$raw/test/certs/localhost/cert.pem" \
    c87fb918d9bac8db11aa54493b5f0cf6e0725a3fe73f617d1c64737e1ab4caf9 localhost-cert.pem
fetch "$raw/test/certs/localhost/key.pem" \
    0977979255b0e0721c17335c056b627f66a43cf56e5a52f3cda81fb111ecf00e localhost-key.pem
tar xzf "$cache/pebble.tar.gz" -C "$cache"
tar xzf "$cache/challtestsrv.tar.gz" -C "$cache"
pebble="$cache/pebble-linux-amd64/linux/amd64/pebble"
challtestsrv="$cache/pebble-challtestsrv-linux-amd64/linux/amd64/pebble-challtestsrv"
# The release tarballs carry the binaries without execute permission.
chmod +x "$pebble" "$challtestsrv"

free_port() { python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])'; }
acme_port=$(free_port); mgmt_port=$(free_port); dns_port=$(free_port); https_port=$(free_port)
chall_port=$(free_port)

work="$(mktemp -d /var/tmp/kronik-acme.XXXXXX)"
pids=()
cleanup() {
    for pid in "${pids[@]}"; do kill "$pid" 2>/dev/null || true; done
    wait 2>/dev/null || true
    rm -rf "$work"
}
trap cleanup EXIT

"$challtestsrv" -defaultIPv4 127.0.0.1 -defaultIPv6 "" -dnsserver "127.0.0.1:$dns_port" \
    -http01 "" -https01 "" -tlsalpn01 "" -doh "" -management "127.0.0.1:$chall_port" \
    >"$work/challtestsrv.log" 2>&1 &
pids+=($!)
# Pebble's configuration. Without `profiles` it issues certificates for 90
# days. With any, an order that names no profile, as kronik's do not, gets one
# at random: a test that changes the lifetime configures exactly one, by its
# `validityPeriod` in seconds.
pebble_config() { # file acme_port management_port tls_port [profiles]
    profiles=""
    test -z "${5:-}" || profiles=",\"profiles\": $5"
    cat >"$1" <<EOF
{"pebble": {
  "listenAddress": "127.0.0.1:$2",
  "managementListenAddress": "127.0.0.1:$3",
  "certificate": "$cache/localhost-cert.pem",
  "privateKey": "$cache/localhost-key.pem",
  "httpPort": $(free_port),
  "tlsPort": $4,
  "ocspResponderURL": "",
  "externalAccountBindingRequired": false$profiles
}}
EOF
}

start_pebble() { # config log
    PEBBLE_VA_NOSLEEP=1 PEBBLE_WFE_NONCEREJECT=0 \
        "$pebble" -config "$1" -dnsserver "127.0.0.1:$dns_port" >"$2" 2>&1 &
    pids+=($!)
}

pebble_config "$work/pebble.json" "$acme_port" "$mgmt_port" "$https_port"
start_pebble "$work/pebble.json" "$work/pebble.log"

# The DNS-01 hook: `<hook> present|cleanup <fqdn> <value>`, here against
# challtestsrv instead of a real DNS provider's API.
cat >"$work/dns01-hook" <<EOF
#!/bin/sh
set -eu
case "\$1" in
present) path=set-txt; body="{\"host\":\"\$2\",\"value\":\"\$3\"}" ;;
cleanup) path=clear-txt; body="{\"host\":\"\$2\"}" ;;
*) echo "unknown action \$1" >&2; exit 2 ;;
esac
echo "\$1 \$2" >>"$work/dns01-calls"
env >>"$work/hook-env"
curl -fsS -d "\$body" "http://127.0.0.1:$chall_port/\$path"
EOF
chmod +x "$work/dns01-hook"

cat >"$work/kronik.toml" <<EOF
[server]
data_dir = "$work/data"
api_socket = "$work/api.sock"
http_listen = "127.0.0.1:$https_port"
admin_listen = "127.0.0.1:$(free_port)"

[gateway]
preview_domain = "preview.kronik.test"

[tls]
mode = "acme"
domains = ["kronik.test"]
acme_email = "ops@kronik.test"
acme_directory = "https://127.0.0.1:$acme_port/dir"
acme_ca_file = "$cache/minica.pem"
dns01_hook = "$work/dns01-hook"
dns01_propagation = "0s"
EOF

# The master key comes from the environment, to check that the hook never
# sees it; DNS_API_TOKEN stands in for the hook's DNS credentials.
start_kronik() { # config log file
    KRONIK_LOG=info KRONIK_MASTER_KEY="$(printf '%064d' 7)" DNS_API_TOKEN=dns \
        "$bin" serve --config "$1" >"$2" 2>&1 &
    pids+=($!)
    kronik_pid=$!
}

# Serves HTTPS on a port with a certificate that chains to the given Pebble
# root: the gateway answers a request for no route with ROUTE_NOT_FOUND.
serves() { # port root
    local name=${3:-kronik.test}
    curl -sS --max-time 5 --cacert "$2" --resolve "$name:$1:127.0.0.1" \
        "https://$name:$1/" 2>/dev/null | grep -q ROUTE_NOT_FOUND
}

https_ok() { serves "$https_port" "$work/pebble-root.pem"; }

# A preview name gets the wildcard certificate: curl checks that it chains to
# Pebble's root and covers the name. Any HTTP answer will do.
preview_tls_ok() {
    curl -sS --max-time 5 --cacert "$work/pebble-root.pem" -o /dev/null \
        --resolve "abc.preview.kronik.test:$https_port:127.0.0.1" \
        "https://abc.preview.kronik.test:$https_port/" 2>/dev/null
}

wait_for() { # description command...
    local what=$1; shift
    for _ in $(seq 1 120); do
        if "$@"; then return 0; fi
        sleep 0.5
    done
    echo "error: timed out waiting for $what" >&2
    for log in "$work"/*.log; do echo "== $log" >&2; tail -20 "$log" >&2; done
    exit 1
}

wait_for "Pebble" curl -fs --cacert "$cache/minica.pem" -o /dev/null "https://127.0.0.1:$acme_port/dir"
curl -fsS --cacert "$cache/minica.pem" "https://127.0.0.1:$mgmt_port/roots/0" >"$work/pebble-root.pem"

start_kronik "$work/kronik.toml" "$work/kronik-1.log"
wait_for "a certificate from Pebble" https_ok
grep -q "ACME: installed a new certificate" "$work/kronik-1.log"
echo "ok: the gateway got a certificate from Pebble by TLS-ALPN-01 and serves HTTPS"
wait_for "the wildcard certificate from Pebble" preview_tls_ok
grep -q "present _acme-challenge.preview.kronik.test." "$work/dns01-calls"
grep -q "cleanup _acme-challenge.preview.kronik.test." "$work/dns01-calls"
grep -q "^DNS_API_TOKEN=dns$" "$work/hook-env"
if grep -q "^KRONIK_MASTER_KEY=" "$work/hook-env"; then
    echo "error: the DNS-01 hook saw KRONIK_MASTER_KEY" >&2
    exit 1
fi
echo "ok: the gateway got *.preview.kronik.test by DNS-01 through the hook and serves it by SNI"
cp "$work/dns01-calls" "$work/dns01-calls-1"

kill "$kronik_pid"
wait "$kronik_pid" 2>/dev/null || true
sed -i 's/^domains = .*/domains = ["kronik.test", "api.kronik.test"]/' "$work/kronik.toml"
start_kronik "$work/kronik.toml" "$work/kronik-expanded.log"
wait_for "the added name" serves "$https_port" "$work/pebble-root.pem" api.kronik.test
https_ok
test "$(grep -c "ACME: installed a new certificate" "$work/kronik-expanded.log")" = 1
echo "ok: adding a name orders one certificate covering both names"

kill "$kronik_pid"
wait "$kronik_pid" 2>/dev/null || true
sed -i 's/^domains = .*/domains = ["api.kronik.test", "kronik.test"]/' "$work/kronik.toml"
start_kronik "$work/kronik.toml" "$work/kronik-2.log"
wait_for "the restarted gateway" https_ok
serves "$https_port" "$work/pebble-root.pem" api.kronik.test
wait_for "the restarted gateway's wildcard certificate" preview_tls_ok
if grep -q "ACME: installed a new certificate" "$work/kronik-2.log"; then
    echo "error: the restart ordered a new certificate instead of using the cached one" >&2
    exit 1
fi
if ! cmp -s "$work/dns01-calls" "$work/dns01-calls-1"; then
    echo "error: the restart ran the DNS-01 hook instead of using the cached wildcard" >&2
    exit 1
fi
echo "ok: after a restart the gateway serves the cached certificate without a new order"

# An older gateway might have left a readable cache directory and only
# the start of account.json. Force a new order without deleting the account.
kill "$kronik_pid"
wait "$kronik_pid" 2>/dev/null || true
cache_dir=$(dirname "$work"/data/tls/acme/*/account.json)
test "$(stat -c %a "$cache_dir")" = 700
for file in "$cache_dir"/account.json "$cache_dir"/*.pem; do
    test "$(stat -c %a "$file")" = 600
done
chmod 755 "$cache_dir"
truncate -s 8 "$cache_dir/account.json"
rm "$cache_dir/certificate.pem"
start_kronik "$work/kronik.toml" "$work/kronik-3.log"
wait_for "a new order with a replacement account" https_ok
grep -q 'ACME: truncated credentials' "$work/kronik-3.log"
python3 -m json.tool "$cache_dir/account.json" >/dev/null
test "$(stat -c %a "$cache_dir/account.json")" = 600
echo "ok: the gateway replaced a truncated account and obtained a new certificate"
kill "$kronik_pid"
wait "$kronik_pid" 2>/dev/null || true

# A certificate that lives 30 days or less was re-ordered every minute: its
# renewal came 30 days before an expiry that was nearer than that (#1906).
# Renewal now waits for the last third of the life. A second Pebble issues
# certificates that live five minutes, to the gateway alone: one order at the
# start, none while two thirds of the life remain (one a minute is two), then
# exactly one renewal, 200 seconds in and before the first certificate
# expires at 300.
short_acme=$(free_port); short_mgmt=$(free_port); short_https=$(free_port)
pebble_config "$work/pebble-short.json" "$short_acme" "$short_mgmt" "$short_https" \
    '{"shortlived": {"validityPeriod": 300}}'
start_pebble "$work/pebble-short.json" "$work/pebble-short.log"
wait_for "the Pebble that issues five-minute certificates" \
    curl -fs --cacert "$cache/minica.pem" -o /dev/null "https://127.0.0.1:$short_acme/dir"
curl -fsS --cacert "$cache/minica.pem" "https://127.0.0.1:$short_mgmt/roots/0" >"$work/pebble-short-root.pem"
cat >"$work/kronik-short.toml" <<EOF
[server]
data_dir = "$work/data-short"
api_socket = "$work/api-short.sock"
http_listen = "127.0.0.1:$short_https"
admin_listen = "127.0.0.1:$(free_port)"

[tls]
mode = "acme"
domains = ["kronik.test"]
acme_email = "ops@kronik.test"
acme_directory = "https://127.0.0.1:$short_acme/dir"
acme_ca_file = "$cache/minica.pem"
EOF
short_orders() { grep -c "ACME: installed a new certificate" "$work/kronik-short.log" || true; }
start_kronik "$work/kronik-short.toml" "$work/kronik-short.log"
wait_for "a certificate that lives five minutes" serves "$short_https" "$work/pebble-short-root.pem"
installed=$(date +%s)
sleep 150
if [ "$(short_orders)" != 1 ]; then
    echo "error: $(short_orders) orders in 150 seconds for a certificate that lives five minutes; the renewal is due at two thirds of its life" >&2
    exit 1
fi
echo "ok: a certificate that lives five minutes is not re-ordered while two thirds of its life remain"
until [ "$(short_orders)" -ge 2 ] || [ "$(( $(date +%s) - installed ))" -ge 270 ]; do sleep 1; done
renewed=$(( $(date +%s) - installed ))
if [ "$(short_orders)" != 2 ]; then
    echo "error: $(short_orders) orders after $renewed seconds for a certificate that lives five minutes" >&2
    exit 1
fi
if [ "$renewed" -lt 190 ] || [ "$renewed" -gt 250 ]; then
    echo "error: the renewal came after $renewed seconds, not at two thirds of the five minutes" >&2
    exit 1
fi
echo "ok: a certificate that lives five minutes is renewed once, at two thirds of its life"
