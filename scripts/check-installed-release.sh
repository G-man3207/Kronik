#!/bin/sh
set -eu

expected=$1
bin=$2
cmp "$expected/kronik" "$bin/kronik"
for file in LICENSE NOTICE THIRD_PARTY_LICENSES.txt; do
    cmp "$expected/$file" "$bin/kronik-licenses/$file"
    test -s "$bin/kronik-licenses/$file"
done
exec "$bin/kronik" --version
