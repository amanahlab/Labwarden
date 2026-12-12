#!/usr/bin/env sh
# Refresh the embedded v1 snapshot. Only the maintainer fetches CentOS Stream:
# CentOS Linux stopped at 8, so its product endpoint has no cycle 9.
set -eu
cd "$(dirname "$0")/../server/internal/eol/data"
raw=$(mktemp ./products.XXXXXX)
out=$(mktemp ./snapshot.XXXXXX)
trap 'rm -f "$raw" "$out"' EXIT

set --
for product in debian ubuntu alpine-linux rhel rocky-linux almalinux fedora centos \
    amazon-linux opensuse sles oracle-linux centos-stream; do
    set -- "$@" "https://endoflife.date/api/v1/products/$product"
done
docker run --rm curlimages/curl:8.11.1@sha256:c1fe1679c34d9784c1b0d1e5f62ac0a79fca01fb6377cdd33e90473c6f9f9a69 \
    --fail-early -fsS --max-time 20 --max-filesize 16777216 "$@" >"$raw"

# Raspberry Pi OS follows Debian LTS (https://www.raspberrypi.com/for-industry/software-support/).
# SLES 12 and 15 end with their final service packs (https://www.suse.com/lifecycle/).
docker run --rm -i ghcr.io/jqlang/jq:1.8.1@sha256:4f34c6d23f4b1372ac789752cc955dc67c2ae177eb1b5860b75cdc5091ce6f91 \
    -ers --argjson expected "$#" '
    if length != $expected or any(.[]; (.result.releases | length) == 0)
      then error("incomplete product data") else . end
    | map(.result | {key: .name, value: [.releases[] |
        {name, isEol, eolFrom, eoasFrom, isLts, latest: (.latest | if . then {name} else null end)}]})
    | from_entries
    | .centos += [."centos-stream"[] | select(.name == "9")]
    | del(."centos-stream")
    | .raspbian = [.debian[] | select(.name | test("^(10|11|12|13)$")) | .latest = null]
    | .sles += [.sles[] | select(.name == "12.5" or .name == "15.7") | .name |= split(".")[0]]
    | "{\n  \"generated_at\": \"\(now | strftime("%Y-%m-%dT00:00:00Z"))\",\n  \"products\": {\n" +
      (to_entries | map("    \(.key | tojson): [\n" +
        (.value | map("      " + tojson) | join(",\n")) + "\n    ]") | join(",\n")) +
      "\n  }\n}"
    ' <"$raw" >"$out"
chmod 644 "$out"
mv "$out" endoflife.json
