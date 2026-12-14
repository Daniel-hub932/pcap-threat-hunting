#!/usr/bin/env bash
# Usage: scripts/run_pcap.sh pcaps/<file>.pcap
# Runs Zeek once, then Suricata twice (default ET Open rules, then custom rules only).
set -euo pipefail
cd "$(dirname "$0")/.."
source scripts/versions.env

FILE="$(basename "${1:?usage: scripts/run_pcap.sh pcaps/<file>.pcap}")"
[ -f "pcaps/$FILE" ] || { echo "pcaps/$FILE not found"; exit 1; }
NAME="${FILE%.*}"
OUT="${OUT_ROOT:-output}/$NAME"
UG="$(id -u):$(id -g)"

rm -rf "$OUT"
mkdir -p "$OUT/zeek" "$OUT/suricata-default" "$OUT/suricata-custom"

echo "== Zeek: $FILE =="
docker run --rm --network none -e UG="$UG" --entrypoint sh \
  -v "$PWD/pcaps:/pcaps:ro" -v "$PWD/$OUT/zeek:/out" \
  "$ZEEK_IMAGE" -c 'cd /out && zeek -C -r "/pcaps/$1" local; rc=$?; chown -R "$UG" /out; exit $rc' _ "$FILE"

suri() {  # usage: suri <rules dir> <rules file name> <log dir>
  docker run --rm --network none -e UG="$UG" --entrypoint sh \
    -v "$PWD/pcaps:/pcaps:ro" -v "$PWD/$1:/rules:ro" -v "$PWD/$3:/logs" \
    "$SURICATA_IMAGE" -c 'suricata --runmode single -c /etc/suricata/suricata.yaml -r "/pcaps/$1" -k none --set app-layer.protocols.tls.ja3-fingerprints=yes -S "/rules/$2" -l /logs; rc=$?; chown -R "$UG" /logs; exit $rc' _ "$FILE" "$2"
}

echo "== Suricata, default ET Open rules =="
suri rules/et-open/rules suricata.rules "$OUT/suricata-default"

if [ -s rules/custom.rules ]; then
  echo "== Suricata, custom rules only =="
  suri rules custom.rules "$OUT/suricata-custom"
fi

echo "== Alert counts for $NAME =="
for d in suricata-default suricata-custom; do
  f="$OUT/$d/eve.json"
  if [ -f "$f" ]; then echo "$d: $(jq -c 'select(.event_type=="alert")' "$f" | wc -l) alerts"; fi
done
