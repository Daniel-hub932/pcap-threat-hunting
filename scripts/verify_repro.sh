#!/usr/bin/env bash
# Reruns every PCAP into .verify/ and compares alerts with tests/expected-alerts/.
set -uo pipefail
cd "$(dirname "$0")/.."
rm -rf .verify; fail=0
norm() { jq -r 'select(.event_type=="alert") | [.timestamp[0:19],.src_ip,.src_port,.dest_ip,.dest_port,.proto,.alert.signature_id] | @tsv' "$1" | sort; }
for f in pcaps/*.pcap pcaps/*.pcapng pcaps/*.cap; do
  [ -f "$f" ] || continue
  n="$(basename "${f%.*}")"
  OUT_ROOT=.verify scripts/run_pcap.sh "$f" >/dev/null
  for kind in default custom; do
    new=".verify/$n/suricata-$kind/eve.json"; exp="tests/expected-alerts/$n.$kind.tsv"
    [ -f "$new" ] || continue
    if diff -q <(norm "$new") "$exp" >/dev/null 2>&1; then echo "OK    $n $kind"; else echo "DIFF  $n $kind"; fail=1; fi
  done
done
exit $fail
