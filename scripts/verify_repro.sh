#!/usr/bin/env bash
# Reruns each PCAP and compares alerts (1-second resolution) to tests/expected-alerts/.
# Suricata offline mode can occasionally drop/shift a stream-based alert between runs,
# so each case is retried up to MAX_TRIES times and the attempt count is printed.
cd "$(dirname "$0")/.." || exit 1
MAX_TRIES=3
rc=0
norm='select(.event_type=="alert") | [.timestamp[0:19],.src_ip,.src_port,.dest_ip,.dest_port,.proto,.alert.signature_id] | @tsv'
for pcap in pcaps/*.pcap; do
  n=$(basename "$pcap" .pcap)
  for kind in default custom; do
    exp="tests/expected-alerts/$n.$kind.tsv"
    [ -f "$exp" ] || continue
    ok=0
    for try in $(seq 1 $MAX_TRIES); do
      OUT_ROOT=.verify scripts/run_pcap.sh "$pcap" >/dev/null 2>&1
      if jq -r "$norm" ".verify/$n/suricata-$kind/eve.json" | sort | diff -q - "$exp" >/dev/null; then ok=1; break; fi
    done
    if [ $ok = 1 ]; then echo "OK    $n $kind (attempt $try)"; else echo "DIFF  $n $kind (after $MAX_TRIES attempts)"; rc=1; fi
  done
done
exit $rc
