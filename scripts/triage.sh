#!/usr/bin/env bash
# Usage: scripts/triage.sh <pcap-name>   (the folder name under output/)
set -uo pipefail
cd "$(dirname "$0")/.."
P="${1:?usage: scripts/triage.sh <pcap-name>}"
Z="output/$P/zeek"; E="output/$P/suricata-default/eve.json"
[ -d "$Z" ] || { echo "no $Z - run scripts/run_pcap.sh first"; exit 1; }

run() {  # run <evidence-name> <log file needed> <command>
  if [ ! -f "$2" ]; then echo "skip  $1 (missing $2)"; return; fi
  scripts/ev.sh "$P" "$1" "$3" >/dev/null 2>&1; echo "wrote $1"
}

run 01-timespan        "$Z/conn.log" "cat $Z/conn.log | scripts/zeek-cut -u ts | sort | sed -n '1p;\$p'"
run 02-top-talkers     "$Z/conn.log" "cat $Z/conn.log | scripts/zeek-cut id.orig_h id.resp_h | sort | uniq -c | sort -rn | head -20"
run 03-bytes-by-dest   "$Z/conn.log" "cat $Z/conn.log | scripts/zeek-cut id.resp_h resp_bytes | awk '{b[\$1]+=\$2} END{for(k in b) print b[k], k}' | sort -rn | head -15"
run 04-alert-signatures "$E" "jq -r 'select(.event_type==\"alert\") | .alert.signature' $E | sort | uniq -c | sort -rn"
run 05-alert-detail    "$E" "jq -r 'select(.event_type==\"alert\") | [.timestamp,.src_ip,.dest_ip,.dest_port,.alert.signature_id,.alert.signature]|@tsv' $E | sort"
run 06-dns-top         "$Z/dns.log" "cat $Z/dns.log | scripts/zeek-cut query | sort | uniq -c | sort -rn | head -40"
run 07-dns-nxdomain    "$Z/dns.log" "cat $Z/dns.log | scripts/zeek-cut query rcode_name | awk '\$2==\"NXDOMAIN\"{print \$1}' | sort | uniq -c | sort -rn | head -20"
run 08-http-requests   "$Z/http.log" "cat $Z/http.log | scripts/zeek-cut -u ts id.orig_h id.resp_h host uri method status_code user_agent | head -80"
run 09-http-useragents "$Z/http.log" "cat $Z/http.log | scripts/zeek-cut user_agent | sort | uniq -c | sort -rn"
run 10-http-downloads  "$Z/http.log" "cat $Z/http.log | scripts/zeek-cut -u ts id.orig_h host uri resp_mime_types resp_body_len | grep -Ei 'exe|dll|msi|zip|dosexec|octet' || true"
run 11-tls-sni         "$Z/ssl.log"  "cat $Z/ssl.log | scripts/zeek-cut -u ts id.orig_h id.resp_h server_name subject issuer | head -50"
run 12-tls-ja3         "$E"          "jq -r 'select(.event_type==\"tls\") | [.src_ip,.tls.sni,.tls.ja3.hash]|@tsv' $E | sort | uniq -c | sort -rn | head -30"
run 13-beacon-candidates "$Z/conn.log" "cat $Z/conn.log | scripts/zeek-cut ts id.orig_h id.resp_h id.resp_p | sort -n | awk '{k=\$2\" \"\$3\" \"\$4; if(k in last){d=\$1-last[k]; n[k]++; s[k]+=d; q[k]+=d*d} last[k]=\$1} END{for(k in n){m=s[k]/n[k]; v=q[k]/n[k]-m*m; if(v<0)v=0; if(n[k]>=8) printf \"%s conns=%d mean=%.1fs sd=%.1fs\\n\", k, n[k]+1, m, sqrt(v)}}' | sort -t= -k2 -nr | head -20"
run 14-files           "$Z/files.log" "cat $Z/files.log | scripts/zeek-cut -u ts tx_hosts rx_hosts mime_type filename total_bytes sha256 | head -40"
run 15-dhcp            "$Z/dhcp.log" "cat $Z/dhcp.log | scripts/zeek-cut -u ts client_addr mac host_name | sort -u | head -20"
run 17-kerberos        "$Z/kerberos.log" "cat $Z/kerberos.log | scripts/zeek-cut -u ts id.orig_h client service success | sort -u | head -30"
echo "done: analysis/$P/evidence/"
