#!/usr/bin/env bash
# Usage: scripts/hunt.sh <dir-with-zeek-logs> [path/to/eve.json] [query-number 1-5]
# Needs: zeek-cut (on PATH, or the scripts/zeek-cut wrapper), awk, jq.
set -uo pipefail
Z="${1:?usage: hunt.sh <zeek-log-dir> [eve.json] [1-5]}"; E="${2:-}"; ONLY="${3:-}"
if command -v zeek-cut >/dev/null 2>&1; then ZC=zeek-cut; else ZC="$(dirname "$0")/zeek-cut"; fi
want() { [ -z "$ONLY" ] || [ "$ONLY" = "$1" ]; }
have() { [ -f "$Z/$1" ] || { echo "(no $1 in $Z)"; return 1; }; }

if want 1; then
  echo "### Q1 Beacon candidates: 8+ connections, interval sd < 10% of mean (src dst port)"
  have conn.log && $ZC ts id.orig_h id.resp_h id.resp_p < "$Z/conn.log" | sort -n | awk -F'\t' '
    { k=$2" "$3" "$4; if (k in last) { d=$1-last[k]; n[k]++; s[k]+=d; q[k]+=d*d } last[k]=$1 }
    END { for (k in n) { if (n[k]<7) continue; m=s[k]/n[k]; v=q[k]/n[k]-m*m; if (v<0) v=0; sd=sqrt(v);
          if (m>0 && sd<0.1*m) printf "%s conns=%d mean=%.1fs sd=%.1fs\n", k, n[k]+1, m, sd } }' | sort -t= -k2 -nr | head -20
fi

if want 2; then
  echo "### Q2 DNS: hosts querying 20+ unique subdomains of one parent domain (tunnelling / DGA sign)"
  have dns.log && $ZC id.orig_h query < "$Z/dns.log" | awk -F'\t' '
    { n=split($2,a,"."); if (n>=2) { p=a[n-1]"."a[n]; k=$1" "p; if (!seen[k" "$2]++) u[k]++ } }
    END { for (k in u) if (u[k]>=20) print u[k], k }' | sort -rn | head -20
  echo "--- query names longer than 50 characters"
  have dns.log && $ZC id.orig_h query < "$Z/dns.log" | awk -F'\t' 'length($2)>50' | sort | uniq -c | sort -rn | head -20
fi

if want 3; then
  echo "### Q3 HTTP: raw-IP host, executable-type URI or MIME, or no User-Agent"
  have http.log && $ZC ts id.orig_h id.resp_h host uri user_agent resp_mime_types < "$Z/http.log" | awk -F'\t' '
    ($4 ~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+(:[0-9]+)?$/) || ($5 ~ /\.(exe|dll|msi|jar|ps1|hta)(\?|$)/) || ($7 ~ /dosexec/) || ($6=="-")' | head -40
fi

if want 4; then
  echo "### Q4 TLS: connections with no server name, and rare JA3 hashes per source"
  have ssl.log && $ZC id.orig_h id.resp_h id.resp_p server_name < "$Z/ssl.log" | awk -F'\t' '$4=="-"' | sort | uniq -c | sort -rn | head -20
  if [ -n "$E" ] && [ -f "$E" ]; then
    jq -r 'select(.event_type=="tls") | [(.tls.ja3.hash // "none"), .src_ip] | @tsv' "$E" | sort | uniq -c | sort -n | head -20
  else echo "(no eve.json given: skipping JA3 part)"; fi
fi

if want 5; then
  echo "### Q5 Outbound-heavy connections: orig_bytes > 1 MB and > 5x resp_bytes (exfiltration candidates)"
  have conn.log && $ZC id.orig_h id.resp_h id.resp_p duration orig_bytes resp_bytes < "$Z/conn.log" | awk -F'\t' '
    $5 ~ /^[0-9]+$/ && $6 ~ /^[0-9]+$/ && $5>1000000 && $5>5*$6' | sort -t"$(printf '\t')" -k5 -nr | head -20
fi
