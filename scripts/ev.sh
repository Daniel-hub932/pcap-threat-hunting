#!/usr/bin/env bash
# usage: scripts/ev.sh <pcap-name> <evidence-name> '<shell command>'
set -euo pipefail
cd "$(dirname "$0")/.."
d="analysis/$1/evidence"; mkdir -p "$d"
f="$d/$2.txt"
{ echo "# PCAP: $1"; echo "# Command: $3"; echo; bash -c "$3"; } > "$f" 2>&1
echo "wrote $f"; head -n 15 "$f"
