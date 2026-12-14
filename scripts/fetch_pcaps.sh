#!/usr/bin/env bash
# Downloads the exercise PCAPs listed in pcaps/SOURCES.md and checks their SHA-256.
# The zip password is published at https://www.malware-traffic-analysis.net/about.html
# Usage: PCAP_ZIP_PASSWORD='...' scripts/fetch_pcaps.sh
set -euo pipefail
cd "$(dirname "$0")/.."
: "${PCAP_ZIP_PASSWORD:?set PCAP_ZIP_PASSWORD (see the About page of malware-traffic-analysis.net)}"
ZIP_URL="https://www.malware-traffic-analysis.net/2019/10/05/2019-10-05-traffic-analysis-exercise-pcaps.zip"
mkdir -p pcaps
tmp="$(mktemp -d)"
curl -fL -o "$tmp/a.zip" "$ZIP_URL"
7z x -y -p"$PCAP_ZIP_PASSWORD" -o"$tmp/x" "$tmp/a.zip" >/dev/null
find "$tmp/x" -type f \( -iname '*.pcap' -o -iname '*.pcapng' \) -exec cp -v {} pcaps/ \;
rm -rf "$tmp"
(cd pcaps && sha256sum -c SHA256SUMS.txt)
