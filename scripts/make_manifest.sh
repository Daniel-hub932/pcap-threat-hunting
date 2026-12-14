#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
find output analysis tests rules scripts attack-mapping.md hunt-queries.md \
     pcaps/SOURCES.md pcaps/SHA256SUMS.txt evidence/tool-versions.txt \
     -type f ! -name MANIFEST.sha256 -print0 \
  | LC_ALL=C sort -z | xargs -0 sha256sum > evidence/MANIFEST.sha256
echo "files listed: $(wc -l < evidence/MANIFEST.sha256)"
sha256sum -c evidence/MANIFEST.sha256 | grep -vc ': OK$' || true
