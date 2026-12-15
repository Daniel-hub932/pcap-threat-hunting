# PCAP threat hunting with Zeek and Suricata

Offline analysis of three malware-traffic-analysis.net PCAPs (2019-10-05 "tinsolutions" exercise) plus one self-generated clean capture.

## Prerequisites
Docker, jq, 7z, git, bash.

## Rebuild and verify
1. `git clone git@github.com:Daniel-hub932/pcap-threat-hunting.git && cd pcap-threat-hunting`
2. `sha256sum -c evidence/MANIFEST.sha256` (every line must say OK)
3. Get the zip password from https://www.malware-traffic-analysis.net/about.html, then:
   `PCAP_ZIP_PASSWORD='<password>' scripts/fetch_pcaps.sh`
4. `source scripts/versions.env` and `docker pull` the pinned Zeek and Suricata images.
5. `scripts/verify_repro.sh` (expect OK for all cases, exit code 0)

## Layout
- `scripts/` run_pcap.sh, triage.sh, hunt.sh, verify_repro.sh, fetch_pcaps.sh, make_manifest.sh
- `rules/custom.rules` my 8 Suricata rules (SIDs 1000001-1000008); `rules/et-open/` pinned ET Open snapshot
- `output/<pcap>/` Zeek logs and Suricata eve.json (suricata-default = ET Open only, suricata-custom = my rules only)
- `analysis/<pcap>/` README, evidence files and hunt results per capture
- `tests/` rule matrix, false-positive check on the clean capture, expected alerts
- `attack-mapping.md`, `hunt-queries.md`
- No malware samples are stored. PCAPs are fetched by script (only the self-generated clean capture is committed).
