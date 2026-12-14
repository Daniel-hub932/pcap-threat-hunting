# MITRE ATT&CK mapping

Only behaviours visible in network logs are mapped. Technique names follow https://attack.mitre.org/ (check names against the current version before submitting).
Paths are relative to analysis/<pcap>/evidence/. Part-1, part-2 and part-3 are the PCAPs named 2019-10-05-traffic-analysis-exercise-part-N.

## Findings
| PCAP | Finding | Tactic | Technique | Log evidence | Evidence file | Confidence |
| --- | --- | --- | --- | --- | --- | --- |
| part-1 | Executable downloaded over HTTP from www.pieceofpassion[.]net | Command and Control | T1105 Ingress Tool Transfer | http.log (x-dosexec), files.log (hash 272ac7d9...) | 08, 10, 14 | High |
| part-1 | POSTs to three external servers with one User-Agent, URIs ending /sess/ | Command and Control | T1071.001 Application Layer Protocol: Web Protocols | http.log, Suricata Emotet alerts | 08, 05 | High |
| part-1 | Cleartext HTTP on ports 443 and 8080 | Command and Control | T1571 Non-Standard Port | http.log, SID 2013926 | 08, 05 | Medium |
| part-2 | Executable downloaded from xoccolearp[.]com | Command and Control | T1105 Ingress Tool Transfer | http.log (x-dosexec) | 08, 10 | High |
| part-2 | Repeated GETs of long /images/....avi URIs to three servers | Command and Control | T1071.001 Application Layer Protocol: Web Protocols | http.log, Ursnif alerts, custom SID 1000006 | 08, 05 | High |
| part-2 | DNS lookup of myip.opendns[.]com | Discovery | T1016 System Network Configuration Discovery | dns.log | 22, 05 | Medium |
| part-2 | 202 completed TLS connections to 5.188.232[.]221:443, no server name, about every 6 s | Command and Control | T1573 Encrypted Channel | conn.log, ssl.log | 13, 21, 24, 25 | Low |
| part-3 | form.msi downloaded from 185.225.17[.]53 | Command and Control | T1105 Ingress Tool Transfer | http.log, SID 2048100 | 08, 10, 05 | High |
| part-3 | NetSupport Manager check-ins about every 60 s to 185.225.19[.]35 | Command and Control | T1219 Remote Access Tools (called Remote Access Software in older ATT&CK versions) | http.log (User-Agent), SID 2035892 | 08, 04 | High |
| part-3 | HTTP POSTs on port 443 | Command and Control | T1571 Non-Standard Port | http.log, SID 2013926 | 08, 04 | Medium |
| part-3 | Lookup of location at geo.netsupportsoftware[.]com | Discovery | T1614 System Location Discovery | http.log | 08, 05 | Medium |

## Seen but not mapped
- part-1: outbound mail on ports 25, 465 and 587 and one message with a Word attachment (evidence 18, 19). The logs show the sending but not the campaign, so no single technique is claimed.
- part-1: OpenNIC-TLD and dynamic DNS lookups (SIDs 2029962, 2036094). The only evidence is ET rule names, so no technique is claimed.

## Custom detections and the techniques they cover
| SID | Detects | Technique |
| --- | --- | --- |
| 1000001 | Cleartext HTTP POST on port 443 or 8080 | T1571, T1071.001 |
| 1000002 | POST to a URI ending /sess/ | T1071.001 |
| 1000003 | IE7 compat-mode User-Agent | T1071.001 |
| 1000004 | GET with no User-Agent | T1105 |
| 1000005 | NetSupport Manager User-Agent | T1219 |
| 1000006 | Long /images/....avi URI with _2F | T1071.001 |
| 1000007 | DNS query for myip.opendns[.]com | T1016 |
| 1000008 | New connection to IPs seen as C2 | T1071.001 |
