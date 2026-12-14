# 2019-10-05-traffic-analysis-exercise-part-3

Source page: https://www.malware-traffic-analysis.net/2019/10/05/index.html
File: 2019-10-05-traffic-analysis-exercise-part-3.pcap
SHA-256: 4f531c25b57028316f8ed0b451f42bdef4708a3f4547f5e3001bfb4a24ceabf7
Archive: password-protected zip (password published on the site's About page)
Evidence folder: analysis/2019-10-05-traffic-analysis-exercise-part-3/evidence/

## Summary
Between 17:05:02 and 17:37:12 UTC on 2019-10-05, the Windows host 172.16.2.83 (Mothra-Rulez-PC, user lyndon.russ) downloaded form.msi from 185.225.17[.]53 at 17:06:32. From 17:07:44 it sent HTTP POST requests to http://185.225.19[.]35/fakeurl.htm on port 443 with the User-Agent "NetSupport Manager/1.3", about once a minute until the capture ended, and twice looked up its location at geo.netsupportsoftware[.]com. ET rules classify the POSTs as NetSupport remote-admin check-ins. NetSupport Manager is a legitimate remote administration tool that attackers also abuse, so this pattern is consistent with a remote-access tool installed from the downloaded MSI.

## Affected hosts
| IP | Name / user | Role | Evidence |
| --- | --- | --- | --- |
| 172.16.2.83 | Mothra-Rulez-PC, MAC 14:9f:e8:39:13:1b, user lyndon.russ | Victim | evidence/15-dhcp.txt, 17-kerberos.txt |
| 172.16.2.2 | Tinsolutions-DC | Domain controller | scenario page |

## Timeline (UTC, 2019-10-05)
| Time | Event | Log | Evidence |
| --- | --- | --- | --- |
| 17:05:02 | DHCP lease, name Mothra-Rulez-PC | dhcp.log | 15 |
| 17:05:04-17:05:12 | Normal Kerberos logons, user lyndon.russ | kerberos.log | 17 |
| 17:06:32 | GET http://185.225.17[.]53/form.msi, User-Agent "Windows Installer"; ET rule "Observed MSI Download" (SID 2048100) fires. Zeek labels the file application/msword. | http.log, eve.json | 08, 10, 05 |
| 17:07:44 | First connection to 185.225.19[.]35:443 (lasts 1072 s); POST http://185.225.19[.]35/fakeurl.htm, User-Agent NetSupport Manager/1.3 | http.log, conn.log | 08, 20 |
| 17:07:44 | GET geo.netsupportsoftware[.]com/location/loca.asp from 62.172.138[.]35, no User-Agent (SID 2034559) | http.log, eve.json | 08, 05 |
| 17:07:45-17:37:12 | NetSupport check-in alerts (SID 2035892) about every 60 seconds | eve.json | 04, 05 |
| 17:27:09 | Second connection to 185.225.19[.]35:443 (lasts 603 s); second geolocation lookup at 17:27:10 | conn.log, http.log | 20, 08 |

## Indicators (defanged)
| Type | Value | Evidence |
| --- | --- | --- |
| IP | 185.225.17[.]53 (serves /form.msi) | 08 |
| IP | 185.225.19[.]35:443 (check-in server) | 08, 20 |
| URI | http://185.225.19[.]35/fakeurl.htm | 08 |
| User-Agent | NetSupport Manager/1.3 | 08 |
| Domain / IP | geo.netsupportsoftware[.]com / 62.172.138[.]35 | 08 |

## Suricata evidence
Default ET Open rules: see evidence/04-alert-signatures.txt (33 check-ins, 33 "HTTP traffic on port 443 (POST)", 4 responses, 2 geolocation lookups) and 05-alert-detail.txt (also the MSI download alert). Custom rules: 70 alerts (SIDs 1000001 x33, 1000004 x2, 1000005 x33, 1000008 x2; see tests/rule-matrix.txt).
Note: the two alerts timestamped 17:05:02.03 were raised by a flow timeout (pkt_src "stream (flow timeout)") and carry the client port 49230 of the second connection (17:27:09), so the timestamp is wrong and the alerts are not early activity (evidence/23-early-alert.txt).

## Uncertainty
- The NetSupport label comes from ET rules and the User-Agent. Whether a person was remotely controlling the host is not shown.
- The MSI file is not available, so its contents are unknown. Zeek and Suricata label it differently (application/msword and "MSI download").
- The 60-second check-ins ride inside two long connections, so the connection-count beacon query in scripts/hunt.sh does not see them.
