# 2019-10-05-traffic-analysis-exercise-part-1

Source page: https://www.malware-traffic-analysis.net/2019/10/05/index.html
File: 2019-10-05-traffic-analysis-exercise-part-1.pcap
SHA-256: cf438ab09adf3dca9a3ff3290a4b71b85cefd18ad1f1c5595399ad87a74a0086
Archive: password-protected zip (password published on the site's About page)
Evidence folder: analysis/2019-10-05-traffic-analysis-exercise-part-1/evidence/

## Summary
Between 17:20:44 and 17:26:28 UTC on 2019-10-03 (about 6 minutes), the Windows 7 host 172.16.2.197 (Burgess-Win7-PC, user theodore.burgess, domain tinsolutions[.]net) downloaded a Windows executable over HTTP from www.pieceofpassion[.]net at 17:21:59. About 28 seconds later it began sending HTTP POST requests to three external servers on ports 443 and 8080, all with the same IE7-style User-Agent. Default ET rules classify these POSTs as Emotet C2 activity (14 alerts). The executable itself is not in the PCAP capture output (hashes only), so the link between the download and the C2 traffic rests on timing and on the ET classification, not on proof.

## Affected hosts
| IP | Name / user | Role | Evidence |
| --- | --- | --- | --- |
| 172.16.2.197 | Burgess-Win7-PC, MAC b8:97:5a:34:cd:91, user theodore.burgess | Victim | evidence/15-dhcp.txt, 16-dhcp-client.txt, 17-kerberos.txt |
| 172.16.2.2 | Tinsolutions-DC | Domain controller (normal logins and DNS) | scenario page, evidence/17-kerberos.txt |

## Timeline (UTC, 2019-10-03)
| Time | Event | Log | Evidence |
| --- | --- | --- | --- |
| 17:20:44 | Victim receives DHCP lease, name Burgess-Win7-PC | dhcp.log | 16-dhcp-client.txt |
| 17:20:50-17:20:52 | Normal Kerberos logon to the domain controller | kerberos.log | 17-kerberos.txt |
| 17:21:59 | GET http://www.pieceofpassion[.]net/0xrnl3/a27xm99fgd_on7xp-31134189/ from 160.153.137[.]40, no User-Agent, returns application/x-dosexec (mswgwu7khh_3004599194.exe, 349985 bytes) | http.log, files.log | 08, 10, 14 |
| 17:22:00 | Three ET rules fire on the executable download (SIDs 2014520, 2016538, 2018959) | eve.json | 05 |
| 17:22:27 | First POST to 91.121.116[.]137:443, URI /enable/json/sess/ | http.log | 08 |
| 17:22:28 | ET Emotet CnC alerts begin (SIDs 2035056, 2035058, 2035059) | eve.json | 05 |
| 17:22:33-17:22:39 | GET and POST to 198.58.112[.]7:443 and 149.255.33[.]82:8080 (URIs include /whoami.php, /news.php, /walk/scripts/sess/, /ban/) | http.log | 08 |
| 17:22:47, 17:24:02-17:24:08 | DNS lookups flagged as OpenNIC TLD (5 alerts, SID 2029962) | eve.json, dns.log | 05, 06 |
| 17:23:49, 17:25:14, 17:25:53 | More POSTs to 149.255.33[.]82:8080 (URIs ending /sess/ and /entries/) | http.log | 08 |
| 17:26:20 | DNS query flagged as dynamic DNS *.ygto[.]com (SID 2036094) | eve.json | 05 |
| 17:26:27 | A Word document INC_52796756647910476_10032019.doc is seen in files.log | files.log | 14 |

## Indicators (defanged)
| Type | Value | Evidence |
| --- | --- | --- |
| Domain | www.pieceofpassion[.]net | 08 |
| IP | 160.153.137[.]40 | 08, 05 |
| URI | /0xrnl3/a27xm99fgd_on7xp-31134189/ | 08 |
| File | mswgwu7khh_3004599194.exe, SHA-256 272ac7d9c7bdd245a69c7ef795ec71193907342bbec376d99aac58d998bf7446 | 14 |
| File | INC_52796756647910476_10032019.doc, SHA-256 314a112563a7a9cb9bfd1fe0ff7e54b19b2ab00827c68e237a251c47e77d28c4 | 14 |
| C2 IP:port | 91.121.116[.]137:443, 198.58.112[.]7:443, 149.255.33[.]82:8080 | 08, 05 |
| URI pattern | POST URIs ending /sess/ | 08 |
| User-Agent | Mozilla/4.0 (compatible; MSIE 7.0; Windows NT 6.1; WOW64; Trident/7.0; SLCC2; .NET CLR 2.0.50727; .NET CLR 3.5.30729; .NET CLR 3.0.30729; Media Center PC 6.0; .NET4.0C; .NET4.0E) | 08 |
| Domain | *.ygto[.]com (dynamic DNS) | 05 |

## Suricata evidence
Default ET Open rules: 35 alerts (evidence/04-alert-signatures.txt, 05-alert-detail.txt). Custom rules: 39 alerts (SIDs 1000001, 1000002, 1000003, 1000004, 1000008; see tests/rule-matrix.txt).
Notes: 4 alerts are "SURICATA Applayer Detect protocol only one direction", which are packet-level alerts, not threat detections.

## Zeek evidence
dns.log has lookups for many mail servers in several countries (for example smtp.one[.]com, mail.veraflex[.]fr, imap.serviciodecorreo[.]es) and short upper-case names with unusual endings (for example IA.MI.O, 9 queries): evidence/06-dns-top.txt. ssl.log shows two TLS sessions with no server name, to 208.80.4.181 (17:22:37) and 199.79.62.108 (17:23:15): evidence/11-tls-sni.txt.

## Uncertainty
- The Emotet label comes from ET rules, not from analysis of the executable.
- The role of the mail-server lookups and the Word document is not established from these logs alone.

## Mail activity (evidence/18-smtp.txt, 19-mail-ports.txt)
The victim opened many connections to mail servers on ports 25, 465 and 587, for example 16 to 74.125.195[.]108:587 and 8 to 173.201.192[.]129:465. smtp.log records two SMTP sessions on port 587: 199.79.62[.]108 at 17:23:15 (no sender or recipient recorded) and 64.98.36[.]5 at 17:26:25. The second carries one message from accounts@thecentralclaimsgroup[.]com to a recipient at ricoh-usa[.]com with the subject "RE: RE: *** Ricoh Relocation*** Order: 73212983 - THE NEWARK PUBLIC SCHOOLS[EXTERNAL]". Two seconds later (17:26:27) files.log records the Word document INC_52796756647910476_10032019.doc. This is consistent with the host sending malicious mail with an attachment. The mail body is not decoded here, so the link between the document and this message is by timing only.

## Outbound volume on the mail port (hunt query Q5, analysis/2019-10-05-traffic-analysis-exercise-part-1/hunt-results.txt)
The connection from 172.16.2.197 to 199.79.62[.]108:587 at 17:23:15 lasted 10.96 seconds and sent 1,978,935 bytes while receiving 7,915. This is a large upload on the mail-submission port and is consistent with the host sending mail with attachments. The content is encrypted (TLS with no server name, evidence/11-tls-sni.txt), so what was sent is not known.
