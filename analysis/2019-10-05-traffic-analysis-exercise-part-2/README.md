# 2019-10-05-traffic-analysis-exercise-part-2

Source page: https://www.malware-traffic-analysis.net/2019/10/05/index.html
File: 2019-10-05-traffic-analysis-exercise-part-2.pcap
SHA-256: bd65d4e6591f2a19ef096089d1b19ca83f0c543ce40308b567e47925e445200b
Archive: password-protected zip (password published on the site's About page)
Evidence folder: analysis/2019-10-05-traffic-analysis-exercise-part-2/evidence/

## Summary
Between 15:05:03 and 16:17:24 UTC on 2019-10-04, the Windows 7 host 172.16.2.219 (G-Underwood-PC, user geneva.underwood) downloaded a Windows executable from xoccolearp[.]com at 15:05:52. From 15:06:10 it repeatedly requested long random-looking /images/....avi URIs from three IP addresses (Host headers google[.]com and zkeaganarlie[.]xyz). Default ET rules classify these as Ursnif C2 beacons (14 alerts). From 15:57:47 until the end of the capture it also made 202 completed TLS connections to 5.188.232[.]221:443, with no server name, about every 6 seconds. No default rule alerted on that channel.

## Affected hosts
| IP | Name / user | Role | Evidence |
| --- | --- | --- | --- |
| 172.16.2.219 | G-Underwood-PC, MAC 08:17:f4:67:20:0b, user geneva.underwood | Victim | evidence/15-dhcp.txt, 17-kerberos.txt |
| 172.16.2.2 | Tinsolutions-DC | Domain controller | scenario page |

## Timeline (UTC, 2019-10-04)
| Time | Event | Log | Evidence |
| --- | --- | --- | --- |
| 15:05:03 | DHCP lease, name G-Underwood-PC | dhcp.log | 15 |
| 15:05:11-15:05:19 | Normal Kerberos logons, user geneva.underwood | kerberos.log | 17 |
| 15:05:52 | GET http://xoccolearp[.]com/mogalm/traxic.php?l=bovex5.lz2 from 185.193.141[.]46, returns application/x-dosexec | http.log | 08, 10 |
| 15:05:54 | ET rules fire on the download (SIDs 2014520, 2018959, 2022053) | eve.json | 05 |
| 15:06:10-15:14:46 | Repeated GETs of long /images/....avi URIs to 108.177.122[.]113 and 64.233.185[.]101 (Host google[.]com) and 185.159.82[.]205 (Host zkeaganarlie[.]xyz); many 404 replies, then 200 replies at 15:14:35-15:14:45 | http.log | 08 |
| 15:06:11-15:14:46 | 14 Ursnif URI-structure alerts (SIDs 2033203, 2033204) | eve.json | 04, 05 |
| 15:15:52-15:15:53 | DNS lookups of resolver1.opendns[.]com, myip.opendns[.]com.tinsolutions.net and myip.opendns[.]com (external IP lookup, alert SID 2023472) | dns.log, eve.json | 22, 05 |
| 15:16:04 and 15:55:57 | DNS queries to a .top domain (alert SID 2023883) | eve.json | 05, 06 |
| 15:20:55 | GET http://adhrithospitality[.]com/wp-content/plugins/apikey/wjneqwjdnqwd.rar, answered 301 (104.27.176[.]60), User-Agent MSIE 8.0 | http.log | 08 |
| 15:57:47-16:17:24 | 202 completed TLS connections to 5.188.232[.]221:443, no server name, mean gap 5.9 s, standard deviation 0.8 s | conn.log, ssl.log | 13, 21, 24, 25 |

## Indicators (defanged)
| Type | Value | Evidence |
| --- | --- | --- |
| Domain / IP | xoccolearp[.]com / 185.193.141[.]46 | 08 |
| URI | /mogalm/traxic.php?l=bovex5.lz2 | 08 |
| Domain / IP | zkeaganarlie[.]xyz / 185.159.82[.]205 | 08 |
| IPs | 108.177.122[.]113, 64.233.185[.]101 (requests with Host google[.]com) | 08 |
| URI pattern | /images/<long random string>.avi containing _2F | 08 |
| IP:port | 5.188.232[.]221:443 (TLS, no server name, periodic) | 13, 21, 24, 25 |
| DNS | myip.opendns[.]com | 22 |
| Domain / URI | adhrithospitality[.]com /wp-content/plugins/apikey/wjneqwjdnqwd.rar | 08 |
| User-Agent | Mozilla/4.0 (compatible; MSIE 7.0; Windows NT 6.1; WOW64; Trident/7.0; SLCC2; .NET CLR 2.0.50727; .NET CLR 3.5.30729; .NET CLR 3.0.30729; Media Center PC 6.0; .NET4.0C; .NET4.0E) | 08 |

## Suricata evidence
Default ET Open rules: 20 alerts (evidence/04-alert-signatures.txt, 05-alert-detail.txt). Custom rules: 19 alerts (SIDs 1000003 x1, 1000006 x12, 1000007 x1, 1000008 x5; see tests/rule-matrix.txt).

## Uncertainty
- The Ursnif label comes from ET rules, not from analysing the executable.
- The 5.188.232[.]221 channel is encrypted with no server name, so its purpose is unconfirmed. It matters because no default rule alerted on it.
- The .rar request returned a 301 redirect, so no file was seen.

## Additional indicator
JA3 6734f37431670b3ab4292b8f60f29984: 202 TLS connections, all to 5.188.232[.]221:443 (evidence/26-ja3-to-dest.txt).
