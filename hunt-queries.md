# Hunt queries

All five run with one command: `scripts/hunt.sh <zeek-log-dir> [eve.json] [query-number]`.
Example: `scripts/hunt.sh output/<pcap>/zeek output/<pcap>/suricata-default/eve.json 3`.
Needs Zeek logs (TSV), `zeek-cut` (or the Docker wrapper `scripts/zeek-cut`), `awk` and `jq`.
Results for every PCAP are saved in analysis/<pcap>/hunt-results.txt.

## Q1 Beacon candidates (conn.log)
- Looks for: 8 or more connections from one host to one destination and port whose gaps vary by less than 20% of the average gap.
- Why: automated C2 clients check in on a timer.
- Read it as: `src dst port conns=N mean=Ts sd=Ss`. Check what the destination is before concluding anything.
- False positives: software update checks, NTP, monitoring agents.
- Results: part-2 only: 172.16.2.219 to 5.188.232[.]221:443, 202 connections, mean 5.9 s, sd 0.8 s. Nothing on part-1, part-3 or the clean capture.
- Misses and tuning: at the first threshold (10%) it found nothing, because this channel varies by about 14%. I raised the threshold to 20% after seeing that, so it is tuned to this data. It also cannot see part-3's NetSupport check-ins every 60 s, because they run inside two long connections (conn.log shows 2 connections, not 33), and it does not flag part-1, whose C2 traffic is short.

## Q2 DNS tunnelling or generated-domain signs (dns.log)
- Looks for: a host asking for 20 or more different subdomains of one parent domain, and any query name longer than 50 characters.
- Why: tunnelling and generated domains create many unusual names.
- Read it as: `count host parent-domain`, then a list of long names.
- False positives: the Windows domain-controller locator name `_ldap._tcp.default-first-site-name._sites...` (78 characters) appeared in all three malicious PCAPs.
- Results: no host reached 20 subdomains in any PCAP. The long-name list showed only the locator name, plus one name in part-1: mail.supportassistorder-ownerverification-appsid.ygto[.]com (the dynamic-DNS domain ET flagged, SID 2036094). Nothing on the clean capture.
- Limit: none of these PCAPs contains real DNS tunnelling, so this query has not been tested on a true positive.

## Q3 Suspicious HTTP (http.log)
- Looks for: requests whose Host is a raw IP address, whose URI ends in .exe, .dll, .msi, .jar, .ps1 or .hta, whose MIME type is a Windows executable, or that carry no User-Agent.
- Why: downloaders and C2 clients often use IP hosts, skip the User-Agent, or fetch executables.
- Read it as: time, source, destination, host, URI, User-Agent, MIME type. The output is capped at 40 rows.
- False positives: legitimate installers and updaters, internal tools addressed by IP.
- Results: part-1 returned 14 rows (the executable download from www.pieceofpassion[.]net plus 13 C2 requests to IP hosts), part-2 returned the executable download from xoccolearp[.]com, part-3 returned form.msi and the NetSupport requests to 185.225.19[.]35 and the geolocation lookups. Nothing on the clean capture.

## Q4 Unusual TLS (ssl.log and eve.json)
- Looks for: TLS connections with no server name, and how often each JA3 fingerprint is used per source.
- Why: malware often uses TLS clients that send no server name or share an unusual fingerprint.
- Read it as: `count src dst port -` for missing server names, then `count JA3 src`.
- False positives: mail clients on ports 465 and 587 (no server name is normal), and many ordinary programs share a JA3.
- Results: part-2: 202 connections to 5.188.232[.]221:443, 8 to 31.148.219[.]48:443 and 4 to 194.76.224[.]154:443, all with no server name. Part-1: two no-server-name sessions, both on mail ports (465 and 587), which is expected. Part-3: none. JA3 6734f37431670b3ab4292b8f60f29984 occurs 202 times in part-2, the same count as the 5.188.232[.]221 connections. JA3 4d7a28d6f2263ed61de88ca66eb011e3 occurs in both part-2 (45) and part-3 (6), so a JA3 alone does not identify a malware family.

## Q5 Outbound-heavy connections (conn.log)
- Looks for: connections where the host sent more than 1 MB and more than 5 times what it received.
- Why: data theft and large uploads look like this.
- Read it as: `src dst port duration orig_bytes resp_bytes`.
- False positives: backups, cloud uploads, mail with large attachments.
- Results: part-1 only: 172.16.2.197 to 199.79.62[.]108:587, 10.96 s, 1,978,935 bytes sent and 7,915 received. Nothing on part-2, part-3 or the clean capture.

Q4 check: JA3 6734f37431670b3ab4292b8f60f29984 was used only for connections to 5.188.232[.]221 in part-2 (202 of 202; analysis/2019-10-05-traffic-analysis-exercise-part-2/evidence/26-ja3-to-dest.txt).
