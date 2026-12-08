---
title: "PCAP Analysis: Tracing a Kongtuke ClickFix Infection from Kerberos Hostnames to C2 Beacons and a 4.4 MB Upload"
date: 2026-12-08
draft: false
tags: ["pcap", "wireshark", "suricata", "network-forensics", "c2", "clickfix", "blue-team", "soc"]
summary: "Part 3 of my PCAP analysis series: identifying the infected host and user when the usual name sources came up empty, following a ClickFix info-stealer through a 10-second beacon, a 4.4 MB upload and rotating backup C2 domains, and testing three Suricata rules against the capture."
---

*This is part 3 of my PCAP analysis series. Part 1: [Hunting a NetSupport RAT in Wireshark, Then Detecting It with Suricata](/posts/pcap-netsupport-rat-lucky-turkey/). Part 2: [Tracking an EXE Download to CNCmachineRMS RAT C2, Then Detecting It with Suricata](/posts/pcap-rat-natureforce/).*

## Goal

Take a packet capture from a ClickFix infection, identify the infected machine and user, then follow where the malware called home, how often, and whether anything left the network. Then turn what I found into tested Suricata rules.

## The exercise

This is [Kongtuke Rebuke (2026-09-11)](https://www.malware-traffic-analysis.net/2026/09/11/index.html) from Brad Duncan's malware-traffic-analysis.net. ClickFix is a fake verification page that tells the visitor to paste a command into the Run box and press Enter, so the victim runs the malware themselves. This activity is attributed to Kongtuke.

The environment is a fictional company with an Active Directory domain, `overhands[.]org`, on `10[.]9[.]11[.]0/24`. The domain controller is `10[.]9[.]11[.]2` (WIN-GTWXC9UYSE4). The capture holds 73,779 packets (58,303,914 bytes).

The capture is not republished here; all indicators are defanged.

## Lab setup

- **Analysis VM:** an isolated REMnux VM with no network adapter.
- **Transfer:** the evidence was loaded via a read-only ISO.
- **Tools:** Wireshark for analysis, Suricata 7.0.3 for detection testing.

## Findings

| Question | Answer found in the traffic | How I found it |
|---|---|---|
| Infected client IP | 10[.]9[.]11[.]135 | Internal source filter, excluding the gateway and domain controller |
| MAC address | 08:d4:0c:7a:29:1e (Intel) | Ethernet II source on the first packet from that IP |
| Hostname | DESKTOP-6T17ZFM | `addresses` field of a Kerberos AS-REQ |
| User account | gmcdowell | `cname` in the same AS-REQ |
| User's full name | Gabriel McDowell | SAMR `QueryUserInfo` response over SMB |

### IP address and MAC address

There was no DHCP in the capture, so I listed every internal source that wasn't the gateway (`.1`) or the domain controller:

```
ip.src == 10.9.11.0/24 && !(ip.src == 10.9.11.1) && !(ip.src == 10.9.11.2)
```

The only remaining source was `10[.]9[.]11[.]135`, and the Ethernet II header of its first packet shows the source MAC: `08:d4:0c:7a:29:1e`.

![Filter showing 10.9.11.135 as the only internal source besides the gateway and domain controller, with the Ethernet II source MAC 08:d4:0c:7a:29:1e](/images/pcap/ex03-host-ip-mac.png)

### Hostname: two dead ends, then Kerberos

In parts 1 and 2 the hostname came from the Kerberos computer account (hostname plus `$`). This time `kerberos.CNameString contains "$"` returned nothing, and NBNS only showed `OVERHANDS<1d>`, the domain master browser rather than the PC.

Kerberos still had the answer, in a different field. Filtering on its port (`tcp.port == 88 || udp.port == 88`) showed the first AS-REQ getting `KRB5KDC_ERR_PREAUTH_REQUIRED`, which is normal. Inside the second AS-REQ (354 bytes), under **req-body > addresses**, was `DESKTOP-6T17ZFM<20>`. The `<20>` code means the PC's file-sharing service, so the hostname is **DESKTOP-6T17ZFM**.

![Kerberos AS-REQ expanded to show addresses: DESKTOP-6T17ZFM with the 20 code](/images/pcap/ex03-kerberos-hostname.png)

### User account

The same AS-REQ has a **cname** field, naming who is asking for the ticket: `gmcdowell`, in the `OVERHANDS` realm.

![Kerberos cname field showing CNameString gmcdowell in the OVERHANDS realm](/images/pcap/ex03-kerberos-user.png)

### Full name: a byte-level search

The LDAP traffic was wrapped in **SASL GSS-API Privacy** (encrypted), and a plain `frame contains "McDowell"` search found nothing. It has two blind spots: `contains` is case-sensitive, and Windows often stores names in UTF-16, with a zero byte between each letter. So I used a regular expression:

```
frame matches "(?i)m.?c.?d.?o.?w.?e.?l.?l" && !kerberos
```

`(?i)` ignores case, `.?` allows one optional byte between letters (catching UTF-16), and `!kerberos` hides the login packets. One hit was a SAMR `QueryUserInfo` response (frame 7024) sent over unencrypted SMB. Under **Pointer to Info** it showed **Full Name: Gabriel McDowell**.

![SAMR QueryUserInfo response showing Full Name: Gabriel McDowell, with the byte-level regex in the filter bar](/images/pcap/ex03-samr-fullname.png)

## Infection chain

Times are seconds from the start of the capture, which Suricata timestamps put at about 20:05:56 UTC on 2026-09-11.

### Finding the odd one out

```
http.request || tls.handshake.type == 1
```

This filter shows every web request and TLS handshake. Two things stood out: plain HTTP to the bare IP `86[.]106[.]87[.]134` with random-looking paths that shared the same ending, and TLS Client Hellos for domains beginning with `winrun2915`, `logincrypt83` and `opscast3707`. Random word-plus-number names fit throwaway malware infrastructure.

![HTTP requests to 86.106.87.134 with random paths and POSTs, mixed with TLS Client Hellos for unusual domain names](/images/pcap/ex03-http-tls-overview.png)

### A beacon every 10 seconds

```
ip.addr == 86.106.87.134 && http.request
```

This showed 73 requests from the host to that IP. The first GET was at 61.73 s (20:06:57.96 UTC), followed by 80.6, 90.1, 101.4, 111.0, 120.6 and 130.8 s: about **10 seconds apart**, with an occasional POST. That's a beacon, a regular check-in with a command-and-control (C2) server on a timer.

The headers of the first GET showed:

- **Host: `know[.]mom-nower[.]com`**, so the C2 has a domain name.
- **A browser-like User-Agent**, `Mozilla/5.0 (Windows NT 10.0; Win64...`.
- **`Content-Type: application/octet-stream` on a GET.** Browsers don't label a plain GET as raw binary data, so a script is building these requests. This was the clearest giveaway.
- **A `csrftoken` cookie**, possibly a disguised victim ID.
- **A fixed ID, `&4a0fd955c05d...`, at the end of the random paths.**

![First HTTP GET to 86.106.87.134 with Host know.mom-nower.com, a browser User-Agent, Content-Type application/octet-stream and a csrftoken cookie](/images/pcap/ex03-c2-first-request.png)

The only earlier traffic is a DNS lookup for a `quadcinema...` domain and TLS to `104[.]196[.]13[.]170`, at the start of the capture: likely the ClickFix lure page, but not proven.

### A 4.4 MB upload

Later requests carried a different ID, so I looked for where it changed:

```
http.request.uri contains "99099296"
```

The first request with the new ID is a **POST at 247.96 s**. Wireshark notes **3,234 reassembled TCP segments (4,447,590 bytes)** above the HTTP layer, and the server replied `204 No Content`.

![POST to know.mom-nower.com at 247.96 s with 3,234 reassembled TCP segments totaling 4,447,590 bytes, followed by a 204 No Content response](/images/pcap/ex03-c2-upload-post.png)

A beacon, one large upload, then a new ID fits an **info-stealer** shipping out what it collected, but the body is binary and probably encrypted, so I can only call it **consistent with data theft**. **File > Export Objects > HTTP** showed this 4,447 kB upload as the largest HTTP body in the capture, with no EXE or script downloaded over HTTP.

### Rotating backup C2 hosts

From about 981 s, the PC checked in with new hostnames: `stream.` and `hyko.fif-lost[.]com`, `second.`, `gets.` and `www.bert-hits[.]com`, and `firt.`, `start.` and `now.comonto-rsr[.]com`.

```
http.request && (http.host contains "bert-hits" || http.host contains "fif-lost" || http.host contains "comonto")
```

These 30 requests are mostly POSTs about 10 seconds apart, carry the same `99099296...` ID, and go to six IPs: `62[.]3[.]53[.]87`, `86[.]106[.]87[.]134`, `146[.]70[.]139[.]165`, and three Cloudflare addresses (`172[.]67[.]220[.]220`, `104[.]21[.]80[.]122`, `104[.]21[.]45[.]7`). It's one infection cycling through backups.

![HTTP requests to the rotating backup domains going to six different destination IPs, including three Cloudflare addresses](/images/pcap/ex03-c2-rotation.png)

| Time (relative) | Time (UTC) | Event |
|---|---|---|
| ~0 s | ~20:05:56 | DNS and TLS for a `quadcinema...` domain (likely the lure) |
| 61.73 s | 20:06:57.96 | First beacon to `know[.]mom-nower[.]com`, then about every 10 s |
| ~239 s to 247.96 s | From 20:09:55.67 | 4.4 MB POST upload; server replies 204 |
| ~981 s onward | ~20:22 | Rotation across backup domains, same ID |

## Detection: three Suricata rules

```
alert http $HOME_NET any -> $EXTERNAL_NET any (msg:"LAB ClickFix stealer C2 host know.mom-nower.com"; flow:established,to_server; http.host; content:"know.mom-nower.com"; threshold:type limit, track by_src, count 1, seconds 3600; classtype:trojan-activity; sid:9000021; rev:1;)
alert http $HOME_NET any -> $EXTERNAL_NET any (msg:"LAB HTTP POST larger than 1 MB (possible exfil)"; flow:established,to_server; http.method; content:"POST"; http.content_len; byte_test:0,>,1000000,0,string,dec; classtype:policy-violation; sid:9000022; rev:1;)
alert http $HOME_NET any -> $EXTERNAL_NET any (msg:"LAB HTTP GET with octet-stream Content-Type (scripted beacon)"; flow:established,to_server; http.method; content:"GET"; http.content_type; content:"application/octet-stream"; threshold:type limit, track by_src, count 1, seconds 3600; classtype:trojan-activity; sid:9000023; rev:1;)
```

- **9000021** matches the known C2 hostname, once per hour per source.
- **9000022** matches any HTTP POST larger than 1 MB, a possible data theft.
- **9000023** matches a GET labeled as raw binary, whichever backup domain the malware uses.

**Testing them** inside the isolated VM, with only these rules loaded:

```
suricata -r 2026-09-11-traffic-analysis-exercise.pcap -S ex03.rules -l suri -k none
```

**Result: each rule fired exactly once.**

| Time (UTC) | Rule | Alert | Flow |
|---|---|---|---|
| 20:06:57.96 | 9000021 | C2 host `know[.]mom-nower[.]com` | `10[.]9[.]11[.]135:50980` → `86[.]106[.]87[.]134:80` |
| 20:06:57.96 | 9000023 | GET with octet-stream Content-Type | Same flow |
| 20:09:55.67 | 9000022 | POST larger than 1 MB | Port 51025 → `86[.]106[.]87[.]134:80` |

![Suricata 7.0.3 output and fast.log showing one alert each for rules 9000021, 9000023 and 9000022](/images/pcap/ex03-suricata-alerts.png)

Rule 9000021 only catches this one hostname, and the malware later moved to backup domains. The other two target behavior, but legitimate software can send large uploads or use `application/octet-stream`, so in production they'd need tuning.

## Indicators

| Type | Indicator (defanged) | Notes |
|---|---|---|
| C2 domain / IP | know[.]mom-nower[.]com / 86[.]106[.]87[.]134 | First beacon; received the 4.4 MB upload |
| Backup domains | stream[.]fif-lost[.]com, hyko[.]fif-lost[.]com, second[.]bert-hits[.]com, gets[.]bert-hits[.]com, www[.]bert-hits[.]com, firt[.]comonto-rsr[.]com, start[.]comonto-rsr[.]com, now[.]comonto-rsr[.]com | From about 981 s |
| Backup IPs | 62[.]3[.]53[.]87, 146[.]70[.]139[.]165 | Direct |
| Backup IPs (Cloudflare) | 172[.]67[.]220[.]220, 104[.]21[.]80[.]122, 104[.]21[.]45[.]7 | Shared CDN addresses |
| TLS SNI | Names beginning winrun2915, logincrypt83, opscast3707 | Encrypted; names truncated in my screenshots |
| Victim ID | Path suffix starting 99099296 | Same across all the rotating hosts |
| Infected host | 10[.]9[.]11[.]135, DESKTOP-6T17ZFM | MAC 08:d4:0c:7a:29:1e, user gmcdowell |

## MITRE ATT&CK mapping

| Technique | ID | Evidence |
|---|---|---|
| User Execution: Malicious Copy and Paste | T1204.004 | ClickFix lure (the exercise scenario; not visible in the pcap) |
| Application Layer Protocol: Web Protocols | T1071.001 | HTTP GET and POST beacons |
| Fallback Channels | T1008 | Rotation across backup domains and IPs |
| Exfiltration Over C2 Channel | T1041 | 4.4 MB POST to the beaconing server |

## What a defender should do

- **Isolate the host** `10[.]9[.]11[.]135` to stop further check-ins and uploads.
- **Reset the user's credentials and revoke browser sessions**, since a stealer may have collected saved passwords and cookies.
- **Block the C2 domains and direct backup IPs**, but treat the shared Cloudflare IPs carefully.
- **Hunt for the pattern:** 10-second HTTP beacons, GETs with `application/octet-stream`, and large outbound POSTs.
- **Warn users about ClickFix:** no real verification page needs them to paste commands into Run.

## What I learned

- **The easy sources can be empty.** The hostname was in a less obvious Kerberos field this time.
- **Search raw bytes when a protocol is encrypted.** A case-insensitive regex that allows for UTF-16 found the full name in SAMR.
- **Read the headers.** `application/octet-stream` on a GET was the clearest sign of a script.

## Ethics

The capture is a public training exercise from a fictional environment. Analysis was done offline in an isolated VM, nothing from the capture was executed, and the indicators are published defanged for defenders. The answers here are what I found in the traffic; I did not check them against the official answer key.
