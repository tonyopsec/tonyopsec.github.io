---
title: "PCAP Analysis: Tracking an EXE Download to CNCmachineRMS RAT C2, Then Detecting It with Suricata"
date: 2026-12-08
draft: false
tags: ["pcap", "wireshark", "suricata", "network-forensics", "c2", "blue-team", "soc"]
summary: "Part 2 of my PCAP analysis series: identifying the infected host and user, hashing the delivered EXE, reading an encrypted RAT session that I first mistook for data theft, and testing three Suricata rules against the capture."
---

*This is part 2 of my PCAP analysis series. Part 1: [Hunting a NetSupport RAT in Wireshark, Then Detecting It with Suricata](/posts/pcap-netsupport-rat-lucky-turkey/).*

## Goal

Take a second SOC alert and a packet capture, identify the infected machine, the user and the delivered EXE, then follow the remote-access trojan (RAT) to its command-and-control (C2) server and turn what I found into tested Suricata rules.

## The exercise

This is [Natureforce (2026-10-01)](https://www.malware-traffic-analysis.net/2026/10/01/index.html) from Brad Duncan's malware-traffic-analysis.net. The scenario: a SOC sees two alerts and pulls a capture from the Windows host involved:

- `107[.]175[.]82[.]242:9000`: a Windows executable (EXE) sent over an unusual TCP port
- `195[.]63[.]128[.]106:443`: CNCmachineRMS RAT C2 traffic

The environment is a fictional company with an Active Directory domain, `natureforce[.]com`, on `10[.]10[.]1[.]0/24`. The domain controller is `10[.]10[.]1[.]10` (WIN-LEKBU2OY51N). The capture holds 42,497 packets (36,158,156 bytes).

The capture itself is not republished here. All indicators below are defanged.

## Lab setup

Packet captures from real infections can contain live malware, so none of this touched my host system.

- **Analysis VM:** an isolated REMnux virtual machine under KVM on my Arch Linux laptop. The VM has no network card, and the host's default virtual network is destroyed, so the VM can't reach the internet or my network.
- **Clean start:** I reverted the VM to the clean snapshot `clean-baseline-v2` (REMnux plus Suricata 7.0.3) before starting.
- **One-way transfer:** the password-protected zip went in on a read-only ISO CD built with `xorriso`. No shared folders.
- **Integrity check:** the zip was 33,137,313 bytes, matching the size on the exercise page.
- **Extraction:** only inside the VM, with `7z` and the site's `infected_YYYYMMDD` password.

## Findings

| Question | Answer | How I found it |
|---|---|---|
| Infected client IP | 10[.]10[.]1[.]128 | Source of the SYN and HTTP GET to `107[.]175[.]82[.]242:9000` |
| MAC address | 00:22:fb:ec:7e:e7 (Intel) | Ethernet II source on the same packet |
| Hostname | DESKTOP-4VGYQX7 | Kerberos computer account `DESKTOP-4VGYQX7$` |
| User account | bdiaz | Kerberos `CNameString`, excluding `$` accounts |
| SHA-256 of the EXE | `b789adce70c028a6d17be45ec34667aa95586350ee0c4057e75b138b1ad35061` | Exported the HTTP object and hashed it with `sha256sum` |

### Infected client and MAC address

I filtered on the server named in the first alert:

```
ip.addr == 107.175.82.242
```

At 19:30:36 UTC, `10[.]10[.]1[.]128` opens a connection to `107[.]175[.]82[.]242` on port 9000 and sends an HTTP GET under `/wilow/`. That's the EXE download.

![Packet from 10.10.1.128 to 107.175.82.242 on port 9000 carrying the HTTP GET for the EXE, with the Ethernet II source MAC 00:22:fb:ec:7e:e7](/images/pcap/ex02-exe-download.png)

The Ethernet II header of the same packet shows the source MAC: `Intel_ec:7e:e7 (00:22:fb:ec:7e:e7)`.

### Hostname

As in part 1, Kerberos gave me the computer name. Every domain-joined Windows machine authenticates as its own computer account, which is its hostname with a `$` on the end:

```
kerberos.CNameString contains "$"
```

That returned `DESKTOP-4VGYQX7$`, so the hostname is `DESKTOP-4VGYQX7`.

![Kerberos CNameString showing the computer account DESKTOP-4VGYQX7$](/images/pcap/ex02-kerberos-hostname.png)

### User account

The same Kerberos traffic carries the logged-in user. Excluding computer accounts:

```
kerberos.CNameString and not kerberos.CNameString contains "$"
```

Every matching packet showed `bdiaz` in the `NATUREFORCE.COM` realm.

![Kerberos CNameString showing the user account bdiaz in the NATUREFORCE.COM realm](/images/pcap/ex02-kerberos-user.png)

### The EXE's hash

I exported the object from `107.175.82.242:9000` with **File > Export Objects > HTTP** and saved it as `ex02-sample.bin`, leaving off `.exe` so it can't be run by accident. Then:

```
file ex02-sample.bin
sha256sum ex02-sample.bin
```

`file` reported `PE32+ executable (GUI) x86-64, for MS Windows, 8 sections`, confirming a 64-bit Windows program. Its SHA-256 is `b789adce70c028a6d17be45ec34667aa95586350ee0c4057e75b138b1ad35061`.

![Terminal in the VM showing the extraction, file identifying a 64-bit Windows executable, and its SHA-256 hash](/images/pcap/ex02-sample-hash.png)

## Timeline

All times are UTC on 2026-10-01.

| Time (UTC) | Event |
|---|---|
| 19:27:28 | Kerberos traffic from the host |
| 19:30:36.73 | SYN from `10[.]10[.]1[.]128:63723` to `107[.]175[.]82[.]242:9000`, then the HTTP GET under `/wilow/` |
| 19:30:37.03 | The EXE arrives (it starts with the `MZ` bytes every Windows program begins with) |
| 19:30:44.33 | First SYN from the host (port 63725) to `195[.]63[.]128[.]106:443` |

The RAT calls home about **8 seconds** after the EXE finished downloading. The download, execution and callback all happened almost immediately.

## The C2 channel

Filtering on the second alert's IP:

```
ip.addr == 195.63.128.106
```

![Traffic between the host and the C2 server 195.63.128.106 on port 443, labeled SSLv2 by Wireshark](/images/pcap/ex02-c2-packets.png)

### It isn't real TLS

Wireshark labels these packets **SSLv2**, but there's no TLS Client Hello or handshake, so the label is a misread of port 443 traffic. The Follow TCP Stream hex dump shows scrambled binary from the very first byte, opening with `74 9c 90 db ff ff ff ff 24 af 9c 9e 43 00 00 00`. This is traffic encrypted or obfuscated with the RAT's own scheme, sitting on 443 to blend in with HTTPS.

![Follow TCP Stream hex dump of the C2 session showing scrambled binary from the first byte](/images/pcap/ex02-c2-hexdump.png)

Part 1's NetSupport check-in was plain text. Here there's nothing readable to match, so detection has to target behavior.

### Which way did the data move?

**Statistics > Conversations > TCP** shows the whole C2 session as a single TCP stream (stream 130): 15,595 packets and about 14 MB.

![Conversations TCP tab showing bytes in each direction and a duration of about 37 minutes for the C2 session](/images/pcap/ex02-c2-direction.png)

| Direction | Packets | Bytes |
|---|---|---|
| Host → C2 (A → B) | 5,398 | 434 kB |
| C2 → Host (B → A) | 10,197 | ~14 MB |

The session started 196.97 seconds into the capture and lasted 2,233.6 seconds, about **37 minutes**.

**Lesson: check the direction before concluding.** I first read the burst of outbound packets at the start as data being stolen. The byte counts showed the opposite: the **server pushed about 14 MB down to the host**, which sent back only 434 kB. That's consistent with a remote-control session or with follow-on tooling or a payload, and the capture alone can't say which. A report should say "about 14 MB delivered from C2 to the host over a 37-minute session" and stop there.

## Detection: three Suricata rules

With random-looking C2 content, I wrote three rules for behavior, each catching something different:

1. **A Windows EXE (`MZ`) downloaded over HTTP on port 9000.**
2. **Traffic on port 443 that isn't TLS.** `app-layer-protocol:failed` matches when Suricata can't identify a protocol.
3. **Any connection to the known C2 server**, a plain indicator-of-compromise (IOC) match.

```
alert http $EXTERNAL_NET 9000 -> $HOME_NET any (msg:"LAB Windows EXE downloaded over HTTP on port 9000"; flow:established,to_client; file.data; content:"MZ"; startswith; classtype:trojan-activity; sid:9000011; rev:1;)
alert tcp $HOME_NET any -> $EXTERNAL_NET 443 (msg:"LAB Non-TLS traffic on TCP 443"; flow:established,to_server; app-layer-protocol:failed; flowbits:isnotset,lab.non_tls_443; flowbits:set,lab.non_tls_443; classtype:policy-violation; sid:9000012; rev:1;)
alert ip $HOME_NET any -> 195.63.128.106 any (msg:"LAB Known RAT C2 195.63.128.106"; flowbits:isnotset,lab.c2_seen; flowbits:set,lab.c2_seen; classtype:trojan-activity; sid:9000013; rev:1;)
```

Rules 2 and 3 use `flowbits` so they alert once per connection, not on all 15,000 packets.

**Testing them** inside the isolated VM, with only these rules loaded:

```
suricata -r 2026-10-01-traffic-analysis-exercise.pcap -S ex02.rules -l suri-out -k none
```

**Result: each rule fired exactly once, with no noise and no misses.**

| Time (UTC) | Rule | Alert |
|---|---|---|
| 19:30:37.03 | 9000011 | Windows EXE downloaded over HTTP on port 9000 |
| 19:30:44.33 | 9000013 | Known RAT C2 `195[.]63[.]128[.]106` |
| 19:30:45.19 | 9000012 | Non-TLS traffic on TCP 443 |

![Suricata output and fast.log with one alert each for the EXE download, the C2 connection and non-TLS traffic on 443](/images/pcap/ex02-suricata-alerts.png)

**Technique vs. IOC.** Rule 3 only catches this one server. Rules 1 and 2 catch the *technique*, so they'd still fire if the attacker moved to new infrastructure.

**Tuning caveat:** rule 2 isn't specific to malware. Legitimate non-TLS applications on port 443, such as some VPNs, could trip it too, so in production it would need tuning or an allow-list.

## Indicators

| Type | Indicator (defanged) | Notes |
|---|---|---|
| Delivery IP:port | 107[.]175[.]82[.]242:9000 | EXE sent over HTTP on an unusual port |
| File SHA-256 | `b789adce70c028a6d17be45ec34667aa95586350ee0c4057e75b138b1ad35061` | PE32+ (GUI) x86-64 Windows EXE |
| C2 IP:port | 195[.]63[.]128[.]106:443 | CNCmachineRMS RAT, custom-encrypted traffic, not TLS |
| Infected host | 10[.]10[.]1[.]128, DESKTOP-4VGYQX7 | MAC 00:22:fb:ec:7e:e7, user bdiaz |

## MITRE ATT&CK mapping

| Technique | ID | Evidence |
|---|---|---|
| Ingress Tool Transfer | T1105 | EXE downloaded to the host from `107[.]175[.]82[.]242` |
| Non-Standard Port | T1571 | HTTP delivery over port 9000 |
| Encrypted Channel | T1573 | C2 traffic encrypted with the RAT's own scheme on port 443 |
| Remote Access Tools | T1219 | CNCmachineRMS RAT C2 session |

Unlike part 1, where the C2 was cleartext and T1573 didn't apply, here the encrypted channel is real.

## What I learned

- **The Find bar isn't the display filter.** Wireshark's Find bar (Ctrl+F) only jumps between matches. The real display filter can be missing until you enable **View > Filter Toolbar**.
- **Big stream views can freeze a small VM.** Rendering the 11 MB C2 stream as a hex dump locked up the desktop on 4 GB of RAM. After a reboot the case files were intact, and only the opening bytes mattered anyway.
- **Snapshots can undo lab changes.** Reverting to the clean snapshot removed the CD drive, so I re-added it with `virsh attach-disk`.

## Ethics

The capture is a public training exercise from a fictional environment. Analysis was done offline in an isolated VM, the exported EXE was saved with a non-executable name and never run, the malware never left the VM, and the indicators are published defanged for defenders.
