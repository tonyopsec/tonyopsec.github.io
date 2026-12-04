---
title: "PCAP Analysis: Hunting a NetSupport RAT in Wireshark, Then Detecting It with Suricata"
date: 2026-12-04
draft: false
tags: ["pcap", "wireshark", "suricata", "network-forensics", "c2", "blue-team", "soc"]
summary: "Working a real malware traffic exercise end to end: identifying the infected host, the user, and the C2 channel of a NetSupport RAT, then writing and testing a Suricata rule against the capture."
---

## Goal

Take a packet capture from a SOC alert and answer the questions an incident report needs: when it started, which machine, which user, and how the attacker talks to it. Then turn what I found into a detection rule and prove it fires on the same traffic.

## The exercise

This is [The Lucky Turkey (2026-11-10)](https://www.malware-traffic-analysis.net/2026/11/10/index.html) from Brad Duncan's malware-traffic-analysis.net. The scenario: a SOC sees alerts for NetSupport RAT traffic to `93[.]152[.]209[.]36:443` and pulls a capture from the Windows host involved. The environment is a fictional company with an Active Directory domain, `theluckyturkey[.]com`, on `10[.]11[.]10[.]0/24`.

The capture itself is not republished here. All indicators below are defanged.

## Lab setup

Packet captures from real infections can contain live malware, so none of this touched my host system.

- **Analysis VM:** REMnux (Ubuntu 24.04) under KVM, updated once, then cut off from all networks. Its virtual network card was removed entirely, not just disconnected, and the host's virtual network was shut down.
- **Clean snapshot:** taken right after isolation, so the VM can be rolled back to a known-good state at any time.
- **One-way transfer:** the password-protected zip stayed zipped on the host. It went into the VM on a read-only ISO attached as a CD drive, and was only extracted inside the VM.
- **Tools:** Wireshark for analysis, Suricata 7.0.3 for detection testing.

## Findings

| Question | Answer | How I found it |
|---|---|---|
| Start of RAT traffic | 2026-11-10 18:22:07 UTC | First TCP SYN to the C2 IP |
| Infected client IP | 10[.]11[.]10[.]147 | Source of that SYN, inside the LAN range |
| MAC address | 00:12:f0:e5:17:43 | Ethernet II source on the same packet |
| Hostname | DESKTOP-5OMVI3L | Kerberos computer account `desktop-5omvi3l$` |
| User account | edward.winslow | Kerberos `CNameString`, excluding `$` accounts |

All five matched the official answers.

### Start time and client IP

Filtering on `ip.addr == 93.152.209.36` shows packets in both directions, so I narrowed it to the opening handshake:

```
ip.addr == 93.152.209.36 && tcp.flags.syn == 1 && tcp.flags.ack == 0
```

The first SYN comes from `10[.]11[.]10[.]147` at 18:22:07 UTC. The internal host opened the connection outward, which is what a RAT phoning home looks like.

![Packet list showing the first traffic between the client and the C2 server at 18:22:07 UTC](/images/pcap/rat-start.png)

The MAC address comes from the Ethernet header of the same SYN packet:

![Packet bytes showing the client MAC address 00:12:f0:e5:17:43](/images/pcap/client-mac.png)

### Hostname: two dead ends first

- **DHCP:** there was none in the capture, so no Option 12 hostname.
- **NBNS:** the one registration from the client was `THELUCKYTURKEY<00>`. That's the **domain** name, not the computer name. Windows registers both, and it's an easy one to mistake.
- **Kerberos worked.** Every domain-joined Windows machine authenticates as its own computer account, which is its hostname with a `$` on the end:

```
kerberos.CNameString contains "$"
```

That returned `desktop-5omvi3l$`, so the hostname is `DESKTOP-5OMVI3L`.

![Kerberos CNameString showing the computer account desktop-5omvi3l$](/images/pcap/kerberos-hostname.png)

### User account

The same Kerberos traffic carries the logged-in user. Excluding computer accounts:

```
kerberos.CNameString and !(kerberos.CNameString contains "$")
```

returned `edward.winslow`.

![Kerberos CNameString showing the user account edward.winslow](/images/pcap/kerberos-user.png)

## The C2 channel

Following the TCP stream to the C2 server showed the RAT's check-in in plain text:

```
POST http://93.152.209.36/fakeurl.htm HTTP/1.1
User-Agent: NetSupport Manager/1.3
```

![Follow TCP Stream showing repeated NetSupport POST check-ins to fakeurl.htm](/images/pcap/c2-tcp-stream.png)

Three things stand out:

1. **Plain HTTP on port 443.** Traffic on 443 should be encrypted TLS. Readable HTTP there is a protocol and port mismatch, and that alone is worth an alert.
2. **A hardcoded path.** `/fakeurl.htm` is built into the NetSupport client, so it's the same on every infection.
3. **An absolute URL in the request line.** Normal browsers send just the path (`POST /fakeurl.htm`). The NetSupport client sends the full `http://IP/` form.

NetSupport Manager is legitimate remote-support software. Attackers deploy it as a RAT because it's signed, full-featured, and often trusted by security tools.

### Beaconing

The traffic to the C2 shows a steady heartbeat, with packets at 18:59:13, 19:00:13, 19:01:13 and so on, **exactly 60 seconds apart**. Regular, machine-timed check-ins like this are beaconing, and they're one of the most reliable signs of C2 in network data.

![Server packets to the client at 18:59:13, 19:00:13 and 19:01:13, 60 seconds apart](/images/pcap/beacon-interval.png)

### Initial access: not in the capture

The capture runs from 18:19:52 to 20:24:53 UTC. In the two minutes before the RAT starts, the client made no HTTP or TLS connections, and the only TCP conversation in that window is the C2 itself. The capture also contains no DNS at all. The infection happened before the capture began, so the delivery method can't be determined from this data. Saying so is more useful in a report than guessing.

## Detection: a Suricata rule

Based on the C2 traffic, I wrote this rule:

```
alert http $HOME_NET any -> $EXTERNAL_NET any (msg:"LAB NetSupport RAT C2 check-in"; flow:established,to_server; http.method; content:"POST"; http.user_agent; content:"NetSupport Manager"; http.uri; content:"fakeurl.htm"; classtype:trojan-activity; sid:9000001; rev:1;)
```

It matches an outbound HTTP POST with the NetSupport user agent and the hardcoded path. Suricata's HTTP parser identifies HTTP by content rather than port, so it catches this traffic on 443.

**Testing it** against the capture, inside the isolated VM, with only this rule loaded:

```
suricata -r 2026-11-10-traffic-analysis-exercise.pcap -S netsupport.rules -l suri-out -k none
```

**Result: 125 alerts.** The first is at 18:22:07, and they keep arriving about a minute apart, matching the beacon interval seen in Wireshark.

![Suricata output showing 125 alerts for the NetSupport C2 rule](/images/pcap/suricata-alerts.png)

**Limits of this rule:**

- Companies that use NetSupport legitimately will trigger it too. In production it needs an allow-list of known, approved NetSupport servers.
- The user agent and path come from the client's default configuration. A more careful attacker could change them, so this rule should sit alongside behavior-based detections like beacon timing and protocol and port mismatches.

## Indicators

| Type | Indicator (defanged) | Notes |
|---|---|---|
| C2 IP:port | 93[.]152[.]209[.]36:443 | Cleartext HTTP over 443 |
| URI | hxxp://93[.]152[.]209[.]36/fakeurl[.]htm | Hardcoded NetSupport check-in path |
| User-Agent | NetSupport Manager/1.3 | NetSupport client |
| Beacon interval | ~60 seconds | Steady, machine-timed |

## MITRE ATT&CK mapping

| Technique | ID | Evidence |
|---|---|---|
| Remote Access Tools | T1219 | NetSupport Manager used as a RAT |
| Application Layer Protocol: Web Protocols | T1071.001 | C2 over HTTP POST |
| Non-Standard Port | T1571 | HTTP carried on port 443 |

I expected Encrypted Channel (T1573) going in, but it doesn't apply here: this C2 traffic was unencrypted, which is exactly what made it readable.

## What I learned

- **Filter by MAC when there's no IP yet.** DHCP requests often come from `0.0.0.0`, so filtering by the client IP misses them.
- **NBNS can mislead.** The first name I found was the domain, not the host.
- **Kerberos is a goldmine on Windows networks.** It identified both the machine and the user.
- **Check the sort order.** At one point my packet list was sorted by a column other than time, which made the timeline look wrong until I re-sorted by packet number.
- **Write the detection, then prove it.** A rule isn't done until it fires on real traffic, and testing showed the alert count matched the beacon interval I'd measured by hand.
- **Check the tooling.** REMnux didn't ship with Suricata, so I installed it during a short, controlled online window before the capture was in the VM, then took a new clean snapshot.

## Ethics

The capture is a public training exercise from a fictional environment. Analysis was done offline in an isolated VM, nothing from the capture was executed, and the indicators are published defanged for defenders.
