---
title: "Building a Home SIEM Lab with Wazuh"
date: 2026-12-03
draft: false
tags: ["wazuh", "siem", "detection", "homelab", "blue-team"]
summary: "Deploying Wazuh 4.14 on a KVM lab, enrolling a Linux endpoint, and validating detections for brute force, privilege abuse and file tampering."
---

## Goal

Stand up a working SIEM on my own hardware, enroll an endpoint, and prove it catches real attacker behavior, mapped to MITRE ATT&CK.

## Lab architecture

- **Hypervisor:** a Debian home server running KVM/libvirt
- **SIEM:** Wazuh 4.14 all-in-one (manager, indexer and dashboard) on an Ubuntu Server 24.04 VM with 4 vCPU, 8 GB RAM and a 50 GB disk
- **Endpoint:** a Kali Linux VM with the Wazuh agent
- **Networks:**
  - an isolated lab network for agent and attack traffic
  - a NAT network used only for package downloads
- **Access:** the dashboard is never exposed. I reach it over an SSH tunnel from my workstation.

## Build notes and problems I solved

1. **VMs had no internet.** The host firewall (UFW) dropped bridged VM traffic, and the host's always-on VPN used policy routing that sent reply traffic into the tunnel. I fixed it with scoped UFW rules for the VM bridge and `ip rule` exceptions that keep the VM subnets in the main routing table. Both persist in the VPN config.
2. **Large package downloads kept failing.** The Wazuh indexer package (about 870 MB) died partway every time. The cause was MTU: the VM's packets were too big once they were wrapped in the VPN tunnel. Lowering the VM's MTU to 1380 fixed it. I made the setting permanent with netplan on the server and nmcli on Kali.
3. **Version pinning.** I pinned the agent to the manager's exact version, because an agent newer than its manager won't connect.
4. **File integrity monitoring was too slow by default.** FIM ran on a scheduled scan. I switched the key directories to `realtime="yes"` with `report_changes` so tampering alerts in seconds and shows a diff.

## Detections validated

| Simulation | What I did | What Wazuh caught | MITRE ATT&CK |
|---|---|---|---|
| Failed privilege escalation | 3 wrong `sudo` passwords on the endpoint | Authentication failure alerts | T1110.001 Password Guessing, T1548.003 Sudo and Sudo Caching |
| SSH brute force | Hydra with a small wordlist against the SIEM server's SSH | A burst of SSH auth failures | T1110.001 Password Guessing, T1021.004 SSH |
| Config tampering | Appended a line to `/etc/hosts` | FIM checksum-changed alert, with the diff | T1565.001 Stored Data Manipulation |
| Suspicious download | Dropped the EICAR test file into a watched `/tmp` | FIM "file added" alert | T1105 Ingress Tool Transfer (simulated) |

![Threat Hunting showing failed sudo authentication alerts](/images/wazuh/sudo-fail.png)

![SSH brute force alerts mapped to Password Guessing and SSH](/images/wazuh/ssh-bruteforce.png)

![File Integrity Monitoring dashboard with file change events](/images/wazuh/fim.png)

![Threat Hunting showing Stored Data Manipulation from the /etc/hosts change](/images/wazuh/hosts-tamper.png)

*(Screenshots: blurred and metadata-stripped.)*

## What didn't work, and why

The Malware Detection module stayed empty for EICAR. Wazuh doesn't scan files itself: it relies on an antivirus such as ClamAV, on YARA, or on a VirusTotal integration to report them. Kali has none of those by default. I covered the behavior with FIM instead. Adding ClamAV or YARA is the next step.

![Malware Detection module with no events, since no AV or YARA is set up](/images/wazuh/malware-empty.png)

## What I learned

- A SIEM is only as good as its data sources and tuning. The defaults missed things until I configured them.
- Networking around a VPN is where most of the real troubleshooting happened.
- Mapping every alert to ATT&CK made the results easy to explain.

## Next steps

- Add a Windows endpoint with Sysmon
- Integrate ClamAV or YARA for real malware detection
- Write custom rules and turn them into Sigma (project #2)
- Set up an alerting integration (email or Discord)

## Ethics

Everything ran on my own hardware, against my own VMs, on an isolated network.
