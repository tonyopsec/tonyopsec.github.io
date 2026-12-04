---
title: "Phishing Email Analysis: Three Real Samples, Headers to Verdict"
date: 2026-12-04
draft: false
tags: ["phishing", "email-analysis", "threat-intel", "blue-team", "soc"]
summary: "Triaging three real phishing emails from a public honeypot corpus: header forensics, SPF/DKIM/DMARC, URL analysis, IOCs, and MITRE ATT&CK mapping."
---

## Goal

Build a repeatable way to triage a suspicious email, then prove it on three real samples: headers, authentication results, links, a verdict, and a MITRE ATT&CK mapping. Nothing was clicked, opened in a browser, or detonated. All analysis was done on the raw `.eml` text.

## Samples

All three samples came from the public [phishing_pot](https://github.com/rf-peixoto/phishing_pot) honeypot corpus (CC BY-NC 4.0). The raw `.eml` files are not republished here. All indicators below are defanged.

## Tools

- `emlAnalyzer` for structure, headers, decoded bodies and URLs
- `whois` and `dig` for domain and IP ownership
- [urlscan.io](https://urlscan.io) to check URLs without visiting them

## Method

The same steps for every sample:

1. **Structure:** what parts the email has (text, HTML, attachments).
2. **Headers:** read the `Received` chain from the bottom up to find the real origin, compare `From`, `Return-Path` and `Reply-To`, and check SPF, DKIM and DMARC.
3. **URLs:** extract every link, decode it, and check it without visiting it.
4. **Enrichment:** who owns the sending IP and the landing domain, and is it still live?
5. **Verdict:** what it is, who it targets, and what it wants.

## Sample 1: Fake bank rewards (Bradesco Livelo)

**Lure:** "92,990 Livelo points expiring today!" It impersonates Bradesco, a major Brazilian bank, and its Livelo rewards program, and uses urgency to push a quick click.

**Header findings:**

- The first `Received` hop is a host named `ubuntu-s-1vcpu-1gb-35gb-intel-sfo3-06`, the default hostname of DigitalOcean's cheapest droplet. Postfix sent it as root.
- The `Return-Path` is `root@` that droplet, which doesn't match the `From` domain `atendimento[.]com[.]br`.
- The `Message-ID` was generated on the droplet, not by a bank mail system.
- SPF `temperror`, DKIM `none`, DMARC `temperror`, and Microsoft's composite auth was `fail`.
- The body is a single base64-encoded HTML part, which hides keywords from simple filters.

**URL:** `hxxps://blog1seguimentmydomaine2bra[.]me/`. It's a random throwaway domain with no relation to the brand. The kit also references three images with no domain, which means it's broken and sloppily assembled.

**Enrichment:** `whois` now returns "Domain not found," and urlscan can't resolve it. The domain has already been taken down or dropped.

**Verdict:** malicious credential phishing, sent directly from a disposable VPS.

## Sample 2: Fake crypto wallet extension (OKX)

**Lure:** "⭐ 4.7/5 Rating: OKX Web3 Extension on Chrome Web Store." It impersonates the OKX crypto exchange to get the reader to install a wallet extension.

**Header findings:**

- Real origin: a rented VPS at `5[.]188[.]28[.]177` (`fastvps-server[.]com`). From there it was relayed through the internal Exchange server and spam gateway of Handpay, a legitimate Chinese payments company, before reaching Microsoft. That points to a compromised mailbox or a misused relay, which borrows a real company's reputation.
- `From` and `Return-Path` match (`hpayMonitorPlatform[@]handpay[.]com[.]cn`), because it really did pass through that company's server.
- The DKIM signing domain is `http://dev.roombird.ru/`, a full URL where a domain should be. That's invalid, so DKIM failed.
- SPF and DMARC are both `none`, because the relaying company never published them, which makes this kind of abuse easy.
- Microsoft filed it as Junk (SCL 5).

**URLs:**

- The fake extension: `chromewebstore.google[.]com/detail/окх-wаllеt-dashboard/inophbikolocpigmkhllfkdkiccjpggh`. The name uses **Cyrillic homoglyphs**: the "о", "к", "х", "а" and "е" are Cyrillic letters, not Latin ones, so it looks like "okx wallet" but dodges searches and brand monitoring.
- The genuine OKX Wallet listing (`mcohilncbfahbmgdjkbpemcciiolgcge`) is also included, as legitimacy padding.
- Because both links live on Google's own domain, URL reputation filters trust them.

**Enrichment:** the fake listing now redirects to an empty page with no title, so it appears to have been removed. The real listing still resolves as "OKX Wallet."

**Verdict:** malicious. The goal is to get a fake wallet extension installed so it can steal seed phrases and drain the victim's crypto wallet.

## Sample 3: World Cup prize scam (Visa)

**Lure:** "Copa 2026: a chance at a R$100,000 prize, ID: 152092200." It impersonates Visa and rides the 2026 World Cup.

**Header findings:**

- `From: nao-responder-Visa701035750[@]promocoes701035750`. The sending domain has no TLD at all, so it can't exist. `Reply-To` and `List-Unsubscribe` point to equally fake addresses.
- The sender identified itself as `[127.0.0.1]` from `95[.]179[.]194[.]86`, a Vultr VPS (London). A script delivered it straight to Microsoft's mail servers.
- `X-Mailer: Custom Mailer v1.0`, a homemade bulk sender.
- The original email had no `Message-ID`; Microsoft had to add one.
- SPF, DKIM and DMARC are all `none`. Microsoft filed it as Junk (SCL 7).

**URL:** `hxxps://cop4asojateosom0-1094100152898.us-central1.run[.]app/?cid=<victim email>`

- It's hosted on **Google Cloud Run**, a free, disposable, trusted domain.
- `cop4` stands for "Copa."
- The `cid` parameter carries the victim's email address, so the attacker knows who clicked and can pre-fill the fake form.
- A second "link" is the literal word `SITE`, a placeholder the kit never filled in.

**Verdict:** malicious advance-fee and prize scam, aimed at harvesting card or personal details.

## IOC table

| Sample | Type | Indicator (defanged) | Notes |
|---|---|---|---|
| 1 | Sender IP | 137[.]184[.]34[.]4 | DigitalOcean droplet |
| 1 | URL | hxxps://blog1seguimentmydomaine2bra[.]me/ | Down as of Dec 2026 |
| 1 | From | banco.bradesco[@]atendimento[.]com[.]br | Spoofed display |
| 2 | Origin IP | 5[.]188[.]28[.]177 | FastVPS host |
| 2 | Relay | spam1.handpay[.]com[.]cn (180[.]168[.]61[.]82) | Abused legitimate relay |
| 2 | Extension ID | inophbikolocpigmkhllfkdkiccjpggh | Fake OKX wallet, appears removed |
| 2 | DKIM d= | dev.roombird[.]ru | Invalid signature |
| 3 | Sender IP | 95[.]179[.]194[.]86 | Vultr (AS20473) |
| 3 | URL | hxxps://cop4asojateosom0-1094100152898.us-central1.run[.]app/ | Google Cloud Run |
| 3 | X-Mailer | Custom Mailer v1.0 | Bulk-send kit |

## MITRE ATT&CK mapping

| Technique | ID | Samples |
|---|---|---|
| Phishing: Spearphishing Link | T1566.002 | 1, 2, 3 |
| Phishing for Information: Spearphishing Link | T1598.003 | 1, 3 |
| Social Engineering: Impersonation | T1684.001 | 1, 2, 3 |
| User Execution: Malicious Link | T1204.001 | 1, 2, 3 |
| Software Extensions: Browser Extensions | T1176.001 | 2 |
| Acquire Infrastructure: Virtual Private Server | T1583.003 | 1, 2, 3 |
| Compromise Accounts: Email Accounts | T1586.002 | 2 (likely) |
| Stage Capabilities: Link Target | T1608.005 | 2, 3 |

## The pattern

The oldest sample (2023) used a throwaway domain that was easy to block and quickly went dead. The two 2026 samples hosted their payload on **trusted platforms**, the Chrome Web Store and Google Cloud Run, and one borrowed a real company's mail server. Domain reputation alone wouldn't stop either of them. All three were sent from cheap rented VPSes, and none passed DKIM.

## Detection and response ideas

- Quarantine or flag mail where DMARC is `none` or `fail` **and** the display name is a known brand (Visa, OKX, banks).
- Flag `From` domains with no valid TLD and `HELO` values of `127.0.0.1`.
- Flag links to `*.run.app` and to Chrome Web Store listings in inbound mail, for analyst review.
- Detect mixed-script (Cyrillic and Latin) text in URLs and display names.
- On endpoints, enforce a browser extension allow-list through policy, which would have blocked sample 2's payload entirely.
- These become Sigma and mail-filter rules in a later project.

## What I learned

- The `Received` chain read bottom-up tells the real story; the `From` line is just a claim.
- Missing or failing authentication is a strong signal, but sample 2 shows that a real, misconfigured server can carry a phish with a "matching" sender.
- Attackers increasingly host on platforms defenders can't simply block.
- Defanging and never visiting links is what lets you do this safely.

## Ethics

The samples come from a public research honeypot. No links were visited or submitted to new scans, no attachments were opened, and no systems were touched. The indicators are published defanged for defenders.
