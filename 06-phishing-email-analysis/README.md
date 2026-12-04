# Lab 06: Phishing Email Triage & OSINT Investigation (SOC L1 Report)

| Field | Details |
| :--- | :--- |
| **Incident ID** | `INC-2026-1204-006` |
| **Analyst** | Jaiveon Cooper (SOC Tier 1) |
| **Analysis Date** | December 4, 2026 |
| **Sample Source** | `sample-10009.eml` (Phishing Pot — Live Honeypot Capture) |
| **Verdict** | **True Positive — Phishing / Fraud Campaign (LOTS Abuse)** |
| **Severity** | **Medium–High** |
| **MITRE ATT&CK** | `T1566.002` (Spearphishing Link), `T1583.006` (Acquire Infrastructure: Web Services) |
| **Environment** | Isolated Kali Linux VM (VirtualBox) — Static Analysis Only |

---

## Executive Summary

Static forensic triage of `sample-10009.eml` confirmed a **True Positive** phishing and fraud campaign impersonating an online casino brand (`Casoola`) via a German-language promotional lure. Rather than spoofing a domain from a rogue mail server, the threat actor executed a **Living off Trusted Sites (LOTS)** technique—abusing a free **Google Firebase** project (`casoola-2a91e[.]firebaseapp[.]com`) to route the message through legitimate Google mail servers (`209[.]85[.]160[.]71`) and pass both **SPF** and **DKIM** checks.

Pivoting from the email body uncovered a split-infrastructure delivery chain: lure graphics were hosted on a clean WordPress site (`imgprom[.]com`), while clickable links and 1×1 tracking pixels routed victims to a Dutch redirector (`unitedvertis[.]nl`) flagged as **Phishing/Malicious by 9/93 security vendors** on VirusTotal and hosted on a Kamatera cloud VPS (`185[.]167[.]97[.]201`).

---

## 1. Evidence Acquisition & Chain of Custody

To preserve evidence integrity and maintain strict OPSEC, the raw `.eml` file was downloaded directly into an isolated Kali Linux VM, never opened in a mail client, and hashed immediately prior to analysis. All malicious indicators in this report are **defanged** to prevent accidental execution.

```bash
mkdir -p ~/phishing-lab && cd ~/phishing-lab
sha256sum sample-10009.eml
```

* **Artifact:** `sample-10009.eml`
* **SHA-256:** `ee55bcf5e25d376e840114a8a170c610fcc31fb8b778498f2f2df97cd752f5b2`

---

## 2. Email Header & Authentication Analysis

Inspecting the `Received` headers from bottom to top traced the message directly from Google's outbound mail infrastructure into Microsoft Exchange Online Protection (`protection.outlook.com`).

| Header Field | Defanged Value | SOC L1 Assessment |
| :--- | :--- | :--- |
| **Timestamp (UTC)** | `Mon, 30 Mar 2026 13:36:10 +0000` | Initial receipt at Microsoft Exchange Online Protection. |
| **Originating Server / IP** | `mail-oa1-f71[.]google[.]com` (`209[.]85[.]160[.]71`) | Legitimate shared Google outbound mail server. |
| **From** | `Casoola <no-reply@casoola-2a91e[.]firebaseapp[.]com>` | Display name impersonates `Casoola`; sender rides on free Firebase infrastructure. |
| **Return-Path** | `no-reply@casoola-2a91e[.]firebaseapp[.]com` | Matches `From` header (aligned envelope sender). |
| **To** | `phishing@pot` | Sanitized honeypot recipient address. |
| **Subject** | `Starte mit einem starken Willkommenspaket: 100% bis...` | UTF-8 Quoted-Printable encoded German promotional lure. |
| **SPF** | `Pass` | `209[.]85[.]160[.]71` is authorized to send for `firebaseapp[.]com`. |
| **DKIM** | `Pass` (`d=firebaseapp[.]com`, `d=1e100[.]net`) | Valid cryptographic signatures from Google/Firebase. |
| **DMARC** | `permerror` (`action=none`) | Policy evaluation error on the Firebase subdomain; composite auth still passed (`compauth=pass`). |

### Key Evasion Finding: Firebase Template Hijacking
Passing SPF and DKIM does **not** guarantee a message is benign. Inspection of the raw HTML revealed a hidden Firebase authentication URL (`hxxps://casoola-2a91e[.]firebaseapp[.]com/__/auth/act=...`), proving the attacker hijacked Firebase's native authentication/password-reset email template to inject custom HTML and inherit Google's sender reputation.

![Raw Email Headers and Authentication Results](01-raw-email-headers.png)

---

## 3. Static Payload & URL Extraction

Using read-only CLI tools in Kali Linux, core headers and embedded URLs were extracted and automatically defanged:

```bash
grep -iE "^(From|To|Reply-To|Return-Path|Subject|Date|X-Forefront-Antispam-Report|X-Microsoft-Antispam):" sample-10009.eml
grep -oE "https?://[^\"'<>[:space:]]+" sample-10009.eml | sort -u | sed 's/http/hxxp/g; s/\./[.]/g'
```

### Extracted Artifact Breakdown
* **Malicious Redirector & Tracking Infrastructure (`unitedvertis[.]nl`):**
  * `hxxp://unitedvertis[.]nl/fwd/P2Q9MjQ1JmVpPTAwMSZpZj0xJmxpPTAwJnR5=` — Primary clickable redirector.
  * `hxxp://unitedvertis[.]nl/open/P2Q9MjQ1JmVpPTAwMSZpZj0xJmxpPTAwJnR5=` — 1×1 open-tracking pixel used to verify active mailboxes.
  * `hxxp://unitedvertis[.]nl/unsub/P2Q9MjQ1JmVpPTAwMSZpZj0xJmxpPTAwJnR5=` — Fake unsubscribe link.
* **Base64 Tracker Decoding:** Decoding the URL path (`echo "P2Q9MjQ1JmVpPTAwMSZpZj0xJmxpPTAwJnR5" | base64 -d`) revealed campaign tracking parameters (`?d=245&ei=001&if=1&li=00&ty`).
* **External Lure Asset Host (`imgprom[.]com`):** WordPress upload paths (`/wp-content/uploads/Casoola[.]jpg`, `Casoola_logo[.]png`) serving the email's visual branding.
* **Benign Third-Party CDN (`img[.]icons8[.]com`):** Legitimate icon library (`cards.png`, `slot-machine.png`, `trophy.png`)—classified as benign and excluded from blocklists.

![Kali Terminal Header Extraction and Defanged URLs](02-kali-terminal-triage.png)

---

## 4. Threat Intelligence & OSINT Enrichment

Because the sending IP (`209[.]85[.]160[.]71`) belongs to Google, OSINT pivoting focused on the attacker-controlled domains extracted from the email body.

### A. Primary Redirector — `unitedvertis[.]nl` (VirusTotal)
* **Detection Ratio:** **9 / 93** security vendors flagged the URL as malicious, including **BitDefender, Fortinet, Sophos, G-Data, Webroot, alphaMountain.ai, CyRadar, Lionic, and VIPRE** (classified as *Phishing* / *Malicious*).
* **Pivoted Infrastructure:** VirusTotal resolved `unitedvertis[.]nl` to **`185[.]167[.]97[.]201`**—an attacker-controlled IP absent from the email headers.
* **Campaign Longevity:** First submitted `2025-11-03` and re-analyzed `2026-11-23`, confirming persistent phishing/fraud infrastructure.

![VirusTotal Detection Report for unitedvertis.nl](03-virustotal-unitedvertis.png)

### B. Pivoted Hosting IP — `185[.]167[.]97[.]201` (AbuseIPDB)
* **Abuse Confidence Score:** `0%` (Not found in database).
* **Infrastructure Attribution:** Hosted by **Kamatera Inc** (`AS41436`), a commercial cloud VPS provider, located in **Amsterdam, North Holland, Netherlands** (matching the `.nl` TLD).
* **Analyst Note:** A `0%` AbuseIPDB score does not clear an IP. AbuseIPDB primarily aggregates noisy outbound scanning and brute-force traffic; passive web redirectors rarely generate outbound abuse reports and must be correlated against URL/domain threat intelligence.

![AbuseIPDB Hosting Intelligence for 185.167.97.201](04-abuseipdb-185-167-97-201.png)

### C. Lure Image Host — `imgprom[.]com` (VirusTotal)
* **Detection Ratio:** **0 / 92** vendors flagged the domain; registered via **Namecheap** 1 year prior.
* **Community Intelligence:** Carries a **`-1` Community Score**, indicating prior analyst suspicion despite clean automated vendor verdicts.
* **Classification:** Logged as **Suspicious / Associated Asset Host** (split-infrastructure evasion).

![VirusTotal Domain Report for imgprom.com](05-virustotal-imgprom.png)

---

## 5. Defanged Indicators of Compromise (IOCs)

| Type | Defanged Indicator | Role / Context | Action |
| :--- | :--- | :--- | :--- |
| **Domain** | `unitedvertis[.]nl` | Primary phishing redirector & tracking server (9/93 VT) | **Block** (DNS / Firewall / Proxy) |
| **IPv4** | `185[.]167[.]97[.]201` | Kamatera VPS (`AS41436`, NL) hosting `unitedvertis[.]nl` | **Block** (Firewall / Egress) |
| **Sender Address** | `no-reply@casoola-2a91e[.]firebaseapp[.]com` | Abused Firebase project sender | **Block & Purge** (Email Gateway) |
| **Domain** | `imgprom[.]com` | WordPress server hosting lure images (0/92 VT, -1 Community) | **Monitor / Watchlist** |
| **SHA-256** | `ee55bcf5e25d376e840114a8a170c610fcc31fb8b778498f2f2df97cd752f5b2` | Raw `sample-10009.eml` artifact hash | **Log in Threat Intel** |
| **IPv4 (Do Not Block)** | `209[.]85[.]160[.]71` | Shared Google outbound mail server (`mail-oa1-f71[.]google[.]com`) | **Do Not Block** (Business Impact) |

---

## 6. Recommended SIEM Threat Hunt (Enterprise Scoping)

> *Note: Because `sample-10009.eml` was analyzed statically inside an isolated Kali Linux VM, no live network traffic was generated against my home lab SIEM. In a production SOC environment, the following Splunk SPL query would be executed across firewall, DNS, and web proxy logs to scope the blast radius and verify whether any internal endpoint communicated with the attacker's infrastructure.*

```spl
sourcetype=syslog ("185.167.97.201" OR "unitedvertis.nl" OR "casoola-2a91e.firebaseapp.com" OR "imgprom.com")
| stats count as hits, earliest(_time) as first_seen, latest(_time) as last_seen by host, sourcetype, _raw
| convert ctime(first_seen) ctime(last_seen)
| sort - hits
```

* **If `0` Events Returned:** Confirms no internal user clicked the redirector or loaded the tracking pixel; proceed directly to mailbox purge and IOC blocking.
* **If `> 0` Events Returned:** Identify the affected `host` and user, escalate to Tier 2, force password/MFA session revocation if credentials were submitted, and inspect endpoint browser history.

---

## 7. Containment & Remediation Actions

1. **Email Gateway Purge:** Search and hard-delete all messages sent from `no-reply@casoola-2a91e[.]firebaseapp[.]com` across user mailboxes.
2. **Perimeter & DNS Blocking:** Add `unitedvertis[.]nl` and `185[.]167[.]97[.]201` to firewall egress blocklists (e.g., pfSense) and DNS sinkholes.
3. **Avoid Over-Blocking Shared Cloud Services:** Explicitly **do not** block `209[.]85[.]160[.]71` or `*.firebaseapp[.]com` globally, as doing so would disrupt legitimate Google mail delivery and SaaS authentication flows.
4. **Watchlist Secondary Infrastructure:** Add `imgprom[.]com` to passive SIEM monitoring to catch future phishing campaigns reusing the same image server.
5. **Abuse Reporting:** Submit the abused project (`casoola-2a91e[.]firebaseapp[.]com`) to Google Firebase Abuse for takedown.

---

## 8. Key Takeaways & Lessons Learned

* **SPF/DKIM Pass ≠ Benign:** Modern threat actors routinely abuse trusted cloud platforms (Living off Trusted Sites) to inherit clean IP reputation and pass email authentication checks. Analysts must always inspect the sender's underlying platform and pivot on body URLs.
* **Correlate Multiple OSINT Sources:** Relying solely on AbuseIPDB (`0%`) would have missed a confirmed phishing server. Pivoting from the email body to VirusTotal uncovered both the 9/93 phishing verdict and the hidden VPS IP (`185[.]167[.]97[.]201`).
* **Precision Containment Matters:** Knowing what *not* to block (shared Google mail relays and benign CDNs like `icons8[.]com`) is just as critical in a live SOC as blocking the attacker's infrastructure.
