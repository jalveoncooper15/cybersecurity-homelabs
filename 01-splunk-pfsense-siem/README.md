# Lab 01: Splunk Enterprise SIEM & pfSense Firewall Log Ingestion

## Objective
Deploy a working SIEM pipeline by bridging a virtualized **pfSense CE** firewall to a **Splunk Enterprise (v10.6.1.1)** instance, ingesting live firewall (`filterlog`), DHCP, and routing logs over **UDP port 514**, and filtering blocked traffic using Splunk Processing Language (SPL).

---

## Lab Architecture
* **Firewall VM:** pfSense CE on Oracle VirtualBox (`192.168.56.101`)
* **SIEM Server:** Splunk Enterprise v10.6.1.1 running natively on Windows Host (`192.168.56.1`)
* **Network Bridge:** VirtualBox Host-Only Adapter (`192.168.56.0/24`)
* **Log Protocol:** Remote Syslog over `UDP 514` (`sourcetype=syslog`)

---

## Implementation & Verification

### 1. Network Connectivity Verification
Configured a VirtualBox Host-Only interface to connect pfSense directly to the Windows host and verified Layer 3 reachability from the pfSense console (`0.0% packet loss`).

![pfSense Ping to Windows Host](01-pfsense-ping.png)

### 2. Splunk UDP 514 Listener & Windows Firewall Rule
Created a local UDP input on port `514` (`sourcetype=syslog`) in Splunk Enterprise and added an inbound Windows Firewall rule via PowerShell to permit syslog traffic:

```powershell
New-NetFirewallRule -DisplayName "Splunk Syslog UDP 514" -Direction Inbound -Protocol UDP -LocalPort 514 -Action Allow
```

![Splunk UDP 514 Input Enabled](02-splunk-udp-514.png)

### 3. pfSense Remote Syslog Forwarding
Enabled Remote Logging under **Status > System Logs > Settings**, targeting `192.168.56.1` for Firewall, DHCP, and Routing events.

![pfSense Remote Logging Configuration](03-pfsense-remote-logging.png)

### 4. Live Log Ingestion & SPL Filtering
Confirmed real-time ingestion in Splunk **Search & Reporting**, capturing `dhclient` renewals and live `filterlog` block events (`match,block,in`) on interface `em0`.

```spl
# Filter for pfSense firewall events only
sourcetype=syslog process=filterlog

# Isolate blocked inbound/outbound traffic
sourcetype=syslog process=filterlog "block"
```

![Live pfSense Logs in Splunk](04-splunk-filterlog.png)

---




## Active SIEM Alerting & Attack Simulation

To validate end-to-end threat detection beyond passive log ingestion, I attached an **Ubuntu** VM (`192.168.56.102`) to the VirtualBox Host-Only network (`192.168.56.0/24`) to simulate reconnaissance and credential attacks, then built scheduled, throttled SPL alerts in **Splunk Enterprise**.

### 5. Inbound Port Scan Detection (pfSense `filterlog`)
Simulated a TCP port scan (`nmap -Pn -p 1-100 192.168.56.101`) from Ubuntu against pfSense's `em0` interface. Created a scheduled cron alert (`*/1 * * * *`, 5-minute throttle on `src_ip`) that parses `filterlog` block events and triggers at **High** severity whenever a source probes more than 15 unique destination ports.

```spl
sourcetype=syslog "filterlog" "block"
| rex field=_raw ",(?<src_ip>192\.168\.56\.\d+),(?<dst_ip>192\.168\.56\.\d+),(?<src_port>\d+),(?<dst_port>\d+)"
| stats dc(dst_port) as unique_ports, count as total_blocks by src_ip, dst_ip
| where unique_ports > 15
```

* **Detection Result:** Flagged `192.168.56.102` targeting `192.168.56.101` across **100 unique ports** (**222** blocked packets).

![Splunk Inbound Port Scan Detection Query](05-splunk-portscan-detection.png)

### 6. Linux SSH Brute-Force Detection (`rsyslog` to Splunk)
Configured `rsyslog` on the Ubuntu VM (`/etc/rsyslog.d/99-splunk.conf`) to forward `auth,authpriv.*` events to Splunk over **UDP 514**, then simulated an automated 8-attempt failed SSH login burst against `vboxuser`. Built a scheduled **High** severity alert (`Linux - SSH Brute Force Detected`) with a 5-minute throttle that triggers on 5 or more failed logins.

```spl
sourcetype=syslog "Failed password"
| rex field=_raw "Failed password for (?:invalid user )?(?<user>\S+) from (?<src_ip>\d+\.\d+\.\d+\.\d+)"
| stats count as failed_attempts, values(user) as targeted_users by src_ip, host
| where failed_attempts >= 5
```

* **Detection Result:** Parsed `sshd` authentication failures and triggered `Linux - SSH Brute Force Detected` for **8 failed attempts** targeting `vboxuser` from `192.168.56.102`.

![Splunk SSH Brute Force Alert Configuration and History](06-splunk-ssh-bruteforce-alert.png)

### 7. Triggered Alerts Verification
Confirmed both scheduled detection rules fired with **High** severity in **Activity → Triggered Alerts** and verified that 5-minute throttling prevented duplicate alert fatigue during active attack bursts.

![Splunk Triggered Alerts Queue](07-splunk-triggered-alerts.png)

---

## Troubleshooting & Lessons Learned
* **Resource & OS Bottleneck Diagnosis:** Initial deployment inside a Kali Linux VM hit repeated `splunkweb` startup hangs on port `8000` (`127.0.0.1:8065` connection refused). Using `free -h`, `ss -tulpn`, and `splunkd.log`, I identified a 2 GB RAM allocation causing heavy swap thrashing alongside rolling-release compatibility issues with Splunk's Python 3.13 appserver.
* **Architectural Pivot:** Upgraded VM resources, tested containerized deployment via Docker (resolving NTP clock skew that triggered Docker Hub token expirations), and ultimately deployed Splunk natively on the Windows host bridged over a VirtualBox Host-Only subnet (`192.168.56.0/24`) for zero virtualization overhead and instant search performance.
* **Timezone Alignment:** Observed UTC timestamps in raw pfSense syslog payloads versus local EST indexing in Splunk, highlighting the importance of NTP and timezone standardization across SIEM log sources.
*  **ICMP Filtering During Port Scans (`nmap -Pn`):** Initial `nmap` scans against pfSense returned `0 hosts up` because `em0` dropped ICMP host-discovery probes. Adding `-Pn` bypassed ping discovery and forced all 100 TCP port probes through pfSense so `filterlog` block events reached Splunk.
* **Linux `rsyslog` Configuration & Service Reload:** Confirmed that `rsyslog` only loads drop-in rules ending in `.conf` (`/etc/rsyslog.d/99-splunk.conf`) and requires a `systemctl restart rsyslog` before forwarding `auth,authpriv.*` SSH failure logs to Splunk over UDP 514.
