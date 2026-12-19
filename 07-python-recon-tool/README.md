# Lab 07: Automated Python Information Gathering Tool

| Field | Details |
| :--- | :--- |
| **Author** | Jaiveon Cooper |
| **Date** | December 2026 |
| **Category** | Scripting, Automation & Reconnaissance |
| **Language** | Python 3 |
| **Environment** | Kali Linux (VirtualBox) + Isolated `venv` |
| **Core Tools & Libraries** | `socket`, `requests`, `dnspython`, `python-nmap`, Nmap |

> **⚠️ Warning & Ethical Disclaimer:** This script was built strictly for educational purposes and authorized security testing. Running active scans, directory probing, or port/OS fingerprinting against systems without explicit written permission from the asset owner is illegal and unethical. All public usage examples below use generic placeholders.

---

## Overview

`recon_tool.py` is an interactive, menu-driven Python CLI tool that automates Phase 1 (Information Gathering) of a security assessment for any user-specified target. Rather than running separate manual commands for DNS, web paths, and port scans, it consolidates five core reconnaissance modules into a single repeatable workflow with built-in input sanitization and error handling.

---

## Script Flow

![Script Flow Diagram](script_flow_diagram.webp)

---

## Features & Menu Modules

| Option | Function | Description |
| :---: | :--- | :--- |
| **Input** | `clean_target()` | Strips `http://`, `https://`, and trailing paths so users can enter either a raw URL or a domain name. |
| **1** | `find_ip()` | Resolves the target domain to its live IPv4 address using `socket.gethostbyname()` with `gaierror` handling. |
| **2** | `find_sensitive_pages()` | Probes 15 common high-value paths (`/robots.txt`, `/sitemap.xml`, `/admin`, `/login`, `/.env`, `/.git/config`, `/wp-admin`, etc.) via `requests.get()` and flags non-404 status codes (`200`, `301`, `302`, `401`, `403`). |
| **3** | `find_dns_info()` | Queries `A`, `AAAA`, `MX`, `NS`, `TXT`, and `CNAME` records using `dnspython`. |
| **4** | `find_open_ports()` | Runs a fast Nmap scan (`-F -T4`) of the top 100 common TCP ports and prints open services. |
| **5** | `find_os_info()` | Verifies root privileges (`os.geteuid() == 0`) and performs Nmap OS fingerprinting (`-O --osscan-guess -F -T4`). |
| **6** | *Go Back* | Breaks out of the inner menu loop to enter a new target without restarting the script. |
| **7** | *Exit* | Terminates cleanly via `sys.exit(0)` (also handles `Ctrl + C` gracefully). |

---

## Prerequisites & Setup

1. **Ensure Python 3 and Nmap are installed:**
   ```bash
   python3 --version && nmap --version
   ```

2. **Create and activate a virtual environment (`venv`):**
   ```bash
   python3 -m venv venv
   source venv/bin/activate
   ```

3. **Install required Python dependencies:**
   ```bash
   pip install -r requirements.txt
   ```

---

## Usage

Run the script with `sudo` pointing directly to your virtual environment's Python binary so Nmap OS detection (Option 5) has the raw-socket privileges it needs while still using your installed packages:

```bash
sudo ./venv/bin/python3 recon_tool.py
```

### Example Workflow
```text
=======================================================
  Information Gathering Tool (Authorized Testing Only)
=======================================================

Enter your target: scanme.nmap.org

Choose which information you wanted to collect:

	1. Find IP address
	2. Find the available sensitive webpages
	3. Find the DNS information
	4. Find the open ports
	5. Find the OS information
	6. Go back
	7. Exit

Select an option (1-7):
```

---

## Technical Notes & Limitations

* **HTTP Redirect Handling (Option 2):** The script sets `allow_redirects=False` to inspect the raw response code at each endpoint. Against apex domains that enforce global redirects (e.g., `example.com` → `www.example.com`), every path will return `301 Moved Permanently`. A planned future enhancement is an optional flag to follow redirects and evaluate the final landing page.
* **NAT vs. Bridged Networking (Option 5):** When executed from a VirtualBox VM in **NAT mode**, VirtualBox's Slirp NAT engine proxies TCP/IP packets, which can distort Nmap's remote TCP/IP stack fingerprinting and cause it to report the local NAT/gateway hop instead of the remote host. Running Option 5 on a **Bridged** adapter yields more accurate remote OS detection.
* **Root Privileges:** Options 1–4 run without elevated privileges; Option 5 explicitly checks `os.geteuid()` and exits cleanly with instructions if not run as `root`.
