#!/usr/bin/env python3
import os
import sys
import socket
import requests
import dns.resolver
import nmap

# Common sensitive paths to check for Option 2
SENSITIVE_PATHS = [
    "/robots.txt",
    "/sitemap.xml",
    "/admin",
    "/login",
    "/dashboard",
    "/portal",
    "/wp-admin",
    "/wp-login.php",
    "/.env",
    "/.git/config",
    "/backup",
    "/config",
    "/api",
    "/server-status",
    "/phpinfo.php",
]


def clean_target(raw_target):
    """Strip http(s):// and trailing paths so users can enter a URL or domain."""
    target = raw_target.strip().lower()
    for prefix in ("https://", "http://"):
        if target.startswith(prefix):
            target = target[len(prefix):]
    return target.split("/")[0]


def find_ip(target):
    """Option 1: Resolve target domain to its IPv4 address."""
    try:
        ip = socket.gethostbyname(target)
        print(f"\n\ttarget ip is: {ip}\n")
    except socket.gaierror:
        print(f"\n\t[!] Could not resolve IP address for: {target}\n")


def find_sensitive_pages(target):
    """Option 2: Check for exposed or restricted sensitive webpages."""
    print(f"\n[*] Scanning {target} for common sensitive webpages...\n")
    headers = {"User-Agent": "Mozilla/5.0 (Authorized-Recon-Lab)"}
    found_any = False

    # Try HTTPS first, fall back to HTTP if HTTPS fails
    base_url = f"https://{target}"
    try:
        requests.get(base_url, headers=headers, timeout=5)
    except requests.RequestException:
        base_url = f"http://{target}"

    for path in SENSITIVE_PATHS:
        url = f"{base_url}{path}"
        try:
            resp = requests.get(url, headers=headers, timeout=5, allow_redirects=False)
            if resp.status_code in (200, 301, 302, 401, 403):
                print(f"\t[{resp.status_code}] {url}")
                found_any = True
        except requests.RequestException:
            continue

    if not found_any:
        print("\t[-] No common sensitive webpages found.")
    print()


def find_dns_info(target):
    """Option 3: Query common DNS record types (A, AAAA, MX, NS, TXT, CNAME)."""
    print(f"\n[*] Gathering DNS records for {target}...\n")
    record_types = ["A", "AAAA", "MX", "NS", "TXT", "CNAME"]

    for rtype in record_types:
        try:
            answers = dns.resolver.resolve(target, rtype, lifetime=5)
            print(f"\t{rtype} Records:")
            for rdata in answers:
                print(f"\t  - {rdata.to_text()}")
        except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN, dns.resolver.NoNameservers):
            continue
        except Exception as e:
            print(f"\t[!] Error querying {rtype}: {e}")
    print()


def find_open_ports(target):
    """Option 4: Run a fast Nmap scan of the top 100 common ports."""
    print(f"\n[*] Scanning top 100 common ports on {target} (please wait)...\n")
    scanner = nmap.PortScanner()
    try:
        scanner.scan(target, arguments="-F -T4")
        if not scanner.all_hosts():
            print("\t[!] Host appears down or is blocking scan probes.\n")
            return

        for host in scanner.all_hosts():
            print(f"\tHost: {host} ({scanner[host].state()})")
            for proto in scanner[host].all_protocols():
                ports = sorted(scanner[host][proto].keys())
                for port in ports:
                    state = scanner[host][proto][port]["state"]
                    service = scanner[host][proto][port]["name"]
                    if state == "open":
                        print(f"\t  Port {port}/{proto} -> {state} ({service})")
    except Exception as e:
        print(f"\t[!] Port scan failed: {e}")
    print()


def find_os_info(target):
    """Option 5: Run Nmap OS fingerprinting (requires sudo)."""
    if os.geteuid() != 0:
        print("\n\t[!] OS detection requires root privileges.")
        print("\t    Run with: sudo ./venv/bin/python3 recon_tool.py\n")
        return

    print(f"\n[*] Fingerprinting OS on {target} (please wait)...\n")
    scanner = nmap.PortScanner()
    try:
        scanner.scan(target, arguments="-O --osscan-guess -F -T4")
        if not scanner.all_hosts():
            print("\t[!] Host appears down or unreachable.\n")
            return

        for host in scanner.all_hosts():
            os_matches = scanner[host].get("osmatch", [])
            if os_matches:
                for match in os_matches[:3]:
                    print(f"\tOS Match: {match['name']} (Accuracy: {match['accuracy']}%)")
            else:
                print("\t[-] Exact OS could not be determined (likely filtered by a firewall/CDN).")
    except Exception as e:
        print(f"\t[!] OS detection failed: {e}")
    print()


def main():
    print("=" * 55)
    print("  Information Gathering Tool (Authorized Testing Only)")
    print("=" * 55)

    while True:
        raw_target = input("\nEnter your target: ").strip()
        if not raw_target:
            print("[!] Please enter a valid domain or IP address.")
            continue

        target = clean_target(raw_target)

        while True:
            print("\nChoose which information you wanted to collect:\n")
            print("\t1. Find IP address")
            print("\t2. Find the available sensitive webpages")
            print("\t3. Find the DNS information")
            print("\t4. Find the open ports")
            print("\t5. Find the OS information")
            print("\t6. Go back")
            print("\t7. Exit")

            choice = input("\nSelect an option (1-7): ").strip()

            if choice == "1":
                find_ip(target)
            elif choice == "2":
                find_sensitive_pages(target)
            elif choice == "3":
                find_dns_info(target)
            elif choice == "4":
                find_open_ports(target)
            elif choice == "5":
                find_os_info(target)
            elif choice == "6":
                print("\n[*] Returning to target selection...")
                break
            elif choice == "7":
                print("\n[*] Exiting Information Gathering Tool. Goodbye!")
                sys.exit(0)
            else:
                print("\n[!] Invalid choice. Please enter a number between 1 and 7.")


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n\n[*] Interrupted by user. Exiting...")
        sys.exit(0)
