#!/usr/bin/env python3
"""
PCAP Analyzer — HTTP Threat Detection
Author: Supreeth Shirolkar
Description: Parses a PCAP file to extract HTTP traffic, identify suspicious
             requests, and surface potential IOCs for SOC investigation.
MITRE ATT&CK: T1190, T1036.007, T1059, TA0011
"""

import sys
import asyncio
from collections import defaultdict

asyncio.set_event_loop(asyncio.new_event_loop())

try:
    import pyshark
except ImportError:
    print("[ERROR] pyshark not installed. Run: pip install pyshark")
    sys.exit(1)

# ── Config ────────────────────────────────────────────────────────────────────

TSHARK_PATH = r"D:\z my files\AA CYBERSECURITY\Wireshark\tshark.exe"

SUSPICIOUS_PATHS = ["upload", "uploads", "shell", "cmd", "exec", "admin", "passwd", "config"]
SUSPICIOUS_EXTENSIONS = [".php", ".asp", ".aspx", ".jsp", ".sh"]
SQLI_KEYWORDS = ["UNION", "SELECT", "OUTFILE", "INTO", "DROP", "INSERT", "--", "1=1"]


# ── Helpers ───────────────────────────────────────────────────────────────────

def is_suspicious_url(url):
    url_upper = url.upper()
    if any(kw in url_upper for kw in SQLI_KEYWORDS):
        return "SQL Injection pattern detected"
    for ext in SUSPICIOUS_EXTENSIONS:
        if ext in url.lower():
            return f"Suspicious file extension: {ext}"
    for path in SUSPICIOUS_PATHS:
        if path in url.lower():
            return f"Suspicious path keyword: {path}"
    return None


def is_double_extension(url):
    filename = url.split("/")[-1].split("?")[0]
    parts = filename.split(".")
    if len(parts) >= 3:
        inner = f".{parts[-2].lower()}"
        outer = f".{parts[-1].lower()}"
        image_exts = {".jpg", ".jpeg", ".png", ".gif", ".bmp"}
        if inner in image_exts and outer in SUSPICIOUS_EXTENSIONS:
            return filename
    return None


# ── Main ──────────────────────────────────────────────────────────────────────

def analyze(filepath):
    print(f"\nPCAP ANALYZER — HTTP Threat Detection")
    print(f"File: {filepath}\n")

    cap = pyshark.FileCapture(filepath, display_filter="http", tshark_path=TSHARK_PATH)

    requests = []
    ip_counts = defaultdict(int)
    server_ip = None

    print("Extracting HTTP traffic...\n")

    for packet in cap:
        try:
            src = packet.ip.src
            dst = packet.ip.dst
            http = packet.http

            if hasattr(http, "request_method"):
                method = http.request_method
                url = getattr(http, "request_uri", "/")
                host = getattr(http, "host", "")
                ua = getattr(http, "user_agent", "")
                ip_counts[src] += 1
                requests.append({
                    "method": method,
                    "url": url,
                    "src": src,
                    "dst": dst,
                    "host": host,
                    "ua": ua
                })

            if hasattr(http, "response_code"):
                server_ip = src

        except AttributeError:
            continue

    cap.close()

    # Determine attacker IP
    attacker_ip = None
    for ip, count in sorted(ip_counts.items(), key=lambda x: x[1], reverse=True):
        if ip != server_ip:
            attacker_ip = ip
            break

    # ── Print Results ─────────────────────────────────────────────────────────

    print(f"NETWORK")
    print(f"-------")
    print(f"  Attacker IP : {attacker_ip or 'Unknown'}")
    print(f"  Server IP   : {server_ip or 'Unknown'}\n")

    print(f"HTTP REQUESTS — {len(requests)} total")
    print(f"-----------------------------------")
    for r in requests:
        flag = is_suspicious_url(r["url"])
        double = is_double_extension(r["url"])
        marker = " [!] " if flag or double else "     "
        display_url = r['url'][:200] + "..." if len(r['url']) > 200 else r['url']
        print(f"{marker}{r['method']} {display_url}")
        if flag:
            print(f"       -> {flag}")
        if double:
            print(f"       -> Double extension file: {double} (T1036.007)")

    # ── Suspicious Summary ────────────────────────────────────────────────────

    suspicious = [r for r in requests if is_suspicious_url(r["url"]) or is_double_extension(r["url"])]
    post_uploads = [r for r in requests if r["method"] == "POST" and any(k in r["url"].lower() for k in SUSPICIOUS_PATHS)]

    print(f"\nFINDINGS SUMMARY")
    print(f"----------------")
    print(f"  Total requests        : {len(requests)}")
    print(f"  Suspicious requests   : {len(suspicious)}")
    print(f"  POST to upload paths  : {len(post_uploads)}")

    if suspicious:
        print(f"\nIOCs")
        print(f"----")
        print(f"  Attacker IP : {attacker_ip}")
        print(f"  Server IP   : {server_ip}")
        urls = list(set(r["url"] for r in suspicious))
        for u in urls[:5]:
            display_u = u[:200] + "..." if len(u) > 200 else u
            print(f"  URL         : {display_u}")

    print(f"\nMITRE ATT&CK")
    print(f"------------")
    print(f"  T1190     — Exploit Public-Facing Application")
    print(f"  T1036.007 — Masquerading: Double File Extension")
    print(f"  T1059     — Command and Scripting Interpreter")
    print(f"  TA0011    — Command and Control")

    print(f"\nAnalysis complete. {len(suspicious)} suspicious request(s) flagged.\n")


# ── Entry Point ───────────────────────────────────────────────────────────────

if __name__ == "__main__":
    if len(sys.argv) != 2:
        print("Usage: python analyze_pcap.py <file.pcap>")
        sys.exit(1)
    analyze(sys.argv[1])