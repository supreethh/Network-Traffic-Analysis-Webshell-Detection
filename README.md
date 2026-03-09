# PCAP Analyzer — HTTP Threat Detection

A Python script that parses PCAP files to automatically detect web shell attacks, SQL injection, and suspicious HTTP activity.

---

## What It Does

- Extracts all HTTP requests from a PCAP file
- Flags suspicious URLs — SQL injection patterns, upload paths, executable extensions
- Detects double extension file uploads (e.g. image.jpg.php) — T1036.007
- Identifies attacker and server IPs from traffic patterns
- Maps findings to MITRE ATT&CK

---

## Requirements

```
pip install pyshark
```

Wireshark must be installed. Update `TSHARK_PATH` in the script to point to your `tshark.exe`:

```python
TSHARK_PATH = r"path\to\tshark.exe"
```

---

## Usage

```
python pcap.py <file.pcap>
```

---

## Sample Output

```
PCAP ANALYZER — HTTP Threat Detection
File: webshell.pcap

Extracting HTTP traffic...

NETWORK
-------
  Attacker IP : 192.168.56.105
  Server IP   : 192.168.56.103

HTTP REQUESTS — 1 total
-----------------------
 [!] GET /vulnerabilities/sqli/?id=1%27%20LIMIT%200%2C1%20INTO%20OUTFILE...
       -> SQL Injection pattern detected

FINDINGS SUMMARY
----------------
  Total requests        : 1
  Suspicious requests   : 1
  POST to upload paths  : 0

IOCs
----
  Attacker IP : 192.168.56.105
  Server IP   : 192.168.56.103
  URL         : /vulnerabilities/sqli/?id=1%27%20LIMIT%200%2C1%20INTO%20OUTFILE...

MITRE ATT&CK
------------
  T1190     — Exploit Public-Facing Application
  T1036.007 — Masquerading: Double File Extension
  T1059     — Command and Scripting Interpreter
  TA0011    — Command and Control

Analysis complete. 1 suspicious request(s) flagged.
```

---

## Detection Logic

| Category | Keywords / Patterns |
|----------|-------------------|
| SQL Injection | UNION, SELECT, OUTFILE, INTO, DROP, INSERT, --, 1=1 |
| Suspicious Extensions | .php, .asp, .aspx, .jsp, .sh |
| Suspicious Paths | upload, uploads, shell, cmd, exec, admin, passwd, config |
| Double Extension | image.jpg.php, file.png.asp, etc. |

---

## Test PCAP

`webshell.pcap` is included for testing — it captures a SQL injection attack on DVWA where the attacker used `INTO OUTFILE` to write a PHP web shell to the server. See `incident_report.md` for the full analysis.

---

## MITRE ATT&CK Coverage

| ID | Technique |
|----|-----------|
| T1190 | Exploit Public-Facing Application |
| T1036.007 | Masquerading: Double File Extension |
| T1059 | Command and Scripting Interpreter |
| TA0011 | Command and Control |

---

## Repository Structure

```
├── pcap.py               # HTTP threat detection script
├── webshell.pcap         # Sample attack PCAP for testing
├── incident_report.md    # Analysis report — webshell.pcap
└── README.md
```

---

## Related Project

Complements the [SOC Log Analyzer](https://github.com/supreethh/SOC_log_analyzer) — which detects the same attack patterns at the log level. Together they demonstrate detection across two layers: network traffic and authentication logs.
