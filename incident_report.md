# Incident Report — SQL Injection Web Shell Write

**Analyst:** Supreeth Shirolkar  
**Date:** March 9, 2026  
**Severity:** High  
**Script Used:** pcap.py  
**PCAP:** webshell.pcap (dvwa-sqli-writeWebShell)  

---

## 1. Executive Summary

A PCAP capture from a DVWA (Damn Vulnerable Web Application) instance was analyzed using `pcap.py`. The capture contains a SQL injection attack where the attacker used the `INTO OUTFILE` clause to write a PHP web shell directly to the web server's document root. The script successfully identified the attacker IP, server IP, and flagged the malicious request.

---

## 2. Attack Overview

The attacker exploited an unsanitized SQL query on the DVWA application by injecting a `LIMIT 0,1 INTO OUTFILE` payload into a GET request parameter. This caused the MySQL database to write attacker-controlled PHP code to `/var/www/html/tmpubsde.php` on the server — giving the attacker a persistent web shell.

This technique bypasses file upload restrictions entirely since no file is uploaded — the web shell is written directly by the database.

---

## 3. Script Detection Output

```
NETWORK
-------
  Attacker IP : 192.168.56.105
  Server IP   : 192.168.56.103

HTTP REQUESTS — 1 total
-----------------------
 [!] GET /vulnerabilities/sqli/?id=1%27%20LIMIT%200%2C1%20INTO%20OUTFILE%20%27%2Fvar%2Fwww%2Fhtml%2Ftmpubsde.php...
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

Analysis complete. 1 suspicious request(s) flagged.
```

---

## 4. Indicators of Compromise (IOCs)

| Type | Value |
|------|-------|
| Attacker IP | 192.168.56.105 |
| Server IP | 192.168.56.103 |
| Attack Vector | GET /vulnerabilities/sqli/ |
| SQLi Payload | LIMIT 0,1 INTO OUTFILE |
| Web Shell Path | /var/www/html/tmpubsde.php |
| Detection Trigger | SQLi keyword match — INTO, OUTFILE |

---

## 5. MITRE ATT&CK Mapping

| ID | Technique | Observed |
|----|-----------|----------|
| T1190 | Exploit Public-Facing Application | SQL injection via unsanitized GET parameter |
| T1059 | Command and Scripting Interpreter | PHP web shell written to server via OUTFILE |
| T1036.007 | Masquerading: Double File Extension | Detection capability present in script |
| TA0011 | Command and Control | Post-exploitation not captured in this PCAP |

---

## 6. Recommended Remediation

- Use parameterized queries / prepared statements to prevent SQL injection
- Restrict MySQL FILE privilege — prevent database from writing to the filesystem
- Validate and sanitize all user input before passing to database queries
- Implement a WAF rule to detect and block INTO OUTFILE in HTTP parameters
- Regularly audit web-accessible directories for unexpected PHP files

---

## 7. Notes

The pcap.py script detected the attack via keyword matching on the decoded URL. The INTO and OUTFILE keywords in the GET parameter triggered the SQL injection flag. No false positives were generated. The capture contains a single HTTP request — the script correctly processed it and surfaced the relevant IOCs.
