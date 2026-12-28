# LogSentinel-AI: Automated Linux \& Web Log Intrusion Triage Engine.


**LogSentinel-AI** is a lightweight, deterministic log-intrusion analyzer and SOC triage framework for Linux authentication logs (`/var/log/auth.log`) and web access logs (Nginx/Apache). 
It correlates sliding-window temporal patterns with payload signatures and maps detected threats directly to **MITRE ATT&CK** techniques with actionable containment playbooks.


## Detected Threat Classes & MITRE ATT&CK Mapping


| Attack Category | Trigger Condition | MITRE ID | Risk Level |
| :--- | :--- | :---: | :---: |
| **SSH Brute Force** | 3 or more failed logins from one IP within 60 seconds | `T1110.001` | High |
| **Account Compromise** | Successful SSH login right after repeated failures from that IP | `T1078` | Critical |
| **SQL Injection** | Malicious SQL keywords (`OR 1=1`, `UNION SELECT`, `xp_cmdshell`) in URL | `T1190` | High |
| **Directory Traversal** | Path climbing (`../`) or probing `.env`, `/etc/passwd`, `wp-config.php` | `T1083` | Medium |


## Benchmark Summary (`sample\_server.log`)



***Total Log Lines Scanned:** `14` (`6` benign admin/HTTP events, `8` malicious intrusion events)

***True Positive Alerts Generated:** `6` consolidated incidents (`100%` attack class coverage)

***False Positives on Benign Traffic:** `0` (`0.0% FPR`)


[Attack Summary Chart](attack\_summary.png)


## Quick Start


```bash

# Run automated benchmark, JSON triage export, and chart generation
python run\_sentinel.py

# Launch interactive live SOC log triage console
python interactive\_sentinel.py

```

