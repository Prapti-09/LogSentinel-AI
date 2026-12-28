# LogSentinel-AI: Automated Linux \& Web Log Intrusion Triage Engine.


**LogSentinel-AI** is a lightweight, deterministic log-intrusion analyzer and SOC triage framework for Linux authentication logs (`/var/log/auth.log`) and web access logs (Nginx/Apache). 
It correlates sliding-window temporal patterns with payload signatures and maps detected threats directly to **MITRE ATT&CK** techniques with actionable containment playbooks.


## Detected Threat Classes & MITRE ATT&CK Mapping



| Threat Class | Detection Logic | MITRE ATT\&CK ID | Severity |

| :--- | :--- | :---: | :---: |

| **SSH Brute-Force Attack**              | `>= 3` failed SSH login attempts from the same source IP within a `60s` sliding window          | `T1110.001`          | **HIGH** |

| **Post-Brute-Force Account Compromise** | Successful SSH authentication immediately following failed login attempts from the same IP      | `T1078`             | **CRITICAL** |

| **SQL Injection Probe**                 | HTTP URI/query signatures (`OR 1=1`, `UNION SELECT`, `xp\_cmdshell`, comment injection)         | `T1190` | **HIGH**   |

| **Path Traversal & Config Recon**       | Directory traversal (`../`) and sensitive file probing (`/etc/passwd`, `.env`, `wp-config.php`) | `T1083` | **MEDIUM** |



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

