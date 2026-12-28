import re
import time
from datetime import datetime
from collections import defaultdict

# Regex patterns for standard Linux /var/log/auth.log and Nginx/Apache access logs
SSH_FAILED_RE = re.compile(
    r"^(?P<ts>\w+\s+\d+\s+\d+:\d+:\d+).*sshd\[\d+\]: Failed password for (?:invalid user )?(?P<user>\S+) from (?P<ip>\d+\.\d+\.\d+\.\d+)"
)
SSH_SUCCESS_RE = re.compile(
    r"^(?P<ts>\w+\s+\d+\s+\d+:\d+:\d+).*sshd\[\d+\]: Accepted (?:password|publickey) for (?P<user>\S+) from (?P<ip>\d+\.\d+\.\d+\.\d+)"
)
WEB_LOG_RE = re.compile(
    r'^(?P<ip>\d+\.\d+\.\d+\.\d+) - - \[(?P<ts>[^\]]+)\] "(?P<method>\S+) (?P<path>\S+) [^"]+" (?P<status>\d{3})'
)

SQLI_PATTERNS = re.compile(
    r"('|\bOR\b\s+1=1|\bUNION\b\s+\bSELECT\b|\bDROP\b\s+\bTABLE\b|xp_cmdshell|--|%27|%20OR%20)",
    re.IGNORECASE,
)
TRAVERSAL_PATTERNS = re.compile(
    r"(\.\./|\.\.%2f|/etc/passwd|/etc/shadow|\.env\b|wp-config\.php|/proc/self)",
    re.IGNORECASE,
)


def _parse_syslog_ts(ts_str: str) -> float:
    dt = datetime.strptime(f"2026 {ts_str}", "%Y %b %d %H:%M:%S")
    return dt.timestamp()


def analyze_logs(log_lines: list[str], ssh_threshold: int = 3, window_sec: int = 60) -> dict:
    start = time.perf_counter()
    alerts = []
    failed_attempts = defaultdict(list)
    brute_force_ips = set()
    benign_events = 0

    for line_no, raw_line in enumerate(log_lines, start=1):
        line = raw_line.strip()
        if not line:
            continue

        # 1. Check SSH Failed Password Events
        m_fail = SSH_FAILED_RE.search(line)
        if m_fail:
            ip = m_fail.group("ip")
            user = m_fail.group("user")
            ts = _parse_syslog_ts(m_fail.group("ts"))
            failed_attempts[ip].append((ts, user, line_no))

            # Keep only events inside the 60-second sliding window
            recent = [e for e in failed_attempts[ip] if ts - e[0] <= window_sec]
            failed_attempts[ip] = recent

            if len(recent) >= ssh_threshold and ip not in brute_force_ips:
                brute_force_ips.add(ip)
                alerts.append({
                    "line": line_no,
                    "severity": "HIGH",
                    "mitre_id": "T1110.001",
                    "mitre_name": "Brute Force: Password Guessing",
                    "source_ip": ip,
                    "target": f"ssh:{user}",
                    "evidence": f"{len(recent)} failed SSH logins within {window_sec}s",
                    "recommended_action": f"Block {ip} at firewall (ufw/iptables) and enforce key-only SSH auth.",
                })
            continue

        # 2. Check Post-Brute-Force Successful Login (Compromised Account)
        m_succ = SSH_SUCCESS_RE.search(line)
        if m_succ:
            ip = m_succ.group("ip")
            user = m_succ.group("user")
            if ip in brute_force_ips or len(failed_attempts[ip]) >= 2:
                alerts.append({
                    "line": line_no,
                    "severity": "CRITICAL",
                    "mitre_id": "T1078",
                    "mitre_name": "Valid Accounts (Post-Brute-Force Compromise)",
                    "source_ip": ip,
                    "target": f"ssh:{user}",
                    "evidence": f"Successful login for '{user}' immediately following failed attempts from {ip}",
                    "recommended_action": f"Isolate host immediately, terminate active sessions for '{user}', and rotate credentials.",
                })
            else:
                benign_events += 1
            continue

        # 3. Check Web Access Logs (SQL Injection & Path Traversal)
        m_web = WEB_LOG_RE.search(line)
        if m_web:
            ip = m_web.group("ip")
            path = m_web.group("path")
            if SQLI_PATTERNS.search(path):
                alerts.append({
                    "line": line_no,
                    "severity": "HIGH",
                    "mitre_id": "T1190",
                    "mitre_name": "Exploit Public-Facing Application (SQL Injection)",
                    "source_ip": ip,
                    "target": path,
                    "evidence": f"SQLi payload signature detected in HTTP request from {ip}",
                    "recommended_action": f"Block {ip} on WAF, audit parameterized SQL queries, and inspect DB logs.",
                })
            elif TRAVERSAL_PATTERNS.search(path):
                alerts.append({
                    "line": line_no,
                    "severity": "MEDIUM",
                    "mitre_id": "T1083",
                    "mitre_name": "File and Directory Discovery (Path Traversal / Recon)",
                    "source_ip": ip,
                    "target": path,
                    "evidence": f"Sensitive file/directory probe detected from {ip}",
                    "recommended_action": f"Rate-limit {ip} and verify web-root directory permissions.",
                })
            else:
                benign_events += 1

    elapsed_ms = (time.perf_counter() - start) * 1000
    return {
        "total_lines": len(log_lines),
        "benign_events": benign_events,
        "total_alerts": len(alerts),
        "processing_time_ms": round(elapsed_ms, 3),
        "alerts": alerts,
    }
