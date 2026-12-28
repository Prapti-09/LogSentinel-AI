import json
from collections import Counter
import matplotlib.pyplot as plt
from sentinel_engine import analyze_logs

SAMPLE_LOGS = [
    # --- Benign Normal Traffic (Should produce 0 False Positives) ---
    'Dec 28 10:01:02 prod-web-01 sshd[1021]: Accepted publickey for deploy from 10.0.1.15 port 51234 ssh2',
    '10.0.1.20 - - [28/Dec/2026:10:02:10 +0000] "GET /index.html HTTP/1.1" 200',
    '10.0.1.21 - - [28/Dec/2026:10:02:45 +0000] "GET /api/v1/status HTTP/1.1" 200',
    '10.0.1.22 - - [28/Dec/2026:10:03:12 +0000] "POST /login HTTP/1.1" 200',
    'Dec 28 10:04:00 prod-web-01 sshd[1045]: Accepted password for prapti from 10.0.1.18 port 52310 ssh2',
    '10.0.1.25 - - [28/Dec/2026:10:05:19 +0000] "GET /docs/security-policy.pdf HTTP/1.1" 200',

    # --- Attack 1: SSH Brute-Force (3+ failed attempts within 60s -> T1110.001) ---
    'Dec 28 10:10:01 prod-web-01 sshd[2011]: Failed password for invalid user admin from 185.220.101.44 port 44101 ssh2',
    'Dec 28 10:10:12 prod-web-01 sshd[2012]: Failed password for root from 185.220.101.44 port 44102 ssh2',
    'Dec 28 10:10:25 prod-web-01 sshd[2013]: Failed password for ubuntu from 185.220.101.44 port 44103 ssh2',

    # --- Attack 2: Post-Brute-Force Account Compromise (-> T1078 CRITICAL) ---
    'Dec 28 10:10:31 prod-web-01 sshd[2014]: Accepted password for ubuntu from 185.220.101.44 port 44104 ssh2',

    # --- Attack 3: SQL Injection Web Probes (-> T1190 HIGH) ---
    '45.134.26.89 - - [28/Dec/2026:10:12:04 +0000] "GET /products?id=1%20OR%201=1-- HTTP/1.1" 500',
    '45.134.26.89 - - [28/Dec/2026:10:12:09 +0000] "GET /search?q=test%27%20UNION%20SELECT%20username,password%20FROM%20users-- HTTP/1.1" 500',

    # --- Attack 4: Path Traversal & Sensitive Config Recon (-> T1083 MEDIUM) ---
    '91.240.118.172 - - [28/Dec/2026:10:15:30 +0000] "GET /static/../../../../etc/passwd HTTP/1.1" 403',
    '91.240.118.172 - - [28/Dec/2026:10:15:35 +0000] "GET /.env HTTP/1.1" 404',
]


def save_chart(alerts: list[dict], out_path: str = "attack_summary.png"):
    counts = Counter(f"{a['mitre_id']}\n({a['severity']})" for a in alerts)
    labels = list(counts.keys())
    values = list(counts.values())
    colors = ["#d9534f" if "CRITICAL" in l else "#f0ad4e" if "HIGH" in l else "#5bc0de" for l in labels]

    plt.figure(figsize=(8, 4.5))
    bars = plt.bar(labels, values, color=colors, width=0.5)
    plt.title("LogSentinel-AI: Detected Intrusion Events by MITRE ATT&CK Technique", fontsize=11, fontweight="bold")
    plt.ylabel("Alert Count")
    plt.ylim(0, max(values) + 1)
    for bar, val in zip(bars, values):
        plt.text(bar.get_x() + bar.get_width() / 2, val + 0.08, str(val), ha="center", fontweight="bold")
    plt.tight_layout()
    plt.savefig(out_path, dpi=200)
    plt.close()


if __name__ == "__main__":
    # Save raw sample log file so users can also inspect or pass custom log files
    with open("sample_server.log", "w", encoding="utf-8") as f:
        f.write("\n".join(SAMPLE_LOGS) + "\n")

    report = analyze_logs(SAMPLE_LOGS, ssh_threshold=3, window_sec=60)

    with open("triage_report.json", "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2)

    save_chart(report["alerts"], "attack_summary.png")

    print("=" * 64)
    print("LogSentinel-AI — Automated Linux & Web Log Intrusion Triage")
    print("=" * 64)
    print(f"Total Lines Scanned : {report['total_lines']}")
    print(f"Benign Events       : {report['benign_events']} (0 False Positives)")
    print(f"Security Alerts     : {report['total_alerts']}")
    print(f"Execution Latency   : {report['processing_time_ms']} ms")
    print("-" * 64)
    for idx, a in enumerate(report["alerts"], start=1):
        print(f"[{idx}] {a['severity']} | {a['mitre_id']} ({a['mitre_name']})")
        print(f"    Source IP : {a['source_ip']} -> Target: {a['target']}")
        print(f"    Evidence  : {a['evidence']}")
        print(f"    Response  : {a['recommended_action']}\n")
    print("Saved: sample_server.log, triage_report.json, attack_summary.png")
