import sys
from sentinel_engine import analyze_logs

def main():
    print("=" * 62)
    print("LogSentinel-AI — Interactive SOC Log Triage Console")
    print("Paste a raw Linux auth.log or Nginx/Apache log line to test.")
    print("Type 'file <path>' to scan a .log file, or 'exit' to quit.")
    print("=" * 62)

    history = []
    while True:
        try:
            user_input = input("\nlog> ").strip()
        except (EOFError, KeyboardInterrupt):
            break

        if not user_input:
            continue
        if user_input.lower() in {"exit", "quit"}:
            break

        if user_input.lower().startswith("file "):
            filepath = user_input[5:].strip()
            try:
                with open(filepath, "r", encoding="utf-8") as f:
                    lines = f.readlines()
                report = analyze_logs(lines, ssh_threshold=3, window_sec=60)
                print(f"Scanned {report['total_lines']} lines in {report['processing_time_ms']} ms -> {report['total_alerts']} alerts found.")
                for a in report["alerts"]:
                    print(f"  [{a['severity']}] {a['mitre_id']} ({a['mitre_name']}) | IP: {a['source_ip']} | {a['evidence']}")
            except FileNotFoundError:
                print(f"File not found: {filepath}")
            continue

        history.append(user_input)
        report = analyze_logs(history, ssh_threshold=3, window_sec=60)
        if report["total_alerts"] > 0:
            latest = report["alerts"][-1]
            print(f"[ALERT - {latest['severity']}] {latest['mitre_id']}: {latest['mitre_name']}")
            print(f"  Evidence : {latest['evidence']}")
            print(f"  Response : {latest['recommended_action']}")
        else:
            print("[OK] Benign event (or monitoring window < 3 failed SSH attempts).")

if __name__ == "__main__":
    if len(sys.argv) > 1:
        with open(sys.argv[1], "r", encoding="utf-8") as f:
            rep = analyze_logs(f.readlines(), ssh_threshold=3, window_sec=60)
        print(f"Alerts: {rep['total_alerts']} | Latency: {rep['processing_time_ms']} ms")
    else:
        main()
