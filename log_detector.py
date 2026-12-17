#!/usr/bin/env python3
"""
SOC Log Analysis & SSH Brute-Force Detection Engine
Parses Linux auth.log files to detect SSH brute-force attacks, credential
compromises, and maps alerts to MITRE ATT&CK (T1110 / T1110.001).
"""

import argparse
import csv
import json
import re
from collections import defaultdict
from pathlib import Path

FAILED_REGEX = re.compile(
    r"^(?P<timestamp>\w+\s+\d+\s+\d+:\d+:\d+).*Failed password for (?:invalid user )?(?P<user>\S+) from (?P<ip>\d+\.\d+\.\d+\.\d+)"
)
ACCEPTED_REGEX = re.compile(
    r"^(?P<timestamp>\w+\s+\d+\s+\d+:\d+:\d+).*Accepted password for (?P<user>\S+) from (?P<ip>\d+\.\d+\.\d+\.\d+)"
)


def analyze_log(log_path: Path, threshold: int):
    failed_attempts = defaultdict(list)
    accepted_logins = defaultdict(list)

    with log_path.open("r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            if m := FAILED_REGEX.search(line):
                failed_attempts[m.group("ip")].append(
                    {"timestamp": m.group("timestamp"), "user": m.group("user")}
                )
            elif m := ACCEPTED_REGEX.search(line):
                accepted_logins[m.group("ip")].append(
                    {"timestamp": m.group("timestamp"), "user": m.group("user")}
                )

    alerts = []
    for ip, attempts in failed_attempts.items():
        count = len(attempts)
        if count >= threshold:
            users_targeted = sorted({a["user"] for a in attempts})
            compromised = ip in accepted_logins
            severity = "CRITICAL" if compromised else "HIGH"
            technique = "T1110.001 (Password Guessing) -> Successful Login" if compromised else "T1110 (Brute Force)"
            alerts.append({
                "source_ip": ip,
                "failed_count": count,
                "targeted_users": ", ".join(users_targeted),
                "successful_login_after_fails": compromised,
                "severity": severity,
                "mitre_attack": technique,
                "first_seen": attempts[0]["timestamp"],
                "last_seen": attempts[-1]["timestamp"],
            })

    return sorted(alerts, key=lambda x: (x["severity"] != "CRITICAL", -x["failed_count"]))


def export_reports(alerts, output_dir: Path):
    output_dir.mkdir(parents=True, exist_ok=True)
    json_path = output_dir / "soc_alerts.json"
    csv_path = output_dir / "soc_alerts.csv"

    with json_path.open("w", encoding="utf-8") as jf:
        json.dump(alerts, jf, indent=2)

    fieldnames = [
        "source_ip", "failed_count", "targeted_users",
        "successful_login_after_fails", "severity", "mitre_attack",
        "first_seen", "last_seen",
    ]
    with csv_path.open("w", newline="", encoding="utf-8") as cf:
        writer = csv.DictWriter(cf, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(alerts)

    return json_path, csv_path


def main():
    parser = argparse.ArgumentParser(description="SOC Log Analysis & SSH Brute-Force Detector")
    parser.add_argument("-f", "--file", required=True, help="Path to Linux auth.log file")
    parser.add_argument("-t", "--threshold", type=int, default=5, help="Failed login alert threshold (default: 5)")
    parser.add_argument("-o", "--output", default="reports", help="Output directory for JSON/CSV reports")
    args = parser.parse_args()

    log_path = Path(args.file)
    if not log_path.exists():
        raise FileNotFoundError(f"Log file not found: {log_path}")

    alerts = analyze_log(log_path, args.threshold)
    print(f"[+] Analyzing {log_path} (Alert Threshold: {args.threshold} failed attempts)...")
    print(f"[+] Total Threat Alerts Triggered: {len(alerts)}\n")

    for alert in alerts:
        print(f"  [{alert['severity']}] IP: {alert['source_ip']} | Fails: {alert['failed_count']} | Users: {alert['targeted_users']}")
        print(f"      MITRE ATT&CK: {alert['mitre_attack']}")
        print(f"      Window: {alert['first_seen']} -> {alert['last_seen']}\n")

    json_path, csv_path = export_reports(alerts, Path(args.output))
    print(f"[✓] Reports exported to:\n    - {json_path}\n    - {csv_path}")


if __name__ == "__main__":
    main()
