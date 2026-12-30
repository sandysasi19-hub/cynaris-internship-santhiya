import csv
from pathlib import Path
from collections import Counter, defaultdict
from datetime import datetime

BASE_DIR = Path(__file__).resolve().parent.parent
DATA_FILE = BASE_DIR / "data" / "bruteforce_alerts.csv"
OUTPUT_FILE = BASE_DIR / "bruteforce_triage_log.md"

THRESHOLD = 10
REQUIRED_COLUMNS = {
    "timestamp", "username", "event_id",
    "source_ip", "status", "description"
}

# Load and validate the training dataset
with open(DATA_FILE, "r", newline="", encoding="utf-8-sig") as file:
    reader = csv.DictReader(file)

    if not reader.fieldnames or not REQUIRED_COLUMNS.issubset(reader.fieldnames):
        raise SystemExit("CSV is missing one or more required columns.")

    events = list(reader)

if not events:
    raise SystemExit("No authentication events found.")

# Validate and process events
for event in events:
    event["timestamp"] = datetime.strptime(
        event["timestamp"], "%Y-%m-%d %H:%M:%S"
    )
    event["event_id"] = event["event_id"].strip()
    event["source_ip"] = event["source_ip"].strip()
    event["username"] = event["username"].strip()
    event["status"] = event["status"].strip().title()

    if event["status"] not in {"Failed", "Success"}:
        raise SystemExit("Invalid status found in CSV.")

failed_by_ip = Counter()
failed_by_user = Counter()
events_by_ip = defaultdict(list)

for event in events:
    events_by_ip[event["source_ip"]].append(event)

    if event["status"] == "Failed":
        failed_by_ip[event["source_ip"]] += 1
        failed_by_user[event["username"]] += 1

suspicious_ips = {
    ip: count
    for ip, count in failed_by_ip.items()
    if count > THRESHOLD
}

# Identify successful logins after repeated failures
success_after_failures = []

for ip, ip_events in events_by_ip.items():
    ip_events.sort(key=lambda item: item["timestamp"])
    failures_seen = 0

    for event in ip_events:
        if event["status"] == "Failed":
            failures_seen += 1
        elif event["status"] == "Success" and failures_seen > THRESHOLD:
            success_after_failures.append(event)

# Build investigation report
lines = [
    "# Day 2 - Brute-Force / Credential Attack Triage",
    "",
    "**Dataset:** Synthetic training data (not real endpoint evidence)",
    f"**Total authentication events:** {len(events)}",
    f"**Failed authentication events:** {sum(failed_by_ip.values())}",
    f"**Successful authentication events:** "
    f"{sum(1 for e in events if e['status'] == 'Success')}",
    f"**Detection threshold:** More than {THRESHOLD} failures per source IP",
    "",
    "## 1. Suspicious Source IP Analysis",
    ""
]

if suspicious_ips:
    for ip, count in suspicious_ips.items():
        lines.extend([
            f"### Source IP: {ip}",
            f"- Failed attempts: {count}",
            "- Classification: HIGH - More than 10 failed attempts",
            "- Geographic lookup: Not performed. This dataset uses "
            "documentation-only TEST-NET IP addresses.",
            ""
        ])
else:
    lines.append("No source IP exceeded the configured threshold.")

lines.extend([
    "## 2. Targeted Account Analysis",
    "",
    "| Username | Failed attempts |",
    "|---|---:|"
])

for username, count in failed_by_user.most_common():
    lines.append(f"| {username} | {count} |")

lines.extend([
    "",
    "## 3. Successful Login After Repeated Failures",
    ""
])

if success_after_failures:
    for event in success_after_failures:
        lines.extend([
            f"- **Username:** {event['username']}",
            f"- **Source IP:** {event['source_ip']}",
            f"- **Time:** {event['timestamp']}",
            f"- **Event ID:** {event['event_id']}",
            "- **Finding:** Successful login occurred after more than "
            f"{THRESHOLD} failed attempts from the same IP.",
            "- **Severity:** HIGH - Requires investigation.",
            ""
        ])
else:
    lines.append("No successful login after repeated failures was identified.")

lines.extend([
    "## 4. Event ID Review",
    "",
    "- Event ID 4625: Failed Windows logon event.",
    "- Event ID 4771: Kerberos pre-authentication failure.",
    "- These event IDs are represented in this synthetic dataset.",
    "",
    "## 5. Investigation Limitations",
    "",
    "- All records are simulated training data.",
    "- The IP addresses use reserved documentation ranges.",
    "- No real-world IP geolocation lookup was performed.",
    "- No actual user account or endpoint was accessed.",
    "",
    "## 6. Recommended Response Actions",
    "",
    "1. Review the source IP and authentication timeline.",
    "2. Investigate the successful login following repeated failures.",
    "3. Verify whether the account owner performed the successful login.",
    "4. Review account activity and authentication logs.",
    "5. Apply account protection and blocking measures according to "
    "the organisation's approved incident response procedure.",
    "",
    "## 7. Final Assessment",
    "",
    f"- Suspicious IPs above threshold: {len(suspicious_ips)}",
    f"- Successful logins after repeated failures: "
    f"{len(success_after_failures)}",
    "- Overall assessment: HIGH PRIORITY - The simulated activity "
    "contains repeated authentication failures and a subsequent "
    "successful login that warrants investigation.",
    "",
    "**Analysis status:** Completed on synthetic training data."
])

OUTPUT_FILE.write_text("\n".join(lines), encoding="utf-8")

print("=" * 60)
print("DAY 2 - BRUTE-FORCE / CREDENTIAL ATTACK TRIAGE")
print("=" * 60)
print(f"Total events: {len(events)}")
print(f"Failed logins: {sum(failed_by_ip.values())}")
print(f"Successful logins: {sum(1 for e in events if e['status'] == 'Success')}")
print(f"Suspicious IPs (> {THRESHOLD} failures): {len(suspicious_ips)}")

for ip, count in suspicious_ips.items():
    print(f"  {ip}: {count} failed attempts")

print(f"Successful logins after repeated failures: {len(success_after_failures)}")
print(f"Report saved to: {OUTPUT_FILE}")
print("Analysis completed.")
