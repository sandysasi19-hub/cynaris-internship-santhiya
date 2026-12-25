import csv
from pathlib import Path
from collections import defaultdict
from datetime import datetime

BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = BASE_DIR / "data"

ACTIVITY_FILE = DATA_DIR / "insider_activity.csv"
HR_FILE = DATA_DIR / "hr_departure_flags.csv"
OUTPUT_FILE = BASE_DIR / "insider_threat_triage_log.md"

# Investigation thresholds
LARGE_FILE_MB = 500
BUSINESS_START = 9
BUSINESS_END = 18


def load_csv(file_path):
    with open(file_path, "r", newline="", encoding="utf-8-sig") as file:
        return list(csv.DictReader(file))


# Load training datasets
events = load_csv(ACTIVITY_FILE)
hr_records = load_csv(HR_FILE)

if not events:
    raise SystemExit("No activity records found.")

required_activity = {
    "timestamp", "username", "department", "action",
    "file_name", "file_size_mb", "destination_ip", "status"
}

if not required_activity.issubset(events[0].keys()):
    raise SystemExit("Activity CSV is missing required columns.")

required_hr = {
    "username", "department", "employment_status",
    "departure_flag", "departure_date"
}

if not hr_records or not required_hr.issubset(hr_records[0].keys()):
    raise SystemExit("HR CSV is missing required columns.")

hr_lookup = {row["username"]: row for row in hr_records}

large_transfers = []
after_hours_events = []
user_summary = defaultdict(
    lambda: {
        "large_mb": 0.0,
        "large_count": 0,
        "after_hours": 0,
        "departure_flag": "No",
        "department": "Unknown"
    }
)

# Analyse activity records
for event in events:
    timestamp = datetime.strptime(
        event["timestamp"], "%Y-%m-%d %H:%M:%S"
    )
    username = event["username"]
    file_size = float(event["file_size_mb"])
    hour = timestamp.hour

    summary = user_summary[username]
    summary["department"] = event["department"]

    hr = hr_lookup.get(username, {})
    departure_flag = hr.get("departure_flag", "No")
    summary["departure_flag"] = departure_flag

    # Identify large file movement
    if file_size >= LARGE_FILE_MB:
        large_transfers.append(event)
        summary["large_mb"] += file_size
        summary["large_count"] += 1

    # Business hours: 09:00 inclusive to 18:00 exclusive
    if hour < BUSINESS_START or hour >= BUSINESS_END:
        after_hours_events.append(event)
        summary["after_hours"] += 1


# Classify users based on combined indicators
findings = []

for username, summary in user_summary.items():
    indicators = []

    if summary["large_count"] > 0:
        indicators.append("Large file movement")

    if summary["after_hours"] > 0:
        indicators.append("After-hours activity")

    if summary["departure_flag"].strip().lower() == "yes":
        indicators.append("Simulated HR departure flag")

    if (
        summary["large_count"] > 0
        and summary["after_hours"] > 0
        and summary["departure_flag"].strip().lower() == "yes"
    ):
        severity = "HIGH"
    elif summary["large_count"] > 0 and summary["after_hours"] > 0:
        severity = "MEDIUM"
    elif indicators:
        severity = "LOW"
    else:
        severity = "NORMAL"

    findings.append({
        "username": username,
        "department": summary["department"],
        "large_count": summary["large_count"],
        "large_mb": summary["large_mb"],
        "after_hours": summary["after_hours"],
        "departure_flag": summary["departure_flag"],
        "severity": severity,
        "indicators": indicators
    })


# Generate investigation report
report = []

report.append("# Day 3 - Insider Threat Triage Report")
report.append("")
report.append("**Dataset:** Simulated training data; not real employee activity.")
report.append(f"**Total activity records:** {len(events)}")
report.append(f"**Large file events (>= {LARGE_FILE_MB} MB):** {len(large_transfers)}")
report.append(f"**After-hours events:** {len(after_hours_events)}")
report.append("")
report.append("## 1. Large File Transfer Analysis")
report.append("")

for event in large_transfers:
    report.append(
        f"- {event['timestamp']} | User: {event['username']} | "
        f"File: {event['file_name']} | Size: {event['file_size_mb']} MB | "
        f"Destination: {event['destination_ip']}"
    )

report.append("")
report.append("## 2. After-Hours Access Analysis")
report.append("")

for event in after_hours_events:
    report.append(
        f"- {event['timestamp']} | User: {event['username']} | "
        f"Action: {event['action']} | File: {event['file_name']}"
    )

report.append("")
report.append("## 3. HR Departure Flag Correlation")
report.append("")

for username, hr in hr_lookup.items():
    report.append(
        f"- {username} ({hr['department']}): "
        f"Departure flag = {hr['departure_flag']}; "
        f"Employment status = {hr['employment_status']}; "
        f"Departure date = {hr['departure_date'] or 'Not provided'}"
    )

report.append("")
report.append("## 4. User Classification")
report.append("")
report.append(
    "| User | Department | Large Files | Large Volume (MB) | "
    "After-Hours Events | HR Flag | Severity |"
)
report.append(
    "|---|---|---:|---:|---:|---|---|"
)

for finding in findings:
    report.append(
        f"| {finding['username']} | {finding['department']} | "
        f"{finding['large_count']} | {finding['large_mb']:.0f} | "
        f"{finding['after_hours']} | {finding['departure_flag']} | "
        f"{finding['severity']} |"
    )

report.append("")
report.append("## 5. Key Investigation Finding")
report.append("")

high_users = [
    item["username"] for item in findings
    if item["severity"] == "HIGH"
]

if high_users:
    for username in high_users:
        report.append(
            f"- HIGH priority review: {username} showed large file movement, "
            "after-hours activity, and a simulated HR departure flag."
        )
else:
    report.append("- No user met all three HIGH severity indicators.")

report.append("")
report.append("## 6. Recommended Response Actions")
report.append("")
report.append("1. Preserve relevant file access and transfer logs.")
report.append("2. Verify the user's employment and departure status with HR.")
report.append("3. Review destination systems and approved transfer records.")
report.append("4. Check whether the activity was authorised by management.")
report.append("5. Follow approved incident response procedures if unauthorised activity is confirmed.")
report.append("")
report.append("## 7. Investigation Limitations")
report.append("")
report.append("- All activity and HR records are simulated training data.")
report.append("- No real employee accounts or endpoints were accessed.")
report.append("- Destination IP addresses are documentation-only TEST-NET or private addresses.")
report.append("- No real network transfer or data exfiltration was verified.")
report.append("- Severity classifications are preliminary and require human validation.")
report.append("")
report.append("**Analysis status:** Completed on simulated training data.")

OUTPUT_FILE.write_text("\n".join(report), encoding="utf-8")

# Display results in terminal
print("=" * 55)
print("DAY 3 - INSIDER THREAT INVESTIGATION")
print("=" * 55)
print(f"Total activity events: {len(events)}")
print(f"Large file events: {len(large_transfers)}")
print(f"After-hours events: {len(after_hours_events)}")
print("\nUSER CLASSIFICATION")

for finding in findings:
    print(
        f"{finding['username']}: {finding['severity']} | "
        f"Large files: {finding['large_count']} | "
        f"After-hours: {finding['after_hours']} | "
        f"HR flag: {finding['departure_flag']}"
    )

print(f"\nReport saved to: {OUTPUT_FILE}")
print("Investigation completed.")
