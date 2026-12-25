from openpyxl import Workbook
from openpyxl.styles import Font, PatternFill, Alignment, Border, Side
from openpyxl.utils import get_column_letter
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
OUTPUT_FILE = BASE_DIR / "incident_tickets.xlsx"

headers = [
    "Ticket ID", "Date/Time Detected", "Incident Title",
    "Category", "Description / Findings", "Severity",
    "Priority", "Affected User / Asset", "Source IP / IOC",
    "Evidence / Timeline", "Recommended Actions",
    "Assigned Owner", "Status"
]

tickets = [
    [
        "INC-2026-001", "2026-12-25 09:00",
        "Repeated Failed Logins Followed by Success",
        "Credential Attack",
        "12 failed authentication attempts followed by one successful login for the admin account from the same simulated source IP.",
        "High", "P1", "admin account / simulated authentication system",
        "198.51.100.25 (TEST-NET)",
        "12 failures between 09:00 and 09:11; successful login at 09:12. Synthetic Event IDs 4625 and 4771.",
        "Validate the successful login with the account owner; review authentication logs; reset credentials if unauthorised; apply approved blocking controls.",
        "SOC Analyst", "Open - Requires Validation"
    ],
    [
        "INC-2026-002", "2026-12-25 18:45",
        "Large File Transfers and After-Hours Activity",
        "Potential Insider Threat",
        "Simulated user alex transferred large files outside business hours and had a simulated HR departure flag.",
        "High", "P1", "alex / Finance department / simulated file system",
        "203.0.113.50 (TEST-NET)",
        "Large transfers at 18:45 and 19:10; additional after-hours activity. HR dataset shows a departure flag.",
        "Preserve file access logs; verify employment status with HR; confirm transfer authorisation; review destination and access records.",
        "SOC Analyst", "Open - Requires Validation"
    ],
    [
        "INC-2026-003", "2026-12-25 22:15",
        "Unusual After-Hours File Access",
        "Suspicious Data Access",
        "Simulated large file access by another user outside normal business hours. No HR departure flag was recorded.",
        "Medium", "P2", "morgan / IT department / simulated file system",
        "203.0.113.60 (TEST-NET)",
        "Large file event and after-hours activity recorded in the synthetic dataset.",
        "Check business justification; review access permissions and file activity; correlate with approved maintenance or support work.",
        "SOC Analyst", "Open - Requires Validation"
    ],
    [
        "INC-2026-004", "2026-12-25 00:00",
        "Suspicious Process Execution Alert",
        "Malware Triage",
        "Simulated process execution alert involving suspicious command-line activity. Hash verification was not performed because the supplied hash values were placeholders.",
        "High", "P1", "simulated Windows endpoint",
        "SIM-HASH placeholder values",
        "Synthetic Event ID 4688 process creation records reviewed; process relationships documented.",
        "Collect genuine endpoint telemetry; verify file hashes using an approved threat-intelligence source; isolate the endpoint only if validated and authorised.",
        "SOC Analyst", "Open - Requires Validation"
    ]
]

wb = Workbook()
ws = wb.active
ws.title = "Incident Tickets"

ws.append(headers)
for ticket in tickets:
    ws.append(ticket)

# Header formatting
header_fill = PatternFill("solid", fgColor="17365D")
header_font = Font(color="FFFFFF", bold=True)
for cell in ws[1]:
    cell.fill = header_fill
    cell.font = header_font
    cell.alignment = Alignment(horizontal="center", vertical="center", wrap_text=True)

# Body formatting
for row in ws.iter_rows(min_row=2):
    for cell in row:
        cell.alignment = Alignment(vertical="top", wrap_text=True)
        cell.border = Border(bottom=Side(style="thin", color="D9E2F3"))

    priority_cell = row[6]
    if priority_cell.value == "P1":
        priority_cell.fill = PatternFill("solid", fgColor="F4CCCC")
    else:
        priority_cell.fill = PatternFill("solid", fgColor="FFF2CC")

widths = {
    1: 16, 2: 20, 3: 38, 4: 24, 5: 58, 6: 14, 7: 12,
    8: 35, 9: 28, 10: 48, 11: 65, 12: 20, 13: 28
}
for col, width in widths.items():
    ws.column_dimensions[get_column_letter(col)].width = width

ws.row_dimensions[1].height = 35
for row_num in range(2, ws.max_row + 1):
    ws.row_dimensions[row_num].height = 100

ws.freeze_panes = "A2"
ws.auto_filter.ref = ws.dimensions

# Read-me sheet
info = wb.create_sheet("Read Me")
info.append(["Field", "Explanation"])
notes = [
    ["Purpose", "Training exercise: incident ticket documentation based on simulated Week 2 triage findings."],
    ["Data status", "All incidents and events in this workbook are synthetic training examples, not verified real incidents."],
    ["P1", "High-priority finding requiring prompt validation and investigation."],
    ["P2", "Medium-priority finding requiring investigation and follow-up."],
    ["IOC limitation", "TEST-NET IP addresses and SIM-HASH values are placeholders, not live indicators."],
    ["Ownership", "SOC Analyst is a mock owner for this exercise."],
    ["Status", "Open - Requires Validation. No real incident response actions were performed."]
]
for note in notes:
    info.append(note)

for cell in info[1]:
    cell.fill = header_fill
    cell.font = header_font
for row in info.iter_rows():
    for cell in row:
        cell.alignment = Alignment(vertical="top", wrap_text=True)
info.column_dimensions["A"].width = 24
info.column_dimensions["B"].width = 105
info.freeze_panes = "A2"

wb.save(OUTPUT_FILE)
print("DAY 4 - INCIDENT TICKET WORKBOOK")
print(f"Tickets created: {len(tickets)}")
print("Priority P1:", sum(1 for t in tickets if t[6] == "P1"))
print("Priority P2:", sum(1 for t in tickets if t[6] == "P2"))
print(f"Workbook saved: {OUTPUT_FILE}")
