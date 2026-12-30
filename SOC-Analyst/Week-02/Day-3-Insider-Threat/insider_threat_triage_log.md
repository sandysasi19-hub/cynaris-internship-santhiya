# Day 3 - Insider Threat Triage Report

**Dataset:** Simulated training data; not real employee activity.
**Total activity records:** 12
**Large file events (>= 500 MB):** 4
**After-hours events:** 5

## 1. Large File Transfer Analysis

- 2026-12-25 18:45:00 | User: alex | File: customer_database.csv | Size: 850 MB | Destination: 203.0.113.50
- 2026-12-25 19:10:00 | User: alex | File: financial_archive.zip | Size: 1200 MB | Destination: 203.0.113.50
- 2026-12-25 22:15:00 | User: morgan | File: system_backup.zip | Size: 600 MB | Destination: 203.0.113.60
- 2026-12-25 23:00:00 | User: jordan | File: employee_records.zip | Size: 700 MB | Destination: 203.0.113.70

## 2. After-Hours Access Analysis

- 2026-12-25 18:45:00 | User: alex | Action: File_Transfer | File: customer_database.csv
- 2026-12-25 19:10:00 | User: alex | Action: File_Transfer | File: financial_archive.zip
- 2026-12-25 20:30:00 | User: alex | Action: File_Download | File: payroll_records.xlsx
- 2026-12-25 22:15:00 | User: morgan | Action: File_Access | File: system_backup.zip
- 2026-12-25 23:00:00 | User: jordan | Action: File_Transfer | File: employee_records.zip

## 3. HR Departure Flag Correlation

- alex (Finance): Departure flag = Yes; Employment status = Active; Departure date = 2026-12-26
- jordan (HR): Departure flag = No; Employment status = Active; Departure date = Not provided
- morgan (IT): Departure flag = No; Employment status = Active; Departure date = Not provided
- taylor (Sales): Departure flag = No; Employment status = Active; Departure date = Not provided

## 4. User Classification

| User | Department | Large Files | Large Volume (MB) | After-Hours Events | HR Flag | Severity |
|---|---|---:|---:|---:|---|---|
| alex | Finance | 2 | 2050 | 3 | Yes | HIGH |
| jordan | HR | 1 | 700 | 1 | No | MEDIUM |
| morgan | IT | 1 | 600 | 1 | No | MEDIUM |
| taylor | Sales | 0 | 0 | 0 | No | NORMAL |

## 5. Key Investigation Finding

- HIGH priority review: alex showed large file movement, after-hours activity, and a simulated HR departure flag.

## 6. Recommended Response Actions

1. Preserve relevant file access and transfer logs.
2. Verify the user's employment and departure status with HR.
3. Review destination systems and approved transfer records.
4. Check whether the activity was authorised by management.
5. Follow approved incident response procedures if unauthorised activity is confirmed.

## 7. Investigation Limitations

- All activity and HR records are simulated training data.
- No real employee accounts or endpoints were accessed.
- Destination IP addresses are documentation-only TEST-NET or private addresses.
- No real network transfer or data exfiltration was verified.
- Severity classifications are preliminary and require human validation.

**Analysis status:** Completed on simulated training data.