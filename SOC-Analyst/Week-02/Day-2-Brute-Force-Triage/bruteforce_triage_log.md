# Day 2 - Brute-Force / Credential Attack Triage

**Dataset:** Synthetic training data (not real endpoint evidence)
**Total authentication events:** 16
**Failed authentication events:** 15
**Successful authentication events:** 1
**Detection threshold:** More than 10 failures per source IP

## 1. Suspicious Source IP Analysis

### Source IP: 198.51.100.25
- Failed attempts: 12
- Classification: HIGH - More than 10 failed attempts
- Geographic lookup: Not performed. This dataset uses documentation-only TEST-NET IP addresses.

## 2. Targeted Account Analysis

| Username | Failed attempts |
|---|---:|
| admin | 12 |
| analyst | 3 |

## 3. Successful Login After Repeated Failures

- **Username:** admin
- **Source IP:** 198.51.100.25
- **Time:** 2026-12-25 09:12:00
- **Event ID:** 4625
- **Finding:** Successful login occurred after more than 10 failed attempts from the same IP.
- **Severity:** HIGH - Requires investigation.

## 4. Event ID Review

- Event ID 4625: Failed Windows logon event.
- Event ID 4771: Kerberos pre-authentication failure.
- These event IDs are represented in this synthetic dataset.

## 5. Investigation Limitations

- All records are simulated training data.
- The IP addresses use reserved documentation ranges.
- No real-world IP geolocation lookup was performed.
- No actual user account or endpoint was accessed.

## 6. Recommended Response Actions

1. Review the source IP and authentication timeline.
2. Investigate the successful login following repeated failures.
3. Verify whether the account owner performed the successful login.
4. Review account activity and authentication logs.
5. Apply account protection and blocking measures according to the organisation's approved incident response procedure.

## 7. Final Assessment

- Suspicious IPs above threshold: 1
- Successful logins after repeated failures: 1
- Overall assessment: HIGH PRIORITY - The simulated activity contains repeated authentication failures and a subsequent successful login that warrants investigation.

**Analysis status:** Completed on synthetic training data.