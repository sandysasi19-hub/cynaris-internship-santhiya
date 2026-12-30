# Day 5 – Root Cause Analysis Report

## 1. Investigation Overview

**Project:** SOC Analyst Practical Investigation  
**Activity:** Week 2 – Root Cause Analysis  
**Methodology:** Five Whys Analysis  
**Dataset:** Simulated cybersecurity training scenarios  
**Incidents analysed:** 2

This report builds upon the incident identification and classification work completed on Day 4. Two incidents were selected from the previously generated incident-ticket workbook for detailed root cause analysis.

The Five Whys methodology is applied to identify possible underlying causes, contributing technical and procedural gaps, and appropriate corrective actions.

**Scope limitation:** All records are simulated training data and do not represent verified real-world incidents.

---

## 2. Selected Incidents from Day 4

The following two incidents were selected from the Day 4 incident-ticket workbook (`incident_tickets.xlsx`).

| Incident ID | Incident Title | Category | Priority |
|---|---|---|---|
| INC-2026-001 | Repeated Failed Logins Followed by Success | Credential Attack | P1 – High |
| INC-2026-002 | Large File Transfers and After-Hours Activity | Potential Insider Threat | P1 – High |

### Incident 1 – Original Findings

- 12 simulated failed authentication attempts followed by one successful login.
- Affected account: admin.
- Source IP: 198.51.100.25 (documentation-only TEST-NET address).
- Original classification: Credential Attack.
- Original priority: P1 – High.

### Incident 2 – Original Findings

- Large file transfers and activity outside normal business hours.
- Simulated user: alex (Finance department).
- Simulated HR departure flag was present.
- Destination IP: 203.0.113.50 (documentation-only TEST-NET address).
- Original classification: Potential Insider Threat.
- Original priority: P1 – High.

These original findings provide the starting evidence for the following root cause investigations.

---

## 3. Incident 1 – Five Whys Root Cause Analysis

**Incident ID:** INC-2026-001  
**Category:** Credential Attack  
**Priority:** P1 – High

### Incident Description

The simulated authentication records show 12 failed login attempts followed by one successful login from the same simulated source address. This pattern may indicate a credential attack followed by account access.

### Five Whys Analysis

1. **Why was the incident flagged?**  
   Multiple failed authentication attempts were followed by a successful login.

2. **Why could repeated attempts occur?**  
   The simulated environment did not demonstrate effective account lockout or rate-limiting controls.

3. **Why were authentication attempts not sufficiently restricted?**  
   Strong authentication protections, such as multi-factor authentication and adaptive access controls, were not demonstrated.

4. **Why was the successful login a concern?**  
   The monitoring process did not establish whether the successful login was legitimate or authorised after the repeated failures.

5. **Why was the activity not conclusively validated?**  
   The investigation dataset did not include identity verification, device context, or account-owner confirmation.

### Root Cause

The exercise indicates potential weaknesses in authentication protection and post-alert validation. The available simulated evidence is insufficient to establish how credentials were obtained or whether the successful login was unauthorised.

### Contributing Factors

- Repeated authentication failures.
- Missing demonstrated MFA and rate-limiting controls.
- Insufficient context for validating the successful login.
- Need for stronger authentication alert escalation.

### Recommended Corrective Actions

- Enforce MFA for privileged and administrative accounts.
- Implement account lockout or rate-limiting policies.
- Alert on repeated failures followed by successful authentication.
- Review login location, device, and session context.
- Verify suspicious access with the account owner.
- Reset credentials and revoke sessions if unauthorised access is confirmed.

---

## 4. Incident 2 – Five Whys Root Cause Analysis

**Incident ID:** INC-2026-002  
**Category:** Potential Insider Threat  
**Priority:** P1 – High

### Incident Description

The simulated activity records show large file transfers outside normal business hours. A corresponding simulated HR dataset contains a departure flag for the user. This combination warrants investigation for possible unauthorised data access or transfer.

### Five Whys Analysis

1. **Why was the activity flagged?**  
   Large file transfers and after-hours activity were detected for a user with a simulated HR departure flag.

2. **Why could the transfers occur?**  
   The simulated account retained access to files and transfer functions during the flagged period.

3. **Why was access not reviewed earlier?**  
   The scenario did not demonstrate an effective process connecting HR departure information with access reviews.

4. **Why was the activity not prevented or escalated sooner?**  
   Monitoring and data-loss prevention controls were not demonstrated as automatically responding to unusual transfer patterns.

5. **Why was there a gap in oversight?**  
   The exercise indicates a need for stronger coordination between HR, IT, and security teams during employee transitions.

### Root Cause

The simulated scenario suggests potential weaknesses in access lifecycle management, HR-to-IT coordination, and monitoring of unusual data transfers. The records do not prove that actual data exfiltration occurred or that the user acted maliciously.

### Contributing Factors

- Large file transfers outside normal working hours.
- Simulated HR departure flag.
- No demonstrated automated access review.
- Insufficient evidence of transfer authorisation.
- Need for stronger monitoring of sensitive data movement.

### Recommended Corrective Actions

- Establish an HR-to-IT employee departure notification process.
- Review and revoke access according to approved departure procedures.
- Apply least-privilege access to sensitive files.
- Implement data-loss prevention monitoring.
- Alert on unusual transfer volumes and after-hours activity.
- Verify business justification and preserve relevant audit logs.
- Require management approval for exceptional data transfers.

---

## 5. Technical and Process Gap Analysis

| Area | Identified Gap | Recommended Improvement |
|---|---|---|
| Authentication | Insufficient demonstrated protection against repeated login attempts | MFA, lockout and rate limiting |
| Monitoring | Limited validation context after suspicious login alerts | Correlate authentication, device and session information |
| Access Management | No demonstrated automated HR-to-IT access review | Formal employee lifecycle access process |
| Data Protection | Insufficient demonstrated monitoring of large transfers | DLP and transfer-volume alerts |
| Incident Response | Authorisation and ownership require verification | Documented escalation and evidence-preservation procedures |

---

## 6. Corrective Action Plan

| Priority | Action | Responsible Team |
|---|---|---|
| High | Enforce MFA and review privileged accounts | IAM / IT Security |
| High | Investigate suspicious successful logins | SOC Team |
| High | Review employee departure access procedures | HR / IT |
| High | Monitor large and unusual file transfers | SOC / Data Security |
| Medium | Improve authentication alert correlation | SIEM Team |
| Medium | Conduct periodic access reviews | IT / Management |

---

## 7. Conclusion

The Five Whys analysis identified potential authentication-control weaknesses in the first simulated incident and access-lifecycle and data-monitoring weaknesses in the second.

By building on the incident-ticket records prepared on Day 4, this exercise demonstrates the progression from incident identification and classification to root cause investigation, gap analysis, and corrective action planning.

**Analysis status:** Completed using simulated training data. Root cause hypotheses and recommended actions require validation against real organisational evidence before operational implementation.

**Supporting evidence:** `incident_tickets.xlsx` from Day 4.

**End of Report**