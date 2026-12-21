# Incident Response Playbook

A step-by-step guide for a small team (3 to 15 people) when an IDS or IPS raises a signal, or when staff report something suspicious. This document accompanies [SECURITY_POLICY.md](SECURITY_POLICY.md).

---

## Roles of IDS and IPS

| | IDS (Intrusion Detection System) | IPS (Intrusion Prevention System) |
|---|---|---|
| Job | Detects, raises **alerts** and keeps **logs** | Detects, then automatically **blocks (drops)** malicious packets |
| Position | Watches a copy of the traffic and does not interrupt the flow | Sits in the traffic path (inline) |
| Risk | The attack still gets through until a person acts | A false positive can stop clinic service |
| Human action | Required: triage the alert and decide the response | Review blocked packets and unblock if wrong |

At an IDR 30 million budget the IDS (IDR 4 million) is bought because early detection measurably reduces loss. The IPS (IDR 6 million) is not funded because other controls already cover its risks, so it is a candidate for next year. Until an IPS exists, blocking is done manually on the firewall in the Containment step.

## Severity levels

| Level | Examples | First response time |
|---|---|---|
| P1 Critical | Medical records leaked, active ransomware, admin account taken over | 15 minutes, 24 hours a day |
| P2 High | IPS blocks repeated exploit attempts, malware on one device | 1 hour in working hours |
| P3 Medium | Port scan, phishing reported before anyone clicked | 1 working day |
| P4 Low | A single alert that is probably a false positive | Reviewed weekly |

## Response steps

### 1. Detection and triage (0 to 15 minutes)
1. The on-call person receives an IDS alert or a staff report.
2. Check the logs: source IP, destination, port, time, accounts involved.
3. Assign level P1 to P4. When in doubt, pick the higher level.
4. Open the incident record: time, reporter, first findings.

### 2. Containment (15 minutes to 2 hours)
1. Isolate the affected device or server from the network. Do not power it off, so evidence in memory is kept.
2. Block the source IP on the firewall or enable the related IPS rule.
3. Revoke sessions and reset credentials of the accounts involved. Confirm MFA is on.
4. For P1, inform management and the person responsible for personal data.

### 3. Eradication
1. Find the root cause: a software vulnerability (non-validated input, buffer overflow, race condition), a weak security practice, or a governance gap.
2. Apply patches, fix the configuration, remove malware.
3. Rescan before the device reconnects.

### 4. Recovery
1. Restore from the last clean offline backup if data is damaged or encrypted.
2. Monitor closely for 72 hours after recovery.
3. Measure the actual recovery time and compare it with the 24-hour RTO.

### 5. Communication
1. Internal: tell partner clinics about the service impact and the expected recovery time.
2. If patient personal data leaked, prepare notifications to patients and the authority under Law No. 27 of 2022. Notification deadlines follow the rules in force.
3. One spokesperson. Other staff make no statements to the public or on social media.

### 6. Post-incident review (within 5 working days)
1. Short timeline, root cause, impact in rupiah.
2. Update SLE and ARO for the related scenario in `data/threats.csv`, then rerun `python src/risk_engine.py`.
3. Define additional controls with an owner and a deadline.

---

## Incident record template

```
Incident ID     :
Detection time  :
Source          : IDS / IPS / staff report / external party
Level           : P1 / P2 / P3 / P4
State of data   : Storage / Transmission / Processing
Affected assets :
Summary         :
Actions         :
Recovery time   :
Root cause      :
Loss (IDR)      :
Follow-up       :
```
