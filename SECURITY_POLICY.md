# Information Security Policy

A short template for SMEs and healthtech startups (example: Medira Health, fictional). Adapt role names, figures and tools to your organization. It applies to all employees, contractors and partner clinics that access patient data.

Version 1.0 · Document owner: security lead · Review: quarterly, together with the risk register

---

## 1. Data classification

| Class | Examples | Baseline rule |
|---|---|---|
| Confidential | Medical records, lab results, patient identity | Encryption required, role-based access, logged in the audit log |
| Internal | SOPs, financial reports, source code | Company accounts with MFA only |
| Public | Website, marketing material | Approval before publishing |

## 2. Three states of medical record data

> Rules on IP filtering, dedicated CPUs with regular patching, and VPN are targets. These controls are not funded in the IDR 30 million plan.

| State | Rule |
|---|---|
| **Storage (at rest)** | The database and backups are encrypted with AES-256. The database has no public IP and sits behind NAT. Immutable offline backups are stored separately. Medical devices use disk encryption and a biometric lock. |
| **Transmission (in transit)** | All connections use TLS 1.3. Teleconsultation uses end-to-end encryption. The API accepts only registered clinic IPs and port 443. Sending medical records by personal email or chat apps is prohibited. |
| **Processing (in process)** | Medical record writes use transaction locking. All form input is validated and queries are parameterized. Patient data processing runs on dedicated-CPU instances with current patches. Data shown on screen is limited by role. |

## 3. Authentication and access

1. MFA is mandatory for cloud admin, email and EMR accounts. OTP codes must never be shared with anyone, including people who claim to be from IT or a bank.
2. Medical devices use fingerprint or voice recognition as the screen lock, with automatic lock after 2 minutes of inactivity.
3. Access rights follow roles (doctor, nurse, admin, finance). Rights are reviewed monthly and revoked on the last working day.
4. Passwords have at least 12 characters, are unique per service and are kept in the company password manager.

## 4. Public Wi-Fi and endpoints

> Rules on IP filtering, dedicated CPUs with regular patching, and VPN are targets. These controls are not funded in the IDR 30 million plan.

1. Medical records are opened only from the office network or through the company VPN.
2. On public Wi-Fi (airport, cafe, hotel): the VPN must be on, file sharing and media sharing are turned off, and the device is set to the public network profile.
3. Installing pirated software or browser extensions without approval is prohibited.
4. A lost device must be reported within 1 hour so access can be revoked and data wiped remotely.

## 5. Defense in depth

| Layer | Control | Status at IDR 30 million budget |
|---|---|---|
| Network | NAT for internal servers | Active |
| Network | IP-filtering firewall, proxy server for staff internet access | Candidate for next year |
| Endpoint and transmission | VPN on public Wi-Fi | Candidate for next year |
| Processing | Regular patching and dedicated-CPU instances | Candidate for next year |
| Transport | Stateful firewall, legitimate ports and connections only | Active |
| Application | Web application firewall and input validation | Active |
| Monitoring | IDS sends alerts and keeps logs. See [INCIDENT_PLAYBOOK.md](INCIDENT_PLAYBOOK.md) | Active |
| Monitoring | IPS automatically drops malicious packets | Candidate for next year |

## 6. Business continuity and disaster recovery

- Recovery time objective (RTO) is 24 hours for the EMR service. Recovery point objective (RPO) is 24 hours.
- Daily backups follow the 3-2-1 pattern: three copies, two different media, one offline copy.
- Recovery is tested every quarter. The result is recorded with the actual recovery time.
- During an outage, clinics use backup paper medical record forms and enter them again after systems recover.

## 7. Data ethics

**Internal.** Medical records are opened only for patient care. Every access is logged and audited at random each month. Opening the records of relatives, colleagues or public figures without a clinical need is a violation.

**External.** Data for partners (insurers, research, government) is shared only with a legal basis and patient consent, in anonymous or aggregate form where possible, and under a data processing agreement. Patient data is never sold.

This policy takes into account Indonesia's Law No. 27 of 2022 on Personal Data Protection and Minister of Health Regulation No. 24 of 2022 on Medical Records. This document is not legal advice.

## 8. Risk management

- The risk register (`output/risk_register.csv`) is reviewed every quarter. Every risk has an owner.
- Policy-mandatory controls (encryption at rest, BCP/DR) are funded first. Other controls are prioritized by ROSI.
- A risk accepted without a control must be approved by management and reviewed again next quarter.

## 9. Violations

Violations are handled according to their impact, from a written warning to termination of employment or contract.
