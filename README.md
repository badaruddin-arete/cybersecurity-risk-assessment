# SME Healthtech Cyber Risk & Governance Audit

Medira Health, a fictional electronic medical records (EMR) platform serving 6 partner clinics, has IDR 30 million a year for security and 18 controls to choose from. This Python engine estimates the yearly loss from 13 threats and selects the controls to fund.

The 13 it selects cut the expected loss by 82.5%, from IDR 178.3 million to IDR 31.2 million, and bring the number of Critical and High risks from 8 to 0.

[![Release](https://img.shields.io/github/v/release/badaruddin-arete/cybersecurity-risk-assessment?style=flat-square&label=release&labelColor=000000&color=333333)](https://github.com/badaruddin-arete/cybersecurity-risk-assessment/releases)
![Tests](https://img.shields.io/badge/tests-26%2F26_passing-333333?style=flat-square&labelColor=000000)
![Python](https://img.shields.io/badge/Python-3.10%2B-333333?style=flat-square&labelColor=000000)
![License](https://img.shields.io/badge/license-MIT%2C_CC_BY-333333?style=flat-square&labelColor=000000)

![13 hatched circles above a line for the loss before controls, 13 small solid circles below it for the loss that remains](docs/cover.jpg)

<sub>The 13 threats, with circle area in proportion to expected yearly loss: before controls above the line, after controls below it. Hatching shows the state of the data: horizontal for storage, vertical for transmission, diagonal for processing.</sub>

The analysis uses all 23 topics from the Cisco Networking Academy course *Introduction to Cybersecurity*, completed 6 December 2026.

Case study: [Notion](https://salt-pisces-192.notion.site/43c95901f67181db8dfcfd940306d8e0)

> Loss values, event frequencies, costs and control effectiveness are design assumptions, not real company data.

## Loss before and after controls

| Metric | Before | After |
|---|---:|---:|
| Annualized loss expectancy (ALE) | IDR 178,250,000 | IDR 31,210,000 |
| Critical risks | 2 | 0 |
| High risks | 6 | 0 |
| Cost of the 13 selected controls per year | | IDR 29,200,000 |
| Net benefit per year | | IDR 117,840,000 |

Of the 13 threats, 11 end at Low. T07 (phishing of the cloud admin account) and T10 (malware from a partner clinic network) stay at Medium and need monitoring. T04 (Meltdown/Spectre, IDR 4 million a year) is accepted without a control.

## Funding decisions

### Public database and admin login without MFA

The EMR database has a public IP address, and the cloud admin account has no multi-factor authentication. These gaps cause both Critical risks. NAT, encryption at rest and MFA close them for IDR 3.7 million a year and cut the expected loss of those two scenarios by about IDR 52 million.

### Mandatory controls

Encryption at rest and an offline backup with quarterly recovery tests are funded before any ranking. They protect medical records and keep clinics open, and they take IDR 6.5 million of the budget.

### Controls left out this year

| Control not funded | Cost a year | Reason |
|---|---:|---|
| Proxy server | IDR 2.4M | Over budget. Selected at IDR 60 million. |
| Patching and dedicated CPUs | IDR 3.6M | Over budget. Selected at IDR 60 million. |
| Intrusion prevention (IPS) | IDR 6.0M | Costs more than it saves |
| IP filter | IDR 3.0M | Costs more than it saves |
| Public Wi-Fi control with VPN | IDR 2.0M | Costs more than it saves. The usage rule stays in the security policy. |

At IDR 60 million a year, the expected loss falls to IDR 22.9 million.

## Defense layers

```mermaid
flowchart LR
    U["User: doctor, patient, admin"] --> MFA["Biometrics + MFA"]
    MFA --> L3["Network layer<br/>IP-filtering firewall, NAT, proxy"]
    L3 --> L4["Transport layer<br/>Port and state firewall"]
    L4 --> L7["Application layer<br/>WAF and input validation"]
    L7 --> IDS["IDS<br/>alerts and logs"]
    IDS --> IPS["IPS<br/>drops malicious packets"]
    IPS --> P["Processing<br/>locking, patching, dedicated CPU"]
    P --> S[("Storage<br/>AES-256, offline backup")]
    S -. "Transmission: TLS 1.3" .- U
    G["Governance<br/>risk management, BCP/DR, data ethics"] -.-> P
    G -.-> S
```

The diagram shows the target architecture, including the five controls that are not funded at IDR 30 million.

The same controls, grouped by the state the data is in. An asterisk marks a control that is not funded.

| State | Main threats | Controls |
|---|---|---|
| Storage | Exposed database, ransomware, lost device | NAT, AES-256, offline backup, biometrics |
| Transmission | Eavesdropping, public Wi-Fi, malware from a partner network | TLS 1.3, port and state firewall, IP filter\*, VPN\* |
| Processing | SQL injection, race condition, Meltdown/Spectre | WAF, parameterized queries, record locking, patching\* |

## Course topics used

The engine checks this mapping on every run and prints any topic that is not covered. All 23 are covered.

| Module | Topic | Where it is used |
|---|---|---|
| Three states of data | Storage, Transmission, Processing | `state_of_data` column on every threat |
| Software and hardware vulnerabilities | Race condition | T01, control C14 |
| | Non-validated input | T02, control C03 |
| | Buffer overflow | T03, control C13 |
| | Weaknesses in security practices | T05 to T10 |
| | Meltdown/Spectre | T04, control C13 |
| Defense-in-depth | Network layer firewall (IP filtering) | C01 |
| | Transport layer firewall (port, state) | C02 |
| | Application layer firewall | C03 |
| | NAT firewall | C04 |
| | Proxy server | C05 |
| | IDS (alerts and logs) | C06 |
| | IPS (drops malicious packets) | C07 |
| Authentication and endpoint privacy | MFA | C08 |
| | Biometrics (fingerprint, voice) | C09 |
| | File and media sharing restriction on public Wi-Fi | C10 |
| Governance and ethics | Risk management | C18 |
| | Business continuity | C15 |
| | Disaster recovery | C15 |
| | Internal data ethics | C16, T13 |
| | External data ethics | C17, T12 |

## Loss and return formulas

```
assets.csv -> threats.csv -> controls.csv
10 assets     13 scenarios    18 candidate controls
                  |
                  v
    ALE = SLE x ARO  (rupiah per year)
                  |
                  v
    Policy-mandatory controls first, then highest marginal ROSI within budget
                  |
                  v
    risk_register.csv + control_plan.csv + 5x5 risk matrix
```

| Term | Meaning |
|---|---|
| SLE | Single loss expectancy: rupiah lost each time the event happens |
| ARO | Annual rate of occurrence (0.25 = once in 4 years) |
| ALE | SLE x ARO, average loss per year |
| ROSI | Return on security investment: (ALE reduction - control cost) / control cost |

- A control reduces frequency (`aro`, for example MFA) or the size of the loss (`sle`, for example backups).
- Two controls that each remove half of a loss leave 25% of it.
- Each benefit is measured against the controls already chosen, so overlap is not counted twice.
- A control that costs more than the loss it prevents is not selected.

The risk score is likelihood x impact, from 1 to 25:

| Level | Likelihood (ARO per year) | Impact (SLE) |
|---:|---|---|
| 5 | >= 0.5 | >= IDR 100 million |
| 4 | >= 0.3 | >= IDR 50 million |
| 3 | >= 0.2 | >= IDR 25 million |
| 2 | >= 0.1 | >= IDR 10 million |
| 1 | below | below |

Rating: Critical >= 15, High >= 10, Medium >= 5, Low < 5.

## Risk register

The five largest risks are below. All 13 are in [`output/risk_register.csv`](output/risk_register.csv), and the funded controls are in [`output/control_plan.csv`](output/control_plan.csv).

| ID | Scenario | State | Initial rating | ALE before | ALE after | Status |
|---|---|---|---|---:|---:|---|
| T06 | EMR database exposed to the internet | Storage | Critical | IDR 30,000,000 | IDR 1,800,000 | Mitigated |
| T07 | Phishing takes over the cloud admin account | Storage | Critical | IDR 30,000,000 | IDR 6,000,000 | Partial (monitor) |
| T02 | SQL injection through the registration form | Processing | High | IDR 22,500,000 | IDR 2,700,000 | Mitigated |
| T11 | Ransomware, service down 5 days | Storage | High | IDR 20,000,000 | IDR 1,920,000 | Mitigated |
| T10 | Malware from a partner clinic network | Transmission | High | IDR 12,500,000 | IDR 4,500,000 | Partial (monitor) |

## Policy and incident playbook

- [`SECURITY_POLICY.md`](SECURITY_POLICY.md): rules for data at rest, in transit and in process, public Wi-Fi, authentication, BCP/DR and data ethics.
- [`INCIDENT_PLAYBOOK.md`](INCIDENT_PLAYBOOK.md): incident response procedure, including the roles of IDS (alerts and logs) and IPS (drops packets).

## Running the engine

Python 3.10 or newer, standard library only.

```bash
python src/risk_engine.py                      # default budget IDR 30,000,000
python src/risk_engine.py --budget 60000000    # another budget scenario
python -m unittest discover -s tests -v        # 26 unit tests
```

Sample output: [`docs/terminal_run.txt`](docs/terminal_run.txt) and [`docs/terminal_unittest.txt`](docs/terminal_unittest.txt).

## Files

```
cybersecurity-risk-assessment/
  data/      assets.csv, threats.csv, controls.csv
  src/       risk_engine.py
  tests/     test_risk_engine.py
  output/    risk_register.csv, control_plan.csv
  docs/      cover.jpg, terminal_run.txt, terminal_unittest.txt
  SECURITY_POLICY.md, INCIDENT_PLAYBOOK.md, LICENSE
```

## Limits of the model

- The figures are not calibrated against Indonesian healthcare incident data.
- The model counts direct losses only. Fines, sanctions and lost clinic contracts are left out, so the real exposure is probably higher.
- ALE is a long-run average. One large incident in the first year can still exceed it.
- Control effectiveness is fixed, and picking the best control one step at a time does not guarantee the best possible set for every budget.
- The policy documents are templates, not legal advice.

## Author and license

M. Badaruddin.

Code (`.py`): MIT. Documents and data (`.md`, `.csv`, `.json`): CC BY 4.0. See [`LICENSE`](LICENSE).
