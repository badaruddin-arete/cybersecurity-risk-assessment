![License MIT](https://img.shields.io/badge/code-MIT-000000?style=flat-square&labelColor=333333)
![License CC BY 4.0](https://img.shields.io/badge/docs-CC--BY--4.0-000000?style=flat-square&labelColor=333333)
![Python 3](https://img.shields.io/badge/Python_3-zero_deps-000000?style=flat-square&labelColor=333333)
![Tests](https://img.shields.io/badge/tests-26_passing-000000?style=flat-square&labelColor=333333)
![Cisco](https://img.shields.io/badge/Cisco-Intro_to_Cybersecurity-000000?style=flat-square&labelColor=333333)
![Version](https://img.shields.io/badge/version-v1.0.0-000000?style=flat-square&labelColor=333333)

# SME Healthtech Cyber Risk & Governance Audit Kit

A quantitative cyber risk assessment tool, priced in rupiah, for a small healthtech startup. Case study: **Medira Health**, a fictional electronic medical records (EMR) platform serving 6 partner clinics.

Business question: *with a security budget of IDR 30 million a year, which controls get funded first, and how much loss do they prevent?*

The project applies the full **Cisco Networking Academy Introduction to Cybersecurity** syllabus to budget and governance decisions. Course completed 6 December 2026.

> Every figure (loss values, event frequencies, costs, control effectiveness) is a **simulation assumption**, not real company data.

---

## Results

| Metric | Before | After |
|---|---:|---:|
| Annualized loss expectancy (ALE) | IDR 178,250,000 | IDR 31,210,000 |
| Critical risks | 2 | 0 |
| High risks | 6 | 0 |
| Cost of the 13 selected controls per year | | IDR 29,200,000 |
| Net benefit per year | | IDR 117,840,000 |

Expected annual loss falls 82.5%. Of 13 threats, 11 drop to Low and 2 stay Medium and need monitoring (T07 phishing of the admin account and T10 malware from a partner network). T04 (Meltdown/Spectre, ALE IDR 4 million) is accepted without a control.

**Key findings**

1. **Both Critical risks are basic oversights, not sophisticated attacks.** An EMR database with a public IP and a cloud admin account without MFA. The controls that close them (NAT, encryption at rest, MFA) cost IDR 3.7 million a year and cut the ALE of those two scenarios by about IDR 52 million.
2. **Policy-mandatory controls are funded before any ROSI ranking.** Encryption at rest and an offline backup with recovery tests (BCP/DR) go first because medical records are sensitive and clinic service cannot stop. Together they take IDR 6.5 million of the budget.
3. **Five controls are not funded this year:** IPS (IDR 6 million), IP filtering, proxy server, patching with dedicated CPUs, and the public Wi-Fi rule. At an IDR 60 million budget the proxy and patching are also selected (ALE falls to IDR 22.9 million), while the IPS, IP filter and Wi-Fi rule still fail on ROSI because other controls already cover their risks. The public Wi-Fi rule stays in force as policy because it costs almost nothing.
4. **Model limit:** it counts direct losses only. Fines, sanctions and lost partner clinic trust are not in the SLE, so ALE here is likely too low for health data.

---

## Defense-in-depth architecture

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

The diagram shows the target architecture. At an IDR 30 million budget the IP filter, proxy server and IPS are not funded yet (see finding 3). The other layers are active.

The three states of data mapped to control layers:

| State | Main threats | Controls |
|---|---|---|
| Storage | Exposed database, ransomware, lost device | NAT, AES-256, offline backup, biometrics |
| Transmission | Eavesdropping, public Wi-Fi, malware from a partner network | TLS 1.3, IP and port firewalls, VPN |
| Processing | SQL injection, race condition, Meltdown/Spectre | WAF, parameterized queries, locking, patching |

---

## Cisco syllabus mapping (23 topics, 100% mapped)

The engine checks this mapping on every run and prints any topic that is not covered. Current result: 23/23.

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

---

## Method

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
- Several controls on one threat combine multiplicatively: two 50% controls leave 25%.
- Benefit is computed marginally against controls already chosen, so overlapping controls are not counted twice.
- Controls with zero or negative marginal ROSI are not selected.

**Risk matrix scale** (likelihood x impact, 1 to 25)

| Level | Likelihood (ARO per year) | Impact (SLE) |
|---:|---|---|
| 5 | >= 0.5 | >= IDR 100 million |
| 4 | >= 0.3 | >= IDR 50 million |
| 3 | >= 0.2 | >= IDR 25 million |
| 2 | >= 0.1 | >= IDR 10 million |
| 1 | below | below |

Rating: Critical >= 15, High >= 10, Medium >= 5, Low < 5.

## Risk register

The full list of 13 scenarios is in [`output/risk_register.csv`](output/risk_register.csv) with these columns: scenario, state of data, vulnerability category, initial score, controls (Cisco mapping), residual score and mitigation status. The control plan is in [`output/control_plan.csv`](output/control_plan.csv).

| ID | Scenario | State | Initial rating | ALE before | ALE after | Status |
|---|---|---|---|---:|---:|---|
| T06 | EMR database exposed to the internet | Storage | Critical | IDR 30,000,000 | IDR 1,800,000 | Mitigated |
| T07 | Phishing takes over the cloud admin account | Storage | Critical | IDR 30,000,000 | IDR 6,000,000 | Partial (monitor) |
| T02 | SQL injection through the registration form | Processing | High | IDR 22,500,000 | IDR 2,700,000 | Mitigated |
| T11 | Ransomware, service down 5 days | Storage | High | IDR 20,000,000 | IDR 1,920,000 | Mitigated |
| T10 | Malware from a partner clinic network | Transmission | High | IDR 12,500,000 | IDR 4,500,000 | Partial (monitor) |

## Governance documents

- [`SECURITY_POLICY.md`](SECURITY_POLICY.md): rules for data at rest, in transit and in process, public Wi-Fi, authentication, BCP/DR and data ethics.
- [`INCIDENT_PLAYBOOK.md`](INCIDENT_PLAYBOOK.md): incident response SOP, including the split of roles between IDS (alerts and logs) and IPS (drops packets).

## How to run

Python 3.10 or newer, standard library only.

```bash
python src/risk_engine.py                      # default budget IDR 30,000,000
python src/risk_engine.py --budget 60000000    # another budget scenario
python -m unittest discover -s tests -v        # 26 unit tests
```

Sample output: [`docs/terminal_run.txt`](docs/terminal_run.txt) and [`docs/terminal_unittest.txt`](docs/terminal_unittest.txt).

## Structure

```
cybersecurity-risk-assessment/
  data/      assets.csv, threats.csv, controls.csv
  src/       risk_engine.py
  tests/     test_risk_engine.py
  output/    risk_register.csv, control_plan.csv
  docs/      terminal_run.txt, terminal_unittest.txt
  SECURITY_POLICY.md, INCIDENT_PLAYBOOK.md, LICENSE
```

## Limitations

- Figures are simulated and not calibrated against Indonesian healthcare incident data.
- ALE is a long-run average. One large incident in year one can still exceed it.
- Control effectiveness is assumed fixed. The greedy selection is not optimal for every budget.
- The policy documents are templates, not legal advice.

## License

Code (`.py`): MIT. Documents and data (`.md`, `.csv`, `.json`): CC BY 4.0. See [`LICENSE`](LICENSE).

M. Badaruddin
