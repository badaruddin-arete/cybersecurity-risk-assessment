"""SME Healthtech Cyber Risk & Governance Audit Kit: quantitative risk engine.

Usage: python src/risk_engine.py [--budget IDR]
"""

import argparse
import csv
import math
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Sequence, Tuple

ROOT = Path(__file__).resolve().parent.parent
DATA_DIR = ROOT / "data"
OUTPUT_DIR = ROOT / "output"

DEFAULT_BUDGET_IDR = 30_000_000

# Band thresholds, checked from highest level down.
LIKELIHOOD_BANDS = ((0.5, 5), (0.3, 4), (0.2, 3), (0.1, 2))
IMPACT_BANDS = ((100_000_000, 5), (50_000_000, 4), (25_000_000, 3), (10_000_000, 2))

RATING_BANDS = ((15, "Kritis"), (10, "Tinggi"), (5, "Sedang"))
RATING_DEFAULT = "Rendah"

STATES_OF_DATA = ("Storage", "Transmission", "Processing")

# Cisco Introduction to Cybersecurity v3.0 topics that the dataset must cover.
SYLLABUS = {
    "Three states of data": ("Storage", "Transmission", "Processing"),
    "Software and hardware vulnerabilities": (
        "Race condition", "Non-validated input", "Buffer overflow",
        "Weakness in security practices", "Hardware (Meltdown/Spectre)"),
    "Defense-in-depth": (
        "Network layer firewall", "Transport layer firewall", "Application layer firewall",
        "NAT firewall", "Proxy server", "IDS", "IPS"),
    "Authentication and endpoint privacy": ("Biometrics", "MFA", "Public Wi-Fi restriction"),
    "Governance and ethics": (
        "Risk management", "Business continuity", "Disaster recovery",
        "Internal data ethics", "External data ethics"),
}

STATUS_DONE = "Termitigasi"
STATUS_PARTIAL = "Sebagian (pantau)"
STATUS_ACCEPTED = "Diterima (belum dianggarkan)"

REDUCES_ARO = "aro"
REDUCES_SLE = "sle"


@dataclass
class Asset:
    """Business asset that needs protection."""

    asset_id: str
    asset_name: str
    category: str
    owner: str


@dataclass
class Threat:
    """Threat scenario against one asset, with SLE in rupiah and ARO per year."""

    threat_id: str
    asset_id: str
    threat: str
    state_of_data: str
    vuln_category: str
    vulnerability: str
    sle_idr: float
    aro: float


@dataclass
class Control:
    """Mitigation control with yearly cost and the threats it reduces."""

    control_id: str
    control: str
    defense_layer: str
    cisco_topics: Tuple[str, ...]
    mandatory: bool
    annual_cost_idr: int
    reduces: str
    effectiveness: float
    mitigates: Tuple[str, ...] = field(default_factory=tuple)


def _read_rows(path: Path, required: Sequence[str]) -> List[Dict[str, str]]:
    with open(path, newline="", encoding="utf-8-sig") as handle:
        reader = csv.DictReader(handle)
        missing = [col for col in required if col not in (reader.fieldnames or [])]
        if missing:
            raise ValueError(f"{path.name}: kolom hilang {missing}")
        return [{k: (v or "").strip() for k, v in row.items()} for row in reader]


def _finite(value: str, label: str) -> float:
    number = float(value)
    if not math.isfinite(number):
        raise ValueError(f"{label}: nilai tidak valid '{value}'")
    return number


def load_assets(path: Path) -> Dict[str, Asset]:
    """Read assets.csv into a dict keyed by asset_id."""
    assets: Dict[str, Asset] = {}
    for row in _read_rows(path, ("asset_id", "asset_name", "category", "owner")):
        asset_id = row["asset_id"].upper()
        if asset_id in assets:
            raise ValueError(f"asset_id ganda: {asset_id}")
        assets[asset_id] = Asset(asset_id, row["asset_name"], row["category"], row["owner"])
    return assets


def load_threats(path: Path, assets: Dict[str, Asset]) -> List[Threat]:
    """Read threats.csv and check every threat points to a known asset."""
    threats: List[Threat] = []
    seen = set()
    required = ("threat_id", "asset_id", "threat", "state_of_data", "vuln_category",
                "vulnerability", "sle_idr", "aro")
    for row in _read_rows(path, required):
        threat_id = row["threat_id"].upper()
        asset_id = row["asset_id"].upper()
        if threat_id in seen:
            raise ValueError(f"threat_id ganda: {threat_id}")
        if asset_id not in assets:
            raise ValueError(f"{threat_id}: aset tidak dikenal {asset_id}")
        if row["state_of_data"] not in STATES_OF_DATA:
            raise ValueError(f"{threat_id}: state_of_data harus salah satu dari {STATES_OF_DATA}")
        sle = _finite(row["sle_idr"], threat_id)
        aro = _finite(row["aro"], threat_id)
        if sle <= 0 or aro < 0:
            raise ValueError(f"{threat_id}: SLE harus > 0 dan ARO >= 0")
        seen.add(threat_id)
        threats.append(Threat(threat_id, asset_id, row["threat"], row["state_of_data"],
                              row["vuln_category"], row["vulnerability"], sle, aro))
    return threats


def load_controls(path: Path, threats: Sequence[Threat]) -> List[Control]:
    """Read controls.csv and validate cost, effectiveness and threat links."""
    known = {t.threat_id for t in threats}
    controls: List[Control] = []
    seen = set()
    required = ("control_id", "control", "defense_layer", "cisco_topic", "mandatory", "annual_cost_idr",
                "reduces", "effectiveness", "mitigates")
    for row in _read_rows(path, required):
        control_id = row["control_id"].upper()
        if control_id in seen:
            raise ValueError(f"control_id ganda: {control_id}")
        cost = _finite(row["annual_cost_idr"], control_id)
        effectiveness = _finite(row["effectiveness"], control_id)
        reduces = row["reduces"].lower()
        mitigates = tuple(t.strip().upper() for t in row["mitigates"].split(";") if t.strip())
        if cost <= 0:
            raise ValueError(f"{control_id}: biaya harus > 0")
        if not 0 < effectiveness <= 1:
            raise ValueError(f"{control_id}: efektivitas harus di antara 0 dan 1")
        mandatory = row["mandatory"].lower()
        if mandatory not in ("ya", "tidak"):
            raise ValueError(f"{control_id}: kolom mandatory harus 'ya' atau 'tidak'")
        if reduces not in (REDUCES_ARO, REDUCES_SLE):
            raise ValueError(f"{control_id}: kolom reduces harus 'aro' atau 'sle'")
        unknown = [t for t in mitigates if t not in known]
        if not mitigates or unknown:
            raise ValueError(f"{control_id}: ancaman tidak dikenal {unknown}")
        seen.add(control_id)
        topics = tuple(t.strip() for t in row["cisco_topic"].split(";") if t.strip())
        controls.append(Control(control_id, row["control"], row["defense_layer"], topics,
                                mandatory == "ya", int(cost),
                                reduces, effectiveness, mitigates))
    return controls


def syllabus_coverage(threats: Sequence[Threat],
                      controls: Sequence[Control]) -> Dict[str, List[str]]:
    """Return syllabus items per module that the dataset does not cover yet."""
    covered = set()
    for threat in threats:
        covered.update((threat.state_of_data, threat.vuln_category))
    for control in controls:
        covered.update(control.cisco_topics)
    # Data at rest / in transit / in process are the control-side names of the three states.
    aliases = {"Data at rest": "Storage", "Data in transit": "Transmission",
               "Data in process": "Processing"}
    covered.update(aliases[t] for t in list(covered) if t in aliases)
    return {module: [item for item in items if item not in covered]
            for module, items in SYLLABUS.items()}


def band(value: float, bands: Sequence[Tuple[float, int]]) -> int:
    """Map a number to a 1-5 level using descending thresholds."""
    for threshold, level in bands:
        if value >= threshold:
            return level
    return 1


def rating(score: int) -> str:
    """Label a likelihood x impact score (1-25)."""
    for threshold, label in RATING_BANDS:
        if score >= threshold:
            return label
    return RATING_DEFAULT


def residual(threat: Threat, controls: Sequence[Control]) -> Tuple[float, float]:
    """Return (ARO, SLE) after the given controls are applied to one threat."""
    aro, sle = threat.aro, threat.sle_idr
    for control in controls:
        if threat.threat_id not in control.mitigates:
            continue
        # Controls stack multiplicatively: two 50% controls leave 25%, not 0%.
        if control.reduces == REDUCES_ARO:
            aro *= 1 - control.effectiveness
        else:
            sle *= 1 - control.effectiveness
    return aro, sle


def ale(threat: Threat, controls: Sequence[Control] = ()) -> float:
    """Annualized loss expectancy in rupiah: SLE x ARO."""
    aro, sle = residual(threat, controls)
    return sle * aro


def total_ale(threats: Sequence[Threat], controls: Sequence[Control] = ()) -> float:
    """Sum of ALE across all threats."""
    return sum(ale(t, controls) for t in threats)


def select_controls(threats: Sequence[Threat], controls: Sequence[Control],
                    budget: float) -> List[Tuple[Control, float]]:
    """Pick mandatory controls first, then the best marginal ROSI under the yearly budget.

    Returns (control, marginal ALE reduction) in the order they were chosen.
    """
    chosen: List[Control] = []
    plan: List[Tuple[Control, float]] = []
    remaining = budget
    # Policy baseline (e.g. BCP/DR for patient records) is funded before any ROSI ranking.
    for control in controls:
        if control.mandatory and control.annual_cost_idr <= remaining:
            current = total_ale(threats, chosen)
            chosen.append(control)
            plan.append((control, current - total_ale(threats, chosen)))
            remaining -= control.annual_cost_idr
    while True:
        current = total_ale(threats, chosen)
        best = None
        for control in controls:
            if control in chosen or control.annual_cost_idr > remaining:
                continue
            # Marginal benefit, so overlapping controls are not double counted.
            reduction = current - total_ale(threats, chosen + [control])
            rosi = (reduction - control.annual_cost_idr) / control.annual_cost_idr
            if rosi <= 0:
                continue
            if best is None or rosi > best[2]:
                best = (control, reduction, rosi)
        if best is None:
            return plan
        chosen.append(best[0])
        plan.append((best[0], best[1]))
        remaining -= best[0].annual_cost_idr


def heat_matrix(threats: Sequence[Threat], controls: Sequence[Control] = ()) -> List[List[int]]:
    """Count threats per cell; row = likelihood 1-5, column = impact 1-5."""
    matrix = [[0] * 5 for _ in range(5)]
    for threat in threats:
        aro, sle = residual(threat, controls)
        matrix[band(aro, LIKELIHOOD_BANDS) - 1][band(sle, IMPACT_BANDS) - 1] += 1
    return matrix


def risk_register(threats: Sequence[Threat], assets: Dict[str, Asset],
                  controls: Sequence[Control]) -> List[Dict[str, object]]:
    """Build one row per threat, sorted by ALE before controls, highest first."""
    rows = []
    for threat in threats:
        likelihood = band(threat.aro, LIKELIHOOD_BANDS)
        impact = band(threat.sle_idr, IMPACT_BANDS)
        aro_after, sle_after = residual(threat, controls)
        after_score = band(aro_after, LIKELIHOOD_BANDS) * band(sle_after, IMPACT_BANDS)
        applied = [c for c in controls if threat.threat_id in c.mitigates]
        if not applied:
            status = STATUS_ACCEPTED
        elif rating(after_score) == RATING_DEFAULT:
            status = STATUS_DONE
        else:
            status = STATUS_PARTIAL
        rows.append({
            "threat_id": threat.threat_id,
            "asset": assets[threat.asset_id].asset_name,
            "scenario": threat.threat,
            "state_of_data": threat.state_of_data,
            "vuln_category": threat.vuln_category,
            "likelihood": likelihood,
            "impact": impact,
            "score_before": likelihood * impact,
            "rating_before": rating(likelihood * impact),
            "ale_before_idr": round(ale(threat)),
            "controls": "; ".join(f"{c.control_id} {'/'.join(c.cisco_topics)}" for c in applied) or "-",
            "score_after": after_score,
            "rating_after": rating(after_score),
            "ale_after_idr": round(sle_after * aro_after),
            "status": status,
        })
    return sorted(rows, key=lambda r: (-r["ale_before_idr"], r["threat_id"]))


def rupiah(value: float) -> str:
    """Format a number as Rp1.234.567."""
    return "Rp" + f"{round(value):,}".replace(",", ".")


PLAN_FIELDS = ("rank", "control_id", "control", "defense_layer", "cisco_topic", "basis",
               "annual_cost_idr", "marginal_ale_reduction_idr", "rosi_pct")


def write_csv(path: Path, rows: List[Dict[str, object]], fields: Sequence[str] = ()) -> None:
    """Write rows to CSV; an empty result still gets its header row."""
    path.parent.mkdir(parents=True, exist_ok=True)
    header = list(fields) or list(rows[0].keys())
    with open(path, "w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=header)
        writer.writeheader()
        writer.writerows(rows)


def format_matrix(matrix: List[List[int]], title: str) -> List[str]:
    lines = [title, "            Dampak ->  1  2  3  4  5"]
    for level in range(5, 0, -1):
        cells = "".join(f"{(matrix[level - 1][i] or '.'):>3}" for i in range(5))
        lines.append(f"  Kemungkinan {level}      {cells}")
    return lines


def run(budget: float, data_dir: Path = DATA_DIR, output_dir: Path = OUTPUT_DIR) -> Dict[str, float]:
    """Run the full assessment, write output CSVs, print the summary."""
    assets = load_assets(data_dir / "assets.csv")
    threats = load_threats(data_dir / "threats.csv", assets)
    controls = load_controls(data_dir / "controls.csv", threats)
    gaps = syllabus_coverage(threats, controls)
    items = sum(len(v) for v in SYLLABUS.values())
    missing = sum(len(v) for v in gaps.values())

    plan = select_controls(threats, controls, budget)
    chosen = [c for c, _ in plan]
    register = risk_register(threats, assets, chosen)

    plan_rows = []
    for rank, (control, reduction) in enumerate(plan, start=1):
        plan_rows.append({
            "rank": rank,
            "control_id": control.control_id,
            "control": control.control,
            "defense_layer": control.defense_layer,
            "cisco_topic": "; ".join(control.cisco_topics),
            "basis": "Wajib kebijakan" if control.mandatory else "ROSI",
            "annual_cost_idr": control.annual_cost_idr,
            "marginal_ale_reduction_idr": round(reduction),
            "rosi_pct": round((reduction - control.annual_cost_idr) / control.annual_cost_idr * 100),
        })
    skipped = [c for c in controls if c not in chosen]

    write_csv(output_dir / "risk_register.csv", register)
    write_csv(output_dir / "control_plan.csv", plan_rows, PLAN_FIELDS)

    before = total_ale(threats)
    after = total_ale(threats, chosen)
    cost = sum(c.annual_cost_idr for c in chosen)
    summary = {
        "assets": len(assets), "threats": len(threats), "controls": len(controls),
        "selected": len(chosen), "ale_before": before, "ale_after": after,
        "cost": cost, "net_benefit": before - after - cost,
        "syllabus_items": items, "syllabus_missing": missing,
    }
    counts_before = _rating_counts(row["rating_before"] for row in register)
    counts_after = _rating_counts(row["rating_after"] for row in register)

    print("SME Healthtech Cyber Risk & Governance Audit | Medira Health (data simulasi)")
    print(f"Aset {len(assets)} | Ancaman {len(threats)} | Kontrol kandidat {len(controls)}"
          f" | Anggaran {rupiah(budget)}/tahun")
    print(f"Cakupan materi Cisco: {items - missing}/{items} topik terpetakan")
    for module, absent in gaps.items():
        if absent:
            print(f"  BELUM: {module}: {', '.join(absent)}")
    print()
    print("Lima risiko teratas (ALE sebelum kontrol)")
    for row in register[:5]:
        print(f"  {row['threat_id']}  {row['rating_before']:<7} {rupiah(row['ale_before_idr']):>14}"
              f"  ->  {rupiah(row['ale_after_idr']):>13}  {row['scenario']}")
    print()
    print("Kontrol terpilih (wajib kebijakan dulu, lalu ROSI marginal)")
    for row in plan_rows:
        tag = "WAJIB " if row["basis"] != "ROSI" else ""
        print(f"  {row['rank']:>2}. {row['control_id']}  {rupiah(row['annual_cost_idr']):>11}"
              f"  ROSI {row['rosi_pct']:>5}%  {tag}{row['control']}")
    for control in skipped:
        print(f"   -  {control.control_id}  {rupiah(control.annual_cost_idr):>11}"
              f"  tidak dipilih  {control.control}")
    print()
    for line_a, line_b in zip(format_matrix(heat_matrix(threats), "Matriks risiko sebelum"),
                              format_matrix(heat_matrix(threats, chosen), "Matriks risiko sesudah")):
        print(f"{line_a:<42}{line_b}")
    print()
    print(f"Total ALE sebelum : {rupiah(before)}/tahun")
    print(f"Total ALE sesudah : {rupiah(after)}/tahun ({(1 - after / before) * 100:.1f}% turun)")
    print(f"Rating sebelum    : {counts_before}")
    print(f"Rating sesudah    : {counts_after}")
    print(f"Biaya kontrol     : {rupiah(cost)}/tahun")
    print(f"Manfaat bersih    : {rupiah(before - after - cost)}/tahun")
    print(f"Output            : {output_dir.name}/risk_register.csv, {output_dir.name}/control_plan.csv")
    return summary


def _rating_counts(labels) -> str:
    labels = list(labels)
    order = [label for _, label in RATING_BANDS] + [RATING_DEFAULT]
    return " | ".join(f"{label} {labels.count(label)}" for label in order)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--budget", type=float, default=DEFAULT_BUDGET_IDR,
                        help="anggaran keamanan per tahun dalam rupiah")
    args = parser.parse_args()
    if not math.isfinite(args.budget) or args.budget < 0:
        parser.error("anggaran harus angka >= 0")
    run(args.budget)


if __name__ == "__main__":
    main()
