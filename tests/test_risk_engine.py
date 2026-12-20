"""Unit tests for risk_engine. Run: python -m unittest discover -s tests -v"""

import csv
import io
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "src"))

import risk_engine as engine

DATA_DIR = PROJECT_ROOT / "data"


def make_threat(threat_id="T99", sle=10_000_000, aro=0.5):
    return engine.Threat(threat_id, "A01", "Uji", "Storage", "Uji", "Uji", sle, aro)


def make_control(control_id="C99", cost=1_000_000, reduces="aro", eff=0.5, mitigates=("T99",),
                 mandatory=False):
    return engine.Control(control_id, "Uji", "Uji", ("Uji",), mandatory, cost, reduces, eff,
                          tuple(mitigates))


def load_dataset():
    assets = engine.load_assets(DATA_DIR / "assets.csv")
    threats = engine.load_threats(DATA_DIR / "threats.csv", assets)
    controls = engine.load_controls(DATA_DIR / "controls.csv", threats)
    return assets, threats, controls


def write_temp(directory, name, rows):
    path = Path(directory) / name
    with open(path, "w", newline="", encoding="utf-8") as handle:
        csv.writer(handle).writerows(rows)
    return path


class BandAndRatingTest(unittest.TestCase):

    def test_likelihood_band_edges(self):
        self.assertEqual(engine.band(0.5, engine.LIKELIHOOD_BANDS), 5)
        self.assertEqual(engine.band(0.3, engine.LIKELIHOOD_BANDS), 4)
        self.assertEqual(engine.band(0.19, engine.LIKELIHOOD_BANDS), 2)
        self.assertEqual(engine.band(0.0, engine.LIKELIHOOD_BANDS), 1)

    def test_impact_band_edges(self):
        self.assertEqual(engine.band(100_000_000, engine.IMPACT_BANDS), 5)
        self.assertEqual(engine.band(49_999_999, engine.IMPACT_BANDS), 3)
        self.assertEqual(engine.band(1, engine.IMPACT_BANDS), 1)

    def test_rating_labels(self):
        self.assertEqual(engine.rating(25), "Kritis")
        self.assertEqual(engine.rating(15), "Kritis")
        self.assertEqual(engine.rating(10), "Tinggi")
        self.assertEqual(engine.rating(5), "Sedang")
        self.assertEqual(engine.rating(4), "Rendah")


class AleTest(unittest.TestCase):

    def test_ale_is_sle_times_aro(self):
        self.assertAlmostEqual(engine.ale(make_threat(sle=18_000_000, aro=0.6)), 10_800_000)

    def test_aro_control_reduces_frequency(self):
        threat = make_threat()
        aro, sle = engine.residual(threat, [make_control(eff=0.7)])
        self.assertAlmostEqual(aro, 0.15)
        self.assertEqual(sle, 10_000_000)

    def test_sle_control_reduces_loss(self):
        aro, sle = engine.residual(make_threat(), [make_control(reduces="sle", eff=0.8)])
        self.assertAlmostEqual(aro, 0.5)
        self.assertAlmostEqual(sle, 2_000_000)

    def test_controls_stack_multiplicatively(self):
        controls = [make_control("C1", eff=0.5), make_control("C2", eff=0.5)]
        self.assertAlmostEqual(engine.ale(make_threat(), controls), 1_250_000)

    def test_control_ignores_unrelated_threat(self):
        threat = make_threat("T50")
        self.assertEqual(engine.ale(threat, [make_control()]), engine.ale(threat))


class SelectionTest(unittest.TestCase):

    def test_respects_budget(self):
        _, threats, controls = load_dataset()
        for budget in (0, 500_000, 2_000_000, 10_000_000, 30_000_000, 60_000_000):
            plan = engine.select_controls(threats, controls, budget)
            self.assertLessEqual(sum(c.annual_cost_idr for c, _ in plan), budget)

    def test_zero_budget_selects_nothing(self):
        _, threats, controls = load_dataset()
        self.assertEqual(engine.select_controls(threats, controls, 0), [])

    def test_skips_control_with_negative_return(self):
        threats = [make_threat(sle=1_000_000, aro=0.1)]
        plan = engine.select_controls(threats, [make_control(cost=5_000_000)], 10_000_000)
        self.assertEqual(plan, [])

    def test_marginal_benefit_not_double_counted(self):
        threats = [make_threat()]
        controls = [make_control("C1", cost=100_000, eff=0.8),
                    make_control("C2", cost=200_000, eff=0.8)]
        plan = engine.select_controls(threats, controls, 1_000_000)
        self.assertEqual(plan[0][0].control_id, "C1")
        self.assertAlmostEqual(plan[0][1], 4_000_000)
        self.assertAlmostEqual(plan[1][1], 800_000)

    def test_mandatory_control_funded_first(self):
        threats = [make_threat(sle=1_000_000, aro=0.1), make_threat("T98")]
        controls = [make_control("C1", mitigates=("T98",)),
                    make_control("C2", cost=500_000, mandatory=True)]
        plan = engine.select_controls(threats, controls, 2_000_000)
        self.assertEqual([c.control_id for c, _ in plan], ["C2", "C1"])

    def test_dataset_plan(self):
        _, threats, controls = load_dataset()
        plan = engine.select_controls(threats, controls, engine.DEFAULT_BUDGET_IDR)
        ids = [c.control_id for c, _ in plan]
        self.assertEqual(ids[:2], ["C11", "C15"])
        self.assertEqual(len(ids), 13)
        self.assertNotIn("C07", ids)
        self.assertEqual(sum(c.annual_cost_idr for c, _ in plan), 29_200_000)


class HeatMatrixTest(unittest.TestCase):

    def test_matrix_holds_every_threat(self):
        _, threats, controls = load_dataset()
        for applied in ([], controls):
            matrix = engine.heat_matrix(threats, applied)
            self.assertEqual(len(matrix), 5)
            self.assertTrue(all(len(row) == 5 for row in matrix))
            self.assertEqual(sum(map(sum, matrix)), len(threats))

    def test_matrix_axes(self):
        matrix = engine.heat_matrix([make_threat(sle=150_000_000, aro=0.2)])
        self.assertEqual(matrix[2][4], 1)


class SyllabusTest(unittest.TestCase):

    def test_dataset_covers_every_cisco_topic(self):
        _, threats, controls = load_dataset()
        gaps = engine.syllabus_coverage(threats, controls)
        self.assertEqual(sum(len(v) for v in gaps.values()), 0, gaps)
        self.assertEqual(sum(len(v) for v in engine.SYLLABUS.values()), 23)

    def test_reports_missing_topic(self):
        _, threats, controls = load_dataset()
        without_ips = [c for c in controls if "IPS" not in c.cisco_topics]
        gaps = engine.syllabus_coverage(threats, without_ips)
        self.assertEqual(gaps["Defense-in-depth"], ["IPS"])


class LoaderTest(unittest.TestCase):

    def test_dataset_counts(self):
        assets, threats, controls = load_dataset()
        self.assertEqual((len(assets), len(threats), len(controls)), (10, 13, 18))

    def test_rejects_unknown_asset(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = write_temp(tmp, "threats.csv", [
                ["threat_id", "asset_id", "threat", "state_of_data", "vuln_category",
                 "vulnerability", "sle_idr", "aro"],
                ["T01", "A99", "x", "Storage", "x", "x", "1000", "0.1"]])
            with self.assertRaises(ValueError):
                engine.load_threats(path, {})

    def test_rejects_invalid_numbers(self):
        assets = engine.load_assets(DATA_DIR / "assets.csv")
        header = ["threat_id", "asset_id", "threat", "state_of_data", "vuln_category",
                  "vulnerability", "sle_idr", "aro"]
        cases = (("Storage", "nan", "0.1"), ("Storage", "1000", "inf"), ("Storage", "0", "0.1"),
                 ("Storage", "1000", "-1"), ("Cloud", "1000", "0.1"))
        for state, sle, aro in cases:
            with tempfile.TemporaryDirectory() as tmp:
                path = write_temp(tmp, "threats.csv",
                                  [header, ["T01", "A01", "x", state, "x", "x", sle, aro]])
                with self.assertRaises(ValueError):
                    engine.load_threats(path, assets)

    def test_rejects_bad_control(self):
        threats = [make_threat("T01")]
        header = ["control_id", "control", "defense_layer", "cisco_topic", "mandatory",
                  "annual_cost_idr", "reduces", "effectiveness", "mitigates"]
        bad_rows = (
            ["C01", "x", "x", "x", "tidak", "1000", "aro", "1.5", "T01"],
            ["C01", "x", "x", "x", "tidak", "1000", "cost", "0.5", "T01"],
            ["C01", "x", "x", "x", "tidak", "0", "aro", "0.5", "T01"],
            ["C01", "x", "x", "x", "tidak", "1000", "aro", "0.5", "T77"],
            ["C01", "x", "x", "x", "mungkin", "1000", "aro", "0.5", "T01"],
        )
        for row in bad_rows:
            with tempfile.TemporaryDirectory() as tmp:
                path = write_temp(tmp, "controls.csv", [header, row])
                with self.assertRaises(ValueError):
                    engine.load_controls(path, threats)

    def test_rejects_duplicate_id_case_insensitive(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = write_temp(tmp, "assets.csv", [
                ["asset_id", "asset_name", "category", "owner"],
                ["A01", "x", "x", "x"], ["a01", "y", "y", "y"]])
            with self.assertRaises(ValueError):
                engine.load_assets(path)

    def test_reads_excel_bom(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "assets.csv"
            path.write_text("asset_id,asset_name,category,owner\nA01,x,x,x\n", encoding="utf-8-sig")
            self.assertIn("A01", engine.load_assets(path))


class EndToEndTest(unittest.TestCase):

    def test_run_writes_outputs_and_totals(self):
        with tempfile.TemporaryDirectory() as tmp:
            with redirect_stdout(io.StringIO()):
                summary = engine.run(engine.DEFAULT_BUDGET_IDR, DATA_DIR, Path(tmp))
            self.assertAlmostEqual(summary["ale_before"], 178_250_000)
            self.assertAlmostEqual(summary["ale_after"], 31_210_000)
            self.assertEqual(summary["cost"], 29_200_000)
            self.assertEqual(summary["syllabus_missing"], 0)
            with open(Path(tmp) / "risk_register.csv", encoding="utf-8") as handle:
                rows = list(csv.DictReader(handle))
            self.assertEqual(len(rows), 13)
            statuses = {r["threat_id"]: r["status"] for r in rows}
            self.assertEqual(statuses["T04"], engine.STATUS_ACCEPTED)
            self.assertEqual(statuses["T07"], engine.STATUS_PARTIAL)
            self.assertEqual(statuses["T06"], engine.STATUS_DONE)
            ales = [int(r["ale_before_idr"]) for r in rows]
            self.assertEqual(ales, sorted(ales, reverse=True))
            self.assertTrue((Path(tmp) / "control_plan.csv").exists())
        with tempfile.TemporaryDirectory() as tmp:
            with redirect_stdout(io.StringIO()):
                empty = engine.run(0, DATA_DIR, Path(tmp))
            self.assertEqual(empty["selected"], 0)
            self.assertAlmostEqual(empty["ale_after"], empty["ale_before"])
            with open(Path(tmp) / "control_plan.csv", encoding="utf-8") as handle:
                self.assertEqual(handle.readline().strip().split(",")[0], "rank")
                self.assertEqual(handle.read(), "")

    def test_rupiah_format(self):
        self.assertEqual(engine.rupiah(178_250_000), "Rp178.250.000")


if __name__ == "__main__":
    unittest.main()
