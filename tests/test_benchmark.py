import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from capwitness.benchmark import render_benchmark_markdown, run_benchmark  # noqa: E402

CASES = Path(__file__).resolve().parents[1] / "fixtures" / "cases"


class BenchmarkTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = run_benchmark(CASES)

    def test_corpus_shape_50_20_20_10(self):
        self.assertEqual(self.report["cases_total"], 50)
        self.assertEqual(self.report["cases_by_category"],
                         {"benign": 20, "mismatch": 20, "dynamic": 10})

    def test_detection_false_positive_localization_metrics(self):
        d = self.report["detection_capability_case_pairs"]
        # Synthetic self-authored corpus: exact agreement is the regression
        # expectation, explicitly not independent validation.
        self.assertEqual((d["fp"], d["fn"]), (0, 0))
        self.assertEqual(d["precision"], 1.0)
        self.assertEqual(d["recall"], 1.0)
        self.assertEqual(d["false_positive_rate_pairs"], 0.0)
        fp = self.report["false_positives"]
        self.assertEqual(fp["benign_cases"], 20)
        self.assertEqual(fp["benign_cases_with_unexpected_review_capability"], 0)
        loc = self.report["localization"]
        self.assertGreater(loc["expected_locations"], 0)
        self.assertEqual(loc["localization_recall"], 1.0)
        self.assertEqual(self.report["verdict_accuracy"], 1.0)
        for cap, v in self.report["detection_by_capability"].items():
            self.assertEqual((v["fp"], v["fn"]), (0, 0), cap)

    def test_report_is_honest_about_rivals(self):
        self.assertIn("not run", self.report["rival_comparison"])
        md = render_benchmark_markdown(self.report)
        self.assertIn("not independent validation", md)
        self.assertIn("Rival comparison: not run", md)


if __name__ == "__main__":
    unittest.main()
