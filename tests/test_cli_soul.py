"""CLI surface tests: version, demo, explain, bare path, report-dir."""
import contextlib
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from capwitness import __version__  # noqa: E402
from capwitness.cli import main  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "fixtures"


def run(argv):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = main(argv)
    return code, out.getvalue(), err.getvalue()


class CliSoulTest(unittest.TestCase):
    def test_bare_command_prints_help_exit_0(self):
        code, out, _ = run([])
        self.assertEqual(code, 0)
        self.assertIn("capwitness demo", out)
        self.assertIn("not a safety certification", out)

    def test_version_flag(self):
        with self.assertRaises(SystemExit) as ctx:
            with contextlib.redirect_stdout(io.StringIO()) as out:
                main(["--version"])
        self.assertEqual(ctx.exception.code, 0)
        self.assertIn(__version__, out.getvalue())

    def test_demo_real_output(self):
        code, out, _ = run(["demo"])
        self.assertEqual(code, 0)
        self.assertIn("Verdict: REVIEW_REQUIRED", out)
        self.assertIn("Declared: read_files", out)
        self.assertIn("shell_execution  install.py:12", out)
        self.assertIn("This is not a safety certification.", out)
        self.assertLessEqual(len(out.strip().splitlines()), 15)

    def test_demo_json_is_real_manifest(self):
        code, out, _ = run(["demo", "--format", "json"])
        self.assertEqual(code, 0)
        data = json.loads(out)
        self.assertEqual(data["verdict"], "REVIEW_REQUIRED")
        self.assertEqual(data["target"], "demo-skill")
        self.assertIn("shell_execution", data["undeclared_capabilities"])

    def test_explain_known_and_unknown(self):
        code, out, _ = run(["explain", "NO_REVIEW_FLAGS_FROM_SUPPORTED_STATIC_RULES"])
        self.assertEqual(code, 0)
        self.assertIn("not a safety certification", out)
        code, _, err = run(["explain", "nope"])
        self.assertEqual(code, 2)
        self.assertIn("unknown code", err)

    def test_bare_path_shorthand_and_summary(self):
        code, out, _ = run([str(FIXTURES / "overbroad-skill"), "--summary"])
        self.assertEqual(code, 0)
        self.assertIn("Verdict: REVIEW_REQUIRED", out)

    def test_report_dir_single_scan_writes_three_formats(self):
        with tempfile.TemporaryDirectory() as tmp:
            report_dir = Path(tmp) / "report"
            code, out, _ = run(["inspect", str(FIXTURES / "overbroad-skill"),
                                "--report-dir", str(report_dir)])
            self.assertEqual(code, 0)
            for name in ("capwitness.md", "capwitness.json", "capwitness.html"):
                self.assertTrue((report_dir / name).is_file(), name)
            data = json.loads((report_dir / "capwitness.json").read_text())
            self.assertEqual(data["verdict"], "REVIEW_REQUIRED")
            self.assertIn("Reports written to", out)

    def test_usage_error_exit_2(self):
        with self.assertRaises(SystemExit) as ctx:
            with contextlib.redirect_stderr(io.StringIO()):
                main(["inspect"])
        self.assertEqual(ctx.exception.code, 2)


if __name__ == "__main__":
    unittest.main()
