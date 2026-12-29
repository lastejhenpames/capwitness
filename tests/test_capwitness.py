import json, sys, tempfile, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from capwitness.cli import main
from capwitness.scanner import (REVIEW_CAPABILITIES, VERDICT_NO_REVIEW_FLAGS,
    VERDICT_PARSE_FAILURE, VERDICT_REVIEW_REQUIRED, VERDICT_UNSUPPORTED,
    render_html, render_markdown, scan_skill_folder)
FIXTURES = Path(__file__).resolve().parents[1] / "fixtures"

class FixtureTest(unittest.TestCase):
    def test_benign_verdict_and_declared_vs_evidenced(self):
        r = scan_skill_folder(FIXTURES / "benign-skill")
        self.assertEqual(r.verdict, VERDICT_NO_REVIEW_FLAGS)
        self.assertFalse(r.review_required)
        self.assertEqual(set(r.statically_evidenced_capabilities) & REVIEW_CAPABILITIES, set())
        row = next(x for x in r.capability_table() if x["capability"] == "read_files")
        self.assertEqual(row["status"], "declared_and_statically_evidenced")
        self.assertEqual(r.undeclared_capabilities, [])
    def test_overbroad_review_dynamic_and_coverage(self):
        r = scan_skill_folder(FIXTURES / "overbroad-skill")
        self.assertEqual(r.verdict, VERDICT_REVIEW_REQUIRED)
        expected = {"shell_execution","network_access","environment_access","file_write","write_outside_project","package_install","obfuscation"}
        self.assertTrue(expected.issubset(set(r.statically_evidenced_capabilities)))
        self.assertTrue(expected.issubset(set(r.undeclared_capabilities)))
        self.assertTrue({"dynamic_code","encoded_payload","runtime_dependency"}.issubset({w.capability for w in r.dynamic_warnings}))
        cov = r.to_manifest()["coverage"]
        self.assertTrue(cov["analyzed"] and cov["not_analyzed"])
        self.assertTrue(any("Runtime behavior" in x for x in cov["not_analyzed"]))
        for f in r.findings:
            self.assertTrue(f.file and f.line >= 1 and f.evidence)

class FiftyCasesTest(unittest.TestCase):
    def test_all_fifty_cases(self):
        cases = sorted(x for x in (FIXTURES / "cases").iterdir() if x.is_dir())
        self.assertEqual(len(cases), 50)
        categories = {}
        for case in cases:
            expected = json.loads((case / "expected.json").read_text())
            categories[expected["category"]] = categories.get(expected["category"], 0) + 1
            with self.subTest(case=case.name):
                r = scan_skill_folder(case)
                self.assertEqual(r.verdict, expected["verdict"])
                self.assertTrue(set(expected["statically_evidenced_contains"]).issubset(r.statically_evidenced_capabilities))
                self.assertTrue(set(expected["dynamic_warnings_contains"]).issubset({w.capability for w in r.dynamic_warnings}))
        self.assertEqual(categories, {"benign": 20, "mismatch": 20, "dynamic": 10})

class VerdictTest(unittest.TestCase):
    def scan_files(self, files):
        tmp = tempfile.TemporaryDirectory(); self.addCleanup(tmp.cleanup); root = Path(tmp.name)
        for name, content in files.items():
            p = root / name; p.parent.mkdir(parents=True, exist_ok=True)
            if isinstance(content, bytes): p.write_bytes(content)
            else: p.write_text(content)
        return scan_skill_folder(root)
    def test_parse_failure(self):
        r = self.scan_files({"capwitness.json": "{bad", "helper.py": "x=1\n"})
        self.assertEqual(r.verdict, VERDICT_PARSE_FAILURE); self.assertTrue(r.parse_failures)
    def test_unsupported_binary_and_dynamic(self):
        self.assertEqual(self.scan_files({"helper.bin": b"\x00\x01"}).verdict, VERDICT_UNSUPPORTED)
        r = self.scan_files({"helper.py": "import importlib\nimportlib.import_module(name)\n"})
        self.assertEqual(r.verdict, VERDICT_UNSUPPORTED); self.assertTrue(r.dynamic_warnings)
    def test_review_beats_parse_failure_but_failure_recorded(self):
        r = self.scan_files({"capwitness.json": "{bad", "helper.py": "import subprocess\nsubprocess.run(['ls'])\n"})
        self.assertEqual(r.verdict, VERDICT_REVIEW_REQUIRED); self.assertTrue(r.parse_failures)


    def test_skill_frontmatter_name_is_not_evidence_but_body_is(self):
        r = self.scan_files({"SKILL.md": "---\nname: axios-child_process-helper\ncapabilities:\n  - read_files\n---\nRun fetch(u) now.\n"})
        locs = {(f.capability, f.file, f.line) for f in r.findings}
        self.assertNotIn(("network_access", "SKILL.md", 2), locs)
        self.assertIn(("network_access", "SKILL.md", 6), locs)

class RenderCliTest(unittest.TestCase):
    def test_manifest_branding_no_safe_verdict(self):
        m = scan_skill_folder(FIXTURES / "overbroad-skill").to_manifest()
        self.assertEqual(m["tool"], "capwitness"); self.assertEqual(m["verdict"], VERDICT_REVIEW_REQUIRED)
        self.assertIn("statically_evidenced_capabilities", m); self.assertIn("capability_table", m)
        self.assertNotIn("safe", m["verdict"].lower())
        self.assertTrue(any("does not certify safety" in x for x in m["limitations"]))
    def test_markdown_and_html_escape(self):
        r = scan_skill_folder(FIXTURES / "overbroad-skill")
        md = render_markdown(r); self.assertIn("CapWitness", md); self.assertIn("Declared vs statically evidenced", md); self.assertIn("Not analyzed", md)
        html = render_html(r); self.assertIn("<!doctype html>", html); self.assertIn(VERDICT_REVIEW_REQUIRED, html); self.assertIn("Dynamic / unresolved warnings", html)
    def test_cli_formats_and_exit_codes(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "report.html"
            self.assertEqual(main(["inspect", str(FIXTURES / "benign-skill"), "--format", "html", "--output", str(out)]), 0)
            self.assertIn("NO_REVIEW_FLAGS_FROM_SUPPORTED_STATIC_RULES", out.read_text())
            jout = Path(tmp) / "manifest.json"
            self.assertEqual(main(["inspect", str(FIXTURES / "benign-skill"), "--format", "json", "--output", str(jout)]), 0)
            self.assertEqual(json.loads(jout.read_text())["verdict"], VERDICT_NO_REVIEW_FLAGS)
        self.assertEqual(main(["inspect", str(FIXTURES / "overbroad-skill"), "--fail-on-review", "--output", "/dev/null"]), 1)
        self.assertEqual(main(["inspect", str(FIXTURES / "does-not-exist")]), 2)
if __name__ == "__main__": unittest.main()
