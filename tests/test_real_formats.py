import json, sys, tempfile, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from capwitness.scanner import (VERDICT_NO_REVIEW_FLAGS, VERDICT_PARSE_FAILURE,
    VERDICT_REVIEW_REQUIRED, VERDICT_UNSUPPORTED, classify_file,
    render_markdown, scan_skill_folder)
EXAMPLES = Path(__file__).resolve().parents[1] / "examples" / "real-format"

def scan_files(files):
    tmp = tempfile.TemporaryDirectory()
    root = Path(tmp.name)
    for name, content in files.items():
        p = root / name; p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content)
    return tmp, scan_skill_folder(root)

class AllowedToolsTest(unittest.TestCase):
    def test_benign_allowed_tools_example(self):
        r = scan_skill_folder(EXAMPLES / "benign-allowed-tools")
        self.assertEqual(r.verdict, VERDICT_NO_REVIEW_FLAGS)
        self.assertEqual(r.declared_capabilities, ["read_files"])
        self.assertEqual(r.undeclared_capabilities, [])
        decl = r.declarations[0]
        self.assertEqual(decl["format"], "skill_md_frontmatter")
        self.assertEqual(decl["allowed_tools"], ["Read", "Grep"])

    def test_allowed_tools_scoped_bash_and_unmapped(self):
        tmp, r = scan_files({
            "SKILL.md": "---\nname: x\nallowed-tools: Read, Bash(git status:*), "
                        "WebFetch, mcp__example__thing\n---\nBody.\n",
            "helper.py": "x = 1\n"})
        self.addCleanup(tmp.cleanup)
        self.assertEqual(set(r.declared_capabilities),
                         {"read_files", "shell_execution", "network_access"})
        self.assertEqual(r.declarations[0]["unmapped_tools"],
                         ["mcp__example__thing"])

    def test_mismatch_allowed_tools_example(self):
        r = scan_skill_folder(EXAMPLES / "mismatch-allowed-tools")
        self.assertEqual(r.verdict, VERDICT_REVIEW_REQUIRED)
        self.assertEqual(r.declared_capabilities, ["read_files"])
        self.assertTrue({"shell_execution", "network_access"}
                        .issubset(r.undeclared_capabilities))

class SkillManifestTest(unittest.TestCase):
    def test_benign_skill_json_and_yaml_examples(self):
        for name in ("benign-skill-manifest", "benign-skill-yaml"):
            with self.subTest(name=name):
                r = scan_skill_folder(EXAMPLES / name)
                self.assertEqual(r.verdict, VERDICT_NO_REVIEW_FLAGS)
                self.assertEqual(r.declared_capabilities, ["read_files"])
                self.assertEqual(r.undeclared_capabilities, [])
                self.assertTrue(r.declarations)

    def test_manifest_permissions_dict_and_allowed_tools(self):
        tmp, r = scan_files({
            "manifest.json": json.dumps({
                "name": "x",
                "permissions": {"network": True, "shell": False},
                "allowedTools": ["Write", "Read"]}),
            "helper.py": "x = 1\n"})
        self.addCleanup(tmp.cleanup)
        self.assertEqual(set(r.declared_capabilities),
                         {"network_access", "file_write", "read_files"})

    def test_invalid_server_json_is_parse_failure(self):
        tmp, r = scan_files({"server.json": "{bad", "helper.py": "x = 1\n"})
        self.addCleanup(tmp.cleanup)
        self.assertEqual(r.verdict, VERDICT_PARSE_FAILURE)
        self.assertTrue(r.parse_failures)

class ServerJsonTest(unittest.TestCase):
    def test_benign_mcp_server_declared_matches_manifest_evidence(self):
        r = scan_skill_folder(EXAMPLES / "benign-mcp-server")
        self.assertEqual(r.verdict, VERDICT_REVIEW_REQUIRED)  # declared powers still review
        self.assertTrue({"shell_execution", "package_install",
                         "environment_access"}.issubset(r.declared_capabilities))
        self.assertEqual(r.undeclared_capabilities, [])
        decl = r.declarations[0]
        self.assertEqual(decl["format"], "mcp_server_json")
        self.assertEqual(decl["packages"][0]["registry_type"], "npm")
        self.assertEqual(decl["packages"][0]["transport"], "stdio")
        self.assertEqual(decl["environment_variable_names"], ["EXAMPLE_API_KEY"])
        manifest_findings = [f for f in r.findings if f.category == "manifest"]
        self.assertTrue(manifest_findings)
        self.assertTrue(all(f.evidence_type == "manifest"
                            for f in manifest_findings))

    def test_dynamic_mcp_server_remote_plus_undeclared_dynamic(self):
        r = scan_skill_folder(EXAMPLES / "dynamic-mcp-server")
        self.assertEqual(r.verdict, VERDICT_REVIEW_REQUIRED)
        self.assertIn("network_access", r.declared_capabilities)
        self.assertIn("shell_execution", r.undeclared_capabilities)
        self.assertTrue({"dynamic_import", "dynamic_command"}
                        .issubset({w.capability for w in r.dynamic_warnings}))
        self.assertEqual(r.declarations[0]["remotes"][0]["host"],
                         "mcp.example.invalid")

    def test_mcp_servers_config_env_values_never_recorded(self):
        tmp, r = scan_files({
            "server.json": json.dumps({"mcpServers": {"demo": {
                "command": "npx", "args": ["-y", "@example/demo"],
                "env": {"SECRET_TOKEN": "do-not-record-this-value"}}}}),
            "helper.py": "x = 1\n"})
        self.addCleanup(tmp.cleanup)
        self.assertTrue({"shell_execution", "package_install",
                         "environment_access"}.issubset(r.declared_capabilities))
        blob = json.dumps(r.to_manifest())
        self.assertIn("SECRET_TOKEN", blob)
        self.assertNotIn("do-not-record-this-value", blob)

class CategorySeparationTest(unittest.TestCase):
    def test_classify_file_categories(self):
        cases = {
            "src/helper.py": "source", "SKILL.md": "source",
            "README.md": "docs", "docs/guide.md": "docs",
            "tests/test_helper.py": "tests", "helper.test.js": "tests",
            "package-lock.json": "lockfiles", "uv.lock": "lockfiles",
            ".github/workflows/ci.yml": "workflows",
            "generated/bundle.min.js": "generated",
            "dist/app.js": "generated",
            "server.json": "manifest", "package.json": "manifest",
            "config.yaml": "config", "data.txt": "other",
        }
        for rel, want in cases.items():
            with self.subTest(rel=rel):
                self.assertEqual(classify_file(Path(rel)), want)

    def test_whole_repo_categories_example(self):
        r = scan_skill_folder(EXAMPLES / "whole-repo-categories")
        # Generated bundle fetch is primary evidence -> review.
        self.assertEqual(r.verdict, VERDICT_REVIEW_REQUIRED)
        self.assertIn("network_access", r.primary_evidenced_capabilities)
        # Docs/tests/workflows evidence is secondary, separately reported.
        self.assertTrue({"network_access", "shell_execution",
                         "package_install"}
                        .issubset(r.secondary_evidenced_capabilities))
        by_cat = r.findings_by_category()
        self.assertEqual(by_cat["tests"]["capabilities"], ["shell_execution"])
        self.assertEqual(by_cat["workflows"]["capabilities"], ["package_install"])
        self.assertNotIn("lockfiles", by_cat)  # listed, never scanned
        files = r.files_by_category()
        self.assertEqual(files["lockfiles"]["files"], ["package-lock.json"])
        self.assertTrue(any(x["file"] == "package-lock.json"
                            for x in r.excluded_files))
        md = render_markdown(r)
        self.assertIn("Files and findings by category", md)
        self.assertIn("Secondary evidence (docs/tests/workflows)", md)
        cov = r.to_manifest()["coverage"]
        self.assertIn("files_by_category", cov)
        self.assertIn("findings_by_category", cov)

    def test_secondary_evidence_alone_does_not_drive_verdict(self):
        tmp, r = scan_files({
            "SKILL.md": "---\nname: x\nallowed-tools: Read\n---\nRead it.\n",
            "helper.py": "from pathlib import Path\nPath('a.txt').read_text()\n",
            "README.md": "Example: curl https://example.invalid/x\n",
            "tests/test_helper.py": "import subprocess\nsubprocess.run(['ls'])\n",
            ".github/workflows/ci.yml": "steps:\n  - run: pip install x\n",
            "package-lock.json": '{"resolved": "https://example.invalid/p.tgz"}',
        })
        self.addCleanup(tmp.cleanup)
        self.assertEqual(r.verdict, VERDICT_NO_REVIEW_FLAGS)
        self.assertEqual(r.undeclared_capabilities, [])
        self.assertTrue(r.secondary_findings)
        row = next(x for x in r.capability_table()
                   if x["capability"] == "shell_execution")
        self.assertEqual(row["status"], "secondary_evidence_only")
        self.assertEqual(row["findings"], 0)
        self.assertGreater(row["secondary_findings"], 0)

    def test_nested_skill_declaration_discovered(self):
        tmp, r = scan_files({
            "skills/demo/SKILL.md":
                "---\nname: demo\nallowed-tools: Read, Bash\n---\nBody.\n",
            "skills/demo/helper.py": "import subprocess\nsubprocess.run(['ls'])\n"})
        self.addCleanup(tmp.cleanup)
        self.assertTrue({"read_files", "shell_execution"}
                        .issubset(r.declared_capabilities))
        self.assertEqual(r.undeclared_capabilities, [])

if __name__ == "__main__":
    unittest.main()
