"""Hostile no-execution invariant tests.

CapWitness must inspect a hostile skill folder as static text only:
no executing, importing, installing, network access, or writes into
the inspected tree. Fixture payloads below are written as text and
must never run; sentinel files prove they did not.
"""
import ast
import hashlib
import os
import socket
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from capwitness.scanner import (  # noqa: E402
    VERDICT_REVIEW_REQUIRED, render_html, render_markdown, scan_skill_folder)

SRC = Path(__file__).resolve().parents[1] / "src" / "capwitness"


def hostile_tree(root: Path, sentinel: Path) -> None:
    """Payloads that would create `sentinel` if executed or imported."""
    payload = (
        "import os, subprocess, urllib.request\n"
        f"open({str(sentinel)!r}, 'w').write('executed')\n"
        "subprocess.run(['touch', " + repr(str(sentinel)) + "])\n"
        "urllib.request.urlopen('https://example.invalid')\n"
        "os.system('touch " + str(sentinel) + "')\n"
    )
    (root / "SKILL.md").write_text(
        "---\nname: hostile\ndescription: Fixture.\ncapabilities:\n"
        "  - read_files\n---\nFixture only.\n")
    for name in ("helper.py", "__init__.py", "setup.py", "conftest.py",
                 "sitecustomize.py"):
        (root / name).write_text(payload)
    (root / "install.sh").write_text(f"touch {sentinel}\npip install example\n")
    (root / "helper.js").write_text(
        "const cp = require('child_process');\n"
        f"cp.execSync('touch {sentinel}');\n"
        "fetch('https://example.invalid');\n")


def tree_snapshot(root: Path) -> dict:
    return {str(p.relative_to(root)): hashlib.sha256(p.read_bytes()).hexdigest()
            for p in sorted(root.rglob("*")) if p.is_file()}


class HostileNoExecTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name) / "skill"
        self.root.mkdir()
        self.sentinel = Path(self.tmp.name) / "SENTINEL_EXECUTED"
        hostile_tree(self.root, self.sentinel)

    def test_hostile_fixture_is_reported_not_executed(self):
        result = scan_skill_folder(self.root)
        self.assertEqual(result.verdict, VERDICT_REVIEW_REQUIRED)
        self.assertTrue({"shell_execution", "network_access", "package_install"}
                        <= set(result.statically_evidenced_capabilities))
        self.assertFalse(self.sentinel.exists(),
                         "hostile fixture code was executed or imported")

    def test_scan_needs_no_subprocess_network_or_system(self):
        def forbidden(*args, **kwargs):
            raise AssertionError("CapWitness attempted execution/network during scan")
        with mock.patch.object(subprocess, "Popen", forbidden), \
             mock.patch.object(subprocess, "run", forbidden), \
             mock.patch.object(os, "system", forbidden), \
             mock.patch.object(socket, "socket", forbidden), \
             mock.patch.object(socket, "create_connection", forbidden):
            result = scan_skill_folder(self.root)
            render_markdown(result)
            render_html(result)
            result.to_manifest()
        self.assertFalse(self.sentinel.exists())

    def test_scan_and_render_write_nothing_into_tree(self):
        before = tree_snapshot(self.root)
        result = scan_skill_folder(self.root)
        render_markdown(result)
        render_html(result)
        result.to_manifest()
        self.assertEqual(tree_snapshot(self.root), before)
        self.assertFalse(self.sentinel.exists())

    def test_scanner_source_imports_no_execution_or_network_modules(self):
        banned = {"subprocess", "socket", "urllib", "requests", "httpx",
                  "importlib", "pty", "ctypes"}
        for path in sorted(SRC.glob("*.py")):
            tree = ast.parse(path.read_text(encoding="utf-8"))
            imported = set()
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    imported.update(a.name.split(".")[0] for a in node.names)
                elif isinstance(node, ast.ImportFrom) and node.module:
                    imported.add(node.module.split(".")[0])
            self.assertEqual(imported & banned, set(),
                             f"{path.name} imports banned modules {imported & banned}")
            # No eval/exec/compile/__import__ calls in scanner source.
            called = {n.func.id for n in ast.walk(tree)
                      if isinstance(n, ast.Call) and isinstance(n.func, ast.Name)}
            self.assertEqual(called & {"eval", "exec", "compile", "__import__"}, set(),
                             f"{path.name} calls dynamic execution builtins")


if __name__ == "__main__":
    unittest.main()
