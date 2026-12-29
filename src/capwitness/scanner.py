"""CapWitness static capability evidence scanner.

CapWitness only reads files as text. It never executes, imports, installs,
or fetches anything from the folder it inspects. It reports declared
capabilities beside statically evidenced capabilities, explicit analysis
coverage, dynamic/unresolved warnings, and limitations. It never labels a
skill safe, trusted, approved, or malicious.

Declarations are parsed from real formats: MCP ``server.json`` manifests,
``allowed-tools`` frontmatter, and machine-readable skill manifests
(``skill.json``/``skill.yaml``/``manifest.json``/``capwitness.json``).
Findings are separated by file category (source, docs, tests, lockfiles,
workflows, generated, manifest, config, other); only primary categories
drive the verdict, secondary evidence is reported separately so whole-repo
counts are not inflated by documentation or test code.
"""
from __future__ import annotations

import hashlib
import html
import json
import re
from dataclasses import dataclass, field
from pathlib import Path

SCHEMA_VERSION = "0.3"
TOOL_NAME = "capwitness"
TOOL_VERSION = "0.1.0a1"

VERDICT_REVIEW_REQUIRED = "REVIEW_REQUIRED"
VERDICT_NO_REVIEW_FLAGS = "NO_REVIEW_FLAGS_FROM_SUPPORTED_STATIC_RULES"
VERDICT_UNSUPPORTED = "UNSUPPORTED_OR_INCOMPLETE_ANALYSIS"
VERDICT_PARSE_FAILURE = "PARSE_FAILURE"

TEXT_SUFFIXES = {
    ".py", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".sh", ".bash", ".zsh",
    ".md", ".txt", ".json", ".yaml", ".yml", ".toml", ".rb", ".pl", ".ps1",
    ".rst", ".ini", ".cfg", ".env", ".lock",
}
# Vendor/VCS/cache trees are excluded (not "unsupported"): their behavior is
# dependency behavior, listed in coverage but not evidence-scanned.
SKIP_DIRS = {".git", "__pycache__", "node_modules", ".venv", "venv", ".tox", ".mypy_cache"}
METADATA_FILENAMES = {"expected.json"}
MAX_FILE_BYTES = 1_000_000

REVIEW_CAPABILITIES = {
    "shell_execution", "network_access", "environment_access", "file_write",
    "write_outside_project", "package_install", "obfuscation",
}
CAPABILITY_LABELS = {
    "read_files": "Read local files",
    "shell_execution": "Execute shell commands",
    "network_access": "Make network requests",
    "environment_access": "Read environment variables",
    "file_write": "Write files",
    "write_outside_project": "Write outside the project directory",
    "package_install": "Install packages",
    "obfuscation": "Obfuscated or dynamically executed code",
}

# File categories. Primary categories drive the verdict; secondary
# categories (docs/tests/workflows) are reported but do not alone trigger
# REVIEW_REQUIRED, and lockfiles are never evidence-scanned.
PRIMARY_CATEGORIES = {"source", "generated", "manifest", "config", "other"}
SECONDARY_CATEGORIES = {"docs", "tests", "workflows"}
ALL_CATEGORIES = ["source", "manifest", "config", "generated", "other",
                  "docs", "tests", "workflows", "lockfiles"]

LOCKFILE_NAMES = {
    "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "pnpm-lock.yml",
    "cargo.lock", "poetry.lock", "uv.lock", "pipfile.lock", "go.sum",
    "composer.lock", "gemfile.lock", "flake.lock", "bun.lockb",
    "deno.lock", "mix.lock", "pubspec.lock",
}
MANIFEST_NAMES = {
    "server.json", "skill.json", "skill.yaml", "skill.yml", "manifest.json",
    "capwitness.json", "trustlock.json", "package.json", "pyproject.toml",
    "cargo.toml", "go.mod", "requirements.txt", "pipfile", "gemfile",
    "composer.json", "plugin.json",
}
# Pure declaration manifests: parsed for declarations, not evidence-scanned
# (their capability strings are declarations, not behavior). server.json
# additionally yields manifest-evidenced findings for packages/remotes/env.
DECLARATION_MANIFEST_NAMES = {
    "server.json", "skill.json", "skill.yaml", "skill.yml", "manifest.json",
    "capwitness.json", "trustlock.json",
}
DOC_NAMES = {"readme", "changelog", "contributing", "code_of_conduct",
             "security", "license", "licence", "notice", "authors", "history"}
INSTRUCTION_NAMES = {"skill.md", "agents.md", "claude.md", "gemini.md"}
SOURCE_SUFFIXES = {".py", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".sh",
                   ".bash", ".zsh", ".rb", ".pl", ".ps1"}
CONFIG_SUFFIXES = {".json", ".yaml", ".yml", ".toml", ".ini", ".cfg", ".env"}


def classify_file(rel_path: Path) -> str:
    """Classify a relative path into a coverage/evidence category."""
    parts = [p.lower() for p in rel_path.parts]
    name = parts[-1]
    stem = Path(name).stem
    suffix = Path(name).suffix
    if (".github" in parts and "workflows" in parts) or name in {
            ".gitlab-ci.yml", ".gitlab-ci.yaml", "azure-pipelines.yml",
            "azure-pipelines.yaml", ".travis.yml", "appveyor.yml"} \
            or ".circleci" in parts:
        return "workflows"
    if name in LOCKFILE_NAMES or suffix == ".lock":
        return "lockfiles"
    if any(p in {"tests", "test", "__tests__", "spec", "specs", "fixtures",
                 "testdata", "e2e"} for p in parts[:-1]) \
            or name == "conftest.py" or stem.startswith("test_") \
            or stem.endswith(("_test", ".test", ".spec")):
        return "tests"
    if any(p in {"generated", "__generated__", "gen", "dist", "build"}
           for p in parts[:-1]) \
            or ".min." in name or name.endswith((".pb.go", "_pb2.py")) \
            or ".generated." in name:
        return "generated"
    if name in INSTRUCTION_NAMES:
        return "source"
    if any(p in {"docs", "doc", "documentation", "examples", "example"}
           for p in parts[:-1]) \
            or stem in DOC_NAMES or suffix in {".rst", ".md"}:
        return "docs"
    if name in MANIFEST_NAMES:
        return "manifest"
    if suffix in SOURCE_SUFFIXES or name in {"dockerfile", "makefile"}:
        return "source"
    if suffix in CONFIG_SUFFIXES or name.startswith(".env"):
        return "config"
    return "other"


@dataclass(frozen=True)
class Rule:
    capability: str
    pattern: re.Pattern
    message: str
    confidence: str = "high"

def _rule(capability: str, pattern: str, message: str, confidence: str = "high") -> Rule:
    return Rule(capability, re.compile(pattern), message, confidence)

RULES: list[Rule] = [
    _rule("shell_execution", r"\bsubprocess\.(run|Popen|call|check_output|check_call)\b", "subprocess execution"),
    _rule("shell_execution", r"\bos\.(system|popen|exec[lvp]*)\s*\(", "os shell/exec call"),
    _rule("shell_execution", r"shell\s*=\s*True", "shell=True"),
    _rule("shell_execution", r"\bchild_process\b|\bexecSync\s*\(|\bspawnSync\s*\(", "Node child process"),
    _rule("shell_execution", r"\b(bash|sh|zsh)\s+-c\b", "shell -c invocation"),
    _rule("network_access", r"\b(requests|httpx)\.(get|post|put|patch|delete|request|Session)\b", "HTTP client call"),
    _rule("network_access", r"\burllib\.request\b|\burlopen\s*\(", "urllib request"),
    _rule("network_access", r"\bsocket\.(socket|create_connection)\b", "raw socket"),
    _rule("network_access", r"\bfetch\s*\(|\baxios\b", "fetch/axios call"),
    _rule("network_access", r"\b(curl|wget)\s+(-|\S)", "curl/wget invocation"),
    _rule("network_access", r"https?://[^\s\"'<>]+", "URL literal (potential network target)", "medium"),
    _rule("environment_access", r"\bos\.environ\b|\bos\.getenv\s*\(", "os environment read"),
    _rule("environment_access", r"\bprocess\.env\b", "process.env read"),
    _rule("environment_access", r"\bgetenv\s*\(", "getenv call"),
    _rule("file_write", r"\.write_text\s*\(|\.write_bytes\s*\(", "path write"),
    _rule("file_write", r"\bopen\s*\([^)]*['\"][wax][bt+]*['\"]", "open for writing"),
    _rule("file_write", r"\bfs\.(writeFile|appendFile|createWriteStream)\b", "fs write"),
    _rule("file_write", r"\bshutil\.(copy|copy2|move|rmtree)\b|\bos\.(remove|unlink|rename)\s*\(", "file move/delete"),
    _rule("write_outside_project", r"Path\.home\s*\(\)|os\.path\.expanduser|expanduser\s*\(", "home-directory path construction", "medium"),
    _rule("write_outside_project", r"['\"](~|\.\./|/etc/|/usr/|/var/|/tmp/)", "path outside project directory", "medium"),
    _rule("package_install", r"\b(pip|pip3|uv)\s+(install|add)\b", "pip/uv install"),
    _rule("package_install", r"['\"](pip|pip3|uv|npm|yarn|pnpm)['\"]\s*,\s*['\"](install|add)['\"]", "package install argument list"),
    _rule("package_install", r"\b(npm|yarn|pnpm|bun)\s+(install|add|i)\b", "JS package install"),
    _rule("package_install", r"\b(apt-get|apt|brew|dnf|yum|pacman)\s+install\b", "system package install"),
    _rule("package_install", r"\bgem\s+install\b|\bcargo\s+install\b|\bgo\s+install\b", "package install"),
    _rule("obfuscation", r"\bbase64\.b64decode\b|\batob\s*\(", "base64 decoding"),
    _rule("obfuscation", r"\bcodecs\.decode\b.*rot_?13|\brot13\b", "rot13 decoding"),
    _rule("obfuscation", r"(?<![\w.])(eval|exec)\s*\(", "eval/exec of dynamic code"),
    _rule("obfuscation", r"\bnew\s+Function\s*\(", "dynamic Function constructor"),
    _rule("obfuscation", r"['\"][A-Za-z0-9+/=]{80,}['\"]", "long encoded-looking string literal", "medium"),
    _rule("obfuscation", r"(\\x[0-9a-fA-F]{2}){8,}", "dense hex escape sequence", "medium"),
    _rule("read_files", r"\.read_text\s*\(|\.read_bytes\s*\(", "path read"),
    _rule("read_files", r"\bfs\.(readFile|createReadStream)\b", "fs read"),
    _rule("read_files", r"\bopen\s*\([^)]*['\"]r[bt+]*['\"]", "open for reading"),
]

# Dynamic/unresolved constructs: static rules cannot settle what these do.
DYNAMIC_RULES: list[Rule] = [
    _rule("dynamic_import", r"\b__import__\s*\(|\bimportlib\.import_module\s*\(", "dynamic import; target may be constructed at runtime"),
    _rule("dynamic_import", r"\bimport\s*\([^'\")]*\)", "dynamic import expression"),
    _rule("dynamic_dispatch", r"\bgetattr\s*\([^,]+,\s*[^'\")]", "dynamic attribute dispatch"),
    _rule("dynamic_command", r"\bsubprocess\.(run|Popen|call)\s*\(\s*[A-Za-z_][\w.]*\s*[,)]", "command supplied by variable; contents unresolved"),
    _rule("dynamic_command", r"\bos\.system\s*\(\s*[A-Za-z_][\w.]*\s*\)", "shell command supplied by variable; contents unresolved"),
    _rule("dynamic_code", r"(?<![\w.])(eval|exec)\s*\(", "dynamic code execution; payload unresolved"),
    _rule("dynamic_code", r"\bnew\s+Function\s*\(", "dynamic Function constructor; payload unresolved"),
    _rule("encoded_payload", r"\bbase64\.b64decode\b|\batob\s*\(", "encoded payload decoded at runtime"),
    _rule("plugin_loading", r"\bentry_points\s*\(|\bload_entry_point\b|\bplugin", "possible plugin/entry-point loading", "medium"),
    _rule("runtime_dependency", r"\b(pip|npm|yarn|pnpm|uv)\s+(install|add)\b", "dependency may be fetched at runtime; its behavior is not analyzed"),
    _rule("runtime_dependency", r"['\"](pip|pip3|uv|npm|yarn|pnpm)['\"]\s*,\s*['\"](install|add)['\"]", "dependency may be fetched at runtime; its behavior is not analyzed"),
]


# ---------------------------------------------------------------------------
# Declaration parsing: server.json, allowed-tools, skill manifests
# ---------------------------------------------------------------------------

def _norm_key(value: str) -> str:
    return re.sub(r"[^a-z0-9]", "", value.lower())

_CAPABILITY_ALIASES = {
    "readfiles": "read_files", "read": "read_files", "fileread": "read_files",
    "filesystemread": "read_files", "readonly": "read_files",
    "shellexecution": "shell_execution", "shell": "shell_execution",
    "execute": "shell_execution", "execution": "shell_execution",
    "commandexecution": "shell_execution", "subprocess": "shell_execution",
    "networkaccess": "network_access", "network": "network_access",
    "internet": "network_access", "http": "network_access",
    "environmentaccess": "environment_access", "environment": "environment_access",
    "env": "environment_access", "envvars": "environment_access",
    "filewrite": "file_write", "writefiles": "file_write", "write": "file_write",
    "filesystemwrite": "file_write",
    "writeoutsideproject": "write_outside_project",
    "packageinstall": "package_install", "install": "package_install",
    "packageinstallation": "package_install",
    "obfuscation": "obfuscation", "obfuscated": "obfuscation",
}
for _cap in CAPABILITY_LABELS:
    _CAPABILITY_ALIASES.setdefault(_norm_key(_cap), _cap)

# Agent tool names (Claude Code style allowed-tools and friends) mapped to
# the capabilities granting that tool implies. Unknown tools are recorded
# as unmapped, never silently dropped.
_TOOL_CAPABILITIES = {
    "read": "read_files", "grep": "read_files", "glob": "read_files",
    "ls": "read_files", "view": "read_files", "cat": "read_files",
    "search": "read_files", "find": "read_files",
    "write": "file_write", "edit": "file_write", "multiedit": "file_write",
    "notebookedit": "file_write", "createfile": "file_write",
    "bash": "shell_execution", "shell": "shell_execution",
    "terminal": "shell_execution", "exec": "shell_execution",
    "runcommand": "shell_execution", "powershell": "shell_execution",
    "webfetch": "network_access", "websearch": "network_access",
    "fetch": "network_access", "browser": "network_access",
    "http": "network_access", "curl": "network_access",
    "getenv": "environment_access", "environment": "environment_access",
}


def _capabilities_from_value(value, failures: list[dict], source: str) -> set[str]:
    """Extract declared capabilities from a list/dict/str manifest value."""
    caps: set[str] = set()
    if value is None:
        return caps
    if isinstance(value, str):
        value = [v for v in re.split(r"[,\s]+", value) if v]
    if isinstance(value, dict):
        for key, val in value.items():
            if val is False or val is None:
                continue
            cap = _CAPABILITY_ALIASES.get(_norm_key(str(key)))
            if cap:
                caps.add(cap)
        return caps
    if isinstance(value, list):
        for entry in value:
            if isinstance(entry, str):
                cap = _CAPABILITY_ALIASES.get(_norm_key(entry))
                if cap:
                    caps.add(cap)
            elif isinstance(entry, dict):
                # e.g. {"read_files": {"paths": ["./src/**"]}} or
                # {"name": "shell_execution", ...}
                name = entry.get("name") or entry.get("capability")
                if isinstance(name, str):
                    cap = _CAPABILITY_ALIASES.get(_norm_key(name))
                    if cap:
                        caps.add(cap)
                caps |= _capabilities_from_value(entry, failures, source)
            else:
                failures.append({"file": source,
                                 "error": "capability entry is not a string or object"})
        return caps
    failures.append({"file": source, "error": "capabilities must be a list or object"})
    return caps


def _tools_from_value(value) -> list[str]:
    """Normalize an allowed-tools value to a list of tool spec strings."""
    if value is None:
        return []
    if isinstance(value, str):
        # "Read, Grep, Bash(git status:*)" — commas inside () are kept.
        tools, depth, current = [], 0, ""
        for ch in value:
            if ch == "(":
                depth += 1
            elif ch == ")":
                depth = max(0, depth - 1)
            if ch == "," and depth == 0:
                tools.append(current.strip()); current = ""
            else:
                current += ch
        if current.strip():
            tools.append(current.strip())
        return [t for t in tools if t]
    if isinstance(value, list):
        return [str(t).strip() for t in value if str(t).strip()]
    return [str(value)]


def _capabilities_from_tools(tools: list[str]) -> tuple[set[str], list[str]]:
    caps: set[str] = set(); unmapped: list[str] = []
    for tool in tools:
        base = tool.split("(", 1)[0].strip()
        cap = _TOOL_CAPABILITIES.get(_norm_key(base)) \
            or _CAPABILITY_ALIASES.get(_norm_key(base))
        if cap:
            caps.add(cap)
        else:
            unmapped.append(tool)
    return caps, unmapped


def _parse_simple_yaml(text: str) -> dict:
    """Tiny YAML subset: top-level scalars, inline/block lists, one level
    of nested mapping. Enough for skill.yaml and SKILL.md frontmatter;
    anything richer is ignored rather than guessed."""
    data: dict = {}
    current_key: str | None = None
    for raw in text.splitlines():
        if not raw.strip() or raw.lstrip().startswith("#"):
            continue
        indent = len(raw) - len(raw.lstrip())
        line = raw.strip()
        if indent == 0 and ":" in line and not line.startswith("- "):
            key, _, rest = line.partition(":")
            current_key = key.strip().strip("\"'")
            rest = rest.strip()
            if rest.startswith("[") and rest.endswith("]"):
                inner = rest[1:-1].strip()
                data[current_key] = [v.strip().strip("\"'")
                                     for v in inner.split(",") if v.strip()]
            elif rest:
                data[current_key] = rest.strip("\"'")
            else:
                data[current_key] = []  # block list or nested map follows
        elif current_key is not None and line.startswith("- "):
            if not isinstance(data.get(current_key), list):
                data[current_key] = []
            data[current_key].append(line[2:].strip().strip("\"'"))
        elif current_key is not None and indent > 0 and ":" in line:
            if not isinstance(data.get(current_key), dict):
                data[current_key] = {}
            key, _, rest = line.partition(":")
            rest = rest.strip()
            data[current_key][key.strip().strip("\"'")] = \
                True if rest.lower() in {"true", "yes", ""} else \
                False if rest.lower() in {"false", "no"} else rest.strip("\"'")
    return data


def _line_of(lines: list[str], needle: str) -> int:
    for idx, line in enumerate(lines, start=1):
        if needle in line:
            return idx
    return 1


@dataclass
class Finding:
    capability: str
    file: str
    line: int
    evidence: str
    message: str
    confidence: str = "high"
    evidence_type: str = "static"
    category: str = "source"
    def to_dict(self) -> dict:
        return {"capability": self.capability, "file": self.file, "line": self.line,
                "evidence": self.evidence, "message": self.message,
                "confidence": self.confidence, "evidence_type": self.evidence_type,
                "category": self.category}


@dataclass
class ScanResult:
    target: str
    files_scanned: int
    declared_capabilities: list[str]
    findings: list[Finding] = field(default_factory=list)
    dynamic_warnings: list[Finding] = field(default_factory=list)
    analyzed_files: list[str] = field(default_factory=list)
    unsupported_files: list[dict] = field(default_factory=list)
    excluded_files: list[dict] = field(default_factory=list)
    parse_failures: list[dict] = field(default_factory=list)
    declaration_sources: list[str] = field(default_factory=list)
    source_hash: str = ""
    declarations: list[dict] = field(default_factory=list)
    file_categories: dict[str, str] = field(default_factory=dict)

    @property
    def observed_capabilities(self) -> list[str]:
        """Backward-compatible alias; precise term is statically evidenced."""
        return self.statically_evidenced_capabilities
    @property
    def statically_evidenced_capabilities(self) -> list[str]:
        return sorted({f.capability for f in self.findings})
    @property
    def primary_findings(self) -> list[Finding]:
        return [f for f in self.findings if f.category in PRIMARY_CATEGORIES]
    @property
    def secondary_findings(self) -> list[Finding]:
        return [f for f in self.findings if f.category in SECONDARY_CATEGORIES]
    @property
    def primary_evidenced_capabilities(self) -> list[str]:
        return sorted({f.capability for f in self.primary_findings})
    @property
    def secondary_evidenced_capabilities(self) -> list[str]:
        return sorted({f.capability for f in self.secondary_findings})
    @property
    def undeclared_capabilities(self) -> list[str]:
        return sorted(set(self.primary_evidenced_capabilities)
                      - set(self.declared_capabilities))
    @property
    def declared_not_evidenced_capabilities(self) -> list[str]:
        return sorted(set(self.declared_capabilities)
                      - set(self.primary_evidenced_capabilities))
    @property
    def review_required(self) -> bool:
        return self.verdict == VERDICT_REVIEW_REQUIRED
    @property
    def verdict(self) -> str:
        # Only primary-category evidence (source/generated/manifest/
        # config/other) drives the verdict; docs/tests/workflows findings
        # are secondary evidence, reported separately.
        if set(self.primary_evidenced_capabilities) & REVIEW_CAPABILITIES:
            return VERDICT_REVIEW_REQUIRED
        if self.parse_failures:
            return VERDICT_PARSE_FAILURE
        primary_unsupported = [u for u in self.unsupported_files
                               if u.get("category", "other") in PRIMARY_CATEGORIES]
        primary_warnings = [w for w in self.dynamic_warnings
                            if w.category in PRIMARY_CATEGORIES]
        if primary_unsupported or primary_warnings or self.files_scanned == 0:
            return VERDICT_UNSUPPORTED
        return VERDICT_NO_REVIEW_FLAGS

    def files_by_category(self) -> dict:
        grouped: dict[str, list[str]] = {c: [] for c in ALL_CATEGORIES}
        for rel, cat in sorted(self.file_categories.items()):
            grouped.setdefault(cat, []).append(rel)
        return {cat: {"count": len(files), "files": files}
                for cat, files in grouped.items() if files}

    def findings_by_category(self) -> dict:
        grouped: dict[str, dict] = {}
        for f in self.findings:
            entry = grouped.setdefault(f.category, {"findings": 0, "capabilities": set()})
            entry["findings"] += 1
            entry["capabilities"].add(f.capability)
        return {cat: {"findings": e["findings"],
                      "capabilities": sorted(e["capabilities"])}
                for cat, e in sorted(grouped.items())}

    def coverage(self) -> dict:
        suffixes = sorted({Path(f).suffix.lower() or "(no suffix)"
                           for f in self.analyzed_files})
        return {
            "analyzed": [
                f"{self.files_scanned} supported text file(s) as static text",
                "Declarations from server.json (MCP), allowed-tools, "
                "skill.json/skill.yaml/manifest.json, capwitness.json/"
                "and SKILL.md frontmatter when present",
                "Shell, network, environment, file-write, install, "
                "obfuscation, and read patterns in supported rules",
                "File:line evidence separated by category: source, "
                "manifest, config, generated, and other are primary; "
                "docs, tests, and workflows are secondary evidence; "
                "lockfiles are listed but never evidence-scanned",
            ],
            "analyzed_file_types": suffixes,
            "analyzed_files": self.analyzed_files,
            "files_by_category": self.files_by_category(),
            "findings_by_category": self.findings_by_category(),
            "primary_categories": sorted(PRIMARY_CATEGORIES),
            "secondary_categories": sorted(SECONDARY_CATEGORIES),
            "not_analyzed": [
                "Runtime behavior (nothing was executed, imported, installed, or fetched)",
                "Dynamically generated code and runtime-constructed commands/imports",
                "Native binaries and unsupported file types",
                "Dependencies fetched at runtime and transitive dependency behavior",
                "Prompt-level instructions that may cause a host agent to exfiltrate or act",
                "Host permissions, sandbox policy, and MCP server behavior outside scanned files",
                "Whether declared intent is honest or complete",
                "Lockfile contents (listed by category, not evidence-scanned)",
                "Vendor/VCS/cache directories (node_modules, .venv, .git) listed as excluded",
            ],
            "unsupported_files": self.unsupported_files,
            "excluded_files": self.excluded_files,
            "parse_failures": self.parse_failures,
        }

    def capability_table(self) -> list[dict]:
        primary: dict[str, int] = {}
        secondary: dict[str, int] = {}
        for f in self.findings:
            sink = primary if f.category in PRIMARY_CATEGORIES else secondary
            sink[f.capability] = sink.get(f.capability, 0) + 1
        caps = sorted(set(CAPABILITY_LABELS) | set(self.declared_capabilities)
                      | set(primary) | set(secondary))
        rows = []
        for cap in caps:
            declared = cap in self.declared_capabilities
            evidenced = cap in primary
            if declared and evidenced:
                status = "declared_and_statically_evidenced"
            elif evidenced:
                status = "statically_evidenced_undeclared"
            elif declared:
                status = "declared_not_statically_evidenced"
            elif cap in secondary:
                status = "secondary_evidence_only"
            else:
                status = "neither_declared_nor_statically_evidenced"
            rows.append({"capability": cap, "label": CAPABILITY_LABELS.get(cap, cap),
                         "declared": declared, "statically_evidenced": evidenced,
                         "status": status, "findings": primary.get(cap, 0),
                         "secondary_findings": secondary.get(cap, 0)})
        return rows

    def to_manifest(self) -> dict:
        evidenced = [
            {"capability": r["capability"], "label": r["label"],
             "findings": r["findings"], "secondary_findings": r["secondary_findings"]}
            for r in self.capability_table()
            if r["statically_evidenced"] or r["secondary_findings"]]
        return {
            "schema_version": SCHEMA_VERSION,
            "tool": TOOL_NAME,
            "tool_version": TOOL_VERSION,
            "target": self.target,
            "source_hash_sha256": self.source_hash,
            "files_scanned": self.files_scanned,
            "declaration_sources": self.declaration_sources,
            "declarations": self.declarations,
            "declared_capabilities": self.declared_capabilities,
            "statically_evidenced_capabilities": evidenced,
            # Backward-compatible key with precise value semantics documented in README.
            "observed_capabilities": evidenced,
            "primary_evidenced_capabilities": self.primary_evidenced_capabilities,
            "secondary_evidenced_capabilities": self.secondary_evidenced_capabilities,
            "capability_table": self.capability_table(),
            "undeclared_capabilities": self.undeclared_capabilities,
            "declared_not_statically_evidenced_capabilities":
                self.declared_not_evidenced_capabilities,
            "dynamic_warnings": [f.to_dict() for f in self.dynamic_warnings],
            "coverage": self.coverage(),
            "verdict": self.verdict,
            "findings": [f.to_dict() for f in self.findings],
            "limitations": [
                "Static text scan only; nothing was executed, imported, installed, or fetched.",
                "NO_REVIEW_FLAGS_FROM_SUPPORTED_STATIC_RULES does not certify safety.",
                "A declaration is an intent statement, not a security control.",
                "Findings are evidence for human review, not a malicious/safe judgment.",
                "Docs/tests/workflows findings are secondary evidence and do not "
                "alone drive the verdict; lockfiles are not evidence-scanned.",
                "Dynamic, native, runtime-fetched, prompt-level, and host behavior may be unanalyzed; see coverage.",
            ],
        }


_INSTALL_COMMANDS = {"npx", "uvx", "pipx", "bunx", "pnpm", "yarn", "npm",
                     "pip", "pip3", "uv", "docker", "podman"}


def _url_host(url) -> str | None:
    if not isinstance(url, str):
        return None
    m = re.match(r"^[a-zA-Z][\w+.-]*://([^/@:?#]+)", url)
    return m.group(1) if m else None


def _env_names(value) -> list[str]:
    """Environment variable names only; values are never recorded."""
    names: list[str] = []
    if isinstance(value, dict):
        names = [str(k) for k in value]
    elif isinstance(value, list):
        for entry in value:
            if isinstance(entry, dict) and isinstance(entry.get("name"), str):
                names.append(entry["name"])
            elif isinstance(entry, str):
                names.append(entry.split("=", 1)[0])
    return sorted(set(names))


def _parse_server_json(data: dict, rel: str, lines: list[str],
                       failures: list[dict]) -> tuple[set[str], dict, list[Finding]]:
    """MCP server.json (registry schema) and mcpServers config style.

    Packages/remotes/env are both declared and manifest-evidenced: the
    manifest itself states the host will fetch/run a package, contact a
    remote, or read named environment variables.
    """
    declared: set[str] = set()
    findings: list[Finding] = []
    details: dict = {"format": "mcp_server_json"}

    def evidence(cap: str, needle: str, message: str) -> None:
        # Evidence text is a safe label, never the raw manifest line:
        # a one-line server.json could carry env values on that line.
        declared.add(cap)
        line = _line_of(lines, needle)
        findings.append(Finding(cap, rel, line,
                                f"{needle} declared in {rel} (values not recorded)",
                                message, "high", "manifest", "manifest"))

    if isinstance(data.get("name"), str):
        details["server_name"] = data["name"]
    if isinstance(data.get("version"), str):
        details["version"] = data["version"]

    packages = data.get("packages")
    if isinstance(packages, list) and packages:
        pkg_details = []
        env_names: set[str] = set()
        for pkg in packages:
            if not isinstance(pkg, dict):
                continue
            transport = pkg.get("transport") or {}
            pkg_details.append({
                "registry_type": pkg.get("registryType") or pkg.get("registry_type"),
                "identifier": pkg.get("identifier"),
                "transport": transport.get("type") if isinstance(transport, dict) else None,
            })
            env_names |= set(_env_names(pkg.get("environmentVariables")))
        details["packages"] = pkg_details
        evidence("package_install", '"packages"',
                 "server.json package will be fetched/installed by the host")
        evidence("shell_execution", '"packages"',
                 "server.json package will be launched by the host")
        if env_names:
            details["environment_variable_names"] = sorted(env_names)
            evidence("environment_access", '"environmentVariables"',
                     "server.json declares environment variables (names only recorded)")

    remotes = data.get("remotes")
    if isinstance(remotes, list) and remotes:
        remote_details = []
        for remote in remotes:
            if isinstance(remote, dict):
                url = remote.get("url") or ""
                remote_details.append({
                    "type": remote.get("type"),
                    "host": _url_host(url) if isinstance(url, str) else None,
                })
        details["remotes"] = remote_details
        evidence("network_access", '"remotes"',
                 "server.json remote endpoint will be contacted over the network")

    top_env = _env_names(data.get("environmentVariables"))
    if top_env and "environment_variable_names" not in details:
        details["environment_variable_names"] = top_env
        evidence("environment_access", '"environmentVariables"',
                 "server.json declares environment variables (names only recorded)")

    servers = data.get("mcpServers")
    if isinstance(servers, dict) and servers:
        details["format"] = "mcp_servers_config"
        server_details = []
        for server_name, cfg in servers.items():
            if not isinstance(cfg, dict):
                continue
            command = cfg.get("command")
            env_names = _env_names(cfg.get("env"))
            entry = {"name": server_name, "command": command,
                     "environment_variable_names": env_names}
            if isinstance(cfg.get("url"), str):
                entry["host"] = _url_host(cfg["url"])
            server_details.append(entry)
            if isinstance(command, str) and command:
                evidence("shell_execution", '"command"',
                         "mcpServers command will be launched by the host")
                if Path(command).name in _INSTALL_COMMANDS:
                    evidence("package_install", '"command"',
                             "mcpServers launcher fetches/installs the server package")
            if env_names:
                evidence("environment_access", '"env"',
                         "mcpServers env names declared (values never recorded)")
            if isinstance(cfg.get("url"), str) and cfg["url"]:
                evidence("network_access", '"url"',
                         "mcpServers remote URL will be contacted over the network")
        details["servers"] = server_details

    declared |= _capabilities_from_value(data.get("capabilities"), failures, rel)
    return declared, details, findings


def _parse_skill_manifest(data: dict, rel: str,
                          failures: list[dict]) -> tuple[set[str], dict]:
    """skill.json / skill.yaml / manifest.json / capwitness.json style."""
    declared: set[str] = set()
    details: dict = {"format": "skill_manifest"}
    for key in ("capabilities", "permissions", "declared_capabilities",
                "declaredCapabilities"):
        if key in data:
            declared |= _capabilities_from_value(data[key], failures, rel)
    tools: list[str] = []
    for key in ("allowed-tools", "allowed_tools", "allowedTools", "tools"):
        if key in data:
            tools += _tools_from_value(data[key])
    if tools:
        caps, unmapped = _capabilities_from_tools(tools)
        declared |= caps
        details["allowed_tools"] = tools
        if unmapped:
            details["unmapped_tools"] = unmapped
    # Browser-extension style host permissions imply network access.
    host_perms = data.get("host_permissions") or data.get("hostPermissions")
    if host_perms:
        declared.add("network_access")
        details["host_permissions"] = [str(h) for h in host_perms] \
            if isinstance(host_perms, list) else [str(host_perms)]
    if isinstance(data.get("name"), str):
        details["name"] = data["name"]
    return declared, details


def _parse_skill_md(text: str, rel: str,
                    failures: list[dict]) -> tuple[set[str], dict] | None:
    frontmatter = re.match(r"^---\n(.*?)\n---", text, re.DOTALL)
    if not frontmatter:
        return None
    data = _parse_simple_yaml(frontmatter.group(1))
    declared: set[str] = set()
    details: dict = {"format": "skill_md_frontmatter"}
    if "capabilities" in data:
        declared |= _capabilities_from_value(data["capabilities"], failures, rel)
    tools: list[str] = []
    for key in ("allowed-tools", "allowed_tools", "allowedTools"):
        if key in data:
            tools += _tools_from_value(data[key])
    if tools:
        caps, unmapped = _capabilities_from_tools(tools)
        declared |= caps
        details["allowed_tools"] = tools
        if unmapped:
            details["unmapped_tools"] = unmapped
    if isinstance(data.get("name"), str):
        details["name"] = data["name"]
    if not declared and not tools and "capabilities" not in data:
        return None
    return declared, details


def _declared_capabilities(root: Path) -> tuple[list[str], list[str],
                                                 list[dict], list[dict],
                                                 list[Finding]]:
    """Discover declarations recursively (skills may nest in a repo).

    Returns (declared, sources, parse_failures, declaration_details,
    manifest_findings). Scanned code is read as text only.
    """
    declared: set[str] = set()
    sources: list[str] = []
    failures: list[dict] = []
    declarations: list[dict] = []
    manifest_findings: list[Finding] = []

    candidates: list[Path] = []
    for file_path in sorted(root.rglob("*")):
        if not file_path.is_file():
            continue
        rel_path = file_path.relative_to(root)
        if any(part in SKIP_DIRS for part in rel_path.parts):
            continue
        if classify_file(rel_path) in {"tests", "docs", "workflows", "lockfiles"}:
            continue
        if file_path.name in DECLARATION_MANIFEST_NAMES \
                or file_path.name == "SKILL.md":
            candidates.append(file_path)

    for file_path in candidates:
        rel = str(file_path.relative_to(root))
        try:
            text = file_path.read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError) as exc:
            failures.append({"file": rel, "error": f"could not decode: {exc}",
                             "category": "manifest"})
            continue
        lines = text.splitlines()
        caps: set[str] = set()
        details: dict | None = None
        if file_path.name == "SKILL.md":
            parsed = _parse_skill_md(text, rel, failures)
            if parsed is None:
                continue
            caps, details = parsed
            sources.append(f"{rel} frontmatter")
        elif file_path.suffix.lower() in {".yaml", ".yml"}:
            data = _parse_simple_yaml(text)
            caps, details = _parse_skill_manifest(data, rel, failures)
            sources.append(rel)
        else:
            try:
                data = json.loads(text)
            except ValueError as exc:
                failures.append({"file": rel,
                                 "error": f"could not parse declaration manifest: {exc}",
                                 "category": "manifest"})
                sources.append(rel)
                continue
            if not isinstance(data, dict):
                failures.append({"file": rel,
                                 "error": "declaration manifest is not a JSON object",
                                 "category": "manifest"})
                sources.append(rel)
                continue
            if file_path.name == "server.json" or "mcpServers" in data \
                    or "packages" in data or "remotes" in data:
                caps, details, found = _parse_server_json(data, rel, lines, failures)
                manifest_findings += found
            else:
                caps, details = _parse_skill_manifest(data, rel, failures)
            sources.append(rel)
        declared |= caps
        if details is not None:
            declarations.append({"source": rel,
                                 "declared_capabilities": sorted(caps),
                                 **details})
    # Dedupe manifest findings (same capability/file/line).
    seen: set[tuple[str, str, int]] = set()
    unique: list[Finding] = []
    for f in manifest_findings:
        key = (f.capability, f.file, f.line)
        if key not in seen:
            seen.add(key)
            unique.append(f)
    return sorted(declared), sources, failures, declarations, unique


def scan_skill_folder(path: str | Path) -> ScanResult:
    root = Path(path)
    if not root.is_dir():
        raise NotADirectoryError(f"not a directory: {root}")
    declared, sources, parse_failures, declarations, manifest_findings = \
        _declared_capabilities(root)
    findings: list[Finding] = list(manifest_findings)
    warnings: list[Finding] = []
    seen: set[tuple[str, str, str, int]] = {
        ("finding", f.capability, f.file, f.line) for f in findings}
    analyzed: list[str] = []
    unsupported: list[dict] = []
    excluded: list[dict] = []
    file_categories: dict[str, str] = {}
    digest = hashlib.sha256()
    for file_path in sorted(root.rglob("*")):
        if not file_path.is_file():
            continue
        rel_path = file_path.relative_to(root)
        rel = str(rel_path)
        if any(part in SKIP_DIRS for part in rel_path.parts):
            excluded.append({"file": rel, "category": "vendor",
                             "reason": "vendor/VCS/cache directory excluded from scan"})
            continue
        category = classify_file(rel_path)
        file_categories[rel] = category
        if file_path.name in METADATA_FILENAMES:
            excluded.append({"file": rel, "category": category,
                             "reason": "test expectation metadata excluded from scan"})
            continue
        try:
            size = file_path.stat().st_size
        except OSError as exc:
            parse_failures.append({"file": rel, "error": str(exc),
                                   "category": category})
            continue
        if category == "lockfiles":
            # Listed by category and hashed, never evidence-scanned:
            # lockfile URLs/hashes would inflate whole-repo counts.
            try:
                raw = file_path.read_bytes()
            except OSError as exc:
                parse_failures.append({"file": rel, "error": str(exc),
                                       "category": category})
                continue
            digest.update(rel.encode()); digest.update(b"\0")
            digest.update(raw); digest.update(b"\0")
            excluded.append({"file": rel, "category": category,
                             "reason": "lockfile listed, not evidence-scanned"})
            continue
        if file_path.suffix.lower() not in TEXT_SUFFIXES \
                and file_path.name not in {"Dockerfile", "Makefile"}:
            unsupported.append({"file": rel, "category": category,
                                "reason": f"unsupported file type {file_path.suffix or '(none)'}"})
            continue
        if size > MAX_FILE_BYTES:
            unsupported.append({"file": rel, "category": category,
                                "reason": f"file exceeds {MAX_FILE_BYTES} byte static scan limit"})
            continue
        try:
            raw = file_path.read_bytes()
            text = raw.decode("utf-8")
        except (OSError, UnicodeDecodeError) as exc:
            parse_failures.append({"file": rel, "category": category,
                                   "error": f"could not decode as UTF-8 text: {exc}"})
            continue
        digest.update(rel.encode()); digest.update(b"\0")
        digest.update(raw); digest.update(b"\0")
        analyzed.append(rel)
        if file_path.name in DECLARATION_MANIFEST_NAMES:
            # Declaration area: parsed above, not evidence-scanned, so
            # capability strings in the manifest are not behavior.
            continue
        lines = text.splitlines()
        # SKILL.md frontmatter is the declaration area, not evidence: a skill
        # named e.g. "axios-helper" must not evidence network_access. Rules
        # still scan the SKILL.md body below the frontmatter.
        skip_until = 0
        if file_path.name == "SKILL.md" and lines and lines[0].strip() == "---":
            for idx in range(1, len(lines)):
                if lines[idx].strip() == "---":
                    skip_until = idx + 1  # 1-based line of closing fence
                    break
        for lineno, line in enumerate(lines, start=1):
            if lineno <= skip_until:
                continue
            for kind, rules, sink in (("finding", RULES, findings),
                                      ("warning", DYNAMIC_RULES, warnings)):
                for rule in rules:
                    if rule.pattern.search(line):
                        key = (kind, rule.capability, rel, lineno)
                        if key in seen:
                            continue
                        seen.add(key)
                        sink.append(Finding(rule.capability, rel, lineno,
                                            line.strip()[:160], rule.message,
                                            rule.confidence, "static", category))
    findings.sort(key=lambda f: (f.file, f.line, f.capability))
    warnings.sort(key=lambda f: (f.file, f.line, f.capability))
    return ScanResult(root.name, len(analyzed), declared, findings, warnings,
                      analyzed, unsupported, excluded, parse_failures, sources,
                      digest.hexdigest(), declarations, file_categories)


def _category_summary_lines(result: ScanResult) -> list[str]:
    lines = ["| Category | Files | Findings | Capabilities | Role |",
             "| --- | ---: | ---: | --- | --- |"]
    by_cat = result.findings_by_category()
    for cat, info in result.files_by_category().items():
        entry = by_cat.get(cat, {"findings": 0, "capabilities": []})
        role = "primary" if cat in PRIMARY_CATEGORIES else \
            "listed only" if cat == "lockfiles" else "secondary"
        caps = ", ".join(f"`{c}`" for c in entry["capabilities"]) or "—"
        lines.append(f"| {cat} | {info['count']} | {entry['findings']} "
                     f"| {caps} | {role} |")
    return lines


def render_markdown(result: ScanResult) -> str:
    m = result.to_manifest()
    lines: list[str] = []
    lines += [f"# CapWitness capability evidence: {result.target}", "",
              "**See what an agent skill can do before you let it run.**", "",
              f"Verdict: **{result.verdict}**", "",
              f"Files scanned (static text only, nothing executed): {result.files_scanned}", ""]
    if result.declarations:
        lines += ["## Declarations", ""]
        for d in result.declarations:
            caps = ", ".join(f"`{c}`" for c in d["declared_capabilities"]) or "none"
            lines.append(f"- `{d['source']}` ({d.get('format', 'manifest')}): "
                         f"declares {caps}")
            if d.get("allowed_tools"):
                lines.append(f"  - allowed-tools: {', '.join(d['allowed_tools'])}")
            if d.get("unmapped_tools"):
                lines.append(f"  - unmapped tools (not guessed): "
                             f"{', '.join(d['unmapped_tools'])}")
            if d.get("environment_variable_names"):
                lines.append("  - environment variable names (values never "
                             f"recorded): {', '.join(d['environment_variable_names'])}")
        lines.append("")
    lines += ["## Declared vs statically evidenced", "",
              "| Capability | Declared | Statically evidenced (primary) | Status | Findings | Secondary findings |",
              "| --- | --- | --- | --- | ---: | ---: |"]
    for r in m["capability_table"]:
        lines.append(f"| {r['label']} (`{r['capability']}`) | "
                     f"{'yes' if r['declared'] else 'no'} | "
                     f"{'yes' if r['statically_evidenced'] else 'no'} | "
                     f"`{r['status']}` | {r['findings']} | {r['secondary_findings']} |")
    lines += ["", "## Files and findings by category", ""]
    lines += _category_summary_lines(result)
    lines += ["", "Primary categories (source, manifest, config, generated, "
              "other) drive the verdict. Docs, tests, and workflows are "
              "secondary evidence. Lockfiles are listed, not scanned.", ""]
    lines += ["## Dynamic / unresolved warnings", ""]
    lines += [f"- `{f.capability}` [{f.category}] at `{f.file}:{f.line}` — "
              f"{f.message}: `{f.evidence}`" for f in result.dynamic_warnings] \
        or ["No dynamic warnings from supported static rules."]
    lines += ["", "## Coverage", "", "### Analyzed", ""]
    lines += [f"- {x}" for x in m["coverage"]["analyzed"]]
    lines += ["", "### Not analyzed", ""]
    lines += [f"- {x}" for x in m["coverage"]["not_analyzed"]]
    if result.unsupported_files:
        lines += ["", "### Unsupported files", ""] + [
            f"- `{x['file']}` [{x.get('category', 'other')}] — {x['reason']}"
            for x in result.unsupported_files]
    if result.parse_failures:
        lines += ["", "### Parse failures", ""] + [
            f"- `{x['file']}` — {x['error']}" for x in result.parse_failures]
    lines += ["", "## Evidence (primary categories)", ""]
    lines += [f"- `{f.capability}` [{f.category}] at `{f.file}:{f.line}` — "
              f"{f.message}: `{f.evidence}`" for f in result.primary_findings] \
        or ["No primary capability findings from supported static rules."]
    lines += ["", "## Secondary evidence (docs/tests/workflows)", ""]
    lines += [f"- `{f.capability}` [{f.category}] at `{f.file}:{f.line}` — "
              f"{f.message}: `{f.evidence}`" for f in result.secondary_findings] \
        or ["No secondary capability findings."]
    lines += ["", "## Limitations", "",
              "> CapWitness reports static evidence and uncertainty for human review.",
              "> It does not certify safety. A declaration is intent, not a security control.", ""]
    return "\n".join(lines)


def render_html(result: ScanResult) -> str:
    m = result.to_manifest()
    e = html.escape
    rows = "".join(
        f"<tr><td>{e(r['label'])}<br><code>{e(r['capability'])}</code></td>"
        f"<td>{'yes' if r['declared'] else 'no'}</td>"
        f"<td>{'yes' if r['statically_evidenced'] else 'no'}</td>"
        f"<td><code>{e(r['status'])}</code></td><td>{r['findings']}</td>"
        f"<td>{r['secondary_findings']}</td></tr>"
        for r in m["capability_table"])
    declarations = "".join(
        f"<li><code>{e(d['source'])}</code> ({e(str(d.get('format', 'manifest')))}): "
        f"declares {e(', '.join(d['declared_capabilities']) or 'none')}</li>"
        for d in result.declarations) or "<li>No declarations found.</li>"
    by_cat = result.findings_by_category()
    cat_rows = "".join(
        f"<tr><td>{e(cat)}</td><td>{info['count']}</td>"
        f"<td>{by_cat.get(cat, {}).get('findings', 0)}</td>"
        f"<td>{e(', '.join(by_cat.get(cat, {}).get('capabilities', [])) or '—')}</td>"
        f"<td>{'primary' if cat in PRIMARY_CATEGORIES else 'listed only' if cat == 'lockfiles' else 'secondary'}</td></tr>"
        for cat, info in result.files_by_category().items())

    def finding_items(findings: list[Finding]) -> str:
        return "".join(
            f"<li><code>{e(f.capability)}</code> [{e(f.category)}] at "
            f"<code>{e(f.file)}:{f.line}</code> — {e(f.message)}"
            f"<pre>{e(f.evidence)}</pre></li>" for f in findings) \
            or "<li>None from supported static rules.</li>"

    analyzed = "".join(f"<li>{e(x)}</li>" for x in m["coverage"]["analyzed"])
    not_analyzed = "".join(f"<li>{e(x)}</li>" for x in m["coverage"]["not_analyzed"])
    unsupported = "".join(
        f"<li><code>{e(x['file'])}</code> [{e(str(x.get('category', 'other')))}] "
        f"— {e(x['reason'])}</li>" for x in result.unsupported_files) \
        or "<li>None recorded.</li>"
    failures = "".join(f"<li><code>{e(x['file'])}</code> — {e(x['error'])}</li>"
                       for x in result.parse_failures) or "<li>None recorded.</li>"
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>CapWitness: {e(result.target)}</title>
<style>body{{font-family:system-ui,sans-serif;max-width:980px;margin:2rem auto;padding:0 1rem;line-height:1.45}}table{{border-collapse:collapse;width:100%}}th,td{{border:1px solid #999;padding:.45rem;text-align:left;vertical-align:top}}pre{{white-space:pre-wrap;background:#f4f4f4;padding:.5rem}}.verdict{{font-size:1.25rem;font-weight:700}}</style></head>
<body><h1>CapWitness capability evidence: {e(result.target)}</h1>
<p><strong>See what an agent skill can do before you let it run.</strong></p>
<p class="verdict">Verdict: {e(result.verdict)}</p>
<p>Files scanned (static text only, nothing executed): {result.files_scanned}</p>
<h2>Declarations</h2><ul>{declarations}</ul>
<h2>Declared vs statically evidenced</h2><table><thead><tr><th>Capability</th><th>Declared</th><th>Statically evidenced (primary)</th><th>Status</th><th>Findings</th><th>Secondary findings</th></tr></thead><tbody>{rows}</tbody></table>
<h2>Files and findings by category</h2><table><thead><tr><th>Category</th><th>Files</th><th>Findings</th><th>Capabilities</th><th>Role</th></tr></thead><tbody>{cat_rows}</tbody></table>
<p>Primary categories drive the verdict. Docs, tests, and workflows are secondary evidence. Lockfiles are listed, not scanned.</p>
<h2>Dynamic / unresolved warnings</h2><ul>{finding_items(result.dynamic_warnings)}</ul>
<h2>Coverage</h2><h3>Analyzed</h3><ul>{analyzed}</ul><h3>Not analyzed</h3><ul>{not_analyzed}</ul>
<h3>Unsupported files</h3><ul>{unsupported}</ul><h3>Parse failures</h3><ul>{failures}</ul>
<h2>Evidence (primary categories)</h2><ul>{finding_items(result.primary_findings)}</ul>
<h2>Secondary evidence (docs/tests/workflows)</h2><ul>{finding_items(result.secondary_findings)}</ul>
<h2>Limitations</h2><p>CapWitness reports static evidence and uncertainty for human review. It does not certify safety. A declaration is intent, not a security control.</p>
</body></html>\n"""


EXPLANATIONS = {
    VERDICT_REVIEW_REQUIRED: "Review-level capabilities were statically evidenced in primary files. Read the file:line evidence and decide whether each capability is expected. This is not a maliciousness judgment.",
    VERDICT_NO_REVIEW_FLAGS: "Supported static rules found no review flags in analyzed primary files. This is not a safety certification; unsupported and runtime behavior may remain.",
    VERDICT_UNSUPPORTED: "Unsupported files, dynamic or unresolved constructs, or no supported files prevented complete static analysis. Treat the evidence as incomplete.",
    VERDICT_PARSE_FAILURE: "A declaration or supported text file could not be parsed or decoded. Treat the evidence as incomplete and inspect the listed parse failures.",
    "dynamic_code": "Code appears to construct or execute code at runtime, so static rules cannot fully resolve what will run.",
    "dynamic_command": "A shell command appears to be built from a variable or runtime value, so its final form is unresolved.",
    "dynamic_dispatch": "A call target appears to be selected dynamically, so static rules cannot fully resolve what will run.",
    "dynamic_import": "A module appears to be imported dynamically, so the loaded code is unresolved by static rules.",
    "encoded_payload": "Encoded data appears to be decoded at runtime; the decoded behavior is not analyzed.",
    "plugin_loading": "Plugins or entry points may load additional code at runtime; that code is outside this scan unless included as files.",
    "runtime_dependency": "A dependency may be fetched or installed at runtime; its behavior is not analyzed.",
}
EXPLANATIONS.update({cap: f"{label}. Static evidence means a supported pattern was found in text; it does not show the code ran." for cap, label in CAPABILITY_LABELS.items()})


def render_summary(result: ScanResult) -> str:
    """Compact terminal summary: verdict, disagreement, evidence, limits, next action."""
    declared = ", ".join(result.declared_capabilities) or "none declared"
    undeclared = result.undeclared_capabilities
    lines = [
        f"CapWitness: {result.target}",
        f"Verdict: {result.verdict}",
        f"Declared: {declared}",
        "Undeclared statically evidenced: " + (", ".join(undeclared) if undeclared else "none"),
    ]
    shown = []
    for cap in undeclared:
        finding = next((f for f in result.primary_findings if f.capability == cap), None)
        if finding:
            shown.append(f"  ! {cap}  {finding.file}:{finding.line}")
    lines += shown[:7]
    if len(shown) > 7:
        lines.append(f"  ... and {len(shown) - 7} more undeclared capabilities in the full report")
    if result.dynamic_warnings:
        codes = ", ".join(sorted({f.capability for f in result.dynamic_warnings}))
        lines.append(f"Unresolved dynamic warnings: {codes}")
    lines += [
        "Not analyzed: runtime behavior, dynamically generated code, native binaries, runtime-fetched dependencies.",
        "Boundary: This is not a safety certification.",
        "Next: review each undeclared capability above before installing or running the tool." if undeclared else "Next: read the full report coverage and limitations before deciding.",
    ]
    return "\n".join(lines) + "\n"
