# CapWitness limitations

CapWitness reports static evidence and uncertainty for human review.
It does not certify safety, trust, approval, or maliciousness.

## Analyzed

Supported text files are read as text. Supported rules look for shell,
network, environment, file-write, outside-project path, package-install,
obfuscation, and read patterns. Declarations are read from MCP
`server.json`, `allowed-tools`, machine-readable skill manifests
(`skill.json`/`skill.yaml`/`manifest.json`/`capwitness.json`), and
`SKILL.md` frontmatter; see `docs/supported-formats.md`. Findings are
separated by file category: source/manifest/config/generated/other are
primary and drive the verdict, docs/tests/workflows are secondary
evidence, and lockfiles are listed but never evidence-scanned.

## Not analyzed

- Runtime behavior. Nothing is executed, imported, installed, or fetched.
- Dynamically generated code, runtime-constructed commands/imports, and
  dynamic dispatch targets.
- Native binaries and unsupported file types.
- Dependencies fetched at runtime and transitive dependency behavior.
- Prompt-level instructions that may cause a host agent to exfiltrate,
  disclose, or act.
- Host permissions, sandbox policy, and MCP server behavior outside the
  scanned files.
- Whether a declaration is honest or complete. A manifest is intent,
  not a security control.

## Verdict meaning

`NO_REVIEW_FLAGS_FROM_SUPPORTED_STATIC_RULES` means only that supported
static rules found no review flags in analyzed files. It is not a safety
label. `UNSUPPORTED_OR_INCOMPLETE_ANALYSIS` and `PARSE_FAILURE` mean the
evidence is incomplete. `REVIEW_REQUIRED` means review-level static
evidence was found; it does not prove malicious intent.
