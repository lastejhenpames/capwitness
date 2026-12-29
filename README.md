# CapWitness

[![CI](https://github.com/lastejhenpames/capwitness/actions/workflows/test.yml/badge.svg)](https://github.com/lastejhenpames/capwitness/actions/workflows/test.yml)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](pyproject.toml)
[![Alpha 0.1.0a1](https://img.shields.io/badge/alpha-0.1.0a1-orange.svg)](CHANGELOG.md)

**Before you install an agent skill, see what it can do.**

CapWitness is a static capability scanner for agent skills and MCP
tools. It compares what a tool declares it can do with what supported
static rules evidence in its files — shell, network, environment,
file access, package installs, obfuscation — without executing,
importing, installing, or network-fetching the tool.

**This is not a safety certification.** CapWitness never labels a
skill safe, trusted, approved, or malicious. It shows claimed versus
seen versus not looked at, with file:line evidence, so a human can
decide before the tool runs.

![CapWitness demo: a skill declaring read_files only, with seven
undeclared statically evidenced capabilities and a REVIEW_REQUIRED
verdict](docs/assets/capwitness-demo.gif)

## Try it in ten seconds

```bash
uvx capwitness@0.1.0a1 demo
```

That scans the bundled demo fixture — a skill that declares
`read_files` only — and prints this real output:

```text
CapWitness: demo-skill
Verdict: REVIEW_REQUIRED
Declared: read_files
Undeclared statically evidenced: environment_access, file_write, network_access, obfuscation, package_install, shell_execution, write_outside_project
  ! environment_access  install.py:14
  ! file_write  install.py:15
  ! network_access  install.py:9
  ! obfuscation  install.py:16
  ! package_install  install.py:12
  ! shell_execution  install.py:12
  ! write_outside_project  install.py:15
Unresolved dynamic warnings: dynamic_code, encoded_payload, runtime_dependency
Not analyzed: runtime behavior, dynamically generated code, native binaries, runtime-fetched dependencies.
Boundary: This is not a safety certification.
Next: review each undeclared capability above before installing or running the tool.
```

Then point it at a real folder:

```bash
uvx capwitness@0.1.0a1 inspect ./example-skill
capwitness ./example-skill --format json
capwitness explain REVIEW_REQUIRED
```

## Reads / Reports

CapWitness reads, as static text only:

- `SKILL.md` frontmatter: `capabilities:` and `allowed-tools`
  (including scoped forms like `Bash(git status:*)`)
- MCP `server.json`: packages, remotes, named environment variables
  (names only; values are never recorded)
- Skill manifests: `skill.json`, `skill.yaml`, `manifest.json`,
  `capwitness.json`
- Source, config, generated, docs, tests, and workflow files,
  classified by category; lockfiles are listed and hashed, never
  evidence-scanned

CapWitness reports:

- declared capabilities beside statically evidenced capabilities
- undeclared and declared-but-not-evidenced capabilities
- file:line evidence for every finding
- dynamic/unresolved warnings (dynamic imports, variable commands,
  encoded payloads, runtime installs)
- analyzed / not-analyzed coverage, and a source hash pinning the
  exact folder scanned
- Markdown, JSON (schema-versioned), and HTML from one scan:
  `capwitness inspect ./skill --report-dir capwitness-report`

## Verdicts

| Verdict | Meaning |
| --- | --- |
| `REVIEW_REQUIRED` | Review-level capabilities were statically evidenced. Read the evidence before installing. |
| `NO_REVIEW_FLAGS_FROM_SUPPORTED_STATIC_RULES` | Supported static rules found no review flags. **This is not a safety certification**; unsupported and runtime behavior may remain. |
| `UNSUPPORTED_OR_INCOMPLETE_ANALYSIS` | Unsupported files or dynamic constructs prevented complete static analysis. |
| `PARSE_FAILURE` | A declaration or supported text file could not be parsed. Evidence is incomplete. |

There is no score and no grade. A clean verdict is never shown
without its blind spots. Run `capwitness explain <code>` for any
verdict, capability, or warning code.

Exit codes: `0` report produced, `1` `REVIEW_REQUIRED` with
`--fail-on-review`, `2` usage or tool error.

## Install

Pick one door. Alpha versions are exact-pinned on purpose.

Try without installing (after the PyPI alpha is published):

```bash
uvx capwitness@0.1.0a1 demo
```

Install the alpha:

```bash
uv tool install capwitness==0.1.0a1
# or
pipx install capwitness==0.1.0a1
```

From a checkout (works today, before any PyPI release):

```bash
python -m pip install .
capwitness --version
capwitness demo
capwitness inspect fixtures/overbroad-skill
```

Do not pipe a downloaded script into a shell to install CapWitness;
there is no such installer, and a tool about pre-install evidence
should not ask for that trust. Plain `pip install` into a system
Python is the wrong door; use `uvx`, `uv tool`, `pipx`, or a venv.

## What this is not

Detection is commodity. Dedicated scanners and supply-chain tools
detect more patterns, across more languages, than CapWitness does.
CapWitness exists for the narrower disagreement they do not center:
**declared versus statically evidenced capabilities, from a scan that
never executes the tool, with coverage honesty about what was not
looked at.** If you need a block/allow gate or a risk score, use one
of those tools; CapWitness is a witness statement for human review.

Static patterns can miss determined obfuscation and can match
innocent code. Runtime behavior, dynamically generated code, native
binaries, runtime-fetched dependencies, prompt-level instructions,
and host permissions are not analyzed. See
[`docs/limitations.md`](docs/limitations.md).

## Format compatibility

| Input | Declared capabilities | Static evidence |
| --- | --- | --- |
| `SKILL.md` frontmatter (`capabilities`, `allowed-tools`) | yes | body scanned as source |
| MCP `server.json` / `mcpServers` | yes | packages, remotes, env names |
| `skill.json` / `skill.yaml` / `manifest.json` / `capwitness.json` | yes | manifest-evidenced where stated |
| Python / JavaScript / TypeScript / shell / Ruby / Perl / PowerShell source | no | supported static rules |
| Docs, tests, workflows | ignored as declarations | secondary evidence, reported separately |
| Lockfiles, vendor/VCS/cache trees | no | listed, never evidence-scanned |

Details: [`docs/supported-formats.md`](docs/supported-formats.md).
Synthetic, labeled examples in real formats:
[`examples/real-format/`](examples/real-format/).

## Trust block

- The scanner reads inspected files as text. It does not execute,
  import, or install scanned code and does not use the network.
- Hostile-fixture tests prove inspected code is not executed, no
  sentinel file is created, scanning writes nothing into the
  inspected tree, and the scanner source imports no
  execution/network modules: `tests/test_no_exec_invariant.py`.
- Environment variable names may be reported; values never are.
  Manifest evidence uses non-sensitive labels, never raw manifest lines.
- Unknown tools and capabilities are recorded as unmapped, never
  guessed.
- No account, no telemetry, no hosted service.

## GitHub Action

The root [`action.yml`](action.yml) runs one scan and writes
Markdown, JSON, and HTML reports, a step summary, and outputs
(`verdict`, `source-hash`, `undeclared-capabilities`, `report-dir`).
It never executes the inspected skill. Example:
[`examples/github-action.yml`](examples/github-action.yml).

## Fixtures and benchmark

- `fixtures/benign-skill` — declares and only evidences local reads.
- `fixtures/overbroad-skill` — declares `read_files` only; evidence
  shows shell, network, environment, write, install, obfuscation.
- `fixtures/cases/` — 50 synthetic cases (20 benign, 20 mismatch,
  10 dynamic/unsupported), each with authored ground truth.

On that corpus CapWitness scores verdict accuracy 100% and
localization 45/45 — **internal synthetic benchmark; not independent
rival validation.** The fixtures were authored alongside the rules,
so this is a regression check. Rival tools have not been run on the
corpus yet, and no rival numbers are claimed. See
[`docs/benchmark.md`](docs/benchmark.md).

## Contributing

The contribution unit is one fixture with authored ground truth —
about fifteen minutes. See [`CONTRIBUTING.md`](CONTRIBUTING.md) and
the seeded good first issues in
[`docs/good-first-issues.md`](docs/good-first-issues.md).

```bash
python3 -m unittest discover -s tests -v
```

## FAQ

**Does no review flags mean I can install it?**
No. It means supported static rules found no review flags in the
analyzed files. Unsupported and runtime behavior may remain. Read
the coverage section.

**Why is everything REVIEW_REQUIRED?**
Review-level capabilities (shell, network, environment, writes,
installs) are common in real tools. The verdict means "a human
should look at this disagreement", not "this is malicious". Check
whether each capability is declared and expected.

**Does CapWitness run the skill to see what it does?**
Never. It reads files as text. Runtime behavior is explicitly not
analyzed.

**Can I use it in CI?**
Yes: `--fail-on-review` exits 1 on `REVIEW_REQUIRED`, and the GitHub
Action writes reports plus a step summary. It is report-first; the
gate is your choice.

## License

Apache-2.0. See [`LICENSE`](LICENSE).
