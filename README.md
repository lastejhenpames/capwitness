# CapWitness

[![CI](https://github.com/lastejhenpames/capwitness/actions/workflows/test.yml/badge.svg)](https://github.com/lastejhenpames/capwitness/actions/workflows/test.yml)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](pyproject.toml)
[![Alpha 0.1.0a1](https://img.shields.io/badge/alpha-0.1.0a1-orange.svg)](CHANGELOG.md)

Check what an agent skill or MCP tool can do before you install it.

CapWitness reads the files as text and compares two things: what the
tool declares it can do, and what its code references (shell commands,
network calls, env vars, file writes, package installs, obfuscated
payloads). It never runs, imports, or installs the tool it scans.

It does not call anything safe or malicious. You get declared vs found
vs not checked, with file:line for each finding, and you decide.

![CapWitness demo: a skill declaring read_files only, with seven
undeclared capabilities found and a REVIEW_REQUIRED
verdict](docs/assets/capwitness-demo.gif)

## Try it

```bash
uvx --from git+https://github.com/lastejhenpames/capwitness capwitness demo
```

`demo` scans a bundled fixture skill that declares `read_files` only:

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

Scan your own skill:

```bash
capwitness inspect ./example-skill
capwitness ./example-skill --format json
capwitness explain REVIEW_REQUIRED
```

## Install

Alpha, so pin the version. Not on PyPI yet.

```bash
# from a checkout
python -m pip install .
capwitness --version
capwitness demo
```

Once the PyPI alpha is up: `uv tool install capwitness==0.1.0a1`
(or pipx). Don't `pip install` into system Python. There is no
curl-pipe installer.

## What it reads

Declarations:

- `SKILL.md` frontmatter: `capabilities:` and `allowed-tools`,
  including scoped forms like `Bash(git status:*)`
- MCP `server.json` and `mcpServers` configs: packages, remotes, env
  var names (names only, values are never recorded)
- `skill.json`, `skill.yaml`, `manifest.json`, `capwitness.json`

Evidence: source, config, and generated files are scanned with static
rules. Docs, tests, and workflows are reported separately as secondary
evidence, so a test that shells out does not flag the tool itself.
Lockfiles are listed and hashed, not scanned. Vendor and cache trees
are skipped and listed.

Reports come as Markdown, JSON, or HTML, or all three with
`--report-dir`. Each report includes what was not analyzed and a hash
of the scanned folder.

Format details: [`docs/supported-formats.md`](docs/supported-formats.md).
Examples: [`examples/real-format/`](examples/real-format/).

## Verdicts

| Verdict | Meaning |
| --- | --- |
| `REVIEW_REQUIRED` | Found capabilities a human should look at before installing. |
| `NO_REVIEW_FLAGS_FROM_SUPPORTED_STATIC_RULES` | The rules found nothing to flag. Runtime and unsupported behavior may still be there. |
| `UNSUPPORTED_OR_INCOMPLETE_ANALYSIS` | Some files or constructs could not be analyzed. |
| `PARSE_FAILURE` | A declaration or text file failed to parse. |

No score. `capwitness explain <code>` explains any verdict, capability,
or warning code.

Exit codes: `0` report written, `1` `REVIEW_REQUIRED` with
`--fail-on-review`, `2` usage or tool error.

## Limits

Other scanners detect more patterns in more languages. If you want a
block/allow gate or a risk score, use one of those. CapWitness only
checks declared vs found, without running the tool.

Static patterns miss determined obfuscation and match innocent code.
Not analyzed: runtime behavior, generated code, native binaries,
dependencies fetched at runtime, prompt instructions, host permissions.
More in [`docs/limitations.md`](docs/limitations.md).

Tests with hostile fixtures check that scanned code is not executed,
no sentinel file appears, and the scanned tree is left unchanged
(`tests/test_no_exec_invariant.py`). Env var values never appear in
reports. Unknown tools are listed as unmapped, not guessed at.
No telemetry, no account.

## GitHub Action

[`action.yml`](action.yml) at the repo root runs one scan and writes
Markdown, JSON, and HTML reports, a step summary, and outputs
(`verdict`, `source-hash`, `undeclared-capabilities`, `report-dir`).
Example workflow: [`examples/github-action.yml`](examples/github-action.yml).

## Fixtures

- `fixtures/benign-skill`: declares local reads, only does local reads.
- `fixtures/overbroad-skill`: declares `read_files`, does much more.
- `fixtures/cases/`: 50 synthetic cases (20 benign, 20 mismatch,
  10 dynamic), each with the expected verdict written down.

The fixtures were written alongside the rules, so passing all 50 is a
regression test, not a benchmark. Other tools have not been run on
this corpus yet. See [`docs/benchmark.md`](docs/benchmark.md).

## Contributing

Easiest contribution: add one fixture with its expected verdict.
See [`CONTRIBUTING.md`](CONTRIBUTING.md) and
[`docs/good-first-issues.md`](docs/good-first-issues.md).

```bash
python3 -m unittest discover -s tests -v
```

## FAQ

**No review flags. Can I install it?**
That only means the rules found nothing in the files they could read.
Check the not-analyzed section first.

**Why is everything REVIEW_REQUIRED?**
Shell, network, env, and writes are common in real tools. The verdict
means "look at the disagreement", not "this is malicious". If every
capability is declared and expected, that is a short review.

**Does it run the skill?**
No. It reads files as text.

**CI?**
`--fail-on-review` exits 1 on `REVIEW_REQUIRED`. The Action does the
same if you turn it on.

## License

Apache-2.0. See [`LICENSE`](LICENSE).
