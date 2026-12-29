# Changelog

## 0.1.0a1 (unreleased alpha candidate)

- Static declared-versus-evidenced capability reports (Markdown,
  JSON, HTML, compact terminal summary) for agent skills and MCP
  tools. Never executes, imports, installs, or networks; never
  certifies safety. No score, no grade.
- `capwitness demo` scans a bundled fixture with no files needed;
  `capwitness --version`; `capwitness explain <code>` explains
  verdicts, capabilities, and warning codes offline; bare-path
  shorthand `capwitness ./skill`; `--report-dir` writes all three
  report formats from one scan.
- Exit codes: 0 report produced, 1 `REVIEW_REQUIRED` with
  `--fail-on-review`, 2 usage or tool error.
- Parses MCP `server.json` / `mcpServers`, `allowed-tools`
  frontmatter, and machine-readable skill manifests.
- Source/docs/tests/workflows/lockfile category separation.
- Root GitHub Action with verdict/source-hash/undeclared outputs and
  a step summary; issue forms, labels spec, and an optional
  `capwitness-before-install` agent skill wrapper.
- 50-fixture internal synthetic benchmark (not independent rival
  validation).
- License: Apache-2.0.
