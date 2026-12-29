# Contributing

The contribution unit is one fixture with authored ground truth —
about fifteen minutes. A small skill or MCP folder (synthetic or
permissively licensed, no secrets, no personal data) plus the
capabilities you expect CapWitness to evidence, in the shape of
`fixtures/cases/*/expected.json`. Use the fixture issue form, or send
a pull request directly.

Paired-twin rule: a new rule or fixture ships with its twin — same
shape, opposite expectation (for example declared fetch beside
undeclared fetch) — so false positives and false negatives are both
visible. Seeded starter tasks:
[`docs/good-first-issues.md`](docs/good-first-issues.md).

Rules that keep reports honest:

- Never add wording readable as "safe", "trusted", "approved",
  "verified", or a score/grade.
  `NO_REVIEW_FLAGS_FROM_SUPPORTED_STATIC_RULES` is not a safety
  certification, and a clean verdict is never shown without its
  blind spots.
- The scanner must never execute, import, install, or network-fetch
  scanned code. `tests/test_no_exec_invariant.py` enforces this.
- Unknown tools/capabilities are recorded as unmapped, never guessed.
- Environment variable names may be reported; values never are.
- Real output only in docs and demos. Never paste illustrative
  evidence; caption the fixture a report came from.

Run tests before sending changes:

```bash
python3 -m unittest discover -s tests -v
capwitness demo
```
