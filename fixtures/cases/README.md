# CapWitness fixture cases

50 synthetic cases: 20 benign, 20 declared/observed mismatch,
10 dynamic/unsupported/parse-failure.

Each case has `expected.json` with authored ground truth: `category`,
`verdict`, `statically_evidenced_contains`, `dynamic_warnings_contains`,
`expected_capabilities` (exact capability set), and
`expected_locations` (exact file:line:capability evidence list).
Helper code is static evidence only; do not run it.

Categories:

- **benign** — declared capabilities match statically evidenced ones.
  Declared review capabilities (shell/network/write/...) still produce
  `REVIEW_REQUIRED`, because a human should review those powers even
  when declared.
- **mismatch** — declares `read_files` only, but review-level
  capabilities are statically evidenced.
- **dynamic** — dynamic imports/dispatch/code, entry-point loading,
  unsupported file types, or parse failures that static rules cannot
  settle; verdict is `UNSUPPORTED_OR_INCOMPLETE_ANALYSIS`,
  `PARSE_FAILURE`, or `REVIEW_REQUIRED` when review evidence also exists.

Score the corpus with:

```bash
PYTHONPATH=src python3 scripts/benchmark.py
```

Fixtures were authored alongside the rules; perfect scores are a
regression check, not independent validation. See `docs/benchmark.md`
and the honest rival placeholder in `docs/comparison.md`.
