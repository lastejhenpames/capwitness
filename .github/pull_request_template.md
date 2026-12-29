## What changed

## Honesty checklist

- [ ] No wording readable as safe, trusted, approved, verified, or a
      score/grade. `NO_REVIEW_FLAGS_FROM_SUPPORTED_STATIC_RULES` is
      not a safety certification.
- [ ] The scanner still never executes, imports, installs, or
      network-fetches scanned code.
- [ ] Unknown tools/capabilities are recorded as unmapped, never
      guessed. Environment values never appear in reports.
- [ ] New rules ship with a paired-twin fixture (same shape, opposite
      expectation) and authored ground truth.
- [ ] Tests pass: `python3 -m unittest discover -s tests -v`
