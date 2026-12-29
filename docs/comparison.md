# CapWitness comparison table (placeholder, rivals not run)

Status: **placeholder**. No rival tool has been run on the CapWitness
fixture corpus yet, so every rival cell below is `TBD (not run)`.
Publishing invented rival numbers would be dishonest; this table is
the template for the publish gate, not evidence.

Corpus for the eventual run: `fixtures/cases` — 50 synthetic cases
(20 benign / 20 mismatch / 10 dynamic), each with authored ground
truth in `expected.json`. CapWitness self-scores are in
`docs/benchmark.md` and are a regression check on self-authored
fixtures, not independent validation.

| Dimension | CapWitness | Snyk Agent Scan | SkillScan variants | agent-skill-scanner variants | Socket | NVIDIA SkillSpector | Cisco skill-scanner |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Detection rate by capability (50-fixture corpus) | see `docs/benchmark.md` (self-authored) | TBD (not run) | TBD (not run) | TBD (not run) | TBD (not run) | TBD (not run) | TBD (not run) |
| False-positive rate (benign fixtures) | see `docs/benchmark.md` (self-authored) | TBD (not run) | TBD (not run) | TBD (not run) | TBD (not run) | TBD (not run) | TBD (not run) |
| Line-level localization | file:line evidence (self-authored corpus) | TBD (not run) | TBD (not run) | TBD (not run) | TBD (not run) | TBD (not run) | TBD (not run) |
| Declared-vs-observed mismatch as primary artifact | yes | TBD (not run) | TBD (not run) | TBD (not run) | TBD (not run) | TBD (not run) | TBD (not run) |
| Executes scanned code | never (invariant tests) | TBD (not run) | TBD (not run) | TBD (not run) | TBD (not run) | TBD (not run) | TBD (not run) |
| Network / account required | never / none | TBD (not run) | TBD (not run) | TBD (not run) | TBD (not run) | TBD (not run) | TBD (not run) |
| Unsupported-analysis warnings | yes, coverage section | TBD (not run) | TBD (not run) | TBD (not run) | TBD (not run) | TBD (not run) | TBD (not run) |
| Safety certification claimed | never | TBD (not run) | TBD (not run) | TBD (not run) | TBD (not run) | TBD (not run) | TBD (not run) |

## How to fill this in honestly

1. Run each rival on the same 50 fixtures in its strongest practical
   configuration; do not cherry-pick weak settings.
2. Record exact tool version, command, and date for every cell.
3. Score detection/false-positive/localization with the same ground
   truth (`expected_capabilities`, `expected_locations`).
4. If a rival cannot consume a fixture format, record that as
   unsupported, not as a miss.
5. Publish misses and false positives for CapWitness too.
