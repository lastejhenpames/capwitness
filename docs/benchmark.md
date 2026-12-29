# CapWitness fixture benchmark

Corpus: 50 synthetic cases (20 benign / 20 mismatch / 10 dynamic) in `fixtures/cases/`.

> Honesty note: fixtures were authored alongside the rules. Perfect
> scores are a regression check, not independent validation, and not
> a comparison against any other scanner. Rival comparison: not run.

| Metric | Value |
| --- | --- |
| Verdict accuracy | 100.0% |
| Detection precision (capability-case pairs) | 100.0% (tp=41, fp=0) |
| Detection recall (capability-case pairs) | 100.0% (tp=41, fn=0) |
| Detection F1 | 100.0% |
| False-positive rate (pairs) | 0.0% |
| Benign cases with unexpected review capability | 0/20 (0.0%) |
| Localization recall (exact file:line:capability) | 45/45 (100.0%) |
| Localization precision | 100.0% |

## Detection by capability

| Capability | TP | FP | FN | Precision | Recall |
| --- | ---: | ---: | ---: | --- | --- |
| `environment_access` | 4 | 0 | 0 | 100.0% | 100.0% |
| `file_write` | 7 | 0 | 0 | 100.0% | 100.0% |
| `network_access` | 7 | 0 | 0 | 100.0% | 100.0% |
| `obfuscation` | 4 | 0 | 0 | 100.0% | 100.0% |
| `package_install` | 4 | 0 | 0 | 100.0% | 100.0% |
| `read_files` | 6 | 0 | 0 | 100.0% | 100.0% |
| `shell_execution` | 6 | 0 | 0 | 100.0% | 100.0% |
| `write_outside_project` | 3 | 0 | 0 | 100.0% | 100.0% |

## Detection by category

| Category | Cases | TP | FP | FN | Precision | Recall |
| --- | ---: | ---: | ---: | ---: | --- | --- |
| benign | 20 | 14 | 0 | 0 | 100.0% | 100.0% |
| dynamic | 10 | 2 | 0 | 0 | 100.0% | 100.0% |
| mismatch | 20 | 25 | 0 | 0 | 100.0% | 100.0% |

## Cases with any mismatch

None on this synthetic corpus.

