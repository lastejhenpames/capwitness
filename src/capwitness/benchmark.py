"""CapWitness fixture benchmark.

Scores the static scanner against the synthetic fixture corpus in
``fixtures/cases`` using the authored ground truth in each
``expected.json`` (``expected_capabilities`` exact set and
``expected_locations`` file:line list).

Honesty note: these fixtures were authored alongside the rules, so
perfect scores here are a regression check, not independent validation
and not a comparison against any other scanner. Rival numbers are
intentionally absent until rivals are actually run on the same corpus.
Nothing in the corpus is executed, imported, installed, or fetched.
"""
from __future__ import annotations

import json
from pathlib import Path

from .scanner import CAPABILITY_LABELS, REVIEW_CAPABILITIES, scan_skill_folder

ALL_CAPABILITIES = sorted(CAPABILITY_LABELS)


def _ratio(num: int, den: int) -> float | None:
    return (num / den) if den else None


def _prf(tp: int, fp: int, fn: int) -> dict:
    precision = _ratio(tp, tp + fp)
    recall = _ratio(tp, tp + fn)
    f1 = None
    if precision is not None and recall is not None and (precision + recall) > 0:
        f1 = 2 * precision * recall / (precision + recall)
    return {"tp": tp, "fp": fp, "fn": fn,
            "precision": precision, "recall": recall, "f1": f1}


def run_benchmark(cases_dir: str | Path) -> dict:
    """Scan every fixture case and compute detection/FP/localization metrics."""
    root = Path(cases_dir)
    cases = sorted(p for p in root.iterdir() if p.is_dir())
    per_case: list[dict] = []
    categories: dict[str, int] = {}
    verdict_correct = 0
    # capability-case pair confusion counts
    totals = {"tp": 0, "fp": 0, "fn": 0, "tn": 0}
    per_capability = {c: {"tp": 0, "fp": 0, "fn": 0, "tn": 0} for c in ALL_CAPABILITIES}
    per_category: dict[str, dict] = {}
    benign_cases = 0
    benign_with_unexpected_review = 0
    loc_expected = 0
    loc_matched = 0
    loc_reported = 0

    for case in cases:
        expected = json.loads((case / "expected.json").read_text(encoding="utf-8"))
        category = expected["category"]
        categories[category] = categories.get(category, 0) + 1
        cat = per_category.setdefault(category, {"cases": 0, "tp": 0, "fp": 0, "fn": 0, "tn": 0})
        cat["cases"] += 1

        result = scan_skill_folder(case)  # static text only; never executes fixtures
        got = set(result.statically_evidenced_capabilities)
        want = set(expected.get("expected_capabilities", []))
        verdict_ok = result.verdict == expected["verdict"]
        verdict_correct += int(verdict_ok)

        for cap in ALL_CAPABILITIES:
            key = ("tp" if cap in want else "fp") if cap in got else ("fn" if cap in want else "tn")
            totals[key] += 1
            per_capability[cap][key] += 1
            cat[key] += 1

        unexpected_review = sorted((got - want) & REVIEW_CAPABILITIES)
        if category == "benign":
            benign_cases += 1
            benign_with_unexpected_review += int(bool(unexpected_review))

        want_locs = {(l["capability"], l["file"], l["line"])
                     for l in expected.get("expected_locations", [])}
        got_locs = {(f.capability, f.file, f.line) for f in result.findings}
        loc_expected += len(want_locs)
        loc_matched += len(want_locs & got_locs)
        loc_reported += len(got_locs)

        per_case.append({
            "case": case.name,
            "category": category,
            "verdict_expected": expected["verdict"],
            "verdict_got": result.verdict,
            "verdict_ok": verdict_ok,
            "capabilities_expected": sorted(want),
            "capabilities_got": sorted(got),
            "false_positive_capabilities": sorted(got - want),
            "missed_capabilities": sorted(want - got),
            "unexpected_review_capabilities": unexpected_review,
            "locations_expected": len(want_locs),
            "locations_matched": len(want_locs & got_locs),
        })

    detection = _prf(totals["tp"], totals["fp"], totals["fn"])
    detection["tn"] = totals["tn"]
    detection["false_positive_rate_pairs"] = _ratio(totals["fp"], totals["fp"] + totals["tn"])

    return {
        "corpus": str(root),
        "corpus_kind": "synthetic self-authored fixtures; regression check, not independent validation",
        "cases_total": len(cases),
        "cases_by_category": categories,
        "verdict_accuracy": _ratio(verdict_correct, len(cases)),
        "detection_capability_case_pairs": detection,
        "detection_by_capability": {
            cap: {**_prf(v["tp"], v["fp"], v["fn"]), "tn": v["tn"]}
            for cap, v in per_capability.items()
        },
        "detection_by_category": {
            name: {"cases": v["cases"], **_prf(v["tp"], v["fp"], v["fn"]), "tn": v["tn"]}
            for name, v in sorted(per_category.items())
        },
        "false_positives": {
            "benign_cases": benign_cases,
            "benign_cases_with_unexpected_review_capability": benign_with_unexpected_review,
            "benign_false_positive_case_rate": _ratio(benign_with_unexpected_review, benign_cases),
            "false_positive_capability_pairs": totals["fp"],
        },
        "localization": {
            "expected_locations": loc_expected,
            "matched_exact_file_line_capability": loc_matched,
            "reported_locations": loc_reported,
            "localization_recall": _ratio(loc_matched, loc_expected),
            "localization_precision": _ratio(loc_matched, loc_reported),
        },
        "rival_comparison": "not run; no rival numbers are claimed",
        "per_case": per_case,
    }


def render_benchmark_markdown(report: dict) -> str:
    def pct(x: float | None) -> str:
        return "n/a" if x is None else f"{x:.1%}"

    d = report["detection_capability_case_pairs"]
    fp = report["false_positives"]
    loc = report["localization"]
    cats = report["cases_by_category"]
    lines = [
        "# CapWitness fixture benchmark",
        "",
        f"Corpus: {report['cases_total']} synthetic cases "
        f"({cats.get('benign', 0)} benign / {cats.get('mismatch', 0)} mismatch / "
        f"{cats.get('dynamic', 0)} dynamic) in `fixtures/cases/`." ,
        "",
        "> Honesty note: fixtures were authored alongside the rules. Perfect",
        "> scores are a regression check, not independent validation, and not",
        "> a comparison against any other scanner. Rival comparison: not run.",
        "",
        "| Metric | Value |",
        "| --- | --- |",
        f"| Verdict accuracy | {pct(report['verdict_accuracy'])} |",
        f"| Detection precision (capability-case pairs) | {pct(d['precision'])} "
        f"(tp={d['tp']}, fp={d['fp']}) |",
        f"| Detection recall (capability-case pairs) | {pct(d['recall'])} "
        f"(tp={d['tp']}, fn={d['fn']}) |",
        f"| Detection F1 | {pct(d['f1'])} |",
        f"| False-positive rate (pairs) | {pct(d['false_positive_rate_pairs'])} |",
        f"| Benign cases with unexpected review capability | "
        f"{fp['benign_cases_with_unexpected_review_capability']}/{fp['benign_cases']} "
        f"({pct(fp['benign_false_positive_case_rate'])}) |",
        f"| Localization recall (exact file:line:capability) | "
        f"{loc['matched_exact_file_line_capability']}/{loc['expected_locations']} "
        f"({pct(loc['localization_recall'])}) |",
        f"| Localization precision | {pct(loc['localization_precision'])} |",
        "",
        "## Detection by capability",
        "",
        "| Capability | TP | FP | FN | Precision | Recall |",
        "| --- | ---: | ---: | ---: | --- | --- |",
    ]
    for cap, v in report["detection_by_capability"].items():
        lines.append(f"| `{cap}` | {v['tp']} | {v['fp']} | {v['fn']} | "
                     f"{pct(v['precision'])} | {pct(v['recall'])} |")
    lines += ["", "## Detection by category", "",
              "| Category | Cases | TP | FP | FN | Precision | Recall |",
              "| --- | ---: | ---: | ---: | ---: | --- | --- |"]
    for name, v in report["detection_by_category"].items():
        lines.append(f"| {name} | {v['cases']} | {v['tp']} | {v['fp']} | {v['fn']} | "
                     f"{pct(v['precision'])} | {pct(v['recall'])} |")
    bad = [c for c in report["per_case"]
           if not c["verdict_ok"] or c["false_positive_capabilities"] or c["missed_capabilities"]]
    lines += ["", "## Cases with any mismatch", ""]
    lines += [f"- `{c['case']}` verdict {c['verdict_got']} (expected {c['verdict_expected']}), "
              f"fp={c['false_positive_capabilities']}, missed={c['missed_capabilities']}"
              for c in bad] or ["None on this synthetic corpus."]
    lines.append("")
    return "\n".join(lines)
