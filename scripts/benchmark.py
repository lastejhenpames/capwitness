#!/usr/bin/env python3
"""Run the CapWitness synthetic-fixture benchmark.

Usage (from repo root, no install, no network, fixtures never executed):
    PYTHONPATH=src python3 scripts/benchmark.py
    PYTHONPATH=src python3 scripts/benchmark.py --format json
    PYTHONPATH=src python3 scripts/benchmark.py --output docs/benchmark.md
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from capwitness.benchmark import render_benchmark_markdown, run_benchmark  # noqa: E402


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cases", default=str(
        Path(__file__).resolve().parents[1] / "fixtures" / "cases"),
        help="fixture cases directory (default: fixtures/cases)")
    parser.add_argument("--format", choices=("markdown", "json"), default="markdown")
    parser.add_argument("--output", help="write report to this file instead of stdout")
    args = parser.parse_args(argv)

    report = run_benchmark(args.cases)
    text = (json.dumps(report, indent=2) if args.format == "json"
            else render_benchmark_markdown(report))
    if args.output:
        Path(args.output).write_text(text + "\n", encoding="utf-8")
        print(f"wrote {args.output}")
    else:
        print(text)
    # Nonzero exit if the regression corpus disagrees with authored ground truth.
    d = report["detection_capability_case_pairs"]
    ok = (report["verdict_accuracy"] == 1.0 and d["fp"] == 0 and d["fn"] == 0
          and report["localization"]["localization_recall"] == 1.0)
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
