#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
from pathlib import Path


DEFAULT_MODULES = [
    "src/bgp_validator/langchain/syntax_rewriter.py",
    "src/bgp_validator/generator/policy_generator.py",
    "src/bgp_validator/planner/topology_planner.py",
]


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Check selected module coverage from coverage.json")
    parser.add_argument("--coverage-json", default="coverage.json")
    parser.add_argument("--fail-under", type=float, default=80.0)
    parser.add_argument("modules", nargs="*", default=DEFAULT_MODULES)
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    payload = json.loads(Path(args.coverage_json).read_text(encoding="utf-8"))
    files = payload.get("files", {})
    failed: list[str] = []
    for module in args.modules:
        normalized = module.replace("\\", "/")
        entry = files.get(normalized)
        if entry is None:
            failed.append(f"{module}: missing from coverage data")
            continue
        percent = float(entry.get("summary", {}).get("percent_covered", 0.0))
        print(f"{module}: {percent:.2f}%")
        if percent < args.fail_under:
            failed.append(f"{module}: {percent:.2f}% < {args.fail_under:.2f}%")
    if failed:
        print("coverage threshold failed:")
        for item in failed:
            print(f"- {item}")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
