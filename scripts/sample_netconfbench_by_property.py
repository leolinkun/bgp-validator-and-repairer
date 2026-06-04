#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
from collections import defaultdict
from pathlib import Path


DEFAULT_TYPES = [
    "community_tagging",
    "path_preference",
    "route_aggregation",
    "med_manipulation",
    "no_transit",
    "local_preference",
    "as_path_prepend",
]


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Sample NetConfBench cases by property type")
    parser.add_argument("--cases-root", default="cases/netconf")
    parser.add_argument("--types", default=",".join(DEFAULT_TYPES))
    parser.add_argument("--per-type", type=int, default=10)
    parser.add_argument("--output", default="_phase6_b_sample.json")
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    cases_root = Path(args.cases_root)
    requested_types = [item.strip() for item in args.types.split(",") if item.strip()]
    by_type: dict[str, list[tuple[int, str]]] = defaultdict(list)
    for metadata_path in cases_root.glob("*/metadata.json"):
        metadata = json.loads(metadata_path.read_text(encoding="utf-8"))
        task_id = str(metadata.get("task_id") or metadata_path.parent.name)
        num_requirements = int(metadata.get("num_requirements") or len(metadata.get("property_types", [])) or 999)
        for property_type in metadata.get("property_types", []):
            if property_type in requested_types:
                by_type[property_type].append((num_requirements, task_id))

    sample = {}
    warnings = []
    for property_type in requested_types:
        tasks = sorted(by_type.get(property_type, []), key=lambda item: (item[0], item[1]))
        selected = [task_id for _, task_id in tasks[: args.per_type]]
        sample[property_type] = selected
        if len(selected) < args.per_type:
            warnings.append(f"{property_type}: only {len(selected)} tasks available")

    output_path = Path(args.output)
    if not output_path.is_absolute():
        output_path = cases_root / output_path
    output_path.write_text(json.dumps({"sample": sample, "warnings": warnings}, ensure_ascii=False, indent=2), encoding="utf-8")
    for warning in warnings:
        print(f"WARNING: {warning}")
    print(f"Wrote {output_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
