#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


SUPPORTED_TYPES = [
    "export_constraint",
    "isolation",
    "route_aggregation",
    "no_transit",
    "community_tagging",
    "as_path_prepend",
    "med_manipulation",
    "local_preference",
    "path_preference",
]


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Group NetConfBench tasks by imported property type")
    parser.add_argument("--cases-root", default="cases/netconf")
    parser.add_argument("--output-root", default="runs/baseline")
    return parser.parse_args()


def read_json(path: Path, default: Any) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return default


def property_types(case_dir: Path) -> list[str]:
    properties = read_json(case_dir / "properties.json", [])
    types = sorted(
        {
            str(item.get("type", "")).strip()
            for item in properties
            if isinstance(item, dict) and str(item.get("type", "")).strip()
        }
    )
    if types:
        return types

    metadata = read_json(case_dir / "metadata.json", {})
    raw_types = metadata.get("property_types", []) if isinstance(metadata, dict) else []
    return sorted({str(item).strip() for item in raw_types if str(item).strip()})


def bucket_name(types: list[str]) -> str:
    if not types:
        return "_empty"
    if len(types) == 1:
        return types[0]
    return "_mixed"


def main() -> int:
    args = parse_args()
    cases_root = Path(args.cases_root).resolve()
    output_root = Path(args.output_root).resolve()
    by_type_dir = output_root / "_by_type"
    by_type_dir.mkdir(parents=True, exist_ok=True)

    buckets: dict[str, list[str]] = defaultdict(list)
    task_types: dict[str, list[str]] = {}
    for case_dir in sorted(path for path in cases_root.iterdir() if path.is_dir() and path.name.startswith("task_")):
        types = property_types(case_dir)
        task_types[case_dir.name] = types
        buckets[bucket_name(types)].append(case_dir.name)

    generated_at = datetime.now(timezone.utc).isoformat()
    ordered_buckets = SUPPORTED_TYPES + ["_mixed", "_empty"]
    for ptype in ordered_buckets:
        task_ids = sorted(buckets.get(ptype, []))
        bucket_path = by_type_dir / f"{ptype}.json"
        previous = read_json(bucket_path, {})
        results = previous.get("results", []) if isinstance(previous, dict) else []
        payload = {
            "generated_at": generated_at,
            "cases_root": str(cases_root),
            "property_type": ptype,
            "task_count": len(task_ids),
            "task_ids": task_ids,
            "results": results,
        }
        bucket_path.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    index = {
        "generated_at": generated_at,
        "cases_root": str(cases_root),
        "output_root": str(output_root),
        "supported_types": SUPPORTED_TYPES,
        "bucket_order": ordered_buckets,
        "task_total": len(task_types),
        "counts": {ptype: len(buckets.get(ptype, [])) for ptype in ordered_buckets},
        "task_types": task_types,
    }
    (by_type_dir / "_index.json").write_text(json.dumps(index, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    print(f"grouped {len(task_types)} tasks into {by_type_dir}")
    for ptype in ordered_buckets:
        print(f"{ptype}: {len(buckets.get(ptype, []))}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
