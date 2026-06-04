#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parents[1]
SRC_ROOT = PROJECT_ROOT / "src"
if str(SRC_ROOT) not in sys.path:
    sys.path.insert(0, str(SRC_ROOT))

from bgp_validator.integrations.netconfbench import expand_property_prefixes, parse_task
from bgp_validator.integrations.netconfbench.parser import SUPPORTED_PROPERTY_TYPES


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Import NetConfBench tasks into bgp-validator cases")
    selector = parser.add_mutually_exclusive_group(required=True)
    selector.add_argument("--task-id")
    selector.add_argument("--task-ids")
    selector.add_argument("--all", action="store_true")
    parser.add_argument("--netconfbench-root", default=str(PROJECT_ROOT / "NetConfBench"))
    parser.add_argument("--output-root", default=str(PROJECT_ROOT / "cases" / "netconf"))
    parser.add_argument("--overwrite", action="store_true")
    return parser.parse_args()


def discover_task_ids(netconfbench_root: Path) -> list[str]:
    return sorted(path.stem for path in (netconfbench_root / "metadata").glob("task_*.json"))


def selected_task_ids(args: argparse.Namespace) -> list[str]:
    if args.all:
        return discover_task_ids(Path(args.netconfbench_root))
    if args.task_ids:
        return [item.strip() for item in args.task_ids.split(",") if item.strip()]
    return [args.task_id]


def import_task(task_id: str, netconfbench_root: Path, output_root: Path, overwrite: bool) -> dict[str, Any]:
    task = parse_task(task_id, netconfbench_root)
    case_dir = output_root / task.task_id
    if case_dir.exists() and not overwrite:
        return {
            "task_id": task.task_id,
            "status": "skipped_existing",
            "imported_properties": 0,
            "skipped_properties": len(task.properties),
            "skipped_by_type": dict(Counter(str(prop.get("type")) for prop in task.properties)),
        }

    case_dir.mkdir(parents=True, exist_ok=True)
    configs_dir = case_dir / "configs"
    configs_dir.mkdir(exist_ok=True)

    imported = []
    skipped = []
    for prop in task.properties:
        expanded, reason = expand_property_prefixes(prop, task)
        if expanded is None:
            skipped.append(
                {
                    "property_id": prop.get("id") or prop.get("property_id") or "",
                    "type": prop.get("type", ""),
                    "reason": reason,
                }
            )
            continue
        imported.append(expanded.model_dump(mode="json"))

    (case_dir / "intent.txt").write_text(_render_intent(task.task_id, task.requirements_text), encoding="utf-8")
    (case_dir / "topology.json").write_text(
        json.dumps(task.topology, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )
    (case_dir / "properties.json").write_text(
        json.dumps(imported, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )
    metadata = {
        "source": "netconfbench",
        "task_id": task.task_id,
        "topo_id": task.topo_id,
        "difficulty": task.difficulty,
        "property_types": task.metadata.get("requirement_types", []),
        "supported_property_types": sorted(SUPPORTED_PROPERTY_TYPES),
        "imported_property_count": len(imported),
        "skipped_property_count": len(skipped),
        "generated_at": datetime.now(timezone.utc).isoformat(),
    }
    (case_dir / "metadata.json").write_text(json.dumps(metadata, ensure_ascii=False, indent=2), encoding="utf-8")
    return {
        "task_id": task.task_id,
        "status": "imported",
        "case_dir": str(case_dir),
        "imported_properties": len(imported),
        "skipped_properties": len(skipped),
        "skipped": skipped,
        "skipped_by_type": dict(Counter(item["type"] for item in skipped)),
    }


def _render_intent(task_id: str, requirements_text: str) -> str:
    return (
        f"NetConfBench {task_id} requirements.\n"
        "Structured policy properties are stored in properties.json and are evaluated in parallel.\n\n"
        f"{requirements_text.strip()}\n"
    )


def write_report(output_root: Path, results: list[dict[str, Any]]) -> None:
    imported_by_type: Counter[str] = Counter()
    skipped_by_type: Counter[str] = Counter()
    for result in results:
        skipped_by_type.update(result.get("skipped_by_type", {}))
        task_dir = output_root / str(result.get("task_id", ""))
        properties_path = task_dir / "properties.json"
        if properties_path.exists():
            try:
                imported_by_type.update(item.get("type", "") for item in json.loads(properties_path.read_text(encoding="utf-8")))
            except (OSError, json.JSONDecodeError):
                pass
    payload = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "task_count": len(results),
        "statuses": dict(Counter(item.get("status", "") for item in results)),
        "imported_by_type": dict(imported_by_type),
        "skipped_by_type": dict(skipped_by_type),
        "results": results,
    }
    output_root.mkdir(parents=True, exist_ok=True)
    (output_root / "_import_report.json").write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")


def main() -> int:
    args = parse_args()
    netconfbench_root = Path(args.netconfbench_root).resolve()
    output_root = Path(args.output_root).resolve()
    results = [
        import_task(task_id, netconfbench_root, output_root, overwrite=args.overwrite)
        for task_id in selected_task_ids(args)
    ]
    write_report(output_root, results)
    imported = sum(1 for item in results if item.get("status") == "imported")
    print(f"Imported {imported}/{len(results)} NetConfBench tasks into {output_root}")
    print(f"Report: {output_root / '_import_report.json'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
