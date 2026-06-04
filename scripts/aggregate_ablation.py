#!/usr/bin/env python3
from __future__ import annotations

import argparse
import csv
import json
from collections import Counter, defaultdict
from pathlib import Path


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Aggregate BGP validator ablation stage summaries")
    parser.add_argument("--input-root", required=True)
    parser.add_argument("--output-root", required=True)
    parser.add_argument("--baseline-root", default="runs/baseline")
    return parser.parse_args()


def latest_summaries_for_group(group: str, group_root: Path) -> list[tuple[str, str, Path]]:
    rows: list[tuple[str, str, Path]] = []
    if not group_root.exists():
        return rows
    for task_dir in sorted(path for path in group_root.iterdir() if path.is_dir()):
        summaries = sorted(task_dir.glob("*/stage_summary.json"), key=lambda path: path.stat().st_mtime, reverse=True)
        if summaries:
            rows.append((group, task_dir.name, summaries[0]))
    return rows


def latest_summaries(input_root: Path, baseline_root: Path) -> list[tuple[str, str, Path]]:
    rows = latest_summaries_for_group("baseline", baseline_root)
    if not input_root.exists():
        return rows
    for group_dir in sorted(path for path in input_root.iterdir() if path.is_dir()):
        if group_dir.name == "baseline":
            continue
        rows.extend(latest_summaries_for_group(group_dir.name, group_dir))
    return rows


def write_csv(path: Path, fieldnames: list[str], rows: list[dict]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)


def unsupported_intent_types(intent_eval: dict) -> list[str]:
    types: list[str] = []
    for detail in intent_eval.get("intent_details") or []:
        if not isinstance(detail, dict):
            continue
        if detail.get("reason") == "unsupported_intent_type":
            intent_type = str(detail.get("intent_type") or "").strip()
            if intent_type:
                types.append(intent_type)
    return sorted(set(types))


def main() -> int:
    args = parse_args()
    input_root = Path(args.input_root).resolve()
    output_root = Path(args.output_root).resolve()
    baseline_root = Path(args.baseline_root).resolve()
    result_rows: list[dict] = []
    for group, task_id, summary_path in latest_summaries(input_root, baseline_root):
        summary = json.loads(summary_path.read_text(encoding="utf-8"))
        intent_eval = summary.get("intent_eval") or {}
        unsupported_types = unsupported_intent_types(intent_eval)
        repair_memory = summary.get("repair_memory") or {}
        rejections = repair_memory.get("rejections") or []
        parse_errors = sum(
            1
            for signal in rejections
            for attempt in signal.get("attempts", [])
            if attempt.get("reason_code") == "llm.parse_error"
        )
        deterministic_skips = repair_memory.get("deterministic_skipped") or []
        result_rows.append(
            {
                "group": group,
                "task_id": task_id,
                "status": summary.get("status", ""),
                "rounds": summary.get("rounds", 0),
                "syntax_passed": summary.get("syntax_passed", False),
                "local_passed": summary.get("local_passed", False),
                "global_passed": summary.get("global_passed", False),
                "intent_satisfied": intent_eval.get("case_satisfied", ""),
                "intent_satisfaction_rate": intent_eval.get("intent_satisfaction_rate", ""),
                "intent_check_count": summary.get("intent_check_count", 0),
                "intent_check_types": ",".join(str(item) for item in summary.get("intent_check_types", [])),
                "unsupported_intent_type_count": len(unsupported_types),
                "unsupported_intent_types": ",".join(unsupported_types),
                "parse_error_count": parse_errors,
                "deterministic_skip_count": len(deterministic_skips),
                "failure_mode": intent_eval.get("failure_mode") or summary.get("status", ""),
                "duration_seconds": summary.get("duration_seconds", 0.0),
                "run_dir": str(summary_path.parent),
            }
        )

    write_csv(
        output_root / "results.csv",
        [
            "group",
            "task_id",
            "status",
            "rounds",
            "syntax_passed",
            "local_passed",
            "global_passed",
            "intent_satisfied",
            "intent_satisfaction_rate",
            "intent_check_count",
            "intent_check_types",
            "unsupported_intent_type_count",
            "unsupported_intent_types",
            "parse_error_count",
            "deterministic_skip_count",
            "failure_mode",
            "duration_seconds",
            "run_dir",
        ],
        result_rows,
    )

    grouped: dict[str, list[dict]] = defaultdict(list)
    for row in result_rows:
        grouped[row["group"]].append(row)
    summary_rows: list[dict] = []
    for group, rows in sorted(grouped.items()):
        success_count = sum(1 for row in rows if row["status"] == "success")
        rates = [float(row["intent_satisfaction_rate"]) for row in rows if row["intent_satisfaction_rate"] != ""]
        rounds = [int(row["rounds"]) for row in rows]
        failures = Counter(str(row["failure_mode"]) for row in rows)
        statuses = Counter(str(row["status"]) for row in rows)
        unsupported_type_counts = Counter()
        for row in rows:
            for intent_type in str(row["unsupported_intent_types"]).split(","):
                if intent_type:
                    unsupported_type_counts[intent_type] += 1
        parse_error_count = sum(int(row["parse_error_count"]) for row in rows)
        deterministic_skip_count = sum(int(row["deterministic_skip_count"]) for row in rows)
        unsupported_count = sum(int(row["unsupported_intent_type_count"]) for row in rows)
        summary_rows.append(
            {
                "group": group,
                "runs": len(rows),
                "success_rate": success_count / len(rows) if rows else 0.0,
                "mean_intent_satisfaction_rate": sum(rates) / len(rates) if rates else "",
                "mean_rounds": sum(rounds) / len(rounds) if rounds else "",
                "unsupported_intent_type_count": unsupported_count,
                "unsupported_intent_types": json.dumps(dict(sorted(unsupported_type_counts.items())), ensure_ascii=False),
                "parse_error_count": parse_error_count,
                "deterministic_skip_count": deterministic_skip_count,
                "deterministic_skip_rate": deterministic_skip_count / len(rows) if rows else 0.0,
                "statuses": json.dumps(dict(statuses), ensure_ascii=False, sort_keys=True),
                "failure_modes": json.dumps(dict(failures), ensure_ascii=False, sort_keys=True),
            }
        )
    write_csv(
        output_root / "summary.csv",
        [
            "group",
            "runs",
            "success_rate",
            "mean_intent_satisfaction_rate",
            "mean_rounds",
            "unsupported_intent_type_count",
            "unsupported_intent_types",
            "parse_error_count",
            "deterministic_skip_count",
            "deterministic_skip_rate",
            "statuses",
            "failure_modes",
        ],
        summary_rows,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
