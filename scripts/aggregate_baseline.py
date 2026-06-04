#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from statistics import median
from typing import Any


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Aggregate NetConfBench baseline batch results")
    parser.add_argument("--output-root", default="runs/baseline")
    return parser.parse_args()


def read_json(path: Path, default: Any) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return default


def latest_summary(task_root: Path) -> Path | None:
    summaries = sorted(task_root.glob("*/stage_summary.json"), key=lambda path: path.stat().st_mtime, reverse=True)
    return summaries[0] if summaries else None


def pct(value: float | None) -> str:
    if value is None:
        return ""
    return f"{value * 100:.1f}%"


def percentile(values: list[int], percentile_rank: float) -> int | None:
    if not values:
        return None
    ordered = sorted(values)
    index = int(round((len(ordered) - 1) * percentile_rank))
    return ordered[index]


def strategy_counts(summary: dict[str, Any]) -> Counter[str]:
    counts: Counter[str] = Counter()
    for log in summary.get("strategy_decisions") or []:
        if not isinstance(log, dict):
            continue
        for decision in log.get("decisions") or []:
            if isinstance(decision, dict):
                strategy = str(decision.get("strategy", "")).strip()
                if strategy:
                    counts[strategy] += 1
    return counts


def load_summary_for_result(output_root: Path, result: dict[str, Any]) -> dict[str, Any]:
    run_dir = Path(str(result.get("run_dir", "")))
    summary_path = run_dir / "stage_summary.json" if run_dir else None
    if summary_path is not None and summary_path.exists():
        summary = read_json(summary_path, {})
        return summary if isinstance(summary, dict) else {}
    task_id = str(result.get("task_id", ""))
    fallback = latest_summary(output_root / task_id) if task_id else None
    if fallback is None:
        return {}
    summary = read_json(fallback, {})
    return summary if isinstance(summary, dict) else {}


def aggregate_bucket(output_root: Path, bucket_path: Path) -> dict[str, Any]:
    bucket = read_json(bucket_path, {})
    results = bucket.get("results", []) if isinstance(bucket, dict) else []
    if not isinstance(results, list):
        results = []

    task_count = int(bucket.get("task_count", len(results))) if isinstance(bucket, dict) else len(results)
    pipeline_statuses: Counter[str] = Counter()
    runner_statuses: Counter[str] = Counter()
    strategies: Counter[str] = Counter()
    rounds: list[int] = []
    successful = 0
    completed = 0
    intent_satisfied = 0
    intent_evaluated = 0
    parse_error_count = 0
    deterministic_skip_count = 0
    repair_rejection_count = 0

    for result in results:
        if not isinstance(result, dict):
            continue
        runner_statuses[str(result.get("status", ""))] += 1
        summary = load_summary_for_result(output_root, result)
        pipeline_status = str(summary.get("status") or result.get("pipeline_status") or "")
        if pipeline_status:
            pipeline_statuses[pipeline_status] += 1
        if summary:
            completed += 1
            if pipeline_status == "success":
                successful += 1
            if isinstance(summary.get("rounds"), int):
                rounds.append(int(summary["rounds"]))
            strategies.update(strategy_counts(summary))
            repair_memory = summary.get("repair_memory") or {}
            if isinstance(repair_memory, dict):
                deterministic_skip_count += len(repair_memory.get("deterministic_skipped") or [])
                rejections = repair_memory.get("rejections") or []
                repair_rejection_count += len(rejections)
                for rejection in rejections:
                    if not isinstance(rejection, dict):
                        continue
                    for attempt in rejection.get("attempts") or []:
                        if isinstance(attempt, dict) and attempt.get("reason_code") == "llm.parse_error":
                            parse_error_count += 1
            intent_eval = summary.get("intent_eval") or {}
            if isinstance(intent_eval, dict) and intent_eval:
                intent_evaluated += 1
                if intent_eval.get("case_satisfied") is True:
                    intent_satisfied += 1

    deterministic_attempted = strategies["deterministic"] + strategies["hybrid"]
    llm_attempted = strategies["llm"] + strategies["exploratory"]
    return {
        "property_type": bucket_path.stem,
        "task_count": task_count,
        "result_count": len(results),
        "completed_with_summary": completed,
        "success_count": successful,
        "success_rate": successful / completed if completed else None,
        "runner_statuses": dict(sorted(runner_statuses.items())),
        "pipeline_statuses": dict(sorted(pipeline_statuses.items())),
        "deterministic_attempted": deterministic_attempted,
        "llm_attempted": llm_attempted,
        "strategy_counts": dict(sorted(strategies.items())),
        "intent_evaluated": intent_evaluated,
        "intent_satisfied": intent_satisfied,
        "intent_satisfied_rate": intent_satisfied / intent_evaluated if intent_evaluated else None,
        "rounds_p50": int(median(rounds)) if rounds else None,
        "rounds_p95": percentile(rounds, 0.95),
        "parse_error_count": parse_error_count,
        "deterministic_skip_count": deterministic_skip_count,
        "repair_rejection_count": repair_rejection_count,
    }


def render_markdown(aggregate: dict[str, Any]) -> str:
    lines = [
        "# Baseline Aggregate",
        "",
        f"- generated_at: {aggregate['generated_at']}",
        f"- task_total: {aggregate['task_total']}",
        f"- completed_with_summary: {aggregate['completed_with_summary']}",
        f"- success_rate: {pct(aggregate['success_rate'])}",
        "",
        "| Property Type | N | Done | Success | Success Rate | Det/Hyb Decisions | LLM/Expl Decisions | Intent Pass | Rounds P50 | Rounds P95 | Statuses |",
        "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|",
    ]
    for row in aggregate["by_property_type"].values():
        statuses = json.dumps(row["pipeline_statuses"], ensure_ascii=False, sort_keys=True)
        lines.append(
            "| {property_type} | {task_count} | {completed_with_summary} | {success_count} | {success_rate} | "
            "{deterministic_attempted} | {llm_attempted} | {intent_satisfied_rate} | {rounds_p50} | {rounds_p95} | `{statuses}` |".format(
                property_type=row["property_type"],
                task_count=row["task_count"],
                completed_with_summary=row["completed_with_summary"],
                success_count=row["success_count"],
                success_rate=pct(row["success_rate"]),
                deterministic_attempted=row["deterministic_attempted"],
                llm_attempted=row["llm_attempted"],
                intent_satisfied_rate=pct(row["intent_satisfied_rate"]),
                rounds_p50="" if row["rounds_p50"] is None else row["rounds_p50"],
                rounds_p95="" if row["rounds_p95"] is None else row["rounds_p95"],
                statuses=statuses,
            )
        )
    lines.append("")
    return "\n".join(lines)


def main() -> int:
    args = parse_args()
    output_root = Path(args.output_root).resolve()
    by_type_dir = output_root / "_by_type"
    bucket_paths = sorted(
        path
        for path in by_type_dir.glob("*.json")
        if path.name != "_index.json"
    )
    rows = [aggregate_bucket(output_root, path) for path in bucket_paths]
    completed = sum(row["completed_with_summary"] for row in rows)
    success = sum(row["success_count"] for row in rows)
    aggregate = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "output_root": str(output_root),
        "task_total": sum(row["task_count"] for row in rows),
        "completed_with_summary": completed,
        "success_count": success,
        "success_rate": success / completed if completed else None,
        "by_property_type": {row["property_type"]: row for row in rows},
    }
    (output_root / "_aggregate.json").write_text(json.dumps(aggregate, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    (output_root / "_aggregate.md").write_text(render_markdown(aggregate), encoding="utf-8")
    print(f"wrote {output_root / '_aggregate.json'}")
    print(f"wrote {output_root / '_aggregate.md'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
