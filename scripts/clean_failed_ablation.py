#!/usr/bin/env python3
"""Delete ablation task directories that failed or have internal_error status.

Deletes tasks where:
- No stage_summary.json exists (empty or partial run)
- stage_summary.json exists but status == "internal_error"

Usage:
    PYTHONPATH=src uv run python scripts/clean_failed_ablation.py \
        --output-root runs/ablation --group batfish_tools [--dry-run]
"""
from __future__ import annotations

import argparse
import json
import shutil
import sys
from pathlib import Path


def _read_status(summary_path: Path) -> str | None:
    try:
        return json.loads(summary_path.read_text(encoding="utf-8")).get("status")
    except (OSError, json.JSONDecodeError):
        return None


def find_failed_tasks(group_root: Path) -> list[tuple[Path, str]]:
    """Return (task_dir, reason) for failed or internal_error tasks."""
    results: list[tuple[Path, str]] = []
    if not group_root.is_dir():
        return results
    for task_dir in sorted(group_root.iterdir()):
        if not task_dir.is_dir() or not task_dir.name.startswith("task_"):
            continue
        summaries = list(task_dir.rglob("stage_summary.json"))
        if not summaries:
            # No summary at all
            run_dirs = [d for d in task_dir.iterdir() if d.is_dir()]
            reason = "empty" if not run_dirs else "no_summary"
            results.append((task_dir, reason))
            continue
        # Has summary — check status
        status = _read_status(summaries[0])
        if status == "internal_error":
            results.append((task_dir, "internal_error"))
    return results


def main() -> int:
    parser = argparse.ArgumentParser(description="Clean failed ablation task directories")
    parser.add_argument("--output-root", default="runs/ablation", help="ablation output root")
    parser.add_argument("--group", required=True, help="ablation group name (e.g. batfish_tools)")
    parser.add_argument("--dry-run", action="store_true", help="list without deleting")
    args = parser.parse_args()

    group_root = Path(args.output_root) / args.group
    if not group_root.is_dir():
        print(f"group root not found: {group_root}", file=sys.stderr)
        return 1

    failed = find_failed_tasks(group_root)
    if not failed:
        print("no failed tasks found")
        return 0

    empty = [d for d, r in failed if r == "empty"]
    partial = [d for d, r in failed if r == "no_summary"]
    internal = [d for d, r in failed if r == "internal_error"]

    print(f"Found {len(failed)} failed tasks in '{args.group}':")
    if empty:
        print(f"  empty (no run dir): {len(empty)}")
    if partial:
        print(f"  partial (no stage_summary): {len(partial)}")
    if internal:
        print(f"  internal_error: {len(internal)}")

    if args.dry_run:
        print("\n[dry-run] would delete:")
        for d, reason in failed:
            print(f"  {d.name} ({reason})")
        return 0

    # Confirm
    print(f"\nWill delete {len(failed)} directories:")
    for d, reason in failed[:10]:
        print(f"  {d.name} ({reason})")
    if len(failed) > 10:
        print(f"  ... and {len(failed) - 10} more")

    try:
        confirm = input("\nType 'yes' to confirm: ").strip()
    except (EOFError, KeyboardInterrupt):
        print()
        return 0

    if confirm != "yes":
        print("cancelled")
        return 0

    for d, _ in failed:
        shutil.rmtree(d)
        print(f"  deleted {d.name}")

    print(f"\ndone — {len(failed)} directories removed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
