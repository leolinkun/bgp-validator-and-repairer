#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


FATAL_PIPELINE_STATUSES = {"internal_error"}


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Run one NetConfBench baseline property bucket")
    parser.add_argument("--property-type", required=True)
    parser.add_argument("--cases-root", default="cases/netconf")
    parser.add_argument("--output-root", default="runs/baseline")
    parser.add_argument("--timeout-sec", type=int, default=1500)
    parser.add_argument("--max-rounds", type=int, default=8)
    parser.add_argument("--fail-fast", action="store_true")
    parser.add_argument("--resume", action=argparse.BooleanOptionalAction, default=True)
    parser.add_argument("--limit", type=int, default=0)
    parser.add_argument("--skip-tasks", default="")
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument(
        "--max-parallel",
        type=int,
        default=1,
        help="number of tasks to run concurrently within this property bucket (default 1)",
    )
    return parser.parse_args()


def read_json(path: Path, default: Any) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return default


def write_json(path: Path, payload: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def latest_summary(run_root: Path) -> Path | None:
    summaries = sorted(run_root.glob("*/stage_summary.json"), key=lambda path: path.stat().st_mtime, reverse=True)
    return summaries[0] if summaries else None


def read_summary(summary_path: Path | None) -> dict[str, Any]:
    if summary_path is None:
        return {}
    summary = read_json(summary_path, {})
    return summary if isinstance(summary, dict) else {}


def task_already_done(task_out: Path) -> tuple[Path | None, dict[str, Any]]:
    summary_path = latest_summary(task_out)
    if summary_path is None or summary_path.stat().st_size <= 0:
        return None, {}
    return summary_path, read_summary(summary_path)


def tail(text: str, limit: int = 4000) -> str:
    return text[-limit:] if len(text) > limit else text


def with_local_no_proxy(env: dict[str, str]) -> None:
    additions = ["localhost", "127.0.0.1", "::1"]
    for key in ("NO_PROXY", "no_proxy"):
        existing = [item.strip() for item in env.get(key, "").split(",") if item.strip()]
        merged = existing + [item for item in additions if item not in existing]
        env[key] = ",".join(merged)


def run_task(case_dir: Path, output_root: Path, task_id: str, timeout_sec: int, max_rounds: int, resume: bool) -> dict[str, Any]:
    task_out = output_root / task_id
    if resume:
        summary_path, summary = task_already_done(task_out)
        if summary_path is not None:
            return {
                "task_id": task_id,
                "status": "skipped_existing",
                "pipeline_status": str(summary.get("status", "")),
                "rounds": summary.get("rounds", ""),
                "duration_sec": 0.0,
                "run_dir": str(summary_path.parent),
                "timestamp": datetime.now(timezone.utc).isoformat(),
            }

    task_out.mkdir(parents=True, exist_ok=True)
    env = os.environ.copy()
    src_path = str(Path.cwd() / "src")
    env["PYTHONPATH"] = src_path if not env.get("PYTHONPATH") else f"{src_path}{os.pathsep}{env['PYTHONPATH']}"
    env["BGP_VALIDATOR_RUNS_DIR"] = str(task_out)
    env["BGP_VALIDATOR_MAX_REPAIR_ROUNDS"] = str(max_rounds)
    with_local_no_proxy(env)

    start = time.time()
    stdout = ""
    stderr = ""
    returncode: int | None = None
    timed_out = False
    try:
        completed = subprocess.run(
            [sys.executable, "-m", "bgp_validator.cli", "run", "--case", str(case_dir)],
            env=env,
            timeout=timeout_sec,
            check=False,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        stdout = completed.stdout
        stderr = completed.stderr
        returncode = completed.returncode
    except subprocess.TimeoutExpired as exc:
        stdout = exc.stdout if isinstance(exc.stdout, str) else ""
        stderr = exc.stderr if isinstance(exc.stderr, str) else ""
        timed_out = True

    duration = time.time() - start
    if stdout:
        (task_out / "_last_stdout.txt").write_text(stdout, encoding="utf-8")
    if stderr:
        (task_out / "_last_stderr.txt").write_text(stderr, encoding="utf-8")

    if timed_out:
        return {
            "task_id": task_id,
            "status": "timeout",
            "pipeline_status": "",
            "duration_sec": duration,
            "run_dir": "",
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "stdout_tail": tail(stdout),
            "stderr_tail": tail(stderr),
        }

    summary_path = latest_summary(task_out)
    summary = read_summary(summary_path)
    if not summary:
        return {
            "task_id": task_id,
            "status": "crash",
            "pipeline_status": "",
            "returncode": returncode,
            "duration_sec": duration,
            "run_dir": "",
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "stdout_tail": tail(stdout),
            "stderr_tail": tail(stderr),
        }

    return {
        "task_id": task_id,
        "status": "completed",
        "pipeline_status": str(summary.get("status", "")),
        "rounds": summary.get("rounds", ""),
        "returncode": returncode,
        "duration_sec": duration,
        "run_dir": str(summary_path.parent) if summary_path else "",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "stdout_tail": tail(stdout, 1200) if returncode else "",
        "stderr_tail": tail(stderr, 1200) if stderr else "",
    }


def is_fatal(result: dict[str, Any]) -> bool:
    return result.get("status") == "crash" or result.get("pipeline_status") in FATAL_PIPELINE_STATUSES


def update_progress(output_root: Path, ptype: str, result: dict[str, Any]) -> None:
    progress_path = output_root / "_progress.json"
    progress = read_json(progress_path, {})
    if not isinstance(progress, dict):
        progress = {}
    by_type = progress.setdefault("by_type", {})
    rows = by_type.setdefault(ptype, [])
    rows.append(result)
    progress["updated_at"] = datetime.now(timezone.utc).isoformat()
    write_json(progress_path, progress)


def update_failures(output_root: Path, ptype: str, result: dict[str, Any]) -> None:
    failures_path = output_root / "_failures.json"
    failures = read_json(failures_path, [])
    if not isinstance(failures, list):
        failures = []
    failures.append({"property_type": ptype, **result})
    write_json(failures_path, failures)


def prompt_for_next_property_type(
    property_type: str,
    *,
    read_input=None,
    print_fn=None,
) -> bool:
    read_input = input if read_input is None else read_input
    print_fn = print if print_fn is None else print_fn
    try:
        response = read_input(
            f"Finished {property_type}. Enter y to continue to the next property type, anything else to stop: "
        )
    except EOFError:
        print_fn("No confirmation received; stopping.", flush=True)
        return False
    if response.strip().lower() == "y":
        return True
    print_fn("Stopping after the current property type.", flush=True)
    return False


def main() -> int:
    args = parse_args()
    cases_root = Path(args.cases_root).resolve()
    output_root = Path(args.output_root).resolve()
    type_file = output_root / "_by_type" / f"{args.property_type}.json"
    bucket = read_json(type_file, {})
    if not isinstance(bucket, dict) or "task_ids" not in bucket:
        raise SystemExit(f"missing bucket file: {type_file}. Run scripts/group_by_property_type.py first.")

    skipped = {item.strip() for item in args.skip_tasks.split(",") if item.strip()}
    task_ids = [str(item) for item in bucket.get("task_ids", []) if str(item) not in skipped]
    if args.limit > 0:
        task_ids = task_ids[: args.limit]
    if args.dry_run:
        print("\n".join(task_ids))
        return 0

    prior_results = bucket.get("results", [])
    results_by_task = {
        str(item.get("task_id")): item
        for item in prior_results
        if isinstance(item, dict) and item.get("task_id")
    }

    max_parallel = max(1, int(args.max_parallel))
    total = len(task_ids)
    print(f"running {args.property_type}: {total} tasks (max_parallel={max_parallel})", flush=True)

    state_lock = threading.Lock()
    stop_event = threading.Event()
    fatal_seen = False

    def _process(task_id: str) -> tuple[str, dict[str, Any]]:
        if stop_event.is_set():
            return task_id, {
                "task_id": task_id,
                "status": "cancelled",
                "pipeline_status": "",
                "duration_sec": 0.0,
                "run_dir": "",
                "timestamp": datetime.now(timezone.utc).isoformat(),
            }
        case_dir = cases_root / task_id
        if not case_dir.is_dir():
            return task_id, {
                "task_id": task_id,
                "status": "missing_case",
                "pipeline_status": "",
                "duration_sec": 0.0,
                "run_dir": "",
                "timestamp": datetime.now(timezone.utc).isoformat(),
            }
        return task_id, run_task(
            case_dir, output_root, task_id, args.timeout_sec, args.max_rounds, args.resume
        )

    completed_count = 0
    executor = ThreadPoolExecutor(max_workers=max_parallel)
    try:
        futures = [executor.submit(_process, task_id) for task_id in task_ids]
        for future in as_completed(futures):
            try:
                task_id, result = future.result()
            except Exception as exc:  # noqa: BLE001
                print(f"[{args.property_type}] worker raised: {exc!r}", flush=True)
                continue

            with state_lock:
                results_by_task[task_id] = result
                bucket["updated_at"] = datetime.now(timezone.utc).isoformat()
                bucket["results"] = [results_by_task[tid] for tid in task_ids if tid in results_by_task]
                write_json(type_file, bucket)
                update_progress(output_root, args.property_type, result)
                if is_fatal(result):
                    update_failures(output_root, args.property_type, result)
                completed_count += 1
                index = completed_count

            status = result.get("pipeline_status") or result.get("status")
            print(f"[{args.property_type} {index}/{total}] {task_id}: {status}", flush=True)
            if args.fail_fast and is_fatal(result) and not stop_event.is_set():
                stop_event.set()
                fatal_seen = True
                print(f"FATAL [{args.property_type}]: {task_id} {status}", flush=True)
                break
    finally:
        executor.shutdown(wait=True, cancel_futures=stop_event.is_set())

    if fatal_seen:
        return 2

    print(f"done {args.property_type}: {total} tasks", flush=True)
    if not prompt_for_next_property_type(args.property_type):
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
