#!/usr/bin/env python3
from __future__ import annotations

import argparse
import csv
import json
import os
import signal
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from pathlib import Path


_LIVE_PROCS: set[subprocess.Popen] = set()
_LIVE_PROCS_LOCK = threading.Lock()
_SHUTDOWN = threading.Event()


def _register_proc(proc: subprocess.Popen) -> None:
    with _LIVE_PROCS_LOCK:
        _LIVE_PROCS.add(proc)


def _unregister_proc(proc: subprocess.Popen) -> None:
    with _LIVE_PROCS_LOCK:
        _LIVE_PROCS.discard(proc)


def _signal_children(force: bool) -> None:
    with _LIVE_PROCS_LOCK:
        targets = list(_LIVE_PROCS)
    for proc in targets:
        try:
            if force:
                proc.kill()
            else:
                proc.terminate()
        except ProcessLookupError:
            pass
        except Exception as exc:  # noqa: BLE001
            print(
                f"[ablation] failed to signal pid {proc.pid}: {exc!r}",
                file=sys.stderr,
                flush=True,
            )


def _signal_handler(signum: int, _frame: object) -> None:
    if _SHUTDOWN.is_set():
        print(
            f"\n[ablation] second signal {signum} received — SIGKILL all children, exiting",
            file=sys.stderr,
            flush=True,
        )
        _signal_children(force=True)
        os._exit(130)
    print(
        f"\n[ablation] received signal {signum} — SIGTERM all live children "
        "(press Ctrl+C again within 10s to SIGKILL)",
        file=sys.stderr,
        flush=True,
    )
    _SHUTDOWN.set()
    _signal_children(force=False)


GROUP_ENVS = {
    "baseline": {},
    "no_feedback": {"BGP_VALIDATOR_DISABLE_FEEDBACK": "true"},
    "no_deterministic": {"BGP_VALIDATOR_DISABLE_DETERMINISTIC": "true"},
    "no_multi_patch": {"BGP_VALIDATOR_DISABLE_MULTI_PATCH": "true"},
    "batfish_tools": {"BGP_VALIDATOR_AGENT_MODE": "batfish_tools"},
    "naive_llm": {
        "BGP_VALIDATOR_DISABLE_FEEDBACK": "true",
        "BGP_VALIDATOR_DISABLE_DETERMINISTIC": "true",
        "BGP_VALIDATOR_DISABLE_MULTI_PATCH": "true",
        "BGP_VALIDATOR_DISABLE_STRATEGY_SELECTOR": "true",
    },
}


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Run BGP validator ablation groups with resume support")
    parser.add_argument("--cases-root", required=True)
    parser.add_argument("--output-root", required=True)
    parser.add_argument("--baseline-root", default="runs/baseline")
    parser.add_argument("--groups", default="baseline,no_feedback,no_deterministic,no_multi_patch,naive_llm")
    parser.add_argument("--timeout-sec", type=int, default=1500)
    parser.add_argument("--max-rounds", type=int, default=8)
    parser.add_argument("--resume", action="store_true")
    parser.add_argument("--retry", type=int, default=1)
    parser.add_argument(
        "--max-parallel",
        type=int,
        default=1,
        help="number of tasks to run concurrently within each ablation group (default 1)",
    )
    return parser.parse_args()


def is_case_dir(path: Path) -> bool:
    return (
        path.is_dir()
        and (path / "configs").is_dir()
        and (path / "intent.txt").is_file()
        and (path / "topology.json").is_file()
    )


def discover_cases(cases_root: Path) -> list[tuple[str, Path]]:
    if is_case_dir(cases_root):
        return [(cases_root.name, cases_root)]
    return [
        (case_dir.name, case_dir)
        for case_dir in sorted(path for path in cases_root.iterdir() if path.is_dir())
        if is_case_dir(case_dir)
    ]


def existing_summary(run_root: Path) -> Path | None:
    summaries = sorted(run_root.glob("*/stage_summary.json"), key=lambda path: path.stat().st_mtime, reverse=True)
    return summaries[0] if summaries else None


def read_status(summary_path: Path | None, default: str) -> str:
    if summary_path is None:
        return default
    try:
        return str(json.loads(summary_path.read_text(encoding="utf-8")).get("status") or default)
    except (OSError, json.JSONDecodeError):
        return default


def append_progress(progress_path: Path, row: dict[str, str]) -> None:
    progress_path.parent.mkdir(parents=True, exist_ok=True)
    exists = progress_path.exists()
    with progress_path.open("a", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(
            handle,
            fieldnames=["group", "task_id", "status", "duration_sec", "timestamp", "run_dir", "attempt"],
        )
        if not exists:
            writer.writeheader()
        writer.writerow(row)


def with_local_no_proxy(env: dict[str, str]) -> None:
    additions = ["localhost", "127.0.0.1", "::1"]
    for key in ("NO_PROXY", "no_proxy"):
        existing = [item.strip() for item in env.get(key, "").split(",") if item.strip()]
        env[key] = ",".join(existing + [item for item in additions if item not in existing])


def write_last_output(run_root: Path, stdout: str, stderr: str) -> None:
    run_root.mkdir(parents=True, exist_ok=True)
    if stdout:
        (run_root / "_last_stdout.txt").write_text(stdout, encoding="utf-8")
    if stderr:
        (run_root / "_last_stderr.txt").write_text(stderr, encoding="utf-8")


def group_run_root(output_root: Path, baseline_root: Path, group: str, task_id: str) -> Path:
    if group == "baseline":
        return baseline_root / task_id
    return output_root / group / task_id


def baseline_progress_row(group: str, task_id: str, summary_path: Path | None) -> dict[str, str]:
    return {
        "group": group,
        "task_id": task_id,
        "status": read_status(summary_path, "baseline_missing") if summary_path is not None else "baseline_missing",
        "duration_sec": "0.000",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "run_dir": str(summary_path.parent) if summary_path is not None else "",
        "attempt": "external_baseline",
    }


def run_one(
    case_path: Path,
    run_root: Path,
    group: str,
    group_env: dict[str, str],
    timeout_sec: int,
    max_rounds: int,
) -> tuple[str, float, str]:
    env = os.environ.copy()
    env.update(group_env)
    env["BGP_VALIDATOR_ABLATION_LABEL"] = group
    env["BGP_VALIDATOR_RUNS_DIR"] = str(run_root)
    env["BGP_VALIDATOR_MAX_REPAIR_ROUNDS"] = str(max_rounds)
    src_path = str(Path.cwd() / "src")
    env["PYTHONPATH"] = src_path if not env.get("PYTHONPATH") else f"{src_path}{os.pathsep}{env['PYTHONPATH']}"
    with_local_no_proxy(env)
    start = time.time()
    if _SHUTDOWN.is_set():
        return "aborted", 0.0, ""
    proc = subprocess.Popen(
        [sys.executable, "-m", "bgp_validator.cli", "run", "--case", str(case_path)],
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    _register_proc(proc)
    try:
        try:
            stdout, stderr = proc.communicate(timeout=timeout_sec)
        except subprocess.TimeoutExpired:
            proc.terminate()
            try:
                stdout, stderr = proc.communicate(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()
                stdout, stderr = proc.communicate()
            return "timeout", time.time() - start, ""
    finally:
        _unregister_proc(proc)
    duration = time.time() - start
    if _SHUTDOWN.is_set():
        return "aborted", duration, ""
    write_last_output(run_root, stdout or "", stderr or "")
    summary_path = existing_summary(run_root)
    status = read_status(summary_path, "process_failed" if proc.returncode else "unknown")
    if proc.returncode and status == "unknown":
        status = "process_failed"
    return status, duration, str(summary_path.parent) if summary_path else ""


def _process_task(
    *,
    group: str,
    task_id: str,
    case_path: Path,
    output_root: Path,
    baseline_root: Path,
    progress_path: Path,
    progress_lock: threading.Lock,
    resume: bool,
    retry: int,
    timeout_sec: int,
    max_rounds: int,
) -> tuple[str, str, float, str]:
    run_root = group_run_root(output_root, baseline_root, group, task_id)
    if group == "baseline":
        summary = existing_summary(run_root)
        row = baseline_progress_row(group, task_id, summary)
        with progress_lock:
            append_progress(progress_path, row)
        return task_id, row["status"], 0.0, row["run_dir"]
    if resume:
        summary = existing_summary(run_root)
        if summary is not None:
            row = {
                "group": group,
                "task_id": task_id,
                "status": read_status(summary, "skipped"),
                "duration_sec": "0.000",
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "run_dir": str(summary.parent),
                "attempt": "skip",
            }
            with progress_lock:
                append_progress(progress_path, row)
            return task_id, row["status"], 0.0, row["run_dir"]
    final_status = "not_run"
    final_duration = 0.0
    final_run_dir = ""
    for attempt in range(retry + 1):
        if _SHUTDOWN.is_set():
            final_status = "aborted"
            break
        status, duration, run_dir = run_one(
            case_path,
            run_root,
            group,
            GROUP_ENVS[group],
            timeout_sec,
            max_rounds,
        )
        final_status, final_duration, final_run_dir = status, duration, run_dir
        row = {
            "group": group,
            "task_id": task_id,
            "status": status,
            "duration_sec": f"{duration:.3f}",
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "run_dir": run_dir,
            "attempt": str(attempt + 1),
        }
        with progress_lock:
            append_progress(progress_path, row)
        if status == "success" or status == "aborted":
            break
    return task_id, final_status, final_duration, final_run_dir


def main() -> int:
    args = parse_args()
    cases_root = Path(args.cases_root).resolve()
    output_root = Path(args.output_root).resolve()
    baseline_root = Path(args.baseline_root).resolve()
    groups = [item.strip() for item in args.groups.split(",") if item.strip()]
    cases = discover_cases(cases_root)
    if not cases:
        raise SystemExit(
            f"no NetConfBench task dirs discovered under {cases_root}; "
            "expected task_xxx dirs containing configs/, intent.txt, and topology.json"
        )
    progress_path = output_root / "progress.csv"
    progress_lock = threading.Lock()
    max_parallel = max(1, int(args.max_parallel))
    total = len(cases)

    signal.signal(signal.SIGINT, _signal_handler)
    signal.signal(signal.SIGTERM, _signal_handler)

    for group in groups:
        if _SHUTDOWN.is_set():
            print(
                "[ablation] shutdown requested — skipping remaining groups",
                file=sys.stderr,
                flush=True,
            )
            break
        if group not in GROUP_ENVS:
            raise SystemExit(f"unknown ablation group: {group}")
        # baseline group is a fast read-only check; force serial to keep ordering tidy.
        group_workers = 1 if group == "baseline" else max_parallel
        print(
            f"running {group}: {total} tasks (max_parallel={group_workers})",
            flush=True,
        )
        completed_count = 0
        executor = ThreadPoolExecutor(max_workers=group_workers)
        try:
            futures = [
                executor.submit(
                    _process_task,
                    group=group,
                    task_id=task_id,
                    case_path=case_path,
                    output_root=output_root,
                    baseline_root=baseline_root,
                    progress_path=progress_path,
                    progress_lock=progress_lock,
                    resume=args.resume,
                    retry=args.retry,
                    timeout_sec=args.timeout_sec,
                    max_rounds=args.max_rounds,
                )
                for task_id, case_path in cases
            ]
            for future in as_completed(futures):
                if _SHUTDOWN.is_set():
                    for pending in futures:
                        pending.cancel()
                    break
                try:
                    task_id, status, duration, run_dir = future.result()
                except Exception as exc:  # noqa: BLE001
                    print(f"[{group}] worker raised: {exc!r}", flush=True)
                    continue
                completed_count += 1
                print(
                    f"[{group} {completed_count}/{total}] {task_id}: {status} "
                    f"{duration:.1f}s {run_dir}",
                    flush=True,
                )
        finally:
            executor.shutdown(wait=True, cancel_futures=True)
    return 130 if _SHUTDOWN.is_set() else 0


if __name__ == "__main__":
    raise SystemExit(main())
