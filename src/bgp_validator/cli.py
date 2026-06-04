from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

from bgp_validator.pipeline import Pipeline
from bgp_validator.run_logging import build_eval_summary, format_run_summary
from bgp_validator.verifiers.batfish_syntax import BatfishError


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="LangChain BGP validator CLI")
    subparsers = parser.add_subparsers(dest="command", required=True)

    run_parser = subparsers.add_parser("run", help="Run a single case")
    run_parser.add_argument("--case", required=True)

    eval_parser = subparsers.add_parser("eval", help="Run all cases under a root directory")
    eval_parser.add_argument("--cases-root", required=True)

    inspect_parser = subparsers.add_parser("inspect", help="Inspect a previous run")
    inspect_parser.add_argument("--run-id", required=True)

    return parser


def _project_root() -> Path:
    return Path(__file__).resolve().parents[2]


def _create_pipeline() -> Pipeline:
    return Pipeline(_project_root())


def cmd_run(case_path: str) -> int:
    pipeline = _create_pipeline()
    pipeline.ensure_batfish_ready()
    report, run_dir = pipeline.run_case(case_path)
    summary_path = run_dir / "console_summary.txt"
    if summary_path.exists():
        print(summary_path.read_text(encoding="utf-8"), end="")
    else:
        print(format_run_summary(report, run_dir), end="")
    return 0 if report.status == "success" else 1


def cmd_eval(cases_root: str) -> int:
    project_root = _project_root()
    pipeline = _create_pipeline()
    pipeline.ensure_batfish_ready()
    root = Path(cases_root).resolve()
    case_dirs = sorted(path for path in root.iterdir() if path.is_dir())
    results = []
    for case_dir in case_dirs:
        report, run_dir = pipeline.run_case(case_dir)
        results.append(
            {
                "case": case_dir.name,
                "run_dir": str(run_dir),
                "status": report.status,
                "rounds": report.rounds,
                "report": report,
            }
        )
    eval_dir = project_root / "runs" / f"eval-{datetime.now(timezone.utc).strftime('%Y%m%d%H%M%S')}"
    eval_dir.mkdir(parents=True, exist_ok=True)
    payload, summary_text = build_eval_summary(results, eval_dir)
    (eval_dir / "summary.json").write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    (eval_dir / "console_summary.txt").write_text(summary_text, encoding="utf-8")
    print(summary_text, end="")
    return 0 if all(item["status"] == "success" for item in results) else 1


def cmd_inspect(run_id: str) -> int:
    run_dir = _project_root() / "runs" / run_id
    console_summary_path = run_dir / "console_summary.txt"
    stage_summary_path = run_dir / "stage_summary.json"
    if console_summary_path.exists():
        print(console_summary_path.read_text(encoding="utf-8"), end="")
        return 0
    if stage_summary_path.exists():
        print(stage_summary_path.read_text(encoding="utf-8"), end="")
        return 0
    raise FileNotFoundError(f"Run summary not found: {run_dir}")


def main() -> int:
    args = build_parser().parse_args()
    try:
        if args.command == "run":
            return cmd_run(args.case)
        if args.command == "eval":
            return cmd_eval(args.cases_root)
        if args.command == "inspect":
            return cmd_inspect(args.run_id)
    except (ValueError, BatfishError) as exc:
        print(str(exc), file=sys.stderr)
        return 1
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
