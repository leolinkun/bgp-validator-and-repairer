from __future__ import annotations

import json
import logging
from pathlib import Path
from statistics import mean
from typing import Any

from bgp_validator.models import Diagnostic, RunReport
from bgp_validator.utils import to_json_safe


def issue_stage(issue: Diagnostic) -> str:
    return issue.stage_detected


def issue_message(issue: Diagnostic) -> str:
    return issue.message


class RunLogger:
    def __init__(self, run_dir: Path, run_id: str, case_name: str):
        self.run_dir = Path(run_dir)
        self.run_id = run_id
        self.case_name = case_name
        self.run_dir.mkdir(parents=True, exist_ok=True)
        self.logger = logging.getLogger(f"bgp_validator.run.{run_id}")
        self.logger.setLevel(logging.INFO)
        self.logger.propagate = False
        for handler in list(self.logger.handlers):
            self.logger.removeHandler(handler)
            handler.close()

        formatter = logging.Formatter("%(asctime)s %(levelname)s %(message)s")

        run_handler = logging.FileHandler(self.run_dir / "run.log", encoding="utf-8")
        run_handler.setLevel(logging.INFO)
        run_handler.setFormatter(formatter)
        self.logger.addHandler(run_handler)

        error_handler = logging.FileHandler(self.run_dir / "error.log", encoding="utf-8", delay=True)
        error_handler.setLevel(logging.ERROR)
        error_handler.setFormatter(formatter)
        self.logger.addHandler(error_handler)

    def event(self, event: str, **payload: Any) -> None:
        self.logger.info("%s | %s", event, json.dumps(to_json_safe(payload), ensure_ascii=False, sort_keys=True))

    def error_event(self, event: str, **payload: Any) -> None:
        self.logger.error("%s | %s", event, json.dumps(to_json_safe(payload), ensure_ascii=False, sort_keys=True))

    def exception(self, event: str, exc: Exception, **payload: Any) -> None:
        safe_payload = {
            **to_json_safe(payload),
            "exception_type": exc.__class__.__name__,
            "message": str(exc),
        }
        self.logger.exception("%s | %s", event, json.dumps(safe_payload, ensure_ascii=False, sort_keys=True))

    def stage_started(self, stage: str, round_index: int) -> None:
        self.event(f"{stage}_started", round_index=round_index, stage=stage)

    def stage_completed(self, stage: str, round_index: int, issue_count: int, issue_types: list[str]) -> None:
        self.event(
            f"{stage}_completed",
            round_index=round_index,
            stage=stage,
            issue_count=issue_count,
            issue_types=sorted(issue_types),
        )


def failed_stage(report: RunReport) -> str:
    blocking_issue = _first_blocking_issue(report)
    if blocking_issue is not None:
        return issue_stage(blocking_issue)
    if report.local_passed and not report.global_passed:
        return "global"
    if report.syntax_passed and not report.local_passed:
        return "local"
    return "syntax"


def top_reason(report: RunReport) -> str:
    blocking_issue = _first_blocking_issue(report)
    if blocking_issue is not None:
        return issue_message(blocking_issue)
    return report.status


def _first_blocking_issue(report: RunReport):
    for issue in report.issues:
        if issue.severity != "warning":
            return issue
    return report.issues[0] if report.issues else None


def format_run_summary(report: RunReport, run_dir: Path) -> str:
    final_report_path = Path(run_dir) / "final_report.md"
    lines = [
        f"Case: {report.case_name}",
        f"Status: {report.status}",
        f"Rounds: {report.rounds}",
        f"Stages: syntax={'passed' if report.syntax_passed else 'not passed'}, "
        f"local={'passed' if report.local_passed else 'not passed'}, "
        f"global={'passed' if report.global_passed else 'not passed'}",
        f"Run dir: {run_dir}",
    ]
    if report.syntax_rewrite_rounds:
        latest_round = report.syntax_rewrite_rounds[-1]
        nodes = ",".join(latest_round.rewritten_nodes) if latest_round.rewritten_nodes else "none"
        reason = f" reason={latest_round.failure_reason}" if latest_round.failure_reason else ""
        lines.append(f"Last syntax rewrite: round {latest_round.round_index} nodes={nodes}{reason}")
    if report.status == "success":
        lines.append(f"Final report: {final_report_path}")
    else:
        lines.extend(
            [
                f"Failed stage: {failed_stage(report)}",
                f"Top reason: {top_reason(report)}",
                "Suggested files:",
                f"- {Path(run_dir) / 'error.log'}",
                f"- {Path(run_dir) / 'verification_issues.json'}",
                f"- {Path(run_dir) / 'batfish_question_rows.json'}",
                f"- {final_report_path}",
            ]
        )
    return "\n".join(lines) + "\n"


def build_eval_summary(results: list[dict[str, Any]], eval_dir: Path) -> tuple[dict[str, Any], str]:
    total_cases = len(results)
    success_count = sum(1 for item in results if item["status"] == "success")
    failure_count = total_cases - success_count
    average_rounds = mean(item["rounds"] for item in results) if results else 0.0
    failed_cases = [
        {
            "case": item["case"],
            "status": item["status"],
            "run_dir": item["run_dir"],
            "failed_stage": failed_stage(item["report"]),
            "top_reason": top_reason(item["report"]),
        }
        for item in results
        if item["status"] != "success"
    ]
    payload = {
        "total_cases": total_cases,
        "success_count": success_count,
        "failure_count": failure_count,
        "average_rounds": average_rounds,
        "failed_cases": [
            {
                "case": item["case"],
                "status": item["status"],
                "run_dir": item["run_dir"],
                "failed_stage": item["failed_stage"],
                "top_reason": item["top_reason"],
            }
            for item in failed_cases
        ],
        "eval_dir": str(eval_dir),
        "cases": [
            {
                "case": item["case"],
                "status": item["status"],
                "rounds": item["rounds"],
                "run_dir": item["run_dir"],
            }
            for item in results
        ],
    }
    lines = [
        f"Eval summary: {total_cases} cases",
        f"Success: {success_count}",
        f"Failure: {failure_count}",
        f"Average rounds: {average_rounds:.2f}",
        f"Eval dir: {eval_dir}",
    ]
    if failed_cases:
        lines.append("Failed cases:")
        for item in failed_cases:
            lines.append(f"- {item['case']}: {item['status']} ({item['failed_stage']}) -> {item['top_reason']}")
    return payload, "\n".join(lines) + "\n"
