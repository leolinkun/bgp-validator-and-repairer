from __future__ import annotations

import json
from pathlib import Path

from bgp_validator.models import Diagnostic, PipelineState, RunReport
from bgp_validator.utils import assert_json_safe


def issue_stage(issue: Diagnostic) -> str:
    return issue.stage_detected


def issue_code(issue: Diagnostic) -> str:
    return issue.code


def issue_node(issue: Diagnostic) -> str:
    return issue.scope.node


def issue_message(issue: Diagnostic) -> str:
    return issue.message


class ReportWriter:
    def write(self, run_dir: Path, state: PipelineState, report: RunReport, agent_trace: list[dict]) -> None:
        run_dir.mkdir(parents=True, exist_ok=True)
        configs_dir = run_dir / "configs"
        configs_dir.mkdir(parents=True, exist_ok=True)
        for node, config in state.configs.items():
            (configs_dir / f"{node}.cfg").write_text(config, encoding="utf-8")

        self._write_json(run_dir / "intent_spec.json", [intent.model_dump(mode="json") for intent in state.intents], "intent_spec")
        self._write_json(
            run_dir / "topology_plan.json",
            state.topology_plan.model_dump(mode="json") if state.topology_plan else {},
            "topology_plan",
        )
        self._write_json(
            run_dir / "verification_issues.json",
            [issue.model_dump(mode="json") for issue in state.issues],
            "verification_issues",
        )
        self._write_json(
            run_dir / "batfish_snapshot_context.json",
            state.batfish_snapshot_context.model_dump(mode="json") if state.batfish_snapshot_context else {},
            "batfish_snapshot_context",
        )
        self._write_json(
            run_dir / "batfish_fact_bundle.json",
            state.batfish_fact_bundle.model_dump(mode="json") if state.batfish_fact_bundle else {},
            "batfish_fact_bundle",
        )
        self._write_json(
            run_dir / "batfish_question_rows.json",
            state.batfish_question_rows,
            "batfish_question_rows",
        )
        self._write_json(
            run_dir / "batfish_tool_calls.json",
            state.batfish_tool_calls,
            "batfish_tool_calls",
        )
        self._write_json(
            run_dir / "syntax_rewrite_rounds.json",
            [item.model_dump(mode="json") for item in state.syntax_rewrite_rounds],
            "syntax_rewrite_rounds",
        )
        self._write_json(
            run_dir / "repair_memory.json",
            state.repair_memory.model_dump(mode="json"),
            "repair_memory",
        )
        (run_dir / "repair_history.jsonl").write_text(
            "\n".join(json.dumps(entry.model_dump(mode="json"), ensure_ascii=False) for entry in state.repair_history),
            encoding="utf-8",
        )
        (run_dir / "agent_trace.jsonl").write_text(
            "\n".join(json.dumps(item, ensure_ascii=False) for item in agent_trace),
            encoding="utf-8",
        )
        self._write_json(run_dir / "stage_summary.json", report.model_dump(mode="json"), "stage_summary")
        (run_dir / "final_report.md").write_text(self._render_markdown(report, state), encoding="utf-8")

    @staticmethod
    def write_console_summary(run_dir: Path, summary_text: str) -> None:
        (run_dir / "console_summary.txt").write_text(summary_text, encoding="utf-8")

    @staticmethod
    def _write_json(path: Path, data, context: str) -> None:
        assert_json_safe(data, context)
        path.write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")

    @staticmethod
    def _render_markdown(report: RunReport, state: PipelineState) -> str:
        lines = [
            f"# Run Report: {report.case_name}",
            "",
            f"- status: {report.status}",
            f"- agent_mode: {report.agent_mode}",
            f"- rounds: {report.rounds}",
            f"- syntax_passed: {report.syntax_passed}",
            f"- local_passed: {report.local_passed}",
            f"- global_passed: {report.global_passed}",
            f"- duration_seconds: {report.duration_seconds:.3f}",
            "",
            "## Timeline",
        ]
        if not report.syntax_rewrite_rounds:
            lines.append("- no syntax rewrite rounds recorded")
        else:
            for round_data in report.syntax_rewrite_rounds:
                nodes = ", ".join(round_data.rewritten_nodes) if round_data.rewritten_nodes else "none"
                suffix = f" reason={round_data.failure_reason}" if round_data.failure_reason else ""
                lines.append(
                    f"- round {round_data.round_index}: status={round_data.status} "
                    f"nodes={nodes} issues={round_data.issue_count}{suffix}"
                )
        lines.extend(
            [
                "",
                "## Issues",
            ]
        )
        if not report.issues:
            lines.append("- none")
        else:
            for issue in report.issues:
                src = issue.source
                qname = issue.question_name or "fallback"
                node = issue_node(issue) or "<unresolved>"
                lines.append(f"- [{issue_stage(issue)}] {node}: {issue_code(issue)} ({src}/{qname}) -> {issue_message(issue)}")
        lines.append("")
        lines.append("## Batfish")
        if state.batfish_snapshot_context and state.batfish_snapshot_context.initialized:
            lines.append(f"- snapshot: {state.batfish_snapshot_context.snapshot_name}")
        elif state.batfish_snapshot_context and state.batfish_snapshot_context.error:
            lines.append(f"- unavailable: {state.batfish_snapshot_context.error}")
        else:
            lines.append("- unavailable: not initialized")
        lines.append("")
        lines.append("## Devices")
        for node in sorted(state.configs):
            lines.append(f"- {node}")
        return "\n".join(lines) + "\n"
