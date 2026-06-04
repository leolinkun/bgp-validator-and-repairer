from __future__ import annotations

import time
from pathlib import Path
from typing import Any, TypedDict

from langgraph.checkpoint.memory import InMemorySaver
from langgraph.graph import END, START, StateGraph
from langgraph.store.memory import InMemoryStore

from bgp_validator.diagnostics.accessors import (
    diagnostic_code as issue_code,
    diagnostic_id as issue_id,
    diagnostic_message as issue_message,
    diagnostic_neighbor as issue_neighbor,
    diagnostic_node as issue_node,
)
from bgp_validator.models import (
    ConfigPatch,
    IneffectiveSignal,
    IntentEvalResult,
    PatchRejection,
    RegressionSignal,
    RejectionSignal,
    RunReport,
)


def _intent_check_types(intent_checks: dict) -> list[str]:
    return sorted({str(check.get("intent_type", "")) for check in intent_checks.get("checks", []) if check.get("intent_type")})


class GraphRunState(TypedDict, total=False):
    status: str
    current_stage: str
    previous_fingerprint: tuple[str, ...] | None
    previous_config_fingerprint: tuple[tuple[str, int], ...] | None
    pending_feedback: dict[str, Any] | None
    patch_attempts: list[dict[str, Any]]
    syntax_passed: bool
    local_passed: bool
    global_passed: bool
    started_at: float
    round_index: int


class LangGraphRepairRunner:
    def __init__(
        self,
        max_rounds: int,
        max_patch_retries: int = 3,
        max_parse_retries: int = 2,
        intent_evaluator=None,
        disable_feedback: bool = False,
        ablation_label: str = "baseline",
    ):
        self.max_rounds = max_rounds
        self.disable_feedback = disable_feedback
        self.max_patch_retries = 1 if disable_feedback else max_patch_retries
        self.max_parse_retries = max_parse_retries
        self.intent_evaluator = intent_evaluator
        self.ablation_label = ablation_label

    def run(self, runtime_or_toolkit, run_logger=None) -> RunReport:
        runtime = getattr(runtime_or_toolkit, "runtime", runtime_or_toolkit)
        runtime.context.graph_store = InMemoryStore()
        runtime.context.graph_checkpointer = InMemorySaver()
        graph = self._build_graph(runtime, run_logger)
        initial: GraphRunState = {
            "status": "failed",
            "current_stage": runtime.context.state.stage,
            "previous_fingerprint": None,
            "previous_config_fingerprint": None,
            "pending_feedback": None,
            "patch_attempts": [],
            "syntax_passed": False,
            "local_passed": False,
            "global_passed": False,
            "started_at": time.time(),
            "round_index": 0,
        }
        result = graph.invoke(initial, config={"configurable": {"thread_id": runtime.context.state.case.case_name}})
        return self._build_report(runtime, result)

    def _build_graph(self, runtime, run_logger):
        graph = StateGraph(GraphRunState)
        graph.add_node("repair_round", lambda state: self._repair_round(runtime, run_logger, state))
        graph.add_conditional_edges(
            "repair_round",
            self._should_continue,
            {"continue": "repair_round", "end": END},
        )
        graph.add_edge(START, "repair_round")
        return graph.compile(
            checkpointer=runtime.context.graph_checkpointer,
            store=runtime.context.graph_store,
        )

    def _repair_round(self, runtime, run_logger, graph_state: GraphRunState) -> GraphRunState:
        state = runtime.context.state
        round_index = int(graph_state.get("round_index", 0)) + 1
        graph_state["round_index"] = round_index
        state.rounds = round_index
        if round_index > self.max_rounds:
            graph_state["status"] = "max_rounds_exceeded"
            return graph_state
        current_stage = state.stage
        graph_state["current_stage"] = current_stage
        if run_logger is not None and current_stage in {"syntax", "local", "global"}:
            run_logger.stage_started(current_stage, round_index)
        if current_stage == "syntax":
            runtime.verification.run_syntax_verifier()
        elif current_stage == "local":
            runtime.verification.run_local_verifier()
        elif current_stage == "global":
            runtime.verification.run_global_verifier()
        issues = state.issues
        if run_logger is not None and current_stage in {"syntax", "local", "global"}:
            run_logger.stage_completed(
                current_stage,
                round_index,
                len(issues),
                [issue_code(issue) for issue in issues],
            )
        pending_feedback = graph_state.get("pending_feedback")
        if pending_feedback is not None and not self.disable_feedback:
            self._record_applied_patch_feedback(runtime, pending_feedback, round_index)
            graph_state["pending_feedback"] = None
            if self._is_ineffective_loop(state.repair_memory):
                graph_state["status"] = "ineffective_loop"
                return graph_state
        elif pending_feedback is not None:
            graph_state["pending_feedback"] = None
        fingerprint = runtime.patching.current_issue_fingerprint()
        config_fingerprint = runtime.patching.current_config_fingerprint()
        if (
            fingerprint
            and fingerprint == graph_state.get("previous_fingerprint")
            and config_fingerprint == graph_state.get("previous_config_fingerprint")
        ):
            graph_state["status"] = "no_progress"
            return graph_state
        graph_state["previous_fingerprint"] = fingerprint if fingerprint else None
        graph_state["previous_config_fingerprint"] = config_fingerprint

        if not issues:
            if state.stage == "syntax":
                graph_state["syntax_passed"] = True
                state.stage = "local"
                graph_state["status"] = "continue"
                return graph_state
            if state.stage == "local":
                graph_state["local_passed"] = True
                state.stage = "global"
                graph_state["status"] = "continue"
                return graph_state
            if state.stage == "global":
                graph_state["global_passed"] = True
                state.stage = "done"
                graph_state["status"] = "success"
                return graph_state

        if state.stage == "syntax" and not runtime.syntax_rewrite.actionable_syntax_issues():
            graph_state["syntax_passed"] = True
            state.stage = "local"
            graph_state["status"] = "continue"
            return graph_state
        if state.stage == "local" and not any(issue.severity != "warning" for issue in state.issues):
            graph_state["local_passed"] = True
            state.stage = "global"
            graph_state["status"] = "continue"
            return graph_state

        runtime.issue_classifier.classify_issues()
        manual_only_status = self._manual_only_status(state)
        if manual_only_status is not None:
            graph_state["status"] = manual_only_status
            return graph_state
        if state.stage == "syntax":
            result = runtime.syntax_rewrite.rewrite_syntax_nodes(round_index)
            if not result.get("applied"):
                if result.get("reason") == "batfish_unsupported_syntax":
                    state.stage = "local"
                    graph_state["status"] = "continue"
                    return graph_state
                graph_state["status"] = result.get("reason", "syntax_rewrite_rejected")
                return graph_state
            graph_state["status"] = "continue"
            return graph_state

        feedback_before = self._build_pending_feedback(runtime, round_index)
        patch_attempts: list[PatchRejection] = []
        result = self._run_patch_attempts(runtime, round_index, patch_attempts, run_logger)
        if not result.get("applied_count", 0):
            if not self.disable_feedback:
                state.repair_memory.rejections.append(
                    RejectionSignal(
                        round_index=round_index,
                        stage=state.stage,
                        attempts=list(patch_attempts),
                    )
                )
            graph_state["status"] = "patch_repeat_failure"
            return graph_state
        applied_patches = list(getattr(runtime.context, "last_applied_patches", []))
        if applied_patches and not self.disable_feedback:
            feedback_before["applied_patches"] = applied_patches
            graph_state["pending_feedback"] = feedback_before
        runtime.tracing.diff_configs()
        runtime.tracing.record_history(round_index)
        graph_state["status"] = "continue"
        return graph_state

    def _should_continue(self, graph_state: GraphRunState) -> str:
        return "continue" if graph_state.get("status") == "continue" else "end"

    def _build_report(self, runtime, graph_state: GraphRunState) -> RunReport:
        state = runtime.context.state
        status = "success" if state.stage == "done" else graph_state.get("status", "failed")
        duration = time.time() - float(graph_state.get("started_at", time.time()))
        intent_eval: IntentEvalResult | None = None
        if self.intent_evaluator is not None:
            try:
                snapshot_dir = runtime.context.run_dir or Path(".")
                prebuilt_checks = list(state.case.intent_checks.get("checks", []))
                intent_eval = self.intent_evaluator.evaluate(
                    state.intents,
                    state.configs,
                    snapshot_dir,
                    prebuilt_checks=prebuilt_checks or None,
                )
                if intent_eval is not None and not intent_eval.case_satisfied and intent_eval.failure_mode is None:
                    intent_eval.failure_mode = self._classify_failure_mode(status)
            except Exception as exc:
                intent_eval = IntentEvalResult(
                    case_satisfied=False,
                    intent_satisfaction_rate=0.0,
                    evaluator_error=f"{exc.__class__.__name__}: {exc}",
                    failure_mode=self._classify_failure_mode(status),
                )
        return RunReport(
            case_name=state.case.case_name,
            status=status,
            agent_mode="graph",
            rounds=state.rounds,
            syntax_passed=bool(graph_state.get("syntax_passed", False)),
            local_passed=bool(graph_state.get("local_passed", False)),
            global_passed=bool(graph_state.get("global_passed", False)),
            issues=state.issues,
            syntax_rewrite_rounds=state.syntax_rewrite_rounds,
            repair_memory=state.repair_memory,
            strategy_decisions=state.strategy_decisions,
            ablation_label=self.ablation_label,
            duration_seconds=duration,
            intent_eval=intent_eval,
            intent_extraction=state.case.intent_extraction,
            intent_check_count=len(state.case.intent_checks.get("checks", [])),
            intent_check_types=_intent_check_types(state.case.intent_checks),
            unresolved_intent_count=len(state.case.intent_extraction.unresolved) if state.case.intent_extraction else 0,
            exploratory_intent_count=sum(1 for check in state.case.intent_checks.get("checks", []) if bool(check.get("exploratory"))),
        )

    def _run_patch_attempts(self, runtime, round_index: int, patch_attempts: list[PatchRejection], run_logger) -> dict:
        if runtime.context.state.stage == "local":
            return self._run_local_patch_attempts(runtime, round_index, patch_attempts, run_logger)
        return self._run_single_patch_attempts(runtime, round_index, patch_attempts, run_logger)

    def _run_single_patch_attempts(self, runtime, round_index: int, patch_attempts: list[PatchRejection], run_logger) -> dict:
        patch_failures = 0
        parse_failures = 0
        while patch_failures < self.max_patch_retries:
            runtime.context.recent_rejections = list(patch_attempts)
            patch = runtime.patching.generate_patch()
            if not patch:
                rejection = self._last_rejection(runtime)
                patch_attempts.append(rejection)
                if self._is_parse_error(rejection):
                    parse_failures += 1
                else:
                    patch_failures += 1
                if self._is_parse_error(rejection) and parse_failures > self.max_parse_retries:
                    break
                continue
            result = runtime.patching.apply_patch()
            if result.get("applied"):
                return {"applied": True, "applied_count": 1}
            rejection = self._result_rejection(result, runtime)
            patch_attempts.append(rejection)
            if self._is_parse_error(rejection):
                parse_failures += 1
            else:
                patch_failures += 1
        return {"applied": False, "applied_count": 0}

    def _run_local_patch_attempts(self, runtime, round_index: int, patch_attempts: list[PatchRejection], run_logger) -> dict:
        patch_failures = 0
        parse_failures = 0
        while patch_failures < self.max_patch_retries:
            runtime.context.recent_rejections = list(patch_attempts)
            patches = runtime.patching.generate_patches_per_node()
            if not patches:
                rejection = self._last_rejection(runtime)
                patch_attempts.append(rejection)
                if self._is_parse_error(rejection):
                    parse_failures += 1
                else:
                    patch_failures += 1
                if self._is_parse_error(rejection) and parse_failures > self.max_parse_retries:
                    break
                continue
            result = runtime.patching.apply_patches(patches)
            applied_count = result.get("applied_count", 0)
            if applied_count:
                return {"applied": True, "applied_count": applied_count}
            rejection = self._result_rejection(result, runtime)
            patch_attempts.append(rejection)
            if self._is_parse_error(rejection):
                parse_failures += 1
            else:
                patch_failures += 1
        return {"applied": False, "applied_count": 0}

    @staticmethod
    def _last_rejection(runtime) -> PatchRejection:
        return runtime.context.last_rejection or runtime.context.last_deterministic_skip or PatchRejection(
            reason_code="llm.no_patch_returned",
            message="planner returned None",
            matched_issue_ids=[issue_id(issue) for issue in runtime.context.state.issues],
        )

    @staticmethod
    def _result_rejection(result: dict, runtime) -> PatchRejection:
        if result.get("rejection"):
            return PatchRejection.model_validate(result["rejection"])
        return runtime.context.last_rejection or PatchRejection(
            reason_code="llm.no_patch_returned",
            message=result.get("reason", "patch_rejected"),
            matched_issue_ids=[issue_id(issue) for issue in runtime.context.state.issues],
        )

    @staticmethod
    def _is_parse_error(rejection: PatchRejection) -> bool:
        return rejection.reason_code == "llm.parse_error"

    @staticmethod
    def _build_pending_feedback(runtime, round_index: int) -> dict[str, Any]:
        issues = list(runtime.context.state.issues)
        return {
            "round_index": round_index,
            "stage": runtime.context.state.stage,
            "issue_signature_before": LangGraphRepairRunner._issue_signature(issues),
            "issues_before": issues,
        }

    @staticmethod
    def _record_applied_patch_feedback(runtime, pending_feedback: dict[str, Any], round_index: int) -> None:
        state = runtime.context.state
        if pending_feedback["stage"] != state.stage:
            return
        before_signature = set(pending_feedback["issue_signature_before"])
        after_signature = set(LangGraphRepairRunner._issue_signature(state.issues))
        removed = before_signature - after_signature
        added = after_signature - before_signature
        applied_patches = pending_feedback.get("applied_patches", [])
        matched_issue_ids = sorted({issue_id for patch in applied_patches for issue_id in patch.matched_issue_ids})
        if not removed and not added:
            state.repair_memory.ineffective.append(
                IneffectiveSignal(
                    round_index=pending_feedback["round_index"],
                    stage=state.stage,
                    applied_patch_summary=LangGraphRepairRunner._patch_summary(applied_patches),
                    matched_issue_ids=matched_issue_ids,
                    issue_fingerprint=tuple(sorted(after_signature)),
                )
            )
            return
        if added and not removed:
            before_by_signature = LangGraphRepairRunner._issues_by_signature(pending_feedback["issues_before"])
            after_by_signature = LangGraphRepairRunner._issues_by_signature(state.issues)
            state.repair_memory.regressions.append(
                RegressionSignal(
                    round_index=round_index,
                    stage=state.stage,
                    removed_issue_ids=[
                        issue_id(issue)
                        for signature in sorted(removed)
                        for issue in before_by_signature.get(signature, [])
                    ],
                    added_issue_ids=[
                        issue_id(issue)
                        for signature in sorted(added)
                        for issue in after_by_signature.get(signature, [])
                    ],
                    added_issue_codes=sorted({
                        issue_code(issue)
                        for signature in added
                        for issue in after_by_signature.get(signature, [])
                    }),
                )
            )

    @staticmethod
    def _issue_signature(issues) -> tuple[str, ...]:
        return tuple(
            sorted(
                "|".join(
                    [
                        issue_code(issue),
                        issue_node(issue) or "",
                        issue_neighbor(issue) or "",
                        issue.question_name or "",
                        issue_message(issue) or "",
                        LangGraphRepairRunner._issue_detail_signature(issue),
                    ]
                )
                for issue in issues
            )
        )

    @staticmethod
    def _issue_detail_signature(issue) -> str:
        details = getattr(issue, "details", None) or {}
        fields = [
            "repair_kind",
            "repair_subtype",
            "target_node",
            "target_neighbor_ip",
            "direction",
            "attribute",
            "set_value",
        ]
        parts = [f"{field}={details.get(field) or ''}" for field in fields]
        nodes = details.get("candidate_repair_nodes") or []
        if isinstance(nodes, (list, tuple, set)):
            parts.append("candidate_repair_nodes=" + ",".join(sorted(str(node) for node in nodes if str(node))))
        return ";".join(parts)

    @staticmethod
    def _issues_by_signature(issues) -> dict[str, list]:
        grouped: dict[str, list] = {}
        for issue in issues:
            signature = LangGraphRepairRunner._issue_signature([issue])[0]
            grouped.setdefault(signature, []).append(issue)
        return grouped

    @staticmethod
    def _patch_summary(patches: list[ConfigPatch]) -> str:
        parts = []
        for patch in patches:
            ops = ",".join(operation.op_type for operation in patch.operations)
            parts.append(f"nodes={patch.target_nodes}; section={patch.target_section}; ops={ops}")
        return " | ".join(parts)

    @staticmethod
    def _is_ineffective_loop(repair_memory) -> bool:
        if len(repair_memory.ineffective) < 2:
            return False
        latest = repair_memory.ineffective[-1]
        previous = repair_memory.ineffective[-2]
        return latest.stage == previous.stage and latest.issue_fingerprint == previous.issue_fingerprint

    @staticmethod
    def _manual_only_status(state) -> str | None:
        active = [issue for issue in state.issues if issue.severity != "warning"]
        if not active:
            return None
        if not all(issue.repair_intent is not None and issue.repair_intent.strategy == "manual_only" for issue in active):
            return None
        if any(issue_code(issue) == "global.policy.plan.conflict" for issue in active):
            return "policy_plan_conflict"
        return "manual_only_repair_required"

    @staticmethod
    def _classify_failure_mode(status: str):
        if status == "max_rounds_exceeded":
            return "convergence_failed"
        if status == "success":
            return "intent_unsatisfied_after_repair"
        if "patch_rejected" in status or status == "patch_repeat_failure":
            return "llm_repeat_failure"
        if status in {"no_patch", "unresolved_issue_blocking_repair", "manual_only_repair_required", "policy_plan_conflict"}:
            return "unknown_issue_uncovered"
        return "regression_introduced"
