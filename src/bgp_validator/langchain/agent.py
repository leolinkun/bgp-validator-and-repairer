from __future__ import annotations

import time
from pathlib import Path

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


class RepairAgentRunner:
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
        state = runtime.context.state
        started_at = time.time()
        syntax_passed = False
        local_passed = False
        global_passed = False
        previous_fingerprint: tuple[str, ...] | None = None
        previous_config_fingerprint: tuple[tuple[str, int], ...] | None = None
        pending_feedback: dict | None = None
        status = "failed"

        for round_index in range(1, self.max_rounds + 1):
            state.rounds = round_index
            current_stage = state.stage
            if run_logger is not None and current_stage in {"syntax", "local", "global"}:
                run_logger.stage_started(current_stage, round_index)
            if state.stage == "syntax":
                runtime.verification.run_syntax_verifier()
            elif state.stage == "local":
                runtime.verification.run_local_verifier()
            elif state.stage == "global":
                runtime.verification.run_global_verifier()

            issues = state.issues
            if run_logger is not None and current_stage in {"syntax", "local", "global"}:
                run_logger.stage_completed(
                    current_stage,
                    round_index,
                    len(issues),
                    [issue_code(issue) for issue in issues],
                )
            if pending_feedback is not None and not self.disable_feedback:
                self._record_applied_patch_feedback(runtime, pending_feedback, round_index)
                pending_feedback = None
                if self._is_ineffective_loop(state.repair_memory):
                    status = "ineffective_loop"
                    break
            elif pending_feedback is not None:
                pending_feedback = None
            fingerprint = runtime.patching.current_issue_fingerprint()
            config_fingerprint = runtime.patching.current_config_fingerprint()
            if fingerprint and fingerprint == previous_fingerprint and config_fingerprint == previous_config_fingerprint:
                status = "no_progress"
                break
            previous_fingerprint = fingerprint if fingerprint else None
            previous_config_fingerprint = config_fingerprint

            if not issues:
                if state.stage == "syntax":
                    syntax_passed = True
                    state.stage = "local"
                    continue
                if state.stage == "local":
                    local_passed = True
                    state.stage = "global"
                    continue
                if state.stage == "global":
                    global_passed = True
                    state.stage = "done"
                    status = "success"
                    break

            if state.stage == "syntax" and not runtime.syntax_rewrite.actionable_syntax_issues():
                syntax_passed = True
                state.stage = "local"
                continue
            if state.stage == "local" and not any(issue.severity != "warning" for issue in state.issues):
                local_passed = True
                state.stage = "global"
                continue

            runtime.issue_classifier.classify_issues()
            manual_only_status = self._manual_only_status(state)
            if manual_only_status is not None:
                status = manual_only_status
                if run_logger is not None:
                    run_logger.error_event(
                        "manual_only_repair_required",
                        round_index=round_index,
                        stage=state.stage,
                        status=status,
                        issue_types=[issue_code(issue) for issue in state.issues],
                    )
                break
            if state.stage == "syntax":
                result = runtime.syntax_rewrite.rewrite_syntax_nodes(round_index)
                if not result.get("applied"):
                    if result.get("reason") == "batfish_unsupported_syntax":
                        state.stage = "local"
                        status = "syntax_skipped_batfish_unsupported"
                        continue
                    if run_logger is not None:
                        run_logger.error_event(
                            "syntax_rewrite_rejected",
                            round_index=round_index,
                            stage=state.stage,
                            reason=result.get("reason", "syntax_rewrite_rejected"),
                        )
                    status = result.get("reason", "syntax_rewrite_rejected")
                    break
                if run_logger is not None:
                    run_logger.event(
                        "syntax_rewrite_applied",
                        round_index=round_index,
                        rewritten_nodes=result.get("rewritten_nodes", []),
                    )
                status = "syntax_rewrite_applied"
                continue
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
                if run_logger is not None:
                    run_logger.error_event(
                        "patch_repeat_failure",
                        round_index=round_index,
                        stage=state.stage,
                        attempts=[attempt.model_dump(mode="json") for attempt in patch_attempts],
                    )
                status = "patch_repeat_failure"
                break
            applied_patches = list(getattr(runtime.context, "last_applied_patches", []))
            if applied_patches and not self.disable_feedback:
                feedback_before["applied_patches"] = applied_patches
                pending_feedback = feedback_before
            runtime.tracing.diff_configs()
            runtime.tracing.record_history(round_index)
        else:
            status = "max_rounds_exceeded"

        if state.stage == "done":
            status = "success"

        duration = time.time() - started_at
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
            agent_mode=getattr(runtime.context, "agent_mode", "standard"),
            rounds=state.rounds,
            syntax_passed=syntax_passed,
            local_passed=local_passed,
            global_passed=global_passed,
            issues=state.issues,
            syntax_rewrite_rounds=state.syntax_rewrite_rounds,
            repair_memory=state.repair_memory,
            strategy_decisions=state.strategy_decisions,
            ablation_label=self.ablation_label,
            duration_seconds=duration,
            intent_eval=intent_eval,
            intent_check_count=len(state.case.intent_checks.get("checks", [])),
            intent_check_types=_intent_check_types(state.case.intent_checks),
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
                if run_logger is not None:
                    run_logger.error_event(
                        "patch_not_generated",
                        round_index=round_index,
                        stage=runtime.context.state.stage,
                        reason=rejection.message,
                    )
                if self._is_parse_error(rejection) and parse_failures > self.max_parse_retries:
                    break
                continue
            if run_logger is not None:
                run_logger.event(
                    "patch_generated",
                    round_index=round_index,
                    stage=runtime.context.state.stage,
                    target_nodes=patch.get("target_nodes", []),
                    target_section=patch.get("target_section", ""),
                    matched_issue_ids=patch.get("matched_issue_ids", []),
                )
            result = runtime.patching.apply_patch()
            if result.get("applied"):
                if run_logger is not None:
                    run_logger.event(
                        "patch_applied",
                        round_index=round_index,
                        stage=runtime.context.state.stage,
                        target_nodes=patch.get("target_nodes", []),
                    )
                return {"applied": True, "applied_count": 1}
            rejection = self._result_rejection(result, runtime)
            patch_attempts.append(rejection)
            if self._is_parse_error(rejection):
                parse_failures += 1
            else:
                patch_failures += 1
            if run_logger is not None:
                run_logger.error_event(
                    "patch_rejected",
                    round_index=round_index,
                    stage=runtime.context.state.stage,
                    reason=rejection.message,
                )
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
                if run_logger is not None:
                    run_logger.error_event(
                        "patches_not_generated",
                        round_index=round_index,
                        stage=runtime.context.state.stage,
                        reason=rejection.message,
                    )
                if self._is_parse_error(rejection) and parse_failures > self.max_parse_retries:
                    break
                continue
            if run_logger is not None:
                run_logger.event(
                    "patches_generated",
                    round_index=round_index,
                    stage=runtime.context.state.stage,
                    patch_count=len(patches),
                    target_nodes=[node for patch in patches for node in patch.target_nodes],
                )
            result = runtime.patching.apply_patches(patches)
            applied_count = result.get("applied_count", 0)
            if applied_count:
                if run_logger is not None:
                    run_logger.event(
                        "patches_applied",
                        round_index=round_index,
                        stage=runtime.context.state.stage,
                        applied_count=applied_count,
                    )
                return {"applied": True, "applied_count": applied_count}
            rejection = self._result_rejection(result, runtime)
            patch_attempts.append(rejection)
            if self._is_parse_error(rejection):
                parse_failures += 1
            else:
                patch_failures += 1
            if run_logger is not None:
                run_logger.error_event(
                    "patches_rejected",
                    round_index=round_index,
                    stage=runtime.context.state.stage,
                    reason=rejection.message,
                )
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
    def _build_pending_feedback(runtime, round_index: int) -> dict:
        issues = list(runtime.context.state.issues)
        return {
            "round_index": round_index,
            "stage": runtime.context.state.stage,
            "issue_signature_before": RepairAgentRunner._issue_signature(issues),
            "issues_before": issues,
        }

    @staticmethod
    def _record_applied_patch_feedback(runtime, pending_feedback: dict, round_index: int) -> None:
        state = runtime.context.state
        if pending_feedback["stage"] != state.stage:
            return
        before_signature = set(pending_feedback["issue_signature_before"])
        after_signature = set(RepairAgentRunner._issue_signature(state.issues))
        removed = before_signature - after_signature
        added = after_signature - before_signature
        applied_patches = pending_feedback.get("applied_patches", [])
        matched_issue_ids = sorted({issue_id for patch in applied_patches for issue_id in patch.matched_issue_ids})
        if not removed and not added:
            state.repair_memory.ineffective.append(
                IneffectiveSignal(
                    round_index=pending_feedback["round_index"],
                    stage=state.stage,
                    applied_patch_summary=RepairAgentRunner._patch_summary(applied_patches),
                    matched_issue_ids=matched_issue_ids,
                    issue_fingerprint=tuple(sorted(after_signature)),
                )
            )
            return
        if added and not removed:
            before_by_signature = RepairAgentRunner._issues_by_signature(pending_feedback["issues_before"])
            after_by_signature = RepairAgentRunner._issues_by_signature(state.issues)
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
                        RepairAgentRunner._issue_detail_signature(issue),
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
            signature = RepairAgentRunner._issue_signature([issue])[0]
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
