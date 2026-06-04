from __future__ import annotations

import os
import time
from datetime import datetime, timezone
from pathlib import Path

from bgp_validator.config import AppConfig
from bgp_validator.evaluation import IntentEvaluator, has_covered_intent_type
from bgp_validator.generator.policy_generator import PolicyGenerator
from bgp_validator.io.case_loader import CaseLoader
from bgp_validator.langchain.agent import RepairAgentRunner
from bgp_validator.langchain.llm_adapter import LLMAdapter
from bgp_validator.langchain.llm_factory import build_chat_model
from bgp_validator.langchain.patch_planner import LLMPatchPlanner
from bgp_validator.langchain.runtime_factory import build_repair_runtime
from bgp_validator.langchain.syntax_rewriter import LLMSyntaxRewriter
from bgp_validator.models import CaseData, Diagnostic, DiagnosticScope, PipelineState, RunReport, RepairIntent
from bgp_validator.planner.intent_checks import build_intent_checks
from bgp_validator.planner.intent_parser import IntentParser
from bgp_validator.planner.property_checks import build_property_checks
from bgp_validator.planner.topology_planner import TopologyPlanner
from bgp_validator.repair_strategy import RepairStrategySelector
from bgp_validator.reporting.report_writer import ReportWriter
from bgp_validator.run_logging import RunLogger, failed_stage, format_run_summary, top_reason
from bgp_validator.verifiers.batfish_syntax import BatfishSyntaxVerifier
from bgp_validator.verifiers.global_intent import GlobalIntentVerifier
from bgp_validator.verifiers.local_semantic import LocalSemanticVerifier


def _intent_check_types(intent_checks: dict) -> list[str]:
    return sorted({str(check.get("intent_type", "")) for check in intent_checks.get("checks", []) if check.get("intent_type")})


class Pipeline:
    def __init__(self, project_root: str | Path, batfish_backend=None):
        self.config = AppConfig.from_env(project_root)
        self._maybe_enable_langsmith()
        self.loader = CaseLoader()
        self.writer = ReportWriter()
        self.batfish_backend = batfish_backend
        self._batfish_ready = False
        self.llm = build_chat_model(
            provider=self.config.llm_provider,
            model=self.config.llm_model,
            api_key=self.config.active_llm_api_key,
        )
        self.llm_adapter = LLMAdapter(self.llm)
        self.syntax_rewriter = LLMSyntaxRewriter(self.llm_adapter)
        self.patch_planner = LLMPatchPlanner(self.llm_adapter)
        if self.config.agent_mode == "batfish_tools" and not self.llm_adapter.supports_bind_tools():
            raise ValueError("llm_bind_tools_unavailable: configured agent_mode=batfish_tools but model lacks bind_tools")

    def _maybe_enable_langsmith(self) -> None:
        if not getattr(self.config, "langsmith_enabled", False):
            return
        os.environ["LANGCHAIN_TRACING_V2"] = "true"
        if getattr(self.config, "langsmith_api_key", None):
            os.environ["LANGCHAIN_API_KEY"] = self.config.langsmith_api_key or ""
        if getattr(self.config, "langsmith_project", ""):
            os.environ["LANGCHAIN_PROJECT"] = self.config.langsmith_project

    def _build_syntax_verifier(self) -> BatfishSyntaxVerifier:
        return BatfishSyntaxVerifier(
            batfish_host=self.config.batfish_host,
            batfish_network=self.config.batfish_network,
            backend=self.batfish_backend,
        )

    def ensure_batfish_ready(self) -> None:
        if self._batfish_ready:
            return
        self._build_syntax_verifier().probe_connection()
        self._batfish_ready = True

    def run_case(self, case_path: str | Path):
        self.ensure_batfish_ready()
        started_at = time.time()
        case_path = Path(case_path).resolve()
        case_name_guess = case_path.name
        label_prefix = "" if self.config.ablation_label == "baseline" else f"{self.config.ablation_label}-"
        run_id = f"{label_prefix}{case_name_guess}-{datetime.now(timezone.utc).strftime('%Y%m%d%H%M%S')}"
        run_dir = self.config.ensure_runs_dir() / run_id
        run_logger = RunLogger(run_dir, run_id, case_name_guess)
        state: PipelineState | None = None
        runtime = None
        try:
            case = self.loader.load(case_path)
            run_logger.event("case_loaded", case_name=case.case_name, case_dir=case.case_dir)
            intent_parser = IntentParser(llm=self.llm_adapter)
            intents = intent_parser.parse(case.intent_text)
            run_logger.event("intent_parsed", intent_count=len(intents))
            structured_property_types = {prop.type for prop in case.properties}
            try:
                case.intent_checks = build_intent_checks(
                    intents,
                    structured_property_types=structured_property_types,
                )
            except ValueError:
                if not case.properties:
                    raise
                case.intent_checks = {"checks": []}
                run_logger.event("intent_checks_skipped", reason="no_verifiable_nl_checks_with_structured_properties")
            run_logger.event("intent_checks_built", check_count=len(case.intent_checks.get("checks", [])))
            topology_plan = TopologyPlanner().build(case.topology)
            run_logger.event("topology_planned", device_count=len(topology_plan.devices))
            if case.properties:
                property_checks = build_property_checks(case.properties, topology_plan)
                case.intent_checks.setdefault("checks", [])
                case.intent_checks["checks"].extend(property_checks.get("checks", []))
                run_logger.event(
                    "property_checks_built",
                    property_count=len(case.properties),
                    check_count=len(property_checks.get("checks", [])),
                )
            policy_plan = PolicyGenerator().generate(intents, topology_plan)
            run_logger.event("policy_plan_built", policy_nodes=len(policy_plan.policy_config_by_node))

            state = PipelineState(
                case=case,
                intents=intents,
                topology_plan=topology_plan,
                policy_plan=policy_plan,
                configs=dict(case.configs),
            )

            syntax_verifier = self._build_syntax_verifier()
            local_verifier = LocalSemanticVerifier()
            global_verifier = GlobalIntentVerifier()
            backend = getattr(syntax_verifier, "backend", None)
            # Oracle 仅覆盖 traceroute / 路径偏好 类 intent_type；若 case 的 intent_checks
            # 完全落在 oracle 作用域之外（见 docs/thesis/ch7_evaluator.md §7.1），跳过整次
            # evaluator 构造，避免无谓的 snapshot init 开销。
            if backend is None or not has_covered_intent_type(case.intent_checks):
                intent_evaluator = None
                if backend is not None:
                    run_logger.event(
                        "intent_evaluator_skipped",
                        reason="no_covered_intent_type",
                        intent_types=sorted({
                            str(c.get("intent_type", ""))
                            for c in case.intent_checks.get("checks", []) or []
                            if isinstance(c, dict)
                        }),
                    )
            else:
                intent_evaluator = IntentEvaluator(backend)
            runtime = build_repair_runtime(
                state=state,
                syntax_verifier=syntax_verifier,
                local_verifier=local_verifier,
                global_verifier=global_verifier,
                run_dir=run_dir,
                syntax_rewriter=self.syntax_rewriter,
                patch_planner=self.patch_planner,
                strategy_selector=RepairStrategySelector(
                    disable_deterministic=self.config.disable_deterministic,
                    disable_strategy_selector=self.config.disable_strategy_selector,
                ),
                disable_feedback=self.config.disable_feedback,
                disable_multi_patch=self.config.disable_multi_patch,
                agent_mode=self.config.agent_mode,
                ablation_label=self.config.ablation_label,
            )
            runner = RepairAgentRunner(
                max_rounds=self.config.max_repair_rounds,
                max_patch_retries=1 if self.config.disable_feedback else self.config.max_patch_retries,
                max_parse_retries=self.config.max_parse_retries,
                disable_feedback=self.config.disable_feedback,
                ablation_label=self.config.ablation_label,
                intent_evaluator=intent_evaluator,
            )
            report = runner.run(runtime, run_logger=run_logger)
            if report.status != "success":
                run_logger.error_event(
                    "run_failed",
                    case_name=report.case_name,
                    status=report.status,
                    failed_stage=failed_stage(report),
                    top_reason=top_reason(report),
                )
            self.writer.write(run_dir, state, report, runtime.context.agent_trace)
            summary_text = format_run_summary(report, run_dir)
            self.writer.write_console_summary(run_dir, summary_text)
            run_logger.event("report_written", status=report.status, run_dir=str(run_dir))
            return report, run_dir
        except Exception as exc:
            run_logger.exception("pipeline_exception", exc, case_path=str(case_path), stage=state.stage if state else "bootstrap")
            fallback_state = state or PipelineState(
                case=CaseData(
                    case_name=case_name_guess,
                    case_dir=str(case_path),
                    intent_text="",
                    topology={},
                    configs={},
                    intent_checks={},
                )
            )
            syntax_passed, local_passed, global_passed = self._derive_stage_status(fallback_state)
            failure_report = RunReport(
                case_name=fallback_state.case.case_name,
                status="internal_error",
                agent_mode=self.config.agent_mode,
                rounds=fallback_state.rounds,
                syntax_passed=syntax_passed,
                local_passed=local_passed,
                global_passed=global_passed,
                issues=fallback_state.issues
                or [
                    Diagnostic(
                        diagnostic_id=f"internal-{case_name_guess}",
                        stage_detected=fallback_state.stage if fallback_state.stage in {"syntax", "local", "global"} else "syntax",
                        code="internal.pipeline_error",
                        source="rule_fallback",
                        question_name="pipeline",
                        scope=DiagnosticScope(),
                        evidence={"exception_type": exc.__class__.__name__},
                        message=f"{exc.__class__.__name__}: {exc}",
                        repair_intent=RepairIntent(strategy="manual_only"),
                    )
                ],
                syntax_rewrite_rounds=fallback_state.syntax_rewrite_rounds,
                repair_memory=fallback_state.repair_memory,
                strategy_decisions=fallback_state.strategy_decisions,
                ablation_label=self.config.ablation_label,
                duration_seconds=time.time() - started_at,
                intent_check_count=len(fallback_state.case.intent_checks.get("checks", [])),
                intent_check_types=_intent_check_types(fallback_state.case.intent_checks),
            )
            self.writer.write(
                run_dir,
                fallback_state,
                failure_report,
                runtime.context.agent_trace if runtime else [],
            )
            summary_text = format_run_summary(failure_report, run_dir)
            self.writer.write_console_summary(run_dir, summary_text)
            return failure_report, run_dir
        finally:
            snapshot_context = state.batfish_snapshot_context if state else None
            syntax_verifier = runtime.context.syntax_verifier if runtime else None
            delete_snapshot = getattr(syntax_verifier, "delete_snapshot", None)
            if callable(delete_snapshot):
                try:
                    delete_snapshot(snapshot_context)
                    if snapshot_context is not None and snapshot_context.snapshot_name:
                        run_logger.event("batfish_snapshot_deleted", snapshot_name=snapshot_context.snapshot_name)
                except Exception as cleanup_exc:
                    run_logger.error_event(
                        "batfish_snapshot_delete_failed",
                        snapshot_name=snapshot_context.snapshot_name if snapshot_context else "",
                        error=str(cleanup_exc),
                    )

    @staticmethod
    def _derive_stage_status(state: PipelineState) -> tuple[bool, bool, bool]:
        syntax_passed = state.stage in {"local", "global", "done"}
        local_passed = state.stage in {"global", "done"}
        global_passed = state.stage == "done"
        return syntax_passed, local_passed, global_passed
