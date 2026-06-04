from __future__ import annotations

from pathlib import Path

from bgp_validator.langchain.toolkit_components import (
    DeterministicPatchBuilder,
    IssueClassifier,
    PatchApplier,
    PatchCoordinator,
    PatchSupport,
    PatchValidator,
    RepairContext,
    RepairRuntime,
    SyntaxRewriteCoordinator,
    TraceRecorder,
    VerificationCoordinator,
)
from bgp_validator.models import PipelineState
from bgp_validator.repair_strategy import RepairStrategySelector


def build_repair_runtime(
    state: PipelineState,
    syntax_verifier,
    local_verifier,
    global_verifier,
    run_dir: str | Path | None = None,
    syntax_rewriter=None,
    patch_planner=None,
    strategy_selector=None,
    disable_feedback: bool = False,
    disable_multi_patch: bool = False,
    agent_mode: str = "standard",
    ablation_label: str = "baseline",
) -> RepairRuntime:
    context = RepairContext(
        state=state,
        syntax_verifier=syntax_verifier,
        local_verifier=local_verifier,
        global_verifier=global_verifier,
        run_dir=Path(run_dir).resolve() if run_dir else None,
        syntax_rewriter=syntax_rewriter,
        patch_planner=patch_planner,
        strategy_selector=strategy_selector or RepairStrategySelector(),
        disable_feedback=disable_feedback,
        disable_multi_patch=disable_multi_patch,
        agent_mode=agent_mode,
        ablation_label=ablation_label,
    )
    tracing = TraceRecorder(context)
    patch_support = PatchSupport(context)
    patch_validator = PatchValidator(context, patch_support)
    patch_applier = PatchApplier(context, tracing, patch_validator)
    deterministic_builder = DeterministicPatchBuilder(context, patch_support)
    issue_classifier = IssueClassifier(context, tracing)
    syntax_rewrite = SyntaxRewriteCoordinator(context, tracing, patch_support)
    patching = PatchCoordinator(
        context,
        tracing,
        patch_support,
        deterministic_builder,
        patch_validator,
        patch_applier,
    )
    return RepairRuntime(
        context=context,
        tracing=tracing,
        verification=VerificationCoordinator(context, tracing),
        issue_classifier=issue_classifier,
        syntax_rewrite=syntax_rewrite,
        patching=patching,
        patch_support=patch_support,
        deterministic_builder=deterministic_builder,
        patch_validator=patch_validator,
        patch_applier=patch_applier,
    )
