from __future__ import annotations

import sys
import unittest
from pathlib import Path
from types import SimpleNamespace

PROJECT_ROOT = Path(__file__).resolve().parents[2]
SRC_ROOT = PROJECT_ROOT / "src"
if str(SRC_ROOT) not in sys.path:
    sys.path.insert(0, str(SRC_ROOT))

from bgp_validator.langchain.agent import RepairAgentRunner
from bgp_validator.langchain.patch_planner import LLMPatchPlanner
from bgp_validator.langchain.runtime_factory import build_repair_runtime
from bgp_validator.models import (
    CaseData,
    ConfigPatch,
    Diagnostic,
    DiagnosticScope,
    PatchOperation,
    PatchRejection,
    PipelineState,
    RepairIntent,
    RejectionSignal,
    TopologyPlan,
)
from bgp_validator.verifiers.batfish_syntax import BatfishSyntaxVerifier
from tests.helpers.batfish import FakeBatfishBackend
from tests.helpers.fakes import FakeTextLLM


def make_issue(stage: str = "global") -> Diagnostic:
    return Diagnostic(
        diagnostic_id="issue-1",
        stage_detected=stage,
        code="global.policy.attachment.missing" if stage == "global" else "syntax.named_structure.undefined_reference",
        scope=DiagnosticScope(node="R1"),
        question_name="test",
        evidence={"normalized_row": {"structure_type": "route-map", "structure_name": "RM_MISSING"}},
        message="issue",
        repair_intent=RepairIntent(strategy="llm"),
    )


def make_state(stage: str = "global") -> PipelineState:
    return PipelineState(
        case=CaseData(case_name="case", case_dir="", intent_text="", topology={}, intent_checks={"checks": []}),
        topology_plan=TopologyPlan(devices=["R1"], interfaces={}, as_map={"R1": 65001}, bgp_neighbors={}, advertised_networks={}),
        configs={"R1": "hostname R1\nrouter bgp 65001\n"},
        stage=stage,
    )


class FakeVerification:
    def __init__(self, state: PipelineState):
        self.state = state

    def run_syntax_verifier(self):
        self.state.stage = "syntax"
        return []

    def run_local_verifier(self):
        self.state.stage = "local"
        return []

    def run_global_verifier(self):
        self.state.stage = "global"
        self.state.issues = [] if self.state.configs["R1"].endswith("fixed\n") else [make_issue("global")]
        return self.state.issues


class FakeTracing:
    def diff_configs(self):
        return {}

    def record_history(self, round_index):
        return None


class FakeIssueClassifier:
    def classify_issues(self):
        return None


class SequencePatching:
    def __init__(self, context, fail_forever: bool = False):
        self.context = context
        self.fail_forever = fail_forever
        self.apply_calls = 0
        self.patch = ConfigPatch(
            target_nodes=["R1"],
            target_section="route_map",
            matched_issue_ids=["issue-1"],
            operations=[PatchOperation(op_type="insert_after", search="hostname R1", replacement="route-map RM permit 10")],
            rationale="test",
            source_tool="test",
        )

    def current_issue_fingerprint(self):
        return tuple(issue.diagnostic_id for issue in self.context.state.issues)

    def current_config_fingerprint(self):
        return tuple(sorted((node, hash(config)) for node, config in self.context.state.configs.items()))

    def generate_patch(self):
        self.context.last_patch = self.patch
        return self.patch.model_dump(mode="json")

    def apply_patch(self):
        self.apply_calls += 1
        if self.fail_forever or self.apply_calls == 1:
            rejection = PatchRejection(
                reason_code="applier.search_not_found",
                message="search missing",
                matched_issue_ids=["issue-1"],
            )
            self.context.last_rejection = rejection
            return {"applied": False, "reason": rejection.message, "rejection": rejection.model_dump(mode="json")}
        self.context.state.configs["R1"] = "hostname R1\nfixed\n"
        self.context.last_applied_patches = [self.patch]
        return {"applied": True, "target_nodes": ["R1"]}


class ParseThenApplyPatching(SequencePatching):
    def __init__(self, context):
        super().__init__(context)
        self.generate_calls = 0

    def generate_patch(self):
        self.generate_calls += 1
        if self.generate_calls == 1:
            self.context.last_rejection = PatchRejection(
                reason_code="llm.parse_error",
                message="invalid JSON",
                matched_issue_ids=["issue-1"],
            )
            return {}
        return super().generate_patch()

    def apply_patch(self):
        self.apply_calls += 1
        self.context.state.configs["R1"] = "hostname R1\nfixed\n"
        self.context.last_applied_patches = [self.patch]
        return {"applied": True, "target_nodes": ["R1"]}


def make_runtime(fail_forever: bool = False):
    state = make_state("global")
    context = SimpleNamespace(
        state=state,
        recent_rejections=[],
        last_rejection=None,
        last_deterministic_skip=None,
        last_applied_patches=[],
    )
    patching = SequencePatching(context, fail_forever=fail_forever)
    return SimpleNamespace(
        context=context,
        verification=FakeVerification(state),
        issue_classifier=FakeIssueClassifier(),
        syntax_rewrite=SimpleNamespace(actionable_syntax_issues=lambda: []),
        patching=patching,
        tracing=FakeTracing(),
    )


class RetryWithFeedbackTests(unittest.TestCase):
    def test_manual_only_global_conflict_stops_without_patch_retry(self):
        state = make_state("global")
        issue = make_issue("global")
        issue.code = "global.policy.plan.conflict"
        issue.repair_intent = RepairIntent(strategy="manual_only")
        context = SimpleNamespace(
            state=state,
            recent_rejections=[],
            last_rejection=None,
            last_deterministic_skip=None,
            last_applied_patches=[],
        )

        class ManualOnlyVerification:
            def run_global_verifier(self):
                state.stage = "global"
                state.issues = [issue]
                return state.issues

            def run_syntax_verifier(self):
                return []

            def run_local_verifier(self):
                return []

        runtime = SimpleNamespace(
            context=context,
            verification=ManualOnlyVerification(),
            issue_classifier=FakeIssueClassifier(),
            syntax_rewrite=SimpleNamespace(actionable_syntax_issues=lambda: []),
            patching=SequencePatching(context),
            tracing=FakeTracing(),
        )

        report = RepairAgentRunner(max_rounds=2, max_patch_retries=3).run(runtime)

        self.assertEqual(report.status, "policy_plan_conflict")
        self.assertEqual(runtime.patching.apply_calls, 0)

    def test_rejected_patch_is_retried_with_feedback(self):
        runtime = make_runtime()
        report = RepairAgentRunner(max_rounds=3, max_patch_retries=3).run(runtime)

        self.assertEqual(report.status, "success")
        self.assertEqual(runtime.patching.apply_calls, 2)
        self.assertEqual(runtime.context.recent_rejections[0].reason_code, "applier.search_not_found")

    def test_parse_error_does_not_consume_patch_retry_budget(self):
        runtime = make_runtime()
        runtime.patching = ParseThenApplyPatching(runtime.context)

        report = RepairAgentRunner(max_rounds=3, max_patch_retries=1, max_parse_retries=1).run(runtime)

        self.assertEqual(report.status, "success")
        self.assertEqual(runtime.patching.generate_calls, 2)
        self.assertEqual(runtime.patching.apply_calls, 1)

    def test_three_rejections_record_repeat_failure(self):
        runtime = make_runtime(fail_forever=True)
        report = RepairAgentRunner(max_rounds=3, max_patch_retries=3).run(runtime)

        self.assertEqual(report.status, "patch_repeat_failure")
        self.assertEqual(len(report.repair_memory.rejections), 1)
        self.assertEqual(len(report.repair_memory.rejections[0].attempts), 3)

    def test_patch_prompt_contains_feedback_sections(self):
        captured: dict[str, str] = {}

        def responder(prompt: str) -> str:
            captured["prompt"] = prompt
            return (
                '{"target_nodes": ["R1"], "target_section": "route-map", '
                '"matched_issue_ids": ["issue-1"], '
                '"operations": [{"op_type": "insert_after", "search": "hostname R1", '
                '"replacement": "!\\nroute-map RM_MISSING permit 10\\n!"}], '
                '"rationale": "define missing route-map", "source_tool": "llm"}'
            )

        state = make_state("local")
        state.issues = [make_issue("local")]
        state.repair_memory.rejections.append(
            RejectionSignal(
                round_index=1,
                stage="local",
                attempts=[PatchRejection(reason_code="applier.search_not_found", message="old missing")],
            )
        )
        planner = LLMPatchPlanner(FakeTextLLM(responder))
        runtime = build_repair_runtime(
            state=state,
            syntax_verifier=BatfishSyntaxVerifier(backend=FakeBatfishBackend()),
            local_verifier=SimpleNamespace(verify=lambda *args, **kwargs: []),
            global_verifier=SimpleNamespace(verify=lambda *args, **kwargs: []),
            patch_planner=planner,
        )
        runtime.context.recent_rejections = [
            PatchRejection(reason_code="applier.search_not_found", message="current missing")
        ]

        planner.plan_with_runtime(runtime.context, runtime.tracing, runtime.patch_support)

        self.assertIn("Recent rejections in this round", captured["prompt"])
        self.assertIn("current missing", captured["prompt"])
        self.assertIn("Repair history feedback", captured["prompt"])
        self.assertIn("old missing", captured["prompt"])


if __name__ == "__main__":
    unittest.main()
