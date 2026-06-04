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
from bgp_validator.models import CaseData, ConfigPatch, Diagnostic, DiagnosticScope, PatchOperation, PatchRejection, PipelineState, RepairIntent, TopologyPlan


def make_issue() -> Diagnostic:
    return Diagnostic(
        diagnostic_id="global-1",
        stage_detected="global",
        code="global.policy.attachment.missing",
        scope=DiagnosticScope(node="R1"),
        question_name="test",
        message="policy missing",
        repair_intent=RepairIntent(strategy="llm"),
    )


def make_state() -> PipelineState:
    return PipelineState(
        case=CaseData(case_name="case", case_dir="", intent_text="", topology={}, intent_checks={"checks": []}),
        topology_plan=TopologyPlan(devices=["R1"], interfaces={}, as_map={"R1": 65001}, bgp_neighbors={}, advertised_networks={}),
        configs={"R1": "hostname R1\ninitial\n"},
        stage="global",
    )


class Verification:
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
        self.state.issues = [] if "fixed" in self.state.configs["R1"] else [make_issue()]
        return self.state.issues


class Tracing:
    def diff_configs(self):
        return {}

    def record_history(self, round_index):
        return None


class Classifier:
    def classify_issues(self):
        return None


class FeedbackPatching:
    def __init__(self, context, reject: bool = False):
        self.context = context
        self.reject = reject
        self.apply_calls = 0
        self.patch = ConfigPatch(
            target_nodes=["R1"],
            target_section="route_map",
            matched_issue_ids=["global-1"],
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
        if self.reject:
            rejection = PatchRejection(
                reason_code="applier.search_not_found",
                message="search missing",
                matched_issue_ids=["global-1"],
            )
            self.context.last_rejection = rejection
            return {"applied": False, "reason": rejection.message, "rejection": rejection.model_dump(mode="json")}
        self.context.state.configs["R1"] = "hostname R1\nchanged\n" if self.apply_calls == 1 else "hostname R1\nfixed\n"
        self.context.last_applied_patches = [self.patch]
        return {"applied": True, "target_nodes": ["R1"]}


def make_runtime(reject: bool = False):
    state = make_state()
    context = SimpleNamespace(
        state=state,
        recent_rejections=[],
        last_rejection=None,
        last_deterministic_skip=None,
        last_applied_patches=[],
    )
    return SimpleNamespace(
        context=context,
        verification=Verification(state),
        issue_classifier=Classifier(),
        syntax_rewrite=SimpleNamespace(actionable_syntax_issues=lambda: []),
        patching=FeedbackPatching(context, reject=reject),
        tracing=Tracing(),
    )


class FeedbackLoopIntegrationTests(unittest.TestCase):
    def test_ineffective_signal_is_recorded_and_next_patch_can_succeed(self):
        runtime = make_runtime()

        report = RepairAgentRunner(max_rounds=4, max_patch_retries=3).run(runtime)

        self.assertEqual(report.status, "success")
        self.assertEqual(len(report.repair_memory.ineffective), 1)
        self.assertIn("nodes=['R1']", report.repair_memory.ineffective[0].applied_patch_summary)

    def test_three_rejections_record_one_signal_group(self):
        runtime = make_runtime(reject=True)

        report = RepairAgentRunner(max_rounds=2, max_patch_retries=3).run(runtime)

        self.assertEqual(report.status, "patch_repeat_failure")
        self.assertEqual(len(report.repair_memory.rejections), 1)
        self.assertEqual(len(report.repair_memory.rejections[0].attempts), 3)


if __name__ == "__main__":
    unittest.main()
