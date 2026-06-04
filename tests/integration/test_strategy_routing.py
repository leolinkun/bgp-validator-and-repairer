from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[2]
SRC_ROOT = PROJECT_ROOT / "src"
if str(SRC_ROOT) not in sys.path:
    sys.path.insert(0, str(SRC_ROOT))

from bgp_validator.langchain.patch_planner import LLMPatchPlanner
from bgp_validator.langchain.runtime_factory import build_repair_runtime
from bgp_validator.models import CaseData, ConfigPatch, Diagnostic, DiagnosticScope, PatchOperation, PipelineState, RepairIntent, TopologyPlan
from bgp_validator.verifiers.batfish_syntax import BatfishSyntaxVerifier
from tests.helpers.batfish import FakeBatfishBackend
from tests.helpers.fakes import FakePatchPlanner, FakeTextLLM


class NoopVerifier:
    def verify(self, *args, **kwargs):
        return []


def make_state(stage: str = "global") -> PipelineState:
    return PipelineState(
        case=CaseData(case_name="case", case_dir="", intent_text="", topology={}, intent_checks={"checks": []}),
        topology_plan=TopologyPlan(
            devices=["R1"],
            interfaces={"R1": {"Ethernet0": "10.0.0.1/24"}},
            as_map={"R1": 65001},
            bgp_neighbors={"R1": []},
            advertised_networks={"R1": ["10.0.0.0/24"]},
        ),
        configs={"R1": "hostname R1\nrouter bgp 65001\n!\n"},
        stage=stage,
    )


def make_issue(code: str, *, issue_id: str = "issue", strategy: str = "llm", stage: str = "global") -> Diagnostic:
    return Diagnostic(
        diagnostic_id=issue_id,
        stage_detected=stage,
        code=code,
        scope=DiagnosticScope(node="R1"),
        evidence={
            "policy_evidence_summary": {
                "expected_policy_name": "RM_IN_R2",
                "expected_policy_definition": "route-map RM_IN_R2 permit 10",
                "expected_attachment_direction": "in",
                "attachment_anchors": ["router bgp 65001"],
                "policy_definition_anchors": ["hostname R1"],
            }
        },
        message="issue",
        repair_intent=RepairIntent(strategy=strategy, allowed_nodes=["R1"]),
    )


def patch(source_tool: str = "test_patch") -> ConfigPatch:
    return ConfigPatch(
        target_nodes=["R1"],
        target_section="route_map",
        matched_issue_ids=["issue"],
        operations=[PatchOperation(op_type="insert_after", search="hostname R1", replacement="!\nroute-map RM_IN_R2 permit 10")],
        rationale="test",
        source_tool=source_tool,
    )


def build_runtime(state: PipelineState, planner=None):
    return build_repair_runtime(
        state=state,
        syntax_verifier=BatfishSyntaxVerifier(backend=FakeBatfishBackend()),
        local_verifier=NoopVerifier(),
        global_verifier=NoopVerifier(),
        patch_planner=planner,
    )


class StrategyRoutingTests(unittest.TestCase):
    def test_deterministic_issue_does_not_call_planner(self):
        state = make_state(stage="local")
        state.configs["R1"] = "hostname R1\nrouter bgp 65111\n"
        state.issues = [
            Diagnostic(
                diagnostic_id="local-as-R1",
                stage_detected="local",
                code="local.bgp.asn.local_mismatch",
                scope=DiagnosticScope(node="R1"),
                message="wrong local as",
                repair_intent=RepairIntent(strategy="deterministic"),
            )
        ]
        planner = FakePatchPlanner(lambda *_args: self.fail("planner should not be called"))
        runtime = build_runtime(state, planner)
        runtime.issue_classifier.classify_issues()

        patches = runtime.patching.generate_patches_per_node()

        self.assertEqual(len(patches), 1)
        self.assertEqual(patches[0].source_tool, "deterministic_local_asn_builder")

    def test_llm_issue_directly_calls_planner(self):
        state = make_state()
        state.issues = [make_issue("global.policy.attachment.mismatch")]
        planner = FakePatchPlanner(lambda *_args: patch("llm_patch"))
        runtime = build_runtime(state, planner)
        runtime.issue_classifier.classify_issues()

        payload = runtime.patching.generate_patch()

        self.assertEqual(payload["source_tool"], "llm_patch")
        self.assertEqual(len(planner.requests), 1)

    def test_hybrid_success_does_not_fallback_to_planner(self):
        state = make_state()
        state.issues = [make_issue("global.policy.attachment.missing", strategy="deterministic")]
        planner = FakePatchPlanner(lambda *_args: self.fail("planner should not be called"))
        runtime = build_runtime(state, planner)
        runtime.deterministic_builder.build_patch = lambda: patch("deterministic_policy_attachment_builder")
        runtime.issue_classifier.classify_issues()

        payload = runtime.patching.generate_patch()

        self.assertEqual(payload["source_tool"], "deterministic_policy_attachment_builder")
        route_trace = [item for item in runtime.context.agent_trace if item["event"] == "strategy_route"][-1]["payload"]
        self.assertFalse(route_trace["fallback_to_llm"])
        self.assertEqual(route_trace["deterministic_result"], "applied")

    def test_hybrid_skip_falls_back_to_planner_and_traces_chain(self):
        state = make_state()
        state.issues = [make_issue("global.policy.attachment.missing", strategy="deterministic")]
        planner = FakePatchPlanner(lambda *_args: patch("llm_patch"))
        runtime = build_runtime(state, planner)
        runtime.deterministic_builder.build_patch = lambda: None
        runtime.issue_classifier.classify_issues()

        payload = runtime.patching.generate_patch()

        self.assertEqual(payload["source_tool"], "llm_patch")
        self.assertEqual(len(planner.requests), 1)
        route_trace = [item for item in runtime.context.agent_trace if item["event"] == "strategy_route"][-1]["payload"]
        self.assertTrue(route_trace["fallback_to_llm"])
        self.assertEqual(route_trace["deterministic_result"], "skipped")

    def test_exploratory_issue_is_rendered_in_prompt(self):
        state = make_state()
        state.issues = [make_issue("global.policy.outcome.path_hop_not_met")]
        response = {
            "target_nodes": ["R1"],
            "target_section": "route_map",
            "matched_issue_ids": ["issue"],
            "operations": [{"op_type": "insert_after", "search": "hostname R1", "replacement": "!\nroute-map RM_IN_R2 permit 10"}],
            "rationale": "test",
            "source_tool": "llm_patch",
        }
        llm = FakeTextLLM(lambda _prompt: json.dumps(response))
        runtime = build_runtime(state, LLMPatchPlanner(llm))
        runtime.issue_classifier.classify_issues()

        runtime.patching.generate_patch()

        self.assertFalse(state.issues[0].repair_intent.exploratory)
        self.assertEqual(runtime.context.strategy_decisions[state.issues[0].diagnostic_id].strategy, "exploratory")
        self.assertIn("Exploratory issues", llm.prompts[0])
        self.assertIn("global.policy.outcome.path_hop_not_met", llm.prompts[0])

    def test_manual_only_issue_is_not_planned(self):
        state = make_state()
        state.issues = [make_issue("global.policy.plan.conflict", strategy="manual_only")]
        planner = FakePatchPlanner(lambda *_args: self.fail("planner should not be called"))
        runtime = build_runtime(state, planner)
        runtime.issue_classifier.classify_issues()

        payload = runtime.patching.generate_patch()

        self.assertEqual(payload, {})


if __name__ == "__main__":
    unittest.main()
