from __future__ import annotations

import sys
import unittest
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[2]
SRC_ROOT = PROJECT_ROOT / "src"
if str(SRC_ROOT) not in sys.path:
    sys.path.insert(0, str(SRC_ROOT))

from bgp_validator.generator.policy_generator import PolicyGenerator
from bgp_validator.io.case_loader import CaseLoader
from bgp_validator.langchain.patch_planner import LLMPatchPlanner, MAX_PATCH_PROMPT_CHARS, PromptBudgetExceeded
from bgp_validator.langchain.runtime_factory import build_repair_runtime
from bgp_validator.models import BatfishFactBundle, Diagnostic, DiagnosticScope, PipelineState, RepairIntent, SyntaxRewriteRound
from bgp_validator.planner.intent_checks import build_intent_checks
from bgp_validator.planner.intent_parser import IntentParser
from bgp_validator.planner.topology_planner import TopologyPlanner
from bgp_validator.reporting.report_writer import ReportWriter
from bgp_validator.verifiers.batfish_syntax import BatfishSyntaxVerifier
from bgp_validator.verifiers.global_intent import GlobalIntentVerifier
from bgp_validator.verifiers.local_semantic import LocalSemanticVerifier
from tests.helpers.batfish import FakeBatfishBackend
from tests.helpers.fakes import FakeTextLLM, FakeToolCallingResponse


class PatchPlannerTests(unittest.TestCase):
    @staticmethod
    def _issue(
        diagnostic_id: str,
        stage_detected: str,
        code: str,
        node: str,
        question_name: str,
        evidence: dict,
        message: str,
        *,
        neighbor: str | None = None,
        allowed_sections: list[str] | None = None,
        allowed_operations: list[str] | None = None,
        strategy: str = "llm",
    ) -> Diagnostic:
        return Diagnostic(
            diagnostic_id=diagnostic_id,
            stage_detected=stage_detected,
            code=code,
            source="batfish",
            question_name=question_name,
            scope=DiagnosticScope(node=node, neighbor=neighbor),
            evidence=evidence,
            message=message,
            repair_intent=RepairIntent(
                allowed_nodes=[node],
                allowed_sections=allowed_sections or ["named_structure_definition"],
                allowed_operations=allowed_operations or ["insert_after", "replace_line"],
                strategy=strategy,
            ),
        )

    def _build_case01_state(self, level: str = "level1") -> PipelineState:
        case = CaseLoader().load(PROJECT_ROOT / "cases" / "case01" / level)
        intents = IntentParser(
            llm=FakeTextLLM(
                lambda prompt: (
                    '{"intents": [{"intent_id": "intent-1", "intent_type": "bgp_path_preference", '
                    '"sources": ["Sydney1"], "destinations": ["PeerSydney2"], '
                    '"preferred_paths": [["Sydney1", "Sydney2", "PeerSydney2"]], '
                    '"disfavored_paths": [], "required_reachability": ["Sydney1->PeerSydney2"]}]}'
                )
            )
        ).parse(case.intent_text)
        case.intent_checks = build_intent_checks(intents)
        topology_plan = TopologyPlanner().build(case.topology)
        policy_plan = PolicyGenerator().generate(intents, topology_plan)
        return PipelineState(
            case=case,
            intents=intents,
            topology_plan=topology_plan,
            policy_plan=policy_plan,
            configs=dict(case.configs),
            stage="local",
        )

    def test_local_undefined_reference_prompt_is_scoped_to_target_node(self):
        captured: dict[str, str] = {}

        def responder(prompt: str) -> str:
            captured["prompt"] = prompt
            return (
                '{"target_nodes": ["PeerSydney2"], "target_section": "route-map", '
                '"matched_issue_ids": ["syntax-undefinedReferences-PeerSydney2-1"], '
                '"operations": [{"op_type": "insert_after", "search": "hostname PeerSydney2", '
                '"replacement": "!\\nroute-map Export_PeerSydney2 permit 10\\n!"}], '
                '"rationale": "define missing route-map", "source_tool": "llm"}'
            )

        state = self._build_case01_state()
        state.issues = [
            self._issue(
                diagnostic_id="syntax-undefinedReferences-PeerSydney2-1",
                stage_detected="local",
                code="syntax.named_structure.undefined_reference",
                node="PeerSydney2",
                question_name="undefinedReferences",
                evidence={
                    "normalized_row": {
                        "structure_type": "route-map",
                        "structure_name": "Export_PeerSydney2",
                        "usage": "bgp outbound route-map",
                        "filename": "configs/PeerSydney2.cfg",
                    }
                },
                message="Export_PeerSydney2, bgp outbound route-map",
            )
        ]
        state.batfish_fact_bundle = BatfishFactBundle(
            available=True,
            source="batfish",
            snapshot_name="snapshot",
            raw_questions={"nodeProperties": [{"Node": "Adelaide1", "Routing_Policies": ["RM1"]}]},
            node_properties=[{"Node": "Adelaide1"}],
        )
        planner = LLMPatchPlanner(FakeTextLLM(responder))
        runtime = build_repair_runtime(
            state=state,
            syntax_verifier=BatfishSyntaxVerifier(backend=FakeBatfishBackend()),
            local_verifier=LocalSemanticVerifier(),
            global_verifier=GlobalIntentVerifier(),
            patch_planner=planner,
        )

        patch = planner.plan_with_runtime(runtime.context, runtime.tracing, runtime.patch_support)
        prompt = captured["prompt"]

        self.assertEqual(patch.target_nodes, ["PeerSydney2"])
        self.assertIn("hostname PeerSydney2", prompt)
        self.assertIn("Export_PeerSydney2", prompt)
        self.assertIn('"PeerSydney2"', prompt)
        self.assertIn("Ground truth:", prompt)
        self.assertIn("Read-only neighbor context:", prompt)
        self.assertNotIn("hostname Adelaide1", prompt)
        self.assertNotIn("nodeProperties", prompt)
        self.assertLess(len(prompt), MAX_PATCH_PROMPT_CHARS)

    def test_local_remote_mismatch_prompt_uses_ground_truth_and_neighbor_context(self):
        captured: dict[str, str] = {}

        def responder(prompt: str) -> str:
            captured["prompt"] = prompt
            return (
                '{"target_nodes": ["AliceSprin"], "target_section": "bgp_neighbor", '
                '"matched_issue_ids": ["local-batfish-remote-as-AliceSprin-Adelaide2"], '
                '"operations": [{"op_type": "replace_line", "search": " neighbor 10.0.0.42 remote-as 29", '
                '"replacement": " neighbor 10.0.0.42 remote-as 20"}], '
                '"rationale": "align AliceSprin to topology ground truth", "source_tool": "llm"}'
            )

        state = self._build_case01_state(level="level2")
        state.issues = [
            self._issue(
                diagnostic_id="syntax-undefinedReferences-PeerSydney2-1",
                stage_detected="local",
                code="syntax.named_structure.undefined_reference",
                node="PeerSydney2",
                question_name="undefinedReferences",
                evidence={
                    "normalized_row": {
                        "structure_type": "route-map",
                        "structure_name": "Export_PeerSydney2",
                    }
                },
                message="Export_PeerSydney2, bgp outbound route-map",
            ),
            self._issue(
                diagnostic_id="local-batfish-compat-Adelaide2-2",
                stage_detected="local",
                code="local.bgp.session.incompatible",
                node="Adelaide2",
                neighbor="AliceSprin",
                question_name="bgpSessionCompatibility",
                evidence={"normalized_row": {"status": "HALF_OPEN"}},
                message="incompatible BGP session status HALF_OPEN",
                allowed_sections=[],
                allowed_operations=[],
                strategy="manual_only",
            ),
            self._issue(
                diagnostic_id="local-batfish-remote-as-AliceSprin-Adelaide2",
                stage_detected="local",
                code="local.bgp.asn.remote_mismatch",
                node="AliceSprin",
                neighbor="Adelaide2",
                question_name="bgpPeerConfiguration",
                evidence={
                    "normalized_row": {
                        "peer_ip": "10.0.0.42",
                        "remote_as": "29",
                    }
                },
                message="expected remote-as 20, got 29",
                allowed_sections=["bgp_neighbor"],
                allowed_operations=["replace_line"],
            ),
        ]
        planner = LLMPatchPlanner(FakeTextLLM(responder))
        runtime = build_repair_runtime(
            state=state,
            syntax_verifier=BatfishSyntaxVerifier(backend=FakeBatfishBackend()),
            local_verifier=LocalSemanticVerifier(),
            global_verifier=GlobalIntentVerifier(),
            patch_planner=planner,
        )

        patch = planner.plan_with_runtime(runtime.context, runtime.tracing, runtime.patch_support)
        prompt = captured["prompt"]

        self.assertEqual(patch.target_nodes, ["AliceSprin"])
        self.assertIn("neighbor 10.0.0.42 remote-as 29", prompt)
        self.assertIn('"AliceSprin"', prompt)
        self.assertIn('"local_as": 30', prompt)
        self.assertIn('"remote_as": 20', prompt)
        self.assertIn('"Adelaide2"', prompt)
        self.assertIn("neighbor 10.0.0.43 remote-as 30", prompt)
        self.assertNotIn("Export_PeerSydney2, bgp outbound route-map", prompt)
        self.assertNotIn("incompatible BGP session status HALF_OPEN", prompt)

    def test_global_exploratory_issue_is_labeled_in_prompt(self):
        captured: dict[str, str] = {}

        def responder(prompt: str) -> str:
            captured["prompt"] = prompt
            return (
                '{"target_nodes": ["Sydney1"], "target_section": "router bgp", '
                '"matched_issue_ids": ["global-exploratory-1"], '
                '"operations": [{"op_type": "insert_after", "search": "router bgp 10010", '
                '"replacement": " network 10.10.10.0/24"}], '
                '"rationale": "attempt minimal exploratory fix", "source_tool": "llm"}'
            )

        state = self._build_case01_state()
        state.stage = "global"
        state.issues = [
            self._issue(
                diagnostic_id="global-exploratory-1",
                stage_detected="global",
                code="global.policy.outcome.reachability_not_met",
                node="Sydney1",
                neighbor="Sydney2",
                question_name="routes_or_bgp_rib",
                evidence={"normalized_row": {"destination": "PeerSydney2"}},
                message="route still does not reach destination",
                allowed_sections=["router bgp"],
                allowed_operations=["insert_after", "replace_line"],
            )
        ]
        state.issues[0].repair_intent.exploratory = True
        planner = LLMPatchPlanner(FakeTextLLM(responder))
        runtime = build_repair_runtime(
            state=state,
            syntax_verifier=BatfishSyntaxVerifier(backend=FakeBatfishBackend()),
            local_verifier=LocalSemanticVerifier(),
            global_verifier=GlobalIntentVerifier(),
            patch_planner=planner,
        )

        patch = planner.plan_with_runtime(runtime.context, runtime.tracing, runtime.patch_support)
        prompt = captured["prompt"]

        self.assertEqual(patch.target_nodes, ["Sydney1"])
        self.assertIn("outside the system's known repair whitelist", prompt)
        self.assertIn("global-exploratory-1", prompt)

    def test_prompt_budget_exceeded_when_single_node_config_is_too_large(self):
        llm = FakeTextLLM(lambda prompt: "{}")
        planner = LLMPatchPlanner(llm)
        state = self._build_case01_state()
        state.configs = {"R1": "hostname R1\n" + ("x" * MAX_PATCH_PROMPT_CHARS)}
        state.stage = "local"
        state.issues = [
            self._issue(
                diagnostic_id="local-too-large",
                stage_detected="local",
                code="syntax.named_structure.undefined_reference",
                node="R1",
                question_name="undefinedReferences",
                evidence={"normalized_row": {"structure_type": "route-map", "structure_name": "MISSING"}},
                message="MISSING",
            )
        ]
        runtime = build_repair_runtime(
            state=state,
            syntax_verifier=BatfishSyntaxVerifier(backend=FakeBatfishBackend()),
            local_verifier=LocalSemanticVerifier(),
            global_verifier=GlobalIntentVerifier(),
            patch_planner=planner,
        )

        with self.assertRaises(PromptBudgetExceeded):
            planner.plan_with_runtime(runtime.context, runtime.tracing, runtime.patch_support)
        self.assertEqual(llm.prompts, [])

    def test_global_policy_evidence_uses_summary_not_raw_trace(self):
        captured: dict[str, str] = {}

        def responder(prompt: str) -> str:
            captured["prompt"] = prompt
            return (
                '{"target_nodes": ["R1"], "target_section": "route_map", '
                '"matched_issue_ids": ["global-policy-1"], '
                '"operations": [{"op_type": "replace_line", "search": " set local-preference 100", '
                '"replacement": " set local-preference 200"}], '
                '"rationale": "raise local-pref", "source_tool": "llm"}'
            )

        state = self._build_case01_state()
        state.configs = {"R1": "hostname R1\nroute-map RM_IN_R2 permit 10\n set local-preference 100\n"}
        state.stage = "global"
        state.issues = [
            self._issue(
                diagnostic_id="global-policy-1",
                stage_detected="global",
                code="global.policy.semantics.attribute_not_met",
                node="R1",
                neighbor="R2",
                question_name="testRoutePolicies",
                evidence={
                    "policy_evidence_summary": {
                        "target_node": "R1",
                        "target_neighbor": "R2",
                        "policy_name": "RM_IN_R2",
                        "direction": "in",
                        "expected_change": "set local-preference 200 on inbound routes from R2",
                        "actual_behavior": "policy permits the route but leaves local-preference at 100",
                        "candidate_config_anchors": [
                            "neighbor 10.0.12.2 route-map RM_IN_R2 in",
                            "route-map RM_IN_R2 permit 10",
                            "set local-preference 100",
                        ],
                    },
                    "raw_trace": ["matched clause 10", "set local-preference 100"],
                },
                message="RM_IN_R2 does not raise local-preference enough",
                allowed_sections=["route_map", "bgp_neighbor"],
                allowed_operations=["replace_line"],
            )
        ]
        planner = LLMPatchPlanner(FakeTextLLM(responder))
        runtime = build_repair_runtime(
            state=state,
            syntax_verifier=BatfishSyntaxVerifier(backend=FakeBatfishBackend()),
            local_verifier=LocalSemanticVerifier(),
            global_verifier=GlobalIntentVerifier(),
            patch_planner=planner,
        )

        patch = planner.plan_with_runtime(runtime.context, runtime.tracing, runtime.patch_support)
        prompt = captured["prompt"]

        self.assertEqual(patch.target_nodes, ["R1"])
        self.assertIn("set local-preference 200 on inbound routes from R2", prompt)
        self.assertIn("neighbor 10.0.12.2 route-map RM_IN_R2 in", prompt)
        self.assertNotIn("matched clause 10", prompt)

    def test_global_set_attribute_prompt_includes_prior_syntax_scope_evidence(self):
        captured: dict[str, str] = {}

        def responder(prompt: str) -> str:
            captured["prompt"] = prompt
            return (
                '{"target_nodes": ["R1"], "target_section": "policy_structure", '
                '"matched_issue_ids": ["community-1"], '
                '"operations": [{"op_type": "insert_after", "search": "hostname R1", '
                '"replacement": "!\\nip prefix-list PFX seq 5 permit 10.2.0.0/24\\n!"}], '
                '"rationale": "move policy structure", "source_tool": "llm"}'
            )

        state = self._build_case01_state()
        state.stage = "global"
        state.configs = {
            "R1": "\n".join(
                [
                    "hostname R1",
                    "router bgp 1",
                    " neighbor 10.12.0.2 remote-as 2",
                    " address-family ipv4",
                    "  route-map SET_COMMUNITY_IN permit 10",
                    "   match ip address prefix-list PFX",
                    "   set community 1:100",
                    "  !",
                    "  ip prefix-list PFX seq 5 permit 10.2.0.0/24",
                    "  !",
                    "  neighbor 10.12.0.2 route-map SET_COMMUNITY_IN in",
                    " exit-address-family",
                    "!",
                ]
            )
        }
        state.syntax_rewrite_rounds = [
            SyntaxRewriteRound(
                round_index=2,
                issue_count=1,
                status="failed",
                failure_reason="batfish_unsupported_syntax",
                request_payloads=[
                    {
                        "node": "R1",
                        "trigger_reasons": ["parse_error"],
                        "raw_issues": [
                            {
                                "evidence": {
                                    "warning_lines": [11, 12],
                                    "warning_texts": [
                                        "neighbor 10.12.0.2 route-map SET_COMMUNITY_IN in",
                                        "exit-address-family",
                                    ],
                                }
                            }
                        ],
                    }
                ],
            )
        ]
        state.issues = [
            self._issue(
                diagnostic_id="community-1",
                stage_detected="global",
                code="global.policy.community_tagging.violated",
                node="R1",
                question_name="routes_or_bgp_rib",
                evidence={"property_details": {"target_neighbor_ip": "10.12.0.2", "prefix": "10.2.0.0/24"}},
                message="community missing",
                allowed_sections=["route_map", "bgp_neighbor", "prefix_list"],
                allowed_operations=["insert_after", "replace_block"],
                strategy="deterministic",
            )
        ]
        planner = LLMPatchPlanner(FakeTextLLM(responder))
        runtime = build_repair_runtime(
            state=state,
            syntax_verifier=BatfishSyntaxVerifier(backend=FakeBatfishBackend()),
            local_verifier=LocalSemanticVerifier(),
            global_verifier=GlobalIntentVerifier(),
            patch_planner=planner,
        )

        patch = planner.plan_with_runtime(runtime.context, runtime.tracing, runtime.patch_support)
        prompt = captured["prompt"]

        self.assertEqual(patch.target_section, "policy_structure")
        self.assertIn("Syntax and structural evidence", prompt)
        self.assertIn("neighbor 10.12.0.2 route-map SET_COMMUNITY_IN in", prompt)
        self.assertIn("global_policy_structure_inside_bgp", prompt)
        self.assertIn("Move to the next causal layer", prompt)

    def test_batfish_tools_mode_uses_bind_tools_and_records_tool_calls(self):
        def responder(prompt: str):
            if '"type": "ToolMessage"' not in prompt:
                return FakeToolCallingResponse(
                    tool_calls=[
                        {
                            "id": "call-1",
                            "name": "batfish_query",
                            "args": {"question_name": "routes", "kwargs": {}, "max_rows": 5},
                        }
                    ]
                )
            return (
                '{"target_nodes": ["PeerSydney2"], "target_section": "route-map", '
                '"matched_issue_ids": ["syntax-undefinedReferences-PeerSydney2-1"], '
                '"operations": [{"op_type": "insert_after", "search": "hostname PeerSydney2", '
                '"replacement": "!\\nroute-map Export_PeerSydney2 permit 10\\n!"}], '
                '"rationale": "define missing route-map", "source_tool": "llm"}'
            )

        state = self._build_case01_state()
        state.issues = [
            self._issue(
                diagnostic_id="syntax-undefinedReferences-PeerSydney2-1",
                stage_detected="local",
                code="syntax.named_structure.undefined_reference",
                node="PeerSydney2",
                question_name="undefinedReferences",
                evidence={"normalized_row": {"structure_type": "route-map", "structure_name": "Export_PeerSydney2"}},
                message="Export_PeerSydney2, bgp outbound route-map",
            )
        ]
        planner = LLMPatchPlanner(FakeTextLLM(responder, supports_bind_tools=True))
        runtime = build_repair_runtime(
            state=state,
            syntax_verifier=BatfishSyntaxVerifier(
                backend=FakeBatfishBackend(rows_by_question={"routes": [{"Node": "PeerSydney2", "Network": "10.0.0.0/24"}]})
            ),
            local_verifier=LocalSemanticVerifier(),
            global_verifier=GlobalIntentVerifier(),
            patch_planner=planner,
            agent_mode="batfish_tools",
        )

        patch = planner.plan_with_runtime(runtime.context, runtime.tracing, runtime.patch_support)

        self.assertEqual(patch.target_nodes, ["PeerSydney2"])
        self.assertEqual(len(state.batfish_tool_calls), 1)
        self.assertEqual(state.batfish_tool_calls[0]["question_name"], "routes")


if __name__ == "__main__":
    unittest.main()
