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
from bgp_validator.langchain.runtime_factory import build_repair_runtime
from bgp_validator.models import (
    BatfishFactBundle,
    CaseData,
    ConfigPatch,
    Diagnostic,
    DiagnosticScope,
    NeighborPlan,
    PatchOperation,
    PipelineState,
    PolicyPlan,
    RepairIntent,
    TopologyPlan,
)
from bgp_validator.planner.intent_checks import build_intent_checks
from bgp_validator.planner.intent_parser import IntentParser
from bgp_validator.planner.topology_planner import TopologyPlanner
from bgp_validator.verifiers.batfish_syntax import BatfishSyntaxVerifier
from bgp_validator.verifiers.global_intent import GlobalIntentVerifier
from bgp_validator.verifiers.local_semantic import LocalSemanticVerifier
from tests.helpers.batfish import FakeBatfishBackend
from tests.helpers.fakes import FakePatchPlanner, FakeTextLLM


class GlobalRepairGatingTests(unittest.TestCase):
    def _build_export_filter_state(self) -> PipelineState:
        topology_plan = TopologyPlan(
            devices=["AS1_R1", "AS2_R1"],
            interfaces={},
            as_map={"AS1_R1": 1, "AS2_R1": 2},
            bgp_neighbors={
                "AS1_R1": [
                    NeighborPlan(
                        neighbor="AS2_R1",
                        local_ip="10.12.0.1",
                        neighbor_ip="10.12.0.2",
                        local_interface="Gi0/0",
                        remote_interface="Gi0/0",
                        remote_as=2,
                    )
                ],
                "AS2_R1": [
                    NeighborPlan(
                        neighbor="AS1_R1",
                        local_ip="10.12.0.2",
                        neighbor_ip="10.12.0.1",
                        local_interface="Gi0/0",
                        remote_interface="Gi0/0",
                        remote_as=1,
                    )
                ],
            },
            advertised_networks={},
        )
        return PipelineState(
            case=CaseData(case_name="phase6", case_dir="", intent_text="", topology={}, configs={}),
            topology_plan=topology_plan,
            policy_plan=PolicyPlan(),
            configs={
                "AS1_R1": "hostname AS1_R1\nrouter bgp 1\n neighbor 10.12.0.2 remote-as 2\n!",
                "AS2_R1": "hostname AS2_R1\nrouter bgp 2\n neighbor 10.12.0.1 remote-as 1\n!",
            },
            stage="global",
        )

    def _build_case01_state(self) -> PipelineState:
        case = CaseLoader().load(PROJECT_ROOT / "cases" / "case01" / "level1")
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
            stage="global",
        )

    def _build_case02_level4_state(self) -> PipelineState:
        case = CaseLoader().load(PROJECT_ROOT / "cases" / "case02" / "level4")
        intents = IntentParser(
            llm=FakeTextLLM(
                lambda prompt: (
                    '{"intents": [{"intent_id": "intent-1", "intent_type": "bgp_path_preference", '
                    '"sources": ["Atlanta"], "destinations": ["Indianapol"], '
                    '"preferred_paths": [["Atlanta", "Washington", "NewYork", "Chicago", "Indianapol"]], '
                    '"disfavored_paths": [], "required_reachability": ["Atlanta->Indianapol"]}]}'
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
            stage="global",
        )

    def test_global_outcome_issue_does_not_reach_patch_planner(self):
        state = self._build_case01_state()
        state.issues = [
            Diagnostic(
                diagnostic_id="global-outcome-1",
                stage_detected="global",
                code="global.policy.outcome.reachability_not_met",
                source="batfish",
                question_name="routes_or_bgp_rib",
                scope=DiagnosticScope(node="Sydney1", neighbor="Sydney2"),
                evidence={"normalized_row": {"destination": "UnknownDestination", "prefixes": ["10.10.10.0/24"]}},
                message="No learned route from Sydney1 toward destination prefixes of UnknownDestination",
                repair_intent=RepairIntent(strategy="manual_only"),
            )
        ]
        planner = FakePatchPlanner(
            lambda context, tracing, patch_support: ConfigPatch(
                target_nodes=["Sydney1"],
                target_section="router bgp",
                matched_issue_ids=["global-outcome-1"],
                operations=[PatchOperation(op_type="insert_after", search="router bgp 100", replacement=" network 10.10.10.0/24")],
                rationale="bad patch",
                source_tool="fake_planner",
            )
        )
        runtime = build_repair_runtime(
            state=state,
            syntax_verifier=BatfishSyntaxVerifier(backend=FakeBatfishBackend()),
            local_verifier=LocalSemanticVerifier(),
            global_verifier=GlobalIntentVerifier(),
            patch_planner=planner,
        )

        patch = runtime.patching.generate_patch()

        self.assertEqual(patch, {})
        self.assertEqual(planner.requests, [])
        self.assertEqual([issue.code for issue in state.issues], ["global.policy.outcome.reachability_not_met"])

    def test_route_global_issues_unknown_code_becomes_exploratory(self):
        state = self._build_case01_state()
        state.issues = [
            Diagnostic(
                diagnostic_id="global-outcome-2",
                stage_detected="global",
                code="global.policy.outcome.reachability_not_met",
                source="batfish",
                question_name="routes_or_bgp_rib",
                scope=DiagnosticScope(node="Sydney1", neighbor="Sydney2"),
                evidence={"normalized_row": {"destination": "PeerSydney2"}},
                message="route still does not reach destination",
                repair_intent=RepairIntent(
                    allowed_nodes=["Sydney1"],
                    allowed_sections=["router bgp"],
                    allowed_operations=["insert_after", "replace_line"],
                    strategy="llm",
                ),
            )
        ]
        runtime = build_repair_runtime(
            state=state,
            syntax_verifier=BatfishSyntaxVerifier(backend=FakeBatfishBackend()),
            local_verifier=LocalSemanticVerifier(),
            global_verifier=GlobalIntentVerifier(),
            patch_planner=FakePatchPlanner(lambda context, tracing, patch_support: None),
        )

        selected = runtime.patching._route_global_issues()

        self.assertEqual([issue.diagnostic_id for issue in selected], ["global-outcome-2"])
        self.assertFalse(selected[0].repair_intent.exploratory)
        self.assertEqual(runtime.context.strategy_decisions[selected[0].diagnostic_id].strategy, "exploratory")
        self.assertEqual(runtime.context.agent_trace[-1]["event"], "global_issue_routed")
        self.assertEqual(runtime.context.agent_trace[-1]["payload"]["actionable_ids"], [])
        self.assertEqual(runtime.context.agent_trace[-1]["payload"]["exploratory_ids"], ["global-outcome-2"])

    def test_validate_global_patch_rejects_network_commands_for_semantics_issue(self):
        state = self._build_case01_state()
        state.issues = [
            Diagnostic(
                diagnostic_id="global-semantic-1",
                stage_detected="global",
                code="global.policy.semantics.attribute_not_met",
                source="batfish",
                question_name="testRoutePolicies",
                scope=DiagnosticScope(node="Sydney1", neighbor="Sydney2"),
                evidence={
                    "policy_evidence_summary": {
                        "target_node": "Sydney1",
                        "target_neighbor": "Sydney2",
                        "policy_name": "RM_IN_Sydney2",
                        "direction": "in",
                        "expected_change": "set local-preference 200 on inbound routes from Sydney2",
                        "actual_behavior": "policy leaves local-preference at 100",
                        "candidate_config_anchors": [
                            "neighbor 10.0.0.2 route-map RM_IN_Sydney2 in",
                            "route-map RM_IN_Sydney2 permit 10",
                            "set local-preference 100",
                        ],
                    }
                },
                message="policy does not raise local-preference enough",
                repair_intent=RepairIntent(
                    allowed_nodes=["Sydney1"],
                    allowed_sections=["route_map"],
                    allowed_operations=["replace_line", "replace_block"],
                    strategy="llm",
                ),
            )
        ]
        runtime = build_repair_runtime(
            state=state,
            syntax_verifier=BatfishSyntaxVerifier(backend=FakeBatfishBackend()),
            local_verifier=LocalSemanticVerifier(),
            global_verifier=GlobalIntentVerifier(),
            patch_planner=FakePatchPlanner(lambda context, tracing, patch_support: None),
        )
        patch = ConfigPatch(
            target_nodes=["Sydney1"],
            target_section="route_map",
            matched_issue_ids=["global-semantic-1"],
            operations=[
                PatchOperation(
                    op_type="replace_block",
                    search="route-map RM_IN_Sydney2 permit 10\n set local-preference 100",
                    replacement="route-map RM_IN_Sydney2 permit 10\n network 10.10.10.0/24",
                )
            ],
            rationale="bad semantics patch",
            source_tool="test",
        )

        valid, reason = runtime.patch_validator.validate_global_patch(patch)

        self.assertFalse(valid)
        self.assertIn("network commands", reason)

    def test_deterministic_attachment_patch_adds_definition_and_attachment(self):
        state = self._build_case02_level4_state()
        expected_policy_name = "RM_IN_Washington"
        expected_definition = state.policy_plan.policy_config_by_node["Atlanta"]
        preferred_link = next(
            neighbor
            for neighbor in state.topology_plan.bgp_neighbors["Atlanta"]
            if neighbor.neighbor == "Washington"
        )
        state.issues = [
            Diagnostic(
                diagnostic_id="global-attachment-1",
                stage_detected="global",
                code="global.policy.attachment.missing",
                source="batfish",
                question_name="bgpPeerConfiguration",
                scope=DiagnosticScope(node="Atlanta", neighbor="Washington"),
                evidence={
                    "policy_evidence_summary": {
                        "target_node": "Atlanta",
                        "target_neighbor": "Washington",
                        "policy_name": expected_policy_name,
                        "direction": "in",
                        "expected_policy_name": expected_policy_name,
                        "expected_attachment_direction": "in",
                        "policy_exists_in_config": False,
                        "policy_defined_in_plan": True,
                        "expected_policy_definition": expected_definition,
                        "attachment_requires_defined_policy": True,
                        "attachment_anchors": [
                            f"neighbor {preferred_link.neighbor_ip} remote-as {preferred_link.remote_as}",
                        ],
                        "policy_definition_mode": "insert_after",
                        "policy_definition_anchors": ["hostname Atlanta"],
                    }
                },
                message="missing inbound route-map attachment",
                repair_intent=RepairIntent(
                    allowed_nodes=["Atlanta"],
                    allowed_sections=["bgp_neighbor", "route_map"],
                    allowed_operations=["replace_line", "replace_block", "insert_after"],
                    strategy="deterministic",
                ),
            )
        ]
        runtime = build_repair_runtime(
            state=state,
            syntax_verifier=BatfishSyntaxVerifier(backend=FakeBatfishBackend()),
            local_verifier=LocalSemanticVerifier(),
            global_verifier=GlobalIntentVerifier(),
            patch_planner=FakePatchPlanner(lambda context, tracing, patch_support: None),
        )

        patch = runtime.patching.generate_patch()

        self.assertEqual(patch["source_tool"], "deterministic_policy_attachment_builder")
        searches = [operation["search"] for operation in patch["operations"]]
        replacements = [operation["replacement"] for operation in patch["operations"]]
        self.assertEqual([operation["op_type"] for operation in patch["operations"]], ["insert_after", "insert_after"])
        self.assertIn("hostname Atlanta", searches)
        self.assertIn(f"neighbor {preferred_link.neighbor_ip} remote-as {preferred_link.remote_as}", searches)
        self.assertTrue(any(expected_definition in replacement for replacement in replacements))
        self.assertTrue(
            any(
                f"neighbor {preferred_link.neighbor_ip} route-map {expected_policy_name} in" in replacement
                for replacement in replacements
            )
        )
        valid, reason = runtime.patch_validator.validate_global_patch(ConfigPatch.model_validate(patch))
        self.assertTrue(valid, reason)

    def test_export_constraint_deny_patch_targets_exporter_and_validates(self):
        state = self._build_export_filter_state()
        state.issues = [
            Diagnostic(
                diagnostic_id="export-deny-1",
                stage_detected="global",
                code="global.policy.export_constraint.violated",
                source="batfish",
                question_name="routes_or_bgp_rib",
                scope=DiagnosticScope(node="AS2_R1"),
                evidence={},
                details={
                    "action": "deny",
                    "from_as": 2,
                    "to_as": 1,
                    "prefix": "10.3.2.0/24",
                    "offending_node": "AS1_R1",
                    "offending_route_received_from_node": "AS2_R1",
                    "outbound_filter_node": "AS2_R1",
                    "outbound_neighbor_ip": "10.12.0.1",
                },
                message="leaked",
                repair_intent=RepairIntent(strategy="deterministic"),
            )
        ]
        runtime = build_repair_runtime(
            state=state,
            syntax_verifier=BatfishSyntaxVerifier(backend=FakeBatfishBackend()),
            local_verifier=LocalSemanticVerifier(),
            global_verifier=GlobalIntentVerifier(),
            patch_planner=FakePatchPlanner(lambda context, tracing, patch_support: None),
        )

        patch = runtime.patching.generate_patch()

        self.assertEqual(patch["target_nodes"], ["AS2_R1"])
        self.assertEqual(patch["source_tool"], "deterministic_export_constraint_deny_builder")
        rendered = "\n".join(operation["replacement"] for operation in patch["operations"])
        self.assertIn("ip prefix-list BLOCK_10_3_2_0_24 seq 10 permit 10.3.2.0/24", rendered)
        self.assertIn("route-map BLOCK_TO_AS1 deny 10", rendered)
        self.assertIn("neighbor 10.12.0.1 route-map BLOCK_TO_AS1 out", rendered)
        valid, reason = runtime.patch_validator.validate_global_patch(ConfigPatch.model_validate(patch))
        self.assertTrue(valid, reason)

    def test_property_deny_validator_rejects_cross_node_patch(self):
        state = self._build_export_filter_state()
        state.issues = [
            Diagnostic(
                diagnostic_id="export-deny-2",
                stage_detected="global",
                code="global.policy.export_constraint.violated",
                source="batfish",
                question_name="routes_or_bgp_rib",
                scope=DiagnosticScope(node="AS2_R1"),
                evidence={},
                details={"prefix": "10.3.2.0/24", "outbound_neighbor_ip": "10.12.0.1"},
                message="leaked",
                repair_intent=RepairIntent(strategy="deterministic"),
            )
        ]
        runtime = build_repair_runtime(
            state=state,
            syntax_verifier=BatfishSyntaxVerifier(backend=FakeBatfishBackend()),
            local_verifier=LocalSemanticVerifier(),
            global_verifier=GlobalIntentVerifier(),
            patch_planner=FakePatchPlanner(lambda context, tracing, patch_support: None),
        )
        patch = ConfigPatch(
            target_nodes=["AS1_R1"],
            target_section="route_map",
            matched_issue_ids=["export-deny-2"],
            operations=[PatchOperation(op_type="insert_after", search="hostname AS1_R1", replacement="ip prefix-list X seq 10 permit 10.3.2.0/24")],
            rationale="bad node",
            source_tool="test",
        )

        valid, reason = runtime.patch_validator.validate_global_patch(patch)

        self.assertFalse(valid)
        self.assertIn("exporter node", reason)

    def test_positive_propagation_rejects_target_as_origination(self):
        state = self._build_export_filter_state()
        state.issues = [
            Diagnostic(
                diagnostic_id="export-permit-1",
                stage_detected="global",
                code="global.policy.export_constraint.violated",
                source="batfish",
                question_name="routes_or_bgp_rib",
                scope=DiagnosticScope(node="AS2_R1"),
                evidence={},
                details={
                    "repair_kind": "positive_propagation",
                    "action": "permit",
                    "from_as": 2,
                    "to_as": 1,
                    "prefix": "10.3.2.0/24",
                    "candidate_repair_nodes": ["AS2_R1"],
                    "source_as_nodes": ["AS2_R1"],
                    "source_border_nodes": ["AS2_R1"],
                    "target_as_nodes": ["AS1_R1"],
                },
                message="missing source propagation",
                repair_intent=RepairIntent(strategy="llm"),
            )
        ]
        runtime = build_repair_runtime(
            state=state,
            syntax_verifier=BatfishSyntaxVerifier(backend=FakeBatfishBackend()),
            local_verifier=LocalSemanticVerifier(),
            global_verifier=GlobalIntentVerifier(),
            patch_planner=FakePatchPlanner(lambda context, tracing, patch_support: None),
        )
        patch = ConfigPatch(
            target_nodes=["AS1_R1"],
            target_section="router_bgp",
            matched_issue_ids=["export-permit-1"],
            operations=[
                PatchOperation(
                    op_type="insert_after",
                    search="router bgp 1",
                    replacement=" network 10.3.2.0 mask 255.255.255.0",
                )
            ],
            rationale="bad receiver origination",
            source_tool="test",
        )

        valid, reason = runtime.patch_validator.validate_global_patch(patch)

        self.assertFalse(valid)
        self.assertIn("target AS receiver", reason)

    def test_positive_propagation_allows_source_border_policy_repair(self):
        state = self._build_export_filter_state()
        state.issues = [
            Diagnostic(
                diagnostic_id="export-permit-2",
                stage_detected="global",
                code="global.policy.export_constraint.violated",
                source="batfish",
                question_name="routes_or_bgp_rib",
                scope=DiagnosticScope(node="AS2_R1"),
                evidence={},
                details={
                    "repair_kind": "positive_propagation",
                    "action": "permit",
                    "from_as": 2,
                    "to_as": 1,
                    "prefix": "10.3.2.0/24",
                    "candidate_repair_nodes": ["AS2_R1"],
                    "source_as_nodes": ["AS2_R1"],
                    "source_border_nodes": ["AS2_R1"],
                    "target_as_nodes": ["AS1_R1"],
                },
                message="missing source propagation",
                repair_intent=RepairIntent(strategy="llm"),
            )
        ]
        runtime = build_repair_runtime(
            state=state,
            syntax_verifier=BatfishSyntaxVerifier(backend=FakeBatfishBackend()),
            local_verifier=LocalSemanticVerifier(),
            global_verifier=GlobalIntentVerifier(),
            patch_planner=FakePatchPlanner(lambda context, tracing, patch_support: None),
        )
        patch = ConfigPatch(
            target_nodes=["AS2_R1"],
            target_section="route_map",
            matched_issue_ids=["export-permit-2"],
            operations=[
                PatchOperation(
                    op_type="insert_after",
                    search="hostname AS2_R1",
                    replacement="\n".join(
                        [
                            "ip prefix-list ALLOW_EXPORT seq 10 permit 10.3.2.0/24",
                            "route-map ALLOW_EXPORT permit 10",
                            " match ip address prefix-list ALLOW_EXPORT",
                            "neighbor 10.12.0.1 route-map ALLOW_EXPORT out",
                        ]
                    ),
                )
            ],
            rationale="source border export policy",
            source_tool="test",
        )

        valid, reason = runtime.patch_validator.validate_global_patch(patch)

        self.assertTrue(valid, reason)

    def test_positive_propagation_deterministically_originates_existing_local_route(self):
        state = self._build_export_filter_state()
        state.configs["AS2_R1"] = "\n".join(
            [
                "hostname AS2_R1",
                "router bgp 2",
                " network 10.2.1.0 mask 255.255.255.0",
                " neighbor 10.12.0.1 remote-as 1",
                "!",
                "ip route 10.3.2.0 255.255.255.0 null0",
                "!",
            ]
        )
        state.issues = [
            Diagnostic(
                diagnostic_id="export-permit-3",
                stage_detected="global",
                code="global.policy.export_constraint.violated",
                source="batfish",
                question_name="routes_or_bgp_rib",
                scope=DiagnosticScope(node="AS2_R1"),
                evidence={},
                details={
                    "repair_kind": "positive_propagation",
                    "action": "permit",
                    "from_as": 2,
                    "to_as": 1,
                    "prefix": "10.3.2.0/24",
                    "candidate_repair_nodes": ["AS2_R1"],
                    "source_as_nodes": ["AS2_R1"],
                    "source_border_nodes": ["AS2_R1"],
                    "target_as_nodes": ["AS1_R1"],
                },
                message="missing source propagation",
                repair_intent=RepairIntent(strategy="hybrid"),
            )
        ]
        runtime = build_repair_runtime(
            state=state,
            syntax_verifier=BatfishSyntaxVerifier(backend=FakeBatfishBackend()),
            local_verifier=LocalSemanticVerifier(),
            global_verifier=GlobalIntentVerifier(),
            patch_planner=FakePatchPlanner(lambda context, tracing, patch_support: None),
        )

        patch = runtime.patching.generate_patch()

        self.assertEqual(patch["source_tool"], "deterministic_positive_propagation_builder")
        self.assertEqual(patch["target_nodes"], ["AS2_R1"])
        self.assertEqual(patch["operations"][0]["search"], "network 10.2.1.0 mask 255.255.255.0")
        self.assertEqual(patch["operations"][0]["replacement"], " network 10.3.2.0 mask 255.255.255.0")
        valid, reason = runtime.patch_validator.validate_global_patch(ConfigPatch.model_validate(patch))
        self.assertTrue(valid, reason)

    def test_positive_propagation_prefers_source_border_local_route(self):
        state = self._build_export_filter_state()
        state.configs["AS2_R1"] = "\n".join(
            [
                "hostname AS2_R1",
                "router bgp 2",
                " network 10.2.1.0 mask 255.255.255.0",
                " neighbor 10.12.0.1 remote-as 1",
                "!",
                "ip route 10.3.2.0 255.255.255.0 10.23.0.3",
                "!",
            ]
        )
        state.configs["AS2_R2"] = "\n".join(
            [
                "hostname AS2_R2",
                "router bgp 2",
                " network 10.2.2.0 mask 255.255.255.0",
                "!",
                "ip route 10.3.2.0 255.255.255.0 null0",
                "!",
            ]
        )
        state.issues = [
            Diagnostic(
                diagnostic_id="export-permit-border",
                stage_detected="global",
                code="global.policy.export_constraint.violated",
                source="batfish",
                question_name="routes_or_bgp_rib",
                scope=DiagnosticScope(node="AS2_R1"),
                evidence={},
                details={
                    "repair_kind": "positive_propagation",
                    "action": "permit",
                    "from_as": 2,
                    "to_as": 1,
                    "prefix": "10.3.2.0/24",
                    "candidate_repair_nodes": ["AS2_R1", "AS2_R2"],
                    "source_as_nodes": ["AS2_R1", "AS2_R2"],
                    "source_border_nodes": ["AS2_R1"],
                    "target_as_nodes": ["AS1_R1"],
                },
                message="missing source propagation",
                repair_intent=RepairIntent(strategy="hybrid"),
            )
        ]
        runtime = build_repair_runtime(
            state=state,
            syntax_verifier=BatfishSyntaxVerifier(backend=FakeBatfishBackend()),
            local_verifier=LocalSemanticVerifier(),
            global_verifier=GlobalIntentVerifier(),
            patch_planner=FakePatchPlanner(lambda context, tracing, patch_support: None),
        )

        patch = runtime.patching.generate_patch()

        self.assertEqual(patch["source_tool"], "deterministic_positive_source_border_builder")
        self.assertEqual(patch["target_nodes"], ["AS2_R1"])
        self.assertIn("network 10.3.2.0 mask 255.255.255.0", patch["operations"][0]["replacement"])

    def test_positive_propagation_reoriginates_learned_route_at_source_border(self):
        state = self._build_export_filter_state()
        state.configs["AS2_R1"] = "\n".join(
            [
                "hostname AS2_R1",
                "router bgp 2",
                " network 10.2.1.0 mask 255.255.255.0",
                " neighbor 10.12.0.1 remote-as 1",
                "!",
            ]
        )
        state.batfish_fact_bundle = BatfishFactBundle(
            available=True,
            source="batfish",
            routes_or_bgp_rib=[
                {
                    "node": "AS2_R1",
                    "prefix": "10.3.2.0/24",
                    "protocol": "ibgp",
                    "next_hop_ip": "10.22.0.1",
                    "received_from_ip": "10.22.0.1",
                    "resolution_status": "resolved",
                }
            ],
        )
        state.issues = [
            Diagnostic(
                diagnostic_id="export-permit-4",
                stage_detected="global",
                code="global.policy.export_constraint.violated",
                source="batfish",
                question_name="routes_or_bgp_rib",
                scope=DiagnosticScope(node="AS2_R1"),
                evidence={},
                details={
                    "repair_kind": "positive_propagation",
                    "action": "permit",
                    "from_as": 2,
                    "to_as": 1,
                    "prefix": "10.3.2.0/24",
                    "candidate_repair_nodes": ["AS2_R1"],
                    "source_as_nodes": ["AS2_R1"],
                    "source_border_nodes": ["AS2_R1"],
                    "target_as_nodes": ["AS1_R1"],
                },
                message="missing source propagation",
                repair_intent=RepairIntent(strategy="hybrid"),
            )
        ]
        runtime = build_repair_runtime(
            state=state,
            syntax_verifier=BatfishSyntaxVerifier(backend=FakeBatfishBackend()),
            local_verifier=LocalSemanticVerifier(),
            global_verifier=GlobalIntentVerifier(),
            patch_planner=FakePatchPlanner(lambda context, tracing, patch_support: None),
        )

        patch = runtime.patching.generate_patch()

        self.assertEqual(patch["source_tool"], "deterministic_positive_border_reorigination_builder")
        self.assertEqual(patch["target_nodes"], ["AS2_R1"])
        replacements = "\n".join(operation["replacement"] for operation in patch["operations"])
        self.assertIn("ip route 10.3.2.0 255.255.255.0 10.22.0.1", replacements)
        self.assertIn("network 10.3.2.0 mask 255.255.255.0", replacements)
        valid, reason = runtime.patch_validator.validate_global_patch(ConfigPatch.model_validate(patch))
        self.assertTrue(valid, reason)

    def test_positive_propagation_preserves_anchor_indent_inside_address_family(self):
        state = self._build_export_filter_state()
        state.configs["AS2_R1"] = "\n".join(
            [
                "hostname AS2_R1",
                "router bgp 2",
                " neighbor 10.12.0.1 remote-as 1",
                " !",
                " address-family ipv4 unicast",
                "  network 10.2.1.0 mask 255.255.255.0",
                "  neighbor 10.12.0.1 activate",
                " exit-address-family",
                "!",
                "ip route 10.3.2.0 255.255.255.0 null0",
                "!",
            ]
        )
        state.issues = [
            Diagnostic(
                diagnostic_id="export-permit-af",
                stage_detected="global",
                code="global.policy.export_constraint.violated",
                source="batfish",
                question_name="routes_or_bgp_rib",
                scope=DiagnosticScope(node="AS2_R1"),
                evidence={},
                details={
                    "repair_kind": "positive_propagation",
                    "action": "permit",
                    "from_as": 2,
                    "to_as": 1,
                    "prefix": "10.3.2.0/24",
                    "candidate_repair_nodes": ["AS2_R1"],
                    "source_as_nodes": ["AS2_R1"],
                    "source_border_nodes": ["AS2_R1"],
                    "target_as_nodes": ["AS1_R1"],
                },
                message="missing source propagation under address-family",
                repair_intent=RepairIntent(strategy="hybrid"),
            )
        ]
        runtime = build_repair_runtime(
            state=state,
            syntax_verifier=BatfishSyntaxVerifier(backend=FakeBatfishBackend()),
            local_verifier=LocalSemanticVerifier(),
            global_verifier=GlobalIntentVerifier(),
            patch_planner=FakePatchPlanner(lambda context, tracing, patch_support: None),
        )

        patch = runtime.patching.generate_patch()

        self.assertEqual(patch["source_tool"], "deterministic_positive_propagation_builder")
        self.assertEqual(
            patch["operations"][0]["replacement"],
            "  network 10.3.2.0 mask 255.255.255.0",
        )

    def test_positive_propagation_rejects_undefined_route_map_attachment(self):
        state = self._build_export_filter_state()
        state.configs["AS2_R1"] = "\n".join(
            [
                "hostname AS2_R1",
                "router bgp 2",
                " neighbor 10.12.0.1 remote-as 1",
                " neighbor 10.12.0.1 route-map LOCAL_EXPORT out",
                "!",
                "route-map LOCAL_EXPORT permit 10",
                " match ip address prefix-list LOCAL_PREFIX",
                "!",
            ]
        )
        state.issues = [
            Diagnostic(
                diagnostic_id="export-permit-5",
                stage_detected="global",
                code="global.policy.export_constraint.violated",
                source="batfish",
                question_name="routes_or_bgp_rib",
                scope=DiagnosticScope(node="AS2_R1"),
                evidence={},
                details={
                    "repair_kind": "positive_propagation",
                    "action": "permit",
                    "from_as": 2,
                    "to_as": 1,
                    "prefix": "10.3.2.0/24",
                    "candidate_repair_nodes": ["AS2_R1"],
                    "source_as_nodes": ["AS2_R1"],
                    "source_border_nodes": ["AS2_R1"],
                    "target_as_nodes": ["AS1_R1"],
                },
                message="missing source propagation",
                repair_intent=RepairIntent(strategy="llm"),
            )
        ]
        runtime = build_repair_runtime(
            state=state,
            syntax_verifier=BatfishSyntaxVerifier(backend=FakeBatfishBackend()),
            local_verifier=LocalSemanticVerifier(),
            global_verifier=GlobalIntentVerifier(),
            patch_planner=FakePatchPlanner(lambda context, tracing, patch_support: None),
        )
        patch = ConfigPatch(
            target_nodes=["AS2_R1"],
            target_section="bgp_neighbor",
            matched_issue_ids=["export-permit-5"],
            operations=[
                PatchOperation(
                    op_type="replace_line",
                    search=" neighbor 10.12.0.1 route-map LOCAL_EXPORT out",
                    replacement=" neighbor 10.12.0.1 route-map REMOTE_EXPORT out",
                )
            ],
            rationale="bad cross-node route-map attachment",
            source_tool="test",
        )

        valid, reason = runtime.patch_validator.validate_global_patch(patch)

        self.assertFalse(valid)
        self.assertIn("undefined route-map REMOTE_EXPORT", reason)

    def test_positive_propagation_can_prefer_source_route_at_target_border(self):
        state = self._build_export_filter_state()
        state.issues = [
            Diagnostic(
                diagnostic_id="export-permit-competing",
                stage_detected="global",
                code="global.policy.export_constraint.violated",
                source="batfish",
                question_name="routes_or_bgp_rib",
                scope=DiagnosticScope(node="AS2_R1"),
                evidence={},
                details={
                    "repair_kind": "positive_propagation",
                    "repair_subtype": "competing_target_route",
                    "action": "permit",
                    "from_as": 2,
                    "to_as": 1,
                    "prefix": "10.3.2.0/24",
                    "candidate_repair_nodes": ["AS2_R1"],
                    "source_as_nodes": ["AS2_R1"],
                    "source_border_nodes": ["AS2_R1"],
                    "target_as_nodes": ["AS1_R1"],
                    "target_border_nodes": ["AS1_R1"],
                    "source_borders_to_target": [
                        {
                            "source_node": "AS2_R1",
                            "source_ip": "10.12.0.2",
                            "target_node": "AS1_R1",
                            "target_ip": "10.12.0.1",
                        }
                    ],
                    "target_received_routes": [
                        {
                            "node": "AS1_R1",
                            "prefix": "10.3.2.0/24",
                            "received_from_as": 3,
                        }
                    ],
                },
                message="wrong source route is preferred",
                repair_intent=RepairIntent(strategy="hybrid"),
            )
        ]
        state.batfish_fact_bundle = BatfishFactBundle(
            available=True,
            source="batfish",
            routes_or_bgp_rib=[
                {
                    "node": "AS2_R1",
                    "prefix": "10.3.2.0/24",
                    "protocol": "bgp",
                    "next_hop_ip": "0.0.0.0",
                    "received_from_ip": "0.0.0.0",
                    "resolution_status": "resolved",
                }
            ],
        )
        runtime = build_repair_runtime(
            state=state,
            syntax_verifier=BatfishSyntaxVerifier(backend=FakeBatfishBackend()),
            local_verifier=LocalSemanticVerifier(),
            global_verifier=GlobalIntentVerifier(),
            patch_planner=FakePatchPlanner(lambda context, tracing, patch_support: None),
        )

        patch = runtime.patching.generate_patch()

        self.assertEqual(patch["source_tool"], "deterministic_positive_target_preference_builder")
        self.assertEqual(patch["target_nodes"], ["AS1_R1"])
        replacement = patch["operations"][0]["replacement"]
        self.assertIn("ip prefix-list PREFER_SRC_10_3_2_0_24 seq 5 permit 10.3.2.0/24", replacement)
        self.assertIn(" set local-preference 250", replacement)
        self.assertIn(" neighbor 10.12.0.2 route-map PREFER_SRC_10_3_2_0_24 in", replacement)
        valid, reason = runtime.patch_validator.validate_global_patch(ConfigPatch.model_validate(patch))
        self.assertTrue(valid, reason)

    def test_validate_attachment_patch_rejects_undefined_route_map_reference(self):
        state = self._build_case02_level4_state()
        preferred_link = next(
            neighbor
            for neighbor in state.topology_plan.bgp_neighbors["Atlanta"]
            if neighbor.neighbor == "Washington"
        )
        state.issues = [
            Diagnostic(
                diagnostic_id="global-attachment-2",
                stage_detected="global",
                code="global.policy.attachment.missing",
                source="batfish",
                question_name="bgpPeerConfiguration",
                scope=DiagnosticScope(node="Atlanta", neighbor="Washington"),
                evidence={
                    "policy_evidence_summary": {
                        "target_node": "Atlanta",
                        "target_neighbor": "Washington",
                        "policy_name": "RM_IN_Washington",
                        "direction": "in",
                        "expected_policy_name": "RM_IN_Washington",
                        "expected_attachment_direction": "in",
                        "policy_exists_in_config": False,
                        "policy_defined_in_plan": True,
                        "expected_policy_definition": state.policy_plan.policy_config_by_node["Atlanta"],
                        "attachment_requires_defined_policy": True,
                        "attachment_anchors": [
                            f"neighbor {preferred_link.neighbor_ip} remote-as {preferred_link.remote_as}",
                        ],
                        "policy_definition_mode": "insert_after",
                        "policy_definition_anchors": ["hostname Atlanta"],
                    }
                },
                message="missing inbound route-map attachment",
                repair_intent=RepairIntent(
                    allowed_nodes=["Atlanta"],
                    allowed_sections=["bgp_neighbor", "route_map"],
                    allowed_operations=["replace_line", "replace_block", "insert_after"],
                    strategy="deterministic",
                ),
            )
        ]
        runtime = build_repair_runtime(
            state=state,
            syntax_verifier=BatfishSyntaxVerifier(backend=FakeBatfishBackend()),
            local_verifier=LocalSemanticVerifier(),
            global_verifier=GlobalIntentVerifier(),
            patch_planner=FakePatchPlanner(lambda context, tracing, patch_support: None),
        )
        patch = ConfigPatch(
            target_nodes=["Atlanta"],
            target_section="bgp_neighbor",
            matched_issue_ids=["global-attachment-2"],
            operations=[
                PatchOperation(
                    op_type="insert_after",
                    search=f"neighbor {preferred_link.neighbor_ip} remote-as {preferred_link.remote_as}",
                    replacement=f"neighbor {preferred_link.neighbor_ip} route-map RM_IN_Washington in",
                )
            ],
            rationale="bad attachment-only patch",
            source_tool="test",
        )

        valid, reason = runtime.patch_validator.validate_global_patch(patch)

        self.assertFalse(valid)
        self.assertIn("define referenced route-map", reason)

    def test_validate_attachment_patch_rejects_definition_using_attachment_anchor(self):
        state = self._build_case02_level4_state()
        preferred_link = next(
            neighbor
            for neighbor in state.topology_plan.bgp_neighbors["Atlanta"]
            if neighbor.neighbor == "Washington"
        )
        state.issues = [
            Diagnostic(
                diagnostic_id="global-attachment-3",
                stage_detected="global",
                code="global.policy.attachment.missing",
                source="batfish",
                question_name="bgpPeerConfiguration",
                scope=DiagnosticScope(node="Atlanta", neighbor="Washington"),
                evidence={
                    "policy_evidence_summary": {
                        "target_node": "Atlanta",
                        "target_neighbor": "Washington",
                        "policy_name": "RM_IN_Washington",
                        "direction": "in",
                        "expected_policy_name": "RM_IN_Washington",
                        "expected_attachment_direction": "in",
                        "policy_exists_in_config": False,
                        "policy_defined_in_plan": True,
                        "expected_policy_definition": state.policy_plan.policy_config_by_node["Atlanta"],
                        "attachment_requires_defined_policy": True,
                        "attachment_anchors": [f"neighbor {preferred_link.neighbor_ip} remote-as {preferred_link.remote_as}"],
                        "policy_definition_mode": "insert_after",
                        "policy_definition_anchors": ["hostname Atlanta"],
                    }
                },
                message="missing inbound route-map attachment",
                repair_intent=RepairIntent(
                    allowed_nodes=["Atlanta"],
                    allowed_sections=["bgp_neighbor", "route_map"],
                    allowed_operations=["replace_line", "replace_block", "insert_after"],
                    strategy="deterministic",
                ),
            )
        ]
        runtime = build_repair_runtime(
            state=state,
            syntax_verifier=BatfishSyntaxVerifier(backend=FakeBatfishBackend()),
            local_verifier=LocalSemanticVerifier(),
            global_verifier=GlobalIntentVerifier(),
            patch_planner=FakePatchPlanner(lambda context, tracing, patch_support: None),
        )
        patch = ConfigPatch(
            target_nodes=["Atlanta"],
            target_section="route_map",
            matched_issue_ids=["global-attachment-3"],
            operations=[
                PatchOperation(
                    op_type="insert_after",
                    search=f"neighbor {preferred_link.neighbor_ip} remote-as {preferred_link.remote_as}",
                    replacement=f"!\n{state.policy_plan.policy_config_by_node['Atlanta']}",
                ),
                PatchOperation(
                    op_type="insert_after",
                    search=f"neighbor {preferred_link.neighbor_ip} remote-as {preferred_link.remote_as}",
                    replacement=f" neighbor {preferred_link.neighbor_ip} route-map RM_IN_Washington in",
                ),
            ],
            rationale="bad definition anchor",
            source_tool="test",
        )

        valid, reason = runtime.patch_validator.validate_global_patch(patch)

        self.assertFalse(valid)
        self.assertIn("definition repair must use verified policy definition anchors", reason)

    def test_validate_attachment_patch_rejects_wrong_definition_mode(self):
        state = self._build_case02_level4_state()
        preferred_link = next(
            neighbor
            for neighbor in state.topology_plan.bgp_neighbors["Atlanta"]
            if neighbor.neighbor == "Washington"
        )
        existing_block = "route-map RM_IN_Washington permit 10\n set local-preference 100\n!"
        state.configs["Atlanta"] = state.configs["Atlanta"] + "\n" + existing_block + "\n"
        state.issues = [
            Diagnostic(
                diagnostic_id="global-attachment-4",
                stage_detected="global",
                code="global.policy.attachment.missing",
                source="batfish",
                question_name="bgpPeerConfiguration",
                scope=DiagnosticScope(node="Atlanta", neighbor="Washington"),
                evidence={
                    "policy_evidence_summary": {
                        "target_node": "Atlanta",
                        "target_neighbor": "Washington",
                        "policy_name": "RM_IN_Washington",
                        "direction": "in",
                        "expected_policy_name": "RM_IN_Washington",
                        "expected_attachment_direction": "in",
                        "policy_exists_in_config": True,
                        "policy_defined_in_plan": True,
                        "expected_policy_definition": state.policy_plan.policy_config_by_node["Atlanta"],
                        "attachment_requires_defined_policy": False,
                        "attachment_anchors": [f"neighbor {preferred_link.neighbor_ip} remote-as {preferred_link.remote_as}"],
                        "policy_definition_mode": "replace_block",
                        "policy_definition_anchors": ["route-map RM_IN_Washington permit 10"],
                    }
                },
                message="missing inbound route-map attachment",
                repair_intent=RepairIntent(
                    allowed_nodes=["Atlanta"],
                    allowed_sections=["bgp_neighbor", "route_map"],
                    allowed_operations=["replace_line", "replace_block", "insert_after"],
                    strategy="deterministic",
                ),
            )
        ]
        runtime = build_repair_runtime(
            state=state,
            syntax_verifier=BatfishSyntaxVerifier(backend=FakeBatfishBackend()),
            local_verifier=LocalSemanticVerifier(),
            global_verifier=GlobalIntentVerifier(),
            patch_planner=FakePatchPlanner(lambda context, tracing, patch_support: None),
        )
        patch = ConfigPatch(
            target_nodes=["Atlanta"],
            target_section="route_map",
            matched_issue_ids=["global-attachment-4"],
            operations=[
                PatchOperation(
                    op_type="insert_after",
                    search="route-map RM_IN_Washington permit 10",
                    replacement=f"!\n{state.policy_plan.policy_config_by_node['Atlanta']}",
                ),
                PatchOperation(
                    op_type="insert_after",
                    search=f"neighbor {preferred_link.neighbor_ip} remote-as {preferred_link.remote_as}",
                    replacement=f" neighbor {preferred_link.neighbor_ip} route-map RM_IN_Washington in",
                ),
            ],
            rationale="wrong definition mode",
            source_tool="test",
        )

        valid, reason = runtime.patch_validator.validate_global_patch(patch)

        self.assertFalse(valid)
        self.assertIn("definition repair must use replace_block", reason)

    def test_global_verifier_grounding_maps_external_peer_prefixes_to_destination(self):
        case = CaseLoader().load(PROJECT_ROOT / "cases" / "case02" / "level4")
        topology_plan = TopologyPlanner().build(case.topology)
        verifier = GlobalIntentVerifier()

        grounded = verifier._resolve_grounded_prefixes(dict(case.configs), topology_plan, "Indianapol")

        self.assertEqual(grounded.candidate_prefixes, ["128.0.0.0/24"])
        self.assertEqual(grounded.destination_owned_prefixes, [])
        self.assertEqual(grounded.external_peer_prefixes["PeerIndianapol"], ["128.0.0.0/24"])
        self.assertEqual(grounded.origin_nodes, ["PeerIndianapol"])
        self.assertEqual(grounded.confidence, "high")


if __name__ == "__main__":
    unittest.main()
