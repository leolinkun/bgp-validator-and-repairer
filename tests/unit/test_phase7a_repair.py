from __future__ import annotations

import sys
import unittest
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[2]
SRC_ROOT = PROJECT_ROOT / "src"
if str(SRC_ROOT) not in sys.path:
    sys.path.insert(0, str(SRC_ROOT))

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
from bgp_validator.verifiers.batfish_syntax import BatfishSyntaxVerifier
from bgp_validator.verifiers.global_intent import GlobalIntentVerifier
from tests.helpers.batfish import FakeBatfishBackend


class NoopVerifier:
    def verify(self, *args, **kwargs):
        return []


def _topology() -> TopologyPlan:
    return TopologyPlan(
        devices=["AS1_R1", "AS2_R1", "AS3_R1"],
        interfaces={},
        as_map={"AS1_R1": 1, "AS2_R1": 2, "AS3_R1": 3},
        bgp_neighbors={
            "AS1_R1": [
                NeighborPlan(
                    neighbor="AS3_R1",
                    local_ip="10.13.0.1",
                    neighbor_ip="10.13.0.3",
                    local_interface="Gi0/0",
                    remote_interface="Gi0/0",
                    remote_as=3,
                )
            ],
            "AS2_R1": [],
            "AS3_R1": [
                NeighborPlan(
                    neighbor="AS1_R1",
                    local_ip="10.13.0.3",
                    neighbor_ip="10.13.0.1",
                    local_interface="Gi0/0",
                    remote_interface="Gi0/0",
                    remote_as=1,
                )
            ],
        },
        advertised_networks={},
    )


def _facts(routes: list[dict]) -> BatfishFactBundle:
    return BatfishFactBundle(available=True, source="batfish", snapshot_name="snapshot", routes_or_bgp_rib=routes)


def _route(node: str, prefix: str, *, received_from_ip: str = "10.13.0.3", as_path: str = "3 2") -> dict:
    return {
        "node": node,
        "prefix": prefix,
        "next_hop_ip": received_from_ip,
        "received_from_ip": received_from_ip,
        "protocol": "bgp",
        "local_preference": 100,
        "metric": 0,
        "is_best": True,
        "as_path": as_path,
        "resolution_status": "resolved",
    }


def _state(config: str) -> PipelineState:
    return PipelineState(
        case=CaseData(case_name="phase7a", case_dir="", intent_text="", topology={}, configs={}),
        topology_plan=_topology(),
        policy_plan=PolicyPlan(),
        configs={
            "AS1_R1": config,
            "AS2_R1": "hostname AS2_R1\nrouter bgp 2\n!",
            "AS3_R1": "hostname AS3_R1\nrouter bgp 3\n neighbor 10.13.0.1 remote-as 1\n!",
        },
        stage="global",
    )


def _runtime(state: PipelineState):
    return build_repair_runtime(
        state=state,
        syntax_verifier=BatfishSyntaxVerifier(backend=FakeBatfishBackend()),
        local_verifier=NoopVerifier(),
        global_verifier=NoopVerifier(),
    )


class Phase7NoTransitRepairTests(unittest.TestCase):
    def test_no_transit_verifier_targets_src_border_inbound_from_forbidden_as(self):
        issues = GlobalIntentVerifier().verify(
            configs={},
            topology_plan=_topology(),
            intent_checks={
                "checks": [
                    {
                        "intent_type": "bgp_no_transit",
                        "src_as": 1,
                        "dst_as": 2,
                        "forbidden_as": 3,
                        "src_as_borders": ["AS1_R1"],
                        "prefixes": ["10.2.0.0/24"],
                    }
                ]
            },
            policy_plan=PolicyPlan(),
            batfish_facts=_facts([_route("AS1_R1", "10.2.0.0/24")]),
        )

        self.assertEqual(len(issues), 1)
        self.assertEqual(issues[0].scope.node, "AS1_R1")
        self.assertEqual(issues[0].repair_intent.strategy, "deterministic")
        self.assertEqual(issues[0].details["inbound_neighbor_ip"], "10.13.0.3")
        self.assertEqual(issues[0].details["repair_prefixes"], ["10.2.0.0/24"])

    def test_no_transit_verifier_falls_back_to_llm_when_forbidden_neighbor_is_not_unique(self):
        issues = GlobalIntentVerifier().verify(
            configs={},
            topology_plan=_topology(),
            intent_checks={
                "checks": [
                    {
                        "intent_type": "bgp_no_transit",
                        "src_as": 1,
                        "dst_as": 2,
                        "forbidden_as": 3,
                        "src_as_borders": ["AS1_R1"],
                        "prefixes": ["10.2.0.0/24"],
                    }
                ]
            },
            policy_plan=PolicyPlan(),
            batfish_facts=_facts([_route("AS1_R1", "10.2.0.0/24", received_from_ip="203.0.113.3")]),
        )

        self.assertEqual(len(issues), 1)
        self.assertEqual(issues[0].repair_intent.strategy, "llm")
        self.assertEqual(issues[0].details["inbound_neighbor_ip"], None)

    def test_no_transit_builder_creates_multi_prefix_inbound_deny_patch(self):
        state = _state("hostname AS1_R1\nrouter bgp 1\n neighbor 10.13.0.3 remote-as 3\n!")
        state.issues = [
            Diagnostic(
                diagnostic_id="no-transit-1",
                stage_detected="global",
                code="global.policy.no_transit.violated",
                source="batfish",
                question_name="routes_or_bgp_rib",
                scope=DiagnosticScope(node="AS1_R1"),
                details={
                    "src_as": 1,
                    "dst_as": 2,
                    "forbidden_as": 3,
                    "repair_prefixes": ["10.2.0.0/24", "10.2.1.0/24"],
                    "inbound_filter_node": "AS1_R1",
                    "inbound_neighbor_ip": "10.13.0.3",
                },
                message="forbidden transit",
                repair_intent=RepairIntent(strategy="deterministic"),
            )
        ]
        runtime = _runtime(state)

        patch = ConfigPatch.model_validate(runtime.patching.generate_patch())
        result = runtime.patch_applier.apply_patch(patch)

        self.assertTrue(result["applied"])
        self.assertEqual(patch.source_tool, "deterministic_no_transit_inbound_deny_builder")
        self.assertIn("ip prefix-list BLOCK_NO_TRANSIT_1_TO_2 seq 10 permit 10.2.0.0/24", state.configs["AS1_R1"])
        self.assertIn("ip prefix-list BLOCK_NO_TRANSIT_1_TO_2 seq 20 permit 10.2.1.0/24", state.configs["AS1_R1"])
        self.assertIn("neighbor 10.13.0.3 route-map BLOCK_NO_TRANSIT_1_TO_2 in", state.configs["AS1_R1"])


class Phase7RouteAggregationRepairTests(unittest.TestCase):
    def test_route_aggregation_builder_inserts_summary_only_aggregate(self):
        state = _state("hostname AS1_R1\nrouter bgp 1\n network 10.1.1.0/24\n!")
        state.issues = [
            Diagnostic(
                diagnostic_id="aggregation-1",
                stage_detected="global",
                code="global.policy.route_aggregation.violated",
                source="batfish",
                question_name="routes_or_bgp_rib",
                scope=DiagnosticScope(node="AS1_R1"),
                details={
                    "at_node": "AS1_R1",
                    "aggregate": "10.1.0.0/16",
                    "aggregate_present": False,
                    "leaked_components": ["10.1.1.0/24"],
                    "suppress_components": True,
                },
                message="aggregation missing",
                repair_intent=RepairIntent(strategy="deterministic"),
            )
        ]
        runtime = _runtime(state)

        patch = ConfigPatch.model_validate(runtime.patching.generate_patch())
        result = runtime.patch_applier.apply_patch(patch)

        self.assertTrue(result["applied"])
        self.assertEqual(patch.operations[0].replacement, " aggregate-address 10.1.0.0 255.255.0.0 summary-only")
        self.assertIn("aggregate-address 10.1.0.0 255.255.0.0 summary-only", state.configs["AS1_R1"])

    def test_route_aggregation_builder_respects_non_suppressing_requirement(self):
        state = _state("hostname AS1_R1\nrouter bgp 1\n!")
        state.issues = [
            Diagnostic(
                diagnostic_id="aggregation-2",
                stage_detected="global",
                code="global.policy.route_aggregation.violated",
                source="batfish",
                question_name="routes_or_bgp_rib",
                scope=DiagnosticScope(node="AS1_R1"),
                details={
                    "at_node": "AS1_R1",
                    "aggregate": "10.1.0.0/16",
                    "aggregate_present": False,
                    "leaked_components": [],
                    "suppress_components": False,
                },
                message="aggregation missing",
                repair_intent=RepairIntent(strategy="deterministic"),
            )
        ]
        runtime = _runtime(state)

        patch = ConfigPatch.model_validate(runtime.patching.generate_patch())

        self.assertEqual(patch.operations[0].replacement, " aggregate-address 10.1.0.0 255.255.0.0")

    def test_route_aggregation_builder_adds_summary_only_to_existing_aggregate(self):
        state = _state("hostname AS1_R1\nrouter bgp 1\n aggregate-address 10.1.0.0 255.255.0.0\n network 10.1.1.0/24\n!")
        state.issues = [
            Diagnostic(
                diagnostic_id="aggregation-3",
                stage_detected="global",
                code="global.policy.route_aggregation.violated",
                source="batfish",
                question_name="routes_or_bgp_rib",
                scope=DiagnosticScope(node="AS1_R1"),
                details={
                    "at_node": "AS1_R1",
                    "aggregate": "10.1.0.0/16",
                    "aggregate_present": True,
                    "leaked_components": ["10.1.1.0/24"],
                    "suppress_components": True,
                },
                message="components leaked",
                repair_intent=RepairIntent(strategy="deterministic"),
            )
        ]
        runtime = _runtime(state)

        patch = ConfigPatch.model_validate(runtime.patching.generate_patch())
        result = runtime.patch_applier.apply_patch(patch)

        self.assertTrue(result["applied"])
        self.assertEqual(patch.operations[0].op_type, "replace_line")
        self.assertIn("aggregate-address 10.1.0.0 255.255.0.0 summary-only", state.configs["AS1_R1"])

    def test_route_aggregation_validator_rejects_neighbor_edits(self):
        state = _state("hostname AS1_R1\nrouter bgp 1\n neighbor 10.13.0.3 remote-as 3\n!")
        state.issues = [
            Diagnostic(
                diagnostic_id="aggregation-4",
                stage_detected="global",
                code="global.policy.route_aggregation.violated",
                scope=DiagnosticScope(node="AS1_R1"),
                details={"at_node": "AS1_R1", "aggregate": "10.1.0.0/16"},
                message="bad aggregation patch",
                repair_intent=RepairIntent(strategy="deterministic"),
            )
        ]
        runtime = _runtime(state)
        patch = ConfigPatch(
            target_nodes=["AS1_R1"],
            target_section="router bgp",
            matched_issue_ids=["aggregation-4"],
            operations=[
                PatchOperation(
                    op_type="replace_line",
                    search=" neighbor 10.13.0.3 remote-as 3",
                    replacement=" neighbor 10.13.0.3 remote-as 3",
                )
            ],
            rationale="bad",
            source_tool="test",
        )

        result = runtime.patch_applier.apply_patch(patch)

        self.assertFalse(result["applied"])
        self.assertIn("aggregate-address", result["reason"])


if __name__ == "__main__":
    unittest.main()
