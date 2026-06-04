from __future__ import annotations

import sys
import unittest
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[2]
SRC_ROOT = PROJECT_ROOT / "src"
if str(SRC_ROOT) not in sys.path:
    sys.path.insert(0, str(SRC_ROOT))

from bgp_validator.langchain.patch_planner import LLMPatchPlanner
from bgp_validator.langchain.runtime_factory import build_repair_runtime
from bgp_validator.langchain.toolkit_components import PatchApplier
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
    SyntaxRewriteRequest,
    TopologyPlan,
)
from bgp_validator.verifiers.batfish_normalizer import BatfishRowNormalizer
from bgp_validator.verifiers.batfish_syntax import BatfishSyntaxVerifier
from bgp_validator.verifiers.global_intent import GlobalIntentVerifier
from tests.helpers.batfish import FakeBatfishBackend
from tests.helpers.fakes import FakeTextLLM


class NoopVerifier:
    def verify(self, *args, **kwargs):
        return []


def _topology() -> TopologyPlan:
    return TopologyPlan(
        devices=["AS1_R1", "AS2_R1", "AS3_R1", "AS4_R1"],
        interfaces={},
        as_map={"AS1_R1": 1, "AS2_R1": 2, "AS3_R1": 3, "AS4_R1": 4},
        bgp_neighbors={
            "AS1_R1": [
                NeighborPlan(neighbor="AS2_R1", local_ip="10.12.0.1", neighbor_ip="10.12.0.2", local_interface="Gi0/0", remote_interface="Gi0/0", remote_as=2)
            ],
            "AS2_R1": [
                NeighborPlan(neighbor="AS1_R1", local_ip="10.12.0.2", neighbor_ip="10.12.0.1", local_interface="Gi0/0", remote_interface="Gi0/0", remote_as=1)
            ],
            "AS3_R1": [
                NeighborPlan(neighbor="AS4_R1", local_ip="10.34.0.3", neighbor_ip="10.34.0.4", local_interface="Gi0/0", remote_interface="Gi0/0", remote_as=4)
            ],
            "AS4_R1": [
                NeighborPlan(neighbor="AS3_R1", local_ip="10.34.0.4", neighbor_ip="10.34.0.3", local_interface="Gi0/0", remote_interface="Gi0/0", remote_as=3)
            ],
        },
        advertised_networks={},
    )


def _facts(routes: list[dict], all_routes: list[dict] | None = None) -> BatfishFactBundle:
    return BatfishFactBundle(
        available=True,
        source="batfish",
        snapshot_name="snapshot",
        routes_or_bgp_rib=routes,
        all_bgp_routes=all_routes or [],
    )


def _route(node: str, prefix: str, **kwargs) -> dict:
    row = {
        "node": node,
        "prefix": prefix,
        "next_hop_ip": kwargs.pop("next_hop_ip", ""),
        "received_from_ip": kwargs.pop("received_from_ip", ""),
        "protocol": "bgp",
        "local_preference": kwargs.pop("local_preference", 100),
        "metric": kwargs.pop("metric", 0),
        "is_best": kwargs.pop("is_best", True),
        "as_path": kwargs.pop("as_path", ""),
        "communities": kwargs.pop("communities", []),
        "resolution_status": "resolved",
    }
    row.update(kwargs)
    return row


def _state(configs: dict[str, str]) -> PipelineState:
    return PipelineState(
        case=CaseData(case_name="phase8", case_dir="", intent_text="", topology={}, configs={}),
        topology_plan=_topology(),
        policy_plan=PolicyPlan(),
        configs=configs,
        stage="global",
    )


def _runtime(state: PipelineState):
    return build_repair_runtime(
        state=state,
        syntax_verifier=BatfishSyntaxVerifier(backend=FakeBatfishBackend()),
        local_verifier=NoopVerifier(),
        global_verifier=NoopVerifier(),
    )


class Phase8VerifierTests(unittest.TestCase):
    def test_normalizer_carries_route_communities(self):
        rows = BatfishRowNormalizer().normalize_fact_rows(
            "routes",
            [{"Node": "AS1_R1", "Network": "10.2.0.0/24", "Communities": ["1:100"]}],
        )

        self.assertEqual(rows[0].normalized_row["communities"], ["1:100"])

    def test_syntax_rewrite_moves_top_level_neighbor_route_map_into_bgp(self):
        state = _state({"AS3_R1": "hostname AS3_R1\n"})
        runtime = _runtime(state)
        request = SyntaxRewriteRequest(
            round_index=1,
            node="AS3_R1",
            raw_issues=[
                {
                    "evidence": {
                        "warning_texts": [
                            "neighbor 10.34.0.4 route-map PREPEND out",
                            "exit-address-family",
                        ]
                    }
                }
            ],
            current_config=(
                "hostname AS3_R1\n"
                "router bgp 3\n"
                " neighbor 10.34.0.4 remote-as 4\n"
                " !\n"
                " address-family ipv4\n"
                "  neighbor 10.34.0.4 activate\n"
                " exit-address-family\n"
                "!\n"
                "route-map PREPEND permit 10\n"
                " set as-path prepend 3 3\n"
                "!\n"
                "neighbor 10.34.0.4 route-map PREPEND out\n"
                "exit-address-family\n"
                "end\n"
            ),
        )

        result = runtime.syntax_rewrite._deterministic_syntax_rewrite(request)

        self.assertIsNotNone(result)
        rewritten = result.rewritten_config
        self.assertIn("  neighbor 10.34.0.4 route-map PREPEND out", rewritten)
        self.assertNotIn("\nneighbor 10.34.0.4 route-map PREPEND out\n", rewritten)
        self.assertNotIn("\nexit-address-family\nend", rewritten)

    def test_syntax_rewrite_hoists_policy_blocks_from_address_family(self):
        state = _state({"AS3_R1": "hostname AS3_R1\n"})
        runtime = _runtime(state)
        request = SyntaxRewriteRequest(
            round_index=1,
            node="AS3_R1",
            raw_issues=[
                {
                    "evidence": {
                        "warning_texts": [
                            "neighbor 10.34.0.4 route-map PREPEND out",
                            "exit-address-family",
                        ]
                    }
                }
            ],
            current_config=(
                "hostname AS3_R1\n"
                "router bgp 3\n"
                " neighbor 10.34.0.4 remote-as 4\n"
                " address-family ipv4\n"
                "  network 10.3.0.0 mask 255.255.255.0\n"
                "  route-map PREPEND permit 10\n"
                "   match ip address prefix-list SERV_PREFIX\n"
                "   set as-path prepend 3 3\n"
                "  !\n"
                "  ip prefix-list SERV_PREFIX seq 5 permit 10.3.0.0/24\n"
                "  !\n"
                "  neighbor 10.34.0.4 route-map PREPEND out\n"
                " exit-address-family\n"
                "!\n"
                "end\n"
            ),
        )

        result = runtime.syntax_rewrite._deterministic_syntax_rewrite(request)

        self.assertIsNotNone(result)
        rewritten = result.rewritten_config
        self.assertIn("  neighbor 10.34.0.4 route-map PREPEND out", rewritten)
        self.assertIn("\nroute-map PREPEND permit 10\n match ip address prefix-list SERV_PREFIX\n set as-path prepend 3 3\n!", rewritten)
        self.assertIn("\nip prefix-list SERV_PREFIX seq 5 permit 10.3.0.0/24\n!", rewritten)
        af_block = rewritten.split("address-family ipv4", 1)[1].split("exit-address-family", 1)[0]
        self.assertNotIn("route-map PREPEND permit 10", af_block)
        self.assertNotIn("ip prefix-list SERV_PREFIX", af_block)

    def test_community_tagging_is_deterministic_when_inbound_peer_is_unique(self):
        issues = GlobalIntentVerifier().verify(
            configs={},
            topology_plan=_topology(),
            intent_checks={
                "checks": [
                    {
                        "intent_type": "bgp_community_tagging",
                        "at": "AS1_R1",
                        "prefix": "10.2.0.0/24",
                        "community": "1:100",
                        "expect": True,
                    }
                ]
            },
            policy_plan=PolicyPlan(),
            batfish_facts=_facts([_route("AS1_R1", "10.2.0.0/24", received_from_ip="10.12.0.2", communities=[])]),
        )

        self.assertEqual(len(issues), 1)
        self.assertEqual(issues[0].repair_intent.strategy, "deterministic")
        self.assertEqual(issues[0].details["target_neighbor_ip"], "10.12.0.2")
        self.assertEqual(issues[0].details["set_value"], "community 1:100 additive")

    def test_as_path_prepend_is_deterministic_when_exporter_is_resolved(self):
        issues = GlobalIntentVerifier().verify(
            configs={},
            topology_plan=_topology(),
            intent_checks={
                "checks": [
                    {
                        "intent_type": "bgp_as_path_prepend",
                        "from_as": 3,
                        "to_as": 4,
                        "to_as_borders": ["AS4_R1"],
                        "prefix": "10.3.0.0/24",
                        "prepend_count": 2,
                    }
                ]
            },
            policy_plan=PolicyPlan(),
            batfish_facts=_facts([_route("AS4_R1", "10.3.0.0/24", received_from_ip="10.34.0.3", as_path="3")]),
        )

        self.assertEqual(len(issues), 1)
        self.assertEqual(issues[0].scope.node, "AS3_R1")
        self.assertEqual(issues[0].repair_intent.strategy, "deterministic")
        self.assertEqual(issues[0].details["target_neighbor_ip"], "10.34.0.4")
        self.assertEqual(issues[0].details["set_value"], "as-path prepend 3 3")

    def test_as_path_prepend_uses_topology_exporter_when_rib_cannot_resolve(self):
        issues = GlobalIntentVerifier().verify(
            configs={
                "AS3_R1": (
                    "hostname AS3_R1\n"
                    "router bgp 3\n"
                    " network 10.3.0.0 mask 255.255.255.0\n"
                    " neighbor 10.34.0.4 remote-as 4\n"
                    "!\n"
                ),
                "AS4_R1": "hostname AS4_R1\nrouter bgp 4\n neighbor 10.34.0.3 remote-as 3\n!\n",
            },
            topology_plan=_topology(),
            intent_checks={
                "checks": [
                    {
                        "intent_type": "bgp_as_path_prepend",
                        "from_as": 3,
                        "to_as": 4,
                        "to_as_borders": ["AS4_R1"],
                        "prefix": "10.3.0.0/24",
                        "prepend_count": 2,
                    }
                ]
            },
            policy_plan=PolicyPlan(),
            batfish_facts=_facts([]),
        )

        self.assertEqual(len(issues), 1)
        self.assertEqual(issues[0].scope.node, "AS3_R1")
        self.assertEqual(issues[0].repair_intent.strategy, "deterministic")
        self.assertEqual(issues[0].details["target_neighbor_ip"], "10.34.0.4")
        self.assertEqual(issues[0].details["candidate_exporters"][0]["node"], "AS3_R1")

    def test_as_path_prepend_accepts_non_best_matching_path(self):
        issues = GlobalIntentVerifier().verify(
            configs={},
            topology_plan=_topology(),
            intent_checks={
                "checks": [
                    {
                        "intent_type": "bgp_as_path_prepend",
                        "from_as": 3,
                        "to_as": 4,
                        "to_as_borders": ["AS4_R1"],
                        "prefix": "10.3.0.0/24",
                        "prepend_count": 2,
                    }
                ]
            },
            policy_plan=PolicyPlan(),
            batfish_facts=_facts(
                [_route("AS4_R1", "10.3.0.0/24", as_path="2 3", is_best=True)],
                [
                    _route("AS4_R1", "10.3.0.0/24", as_path="2 3", is_best=True),
                    _route("AS4_R1", "10.3.0.0/24", as_path="3 3 3", is_best=False),
                ],
            ),
        )

        self.assertEqual(issues, [])

    def test_as_path_prepend_missing_local_route_uses_origination_repair(self):
        issues = GlobalIntentVerifier().verify(
            configs={
                "AS3_R1": (
                    "hostname AS3_R1\n"
                    "router bgp 3\n"
                    " network 10.3.0.0 mask 255.255.255.0\n"
                    " neighbor 10.34.0.4 remote-as 4\n"
                    " neighbor 10.34.0.4 route-map PREPEND out\n"
                    "!\n"
                ),
                "AS4_R1": "hostname AS4_R1\nrouter bgp 4\n neighbor 10.34.0.3 remote-as 3\n!\n",
            },
            topology_plan=_topology(),
            intent_checks={
                "checks": [
                    {
                        "intent_type": "bgp_as_path_prepend",
                        "from_as": 3,
                        "to_as": 4,
                        "to_as_borders": ["AS4_R1"],
                        "prefix": "10.3.0.0/24",
                        "prepend_count": 2,
                    }
                ]
            },
            policy_plan=PolicyPlan(),
            batfish_facts=_facts([]),
        )

        self.assertEqual(len(issues), 1)
        self.assertEqual(issues[0].details["repair_kind"], "positive_propagation")
        self.assertEqual(issues[0].details["repair_subtype"], "source_origination_missing")
        self.assertEqual(issues[0].details["missing_static_route"], "ip route 10.3.0.0 255.255.255.0 Null0")
        self.assertEqual(issues[0].repair_intent.strategy, "deterministic")

    def test_comparison_properties_remain_llm_without_explicit_values(self):
        verifier = GlobalIntentVerifier()
        topology = _topology()

        med_issues = verifier.verify(
            configs={},
            topology_plan=topology,
            intent_checks={"checks": [{"intent_type": "bgp_med_manipulation", "at": "AS1_R1", "prefix": "10.2.0.0/24", "preferred_ingress": "AS3_R1", "other_ingress": "AS2_R1"}]},
            policy_plan=PolicyPlan(),
            batfish_facts=_facts([_route("AS1_R1", "10.2.0.0/24", next_hop_ip="10.12.0.2")]),
        )
        lp_issues = verifier.verify(
            configs={},
            topology_plan=topology,
            intent_checks={"checks": [{"intent_type": "bgp_local_preference_global", "at": "AS1_R1", "prefix": "10.2.0.0/24", "prefer_egress": "AS3_R1", "over_egress": "AS2_R1"}]},
            policy_plan=PolicyPlan(),
            batfish_facts=_facts([_route("AS1_R1", "10.2.0.0/24", next_hop_ip="10.12.0.2", local_preference=100)]),
        )
        path_issues = verifier.verify(
            configs={},
            topology_plan=topology,
            intent_checks={"checks": [{"intent_type": "bgp_path_preference_v2", "at": "AS1_R1", "prefix": "10.2.0.0/24", "prefer_egress": "AS3_R1", "over_egress": "AS2_R1"}]},
            policy_plan=PolicyPlan(),
            batfish_facts=_facts([_route("AS1_R1", "10.2.0.0/24", next_hop_ip="10.12.0.2")]),
        )

        self.assertEqual(med_issues[0].repair_intent.strategy, "llm")
        self.assertEqual(lp_issues[0].repair_intent.strategy, "hybrid")
        self.assertEqual(path_issues[0].repair_intent.strategy, "llm")


class Phase8SetAttributePatchTests(unittest.TestCase):
    def test_patch_applier_replace_block_missing_search_returns_false_after_dedent_fallback(self):
        text = "\n".join([
            "hostname AS1_R1",
            "route-map ACTUAL permit 10",
            " set local-preference 100",
            "!",
        ])
        operation = PatchOperation(
            op_type="replace_block",
            search="route-map MISSING permit 10\n set local-preference 50",
            replacement="route-map MISSING permit 10\n set local-preference 150",
        )

        updated, changed = PatchApplier.apply_operation(text, operation)

        self.assertEqual(updated, text)
        self.assertFalse(changed)

    def test_positive_propagation_rejects_af_only_neighbor_command_outside_address_family(self):
        state = _state(
            {
                "AS1_R1": "\n".join([
                    "hostname AS1_R1",
                    "router bgp 1",
                    " neighbor 10.12.0.2 remote-as 2",
                    "!",
                ]),
                "AS2_R1": "hostname AS2_R1\nrouter bgp 2\n neighbor 10.12.0.1 remote-as 1\n!",
            }
        )
        state.issues = [
            Diagnostic(
                diagnostic_id="prop-1",
                stage_detected="global",
                code="global.policy.med_manipulation.violated",
                scope=DiagnosticScope(node="AS1_R1"),
                details={
                    "repair_kind": "positive_propagation",
                    "repair_subtype": "target_route_visibility_missing",
                    "candidate_repair_nodes": ["AS1_R1"],
                    "prefix": "10.2.0.0/24",
                },
                message="missing propagation",
                repair_intent=RepairIntent(strategy="llm"),
            )
        ]
        runtime = _runtime(state)
        patch = ConfigPatch(
            target_nodes=["AS1_R1"],
            target_section="router_bgp",
            matched_issue_ids=["prop-1"],
            operations=[
                PatchOperation(
                    op_type="insert_after",
                    search=" neighbor 10.12.0.2 remote-as 2",
                    replacement=" neighbor 10.12.0.2 activate",
                )
            ],
            rationale="bad AF placement",
            source_tool="llm",
        )

        result = runtime.patch_applier.apply_patch(patch)

        self.assertFalse(result["applied"], result)
        self.assertIn("address-family", result["reason"])

    def test_positive_propagation_rejects_route_reflector_client_at_bgp_level(self):
        state = _state(
            {
                "AS1_R1": "\n".join([
                    "hostname AS1_R1",
                    "router bgp 1",
                    " neighbor 10.12.0.2 remote-as 2",
                    "!",
                ]),
                "AS2_R1": "hostname AS2_R1\nrouter bgp 2\n neighbor 10.12.0.1 remote-as 1\n!",
            }
        )
        state.issues = [
            Diagnostic(
                diagnostic_id="prop-1",
                stage_detected="global",
                code="global.policy.med_manipulation.violated",
                scope=DiagnosticScope(node="AS1_R1"),
                details={
                    "repair_kind": "positive_propagation",
                    "repair_subtype": "target_route_visibility_missing",
                    "candidate_repair_nodes": ["AS1_R1"],
                    "prefix": "10.2.0.0/24",
                },
                message="missing propagation",
                repair_intent=RepairIntent(strategy="llm"),
            )
        ]
        runtime = _runtime(state)
        patch = ConfigPatch(
            target_nodes=["AS1_R1"],
            target_section="router_bgp",
            matched_issue_ids=["prop-1"],
            operations=[
                PatchOperation(
                    op_type="insert_after",
                    search=" neighbor 10.12.0.2 remote-as 2",
                    replacement=" neighbor 10.12.0.2 route-reflector-client",
                )
            ],
            rationale="bad RR placement",
            source_tool="llm",
        )

        result = runtime.patch_applier.apply_patch(patch)

        self.assertFalse(result["applied"], result)
        self.assertIn("address-family", result["reason"])

    def test_positive_propagation_rejects_exit_address_family_insert_anchor(self):
        state = _state(
            {
                "AS1_R1": "\n".join([
                    "hostname AS1_R1",
                    "router bgp 1",
                    " neighbor 10.12.0.2 remote-as 2",
                    " !",
                    " address-family ipv4",
                    "  neighbor 10.12.0.2 activate",
                    "  neighbor 10.12.0.2 next-hop-self",
                    " exit-address-family",
                    "!",
                ]),
                "AS2_R1": "hostname AS2_R1\nrouter bgp 2\n neighbor 10.12.0.1 remote-as 1\n!",
            }
        )
        state.issues = [
            Diagnostic(
                diagnostic_id="prop-1",
                stage_detected="global",
                code="global.policy.med_manipulation.violated",
                scope=DiagnosticScope(node="AS1_R1"),
                details={
                    "repair_kind": "positive_propagation",
                    "repair_subtype": "target_route_visibility_missing",
                    "candidate_repair_nodes": ["AS1_R1"],
                    "prefix": "10.2.0.0/24",
                },
                message="missing propagation",
                repair_intent=RepairIntent(strategy="llm"),
            )
        ]
        runtime = _runtime(state)
        patch = ConfigPatch(
            target_nodes=["AS1_R1"],
            target_section="router_bgp",
            matched_issue_ids=["prop-1"],
            operations=[
                PatchOperation(
                    op_type="insert_after",
                    search="\n".join([
                        "  neighbor 10.12.0.2 next-hop-self",
                        " exit-address-family",
                    ]),
                    replacement="  neighbor 10.12.0.2 route-reflector-client",
                )
            ],
            rationale="bad AF anchor",
            source_tool="llm",
        )

        result = runtime.patch_applier.apply_patch(patch)

        self.assertFalse(result["applied"], result)
        self.assertIn("do not include exit-address-family", result["reason"])

    def test_positive_propagation_rejects_new_address_family_that_disables_existing_neighbors(self):
        state = _state(
            {
                "AS1_R1": "\n".join([
                    "hostname AS1_R1",
                    "router bgp 1",
                    " neighbor 10.12.0.2 remote-as 2",
                    " neighbor 10.13.0.3 remote-as 3",
                    "!",
                ]),
                "AS2_R1": "hostname AS2_R1\nrouter bgp 2\n neighbor 10.12.0.1 remote-as 1\n!",
            }
        )
        state.issues = [
            Diagnostic(
                diagnostic_id="prop-1",
                stage_detected="global",
                code="global.policy.med_manipulation.violated",
                scope=DiagnosticScope(node="AS1_R1"),
                details={
                    "repair_kind": "positive_propagation",
                    "repair_subtype": "target_route_visibility_missing",
                    "candidate_repair_nodes": ["AS1_R1"],
                    "prefix": "10.2.0.0/24",
                },
                message="missing propagation",
                repair_intent=RepairIntent(strategy="llm"),
            )
        ]
        runtime = _runtime(state)
        patch = ConfigPatch(
            target_nodes=["AS1_R1"],
            target_section="router_bgp",
            matched_issue_ids=["prop-1"],
            operations=[
                PatchOperation(
                    op_type="insert_after",
                    search="router bgp 1",
                    replacement="\n".join([
                        " address-family ipv4",
                        "  neighbor 10.12.0.2 activate",
                        "  neighbor 10.12.0.2 next-hop-self",
                        " exit-address-family",
                    ]),
                )
            ],
            rationale="new AF without preserving neighbors",
            source_tool="llm",
        )

        result = runtime.patch_applier.apply_patch(patch)

        self.assertFalse(result["applied"], result)
        self.assertIn("new address-family ipv4 block must be inserted after existing router-bgp neighbor", result["reason"])

    def test_positive_propagation_allows_af_only_neighbor_command_inside_address_family(self):
        state = _state(
            {
                "AS1_R1": "\n".join([
                    "hostname AS1_R1",
                    "router bgp 1",
                    " neighbor 10.12.0.2 remote-as 2",
                    " !",
                    " address-family ipv4",
                    "  neighbor 10.12.0.2 activate",
                    " exit-address-family",
                    "!",
                ]),
                "AS2_R1": "hostname AS2_R1\nrouter bgp 2\n neighbor 10.12.0.1 remote-as 1\n!",
            }
        )
        state.issues = [
            Diagnostic(
                diagnostic_id="prop-1",
                stage_detected="global",
                code="global.policy.med_manipulation.violated",
                scope=DiagnosticScope(node="AS1_R1"),
                details={
                    "repair_kind": "positive_propagation",
                    "repair_subtype": "target_route_visibility_missing",
                    "candidate_repair_nodes": ["AS1_R1"],
                    "prefix": "10.2.0.0/24",
                },
                message="missing propagation",
                repair_intent=RepairIntent(strategy="llm"),
            )
        ]
        runtime = _runtime(state)
        patch = ConfigPatch(
            target_nodes=["AS1_R1"],
            target_section="router_bgp",
            matched_issue_ids=["prop-1"],
            operations=[
                PatchOperation(
                    op_type="insert_after",
                    search="  neighbor 10.12.0.2 activate",
                    replacement="  neighbor 10.12.0.2 next-hop-self",
                )
            ],
            rationale="AF placement",
            source_tool="llm",
        )

        result = runtime.patch_applier.apply_patch(patch)

        self.assertTrue(result["applied"], result)
        self.assertIn("neighbor 10.12.0.2 next-hop-self", state.configs["AS1_R1"])

    def test_positive_propagation_allows_evidenced_configured_loopback_peer(self):
        state = _state(
            {
                "AS3_R5": "\n".join([
                    "hostname AS3_R5",
                    "router bgp 3",
                    " neighbor 172.16.23.1 remote-as 2",
                    " neighbor 3.3.4.4 remote-as 3",
                    " neighbor 3.3.4.4 update-source Loopback0",
                    "!",
                ]),
                "AS3_R4": "\n".join([
                    "hostname AS3_R4",
                    "router bgp 3",
                    " bgp router-id 3.3.4.4",
                    "!",
                ]),
            }
        )
        state.topology_plan = TopologyPlan(
            devices=["AS3_R4", "AS3_R5"],
            interfaces={
                "AS3_R4": {"Loopback0": "3.3.4.4/32"},
                "AS3_R5": {"Loopback0": "3.3.5.5/32"},
            },
            as_map={"AS3_R4": 3, "AS3_R5": 3},
            bgp_neighbors={
                "AS3_R5": [
                    NeighborPlan(neighbor="AS3_R4", local_ip="192.168.3.14", neighbor_ip="192.168.3.13", local_interface="Gi0/1", remote_interface="Gi0/2", remote_as=3),
                ],
                "AS3_R4": [
                    NeighborPlan(neighbor="AS3_R5", local_ip="192.168.3.13", neighbor_ip="192.168.3.14", local_interface="Gi0/2", remote_interface="Gi0/1", remote_as=3),
                ],
            },
            advertised_networks={},
        )
        state.issues = [
            Diagnostic(
                diagnostic_id="prop-1",
                stage_detected="global",
                code="global.policy.path_preference.violated",
                scope=DiagnosticScope(node="AS3_R4"),
                details={
                    "repair_kind": "positive_propagation",
                    "repair_subtype": "path_preference_route_visibility_missing",
                    "candidate_repair_nodes": ["AS3_R5", "AS3_R4"],
                    "target_node": "AS3_R5",
                    "target_neighbor_ip": "3.3.4.4",
                    "target_configured_neighbor_ip": "3.3.4.4",
                    "target_topology_neighbor_ip": "192.168.3.13",
                    "prefix": "10.2.2.0/24",
                },
                message="missing propagation",
                repair_intent=RepairIntent(strategy="llm"),
            )
        ]
        runtime = _runtime(state)
        patch = ConfigPatch(
            target_nodes=["AS3_R5"],
            target_section="router_bgp",
            matched_issue_ids=["prop-1"],
            operations=[
                PatchOperation(
                    op_type="insert_after",
                    search=" neighbor 3.3.4.4 update-source Loopback0",
                    replacement="\n".join([
                        " address-family ipv4",
                        "  neighbor 172.16.23.1 activate",
                        "  neighbor 3.3.4.4 activate",
                        "  neighbor 3.3.4.4 next-hop-self",
                        " exit-address-family",
                    ]),
                )
            ],
            rationale="repair loopback iBGP propagation",
            source_tool="llm",
        )

        result = runtime.patch_applier.apply_patch(patch)

        self.assertTrue(result["applied"], result)
        self.assertIn("neighbor 3.3.4.4 next-hop-self", state.configs["AS3_R5"])

    def test_positive_propagation_allows_replacing_one_sided_loopback_peer_before_new_af(self):
        state = _state(
            {
                "AS3_R5": "\n".join([
                    "hostname AS3_R5",
                    "router bgp 3",
                    " neighbor 172.16.23.1 remote-as 2",
                    " neighbor 3.3.4.4 remote-as 3",
                    " neighbor 3.3.4.4 update-source Loopback0",
                    "!",
                ]),
            }
        )
        state.topology_plan = TopologyPlan(
            devices=["AS3_R4", "AS3_R5"],
            interfaces={},
            as_map={"AS3_R4": 3, "AS3_R5": 3},
            bgp_neighbors={
                "AS3_R5": [
                    NeighborPlan(neighbor="AS3_R4", local_ip="192.168.3.14", neighbor_ip="192.168.3.13", local_interface="Gi0/2", remote_interface="Gi0/2", remote_as=3),
                ],
                "AS3_R4": [
                    NeighborPlan(neighbor="AS3_R5", local_ip="192.168.3.13", neighbor_ip="192.168.3.14", local_interface="Gi0/2", remote_interface="Gi0/2", remote_as=3),
                ],
            },
            advertised_networks={},
        )
        state.issues = [
            Diagnostic(
                diagnostic_id="prop-1",
                stage_detected="global",
                code="global.policy.path_preference.violated",
                scope=DiagnosticScope(node="AS3_R4"),
                details={
                    "repair_kind": "positive_propagation",
                    "repair_subtype": "path_preference_route_visibility_missing",
                    "candidate_repair_nodes": ["AS3_R5", "AS3_R4"],
                    "target_node": "AS3_R5",
                    "target_neighbor_ip": "192.168.3.13",
                    "target_configured_neighbor_ip": "3.3.4.4",
                    "replace_configured_neighbor_ip": "3.3.4.4",
                    "target_topology_neighbor_ip": "192.168.3.13",
                    "target_peer_resolution": "topology_neighbor_reciprocal_peer_alignment",
                    "prefix": "10.2.2.0/24",
                },
                message="missing propagation",
                repair_intent=RepairIntent(strategy="llm"),
            )
        ]
        runtime = _runtime(state)
        patch = ConfigPatch(
            target_nodes=["AS3_R5"],
            target_section="router_bgp",
            matched_issue_ids=["prop-1"],
            operations=[
                PatchOperation(
                    op_type="replace_block",
                    search="\n".join([
                        "router bgp 3",
                        " neighbor 172.16.23.1 remote-as 2",
                        " neighbor 3.3.4.4 remote-as 3",
                        " neighbor 3.3.4.4 update-source Loopback0",
                    ]),
                    replacement="\n".join([
                        "router bgp 3",
                        " neighbor 172.16.23.1 remote-as 2",
                        " neighbor 192.168.3.13 remote-as 3",
                        " neighbor 192.168.3.13 update-source GigabitEthernet0/2",
                        " address-family ipv4",
                        "  neighbor 172.16.23.1 activate",
                        "  neighbor 192.168.3.13 activate",
                        "  neighbor 192.168.3.13 next-hop-self",
                        " exit-address-family",
                    ]),
                )
            ],
            rationale="align peer endpoint and create AF",
            source_tool="llm",
        )

        result = runtime.patch_applier.apply_patch(patch)

        self.assertTrue(result["applied"], result)
        self.assertIn("neighbor 192.168.3.13 next-hop-self", state.configs["AS3_R5"])

    def test_positive_propagation_allows_replace_block_of_address_family(self):
        state = _state(
            {
                "AS1_R1": "\n".join([
                    "hostname AS1_R1",
                    "router bgp 1",
                    " neighbor 10.12.0.2 remote-as 2",
                    " !",
                    " address-family ipv4",
                    "  neighbor 10.12.0.2 activate",
                    " exit-address-family",
                    "!",
                ]),
                "AS2_R1": "hostname AS2_R1\nrouter bgp 2\n neighbor 10.12.0.1 remote-as 1\n!",
            }
        )
        state.issues = [
            Diagnostic(
                diagnostic_id="prop-1",
                stage_detected="global",
                code="global.policy.med_manipulation.violated",
                scope=DiagnosticScope(node="AS1_R1"),
                details={
                    "repair_kind": "positive_propagation",
                    "repair_subtype": "target_route_visibility_missing",
                    "candidate_repair_nodes": ["AS1_R1"],
                    "prefix": "10.2.0.0/24",
                },
                message="missing propagation",
                repair_intent=RepairIntent(strategy="llm"),
            )
        ]
        runtime = _runtime(state)
        patch = ConfigPatch(
            target_nodes=["AS1_R1"],
            target_section="router_bgp",
            matched_issue_ids=["prop-1"],
            operations=[
                PatchOperation(
                    op_type="replace_block",
                    search="\n".join([
                        " address-family ipv4",
                        "  neighbor 10.12.0.2 activate",
                        " exit-address-family",
                    ]),
                    replacement="\n".join([
                        " address-family ipv4",
                        "  neighbor 10.12.0.2 activate",
                        "  neighbor 10.12.0.2 next-hop-self",
                        " exit-address-family",
                    ]),
                )
            ],
            rationale="replace AF block",
            source_tool="llm",
        )

        result = runtime.patch_applier.apply_patch(patch)

        self.assertTrue(result["applied"], result)
        self.assertIn("neighbor 10.12.0.2 next-hop-self", state.configs["AS1_R1"])

    def test_positive_propagation_allows_evidenced_static_route_delete(self):
        state = _state(
            {
                "AS1_R1": "\n".join([
                    "hostname AS1_R1",
                    "router bgp 1",
                    " neighbor 10.12.0.2 remote-as 2",
                    "!",
                    "ip route 10.2.0.0 255.255.255.0 10.12.0.2",
                    "!",
                ]),
                "AS2_R1": "hostname AS2_R1\nrouter bgp 2\n neighbor 10.12.0.1 remote-as 1\n!",
            }
        )
        state.issues = [
            Diagnostic(
                diagnostic_id="prop-1",
                stage_detected="global",
                code="global.policy.med_manipulation.violated",
                scope=DiagnosticScope(node="AS1_R1"),
                details={
                    "repair_kind": "positive_propagation",
                    "repair_subtype": "target_route_visibility_missing",
                    "candidate_repair_nodes": ["AS1_R1"],
                    "prefix": "10.2.0.0/24",
                    "target_visibility_diagnosis": {
                        "block_reason": "static_route_blocks_bgp_advertisement",
                        "block_hop": {
                            "blocking_static_route": {
                                "line": "ip route 10.2.0.0 255.255.255.0 10.12.0.2",
                                "next_hop": "10.12.0.2",
                            }
                        },
                    },
                },
                message="static route blocks propagation",
                repair_intent=RepairIntent(strategy="llm"),
            )
        ]
        runtime = _runtime(state)
        patch = ConfigPatch(
            target_nodes=["AS1_R1"],
            target_section="router_bgp",
            matched_issue_ids=["prop-1"],
            operations=[
                PatchOperation(
                    op_type="delete_line",
                    search="ip route 10.2.0.0 255.255.255.0 10.12.0.2",
                    replacement="",
                )
            ],
            rationale="remove blocking static route",
            source_tool="llm",
        )

        result = runtime.patch_applier.apply_patch(patch)

        self.assertTrue(result["applied"], result)
        self.assertNotIn("ip route 10.2.0.0 255.255.255.0 10.12.0.2", state.configs["AS1_R1"])

    def test_positive_propagation_rejects_outbound_local_pref_for_target_preference(self):
        state = _state(
            {
                "AS1_R1": "\n".join([
                    "hostname AS1_R1",
                    "router bgp 1",
                    " neighbor 10.12.0.2 remote-as 2",
                    " !",
                    " address-family ipv4",
                    "  neighbor 10.12.0.2 activate",
                    " exit-address-family",
                    "!",
                    "route-map SET_LP permit 10",
                    " set local-preference 200",
                    "!",
                ]),
            }
        )
        state.issues = [
            Diagnostic(
                diagnostic_id="prop-1",
                stage_detected="global",
                code="global.policy.med_manipulation.violated",
                scope=DiagnosticScope(node="AS1_R1"),
                details={
                    "repair_kind": "positive_propagation",
                    "repair_subtype": "target_preference_wins_other_path",
                    "candidate_repair_nodes": ["AS1_R1"],
                    "prefix": "10.2.0.0/24",
                    "target_neighbor_ip": "10.12.0.2",
                    "set_value": "local-preference 200",
                },
                message="wrong target preference",
                repair_intent=RepairIntent(strategy="llm"),
            )
        ]
        runtime = _runtime(state)
        patch = ConfigPatch(
            target_nodes=["AS1_R1"],
            target_section="bgp_neighbor",
            matched_issue_ids=["prop-1"],
            operations=[
                PatchOperation(
                    op_type="insert_after",
                    search="  neighbor 10.12.0.2 activate",
                    replacement="  neighbor 10.12.0.2 route-map SET_LP out",
                )
            ],
            rationale="bad outbound local-pref",
            source_tool="llm",
        )

        result = runtime.patch_applier.apply_patch(patch)

        self.assertFalse(result["applied"], result)
        self.assertIn("inbound", result["reason"])

    def test_set_attribute_validator_allows_llm_policy_structure_rehome(self):
        state = _state(
            {
                "AS1_R1": "\n".join(
                    [
                        "hostname AS1_R1",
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
                ),
                "AS2_R1": "hostname AS2_R1\nrouter bgp 2\n neighbor 10.12.0.1 remote-as 1\n!",
            }
        )
        state.issues = [
            Diagnostic(
                diagnostic_id="community-1",
                stage_detected="global",
                code="global.policy.community_tagging.violated",
                scope=DiagnosticScope(node="AS1_R1"),
                details={
                    "target_node": "AS1_R1",
                    "target_neighbor_ip": "10.12.0.2",
                    "direction": "in",
                    "attribute": "community",
                    "set_value": "community 1:100 additive",
                    "prefixes": ["10.2.0.0/24"],
                },
                message="missing community",
                repair_intent=RepairIntent(strategy="deterministic"),
            )
        ]
        runtime = _runtime(state)
        patch = ConfigPatch(
            target_nodes=["AS1_R1"],
            target_section="policy_structure",
            matched_issue_ids=["community-1"],
            operations=[
                PatchOperation(
                    op_type="insert_after",
                    search="hostname AS1_R1",
                    replacement="\n".join(
                        [
                            "!",
                            "ip prefix-list PFX seq 5 permit 10.2.0.0/24",
                            "!",
                            "route-map SET_COMMUNITY_IN permit 10",
                            " match ip address prefix-list PFX",
                            " set community 1:100 additive",
                            "!",
                        ]
                    ),
                ),
                PatchOperation(
                    op_type="replace_block",
                    search="\n".join(
                        [
                            "  route-map SET_COMMUNITY_IN permit 10",
                            "   match ip address prefix-list PFX",
                            "   set community 1:100",
                            "  !",
                            "  ip prefix-list PFX seq 5 permit 10.2.0.0/24",
                            "  !",
                            "  neighbor 10.12.0.2 route-map SET_COMMUNITY_IN in",
                        ]
                    ),
                    replacement="  neighbor 10.12.0.2 route-map SET_COMMUNITY_IN in",
                ),
            ],
            rationale="move policy structures to global scope",
            source_tool="llm",
        )

        result = runtime.patch_applier.apply_patch(patch)

        self.assertTrue(result["applied"], result)
        self.assertIn("\nip prefix-list PFX seq 5 permit 10.2.0.0/24", state.configs["AS1_R1"])
        self.assertIn("\nroute-map SET_COMMUNITY_IN permit 10", state.configs["AS1_R1"])
        self.assertIn("set community 1:100 additive", state.configs["AS1_R1"])

    def test_set_attribute_validator_allows_policy_rehome_to_remove_comments(self):
        state = _state(
            {
                "AS1_R1": "\n".join(
                    [
                        "hostname AS1_R1",
                        "router bgp 1",
                        " neighbor 10.12.0.2 remote-as 2",
                        " address-family ipv4",
                        "  ! Set MED for 10.2.0.0/24",
                        "  route-map SET_MED_OUT permit 10",
                        "   match ip address prefix-list PFX",
                        "   set metric 100",
                        "  ip prefix-list PFX seq 5 permit 10.2.0.0/24",
                        "  neighbor 10.12.0.2 route-map SET_MED_OUT out",
                        " exit-address-family",
                        "!",
                    ]
                ),
                "AS2_R1": "hostname AS2_R1\nrouter bgp 2\n neighbor 10.12.0.1 remote-as 1\n!",
            }
        )
        state.issues = [
            Diagnostic(
                diagnostic_id="med-1",
                stage_detected="global",
                code="global.policy.med_manipulation.violated",
                scope=DiagnosticScope(node="AS1_R1"),
                details={
                    "target_node": "AS1_R1",
                    "target_neighbor_ip": "10.12.0.2",
                    "direction": "out",
                    "attribute": "med",
                    "set_value": "metric 200",
                    "prefixes": ["10.2.0.0/24"],
                },
                message="wrong MED",
                repair_intent=RepairIntent(strategy="llm"),
            )
        ]
        runtime = _runtime(state)
        patch = ConfigPatch(
            target_nodes=["AS1_R1"],
            target_section="policy_structure",
            matched_issue_ids=["med-1"],
            operations=[
                PatchOperation(
                    op_type="insert_after",
                    search="hostname AS1_R1",
                    replacement="\n".join([
                        "!",
                        "ip prefix-list PFX seq 5 permit 10.2.0.0/24",
                        "!",
                        "route-map SET_MED_OUT permit 10",
                        " match ip address prefix-list PFX",
                        " set metric 200",
                        "!",
                    ]),
                ),
                PatchOperation(
                    op_type="replace_block",
                    search="\n".join([
                        "  ! Set MED for 10.2.0.0/24",
                        "  route-map SET_MED_OUT permit 10",
                        "   match ip address prefix-list PFX",
                        "   set metric 100",
                        "  ip prefix-list PFX seq 5 permit 10.2.0.0/24",
                        "  neighbor 10.12.0.2 route-map SET_MED_OUT out",
                    ]),
                    replacement="  neighbor 10.12.0.2 route-map SET_MED_OUT out",
                ),
            ],
            rationale="move MED policy structures to global scope",
            source_tool="llm",
        )

        result = runtime.patch_applier.apply_patch(patch)

        self.assertTrue(result["applied"], result)
        self.assertIn("set metric 200", state.configs["AS1_R1"])

    def test_set_attribute_validator_rejects_policy_insert_after_config_end(self):
        state = _state(
            {
                "AS1_R1": "\n".join(
                    [
                        "hostname AS1_R1",
                        "router bgp 1",
                        " neighbor 10.12.0.2 remote-as 2",
                        " address-family ipv4",
                        "  route-map SET_MED_OUT permit 10",
                        "   match ip address prefix-list PFX",
                        "   set metric 100",
                        "  neighbor 10.12.0.2 route-map SET_MED_OUT out",
                        " exit-address-family",
                        "!",
                        "end",
                    ]
                ),
                "AS2_R1": "hostname AS2_R1\nrouter bgp 2\n neighbor 10.12.0.1 remote-as 1\n!",
            }
        )
        state.issues = [
            Diagnostic(
                diagnostic_id="med-1",
                stage_detected="global",
                code="global.policy.med_manipulation.violated",
                scope=DiagnosticScope(node="AS1_R1"),
                details={
                    "target_node": "AS1_R1",
                    "target_neighbor_ip": "10.12.0.2",
                    "direction": "out",
                    "attribute": "med",
                    "set_value": "metric 200",
                    "prefixes": ["10.2.0.0/24"],
                },
                message="wrong MED",
                repair_intent=RepairIntent(strategy="llm"),
            )
        ]
        runtime = _runtime(state)
        patch = ConfigPatch(
            target_nodes=["AS1_R1"],
            target_section="policy_structure",
            matched_issue_ids=["med-1"],
            operations=[
                PatchOperation(
                    op_type="replace_block",
                    search="\n".join([
                        "  route-map SET_MED_OUT permit 10",
                        "   match ip address prefix-list PFX",
                        "   set metric 100",
                        "  neighbor 10.12.0.2 route-map SET_MED_OUT out",
                    ]),
                    replacement="  neighbor 10.12.0.2 route-map SET_MED_OUT out",
                ),
                PatchOperation(
                    op_type="insert_after",
                    search="!\nend",
                    replacement="\n".join([
                        "!",
                        "ip prefix-list PFX seq 5 permit 10.2.0.0/24",
                        "!",
                        "route-map SET_MED_OUT permit 10",
                        " match ip address prefix-list PFX",
                        " set metric 200",
                        "!",
                    ]),
                )
            ],
            rationale="bad end anchor",
            source_tool="llm",
        )

        result = runtime.patch_applier.apply_patch(patch)

        self.assertFalse(result["applied"], result)
        self.assertIn("after end", result["reason"])

    def test_set_attribute_validator_rejects_duplicate_set_only_insert(self):
        state = _state(
            {
                "AS1_R1": "hostname AS1_R1\nroute-map SET_COMMUNITY_IN permit 10\n set community 1:100 additive\nrouter bgp 1\n neighbor 10.12.0.2 remote-as 2\n!",
                "AS2_R1": "hostname AS2_R1\nrouter bgp 2\n neighbor 10.12.0.1 remote-as 1\n!",
            }
        )
        state.issues = [
            Diagnostic(
                diagnostic_id="community-1",
                stage_detected="global",
                code="global.policy.community_tagging.violated",
                scope=DiagnosticScope(node="AS1_R1"),
                details={
                    "target_node": "AS1_R1",
                    "target_neighbor_ip": "10.12.0.2",
                    "direction": "in",
                    "attribute": "community",
                    "set_value": "community 1:100 additive",
                    "prefixes": ["10.2.0.0/24"],
                },
                message="missing community",
                repair_intent=RepairIntent(strategy="deterministic"),
            )
        ]
        runtime = _runtime(state)
        patch = ConfigPatch(
            target_nodes=["AS1_R1"],
            target_section="route_map",
            matched_issue_ids=["community-1"],
            operations=[
                PatchOperation(
                    op_type="insert_after",
                    search=" set community 1:100 additive",
                    replacement=" set community 1:100 additive",
                )
            ],
            rationale="duplicate set",
            source_tool="llm",
        )

        result = runtime.patch_applier.apply_patch(patch)

        self.assertFalse(result["applied"])
        self.assertIn("must not duplicate existing set lines", result["reason"])

    def test_set_attribute_validator_rejects_insert_after_repeating_search_block(self):
        state = _state(
            {
                "AS1_R1": "\n".join([
                    "hostname AS1_R1",
                    "route-map SET_MED permit 10",
                    " match ip address prefix-list PFX",
                    " set metric 50",
                    "!",
                    "router bgp 1",
                    " neighbor 10.12.0.2 remote-as 2",
                    "!",
                ]),
                "AS2_R1": "hostname AS2_R1\nrouter bgp 2\n neighbor 10.12.0.1 remote-as 1\n!",
            }
        )
        state.issues = [
            Diagnostic(
                diagnostic_id="med-1",
                stage_detected="global",
                code="global.policy.med_manipulation.violated",
                scope=DiagnosticScope(node="AS1_R1"),
                details={
                    "target_node": "AS1_R1",
                    "target_neighbor_ip": "10.12.0.2",
                    "candidate_repair_nodes": ["AS1_R1"],
                    "prefix": "10.2.0.0/24",
                    "set_value": "metric 200",
                },
                message="wrong med",
                repair_intent=RepairIntent(strategy="llm"),
            )
        ]
        runtime = _runtime(state)
        patch = ConfigPatch(
            target_nodes=["AS1_R1"],
            target_section="route_map",
            matched_issue_ids=["med-1"],
            operations=[
                PatchOperation(
                    op_type="insert_after",
                    search="route-map SET_MED permit 10\n match ip address prefix-list PFX\n set metric 50",
                    replacement="route-map SET_MED permit 10\n match ip address prefix-list PFX\n set metric 200",
                )
            ],
            rationale="bad insert_after",
            source_tool="llm",
        )

        result = runtime.patch_applier.apply_patch(patch)

        self.assertFalse(result["applied"], result)
        self.assertIn("must not repeat the search text", result["reason"])

    def test_insert_after_repeat_detection_ignores_block_separators(self):
        runtime = _runtime(_state({"AS1_R1": "hostname AS1_R1\n!\nend\n"}))
        repeated, reason = runtime.patch_validator._insert_after_repeats_search_text(
            PatchOperation(
                op_type="insert_after",
                search="!\nend",
                replacement="!\nroute-map SET_MED permit 10\n set metric 200\n!",
            )
        )

        self.assertFalse(repeated, reason)

    def test_insert_after_repeat_detection_allows_half_overlap_for_policy_defaults(self):
        runtime = _runtime(_state({"AS1_R1": "hostname AS1_R1\n!\nend\n"}))
        repeated, reason = runtime.patch_validator._insert_after_repeats_search_text(
            PatchOperation(
                op_type="insert_after",
                search="route-map SET_MED permit 20\n set metric 100",
                replacement="route-map SET_MED_NEIGHBOR permit 10\n set metric 200\n!\nroute-map SET_MED_NEIGHBOR permit 20\n set metric 100",
            )
        )

        self.assertFalse(repeated, reason)

    def test_set_attribute_validator_rejects_shared_med_route_map_without_neighbor_split(self):
        state = _state(
            {
                "AS1_R1": "\n".join([
                    "hostname AS1_R1",
                    "router bgp 1",
                    " neighbor 10.12.0.2 remote-as 2",
                    " neighbor 10.12.0.2 route-map SET_MED out",
                    " neighbor 10.13.0.3 remote-as 3",
                    " neighbor 10.13.0.3 route-map SET_MED out",
                    "!",
                    "route-map SET_MED permit 10",
                    " set metric 50",
                    "!",
                ]),
            }
        )
        state.issues = [
            Diagnostic(
                diagnostic_id="med-1",
                stage_detected="global",
                code="global.policy.med_manipulation.violated",
                scope=DiagnosticScope(node="AS1_R1"),
                details={
                    "target_node": "AS1_R1",
                    "target_neighbor_ip": "10.13.0.3",
                    "candidate_repair_nodes": ["AS1_R1"],
                    "prefix": "10.2.0.0/24",
                    "set_value": "metric 200",
                    "candidate_exporters": [
                        {
                            "node": "AS1_R1",
                            "neighbor_ip": "10.13.0.3",
                            "set_value": "metric 200",
                            "repair_reason": "wrong_outbound_metric",
                            "shared_outbound_route_map": "SET_MED",
                            "repair_requires_per_neighbor_route_map": True,
                        }
                    ],
                },
                message="shared med map",
                repair_intent=RepairIntent(strategy="llm"),
            )
        ]
        runtime = _runtime(state)
        patch = ConfigPatch(
            target_nodes=["AS1_R1"],
            target_section="route_map",
            matched_issue_ids=["med-1"],
            operations=[
                PatchOperation(
                    op_type="replace_line",
                    search=" set metric 50",
                    replacement=" set metric 200",
                )
            ],
            rationale="bad shared map edit",
            source_tool="llm",
        )

        result = runtime.patch_applier.apply_patch(patch)

        self.assertFalse(result["applied"], result)
        self.assertIn("shared outbound route-map", result["reason"])

    def test_set_attribute_validator_rejects_missing_outbound_med_without_attachment(self):
        state = _state(
            {
                "AS1_R1": "\n".join([
                    "hostname AS1_R1",
                    "router bgp 1",
                    " neighbor 10.12.0.2 remote-as 2",
                    " neighbor 10.12.0.2 route-map SET_MED in",
                    "!",
                    "route-map SET_MED permit 10",
                    " set metric 50",
                    "!",
                ]),
            }
        )
        state.issues = [
            Diagnostic(
                diagnostic_id="med-1",
                stage_detected="global",
                code="global.policy.med_manipulation.violated",
                scope=DiagnosticScope(node="AS1_R1"),
                details={
                    "target_node": "AS1_R1",
                    "target_neighbor_ip": "10.12.0.2",
                    "candidate_repair_nodes": ["AS1_R1"],
                    "prefix": "10.2.0.0/24",
                    "set_value": "metric 200",
                    "candidate_exporters": [
                        {
                            "node": "AS1_R1",
                            "neighbor_ip": "10.12.0.2",
                            "set_value": "metric 200",
                            "repair_reason": "missing_outbound_route_map",
                        }
                    ],
                },
                message="missing outbound med map",
                repair_intent=RepairIntent(strategy="llm"),
            )
        ]
        runtime = _runtime(state)
        patch = ConfigPatch(
            target_nodes=["AS1_R1"],
            target_section="route_map",
            matched_issue_ids=["med-1"],
            operations=[
                PatchOperation(
                    op_type="replace_line",
                    search=" set metric 50",
                    replacement=" set metric 200",
                )
            ],
            rationale="bad missing outbound repair",
            source_tool="llm",
        )

        result = runtime.patch_applier.apply_patch(patch)

        self.assertFalse(result["applied"], result)
        self.assertIn("missing_outbound_route_map", result["reason"])

    def test_set_attribute_validator_allows_source_neighbor_activation_for_med(self):
        state = _state(
            {
                "AS1_R1": "\n".join([
                    "hostname AS1_R1",
                    "router bgp 1",
                    " neighbor 10.12.0.2 remote-as 2",
                    " !",
                    " address-family ipv4",
                    "  neighbor 10.12.0.2 route-map SET_MED out",
                    " exit-address-family",
                    "!",
                    "route-map SET_MED permit 10",
                    " set metric 50",
                    "!",
                ]),
                "AS2_R1": "hostname AS2_R1\nrouter bgp 2\n neighbor 10.12.0.1 remote-as 1\n!",
            }
        )
        state.issues = [
            Diagnostic(
                diagnostic_id="med-1",
                stage_detected="global",
                code="global.policy.med_manipulation.violated",
                scope=DiagnosticScope(node="AS1_R1"),
                details={
                    "target_node": "AS1_R1",
                    "target_neighbor_ip": "10.12.0.2",
                    "candidate_repair_nodes": ["AS1_R1"],
                    "prefix": "10.2.0.0/24",
                    "set_value": "metric 50",
                    "candidate_exporters": [
                        {
                            "node": "AS1_R1",
                            "neighbor_ip": "10.12.0.2",
                            "set_value": "metric 50",
                            "repair_reason": "source_neighbor_not_activated",
                        }
                    ],
                },
                message="source neighbor inactive",
                repair_intent=RepairIntent(strategy="llm"),
            )
        ]
        runtime = _runtime(state)
        patch = ConfigPatch(
            target_nodes=["AS1_R1"],
            target_section="bgp_neighbor",
            matched_issue_ids=["med-1"],
            operations=[
                PatchOperation(
                    op_type="insert_after",
                    search="  neighbor 10.12.0.2 route-map SET_MED out",
                    replacement="  neighbor 10.12.0.2 activate",
                )
            ],
            rationale="activate source neighbor",
            source_tool="llm",
        )

        result = runtime.patch_applier.apply_patch(patch)

        self.assertTrue(result["applied"], result)
        self.assertIn("neighbor 10.12.0.2 activate", state.configs["AS1_R1"])

    def test_set_attribute_validator_rejects_set_only_when_policy_is_misnested(self):
        state = _state(
            {
                "AS1_R1": "\n".join(
                    [
                        "hostname AS1_R1",
                        "router bgp 1",
                        " neighbor 10.12.0.2 remote-as 2",
                        " address-family ipv4",
                        "  route-map SET_COMMUNITY_IN permit 10",
                        "   match ip address prefix-list PFX",
                        "   set community 1:100",
                        "!",
                    ]
                ),
                "AS2_R1": "hostname AS2_R1\nrouter bgp 2\n neighbor 10.12.0.1 remote-as 1\n!",
            }
        )
        state.issues = [
            Diagnostic(
                diagnostic_id="community-1",
                stage_detected="global",
                code="global.policy.community_tagging.violated",
                scope=DiagnosticScope(node="AS1_R1"),
                details={
                    "target_node": "AS1_R1",
                    "target_neighbor_ip": "10.12.0.2",
                    "direction": "in",
                    "attribute": "community",
                    "set_value": "community 1:100 additive",
                    "prefixes": ["10.2.0.0/24"],
                },
                message="missing community",
                repair_intent=RepairIntent(strategy="deterministic"),
            )
        ]
        runtime = _runtime(state)
        patch = ConfigPatch(
            target_nodes=["AS1_R1"],
            target_section="route_map",
            matched_issue_ids=["community-1"],
            operations=[
                PatchOperation(
                    op_type="insert_after",
                    search="   set community 1:100",
                    replacement="   set community 1:100 additive",
                )
            ],
            rationale="set-only repair",
            source_tool="llm",
        )

        result = runtime.patch_applier.apply_patch(patch)

        self.assertFalse(result["applied"])
        self.assertIn("must remove or replace the misnested policy block", result["reason"])

    def test_set_attribute_validator_rejects_global_neighbor_route_map_attachment(self):
        state = _state(
            {
                "AS1_R1": "hostname AS1_R1\nrouter bgp 1\n neighbor 10.12.0.2 remote-as 2\n!",
                "AS2_R1": "hostname AS2_R1\nrouter bgp 2\n neighbor 10.12.0.1 remote-as 1\n!",
            }
        )
        state.issues = [
            Diagnostic(
                diagnostic_id="community-1",
                stage_detected="global",
                code="global.policy.community_tagging.violated",
                scope=DiagnosticScope(node="AS1_R1"),
                details={
                    "target_node": "AS1_R1",
                    "target_neighbor_ip": "10.12.0.2",
                    "direction": "in",
                    "attribute": "community",
                    "set_value": "community 1:100 additive",
                    "prefixes": ["10.2.0.0/24"],
                },
                message="missing community",
                repair_intent=RepairIntent(strategy="deterministic"),
            )
        ]
        runtime = _runtime(state)
        patch = ConfigPatch(
            target_nodes=["AS1_R1"],
            target_section="policy_structure",
            matched_issue_ids=["community-1"],
            operations=[
                PatchOperation(
                    op_type="insert_after",
                    search="hostname AS1_R1",
                    replacement="neighbor 10.12.0.2 route-map SET_COMMUNITY_IN in",
                )
            ],
            rationale="bad attachment scope",
            source_tool="llm",
        )

        result = runtime.patch_applier.apply_patch(patch)

        self.assertFalse(result["applied"])
        self.assertIn("must remain under router bgp", result["reason"])

    def test_set_attribute_validator_rejects_undefined_route_map_attachment(self):
        state = _state(
            {
                "AS1_R1": "\n".join([
                    "hostname AS1_R1",
                    "router bgp 1",
                    " neighbor 10.12.0.2 remote-as 2",
                    " !",
                    " address-family ipv4",
                    "  neighbor 10.12.0.2 activate",
                    "  neighbor 10.12.0.2 route-map SET_LP in",
                    " exit-address-family",
                    "!",
                    "route-map SET_LP permit 10",
                    " match ip address prefix-list PFX",
                    " set local-preference 150",
                    "!",
                    "ip prefix-list PFX seq 5 permit 10.1.2.0/24",
                    "!",
                ])
            }
        )
        state.issues = [
            Diagnostic(
                diagnostic_id="lp-undefined-map",
                stage_detected="global",
                code="global.policy.local_preference.violated",
                scope=DiagnosticScope(node="AS1_R1"),
                details={
                    "target_node": "AS1_R1",
                    "target_neighbor_ip": "10.12.0.2",
                    "direction": "in",
                    "attribute": "local-preference",
                    "set_value": "local-preference 200",
                    "prefixes": ["10.1.2.0/24"],
                    "candidate_repair_nodes": ["AS1_R1"],
                },
                message="lp wrong",
                repair_intent=RepairIntent(strategy="deterministic"),
            )
        ]
        runtime = _runtime(state)
        patch = ConfigPatch(
            target_nodes=["AS1_R1"],
            target_section="bgp_neighbor",
            matched_issue_ids=["lp-undefined-map"],
            operations=[
                PatchOperation(
                    op_type="replace_line",
                    search="  neighbor 10.12.0.2 route-map SET_LP in",
                    replacement="  neighbor 10.12.0.2 route-map RM_MISSING in",
                )
            ],
            rationale="bad undefined policy",
            source_tool="llm",
        )

        result = runtime.patch_applier.apply_patch(patch)

        self.assertFalse(result["applied"], result)
        self.assertIn("undefined route-map RM_MISSING", result["reason"])

    def test_set_attribute_validator_rejects_global_policy_before_remaining_exit_address_family(self):
        state = _state(
            {
                "AS1_R1": "\n".join(
                    [
                        "hostname AS1_R1",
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
                ),
                "AS2_R1": "hostname AS2_R1\nrouter bgp 2\n neighbor 10.12.0.1 remote-as 1\n!",
            }
        )
        state.issues = [
            Diagnostic(
                diagnostic_id="community-1",
                stage_detected="global",
                code="global.policy.community_tagging.violated",
                scope=DiagnosticScope(node="AS1_R1"),
                details={
                    "target_node": "AS1_R1",
                    "target_neighbor_ip": "10.12.0.2",
                    "direction": "in",
                    "attribute": "community",
                    "set_value": "community 1:100 additive",
                    "prefixes": ["10.2.0.0/24"],
                },
                message="missing community",
                repair_intent=RepairIntent(strategy="deterministic"),
            )
        ]
        runtime = _runtime(state)
        patch = ConfigPatch(
            target_nodes=["AS1_R1"],
            target_section="policy_structure",
            matched_issue_ids=["community-1"],
            operations=[
                PatchOperation(
                    op_type="replace_block",
                    search="\n".join(
                        [
                            "  route-map SET_COMMUNITY_IN permit 10",
                            "   match ip address prefix-list PFX",
                            "   set community 1:100",
                            "  !",
                            "  ip prefix-list PFX seq 5 permit 10.2.0.0/24",
                            "  !",
                        ]
                    ),
                    replacement="\n".join(
                        [
                            "route-map SET_COMMUNITY_IN permit 10",
                            " match ip address prefix-list PFX",
                            " set community 1:100 additive",
                            "!",
                            "ip prefix-list PFX seq 5 permit 10.2.0.0/24",
                            "!",
                        ]
                    ),
                )
            ],
            rationale="bad partial move",
            source_tool="llm",
        )

        result = runtime.patch_applier.apply_patch(patch)

        self.assertFalse(result["applied"])
        self.assertIn("remaining exit-address-family", result["reason"])

    def test_misnested_set_attribute_policy_routes_directly_to_llm(self):
        state = _state(
            {
                "AS1_R1": "\n".join(
                    [
                        "hostname AS1_R1",
                        "router bgp 1",
                        " neighbor 10.12.0.2 remote-as 2",
                        " address-family ipv4",
                        "  route-map SET_COMMUNITY_IN permit 10",
                        "   match ip address prefix-list PFX",
                        "   set community 1:100",
                        "  !",
                        "  ip prefix-list PFX seq 5 permit 10.2.0.0/24",
                        "  !",
                        " exit-address-family",
                        "!",
                    ]
                ),
                "AS2_R1": "hostname AS2_R1\nrouter bgp 2\n neighbor 10.12.0.1 remote-as 1\n!",
            }
        )
        state.issues = [
            Diagnostic(
                diagnostic_id="community-1",
                stage_detected="global",
                code="global.policy.community_tagging.violated",
                scope=DiagnosticScope(node="AS1_R1"),
                details={
                    "target_node": "AS1_R1",
                    "target_neighbor_ip": "10.12.0.2",
                    "direction": "in",
                    "attribute": "community",
                    "set_value": "community 1:100 additive",
                    "prefixes": ["10.2.0.0/24"],
                },
                message="missing community",
                repair_intent=RepairIntent(strategy="deterministic"),
            )
        ]
        planner = LLMPatchPlanner(
            FakeTextLLM(
                lambda prompt: (
                    '{"target_nodes": ["AS1_R1"], "target_section": "policy_structure", '
                    '"matched_issue_ids": ["community-1"], '
                    '"operations": [{"op_type": "insert_after", "search": "hostname AS1_R1", '
                    '"replacement": "!\\nip prefix-list PFX seq 5 permit 10.2.0.0/24\\n!"}], '
                    '"rationale": "llm structure repair", "source_tool": "llm"}'
                )
            )
        )
        runtime = _runtime(state)
        runtime.context.patch_planner = planner

        patch = ConfigPatch.model_validate(runtime.patching.generate_patch())

        self.assertEqual(patch.source_tool, "llm")
        self.assertEqual(patch.target_section, "policy_structure")

    def test_community_patch_sets_inbound_route_map(self):
        state = _state(
            {
                "AS1_R1": "hostname AS1_R1\nrouter bgp 1\n neighbor 10.12.0.2 remote-as 2\n!",
                "AS2_R1": "hostname AS2_R1\nrouter bgp 2\n neighbor 10.12.0.1 remote-as 1\n!",
            }
        )
        state.issues = [
            Diagnostic(
                diagnostic_id="community-1",
                stage_detected="global",
                code="global.policy.community_tagging.violated",
                scope=DiagnosticScope(node="AS1_R1"),
                details={
                    "target_node": "AS1_R1",
                    "target_neighbor_ip": "10.12.0.2",
                    "direction": "in",
                    "attribute": "community",
                    "set_value": "community 1:100 additive",
                    "prefixes": ["10.2.0.0/24"],
                },
                message="missing community",
                repair_intent=RepairIntent(strategy="deterministic"),
            )
        ]
        runtime = _runtime(state)

        patch = ConfigPatch.model_validate(runtime.patching.generate_patch())
        result = runtime.patch_applier.apply_patch(patch)

        self.assertTrue(result["applied"])
        self.assertEqual(patch.source_tool, "deterministic_set_attribute_builder")
        self.assertIn("set community 1:100 additive", state.configs["AS1_R1"])
        self.assertIn("neighbor 10.12.0.2 route-map SET_COMMUNITY_IN_AS2 in", state.configs["AS1_R1"])

    def test_as_path_prepend_patch_sets_outbound_route_map(self):
        state = _state(
            {
                "AS3_R1": "hostname AS3_R1\nrouter bgp 3\n neighbor 10.34.0.4 remote-as 4\n!",
                "AS4_R1": "hostname AS4_R1\nrouter bgp 4\n neighbor 10.34.0.3 remote-as 3\n!",
            }
        )
        state.issues = [
            Diagnostic(
                diagnostic_id="prepend-1",
                stage_detected="global",
                code="global.policy.as_path_prepend.violated",
                scope=DiagnosticScope(node="AS3_R1"),
                details={
                    "target_node": "AS3_R1",
                    "target_neighbor_ip": "10.34.0.4",
                    "direction": "out",
                    "attribute": "as-path-prepend",
                    "set_value": "as-path prepend 3 3",
                    "prefixes": ["10.3.0.0/24"],
                },
                message="missing prepend",
                repair_intent=RepairIntent(strategy="deterministic"),
            )
        ]
        runtime = _runtime(state)

        patch = ConfigPatch.model_validate(runtime.patching.generate_patch())
        result = runtime.patch_applier.apply_patch(patch)

        self.assertTrue(result["applied"])
        self.assertIn("set as-path prepend 3 3", state.configs["AS3_R1"])
        self.assertIn("neighbor 10.34.0.4 route-map SET_AS_PATH_PREPEND_OUT_AS4 out", state.configs["AS3_R1"])

    def test_positive_propagation_adds_static_route_for_existing_network(self):
        state = _state(
            {
                "AS3_R1": (
                    "hostname AS3_R1\n"
                    "router bgp 3\n"
                    " network 10.3.0.0 mask 255.255.255.0\n"
                    " neighbor 10.34.0.4 remote-as 4\n"
                    "!\n"
                )
            }
        )
        state.issues = [
            Diagnostic(
                diagnostic_id="prepend-origination-1",
                stage_detected="global",
                code="global.policy.as_path_prepend.violated",
                scope=DiagnosticScope(node="AS3_R1"),
                details={
                    "repair_kind": "positive_propagation",
                    "repair_subtype": "source_origination_missing",
                    "prefix": "10.3.0.0/24",
                    "candidate_repair_nodes": ["AS3_R1"],
                    "source_border_nodes": ["AS3_R1"],
                },
                message="missing source origination",
                repair_intent=RepairIntent(strategy="deterministic"),
            )
        ]
        runtime = _runtime(state)

        patch = ConfigPatch.model_validate(runtime.patching.generate_patch())
        result = runtime.patch_applier.apply_patch(patch)

        self.assertTrue(result["applied"])
        self.assertEqual(patch.source_tool, "deterministic_positive_static_origination_builder")
        self.assertIn("ip route 10.3.0.0 255.255.255.0 Null0", state.configs["AS3_R1"])

    def test_positive_propagation_adds_static_and_network_for_missing_origination(self):
        state = _state(
            {
                "AS3_R1": (
                    "hostname AS3_R1\n"
                    "router bgp 3\n"
                    " network 10.3.0.0 mask 255.255.255.0\n"
                    "!\n"
                )
            }
        )
        state.issues = [
            Diagnostic(
                diagnostic_id="local-pref-origination-1",
                stage_detected="global",
                code="global.policy.local_preference.violated",
                scope=DiagnosticScope(node="AS3_R4"),
                details={
                    "repair_kind": "positive_propagation",
                    "repair_subtype": "source_origination_missing",
                    "prefix": "10.1.2.0/24",
                    "target_node": "AS3_R1",
                    "candidate_repair_nodes": ["AS3_R1"],
                    "missing_static_route": "ip route 10.1.2.0 255.255.255.0 Null0",
                    "missing_network_statement": "network 10.1.2.0 mask 255.255.255.0",
                },
                message="missing source origination",
                repair_intent=RepairIntent(strategy="hybrid"),
            )
        ]
        runtime = _runtime(state)

        patch = ConfigPatch.model_validate(runtime.patching.generate_patch())
        result = runtime.patch_applier.apply_patch(patch)

        self.assertTrue(result["applied"], result)
        self.assertEqual(patch.source_tool, "deterministic_positive_full_origination_builder")
        self.assertIn("ip route 10.1.2.0 255.255.255.0 Null0", state.configs["AS3_R1"])
        self.assertIn("network 10.1.2.0 mask 255.255.255.0", state.configs["AS3_R1"])

    def test_local_preference_transit_policy_attaches_to_evidenced_neighbor(self):
        state = _state(
            {
                "AS1_R1": "\n".join([
                    "hostname AS1_R1",
                    "router bgp 1",
                    " neighbor 10.12.0.2 remote-as 2",
                    " !",
                    " address-family ipv4",
                    "  neighbor 10.12.0.2 activate",
                    " exit-address-family",
                    "!",
                ])
            }
        )
        state.issues = [
            Diagnostic(
                diagnostic_id="local-pref-transit-1",
                stage_detected="global",
                code="global.policy.local_preference.violated",
                scope=DiagnosticScope(node="AS1_R1"),
                details={
                    "repair_kind": "set_attribute",
                    "repair_subtype": "preferred_transit_policy_missing",
                    "target_node": "AS1_R1",
                    "target_neighbor_ip": "10.12.0.2",
                    "direction": "in",
                    "attribute": "local-preference",
                    "set_value": "local-preference 250",
                    "prefixes": ["10.1.2.0/24"],
                    "candidate_repair_nodes": ["AS1_R1"],
                },
                message="preferred transit route has lower local preference",
                repair_intent=RepairIntent(strategy="deterministic"),
            )
        ]
        runtime = _runtime(state)

        patch = ConfigPatch.model_validate(runtime.patching.generate_patch())
        result = runtime.patch_applier.apply_patch(patch)

        self.assertTrue(result["applied"], result)
        self.assertEqual(patch.source_tool, "deterministic_local_preference_transit_policy_builder")
        self.assertIn("set local-preference 250", state.configs["AS1_R1"])
        self.assertIn("  neighbor 10.12.0.2 route-map SET_LP_PREF_10_1_2_0_24_FROM_10_12_0_2 in", state.configs["AS1_R1"])

    def test_local_preference_policy_copies_existing_neighbor_route_map(self):
        state = _state(
            {
                "AS1_R1": "\n".join([
                    "hostname AS1_R1",
                    "router bgp 1",
                    " neighbor 10.12.0.2 remote-as 2",
                    " neighbor 10.13.0.3 remote-as 3",
                    " !",
                    " address-family ipv4",
                    "  neighbor 10.12.0.2 activate",
                    "  neighbor 10.13.0.3 activate",
                    "  neighbor 10.12.0.2 route-map SET-LP-IN in",
                    " exit-address-family",
                    "!",
                    "ip prefix-list PREFER_AS2 seq 5 permit 10.1.2.0/24",
                    "!",
                    "route-map SET-LP-IN permit 10",
                    " match ip address prefix-list PREFER_AS2",
                    " set local-preference 150",
                    "!",
                    "route-map SET-LP-IN permit 20",
                    " set local-preference 100",
                    "!",
                ])
            }
        )
        state.issues = [
            Diagnostic(
                diagnostic_id="local-pref-visible-1",
                stage_detected="global",
                code="global.policy.local_preference.violated",
                scope=DiagnosticScope(node="AS1_R1"),
                details={
                    "repair_kind": "set_attribute",
                    "repair_subtype": "preferred_policy_too_low",
                    "target_node": "AS1_R1",
                    "target_neighbor_ip": "10.12.0.2",
                    "over_neighbor_ip": "10.13.0.3",
                    "direction": "in",
                    "attribute": "local-preference",
                    "set_value": "local-preference 250",
                    "prefixes": ["10.1.2.0/24"],
                    "candidate_repair_nodes": ["AS1_R1"],
                    "target_route_map_name": "SET-LP-IN",
                    "over_route_map_name": "",
                },
                message="preferred path is visible but has insufficient local-preference",
                repair_intent=RepairIntent(strategy="deterministic"),
            )
        ]
        runtime = _runtime(state)

        patch = ConfigPatch.model_validate(runtime.patching.generate_patch())
        result = runtime.patch_applier.apply_patch(patch)

        self.assertTrue(result["applied"], result)
        self.assertEqual(patch.source_tool, "deterministic_local_preference_neighbor_policy_builder")
        self.assertIn("route-map SET_LP_IN_PREF_10_12_0_2 permit 10", state.configs["AS1_R1"])
        self.assertIn(" set local-preference 250", state.configs["AS1_R1"])
        self.assertIn("route-map SET_LP_IN_PREF_10_12_0_2 permit 110", state.configs["AS1_R1"])
        self.assertIn("  neighbor 10.12.0.2 route-map SET_LP_IN_PREF_10_12_0_2 in", state.configs["AS1_R1"])
        self.assertNotIn("  neighbor 10.13.0.3 route-map SET_LP_IN_PREF_10_12_0_2 in", state.configs["AS1_R1"])

    def test_local_preference_transit_policy_rejects_set_only_without_target_attachment(self):
        state = _state(
            {
                "AS1_R1": "\n".join([
                    "hostname AS1_R1",
                    "router bgp 1",
                    " neighbor 10.12.0.2 remote-as 2",
                    " neighbor 10.13.0.3 remote-as 3",
                    " !",
                    " address-family ipv4",
                    "  neighbor 10.12.0.2 activate",
                    "  neighbor 10.13.0.3 activate",
                    "  neighbor 10.13.0.3 route-map SET_LP in",
                    " exit-address-family",
                    "!",
                    "route-map SET_LP permit 10",
                    " match ip address prefix-list PFX",
                    " set local-preference 150",
                    "!",
                ])
            }
        )
        issue = Diagnostic(
            diagnostic_id="local-pref-transit-2",
            stage_detected="global",
            code="global.policy.local_preference.violated",
            scope=DiagnosticScope(node="AS1_R1"),
            details={
                "repair_kind": "set_attribute",
                "repair_subtype": "preferred_transit_policy_missing",
                "target_node": "AS1_R1",
                "target_neighbor_ip": "10.12.0.2",
                "over_neighbor_ip": "10.13.0.3",
                "direction": "in",
                "attribute": "local-preference",
                "set_value": "local-preference 250",
                "prefixes": ["10.1.2.0/24"],
                "candidate_repair_nodes": ["AS1_R1"],
            },
            message="preferred transit route has lower local preference",
            repair_intent=RepairIntent(strategy="llm"),
        )
        runtime = _runtime(state)
        state.issues = [issue]
        patch = ConfigPatch(
            target_nodes=["AS1_R1"],
            target_section="route_map",
            matched_issue_ids=["local-pref-transit-2"],
            operations=[
                PatchOperation(
                    op_type="replace_line",
                    search=" set local-preference 150",
                    replacement=" set local-preference 250",
                )
            ],
            rationale="incorrectly edits a route-map that is not attached to the target neighbor",
            source_tool="llm",
        )

        ok, reason = runtime.patch_validator.validate_global_patch(patch)

        self.assertFalse(ok)
        self.assertIn("must attach an inbound policy to the evidenced target neighbor", reason)

    def test_local_preference_transit_policy_rejects_over_neighbor_route_map_reuse(self):
        state = _state(
            {
                "AS1_R1": "\n".join([
                    "hostname AS1_R1",
                    "router bgp 1",
                    " neighbor 10.12.0.2 remote-as 2",
                    " neighbor 10.13.0.3 remote-as 3",
                    " !",
                    " address-family ipv4",
                    "  neighbor 10.12.0.2 activate",
                    "  neighbor 10.13.0.3 activate",
                    "  neighbor 10.13.0.3 route-map SET_LP in",
                    " exit-address-family",
                    "!",
                    "route-map SET_LP permit 10",
                    " match ip address prefix-list PFX",
                    " set local-preference 150",
                    "!",
                ])
            }
        )
        issue = Diagnostic(
            diagnostic_id="local-pref-transit-3",
            stage_detected="global",
            code="global.policy.local_preference.violated",
            scope=DiagnosticScope(node="AS1_R1"),
            details={
                "repair_kind": "set_attribute",
                "repair_subtype": "preferred_transit_policy_missing",
                "target_node": "AS1_R1",
                "target_neighbor_ip": "10.12.0.2",
                "over_neighbor_ip": "10.13.0.3",
                "over_route_map_name": "SET_LP",
                "direction": "in",
                "attribute": "local-preference",
                "set_value": "local-preference 250",
                "prefixes": ["10.1.2.0/24"],
                "candidate_repair_nodes": ["AS1_R1"],
            },
            message="preferred transit route has lower local preference",
            repair_intent=RepairIntent(strategy="llm"),
        )
        state.issues = [issue]
        runtime = _runtime(state)
        patch = ConfigPatch(
            target_nodes=["AS1_R1"],
            target_section="bgp_neighbor",
            matched_issue_ids=["local-pref-transit-3"],
            operations=[
                PatchOperation(
                    op_type="insert_after",
                    search="  neighbor 10.12.0.2 activate",
                    replacement="  neighbor 10.12.0.2 route-map SET_LP in",
                )
            ],
            rationale="incorrectly reuses the over-neighbor route-map",
            source_tool="llm",
        )

        ok, reason = runtime.patch_validator.validate_global_patch(patch)

        self.assertFalse(ok)
        self.assertIn("must not attach the over-neighbor route-map", reason)

    def test_set_attribute_validator_rejects_non_standard_community(self):
        state = _state({"AS1_R1": "hostname AS1_R1\nrouter bgp 1\n neighbor 10.12.0.2 remote-as 2\n!"})
        state.issues = [
            Diagnostic(
                diagnostic_id="community-2",
                stage_detected="global",
                code="global.policy.community_tagging.violated",
                scope=DiagnosticScope(node="AS1_R1"),
                details={"target_neighbor_ip": "10.12.0.2", "prefix": "10.2.0.0/24"},
                message="bad community",
                repair_intent=RepairIntent(strategy="llm"),
            )
        ]
        runtime = _runtime(state)
        patch = ConfigPatch(
            target_nodes=["AS1_R1"],
            target_section="route_map",
            matched_issue_ids=["community-2"],
            operations=[PatchOperation(op_type="insert_after", search="hostname AS1_R1", replacement="route-map RM permit 10\n set community internet additive")],
            rationale="bad",
            source_tool="test",
        )

        result = runtime.patch_applier.apply_patch(patch)

        self.assertFalse(result["applied"])
        self.assertIn("set line", result["reason"])

    def test_set_attribute_validator_normalizes_global_policy_structure(self):
        state = _state({"AS3_R1": "hostname AS3_R1\nrouter bgp 3\n neighbor 10.34.0.4 remote-as 4\n!"})
        state.issues = [
            Diagnostic(
                diagnostic_id="prepend-global-section",
                stage_detected="global",
                code="global.policy.as_path_prepend.violated",
                scope=DiagnosticScope(node="AS4_R1"),
                details={
                    "candidate_exporters": [{"node": "AS3_R1", "neighbor_ip": "10.34.0.4"}],
                    "prefixes": ["10.3.0.0/24"],
                    "set_value": "as-path prepend 3 3",
                },
                message="missing prepend",
                repair_intent=RepairIntent(strategy="llm"),
            )
        ]
        runtime = _runtime(state)
        patch = ConfigPatch(
            target_nodes=["AS3_R1"],
            target_section="global",
            matched_issue_ids=["prepend-global-section"],
            operations=[
                PatchOperation(
                    op_type="insert_after",
                    search="hostname AS3_R1",
                    replacement=(
                        "!\n"
                        "ip prefix-list PREPEND_PFX seq 10 permit 10.3.0.0/24\n"
                        "route-map PREPEND_OUT permit 10\n"
                        " match ip address prefix-list PREPEND_PFX\n"
                        " set as-path prepend 3 3\n"
                        "route-map PREPEND_OUT permit 20\n"
                        "!"
                    ),
                ),
                PatchOperation(
                    op_type="insert_after",
                    search=" neighbor 10.34.0.4 remote-as 4",
                    replacement=" neighbor 10.34.0.4 route-map PREPEND_OUT out",
                ),
            ],
            rationale="repair prepend",
            source_tool="batfish",
        )

        result = runtime.patch_applier.apply_patch(patch)

        self.assertTrue(result["applied"])
        self.assertIn("set as-path prepend 3 3", state.configs["AS3_R1"])

    def test_path_preference_preferred_path_lost_upstream_patch_attaches_lp_at_prefer_egress(self):
        """The new subtype must allow attaching an inbound LP route-map at prefer_egress."""
        state = _state(
            {
                "AS3_R5": "\n".join([
                    "hostname AS3_R5",
                    "router bgp 3",
                    " neighbor 172.16.13.1 remote-as 1",
                    "!",
                ]),
                "AS3_R4": "hostname AS3_R4\nrouter bgp 3\n!",
            }
        )
        state.topology_plan = TopologyPlan(
            devices=["AS3_R4", "AS3_R5", "AS1_R4"],
            interfaces={},
            as_map={"AS3_R4": 3, "AS3_R5": 3, "AS1_R4": 1},
            bgp_neighbors={
                "AS3_R5": [
                    NeighborPlan(neighbor="AS1_R4", local_ip="172.16.13.2", neighbor_ip="172.16.13.1",
                                 local_interface="Gi0/3", remote_interface="Gi0/3", remote_as=1),
                ],
                "AS3_R4": [],
                "AS1_R4": [
                    NeighborPlan(neighbor="AS3_R5", local_ip="172.16.13.1", neighbor_ip="172.16.13.2",
                                 local_interface="Gi0/3", remote_interface="Gi0/3", remote_as=3),
                ],
            },
            advertised_networks={},
        )
        state.issues = [
            Diagnostic(
                diagnostic_id="prop-1",
                stage_detected="global",
                code="global.policy.path_preference.violated",
                scope=DiagnosticScope(node="AS3_R4"),
                details={
                    "repair_kind": "positive_propagation",
                    "repair_subtype": "path_preference_preferred_path_lost_upstream",
                    "candidate_repair_nodes": ["AS3_R5"],
                    "target_node": "AS3_R5",
                    "target_neighbor_ip": "172.16.13.1",
                    "prefix": "10.1.2.0/24",
                    "set_value": "220",
                    "preferred_set_value": "220",
                    "observed_competing_local_preference": 170,
                    "direction": "in",
                    "at_node": "AS3_R4",
                },
                message="path preference lost upstream",
                repair_intent=RepairIntent(strategy="llm", allowed_nodes=["AS3_R5"]),
            )
        ]
        runtime = _runtime(state)
        patch = ConfigPatch(
            target_nodes=["AS3_R5"],
            target_section="router_bgp",
            matched_issue_ids=["prop-1"],
            operations=[
                PatchOperation(
                    op_type="insert_after",
                    search="hostname AS3_R5",
                    replacement=(
                        "!\n"
                        "ip prefix-list PREFER_PFX seq 10 permit 10.1.2.0/24\n"
                        "route-map PREFER_IN permit 10\n"
                        " match ip address prefix-list PREFER_PFX\n"
                        " set local-preference 220\n"
                        "route-map PREFER_IN permit 20\n"
                        "!"
                    ),
                ),
                PatchOperation(
                    op_type="insert_after",
                    search=" neighbor 172.16.13.1 remote-as 1",
                    replacement=" neighbor 172.16.13.1 route-map PREFER_IN in",
                ),
            ],
            rationale="bump LP at prefer_egress eBGP-in so iBGP propagates higher LP",
            source_tool="llm",
        )

        result = runtime.patch_applier.apply_patch(patch)

        self.assertTrue(result["applied"], result)
        self.assertIn("set local-preference 220", state.configs["AS3_R5"])
        self.assertIn("neighbor 172.16.13.1 route-map PREFER_IN in", state.configs["AS3_R5"])


if __name__ == "__main__":
    unittest.main()
