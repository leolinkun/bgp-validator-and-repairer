from __future__ import annotations

import sys
import unittest
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[2]
SRC_ROOT = PROJECT_ROOT / "src"
if str(SRC_ROOT) not in sys.path:
    sys.path.insert(0, str(SRC_ROOT))

from bgp_validator.langchain.runtime_factory import build_repair_runtime
from bgp_validator.models import CaseData, ConfigPatch, Diagnostic, DiagnosticScope, NeighborPlan, PatchOperation, PipelineState, RepairIntent, SyntaxRewriteResult, TopologyPlan
from bgp_validator.repair_strategy import RepairStrategySelector
from bgp_validator.verifiers.batfish_syntax import BatfishSyntaxVerifier
from tests.helpers.batfish import FakeBatfishBackend
from tests.helpers.fakes import FakePatchPlanner


class NoopVerifier:
    def verify(self, *args, **kwargs):
        return []


class EchoSyntaxRewriter:
    def rewrite(self, request):
        return SyntaxRewriteResult(
            node=request.node,
            rewritten_config=request.current_config,
            rationale="no-op",
            provider="fake",
        )


def make_state() -> PipelineState:
    nodes = ["R1", "R2", "R3"]
    return PipelineState(
        case=CaseData(case_name="case", case_dir="", intent_text="", topology={}),
        topology_plan=TopologyPlan(
            devices=nodes,
            interfaces={},
            as_map={"R1": 65001, "R2": 65002, "R3": 65003},
            bgp_neighbors={},
            advertised_networks={},
        ),
        configs={
            "R1": "hostname R1\nrouter bgp 65111\n",
            "R2": "hostname R2\nrouter bgp 65222\n",
            "R3": "hostname R3\nrouter bgp 65333\n",
        },
        stage="local",
    )


def make_issue(node: str) -> Diagnostic:
    return Diagnostic(
        diagnostic_id=f"local-as-{node}",
        stage_detected="local",
        code="local.bgp.asn.local_mismatch",
        scope=DiagnosticScope(node=node),
        message=f"wrong as on {node}",
        repair_intent=RepairIntent(strategy="deterministic"),
    )


def build_runtime(state: PipelineState, strategy_selector=None):
    return build_repair_runtime(
        state=state,
        syntax_verifier=BatfishSyntaxVerifier(backend=FakeBatfishBackend()),
        local_verifier=NoopVerifier(),
        global_verifier=NoopVerifier(),
        strategy_selector=strategy_selector,
    )


def make_bgp_session_state(config: str) -> PipelineState:
    return PipelineState(
        case=CaseData(case_name="case", case_dir="", intent_text="", topology={}),
        topology_plan=TopologyPlan(
            devices=["R1", "R2"],
            interfaces={
                "R1": {"GigabitEthernet0/0": "10.0.0.1/30", "lo0": "1.1.1.1/32"},
                "R2": {"GigabitEthernet0/0": "10.0.0.2/30", "lo0": "2.2.2.2/32"},
            },
            as_map={"R1": 65001, "R2": 65001},
            bgp_neighbors={
                "R1": [
                    NeighborPlan(
                        neighbor="R2",
                        local_ip="10.0.0.1",
                        neighbor_ip="10.0.0.2",
                        local_interface="GigabitEthernet0/0",
                        remote_interface="GigabitEthernet0/0",
                        remote_as=65001,
                    )
                ],
                "R2": [
                    NeighborPlan(
                        neighbor="R1",
                        local_ip="10.0.0.2",
                        neighbor_ip="10.0.0.1",
                        local_interface="GigabitEthernet0/0",
                        remote_interface="GigabitEthernet0/0",
                        remote_as=65001,
                    )
                ],
            },
            advertised_networks={"R1": [], "R2": []},
        ),
        configs={"R1": config, "R2": "hostname R2\nrouter bgp 65001\n"},
        stage="local",
    )


def make_session_issue(
    code: str,
    *,
    neighbor: str | None,
    remote_ip: str,
    remote_as: int,
) -> Diagnostic:
    return Diagnostic(
        diagnostic_id=f"session-{remote_ip}",
        stage_detected="local",
        code=code,
        source="batfish",
        question_name="bgpSessionStatus",
        scope=DiagnosticScope(node="R1", neighbor=neighbor),
        evidence={
            "raw_row": {
                "Remote_IP": {"schema": "Ip", "value": remote_ip},
                "Remote_AS": str(remote_as),
            },
            "normalized_row": {
                "raw_row_json": {
                    "Remote_IP": {"schema": "Ip", "value": remote_ip},
                    "Remote_AS": str(remote_as),
                },
            },
        },
        message="BGP session status NOT_ESTABLISHED",
        repair_intent=RepairIntent(strategy="llm"),
    )


class MultiPatchLocalTests(unittest.TestCase):
    def test_independent_node_issues_generate_and_apply_multiple_patches(self):
        state = make_state()
        state.issues = [make_issue("R1"), make_issue("R2"), make_issue("R3")]
        runtime = build_runtime(state)

        patches = runtime.patching.generate_patches_per_node()
        result = runtime.patching.apply_patches(patches)

        self.assertEqual(len(patches), 3)
        self.assertTrue(result["applied"])
        self.assertEqual(result["applied_count"], 3)
        self.assertIn("router bgp 65001", state.configs["R1"])
        self.assertIn("router bgp 65002", state.configs["R2"])
        self.assertIn("router bgp 65003", state.configs["R3"])

    def test_conflicting_patch_targets_drop_later_patch(self):
        state = make_state()
        runtime = build_runtime(state)
        first = ConfigPatch(
            target_nodes=["R1"],
            target_section="bgp",
            matched_issue_ids=["a"],
            operations=[PatchOperation(op_type="replace_line", search="router bgp 65111", replacement="router bgp 65001")],
            rationale="first",
            source_tool="test",
        )
        second = first.model_copy(update={"matched_issue_ids": ["b"], "rationale": "second"})

        accepted = runtime.patching._reject_conflicting_patches([first, second])

        self.assertEqual(accepted, [first])
        self.assertEqual(runtime.context.agent_trace[-1]["event"], "patch_conflict_dropped")

    def test_single_apply_patch_resets_last_applied_patches_from_prior_batch(self):
        state = make_state()
        runtime = build_runtime(state)
        local_patches = [
            ConfigPatch(
                target_nodes=["R1"],
                target_section="bgp",
                matched_issue_ids=["local-1"],
                operations=[PatchOperation(op_type="replace_line", search="router bgp 65111", replacement="router bgp 65001")],
                rationale="local-1",
                source_tool="test",
            ),
            ConfigPatch(
                target_nodes=["R2"],
                target_section="bgp",
                matched_issue_ids=["local-2"],
                operations=[PatchOperation(op_type="replace_line", search="router bgp 65222", replacement="router bgp 65002")],
                rationale="local-2",
                source_tool="test",
            ),
        ]
        batch_result = runtime.patching.apply_patches(local_patches)
        self.assertTrue(batch_result["applied"])
        self.assertEqual(len(runtime.context.last_applied_patches), 2)

        follow_up = ConfigPatch(
            target_nodes=["R3"],
            target_section="bgp",
            matched_issue_ids=["follow-up"],
            operations=[PatchOperation(op_type="replace_line", search="router bgp 65333", replacement="router bgp 65003")],
            rationale="single patch follow up",
            source_tool="test",
        )
        runtime.context.last_patch = follow_up
        single_result = runtime.patching.apply_patch()

        self.assertTrue(single_result["applied"])
        self.assertEqual(
            [p.matched_issue_ids for p in runtime.context.last_applied_patches],
            [["follow-up"]],
        )

    def test_apply_patches_rolls_back_on_any_rejection(self):
        state = make_state()
        runtime = build_runtime(state)
        before = dict(state.configs)
        patches = [
            ConfigPatch(
                target_nodes=["R1"],
                target_section="bgp",
                matched_issue_ids=["a"],
                operations=[PatchOperation(op_type="replace_line", search="router bgp 65111", replacement="router bgp 65001")],
                rationale="good",
                source_tool="test",
            ),
            ConfigPatch(
                target_nodes=["R2"],
                target_section="bgp",
                matched_issue_ids=["b"],
                operations=[PatchOperation(op_type="replace_line", search="missing", replacement="router bgp 65002")],
                rationale="bad",
                source_tool="test",
            ),
            ConfigPatch(
                target_nodes=["R3"],
                target_section="bgp",
                matched_issue_ids=["c"],
                operations=[PatchOperation(op_type="replace_line", search="router bgp 65333", replacement="router bgp 65003")],
                rationale="not attempted",
                source_tool="test",
            ),
        ]

        result = runtime.patching.apply_patches(patches)

        self.assertFalse(result["applied"])
        self.assertEqual(result["applied_count"], 0)
        self.assertEqual(result["rejected_count"], 1)
        self.assertTrue(result["batch_rolled_back"])
        self.assertEqual(state.configs, before)
        self.assertEqual(runtime.context.last_applied_patches, [])
        self.assertEqual(runtime.context.last_diff, {})
        self.assertEqual(result["rejections"][0]["reason_code"], "applier.search_not_found")

    def test_manual_only_local_issues_are_not_sent_to_patch_planner(self):
        state = make_state()
        state.issues = [
            make_issue("R1"),
            Diagnostic(
                diagnostic_id="session-derived-R2",
                stage_detected="local",
                code="local.bgp.session.peer_unresolved",
                scope=DiagnosticScope(node="R2"),
                message="derived session symptom",
                repair_intent=RepairIntent(strategy="manual_only"),
            ),
        ]
        runtime = build_runtime(state)

        patches = runtime.patching.generate_patches_per_node()

        self.assertEqual(len(patches), 1)
        self.assertEqual(patches[0].target_nodes, ["R1"])

    def test_disable_multi_patch_generates_only_one_patch(self):
        state = make_state()
        state.issues = [make_issue("R1"), make_issue("R2"), make_issue("R3")]
        runtime = build_repair_runtime(
            state=state,
            syntax_verifier=BatfishSyntaxVerifier(backend=FakeBatfishBackend()),
            local_verifier=NoopVerifier(),
            global_verifier=NoopVerifier(),
            disable_multi_patch=True,
        )
        runtime.issue_classifier.classify_issues()

        patches = runtime.patching.generate_patches_per_node()

        self.assertEqual(len(patches), 1)
        self.assertEqual(patches[0].target_nodes, ["R1"])

    def test_session_repair_replaces_interface_ip_neighbor_update_source_from_topology(self):
        state = make_bgp_session_state(
            "\n".join(
                [
                    "hostname R1",
                    "router bgp 65001",
                    " neighbor 10.0.0.2 remote-as 65001",
                    " neighbor 10.0.0.2 update-source Loopback0",
                ]
            )
        )
        state.issues = [
            make_session_issue(
                "local.bgp.session.not_established",
                neighbor="R2",
                remote_ip="10.0.0.2",
                remote_as=65001,
            )
        ]
        runtime = build_runtime(state)

        patches = runtime.patching.generate_patches_per_node()

        self.assertEqual(len(patches), 1)
        self.assertEqual(patches[0].source_tool, "deterministic_bgp_session_builder")
        self.assertEqual(patches[0].operations[0].op_type, "replace_line")
        self.assertEqual(patches[0].operations[0].replacement, " neighbor 10.0.0.2 update-source GigabitEthernet0/0")

    def test_session_repair_prefers_direct_peer_when_loopback_peer_also_exists(self):
        state = make_bgp_session_state(
            "\n".join(
                [
                    "hostname R1",
                    "router bgp 65001",
                    " neighbor 2.2.2.2 remote-as 65001",
                    " neighbor 2.2.2.2 update-source Loopback0",
                    " neighbor 10.0.0.2 remote-as 65001",
                    " neighbor 10.0.0.2 update-source Loopback0",
                ]
            )
        )
        state.issues = [
            make_session_issue(
                "local.bgp.session.not_established",
                neighbor="R2",
                remote_ip="10.0.0.2",
                remote_as=65001,
            )
        ]
        runtime = build_runtime(state)

        patches = runtime.patching.generate_patches_per_node()

        self.assertEqual(len(patches), 1)
        self.assertEqual(patches[0].source_tool, "deterministic_bgp_session_builder")
        self.assertEqual(len(patches[0].operations), 1)
        self.assertEqual(patches[0].operations[0].search, " neighbor 10.0.0.2 update-source Loopback0")
        self.assertEqual(patches[0].operations[0].replacement, " neighbor 10.0.0.2 update-source GigabitEthernet0/0")

    def test_session_repair_deletes_reported_non_topology_neighbor_lines(self):
        state = make_bgp_session_state(
            "\n".join(
                [
                    "hostname R1",
                    "router bgp 65001",
                    " neighbor 10.0.0.2 remote-as 65001",
                    " neighbor 203.0.113.1 remote-as 65099",
                    " neighbor 203.0.113.1 ebgp-multihop 2",
                    " neighbor 203.0.113.1 update-source Loopback0",
                ]
            )
        )
        state.issues = [
            make_session_issue(
                "local.bgp.session.peer_unresolved",
                neighbor=None,
                remote_ip="203.0.113.1",
                remote_as=65099,
            )
        ]
        runtime = build_runtime(state)

        patches = runtime.patching.generate_patches_per_node()
        result = runtime.patching.apply_patches(patches)

        self.assertTrue(result["applied"])
        self.assertEqual({operation.op_type for operation in patches[0].operations}, {"delete_line"})
        self.assertNotIn("203.0.113.1", state.configs["R1"])

    def test_session_repair_does_not_delete_policy_attached_neighbor(self):
        state = make_bgp_session_state(
            "\n".join(
                [
                    "hostname R1",
                    "router bgp 65001",
                    " neighbor 10.0.0.2 remote-as 65001",
                    " neighbor 203.0.113.1 remote-as 65099",
                    " neighbor 203.0.113.1 route-map FILTER in",
                ]
            )
        )
        state.issues = [
            make_session_issue(
                "local.bgp.session.peer_unresolved",
                neighbor=None,
                remote_ip="203.0.113.1",
                remote_as=65099,
            )
        ]
        runtime = build_repair_runtime(
            state=state,
            syntax_verifier=BatfishSyntaxVerifier(backend=FakeBatfishBackend()),
            local_verifier=NoopVerifier(),
            global_verifier=NoopVerifier(),
            patch_planner=FakePatchPlanner(lambda *_args: None),
        )

        patches = runtime.patching.generate_patches_per_node()

        self.assertEqual(patches, [])
        self.assertIn("neighbor 203.0.113.1 route-map FILTER in", state.configs["R1"])

    def test_undeclared_bgp_peer_does_not_delete_policy_attachment(self):
        state = make_bgp_session_state(
            "\n".join(
                [
                    "hostname R1",
                    "router bgp 65001",
                    " neighbor 10.0.0.2 remote-as 65001",
                    " address-family ipv4",
                    "  neighbor 203.0.113.1 route-map FILTER out",
                    " exit-address-family",
                    "!",
                    "route-map FILTER permit 10",
                    "!",
                ]
            )
        )
        state.issues = [
            Diagnostic(
                diagnostic_id="undefined-peer",
                stage_detected="local",
                code="syntax.named_structure.undefined_reference",
                source="batfish",
                question_name="undefinedReferences",
                scope=DiagnosticScope(node="R1"),
                evidence={
                    "normalized_row": {
                        "structure_type": "undeclared bgp peer",
                        "structure_name": "203.0.113.1 (VRF default)",
                        "usage": "bgp neighbor without remote-as",
                    }
                },
                message="203.0.113.1 (VRF default), bgp neighbor without remote-as",
                repair_intent=RepairIntent(strategy="deterministic"),
            )
        ]
        planner = FakePatchPlanner(lambda *_args: None)
        runtime = build_repair_runtime(
            state=state,
            syntax_verifier=BatfishSyntaxVerifier(backend=FakeBatfishBackend()),
            local_verifier=NoopVerifier(),
            global_verifier=NoopVerifier(),
            patch_planner=planner,
        )

        patches = runtime.patching.generate_patches_per_node()

        self.assertEqual(patches, [])
        self.assertEqual(len(planner.requests), 1)
        self.assertIn("neighbor 203.0.113.1 route-map FILTER out", state.configs["R1"])
        self.assertIn("route-map FILTER permit 10", state.configs["R1"])

    def test_undefined_ipv4_acl_builds_conservative_permit_any_definition(self):
        state = make_bgp_session_state(
            "\n".join(
                [
                    "hostname R1",
                    "router bgp 65001",
                    " neighbor 10.0.0.2 remote-as 65001",
                    " neighbor 10.0.0.2 distribute-list FILTER_TO_AS2 out",
                    "end",
                ]
            )
        )
        state.issues = [
            Diagnostic(
                diagnostic_id="undefined-acl",
                stage_detected="local",
                code="syntax.named_structure.undefined_reference",
                source="batfish",
                question_name="undefinedReferences",
                scope=DiagnosticScope(node="R1"),
                evidence={
                    "normalized_row": {
                        "structure_type": "ipv4 acl",
                        "structure_name": "FILTER_TO_AS2",
                        "usage": "distribute-list access-list out",
                    }
                },
                message="Undefined access-list FILTER_TO_AS2",
                repair_intent=RepairIntent(strategy="deterministic"),
            )
        ]
        runtime = build_runtime(state)

        patches = runtime.patching.generate_patches_per_node()
        result = runtime.patching.apply_patches(patches)

        self.assertTrue(result["applied"])
        self.assertEqual(patches[0].source_tool, "deterministic_named_structure_builder")
        self.assertIn("ip access-list standard FILTER_TO_AS2", state.configs["R1"])
        self.assertIn(" permit any", state.configs["R1"])

    def test_syntax_rewrite_normalizes_prefix_list_any_without_llm(self):
        state = make_bgp_session_state(
            "\n".join(
                [
                    "hostname R1",
                    "router bgp 65001",
                    " ip prefix-list ALLOW_ALL seq 10 permit any",
                    "end",
                ]
            )
        )
        state.stage = "syntax"
        state.issues = [
            Diagnostic(
                diagnostic_id="parse-prefix-any",
                stage_detected="syntax",
                code="syntax.parse_error",
                source="batfish",
                scope=DiagnosticScope(node="R1"),
                evidence={"warning_text": "ip prefix-list ALLOW_ALL seq 10 permit any"},
                message="ip prefix-list ALLOW_ALL seq 10 permit any",
                repair_intent=RepairIntent(strategy="deterministic"),
            )
        ]
        runtime = build_runtime(state)

        result = runtime.syntax_rewrite.rewrite_syntax_nodes(round_index=1)

        self.assertTrue(result["applied"])
        self.assertIn("ip prefix-list ALLOW_ALL seq 10 permit 0.0.0.0/0 le 32", state.configs["R1"])

    def test_syntax_rewrite_wraps_neighbor_prefix_list_only_when_reported(self):
        state = make_bgp_session_state(
            "\n".join(
                [
                    "hostname R1",
                    "router bgp 65001",
                    " neighbor 10.0.0.2 remote-as 65001",
                    " neighbor 10.0.0.2 prefix-list FILTER out",
                    "ip prefix-list FILTER seq 10 permit 10.0.0.0/24",
                    "end",
                ]
            )
        )
        state.stage = "syntax"
        state.issues = [
            Diagnostic(
                diagnostic_id="parse-neighbor-prefix-list",
                stage_detected="syntax",
                code="syntax.parse_error",
                source="batfish",
                scope=DiagnosticScope(node="R1"),
                evidence={"warning_text": "neighbor 10.0.0.2 prefix-list FILTER out"},
                message="neighbor 10.0.0.2 prefix-list FILTER out",
                repair_intent=RepairIntent(strategy="deterministic"),
            )
        ]
        runtime = build_runtime(state)

        result = runtime.syntax_rewrite.rewrite_syntax_nodes(round_index=1)

        self.assertTrue(result["applied"])
        self.assertIn("neighbor 10.0.0.2 route-map RM_FILTER out", state.configs["R1"])
        self.assertIn("route-map RM_FILTER permit 10", state.configs["R1"])
        self.assertIn(" match ip address prefix-list FILTER", state.configs["R1"])

    def test_syntax_rewrite_rejects_noop_llm_result(self):
        original = "\n".join(
            [
                "hostname R1",
                "router bgp 65001",
                " neighbor 10.0.0.2 remote-as 65001",
                "end",
            ]
        )
        state = make_bgp_session_state(original)
        state.stage = "syntax"
        state.issues = [
            Diagnostic(
                diagnostic_id="parse-noop",
                stage_detected="syntax",
                code="syntax.parse_error",
                source="batfish",
                scope=DiagnosticScope(node="R1"),
                evidence={"warning_text": "unsupported syntax"},
                message="unsupported syntax",
                repair_intent=RepairIntent(strategy="llm"),
            )
        ]
        runtime = build_repair_runtime(
            state=state,
            syntax_verifier=BatfishSyntaxVerifier(backend=FakeBatfishBackend()),
            local_verifier=NoopVerifier(),
            global_verifier=NoopVerifier(),
            syntax_rewriter=EchoSyntaxRewriter(),
        )

        result = runtime.syntax_rewrite.rewrite_syntax_nodes(round_index=1)

        self.assertFalse(result["applied"])
        self.assertIn("no config changes", result["reason"])
        self.assertEqual(state.configs["R1"], original)
        self.assertEqual(state.syntax_rewrite_rounds[-1].status, "failed")

    def test_local_validator_rejects_llm_delete_of_policy_attached_neighbor(self):
        state = make_bgp_session_state(
            "\n".join(
                [
                    "hostname R1",
                    "router bgp 65001",
                    " neighbor 203.0.113.1 remote-as 65099",
                    " address-family ipv4",
                    "  neighbor 203.0.113.1 route-map FILTER out",
                    "  neighbor 203.0.113.1 activate",
                    " exit-address-family",
                ]
            )
        )
        runtime = build_runtime(state)
        patch = ConfigPatch(
            target_nodes=["R1"],
            target_section="router_bgp",
            matched_issue_ids=["session-203.0.113.1"],
            operations=[
                PatchOperation(op_type="delete_line", search=" neighbor 203.0.113.1 remote-as 65099", replacement=""),
                PatchOperation(op_type="delete_line", search="  neighbor 203.0.113.1 route-map FILTER out", replacement=""),
            ],
            rationale="unsafe llm delete",
            source_tool="llm",
        )

        result = runtime.patching.apply_patches([patch])

        self.assertFalse(result["applied"])
        self.assertIn("policy-attached", result["reason"])
        self.assertIn("neighbor 203.0.113.1 route-map FILTER out", state.configs["R1"])

    def test_rehomeable_orphan_policy_peer_is_cleaned_from_wrong_node(self):
        state = PipelineState(
            case=CaseData(case_name="case", case_dir="", intent_text="", topology={}),
            topology_plan=TopologyPlan(
                devices=["R1", "R2", "R3"],
                interfaces={
                    "R1": {"GigabitEthernet0/0": "10.0.12.1/30"},
                    "R2": {"GigabitEthernet0/0": "10.0.23.1/30"},
                    "R3": {"GigabitEthernet0/0": "10.0.23.2/30"},
                },
                as_map={"R1": 65001, "R2": 65002, "R3": 65003},
                bgp_neighbors={
                    "R1": [],
                    "R2": [
                        NeighborPlan(
                            neighbor="R3",
                            local_ip="10.0.23.1",
                            neighbor_ip="10.0.23.2",
                            local_interface="GigabitEthernet0/0",
                            remote_interface="GigabitEthernet0/0",
                            remote_as=65003,
                        )
                    ],
                    "R3": [
                        NeighborPlan(
                            neighbor="R2",
                            local_ip="10.0.23.2",
                            neighbor_ip="10.0.23.1",
                            local_interface="GigabitEthernet0/0",
                            remote_interface="GigabitEthernet0/0",
                            remote_as=65002,
                        )
                    ],
                },
                advertised_networks={},
            ),
            configs={
                "R1": "\n".join(
                    [
                        "hostname R1",
                        "router bgp 65001",
                        " neighbor 10.0.23.2 route-map FILTER out",
                        "!",
                        "route-map FILTER permit 10",
                    ]
                ),
                "R2": "hostname R2\nrouter bgp 65002\n",
                "R3": "hostname R3\nrouter bgp 65003\n",
            },
            stage="local",
        )
        state.issues = [
            Diagnostic(
                diagnostic_id="undefined-peer",
                stage_detected="local",
                code="syntax.named_structure.undefined_reference",
                source="batfish",
                question_name="undefinedReferences",
                scope=DiagnosticScope(node="R1"),
                evidence={
                    "normalized_row": {
                        "structure_type": "undeclared bgp peer",
                        "structure_name": "10.0.23.2 (VRF default)",
                        "usage": "bgp neighbor without remote-as",
                    }
                },
                message="10.0.23.2 (VRF default), bgp neighbor without remote-as",
                repair_intent=RepairIntent(strategy="llm"),
            )
        ]
        runtime = build_runtime(state)

        patches = runtime.patching.generate_patches_per_node()
        result = runtime.patching.apply_patches(patches)

        self.assertTrue(result["applied"])
        self.assertEqual(patches[0].source_tool, "deterministic_orphan_bgp_peer_rehome_cleanup_builder")
        self.assertNotIn("neighbor 10.0.23.2 route-map FILTER out", state.configs["R1"])
        self.assertEqual(
            runtime.context.last_deterministic_skip_candidates,
            ["R2->R3 neighbor 10.0.23.2"],
        )

    def test_session_repair_hoists_address_family_remote_as_without_removing_policy(self):
        state = make_bgp_session_state(
            "\n".join(
                [
                    "hostname R1",
                    "router bgp 65001",
                    " bgp router-id 1.1.1.1",
                    " address-family ipv4",
                    "  neighbor 203.0.113.1 remote-as 65099",
                    "  neighbor 203.0.113.1 route-map FILTER out",
                    "  neighbor 203.0.113.1 activate",
                    " exit-address-family",
                ]
            )
        )
        state.issues = [
            make_session_issue(
                "local.bgp.session.peer_unresolved",
                neighbor=None,
                remote_ip="203.0.113.1",
                remote_as=65099,
            )
        ]
        runtime = build_runtime(state)

        patches = runtime.patching.generate_patches_per_node()
        result = runtime.patching.apply_patches(patches)

        self.assertTrue(result["applied"])
        self.assertIn(" neighbor 203.0.113.1 remote-as 65099", state.configs["R1"])
        self.assertIn("  neighbor 203.0.113.1 route-map FILTER out", state.configs["R1"])
        self.assertIn("  neighbor 203.0.113.1 activate", state.configs["R1"])

    def test_missing_neighbor_repair_replaces_stale_update_source_with_local_interface(self):
        state = make_bgp_session_state(
            "\n".join(
                [
                    "hostname R1",
                    "router bgp 65001",
                    " neighbor 1.1.2.2 remote-as 65001",
                    " neighbor 1.1.2.2 update-source Loopback0",
                    "  neighbor 1.1.2.2 activate",
                ]
            )
        )
        state.issues = [
            Diagnostic(
                diagnostic_id="missing-neighbor",
                stage_detected="local",
                code="local.bgp.neighbor.missing",
                scope=DiagnosticScope(node="R1", neighbor="R2"),
                message="missing neighbor",
                repair_intent=RepairIntent(strategy="deterministic"),
            )
        ]
        runtime = build_runtime(state)

        patches = runtime.patching.generate_patches_per_node()

        replacements = [operation.replacement for operation in patches[0].operations]
        self.assertIn(" neighbor 10.0.0.2 update-source GigabitEthernet0/0", replacements)
        self.assertIn("  neighbor 10.0.0.2 activate", replacements)

    def test_missing_neighbor_repair_inserts_peer_when_no_stale_candidate_exists(self):
        state = make_bgp_session_state(
            "\n".join(
                [
                    "hostname R1",
                    "router bgp 65001",
                    " bgp log-neighbor-changes",
                    " !",
                    " address-family ipv4",
                    " exit-address-family",
                ]
            )
        )
        state.issues = [
            Diagnostic(
                diagnostic_id="missing-neighbor",
                stage_detected="local",
                code="local.bgp.neighbor.missing",
                scope=DiagnosticScope(node="R1", neighbor="R2"),
                message="missing neighbor",
                repair_intent=RepairIntent(strategy="deterministic"),
            )
        ]
        runtime = build_runtime(state)

        patches = runtime.patching.generate_patches_per_node()
        result = runtime.patching.apply_patches(patches)

        self.assertTrue(result["applied"])
        self.assertIn(" neighbor 10.0.0.2 remote-as 65001", state.configs["R1"])
        self.assertIn(" neighbor 10.0.0.2 update-source GigabitEthernet0/0", state.configs["R1"])
        self.assertIn("  neighbor 10.0.0.2 activate", state.configs["R1"])

    def test_missing_neighbor_repair_does_not_replace_loopback_peer_for_same_neighbor(self):
        state = make_bgp_session_state(
            "\n".join(
                [
                    "hostname R1",
                    "router bgp 65001",
                    " neighbor 2.2.2.2 remote-as 65001",
                    " neighbor 2.2.2.2 update-source Loopback0",
                    "  neighbor 2.2.2.2 activate",
                ]
            )
        )
        state.issues = [
            Diagnostic(
                diagnostic_id="missing-neighbor",
                stage_detected="local",
                code="local.bgp.neighbor.missing",
                scope=DiagnosticScope(node="R1", neighbor="R2"),
                message="missing neighbor",
                repair_intent=RepairIntent(strategy="deterministic"),
            )
        ]
        runtime = build_runtime(
            state,
            strategy_selector=RepairStrategySelector(
                table={"local.bgp.neighbor.missing": ("deterministic", "test deterministic builder directly")}
            ),
        )

        patches = runtime.patching.generate_patches_per_node()

        self.assertEqual(patches, [])

    def test_topology_satisfied_session_does_not_fallback_to_llm(self):
        state = make_bgp_session_state(
            "\n".join(
                [
                    "hostname R1",
                    "router bgp 65001",
                    " neighbor 10.0.0.2 remote-as 65001",
                    " neighbor 10.0.0.2 update-source GigabitEthernet0/0",
                ]
            )
        )
        state.issues = [
            make_session_issue(
                "local.bgp.session.not_established",
                neighbor="R2",
                remote_ip="10.0.0.2",
                remote_as=65001,
            )
        ]
        planner = FakePatchPlanner(lambda *_args: self.fail("LLM planner should not be called for topology-satisfied sessions"))
        runtime = build_repair_runtime(
            state=state,
            syntax_verifier=BatfishSyntaxVerifier(backend=FakeBatfishBackend()),
            local_verifier=NoopVerifier(),
            global_verifier=NoopVerifier(),
            patch_planner=planner,
        )

        patches = runtime.patching.generate_patches_per_node()

        self.assertEqual(patches, [])
        self.assertEqual(planner.requests, [])
        self.assertTrue(runtime.context.last_deterministic_skip_details["session_topology_satisfied"])


if __name__ == "__main__":
    unittest.main()
