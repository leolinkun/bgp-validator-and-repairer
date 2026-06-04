from __future__ import annotations

import sys
import unittest
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[2]
SIMPLE_CASE = PROJECT_ROOT / "tests" / "fixtures" / "simple_case"
SRC_ROOT = PROJECT_ROOT / "src"
if str(SRC_ROOT) not in sys.path:
    sys.path.insert(0, str(SRC_ROOT))

from bgp_validator.generator.policy_generator import PolicyGenerator
from bgp_validator.io.case_loader import CaseLoader
from bgp_validator.langchain.runtime_factory import build_repair_runtime
from bgp_validator.models import ConfigPatch, Diagnostic, DiagnosticScope, PatchOperation, PipelineState, RepairIntent
from bgp_validator.planner.intent_checks import build_intent_checks
from bgp_validator.planner.intent_parser import IntentParser
from bgp_validator.planner.topology_planner import TopologyPlanner
from bgp_validator.repair_strategy import RepairStrategySelector
from bgp_validator.reporting.report_writer import ReportWriter
from bgp_validator.verifiers.batfish_syntax import BatfishSyntaxVerifier
from bgp_validator.verifiers.global_intent import GlobalIntentVerifier
from bgp_validator.verifiers.local_semantic import LocalSemanticVerifier
from tests.helpers.batfish import FakeBatfishBackend
from tests.helpers.fakes import FakePatchPlanner, FakeTextLLM


def issue_type(issue) -> str:
    aliases = {
        "internal.unresolved_batfish_row": "unresolved_batfish_issue",
        "global.bgp.origination.missing": "destination_origination_missing",
        "local.bgp.asn.local_mismatch": "wrong_as_number",
        "local.bgp.asn.remote_mismatch": "wrong_remote_as",
        "syntax.named_structure.missing_definition": "missing_named_structure",
        "syntax.named_structure.undefined_reference": "undefined_reference",
    }
    return aliases.get(issue.code, issue.code)


def issue_node(issue) -> str:
    return issue.scope.node


def issue_neighbor(issue) -> str | None:
    return issue.scope.neighbor


def issue_map(issue) -> dict:
    return issue.evidence


def issue_message(issue) -> str:
    return issue.message


def issue_suggested_fix(issue) -> str:
    return issue.evidence.get("suggested_fix", "")


def expected_router_bgp_replacement(context, issue) -> str:
    node = issue_node(issue)
    if node and node in context.state.topology_plan.as_map:
        return f"router bgp {context.state.topology_plan.as_map[node]}"
    return issue_suggested_fix(issue)


def make_issue(
    *,
    diagnostic_id: str,
    stage_detected: str,
    issue_type_name: str,
    node: str,
    question_name: str,
    source: str = "batfish",
    neighbor: str | None = None,
    structured_evidence: dict | None = None,
    evidence: str = "",
    suggested_fix: str = "",
) -> Diagnostic:
    mapping = {
        "unresolved_batfish_issue": "internal.unresolved_batfish_row",
        "wrong_as_number": "local.bgp.asn.local_mismatch",
        "wrong_remote_as": "local.bgp.asn.remote_mismatch",
        "missing_named_structure": "syntax.named_structure.missing_definition",
        "undefined_reference": "syntax.named_structure.undefined_reference",
        "destination_origination_missing": "global.bgp.origination.missing",
    }
    evidence_map = dict(structured_evidence or {})
    if suggested_fix:
        evidence_map["suggested_fix"] = suggested_fix
    return Diagnostic(
        diagnostic_id=diagnostic_id,
        stage_detected=stage_detected,
        code=mapping[issue_type_name],
        source=source,
        question_name=question_name,
        scope=DiagnosticScope(node=node, neighbor=neighbor),
        evidence=evidence_map,
        message=evidence,
        repair_intent=RepairIntent(strategy="llm"),
    )


class PatchConstraintTests(unittest.TestCase):
    def setUp(self):
        case = CaseLoader().load(SIMPLE_CASE)
        intents = IntentParser(llm=self._build_intent_llm()).parse(case.intent_text)
        case.intent_checks = build_intent_checks(intents)
        topology_plan = TopologyPlanner().build(case.topology)
        policy_plan = PolicyGenerator().generate(intents, topology_plan)
        self.state = PipelineState(
            case=case,
            intents=intents,
            topology_plan=topology_plan,
            policy_plan=policy_plan,
            configs=dict(case.configs),
        )
        self.runtime = build_repair_runtime(
            state=self.state,
            syntax_verifier=BatfishSyntaxVerifier(backend=FakeBatfishBackend()),
            local_verifier=LocalSemanticVerifier(),
            global_verifier=GlobalIntentVerifier(),
            patch_planner=FakePatchPlanner(self._plan_patch),
        )
        self.context = self.runtime.context

    @staticmethod
    def _build_intent_llm():
        return FakeTextLLM(
            lambda prompt: (
                '{"intents": [{"intent_id": "intent-1", "intent_type": "bgp_path_preference", '
                '"sources": ["R1"], "destinations": ["R4"], "preferred_paths": [["R1", "R2", "R4"]], '
                '"disfavored_paths": [["R1", "R3", "R4"]], "required_reachability": ["R1->R4"]}]}'
            )
        )

    @staticmethod
    def _insert_after_hostname(node: str, replacement: str) -> ConfigPatch:
        return ConfigPatch(
            target_nodes=[node],
            target_section="line",
            matched_issue_ids=["planned"],
            operations=[PatchOperation(op_type="insert_after", search=f"hostname {node}", replacement=replacement)],
            rationale="test planner",
            source_tool="fake_llm_patch_planner",
        )

    def _plan_patch(self, context, tracing, patch_support) -> ConfigPatch | None:
        for issue in context.state.issues:
            if issue_type(issue) == "unresolved_batfish_issue" or not issue_node(issue):
                continue
            if issue_type(issue) == "destination_origination_missing":
                missing_prefixes = issue_map(issue).get("normalized_row", {}).get("missing_prefixes", [])
                network_lines = [f" network {prefix}" for prefix in missing_prefixes]
                return ConfigPatch(
                    target_nodes=[issue_node(issue)],
                    target_section="router bgp",
                    matched_issue_ids=[issue.diagnostic_id],
                    operations=[
                        PatchOperation(
                            op_type="insert_after",
                            search=patch_support.find_router_bgp_line(issue_node(issue)),
                            replacement="\n".join(network_lines),
                        )
                    ],
                    rationale="test planner",
                    source_tool="fake_llm_patch_planner",
                )
            if issue_type(issue) == "wrong_as_number":
                return ConfigPatch(
                    target_nodes=[issue_node(issue)],
                    target_section="line",
                    matched_issue_ids=[issue.diagnostic_id],
                    operations=[
                        PatchOperation(
                            op_type="replace_line",
                            search=patch_support.find_router_bgp_line(issue_node(issue)) or issue_message(issue).strip(),
                            replacement=expected_router_bgp_replacement(context, issue),
                        )
                    ],
                    rationale="test planner",
                    source_tool="fake_llm_patch_planner",
                )
            if issue_type(issue) in {"missing_named_structure", "undefined_reference"}:
                target_type, structure_name = patch_support.resolve_named_structure_target(issue)
                if not target_type or not structure_name or patch_support.has_named_structure_definition(issue_node(issue), target_type, structure_name):
                    return None
                if target_type == "community-list":
                    replacement = f"!\nip community-list {structure_name} permit 100:0\n!"
                elif target_type == "route-map":
                    replacement = f"!\nroute-map {structure_name} permit 10\n!"
                elif target_type == "prefix-list":
                    replacement = f"!\nip prefix-list {structure_name} permit 0.0.0.0/0 le 32\n!"
                else:
                    replacement = f"!\nip as-path access-list {structure_name} permit .*\n!"
                return ConfigPatch(
                    target_nodes=[issue_node(issue)],
                    target_section=target_type,
                    matched_issue_ids=[issue.diagnostic_id],
                    operations=[
                        PatchOperation(
                            op_type="insert_after",
                            search=f"hostname {issue_node(issue)}",
                            replacement=replacement,
                        )
                    ],
                    rationale="test planner",
                    source_tool="fake_llm_patch_planner",
                )
        return None

    def test_local_patch_only_changes_target_node(self):
        self.state.stage = "local"
        self.state.configs["R1"] = self.state.configs["R1"].replace("router bgp 65001", "router bgp 65111")
        self.runtime.verification.run_local_verifier()
        patch = self.runtime.patching.generate_patch()
        self.assertEqual(patch["target_nodes"], ["R1"])
        result = self.runtime.patching.apply_patch()
        self.assertTrue(result["applied"])
        diff = self.runtime.tracing.diff_configs()
        self.assertEqual(list(diff.keys()), ["R1"])
        self.assertIn("router bgp 65001", self.state.configs["R1"])

    def test_minimal_patch_validator_rejects_multi_node_patch(self):
        patch = ConfigPatch(
            target_nodes=["R1", "R2"],
            target_section="bgp",
            matched_issue_ids=["x"],
            operations=[PatchOperation(op_type="replace_line", search="a", replacement="b")],
            rationale="bad patch",
            source_tool="test",
        )
        valid, _ = self.runtime.patch_validator.validate_minimal_patch(patch)
        self.assertFalse(valid)

    def test_apply_patch_rejects_unknown_target_node(self):
        self.context.last_patch = ConfigPatch(
            target_nodes=["unknown"],
            target_section="bgp",
            matched_issue_ids=["x"],
            operations=[PatchOperation(op_type="replace_line", search="a", replacement="b")],
            rationale="bad target",
            source_tool="test",
        )
        result = self.runtime.patching.apply_patch()
        self.assertFalse(result["applied"])
        self.assertIn("unknown nodes", result["reason"])

    def test_insert_after_supports_multiline_search_block(self):
        original = "\n".join(
            [
                "hostname PeerSydney2",
                "router bgp 10010",
                " no synchronization",
                " neighbor 10.0.0.16 route-map Export_PeerSydney2 out",
            ]
        )
        search = "\n".join(
            [
                "router bgp 10010",
                " no synchronization",
                " neighbor 10.0.0.16 route-map Export_PeerSydney2 out",
            ]
        )
        updated, changed = self.runtime.patch_applier.apply_operation(
            original,
            PatchOperation(
                op_type="insert_after",
                search=search,
                replacement="!\nroute-map Export_PeerSydney2 permit 10\n!",
            ),
        )
        self.assertTrue(changed)
        self.assertIn(
            "neighbor 10.0.0.16 route-map Export_PeerSydney2 out\n!\nroute-map Export_PeerSydney2 permit 10\n!",
            updated,
        )

    def test_insert_after_preserves_single_line_anchor_behavior(self):
        original = "\n".join(
            [
                "hostname R1",
                "router bgp 65001",
                " network 1.1.1.0 mask 255.255.255.0",
            ]
        )
        updated, changed = self.runtime.patch_applier.apply_operation(
            original,
            PatchOperation(
                op_type="insert_after",
                search="hostname R1",
                replacement="!\nip prefix-list TEST permit 0.0.0.0/0 le 32\n!",
            ),
        )
        self.assertTrue(changed)
        self.assertEqual(
            updated.splitlines()[:4],
            [
                "hostname R1",
                "!",
                "ip prefix-list TEST permit 0.0.0.0/0 le 32",
                "!",
            ],
        )

    def test_unresolved_issue_does_not_generate_patch(self):
        self.state.issues = [
            make_issue(
                diagnostic_id="syntax-x",
                stage_detected="syntax",
                issue_type_name="unresolved_batfish_issue",
                node="",
                question_name="undefinedReferences",
                structured_evidence={},
                evidence="unresolved",
                suggested_fix="inspect",
            )
        ]
        patch = self.runtime.patching.generate_patch()
        self.assertEqual(patch, {})

    def test_wrong_as_number_patch_targets_router_bgp_line(self):
        self.state.stage = "local"
        self.runtime.context.strategy_selector = RepairStrategySelector(disable_deterministic=True)
        self.state.issues = [
            make_issue(
                diagnostic_id="local-asn-r1",
                stage_detected="local",
                issue_type_name="wrong_as_number",
                node="R1",
                question_name="bgpProcessConfiguration",
                structured_evidence={"normalized_row": {"local_as": ""}},
                evidence="expected AS 65001, got ",
                suggested_fix="router bgp 65001",
            )
        ]
        patch = self.runtime.patching.generate_patch()
        self.assertEqual(patch["target_nodes"], ["R1"])
        self.assertEqual(patch["operations"][0]["search"], "router bgp 65001")

    def test_missing_named_structure_community_list_generates_community_list_patch(self):
        self.state.stage = "local"
        self.state.issues = [
            make_issue(
                diagnostic_id="local-comm-list-r1",
                stage_detected="local",
                issue_type_name="missing_named_structure",
                node="R1",
                question_name="referencedStructures",
                structured_evidence={
                    "normalized_row": {
                        "structure_type": "community-list",
                        "structure_name": "2",
                        "usage": "route-map match community-list",
                    }
                },
                evidence="2, route-map match community-list",
                suggested_fix="Define structure 2",
            )
        ]
        patch = self.runtime.patching.generate_patch()
        self.assertEqual(patch["target_section"], "community-list")
        self.assertEqual(patch["target_nodes"], ["R1"])
        self.assertIn("ip community-list 2 permit 100:0", patch["operations"][0]["replacement"])

    def test_missing_named_structure_expanded_community_list_uses_contains_match(self):
        self.state.stage = "local"
        self.state.issues = [
            make_issue(
                diagnostic_id="local-expanded-comm-list-r1",
                stage_detected="local",
                issue_type_name="missing_named_structure",
                node="R1",
                question_name="referencedStructures",
                structured_evidence={
                    "normalized_row": {
                        "structure_type": "expanded community-list",
                        "structure_name": "2",
                        "usage": "route-map match community-list",
                    }
                },
                evidence="2, route-map match community-list",
                suggested_fix="Define structure 2",
            )
        ]
        patch = self.runtime.patching.generate_patch()
        self.assertEqual(patch["target_section"], "community-list")
        self.assertIn("ip community-list 2 permit 100:0", patch["operations"][0]["replacement"])

    def test_missing_named_structure_uses_usage_fallback_only_when_type_missing(self):
        self.state.stage = "local"
        self.state.issues = [
            make_issue(
                diagnostic_id="local-comm-list-fallback-r1",
                stage_detected="local",
                issue_type_name="missing_named_structure",
                node="R1",
                question_name="referencedStructures",
                structured_evidence={
                    "normalized_row": {
                        "structure_type": "",
                        "structure_name": "2",
                        "usage": "route-map match community-list",
                    }
                },
                evidence="2, route-map match community-list",
                suggested_fix="Define structure 2",
            )
        ]
        patch = self.runtime.patching.generate_patch()
        self.assertEqual(patch["target_section"], "community-list")
        self.assertIn("ip community-list 2 permit 100:0", patch["operations"][0]["replacement"])

    def test_numeric_route_map_name_is_not_misclassified_as_community_list(self):
        self.state.stage = "local"
        self.state.issues = [
            make_issue(
                diagnostic_id="local-route-map-100-r1",
                stage_detected="local",
                issue_type_name="missing_named_structure",
                node="R1",
                question_name="referencedStructures",
                structured_evidence={
                    "normalized_row": {
                        "structure_type": "route-map",
                        "structure_name": "100",
                        "usage": "bgp inbound route-map",
                    }
                },
                evidence="100, bgp inbound route-map",
                suggested_fix="Define structure 100",
            )
        ]
        patch = self.runtime.patching.generate_patch()
        self.assertEqual(patch["target_section"], "route-map")
        self.assertIn("route-map 100 permit 10", patch["operations"][0]["replacement"])

    def test_existing_community_list_definition_skips_patch_even_with_spacing_variants(self):
        self.state.stage = "local"
        self.state.configs["R1"] = "hostname R1\n ip community-list 2   deny 200:0\n!\nrouter bgp 65001\n"
        self.state.issues = [
            make_issue(
                diagnostic_id="local-existing-comm-list-r1",
                stage_detected="local",
                issue_type_name="missing_named_structure",
                node="R1",
                question_name="referencedStructures",
                structured_evidence={
                    "normalized_row": {
                        "structure_type": "standard community-list",
                        "structure_name": "2",
                        "usage": "route-map match community-list",
                    }
                },
                evidence="2, route-map match community-list",
                suggested_fix="Define structure 2",
            )
        ]
        patch = self.runtime.patching.generate_patch()
        self.assertEqual(patch, {})

    def test_existing_named_standard_community_list_definition_skips_patch(self):
        self.state.stage = "local"
        self.state.configs["R1"] = "hostname R1\n ip community-list standard MYLIST permit 100:0\n!\nrouter bgp 65001\n"
        self.state.issues = [
            make_issue(
                diagnostic_id="local-existing-named-comm-list-r1",
                stage_detected="local",
                issue_type_name="missing_named_structure",
                node="R1",
                question_name="referencedStructures",
                structured_evidence={
                    "normalized_row": {
                        "structure_type": "community-list",
                        "structure_name": "MYLIST",
                        "usage": "route-map match community-list",
                    }
                },
                evidence="MYLIST, route-map match community-list",
                suggested_fix="Define structure MYLIST",
            )
        ]
        patch = self.runtime.patching.generate_patch()
        self.assertEqual(patch, {})

    def test_existing_route_map_definition_skips_patch(self):
        self.state.stage = "local"
        self.state.configs["R1"] = "hostname R1\nroute-map RM_IN_R2 permit 20\n!\nrouter bgp 65001\n"
        self.state.issues = [
            make_issue(
                diagnostic_id="local-existing-route-map-r1",
                stage_detected="local",
                issue_type_name="undefined_reference",
                node="R1",
                question_name="undefinedReferences",
                structured_evidence={
                    "normalized_row": {
                        "structure_type": "route-map",
                        "structure_name": "RM_IN_R2",
                        "usage": "bgp inbound route-map",
                    }
                },
                evidence="RM_IN_R2, bgp inbound route-map",
                suggested_fix="Inspect structure reference RM_IN_R2",
            )
        ]
        patch = self.runtime.patching.generate_patch()
        self.assertEqual(patch, {})

    def test_missing_bgp_route_maps_insert_before_router_bgp_block(self):
        self.state.stage = "local"
        self.state.configs["R1"] = "\n".join(
            [
                "!",
                "hostname R1",
                "!",
                "router bgp 65001",
                " network 128.0.0.0 mask 255.255.255.0",
                " neighbor 10.0.0.2 route-map RM_IN_R2 in",
                " neighbor 10.0.0.2 route-map RM_OUT_R2 out",
            ]
        )
        self.state.issues = [
            make_issue(
                diagnostic_id="local-missing-rm-in-r1",
                stage_detected="local",
                issue_type_name="undefined_reference",
                node="R1",
                question_name="undefinedReferences",
                structured_evidence={
                    "normalized_row": {
                        "structure_type": "route-map",
                        "structure_name": "RM_IN_R2",
                        "usage": "bgp inbound route-map",
                    }
                },
                evidence="RM_IN_R2, bgp inbound route-map",
            ),
            make_issue(
                diagnostic_id="local-missing-rm-out-r1",
                stage_detected="local",
                issue_type_name="undefined_reference",
                node="R1",
                question_name="undefinedReferences",
                structured_evidence={
                    "normalized_row": {
                        "structure_type": "route-map",
                        "structure_name": "RM_OUT_R2",
                        "usage": "bgp outbound route-map",
                    }
                },
                evidence="RM_OUT_R2, bgp outbound route-map",
            ),
        ]

        patch = self.runtime.patching.generate_patch()

        self.assertEqual(patch["target_section"], "route-map")
        self.assertEqual(patch["operations"][0]["search"], "hostname R1")
        self.assertIn("route-map RM_IN_R2 permit 10", patch["operations"][0]["replacement"])
        self.assertIn("route-map RM_OUT_R2 permit 10", patch["operations"][0]["replacement"])

    def test_remote_as_repair_restores_bgp_subcommand_indentation(self):
        self.state.stage = "local"
        self.state.configs["R1"] = "\n".join(
            [
                "hostname R1",
                "!",
                "router bgp 65001",
                "neighbor 10.0.12.2 remote-as 65009",
                " neighbor 10.0.12.2 send-community",
            ]
        )
        self.state.issues = [
            make_issue(
                diagnostic_id="local-r1-remote-as-r2",
                stage_detected="local",
                issue_type_name="wrong_remote_as",
                node="R1",
                neighbor="R2",
                question_name="fallback_bgp_check",
                structured_evidence={"neighbor_ip": "10.0.12.2", "actual": "neighbor 10.0.12.2 remote-as 65009"},
                evidence="neighbor 10.0.12.2 remote-as 65009",
            )
        ]

        patch = self.runtime.patching.generate_patch()

        self.assertEqual(patch["target_section"], "bgp_neighbor")
        self.assertEqual(patch["operations"][0]["search"], "neighbor 10.0.12.2 remote-as 65009")
        self.assertEqual(patch["operations"][0]["replacement"], " neighbor 10.0.12.2 remote-as 65002")

    def test_local_as_repair_uses_topology_ground_truth(self):
        self.state.stage = "local"
        self.state.configs["R2"] = "\n".join(
            [
                "hostname R2",
                "!",
                "router bgp 65009",
                " neighbor 10.0.0.1 remote-as 65001",
            ]
        )
        self.state.issues = [
            make_issue(
                diagnostic_id="local-r2-asn",
                stage_detected="local",
                issue_type_name="wrong_as_number",
                node="R2",
                question_name="fallback_bgp_check",
                structured_evidence={"actual_asn": 65009},
                evidence="router bgp 65009",
            )
        ]

        patch = self.runtime.patching.generate_patch()

        self.assertEqual(patch["target_section"], "router_bgp")
        self.assertEqual(patch["operations"][0]["search"], "router bgp 65009")
        self.assertEqual(patch["operations"][0]["replacement"], "router bgp 65002")

    def test_missing_named_structure_prefix_list_generates_prefix_list_patch(self):
        self.state.stage = "local"
        self.state.issues = [
            make_issue(
                diagnostic_id="local-prefix-list-r1",
                stage_detected="local",
                issue_type_name="missing_named_structure",
                node="R1",
                question_name="referencedStructures",
                structured_evidence={
                    "normalized_row": {
                        "structure_type": "prefix-list",
                        "structure_name": "PL-IN",
                        "usage": "match ip address prefix-list",
                    }
                },
                evidence="PL-IN, match ip address prefix-list",
                suggested_fix="Define structure PL-IN",
            )
        ]
        patch = self.runtime.patching.generate_patch()
        self.assertEqual(patch["target_section"], "prefix-list")
        self.assertIn("ip prefix-list PL-IN permit 0.0.0.0/0 le 32", patch["operations"][0]["replacement"])

    def test_missing_named_structure_as_path_generates_as_path_patch(self):
        self.state.stage = "local"
        self.state.issues = [
            make_issue(
                diagnostic_id="local-as-path-r1",
                stage_detected="local",
                issue_type_name="missing_named_structure",
                node="R1",
                question_name="referencedStructures",
                structured_evidence={
                    "normalized_row": {
                        "structure_type": "as-path access-list",
                        "structure_name": "ASP1",
                        "usage": "route-map match as-path access-list",
                    }
                },
                evidence="ASP1, route-map match as-path access-list",
                suggested_fix="Define structure ASP1",
            )
        ]
        patch = self.runtime.patching.generate_patch()
        self.assertEqual(patch["target_section"], "as-path access-list")
        self.assertIn("ip as-path access-list ASP1 permit .*", patch["operations"][0]["replacement"])

    def test_unresolved_named_structure_type_does_not_generate_patch(self):
        self.state.stage = "local"
        self.state.issues = [
            make_issue(
                diagnostic_id="local-unknown-structure-r1",
                stage_detected="local",
                issue_type_name="missing_named_structure",
                node="R1",
                question_name="referencedStructures",
                structured_evidence={
                    "normalized_row": {
                        "structure_type": "",
                        "structure_name": "2",
                        "usage": "some unsupported context",
                    }
                },
                evidence="2, unsupported context",
                suggested_fix="Define structure 2",
            )
        ]
        patch = self.runtime.patching.generate_patch()
        self.assertEqual(patch, {})

    def test_global_destination_origination_patch_targets_destination_router_bgp(self):
        self.state.stage = "global"
        self.state.issues = [
            make_issue(
                diagnostic_id="global-missing-origination-r4",
                stage_detected="global",
                issue_type_name="destination_origination_missing",
                node="R4",
                question_name="routes_or_bgp_rib",
                structured_evidence={
                    "normalized_row": {
                        "source": "R1",
                        "destination": "R4",
                        "missing_prefixes": ["172.16.4.0/24"],
                        "preferred_path": ["R1", "R2", "R4"],
                    }
                },
                evidence="Destination R4 owns prefixes but is not originating them into BGP",
                suggested_fix="Advertise destination prefixes for R4",
            )
        ]
        patch = self.runtime.patching.generate_patch()
        self.assertEqual(patch["target_nodes"], ["R4"])
        self.assertEqual(patch["target_section"], "router bgp")
        self.assertIn("network 172.16.4.0/24", patch["operations"][0]["replacement"])
        self.assertEqual(self.context.last_patch.source_tool, "deterministic_destination_origination_builder")
        self.assertEqual(self.context.patch_planner.requests, [])

    def test_global_destination_origination_patch_rejects_non_bgp_policy_changes(self):
        self.state.stage = "global"
        self.state.issues = [
            make_issue(
                diagnostic_id="global-missing-origination-r4",
                stage_detected="global",
                issue_type_name="destination_origination_missing",
                node="R4",
                question_name="routes_or_bgp_rib",
                structured_evidence={"normalized_row": {"missing_prefixes": ["172.16.4.0/24"]}},
                evidence="Destination R4 owns prefixes but is not originating them into BGP",
                suggested_fix="Advertise destination prefixes for R4",
            )
        ]
        self.context.last_patch = ConfigPatch(
            target_nodes=["R2"],
            target_section="route-map",
            matched_issue_ids=["global-missing-origination-r4"],
            operations=[PatchOperation(op_type="insert_after", search="hostname R2", replacement="route-map RM permit 10")],
            rationale="bad patch",
            source_tool="test",
        )
        result = self.runtime.patching.apply_patch()
        self.assertFalse(result["applied"])
        self.assertIn("destination node only", result["reason"])

    def test_global_destination_origination_patch_normalizes_router_bgp_asn_target_section(self):
        self.state.stage = "global"
        self.state.issues = [
            make_issue(
                diagnostic_id="global-missing-origination-r4",
                stage_detected="global",
                issue_type_name="destination_origination_missing",
                node="R4",
                question_name="routes_or_bgp_rib",
                structured_evidence={"normalized_row": {"missing_prefixes": ["172.16.4.0/24"]}},
                evidence="Destination R4 owns prefixes but is not originating them into BGP",
                suggested_fix="Advertise destination prefixes for R4",
            )
        ]
        self.context.last_patch = ConfigPatch(
            target_nodes=["R4"],
            target_section="router bgp 65004",
            matched_issue_ids=["global-missing-origination-r4"],
            operations=[
                PatchOperation(
                    op_type="insert_after",
                    search="router bgp 65004",
                    replacement=" network 172.16.4.0/24",
                )
            ],
            rationale="normalize target section",
            source_tool="test",
        )

        result = self.runtime.patching.apply_patch()

        self.assertTrue(result["applied"])
        self.assertEqual(self.context.last_patch.target_section, "router bgp")
        self.assertIn(" network 172.16.4.0/24", self.state.configs["R4"])


if __name__ == "__main__":
    unittest.main()
