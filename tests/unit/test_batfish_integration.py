from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path

from pybatfish.datamodel.primitives import FileLines

PROJECT_ROOT = Path(__file__).resolve().parents[2]
SIMPLE_CASE = PROJECT_ROOT / "tests" / "fixtures" / "simple_case"
SRC_ROOT = PROJECT_ROOT / "src"
if str(SRC_ROOT) not in sys.path:
    sys.path.insert(0, str(SRC_ROOT))

from bgp_validator.generator.policy_generator import PolicyGenerator
from bgp_validator.io.case_loader import CaseLoader
from bgp_validator.langchain.runtime_factory import build_repair_runtime
from bgp_validator.models import BatfishFactBundle, BatfishSnapshotContext, NeighborPlan, PipelineState
from bgp_validator.planner.intent_checks import build_intent_checks
from bgp_validator.planner.intent_parser import IntentParser
from bgp_validator.planner.topology_planner import TopologyPlanner
from bgp_validator.verifiers.batfish_syntax import (
    BatfishConnectionError,
    BatfishQueryError,
    BatfishSyntaxVerifier,
    DefaultBatfishBackend,
)
from bgp_validator.verifiers.global_intent import GlobalIntentVerifier
from bgp_validator.verifiers.local_semantic import LocalSemanticVerifier
from tests.helpers.batfish import FakeBatfishBackend
from tests.helpers.fakes import FakeTextLLM


def issue_code(issue) -> str:
    return issue.code


def issue_stage(issue) -> str:
    return issue.stage_detected


def issue_node(issue) -> str:
    return issue.scope.node


def issue_evidence(issue) -> dict:
    return issue.evidence


def issue_message(issue) -> str:
    return issue.message


class BatfishIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.case = CaseLoader().load(SIMPLE_CASE)
        self.intents = IntentParser(llm=self._build_intent_llm()).parse(self.case.intent_text)
        self.case.intent_checks = build_intent_checks(self.intents)
        self.topology_plan = TopologyPlanner().build(self.case.topology)
        self.policy_plan = PolicyGenerator().generate(self.intents, self.topology_plan)
        self.configs = dict(self.case.configs)

    @staticmethod
    def _build_intent_llm():
        return FakeTextLLM(
            lambda prompt: (
                '{"intents": [{"intent_id": "intent-1", "intent_type": "bgp_path_preference", '
                '"sources": ["R1"], "destinations": ["R4"], "preferred_paths": [["R1", "R2", "R4"]], '
                '"disfavored_paths": [["R1", "R3", "R4"]], "required_reachability": ["R1->R4"]}]}'
            )
        )

    def _build_runtime(self, state: PipelineState, backend, local_verifier=None, global_verifier=None, run_dir=None):
        return build_repair_runtime(
            state=state,
            syntax_verifier=BatfishSyntaxVerifier(backend=backend),
            local_verifier=local_verifier or LocalSemanticVerifier(),
            global_verifier=global_verifier or GlobalIntentVerifier(),
            run_dir=run_dir,
        )

    def test_batfish_parse_and_reference_issues_are_structured(self):
        backend = FakeBatfishBackend(
            rows_by_question={
                "fileParseStatus": [
                    {"File_Name": "configs/R1.cfg", "Status": "FAILED", "Details": "parse failed"},
                ],
                "parseWarning": [
                    {"Filename": "configs/R1.cfg", "Line": 7, "Comment": "bad line"},
                ],
                "undefinedReferences": [
                    {"Node": "R1", "Structure_Name": "RM_IN_R2", "Usage": "route-map"},
                ],
            }
        )
        verifier = BatfishSyntaxVerifier(backend=backend)
        issues, snapshot = verifier.verify(self.configs, run_dir=PROJECT_ROOT / "runs" / "test-batfish")
        self.assertTrue(snapshot.initialized)
        self.assertEqual(len(issues), 2)
        self.assertTrue(all(issue.source == "batfish" for issue in issues))
        self.assertEqual(issues[0].question_name, "fileParseStatus")
        self.assertEqual(issues[1].question_name, "undefinedReferences")
        self.assertEqual(issue_stage(issues[1]), "syntax")
        self.assertIn("raw_row", issue_evidence(issues[0]))
        self.assertIn("normalized_row", issue_evidence(issues[0]))
        self.assertEqual(issue_evidence(issues[0])["warning_lines"], [7])
        self.assertEqual(issue_evidence(issues[0])["warning_texts"], ["bad line"])

    def test_batfish_unresolved_rows_do_not_create_unknown_nodes(self):
        backend = FakeBatfishBackend(
            rows_by_question={
                "undefinedReferences": [
                    {"Structure_Name": "RM_IN_R2", "Usage": "route-map"},
                ],
            }
        )
        verifier = BatfishSyntaxVerifier(backend=backend)
        snapshot = backend.init_snapshot(PROJECT_ROOT / "runs" / "test-batfish", "snapshot")
        issues = verifier.run_reference_checks(snapshot)
        self.assertEqual(len(issues), 1)
        self.assertEqual(issue_code(issues[0]), "internal.unresolved_batfish_row")
        self.assertEqual(issue_node(issues[0]), "")

    def test_reference_semantics_and_warning_filtering(self):
        backend = FakeBatfishBackend(
            rows_by_question={
                "fileParseStatus": [
                    {"File_Name": "configs/R1.cfg", "Status": "FAILED", "Details": "parse failed"},
                ],
                "parseWarning": [
                    {"Filename": "configs/R1.cfg", "Line": 9, "Comment": "This feature is not currently supported"},
                ],
                "referencedStructures": [
                    {"Node": "R1", "Structure_Type": "route-map", "Structure_Name": "RM_MISSING", "Usage": "route-map"},
                ],
                "definedStructures": [],
                "unusedStructures": [
                    {"Node": "R1", "Structure_Type": "route-map", "Structure_Name": "UNUSED_POLICY", "Usage": "route-map"},
                    {"Node": "R1", "Structure_Type": "routing-policy", "Structure_Name": "default", "Usage": "routing-policy"},
                ],
            }
        )
        verifier = BatfishSyntaxVerifier(backend=backend)
        issues, _ = verifier.verify(self.configs, run_dir=PROJECT_ROOT / "runs" / "test-batfish")
        self.assertTrue(any(issue_code(issue) == "syntax.named_structure.missing_definition" for issue in issues))
        self.assertTrue(any(issue_code(issue) == "syntax.named_structure.unused_definition" for issue in issues))
        self.assertFalse(any(issue_message(issue) == "default" for issue in issues))
        parse_issue = next(issue for issue in issues if issue.question_name == "fileParseStatus")
        self.assertEqual(issue_evidence(parse_issue)["warnings"], [])

    def test_reference_rows_with_source_lines_resolve_to_canonical_node(self):
        backend = FakeBatfishBackend(
            rows_by_question={
                "undefinedReferences": [
                    {
                        "Node": "r1",
                        "Struct_Type": "route-map",
                        "Structure_Name": "RM_MISSING",
                        "Usage": "route-map",
                        "Source_Lines": FileLines(filename="configs/R1.cfg", lines=[27]),
                    }
                ],
            }
        )
        verifier = BatfishSyntaxVerifier(backend=backend)
        issues, _ = verifier.verify(self.configs, run_dir=PROJECT_ROOT / "runs" / "test-batfish")
        self.assertEqual(len(issues), 1)
        self.assertEqual(issue_code(issues[0]), "syntax.named_structure.undefined_reference")
        self.assertEqual(issue_node(issues[0]), "R1")

    def test_normal_reference_rows_do_not_create_unresolved_or_missing_issues(self):
        backend = FakeBatfishBackend(
            rows_by_question={
                "referencedStructures": [
                    {
                        "Structure_Type": "bgp neighbor",
                        "Structure_Name": "10.0.12.2 (VRF default)",
                        "Context": "bgp neighbor self ref",
                        "Source_Lines": FileLines(filename="configs/R1.cfg", lines=[25, 26, 27]),
                    },
                    {
                        "Structure_Type": "interface",
                        "Structure_Name": "GigabitEthernet0/0",
                        "Context": "interface",
                        "Source_Lines": FileLines(filename="configs/R1.cfg", lines=[7]),
                    },
                    {
                        "Structure_Type": "route-map-clause",
                        "Structure_Name": "RM_IN_R2 10",
                        "Context": "route-map clause",
                        "Source_Lines": FileLines(filename="configs/R1.cfg", lines=[16]),
                    },
                    {
                        "Structure_Type": "route-map",
                        "Structure_Name": "RM_IN_R2",
                        "Context": "bgp inbound route-map",
                        "Source_Lines": FileLines(filename="configs/R1.cfg", lines=[27]),
                    },
                ],
                "definedStructures": [
                    {"Node": "r1", "Structure_Type": "Routing_Policy", "Structure_Name": "RM_IN_R2", "Usage": "route-map"},
                    {"Node": "r1", "Structure_Type": "routing-policy", "Structure_Name": "default", "Usage": "routing-policy"},
                ],
                "unusedStructures": [],
            }
        )
        verifier = BatfishSyntaxVerifier(backend=backend)
        issues, _ = verifier.verify(self.configs, run_dir=PROJECT_ROOT / "runs" / "test-batfish")
        self.assertFalse(any(issue_code(issue) == "internal.unresolved_batfish_row" for issue in issues))
        self.assertFalse(any(issue_code(issue) == "syntax.named_structure.missing_definition" for issue in issues))
        self.assertFalse(any(issue_code(issue) == "syntax.named_structure.unused_definition" for issue in issues))

    def test_defined_structures_match_community_list_variants(self):
        backend = FakeBatfishBackend(
            rows_by_question={
                "referencedStructures": [
                    {
                        "Structure_Type": "community-list",
                        "Structure_Name": "C1",
                        "Context": "route-map match community-list",
                        "Source_Lines": FileLines(filename="configs/R1.cfg", lines=[16]),
                    },
                    {
                        "Structure_Type": "community-list",
                        "Structure_Name": "C2",
                        "Context": "route-map match community-list",
                        "Source_Lines": FileLines(filename="configs/R2.cfg", lines=[16]),
                    },
                ],
                "definedStructures": [
                    {"Node": "R1", "Structure_Type": "standard community-list", "Structure_Name": "C1"},
                    {"Node": "R2", "Structure_Type": "expanded community-list", "Structure_Name": "C2"},
                ],
                "unusedStructures": [],
            }
        )
        verifier = BatfishSyntaxVerifier(backend=backend)
        issues, _ = verifier.verify(self.configs, run_dir=PROJECT_ROOT / "runs" / "test-batfish")
        self.assertFalse(any(issue_code(issue) == "syntax.named_structure.missing_definition" for issue in issues))

    def test_same_name_different_structure_types_do_not_collide(self):
        backend = FakeBatfishBackend(
            rows_by_question={
                "referencedStructures": [
                    {"Node": "R1", "Structure_Type": "community-list", "Structure_Name": "2", "Usage": "route-map match community-list"},
                ],
                "definedStructures": [
                    {"Node": "R1", "Structure_Type": "route-map", "Structure_Name": "2", "Usage": "route-map"},
                ],
                "unusedStructures": [],
            }
        )
        verifier = BatfishSyntaxVerifier(backend=backend)
        issues, _ = verifier.verify(self.configs, run_dir=PROJECT_ROOT / "runs" / "test-batfish")
        self.assertTrue(any(issue_code(issue) == "syntax.named_structure.missing_definition" for issue in issues))

    def test_defined_structures_query_failure_returns_blocking_issue_without_missing_structure(self):
        backend = FakeBatfishBackend(
            rows_by_question={
                "undefinedReferences": [],
                "referencedStructures": [
                    {"Node": "R1", "Structure_Type": "community-list", "Structure_Name": "2", "Usage": "route-map match community-list"},
                ],
            },
            query_errors={"definedStructures": RuntimeError("defined query failed")},
            available_questions=[],
        )
        verifier = BatfishSyntaxVerifier(backend=backend)
        snapshot = backend.init_snapshot(PROJECT_ROOT / "runs" / "test-batfish", "snapshot")
        with self.assertRaisesRegex(BatfishQueryError, "definedStructures"):
            verifier.run_reference_checks(snapshot)
        self.assertEqual(verifier.get_recorded_question_rows()["definedStructures"], [])

    def test_unused_structures_query_failure_returns_blocking_issue_without_unused_structure(self):
        backend = FakeBatfishBackend(
            rows_by_question={
                "undefinedReferences": [],
                "referencedStructures": [],
                "definedStructures": [],
            },
            query_errors={"unusedStructures": RuntimeError("unused query failed")},
            available_questions=["undefinedReferences", "referencedStructures", "definedStructures", "unusedStructures"],
        )
        verifier = BatfishSyntaxVerifier(backend=backend)
        snapshot = backend.init_snapshot(PROJECT_ROOT / "runs" / "test-batfish", "snapshot")
        with self.assertRaisesRegex(BatfishQueryError, "unusedStructures"):
            verifier.run_reference_checks(snapshot)

    def test_runtime_run_syntax_verifier_records_batfish_question_rows(self):
        backend = FakeBatfishBackend(
            rows_by_question={
                "fileParseStatus": [
                    {"File_Name": "configs/R1.cfg", "Status": "PASSED", "Details": ""},
                ],
                "parseWarning": [],
                "referencedStructures": [
                    {
                        "Structure_Type": "route-map",
                        "Structure_Name": "RM_IN_R2",
                        "Context": "bgp inbound route-map",
                        "Source_Lines": FileLines(filename="configs/R1.cfg", lines=[27]),
                    },
                ],
                "definedStructures": [
                    {"Node": "R1", "Structure_Type": "route-map", "Structure_Name": "RM_IN_R2", "Usage": "route-map"},
                ],
                "unusedStructures": [],
            }
        )
        state = PipelineState(
            case=self.case,
            intents=self.intents,
            topology_plan=self.topology_plan,
            policy_plan=self.policy_plan,
            configs=dict(self.configs),
        )
        runtime = self._build_runtime(state, backend, run_dir=PROJECT_ROOT / "runs" / "test-batfish")

        issues = runtime.verification.run_syntax_verifier()
        self.assertEqual(issues, [])
        self.assertIn("fileParseStatus", state.batfish_question_rows)
        self.assertNotIn("referencedStructures", state.batfish_question_rows)
        self.assertNotIn("definedStructures", state.batfish_question_rows)
        self.assertNotIn("unusedStructures", state.batfish_question_rows)

    def test_runtime_run_local_verifier_relabels_reference_issues_to_local(self):
        backend = FakeBatfishBackend(
            rows_by_question={
                "interfaceProperties": [],
                "bgpProcessConfiguration": [],
                "bgpPeerConfiguration": [],
                "bgpSessionCompatibility": [],
                "bgpSessionStatus": [],
                "bgpRib": [],
                "routes": [],
                "undefinedReferences": [
                    {
                        "Node": "R1",
                        "Struct_Type": "route-map",
                        "Structure_Name": "RM_IN_R2",
                        "Usage": "route-map",
                    }
                ],
            }
        )
        state = PipelineState(
            case=self.case,
            intents=self.intents,
            topology_plan=self.topology_plan,
            policy_plan=self.policy_plan,
            configs=dict(self.configs),
        )
        syntax_verifier = BatfishSyntaxVerifier(backend=backend)
        runtime = build_repair_runtime(
            state=state,
            syntax_verifier=syntax_verifier,
            local_verifier=LocalSemanticVerifier(),
            global_verifier=GlobalIntentVerifier(),
            run_dir=PROJECT_ROOT / "runs" / "test-batfish",
        )

        runtime.verification.init_batfish_snapshot()
        original_reference_issue = syntax_verifier.run_reference_checks(state.batfish_snapshot_context)[0]
        self.assertEqual(original_reference_issue.stage_detected, "syntax")

        issues = runtime.verification.run_local_verifier()
        self.assertEqual(len(issues), 1)
        self.assertEqual(issues[0]["code"], "syntax.named_structure.undefined_reference")
        self.assertEqual(issues[0]["stage_detected"], "local")
        self.assertEqual(original_reference_issue.stage_detected, "syntax")
        self.assertIn("undefinedReferences", state.batfish_question_rows)

    def test_batfish_rows_are_json_safe_for_reporting(self):
        backend = FakeBatfishBackend(
            rows_by_question={
                "fileParseStatus": [
                    {
                        "File_Name": "configs/R1.cfg",
                        "Status": "FAILED",
                        "Details": "parse failed",
                        "Source_Lines": FileLines(filename="configs/R1.cfg", lines=[7]),
                    },
                ],
                "parseWarning": [
                    {
                        "Filename": "configs/R1.cfg",
                        "Line": 7,
                        "Comment": "bad line",
                        "Source_Lines": FileLines(filename="configs/R1.cfg", lines=[7]),
                    },
                ],
            }
        )
        verifier = BatfishSyntaxVerifier(backend=backend)
        issues, snapshot = verifier.verify(self.configs, run_dir=PROJECT_ROOT / "runs" / "test-batfish")
        fact_bundle = verifier.collect_fact_bundle(snapshot)
        question_rows = verifier.get_recorded_question_rows()

        json.dumps([issue.model_dump(mode="json") for issue in issues], ensure_ascii=False)
        json.dumps(fact_bundle.model_dump(mode="json"), ensure_ascii=False)
        json.dumps(question_rows, ensure_ascii=False)

        parse_issue = next(issue for issue in issues if issue.question_name == "fileParseStatus")
        self.assertEqual(issue_evidence(parse_issue)["raw_row"]["Source_Lines"]["_type"], "FileLines")

    def test_default_backend_prefers_raw_answer_rows_over_dataframe_objects(self):
        class InterfaceObject:
            hostname = "wrong"
            interface = "Wrong0"

        class FakeFrame:
            def to_dict(self, orient):
                return [{"Interface": InterfaceObject(), "Primary_Address": "9.9.9.9/32"}]

        class FakeAnswer(dict):
            def __init__(self):
                super().__init__(
                    {
                        "answerElements": [
                            {
                                "rows": [
                                    {
                                        "Interface": {
                                            "hostname": "r1",
                                            "interface": "Loopback0",
                                        },
                                        "Primary_Address": "1.1.1.1/32",
                                    }
                                ]
                            }
                        ]
                    }
                )

            def frame(self):
                return FakeFrame()

        class FakeQuestion:
            def answer(self, snapshot):
                return FakeAnswer()

        class FakeQuestions:
            def interfaceProperties(self):
                return FakeQuestion()

        class FakeSession:
            q = FakeQuestions()

        backend = DefaultBatfishBackend("localhost", "test")
        backend._session = lambda: FakeSession()  # type: ignore[method-assign]
        snapshot = BatfishSnapshotContext(
            network_name="test",
            snapshot_name="snapshot",
            snapshot_dir="",
            initialized=True,
            available_questions=["interfaceProperties"],
        )

        rows = backend.query_rows(snapshot, "interfaceProperties")

        self.assertEqual(rows[0]["Interface"], {"hostname": "r1", "interface": "Loopback0"})
        self.assertEqual(rows[0]["Primary_Address"], "1.1.1.1/32")

    def test_batfish_unavailable_raises_connection_error(self):
        verifier = BatfishSyntaxVerifier(
            backend=FakeBatfishBackend(init_error=RuntimeError("connect failed")),
        )
        with self.assertRaisesRegex(BatfishConnectionError, "connect failed"):
            verifier.verify(self.configs, run_dir=PROJECT_ROOT / "runs" / "test-unavailable")

    def test_probe_connection_raises_connection_error(self):
        verifier = BatfishSyntaxVerifier(
            backend=FakeBatfishBackend(init_error=RuntimeError("probe failed")),
        )
        with self.assertRaisesRegex(BatfishConnectionError, "probe failed"):
            verifier.probe_connection()

    def test_local_verifier_prefers_batfish_facts(self):
        fact_bundle = BatfishFactBundle(
            available=True,
            source="batfish",
            snapshot_name="snapshot",
            interface_properties=[],
            bgp_processes=[{"node": "R1", "local_as": 65111, "resolution_status": "resolved", "raw_row": {"Node": "R1"}}],
            bgp_peers=[],
            bgp_session_compatibility=[],
            bgp_session_status=[],
            routes_or_bgp_rib=[],
        )
        issues = LocalSemanticVerifier().verify(
            self.configs,
            self.topology_plan,
            self.policy_plan,
            batfish_facts=fact_bundle,
        )
        self.assertTrue(any(issue.source == "batfish" and issue_code(issue) == "local.bgp.asn.local_mismatch" for issue in issues))

    def test_local_verifier_ignores_empty_batfish_local_as(self):
        fact_bundle = BatfishFactBundle(
            available=True,
            source="batfish",
            snapshot_name="snapshot",
            interface_properties=[],
            bgp_processes=[{"node": "R1", "local_as": "", "resolution_status": "partially_resolved", "raw_row": {"Node": "r1"}}],
            bgp_peers=[],
            bgp_session_compatibility=[],
            bgp_session_status=[],
            routes_or_bgp_rib=[],
        )
        issues = LocalSemanticVerifier().verify(
            self.configs,
            self.topology_plan,
            self.policy_plan,
            batfish_facts=fact_bundle,
        )
        self.assertFalse(any(issue.source == "batfish" and issue_code(issue) == "local.bgp.asn.local_mismatch" for issue in issues))

    def test_local_verifier_treats_lo0_and_loopback0_as_same_interface(self):
        topology_plan = self.topology_plan.model_copy(deep=True)
        topology_plan.devices = ["R1"]
        topology_plan.interfaces = {"R1": {"lo0": "172.16.1.1/24"}}
        topology_plan.as_map = {"R1": 1}
        topology_plan.bgp_neighbors = {"R1": []}
        configs = {"R1": "hostname R1\ninterface Loopback0\n ip address 172.16.1.1 255.255.255.0\n!\n"}
        fact_bundle = BatfishFactBundle(
            available=True,
            source="batfish",
            snapshot_name="snapshot",
            interface_properties=[
                {
                    "node": "R1",
                    "interface": "Loopback0",
                    "primary_address": "172.16.1.1/24",
                    "resolution_status": "resolved",
                    "raw_row": {},
                }
            ],
        )

        issues = LocalSemanticVerifier().verify(
            configs,
            topology_plan,
            self.policy_plan,
            batfish_facts=fact_bundle,
        )

        self.assertFalse(any(issue.code == "local.interface.missing" for issue in issues))
        self.assertFalse(any(issue.code == "local.interface.ip_mismatch" for issue in issues))

    def test_local_verifier_accepts_loopback_bgp_peer_for_topology_neighbor(self):
        topology_plan = self.topology_plan.model_copy(deep=True)
        topology_plan.devices = ["R1", "R2"]
        topology_plan.interfaces = {
            "R1": {"GigabitEthernet0/0": "10.0.0.1/30", "lo0": "1.1.1.1/32"},
            "R2": {"GigabitEthernet0/0": "10.0.0.2/30", "lo0": "2.2.2.2/32"},
        }
        topology_plan.as_map = {"R1": 65001, "R2": 65001}
        topology_plan.bgp_neighbors = {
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
            "R2": [],
        }
        configs = {
            "R1": "\n".join(
                [
                    "hostname R1",
                    "interface GigabitEthernet0/0",
                    " ip address 10.0.0.1 255.255.255.252",
                    "!",
                    "interface Loopback0",
                    " ip address 1.1.1.1 255.255.255.255",
                    "!",
                    "router bgp 65001",
                    " neighbor 2.2.2.2 remote-as 65001",
                    " neighbor 2.2.2.2 update-source Loopback0",
                    "!",
                ]
            ),
            "R2": "\n".join(
                [
                    "hostname R2",
                    "interface GigabitEthernet0/0",
                    " ip address 10.0.0.2 255.255.255.252",
                    "!",
                    "interface Loopback0",
                    " ip address 2.2.2.2 255.255.255.255",
                    "!",
                    "router bgp 65001",
                    "!",
                ]
            ),
        }

        issues = LocalSemanticVerifier().verify(configs, topology_plan, self.policy_plan)

        self.assertFalse(
            any(
                issue.code == "local.bgp.neighbor.missing"
                and issue.scope.node == "R1"
                and issue.scope.neighbor == "R2"
                for issue in issues
            )
        )

    def test_local_verifier_parses_bgp_neighbors_after_separator(self):
        parsed = LocalSemanticVerifier._parse_bgp(
            "\n".join(
                [
                    "hostname R1",
                    "router bgp 65001",
                    " bgp router-id 1.1.1.1",
                    " !",
                    " neighbor 10.0.0.2 remote-as 65001",
                    " address-family ipv4",
                    "  neighbor 10.0.0.2 activate",
                    " exit-address-family",
                    "!",
                    "ip route 10.0.0.0 255.255.255.0 Null0",
                    "router bgp 65001",
                    " neighbor 10.0.0.6 remote-as 65001",
                ]
            )
        )

        self.assertEqual(parsed["asn"], 65001)
        self.assertIn("10.0.0.2", parsed["neighbors"])
        self.assertIn("10.0.0.6", parsed["neighbors"])

    def test_local_verifier_does_not_match_arbitrary_owned_interface_as_peer(self):
        topology_plan = self.topology_plan.model_copy(deep=True)
        topology_plan.devices = ["R1", "R2"]
        topology_plan.interfaces = {
            "R1": {"GigabitEthernet0/0": "10.0.0.1/30"},
            "R2": {
                "GigabitEthernet0/0": "10.0.0.2/30",
                "GigabitEthernet0/1": "172.16.0.1/30",
                "lo0": "2.2.2.2/32",
            },
        }
        topology_plan.as_map = {"R1": 65001, "R2": 65001}
        topology_plan.bgp_neighbors = {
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
            "R2": [],
        }
        configs = {
            "R1": "\n".join(
                [
                    "hostname R1",
                    "interface GigabitEthernet0/0",
                    " ip address 10.0.0.1 255.255.255.252",
                    "!",
                    "router bgp 65001",
                    " neighbor 172.16.0.1 remote-as 65099",
                    "!",
                ]
            ),
            "R2": "\n".join(
                [
                    "hostname R2",
                    "interface GigabitEthernet0/0",
                    " ip address 10.0.0.2 255.255.255.252",
                    "!",
                    "interface GigabitEthernet0/1",
                    " ip address 172.16.0.1 255.255.255.252",
                    "!",
                    "interface Loopback0",
                    " ip address 2.2.2.2 255.255.255.255",
                    "!",
                    "router bgp 65001",
                    "!",
                ]
            ),
        }
        fact_bundle = BatfishFactBundle(
            available=True,
            source="batfish",
            snapshot_name="snapshot",
            bgp_peers=[
                {
                    "node": "R1",
                    "peer_ip": "172.16.0.1",
                    "remote_ip": "172.16.0.1",
                    "remote_as": "65099",
                    "resolution_status": "resolved",
                }
            ],
        )

        issues = LocalSemanticVerifier().verify(configs, topology_plan, self.policy_plan, batfish_facts=fact_bundle)

        self.assertFalse(
            any(
                issue.code == "local.bgp.asn.remote_mismatch"
                and issue.scope.node == "R1"
                and issue.scope.neighbor == "R2"
                for issue in issues
            )
        )
        self.assertTrue(
            any(
                issue.code == "local.bgp.neighbor.missing"
                and issue.scope.node == "R1"
                and issue.scope.neighbor == "R2"
                for issue in issues
            )
        )

    def test_local_verifier_ignores_satisfied_loopback_session_symptom(self):
        topology_plan = self.topology_plan.model_copy(deep=True)
        topology_plan.devices = ["R1", "R2"]
        topology_plan.interfaces = {
            "R1": {"GigabitEthernet0/0": "10.0.0.1/30", "lo0": "1.1.1.1/32"},
            "R2": {"GigabitEthernet0/0": "10.0.0.2/30", "lo0": "2.2.2.2/32"},
        }
        topology_plan.as_map = {"R1": 65001, "R2": 65001}
        topology_plan.bgp_neighbors = {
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
            "R2": [],
        }
        configs = {
            "R1": "\n".join(
                [
                    "hostname R1",
                    "interface Loopback0",
                    " ip address 1.1.1.1 255.255.255.255",
                    "!",
                    "interface GigabitEthernet0/0",
                    " ip address 10.0.0.1 255.255.255.252",
                    "!",
                    "router bgp 65001",
                    " neighbor 2.2.2.2 remote-as 65001",
                    " neighbor 2.2.2.2 update-source Loopback0",
                    "!",
                ]
            ),
            "R2": "\n".join(
                [
                    "hostname R2",
                    "interface Loopback0",
                    " ip address 2.2.2.2 255.255.255.255",
                    "!",
                    "interface GigabitEthernet0/0",
                    " ip address 10.0.0.2 255.255.255.252",
                    "!",
                ]
            ),
        }
        fact_bundle = BatfishFactBundle(
            available=True,
            source="batfish",
            snapshot_name="snapshot",
            bgp_session_compatibility=[
                {
                    "node": "R1",
                    "neighbor": None,
                    "status": "HALF_OPEN",
                    "resolution_status": "partially_resolved",
                    "raw_row_json": {
                        "Remote_IP": {"schema": "Ip", "value": "2.2.2.2"},
                        "Remote_AS": "65001",
                    },
                    "raw_row": {
                        "Remote_IP": {"schema": "Ip", "value": "2.2.2.2"},
                        "Remote_AS": "65001",
                    },
                }
            ],
            bgp_session_status=[
                {
                    "node": "R1",
                    "neighbor": None,
                    "status": "NOT_COMPATIBLE",
                    "resolution_status": "resolved",
                    "raw_row_json": {
                        "Remote_IP": {"schema": "Ip", "value": "2.2.2.2"},
                        "Remote_AS": "65001",
                    },
                    "raw_row": {
                        "Remote_IP": {"schema": "Ip", "value": "2.2.2.2"},
                        "Remote_AS": "65001",
                    },
                }
            ],
        )

        issues = LocalSemanticVerifier().verify(configs, topology_plan, self.policy_plan, batfish_facts=fact_bundle)

        self.assertFalse(any(issue.code.startswith("local.bgp.session.") for issue in issues))

    def test_local_verifier_ignores_policy_attached_non_topology_session_symptom(self):
        topology_plan = self.topology_plan.model_copy(deep=True)
        topology_plan.devices = ["R1", "R2", "R3"]
        topology_plan.interfaces = {
            "R1": {"GigabitEthernet0/0": "10.0.12.1/30"},
            "R2": {"GigabitEthernet0/0": "10.0.12.2/30"},
            "R3": {"GigabitEthernet0/0": "10.0.23.2/30"},
        }
        topology_plan.as_map = {"R1": 65001, "R2": 65002, "R3": 65003}
        topology_plan.bgp_neighbors = {
            "R1": [
                NeighborPlan(
                    neighbor="R2",
                    local_ip="10.0.12.1",
                    neighbor_ip="10.0.12.2",
                    local_interface="GigabitEthernet0/0",
                    remote_interface="GigabitEthernet0/0",
                    remote_as=65002,
                )
            ],
            "R2": [],
            "R3": [],
        }
        configs = {
            "R1": "\n".join(
                [
                    "hostname R1",
                    "interface GigabitEthernet0/0",
                    " ip address 10.0.12.1 255.255.255.252",
                    "!",
                    "router bgp 65001",
                    " neighbor 10.0.23.2 remote-as 65003",
                    " address-family ipv4",
                    "  neighbor 10.0.23.2 route-map KEEP_POLICY out",
                    "  neighbor 10.0.23.2 activate",
                    " exit-address-family",
                    "!",
                    "route-map KEEP_POLICY permit 10",
                    "!",
                ]
            ),
            "R2": "hostname R2\n!",
            "R3": "hostname R3\n!",
        }
        fact_bundle = BatfishFactBundle(
            available=True,
            source="batfish",
            snapshot_name="snapshot",
            bgp_session_compatibility=[
                {
                    "node": "R1",
                    "neighbor": None,
                    "status": "NO_LOCAL_IP",
                    "resolution_status": "partially_resolved",
                    "raw_row_json": {"Remote_IP": {"schema": "Ip", "value": "10.0.23.2"}},
                    "raw_row": {"Remote_IP": {"schema": "Ip", "value": "10.0.23.2"}},
                }
            ],
            bgp_session_status=[
                {
                    "node": "R1",
                    "neighbor": None,
                    "status": "NOT_COMPATIBLE",
                    "resolution_status": "resolved",
                    "raw_row_json": {"Remote_IP": {"schema": "Ip", "value": "10.0.23.2"}},
                    "raw_row": {"Remote_IP": {"schema": "Ip", "value": "10.0.23.2"}},
                }
            ],
        )

        issues = LocalSemanticVerifier().verify(configs, topology_plan, self.policy_plan, batfish_facts=fact_bundle)

        self.assertFalse(any(issue.code.startswith("local.bgp.session.") for issue in issues))

    def test_local_verifier_ignores_plain_configured_non_topology_session_symptom(self):
        topology_plan = self.topology_plan.model_copy(deep=True)
        topology_plan.devices = ["R1", "R2", "R3"]
        topology_plan.interfaces = {
            "R1": {"GigabitEthernet0/0": "10.0.12.1/30"},
            "R2": {"GigabitEthernet0/0": "10.0.12.2/30"},
            "R3": {"GigabitEthernet0/0": "10.0.23.2/30"},
        }
        topology_plan.as_map = {"R1": 65001, "R2": 65002, "R3": 65003}
        topology_plan.bgp_neighbors = {
            "R1": [
                NeighborPlan(
                    neighbor="R2",
                    local_ip="10.0.12.1",
                    neighbor_ip="10.0.12.2",
                    local_interface="GigabitEthernet0/0",
                    remote_interface="GigabitEthernet0/0",
                    remote_as=65002,
                )
            ],
            "R2": [],
            "R3": [],
        }
        configs = {
            "R1": "\n".join(
                [
                    "hostname R1",
                    "interface GigabitEthernet0/0",
                    " ip address 10.0.12.1 255.255.255.252",
                    "!",
                    "router bgp 65001",
                    " neighbor 10.0.23.2 remote-as 65003",
                    "!",
                ]
            ),
            "R2": "hostname R2\n!",
            "R3": "hostname R3\n!",
        }
        fact_bundle = BatfishFactBundle(
            available=True,
            source="batfish",
            snapshot_name="snapshot",
            bgp_session_compatibility=[
                {
                    "node": "R1",
                    "neighbor": None,
                    "status": "NO_LOCAL_IP",
                    "resolution_status": "partially_resolved",
                    "raw_row_json": {"Remote_IP": {"schema": "Ip", "value": "10.0.23.2"}},
                    "raw_row": {"Remote_IP": {"schema": "Ip", "value": "10.0.23.2"}},
                }
            ],
            bgp_session_status=[
                {
                    "node": "R1",
                    "neighbor": None,
                    "status": "NOT_COMPATIBLE",
                    "resolution_status": "resolved",
                    "raw_row_json": {"Remote_IP": {"schema": "Ip", "value": "10.0.23.2"}},
                    "raw_row": {"Remote_IP": {"schema": "Ip", "value": "10.0.23.2"}},
                }
            ],
        )

        issues = LocalSemanticVerifier().verify(configs, topology_plan, self.policy_plan, batfish_facts=fact_bundle)

        self.assertFalse(any(issue.code.startswith("local.bgp.session.") for issue in issues))

    def test_local_bgp_session_issues_are_llm_actionable(self):
        fact_bundle = BatfishFactBundle(
            available=True,
            source="batfish",
            snapshot_name="snapshot",
            bgp_session_status=[
                {
                    "node": "R1",
                    "neighbor": "R2",
                    "status": "NOT_ESTABLISHED",
                    "resolution_status": "resolved",
                    "raw_row": {"Node": "R1", "Remote_Node": "R2"},
                }
            ],
        )

        issues = LocalSemanticVerifier().verify(
            self.configs,
            self.topology_plan,
            self.policy_plan,
            batfish_facts=fact_bundle,
        )

        session_issue = next(issue for issue in issues if issue.code == "local.bgp.session.not_established")
        self.assertEqual(session_issue.repair_intent.strategy, "llm")
        self.assertIn("bgp_neighbor", session_issue.repair_intent.allowed_sections)

    def test_global_verifier_uses_batfish_route_rows(self):
        fact_bundle = BatfishFactBundle(
            available=True,
            source="batfish",
            snapshot_name="snapshot",
            routes_or_bgp_rib=[
                {
                    "node": "R1",
                    "prefix": "172.16.4.0/24",
                    "next_hop_ip": "10.0.13.2",
                    "local_preference": 200,
                    "resolution_status": "resolved",
                    "is_best": True,
                    "raw_row": {"Node": "R1"},
                },
            ],
        )
        issues = GlobalIntentVerifier().verify(
            self.configs,
            self.topology_plan,
            self.case.intent_checks,
            batfish_facts=fact_bundle,
        )
        path_issue = next(issue for issue in issues if issue.code == "global.policy.outcome.path_hop_not_met")
        self.assertEqual(path_issue.source, "batfish")
        self.assertEqual(path_issue.scope.node, "R1")
        self.assertEqual(path_issue.scope.neighbor, "R2")

    def test_global_verifier_reports_destination_origination_missing_before_path_preference(self):
        configs = dict(self.configs)
        configs["R4"] = configs["R4"].replace("network 172.16.4.0/24\n", "", 1)
        fact_bundle = BatfishFactBundle(
            available=True,
            source="batfish",
            snapshot_name="snapshot",
            routes_or_bgp_rib=[
                {
                    "node": "R2",
                    "prefix": "203.0.113.0/24",
                    "next_hop_ip": "10.0.12.1",
                    "local_preference": 100,
                    "resolution_status": "resolved",
                    "is_best": True,
                    "raw_row": {"Node": "R2"},
                },
            ],
        )
        issues = GlobalIntentVerifier().verify(
            configs,
            self.topology_plan,
            self.case.intent_checks,
            batfish_facts=fact_bundle,
        )
        self.assertEqual(len(issues), 1)
        self.assertEqual(issues[0].source, "batfish")
        self.assertEqual(issue_code(issues[0]), "global.bgp.origination.missing")
        self.assertEqual(issue_node(issues[0]), "R4")
        self.assertEqual(
            issue_evidence(issues[0])["normalized_row"]["missing_prefixes"],
            ["172.16.4.0/24"],
        )


if __name__ == "__main__":
    unittest.main()
