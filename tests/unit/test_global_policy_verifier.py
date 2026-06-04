from __future__ import annotations

import sys
import unittest
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[2]
SRC_ROOT = PROJECT_ROOT / "src"
if str(SRC_ROOT) not in sys.path:
    sys.path.insert(0, str(SRC_ROOT))

from bgp_validator.io.case_loader import CaseLoader
from bgp_validator.models import BatfishFactBundle
from bgp_validator.models import IntentSpec
from bgp_validator.generator.policy_generator import PolicyGenerator
from bgp_validator.planner.intent_checks import build_intent_checks
from bgp_validator.planner.intent_parser import IntentParser
from bgp_validator.planner.topology_planner import TopologyPlanner
from bgp_validator.verifiers.batfish_query import BatfishQueryService
from bgp_validator.verifiers.global_intent import GlobalIntentVerifier
from tests.helpers.batfish import FakeBatfishBackend
from tests.helpers.fakes import FakeTextLLM


class GlobalPolicyVerifierTests(unittest.TestCase):
    def setUp(self):
        self.case = CaseLoader().load(PROJECT_ROOT / "cases" / "case01" / "level1")
        intents = IntentParser(llm=self._build_intent_llm()).parse(self.case.intent_text)
        self.case.intent_checks = build_intent_checks(intents)
        self.topology_plan = TopologyPlanner().build(self.case.topology)
        self.policy_plan = PolicyGenerator().generate(intents, self.topology_plan)
        self.configs = dict(self.case.configs)
        check = self.case.intent_checks["checks"][0]
        grounded = GlobalIntentVerifier()._resolve_grounded_prefixes(self.configs, self.topology_plan, check["destination"])
        self.source = check["source"]
        self.destination = check["destination"]
        self.preferred_neighbor = check["preferred_path"][1]
        self.preferred_prefix = grounded.candidate_prefixes[0]
        self.preferred_link = next(
            neighbor
            for neighbor in self.topology_plan.bgp_neighbors[self.source]
            if neighbor.neighbor == self.preferred_neighbor
        )
        self.alternate_link = next(
            neighbor
            for neighbor in self.topology_plan.bgp_neighbors[self.source]
            if neighbor.neighbor != self.preferred_neighbor
        )
        self.preferred_path = check["preferred_path"]

    @staticmethod
    def _build_intent_llm():
        return FakeTextLLM(
            lambda prompt: (
                '{"intents": [{"intent_id": "intent-1", "intent_type": "bgp_path_preference", '
                '"sources": ["Sydney1"], "destinations": ["Sydney2"], '
                '"preferred_paths": [["Sydney1", "Canberra2", "Canberra1", "Melbourne1", "Melbourne2", "Sydney2"]], '
                '"disfavored_paths": [], "required_reachability": ["Sydney1->Sydney2"]}]}'
            )
        )

    def test_global_verifier_requires_available_batfish_facts(self):
        with self.assertRaisesRegex(ValueError, "requires available Batfish facts"):
            GlobalIntentVerifier().verify(
                self.configs,
                self.topology_plan,
                self.case.intent_checks,
                self.policy_plan,
            )

    def test_empty_batfish_routes_still_use_batfish_diagnostics(self):
        fact_bundle = BatfishFactBundle(
            available=True,
            source="batfish",
            snapshot_name="snapshot",
            routes_or_bgp_rib=[],
        )

        issues = GlobalIntentVerifier().verify(
            self.configs,
            self.topology_plan,
            self.case.intent_checks,
            self.policy_plan,
            batfish_facts=fact_bundle,
        )

        self.assertTrue(issues)
        self.assertTrue(all(issue.source == "batfish" for issue in issues))
        self.assertFalse(any(issue.question_name == "config_policy_fallback" for issue in issues))

    def test_satisfied_path_preference_does_not_require_policy_plan_attachment(self):
        fact_bundle = BatfishFactBundle(
            available=True,
            source="batfish",
            snapshot_name="snapshot",
            bgp_peers=[
                {
                    "node": self.source,
                    "neighbor": self.preferred_neighbor,
                    "peer_ip": self.preferred_link.neighbor_ip,
                    "import_policy": "",
                    "resolution_status": "resolved",
                }
            ],
            routes_or_bgp_rib=[
                {
                    "node": self.source,
                    "prefix": self.preferred_prefix,
                    "next_hop_ip": self.preferred_link.neighbor_ip,
                    "local_preference": 100,
                    "metric": 0,
                    "protocol": "bgp",
                    "resolution_status": "resolved",
                    "is_best": True,
                    "raw_row": {"Node": self.source, "Network": self.preferred_prefix, "Protocol": "bgp"},
                },
                *[
                    self._route_row(current_node, self._link(current_node, expected_next).neighbor_ip, 200, True)
                    for current_node, expected_next in zip(self.preferred_path[1:], self.preferred_path[2:])
                ],
            ],
        )
        backend = FakeBatfishBackend(available_questions=["testRoutePolicies"])

        issues = GlobalIntentVerifier().verify(
            self.configs,
            self.topology_plan,
            self.case.intent_checks,
            self.policy_plan,
            batfish_facts=fact_bundle,
            batfish_query_service=BatfishQueryService(backend),
            snapshot_context=backend.init_snapshot(PROJECT_ROOT / "runs" / "test-global-policy", "snapshot"),
        )

        self.assertEqual(issues, [])
        self.assertFalse(any(entry["question_name"] == "testRoutePolicies" for entry in backend.query_log))

    def test_hop_by_hop_all_hops_correct(self):
        rows = []
        for current_node, expected_next in zip(self.preferred_path, self.preferred_path[1:]):
            link = self._link(current_node, expected_next)
            rows.append(self._route_row(current_node, link.neighbor_ip, local_preference=200, is_best=True))

        fact_bundle = BatfishFactBundle(
            available=True,
            source="batfish",
            snapshot_name="snapshot",
            routes_or_bgp_rib=rows,
        )

        issues = GlobalIntentVerifier().verify(
            self.configs,
            self.topology_plan,
            self.case.intent_checks,
            self.policy_plan,
            batfish_facts=fact_bundle,
        )

        self.assertEqual(issues, [])

    def test_hop_by_hop_deviation_at_second_hop(self):
        second_node = self.preferred_path[1]
        expected_next = self.preferred_path[2]
        wrong_next = next(
            neighbor.neighbor
            for neighbor in self.topology_plan.bgp_neighbors[second_node]
            if neighbor.neighbor != expected_next
        )
        source_link = self._link(self.preferred_path[0], self.preferred_path[1])
        expected_link = self._link(second_node, expected_next)
        wrong_link = self._link(second_node, wrong_next)
        fact_bundle = BatfishFactBundle(
            available=True,
            source="batfish",
            snapshot_name="snapshot",
            routes_or_bgp_rib=[
                self._route_row(self.preferred_path[0], source_link.neighbor_ip, local_preference=300, is_best=True),
                self._route_row(second_node, expected_link.neighbor_ip, local_preference=100, is_best=False),
                self._route_row(second_node, wrong_link.neighbor_ip, local_preference=300, is_best=True),
            ],
        )

        issues = GlobalIntentVerifier().verify(
            self.configs,
            self.topology_plan,
            self.case.intent_checks,
            self.policy_plan,
            batfish_facts=fact_bundle,
        )

        path_issue = next(issue for issue in issues if issue.code == "global.policy.outcome.path_hop_not_met")
        self.assertEqual(path_issue.scope.node, second_node)
        self.assertEqual(path_issue.scope.neighbor, expected_next)
        self.assertEqual(path_issue.evidence["normalized_row"]["hop_index"], 1)

    def test_intermediate_missing_route_is_reachability_not_path_preference(self):
        source_link = self._link(self.preferred_path[0], self.preferred_path[1])
        fact_bundle = BatfishFactBundle(
            available=True,
            source="batfish",
            snapshot_name="snapshot",
            routes_or_bgp_rib=[
                self._route_row(self.preferred_path[0], source_link.neighbor_ip, local_preference=300, is_best=True),
            ],
        )

        issues = GlobalIntentVerifier().verify(
            self.configs,
            self.topology_plan,
            self.case.intent_checks,
            self.policy_plan,
            batfish_facts=fact_bundle,
        )

        reachability_issue = next(issue for issue in issues if issue.code == "global.policy.outcome.reachability_not_met")
        self.assertEqual(reachability_issue.scope.node, self.preferred_path[1])
        self.assertEqual(reachability_issue.scope.neighbor, self.preferred_path[2])
        self.assertEqual(reachability_issue.evidence["normalized_row"]["hop_index"], 1)
        self.assertFalse(any(issue.code == "global.policy.outcome.path_hop_not_met" for issue in issues))

    def test_outbound_propagation_missing_is_scoped_to_expected_next_hop(self):
        second_node = self.preferred_path[1]
        expected_next = self.preferred_path[2]
        wrong_next = next(
            neighbor.neighbor
            for neighbor in self.topology_plan.bgp_neighbors[second_node]
            if neighbor.neighbor != expected_next
        )
        source_link = self._link(self.preferred_path[0], self.preferred_path[1])
        wrong_link = self._link(second_node, wrong_next)
        upstream_link = self._link(expected_next, second_node)
        next_link = self._link(expected_next, self.preferred_path[3])
        fact_bundle = BatfishFactBundle(
            available=True,
            source="batfish",
            snapshot_name="snapshot",
            bgp_peers=[
                {
                    "node": expected_next,
                    "neighbor": second_node,
                    "peer_ip": upstream_link.neighbor_ip,
                    "export_policy": "",
                    "resolution_status": "resolved",
                }
            ],
            routes_or_bgp_rib=[
                self._route_row(self.preferred_path[0], source_link.neighbor_ip, local_preference=300, is_best=True),
                self._route_row(second_node, wrong_link.neighbor_ip, local_preference=300, is_best=True),
                self._route_row(expected_next, next_link.neighbor_ip, local_preference=300, is_best=True),
            ],
        )

        issues = GlobalIntentVerifier().verify(
            self.configs,
            self.topology_plan,
            self.case.intent_checks,
            self.policy_plan,
            batfish_facts=fact_bundle,
        )

        propagation_issue = next(issue for issue in issues if issue.code == "global.policy.propagation.outbound_missing")
        self.assertEqual(propagation_issue.scope.node, expected_next)
        self.assertEqual(propagation_issue.scope.neighbor, second_node)
        self.assertEqual(propagation_issue.repair_intent.strategy, "manual_only")

    def test_comparison_baseline_none_emits_diagnostic(self):
        configs = dict(self.configs)
        configs[self.source] = configs[self.source] + "\nroute-map RM_IN_CANBERRA2 permit 10\n!\nroute-map RM_IN_CANBERRA1 permit 10\n!\n"
        configs[self.source] = configs[self.source].replace(
            f" neighbor {self.preferred_link.neighbor_ip} remote-as {self.preferred_link.remote_as}",
            (
                f" neighbor {self.preferred_link.neighbor_ip} remote-as {self.preferred_link.remote_as}\n"
                f" neighbor {self.preferred_link.neighbor_ip} route-map RM_IN_CANBERRA2 in"
            ),
        )
        configs[self.source] = configs[self.source].replace(
            f" neighbor {self.alternate_link.neighbor_ip} remote-as {self.alternate_link.remote_as}",
            (
                f" neighbor {self.alternate_link.neighbor_ip} remote-as {self.alternate_link.remote_as}\n"
                f" neighbor {self.alternate_link.neighbor_ip} route-map RM_IN_CANBERRA1 in"
            ),
        )
        intent_checks = {
            "checks": [
                {
                    **self.case.intent_checks["checks"][0],
                    "disfavored_paths": [[self.source, self.alternate_link.neighbor, self.destination]],
                }
            ]
        }
        fact_bundle = BatfishFactBundle(
            available=True,
            source="batfish",
            snapshot_name="snapshot",
            routes_or_bgp_rib=[
                self._route_row(self.source, self.preferred_link.neighbor_ip, local_preference=100, is_best=False),
                self._route_row(self.source, self.alternate_link.neighbor_ip, local_preference=300, is_best=True),
            ],
        )
        backend = FakeBatfishBackend(
            rows_by_question={
                "testRoutePolicies": [
                    {
                        "Node": self.source,
                        "Policy_Name": "RM_IN_CANBERRA2",
                        "Action": "PERMIT",
                        "Output_Route": {},
                    }
                ]
            },
            available_questions=["testRoutePolicies"],
        )

        issues = GlobalIntentVerifier().verify(
            configs,
            self.topology_plan,
            intent_checks,
            None,
            batfish_facts=fact_bundle,
            batfish_query_service=BatfishQueryService(backend),
            snapshot_context=backend.init_snapshot(PROJECT_ROOT / "runs" / "test-global-policy", "snapshot"),
        )

        baseline_issue = next(issue for issue in issues if issue.code == "global.policy.semantics.baseline_unavailable")
        self.assertEqual(baseline_issue.scope.node, self.source)
        self.assertEqual(baseline_issue.scope.neighbor, self.preferred_neighbor)

    def test_uses_config_attachment_fallback_for_semantics_when_outcome_fails(self):
        configs = dict(self.configs)
        configs[self.source] = configs[self.source] + "\nroute-map RM_IN_CANBERRA2 permit 10\n set local-preference 200\n!\n"
        configs[self.source] = configs[self.source].replace(
            f" neighbor {self.preferred_link.neighbor_ip} remote-as {self.preferred_link.remote_as}",
            (
                f" neighbor {self.preferred_link.neighbor_ip} remote-as {self.preferred_link.remote_as}\n"
                f" neighbor {self.preferred_link.neighbor_ip} route-map RM_IN_CANBERRA2 in"
            ),
        )
        fact_bundle = BatfishFactBundle(
            available=True,
            source="batfish",
            snapshot_name="snapshot",
            bgp_peers=[
                {
                    "node": self.source,
                    "neighbor": self.preferred_neighbor,
                    "peer_ip": self.preferred_link.neighbor_ip,
                    "import_policy": "",
                    "resolution_status": "resolved",
                }
            ],
            routes_or_bgp_rib=[
                {
                    "node": self.source,
                    "prefix": self.preferred_prefix,
                    "next_hop_ip": self.preferred_link.neighbor_ip,
                    "local_preference": 200,
                    "metric": 0,
                    "protocol": "bgp",
                    "resolution_status": "resolved",
                    "is_best": False,
                    "raw_row": {"Node": self.source, "Network": self.preferred_prefix, "Protocol": "bgp"},
                },
                {
                    "node": self.source,
                    "prefix": self.preferred_prefix,
                    "next_hop_ip": self.alternate_link.neighbor_ip,
                    "local_preference": 300,
                    "metric": 0,
                    "protocol": "bgp",
                    "resolution_status": "resolved",
                    "is_best": True,
                    "raw_row": {"Node": self.source, "Network": self.preferred_prefix, "Protocol": "bgp"},
                }
            ],
        )
        backend = FakeBatfishBackend(
            rows_by_question={
                "testRoutePolicies": lambda question_name, kwargs: [
                    {
                        "Node": kwargs["nodes"],
                        "Policy_Name": kwargs["policies"],
                        "Action": "PERMIT",
                        "Output_Route": {"localPreference": 200},
                    }
                ]
            },
            available_questions=["testRoutePolicies"],
        )
        service = BatfishQueryService(backend)
        snapshot = backend.init_snapshot(PROJECT_ROOT / "runs" / "test-global-policy", "snapshot")

        issues = GlobalIntentVerifier().verify(
            configs,
            self.topology_plan,
            self.case.intent_checks,
            None,
            batfish_facts=fact_bundle,
            batfish_query_service=service,
            snapshot_context=snapshot,
        )

        self.assertTrue(any(issue.code == "global.policy.outcome.path_hop_not_met" for issue in issues))
        self.assertTrue(any(entry["question_name"] == "testRoutePolicies" for entry in backend.query_log))

    def test_reports_witness_unavailable_when_outcome_fails_and_route_lacks_policy_fields(self):
        configs = dict(self.configs)
        configs[self.source] = configs[self.source] + "\nroute-map RM_IN_CANBERRA2 permit 10\n set local-preference 200\n!\n"
        configs[self.source] = configs[self.source].replace(
            f" neighbor {self.preferred_link.neighbor_ip} remote-as {self.preferred_link.remote_as}",
            (
                f" neighbor {self.preferred_link.neighbor_ip} remote-as {self.preferred_link.remote_as}\n"
                f" neighbor {self.preferred_link.neighbor_ip} route-map RM_IN_CANBERRA2 in"
            ),
        )
        fact_bundle = BatfishFactBundle(
            available=True,
            source="batfish",
            snapshot_name="snapshot",
            bgp_peers=[
                {
                    "node": self.source,
                    "neighbor": self.preferred_neighbor,
                    "peer_ip": self.preferred_link.neighbor_ip,
                    "import_policy": "",
                    "resolution_status": "resolved",
                }
            ],
            routes_or_bgp_rib=[
                {
                    "node": self.source,
                    "prefix": self.preferred_prefix,
                    "next_hop_ip": self.preferred_link.neighbor_ip,
                    "local_preference": 200,
                    "resolution_status": "resolved",
                    "is_best": False,
                    "raw_row": {"Node": self.source, "Network": self.preferred_prefix},
                },
                {
                    "node": self.source,
                    "prefix": self.preferred_prefix,
                    "next_hop_ip": self.alternate_link.neighbor_ip,
                    "local_preference": 300,
                    "metric": 0,
                    "protocol": "bgp",
                    "resolution_status": "resolved",
                    "is_best": True,
                    "raw_row": {"Node": self.source, "Network": self.preferred_prefix, "Protocol": "bgp"},
                }
            ],
        )
        backend = FakeBatfishBackend(available_questions=["testRoutePolicies"])
        service = BatfishQueryService(backend)
        snapshot = backend.init_snapshot(PROJECT_ROOT / "runs" / "test-global-policy", "snapshot")

        issues = GlobalIntentVerifier().verify(
            configs,
            self.topology_plan,
            self.case.intent_checks,
            None,
            batfish_facts=fact_bundle,
            batfish_query_service=service,
            snapshot_context=snapshot,
        )

        witness_issue = next(issue for issue in issues if issue.code == "global.policy.semantics.witness_unavailable")
        self.assertEqual(witness_issue.repair_intent.strategy, "manual_only")

    def test_empty_batfish_policy_is_treated_as_missing_attachment_when_outcome_fails(self):
        backend = FakeBatfishBackend()
        fact_bundle = BatfishFactBundle(
            available=True,
            source="batfish",
            snapshot_name="snapshot",
            bgp_peers=[
                {
                    "node": self.source,
                    "neighbor": self.preferred_neighbor,
                    "peer_ip": self.preferred_link.neighbor_ip,
                    "import_policy": "[]",
                    "resolution_status": "resolved",
                }
            ],
            routes_or_bgp_rib=[
                {
                    "node": self.source,
                    "prefix": self.preferred_prefix,
                    "next_hop_ip": self.preferred_link.neighbor_ip,
                    "local_preference": 200,
                    "metric": 0,
                    "protocol": "bgp",
                    "resolution_status": "resolved",
                    "is_best": False,
                    "raw_row": {"Node": self.source, "Network": self.preferred_prefix, "Protocol": "bgp"},
                },
                {
                    "node": self.source,
                    "prefix": self.preferred_prefix,
                    "next_hop_ip": self.alternate_link.neighbor_ip,
                    "local_preference": 300,
                    "metric": 0,
                    "protocol": "bgp",
                    "resolution_status": "resolved",
                    "is_best": True,
                    "raw_row": {"Node": self.source, "Network": self.preferred_prefix, "Protocol": "bgp"},
                }
            ],
        )

        issues = GlobalIntentVerifier().verify(
            self.configs,
            self.topology_plan,
            self.case.intent_checks,
            self.policy_plan,
            batfish_facts=fact_bundle,
            batfish_query_service=BatfishQueryService(backend),
            snapshot_context=backend.init_snapshot(PROJECT_ROOT / "runs" / "test-global-policy", "snapshot"),
        )

        self.assertTrue(any(issue.code == "global.policy.attachment.missing" for issue in issues))
        self.assertFalse(any(issue.code == "global.policy.semantics.witness_unavailable" for issue in issues))

    def test_reports_attribute_not_met_with_policy_evidence_summary_when_outcome_fails(self):
        configs = dict(self.configs)
        configs[self.source] = configs[self.source] + "\nroute-map RM_IN_CANBERRA2 permit 10\n set local-preference 200\n!\n"
        configs[self.source] = configs[self.source].replace(
            f" neighbor {self.preferred_link.neighbor_ip} remote-as {self.preferred_link.remote_as}",
            (
                f" neighbor {self.preferred_link.neighbor_ip} remote-as {self.preferred_link.remote_as}\n"
                f" neighbor {self.preferred_link.neighbor_ip} route-map RM_IN_CANBERRA2 in"
            ),
        )
        fact_bundle = BatfishFactBundle(
            available=True,
            source="batfish",
            snapshot_name="snapshot",
            bgp_peers=[
                {
                    "node": self.source,
                    "neighbor": self.preferred_neighbor,
                    "peer_ip": self.preferred_link.neighbor_ip,
                    "import_policy": "",
                    "resolution_status": "resolved",
                }
            ],
            routes_or_bgp_rib=[
                {
                    "node": self.source,
                    "prefix": self.preferred_prefix,
                    "next_hop_ip": self.preferred_link.neighbor_ip,
                    "local_preference": 200,
                    "metric": 0,
                    "protocol": "bgp",
                    "resolution_status": "resolved",
                    "is_best": False,
                    "raw_row": {"Node": self.source, "Network": self.preferred_prefix, "Protocol": "bgp"},
                },
                {
                    "node": self.source,
                    "prefix": self.preferred_prefix,
                    "next_hop_ip": self.alternate_link.neighbor_ip,
                    "local_preference": 300,
                    "metric": 0,
                    "protocol": "bgp",
                    "resolution_status": "resolved",
                    "is_best": True,
                    "raw_row": {"Node": self.source, "Network": self.preferred_prefix, "Protocol": "bgp"},
                }
            ],
        )
        backend = FakeBatfishBackend(
            rows_by_question={
                "testRoutePolicies": [
                    {
                        "Node": self.source,
                        "Policy_Name": "RM_IN_CANBERRA2",
                        "Action": "PERMIT",
                        "Output_Route": {"localPreference": 100},
                        "Trace": ["matched permit 10"],
                    }
                ]
            },
            available_questions=["testRoutePolicies"],
        )
        service = BatfishQueryService(backend)
        snapshot = backend.init_snapshot(PROJECT_ROOT / "runs" / "test-global-policy", "snapshot")

        issues = GlobalIntentVerifier().verify(
            configs,
            self.topology_plan,
            self.case.intent_checks,
            None,
            batfish_facts=fact_bundle,
            batfish_query_service=service,
            snapshot_context=snapshot,
        )

        attribute_issue = next(issue for issue in issues if issue.code == "global.policy.semantics.attribute_not_met")
        summary = attribute_issue.evidence["policy_evidence_summary"]
        self.assertEqual(summary["policy_name"], "RM_IN_CANBERRA2")
        self.assertEqual(
            summary["expected_change"],
            f"set local-preference 200 on inbound routes from {self.preferred_neighbor}",
        )
        self.assertIn(
            f"neighbor {self.preferred_link.neighbor_ip} route-map RM_IN_CANBERRA2 in",
            summary["candidate_config_anchors"],
        )
        self.assertIn("route-map RM_IN_CANBERRA2 permit 10", summary["candidate_config_anchors"])

    def test_external_peer_grounding_does_not_trigger_destination_origination_missing(self):
        case = CaseLoader().load(PROJECT_ROOT / "cases" / "case02" / "level4")
        topology_plan = TopologyPlanner().build(case.topology)
        fact_bundle = BatfishFactBundle(
            available=True,
            source="batfish",
            snapshot_name="snapshot",
            routes_or_bgp_rib=[
                {
                    "node": "Chicago",
                    "prefix": "128.0.0.0/24",
                    "next_hop_ip": "10.0.0.5",
                    "protocol": "bgp",
                    "resolution_status": "resolved",
                    "raw_row": {"Node": "Chicago", "Network": "128.0.0.0/24", "Protocol": "bgp"},
                }
            ],
        )
        intent_checks = {
            "checks": [
                {
                    "intent_id": "reach-indianapol",
                    "intent_type": "bgp_reachability",
                    "source": "Atlanta",
                    "destination": "Indianapol",
                }
            ]
        }

        issues = GlobalIntentVerifier().verify(
            dict(case.configs),
            topology_plan,
            intent_checks,
            None,
            batfish_facts=fact_bundle,
        )

        self.assertFalse(any(issue.code == "global.bgp.origination.missing" for issue in issues))
        reachability_issue = next(issue for issue in issues if issue.code == "global.policy.outcome.reachability_not_met")
        self.assertEqual(reachability_issue.evidence["normalized_row"]["prefixes"], ["128.0.0.0/24"])

    def test_attachment_missing_uses_policy_plan_definition_truth_when_outcome_fails(self):
        fact_bundle = BatfishFactBundle(
            available=True,
            source="batfish",
            snapshot_name="snapshot",
            bgp_peers=[
                {
                    "node": self.source,
                    "neighbor": self.preferred_neighbor,
                    "peer_ip": self.preferred_link.neighbor_ip,
                    "import_policy": "",
                    "resolution_status": "resolved",
                }
            ],
            routes_or_bgp_rib=[
                {
                    "node": self.source,
                    "prefix": self.preferred_prefix,
                    "next_hop_ip": self.preferred_link.neighbor_ip,
                    "local_preference": 100,
                    "metric": 0,
                    "protocol": "bgp",
                    "resolution_status": "resolved",
                    "is_best": False,
                    "raw_row": {"Node": self.source, "Network": self.preferred_prefix, "Protocol": "bgp"},
                },
                {
                    "node": self.source,
                    "prefix": self.preferred_prefix,
                    "next_hop_ip": self.alternate_link.neighbor_ip,
                    "local_preference": 300,
                    "metric": 0,
                    "protocol": "bgp",
                    "resolution_status": "resolved",
                    "is_best": True,
                    "raw_row": {"Node": self.source, "Network": self.preferred_prefix, "Protocol": "bgp"},
                }
            ],
        )

        issues = GlobalIntentVerifier().verify(
            self.configs,
            self.topology_plan,
            self.case.intent_checks,
            self.policy_plan,
            batfish_facts=fact_bundle,
        )

        attachment_issue = next(issue for issue in issues if issue.code == "global.policy.attachment.missing")
        summary = attachment_issue.evidence["policy_evidence_summary"]
        self.assertEqual(summary["expected_policy_name"], f"RM_IN_{self.preferred_neighbor}")
        self.assertIn(f"route-map RM_IN_{self.preferred_neighbor} permit 10", summary["expected_policy_definition"])
        self.assertIn("match ip address prefix-list", summary["expected_policy_definition"])
        self.assertIn(f"ip prefix-list PL_INTENT_1_{self.destination.upper()}", summary["expected_policy_definition"])
        self.assertFalse(summary["policy_exists_in_config"])
        self.assertTrue(summary["policy_defined_in_plan"])
        self.assertEqual(summary["policy_definition_mode"], "insert_after")
        self.assertIn(
            f"neighbor {self.preferred_link.neighbor_ip} remote-as {self.preferred_link.remote_as}",
            summary["attachment_anchors"],
        )
        self.assertTrue(summary["policy_definition_anchors"])
        self.assertEqual(attachment_issue.repair_intent.strategy, "deterministic")

    def test_attachment_missing_uses_replace_block_when_policy_exists_in_config_and_outcome_fails(self):
        partial_policy = (
            f"\nroute-map RM_IN_{self.preferred_neighbor} permit 10\n"
            " set local-preference 100\n!\n"
        )
        configs = dict(self.configs)
        configs[self.source] = configs[self.source] + partial_policy
        fact_bundle = BatfishFactBundle(
            available=True,
            source="batfish",
            snapshot_name="snapshot",
            bgp_peers=[
                {
                    "node": self.source,
                    "neighbor": self.preferred_neighbor,
                    "peer_ip": self.preferred_link.neighbor_ip,
                    "import_policy": "",
                    "resolution_status": "resolved",
                }
            ],
            routes_or_bgp_rib=[
                {
                    "node": self.source,
                    "prefix": self.preferred_prefix,
                    "next_hop_ip": self.preferred_link.neighbor_ip,
                    "local_preference": 100,
                    "metric": 0,
                    "protocol": "bgp",
                    "resolution_status": "resolved",
                    "is_best": False,
                    "raw_row": {"Node": self.source, "Network": self.preferred_prefix, "Protocol": "bgp"},
                },
                {
                    "node": self.source,
                    "prefix": self.preferred_prefix,
                    "next_hop_ip": self.alternate_link.neighbor_ip,
                    "local_preference": 300,
                    "metric": 0,
                    "protocol": "bgp",
                    "resolution_status": "resolved",
                    "is_best": True,
                    "raw_row": {"Node": self.source, "Network": self.preferred_prefix, "Protocol": "bgp"},
                }
            ],
        )

        issues = GlobalIntentVerifier().verify(
            configs,
            self.topology_plan,
            self.case.intent_checks,
            self.policy_plan,
            batfish_facts=fact_bundle,
        )

        attachment_issue = next(issue for issue in issues if issue.code == "global.policy.attachment.missing")
        summary = attachment_issue.evidence["policy_evidence_summary"]
        self.assertEqual(summary["policy_definition_mode"], "replace_block")
        self.assertEqual(summary["policy_definition_anchors"], [f"route-map RM_IN_{self.preferred_neighbor} permit 10"])

    def test_policy_generator_records_prefix_scoped_rules_and_conflicts(self):
        intents = [
            IntentSpec(
                intent_id="intent-a",
                intent_type="bgp_path_preference",
                sources=["R1"],
                destinations=["R4"],
                preferred_paths=[["R1", "R2", "R4"]],
            ),
            IntentSpec(
                intent_id="intent-b",
                intent_type="bgp_path_preference",
                sources=["R1"],
                destinations=["R4"],
                preferred_paths=[["R1", "R3", "R4"]],
                disfavored_paths=[["R1", "R2", "R4"]],
            ),
        ]

        plan = PolicyGenerator().generate(intents, self.topology_plan)

        self.assertTrue(any(rule.node == "R1" and rule.neighbor == "R2" for rule in plan.policy_rules))
        self.assertTrue(plan.conflicts)
        self.assertEqual(plan.conflicts[0].node, "R1")
        self.assertEqual(plan.conflicts[0].neighbor, "R2")
        self.assertIn("match ip address prefix-list", plan.policy_config_by_node["R1"])

    def _link(self, node: str, neighbor: str):
        return next(item for item in self.topology_plan.bgp_neighbors[node] if item.neighbor == neighbor)

    def _route_row(self, node: str, next_hop_ip: str, local_preference: int, is_best: bool):
        return {
            "node": node,
            "prefix": self.preferred_prefix,
            "next_hop_ip": next_hop_ip,
            "local_preference": local_preference,
            "metric": 0,
            "protocol": "bgp",
            "resolution_status": "resolved",
            "is_best": is_best,
            "raw_row": {"Node": node, "Network": self.preferred_prefix, "Protocol": "bgp"},
        }


if __name__ == "__main__":
    unittest.main()
