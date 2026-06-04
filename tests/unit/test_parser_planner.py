from __future__ import annotations

import sys
import unittest
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[2]
SRC_ROOT = PROJECT_ROOT / "src"
if str(SRC_ROOT) not in sys.path:
    sys.path.insert(0, str(SRC_ROOT))

from bgp_validator.models import CaseData, IntentSpec
from bgp_validator.planner.intent_checks import build_intent_checks
from bgp_validator.planner.intent_parser import IntentParser
from bgp_validator.planner.topology_planner import TopologyPlanner
from tests.helpers.fakes import FakeTextLLM


class ParserPlannerTests(unittest.TestCase):
    def setUp(self):
        self.case = CaseData(
            case_name="synthetic",
            case_dir=str(PROJECT_ROOT / "tests" / "fixtures" / "synthetic"),
            intent_text="Prefer R1 to reach R4 via R2 instead of R3.",
            topology={
                "nodes": [
                    {"name": "R1", "AS": 1, "lo0": "172.16.1.1/24"},
                    {"name": "R2", "AS": 2, "lo0": "172.16.2.1/24"},
                    {"name": "R3", "AS": 3, "lo0": "172.16.3.1/24"},
                    {"name": "R4", "AS": 4, "lo0": "172.16.4.1/24"},
                ],
                "edges": [
                    {
                        "node1": {"name": "R1", "interface": "Fa0/0", "ip address": "10.0.12.1/30"},
                        "node2": {"name": "R2", "interface": "Fa0/0", "ip address": "10.0.12.2/30"},
                    },
                    {
                        "node1": {"name": "R1", "interface": "Fa0/1", "ip address": "10.0.13.1/30"},
                        "node2": {"name": "R3", "interface": "Fa0/0", "ip address": "10.0.13.2/30"},
                    },
                    {
                        "node1": {"name": "R2", "interface": "Fa0/1", "ip address": "10.0.24.1/30"},
                        "node2": {"name": "R4", "interface": "Fa0/0", "ip address": "10.0.24.2/30"},
                    },
                    {
                        "node1": {"name": "R3", "interface": "Fa0/1", "ip address": "10.0.34.1/30"},
                        "node2": {"name": "R4", "interface": "Fa0/1", "ip address": "10.0.34.2/30"},
                    },
                ],
            },
            configs={
                "R1": "hostname R1\ninterface lo0\n ip address 172.16.1.1 255.255.255.0\n",
                "R2": "hostname R2\n",
                "R3": "hostname R3\n",
                "R4": "hostname R4\n",
            },
        )

    def test_intent_parser_extracts_path_preference(self):
        llm = FakeTextLLM(
            lambda prompt: (
                '{"intents": [{"intent_id": "intent-1", "intent_type": "bgp_path_preference", '
                '"sources": ["R1"], "destinations": ["R4"], "preferred_paths": [["R1", "R2", "R4"]], '
                '"disfavored_paths": [["R1", "R3", "R4"]], "required_reachability": ["R1->R4"]}]}'
            )
        )
        intents = IntentParser(llm=llm).parse(self.case.intent_text)
        self.assertEqual(len(intents), 1)
        self.assertEqual(intents[0].intent_type, "bgp_path_preference")
        self.assertEqual(intents[0].sources, ["R1"])
        self.assertEqual(intents[0].destinations, ["R4"])
        self.assertEqual(intents[0].preferred_paths[0], ["R1", "R2", "R4"])
        self.assertEqual(intents[0].disfavored_paths[0], ["R1", "R3", "R4"])
        checks = build_intent_checks(intents)
        self.assertEqual(checks["checks"][0]["intent_type"], "bgp_path_preference")

    def test_intent_parser_requires_llm(self):
        with self.assertRaisesRegex(ValueError, "LLM is required"):
            IntentParser(llm=None)

    def test_topology_planner_builds_neighbors_and_networks(self):
        plan = TopologyPlanner().build(self.case.topology)
        self.assertEqual(sorted(plan.devices), ["R1", "R2", "R3", "R4"])
        self.assertEqual(len(plan.bgp_neighbors["R1"]), 2)
        networks = set(plan.advertised_networks["R1"])
        self.assertIn("172.16.1.0/24", networks)
        self.assertIn("10.0.12.0/30", networks)

    def test_case_loader_reads_input_configs(self):
        self.assertEqual(sorted(self.case.configs), ["R1", "R2", "R3", "R4"])
        self.assertIn("hostname R1", self.case.configs["R1"])

    def test_build_intent_checks_skips_self_loop_connectivity_expansion(self):
        intents = [
            IntentSpec(
                intent_id="intent-connectivity",
                intent_type="bgp_connectivity",
                sources=["Atlanta", "Washington"],
                destinations=["Atlanta", "Washington"],
                required_reachability=["Atlanta", "Washington"],
            )
        ]

        with self.assertRaisesRegex(ValueError, "No verifiable BGP intent checks"):
            build_intent_checks(intents)

    def test_build_intent_checks_expands_explicit_reachability_pairs(self):
        intents = [
            IntentSpec(
                intent_id="intent-reachability",
                intent_type="bgp_connectivity",
                sources=["R1", "R4"],
                destinations=["R1", "R4"],
                required_reachability=["R1->R4", "R4->R1", "R1->R1"],
            )
        ]

        checks = build_intent_checks(intents)

        self.assertEqual(
            checks["checks"],
            [
                {"intent_id": "intent-reachability", "intent_type": "bgp_reachability", "source": "R1", "destination": "R4"},
                {"intent_id": "intent-reachability", "intent_type": "bgp_reachability", "source": "R4", "destination": "R1"},
            ],
        )

    def test_build_intent_checks_skips_prefix_destination_path_preference(self):
        intents = [
            IntentSpec(
                intent_id="intent-prepend-derived",
                intent_type="bgp_path_preference",
                sources=["AS2"],
                destinations=["10.2.2.0/24"],
                preferred_paths=[["AS2", "AS3", "AS4"]],
                disfavored_paths=[["AS2", "AS3"]],
            )
        ]

        with self.assertRaisesRegex(ValueError, "No verifiable BGP intent checks"):
            build_intent_checks(intents)

    def test_build_intent_checks_skips_as_level_path_preference(self):
        intents = [
            IntentSpec(
                intent_id="intent-as-path",
                intent_type="path_preference",
                sources=["AS3"],
                destinations=["AS4"],
                preferred_paths=[["AS3", "AS4"]],
                disfavored_paths=[["AS3", "AS1", "AS4"]],
            )
        ]

        with self.assertRaisesRegex(ValueError, "No verifiable BGP intent checks"):
            build_intent_checks(intents)

    def test_build_intent_checks_skips_policy_paths_when_properties_exist(self):
        intents = [
            IntentSpec(
                intent_id="intent-shadow",
                intent_type="bgp_path_preference",
                sources=["R1"],
                destinations=["R4"],
                preferred_paths=[["R1", "R2", "R4"]],
            )
        ]

        with self.assertRaisesRegex(ValueError, "No verifiable BGP intent checks"):
            build_intent_checks(intents, structured_property_types={"as_path_prepend"})


if __name__ == "__main__":
    unittest.main()
