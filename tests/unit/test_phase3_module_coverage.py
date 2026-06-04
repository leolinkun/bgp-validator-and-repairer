from __future__ import annotations

import sys
import unittest
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[2]
SRC_ROOT = PROJECT_ROOT / "src"
if str(SRC_ROOT) not in sys.path:
    sys.path.insert(0, str(SRC_ROOT))

from bgp_validator.generator.policy_generator import PolicyGenerator
from bgp_validator.langchain.syntax_rewriter import LLMSyntaxRewriter
from bgp_validator.models import IntentSpec, SyntaxRewriteRequest
from bgp_validator.planner.topology_planner import TopologyPlanner
from tests.helpers.fakes import FakeTextLLM


def topology() -> dict:
    return {
        "nodes": [
            {"name": "R1", "AS": 1, "lo0": "172.16.1.1/24"},
            {"name": "R2", "AS": 2, "lo0": "172.16.2.1/24"},
            {"name": "R3", "AS": 3, "lo0": "172.16.3.1/24"},
        ],
        "edges": [
            {
                "node1": {"name": "R1", "interface": "Fa0/0", "ip address": "10.0.12.1/30"},
                "node2": {"name": "R2", "interface": "Fa0/0", "ip address": "10.0.12.2/30"},
            },
            {
                "node1": {"name": "R2", "interface": "Fa0/1", "ip address": "10.0.23.1/30"},
                "node2": {"name": "R3", "interface": "Fa0/0", "ip address": "10.0.23.2/30"},
            },
        ],
    }


class Phase3ModuleCoverageTests(unittest.TestCase):
    def test_syntax_rewriter_builds_prompt_and_returns_result(self):
        llm = FakeTextLLM(lambda prompt: "hostname R1\n")
        request = SyntaxRewriteRequest(
            round_index=1,
            node="R1",
            trigger_reasons=["parse_error"],
            raw_issues=[{"code": "syntax.parse_error", "message": "bad token", "question_name": "parse"}],
            current_config="hostname R1",
            topology_context={"node": "R1"},
            batfish_context={"rows": 1},
        )

        result = LLMSyntaxRewriter(llm).rewrite(request)

        self.assertEqual(result.node, "R1")
        self.assertEqual(result.rewritten_config, "hostname R1")
        self.assertIn("syntax.parse_error", llm.prompts[0])
        self.assertIn("hostname R1", llm.prompts[0])

    def test_syntax_rewriter_requires_llm(self):
        with self.assertRaisesRegex(ValueError, "llm_required"):
            LLMSyntaxRewriter(None)

    def test_policy_generator_handles_empty_intents(self):
        plan = PolicyGenerator().generate([], TopologyPlanner().build(topology()))

        self.assertEqual(plan.policy_config_by_node, {})
        self.assertEqual(plan.attachments_by_node, {})
        self.assertEqual(plan.policy_rules, [])

    def test_policy_generator_builds_route_maps_and_attachments(self):
        intent = IntentSpec(
            intent_id="intent-1",
            intent_type="bgp_path_preference",
            sources=["R1"],
            destinations=["R3"],
            preferred_paths=[["R1", "R2", "R3"]],
            disfavored_paths=[],
        )

        plan = PolicyGenerator().generate([intent], TopologyPlanner().build(topology()))

        self.assertIn("R1", plan.policy_config_by_node)
        self.assertIn("route-map", plan.policy_config_by_node["R1"])
        self.assertIn("R2", plan.attachments_by_node["R1"])
        self.assertTrue(any(rule.node == "R1" and rule.neighbor == "R2" for rule in plan.policy_rules))

    def test_policy_generator_records_conflicts_for_same_prefix_edge(self):
        intents = [
            IntentSpec(
                intent_id="a",
                intent_type="bgp_path_preference",
                destinations=["R3"],
                preferred_paths=[["R1", "R2", "R3"]],
            ),
            IntentSpec(
                intent_id="b",
                intent_type="bgp_path_preference",
                destinations=["R3"],
                preferred_paths=[["R1", "R3"]],
                disfavored_paths=[["R1", "R2", "R3"]],
            ),
        ]

        plan = PolicyGenerator().generate(intents, TopologyPlanner().build(topology()))

        self.assertTrue(plan.conflicts)

    def test_topology_planner_builds_interfaces_neighbors_and_networks(self):
        plan = TopologyPlanner().build(topology())

        self.assertEqual(plan.devices, ["R1", "R2", "R3"])
        self.assertEqual(plan.interfaces["R1"]["Fa0/0"], "10.0.12.1/30")
        self.assertEqual(plan.bgp_neighbors["R1"][0].neighbor, "R2")
        self.assertIn("10.0.12.0/30", plan.advertised_networks["R1"])

    def test_topology_planner_rejects_missing_edge_interface(self):
        bad = topology()
        del bad["edges"][0]["node1"]["interface"]

        with self.assertRaises(KeyError):
            TopologyPlanner().build(bad)

    def test_topology_planner_rejects_neighbor_without_as(self):
        bad = topology()
        bad["nodes"] = [node for node in bad["nodes"] if node["name"] != "R2"]

        with self.assertRaises(KeyError):
            TopologyPlanner().build(bad)


if __name__ == "__main__":
    unittest.main()
