from __future__ import annotations

import sys
import unittest
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[2]
SRC_ROOT = PROJECT_ROOT / "src"
if str(SRC_ROOT) not in sys.path:
    sys.path.insert(0, str(SRC_ROOT))

from bgp_validator.models import Property, TopologyPlan
from bgp_validator.planner.property_checks import build_property_checks


def _make_topology_plan() -> TopologyPlan:
    return TopologyPlan(
        devices=["AS1_R1", "AS1_R2", "AS2_R1", "AS3_R1"],
        interfaces={},
        as_map={"AS1_R1": 1, "AS1_R2": 1, "AS2_R1": 2, "AS3_R1": 3},
        bgp_neighbors={},
        advertised_networks={},
    )


class BuildPropertyChecksTests(unittest.TestCase):
    def test_export_constraint_resolves_as_borders(self):
        prop = Property(
            property_id="prop_1",
            type="export_constraint",
            scope={"from_as": 2, "to_as": 1},
            predicate={"prefix": "10.3.2.0/24", "action": "deny"},
        )

        result = build_property_checks([prop], _make_topology_plan())

        self.assertEqual(len(result["checks"]), 1)
        check = result["checks"][0]
        self.assertEqual(check["intent_type"], "bgp_export_constraint")
        self.assertEqual(check["from_as"], 2)
        self.assertEqual(check["to_as"], 1)
        self.assertEqual(check["from_as_borders"], ["AS2_R1"])
        self.assertEqual(check["to_as_borders"], ["AS1_R1", "AS1_R2"])
        self.assertEqual(check["prefix"], "10.3.2.0/24")
        self.assertEqual(check["action"], "deny")

    def test_isolation_passes_through_fields(self):
        prop = Property(
            property_id="prop_2",
            type="isolation",
            scope={"at": "AS2_R1"},
            predicate={"prefix": "10.1.3.0/24"},
            expect=True,
        )

        result = build_property_checks([prop], _make_topology_plan())

        check = result["checks"][0]
        self.assertEqual(check["intent_type"], "bgp_isolation")
        self.assertEqual(check["at"], "AS2_R1")
        self.assertEqual(check["prefix"], "10.1.3.0/24")
        self.assertTrue(check["expect_isolated"])

    def test_multiple_properties_preserve_order(self):
        props = [
            Property(
                property_id="p1",
                type="isolation",
                scope={"at": "AS1_R1"},
                predicate={"prefix": "10.0.0.0/24"},
            ),
            Property(
                property_id="p2",
                type="export_constraint",
                scope={"from_as": 1, "to_as": 2},
                predicate={"prefix": "10.1.0.0/24", "action": "permit"},
            ),
        ]

        result = build_property_checks(props, _make_topology_plan())

        self.assertEqual([check["intent_id"] for check in result["checks"]], ["p1", "p2"])

    def test_empty_properties_raises(self):
        with self.assertRaises(ValueError):
            build_property_checks([], _make_topology_plan())

    def test_export_constraint_missing_action_raises(self):
        prop = Property(
            property_id="bad",
            type="export_constraint",
            scope={"from_as": 1, "to_as": 2},
            predicate={"prefix": "10.0.0.0/24"},
        )

        with self.assertRaises(ValueError):
            build_property_checks([prop], _make_topology_plan())

    def test_export_constraint_invalid_action_raises(self):
        prop = Property(
            property_id="bad",
            type="export_constraint",
            scope={"from_as": 1, "to_as": 2},
            predicate={"prefix": "10.0.0.0/24", "action": "block"},
        )

        with self.assertRaises(ValueError):
            build_property_checks([prop], _make_topology_plan())

    def test_isolation_missing_at_raises(self):
        prop = Property(
            property_id="bad",
            type="isolation",
            scope={},
            predicate={"prefix": "10.0.0.0/24"},
        )

        with self.assertRaises(ValueError):
            build_property_checks([prop], _make_topology_plan())

    def test_unknown_as_raises(self):
        prop = Property(
            property_id="bad",
            type="export_constraint",
            scope={"from_as": 99, "to_as": 1},
            predicate={"prefix": "10.0.0.0/24", "action": "deny"},
        )

        with self.assertRaises(ValueError):
            build_property_checks([prop], _make_topology_plan())


if __name__ == "__main__":
    unittest.main()
