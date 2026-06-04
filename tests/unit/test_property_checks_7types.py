from __future__ import annotations

import sys
import unittest
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[2]
SRC_ROOT = PROJECT_ROOT / "src"
if str(SRC_ROOT) not in sys.path:
    sys.path.insert(0, str(SRC_ROOT))

from bgp_validator.models import NeighborPlan, Property, TopologyPlan
from bgp_validator.planner.property_checks import build_property_checks


def _topology() -> TopologyPlan:
    return TopologyPlan(
        devices=["AS1_R1", "AS1_R2", "AS2_R1", "AS3_R1"],
        interfaces={},
        as_map={"AS1_R1": 1, "AS1_R2": 1, "AS2_R1": 2, "AS3_R1": 3},
        bgp_neighbors={
            "AS1_R1": [NeighborPlan(neighbor="AS2_R1", local_ip="10.12.0.1", neighbor_ip="10.12.0.2", local_interface="Gi0/0", remote_interface="Gi0/0", remote_as=2)],
            "AS2_R1": [NeighborPlan(neighbor="AS1_R1", local_ip="10.12.0.2", neighbor_ip="10.12.0.1", local_interface="Gi0/0", remote_interface="Gi0/0", remote_as=1)],
            "AS3_R1": [],
        },
        advertised_networks={},
    )


class PropertyChecks7TypesTests(unittest.TestCase):
    def _check(self, prop: Property) -> dict:
        return build_property_checks([prop], _topology())["checks"][0]

    def test_community_tagging_check(self):
        check = self._check(Property(property_id="p", type="community_tagging", scope={"at": "AS1_R1"}, predicate={"prefix": "10.2.2.0/24", "community": "1:100"}))
        self.assertEqual(check["intent_type"], "bgp_community_tagging")
        self.assertEqual(check["community"], "1:100")

    def test_path_preference_check(self):
        check = self._check(Property(property_id="p", type="path_preference", scope={"at": "AS1_R1"}, predicate={"prefix": "10.2.2.0/24", "prefer_egress": "AS1_R2", "over_egress": "AS2_R1"}))
        self.assertEqual(check["intent_type"], "bgp_path_preference_v2")
        self.assertEqual(check["prefer_egress"], "AS1_R2")

    def test_route_aggregation_check(self):
        check = self._check(Property(property_id="p", type="route_aggregation", scope={"at": "AS1_R1"}, predicate={"aggregate": "10.1.0.0/22", "components": ["10.1.1.0/24"]}))
        self.assertEqual(check["intent_type"], "bgp_route_aggregation")
        self.assertEqual(check["aggregate"], "10.1.0.0/22")

    def test_med_manipulation_check(self):
        check = self._check(Property(property_id="p", type="med_manipulation", scope={"at": "AS1_R1"}, predicate={"prefix": "10.2.2.0/24", "preferred_ingress": "AS1_R2", "other_ingress": "AS2_R1"}))
        self.assertEqual(check["intent_type"], "bgp_med_manipulation")
        self.assertEqual(check["other_ingress"], "AS2_R1")

    def test_no_transit_check(self):
        check = self._check(Property(property_id="p", type="no_transit", scope={"src_as": 1, "dst_as": 2, "forbidden_as": 3}, predicate={"prefixes": ["10.2.2.0/24"]}))
        self.assertEqual(check["intent_type"], "bgp_no_transit")
        self.assertEqual(check["forbidden_as_borders"], ["AS3_R1"])

    def test_local_preference_check(self):
        check = self._check(Property(property_id="p", type="local_preference", scope={"at": "AS1_R1"}, predicate={"prefix": "10.2.2.0/24", "prefer_egress": "AS1_R2", "over_egress": "AS2_R1", "prefer_via": 2, "over_via": 3}))
        self.assertEqual(check["intent_type"], "bgp_local_preference_global")
        self.assertEqual(check["prefer_via"], 2)

    def test_as_path_prepend_check(self):
        check = self._check(Property(property_id="p", type="as_path_prepend", scope={"from_as": 1, "to_as": 2}, predicate={"prefix": "10.1.1.0/24", "prepend_count": 2}))
        self.assertEqual(check["intent_type"], "bgp_as_path_prepend")
        self.assertEqual(check["from_as_borders"], ["AS1_R1", "AS1_R2"])


if __name__ == "__main__":
    unittest.main()
