from __future__ import annotations

import sys
import unittest
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[2]
SRC_ROOT = PROJECT_ROOT / "src"
if str(SRC_ROOT) not in sys.path:
    sys.path.insert(0, str(SRC_ROOT))

from bgp_validator.models import (
    BatfishFactBundle,
    NeighborPlan,
    PolicyPlan,
    Property,
    TopologyPlan,
)
from bgp_validator.planner.property_checks import build_property_checks
from bgp_validator.verifiers.global_intent import GlobalIntentVerifier


def _topology() -> TopologyPlan:
    return TopologyPlan(
        devices=["AS1_R1", "AS1_R2", "AS2_R1", "AS3_R1"],
        interfaces={},
        as_map={"AS1_R1": 1, "AS1_R2": 1, "AS2_R1": 2, "AS3_R1": 3},
        bgp_neighbors={
            "AS1_R1": [
                NeighborPlan(
                    neighbor="AS2_R1",
                    local_ip="10.12.0.1",
                    neighbor_ip="10.12.0.2",
                    local_interface="GigabitEthernet0/0",
                    remote_interface="GigabitEthernet0/0",
                    remote_as=2,
                ),
            ],
            "AS2_R1": [
                NeighborPlan(
                    neighbor="AS1_R1",
                    local_ip="10.12.0.2",
                    neighbor_ip="10.12.0.1",
                    local_interface="GigabitEthernet0/0",
                    remote_interface="GigabitEthernet0/0",
                    remote_as=1,
                ),
                NeighborPlan(
                    neighbor="AS3_R1",
                    local_ip="10.23.0.2",
                    neighbor_ip="10.23.0.3",
                    local_interface="GigabitEthernet0/1",
                    remote_interface="GigabitEthernet0/1",
                    remote_as=3,
                ),
            ],
            "AS3_R1": [
                NeighborPlan(
                    neighbor="AS2_R1",
                    local_ip="10.23.0.3",
                    neighbor_ip="10.23.0.2",
                    local_interface="GigabitEthernet0/0",
                    remote_interface="GigabitEthernet0/1",
                    remote_as=2,
                ),
            ],
        },
        advertised_networks={"AS3_R1": ["10.3.2.0/24"]},
    )


def _facts(
    routes: list[dict],
    *,
    bgp_session_status: list[dict] | None = None,
    bgp_peers: list[dict] | None = None,
) -> BatfishFactBundle:
    return BatfishFactBundle(
        available=True,
        source="batfish",
        snapshot_name="snapshot",
        routes_or_bgp_rib=routes,
        bgp_session_status=bgp_session_status or [],
        bgp_peers=bgp_peers or [],
    )


def _route(
    node: str,
    prefix: str,
    *,
    received_from_ip: str = "",
    protocol: str = "bgp",
    as_path: str = "",
    is_best: bool = True,
) -> dict:
    return {
        "node": node,
        "prefix": prefix,
        "next_hop_ip": received_from_ip,
        "local_preference": "100",
        "metric": "0",
        "protocol": protocol,
        "route_source": "",
        "is_best": is_best,
        "as_path": as_path,
        "received_from_ip": received_from_ip,
        "resolution_status": "resolved",
    }


class ExportConstraintVerifierTests(unittest.TestCase):
    def setUp(self):
        self.topology = _topology()
        self.policy = PolicyPlan()
        self.verifier = GlobalIntentVerifier()

    def _checks(self, prop: Property) -> dict:
        return build_property_checks([prop], self.topology)

    def test_deny_passes_when_no_route_received_from_source(self):
        prop = Property(
            property_id="p1",
            type="export_constraint",
            scope={"from_as": 2, "to_as": 1},
            predicate={"prefix": "10.3.2.0/24", "action": "deny"},
        )

        issues = self.verifier.verify(
            configs={},
            topology_plan=self.topology,
            intent_checks=self._checks(prop),
            policy_plan=self.policy,
            batfish_facts=_facts([]),
        )

        self.assertEqual([i for i in issues if i.code == "global.policy.export_constraint.violated"], [])

    def test_deny_fails_when_route_received_from_source(self):
        prop = Property(
            property_id="p1",
            type="export_constraint",
            scope={"from_as": 2, "to_as": 1},
            predicate={"prefix": "10.3.2.0/24", "action": "deny"},
        )

        issues = self.verifier.verify(
            configs={},
            topology_plan=self.topology,
            intent_checks=self._checks(prop),
            policy_plan=self.policy,
            batfish_facts=_facts([_route("AS1_R1", "10.3.2.0/24", received_from_ip="10.12.0.2")]),
        )

        violations = [i for i in issues if i.code == "global.policy.export_constraint.violated"]
        self.assertEqual(len(violations), 1)
        self.assertEqual(violations[0].scope.node, "AS2_R1")
        self.assertEqual(violations[0].repair_intent.strategy, "deterministic")
        self.assertEqual(violations[0].details["offending_node"], "AS1_R1")
        self.assertEqual(violations[0].details["offending_route_received_from_node"], "AS2_R1")
        self.assertEqual(violations[0].details["outbound_neighbor_ip"], "10.12.0.1")

    def test_deny_prefers_direct_border_route_over_internal_ibgp_propagation(self):
        topology = TopologyPlan(
            devices=["AS1_R1", "AS1_R2", "AS2_R1"],
            interfaces={},
            as_map={"AS1_R1": 1, "AS1_R2": 1, "AS2_R1": 2},
            bgp_neighbors={
                "AS1_R1": [
                    NeighborPlan(
                        neighbor="AS1_R2",
                        local_ip="1.1.1.1",
                        neighbor_ip="1.1.2.2",
                        local_interface="Loopback0",
                        remote_interface="Loopback0",
                        remote_as=1,
                    )
                ],
                "AS1_R2": [
                    NeighborPlan(
                        neighbor="AS1_R1",
                        local_ip="1.1.2.2",
                        neighbor_ip="1.1.1.1",
                        local_interface="Loopback0",
                        remote_interface="Loopback0",
                        remote_as=1,
                    ),
                    NeighborPlan(
                        neighbor="AS2_R1",
                        local_ip="172.16.12.1",
                        neighbor_ip="172.16.12.2",
                        local_interface="GigabitEthernet0/2",
                        remote_interface="GigabitEthernet0/2",
                        remote_as=2,
                    ),
                ],
                "AS2_R1": [
                    NeighborPlan(
                        neighbor="AS1_R2",
                        local_ip="172.16.12.2",
                        neighbor_ip="172.16.12.1",
                        local_interface="GigabitEthernet0/2",
                        remote_interface="GigabitEthernet0/2",
                        remote_as=1,
                    )
                ],
            },
            advertised_networks={},
        )
        prop = Property(
            property_id="p1",
            type="export_constraint",
            scope={"from_as": 2, "to_as": 1},
            predicate={"prefix": "10.3.3.0/24", "action": "deny"},
        )

        issues = self.verifier.verify(
            configs={},
            topology_plan=topology,
            intent_checks=build_property_checks([prop], topology),
            policy_plan=self.policy,
            batfish_facts=_facts(
                [
                    _route(
                        "AS1_R1",
                        "10.3.3.0/24",
                        received_from_ip="1.1.2.2",
                        protocol="ibgp",
                        as_path="2 3",
                    ),
                    _route(
                        "AS1_R2",
                        "10.3.3.0/24",
                        received_from_ip="172.16.12.2",
                        protocol="bgp",
                        as_path="2 3",
                    ),
                ]
            ),
        )

        violations = [i for i in issues if i.code == "global.policy.export_constraint.violated"]
        self.assertEqual(len(violations), 1)
        self.assertEqual(violations[0].scope.node, "AS2_R1")
        self.assertEqual(violations[0].repair_intent.strategy, "deterministic")
        self.assertEqual(violations[0].details["match_source"], "direct_received_from_as")
        self.assertEqual(violations[0].details["offending_node"], "AS1_R2")
        self.assertEqual(violations[0].details["offending_route_received_from_node"], "AS2_R1")
        self.assertEqual(violations[0].details["outbound_filter_node"], "AS2_R1")
        self.assertEqual(violations[0].details["outbound_neighbor_ip"], "172.16.12.1")

    def test_permit_passes_when_route_received(self):
        prop = Property(
            property_id="p1",
            type="export_constraint",
            scope={"from_as": 2, "to_as": 1},
            predicate={"prefix": "10.3.2.0/24", "action": "permit"},
        )

        issues = self.verifier.verify(
            configs={},
            topology_plan=self.topology,
            intent_checks=self._checks(prop),
            policy_plan=self.policy,
            batfish_facts=_facts([_route("AS1_R1", "10.3.2.0/24", received_from_ip="10.12.0.2")]),
        )

        self.assertEqual([i for i in issues if i.code == "global.policy.export_constraint.violated"], [])

    def test_permit_fails_when_no_route_received(self):
        prop = Property(
            property_id="p1",
            type="export_constraint",
            scope={"from_as": 2, "to_as": 1},
            predicate={"prefix": "10.3.2.0/24", "action": "permit"},
        )

        issues = self.verifier.verify(
            configs={},
            topology_plan=self.topology,
            intent_checks=self._checks(prop),
            policy_plan=self.policy,
            batfish_facts=_facts([]),
        )

        violations = [i for i in issues if i.code == "global.policy.export_constraint.violated"]
        self.assertEqual(len(violations), 1)
        self.assertEqual(violations[0].scope.node, "AS2_R1")
        self.assertEqual(violations[0].details["repair_kind"], "positive_propagation")
        self.assertEqual(violations[0].details["source_border_nodes"], ["AS2_R1"])
        self.assertEqual(violations[0].details["target_border_nodes"], ["AS1_R1"])
        self.assertIn("AS2_R1", violations[0].repair_intent.allowed_nodes)

    def test_permit_failure_records_wrong_source_routes(self):
        prop = Property(
            property_id="p1",
            type="export_constraint",
            scope={"from_as": 2, "to_as": 1},
            predicate={"prefix": "10.3.2.0/24", "action": "permit"},
        )

        issues = self.verifier.verify(
            configs={},
            topology_plan=self.topology,
            intent_checks=self._checks(prop),
            policy_plan=self.policy,
            batfish_facts=_facts([_route("AS1_R1", "10.3.2.0/24", received_from_ip="10.23.0.3")]),
        )

        violations = [i for i in issues if i.code == "global.policy.export_constraint.violated"]
        self.assertEqual(len(violations), 1)
        self.assertEqual(violations[0].details["target_received_routes"][0]["received_from_as"], 3)
        self.assertEqual(violations[0].details["repair_subtype"], "source_origination_missing")

    def test_permit_is_inconclusive_when_target_rib_only_shows_other_as_path(self):
        prop = Property(
            property_id="p1",
            type="export_constraint",
            scope={"from_as": 2, "to_as": 1},
            predicate={"prefix": "10.3.2.0/24", "action": "permit"},
        )
        configs = {
            "AS2_R1": "\n".join(
                [
                    "router bgp 2",
                    " network 10.3.2.0 mask 255.255.255.0",
                    " neighbor 10.12.0.1 remote-as 1",
                    " neighbor 10.12.0.1 route-map EXPORT out",
                ]
            )
        }

        issues = self.verifier.verify(
            configs=configs,
            topology_plan=self.topology,
            intent_checks=self._checks(prop),
            policy_plan=self.policy,
            batfish_facts=_facts(
                [
                    _route("AS2_R1", "10.3.2.0/24", received_from_ip="0.0.0.0", as_path=""),
                    _route("AS1_R1", "10.3.2.0/24", received_from_ip="10.23.0.3", as_path="3"),
                ],
                bgp_session_status=[
                    {"node": "AS2_R1", "neighbor": "AS1_R1", "status": "ESTABLISHED"},
                ],
                bgp_peers=[
                    {"node": "AS2_R1", "peer_ip": "10.12.0.1", "export_policy": "EXPORT"},
                ],
            ),
        )

        violations = [i for i in issues if i.code == "global.policy.export_constraint.violated"]
        inconclusive = [i for i in issues if i.code == "global.policy.evidence.inconclusive"]
        self.assertEqual(violations, [])
        self.assertEqual(len(inconclusive), 1)
        self.assertEqual(inconclusive[0].repair_intent.strategy, "manual_only")
        self.assertEqual(inconclusive[0].details["evidence_result"]["status"], "INCONCLUSIVE")
        self.assertEqual(inconclusive[0].details["evidence_result"]["level"], "target_rib_fallback")


class IsolationVerifierTests(unittest.TestCase):
    def setUp(self):
        self.topology = _topology()
        self.policy = PolicyPlan()
        self.verifier = GlobalIntentVerifier()

    def _checks(self, prop: Property) -> dict:
        return build_property_checks([prop], self.topology)

    def test_expect_isolated_passes_when_no_route(self):
        prop = Property(
            property_id="p2",
            type="isolation",
            scope={"at": "AS2_R1"},
            predicate={"prefix": "10.1.3.0/24"},
            expect=True,
        )

        issues = self.verifier.verify(
            configs={},
            topology_plan=self.topology,
            intent_checks=self._checks(prop),
            policy_plan=self.policy,
            batfish_facts=_facts([]),
        )

        self.assertEqual([i for i in issues if i.code == "global.policy.isolation.violated"], [])

    def test_expect_isolated_fails_when_route_present(self):
        prop = Property(
            property_id="p2",
            type="isolation",
            scope={"at": "AS2_R1"},
            predicate={"prefix": "10.1.3.0/24"},
            expect=True,
        )

        issues = self.verifier.verify(
            configs={},
            topology_plan=self.topology,
            intent_checks=self._checks(prop),
            policy_plan=self.policy,
            batfish_facts=_facts([_route("AS2_R1", "10.1.3.0/24", received_from_ip="10.12.0.1")]),
        )

        violations = [i for i in issues if i.code == "global.policy.isolation.violated"]
        self.assertEqual(len(violations), 1)
        self.assertEqual(violations[0].scope.node, "AS1_R1")
        self.assertEqual(violations[0].repair_intent.strategy, "deterministic")
        self.assertEqual(violations[0].details["at_node"], "AS2_R1")
        self.assertEqual(violations[0].details["offending_route_received_from_node"], "AS1_R1")

    def test_expect_reachable_passes_when_route_present(self):
        prop = Property(
            property_id="p2",
            type="isolation",
            scope={"at": "AS2_R1"},
            predicate={"prefix": "10.1.3.0/24"},
            expect=False,
        )

        issues = self.verifier.verify(
            configs={},
            topology_plan=self.topology,
            intent_checks=self._checks(prop),
            policy_plan=self.policy,
            batfish_facts=_facts([_route("AS2_R1", "10.1.3.0/24", received_from_ip="10.12.0.1")]),
        )

        self.assertEqual([i for i in issues if i.code == "global.policy.isolation.violated"], [])

    def test_expect_reachable_fails_when_no_route(self):
        prop = Property(
            property_id="p2",
            type="isolation",
            scope={"at": "AS2_R1"},
            predicate={"prefix": "10.1.3.0/24"},
            expect=False,
        )

        issues = self.verifier.verify(
            configs={},
            topology_plan=self.topology,
            intent_checks=self._checks(prop),
            policy_plan=self.policy,
            batfish_facts=_facts([]),
        )

        violations = [i for i in issues if i.code == "global.policy.isolation.violated"]
        self.assertEqual(len(violations), 1)
        self.assertEqual(violations[0].repair_intent.strategy, "llm")


if __name__ == "__main__":
    unittest.main()
