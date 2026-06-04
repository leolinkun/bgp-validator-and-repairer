from __future__ import annotations

import sys
import unittest
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[2]
SRC_ROOT = PROJECT_ROOT / "src"
if str(SRC_ROOT) not in sys.path:
    sys.path.insert(0, str(SRC_ROOT))

from bgp_validator.models import BatfishFactBundle, NeighborPlan, PolicyPlan, TopologyPlan
from bgp_validator.verifiers.global_intent import GlobalIntentVerifier


def _topology() -> TopologyPlan:
    return TopologyPlan(
        devices=["AS1_R1", "AS1_R2", "AS2_R1", "AS3_R1"],
        interfaces={},
        as_map={"AS1_R1": 1, "AS1_R2": 1, "AS2_R1": 2, "AS3_R1": 3},
        bgp_neighbors={
            "AS1_R1": [
                NeighborPlan(neighbor="AS1_R2", local_ip="10.11.0.1", neighbor_ip="10.11.0.2", local_interface="Gi0/0", remote_interface="Gi0/0", remote_as=1),
                NeighborPlan(neighbor="AS2_R1", local_ip="10.12.0.1", neighbor_ip="10.12.0.2", local_interface="Gi0/1", remote_interface="Gi0/0", remote_as=2),
            ],
            "AS1_R2": [NeighborPlan(neighbor="AS1_R1", local_ip="10.11.0.2", neighbor_ip="10.11.0.1", local_interface="Gi0/0", remote_interface="Gi0/0", remote_as=1)],
            "AS2_R1": [NeighborPlan(neighbor="AS1_R1", local_ip="10.12.0.2", neighbor_ip="10.12.0.1", local_interface="Gi0/0", remote_interface="Gi0/1", remote_as=1)],
            "AS3_R1": [],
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
        "next_hop_ip": kwargs.pop("next_hop_ip", "10.12.0.2"),
        "received_from_ip": kwargs.pop("received_from_ip", "10.12.0.2"),
        "local_preference": kwargs.pop("local_preference", 100),
        "metric": kwargs.pop("metric", 0),
        "protocol": "bgp",
        "is_best": kwargs.pop("is_best", True),
        "resolution_status": "resolved",
        "as_path": kwargs.pop("as_path", ""),
        "raw_row": kwargs.pop("raw_row", {}),
    }
    row.update(kwargs)
    return row


class GlobalVerifier7TypesTests(unittest.TestCase):
    def setUp(self):
        self.verifier = GlobalIntentVerifier()
        self.topology = _topology()

    def _issues(self, check: dict, routes: list[dict], configs: dict[str, str] | None = None):
        return self._issues_with_all_routes(check, routes, all_routes=None, configs=configs)

    def _issues_with_all_routes(
        self,
        check: dict,
        routes: list[dict],
        all_routes: list[dict] | None = None,
        configs: dict[str, str] | None = None,
    ):
        return self.verifier.verify(
            configs=configs or {},
            topology_plan=self.topology,
            intent_checks={"checks": [check]},
            policy_plan=PolicyPlan(),
            batfish_facts=_facts(routes, all_routes=all_routes),
        )

    def test_community_tagging(self):
        check = {"intent_type": "bgp_community_tagging", "at": "AS1_R1", "prefix": "10.2.2.0/24", "community": "1:100", "expect": True}
        self.assertEqual(self._issues(check, [_route("AS1_R1", "10.2.2.0/24", raw_row={"Communities": ["1:100"]})]), [])
        issues = self._issues(check, [_route("AS1_R1", "10.2.2.0/24", raw_row={"Communities": []})])
        self.assertEqual(issues[0].code, "global.policy.community_tagging.violated")
        self.assertEqual(issues[0].repair_intent.strategy, "deterministic")

    def test_path_preference(self):
        check = {"intent_type": "bgp_path_preference_v2", "at": "AS1_R1", "prefix": "10.2.2.0/24", "prefer_egress": "AS2_R1", "over_egress": "AS1_R2"}
        self.assertEqual(self._issues(check, [_route("AS1_R1", "10.2.2.0/24", next_hop_ip="10.12.0.2")]), [])
        issues = self._issues(check, [_route("AS1_R1", "10.2.2.0/24", next_hop_ip="10.11.0.2", received_from_ip="10.11.0.2")])
        self.assertEqual(issues[0].code, "global.policy.path_preference.violated")

    def test_path_preference_reports_neighbor_policy_context(self):
        check = {
            "intent_type": "bgp_path_preference_v2",
            "at": "AS1_R1",
            "prefix": "10.2.2.0/24",
            "prefer_egress": "AS2_R1",
            "over_egress": "AS1_R2",
        }
        configs = {
            "AS1_R1": "\n".join([
                "hostname AS1_R1",
                "router bgp 1",
                " neighbor 10.12.0.2 route-map PREFER_AS2 in",
                " neighbor 10.11.0.2 route-map FROM_AS1_R2 in",
                "!",
                "route-map PREFER_AS2 permit 10",
                " match ip address prefix-list PFX",
                " set local-preference 200",
                "!",
                "route-map FROM_AS1_R2 permit 10",
                " set local-preference 100",
                "!",
            ])
        }
        best_rows = [_route("AS1_R1", "10.2.2.0/24", next_hop_ip="10.11.0.2", received_from_ip="10.11.0.2")]
        all_rows = [
            _route("AS1_R1", "10.2.2.0/24", next_hop_ip="10.12.0.2", received_from_ip="10.12.0.2", is_best=False),
            _route("AS1_R1", "10.2.2.0/24", next_hop_ip="10.11.0.2", received_from_ip="10.11.0.2"),
        ]

        issues = self._issues_with_all_routes(check, best_rows, all_routes=all_rows, configs=configs)

        details = issues[0].details
        self.assertEqual(details["preferred_neighbor_ip"], "10.12.0.2")
        self.assertEqual(details["over_neighbor_ip"], "10.11.0.2")
        self.assertEqual(details["preferred_inbound_route_map"], "PREFER_AS2")
        self.assertEqual(details["over_inbound_route_map"], "FROM_AS1_R2")
        self.assertEqual(len(details["candidate_routes"]), 2)
        policy_by_neighbor = {item["neighbor_node"]: item for item in details["neighbor_policy_context"]}
        self.assertIn("set local-preference 200", policy_by_neighbor["AS2_R1"]["inbound_route_map_block"])

    def test_path_preference_empty_candidates_routes_to_visibility_repair(self):
        check = {
            "intent_type": "bgp_path_preference_v2",
            "at": "AS1_R1",
            "prefix": "10.2.2.0/24",
            "prefer_egress": "AS2_R1",
            "over_egress": "AS1_R2",
        }
        configs = {
            "AS3_R1": "\n".join([
                "hostname AS3_R1",
                "router bgp 3",
                " network 10.2.2.0 mask 255.255.255.0",
                "!",
            ])
        }

        issues = self._issues(check, [], configs=configs)

        details = issues[0].details
        self.assertEqual(details["repair_subtype"], "path_preference_route_visibility_missing")
        self.assertIn("AS3_R1", details["network_without_local_route_nodes"])
        self.assertIn("AS3_R1", issues[0].repair_intent.allowed_nodes)
        self.assertEqual(details["missing_static_route"], "ip route 10.2.2.0 255.255.255.0 Null0")

    def test_path_preference_empty_candidates_targets_internal_visibility_block(self):
        topology = TopologyPlan(
            devices=["AS2_R1", "AS2_R2", "AS2_R3", "AS2_R4"],
            interfaces={},
            as_map={"AS2_R1": 2, "AS2_R2": 2, "AS2_R3": 2, "AS2_R4": 2},
            bgp_neighbors={
                "AS2_R1": [NeighborPlan(neighbor="AS2_R2", local_ip="192.168.2.1", neighbor_ip="192.168.2.2", local_interface="Gi0/1", remote_interface="Gi0/1", remote_as=2)],
                "AS2_R2": [
                    NeighborPlan(neighbor="AS2_R1", local_ip="192.168.2.2", neighbor_ip="192.168.2.1", local_interface="Gi0/1", remote_interface="Gi0/1", remote_as=2),
                    NeighborPlan(neighbor="AS2_R3", local_ip="192.168.2.5", neighbor_ip="192.168.2.6", local_interface="Gi0/2", remote_interface="Gi0/1", remote_as=2),
                ],
                "AS2_R3": [
                    NeighborPlan(neighbor="AS2_R2", local_ip="192.168.2.6", neighbor_ip="192.168.2.5", local_interface="Gi0/1", remote_interface="Gi0/2", remote_as=2),
                    NeighborPlan(neighbor="AS2_R4", local_ip="192.168.2.9", neighbor_ip="192.168.2.10", local_interface="Gi0/2", remote_interface="Gi0/1", remote_as=2),
                ],
                "AS2_R4": [NeighborPlan(neighbor="AS2_R3", local_ip="192.168.2.10", neighbor_ip="192.168.2.9", local_interface="Gi0/1", remote_interface="Gi0/2", remote_as=2)],
            },
            advertised_networks={},
        )
        check = {
            "intent_type": "bgp_path_preference_v2",
            "at": "AS2_R3",
            "prefix": "10.3.2.0/24",
            "prefer_egress": "AS2_R1",
            "over_egress": "AS2_R4",
        }
        routes = [
            _route("AS2_R1", "10.3.2.0/24", next_hop_ip="172.16.23.2", received_from_ip="172.16.23.2"),
            _route("AS2_R2", "10.3.2.0/24", next_hop_ip="192.168.2.1", received_from_ip="192.168.2.1"),
        ]

        issues = self.verifier.verify(
            configs={},
            topology_plan=topology,
            intent_checks={"checks": [check]},
            policy_plan=PolicyPlan(),
            batfish_facts=_facts(routes, all_routes=routes),
        )

        block = issues[0].details["preferred_visibility_block"]
        self.assertEqual(block["upstream_node"], "AS2_R2")
        self.assertEqual(block["downstream_node"], "AS2_R3")
        self.assertEqual(block["target_neighbor_ip"], "192.168.2.6")
        self.assertEqual(issues[0].repair_intent.allowed_nodes, ["AS2_R2", "AS2_R3"])
        self.assertEqual(issues[0].details["missing_static_route"], "")

    def test_path_preference_visibility_block_uses_configured_loopback_peer(self):
        topology = TopologyPlan(
            devices=["AS3_R3", "AS3_R4", "AS3_R5"],
            interfaces={
                "AS3_R4": {"Loopback0": "3.3.4.4/32"},
                "AS3_R5": {"Loopback0": "3.3.5.5/32"},
            },
            as_map={"AS3_R3": 3, "AS3_R4": 3, "AS3_R5": 3},
            bgp_neighbors={
                "AS3_R4": [
                    NeighborPlan(neighbor="AS3_R3", local_ip="192.168.3.10", neighbor_ip="192.168.3.9", local_interface="Gi0/1", remote_interface="Gi0/1", remote_as=3),
                    NeighborPlan(neighbor="AS3_R5", local_ip="192.168.3.13", neighbor_ip="192.168.3.14", local_interface="Gi0/2", remote_interface="Gi0/1", remote_as=3),
                ],
                "AS3_R5": [
                    NeighborPlan(neighbor="AS3_R4", local_ip="192.168.3.14", neighbor_ip="192.168.3.13", local_interface="Gi0/1", remote_interface="Gi0/2", remote_as=3),
                ],
                "AS3_R3": [
                    NeighborPlan(neighbor="AS3_R4", local_ip="192.168.3.9", neighbor_ip="192.168.3.10", local_interface="Gi0/1", remote_interface="Gi0/1", remote_as=3),
                ],
            },
            advertised_networks={},
        )
        configs = {
            "AS3_R4": "\n".join([
                "hostname AS3_R4",
                "router bgp 3",
                " bgp router-id 3.3.4.4",
                "!",
            ]),
            "AS3_R5": "\n".join([
                "hostname AS3_R5",
                "router bgp 3",
                " bgp router-id 3.3.5.5",
                " neighbor 3.3.4.4 remote-as 3",
                " neighbor 3.3.4.4 update-source Loopback0",
                "!",
            ]),
        }
        check = {
            "intent_type": "bgp_path_preference_v2",
            "at": "AS3_R4",
            "prefix": "10.2.2.0/24",
            "prefer_egress": "AS3_R5",
            "over_egress": "AS3_R3",
        }
        routes = [
            _route("AS3_R5", "10.2.2.0/24", next_hop_ip="172.16.23.1", received_from_ip="172.16.23.1"),
        ]

        issues = self.verifier.verify(
            configs=configs,
            topology_plan=topology,
            intent_checks={"checks": [check]},
            policy_plan=PolicyPlan(),
            batfish_facts=_facts(routes, all_routes=routes),
        )

        block = issues[0].details["preferred_visibility_block"]
        self.assertEqual(block["target_neighbor_ip"], "3.3.4.4")
        self.assertEqual(block["target_configured_neighbor_ip"], "3.3.4.4")
        self.assertEqual(block["target_topology_neighbor_ip"], "192.168.3.13")
        self.assertEqual(block["target_peer_resolution"], "configured_router_id_neighbor")
        self.assertFalse(block["target_has_ipv4_address_family"])
        self.assertEqual(block["target_existing_bgp_neighbors"], ["3.3.4.4"])

    def test_path_preference_visibility_block_detects_one_sided_loopback_peer(self):
        topology = TopologyPlan(
            devices=["AS3_R4", "AS3_R5"],
            interfaces={
                "AS3_R4": {"Loopback0": "3.3.4.4/32", "GigabitEthernet0/2": "192.168.3.13/30"},
                "AS3_R5": {"Loopback0": "3.3.5.5/32", "GigabitEthernet0/2": "192.168.3.14/30"},
            },
            as_map={"AS3_R4": 3, "AS3_R5": 3},
            bgp_neighbors={
                "AS3_R4": [
                    NeighborPlan(neighbor="AS3_R5", local_ip="192.168.3.13", neighbor_ip="192.168.3.14", local_interface="Gi0/2", remote_interface="Gi0/2", remote_as=3),
                ],
                "AS3_R5": [
                    NeighborPlan(neighbor="AS3_R4", local_ip="192.168.3.14", neighbor_ip="192.168.3.13", local_interface="Gi0/2", remote_interface="Gi0/2", remote_as=3),
                ],
            },
            advertised_networks={},
        )
        configs = {
            "AS3_R4": "\n".join([
                "hostname AS3_R4",
                "router bgp 3",
                " bgp router-id 3.3.4.4",
                " neighbor 192.168.3.14 remote-as 3",
                " neighbor 192.168.3.14 update-source GigabitEthernet0/2",
                "!",
            ]),
            "AS3_R5": "\n".join([
                "hostname AS3_R5",
                "router bgp 3",
                " bgp router-id 3.3.5.5",
                " neighbor 3.3.4.4 remote-as 3",
                " neighbor 3.3.4.4 update-source Loopback0",
                "!",
            ]),
        }
        check = {
            "intent_type": "bgp_path_preference_v2",
            "at": "AS3_R4",
            "prefix": "10.2.2.0/24",
            "prefer_egress": "AS3_R5",
            "over_egress": "AS3_R5",
        }
        routes = [
            _route("AS3_R5", "10.2.2.0/24", next_hop_ip="172.16.23.1", received_from_ip="172.16.23.1"),
        ]

        issues = self.verifier.verify(
            configs=configs,
            topology_plan=topology,
            intent_checks={"checks": [check]},
            policy_plan=PolicyPlan(),
            batfish_facts=_facts(routes, all_routes=routes),
        )

        block = issues[0].details["preferred_visibility_block"]
        self.assertEqual(block["target_neighbor_ip"], "192.168.3.13")
        self.assertEqual(block["target_configured_neighbor_ip"], "3.3.4.4")
        self.assertEqual(block["replace_configured_neighbor_ip"], "3.3.4.4")
        self.assertEqual(block["target_peer_resolution"], "topology_neighbor_reciprocal_peer_alignment")

    def test_path_preference_uses_originator_id_as_actual_egress(self):
        topology = TopologyPlan(
            devices=["AS2_R1", "AS2_R2", "AS2_R3"],
            interfaces={},
            as_map={"AS2_R1": 2, "AS2_R2": 2, "AS2_R3": 2},
            bgp_neighbors={
                "AS2_R1": [NeighborPlan(neighbor="AS2_R2", local_ip="192.168.2.1", neighbor_ip="192.168.2.2", local_interface="Gi0/1", remote_interface="Gi0/1", remote_as=2)],
                "AS2_R2": [
                    NeighborPlan(neighbor="AS2_R1", local_ip="192.168.2.2", neighbor_ip="192.168.2.1", local_interface="Gi0/1", remote_interface="Gi0/1", remote_as=2),
                    NeighborPlan(neighbor="AS2_R3", local_ip="192.168.2.5", neighbor_ip="192.168.2.6", local_interface="Gi0/2", remote_interface="Gi0/1", remote_as=2),
                ],
                "AS2_R3": [NeighborPlan(neighbor="AS2_R2", local_ip="192.168.2.6", neighbor_ip="192.168.2.5", local_interface="Gi0/1", remote_interface="Gi0/2", remote_as=2)],
            },
            advertised_networks={},
        )
        configs = {
            "AS2_R1": "router bgp 2\n bgp router-id 2.2.1.1\n!",
            "AS2_R2": "router bgp 2\n bgp router-id 2.2.2.2\n!",
            "AS2_R3": "router bgp 2\n bgp router-id 2.2.3.3\n!",
        }
        check = {
            "intent_type": "bgp_path_preference_v2",
            "at": "AS2_R3",
            "prefix": "10.3.2.0/24",
            "prefer_egress": "AS2_R1",
            "over_egress": "AS2_R2",
        }
        routes = [
            _route(
                "AS2_R3",
                "10.3.2.0/24",
                next_hop_ip="192.168.2.5",
                received_from_ip="192.168.2.5",
                originator_id="2.2.1.1",
            )
        ]

        issues = self.verifier.verify(
            configs=configs,
            topology_plan=topology,
            intent_checks={"checks": [check]},
            policy_plan=PolicyPlan(),
            batfish_facts=_facts(routes, all_routes=routes),
        )

        self.assertEqual(issues, [])

    def test_path_preference_preferred_route_lost_upstream_targets_prefer_egress(self):
        """When at_node has candidate(s) but none egress via prefer_egress, redirect
        the repair target to prefer_egress's eBGP inbound and recommend a higher LP."""
        topology = TopologyPlan(
            devices=["AS3_R1", "AS3_R4", "AS3_R5", "AS3_R7", "AS1_R4"],
            interfaces={},
            as_map={"AS3_R1": 3, "AS3_R4": 3, "AS3_R5": 3, "AS3_R7": 3, "AS1_R4": 1},
            bgp_neighbors={
                "AS3_R4": [
                    NeighborPlan(neighbor="AS3_R7", local_ip="192.168.3.21", neighbor_ip="192.168.3.22",
                                 local_interface="Gi0/1", remote_interface="Gi0/2", remote_as=3),
                ],
                "AS3_R7": [
                    NeighborPlan(neighbor="AS3_R4", local_ip="192.168.3.22", neighbor_ip="192.168.3.21",
                                 local_interface="Gi0/2", remote_interface="Gi0/1", remote_as=3),
                    NeighborPlan(neighbor="AS3_R5", local_ip="192.168.3.26", neighbor_ip="192.168.3.25",
                                 local_interface="Gi0/3", remote_interface="Gi0/2", remote_as=3),
                    NeighborPlan(neighbor="AS3_R1", local_ip="192.168.3.30", neighbor_ip="192.168.3.29",
                                 local_interface="Gi0/4", remote_interface="Gi0/2", remote_as=3),
                ],
                "AS3_R5": [
                    NeighborPlan(neighbor="AS3_R7", local_ip="192.168.3.25", neighbor_ip="192.168.3.26",
                                 local_interface="Gi0/2", remote_interface="Gi0/3", remote_as=3),
                    NeighborPlan(neighbor="AS1_R4", local_ip="172.16.13.2", neighbor_ip="172.16.13.1",
                                 local_interface="Gi0/3", remote_interface="Gi0/3", remote_as=1),
                ],
                "AS3_R1": [
                    NeighborPlan(neighbor="AS3_R7", local_ip="192.168.3.29", neighbor_ip="192.168.3.30",
                                 local_interface="Gi0/2", remote_interface="Gi0/4", remote_as=3),
                ],
                "AS1_R4": [
                    NeighborPlan(neighbor="AS3_R5", local_ip="172.16.13.1", neighbor_ip="172.16.13.2",
                                 local_interface="Gi0/3", remote_interface="Gi0/3", remote_as=3),
                ],
            },
            advertised_networks={},
        )
        configs = {
            "AS3_R4": "hostname AS3_R4\nrouter bgp 3\n!",
            "AS3_R5": "hostname AS3_R5\nrouter bgp 3\n neighbor 172.16.13.1 remote-as 1\n!",
        }
        check = {
            "intent_type": "bgp_path_preference_v2",
            "at": "AS3_R4",
            "prefix": "10.1.2.0/24",
            "prefer_egress": "AS3_R5",
            "over_egress": "AS3_R1",
        }
        # at_node sees only one candidate, originated via AS3_R1 — preferred path lost upstream.
        routes = [
            _route("AS3_R4", "10.1.2.0/24", next_hop_ip="192.168.3.22", received_from_ip="192.168.3.22",
                   originator_id="3.3.1.1", local_preference=170),
            _route("AS3_R5", "10.1.2.0/24", next_hop_ip="172.16.13.1", received_from_ip="172.16.13.1",
                   local_preference=100),
        ]
        issues = self.verifier.verify(
            configs=configs,
            topology_plan=topology,
            intent_checks={"checks": [check]},
            policy_plan=PolicyPlan(),
            batfish_facts=_facts(routes, all_routes=routes),
        )
        self.assertEqual(len(issues), 1)
        details = issues[0].details
        self.assertEqual(details["repair_kind"], "positive_propagation")
        self.assertEqual(details["repair_subtype"], "path_preference_preferred_path_lost_upstream")
        self.assertEqual(details["target_node"], "AS3_R5")
        self.assertEqual(details["target_neighbor_ip"], "172.16.13.1")
        self.assertEqual(details["candidate_repair_nodes"], ["AS3_R5"])
        # set_value must exceed observed_competing_local_preference (170).
        self.assertGreater(int(details["set_value"]), 170)
        self.assertEqual(issues[0].repair_intent.allowed_nodes, ["AS3_R5"])
        self.assertIn("router_bgp", issues[0].repair_intent.allowed_sections)
        self.assertIn("route_map", issues[0].repair_intent.allowed_sections)

    def test_route_aggregation(self):
        check = {"intent_type": "bgp_route_aggregation", "at": "AS1_R1", "aggregate": "10.1.0.0/22", "components": ["10.1.1.0/24"], "suppress_components": True}
        configs = {"AS1_R1": "hostname AS1_R1\nrouter bgp 1\n aggregate-address 10.1.0.0 255.255.252.0 summary-only\n!"}
        routes = [_route("AS1_R1", "10.1.0.0/22"), _route("AS1_R1", "10.1.1.0/24", received_from_ip="0.0.0.0", origin_protocol="static")]
        self.assertEqual(self._issues(check, routes, configs=configs), [])

    def test_route_aggregation_reports_missing_aggregate_config(self):
        check = {"intent_type": "bgp_route_aggregation", "at": "AS1_R1", "aggregate": "10.1.0.0/22", "components": ["10.1.1.0/24"], "suppress_components": True}
        issues = self._issues(check, [_route("AS1_R1", "10.1.0.0/22")], configs={"AS1_R1": "hostname AS1_R1\nrouter bgp 1\n!"})
        self.assertEqual(issues[0].code, "global.policy.route_aggregation.violated")
        self.assertFalse(issues[0].details["aggregate_config_present"])

    def test_route_aggregation_reports_missing_summary_only(self):
        check = {"intent_type": "bgp_route_aggregation", "at": "AS1_R1", "aggregate": "10.1.0.0/22", "components": ["10.1.1.0/24"], "suppress_components": True}
        configs = {"AS1_R1": "hostname AS1_R1\nrouter bgp 1\n aggregate-address 10.1.0.0 255.255.252.0\n!"}
        issues = self._issues(check, [_route("AS1_R1", "10.1.0.0/22")], configs=configs)
        self.assertEqual(issues[0].code, "global.policy.route_aggregation.violated")
        self.assertTrue(issues[0].details["aggregate_config_present"])
        self.assertFalse(issues[0].details["summary_only_configured"])

    def test_med_manipulation(self):
        check = {"intent_type": "bgp_med_manipulation", "at": "AS1_R1", "prefix": "10.2.2.0/24", "preferred_ingress": "AS2_R1", "other_ingress": "AS1_R2"}
        self.assertEqual(self._issues(check, [_route("AS1_R1", "10.2.2.0/24", next_hop_ip="10.12.0.2")]), [])
        issues = self._issues(check, [_route("AS1_R1", "10.2.2.0/24", next_hop_ip="10.11.0.2")])
        self.assertEqual(issues[0].code, "global.policy.med_manipulation.violated")

    def test_med_manipulation_accepts_reflected_route_originated_at_preferred_ingress(self):
        topology = TopologyPlan(
            devices=["AS2_R2", "AS2_R6", "AS2_R7", "AS2_R1"],
            interfaces={},
            as_map={"AS2_R2": 2, "AS2_R6": 2, "AS2_R7": 2, "AS2_R1": 2},
            bgp_neighbors={
                "AS2_R2": [NeighborPlan(neighbor="AS2_R7", local_ip="192.168.2.9", neighbor_ip="192.168.2.10", local_interface="Gi0/2", remote_interface="Gi0/2", remote_as=2)],
                "AS2_R7": [NeighborPlan(neighbor="AS2_R2", local_ip="192.168.2.10", neighbor_ip="192.168.2.9", local_interface="Gi0/2", remote_interface="Gi0/2", remote_as=2)],
                "AS2_R6": [],
                "AS2_R1": [],
            },
            advertised_networks={},
        )
        check = {
            "intent_type": "bgp_med_manipulation",
            "from_as": 3,
            "to_as": 2,
            "at": "AS2_R2",
            "prefix": "10.3.2.0/24",
            "preferred_ingress": "AS2_R6",
            "other_ingress": "AS2_R1",
        }
        configs = {
            "AS2_R2": "hostname AS2_R2\nrouter bgp 2\n bgp router-id 2.2.2.2\n!",
            "AS2_R6": "hostname AS2_R6\nrouter bgp 2\n bgp router-id 2.2.6.6\n!",
            "AS2_R7": "hostname AS2_R7\nrouter bgp 2\n bgp router-id 2.2.7.7\n!",
            "AS2_R1": "hostname AS2_R1\nrouter bgp 2\n bgp router-id 2.2.1.1\n!",
        }
        routes = [
            _route(
                "AS2_R2",
                "10.3.2.0/24",
                next_hop_ip="192.168.2.10",
                received_from_ip="192.168.2.10",
                raw_row={"Originator_Id": "2.2.6.6"},
            )
        ]

        issues = self.verifier.verify(
            configs=configs,
            topology_plan=topology,
            intent_checks={"checks": [check]},
            policy_plan=PolicyPlan(),
            batfish_facts=_facts(routes),
        )

        self.assertEqual(issues, [])

    def test_med_manipulation_reports_source_border_outbound_evidence(self):
        check = {
            "intent_type": "bgp_med_manipulation",
            "from_as": 1,
            "to_as": 2,
            "at": "AS1_R1",
            "prefix": "10.2.2.0/24",
            "preferred_ingress": "AS2_R1",
            "other_ingress": "AS1_R2",
            "src_border_preferred": "AS1_R1",
            "src_border_other": "",
        }
        configs = {
            "AS1_R1": "hostname AS1_R1\nrouter bgp 1\n neighbor 10.12.0.2 remote-as 2\n network 10.2.2.0 mask 255.255.255.0\n!",
            "AS2_R1": "hostname AS2_R1\nrouter bgp 2\n neighbor 10.12.0.1 remote-as 1\n!",
        }
        issues = self._issues(
            check,
            [_route("AS1_R1", "10.2.2.0/24", next_hop_ip="10.11.0.2")],
            configs=configs,
        )

        self.assertEqual(issues[0].details["repair_kind"], "med_manipulation")
        self.assertEqual(issues[0].details["target_node"], "AS1_R1")
        self.assertEqual(issues[0].details["target_neighbor_ip"], "10.12.0.2")
        self.assertEqual(issues[0].details["direction"], "out")
        self.assertEqual(issues[0].details["set_value"], "metric 50")
        self.assertEqual(issues[0].repair_intent.strategy, "llm")
        self.assertIn("AS1_R1", issues[0].repair_intent.allowed_nodes)

    def test_med_manipulation_classifies_missing_target_route_visibility(self):
        check = {
            "intent_type": "bgp_med_manipulation",
            "from_as": 1,
            "to_as": 2,
            "at": "AS2_R1",
            "prefix": "10.2.2.0/24",
            "preferred_ingress": "AS2_R1",
            "other_ingress": "AS1_R2",
            "src_border_preferred": "AS1_R1",
            "src_border_other": "",
        }
        configs = {
            "AS1_R1": "hostname AS1_R1\nrouter bgp 1\n neighbor 10.12.0.2 remote-as 2\n network 10.2.2.0 mask 255.255.255.0\n!",
            "AS2_R1": "hostname AS2_R1\nrouter bgp 2\n neighbor 10.12.0.1 remote-as 1\n!",
        }
        issues = self._issues(check, [], configs=configs)

        self.assertEqual(issues[0].details["repair_subtype"], "source_origination_missing")
        self.assertEqual(issues[0].details["target_node"], "AS1_R1")

    def test_med_manipulation_targets_unsatisfied_other_edge_when_preferred_is_done(self):
        topology = TopologyPlan(
            devices=["AS1_R3", "AS1_R4", "AS4_R2", "AS4_R5", "AS4_R6"],
            interfaces={},
            as_map={"AS1_R3": 1, "AS1_R4": 1, "AS4_R2": 4, "AS4_R5": 4, "AS4_R6": 4},
            bgp_neighbors={
                "AS1_R4": [NeighborPlan(neighbor="AS4_R6", local_ip="172.16.14.1", neighbor_ip="172.16.14.2", local_interface="Gi0/2", remote_interface="Gi0/1", remote_as=4)],
                "AS1_R3": [NeighborPlan(neighbor="AS4_R2", local_ip="172.16.14.5", neighbor_ip="172.16.14.6", local_interface="Gi0/3", remote_interface="Gi0/3", remote_as=4)],
                "AS4_R6": [NeighborPlan(neighbor="AS1_R4", local_ip="172.16.14.2", neighbor_ip="172.16.14.1", local_interface="Gi0/1", remote_interface="Gi0/2", remote_as=1)],
                "AS4_R2": [NeighborPlan(neighbor="AS1_R3", local_ip="172.16.14.6", neighbor_ip="172.16.14.5", local_interface="Gi0/3", remote_interface="Gi0/3", remote_as=1)],
            },
            advertised_networks={},
        )
        check = {
            "intent_type": "bgp_med_manipulation",
            "from_as": 1,
            "to_as": 4,
            "at": "AS4_R5",
            "prefix": "10.1.2.0/24",
            "preferred_ingress": "AS4_R6",
            "other_ingress": "AS4_R2",
            "src_border_preferred": "AS1_R4",
            "src_border_other": "AS1_R3",
        }
        configs = {
            "AS1_R4": "\n".join([
                "hostname AS1_R4",
                "router bgp 1",
                " neighbor 172.16.14.2 remote-as 4",
                " network 10.1.2.0 mask 255.255.255.0",
                " neighbor 172.16.14.2 route-map SET_MED out",
                "!",
                "route-map SET_MED permit 10",
                " match ip address prefix-list SERV_ONLY",
                " set metric 50",
                "!",
                "ip route 10.1.2.0 255.255.255.0 Null0",
            ]),
            "AS1_R3": "\n".join([
                "hostname AS1_R3",
                "router bgp 1",
                " neighbor 172.16.14.6 remote-as 4",
                " neighbor 172.16.14.6 route-map SET_MED_OUT in",
                "!",
                "route-map SET_MED_OUT permit 10",
                " match ip address prefix-list SERV_ONLY",
                " set metric 50",
                "!",
            ]),
        }
        issues = self.verifier.verify(
            configs=configs,
            topology_plan=topology,
            intent_checks={"checks": [check]},
            policy_plan=PolicyPlan(),
            batfish_facts=_facts([]),
        )

        self.assertEqual(issues[0].details["target_node"], "AS1_R3")
        self.assertEqual(issues[0].details["target_neighbor_ip"], "172.16.14.6")
        self.assertEqual(issues[0].details["set_value"], "metric 200")
        self.assertEqual(issues[0].details["candidate_exporters"][0]["repair_reason"], "already_satisfied")
        self.assertEqual(issues[0].details["candidate_exporters"][1]["repair_reason"], "missing_outbound_route_map")

    def test_med_manipulation_reports_missing_source_network_statement(self):
        check = {
            "intent_type": "bgp_med_manipulation",
            "from_as": 1,
            "to_as": 2,
            "at": "AS2_R1",
            "prefix": "10.2.2.0/24",
            "preferred_ingress": "AS2_R1",
            "other_ingress": "AS1_R2",
            "src_border_preferred": "AS1_R1",
            "src_border_other": "",
        }
        configs = {
            "AS1_R1": "\n".join([
                "hostname AS1_R1",
                "router bgp 1",
                " neighbor 10.12.0.2 remote-as 2",
                " neighbor 10.12.0.2 route-map SET_MED out",
                "!",
                "route-map SET_MED permit 10",
                " set metric 50",
                "!",
                "ip route 10.2.2.0 255.255.255.0 Null0",
            ]),
            "AS2_R1": "hostname AS2_R1\nrouter bgp 2\n neighbor 10.12.0.1 remote-as 1\n!",
        }

        issues = self._issues(check, [], configs=configs)

        self.assertEqual(issues[0].details["repair_kind"], "positive_propagation")
        self.assertEqual(issues[0].details["repair_subtype"], "source_origination_missing")
        self.assertEqual(issues[0].details["candidate_exporters"][0]["repair_reason"], "source_network_missing")
        self.assertEqual(issues[0].details["missing_network_statement"], "network 10.2.2.0 mask 255.255.255.0")
        self.assertIn("AS1_R1", issues[0].repair_intent.allowed_nodes)

    def test_med_manipulation_models_additional_competing_source_edges(self):
        topology = TopologyPlan(
            devices=["AS1_R3", "AS1_R4", "AS1_R5", "AS4_R2", "AS4_R4", "AS4_R6"],
            interfaces={},
            as_map={"AS1_R3": 1, "AS1_R4": 1, "AS1_R5": 1, "AS4_R2": 4, "AS4_R4": 4, "AS4_R6": 4},
            bgp_neighbors={
                "AS1_R4": [NeighborPlan(neighbor="AS4_R6", local_ip="172.16.14.1", neighbor_ip="172.16.14.2", local_interface="Gi0/2", remote_interface="Gi0/1", remote_as=4)],
                "AS1_R3": [NeighborPlan(neighbor="AS4_R2", local_ip="172.16.14.5", neighbor_ip="172.16.14.6", local_interface="Gi0/3", remote_interface="Gi0/3", remote_as=4)],
                "AS1_R5": [NeighborPlan(neighbor="AS4_R4", local_ip="172.16.14.9", neighbor_ip="172.16.14.10", local_interface="Gi0/4", remote_interface="Gi0/4", remote_as=4)],
                "AS4_R6": [NeighborPlan(neighbor="AS1_R4", local_ip="172.16.14.2", neighbor_ip="172.16.14.1", local_interface="Gi0/1", remote_interface="Gi0/2", remote_as=1)],
                "AS4_R2": [NeighborPlan(neighbor="AS1_R3", local_ip="172.16.14.6", neighbor_ip="172.16.14.5", local_interface="Gi0/3", remote_interface="Gi0/3", remote_as=1)],
                "AS4_R4": [NeighborPlan(neighbor="AS1_R5", local_ip="172.16.14.10", neighbor_ip="172.16.14.9", local_interface="Gi0/4", remote_interface="Gi0/4", remote_as=1)],
            },
            advertised_networks={},
        )
        check = {
            "intent_type": "bgp_med_manipulation",
            "from_as": 1,
            "to_as": 4,
            "at": "AS4_R5",
            "prefix": "10.1.2.0/24",
            "preferred_ingress": "AS4_R6",
            "other_ingress": "AS4_R2",
            "src_border_preferred": "AS1_R4",
            "src_border_other": "AS1_R3",
        }
        configs = {
            "AS1_R4": "\n".join([
                "hostname AS1_R4",
                "router bgp 1",
                " neighbor 172.16.14.2 remote-as 4",
                " network 10.1.2.0 mask 255.255.255.0",
                " neighbor 172.16.14.2 route-map SET_MED out",
                "!",
                "route-map SET_MED permit 10",
                " set metric 50",
                "!",
                "ip route 10.1.2.0 255.255.255.0 Null0",
            ]),
            "AS1_R3": "\n".join([
                "hostname AS1_R3",
                "router bgp 1",
                " neighbor 172.16.14.6 remote-as 4",
                " network 10.1.2.0 mask 255.255.255.0",
                " neighbor 172.16.14.6 route-map SET_MED_OUT out",
                "!",
                "route-map SET_MED_OUT permit 10",
                " set metric 200",
                "!",
                "ip route 10.1.2.0 255.255.255.0 Null0",
            ]),
            "AS1_R5": "\n".join([
                "hostname AS1_R5",
                "router bgp 1",
                " neighbor 172.16.14.10 remote-as 4",
                " network 10.1.2.0 mask 255.255.255.0",
                " neighbor 172.16.14.10 route-map SET_MED_EXTRA out",
                "!",
                "route-map SET_MED_EXTRA permit 10",
                " set metric 50",
                "!",
                "ip route 10.1.2.0 255.255.255.0 Null0",
            ]),
        }
        issues = self.verifier.verify(
            configs=configs,
            topology_plan=topology,
            intent_checks={"checks": [check]},
            policy_plan=PolicyPlan(),
            batfish_facts=_facts([]),
        )

        self.assertEqual(issues[0].details["target_node"], "AS1_R5")
        self.assertEqual(issues[0].details["target_neighbor_ip"], "172.16.14.10")
        self.assertEqual(issues[0].details["set_value"], "metric 200")
        self.assertEqual(issues[0].details["candidate_exporters"][2]["role"], "competing")
        self.assertEqual(issues[0].details["candidate_exporters"][2]["repair_reason"], "wrong_outbound_metric")

    def test_med_manipulation_marks_shared_route_map_that_needs_per_neighbor_split(self):
        topology = TopologyPlan(
            devices=["AS1_R1", "AS1_R2", "AS1_R3", "AS2_R1"],
            interfaces={},
            as_map={"AS1_R1": 1, "AS1_R2": 1, "AS1_R3": 1, "AS2_R1": 2},
            bgp_neighbors={
                "AS2_R1": [
                    NeighborPlan(neighbor="AS1_R2", local_ip="172.16.12.2", neighbor_ip="172.16.12.1", local_interface="Gi0/1", remote_interface="Gi0/1", remote_as=1),
                    NeighborPlan(neighbor="AS1_R3", local_ip="172.16.12.6", neighbor_ip="172.16.12.5", local_interface="Gi0/2", remote_interface="Gi0/2", remote_as=1),
                ],
                "AS1_R2": [NeighborPlan(neighbor="AS2_R1", local_ip="172.16.12.1", neighbor_ip="172.16.12.2", local_interface="Gi0/1", remote_interface="Gi0/1", remote_as=2)],
                "AS1_R3": [NeighborPlan(neighbor="AS2_R1", local_ip="172.16.12.5", neighbor_ip="172.16.12.6", local_interface="Gi0/2", remote_interface="Gi0/2", remote_as=2)],
            },
            advertised_networks={},
        )
        check = {
            "intent_type": "bgp_med_manipulation",
            "from_as": 2,
            "to_as": 1,
            "at": "AS1_R1",
            "prefix": "10.2.2.0/24",
            "preferred_ingress": "AS1_R2",
            "other_ingress": "AS1_R3",
            "src_border_preferred": "AS2_R1",
            "src_border_other": "AS2_R1",
        }
        configs = {
            "AS2_R1": "\n".join([
                "hostname AS2_R1",
                "router bgp 2",
                " neighbor 172.16.12.1 remote-as 1",
                " neighbor 172.16.12.1 route-map SET_MED out",
                " neighbor 172.16.12.5 remote-as 1",
                " neighbor 172.16.12.5 route-map SET_MED out",
                " network 10.2.2.0 mask 255.255.255.0",
                "!",
                "route-map SET_MED permit 10",
                " set metric 50",
                "!",
                "ip route 10.2.2.0 255.255.255.0 Null0",
            ]),
        }

        issues = self.verifier.verify(
            configs=configs,
            topology_plan=topology,
            intent_checks={"checks": [check]},
            policy_plan=PolicyPlan(),
            batfish_facts=_facts([]),
        )

        exporters = issues[0].details["candidate_exporters"]
        self.assertTrue(any(candidate.get("shared_outbound_route_map") == "SET_MED" for candidate in exporters))
        self.assertTrue(any(candidate.get("repair_requires_per_neighbor_route_map") for candidate in exporters))

    def test_med_manipulation_routes_to_positive_propagation_when_source_edges_are_satisfied(self):
        topology = TopologyPlan(
            devices=["AS1_R3", "AS1_R4", "AS4_R2", "AS4_R5", "AS4_R6"],
            interfaces={},
            as_map={"AS1_R3": 1, "AS1_R4": 1, "AS4_R2": 4, "AS4_R5": 4, "AS4_R6": 4},
            bgp_neighbors={
                "AS1_R4": [NeighborPlan(neighbor="AS4_R6", local_ip="172.16.14.1", neighbor_ip="172.16.14.2", local_interface="Gi0/2", remote_interface="Gi0/1", remote_as=4)],
                "AS1_R3": [NeighborPlan(neighbor="AS4_R2", local_ip="172.16.14.5", neighbor_ip="172.16.14.6", local_interface="Gi0/3", remote_interface="Gi0/3", remote_as=4)],
                "AS4_R6": [NeighborPlan(neighbor="AS4_R5", local_ip="192.168.4.22", neighbor_ip="192.168.4.21", local_interface="Gi0/2", remote_interface="Gi0/3", remote_as=4)],
                "AS4_R5": [NeighborPlan(neighbor="AS4_R6", local_ip="192.168.4.21", neighbor_ip="192.168.4.22", local_interface="Gi0/3", remote_interface="Gi0/2", remote_as=4)],
            },
            advertised_networks={},
        )
        check = {
            "intent_type": "bgp_med_manipulation",
            "from_as": 1,
            "to_as": 4,
            "at": "AS4_R5",
            "prefix": "10.1.2.0/24",
            "preferred_ingress": "AS4_R6",
            "other_ingress": "AS4_R2",
            "src_border_preferred": "AS1_R4",
            "src_border_other": "AS1_R3",
        }
        configs = {
            "AS1_R4": "\n".join([
                "hostname AS1_R4",
                "router bgp 1",
                " neighbor 172.16.14.2 remote-as 4",
                " neighbor 172.16.14.2 route-map SET_MED out",
                "!",
                "route-map SET_MED permit 10",
                " set metric 50",
                "!",
                "ip route 10.3.2.0 255.255.255.0 Null0",
            ]),
            "AS1_R3": "\n".join([
                "hostname AS1_R3",
                "router bgp 1",
                " neighbor 172.16.14.6 remote-as 4",
                " neighbor 172.16.14.6 route-map SET_MED_OUT out",
                "!",
                "route-map SET_MED_OUT permit 10",
                " set metric 200",
                "!",
            ]),
        }
        issues = self.verifier.verify(
            configs=configs,
            topology_plan=topology,
            intent_checks={"checks": [check]},
            policy_plan=PolicyPlan(),
            batfish_facts=_facts([], all_routes=[
                _route(
                    "AS4_R6",
                    "10.1.2.0/24",
                    next_hop_ip="172.16.14.1",
                    received_from_ip="172.16.14.1",
                    metric=50,
                    as_path="1",
                ),
            ]),
        )

        self.assertEqual(issues[0].details["repair_kind"], "positive_propagation")
        self.assertEqual(issues[0].details["repair_subtype"], "target_route_visibility_missing")
        self.assertTrue(issues[0].details["source_med_edges_satisfied"])
        self.assertEqual(issues[0].details["candidate_repair_nodes"][0], "AS4_R6")
        self.assertEqual(issues[0].repair_intent.strategy, "llm")

    def test_med_visibility_diagnosis_reports_blocking_static_route(self):
        topology = TopologyPlan(
            devices=["AS3_R1", "AS3_R2"],
            interfaces={
                "AS3_R1": {"GigabitEthernet0/1": "192.168.3.1/30"},
                "AS3_R2": {
                    "GigabitEthernet0/1": "192.168.3.2/30",
                    "GigabitEthernet0/5": "172.16.35.1/30",
                },
            },
            as_map={"AS3_R1": 3, "AS3_R2": 3},
            bgp_neighbors={
                "AS3_R1": [NeighborPlan(neighbor="AS3_R2", local_ip="192.168.3.1", neighbor_ip="192.168.3.2", local_interface="GigabitEthernet0/1", remote_interface="GigabitEthernet0/1", remote_as=3)],
                "AS3_R2": [NeighborPlan(neighbor="AS3_R1", local_ip="192.168.3.2", neighbor_ip="192.168.3.1", local_interface="GigabitEthernet0/1", remote_interface="GigabitEthernet0/1", remote_as=3)],
            },
            advertised_networks={},
        )
        configs = {
            "AS3_R1": "\n".join([
                "router bgp 3",
                " neighbor 192.168.3.2 remote-as 3",
                " address-family ipv4",
                "  neighbor 192.168.3.2 activate",
                " exit-address-family",
            ]),
            "AS3_R2": "\n".join([
                "router bgp 3",
                " neighbor 192.168.3.1 remote-as 3",
                " address-family ipv4",
                "  neighbor 192.168.3.1 activate",
                "  neighbor 192.168.3.1 next-hop-self",
                " exit-address-family",
                "ip route 10.5.2.0 255.255.255.0 172.16.35.2",
            ]),
        }
        diagnosis = GlobalIntentVerifier._diagnose_visibility_block(
            configs=configs,
            topology_plan=topology,
            preferred_ingress="AS3_R2",
            at_node="AS3_R1",
            to_as=3,
            ebgp_next_hop="172.16.35.2",
            route_rows=[
                _route(
                    "AS3_R2",
                    "10.5.2.0/24",
                    next_hop_ip="172.16.23.1",
                    received_from_ip="172.16.23.1",
                    as_path="2 5",
                    is_best=False,
                ),
                _route(
                    "AS3_R2",
                    "10.5.2.0/24",
                    next_hop_ip="172.16.35.2",
                    received_from_ip="172.16.35.2",
                    as_path="5",
                    is_best=True,
                )
            ],
            prefix="10.5.2.0/24",
        )

        self.assertEqual(diagnosis["block_reason"], "static_route_blocks_bgp_advertisement")
        self.assertEqual(
            diagnosis["block_hop"]["blocking_static_route"]["line"],
            "ip route 10.5.2.0 255.255.255.0 172.16.35.2",
        )

    def test_med_manipulation_reports_source_neighbor_not_activated(self):
        check = {
            "intent_type": "bgp_med_manipulation",
            "from_as": 1,
            "to_as": 2,
            "at": "AS2_R1",
            "prefix": "10.2.2.0/24",
            "preferred_ingress": "AS2_R1",
            "other_ingress": "AS1_R2",
            "src_border_preferred": "AS1_R1",
            "src_border_other": "",
        }
        configs = {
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
                "ip route 10.2.2.0 255.255.255.0 Null0",
            ]),
            "AS2_R1": "hostname AS2_R1\nrouter bgp 2\n neighbor 10.12.0.1 remote-as 1\n!",
        }
        issues = self._issues(check, [], configs=configs)

        self.assertEqual(issues[0].details["repair_subtype"], "source_to_ingress_route_missing")
        self.assertEqual(issues[0].details["candidate_exporters"][0]["repair_reason"], "source_neighbor_not_activated")
        self.assertEqual(issues[0].details["target_node"], "AS1_R1")

    def test_med_manipulation_reports_source_route_missing(self):
        check = {
            "intent_type": "bgp_med_manipulation",
            "from_as": 1,
            "to_as": 2,
            "at": "AS2_R1",
            "prefix": "10.2.2.0/24",
            "preferred_ingress": "AS2_R1",
            "other_ingress": "AS1_R2",
            "src_border_preferred": "AS1_R1",
            "src_border_other": "",
        }
        configs = {
            "AS1_R1": "\n".join([
                "hostname AS1_R1",
                "router bgp 1",
                " neighbor 10.12.0.2 remote-as 2",
                " !",
                " address-family ipv4",
                "  neighbor 10.12.0.2 activate",
                "  neighbor 10.12.0.2 route-map SET_MED out",
                "  network 10.2.2.0 mask 255.255.255.0",
                " exit-address-family",
                "!",
                "route-map SET_MED permit 10",
                " set metric 50",
                "!",
                "ip route 10.3.2.0 255.255.255.0 Null0",
            ]),
            "AS2_R1": "hostname AS2_R1\nrouter bgp 2\n neighbor 10.12.0.1 remote-as 1\n!",
        }
        issues = self._issues(check, [], configs=configs)

        self.assertEqual(issues[0].details["repair_kind"], "positive_propagation")
        self.assertEqual(issues[0].details["repair_subtype"], "source_origination_missing")
        self.assertEqual(issues[0].details["candidate_exporters"][0]["repair_reason"], "source_route_missing")
        self.assertEqual(issues[0].details["missing_static_route"], "ip route 10.2.2.0 255.255.255.0 Null0")
        self.assertEqual(issues[0].details["recommended_top_level_anchor"], "hostname AS1_R1")
        self.assertIn("AS1_R1", issues[0].repair_intent.allowed_nodes)

    def test_med_manipulation_targets_target_ingress_inbound_override(self):
        topology = TopologyPlan(
            devices=["AS1_R3", "AS1_R4"],
            interfaces={},
            as_map={"AS1_R3": 1, "AS1_R4": 4},
            bgp_neighbors={
                "AS1_R3": [NeighborPlan(neighbor="AS1_R4", local_ip="172.16.13.6", neighbor_ip="172.16.13.5", local_interface="Gi0/2", remote_interface="Gi0/3", remote_as=4)],
                "AS1_R4": [NeighborPlan(neighbor="AS1_R3", local_ip="172.16.13.5", neighbor_ip="172.16.13.6", local_interface="Gi0/3", remote_interface="Gi0/2", remote_as=1)],
            },
            advertised_networks={},
        )
        check = {
            "intent_type": "bgp_med_manipulation",
            "from_as": 1,
            "to_as": 4,
            "at": "AS1_R4",
            "prefix": "10.3.2.0/24",
            "preferred_ingress": "AS1_R4",
            "other_ingress": "AS1_R4",
            "src_border_preferred": "AS1_R3",
            "src_border_other": "",
        }
        configs = {
            "AS1_R3": "\n".join([
                "hostname AS1_R3",
                "router bgp 1",
                " neighbor 172.16.13.5 remote-as 4",
                " neighbor 172.16.13.5 route-map SET_MED out",
                "!",
                "route-map SET_MED permit 10",
                " set metric 50",
                "!",
                "ip route 10.3.2.0 255.255.255.0 Null0",
            ]),
            "AS1_R4": "\n".join([
                "hostname AS1_R4",
                "router bgp 4",
                " neighbor 172.16.13.6 remote-as 1",
                " neighbor 172.16.13.6 route-map SET_MED_IN in",
                "!",
                "route-map SET_MED_IN permit 10",
                " set metric 200",
                "!",
            ]),
        }
        issues = self.verifier.verify(
            configs=configs,
            topology_plan=topology,
            intent_checks={"checks": [check]},
            policy_plan=PolicyPlan(),
            batfish_facts=_facts([]),
        )

        self.assertEqual(issues[0].details["target_node"], "AS1_R4")
        self.assertEqual(issues[0].details["target_neighbor_ip"], "172.16.13.6")
        self.assertEqual(issues[0].details["direction"], "in")
        self.assertEqual(issues[0].details["candidate_exporters"][0]["repair_reason"], "target_inbound_metric_override")

    def test_no_transit(self):
        check = {"intent_type": "bgp_no_transit", "src_as": 1, "dst_as": 2, "forbidden_as": 3, "src_as_borders": ["AS1_R1"], "prefixes": ["10.2.2.0/24"]}
        self.assertEqual(self._issues(check, [_route("AS1_R1", "10.2.2.0/24", as_path="2 2")]), [])
        issues = self._issues(check, [_route("AS1_R1", "10.2.2.0/24", as_path="3 2")])
        self.assertEqual(issues[0].code, "global.policy.no_transit.violated")

    def test_local_preference(self):
        check = {"intent_type": "bgp_local_preference_global", "at": "AS1_R1", "prefix": "10.2.2.0/24", "prefer_egress": "AS2_R1", "over_egress": "AS1_R2"}
        self.assertEqual(self._issues(check, [_route("AS1_R1", "10.2.2.0/24", next_hop_ip="10.12.0.2", local_preference=200), _route("AS1_R1", "10.2.2.0/24", next_hop_ip="10.11.0.2", local_preference=100)]), [])
        issues = self._issues(check, [_route("AS1_R1", "10.2.2.0/24", next_hop_ip="10.12.0.2", local_preference=100), _route("AS1_R1", "10.2.2.0/24", next_hop_ip="10.11.0.2", local_preference=200)])
        self.assertEqual(issues[0].code, "global.policy.local_preference.violated")

    def test_local_preference_missing_preferred_route_targets_visibility(self):
        check = {
            "intent_type": "bgp_local_preference_global",
            "at": "AS1_R1",
            "prefix": "10.2.2.0/24",
            "prefer_egress": "AS1_R2",
            "over_egress": "AS2_R1",
        }
        configs = {
            "AS1_R1": "hostname AS1_R1\nrouter bgp 1\n neighbor 10.11.0.2 remote-as 1\n!",
            "AS1_R2": "hostname AS1_R2\nrouter bgp 1\n neighbor 10.11.0.1 remote-as 1\n!",
        }
        issues = self._issues(
            check,
            routes=[_route("AS1_R2", "10.2.2.0/24", next_hop_ip="172.16.12.2", received_from_ip="172.16.12.2", as_path="2")],
            configs=configs,
        )

        self.assertEqual(issues[0].details["repair_kind"], "positive_propagation")
        self.assertEqual(issues[0].details["repair_subtype"], "target_route_visibility_missing")
        self.assertEqual(issues[0].details["target_node"], "AS1_R2")
        self.assertIn("AS1_R1", issues[0].details["candidate_repair_nodes"])
        self.assertEqual(issues[0].repair_intent.strategy, "llm")

    def test_local_preference_uses_received_from_when_next_hop_is_external(self):
        check = {
            "intent_type": "bgp_local_preference_global",
            "at": "AS1_R1",
            "prefix": "10.2.2.0/24",
            "prefer_egress": "AS1_R2",
            "over_egress": "AS2_R1",
        }
        routes = [
            _route("AS1_R1", "10.2.2.0/24", next_hop_ip="172.16.99.1", received_from_ip="10.11.0.2", local_preference=200),
            _route("AS1_R1", "10.2.2.0/24", next_hop_ip="10.12.0.2", received_from_ip="10.12.0.2", local_preference=100),
        ]

        self.assertEqual(self._issues(check, routes), [])

    def test_local_preference_does_not_match_via_as_without_preferred_egress(self):
        check = {
            "intent_type": "bgp_local_preference_global",
            "at": "AS1_R1",
            "prefix": "10.2.2.0/24",
            "prefer_egress": "AS1_R2",
            "over_egress": "AS2_R1",
            "prefer_via": "2",
        }
        routes = [
            _route("AS1_R1", "10.2.2.0/24", next_hop_ip="10.12.0.2", received_from_ip="10.12.0.2", as_path="2", local_preference=200),
        ]

        issues = self._issues(check, routes)

        self.assertEqual(issues[0].code, "global.policy.local_preference.violated")
        self.assertEqual(issues[0].details["repair_kind"], "positive_propagation")

    def test_local_preference_via_as_requires_external_as_path(self):
        self.topology.devices.extend(["AS2_R2", "AS2_R6"])
        self.topology.as_map.update({"AS2_R2": 2, "AS2_R6": 2})
        self.topology.bgp_neighbors["AS2_R2"] = [
            NeighborPlan(neighbor="AS3_R1", local_ip="172.16.23.1", neighbor_ip="172.16.23.2", local_interface="Gi0/4", remote_interface="Gi0/2", remote_as=3),
        ]
        self.topology.bgp_neighbors["AS2_R6"] = [
            NeighborPlan(neighbor="AS2_R1", local_ip="192.168.2.14", neighbor_ip="192.168.2.13", local_interface="Gi0/1", remote_interface="Gi0/4", remote_as=2),
        ]
        self.topology.bgp_neighbors["AS3_R1"] = [
            NeighborPlan(neighbor="AS2_R2", local_ip="172.16.23.2", neighbor_ip="172.16.23.1", local_interface="Gi0/2", remote_interface="Gi0/4", remote_as=2),
        ]
        check = {
            "intent_type": "bgp_local_preference_global",
            "at": "AS2_R6",
            "prefix": "10.1.2.0/24",
            "prefer_egress": "AS2_R2",
            "over_egress": "AS2_R1",
            "prefer_via": "3",
            "over_via": "1",
        }
        configs = {
            "AS1_R1": "hostname AS1_R1\nrouter bgp 1\n network 10.1.2.0 mask 255.255.255.0\n!",
            "AS2_R2": "hostname AS2_R2\nrouter bgp 2\n bgp router-id 2.2.2.2\n!",
            "AS2_R6": "hostname AS2_R6\nrouter bgp 2\n bgp router-id 2.2.6.6\n!",
        }
        routes = [
            _route(
                "AS2_R6",
                "10.1.2.0/24",
                next_hop_ip="192.168.2.13",
                received_from_ip="192.168.2.13",
                as_path="",
                local_preference=200,
                raw_row={"Originator_Id": "2.2.2.2"},
            ),
        ]

        issues = self._issues(check, routes, configs=configs)

        self.assertEqual(issues[0].details["repair_subtype"], "preferred_via_route_missing")
        self.assertEqual(issues[0].details["preferred_route"], {})
        self.assertEqual(issues[0].details["preferred_via_as"], 3)
        self.assertEqual(issues[0].details["preferred_via_stage"], "external_origination_missing")
        self.assertIn("AS3_R1", issues[0].details["candidate_repair_nodes"])
        self.assertIn("AS1_R1", issues[0].details["candidate_repair_nodes"])
        self.assertEqual(issues[0].details["external_network_origin_nodes"], ["AS1_R1"])

    def test_local_preference_via_as_internal_visibility_stage_narrows_nodes(self):
        self.topology.devices.extend(["AS2_R2", "AS2_R6", "AS3_R2"])
        self.topology.as_map.update({"AS2_R2": 2, "AS2_R6": 2, "AS3_R2": 3})
        self.topology.bgp_neighbors["AS2_R2"] = [
            NeighborPlan(neighbor="AS3_R1", local_ip="172.16.23.1", neighbor_ip="172.16.23.2", local_interface="Gi0/4", remote_interface="Gi0/2", remote_as=3),
        ]
        self.topology.bgp_neighbors["AS3_R1"] = [
            NeighborPlan(neighbor="AS2_R2", local_ip="172.16.23.2", neighbor_ip="172.16.23.1", local_interface="Gi0/2", remote_interface="Gi0/4", remote_as=2),
            NeighborPlan(neighbor="AS3_R2", local_ip="192.168.3.1", neighbor_ip="192.168.3.2", local_interface="Gi0/1", remote_interface="Gi0/1", remote_as=3),
        ]
        self.topology.bgp_neighbors["AS3_R2"] = [
            NeighborPlan(neighbor="AS3_R1", local_ip="192.168.3.2", neighbor_ip="192.168.3.1", local_interface="Gi0/1", remote_interface="Gi0/1", remote_as=3),
        ]
        check = {
            "intent_type": "bgp_local_preference_global",
            "at": "AS2_R6",
            "prefix": "10.1.2.0/24",
            "prefer_egress": "AS2_R2",
            "over_egress": "AS2_R1",
            "prefer_via": "3",
            "over_via": "1",
        }
        routes = [
            _route("AS3_R2", "10.1.2.0/24", next_hop_ip="172.16.13.1", received_from_ip="172.16.13.1", as_path="1"),
        ]

        issues = self._issues(check, routes)

        self.assertEqual(issues[0].details["repair_subtype"], "preferred_via_route_missing")
        self.assertEqual(issues[0].details["preferred_via_stage"], "via_internal_visibility_missing")
        self.assertEqual(issues[0].details["target_node"], "AS3_R2")
        self.assertEqual(issues[0].details["target_border_node"], "AS3_R1")
        self.assertEqual(issues[0].details["target_neighbor_ip"], "192.168.3.1")
        self.assertEqual(issues[0].repair_intent.allowed_nodes, ["AS3_R2", "AS3_R1"])
        self.assertNotIn("AS2_R2", issues[0].repair_intent.allowed_nodes)

    def test_local_preference_targets_preferred_egress_policy_when_it_loses_upstream(self):
        check = {
            "intent_type": "bgp_local_preference_global",
            "at": "AS1_R1",
            "prefix": "10.2.2.0/24",
            "prefer_egress": "AS1_R2",
            "over_egress": "AS2_R1",
            "prefer_via": "2",
            "over_via": "3",
        }
        routes = [
            _route("AS1_R1", "10.2.2.0/24", next_hop_ip="10.12.0.2", received_from_ip="10.12.0.2", as_path="3", local_preference=200),
            _route("AS1_R2", "10.2.2.0/24", next_hop_ip="10.12.0.2", received_from_ip="10.12.0.2", as_path="2", local_preference=100),
            _route("AS1_R2", "10.2.2.0/24", next_hop_ip="10.12.0.2", received_from_ip="10.12.0.2", as_path="3", local_preference=200),
        ]

        issues = self._issues(check, routes)

        self.assertEqual(issues[0].details["repair_kind"], "set_attribute")
        self.assertEqual(issues[0].details["repair_subtype"], "preferred_egress_policy_missing")
        self.assertEqual(issues[0].details["target_node"], "AS1_R2")
        self.assertEqual(issues[0].details["direction"], "in")

    def test_local_preference_targets_transit_rr_when_it_selects_over_route(self):
        self.topology.devices.append("AS1_R3")
        self.topology.as_map["AS1_R3"] = 1
        self.topology.bgp_neighbors["AS1_R2"] = [
            NeighborPlan(neighbor="AS1_R3", local_ip="10.23.0.2", neighbor_ip="10.23.0.3", local_interface="Gi0/1", remote_interface="Gi0/1", remote_as=1)
        ]
        self.topology.bgp_neighbors["AS1_R3"] = [
            NeighborPlan(neighbor="AS1_R2", local_ip="10.23.0.3", neighbor_ip="10.23.0.2", local_interface="Gi0/1", remote_interface="Gi0/1", remote_as=1),
            NeighborPlan(neighbor="AS1_R1", local_ip="10.13.0.3", neighbor_ip="10.13.0.1", local_interface="Gi0/2", remote_interface="Gi0/2", remote_as=1),
        ]
        self.topology.bgp_neighbors["AS1_R1"] = [
            NeighborPlan(neighbor="AS1_R3", local_ip="10.13.0.1", neighbor_ip="10.13.0.3", local_interface="Gi0/2", remote_interface="Gi0/2", remote_as=1)
        ]
        check = {
            "intent_type": "bgp_local_preference_global",
            "at": "AS1_R1",
            "prefix": "10.2.2.0/24",
            "prefer_egress": "AS1_R2",
            "over_egress": "AS1_R3",
            "prefer_via": "2",
            "over_via": "3",
        }
        configs = {
            "AS1_R2": "hostname AS1_R2\nrouter bgp 1\n bgp router-id 1.1.2.2\n!",
            "AS1_R3": "hostname AS1_R3\nrouter bgp 1\n bgp router-id 1.1.3.3\n!",
        }
        routes = [
            _route("AS1_R1", "10.2.2.0/24", next_hop_ip="10.13.0.3", received_from_ip="10.13.0.3", as_path="3", local_preference=200),
            _route("AS1_R3", "10.2.2.0/24", next_hop_ip="10.23.0.2", received_from_ip="10.23.0.2", as_path="2", local_preference=150, is_best=False, raw_row={"Originator_Id": "1.1.2.2"}),
            _route("AS1_R3", "10.2.2.0/24", next_hop_ip="10.12.0.2", received_from_ip="10.12.0.2", as_path="3", local_preference=200),
        ]

        issues = self._issues(check, routes, configs=configs)

        self.assertEqual(issues[0].details["repair_kind"], "set_attribute")
        self.assertEqual(issues[0].details["repair_subtype"], "preferred_transit_policy_missing")
        self.assertEqual(issues[0].details["target_node"], "AS1_R3")
        self.assertEqual(issues[0].details["target_neighbor_ip"], "10.23.0.2")
        self.assertEqual(issues[0].details["set_value"], "local-preference 300")

    def test_as_path_prepend(self):
        check = {"intent_type": "bgp_as_path_prepend", "from_as": 1, "to_as": 2, "to_as_borders": ["AS2_R1"], "prefix": "10.1.1.0/24", "prepend_count": 2}
        self.assertEqual(self._issues(check, [_route("AS2_R1", "10.1.1.0/24", as_path="1 1 1")]), [])
        issues = self._issues(check, [_route("AS2_R1", "10.1.1.0/24", as_path="1")])
        self.assertEqual(issues[0].code, "global.policy.as_path_prepend.violated")


if __name__ == "__main__":
    unittest.main()
