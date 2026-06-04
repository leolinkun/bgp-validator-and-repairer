from __future__ import annotations

import ipaddress
from collections import defaultdict

from bgp_validator.models import NeighborPlan, TopologyPlan
from bgp_validator.utils import build_as_map, build_interface_map


class TopologyPlanner:
    def build(self, topology: dict) -> TopologyPlan:
        interfaces = build_interface_map(topology)
        as_map = build_as_map(topology)
        neighbors: dict[str, list[NeighborPlan]] = defaultdict(list)
        advertised_networks: dict[str, list[str]] = defaultdict(list)

        for node, node_interfaces in interfaces.items():
            for cidr in node_interfaces.values():
                network = str(ipaddress.ip_interface(cidr).network)
                if network not in advertised_networks[node]:
                    advertised_networks[node].append(network)

        for edge in topology.get("edges", []):
            left = edge["node1"]
            right = edge["node2"]
            left_name = left["name"]
            right_name = right["name"]
            neighbors[left_name].append(
                NeighborPlan(
                    neighbor=right_name,
                    local_ip=left["ip address"].split("/")[0],
                    neighbor_ip=right["ip address"].split("/")[0],
                    local_interface=left["interface"],
                    remote_interface=right["interface"],
                    remote_as=as_map[right_name],
                )
            )
            neighbors[right_name].append(
                NeighborPlan(
                    neighbor=left_name,
                    local_ip=right["ip address"].split("/")[0],
                    neighbor_ip=left["ip address"].split("/")[0],
                    local_interface=right["interface"],
                    remote_interface=left["interface"],
                    remote_as=as_map[left_name],
                )
            )

        return TopologyPlan(
            devices=sorted(as_map),
            interfaces=interfaces,
            as_map=as_map,
            bgp_neighbors={node: neighbors.get(node, []) for node in sorted(as_map)},
            advertised_networks={node: advertised_networks.get(node, []) for node in sorted(as_map)},
        )
