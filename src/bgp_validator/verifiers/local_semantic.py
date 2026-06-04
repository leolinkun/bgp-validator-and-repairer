from __future__ import annotations

import re
from collections import defaultdict

from bgp_validator.models import (
    BatfishFactBundle,
    Diagnostic,
    DiagnosticScope,
    PolicyPlan,
    RepairIntent,
    TopologyPlan,
)
from bgp_validator.utils import cidr_to_ip_mask


def _normalize_dedupe_key(issue: Diagnostic) -> tuple[str, str, str | None]:
    if issue.scope.node:
        return issue.code, issue.scope.node, issue.scope.neighbor
    return f"{issue.code}:{issue.question_name}", issue.message, issue.scope.neighbor


class LocalSemanticVerifier:
    def verify(
        self,
        configs: dict[str, str],
        topology_plan: TopologyPlan,
        policy_plan: PolicyPlan | None = None,
        batfish_facts: BatfishFactBundle | None = None,
    ) -> list[Diagnostic]:
        policy_plan = policy_plan or PolicyPlan()
        issues: list[Diagnostic] = []
        existing_keys: set[tuple[str, str, str | None]] = set()

        if batfish_facts and batfish_facts.available:
            for issue in self._verify_with_batfish(configs, topology_plan, policy_plan, batfish_facts):
                key = _normalize_dedupe_key(issue)
                if key not in existing_keys:
                    issues.append(issue)
                    existing_keys.add(key)

        for issue in self._verify_with_rules(configs, topology_plan, policy_plan):
            key = _normalize_dedupe_key(issue)
            if key not in existing_keys:
                issues.append(issue)
                existing_keys.add(key)
        return issues

    def _verify_with_batfish(
        self,
        configs: dict[str, str],
        topology_plan: TopologyPlan,
        policy_plan: PolicyPlan,
        batfish_facts: BatfishFactBundle,
    ) -> list[Diagnostic]:
        issues: list[Diagnostic] = []
        ip_owner = self._topology_ip_owner_map(topology_plan)

        interface_rows_by_node: dict[str, list[dict]] = defaultdict(list)
        for row in batfish_facts.interface_properties:
            node = str(row.get("node") or "")
            if node and row.get("resolution_status") == "resolved":
                interface_rows_by_node[node].append(row)

        for node in topology_plan.devices:
            for interface_name, cidr in topology_plan.interfaces.get(node, {}).items():
                expected_ip, expected_mask = cidr_to_ip_mask(cidr)
                expected_prefix = f"{expected_ip}/{cidr.split('/')[-1]}"
                matching = [
                    row for row in interface_rows_by_node.get(node, [])
                    if self._interface_names_match(str(row.get("interface") or ""), interface_name)
                ]
                if not matching:
                    continue
                actual = str(matching[0].get("primary_address") or "")
                if actual and expected_prefix not in actual and expected_ip not in actual:
                    actual_ip = actual.split("/", 1)[0]
                    normalized_row = {key: value for key, value in matching[0].items() if key != "raw_row"}
                    normalized_row.update(
                        {
                            "interface_name": interface_name,
                            "expected_ip": expected_ip,
                            "expected_mask": expected_mask,
                            "actual_ip": actual_ip,
                        }
                    )
                    issues.append(
                        Diagnostic(
                            diagnostic_id=f"local-batfish-iface-{node}-{interface_name}",
                            stage_detected="local",
                            code="local.interface.ip_mismatch",
                            source="batfish",
                            question_name="interfaceProperties",
                            scope=DiagnosticScope(node=node),
                            evidence={
                                "raw_row": matching[0].get("raw_row", {}),
                                "normalized_row": normalized_row,
                                "interface_name": interface_name,
                                "expected_ip": expected_ip,
                                "expected_mask": expected_mask,
                                "actual_ip": actual_ip,
                            },
                            message=f"{interface_name} expected {expected_ip} {expected_mask}, got {actual}",
                            repair_intent=RepairIntent(
                                allowed_nodes=[node],
                                allowed_sections=["interface"],
                                allowed_operations=["replace_line", "replace_block"],
                                strategy="llm",
                            ),
                        )
                    )

        process_rows_by_node: dict[str, list[dict]] = defaultdict(list)
        for row in batfish_facts.bgp_processes:
            node = str(row.get("node") or "")
            if node and row.get("resolution_status") != "unresolved":
                process_rows_by_node[node].append(row)

        for node in topology_plan.devices:
            expected_as = topology_plan.as_map[node]
            process_rows = process_rows_by_node.get(node, [])
            if not process_rows:
                continue
            actual_as = process_rows[0].get("local_as")
            if actual_as in (None, ""):
                continue
            if actual_as is not None and str(actual_as) != str(expected_as):
                issues.append(
                    Diagnostic(
                        diagnostic_id=f"local-batfish-asn-{node}",
                        stage_detected="local",
                        code="local.bgp.asn.local_mismatch",
                        source="batfish",
                        question_name="bgpProcessConfiguration",
                        scope=DiagnosticScope(node=node),
                        evidence={
                            "raw_row": process_rows[0].get("raw_row", {}),
                            "normalized_row": {key: value for key, value in process_rows[0].items() if key != "raw_row"},
                        },
                        message=f"expected AS {expected_as}, got {actual_as}",
                        repair_intent=RepairIntent(
                            allowed_nodes=[node],
                            allowed_sections=["router_bgp"],
                            allowed_operations=["replace_line"],
                            strategy="llm",
                        ),
                    )
                )

        peer_rows_by_node: dict[str, list[dict]] = defaultdict(list)
        for row in batfish_facts.bgp_peers:
            node = str(row.get("node") or "")
            if node and row.get("resolution_status") != "unresolved":
                peer_rows_by_node[node].append(row)

        for node in topology_plan.devices:
            for neighbor in topology_plan.bgp_neighbors.get(node, []):
                matches = []
                for row in peer_rows_by_node.get(node, []):
                    peer_ip = str(row.get("peer_ip") or "")
                    remote_ip = str(row.get("remote_ip") or "")
                    if (
                        self._peer_ip_matches_topology_neighbor(peer_ip, neighbor, topology_plan)
                        or self._peer_ip_matches_topology_neighbor(remote_ip, neighbor, topology_plan)
                    ):
                        matches.append(row)
                if not matches:
                    continue
                row = matches[0]
                remote_as = row.get("remote_as")
                if remote_as is not None and str(remote_as) != str(neighbor.remote_as):
                    normalized_row = {key: value for key, value in row.items() if key != "raw_row"}
                    normalized_row.update(
                        {
                            "expected_remote_as": str(neighbor.remote_as),
                            "actual_remote_as": str(remote_as),
                            "expected_neighbor_ip": neighbor.neighbor_ip,
                        }
                    )
                    issues.append(
                        Diagnostic(
                            diagnostic_id=f"local-batfish-remote-as-{node}-{neighbor.neighbor}",
                            stage_detected="local",
                            code="local.bgp.asn.remote_mismatch",
                            source="batfish",
                            question_name="bgpPeerConfiguration",
                            scope=DiagnosticScope(node=node, neighbor=neighbor.neighbor),
                            evidence={
                                "raw_row": row.get("raw_row", {}),
                                "normalized_row": normalized_row,
                                "expected_remote_as": str(neighbor.remote_as),
                                "actual_remote_as": str(remote_as),
                                "expected_neighbor_ip": neighbor.neighbor_ip,
                                "remote_ip": str(row.get("remote_ip") or row.get("peer_ip") or ""),
                                "peer_ip": str(row.get("peer_ip") or row.get("remote_ip") or ""),
                            },
                            message=f"expected remote-as {neighbor.remote_as}, got {remote_as}",
                            repair_intent=RepairIntent(
                                allowed_nodes=[node],
                                allowed_sections=["bgp_neighbor"],
                                allowed_operations=["replace_line"],
                                strategy="llm",
                            ),
                        )
                    )

        for row in batfish_facts.bgp_session_compatibility:
            node = str(row.get("node") or "")
            remote_node = str(row.get("neighbor") or "")
            status = str(row.get("status") or "")
            if row.get("resolution_status") == "unresolved" or not node:
                issues.append(
                    Diagnostic(
                        diagnostic_id=f"local-batfish-compat-unresolved-{len(issues)+1}",
                        stage_detected="local",
                        code="internal.unresolved_batfish_row",
                        source="batfish",
                        question_name="bgpSessionCompatibility",
                        scope=DiagnosticScope(),
                        evidence={
                            "raw_row": row.get("raw_row", {}),
                            "normalized_row": {key: value for key, value in row.items() if key != "raw_row"},
                            "reason": "could not resolve local node from session compatibility row",
                        },
                        message="Batfish session compatibility row could not be mapped to a unique device",
                        repair_intent=RepairIntent(strategy="manual_only"),
                    )
                )
                continue
            if status and status in {"UNIQUE_MATCH", "DYNAMIC_MATCH"}:
                continue
            if self._session_row_has_satisfied_topology_peer(row, node, configs, topology_plan, ip_owner):
                continue
            if self._session_row_is_configured_non_topology_peer(row, node, configs, topology_plan, ip_owner):
                continue
            if status == "UNKNOWN_REMOTE":
                issues.append(
                    Diagnostic(
                        diagnostic_id=f"local-batfish-compat-unmapped-{node}-{remote_node or len(issues)+1}",
                        stage_detected="local",
                        code="local.bgp.session.peer_unresolved",
                        source="batfish",
                        question_name="bgpSessionCompatibility",
                        scope=DiagnosticScope(node=node, neighbor=remote_node or None),
                        evidence={
                            "raw_row": row.get("raw_row", {}),
                            "normalized_row": {key: value for key, value in row.items() if key != "raw_row"},
                        },
                        message="Batfish could not uniquely match the remote BGP peer",
                        repair_intent=self._bgp_session_repair_intent(node),
                    )
                )
                continue
            if status:
                neighbor_line = ""
                for neighbor in topology_plan.bgp_neighbors.get(node, []):
                    if neighbor.neighbor == remote_node:
                        neighbor_line = f" neighbor {neighbor.neighbor_ip} remote-as {neighbor.remote_as}"
                        break
                issues.append(
                    Diagnostic(
                        diagnostic_id=f"local-batfish-compat-{node}-{remote_node or len(issues)+1}",
                        stage_detected="local",
                        code="local.bgp.session.incompatible",
                        source="batfish",
                        question_name="bgpSessionCompatibility",
                        scope=DiagnosticScope(node=node, neighbor=remote_node or None),
                        evidence={
                            "raw_row": row.get("raw_row", {}),
                            "normalized_row": {key: value for key, value in row.items() if key != "raw_row"},
                            "candidate_neighbor_line": neighbor_line,
                        },
                        message=f"incompatible BGP session status {status}",
                        repair_intent=self._bgp_session_repair_intent(node),
                    )
                )

        for row in batfish_facts.bgp_session_status:
            node = str(row.get("node") or "")
            remote_node = str(row.get("neighbor") or "")
            status = str(row.get("status") or "")
            if row.get("resolution_status") == "unresolved" or not node:
                issues.append(
                    Diagnostic(
                        diagnostic_id=f"local-batfish-status-unresolved-{len(issues)+1}",
                        stage_detected="local",
                        code="internal.unresolved_batfish_row",
                        source="batfish",
                        question_name="bgpSessionStatus",
                        scope=DiagnosticScope(),
                        evidence={
                            "raw_row": row.get("raw_row", {}),
                            "normalized_row": {key: value for key, value in row.items() if key != "raw_row"},
                            "reason": "could not resolve local node from session status row",
                        },
                        message="Batfish session status row could not be mapped to a unique device",
                        repair_intent=RepairIntent(strategy="manual_only"),
                    )
                )
                continue
            if not remote_node:
                if self._session_row_has_satisfied_topology_peer(row, node, configs, topology_plan, ip_owner):
                    continue
                if self._session_row_is_configured_non_topology_peer(row, node, configs, topology_plan, ip_owner):
                    continue
                issues.append(
                    Diagnostic(
                        diagnostic_id=f"local-batfish-status-peer-unresolved-{node}-{len(issues)+1}",
                        stage_detected="local",
                        code="local.bgp.session.peer_unresolved",
                        source="batfish",
                        question_name="bgpSessionStatus",
                        scope=DiagnosticScope(node=node),
                        evidence={
                            "raw_row": row.get("raw_row", {}),
                            "normalized_row": {key: value for key, value in row.items() if key != "raw_row"},
                        },
                        message="Batfish session status row has no uniquely resolved remote peer",
                        repair_intent=self._bgp_session_repair_intent(node),
                    )
                )
                continue
            if status and status != "ESTABLISHED":
                if self._session_row_has_satisfied_topology_peer(row, node, configs, topology_plan, ip_owner):
                    continue
                if self._session_row_is_configured_non_topology_peer(row, node, configs, topology_plan, ip_owner):
                    continue
                issues.append(
                    Diagnostic(
                        diagnostic_id=f"local-batfish-status-{node}-{remote_node or len(issues)+1}",
                        stage_detected="local",
                        code="local.bgp.session.not_established",
                        source="batfish",
                        question_name="bgpSessionStatus",
                        scope=DiagnosticScope(node=node, neighbor=remote_node or None),
                        evidence={
                            "raw_row": row.get("raw_row", {}),
                            "normalized_row": {key: value for key, value in row.items() if key != "raw_row"},
                        },
                        message=f"BGP session status {status}",
                        repair_intent=self._bgp_session_repair_intent(node),
                    )
                )
        return issues

    @staticmethod
    def _bgp_session_repair_intent(node: str) -> RepairIntent:
        return RepairIntent(
            allowed_nodes=[node] if node else [],
            allowed_sections=["bgp_neighbor", "router_bgp", "interface"],
            allowed_operations=["insert_after", "replace_line", "delete_line", "replace_block"],
            strategy="llm",
        )

    def _verify_with_rules(
        self,
        configs: dict[str, str],
        topology_plan: TopologyPlan,
        policy_plan: PolicyPlan,
    ) -> list[Diagnostic]:
        issues: list[Diagnostic] = []
        ip_owner = self._topology_ip_owner_map(topology_plan)
        for node in topology_plan.devices:
            config = configs.get(node, "")
            interface_map = self._parse_interfaces(config)
            bgp_data = self._parse_bgp(config)

            for interface_name, cidr in topology_plan.interfaces.get(node, {}).items():
                expected_ip, expected_mask = cidr_to_ip_mask(cidr)
                expected_line = f" ip address {expected_ip} {expected_mask}"
                actual_interface_name = self._resolve_config_interface_name(interface_map, interface_name)
                if actual_interface_name is None:
                    issues.append(
                        Diagnostic(
                            diagnostic_id=f"local-{node}-missing-interface-{interface_name}",
                            stage_detected="local",
                            code="local.interface.missing",
                            source="rule_fallback",
                            question_name="fallback_interface_check",
                            scope=DiagnosticScope(node=node),
                            evidence={"interface": interface_name},
                            message=f"Missing interface block for {interface_name}",
                            repair_intent=RepairIntent(
                                allowed_nodes=[node],
                                allowed_sections=["interface"],
                                allowed_operations=["insert_after", "replace_block"],
                                strategy="llm",
                            ),
                        )
                    )
                elif interface_map[actual_interface_name] != expected_line:
                    issues.append(
                        Diagnostic(
                            diagnostic_id=f"local-{node}-bad-interface-{interface_name}",
                            stage_detected="local",
                            code="local.interface.ip_mismatch",
                            source="rule_fallback",
                            question_name="fallback_interface_check",
                            scope=DiagnosticScope(node=node),
                            evidence={"interface": interface_name, "actual": interface_map[actual_interface_name]},
                            message=interface_map[actual_interface_name],
                            repair_intent=RepairIntent(
                                allowed_nodes=[node],
                                allowed_sections=["interface"],
                                allowed_operations=["replace_line", "replace_block"],
                                strategy="llm",
                            ),
                        )
                    )

            expected_as = topology_plan.as_map[node]
            if bgp_data["asn"] != expected_as:
                issues.append(
                    Diagnostic(
                        diagnostic_id=f"local-{node}-asn",
                        stage_detected="local",
                        code="local.bgp.asn.local_mismatch",
                        source="rule_fallback",
                        question_name="fallback_bgp_check",
                        scope=DiagnosticScope(node=node),
                        evidence={"actual_asn": bgp_data["asn"]},
                        message=f"router bgp {bgp_data['asn']}" if bgp_data["asn"] is not None else "missing router bgp",
                        repair_intent=RepairIntent(
                            allowed_nodes=[node],
                            allowed_sections=["router_bgp"],
                            allowed_operations=["replace_line"],
                            strategy="llm",
                        ),
                    )
                )

            for neighbor in topology_plan.bgp_neighbors.get(node, []):
                neighbor_line = self._find_bgp_neighbor_line_for_topology_neighbor(
                    bgp_data["neighbors"],
                    neighbor,
                    topology_plan,
                )
                if neighbor_line is None:
                    issues.append(
                        Diagnostic(
                            diagnostic_id=f"local-{node}-neighbor-{neighbor.neighbor}",
                            stage_detected="local",
                            code="local.bgp.neighbor.missing",
                            source="rule_fallback",
                            question_name="fallback_bgp_check",
                            scope=DiagnosticScope(node=node, neighbor=neighbor.neighbor),
                            evidence={"neighbor_ip": neighbor.neighbor_ip},
                            message=f"neighbor {neighbor.neighbor_ip} remote-as missing",
                            repair_intent=RepairIntent(
                                allowed_nodes=[node],
                                allowed_sections=["bgp_neighbor"],
                                allowed_operations=["insert_after", "replace_line"],
                                strategy="llm",
                            ),
                        )
                    )
                elif not self._neighbor_remote_as_line_matches(neighbor_line, neighbor.remote_as):
                    issues.append(
                        Diagnostic(
                            diagnostic_id=f"local-{node}-remote-as-{neighbor.neighbor}",
                            stage_detected="local",
                            code="local.bgp.asn.remote_mismatch",
                            source="rule_fallback",
                            question_name="fallback_bgp_check",
                            scope=DiagnosticScope(node=node, neighbor=neighbor.neighbor),
                            evidence={"neighbor_ip": neighbor.neighbor_ip, "actual": neighbor_line},
                            message=neighbor_line,
                            repair_intent=RepairIntent(
                                allowed_nodes=[node],
                                allowed_sections=["bgp_neighbor"],
                                allowed_operations=["replace_line"],
                                strategy="llm",
                            ),
                        )
                    )

        return issues

    @staticmethod
    def _topology_ip_owner_map(topology_plan: TopologyPlan) -> dict[str, str]:
        owners: dict[str, str] = {}
        for node, interfaces in topology_plan.interfaces.items():
            for cidr in interfaces.values():
                ip = str(cidr).split("/", 1)[0].strip()
                if ip:
                    owners[ip] = node
        return owners

    @classmethod
    def _find_bgp_neighbor_line_for_topology_neighbor(
        cls,
        neighbor_lines: dict[str, str],
        neighbor,
        topology_plan: TopologyPlan,
    ) -> str | None:
        direct = neighbor_lines.get(neighbor.neighbor_ip)
        if direct is not None:
            return direct
        loopback_ips = cls._loopback_ips_for_node(topology_plan, neighbor.neighbor)
        for peer_ip, line in neighbor_lines.items():
            if peer_ip in loopback_ips:
                return line
        return None

    @classmethod
    def _peer_ip_matches_topology_neighbor(cls, peer_ip: str, neighbor, topology_plan: TopologyPlan) -> bool:
        peer_ip = str(peer_ip or "").strip()
        if not peer_ip:
            return False
        if peer_ip == neighbor.neighbor_ip:
            return True
        return peer_ip in cls._loopback_ips_for_node(topology_plan, neighbor.neighbor)

    @staticmethod
    def _neighbor_remote_as_line_matches(line: str, expected_remote_as: int) -> bool:
        match = re.match(r"\s*neighbor\s+\S+\s+remote-as\s+(\d+)\s*$", line)
        return bool(match and str(match.group(1)) == str(expected_remote_as))

    @classmethod
    def _session_row_has_satisfied_topology_peer(
        cls,
        row: dict,
        node: str,
        configs: dict[str, str],
        topology_plan: TopologyPlan,
        ip_owner: dict[str, str],
    ) -> bool:
        remote_ip = cls._session_remote_ip(row)
        if not remote_ip:
            return False
        for neighbor in topology_plan.bgp_neighbors.get(node, []):
            if not cls._peer_ip_matches_topology_neighbor(remote_ip, neighbor, topology_plan):
                continue
            peer_ips = (
                {neighbor.neighbor_ip}
                if remote_ip == neighbor.neighbor_ip
                else cls._loopback_ips_for_node(topology_plan, neighbor.neighbor)
            )
            peer_ips.discard("")
            remote_as_line = cls._find_neighbor_remote_as_line(configs.get(node, ""), peer_ips)
            if remote_as_line is None:
                return False
            if not cls._neighbor_remote_as_line_matches(remote_as_line, neighbor.remote_as):
                return False
            peer_ip = cls._neighbor_ip_from_remote_as_line(remote_as_line)
            if peer_ip != neighbor.neighbor_ip:
                return True
            update_source = cls._find_neighbor_update_source(configs.get(node, ""), peer_ip)
            if update_source is None:
                return True
            return cls._interface_names_match(update_source, neighbor.local_interface)
        return False

    @classmethod
    def _session_remote_ip_matches_topology_neighbor(
        cls,
        remote_ip: str,
        node: str,
        topology_plan: TopologyPlan,
        ip_owner: dict[str, str],
    ) -> bool:
        return any(
            cls._peer_ip_matches_topology_neighbor(remote_ip, neighbor, topology_plan)
            for neighbor in topology_plan.bgp_neighbors.get(node, [])
        )

    @classmethod
    def _session_row_is_configured_non_topology_peer(
        cls,
        row: dict,
        node: str,
        configs: dict[str, str],
        topology_plan: TopologyPlan,
        ip_owner: dict[str, str],
    ) -> bool:
        remote_ip = cls._session_remote_ip(row)
        if not remote_ip:
            return False
        if cls._session_remote_ip_matches_topology_neighbor(remote_ip, node, topology_plan, ip_owner):
            return False
        config = configs.get(node, "")
        return cls._find_neighbor_remote_as_line(config, {remote_ip}) is not None

    @staticmethod
    def _session_remote_ip(row: dict) -> str:
        for key in ("remote_ip", "peer_ip"):
            value = str(row.get(key) or "").strip()
            if value:
                return value
        raw = row.get("raw_row_json") or row.get("raw_row") or {}
        if not isinstance(raw, dict):
            return ""
        value = raw.get("Remote_IP")
        if isinstance(value, dict):
            return str(value.get("value") or "").strip()
        return str(value or "").strip()

    @staticmethod
    def _topology_ips_for_node(topology_plan: TopologyPlan, node: str) -> set[str]:
        return {
            str(cidr).split("/", 1)[0].strip()
            for cidr in topology_plan.interfaces.get(node, {}).values()
            if str(cidr).strip()
        }

    @classmethod
    def _loopback_ips_for_node(cls, topology_plan: TopologyPlan, node: str) -> set[str]:
        loopbacks: set[str] = set()
        for interface_name, cidr in topology_plan.interfaces.get(node, {}).items():
            if cls._canonical_interface_name(interface_name).startswith("loopback"):
                ip = str(cidr).split("/", 1)[0].strip()
                if ip:
                    loopbacks.add(ip)
        return loopbacks

    @staticmethod
    def _find_neighbor_remote_as_line(config: str, peer_ips: set[str]) -> str | None:
        if not peer_ips:
            return None
        for line in config.splitlines():
            match = re.match(r"\s*neighbor\s+(\S+)\s+remote-as\s+\d+\s*$", line)
            if match and match.group(1) in peer_ips:
                return line
        return None

    @staticmethod
    def _neighbor_ip_from_remote_as_line(line: str) -> str:
        match = re.match(r"\s*neighbor\s+(\S+)\s+remote-as\s+\d+\s*$", line)
        return match.group(1) if match else ""

    @staticmethod
    def _find_neighbor_update_source(config: str, peer_ip: str) -> str | None:
        match = re.search(
            rf"^\s*neighbor\s+{re.escape(peer_ip)}\s+update-source\s+(\S+)\s*$",
            config,
            re.MULTILINE,
        )
        return match.group(1) if match else None

    @staticmethod
    def _parse_interfaces(config: str) -> dict[str, str]:
        current = None
        interfaces: dict[str, str] = {}
        for line in config.splitlines():
            if line.startswith("interface "):
                current = line.split(" ", 1)[1]
                continue
            if current and line.strip() == "!":
                current = None
                continue
            if current and line.strip().startswith("ip address "):
                interfaces[current] = line
        return interfaces

    @staticmethod
    def _canonical_interface_name(name: str) -> str:
        normalized = name.strip().lower()
        if normalized in {"lo0", "loopback0"}:
            return "loopback0"
        return normalized

    @classmethod
    def _interface_names_match(cls, actual: str, expected: str) -> bool:
        return cls._canonical_interface_name(actual) == cls._canonical_interface_name(expected)

    @classmethod
    def _resolve_config_interface_name(cls, interface_map: dict[str, str], expected: str) -> str | None:
        for actual in interface_map:
            if cls._interface_names_match(actual, expected):
                return actual
        return None

    @classmethod
    def _parse_bgp(cls, config: str) -> dict:
        asn = None
        neighbors: dict[str, str] = {}
        attachments: dict[str, str] = {}
        networks: set[str] = set()
        in_bgp = False
        for line in config.splitlines():
            if line.startswith("router bgp "):
                in_bgp = True
                try:
                    asn = int(line.split()[-1])
                except Exception:
                    asn = None
                continue
            stripped = line.strip()
            if in_bgp and stripped in {"", "!"}:
                continue
            if not in_bgp:
                continue
            if not line.startswith((" ", "\t")) and not cls._looks_like_bgp_child_command(stripped):
                in_bgp = False
                continue
            neighbor_match = re.match(r"\s*neighbor (\S+) remote-as (\d+)", line)
            if neighbor_match:
                neighbors[neighbor_match.group(1)] = line
            attachment_match = re.match(r"\s*neighbor (\S+) route-map (\S+) (in|out)", line)
            if attachment_match:
                attachments[attachment_match.group(1)] = line
            network_match = re.match(r"\s*network (\S+)", line)
            if network_match:
                networks.add(network_match.group(1))
        return {"asn": asn, "neighbors": neighbors, "attachments": attachments, "networks": networks}

    @staticmethod
    def _looks_like_bgp_child_command(stripped: str) -> bool:
        if not stripped or stripped == "!":
            return True
        return bool(
            re.match(
                r"^(?:bgp|neighbor|no neighbor|network|address-family|exit-address-family|"
                r"aggregate-address|redistribute|default-information)\b",
                stripped,
            )
        )
