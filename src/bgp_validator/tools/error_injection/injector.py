from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from typing import Callable

from bgp_validator.tools.error_injection.loader import ErrorInjectionCase
from bgp_validator.tools.error_injection.selector import MutationSelector
from bgp_validator.tools.error_injection.writer import ErrorCaseWriter


@dataclass(frozen=True)
class AppliedOperation:
    node: str
    family: str
    rule: str
    op_type: str
    target: str
    before: str
    after: str
    expected_impact: str

    def to_metadata(self) -> dict:
        return {
            "node": self.node,
            "family": self.family,
            "rule": self.rule,
            "op_type": self.op_type,
            "target": self.target,
            "before": self.before,
            "after": self.after,
            "expected_impact": self.expected_impact,
        }


@dataclass(frozen=True)
class PreparedMutation:
    name: str
    family: str
    target_nodes: tuple[str, ...]
    expected_impact: str
    apply_fn: Callable[[dict[str, str]], tuple[dict[str, str], list[AppliedOperation]]]

    def apply(self, configs: dict[str, str]) -> tuple[dict[str, str], list[AppliedOperation]]:
        return self.apply_fn(configs)


class ErrorInjectionOrchestrator:
    def __init__(self, seed: int, overwrite: bool = False):
        self.seed = seed
        self.selector = MutationSelector(seed)
        self.overwrite = overwrite

    def generate(
        self,
        case: ErrorInjectionCase,
        output_root: str,
        levels: list[int],
        profile: str = "cisco_bgp",
    ) -> list[str]:
        if any(level in {3, 4} for level in levels) and not case.expected_paths:
            raise ValueError("Levels 3 and 4 require expected_paths.json in the golden case directory")

        writer = ErrorCaseWriter(output_root, overwrite=self.overwrite)
        # Initialize case directory once for all levels
        writer.init_case_dir(case.source_case, self.seed)
        written: list[str] = []
        for level in levels:
            candidates = self._build_candidates(case, level)
            selected = self.selector.for_level(level, candidates)
            configs = dict(case.configs)
            operations: list[AppliedOperation] = []
            for mutation in selected:
                configs, applied = mutation.apply(configs)
                operations.extend(applied)
            metadata = {
                "source_case": case.source_case,
                "seed": self.seed,
                "level": level,
                "source_example_id": case.source_example_id,
                "fault_nodes": sorted({item.node for item in operations}),
                "error_families": sorted({item.family for item in operations}),
                "error_operations": [item.to_metadata() for item in operations],
                "policy_context_used": bool(level in {3, 4}),
                "profile": profile,
            }
            written.append(str(writer.write_case(level, case.intent_text, case.topology, configs, metadata)))
        return written

    def _build_candidates(self, case: ErrorInjectionCase, level: int) -> list[PreparedMutation]:
        builders = {
            1: self._level1_candidates,
            2: self._level2_candidates,
            3: self._level3_candidates,
            4: self._level4_candidates,
        }
        if level not in builders:
            raise ValueError(f"Unsupported level: {level}")
        return builders[level](case)

    def _level1_candidates(self, case: ErrorInjectionCase) -> list[PreparedMutation]:
        candidates: list[PreparedMutation] = []
        for node, config in case.configs.items():
            if re.search(r"^\s*neighbor\s+\S+\s+remote-as\s+\d+\s*$", config, re.MULTILINE):
                candidates.append(
                    self._make_replace_line_mutation(
                        node=node,
                        config=config,
                        family="syntax",
                        name=f"typo-neighbor-remote-as-{node}",
                        pattern=r"^(\s*)neighbor(\s+\S+\s+)remote-as(\s+\d+\s*)$",
                        replacer=lambda match: f"{match.group(1)}neighbr{match.group(2)}remote-as{match.group(3)}",
                        target="neighbor remote-as line",
                        expected_impact="Introduce an unsupported neighbor keyword typo",
                    )
                )
            if re.search(r"^route-map\s+\S+\s+(permit|deny)\s+\d+\s*$", config, re.MULTILINE):
                candidates.append(
                    self._make_replace_line_mutation(
                        node=node,
                        config=config,
                        family="syntax",
                        name=f"typo-route-map-header-{node}",
                        pattern=r"^(route-map)(\s+\S+\s+(?:permit|deny)\s+\d+\s*)$",
                        replacer=lambda match: f"route-mp{match.group(2)}",
                        target="route-map header",
                        expected_impact="Break the route-map header syntax",
                    )
                )
            if re.search(r"^\s*neighbor\s+\S+\s+route-map\s+\S+\s+(in|out)\s*$", config, re.MULTILINE):
                candidates.append(
                    self._make_replace_line_mutation(
                        node=node,
                        config=config,
                        family="syntax",
                        name=f"undefined-route-map-reference-{node}",
                        pattern=r"^(\s*neighbor\s+\S+\s+route-map\s+)(\S+)(\s+(?:in|out)\s*)$",
                        replacer=lambda match: f"{match.group(1)}{match.group(2)}_BROKEN{match.group(3)}",
                        target="route-map attachment",
                        expected_impact="Reference a route-map name that does not exist",
                    )
                )
        return candidates

    def _level2_candidates(self, case: ErrorInjectionCase) -> list[PreparedMutation]:
        candidates: list[PreparedMutation] = []
        for node, config in case.configs.items():
            if re.search(r"^router bgp\s+\d+\s*$", config, re.MULTILINE):
                candidates.append(
                    self._make_replace_line_mutation(
                        node=node,
                        config=config,
                        family="local_semantic",
                        name=f"wrong-as-number-{node}",
                        pattern=r"^(router bgp\s+)(\d+)(\s*)$",
                        replacer=lambda match: f"{match.group(1)}{int(match.group(2)) + 17}{match.group(3)}",
                        target="router bgp ASN",
                        expected_impact="Change the local AS number to a wrong value",
                    )
                )
            if re.search(r"^\s*neighbor\s+\S+\s+remote-as\s+\d+\s*$", config, re.MULTILINE):
                candidates.append(
                    self._make_replace_line_mutation(
                        node=node,
                        config=config,
                        family="local_semantic",
                        name=f"wrong-remote-as-{node}",
                        pattern=r"^(\s*neighbor\s+\S+\s+remote-as\s+)(\d+)(\s*)$",
                        replacer=lambda match: f"{match.group(1)}{int(match.group(2)) + 9}{match.group(3)}",
                        target="neighbor remote-as",
                        expected_impact="Change a peer remote-as to the wrong value",
                    )
                )
            if re.search(r"^\s*neighbor\s+\S+\s+remote-as\s+\d+\s*$", config, re.MULTILINE):
                candidates.append(
                    self._make_replace_line_mutation(
                        node=node,
                        config=config,
                        family="local_semantic",
                        name=f"wrong-neighbor-ip-{node}",
                        pattern=r"^(\s*neighbor\s+)(\S+)(\s+remote-as\s+\d+\s*)$",
                        replacer=lambda match: f"{match.group(1)}{self._bump_ip(match.group(2))}{match.group(3)}",
                        target="neighbor IP",
                        expected_impact="Move a neighbor IP away from the actual peer address",
                    )
                )
            if re.search(r"^\s*network\s+.+$", config, re.MULTILINE):
                candidates.append(
                    self._make_delete_line_mutation(
                        node=node,
                        config=config,
                        family="local_semantic",
                        name=f"missing-network-{node}",
                        pattern=r"^\s*network\s+.+$",
                        target="network statement",
                        expected_impact="Remove a required BGP network announcement",
                    )
                )
            if re.search(r"^\s*neighbor\s+\S+\s+send-community\s*$", config, re.MULTILINE):
                candidates.append(
                    self._make_delete_line_mutation(
                        node=node,
                        config=config,
                        family="local_semantic",
                        name=f"missing-send-community-{node}",
                        pattern=r"^\s*neighbor\s+\S+\s+send-community\s*$",
                        target="send-community line",
                        expected_impact="Disable community propagation on one neighbor session",
                    )
                )
            if re.search(r"^\s*neighbor\s+\S+\s+update-source\s+\S+\s*$", config, re.MULTILINE):
                candidates.append(
                    self._make_replace_line_mutation(
                        node=node,
                        config=config,
                        family="local_semantic",
                        name=f"wrong-update-source-{node}",
                        pattern=r"^(\s*neighbor\s+\S+\s+update-source\s+)(\S+)(\s*)$",
                        replacer=lambda match: f"{match.group(1)}Loopback999{match.group(3)}",
                        target="update-source",
                        expected_impact="Point update-source to a non-existent interface",
                    )
                )
            if re.search(r"^\s*neighbor\s+\S+\s+route-map\s+\S+\s+(in|out)\s*$", config, re.MULTILINE):
                candidates.append(
                    self._make_replace_line_mutation(
                        node=node,
                        config=config,
                        family="local_semantic",
                        name=f"flip-route-map-direction-{node}",
                        pattern=r"^(\s*neighbor\s+\S+\s+route-map\s+\S+\s+)(in|out)(\s*)$",
                        replacer=lambda match: f"{match.group(1)}{'out' if match.group(2) == 'in' else 'in'}{match.group(3)}",
                        target="route-map direction",
                        expected_impact="Reverse the route-map attachment direction",
                    )
                )
        return candidates

    def _level3_candidates(self, case: ErrorInjectionCase) -> list[PreparedMutation]:
        if not case.expected_paths:
            return []
        candidates: list[PreparedMutation] = []
        for check_index, check in enumerate(case.expected_paths.get("checks", []), start=1):
            source = check.get("source")
            preferred_path = check.get("preferred_path") or []
            disfavored_paths = check.get("disfavored_paths") or []
            if not source or len(preferred_path) < 2 or source not in case.configs:
                continue
            preferred_neighbor = preferred_path[1]
            preferred_ip = self._neighbor_ip(case.topology, source, preferred_neighbor)
            if preferred_ip:
                preferred_attachment = self._route_map_attachment(case.configs[source], preferred_ip)
                if preferred_attachment:
                    route_map_name, direction = preferred_attachment
                    local_pref_rule = self._make_route_map_value_mutation(
                        node=source,
                        config=case.configs[source],
                        family="policy",
                        name=f"preferred-local-pref-down-{check_index}-{source}",
                        route_map_name=route_map_name,
                        line_pattern=r"^\s*set local-preference\s+\d+\s*$",
                        replacement=" set local-preference 0",
                        target=f"{route_map_name} local-preference",
                        expected_impact=f"Weaken the preferred first hop {preferred_neighbor}",
                    )
                    if local_pref_rule:
                        candidates.append(local_pref_rule)
                    candidates.append(
                        self._make_replace_line_mutation(
                            node=source,
                            config=case.configs[source],
                            family="policy",
                            name=f"preferred-attachment-broken-{check_index}-{source}",
                            pattern=rf"^(\s*neighbor\s+{re.escape(preferred_ip)}\s+route-map\s+)(\S+)(\s+{direction}\s*)$",
                            replacer=lambda match: f"{match.group(1)}{match.group(2)}_BROKEN{match.group(3)}",
                            target=f"{preferred_neighbor} attachment",
                            expected_impact=f"Detach the preferred policy from neighbor {preferred_neighbor}",
                        )
                    )

                candidates.extend(
                    self._path_chain_break_candidates(
                        case,
                        preferred_path,
                        check_index,
                    )
                )

            for alt_index, path in enumerate(disfavored_paths, start=1):
                if len(path) < 2 or source not in case.configs:
                    continue
                disfavored_neighbor = path[1]
                disfavored_ip = self._neighbor_ip(case.topology, source, disfavored_neighbor)
                if not disfavored_ip:
                    continue
                attachment = self._route_map_attachment(case.configs[source], disfavored_ip)
                if not attachment:
                    continue
                route_map_name, _ = attachment
                promotion_rule = self._make_route_map_value_mutation(
                    node=source,
                    config=case.configs[source],
                    family="policy",
                    name=f"disfavored-local-pref-up-{check_index}-{alt_index}-{source}",
                    route_map_name=route_map_name,
                    line_pattern=r"^\s*set local-preference\s+\d+\s*$",
                    replacement=" set local-preference 999",
                    target=f"{route_map_name} local-preference",
                    expected_impact=f"Promote disfavored neighbor {disfavored_neighbor}",
                )
                if promotion_rule:
                    candidates.append(promotion_rule)
        return candidates

    def _level4_candidates(self, case: ErrorInjectionCase) -> list[PreparedMutation]:
        candidates = []
        candidates.extend(self._level1_candidates(case))
        candidates.extend(self._level2_candidates(case))
        candidates.extend(self._level3_candidates(case))
        return candidates

    def _path_chain_break_candidates(
        self,
        case: ErrorInjectionCase,
        preferred_path: list[str],
        check_index: int,
    ) -> list[PreparedMutation]:
        candidates: list[PreparedMutation] = []
        for node in preferred_path[:-1]:
            config = case.configs.get(node)
            if not config:
                continue
            if re.search(r"^\s*match community\s+\S+\s*$", config, re.MULTILINE):
                candidates.append(
                    self._make_delete_line_mutation(
                        node=node,
                        config=config,
                        family="policy",
                        name=f"remove-match-community-{check_index}-{node}",
                        pattern=r"^\s*match community\s+\S+\s*$",
                        target="match community",
                        expected_impact="Break the preferred path community match chain",
                    )
                )
            if re.search(r"^\s*set community\s+\S+.*$", config, re.MULTILINE):
                candidates.append(
                    self._make_replace_line_mutation(
                        node=node,
                        config=config,
                        family="policy",
                        name=f"corrupt-set-community-{check_index}-{node}",
                        pattern=r"^(\s*set community\s+)(\S+)(.*)$",
                        replacer=lambda match: f"{match.group(1)}999:999{match.group(3)}",
                        target="set community",
                        expected_impact="Corrupt community propagation on the preferred path",
                    )
                )
            next_hop = _next_hop_in_path(preferred_path, node)
            if next_hop:
                next_hop_ip = self._neighbor_ip(case.topology, node, next_hop)
                if next_hop_ip and re.search(
                    rf"^\s*neighbor {re.escape(next_hop_ip)} send-community\s*$",
                    config,
                    re.MULTILINE,
                ):
                    candidates.append(
                        self._make_delete_line_mutation(
                            node=node,
                            config=config,
                            family="policy",
                            name=f"remove-send-community-{check_index}-{node}-to-{next_hop}",
                            pattern=rf"^\s*neighbor {re.escape(next_hop_ip)} send-community\s*$",
                            target=f"send-community toward {next_hop}",
                            expected_impact="Break preferred-path policy propagation by removing send-community",
                        )
                    )
        return candidates

    @staticmethod
    def _make_delete_line_mutation(
        node: str,
        config: str,
        family: str,
        name: str,
        pattern: str,
        target: str,
        expected_impact: str,
    ) -> PreparedMutation:
        match = re.search(pattern, config, re.MULTILINE)
        if not match:
            raise ValueError(f"Pattern did not match for mutation {name}")
        before = match.group(0)

        def apply_fn(configs: dict[str, str]) -> tuple[dict[str, str], list[AppliedOperation]]:
            updated = dict(configs)
            updated[node], removed = _delete_first_match(updated[node], pattern)
            operation = AppliedOperation(
                node=node,
                family=family,
                rule=name,
                op_type="delete_line",
                target=target,
                before=removed,
                after="",
                expected_impact=expected_impact,
            )
            return updated, [operation]

        return PreparedMutation(name, family, (node,), expected_impact, apply_fn)

    @staticmethod
    def _make_replace_line_mutation(
        node: str,
        config: str,
        family: str,
        name: str,
        pattern: str,
        replacer: Callable[[re.Match[str]], str],
        target: str,
        expected_impact: str,
    ) -> PreparedMutation:
        match = re.search(pattern, config, re.MULTILINE)
        if not match:
            raise ValueError(f"Pattern did not match for mutation {name}")
        before = match.group(0)
        after = replacer(match)

        def apply_fn(configs: dict[str, str]) -> tuple[dict[str, str], list[AppliedOperation]]:
            updated = dict(configs)
            updated[node], replaced_before, replaced_after = _replace_first_match(updated[node], pattern, replacer)
            operation = AppliedOperation(
                node=node,
                family=family,
                rule=name,
                op_type="replace_line",
                target=target,
                before=replaced_before,
                after=replaced_after,
                expected_impact=expected_impact,
            )
            return updated, [operation]

        return PreparedMutation(name, family, (node,), expected_impact, apply_fn)

    @staticmethod
    def _make_route_map_value_mutation(
        node: str,
        config: str,
        family: str,
        name: str,
        route_map_name: str,
        line_pattern: str,
        replacement: str,
        target: str,
        expected_impact: str,
    ) -> PreparedMutation | None:
        lines = config.splitlines()
        span = _route_map_span(lines, route_map_name)
        if not span:
            return None
        start, end = span
        match_index = None
        before = ""
        for index in range(start + 1, end):
            if re.match(line_pattern, lines[index]):
                match_index = index
                before = lines[index]
                break
        if match_index is None:
            return None

        def apply_fn(configs: dict[str, str]) -> tuple[dict[str, str], list[AppliedOperation]]:
            updated = dict(configs)
            node_lines = updated[node].splitlines()
            current_span = _route_map_span(node_lines, route_map_name)
            if not current_span:
                raise ValueError(f"Route-map {route_map_name} disappeared before mutation {name}")
            current_start, current_end = current_span
            current_index = None
            current_before = ""
            for index in range(current_start + 1, current_end):
                if re.match(line_pattern, node_lines[index]):
                    current_index = index
                    current_before = node_lines[index]
                    break
            if current_index is None:
                raise ValueError(f"Route-map {route_map_name} has no matching line for mutation {name}")
            node_lines[current_index] = replacement
            updated[node] = "\n".join(node_lines)
            operation = AppliedOperation(
                node=node,
                family=family,
                rule=name,
                op_type="replace_line",
                target=target,
                before=current_before,
                after=replacement,
                expected_impact=expected_impact,
            )
            return updated, [operation]

        return PreparedMutation(name, family, (node,), expected_impact, apply_fn)

    @staticmethod
    def _neighbor_ip(topology: dict, node: str, neighbor: str) -> str | None:
        for edge in topology.get("edges", []):
            left = edge.get("node1", {})
            right = edge.get("node2", {})
            if left.get("name") == node and right.get("name") == neighbor:
                return str(right.get("ip address", "")).split("/")[0]
            if right.get("name") == node and left.get("name") == neighbor:
                return str(left.get("ip address", "")).split("/")[0]
        return None

    @staticmethod
    def _route_map_attachment(config: str, neighbor_ip: str) -> tuple[str, str] | None:
        match = re.search(
            rf"^\s*neighbor {re.escape(neighbor_ip)} route-map (\S+) (in|out)\s*$",
            config,
            re.MULTILINE,
        )
        if not match:
            return None
        return match.group(1), match.group(2)

    @staticmethod
    def _bump_ip(value: str) -> str:
        try:
            ip = ipaddress.ip_address(value)
        except ValueError:
            return value
        return str(ip + 1)


def _delete_first_match(text: str, pattern: str) -> tuple[str, str]:
    lines = text.splitlines()
    for index, line in enumerate(lines):
        if re.match(pattern, line):
            removed = lines.pop(index)
            return "\n".join(lines), removed
    raise ValueError(f"Could not find line matching {pattern!r}")


def _replace_first_match(
    text: str,
    pattern: str,
    replacer: Callable[[re.Match[str]], str],
) -> tuple[str, str, str]:
    lines = text.splitlines()
    for index, line in enumerate(lines):
        match = re.match(pattern, line)
        if match:
            before = line
            after = replacer(match)
            lines[index] = after
            return "\n".join(lines), before, after
    raise ValueError(f"Could not find line matching {pattern!r}")


def _route_map_span(lines: list[str], route_map_name: str) -> tuple[int, int] | None:
    start = None
    for index, line in enumerate(lines):
        if re.match(rf"^route-map {re.escape(route_map_name)} (permit|deny) \d+\s*$", line):
            start = index
            break
    if start is None:
        return None
    end = len(lines)
    for index in range(start + 1, len(lines)):
        if re.match(r"^route-map \S+ (permit|deny) \d+\s*$", lines[index]) or re.match(
            r"^(router bgp|interface|hostname)\b",
            lines[index],
        ):
            end = index
            break
    return start, end


def _next_hop_in_path(path: list[str], node: str) -> str | None:
    for index, item in enumerate(path[:-1]):
        if item == node:
            return path[index + 1]
    return None
