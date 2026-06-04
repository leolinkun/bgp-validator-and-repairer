from __future__ import annotations

from collections import defaultdict
import re

from bgp_validator.models import IntentSpec, PolicyConflict, PolicyPlan, PolicyRule, TopologyPlan


class PolicyGenerator:
    def generate(self, intents: list[IntentSpec], topology_plan: TopologyPlan) -> PolicyPlan:
        policy_config_by_node: dict[str, str] = defaultdict(str)
        attachments_by_node: dict[str, dict[str, dict[str, str]]] = defaultdict(dict)
        policy_rules: list[PolicyRule] = []
        conflicts: list[PolicyConflict] = []
        seen_requirements: dict[tuple[str, str, str, str], PolicyRule] = {}
        route_maps_by_node: dict[str, list[PolicyRule]] = defaultdict(list)

        for intent in intents:
            if not intent.preferred_paths:
                continue
            destination = intent.destinations[0] if intent.destinations else ""
            preferred_edges = self._path_edges(intent.preferred_paths)
            disfavored_edges = self._path_edges(intent.disfavored_paths)
            for preferred_path in intent.preferred_paths:
                if len(preferred_path) < 2:
                    continue
                for node, neighbor in zip(preferred_path, preferred_path[1:]):
                    if (node, neighbor) in disfavored_edges:
                        continue
                    rule = self._build_rule(intent, destination, node, neighbor, "preferred", 200)
                    self._record_rule(
                        rule,
                        policy_rules,
                        route_maps_by_node,
                        attachments_by_node,
                        seen_requirements,
                        conflicts,
                    )
            for path in intent.disfavored_paths:
                if len(path) < 2:
                    continue
                for node, neighbor in zip(path, path[1:]):
                    if (node, neighbor) in preferred_edges:
                        continue
                    rule = self._build_rule(intent, destination, node, neighbor, "disfavored", 50)
                    self._record_rule(
                        rule,
                        policy_rules,
                        route_maps_by_node,
                        attachments_by_node,
                        seen_requirements,
                        conflicts,
                    )

        for node, rules in route_maps_by_node.items():
            policy_config_by_node[node] = self._render_route_maps(rules)

        return PolicyPlan(
            policy_config_by_node=dict(policy_config_by_node),
            attachments_by_node={node: dict(value) for node, value in attachments_by_node.items()},
            policy_rules=policy_rules,
            conflicts=conflicts,
        )

    def _build_rule(
        self,
        intent: IntentSpec,
        destination: str,
        node: str,
        neighbor: str,
        role: str,
        local_preference: int,
    ) -> PolicyRule:
        route_map = f"RM_IN_{neighbor}"
        prefix_list = f"PL_{self._safe_name(intent.intent_id)}_{self._safe_name(destination)}"
        return PolicyRule(
            intent_id=intent.intent_id,
            destination=destination,
            node=node,
            neighbor=neighbor,
            direction="in",
            route_map=route_map,
            prefix_list=prefix_list,
            local_preference=local_preference,
            role=role,
        )

    @staticmethod
    def _record_rule(
        rule: PolicyRule,
        policy_rules: list[PolicyRule],
        route_maps_by_node: dict[str, list[PolicyRule]],
        attachments_by_node: dict[str, dict[str, dict[str, str]]],
        seen_requirements: dict[tuple[str, str, str, str], PolicyRule],
        conflicts: list[PolicyConflict],
    ) -> None:
        key = (rule.node, rule.neighbor, rule.direction, rule.destination)
        existing = seen_requirements.get(key)
        if existing is not None and existing.local_preference != rule.local_preference:
            conflicts.append(
                PolicyConflict(
                    node=rule.node,
                    neighbor=rule.neighbor,
                    direction=rule.direction,
                    destination=rule.destination,
                    existing_local_preference=existing.local_preference,
                    requested_local_preference=rule.local_preference,
                    existing_intent_id=existing.intent_id,
                    requested_intent_id=rule.intent_id,
                    reason="same node/neighbor/destination requires incompatible local-preference",
                )
            )
        else:
            seen_requirements[key] = rule
        policy_rules.append(rule)
        route_maps_by_node[rule.node].append(rule)
        attachments_by_node[rule.node].setdefault(
            rule.neighbor,
            {
                "route_map": rule.route_map,
                "direction": rule.direction,
            },
        )

    @staticmethod
    def _render_route_maps(rules: list[PolicyRule]) -> str:
        lines: list[str] = []
        sequence_by_route_map: dict[str, int] = defaultdict(lambda: 10)
        rendered: set[tuple[str, str, int | None]] = set()
        for rule in rules:
            key = (rule.route_map, rule.prefix_list, rule.local_preference)
            if key in rendered:
                continue
            rendered.add(key)
            sequence = sequence_by_route_map[rule.route_map]
            sequence_by_route_map[rule.route_map] += 10
            lines.extend(
                [
                    f"route-map {rule.route_map} permit {sequence}",
                    f" match ip address prefix-list {rule.prefix_list}",
                    f" set local-preference {rule.local_preference}",
                    "!",
                ]
            )
        return "\n".join(lines)

    @staticmethod
    def _safe_name(value: str) -> str:
        cleaned = re.sub(r"[^A-Za-z0-9]+", "_", value or "UNKNOWN").strip("_")
        return cleaned.upper() or "UNKNOWN"

    @staticmethod
    def _path_edges(paths: list[list[str]]) -> set[tuple[str, str]]:
        return {
            (node, neighbor)
            for path in paths
            for node, neighbor in zip(path, path[1:])
        }
