from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from typing import Any

from bgp_validator.models import (
    BatfishFactBundle,
    Diagnostic,
    DiagnosticScope,
    PolicyPlan,
    RepairIntent,
    TopologyPlan,
)
from bgp_validator.verifiers.batfish_query import BatfishQueryError, BatfishQueryService

try:
    from pybatfish.datamodel.route import BgpRoute
except Exception:  # pragma: no cover - exercised only when pybatfish is unavailable
    BgpRoute = None


@dataclass(frozen=True)
class ResolvedPolicyAttachment:
    node: str
    neighbor: str
    neighbor_ip: str
    direction: str
    policy_name: str
    resolution_source: str
    confidence: str
    candidate_config_anchors: list[str]


@dataclass(frozen=True)
class RouteWitness:
    node: str
    prefix: str
    next_hop_ip: str
    protocol: str
    local_preference: int | None
    metric: int | None
    communities: list[str]
    as_path: Any
    trusted: bool
    missing_fields: list[str]
    raw_row: dict[str, Any]


@dataclass(frozen=True)
class GroundedPrefixData:
    destination: str
    candidate_prefixes: list[str]
    destination_owned_prefixes: list[str]
    external_peer_prefixes: dict[str, list[str]]
    origin_nodes: list[str]
    confidence: str


@dataclass(frozen=True)
class EvidenceResult:
    intent_type: str
    level: str
    source: str
    status: str
    confidence: str
    reason: str
    rows: list[dict[str, Any]]


class GlobalIntentVerifier:
    def verify(
        self,
        configs: dict[str, str],
        topology_plan: TopologyPlan,
        intent_checks: dict,
        policy_plan: PolicyPlan | None = None,
        batfish_facts: BatfishFactBundle | None = None,
        batfish_query_service: BatfishQueryService | None = None,
        snapshot_context=None,
    ) -> list[Diagnostic]:
        policy_plan = policy_plan or PolicyPlan()
        if not batfish_facts or not batfish_facts.available:
            raise ValueError("GlobalIntentVerifier requires available Batfish facts")
        return self._verify_with_batfish(
            configs,
            topology_plan,
            intent_checks,
            policy_plan,
            batfish_facts,
            batfish_query_service=batfish_query_service,
            snapshot_context=snapshot_context,
        )

    def _verify_with_batfish(
        self,
        configs: dict[str, str],
        topology_plan: TopologyPlan,
        intent_checks: dict,
        policy_plan: PolicyPlan,
        batfish_facts: BatfishFactBundle,
        batfish_query_service: BatfishQueryService | None = None,
        snapshot_context=None,
    ) -> list[Diagnostic]:
        issues: list[Diagnostic] = []
        for index, check in enumerate(intent_checks.get("checks", []), start=1):
            intent_type = check.get("intent_type", "bgp_path_preference")
            if intent_type == "bgp_reachability":
                issue = self._verify_reachability_with_batfish(index, check, configs, topology_plan, batfish_facts)
                if issue is not None:
                    issues.append(issue)
                continue

            if intent_type == "bgp_path_preference":
                issues.extend(
                    self._verify_path_hop_by_hop(
                        index=index,
                        check=check,
                        configs=configs,
                        topology_plan=topology_plan,
                        policy_plan=policy_plan,
                        batfish_facts=batfish_facts,
                        batfish_query_service=batfish_query_service,
                        snapshot_context=snapshot_context,
                    )
                )
                continue

            if intent_type == "bgp_export_constraint":
                issue = self._verify_export_constraint_with_batfish(index, check, configs, batfish_facts, topology_plan)
                if issue is not None:
                    issues.append(issue)
                continue

            if intent_type == "bgp_isolation":
                issue = self._verify_isolation_with_batfish(index, check, batfish_facts, topology_plan)
                if issue is not None:
                    issues.append(issue)
                continue

            if intent_type == "bgp_route_aggregation":
                issue = self._verify_route_aggregation_with_batfish(index, check, configs, batfish_facts, topology_plan)
                if issue is not None:
                    issues.append(issue)
                continue

            if intent_type == "bgp_as_path_prepend":
                issue = self._verify_as_path_prepend_with_batfish(index, check, configs, batfish_facts, topology_plan)
                if issue is not None:
                    issues.append(issue)
                continue

            if intent_type == "bgp_med_manipulation":
                issue = self._verify_med_manipulation_with_batfish(index, check, configs, batfish_facts, topology_plan)
                if issue is not None:
                    issues.append(issue)
                continue

            if intent_type == "bgp_local_preference_global":
                issue = self._verify_local_preference_with_batfish(index, check, configs, batfish_facts, topology_plan)
                if issue is not None:
                    issues.append(issue)
                continue

            property_verifiers = {
                "bgp_community_tagging": self._verify_community_tagging_with_batfish,
                "bgp_no_transit": self._verify_no_transit_with_batfish,
            }
            if intent_type == "bgp_path_preference_v2":
                issue = self._verify_path_preference_v2_with_batfish(index, check, configs, batfish_facts, topology_plan)
                if issue is not None:
                    issues.append(issue)
                continue
            property_verifier = property_verifiers.get(intent_type)
            if property_verifier is not None:
                issue = property_verifier(index, check, batfish_facts, topology_plan)
                if issue is not None:
                    issues.append(issue)
                continue

            source = check["source"]
            destination = check["destination"]
            preferred_path = check.get("preferred_path", [])
            disfavored_paths = check.get("disfavored_paths", [])
            if len(preferred_path) < 2:
                continue
            preferred_neighbor = preferred_path[1]
            grounded = self._resolve_grounded_prefixes(configs, topology_plan, destination)
            if grounded.confidence != "high" or not grounded.candidate_prefixes:
                issues.append(self._grounding_ambiguous_issue(index, source, destination, preferred_neighbor, grounded))
                continue
            prefixes = set(grounded.candidate_prefixes)
            candidate_rows = [
                row
                for row in batfish_facts.routes_or_bgp_rib
                if str(row.get("node") or "") == source
                and str(row.get("prefix") or "") in prefixes
                and row.get("resolution_status") != "unresolved"
            ]
            if not candidate_rows:
                if grounded.destination_owned_prefixes and not self._destination_prefixes_originated_with_batfish(
                    configs,
                    grounded.destination_owned_prefixes,
                    destination,
                    batfish_facts,
                ):
                    issues.append(
                        Diagnostic(
                            diagnostic_id=f"global-batfish-missing-origination-{index}-{source}-{destination}",
                            stage_detected="global",
                            code="global.bgp.origination.missing",
                            source="batfish",
                            question_name="routes_or_bgp_rib",
                            scope=DiagnosticScope(node=destination),
                            evidence={
                                "raw_row": {},
                                "normalized_row": {
                                    "source": source,
                                    "destination": destination,
                                    "missing_prefixes": sorted(grounded.destination_owned_prefixes),
                                    "grounded_prefixes": sorted(prefixes),
                                    "origin_nodes": grounded.origin_nodes,
                                    "preferred_path": preferred_path,
                                },
                            },
                            message=f"Destination {destination} owns prefixes but is not originating them into BGP",
                            repair_intent=RepairIntent(
                                allowed_nodes=[destination],
                                allowed_sections=["router_bgp"],
                                allowed_operations=["insert_after"],
                                strategy="deterministic",
                            ),
                        )
                    )
                    continue
                issues.append(
                    Diagnostic(
                        diagnostic_id=f"global-batfish-missing-route-{index}-{source}-{destination}",
                        stage_detected="global",
                        code="global.policy.outcome.reachability_not_met",
                        source="batfish",
                        question_name="routes_or_bgp_rib",
                        scope=DiagnosticScope(node=source, neighbor=preferred_neighbor),
                        evidence={"normalized_row": {"destination": destination, "prefixes": sorted(prefixes)}},
                        message=f"No learned route from {source} toward destination prefixes of {destination}",
                        repair_intent=RepairIntent(strategy="manual_only"),
                    )
                )
                continue

            best_row, selection_mode = self._select_best_row(candidate_rows)
            best_next_hop = self._next_hop_neighbor_name(source, topology_plan, best_row)
            if best_next_hop is None:
                issues.append(
                    Diagnostic(
                        diagnostic_id=f"global-batfish-unresolved-next-hop-{index}-{source}-{destination}",
                        stage_detected="global",
                        code="internal.unresolved_batfish_row",
                        source="batfish",
                        question_name="routes_or_bgp_rib",
                        scope=DiagnosticScope(node=source, neighbor=preferred_neighbor),
                        evidence={
                            "raw_row": best_row.get("raw_row", {}),
                            "normalized_row": {key: value for key, value in best_row.items() if key != "raw_row"},
                            "selection_mode": selection_mode,
                            "reason": "next hop could not be mapped back to a named neighbor",
                        },
                        message=f"Batfish best route for {destination} could not be mapped to a topology neighbor",
                        repair_intent=RepairIntent(strategy="manual_only"),
                    )
                )
                continue

            outcome_failed = False
            if best_next_hop != preferred_neighbor:
                outcome_failed = True
                issues.append(
                    Diagnostic(
                        diagnostic_id=f"global-batfish-path-{index}-{source}-{destination}",
                        stage_detected="global",
                        code="global.policy.outcome.preference_not_met",
                        source="batfish",
                        question_name="routes_or_bgp_rib",
                        scope=DiagnosticScope(node=source, neighbor=preferred_neighbor),
                        evidence={
                            "raw_row": best_row.get("raw_row", {}),
                            "normalized_row": {key: value for key, value in best_row.items() if key != "raw_row"},
                            "selection_mode": selection_mode,
                        },
                        message=f"Best route to {destination} uses {best_next_hop or 'unknown'} instead of {preferred_neighbor}",
                        repair_intent=RepairIntent(
                            allowed_nodes=[source],
                            allowed_sections=["route_map", "bgp_neighbor"],
                            allowed_operations=["insert_after", "replace_line", "replace_block"],
                            strategy="llm",
                        ),
                    )
                )

            disfavored_neighbors = [path[1] for path in disfavored_paths if len(path) > 1]
            for row in candidate_rows:
                alt_neighbor = self._next_hop_neighbor_name(source, topology_plan, row)
                if alt_neighbor in disfavored_neighbors and self._route_sort_key(row) >= self._route_sort_key(best_row):
                    outcome_failed = True
                    issues.append(
                        Diagnostic(
                            diagnostic_id=f"global-batfish-compare-{index}-{source}-{destination}-{alt_neighbor}",
                            stage_detected="global",
                            code="global.policy.outcome.preference_not_met",
                            source="batfish",
                            question_name="routes_or_bgp_rib",
                            scope=DiagnosticScope(node=source, neighbor=preferred_neighbor),
                            evidence={
                                "raw_row": {
                                    "best": best_row.get("raw_row", {}),
                                    "alternative": row.get("raw_row", {}),
                                },
                                "normalized_row": {
                                    "best": {key: value for key, value in best_row.items() if key != "raw_row"},
                                    "alternative": {key: value for key, value in row.items() if key != "raw_row"},
                                },
                                "selection_mode": selection_mode,
                            },
                            message=f"Alternative path via {alt_neighbor} is not weaker than preferred path via {preferred_neighbor}",
                            repair_intent=RepairIntent(
                                allowed_nodes=[source],
                                allowed_sections=["route_map", "bgp_neighbor"],
                                allowed_operations=["insert_after", "replace_line", "replace_block"],
                                strategy="llm",
                            ),
                        )
                    )
                    break

            if not outcome_failed:
                continue

            neighbor_rows = self._candidate_rows_by_neighbor(source, topology_plan, candidate_rows)
            preferred_attachment, attachment_issue = self._resolve_policy_attachment(
                configs=configs,
                topology_plan=topology_plan,
                source=source,
                neighbor_name=preferred_neighbor,
                direction="in",
                policy_plan=policy_plan,
                batfish_facts=batfish_facts,
                diagnostic_id=f"global-policy-attachment-{index}-{source}-{preferred_neighbor}",
            )
            if attachment_issue is not None:
                issues.append(attachment_issue)
                continue

            preferred_rows = neighbor_rows.get(preferred_neighbor, [])
            preferred_witness = self._build_route_witness(preferred_rows[0] if preferred_rows else None, require_local_preference=False)
            if not preferred_witness.trusted:
                issues.append(
                    self._witness_unavailable_issue(
                        diagnostic_id=f"global-policy-witness-{index}-{source}-{preferred_neighbor}",
                        source=source,
                        neighbor=preferred_neighbor,
                        destination=destination,
                        witness=preferred_witness,
                        attachment=preferred_attachment,
                    )
                )
                continue

            preferred_policy_result = self._test_policy_semantics(
                source=source,
                attachment=preferred_attachment,
                witness=preferred_witness,
                batfish_query_service=batfish_query_service,
                snapshot_context=snapshot_context,
            )
            if preferred_policy_result is None:
                issues.append(
                    self._witness_unavailable_issue(
                        diagnostic_id=f"global-policy-semantics-unavailable-{index}-{source}-{preferred_neighbor}",
                        source=source,
                        neighbor=preferred_neighbor,
                        destination=destination,
                        witness=preferred_witness,
                        attachment=preferred_attachment,
                        reason="route-policy questions unavailable",
                    )
                )
                continue

            action = str(preferred_policy_result.get("Action") or preferred_policy_result.get("action") or "").upper()
            if action != "PERMIT":
                issues.append(
                    self._policy_diagnostic(
                        diagnostic_id=f"global-policy-permit-{index}-{source}-{preferred_neighbor}",
                        code="global.policy.semantics.permit_not_met",
                        source=source,
                        neighbor=preferred_neighbor,
                        attachment=preferred_attachment,
                        expected_assertion="policy must permit the preferred route witness",
                        actual_behavior=f"policy action was {action or 'UNKNOWN'}",
                        message=f"Import policy {preferred_attachment.policy_name} does not permit routes from preferred neighbor {preferred_neighbor}",
                        observed_result={"action": action, "witness": self._witness_summary(preferred_witness)},
                        repair_intent=RepairIntent(
                            allowed_nodes=[source],
                            allowed_sections=["route_map", "bgp_neighbor"],
                            allowed_operations=["insert_after", "replace_line", "replace_block"],
                            strategy="llm",
                        ),
                    )
                )
                continue

            preferred_expected_local_pref = self._route_map_set_local_preference(configs.get(source, ""), preferred_attachment.policy_name)
            preferred_actual_local_pref = self._route_output_local_preference(preferred_policy_result)
            if (
                preferred_expected_local_pref is not None
                and (preferred_actual_local_pref is None or preferred_actual_local_pref < preferred_expected_local_pref)
            ):
                issues.append(
                    self._policy_diagnostic(
                        diagnostic_id=f"global-policy-attribute-{index}-{source}-{preferred_neighbor}",
                        code="global.policy.semantics.attribute_not_met",
                        source=source,
                        neighbor=preferred_neighbor,
                        attachment=preferred_attachment,
                        expected_assertion=f"set local-preference {preferred_expected_local_pref} on inbound routes from {preferred_neighbor}",
                        actual_behavior=(
                            f"policy permits the route but leaves local-preference at "
                            f"{preferred_actual_local_pref if preferred_actual_local_pref is not None else 'unknown'}"
                        ),
                        message=(
                            f"Import policy {preferred_attachment.policy_name} does not raise local-preference enough "
                            f"for preferred neighbor {preferred_neighbor}"
                        ),
                        observed_result={
                            "action": action,
                            "expected_local_pref": preferred_expected_local_pref,
                            "actual_local_pref": preferred_actual_local_pref,
                            "witness": self._witness_summary(preferred_witness),
                        },
                        repair_intent=RepairIntent(
                            allowed_nodes=[source],
                            allowed_sections=["route_map", "bgp_neighbor"],
                            allowed_operations=["insert_after", "replace_line", "replace_block"],
                            strategy="llm",
                        ),
                    )
                )
                continue

            comparison_baseline = preferred_actual_local_pref
            if comparison_baseline is None:
                comparison_baseline = preferred_expected_local_pref

            for alt_neighbor in disfavored_neighbors:
                alt_attachment, alt_issue = self._resolve_policy_attachment(
                    configs=configs,
                    topology_plan=topology_plan,
                    source=source,
                    neighbor_name=alt_neighbor,
                    direction="in",
                    policy_plan=policy_plan,
                    batfish_facts=batfish_facts,
                    diagnostic_id=f"global-policy-attachment-{index}-{source}-{alt_neighbor}",
                )
                if alt_issue is not None:
                    issues.append(alt_issue)
                    continue

                alt_rows = neighbor_rows.get(alt_neighbor, [])
                alt_witness = self._build_route_witness(alt_rows[0] if alt_rows else None, require_local_preference=False)
                if not alt_witness.trusted:
                    issues.append(
                        self._witness_unavailable_issue(
                            diagnostic_id=f"global-policy-witness-{index}-{source}-{alt_neighbor}",
                            source=source,
                            neighbor=alt_neighbor,
                            destination=destination,
                            witness=alt_witness,
                            attachment=alt_attachment,
                        )
                    )
                    continue

                alt_policy_result = self._test_policy_semantics(
                    source=source,
                    attachment=alt_attachment,
                    witness=alt_witness,
                    batfish_query_service=batfish_query_service,
                    snapshot_context=snapshot_context,
                )
                if alt_policy_result is None:
                    issues.append(
                        self._witness_unavailable_issue(
                            diagnostic_id=f"global-policy-semantics-unavailable-{index}-{source}-{alt_neighbor}",
                            source=source,
                            neighbor=alt_neighbor,
                            destination=destination,
                            witness=alt_witness,
                            attachment=alt_attachment,
                            reason="route-policy questions unavailable",
                        )
                    )
                    continue

                alt_action = str(alt_policy_result.get("Action") or alt_policy_result.get("action") or "").upper()
                if alt_action == "DENY":
                    continue
                if comparison_baseline is None:
                    continue
                alt_local_pref = self._route_output_local_preference(alt_policy_result)
                if alt_local_pref is None or alt_local_pref >= comparison_baseline:
                    issues.append(
                        self._policy_diagnostic(
                            diagnostic_id=f"global-policy-counterexample-{index}-{source}-{alt_neighbor}",
                            code="global.policy.semantics.counterexample_found",
                            source=source,
                            neighbor=alt_neighbor,
                            attachment=alt_attachment,
                            expected_assertion=f"routes from {alt_neighbor} must remain weaker than the preferred route via {preferred_neighbor}",
                            actual_behavior=(
                                f"policy action was {alt_action or 'UNKNOWN'} with local-preference "
                                f"{alt_local_pref if alt_local_pref is not None else 'unknown'}"
                            ),
                            message=(
                                f"Disfavored policy {alt_attachment.policy_name} does not keep neighbor {alt_neighbor} "
                                f"weaker than preferred neighbor {preferred_neighbor}"
                            ),
                            observed_result={
                                "action": alt_action,
                                "preferred_local_pref": comparison_baseline,
                                "actual_local_pref": alt_local_pref,
                                "witness": self._witness_summary(alt_witness),
                            },
                            repair_intent=RepairIntent(
                                allowed_nodes=[source],
                                allowed_sections=["route_map", "bgp_neighbor"],
                                allowed_operations=["insert_after", "replace_line", "replace_block"],
                                strategy="llm",
                            ),
                        )
                    )
        return issues

    def _verify_reachability_with_batfish(
        self,
        index: int,
        check: dict,
        configs: dict[str, str],
        topology_plan: TopologyPlan,
        batfish_facts: BatfishFactBundle,
    ) -> Diagnostic | None:
        source = check["source"]
        destination = check["destination"]
        grounded = self._resolve_grounded_prefixes(configs, topology_plan, destination)
        if grounded.confidence != "high" or not grounded.candidate_prefixes:
            return self._grounding_ambiguous_issue(index, source, destination, None, grounded)
        prefixes = set(grounded.candidate_prefixes)
        candidate_rows = [
            row
            for row in batfish_facts.routes_or_bgp_rib
            if str(row.get("node") or "") == source
            and str(row.get("prefix") or "") in prefixes
            and row.get("resolution_status") != "unresolved"
        ]
        if candidate_rows:
            return None
        if grounded.destination_owned_prefixes and not self._destination_prefixes_originated_with_batfish(
            configs,
            grounded.destination_owned_prefixes,
            destination,
            batfish_facts,
        ):
            return Diagnostic(
                diagnostic_id=f"global-batfish-missing-origination-{index}-{source}-{destination}",
                stage_detected="global",
                code="global.bgp.origination.missing",
                source="batfish",
                question_name="routes_or_bgp_rib",
                scope=DiagnosticScope(node=destination),
                evidence={
                    "raw_row": {},
                    "normalized_row": {
                        "source": source,
                        "destination": destination,
                        "missing_prefixes": sorted(grounded.destination_owned_prefixes),
                        "grounded_prefixes": sorted(prefixes),
                        "origin_nodes": grounded.origin_nodes,
                    },
                },
                message=f"Destination {destination} owns prefixes but is not originating them into BGP",
                repair_intent=RepairIntent(
                    allowed_nodes=[destination],
                    allowed_sections=["router_bgp"],
                    allowed_operations=["insert_after"],
                    strategy="deterministic",
                ),
            )
        return Diagnostic(
            diagnostic_id=f"global-batfish-reachability-{index}-{source}-{destination}",
            stage_detected="global",
            code="global.policy.outcome.reachability_not_met",
            source="batfish",
            question_name="routes_or_bgp_rib",
            scope=DiagnosticScope(node=source),
            evidence={"normalized_row": {"destination": destination, "prefixes": sorted(prefixes)}},
            message=f"No learned route from {source} toward destination prefixes of {destination}",
            repair_intent=RepairIntent(strategy="manual_only"),
        )

    def _verify_export_constraint_with_batfish(
        self,
        index: int,
        check: dict,
        configs: dict[str, str],
        batfish_facts: BatfishFactBundle,
        topology_plan: TopologyPlan,
    ) -> Diagnostic | None:
        prefix = check["prefix"]
        action = check["action"]
        from_as = int(check["from_as"])
        to_as = int(check["to_as"])
        to_as_borders = set(check["to_as_borders"])
        ip_to_local_as, neighbor_ip_to_as = self._build_ip_to_as_lookup(topology_plan)

        matching_routes_from_source: list[dict[str, Any]] = []
        direct_routes_from_source: list[dict[str, Any]] = []
        as_path_routes_from_source: list[dict[str, Any]] = []
        target_routes_for_prefix: list[dict[str, Any]] = []
        route_source = batfish_facts.all_bgp_routes or batfish_facts.routes_or_bgp_rib
        for row in route_source:
            if row.get("resolution_status") == "unresolved":
                continue
            if str(row.get("node") or "") not in to_as_borders:
                continue
            if str(row.get("prefix") or "") != prefix:
                continue
            if str(row.get("protocol") or "").lower() not in {"bgp", "ibgp"}:
                continue

            target_routes_for_prefix.append(row)
            received_from_ip = str(row.get("received_from_ip") or "")
            received_from_as = ip_to_local_as.get(received_from_ip) or neighbor_ip_to_as.get(received_from_ip)
            if received_from_as == from_as:
                direct_routes_from_source.append(row)
                matching_routes_from_source.append(row)
            elif self._route_as_path_starts_with(row, from_as):
                as_path_routes_from_source.append(row)
                matching_routes_from_source.append(row)

        if action == "deny" and matching_routes_from_source:
            offender = (direct_routes_from_source or as_path_routes_from_source)[0]
            offending_node = str(offender.get("node") or "")
            received_from_ip = str(offender.get("received_from_ip") or "")
            received_from_node, outbound_neighbor_ip = self._resolve_received_from_peer(
                topology_plan,
                offending_node,
                received_from_ip,
            )
            match_source = "direct_received_from_as" if direct_routes_from_source else "as_path_fallback"
            details = {
                "action": "deny",
                "from_as": from_as,
                "to_as": to_as,
                "prefix": prefix,
                "match_source": match_source,
                "offending_node": offending_node,
                "offending_route_received_from_ip": received_from_ip,
                "offending_route_received_from_node": received_from_node,
                "outbound_filter_node": received_from_node,
                "outbound_neighbor_ip": outbound_neighbor_ip,
            }
            return Diagnostic(
                diagnostic_id=f"global-batfish-export-deny-{index}-{from_as}-{to_as}",
                stage_detected="global",
                code="global.policy.export_constraint.violated",
                source="batfish",
                question_name="routes_or_bgp_rib",
                scope=DiagnosticScope(node=received_from_node or offending_node),
                evidence={
                    "normalized_row": {key: value for key, value in offender.items() if key != "raw_row"},
                    "constraint": {
                        "from_as": from_as,
                        "to_as": to_as,
                        "prefix": prefix,
                        "action": "deny",
                    },
                },
                details=details,
                message=f"AS{from_as} should not advertise {prefix} to AS{to_as}, but a route was received",
                repair_intent=RepairIntent(
                    allowed_nodes=[received_from_node] if received_from_node else [],
                    allowed_sections=["prefix_list", "route_map", "bgp_neighbor"],
                    allowed_operations=["insert_after"],
                    strategy="deterministic" if match_source == "direct_received_from_as" and received_from_node and outbound_neighbor_ip else "llm",
                ),
            )

        if action == "permit" and not matching_routes_from_source:
            source_borders_to_target = self._resolve_as_border_links(topology_plan, from_as, to_as)
            source_border_nodes = sorted({item["source_node"] for item in source_borders_to_target if item.get("source_node")})
            target_border_nodes = sorted({item["target_node"] for item in source_borders_to_target if item.get("target_node")})
            source_as_nodes = sorted(node for node, asn in topology_plan.as_map.items() if int(asn) == from_as)
            target_as_nodes = sorted(node for node, asn in topology_plan.as_map.items() if int(asn) == to_as)
            candidate_repair_nodes = source_as_nodes or source_border_nodes
            issue_node_name = source_border_nodes[0] if source_border_nodes else (source_as_nodes[0] if source_as_nodes else "")
            source_originated_nodes = self._source_originated_prefix_nodes(configs, batfish_facts, source_as_nodes, prefix)
            source_border_route_nodes = self._nodes_with_bgp_route(batfish_facts, source_border_nodes, prefix)
            target_source_route_nodes = sorted({str(row.get("node") or "") for row in direct_routes_from_source + as_path_routes_from_source if row.get("node")})
            if not source_originated_nodes:
                repair_subtype = "source_origination_missing"
            elif not source_border_route_nodes:
                repair_subtype = "source_export_filtered"
            elif target_source_route_nodes and target_routes_for_prefix:
                repair_subtype = "target_preference_wins_other_path"
            else:
                repair_subtype = "source_export_filtered"
            evidence_result = self._export_permit_evidence_result(
                batfish_facts=batfish_facts,
                source_borders_to_target=source_borders_to_target,
                source_originated_nodes=source_originated_nodes,
                source_border_route_nodes=source_border_route_nodes,
                target_routes_for_prefix=target_routes_for_prefix,
            )
            details = {
                "repair_kind": "positive_propagation",
                "repair_subtype": repair_subtype,
                "action": "permit",
                "from_as": from_as,
                "to_as": to_as,
                "prefix": prefix,
                "offending_node": sorted(to_as_borders)[0] if to_as_borders else "",
                "offending_route_received_from_ip": None,
                "offending_route_received_from_node": None,
                "source_borders_to_target": source_borders_to_target,
                "source_border_nodes": source_border_nodes,
                "target_border_nodes": target_border_nodes,
                "source_as_nodes": source_as_nodes,
                "target_as_nodes": target_as_nodes,
                "candidate_repair_nodes": candidate_repair_nodes,
                "source_originated_nodes": source_originated_nodes,
                "source_border_route_nodes": source_border_route_nodes,
                "target_source_route_nodes": target_source_route_nodes,
                "target_received_routes": [
                    self._summarize_export_route(row, ip_to_local_as, neighbor_ip_to_as, topology_plan)
                    for row in target_routes_for_prefix[:20]
                ],
                "evidence_result": {
                    "intent_type": evidence_result.intent_type,
                    "level": evidence_result.level,
                    "source": evidence_result.source,
                    "status": evidence_result.status,
                    "confidence": evidence_result.confidence,
                    "reason": evidence_result.reason,
                    "rows": evidence_result.rows,
                },
            }
            if evidence_result.status == "INCONCLUSIVE":
                return Diagnostic(
                    diagnostic_id=f"global-batfish-export-permit-inconclusive-{index}-{from_as}-{to_as}",
                    stage_detected="global",
                    code="global.policy.evidence.inconclusive",
                    source="batfish",
                    question_name=evidence_result.source,
                    scope=DiagnosticScope(node=issue_node_name),
                    evidence={
                        "constraint": {
                            "from_as": from_as,
                            "to_as": to_as,
                            "prefix": prefix,
                            "action": "permit",
                        },
                        "to_as_borders": sorted(to_as_borders),
                        "source_borders_to_target": source_borders_to_target,
                        "target_received_routes": details["target_received_routes"],
                    },
                    details=details,
                    message=(
                        f"AS{from_as} export of {prefix} to AS{to_as} is inconclusive: "
                        f"{evidence_result.reason}"
                    ),
                    repair_intent=RepairIntent(strategy="manual_only"),
                )
            return Diagnostic(
                diagnostic_id=f"global-batfish-export-permit-{index}-{from_as}-{to_as}",
                stage_detected="global",
                code="global.policy.export_constraint.violated",
                source="batfish",
                question_name="routes_or_bgp_rib",
                scope=DiagnosticScope(node=issue_node_name),
                evidence={
                    "constraint": {
                        "from_as": from_as,
                        "to_as": to_as,
                        "prefix": prefix,
                        "action": "permit",
                    },
                    "to_as_borders": sorted(to_as_borders),
                    "source_borders_to_target": source_borders_to_target,
                    "target_received_routes": details["target_received_routes"],
                },
                details=details,
                message=f"AS{from_as} should advertise {prefix} to AS{to_as}, but no route was received",
                repair_intent=RepairIntent(
                    allowed_nodes=candidate_repair_nodes,
                    allowed_sections=["router_bgp", "bgp_neighbor", "route_map", "prefix_list"],
                    allowed_operations=["insert_after", "replace_line", "replace_block"],
                    strategy="hybrid",
                ),
            )

        return None

    def _verify_isolation_with_batfish(
        self,
        index: int,
        check: dict,
        batfish_facts: BatfishFactBundle,
        topology_plan: TopologyPlan,
    ) -> Diagnostic | None:
        at_node = check["at"]
        prefix = check["prefix"]
        expect_isolated = bool(check["expect_isolated"])

        matching_rows = [
            row
            for row in batfish_facts.routes_or_bgp_rib
            if str(row.get("node") or "") == at_node
            and str(row.get("prefix") or "") == prefix
            and row.get("resolution_status") != "unresolved"
        ]

        if expect_isolated and matching_rows:
            offender = matching_rows[0]
            received_from_ip = str(offender.get("received_from_ip") or "")
            received_from_node, outbound_neighbor_ip = self._resolve_received_from_peer(
                topology_plan,
                at_node,
                received_from_ip,
            )
            details = {
                "at_node": at_node,
                "prefix": prefix,
                "expect_isolated": True,
                "found_routes": [{key: value for key, value in row.items() if key != "raw_row"} for row in matching_rows],
                "offending_route_received_from_ip": received_from_ip,
                "offending_route_received_from_node": received_from_node,
                "outbound_filter_node": received_from_node,
                "outbound_neighbor_ip": outbound_neighbor_ip,
            }
            return Diagnostic(
                diagnostic_id=f"global-batfish-isolation-leaked-{index}-{at_node}",
                stage_detected="global",
                code="global.policy.isolation.violated",
                source="batfish",
                question_name="routes_or_bgp_rib",
                scope=DiagnosticScope(node=received_from_node or at_node),
                evidence={
                    "normalized_row": {key: value for key, value in offender.items() if key != "raw_row"},
                    "constraint": {"at": at_node, "prefix": prefix, "expect_isolated": True},
                },
                details=details,
                message=f"{at_node} should not have a route to {prefix}, but it does",
                repair_intent=RepairIntent(
                    allowed_nodes=[received_from_node] if received_from_node else [],
                    allowed_sections=["prefix_list", "route_map", "bgp_neighbor"],
                    allowed_operations=["insert_after"],
                    strategy="deterministic" if received_from_node and outbound_neighbor_ip else "llm",
                ),
            )

        if not expect_isolated and not matching_rows:
            details = {
                "at_node": at_node,
                "prefix": prefix,
                "expect_isolated": False,
                "found_routes": [],
            }
            return Diagnostic(
                diagnostic_id=f"global-batfish-isolation-missing-{index}-{at_node}",
                stage_detected="global",
                code="global.policy.isolation.violated",
                source="batfish",
                question_name="routes_or_bgp_rib",
                scope=DiagnosticScope(node=at_node),
                evidence={"constraint": {"at": at_node, "prefix": prefix, "expect_isolated": False}},
                details=details,
                message=f"{at_node} should have a route to {prefix}, but it does not",
                repair_intent=RepairIntent(strategy="llm"),
            )

        return None

    def _verify_community_tagging_with_batfish(
        self,
        index: int,
        check: dict,
        batfish_facts: BatfishFactBundle,
        topology_plan: TopologyPlan,
    ) -> Diagnostic | None:
        at_node = check["at"]
        prefix = check["prefix"]
        community = str(check["community"])
        rows = self._matching_route_rows(batfish_facts, at_node, prefix)
        actual_communities = sorted({item for row in rows for item in self._row_communities(row)})
        has_community = community in actual_communities
        expect = bool(check.get("expect", True))
        if has_community == expect:
            return None
        received_from_ips = sorted({str(row.get("received_from_ip") or row.get("next_hop_ip") or "") for row in rows if str(row.get("received_from_ip") or row.get("next_hop_ip") or "")})
        neighbor_ip = received_from_ips[0] if len(received_from_ips) == 1 else ""
        neighbor_as = self._neighbor_as_for_ip(topology_plan, at_node, neighbor_ip)
        deterministic = bool(expect and self._is_standard_community(community) and neighbor_ip)
        details = {
            "at_node": at_node,
            "prefix": prefix,
            "community": community,
            "expected_communities": [community] if expect else [],
            "actual_communities": actual_communities,
            "expect": expect,
            "found_routes": self._json_safe_rows(rows),
            "target_node": at_node,
            "target_neighbor_ip": neighbor_ip,
            "target_neighbor_as": neighbor_as,
            "direction": "in",
            "attribute": "community",
            "set_value": f"community {community} additive",
            "prefixes": [prefix],
        }
        return Diagnostic(
            diagnostic_id=f"global-batfish-community-tagging-{index}-{at_node}",
            stage_detected="global",
            code="global.policy.community_tagging.violated",
            source="batfish",
            question_name="routes_or_bgp_rib",
            scope=DiagnosticScope(node=at_node),
            evidence={"property_details": details},
            details=details,
            message=f"{at_node} community tagging for {prefix} does not match expected community {community}",
            repair_intent=RepairIntent(
                allowed_nodes=[at_node] if deterministic else [],
                allowed_sections=["prefix_list", "route_map", "bgp_neighbor"] if deterministic else [],
                allowed_operations=["insert_after"] if deterministic else [],
                strategy="deterministic" if deterministic else "llm",
            ),
        )

    def _verify_path_preference_v2_with_batfish(
        self,
        index: int,
        check: dict,
        configs: dict[str, str],
        batfish_facts: BatfishFactBundle,
        topology_plan: TopologyPlan,
    ) -> Diagnostic | None:
        at_node = check["at"]
        prefix = check["prefix"]
        prefer_egress = check["prefer_egress"]
        over_egress = check["over_egress"]
        best = self._best_route_row(batfish_facts, at_node, prefix)
        next_hop_node = self._path_preference_route_egress_node(best, topology_plan, at_node, configs) if best else ""
        if best and next_hop_node == prefer_egress:
            return None
        candidate_routes = self._path_preference_candidate_rows(batfish_facts, at_node, prefix)
        preferred_route = self._best_path_preference_candidate(candidate_routes, topology_plan, at_node, prefer_egress, configs)
        over_route = self._best_path_preference_candidate(candidate_routes, topology_plan, at_node, over_egress, configs)
        preferred_neighbor_ip = self._path_preference_neighbor_ip(preferred_route, topology_plan, at_node, prefer_egress)
        over_neighbor_ip = self._path_preference_neighbor_ip(over_route, topology_plan, at_node, over_egress)
        config_text = configs.get(at_node, "")
        repair_intent = RepairIntent(strategy="llm")
        details = {
            "at_node": at_node,
            "prefix": prefix,
            "prefer_egress": prefer_egress,
            "over_egress": over_egress,
            "expected_primary_egress": prefer_egress,
            "actual_primary_egress": next_hop_node,
            "best_route": self._json_safe_row(best),
            "candidate_routes": self._json_safe_rows(candidate_routes),
            "preferred_route": self._json_safe_row(preferred_route),
            "over_route": self._json_safe_row(over_route),
            "preferred_neighbor_ip": preferred_neighbor_ip,
            "over_neighbor_ip": over_neighbor_ip,
            "preferred_inbound_route_map": self._find_neighbor_route_map(config_text, preferred_neighbor_ip, "in"),
            "over_inbound_route_map": self._find_neighbor_route_map(config_text, over_neighbor_ip, "in"),
            "neighbor_policy_context": self._path_preference_neighbor_policy_context(
                config_text,
                topology_plan,
                at_node,
            ),
        }
        if not candidate_routes:
            at_as = topology_plan.as_map.get(at_node)
            preferred_internal_path = self._ibgp_shortest_path(topology_plan, at_as, at_node, prefer_egress)
            over_internal_path = self._ibgp_shortest_path(topology_plan, at_as, at_node, over_egress)
            preferred_external_peers = self._path_preference_external_peer_nodes(topology_plan, prefer_egress)
            over_external_peers = self._path_preference_external_peer_nodes(topology_plan, over_egress)
            prefix_route_nodes = self._prefix_route_nodes(batfish_facts, topology_plan, prefix)
            network_origin_nodes = sorted(
                node for node, node_config in configs.items()
                if self._config_has_bgp_network_for_prefix(node_config, prefix)
            )
            local_route_nodes = sorted(
                node for node, node_config in configs.items()
                if self._config_has_local_route_for_prefix(node_config, prefix)
            )
            network_without_local_route_nodes = [
                node for node in network_origin_nodes
                if node not in local_route_nodes
            ]
            preferred_visibility_block: dict[str, Any] = {}
            preferred_path_from_egress = list(reversed(preferred_internal_path)) if preferred_internal_path else []
            for upstream, downstream in zip(preferred_path_from_egress, preferred_path_from_egress[1:]):
                if upstream in prefix_route_nodes and downstream not in prefix_route_nodes:
                    neighbor_ip, topology_neighbor_ip, peer_resolution, configured_neighbor_ip = self._configured_or_topology_neighbor_ip(
                        configs, topology_plan, upstream, downstream
                    )
                    preferred_visibility_block = {
                        "upstream_node": upstream,
                        "downstream_node": downstream,
                        "target_node": upstream,
                        "target_neighbor_ip": neighbor_ip,
                        "target_configured_neighbor_ip": configured_neighbor_ip,
                        "target_topology_neighbor_ip": topology_neighbor_ip,
                        "replace_configured_neighbor_ip": configured_neighbor_ip if configured_neighbor_ip and configured_neighbor_ip != neighbor_ip else "",
                        "target_peer_resolution": peer_resolution,
                        "target_has_ipv4_address_family": self._config_has_ipv4_address_family(configs.get(upstream, "")),
                        "target_existing_bgp_neighbors": sorted(self._config_bgp_neighbor_remote_as(configs.get(upstream, "")).keys()),
                        "direction": "out",
                        "reason": "prefix is present on upstream but absent on downstream along the preferred internal path",
                    }
                    break
            if preferred_visibility_block:
                candidate_repair_nodes = list(dict.fromkeys([
                    str(preferred_visibility_block.get("target_node") or ""),
                    str(preferred_visibility_block.get("downstream_node") or ""),
                ]))
                target_node = str(preferred_visibility_block.get("target_node") or prefer_egress)
                missing_static_route = ""
                repair_guidance = (
                    "The prefix already reaches an upstream node on the preferred internal path but not the next "
                    "downstream node. Repair only that propagation edge. Do not add another static route or keep "
                    "changing target local-preference. Check the existing BGP neighbor toward target_neighbor_ip "
                    "for missing address-family activation, next-hop-self, or route-reflector-client placement."
                )
            else:
                candidate_repair_nodes = list(dict.fromkeys(
                    preferred_internal_path
                    + over_internal_path
                    + preferred_external_peers
                    + over_external_peers
                    + prefix_route_nodes
                    + network_without_local_route_nodes
                ))
                target_node = preferred_external_peers[0] if preferred_external_peers else (prefer_egress or at_node)
                missing_static_route = self._static_null_route_statement(prefix)
                repair_guidance = (
                    "No candidate route for the prefix exists at the path-preference target. "
                    "First make the prefix visible from its source/origin side toward the preferred egress; "
                    "do not keep changing local-preference on the target while candidate_routes is empty. "
                    "If a node already has the BGP network statement but lacks a matching local/static route, "
                    "add the missing local route on that node."
                )
            details.update({
                "repair_kind": "positive_propagation",
                "repair_subtype": "path_preference_route_visibility_missing",
                "target_node": target_node,
                "candidate_repair_nodes": candidate_repair_nodes,
                "preferred_internal_path": preferred_internal_path,
                "preferred_path_from_egress": preferred_path_from_egress,
                "preferred_visibility_block": preferred_visibility_block,
                "over_internal_path": over_internal_path,
                "preferred_external_peer_nodes": preferred_external_peers,
                "over_external_peer_nodes": over_external_peers,
                "prefix_route_nodes": prefix_route_nodes,
                "network_origin_nodes": network_origin_nodes,
                "local_route_nodes": local_route_nodes,
                "network_without_local_route_nodes": network_without_local_route_nodes,
                "missing_static_route": missing_static_route,
                "missing_network_statement": self._bgp_network_statement(prefix),
                "repair_guidance": repair_guidance,
            })
            repair_intent = RepairIntent(
                strategy="llm",
                allowed_nodes=candidate_repair_nodes,
                allowed_sections=["full_config", "router_bgp", "address_family", "bgp_neighbor", "prefix_list", "route_map"],
                allowed_operations=["insert_after", "replace_block", "replace_line"],
            )
        elif not preferred_route:
            # Preferred path is filtered/lost upstream in iBGP — at_node sees other
            # candidate routes but none arrive via prefer_egress. Editing local-pref
            # at at_node cannot help because the prefer_egress copy never reaches it.
            # Canonical fix: set higher local-pref at prefer_egress's eBGP inbound;
            # local-pref propagates in iBGP and wins at every convergence point.
            preferred_external_peers = self._path_preference_external_peer_nodes(topology_plan, prefer_egress)
            preferred_external_peer_ips: dict[str, str] = {}
            for peer_node in preferred_external_peers:
                ip = self._neighbor_ip(topology_plan, prefer_egress, peer_node) or ""
                if ip:
                    preferred_external_peer_ips[peer_node] = ip
            prefer_egress_rows = self._matching_route_rows(batfish_facts, prefer_egress, prefix)
            ebgp_origin_row = next(
                (
                    row for row in prefer_egress_rows
                    if str(row.get("received_from_ip") or "").strip()
                    and str(row.get("received_from_ip") or "").strip() in set(preferred_external_peer_ips.values())
                ),
                None,
            )
            learned_from_ip = str((ebgp_origin_row or {}).get("received_from_ip") or "").strip()
            target_neighbor_ip = (
                learned_from_ip
                or next((ip for ip in preferred_external_peer_ips.values() if ip), "")
            )
            candidate_repair_nodes = [prefer_egress]
            observed_lps = [
                lp for lp in (
                    self._coerce_int(row.get("local_preference")) for row in candidate_routes
                ) if lp is not None
            ]
            over_lp = self._coerce_int((over_route or {}).get("local_preference"))
            if over_lp is not None:
                observed_lps.append(over_lp)
            observed_max_lp = max(observed_lps) if observed_lps else 100
            suggested_lp = max(200, observed_max_lp + 50)
            preferred_egress_config = configs.get(prefer_egress, "")
            existing_inbound_route_map = self._find_neighbor_route_map(
                preferred_egress_config, target_neighbor_ip, "in"
            ) if target_neighbor_ip else ""
            details.update({
                "repair_kind": "positive_propagation",
                "repair_subtype": "path_preference_preferred_path_lost_upstream",
                "target_node": prefer_egress,
                "target_neighbor_ip": target_neighbor_ip,
                "preferred_external_peer_nodes": preferred_external_peers,
                "preferred_external_peer_ips": preferred_external_peer_ips,
                "candidate_repair_nodes": candidate_repair_nodes,
                "set_value": str(suggested_lp),
                "preferred_set_value": str(suggested_lp),
                "observed_competing_local_preference": observed_max_lp,
                "preferred_egress_inbound_route_map_name": existing_inbound_route_map,
                "preferred_egress_inbound_route_map_block": self._extract_route_map_block(
                    preferred_egress_config, existing_inbound_route_map
                ) if existing_inbound_route_map else "",
                "direction": "in",
                "repair_guidance": (
                    "candidate_routes at at_node do not include any path that egresses via prefer_egress; the "
                    "iBGP best-path selection upstream dropped prefer_egress's copy in favor of another path. "
                    "Editing local-preference on at_node cannot work — at_node never receives the prefer_egress "
                    "path. Fix on prefer_egress (target_node) itself: attach an inbound route-map on prefer_egress "
                    "toward target_neighbor_ip that matches the target prefix and sets local-preference to "
                    "set_value (strictly greater than observed_competing_local_preference). Because local-preference "
                    "is carried in iBGP updates, this higher LP propagates to every iBGP convergence point and "
                    "ensures prefer_egress's path becomes the iBGP best path delivered to at_node. The patch must "
                    "include BOTH the route-map (and any required ip prefix-list) definition AND the neighbor "
                    "route-map ... in attachment on prefer_egress in the same operations list. Do NOT modify at_node, "
                    "and do NOT touch over_egress's policy."
                ),
            })
            repair_intent = RepairIntent(
                strategy="llm",
                allowed_nodes=candidate_repair_nodes,
                allowed_sections=["router_bgp", "address_family", "bgp_neighbor", "prefix_list", "route_map"],
                allowed_operations=["insert_after", "replace_block", "replace_line"],
            )
        return Diagnostic(
            diagnostic_id=f"global-batfish-path-preference-{index}-{at_node}",
            stage_detected="global",
            code="global.policy.path_preference.violated",
            source="batfish",
            question_name="routes_or_bgp_rib",
            scope=DiagnosticScope(node=at_node),
            evidence={"property_details": details},
            details=details,
            message=f"{at_node} does not prefer egress {prefer_egress} over {over_egress} for {prefix}",
            repair_intent=repair_intent,
        )

    def _verify_route_aggregation_with_batfish(
        self,
        index: int,
        check: dict,
        configs: dict[str, str],
        batfish_facts: BatfishFactBundle,
        topology_plan: TopologyPlan,
    ) -> Diagnostic | None:
        at_node = check["at"]
        aggregate = check["aggregate"]
        components = list(check.get("components", []))
        aggregate_route_present = bool(self._matching_route_rows(batfish_facts, at_node, aggregate))
        local_component_routes = [
            prefix for prefix in components if self._matching_route_rows(batfish_facts, at_node, str(prefix))
        ]
        suppress_components = bool(check.get("suppress_components", True))
        configured_line = self._find_configured_aggregate_address_line(configs.get(at_node, ""), aggregate)
        aggregate_config_present = configured_line is not None
        summary_only_configured = self._aggregate_line_has_summary_only(configured_line)
        if aggregate_config_present and (not suppress_components or summary_only_configured):
            return None
        details = {
            "at_node": at_node,
            "aggregate": aggregate,
            "components": components,
            "aggregate_present": aggregate_config_present,
            "aggregate_config_present": aggregate_config_present,
            "aggregate_route_present": aggregate_route_present,
            "configured_aggregate_line": configured_line or "",
            "local_component_routes": local_component_routes,
            "leaked_components": [],
            "suppress_components": suppress_components,
            "summary_only_configured": summary_only_configured,
        }
        deterministic = bool(at_node and at_node in topology_plan.devices and self._is_valid_prefix(aggregate))
        return Diagnostic(
            diagnostic_id=f"global-batfish-route-aggregation-{index}-{at_node}",
            stage_detected="global",
            code="global.policy.route_aggregation.violated",
            source="batfish",
            question_name="routes_or_bgp_rib",
            scope=DiagnosticScope(node=at_node),
            evidence={"property_details": details},
            details=details,
            message=f"{at_node} route aggregation for {aggregate} is not satisfied",
            repair_intent=RepairIntent(
                allowed_nodes=[at_node] if deterministic else [],
                allowed_sections=["router bgp"] if deterministic else [],
                allowed_operations=["insert_after", "replace_line"] if deterministic else [],
                strategy="deterministic" if deterministic else "llm",
            ),
        )

    @classmethod
    def _find_configured_aggregate_address_line(cls, config_text: str, aggregate: str) -> str | None:
        try:
            network = ipaddress.ip_network(str(aggregate), strict=False)
        except ValueError:
            return None
        aggregate_ip = str(network.network_address)
        aggregate_mask = str(network.netmask)
        matches: list[str] = []
        for line in config_text.splitlines():
            if re.match(
                rf"^\s*aggregate-address\s+{re.escape(aggregate_ip)}\s+{re.escape(aggregate_mask)}(?:\s+.*)?$",
                line,
            ):
                matches.append(line)
        if len(matches) != 1:
            return None
        return matches[0]

    @staticmethod
    def _aggregate_line_has_summary_only(line: str | None) -> bool:
        return bool(line and re.search(r"\bsummary-only\b", line))

    def _verify_med_manipulation_with_batfish(
        self,
        index: int,
        check: dict,
        configs: dict[str, str],
        batfish_facts: BatfishFactBundle,
        topology_plan: TopologyPlan,
    ) -> Diagnostic | None:
        at_node = check["at"]
        prefix = check["prefix"]
        preferred = check["preferred_ingress"]
        other = check["other_ingress"]
        from_as = self._coerce_int(check.get("from_as"))
        to_as = self._coerce_int(check.get("to_as"))
        source_preferred = str(check.get("src_border_preferred") or "")
        source_other = str(check.get("src_border_other") or "")
        best = self._best_route_row(batfish_facts, at_node, prefix)
        next_hop_node = self._med_route_ingress_node(best, topology_plan, configs) if best else ""
        if best and next_hop_node == preferred:
            return None
        all_route_source = batfish_facts.all_bgp_routes or batfish_facts.routes_or_bgp_rib
        at_node_routes = self._matching_route_rows_from(all_route_source, at_node, prefix)
        best_routes = self._matching_route_rows_from(batfish_facts.routes_or_bgp_rib, at_node, prefix)
        candidate_exporters = self._resolve_med_source_exporters(
            configs=configs,
            topology_plan=topology_plan,
            route_rows=all_route_source,
            from_as=from_as,
            to_as=to_as,
            prefix=prefix,
            source_preferred=source_preferred,
            preferred_ingress=str(preferred),
            source_other=source_other,
            other_ingress=str(other),
        )
        preferred_ingress_routes = self._matching_route_rows_from(all_route_source, str(preferred), prefix)
        other_ingress_routes = self._matching_route_rows_from(all_route_source, str(other), prefix)
        at_node_has_preferred_route = any(
            self._med_route_ingress_node(row, topology_plan, configs) == preferred
            for row in at_node_routes
        )
        if not preferred_ingress_routes:
            for candidate in candidate_exporters:
                if str(candidate.get("role") or "") != "preferred":
                    continue
                if (
                    not bool(candidate.get("source_route_advertisable"))
                    and str(candidate.get("repair_reason") or "") in {
                        "already_satisfied",
                        "missing_outbound_route_map",
                        "wrong_outbound_metric",
                    }
                ):
                    candidate["needs_repair"] = True
                    candidate["repair_reason"] = (
                        "source_network_missing"
                        if bool(candidate.get("has_local_route")) and not bool(candidate.get("has_prefix_network"))
                        else "source_route_missing"
                    )
                    break
        source_med_edges_satisfied = bool(candidate_exporters) and all(
            not bool(candidate.get("needs_repair")) for candidate in candidate_exporters
        )
        preferred_edge_received = bool(preferred_ingress_routes)
        visibility_repair_nodes = self._target_visibility_repair_nodes(
            topology_plan=topology_plan,
            to_as=to_as,
            at_node=str(at_node),
            preferred_ingress=str(preferred),
            other_ingress=str(other),
        )
        target_candidate = self._select_med_repair_candidate(candidate_exporters)
        target_node = str(target_candidate.get("node") or "")
        target_neighbor_ip = str(target_candidate.get("neighbor_ip") or "")
        repair_subtype = "best_path_wrong"
        if not at_node_routes:
            repair_subtype = (
                "target_route_visibility_missing"
                if preferred_edge_received
                else "source_to_ingress_route_missing"
            )
        elif preferred_edge_received and not at_node_has_preferred_route:
            repair_subtype = "target_route_visibility_missing"
        elif next_hop_node == other:
            repair_subtype = "other_ingress_wins"
        if str(target_candidate.get("repair_reason") or "") in {"source_route_missing", "source_network_missing"}:
            repair_subtype = "source_origination_missing"
        repair_kind = "med_manipulation"
        if repair_subtype == "source_origination_missing":
            repair_kind = "positive_propagation"
        visibility_diagnosis: dict[str, Any] | None = None
        if repair_subtype == "target_route_visibility_missing" and source_med_edges_satisfied:
            preferred_route = (
                next((row for row in preferred_ingress_routes if bool(row.get("is_best"))), None)
                or (preferred_ingress_routes[0] if preferred_ingress_routes else {})
            )
            visibility_diagnosis = self._diagnose_visibility_block(
                configs=configs,
                topology_plan=topology_plan,
                preferred_ingress=str(preferred),
                at_node=str(at_node),
                to_as=to_as,
                ebgp_next_hop=str(preferred_route.get("next_hop_ip") or preferred_route.get("received_from_ip") or ""),
                route_rows=all_route_source,
                prefix=prefix,
            )
            if (visibility_diagnosis or {}).get("block_reason") == "alternate_ingress_advertised_instead_of_preferred":
                repair_subtype = "target_preference_wins_other_path"
        if repair_subtype == "target_route_visibility_missing" and source_med_edges_satisfied and visibility_repair_nodes:
            repair_kind = "positive_propagation"
            target_node = (
                str((visibility_diagnosis or {}).get("block_node") or "")
                or str(((visibility_diagnosis or {}).get("fix_chain") or [{}])[0].get("node") or "")
                or visibility_repair_nodes[0]
            )
            target_neighbor_ip = ""
        if repair_subtype == "target_preference_wins_other_path" and visibility_diagnosis:
            repair_kind = "positive_propagation"
            target_node = str(visibility_diagnosis.get("block_node") or target_node)
            target_neighbor_ip = str((visibility_diagnosis.get("block_hop") or {}).get("preferred_neighbor_ip") or target_neighbor_ip)
        detail_attribute = "local-preference" if repair_subtype == "target_preference_wins_other_path" else "metric"
        detail_set_value = "local-preference 200" if repair_subtype == "target_preference_wins_other_path" else str(target_candidate.get("set_value") or "metric 50")
        detail_direction = "in" if repair_subtype == "target_preference_wins_other_path" else str(target_candidate.get("direction") or "out")
        visibility_fix_nodes = [
            str(item.get("node"))
            for item in ((visibility_diagnosis or {}).get("fix_chain") or [])
            if str(item.get("node") or "")
        ]
        positive_repair_nodes = list(dict.fromkeys(visibility_fix_nodes or visibility_repair_nodes))
        source_repair_nodes = [str(candidate.get("node")) for candidate in candidate_exporters if candidate.get("node")]
        if repair_subtype == "source_origination_missing":
            candidate_repair_nodes = source_repair_nodes
        elif repair_subtype == "target_preference_wins_other_path":
            candidate_repair_nodes = [target_node] if target_node else []
        elif repair_kind == "positive_propagation":
            candidate_repair_nodes = list(dict.fromkeys(([target_node] if target_node else []) + positive_repair_nodes))
        else:
            candidate_repair_nodes = source_repair_nodes
        details = {
            "repair_kind": repair_kind,
            "repair_subtype": repair_subtype,
            "at_node": at_node,
            "prefix": prefix,
            "prefixes": [prefix],
            "from_as": from_as,
            "to_as": to_as,
            "preferred_ingress": preferred,
            "other_ingress": other,
            "src_border_preferred": source_preferred,
            "src_border_other": source_other,
            "actual_next_hop_node": next_hop_node,
            "best_route": self._json_safe_row(best),
            "routes": self._json_safe_rows(at_node_routes),
            "best_routes": self._json_safe_rows(best_routes),
            "preferred_ingress_routes": self._json_safe_rows(preferred_ingress_routes),
            "other_ingress_routes": self._json_safe_rows(other_ingress_routes),
            "preferred_edge_received": preferred_edge_received,
            "at_node_has_preferred_route": at_node_has_preferred_route,
            "target_node": target_node,
            "target_neighbor_ip": target_neighbor_ip,
            "direction": detail_direction,
            "attribute": detail_attribute,
            "set_value": detail_set_value,
            "preferred_set_value": "metric 50",
            "other_set_value": "metric 200",
            "candidate_exporters": candidate_exporters,
            "source_med_edges_satisfied": source_med_edges_satisfied,
            "target_visibility_repair_nodes": visibility_repair_nodes,
            "target_visibility_diagnosis": visibility_diagnosis or {},
            "missing_static_route": str(target_candidate.get("missing_static_route") or ""),
            "missing_network_statement": str(target_candidate.get("missing_network_statement") or ""),
            "recommended_top_level_anchor": str(target_candidate.get("recommended_top_level_anchor") or ""),
            "candidate_repair_nodes": candidate_repair_nodes,
        }
        repair_nodes = list(details["candidate_repair_nodes"])
        allowed_sections = (
            ["router_bgp", "bgp_neighbor", "route_map", "prefix_list", "full_config"]
            if repair_kind == "positive_propagation"
            else ["prefix_list", "route_map", "bgp_neighbor", "policy_structure"]
        )
        return Diagnostic(
            diagnostic_id=f"global-batfish-med-manipulation-{index}-{target_node or at_node}",
            stage_detected="global",
            code="global.policy.med_manipulation.violated",
            source="batfish",
            question_name="routes_or_bgp_rib",
            scope=DiagnosticScope(node=at_node),
            evidence={"property_details": details},
            details=details,
            message=f"{at_node} does not prefer ingress {preferred} over {other} for {prefix}",
            repair_intent=RepairIntent(
                allowed_nodes=repair_nodes,
                allowed_sections=allowed_sections if repair_nodes else [],
                allowed_operations=["insert_after", "replace_line", "replace_block", "delete_line"] if repair_nodes else [],
                strategy="llm",
            ),
        )

    @staticmethod
    def _target_visibility_repair_nodes(
        *,
        topology_plan: TopologyPlan,
        to_as: int | None,
        at_node: str,
        preferred_ingress: str,
        other_ingress: str,
    ) -> list[str]:
        ordered: list[str] = []
        for node in (preferred_ingress, other_ingress, at_node):
            if node and node not in ordered:
                ordered.append(node)
        if to_as is not None:
            for node, asn in sorted(topology_plan.as_map.items()):
                if int(asn) == int(to_as) and node not in ordered:
                    ordered.append(node)
        return ordered

    @staticmethod
    def _diagnose_visibility_block(
        *,
        configs: dict[str, str],
        topology_plan: TopologyPlan,
        preferred_ingress: str,
        at_node: str,
        to_as: int | None,
        ebgp_next_hop: str,
        route_rows: list[dict[str, Any]] | None = None,
        prefix: str = "",
    ) -> dict[str, Any] | None:
        """Diagnose why a route is not visible at at_node.

        Traces the iBGP propagation path from preferred_ingress to at_node
        and identifies the first node where the route cannot be installed
        due to next-hop unreachability, missing address-family, or missing activate.

        Returns a diagnosis dict or None if no path exists.
        """
        if not preferred_ingress or not at_node or preferred_ingress == at_node:
            return None

        # Build iBGP adjacency within the target AS
        to_as_int = int(to_as) if to_as is not None else None
        ibgp_adj: dict[str, list[str]] = {}
        for node, neighbors in topology_plan.bgp_neighbors.items():
            if to_as_int is not None and topology_plan.as_map.get(node) != to_as_int:
                continue
            peers = []
            for nb in neighbors:
                if to_as_int is not None and nb.remote_as == to_as_int:
                    peers.append(nb.neighbor)
            if peers:
                ibgp_adj[node] = peers

        # BFS from preferred_ingress to at_node
        queue = [preferred_ingress]
        visited = {preferred_ingress}
        parent: dict[str, str] = {}
        found = False
        while queue:
            current = queue.pop(0)
            if current == at_node:
                found = True
                break
            for neighbor in ibgp_adj.get(current, []):
                if neighbor not in visited:
                    visited.add(neighbor)
                    parent[neighbor] = current
                    queue.append(neighbor)
        if not found:
            return None

        # Reconstruct path
        path = []
        node = at_node
        while node != preferred_ingress:
            path.append(node)
            node = parent[node]
        path.append(preferred_ingress)
        path.reverse()

        # Helper: check if node has address-family ipv4
        def has_address_family(node_name: str) -> bool:
            cfg = configs.get(node_name, "")
            return bool(re.search(r"address-family\s+ipv4", cfg))

        # Helper: check if node has next-hop-self for a specific neighbor
        def has_next_hop_self(node_name: str, neighbor_ip: str) -> bool:
            cfg = configs.get(node_name, "")
            in_af = False
            for line in cfg.splitlines():
                stripped = line.strip()
                if re.match(r"address-family\s+ipv4", stripped):
                    in_af = True
                    continue
                if stripped == "exit-address-family":
                    in_af = False
                    continue
                if in_af and re.fullmatch(rf"neighbor\s+{re.escape(neighbor_ip)}\s+next-hop-self", stripped):
                    return True
            return False

        def has_route_reflector_client(node_name: str, neighbor_ip: str) -> bool:
            cfg = configs.get(node_name, "")
            in_af = False
            for line in cfg.splitlines():
                stripped = line.strip()
                if re.match(r"address-family\s+ipv4", stripped):
                    in_af = True
                    continue
                if stripped == "exit-address-family":
                    in_af = False
                    continue
                if in_af and re.fullmatch(rf"neighbor\s+{re.escape(neighbor_ip)}\s+route-reflector-client", stripped):
                    return True
            return False

        # Helper: check if node has activate for a specific neighbor
        def has_activate(node_name: str, neighbor_ip: str) -> bool:
            cfg = configs.get(node_name, "")
            if not has_address_family(node_name):
                # Without address-family, neighbors are active by default on IOS
                return True
            in_af = False
            for line in cfg.splitlines():
                stripped = line.strip()
                if re.match(r"address-family\s+ipv4", stripped):
                    in_af = True
                    continue
                if stripped == "exit-address-family":
                    in_af = False
                    continue
                if in_af and re.fullmatch(rf"neighbor\s+{re.escape(neighbor_ip)}\s+activate", stripped):
                    return True
            return False

        # Helper: get local IP for a node->neighbor link
        def get_local_ip(node_name: str, neighbor_ip: str) -> str:
            for nb in topology_plan.bgp_neighbors.get(node_name, []):
                if nb.neighbor_ip == neighbor_ip:
                    return nb.local_ip
            return ""

        def route_from_upstream(node_name: str, upstream_local_ip: str, *, require_preferred: bool) -> dict[str, Any] | None:
            if not route_rows or not prefix or not upstream_local_ip:
                return None
            for row in route_rows:
                if str(row.get("node") or "") != node_name:
                    continue
                if str(row.get("prefix") or "") != prefix:
                    continue
                if row.get("resolution_status") == "unresolved":
                    continue
                next_hop = str(row.get("next_hop_ip") or "")
                received_from = str(row.get("received_from_ip") or "")
                if upstream_local_ip in {next_hop, received_from}:
                    if require_preferred and GlobalIntentVerifier._med_route_ingress_node(row, topology_plan, configs) != preferred_ingress:
                        continue
                    return row
            return None

        def route_at_node_from_preferred_ingress(node_name: str) -> dict[str, Any] | None:
            if not route_rows or not prefix:
                return None
            candidates: list[dict[str, Any]] = []
            for row in route_rows:
                if str(row.get("node") or "") != node_name:
                    continue
                if str(row.get("prefix") or "") != prefix:
                    continue
                if row.get("resolution_status") == "unresolved":
                    continue
                if node_name == preferred_ingress:
                    candidates.append(row)
                    continue
                if GlobalIntentVerifier._med_route_ingress_node(row, topology_plan, configs) == preferred_ingress:
                    return row
            if candidates:
                return next((row for row in candidates if bool(row.get("is_best"))), candidates[0])
            return None

        def blocking_static_route(node_name: str, route: dict[str, Any] | None) -> dict[str, str]:
            if not prefix or not route:
                return {}
            route_next_hops = {
                str(route.get("next_hop_ip") or ""),
                str(route.get("received_from_ip") or ""),
            }
            route_next_hops.discard("")
            try:
                expected = ipaddress.ip_network(prefix, strict=False)
            except ValueError:
                return {}
            for line in configs.get(node_name, "").splitlines():
                stripped = line.strip()
                match = re.fullmatch(r"ip route\s+(\S+)\s+(\S+)\s+(\S+)(?:\s+.*)?", stripped)
                if not match:
                    continue
                try:
                    static_prefix = ipaddress.ip_network(f"{match.group(1)}/{match.group(2)}", strict=False)
                except ValueError:
                    continue
                next_hop = match.group(3)
                if static_prefix == expected and next_hop.lower() != "null0" and next_hop in route_next_hops:
                    return {"line": stripped, "next_hop": next_hop}
            return {}

        # Helper: check if an IP is directly reachable from a node
        def is_reachable(node_name: str, target_ip: str) -> bool:
            if not target_ip:
                return False
            ifaces = topology_plan.interfaces.get(node_name, {})
            try:
                target_addr = ipaddress.ip_address(target_ip)
            except ValueError:
                return False
            for iface_ip in ifaces.values():
                try:
                    net = ipaddress.ip_network(iface_ip, strict=False)
                    if target_addr in net:
                        return True
                except ValueError:
                    continue
            return False

        # Trace the path and find the first block
        fix_chain: list[dict[str, Any]] = []
        current_next_hop = ebgp_next_hop
        block_info = None

        for i in range(len(path) - 1):
            upstream = path[i]
            downstream = path[i + 1]
            downstream_ip = ""
            for nb in topology_plan.bgp_neighbors.get(upstream, []):
                if nb.neighbor == downstream:
                    downstream_ip = nb.neighbor_ip
                    break

            if not downstream_ip:
                continue
            upstream_local_ip = get_local_ip(upstream, downstream_ip)
            downstream_route = route_from_upstream(downstream, upstream_local_ip, require_preferred=True)
            if downstream_route:
                current_next_hop = str(downstream_route.get("next_hop_ip") or downstream_route.get("received_from_ip") or current_next_hop)
                continue
            upstream_preferred_route = route_at_node_from_preferred_ingress(upstream)
            alternate_route = route_from_upstream(downstream, upstream_local_ip, require_preferred=False)
            if alternate_route and block_info is None:
                block_info = {
                    "block_reason": "alternate_ingress_advertised_instead_of_preferred",
                    "block_node": upstream,
                    "block_hop": {
                        "from_node": upstream,
                        "to_node": downstream,
                        "neighbor_ip": downstream_ip,
                        "current_next_hop": current_next_hop,
                        "alternate_ingress": GlobalIntentVerifier._med_route_ingress_node(alternate_route, topology_plan, configs),
                        "preferred_neighbor_ip": str(
                            (upstream_preferred_route or {}).get("received_from_ip")
                            or (upstream_preferred_route or {}).get("next_hop_ip")
                            or ""
                        ),
                    },
                }

            upstream_route_protocol = str((upstream_preferred_route or {}).get("protocol") or "").lower()
            if upstream_route_protocol == "ibgp" and not has_route_reflector_client(upstream, downstream_ip):
                if block_info is None:
                    block_info = {
                        "block_reason": "ibgp_reflection_missing",
                        "block_node": upstream,
                        "block_hop": {
                            "from_node": upstream,
                            "to_node": downstream,
                            "neighbor_ip": downstream_ip,
                            "current_next_hop": current_next_hop,
                        },
                    }
                fix_chain.append({
                    "node": upstream,
                    "neighbor_ip": downstream_ip,
                    "command": "route-reflector-client (inside address-family ipv4)",
                })

            # Check if upstream has address-family
            if not has_address_family(upstream):
                if block_info is None:
                    block_info = {
                        "block_reason": "no_address_family",
                        "block_node": upstream,
                        "block_hop": {
                            "from_node": upstream,
                            "to_node": downstream,
                            "neighbor_ip": downstream_ip,
                            "current_next_hop": current_next_hop,
                        },
                    }
                fix_chain.append({
                    "node": upstream,
                    "neighbor_ip": downstream_ip,
                    "command": "activate + next-hop-self (requires address-family ipv4)",
                })
                current_next_hop = upstream_local_ip
                continue

            # Check if upstream has activate for downstream
            if not has_activate(upstream, downstream_ip):
                if block_info is None:
                    block_info = {
                        "block_reason": "no_activate",
                        "block_node": upstream,
                        "block_hop": {
                            "from_node": upstream,
                            "to_node": downstream,
                            "neighbor_ip": downstream_ip,
                            "current_next_hop": current_next_hop,
                        },
                    }
                fix_chain.append({
                    "node": upstream,
                    "neighbor_ip": downstream_ip,
                    "command": "activate",
                })

            # Check next-hop reachability from downstream
            if not is_reachable(downstream, current_next_hop):
                if has_next_hop_self(upstream, downstream_ip):
                    current_next_hop = upstream_local_ip
                else:
                    if block_info is None:
                        block_info = {
                            "block_reason": "next_hop_unreachable",
                            "block_node": upstream,
                            "block_hop": {
                                "from_node": upstream,
                                "to_node": downstream,
                                "neighbor_ip": downstream_ip,
                                "current_next_hop": current_next_hop,
                            },
                        }
                    # Need next-hop-self on upstream toward downstream
                    fix_chain.append({
                        "node": upstream,
                        "neighbor_ip": downstream_ip,
                        "command": "next-hop-self",
                    })
                    current_next_hop = upstream_local_ip
            else:
                # Next-hop is reachable; if upstream has next-hop-self, update current_next_hop
                if has_next_hop_self(upstream, downstream_ip):
                    current_next_hop = upstream_local_ip

            static_block = blocking_static_route(upstream, upstream_preferred_route)
            if static_block and not block_info:
                block_info = {
                    "block_reason": "static_route_blocks_bgp_advertisement",
                    "block_node": upstream,
                    "block_hop": {
                        "from_node": upstream,
                        "to_node": downstream,
                        "neighbor_ip": downstream_ip,
                        "current_next_hop": current_next_hop,
                        "blocking_static_route": static_block,
                    },
                }
                fix_chain.append({
                    "node": upstream,
                    "neighbor_ip": "",
                    "command": f"delete static route {static_block['line']}",
                })

        if not fix_chain and block_info is None:
            return None

        return {
            "block_reason": block_info["block_reason"] if block_info else "unknown",
            "block_node": block_info["block_node"] if block_info else "",
            "block_hop": block_info["block_hop"] if block_info else {},
            "fix_chain": fix_chain,
            "propagation_path": path,
        }

    @staticmethod
    def _select_med_repair_candidate(candidates: list[dict[str, Any]]) -> dict[str, Any]:
        for candidate in candidates:
            if candidate.get("needs_repair"):
                return candidate
        return next((candidate for candidate in candidates if candidate.get("role") == "preferred"), candidates[0] if candidates else {})

    def _resolve_med_source_exporters(
        self,
        *,
        configs: dict[str, str],
        topology_plan: TopologyPlan,
        route_rows: list[dict[str, Any]] | None,
        from_as: int | None,
        to_as: int | None,
        prefix: str,
        source_preferred: str,
        preferred_ingress: str,
        source_other: str,
        other_ingress: str,
    ) -> list[dict[str, Any]]:
        candidates: list[dict[str, Any]] = []
        requested = [
            ("preferred", source_preferred, preferred_ingress, 50),
            ("other", source_other, other_ingress, 200),
        ]
        seen: set[tuple[str, str, str]] = set()
        for role, source_node, target_node, metric in requested:
            candidate = self._resolve_med_source_edge(
                configs=configs,
                topology_plan=topology_plan,
                role=role,
                source_node=source_node,
                target_node=target_node,
                to_as=to_as,
                prefix=prefix,
                desired_metric=metric,
                route_rows=route_rows,
            )
            if candidate:
                key = (str(candidate.get("role")), str(candidate.get("node")), str(candidate.get("neighbor_ip")))
                if key not in seen:
                        seen.add(key)
                        candidates.append(candidate)

        if from_as is not None and to_as is not None:
            # Any additional from_as -> to_as egress can compete with the
            # preferred ingress. Model it explicitly instead of letting target
            # visibility repair chase symptoms inside the destination AS.
            for node, asn in sorted(topology_plan.as_map.items()):
                if int(asn) != int(from_as):
                    continue
                for neighbor in topology_plan.bgp_neighbors.get(node, []):
                    neighbor_as = int(topology_plan.as_map.get(neighbor.neighbor, neighbor.remote_as))
                    if neighbor_as != int(to_as):
                        continue
                    if neighbor.neighbor == preferred_ingress:
                        continue
                    candidate = self._resolve_med_source_edge(
                        configs=configs,
                        topology_plan=topology_plan,
                        role="competing",
                        source_node=node,
                        target_node=neighbor.neighbor,
                        to_as=to_as,
                        prefix=prefix,
                        desired_metric=200,
                        route_rows=route_rows,
                    )
                    if candidate:
                        key = (str(candidate.get("role")), str(candidate.get("node")), str(candidate.get("neighbor_ip")))
                        edge_key = (str(candidate.get("node")), str(candidate.get("neighbor_node")), str(candidate.get("neighbor_ip")))
                        existing_edge_keys = {
                            (str(item.get("node")), str(item.get("neighbor_node")), str(item.get("neighbor_ip")))
                            for item in candidates
                        }
                        if key not in seen and edge_key not in existing_edge_keys:
                            seen.add(key)
                            candidates.append(candidate)

        if candidates or from_as is None or to_as is None:
            self._annotate_shared_med_route_maps(candidates)
            return candidates

        # Fallback for older checks that lack explicit source border fields.
        for node, asn in sorted(topology_plan.as_map.items()):
            if int(asn) != from_as:
                continue
            for neighbor in topology_plan.bgp_neighbors.get(node, []):
                neighbor_as = int(topology_plan.as_map.get(neighbor.neighbor, neighbor.remote_as))
                if neighbor_as != to_as:
                    continue
                candidate = self._resolve_med_source_edge(
                    configs=configs,
                    topology_plan=topology_plan,
                        role="candidate",
                        source_node=node,
                        target_node=neighbor.neighbor,
                        to_as=to_as,
                        prefix=prefix,
                        desired_metric=50,
                        route_rows=route_rows,
                    )
                if candidate:
                    key = (str(candidate.get("role")), str(candidate.get("node")), str(candidate.get("neighbor_ip")))
                    if key not in seen:
                        seen.add(key)
                        candidates.append(candidate)
        self._annotate_shared_med_route_maps(candidates)
        return candidates

    @staticmethod
    def _annotate_shared_med_route_maps(candidates: list[dict[str, Any]]) -> None:
        by_policy: dict[tuple[str, str], list[dict[str, Any]]] = {}
        for candidate in candidates:
            route_map = str(candidate.get("outbound_route_map") or "")
            node = str(candidate.get("node") or "")
            if not node or not route_map:
                continue
            by_policy.setdefault((node, route_map), []).append(candidate)
        for (_node, route_map), group in by_policy.items():
            desired_metrics = {candidate.get("desired_metric") for candidate in group}
            neighbor_ips = {str(candidate.get("neighbor_ip") or "") for candidate in group}
            if len(group) < 2 or len(desired_metrics) < 2 or len(neighbor_ips) < 2:
                continue
            peers = [
                {
                    "role": candidate.get("role"),
                    "neighbor_node": candidate.get("neighbor_node"),
                    "neighbor_ip": candidate.get("neighbor_ip"),
                    "desired_metric": candidate.get("desired_metric"),
                }
                for candidate in group
            ]
            for candidate in group:
                candidate["shared_outbound_route_map"] = route_map
                candidate["shared_route_map_peer_requirements"] = peers
                if candidate.get("needs_repair") and candidate.get("repair_reason") == "wrong_outbound_metric":
                    candidate["repair_requires_per_neighbor_route_map"] = True

    def _resolve_med_source_edge(
        self,
        *,
        configs: dict[str, str],
        topology_plan: TopologyPlan,
        role: str,
        source_node: str,
        target_node: str,
        to_as: int | None,
        prefix: str,
        desired_metric: int,
        route_rows: list[dict[str, Any]] | None,
    ) -> dict[str, Any]:
        if not source_node or not target_node or source_node not in configs:
            return {}
        edge = next(
            (neighbor for neighbor in topology_plan.bgp_neighbors.get(source_node, []) if neighbor.neighbor == target_node),
            None,
        )
        if edge is None:
            return {}
        expected_remote_as = to_as if to_as is not None else int(topology_plan.as_map.get(target_node, edge.remote_as))
        if int(edge.remote_as) != int(expected_remote_as):
            return {}
        config_text = configs.get(source_node, "")
        remote_as_line = self._find_neighbor_remote_as_line(config_text, edge.neighbor_ip, int(expected_remote_as))
        if not remote_as_line:
            return {}
        outbound_route_map = self._find_neighbor_route_map(config_text, edge.neighbor_ip, "out")
        inbound_route_map = self._find_neighbor_route_map(config_text, edge.neighbor_ip, "in")
        outbound_metric = self._find_route_map_metric(config_text, outbound_route_map)
        inbound_metric = self._find_route_map_metric(config_text, inbound_route_map)
        source_border_routes = self._matching_route_rows_from(route_rows or [], source_node, prefix)
        has_prefix_network = prefix in self._extract_network_statements(config_text)
        has_local_route = self._config_has_local_route_for_prefix(config_text, prefix)
        source_route_advertisable = bool(source_border_routes) or (has_prefix_network and has_local_route)
        source_route_present = source_route_advertisable
        result = {
            "role": role,
            "node": source_node,
            "neighbor_node": target_node,
            "neighbor_ip": edge.neighbor_ip,
            "local_ip": edge.local_ip,
            "remote_as": int(expected_remote_as),
            "remote_as_line": remote_as_line.strip(),
            "direction": "out",
            "attribute": "metric",
            "set_value": f"metric {desired_metric}",
            "desired_metric": desired_metric,
            "has_prefix_network": has_prefix_network,
            "has_local_route": has_local_route,
            "has_prefix_text": prefix in config_text or self._prefix_to_network_mask_text(prefix) in config_text,
            "source_border_routes": self._json_safe_rows(source_border_routes),
            "source_route_present": source_route_present,
            "source_route_advertisable": source_route_advertisable,
            "missing_network_statement": self._network_statement_line_for_prefix(prefix),
            "missing_static_route": self._static_route_line_for_prefix(prefix),
            "recommended_top_level_anchor": f"hostname {source_node}",
            "outbound_route_map": outbound_route_map,
            "inbound_route_map": inbound_route_map,
            "outbound_metric": outbound_metric,
            "inbound_metric": inbound_metric,
            "source_neighbor_active": self._neighbor_ipv4_active(config_text, edge.neighbor_ip),
            "target_inbound_route_map": self._find_neighbor_route_map(configs.get(target_node, ""), edge.local_ip, "in"),
            "target_inbound_metric": self._find_route_map_metric(
                configs.get(target_node, ""),
                self._find_neighbor_route_map(configs.get(target_node, ""), edge.local_ip, "in"),
            ),
        }
        target_inbound_route_map = str(result["target_inbound_route_map"] or "")
        target_inbound_metric = result["target_inbound_metric"]
        if not outbound_route_map:
            result["needs_repair"] = True
            result["repair_reason"] = "missing_outbound_route_map"
        elif outbound_metric != desired_metric:
            result["needs_repair"] = True
            result["repair_reason"] = "wrong_outbound_metric"
        elif not result["source_neighbor_active"]:
            result["needs_repair"] = True
            result["repair_reason"] = "source_neighbor_not_activated"
        elif target_inbound_route_map and target_inbound_metric is not None and target_inbound_metric != desired_metric:
            result.update({
                "node": target_node,
                "neighbor_node": source_node,
                "neighbor_ip": edge.local_ip,
                "local_ip": edge.neighbor_ip,
                "direction": "in",
                "set_value": f"metric {desired_metric}",
                "needs_repair": True,
                "repair_reason": "target_inbound_metric_override",
            })
        else:
            result["needs_repair"] = False
            result["repair_reason"] = "already_satisfied"
        return result

    @staticmethod
    def _find_route_map_metric(config_text: str, route_map_name: str) -> int | None:
        if not route_map_name:
            return None
        block_pattern = re.compile(
            rf"(?ims)^route-map\s+{re.escape(route_map_name)}\s+(?:permit|deny)\s+\d+\s*$"
            rf"(?P<body>.*?)(?=^route-map\s+\S+\s+(?:permit|deny)\s+\d+\s*$|^router\s+\S+|^ip\s+\S+|^interface\s+\S+|^end\s*$|\Z)",
        )
        for match in block_pattern.finditer(config_text or ""):
            body = match.group("body") or ""
            metric_match = re.search(r"(?im)^\s*set\s+metric\s+(\d+)\s*$", body)
            if metric_match:
                return int(metric_match.group(1))
        return None

    @staticmethod
    def _static_route_line_for_prefix(prefix: str) -> str:
        try:
            network = ipaddress.ip_network(prefix, strict=False)
        except ValueError:
            return ""
        return f"ip route {network.network_address} {network.netmask} Null0"

    @staticmethod
    def _network_statement_line_for_prefix(prefix: str) -> str:
        try:
            network = ipaddress.ip_network(prefix, strict=False)
        except ValueError:
            return ""
        return f"network {network.network_address} mask {network.netmask}"

    @staticmethod
    def _neighbor_ipv4_active(config_text: str, neighbor_ip: str) -> bool:
        """Return whether a neighbor is effective for IPv4 unicast.

        IOS peers outside address-family mode are active by default. Once an
        address-family is present, explicit neighbor activation is required.
        """
        if not neighbor_ip:
            return False
        if not re.search(r"(?im)^\s*address-family\s+ipv4(?:\s+unicast)?\s*$", config_text or ""):
            return True
        in_af = False
        for line in (config_text or "").splitlines():
            stripped = line.strip()
            if re.fullmatch(r"address-family\s+ipv4(?:\s+unicast)?", stripped, flags=re.IGNORECASE):
                in_af = True
                continue
            if stripped == "exit-address-family" or (in_af and stripped == "!"):
                in_af = False
                continue
            if in_af and re.fullmatch(rf"neighbor\s+{re.escape(neighbor_ip)}\s+activate", stripped, flags=re.IGNORECASE):
                return True
        return False

    def _verify_no_transit_with_batfish(
        self,
        index: int,
        check: dict,
        batfish_facts: BatfishFactBundle,
        topology_plan: TopologyPlan,
    ) -> Diagnostic | None:
        forbidden_as = int(check["forbidden_as"])
        prefixes = [str(prefix) for prefix in check.get("prefixes", [])]
        src_borders = list(check.get("src_as_borders", []))
        violations = []
        for row in batfish_facts.routes_or_bgp_rib:
            if str(row.get("node") or "") not in src_borders:
                continue
            if str(row.get("prefix") or "") not in prefixes:
                continue
            if forbidden_as in self._row_as_path_numbers(row):
                violations.append(self._json_safe_row(row))
        if not violations:
            return None
        node = str(violations[0].get("node") or (src_borders[0] if src_borders else ""))
        inbound_target = self._resolve_no_transit_inbound_target(topology_plan, violations, forbidden_as)
        inbound_filter_node, inbound_neighbor_ip = inbound_target
        repair_prefixes = sorted({str(row.get("prefix") or "") for row in violations if str(row.get("prefix") or "")})
        details = {
            "src_as": check.get("src_as"),
            "dst_as": check.get("dst_as"),
            "forbidden_as": forbidden_as,
            "prefixes": prefixes,
            "violated_prefixes": repair_prefixes,
            "repair_prefixes": repair_prefixes,
            "violations": violations,
            "inbound_filter_node": inbound_filter_node,
            "inbound_neighbor_ip": inbound_neighbor_ip,
        }
        deterministic = bool(inbound_filter_node and inbound_neighbor_ip and repair_prefixes)
        return Diagnostic(
            diagnostic_id=f"global-batfish-no-transit-{index}-{inbound_filter_node or node}",
            stage_detected="global",
            code="global.policy.no_transit.violated",
            source="batfish",
            question_name="routes_or_bgp_rib",
            scope=DiagnosticScope(node=inbound_filter_node or node),
            evidence={"property_details": details},
            details=details,
            message=f"AS{forbidden_as} appears in AS path for no_transit traffic",
            repair_intent=RepairIntent(
                allowed_nodes=[inbound_filter_node] if deterministic else [],
                allowed_sections=["prefix_list", "route_map", "bgp_neighbor"] if deterministic else [],
                allowed_operations=["insert_after", "replace_block"] if deterministic else [],
                strategy="deterministic" if deterministic else "llm",
            ),
        )

    def _verify_local_preference_with_batfish(
        self,
        index: int,
        check: dict,
        configs: dict[str, str],
        batfish_facts: BatfishFactBundle,
        topology_plan: TopologyPlan,
    ) -> Diagnostic | None:
        at_node = check["at"]
        prefix = check["prefix"]
        prefer_egress = check["prefer_egress"]
        over_egress = check["over_egress"]
        prefer_via = self._coerce_int(check.get("prefer_via"))
        over_via = self._coerce_int(check.get("over_via"))
        rows = self._matching_local_preference_route_rows(batfish_facts, at_node, prefix)
        prefer_candidate = self._best_local_preference_candidate(
            rows,
            prefer_egress,
            prefer_via,
            topology_plan,
            configs,
        )
        over_candidate = self._best_local_preference_candidate(
            rows,
            over_egress,
            over_via,
            topology_plan,
            configs,
        )
        prefer_lp = self._coerce_int((prefer_candidate or {}).get("local_preference"))
        over_lp = self._coerce_int((over_candidate or {}).get("local_preference"))
        if prefer_lp is not None and (over_lp is None or prefer_lp > over_lp):
            return None
        prefer_neighbor_ip = self._local_preference_candidate_neighbor_ip(
            prefer_candidate,
            topology_plan,
            at_node,
            prefer_egress,
        )
        over_neighbor_ip = self._local_preference_candidate_neighbor_ip(
            over_candidate,
            topology_plan,
            at_node,
            over_egress,
        )
        preferred_route_absent = prefer_lp is None
        lp_wrong = prefer_lp is not None and over_lp is not None and prefer_lp <= over_lp
        details: dict[str, Any] = {
            "at_node": at_node,
            "prefix": prefix,
            "prefer_egress": prefer_egress,
            "over_egress": over_egress,
            "prefer_via": check.get("prefer_via"),
            "over_via": check.get("over_via"),
            "prefer_local_preference": prefer_lp,
            "over_local_preference": over_lp,
            "preferred_route": self._json_safe_row(prefer_candidate),
            "over_route": self._json_safe_row(over_candidate),
            "routes": self._json_safe_rows(rows),
        }
        if preferred_route_absent:
            prefer_egress_rows = self._matching_local_preference_route_rows(batfish_facts, prefer_egress, prefix)
            preferred_egress_route = self._best_local_preference_candidate(
                prefer_egress_rows,
                prefer_egress,
                prefer_via,
                topology_plan,
                configs,
            )
            prefer_egress_has_route = bool(preferred_egress_route)
            transit_policy_target = self._local_preference_transit_policy_target(
                self._local_preference_visibility_rows(batfish_facts),
                topology_plan,
                configs,
                topology_plan.as_map.get(at_node),
                prefix,
                prefer_egress,
                over_egress,
                prefer_via,
                over_via,
                at_node,
            )
            over_egress_at_preferred_node = self._best_local_preference_candidate(
                prefer_egress_rows,
                over_egress,
                over_via,
                topology_plan,
                configs,
            )
            prefer_egress_lp = self._coerce_int((preferred_egress_route or {}).get("local_preference"))
            over_at_prefer_egress_lp = self._coerce_int((over_egress_at_preferred_node or {}).get("local_preference"))
            if transit_policy_target:
                target_node = str(transit_policy_target.get("target_node") or "")
                target_neighbor_ip = str(transit_policy_target.get("target_neighbor_ip") or "")
                set_value = f"local-preference {transit_policy_target.get('set_local_preference') or 250}"
                details.update({
                    "repair_kind": "set_attribute",
                    "repair_subtype": "preferred_transit_policy_missing",
                    "target_node": target_node,
                    "target_neighbor_ip": target_neighbor_ip,
                    "direction": "in",
                    "attribute": "local-preference",
                    "set_value": set_value,
                    "prefixes": [prefix],
                    "candidate_repair_nodes": [target_node],
                    "transit_policy_target": transit_policy_target,
                })
                repair_intent = RepairIntent(
                    strategy="deterministic" if target_neighbor_ip else "llm",
                    allowed_nodes=[target_node],
                    allowed_sections=["prefix_list", "route_map", "bgp_neighbor"],
                    allowed_operations=["insert_after", "replace_block", "replace_line"],
                )
            elif prefer_egress_has_route and not bool((preferred_egress_route or {}).get("is_best", False)):
                preferred_egress_best_route = next(
                    (row for row in prefer_egress_rows if bool(row.get("is_best", False))),
                    None,
                )
                target_neighbor_ip = self._local_preference_candidate_neighbor_ip(
                    preferred_egress_route,
                    topology_plan,
                    prefer_egress,
                    "",
                )
                over_neighbor_ip = self._local_preference_candidate_neighbor_ip(
                    preferred_egress_best_route,
                    topology_plan,
                    prefer_egress,
                    "",
                )
                target_route_map_name = self._config_neighbor_route_map_name(configs.get(prefer_egress, ""), target_neighbor_ip, "in")
                over_route_map_name = self._config_neighbor_route_map_name(configs.get(prefer_egress, ""), over_neighbor_ip, "in")
                best_lp = self._coerce_int((preferred_egress_best_route or {}).get("local_preference")) or 100
                set_local_preference = max(prefer_egress_lp or 100, best_lp) + 100
                details.update({
                    "repair_kind": "set_attribute",
                    "repair_subtype": "preferred_egress_selects_competing_route",
                    "target_node": prefer_egress,
                    "target_neighbor_ip": target_neighbor_ip,
                    "over_neighbor_ip": over_neighbor_ip,
                    "direction": "in",
                    "attribute": "local-preference",
                    "set_value": f"local-preference {set_local_preference}",
                    "prefixes": [prefix],
                    "candidate_repair_nodes": [prefer_egress],
                    "preferred_egress_route": self._json_safe_row(preferred_egress_route),
                    "over_route_at_preferred_egress": self._json_safe_row(preferred_egress_best_route),
                    "target_neighbor_has_route_map": bool(target_route_map_name),
                    "over_neighbor_has_route_map": bool(over_route_map_name),
                    "target_route_map_name": target_route_map_name,
                    "over_route_map_name": over_route_map_name,
                    "shared_route_map_with_over_neighbor": bool(
                        target_route_map_name and target_route_map_name == over_route_map_name
                    ),
                })
                repair_intent = RepairIntent(
                    strategy="deterministic" if target_neighbor_ip else "llm",
                    allowed_nodes=[prefer_egress],
                    allowed_sections=["prefix_list", "route_map", "bgp_neighbor"],
                    allowed_operations=["insert_after", "replace_block", "replace_line"],
                )
            elif (
                prefer_egress_has_route
                and prefer_egress_lp is not None
                and over_at_prefer_egress_lp is not None
                and prefer_egress_lp <= over_at_prefer_egress_lp
            ):
                target_neighbor_ip = self._local_preference_candidate_neighbor_ip(
                    preferred_egress_route,
                    topology_plan,
                    prefer_egress,
                    "",
                )
                details.update({
                    "repair_kind": "set_attribute",
                    "repair_subtype": "preferred_egress_policy_missing",
                    "target_node": prefer_egress,
                    "target_neighbor_ip": target_neighbor_ip,
                    "direction": "in",
                    "attribute": "local-preference",
                    "set_value": "local-preference 200",
                    "prefixes": [prefix],
                    "candidate_repair_nodes": [prefer_egress],
                    "preferred_egress_route": self._json_safe_row(preferred_egress_route),
                    "over_route_at_preferred_egress": self._json_safe_row(over_egress_at_preferred_node),
                })
                repair_intent = RepairIntent(
                    strategy="deterministic" if target_neighbor_ip else "llm",
                    allowed_nodes=[prefer_egress],
                    allowed_sections=["prefix_list", "route_map", "bgp_neighbor"],
                    allowed_operations=["insert_after", "replace_block", "replace_line"],
                )
            elif prefer_egress_has_route:
                visibility_diag = self._diagnose_visibility_block(
                    configs=configs,
                    topology_plan=topology_plan,
                    preferred_ingress=prefer_egress,
                    at_node=at_node,
                    to_as=topology_plan.as_map.get(at_node),
                    ebgp_next_hop=str((preferred_egress_route or {}).get("next_hop_ip") or ""),
                    route_rows=self._local_preference_visibility_rows(batfish_facts),
                    prefix=prefix,
                )
                if visibility_diag:
                    block_node = str(visibility_diag.get("block_node") or "")
                    fix_chain = visibility_diag.get("fix_chain") or []
                    positive_nodes = [str(d["node"]) for d in fix_chain if d.get("node")]
                else:
                    block_node = ""
                    positive_nodes = []
                target = block_node or (positive_nodes[0] if positive_nodes else prefer_egress)
                vis_repair_nodes = self._target_visibility_repair_nodes(
                    topology_plan=topology_plan,
                    to_as=topology_plan.as_map.get(at_node),
                    at_node=at_node,
                    preferred_ingress=prefer_egress,
                    other_ingress=over_egress,
                )
                candidate_nodes = list(dict.fromkeys([target] + positive_nodes + vis_repair_nodes))
                details.update({
                    "repair_kind": "positive_propagation",
                    "repair_subtype": "target_route_visibility_missing",
                    "target_node": target,
                    "target_neighbor_ip": prefer_neighbor_ip,
                    "prefixes": [prefix],
                    "candidate_repair_nodes": candidate_nodes,
                    "target_visibility_diagnosis": visibility_diag,
                    "target_visibility_repair_nodes": vis_repair_nodes,
                })
                repair_intent = RepairIntent(
                    strategy="llm",
                    allowed_nodes=candidate_nodes,
                    allowed_sections=["router_bgp", "address_family", "bgp_neighbor", "prefix_list", "route_map"],
                    allowed_operations=["insert_after", "replace_block", "replace_line"],
                )
            else:
                preferred_route_source_nodes = self._local_preference_nodes_with_via_route(
                    self._local_preference_visibility_rows(batfish_facts),
                    topology_plan,
                    configs,
                    topology_plan.as_map.get(at_node),
                    prefix,
                    prefer_via,
                )
                if prefer_via is not None:
                    target_as = topology_plan.as_map.get(at_node)
                    target_neighbor_ip = ""
                    via_as_nodes = sorted(
                        node for node, asn in topology_plan.as_map.items()
                        if int(asn) == int(prefer_via)
                    )
                    preferred_via_borders = self._local_preference_external_border_nodes(
                        topology_plan,
                        prefer_egress,
                        prefer_via,
                    )
                    preferred_via_route_nodes = self._local_preference_prefix_nodes_in_as(
                        self._local_preference_visibility_rows(batfish_facts),
                        topology_plan,
                        prefix,
                        prefer_via,
                        forbidden_as_in_path=target_as,
                    )
                    preferred_via_border_route_nodes = [
                        node for node in preferred_via_borders
                        if node in preferred_via_route_nodes
                    ]
                    preferred_via_border_policy_target = self._local_preference_preferred_via_border_policy_target(
                        self._local_preference_visibility_rows(batfish_facts),
                        topology_plan,
                        configs,
                        prefix,
                        target_as,
                        preferred_via_border_route_nodes,
                    )
                    if preferred_via_border_policy_target:
                        target_node = str(preferred_via_border_policy_target.get("target_node") or "")
                        target_neighbor_ip = str(preferred_via_border_policy_target.get("target_neighbor_ip") or "")
                        set_value = f"local-preference {preferred_via_border_policy_target.get('set_local_preference') or 250}"
                        details.update({
                            "repair_kind": "set_attribute",
                            "repair_subtype": "preferred_via_border_selects_as_loop",
                            "target_node": target_node,
                            "target_neighbor_ip": target_neighbor_ip,
                            "over_neighbor_ip": str(preferred_via_border_policy_target.get("over_neighbor_ip") or ""),
                            "direction": "in",
                            "attribute": "local-preference",
                            "set_value": set_value,
                            "prefixes": [prefix],
                            "candidate_repair_nodes": [target_node],
                            "transit_policy_target": preferred_via_border_policy_target,
                            "target_neighbor_has_route_map": bool(preferred_via_border_policy_target.get("target_route_map_name")),
                            "over_neighbor_has_route_map": bool(preferred_via_border_policy_target.get("over_route_map_name")),
                            "target_route_map_name": str(preferred_via_border_policy_target.get("target_route_map_name") or ""),
                            "over_route_map_name": str(preferred_via_border_policy_target.get("over_route_map_name") or ""),
                            "shared_route_map_with_over_neighbor": bool(preferred_via_border_policy_target.get("shared_route_map_with_over_neighbor")),
                        })
                        repair_intent = RepairIntent(
                            strategy="deterministic" if target_neighbor_ip else "llm",
                            allowed_nodes=[target_node],
                            allowed_sections=["prefix_list", "route_map", "bgp_neighbor"],
                            allowed_operations=["insert_after", "replace_block", "replace_line"],
                        )
                        return Diagnostic(
                            diagnostic_id=f"global-batfish-local-preference-{index}-{at_node}",
                            stage_detected="global",
                            code="global.policy.local_preference.violated",
                            source="batfish",
                            question_name="routes_or_bgp_rib",
                            scope=DiagnosticScope(node=at_node),
                            evidence={"property_details": details},
                            details=details,
                            message=f"{at_node} local-preference does not prefer {prefer_egress} over {over_egress} for {prefix}",
                            repair_intent=repair_intent,
                        )
                    external_network_origin_nodes = sorted(
                        node for node, config_text in configs.items()
                        if topology_plan.as_map.get(node) != target_as
                        and self._config_has_bgp_network_for_prefix(config_text, prefix)
                    )
                    missing_static_route = self._static_null_route_statement(prefix)
                    preferred_via_diagnosis = self._local_preference_preferred_via_reachability_diagnosis(
                        rows=self._local_preference_visibility_rows(batfish_facts),
                        topology_plan=topology_plan,
                        configs=configs,
                        prefix=prefix,
                        target_as=target_as,
                        prefer_via=prefer_via,
                        prefer_egress=prefer_egress,
                    )
                    if preferred_via_diagnosis:
                        preferred_via_stage = str(preferred_via_diagnosis.get("stage") or "preferred_via_route_missing")
                        target_node = str(preferred_via_diagnosis.get("target_node") or prefer_egress)
                        target_neighbor_ip = str(preferred_via_diagnosis.get("target_neighbor_ip") or "")
                        candidate_nodes = [
                            str(node)
                            for node in preferred_via_diagnosis.get("candidate_repair_nodes") or []
                            if str(node)
                        ]
                        allowed_sections = ["router_bgp", "address_family", "bgp_neighbor", "prefix_list", "route_map", "full_config"]
                        repair_guidance = str(preferred_via_diagnosis.get("repair_guidance") or "")
                    elif not preferred_via_route_nodes:
                        preferred_via_stage = "external_origination_missing"
                        target_node = external_network_origin_nodes[0] if external_network_origin_nodes else (
                            preferred_via_borders[0] if preferred_via_borders else prefer_egress
                        )
                        candidate_nodes = list(dict.fromkeys(
                            external_network_origin_nodes
                            + preferred_via_borders
                            + [prefer_egress]
                        ))
                        allowed_sections = ["full_config", "router_bgp", "address_family", "bgp_neighbor", "prefix_list", "route_map"]
                        repair_guidance = (
                            "The prefix has not reached the preferred via AS. If an external origin node already has "
                            "the matching BGP network statement, add only the missing local route there; otherwise "
                            "repair import toward the preferred via AS."
                        )
                    elif preferred_via_borders and not preferred_via_border_route_nodes:
                        preferred_via_stage = "via_internal_visibility_missing"
                        target_node = preferred_via_route_nodes[0]
                        target_border = preferred_via_borders[0]
                        target_neighbor_ip = self._neighbor_ip(topology_plan, target_node, target_border) or ""
                        candidate_nodes = list(dict.fromkeys(preferred_via_route_nodes + preferred_via_borders))
                        allowed_sections = ["router_bgp", "address_family", "bgp_neighbor", "prefix_list", "route_map"]
                        repair_guidance = (
                            "The prefix is already visible inside the preferred via AS, but not on the border router "
                            "that peers with the preferred egress. Repair the route node toward that border; for an "
                            "eBGP-learned route, the usual fix is next-hop-self or route-reflection/activation on the "
                            "route node's iBGP session to the border. Do not originate the prefix again."
                        )
                    elif preferred_via_border_route_nodes and not prefer_egress_has_route:
                        preferred_via_stage = "via_to_egress_export_missing"
                        target_node = preferred_via_border_route_nodes[0]
                        target_neighbor_ip = self._neighbor_ip(topology_plan, target_node, prefer_egress) or ""
                        candidate_nodes = list(dict.fromkeys(preferred_via_border_route_nodes + [prefer_egress]))
                        allowed_sections = ["router_bgp", "address_family", "bgp_neighbor", "prefix_list", "route_map"]
                        repair_guidance = (
                            "The prefix is present on the preferred via border but absent on the preferred egress. "
                            "Repair the eBGP export/import edge from target_node to the preferred egress using "
                            "target_neighbor_ip. Do not originate the prefix again."
                        )
                    else:
                        preferred_via_stage = "preferred_via_route_missing"
                        target_node = prefer_egress
                        candidate_nodes = list(dict.fromkeys(
                            [prefer_egress]
                            + preferred_via_borders
                            + preferred_via_route_nodes
                            + preferred_route_source_nodes
                            + via_as_nodes
                            + external_network_origin_nodes
                        ))
                        allowed_sections = ["router_bgp", "address_family", "bgp_neighbor", "prefix_list", "route_map"]
                        repair_guidance = (
                            "The intent requires the preferred route to arrive via the specified external AS. "
                            "Repair import/export or iBGP propagation along the preferred via path."
                        )
                    details.update({
                        "repair_kind": "positive_propagation",
                        "repair_subtype": "preferred_via_route_missing",
                        "preferred_via_stage": preferred_via_stage,
                        "target_node": target_node,
                        "prefixes": [prefix],
                        "candidate_repair_nodes": candidate_nodes,
                        "preferred_route_source_nodes": preferred_route_source_nodes,
                        "preferred_via_as": prefer_via,
                        "preferred_via_borders": preferred_via_borders,
                        "preferred_via_route_nodes": preferred_via_route_nodes,
                        "preferred_via_border_route_nodes": preferred_via_border_route_nodes,
                        "external_network_origin_nodes": external_network_origin_nodes,
                        "missing_static_route": missing_static_route,
                        "preferred_via_reachability_diagnosis": preferred_via_diagnosis or {},
                        "repair_guidance": repair_guidance,
                    })
                    if preferred_via_stage in {
                        "via_internal_visibility_missing",
                        "preferred_via_transit_internal_visibility_missing",
                        "preferred_via_origin_internal_visibility_missing",
                    }:
                        details.update({
                            "target_border_node": str((preferred_via_diagnosis or {}).get("target_border_node") or locals().get("target_border", "")),
                            "target_neighbor_ip": target_neighbor_ip,
                            "direction": "out",
                        })
                    if preferred_via_stage in {"preferred_via_as_edge_export_missing", "via_to_egress_export_missing"}:
                        details.update({
                            "target_neighbor_ip": target_neighbor_ip,
                            "direction": str((preferred_via_diagnosis or {}).get("direction") or "out"),
                        })
                    repair_intent = RepairIntent(
                        strategy="llm",
                        allowed_nodes=candidate_nodes,
                        allowed_sections=allowed_sections,
                        allowed_operations=["insert_after", "replace_block", "replace_line"],
                    )
                else:
                    missing_static_route = self._static_null_route_statement(prefix)
                    missing_network_statement = self._bgp_network_statement(prefix)
                    candidate_nodes = list(dict.fromkeys([prefer_egress] + preferred_route_source_nodes))
                    details.update({
                        "repair_kind": "positive_propagation",
                        "repair_subtype": "source_origination_missing",
                        "target_node": prefer_egress,
                        "prefixes": [prefix],
                        "candidate_repair_nodes": candidate_nodes,
                        "preferred_route_source_nodes": preferred_route_source_nodes,
                        "missing_static_route": missing_static_route,
                        "missing_network_statement": missing_network_statement,
                    })
                    repair_intent = RepairIntent(
                        strategy="hybrid",
                        allowed_nodes=candidate_nodes,
                        allowed_sections=["full_config", "router_bgp", "address_family", "bgp_neighbor"],
                        allowed_operations=["insert_after", "replace_block", "replace_line"],
                    )
        elif lp_wrong and prefer_neighbor_ip:
            target_route_map_name = self._config_neighbor_route_map_name(configs.get(at_node, ""), prefer_neighbor_ip, "in")
            over_route_map_name = self._config_neighbor_route_map_name(configs.get(at_node, ""), over_neighbor_ip, "in")
            set_local_preference = max(prefer_lp or 0, over_lp or 0, 100) + 100
            details.update({
                "repair_kind": "set_attribute",
                "repair_subtype": "preferred_policy_too_low",
                "target_node": at_node,
                "target_neighbor_ip": prefer_neighbor_ip,
                "over_neighbor_ip": over_neighbor_ip,
                "direction": "in",
                "attribute": "local-preference",
                "set_value": f"local-preference {set_local_preference}",
                "prefixes": [prefix],
                "candidate_repair_nodes": [at_node],
                "target_neighbor_has_route_map": bool(target_route_map_name),
                "over_neighbor_has_route_map": bool(over_route_map_name),
                "target_route_map_name": target_route_map_name,
                "over_route_map_name": over_route_map_name,
                "shared_route_map_with_over_neighbor": bool(
                    target_route_map_name and target_route_map_name == over_route_map_name
                ),
            })
            repair_intent = RepairIntent(
                strategy="deterministic",
                allowed_nodes=[at_node],
                allowed_sections=["prefix_list", "route_map", "bgp_neighbor"],
                allowed_operations=["insert_after", "replace_block", "replace_line"],
            )
        elif prefer_neighbor_ip:
            details.update({
                "repair_kind": "set_attribute",
                "target_node": at_node,
                "target_neighbor_ip": prefer_neighbor_ip,
                "direction": "in",
                "attribute": "local-preference",
                "set_value": "local-preference 200",
                "prefixes": [prefix],
                "candidate_repair_nodes": [at_node],
            })
            repair_intent = RepairIntent(
                strategy="llm",
                allowed_nodes=[at_node],
                allowed_sections=["prefix_list", "route_map", "bgp_neighbor"],
                allowed_operations=["insert_after", "replace_block", "replace_line"],
            )
        elif preferred_route_absent:
            details.update({
                "repair_kind": "positive_propagation",
                "repair_subtype": "source_export_filtered",
                "target_node": prefer_egress,
                "prefixes": [prefix],
                "candidate_repair_nodes": [prefer_egress, at_node],
            })
            repair_intent = RepairIntent(
                strategy="llm",
                allowed_nodes=[prefer_egress, at_node],
                allowed_sections=["router_bgp", "address_family", "bgp_neighbor"],
                allowed_operations=["insert_after", "replace_block", "replace_line"],
            )
        elif lp_wrong:
            details.update({
                "repair_kind": "set_attribute",
                "target_node": at_node,
                "direction": "in",
                "attribute": "local-preference",
                "set_value": "local-preference 200",
                "prefixes": [prefix],
                "candidate_repair_nodes": [at_node],
            })
            repair_intent = RepairIntent(
                strategy="llm",
                allowed_nodes=[at_node],
                allowed_sections=["prefix_list", "route_map", "bgp_neighbor"],
                allowed_operations=["insert_after", "replace_block", "replace_line"],
            )
        else:
            repair_intent = RepairIntent(strategy="llm")
        return Diagnostic(
            diagnostic_id=f"global-batfish-local-preference-{index}-{at_node}",
            stage_detected="global",
            code="global.policy.local_preference.violated",
            source="batfish",
            question_name="routes_or_bgp_rib",
            scope=DiagnosticScope(node=at_node),
            evidence={"property_details": details},
            details=details,
            message=f"{at_node} local-preference does not prefer {prefer_egress} over {over_egress} for {prefix}",
            repair_intent=repair_intent,
        )

    def _verify_as_path_prepend_with_batfish(
        self,
        index: int,
        check: dict,
        configs: dict[str, str],
        batfish_facts: BatfishFactBundle,
        topology_plan: TopologyPlan,
    ) -> Diagnostic | None:
        from_as = int(check["from_as"])
        to_as = int(check.get("to_as"))
        prefix = check["prefix"]
        prepend_count = int(check.get("prepend_count", 1))
        to_borders = set(check.get("to_as_borders", []))
        route_source = batfish_facts.all_bgp_routes or batfish_facts.routes_or_bgp_rib
        rows = [
            row for row in route_source
            if (not to_borders or str(row.get("node") or "") in to_borders)
            and str(row.get("prefix") or "") == prefix
        ]
        best_rows = [
            row for row in batfish_facts.routes_or_bgp_rib
            if (not to_borders or str(row.get("node") or "") in to_borders)
            and str(row.get("prefix") or "") == prefix
        ]
        expected_count = prepend_count + 1
        has_prepend = any(self._row_as_path_numbers(row).count(from_as) >= expected_count for row in rows)
        if has_prepend:
            return None
        node = sorted(to_borders)[0] if to_borders else ""
        target_node = ""
        target_neighbor_ip = ""
        candidate_exporters = self._resolve_as_path_prepend_exporters(configs, topology_plan, from_as, to_as, prefix)
        if len(best_rows) == 1:
            received_from_ip = str(best_rows[0].get("received_from_ip") or best_rows[0].get("next_hop_ip") or "")
            resolved_node, outbound_neighbor_ip = self._resolve_received_from_peer(topology_plan, str(best_rows[0].get("node") or ""), received_from_ip)
            if resolved_node and topology_plan.as_map.get(resolved_node) == from_as:
                target_node = resolved_node
                target_neighbor_ip = outbound_neighbor_ip or ""
        if not target_node and len(candidate_exporters) == 1:
            target_node = str(candidate_exporters[0].get("node") or "")
            target_neighbor_ip = str(candidate_exporters[0].get("neighbor_ip") or "")
        source_missing_nodes = [
            str(candidate.get("node"))
            for candidate in candidate_exporters
            if candidate.get("has_prefix_network") and not candidate.get("has_local_route") and candidate.get("node")
        ]
        repair_kind = ""
        repair_subtype = ""
        missing_static_route = ""
        if not rows and source_missing_nodes:
            repair_kind = "positive_propagation"
            repair_subtype = "source_origination_missing"
            missing_static_route = self._static_null_route_statement(prefix)
        deterministic = bool(
            (1 <= prepend_count <= 9 and target_node and target_neighbor_ip)
            or (repair_subtype == "source_origination_missing" and len(source_missing_nodes) == 1)
        )
        actual_prepend_count = max((self._row_as_path_numbers(row).count(from_as) - 1 for row in rows), default=0)
        details = {
            "from_as": from_as,
            "to_as": to_as,
            "prefix": prefix,
            "prepend_count": prepend_count,
            "expected_prepend_count": prepend_count,
            "actual_prepend_count": max(actual_prepend_count, 0),
            "prepend_as": from_as,
            "routes": self._json_safe_rows(rows),
            "best_routes": self._json_safe_rows(best_rows),
            "target_node": target_node,
            "target_neighbor_ip": target_neighbor_ip,
            "direction": "out",
            "attribute": "as-path-prepend",
            "set_value": "as-path prepend " + " ".join([str(from_as)] * prepend_count),
            "prefixes": [prefix],
            "candidate_exporters": candidate_exporters,
            "candidate_repair_nodes": [str(candidate.get("node")) for candidate in candidate_exporters if candidate.get("node")],
        }
        if repair_kind:
            details.update(
                {
                    "repair_kind": repair_kind,
                    "repair_subtype": repair_subtype,
                    "source_border_nodes": source_missing_nodes,
                    "source_as_nodes": [
                        node_name
                        for node_name, asn in topology_plan.as_map.items()
                        if int(asn) == from_as
                    ],
                    "missing_static_route": missing_static_route,
                }
            )
        return Diagnostic(
            diagnostic_id=f"global-batfish-as-path-prepend-{index}-{target_node or node}",
            stage_detected="global",
            code="global.policy.as_path_prepend.violated",
            source="batfish",
            question_name="routes_or_bgp_rib",
            scope=DiagnosticScope(node=target_node or node),
            evidence={"property_details": details},
            details=details,
            message=f"AS{from_as} is not prepended {prepend_count} times for {prefix}",
            repair_intent=RepairIntent(
                allowed_nodes=source_missing_nodes if repair_subtype == "source_origination_missing" else ([target_node] if deterministic else [str(candidate.get("node")) for candidate in candidate_exporters if candidate.get("node")]),
                allowed_sections=["full_config", "router_bgp"] if repair_subtype == "source_origination_missing" else (["prefix_list", "route_map", "bgp_neighbor"] if deterministic else []),
                allowed_operations=["insert_after"] if deterministic else [],
                strategy="deterministic" if deterministic else "llm",
            ),
        )

    def _resolve_as_path_prepend_exporters(
        self,
        configs: dict[str, str],
        topology_plan: TopologyPlan,
        from_as: int,
        to_as: int,
        prefix: str,
    ) -> list[dict[str, Any]]:
        candidates: list[dict[str, Any]] = []
        for node, asn in sorted(topology_plan.as_map.items()):
            if int(asn) != from_as or node not in configs:
                continue
            config_text = configs.get(node, "")
            for neighbor in topology_plan.bgp_neighbors.get(node, []):
                neighbor_as = int(topology_plan.as_map.get(neighbor.neighbor, neighbor.remote_as))
                if neighbor_as != to_as:
                    continue
                remote_as_line = self._find_neighbor_remote_as_line(config_text, neighbor.neighbor_ip, to_as)
                if not remote_as_line:
                    continue
                candidates.append(
                    {
                        "node": node,
                        "neighbor_node": neighbor.neighbor,
                        "neighbor_ip": neighbor.neighbor_ip,
                        "local_ip": neighbor.local_ip,
                        "remote_as_line": remote_as_line.strip(),
                        "has_prefix_network": prefix in self._extract_network_statements(config_text),
                        "has_local_route": self._config_has_local_route_for_prefix(config_text, prefix),
                        "has_prefix_text": prefix in config_text or self._prefix_to_network_mask_text(prefix) in config_text,
                        "outbound_route_map": self._find_neighbor_route_map(config_text, neighbor.neighbor_ip, "out"),
                    }
                )
        ranked = sorted(
            candidates,
            key=lambda item: (
                0 if item.get("has_prefix_network") else 1,
                0 if item.get("has_local_route") else 1,
                0 if item.get("has_prefix_text") else 1,
                0 if item.get("outbound_route_map") else 1,
                str(item.get("node") or ""),
            ),
        )
        if not ranked:
            return []
        best_key = (
            ranked[0].get("has_prefix_network"),
            ranked[0].get("has_local_route"),
            ranked[0].get("has_prefix_text"),
            ranked[0].get("outbound_route_map") != "",
        )
        best = [
            item for item in ranked
            if (
                item.get("has_prefix_network"),
                item.get("has_local_route"),
                item.get("has_prefix_text"),
                item.get("outbound_route_map") != "",
            ) == best_key
        ]
        return best if best_key != (False, False, False, False) else ranked

    @staticmethod
    def _find_neighbor_remote_as_line(config_text: str, neighbor_ip: str, remote_as: int) -> str:
        match = re.search(
            rf"(?im)^\s*neighbor\s+{re.escape(neighbor_ip)}\s+remote-as\s+{remote_as}\s*$",
            config_text or "",
        )
        return match.group(0) if match else ""

    @staticmethod
    def _find_neighbor_route_map(config_text: str, neighbor_ip: str, direction: str) -> str:
        match = re.search(
            rf"(?im)^\s*neighbor\s+{re.escape(neighbor_ip)}\s+route-map\s+(\S+)\s+{re.escape(direction)}\s*$",
            config_text or "",
        )
        return match.group(1) if match else ""

    @staticmethod
    def _prefix_to_network_mask_text(prefix: str) -> str:
        try:
            network = ipaddress.ip_network(prefix, strict=False)
        except ValueError:
            return ""
        return f"{network.network_address} {network.netmask}"

    def _verify_path_hop_by_hop(
        self,
        index: int,
        check: dict,
        configs: dict[str, str],
        topology_plan: TopologyPlan,
        policy_plan: PolicyPlan,
        batfish_facts: BatfishFactBundle,
        batfish_query_service: BatfishQueryService | None = None,
        snapshot_context=None,
    ) -> list[Diagnostic]:
        issues: list[Diagnostic] = []
        source = check["source"]
        destination = check["destination"]
        preferred_path = check.get("preferred_path", [])
        disfavored_paths = check.get("disfavored_paths", [])
        intent_id = str(check.get("intent_id") or f"intent-{index}")
        if len(preferred_path) < 2:
            return issues

        conflict_issues = self._policy_plan_conflict_issues(index, destination, policy_plan)
        if conflict_issues:
            return conflict_issues

        grounded = self._resolve_grounded_prefixes(configs, topology_plan, destination)
        if grounded.confidence != "high" or not grounded.candidate_prefixes:
            return [self._grounding_ambiguous_issue(index, source, destination, preferred_path[1], grounded)]

        prefixes = sorted(set(grounded.candidate_prefixes))
        for prefix in prefixes:
            for hop_index, (current_node, expected_next) in enumerate(zip(preferred_path, preferred_path[1:])):
                candidate_rows = [
                    row
                    for row in batfish_facts.routes_or_bgp_rib
                    if str(row.get("node") or "") == current_node
                    and str(row.get("prefix") or "") == prefix
                    and row.get("resolution_status") != "unresolved"
                ]
                if not candidate_rows:
                    if grounded.destination_owned_prefixes and not self._destination_prefixes_originated_with_batfish(
                        configs,
                        grounded.destination_owned_prefixes,
                        destination,
                        batfish_facts,
                    ):
                        return [
                            Diagnostic(
                                diagnostic_id=f"global-batfish-missing-origination-{index}-{current_node}-{destination}",
                                stage_detected="global",
                                code="global.bgp.origination.missing",
                                source="batfish",
                                question_name="routes_or_bgp_rib",
                                scope=DiagnosticScope(node=destination),
                                evidence={
                                    "raw_row": {},
                                    "normalized_row": {
                                        "source": source,
                                        "destination": destination,
                                        "missing_prefixes": sorted(grounded.destination_owned_prefixes),
                                        "grounded_prefixes": prefixes,
                                        "origin_nodes": grounded.origin_nodes,
                                        "preferred_path": preferred_path,
                                        "hop_index": hop_index,
                                        "current_node": current_node,
                                        "expected_next": expected_next,
                                    },
                                },
                                message=f"Destination {destination} owns prefixes but is not originating them into BGP",
                                repair_intent=RepairIntent(
                                    allowed_nodes=[destination],
                                    allowed_sections=["router_bgp"],
                                    allowed_operations=["insert_after"],
                                    strategy="deterministic",
                                ),
                            )
                        ]
                    return [
                        Diagnostic(
                            diagnostic_id=f"global-batfish-missing-route-{index}-{current_node}-{destination}-{hop_index}",
                            stage_detected="global",
                            code="global.policy.outcome.reachability_not_met",
                            source="batfish",
                            question_name="routes_or_bgp_rib",
                            scope=DiagnosticScope(node=current_node, neighbor=expected_next),
                            evidence={
                                "normalized_row": {
                                    "source": source,
                                    "destination": destination,
                                    "prefix": prefix,
                                    "prefixes": prefixes,
                                    "preferred_path": preferred_path,
                                    "hop_index": hop_index,
                                    "current_node": current_node,
                                    "expected_next": expected_next,
                                }
                            },
                            message=f"No learned route from {current_node} toward destination prefix {prefix}",
                            repair_intent=RepairIntent(strategy="manual_only"),
                        )
                    ]

                best_row, selection_mode = self._select_best_row(candidate_rows)
                best_next_hop = self._next_hop_neighbor_name(current_node, topology_plan, best_row)
                if best_next_hop is None:
                    return [
                        Diagnostic(
                            diagnostic_id=f"global-batfish-unresolved-next-hop-{index}-{current_node}-{destination}",
                            stage_detected="global",
                            code="internal.unresolved_batfish_row",
                            source="batfish",
                            question_name="routes_or_bgp_rib",
                            scope=DiagnosticScope(node=current_node, neighbor=expected_next),
                            evidence={
                                "raw_row": best_row.get("raw_row", {}),
                                "normalized_row": {key: value for key, value in best_row.items() if key != "raw_row"},
                                "selection_mode": selection_mode,
                                "preferred_path": preferred_path,
                                "hop_index": hop_index,
                                "reason": "next hop could not be mapped back to a named neighbor",
                            },
                            message=f"Batfish best route for {destination} could not be mapped to a topology neighbor",
                            repair_intent=RepairIntent(strategy="manual_only"),
                        )
                    ]

                if best_next_hop != expected_next:
                    issues.append(
                        Diagnostic(
                            diagnostic_id=f"global-batfish-path-hop-{index}-{current_node}-{destination}-{hop_index}",
                            stage_detected="global",
                            code="global.policy.outcome.path_hop_not_met",
                            source="batfish",
                            question_name="routes_or_bgp_rib",
                            scope=DiagnosticScope(node=current_node, neighbor=expected_next),
                            evidence={
                                "raw_row": best_row.get("raw_row", {}),
                                "normalized_row": {
                                    **{key: value for key, value in best_row.items() if key != "raw_row"},
                                    "source": source,
                                    "destination": destination,
                                    "prefix": prefix,
                                    "preferred_path": preferred_path,
                                    "hop_index": hop_index,
                                    "current_node": current_node,
                                    "expected_next": expected_next,
                                    "actual_next": best_next_hop,
                                },
                                "selection_mode": selection_mode,
                            },
                            message=f"Best route to {destination} at {current_node} uses {best_next_hop} instead of {expected_next}",
                            repair_intent=RepairIntent(
                                allowed_nodes=[current_node],
                                allowed_sections=["route_map", "bgp_neighbor"],
                                allowed_operations=["insert_after", "replace_line", "replace_block"],
                                strategy="llm",
                            ),
                        )
                    )
                    issues.extend(
                        self._diagnose_hop_policy(
                            index=index,
                            intent_id=intent_id,
                            source=source,
                            destination=destination,
                            preferred_path=preferred_path,
                            disfavored_paths=disfavored_paths,
                            hop_index=hop_index,
                            current_node=current_node,
                            expected_next=expected_next,
                            prefix=prefix,
                            prefixes=prefixes,
                            configs=configs,
                            topology_plan=topology_plan,
                            policy_plan=policy_plan,
                            batfish_facts=batfish_facts,
                            candidate_rows=candidate_rows,
                            best_row=best_row,
                            batfish_query_service=batfish_query_service,
                            snapshot_context=snapshot_context,
                        )
                    )
                    return issues
        return issues

    def _diagnose_hop_policy(
        self,
        index: int,
        intent_id: str,
        source: str,
        destination: str,
        preferred_path: list[str],
        disfavored_paths: list[list[str]],
        hop_index: int,
        current_node: str,
        expected_next: str,
        prefix: str,
        prefixes: list[str],
        configs: dict[str, str],
        topology_plan: TopologyPlan,
        policy_plan: PolicyPlan,
        batfish_facts: BatfishFactBundle,
        candidate_rows: list[dict[str, Any]],
        best_row: dict[str, Any],
        batfish_query_service: BatfishQueryService | None,
        snapshot_context,
    ) -> list[Diagnostic]:
        issues: list[Diagnostic] = []
        neighbor_rows = self._candidate_rows_by_neighbor(current_node, topology_plan, candidate_rows)
        preferred_attachment, attachment_issue = self._resolve_policy_attachment(
            configs=configs,
            topology_plan=topology_plan,
            source=current_node,
            neighbor_name=expected_next,
            direction="in",
            policy_plan=policy_plan,
            batfish_facts=batfish_facts,
            diagnostic_id=f"global-policy-attachment-{index}-{current_node}-{expected_next}",
            prefixes=prefixes,
            intent_id=intent_id,
            destination=destination,
        )
        if attachment_issue is not None:
            issues.append(attachment_issue)
        if preferred_attachment is not None:
            issues.extend(
                self._diagnose_policy_semantics(
                    index=index,
                    source=current_node,
                    neighbor=expected_next,
                    destination=destination,
                    attachment=preferred_attachment,
                    rows=neighbor_rows.get(expected_next, []),
                    configs=configs,
                    expected_local_preference=self._policy_rule_local_preference(
                        policy_plan,
                        node=current_node,
                        neighbor=expected_next,
                        destination=destination,
                        intent_id=intent_id,
                    ),
                    batfish_query_service=batfish_query_service,
                    snapshot_context=snapshot_context,
                    role="preferred",
                )
            )
            comparison_baseline = self._comparison_baseline(
                configs=configs,
                source=current_node,
                attachment=preferred_attachment,
                rows=neighbor_rows.get(expected_next, []),
                batfish_query_service=batfish_query_service,
                snapshot_context=snapshot_context,
            )
            disfavored_neighbors = self._disfavored_neighbors_for_hop(disfavored_paths, current_node)
            if disfavored_neighbors and comparison_baseline is None:
                issues.append(
                    self._baseline_unavailable_issue(
                        index=index,
                        source=current_node,
                        neighbor=expected_next,
                        destination=destination,
                        attachment=preferred_attachment,
                    )
                )
            elif comparison_baseline is not None:
                for alt_neighbor in disfavored_neighbors:
                    alt_attachment, alt_issue = self._resolve_policy_attachment(
                        configs=configs,
                        topology_plan=topology_plan,
                        source=current_node,
                        neighbor_name=alt_neighbor,
                        direction="in",
                        policy_plan=policy_plan,
                        batfish_facts=batfish_facts,
                        diagnostic_id=f"global-policy-attachment-{index}-{current_node}-{alt_neighbor}",
                        prefixes=prefixes,
                        intent_id=intent_id,
                        destination=destination,
                    )
                    if alt_issue is not None:
                        issues.append(alt_issue)
                        continue
                    if alt_attachment is None:
                        continue
                    issues.extend(
                        self._diagnose_disfavored_policy(
                            index=index,
                            source=current_node,
                            preferred_neighbor=expected_next,
                            alt_neighbor=alt_neighbor,
                            destination=destination,
                            attachment=alt_attachment,
                            rows=neighbor_rows.get(alt_neighbor, []),
                            comparison_baseline=comparison_baseline,
                            batfish_query_service=batfish_query_service,
                            snapshot_context=snapshot_context,
                        )
                    )

        issues.extend(
            self._diagnose_outbound_propagation(
                index=index,
                current_node=current_node,
                expected_next=expected_next,
                destination=destination,
                prefix=prefix,
                configs=configs,
                topology_plan=topology_plan,
                batfish_facts=batfish_facts,
                candidate_rows=candidate_rows,
            )
        )
        return issues

    def _diagnose_policy_semantics(
        self,
        index: int,
        source: str,
        neighbor: str,
        destination: str,
        attachment: ResolvedPolicyAttachment,
        rows: list[dict[str, Any]],
        configs: dict[str, str],
        expected_local_preference: int | None,
        batfish_query_service: BatfishQueryService | None,
        snapshot_context,
        role: str,
    ) -> list[Diagnostic]:
        witness = self._build_route_witness(rows[0] if rows else None, require_local_preference=False)
        if not witness.trusted:
            return [
                self._witness_unavailable_issue(
                    diagnostic_id=f"global-policy-witness-{index}-{source}-{neighbor}",
                    source=source,
                    neighbor=neighbor,
                    destination=destination,
                    witness=witness,
                    attachment=attachment,
                )
            ]
        policy_result = self._test_policy_semantics(
            source=source,
            attachment=attachment,
            witness=witness,
            batfish_query_service=batfish_query_service,
            snapshot_context=snapshot_context,
        )
        if policy_result is None:
            return [
                self._witness_unavailable_issue(
                    diagnostic_id=f"global-policy-semantics-unavailable-{index}-{source}-{neighbor}",
                    source=source,
                    neighbor=neighbor,
                    destination=destination,
                    witness=witness,
                    attachment=attachment,
                    reason="route-policy questions unavailable",
                )
            ]
        action = str(policy_result.get("Action") or policy_result.get("action") or "").upper()
        if action != "PERMIT":
            return [
                self._policy_diagnostic(
                    diagnostic_id=f"global-policy-permit-{index}-{source}-{neighbor}",
                    code="global.policy.semantics.permit_not_met",
                    source=source,
                    neighbor=neighbor,
                    attachment=attachment,
                    expected_assertion=f"policy must permit the {role} route witness",
                    actual_behavior=f"policy action was {action or 'UNKNOWN'}",
                    message=f"Import policy {attachment.policy_name} does not permit routes from {role} neighbor {neighbor}",
                    observed_result={"action": action, "witness": self._witness_summary(witness)},
                    repair_intent=RepairIntent(
                        allowed_nodes=[source],
                        allowed_sections=["route_map", "bgp_neighbor"],
                        allowed_operations=["insert_after", "replace_line", "replace_block"],
                        strategy="llm",
                    ),
                )
            ]
        expected_local_pref = expected_local_preference
        if expected_local_pref is None:
            expected_local_pref = self._route_map_set_local_preference(configs.get(source, ""), attachment.policy_name)
        actual_local_pref = self._route_output_local_preference(policy_result)
        if expected_local_pref is not None and (actual_local_pref is None or actual_local_pref < expected_local_pref):
            return [
                self._policy_diagnostic(
                    diagnostic_id=f"global-policy-attribute-{index}-{source}-{neighbor}",
                    code="global.policy.semantics.attribute_not_met",
                    source=source,
                    neighbor=neighbor,
                    attachment=attachment,
                    expected_assertion=f"set local-preference {expected_local_pref} on inbound routes from {neighbor}",
                    actual_behavior=(
                        f"policy permits the route but leaves local-preference at "
                        f"{actual_local_pref if actual_local_pref is not None else 'unknown'}"
                    ),
                    message=(
                        f"Import policy {attachment.policy_name} does not raise local-preference enough "
                        f"for preferred neighbor {neighbor}"
                    ),
                    observed_result={
                        "action": action,
                        "expected_local_pref": expected_local_pref,
                        "actual_local_pref": actual_local_pref,
                        "witness": self._witness_summary(witness),
                    },
                    repair_intent=RepairIntent(
                        allowed_nodes=[source],
                        allowed_sections=["route_map", "bgp_neighbor"],
                        allowed_operations=["insert_after", "replace_line", "replace_block"],
                        strategy="llm",
                    ),
                )
            ]
        return []

    def _comparison_baseline(
        self,
        configs: dict[str, str],
        source: str,
        attachment: ResolvedPolicyAttachment,
        rows: list[dict[str, Any]],
        batfish_query_service: BatfishQueryService | None,
        snapshot_context,
    ) -> int | None:
        witness = self._build_route_witness(rows[0] if rows else None, require_local_preference=False)
        if not witness.trusted:
            return None
        policy_result = self._test_policy_semantics(
            source=source,
            attachment=attachment,
            witness=witness,
            batfish_query_service=batfish_query_service,
            snapshot_context=snapshot_context,
        )
        if policy_result is None:
            return None
        actual = self._route_output_local_preference(policy_result)
        if actual is not None:
            return actual
        return self._route_map_set_local_preference(configs.get(source, ""), attachment.policy_name)

    def _diagnose_disfavored_policy(
        self,
        index: int,
        source: str,
        preferred_neighbor: str,
        alt_neighbor: str,
        destination: str,
        attachment: ResolvedPolicyAttachment,
        rows: list[dict[str, Any]],
        comparison_baseline: int,
        batfish_query_service: BatfishQueryService | None,
        snapshot_context,
    ) -> list[Diagnostic]:
        witness = self._build_route_witness(rows[0] if rows else None, require_local_preference=False)
        if not witness.trusted:
            return [
                self._witness_unavailable_issue(
                    diagnostic_id=f"global-policy-witness-{index}-{source}-{alt_neighbor}",
                    source=source,
                    neighbor=alt_neighbor,
                    destination=destination,
                    witness=witness,
                    attachment=attachment,
                )
            ]
        policy_result = self._test_policy_semantics(
            source=source,
            attachment=attachment,
            witness=witness,
            batfish_query_service=batfish_query_service,
            snapshot_context=snapshot_context,
        )
        if policy_result is None:
            return [
                self._witness_unavailable_issue(
                    diagnostic_id=f"global-policy-semantics-unavailable-{index}-{source}-{alt_neighbor}",
                    source=source,
                    neighbor=alt_neighbor,
                    destination=destination,
                    witness=witness,
                    attachment=attachment,
                    reason="route-policy questions unavailable",
                )
            ]
        action = str(policy_result.get("Action") or policy_result.get("action") or "").upper()
        if action == "DENY":
            return []
        alt_local_pref = self._route_output_local_preference(policy_result)
        if alt_local_pref is None or alt_local_pref >= comparison_baseline:
            return [
                self._policy_diagnostic(
                    diagnostic_id=f"global-policy-counterexample-{index}-{source}-{alt_neighbor}",
                    code="global.policy.semantics.counterexample_found",
                    source=source,
                    neighbor=alt_neighbor,
                    attachment=attachment,
                    expected_assertion=f"routes from {alt_neighbor} must remain weaker than the preferred route via {preferred_neighbor}",
                    actual_behavior=(
                        f"policy action was {action or 'UNKNOWN'} with local-preference "
                        f"{alt_local_pref if alt_local_pref is not None else 'unknown'}"
                    ),
                    message=(
                        f"Disfavored policy {attachment.policy_name} does not keep neighbor {alt_neighbor} "
                        f"weaker than preferred neighbor {preferred_neighbor}"
                    ),
                    observed_result={
                        "action": action,
                        "preferred_local_pref": comparison_baseline,
                        "actual_local_pref": alt_local_pref,
                        "witness": self._witness_summary(witness),
                    },
                    repair_intent=RepairIntent(
                        allowed_nodes=[source],
                        allowed_sections=["route_map", "bgp_neighbor"],
                        allowed_operations=["insert_after", "replace_line", "replace_block"],
                        strategy="llm",
                    ),
                )
            ]
        return []

    def _diagnose_outbound_propagation(
        self,
        index: int,
        current_node: str,
        expected_next: str,
        destination: str,
        prefix: str,
        configs: dict[str, str],
        topology_plan: TopologyPlan,
        batfish_facts: BatfishFactBundle,
        candidate_rows: list[dict[str, Any]],
    ) -> list[Diagnostic]:
        received_from_expected = any(
            self._next_hop_neighbor_name(current_node, topology_plan, row) == expected_next for row in candidate_rows
        )
        if received_from_expected:
            return []
        upstream_has_route = any(
            str(row.get("node") or "") == expected_next
            and str(row.get("prefix") or "") == prefix
            and row.get("resolution_status") != "unresolved"
            for row in batfish_facts.routes_or_bgp_rib
        )
        if not upstream_has_route:
            return []
        neighbor_ip = self._neighbor_ip(topology_plan, expected_next, current_node)
        if not neighbor_ip:
            return []
        config_policy = self._resolve_policy_from_config(configs.get(expected_next, ""), neighbor_ip, "out")
        batfish_policy, batfish_policy_status = self._resolve_policy_from_batfish(
            batfish_facts.bgp_peers,
            expected_next,
            current_node,
            neighbor_ip,
            "out",
        )
        if config_policy or batfish_policy:
            return []
        return [
            Diagnostic(
                diagnostic_id=f"global-policy-outbound-propagation-{index}-{expected_next}-{current_node}",
                stage_detected="global",
                code="global.policy.propagation.outbound_missing",
                source="batfish",
                question_name="bgpPeerConfiguration",
                scope=DiagnosticScope(node=expected_next, neighbor=current_node),
                evidence={
                    "normalized_row": {
                        "destination": destination,
                        "prefix": prefix,
                        "export_policy": batfish_policy,
                        "batfish_policy_status": batfish_policy_status,
                        "actual_behavior": (
                            f"{current_node} has no candidate route via {expected_next}, while {expected_next} has the route"
                        ),
                    },
                    "policy_evidence_summary": {
                        "target_node": expected_next,
                        "target_neighbor": current_node,
                        "direction": "out",
                        "expected_change": f"verify outbound propagation from {expected_next} to {current_node}",
                        "actual_behavior": f"no outbound route-map was attached toward {current_node}",
                        "candidate_config_anchors": [f"neighbor {neighbor_ip} remote-as"],
                        "expected_attachment_direction": "out",
                        "batfish_policy_status": batfish_policy_status,
                        "batfish_policy": batfish_policy,
                        "config_policy": config_policy or "",
                    },
                },
                message=f"{expected_next} has {prefix}, but {current_node} has no candidate route via {expected_next}",
                repair_intent=RepairIntent(strategy="manual_only"),
            )
        ]

    def _baseline_unavailable_issue(
        self,
        index: int,
        source: str,
        neighbor: str,
        destination: str,
        attachment: ResolvedPolicyAttachment,
    ) -> Diagnostic:
        return self._policy_diagnostic(
            diagnostic_id=f"global-policy-baseline-unavailable-{index}-{source}-{neighbor}",
            code="global.policy.semantics.baseline_unavailable",
            source=source,
            neighbor=neighbor,
            attachment=attachment,
            expected_assertion="preferred route policy must produce a comparable local-preference baseline",
            actual_behavior="policy permitted the witness but no local-preference baseline could be derived",
            message=f"Could not derive comparison baseline for preferred policy {attachment.policy_name}",
            observed_result={"destination": destination},
            repair_intent=RepairIntent(strategy="manual_only"),
        )

    @staticmethod
    def _disfavored_neighbors_for_hop(disfavored_paths: list[list[str]], current_node: str) -> list[str]:
        neighbors: list[str] = []
        for path in disfavored_paths:
            for index, node in enumerate(path[:-1]):
                if node == current_node and path[index + 1] not in neighbors:
                    neighbors.append(path[index + 1])
        return neighbors

    @staticmethod
    def _policy_rule_local_preference(
        policy_plan: PolicyPlan,
        node: str,
        neighbor: str,
        destination: str,
        intent_id: str,
    ) -> int | None:
        for rule in policy_plan.policy_rules:
            if (
                rule.node == node
                and rule.neighbor == neighbor
                and (not destination or not rule.destination or rule.destination == destination)
                and (not intent_id or not rule.intent_id or rule.intent_id == intent_id)
            ):
                return rule.local_preference
        return None

    @staticmethod
    def _policy_plan_conflict_issues(index: int, destination: str, policy_plan: PolicyPlan) -> list[Diagnostic]:
        issues: list[Diagnostic] = []
        for conflict_index, conflict in enumerate(policy_plan.conflicts, start=1):
            if conflict.destination and destination and conflict.destination != destination:
                continue
            issues.append(
                Diagnostic(
                    diagnostic_id=f"global-policy-plan-conflict-{index}-{conflict_index}-{conflict.node}-{conflict.neighbor}",
                    stage_detected="global",
                    code="global.policy.plan.conflict",
                    source="rule_fallback",
                    question_name="policy_plan",
                    scope=DiagnosticScope(node=conflict.node, neighbor=conflict.neighbor),
                    evidence={"normalized_row": conflict.model_dump(mode="json")},
                    message=(
                        f"Policy plan has conflicting local-preference requirements for "
                        f"{conflict.node}->{conflict.neighbor}"
                    ),
                    repair_intent=RepairIntent(strategy="manual_only"),
                )
            )
        return issues

    def _resolve_policy_attachment(
        self,
        configs: dict[str, str],
        topology_plan: TopologyPlan,
        source: str,
        neighbor_name: str,
        direction: str,
        policy_plan: PolicyPlan,
        batfish_facts: BatfishFactBundle,
        diagnostic_id: str,
        prefixes: list[str] | None = None,
        intent_id: str = "",
        destination: str = "",
    ) -> tuple[ResolvedPolicyAttachment | None, Diagnostic | None]:
        neighbor_ip = self._neighbor_ip(topology_plan, source, neighbor_name)
        expected_attachment = self._expected_policy_attachment(
            policy_plan,
            source,
            neighbor_name,
            direction,
            prefixes=prefixes,
            intent_id=intent_id,
            destination=destination,
        )
        if not neighbor_ip:
            return None, Diagnostic(
                diagnostic_id=diagnostic_id,
                stage_detected="global",
                code="global.policy.attachment.missing",
                source="batfish",
                question_name="bgpPeerConfiguration",
                scope=DiagnosticScope(node=source, neighbor=neighbor_name),
                evidence={
                    "normalized_row": {"direction": direction, "reason": "neighbor_ip_unresolved"},
                    "policy_evidence_summary": self._attachment_summary(
                        source=source,
                        neighbor=neighbor_name,
                        neighbor_ip="",
                        direction=direction,
                        expected_attachment=expected_attachment,
                        policy_exists_in_config=False,
                        actual_behavior="neighbor IP could not be resolved from topology",
                    ),
                },
                message=f"Could not resolve neighbor IP for {neighbor_name} on {source}",
                repair_intent=RepairIntent(strategy="manual_only"),
            )

        config_policy = self._resolve_policy_from_config(configs.get(source, ""), neighbor_ip, direction)
        batfish_policy, batfish_policy_status = self._resolve_policy_from_batfish(
            batfish_facts.bgp_peers,
            source,
            neighbor_name,
            neighbor_ip,
            direction,
        )
        preferred_policy_name = (
            expected_attachment["policy_name"]
            or config_policy
            or batfish_policy
        )
        config_text = configs.get(source, "")
        anchors = self._candidate_config_anchors(config_text, neighbor_ip, preferred_policy_name, direction)
        neighbor_remote_as = self._neighbor_remote_as(topology_plan, source, neighbor_name)
        attachment_anchors = self._attachment_anchor_candidates(config_text, neighbor_ip, neighbor_remote_as)
        policy_exists_in_config = self._route_map_exists(config_text, preferred_policy_name)
        policy_definition_mode, policy_definition_anchors = self._policy_definition_contract(
            config_text,
            source,
            preferred_policy_name,
        )
        expected_definition = expected_attachment["policy_definition"]
        expected_defined_in_plan = bool(expected_definition)
        summary = self._attachment_summary(
            source=source,
            neighbor=neighbor_name,
            neighbor_ip=neighbor_ip,
            direction=direction,
            expected_attachment=expected_attachment,
            policy_exists_in_config=policy_exists_in_config,
            actual_behavior="",
            batfish_policy=batfish_policy,
            batfish_policy_status=batfish_policy_status,
            config_policy=config_policy,
            candidate_config_anchors=anchors,
            attachment_anchors=attachment_anchors,
            policy_definition_mode=policy_definition_mode,
            policy_definition_anchors=policy_definition_anchors,
        )

        if config_policy and batfish_policy and config_policy != batfish_policy:
            attachment = ResolvedPolicyAttachment(
                node=source,
                neighbor=neighbor_name,
                neighbor_ip=neighbor_ip,
                direction=direction,
                policy_name=config_policy,
                resolution_source="merged",
                confidence="low",
                candidate_config_anchors=anchors,
            )
            return attachment, Diagnostic(
                diagnostic_id=diagnostic_id,
                stage_detected="global",
                code="global.policy.attachment.mismatch",
                source="batfish",
                question_name="bgpPeerConfiguration",
                scope=DiagnosticScope(node=source, neighbor=neighbor_name),
                evidence={
                    "normalized_row": {
                        "direction": direction,
                        "neighbor_ip": neighbor_ip,
                        "batfish_policy": batfish_policy,
                        "config_policy": config_policy,
                    },
                    "policy_evidence_summary": {
                        **self._policy_summary(
                            source=source,
                            neighbor=neighbor_name,
                            attachment=attachment,
                            expected_assertion=f"{direction}bound route-map attachment must resolve consistently",
                            actual_behavior=f"Batfish saw {batfish_policy}, config parsing saw {config_policy}",
                        ),
                        **{
                            "expected_policy_name": expected_attachment["policy_name"],
                            "expected_attachment_direction": expected_attachment["direction"],
                            "policy_exists_in_config": policy_exists_in_config,
                            "policy_defined_in_plan": expected_defined_in_plan,
                            "expected_policy_definition": expected_definition,
                            "attachment_requires_defined_policy": bool(expected_attachment["policy_name"]) and not policy_exists_in_config,
                            "batfish_policy_status": batfish_policy_status,
                        },
                    },
                },
                message=f"Policy attachment for {source}->{neighbor_name} differs between Batfish and config parsing",
                repair_intent=RepairIntent(
                    allowed_nodes=[source],
                    allowed_sections=["bgp_neighbor", "route_map"],
                    allowed_operations=["replace_line", "replace_block", "insert_after"],
                    strategy="llm",
                ),
            )

        resolved_policy_name = config_policy or batfish_policy
        policy_name = resolved_policy_name or expected_attachment["policy_name"]
        undefined_reference = batfish_policy_status == "undefined_reference"
        if (
            not resolved_policy_name
            or undefined_reference
            or (resolved_policy_name and not policy_exists_in_config and expected_defined_in_plan)
        ):
            expected_change = f"attach a defined {direction}bound route-map on {source} for {neighbor_name}"
            actual_behavior = "no policy attachment could be resolved from Batfish or config parsing"
            if undefined_reference:
                actual_behavior = f"attachment references undefined route-map {batfish_policy or policy_name}"
            elif resolved_policy_name and not policy_exists_in_config:
                actual_behavior = f"route-map {policy_name} is attached or expected but not defined in config"
            summary["expected_change"] = expected_change
            summary["actual_behavior"] = actual_behavior
            return None, Diagnostic(
                diagnostic_id=diagnostic_id,
                stage_detected="global",
                code="global.policy.attachment.missing",
                source="batfish",
                question_name="bgpPeerConfiguration",
                scope=DiagnosticScope(node=source, neighbor=neighbor_name),
                evidence={
                    "normalized_row": {
                        "direction": direction,
                        "neighbor_ip": neighbor_ip,
                        "batfish_policy": batfish_policy,
                        "batfish_policy_status": batfish_policy_status,
                        "config_policy": config_policy,
                    },
                    "policy_evidence_summary": summary,
                },
                message=f"No {direction}bound policy attachment could be resolved for {source}->{neighbor_name}",
                repair_intent=RepairIntent(
                    allowed_nodes=[source] if expected_attachment["policy_name"] else [],
                    allowed_sections=["bgp_neighbor", "route_map"] if expected_attachment["policy_name"] else [],
                    allowed_operations=["replace_line", "replace_block", "insert_after"] if expected_attachment["policy_name"] else [],
                    strategy="deterministic" if expected_attachment["policy_name"] else "manual_only",
                ),
            )

        resolution_source = "merged" if batfish_policy and config_policy else ("batfish" if batfish_policy else "config_fallback")
        confidence = "high" if batfish_policy and config_policy else "medium"
        return (
            ResolvedPolicyAttachment(
                node=source,
                neighbor=neighbor_name,
                neighbor_ip=neighbor_ip,
                direction=direction,
                policy_name=resolved_policy_name,
                resolution_source=resolution_source,
                confidence=confidence,
                candidate_config_anchors=anchors,
            ),
            None,
        )

    def _test_policy_semantics(
        self,
        source: str,
        attachment: ResolvedPolicyAttachment,
        witness: RouteWitness,
        batfish_query_service: BatfishQueryService | None,
        snapshot_context,
    ) -> dict[str, Any] | None:
        if batfish_query_service is None or snapshot_context is None:
            return None
        if snapshot_context.available_questions and "testRoutePolicies" not in set(snapshot_context.available_questions):
            return None
        try:
            rows = batfish_query_service.query_required(
                snapshot_context,
                "testRoutePolicies",
                nodes=source,
                policies=attachment.policy_name,
                direction=attachment.direction,
                inputRoutes=[self._witness_to_bgp_route(witness)],
            )
        except BatfishQueryError:
            return None
        if not rows:
            return None
        return rows[0]

    def _witness_to_bgp_route(self, witness: RouteWitness):
        if BgpRoute is None:
            return {
                "network": witness.prefix,
                "originatorIp": "0.0.0.0",
                "originType": "egp",
                "protocol": witness.protocol,
                "asPath": witness.as_path if isinstance(witness.as_path, list) else [],
                "communities": witness.communities,
                "localPreference": witness.local_preference or 0,
                "metric": witness.metric or 0,
                "nextHopIp": witness.next_hop_ip or None,
            }
        return BgpRoute(
            network=witness.prefix,
            originatorIp="0.0.0.0",
            originType="egp",
            protocol=witness.protocol,
            asPath=witness.as_path if isinstance(witness.as_path, list) else [],
            communities=witness.communities,
            localPreference=witness.local_preference or 0,
            metric=witness.metric or 0,
            nextHopIp=witness.next_hop_ip or None,
        )

    def _build_route_witness(self, row: dict[str, Any] | None, require_local_preference: bool) -> RouteWitness:
        if row is None:
            return RouteWitness(
                node="",
                prefix="",
                next_hop_ip="",
                protocol="",
                local_preference=None,
                metric=None,
                communities=[],
                as_path=[],
                trusted=False,
                missing_fields=["route"],
                raw_row={},
            )
        raw_row = row.get("raw_row", {}) if isinstance(row.get("raw_row"), dict) else {}
        prefix = str(row.get("prefix") or raw_row.get("Network") or raw_row.get("Prefix") or "")
        next_hop_ip = str(row.get("next_hop_ip") or raw_row.get("Next_Hop_IP") or raw_row.get("NextHopIp") or "")
        protocol = str(row.get("protocol") or raw_row.get("Protocol") or "").lower()
        local_preference = self._coerce_int(row.get("local_preference") or raw_row.get("Local_Pref") or raw_row.get("LocalPreference"))
        metric = self._coerce_int(row.get("metric") or raw_row.get("Metric") or raw_row.get("MED"))
        communities = self._normalize_sequence(raw_row.get("Communities") or raw_row.get("communities"))
        as_path = raw_row.get("AS_Path") or raw_row.get("As_Path") or raw_row.get("asPath") or []
        missing_fields = []
        if not prefix:
            missing_fields.append("prefix")
        if not next_hop_ip:
            missing_fields.append("next_hop_ip")
        if not protocol:
            missing_fields.append("protocol")
        if require_local_preference and local_preference is None:
            missing_fields.append("local_preference")
        return RouteWitness(
            node=str(row.get("node") or raw_row.get("Node") or ""),
            prefix=prefix,
            next_hop_ip=next_hop_ip,
            protocol=protocol,
            local_preference=local_preference,
            metric=metric,
            communities=communities,
            as_path=as_path,
            trusted=not missing_fields,
            missing_fields=missing_fields,
            raw_row=raw_row,
        )

    def _witness_unavailable_issue(
        self,
        diagnostic_id: str,
        source: str,
        neighbor: str,
        destination: str,
        witness: RouteWitness,
        attachment: ResolvedPolicyAttachment,
        reason: str = "trusted route witness unavailable",
    ) -> Diagnostic:
        return Diagnostic(
            diagnostic_id=diagnostic_id,
            stage_detected="global",
            code="global.policy.semantics.witness_unavailable",
            source="batfish",
            question_name="testRoutePolicies",
            scope=DiagnosticScope(node=source, neighbor=neighbor),
            evidence={
                "normalized_row": {
                    "destination": destination,
                    "missing_fields": witness.missing_fields,
                    "policy_name": attachment.policy_name,
                },
                "policy_evidence_summary": self._policy_summary(
                    source=source,
                    neighbor=neighbor,
                    attachment=attachment,
                    expected_assertion="prove the policy against a trusted BGP route witness",
                    actual_behavior=f"{reason}; missing fields: {', '.join(witness.missing_fields) if witness.missing_fields else 'unknown'}",
                ),
            },
            message=f"Could not prove policy semantics for preferred neighbor {neighbor}: {reason}",
            repair_intent=RepairIntent(strategy="manual_only"),
        )

    def _policy_diagnostic(
        self,
        diagnostic_id: str,
        code: str,
        source: str,
        neighbor: str,
        attachment: ResolvedPolicyAttachment,
        expected_assertion: str,
        actual_behavior: str,
        message: str,
        observed_result: dict[str, Any],
        repair_intent: RepairIntent,
    ) -> Diagnostic:
        return Diagnostic(
            diagnostic_id=diagnostic_id,
            stage_detected="global",
            code=code,
            source="batfish",
            question_name="testRoutePolicies",
            scope=DiagnosticScope(node=source, neighbor=neighbor),
            evidence={
                "normalized_row": {
                    "policy_name": attachment.policy_name,
                    "direction": attachment.direction,
                    "expected_assertion": expected_assertion,
                    "observed_result": observed_result,
                    "resolution_source": attachment.resolution_source,
                    "confidence": attachment.confidence,
                },
                "policy_evidence_summary": self._policy_summary(
                    source=source,
                    neighbor=neighbor,
                    attachment=attachment,
                    expected_assertion=expected_assertion,
                    actual_behavior=actual_behavior,
                ),
            },
            message=message,
            repair_intent=repair_intent,
        )

    def _policy_summary(
        self,
        source: str,
        neighbor: str,
        attachment: ResolvedPolicyAttachment,
        expected_assertion: str,
        actual_behavior: str,
    ) -> dict[str, Any]:
        return {
            "target_node": source,
            "target_neighbor": neighbor,
            "policy_name": attachment.policy_name,
            "direction": attachment.direction,
            "expected_change": expected_assertion,
            "actual_behavior": actual_behavior,
            "candidate_config_anchors": attachment.candidate_config_anchors,
        }

    def _candidate_rows_by_neighbor(
        self,
        source: str,
        topology_plan: TopologyPlan,
        candidate_rows: list[dict[str, Any]],
    ) -> dict[str, list[dict[str, Any]]]:
        grouped: dict[str, list[dict[str, Any]]] = {}
        for row in candidate_rows:
            neighbor_name = self._next_hop_neighbor_name(source, topology_plan, row)
            if not neighbor_name:
                continue
            grouped.setdefault(neighbor_name, []).append(row)
        for rows in grouped.values():
            rows.sort(key=self._route_sort_key, reverse=True)
        return grouped

    @staticmethod
    def _resolve_policy_from_batfish(
        bgp_peers: list[dict[str, Any]],
        source: str,
        neighbor_name: str,
        neighbor_ip: str,
        direction: str,
    ) -> tuple[str | None, str]:
        field_name = "import_policy" if direction == "in" else "export_policy"
        candidates: list[str] = []
        statuses: list[str] = []
        for row in bgp_peers:
            if str(row.get("node") or "") != source:
                continue
            if neighbor_ip and str(row.get("peer_ip") or "") == neighbor_ip:
                pass
            elif neighbor_name and str(row.get("neighbor") or "") == neighbor_name:
                pass
            else:
                continue
            policy_name, policy_status = GlobalIntentVerifier._sanitize_policy_name(row.get(field_name))
            if policy_name:
                candidates.append(policy_name)
                statuses.append(policy_status)
        unique = sorted(set(candidates))
        if len(unique) != 1:
            return None, "missing"
        status = "defined"
        if "undefined_reference" in statuses:
            status = "undefined_reference"
        return unique[0], status

    @staticmethod
    def _resolve_policy_from_config(config: str, neighbor_ip: str, direction: str) -> str | None:
        parsed = GlobalIntentVerifier._parse_bgp_policy_attachments(config)
        direct = parsed["neighbors"].get(neighbor_ip, {}).get(direction)
        if direct:
            return direct
        group_name = parsed["membership"].get(neighbor_ip)
        if group_name:
            return parsed["peer_groups"].get(group_name, {}).get(direction)
        return None

    @staticmethod
    def _parse_bgp_policy_attachments(config: str) -> dict[str, dict]:
        neighbors: dict[str, dict[str, str]] = {}
        peer_groups: dict[str, dict[str, str]] = {}
        membership: dict[str, str] = {}
        for raw_line in config.splitlines():
            line = raw_line.strip()
            match = re.match(r"^neighbor (\S+) route-map (\S+) (in|out)$", line)
            if match:
                target, policy_name, direction = match.groups()
                if GlobalIntentVerifier._looks_like_ip(target):
                    neighbors.setdefault(target, {})[direction] = policy_name
                else:
                    peer_groups.setdefault(target, {})[direction] = policy_name
                continue
            match = re.match(r"^neighbor (\S+) peer-group (\S+)$", line)
            if match and GlobalIntentVerifier._looks_like_ip(match.group(1)):
                membership[match.group(1)] = match.group(2)
        return {"neighbors": neighbors, "peer_groups": peer_groups, "membership": membership}

    @staticmethod
    def _candidate_config_anchors(config: str, neighbor_ip: str, policy_name: str, direction: str) -> list[str]:
        anchors: list[str] = []
        attachment = f"neighbor {neighbor_ip} route-map {policy_name} {direction}"
        if attachment.strip() in config:
            anchors.append(attachment)
        elif neighbor_ip:
            anchors.append(f"neighbor {neighbor_ip} route-map")
        if policy_name:
            for line in config.splitlines():
                stripped = line.strip()
                if stripped.startswith(f"route-map {policy_name} "):
                    anchors.append(stripped)
                    break
            policy_block = GlobalIntentVerifier._extract_route_map_block(config, policy_name)
            for pattern in ("set local-preference", "set metric", "match community", "set community", "match ip address prefix-list"):
                search_lines = policy_block.splitlines() if policy_block else config.splitlines()
                for line in search_lines:
                    stripped = line.strip()
                    if pattern in stripped:
                        anchors.append(stripped)
                        break
        deduped: list[str] = []
        for anchor in anchors:
            if anchor and anchor not in deduped:
                deduped.append(anchor)
        return deduped

    @staticmethod
    def _attachment_anchor_candidates(config: str, neighbor_ip: str, neighbor_remote_as: int | None) -> list[str]:
        anchors: list[str] = []
        for line in config.splitlines():
            stripped = line.strip()
            if stripped.startswith(f"neighbor {neighbor_ip} route-map "):
                anchors.append(stripped)
        if neighbor_ip and neighbor_remote_as is not None:
            remote_as_line = f"neighbor {neighbor_ip} remote-as {neighbor_remote_as}"
            if remote_as_line in config:
                anchors.append(remote_as_line)
        deduped: list[str] = []
        for anchor in anchors:
            if anchor and anchor not in deduped:
                deduped.append(anchor)
        return deduped

    @classmethod
    def _policy_definition_contract(cls, config: str, node: str, policy_name: str) -> tuple[str, list[str]]:
        if not policy_name:
            return "insert_after", cls._policy_definition_insert_anchors(config, node)
        existing_block = cls._extract_route_map_block(config, policy_name)
        if existing_block:
            first_line = existing_block.splitlines()[0].strip()
            return "replace_block", [first_line] if first_line else []
        return "insert_after", cls._policy_definition_insert_anchors(config, node)

    @classmethod
    def _policy_definition_insert_anchors(cls, config: str, node: str) -> list[str]:
        anchors: list[str] = []
        route_map_blocks = cls._extract_route_map_blocks(config)
        if route_map_blocks:
            anchors.append(route_map_blocks[-1])
        for line in config.splitlines():
            stripped = line.strip()
            if re.match(r"^ip community-list (?:standard|expanded )?\S+\b", stripped):
                anchors.append(stripped)
            elif re.match(r"^ip prefix-list \S+\b", stripped):
                anchors.append(stripped)
            elif re.match(r"^ip as-path access-list \S+\b", stripped):
                anchors.append(stripped)
        hostname_line = f"hostname {node}"
        if hostname_line in config:
            anchors.append(hostname_line)
        deduped: list[str] = []
        for anchor in anchors:
            if anchor and anchor not in deduped:
                deduped.append(anchor)
        return deduped

    @staticmethod
    def _extract_route_map_blocks(config: str) -> list[str]:
        if not config:
            return []
        return [
            match.group(0).strip()
            for match in re.finditer(
                r"(?ms)^route-map \S+ \S+ \d+\s*$[\s\S]*?(?=^route-map |\Z)",
                config,
                re.MULTILINE,
            )
        ]

    @staticmethod
    def _route_map_set_local_preference(config: str, policy_name: str) -> int | None:
        policy_block = GlobalIntentVerifier._extract_route_map_block(config, policy_name)
        if not policy_block:
            return None
        local_pref_match = re.search(r"^\s*set local-preference (\d+)\s*$", policy_block, re.MULTILINE)
        if not local_pref_match:
            return None
        return int(local_pref_match.group(1))

    @staticmethod
    def _route_output_local_preference(policy_result: dict[str, Any]) -> int | None:
        output_route = policy_result.get("Output_Route") or policy_result.get("output_route")
        if output_route is None:
            return None
        if isinstance(output_route, dict):
            return GlobalIntentVerifier._coerce_int(
                output_route.get("localPreference") or output_route.get("Local_Pref") or output_route.get("local_preference")
            )
        for attr_name in ("localPreference", "local_preference", "Local_Pref"):
            if hasattr(output_route, attr_name):
                return GlobalIntentVerifier._coerce_int(getattr(output_route, attr_name))
        return None

    @staticmethod
    def _witness_summary(witness: RouteWitness) -> dict[str, Any]:
        return {
            "node": witness.node,
            "prefix": witness.prefix,
            "next_hop_ip": witness.next_hop_ip,
            "protocol": witness.protocol,
            "local_preference": witness.local_preference,
            "metric": witness.metric,
            "missing_fields": witness.missing_fields,
        }

    @staticmethod
    def _neighbor_ip(topology_plan: TopologyPlan, source: str, neighbor_name: str) -> str | None:
        for neighbor in topology_plan.bgp_neighbors.get(source, []):
            if neighbor.neighbor == neighbor_name:
                return neighbor.neighbor_ip
        return None

    @classmethod
    def _configured_or_topology_neighbor_ip(
        cls,
        configs: dict[str, str],
        topology_plan: TopologyPlan,
        source: str,
        neighbor_name: str,
    ) -> tuple[str, str, str, str]:
        topology_neighbor_ip = cls._neighbor_ip(topology_plan, source, neighbor_name) or ""
        source_config = configs.get(source, "")
        configured_neighbors = cls._config_bgp_neighbor_remote_as(source_config)
        if topology_neighbor_ip and topology_neighbor_ip in configured_neighbors:
            return topology_neighbor_ip, topology_neighbor_ip, "configured_topology_neighbor", topology_neighbor_ip

        downstream_config = configs.get(neighbor_name, "")
        downstream_as = topology_plan.as_map.get(neighbor_name)
        configured_same_as = {
            peer_ip
            for peer_ip, remote_as in configured_neighbors.items()
            if downstream_as is None or remote_as == downstream_as
        }
        router_id = cls._config_bgp_router_id(downstream_config)
        configured_peer_ip = ""
        configured_peer_resolution = ""
        if router_id and router_id in configured_same_as:
            configured_peer_ip = router_id
            configured_peer_resolution = "configured_router_id_neighbor"

        if not configured_peer_ip:
            for loopback_ip in sorted(cls._topology_loopback_ips(topology_plan, neighbor_name)):
                if loopback_ip in configured_same_as:
                    configured_peer_ip = loopback_ip
                    configured_peer_resolution = "configured_loopback_neighbor"
                    break

        reverse_topology_ip = cls._neighbor_ip(topology_plan, neighbor_name, source) or ""
        reverse_configured_neighbors = cls._config_bgp_neighbor_remote_as(downstream_config)
        if (
            configured_peer_ip
            and topology_neighbor_ip
            and topology_neighbor_ip not in configured_neighbors
            and reverse_topology_ip in reverse_configured_neighbors
        ):
            return topology_neighbor_ip, topology_neighbor_ip, "topology_neighbor_reciprocal_peer_alignment", configured_peer_ip

        if configured_peer_ip:
            return configured_peer_ip, topology_neighbor_ip, configured_peer_resolution, configured_peer_ip

        return topology_neighbor_ip, topology_neighbor_ip, "topology_neighbor", ""

    @staticmethod
    def _neighbor_remote_as(topology_plan: TopologyPlan, source: str, neighbor_name: str) -> int | None:
        for neighbor in topology_plan.bgp_neighbors.get(source, []):
            if neighbor.neighbor == neighbor_name:
                return neighbor.remote_as
        return None

    @staticmethod
    def _config_bgp_neighbor_remote_as(config_text: str) -> dict[str, int]:
        neighbors: dict[str, int] = {}
        for match in re.finditer(r"(?im)^\s*neighbor\s+(\S+)\s+remote-as\s+(\d+)\s*$", config_text or ""):
            neighbors[match.group(1).strip()] = int(match.group(2))
        return neighbors

    @staticmethod
    def _config_has_ipv4_address_family(config_text: str) -> bool:
        return re.search(r"(?im)^\s*address-family\s+ipv4(?:\s+unicast)?\s*$", config_text or "") is not None

    @staticmethod
    def _topology_loopback_ips(topology_plan: TopologyPlan, node: str) -> set[str]:
        loopbacks: set[str] = set()
        for interface_name, cidr in topology_plan.interfaces.get(node, {}).items():
            normalized = interface_name.lower().replace(" ", "")
            if not (normalized.startswith("lo") or normalized.startswith("loopback")):
                continue
            ip = str(cidr).split("/", 1)[0].strip()
            if ip:
                loopbacks.add(ip)
        return loopbacks

    @staticmethod
    def _resolve_received_from_peer(
        topology_plan: TopologyPlan,
        receiving_node: str,
        received_from_ip: str,
    ) -> tuple[str | None, str | None]:
        if not receiving_node or not received_from_ip:
            return None, None
        source_node = None
        for neighbor in topology_plan.bgp_neighbors.get(receiving_node, []):
            if neighbor.neighbor_ip == received_from_ip:
                source_node = neighbor.neighbor
                break
        if not source_node:
            return None, None
        outbound_neighbor_ip = None
        for neighbor in topology_plan.bgp_neighbors.get(source_node, []):
            if neighbor.neighbor == receiving_node:
                outbound_neighbor_ip = neighbor.neighbor_ip
                break
        return source_node, outbound_neighbor_ip

    @staticmethod
    def _resolve_no_transit_inbound_target(
        topology_plan: TopologyPlan,
        violations: list[dict[str, Any]],
        forbidden_as: int,
    ) -> tuple[str | None, str | None]:
        targets: set[tuple[str, str]] = set()
        for row in violations:
            node = str(row.get("node") or "")
            received_from_ip = str(row.get("received_from_ip") or row.get("next_hop_ip") or "")
            if not node or not received_from_ip:
                return None, None
            candidates = [
                neighbor
                for neighbor in topology_plan.bgp_neighbors.get(node, [])
                if neighbor.neighbor_ip == received_from_ip and neighbor.remote_as == forbidden_as
            ]
            if len(candidates) != 1:
                return None, None
            targets.add((node, candidates[0].neighbor_ip))
        if len(targets) != 1:
            return None, None
        return next(iter(targets))

    @staticmethod
    def _is_valid_prefix(prefix: str) -> bool:
        try:
            ipaddress.ip_network(str(prefix), strict=False)
        except ValueError:
            return False
        return True

    @staticmethod
    def _is_standard_community(community: str) -> bool:
        return re.fullmatch(r"\d+:\d+", str(community).strip()) is not None

    @staticmethod
    def _neighbor_as_for_ip(topology_plan: TopologyPlan, node: str, neighbor_ip: str) -> int | None:
        if not node or not neighbor_ip:
            return None
        for neighbor in topology_plan.bgp_neighbors.get(node, []):
            if neighbor.neighbor_ip == neighbor_ip:
                return neighbor.remote_as
        return None

    def _manual_property_issue(
        self,
        index: int,
        slug: str,
        code: str,
        node: str,
        message: str,
        details: dict[str, Any],
    ) -> Diagnostic:
        return Diagnostic(
            diagnostic_id=f"global-batfish-{slug}-{index}-{node}",
            stage_detected="global",
            code=code,
            source="batfish",
            question_name="routes_or_bgp_rib",
            scope=DiagnosticScope(node=node),
            evidence={"property_details": details},
            details=details,
            message=message,
            repair_intent=RepairIntent(strategy="manual_only"),
        )

    @staticmethod
    def _matching_route_rows(batfish_facts: BatfishFactBundle, node: str, prefix: str) -> list[dict[str, Any]]:
        return GlobalIntentVerifier._matching_route_rows_from(batfish_facts.routes_or_bgp_rib, node, prefix)

    @staticmethod
    def _path_preference_candidate_rows(
        batfish_facts: BatfishFactBundle,
        node: str,
        prefix: str,
    ) -> list[dict[str, Any]]:
        all_rows = GlobalIntentVerifier._matching_route_rows_from(batfish_facts.all_bgp_routes, node, prefix)
        if all_rows:
            return all_rows
        return GlobalIntentVerifier._matching_route_rows(batfish_facts, node, prefix)

    @staticmethod
    def _matching_local_preference_route_rows(
        batfish_facts: BatfishFactBundle,
        node: str,
        prefix: str,
    ) -> list[dict[str, Any]]:
        all_rows = GlobalIntentVerifier._matching_route_rows_from(batfish_facts.all_bgp_routes, node, prefix)
        if all_rows:
            return all_rows
        return GlobalIntentVerifier._matching_route_rows(batfish_facts, node, prefix)

    @staticmethod
    def _local_preference_visibility_rows(batfish_facts: BatfishFactBundle) -> list[dict[str, Any]]:
        return batfish_facts.all_bgp_routes or batfish_facts.routes_or_bgp_rib

    @staticmethod
    def _matching_route_rows_from(rows: list[dict[str, Any]], node: str, prefix: str) -> list[dict[str, Any]]:
        return [
            row
            for row in rows
            if str(row.get("node") or "") == node
            and str(row.get("prefix") or "") == prefix
            and row.get("resolution_status") != "unresolved"
        ]

    def _best_route_row(self, batfish_facts: BatfishFactBundle, node: str, prefix: str) -> dict[str, Any] | None:
        rows = self._matching_route_rows(batfish_facts, node, prefix)
        return next((row for row in rows if bool(row.get("is_best", True))), rows[0] if rows else None)

    @staticmethod
    def _select_best_route(rows: list[dict[str, Any]]) -> dict[str, Any] | None:
        return next((row for row in rows if bool(row.get("is_best", True))), rows[0] if rows else None)

    @classmethod
    def _best_path_preference_candidate(
        cls,
        rows: list[dict[str, Any]],
        topology_plan: TopologyPlan,
        node: str,
        egress_node: str,
        configs: dict[str, str] | None = None,
    ) -> dict[str, Any] | None:
        candidates = [
            row for row in rows
            if cls._path_preference_route_egress_node(row, topology_plan, node, configs or {}) == egress_node
        ]
        return cls._select_best_route(candidates)

    @staticmethod
    def _row_communities(row: dict[str, Any]) -> list[str]:
        raw = row.get("raw_row", {}) if isinstance(row.get("raw_row"), dict) else {}
        value = row.get("communities") or raw.get("Communities") or raw.get("communities") or []
        if isinstance(value, str):
            return [item.strip() for item in re.split(r"[,\s]+", value) if item.strip()]
        if isinstance(value, (list, tuple, set)):
            return [str(item) for item in value]
        return [str(value)] if value else []

    @staticmethod
    def _row_as_path_numbers(row: dict[str, Any]) -> list[int]:
        raw = row.get("raw_row", {}) if isinstance(row.get("raw_row"), dict) else {}
        value = row.get("as_path") or raw.get("AS_Path") or raw.get("As_Path") or raw.get("asPath") or []
        if isinstance(value, str):
            tokens = re.findall(r"\d+", value)
        elif isinstance(value, (list, tuple)):
            tokens = re.findall(r"\d+", " ".join(str(item) for item in value))
        else:
            tokens = re.findall(r"\d+", str(value))
        return [int(token) for token in tokens]

    @staticmethod
    def _json_safe_row(row: dict[str, Any] | None) -> dict[str, Any]:
        if not row:
            return {}
        return {key: value for key, value in row.items() if key != "raw_row"}

    def _json_safe_rows(self, rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        return [self._json_safe_row(row) for row in rows]

    @staticmethod
    def _route_next_hop_node(row: dict[str, Any] | None, topology_plan: TopologyPlan) -> str:
        if not row:
            return ""
        node = str(row.get("node") or "")
        if not node:
            return ""
        candidate_ips = []
        for value in (row.get("next_hop_ip"), row.get("received_from_ip")):
            text = str(value or "").strip()
            if text and text not in candidate_ips:
                candidate_ips.append(text)
        for candidate_ip in candidate_ips:
            for neighbor in topology_plan.bgp_neighbors.get(node, []):
                if neighbor.neighbor_ip == candidate_ip:
                    return neighbor.neighbor
            for owner, neighbors in topology_plan.bgp_neighbors.items():
                for neighbor in neighbors:
                    if neighbor.local_ip == candidate_ip:
                        return owner
        return ""

    @classmethod
    def _path_preference_route_egress_node(
        cls,
        row: dict[str, Any] | None,
        topology_plan: TopologyPlan,
        node: str,
        configs: dict[str, str] | None = None,
    ) -> str:
        """For egress preference, prefer the AS-internal BGP peer over raw next-hop.

        Batfish can preserve an external eBGP next-hop on iBGP-learned routes.
        The path preference intent names the local egress router, so the
        received-from internal peer is the stronger signal when it matches the
        node's topology neighbors.
        """
        if not row:
            return ""
        originator_id = cls._row_originator_id(row)
        if originator_id and configs:
            local_as = topology_plan.as_map.get(node)
            for candidate_node, config_text in configs.items():
                if local_as is not None and topology_plan.as_map.get(candidate_node) != local_as:
                    continue
                if cls._config_bgp_router_id(config_text) == originator_id:
                    return candidate_node
        for value in (row.get("received_from_ip"), row.get("next_hop_ip")):
            candidate_ip = str(value or "").strip()
            if not candidate_ip:
                continue
            for neighbor in topology_plan.bgp_neighbors.get(node, []):
                if neighbor.neighbor_ip == candidate_ip:
                    return neighbor.neighbor
        return cls._route_next_hop_node(row, topology_plan)

    @classmethod
    def _path_preference_neighbor_ip(
        cls,
        row: dict[str, Any] | None,
        topology_plan: TopologyPlan,
        node: str,
        fallback_neighbor: str,
    ) -> str:
        for value in ((row or {}).get("received_from_ip"), (row or {}).get("next_hop_ip")):
            candidate_ip = str(value or "").strip()
            if not candidate_ip:
                continue
            for neighbor in topology_plan.bgp_neighbors.get(node, []):
                if neighbor.neighbor_ip == candidate_ip:
                    return candidate_ip
        direct = cls._neighbor_ip(topology_plan, node, fallback_neighbor)
        if direct:
            return direct
        asn = topology_plan.as_map.get(node)
        internal_path = cls._ibgp_shortest_path(topology_plan, asn, node, fallback_neighbor)
        if len(internal_path) > 1:
            return cls._neighbor_ip(topology_plan, node, internal_path[1]) or ""
        return ""

    @classmethod
    def _path_preference_external_peer_nodes(
        cls,
        topology_plan: TopologyPlan,
        egress_node: str,
    ) -> list[str]:
        egress_as = topology_plan.as_map.get(egress_node)
        if egress_as is None:
            return []
        peers: list[str] = []
        for neighbor in topology_plan.bgp_neighbors.get(egress_node, []):
            if neighbor.remote_as != int(egress_as) and neighbor.neighbor not in peers:
                peers.append(neighbor.neighbor)
        return peers

    @classmethod
    def _prefix_route_nodes(
        cls,
        batfish_facts: BatfishFactBundle,
        topology_plan: TopologyPlan,
        prefix: str,
    ) -> list[str]:
        rows = batfish_facts.all_bgp_routes or batfish_facts.routes_or_bgp_rib
        nodes: list[str] = []
        for row in rows:
            node = str(row.get("node") or "")
            if not node or node in nodes:
                continue
            if str(row.get("prefix") or "") != prefix or row.get("resolution_status") == "unresolved":
                continue
            if node in topology_plan.as_map:
                nodes.append(node)
        return nodes

    @classmethod
    def _path_preference_neighbor_policy_context(
        cls,
        config_text: str,
        topology_plan: TopologyPlan,
        node: str,
    ) -> list[dict[str, Any]]:
        context: list[dict[str, Any]] = []
        for neighbor in topology_plan.bgp_neighbors.get(node, []):
            inbound_route_map = cls._find_neighbor_route_map(config_text, neighbor.neighbor_ip, "in")
            outbound_route_map = cls._find_neighbor_route_map(config_text, neighbor.neighbor_ip, "out")
            context.append({
                "neighbor_node": neighbor.neighbor,
                "neighbor_ip": neighbor.neighbor_ip,
                "remote_as": neighbor.remote_as,
                "inbound_route_map": inbound_route_map,
                "outbound_route_map": outbound_route_map,
                "inbound_route_map_block": cls._extract_route_map_block(config_text, inbound_route_map),
                "outbound_route_map_block": cls._extract_route_map_block(config_text, outbound_route_map),
            })
        return context

    @classmethod
    def _local_preference_route_egress_node(
        cls,
        row: dict[str, Any] | None,
        topology_plan: TopologyPlan,
        configs: dict[str, str],
    ) -> str:
        """Infer the AS-internal ingress/egress router for a local-pref route.

        iBGP routes often arrive through a route-reflector or another internal
        hop. For local-preference intent the meaningful node is the router that
        introduced the route into the AS, not necessarily the immediate
        received-from peer.
        """
        if not row:
            return ""
        originator_id = cls._row_originator_id(row)
        if originator_id:
            for node, config_text in configs.items():
                if cls._config_bgp_router_id(config_text) == originator_id:
                    return node
        return cls._route_next_hop_node(row, topology_plan)

    @classmethod
    def _local_preference_route_matches(
        cls,
        row: dict[str, Any],
        egress_node: str,
        via_as: int | None,
        topology_plan: TopologyPlan,
        configs: dict[str, str],
    ) -> bool:
        as_path = cls._row_as_path_numbers(row)
        via_matches = via_as is None or (bool(as_path) and as_path[0] == int(via_as))
        if not egress_node:
            return bool(via_as is not None and as_path and via_matches)
        row_node = str(row.get("node") or "")
        if row_node == egress_node:
            if as_path:
                return via_matches
            return via_matches and cls._local_preference_route_originated_by_node(row, egress_node, configs)
        if cls._local_preference_route_egress_node(row, topology_plan, configs) == egress_node:
            return via_matches
        if cls._route_next_hop_node(row, topology_plan) == egress_node:
            return via_matches
        return False

    @staticmethod
    def _local_preference_external_border_nodes(
        topology_plan: TopologyPlan,
        egress_node: str,
        via_as: int | None,
    ) -> list[str]:
        if via_as is None:
            return []
        candidates: list[str] = []
        for neighbor in topology_plan.bgp_neighbors.get(egress_node, []):
            remote_as = neighbor.remote_as
            if remote_as is None and neighbor.neighbor:
                remote_as = topology_plan.as_map.get(neighbor.neighbor)
            if remote_as is not None and int(remote_as) == int(via_as) and neighbor.neighbor:
                candidates.append(neighbor.neighbor)
        return list(dict.fromkeys(candidates))

    @classmethod
    def _best_local_preference_candidate(
        cls,
        rows: list[dict[str, Any]],
        egress_node: str,
        via_as: int | None,
        topology_plan: TopologyPlan,
        configs: dict[str, str],
    ) -> dict[str, Any] | None:
        candidates = [
            row for row in rows
            if cls._local_preference_route_matches(row, egress_node, via_as, topology_plan, configs)
        ]
        if not candidates:
            return None
        candidates.sort(
            key=lambda row: (
                cls._coerce_int(row.get("local_preference")) if cls._coerce_int(row.get("local_preference")) is not None else -1,
                1 if bool(row.get("is_best", False)) else 0,
            ),
            reverse=True,
        )
        return candidates[0]

    @classmethod
    def _local_preference_candidate_neighbor_ip(
        cls,
        row: dict[str, Any] | None,
        topology_plan: TopologyPlan,
        node: str,
        fallback_neighbor: str,
    ) -> str:
        topology_neighbor_ips = {
            neighbor.neighbor_ip
            for neighbor in topology_plan.bgp_neighbors.get(node, [])
            if neighbor.neighbor_ip
        }
        for value in ((row or {}).get("received_from_ip"), (row or {}).get("next_hop_ip")):
            candidate = str(value or "").strip()
            if candidate in topology_neighbor_ips:
                return candidate
        return cls._neighbor_ip(topology_plan, node, fallback_neighbor) or ""

    @classmethod
    def _local_preference_route_originated_by_node(
        cls,
        row: dict[str, Any],
        node: str,
        configs: dict[str, str],
    ) -> bool:
        originator_id = cls._row_originator_id(row)
        router_id = cls._config_bgp_router_id(configs.get(node, ""))
        if originator_id and router_id:
            return originator_id == router_id
        received_from = str(row.get("received_from_ip") or "").strip()
        next_hop = str(row.get("next_hop_ip") or "").strip()
        return received_from in {"", "0.0.0.0"} or next_hop.startswith("AUTO/")

    @classmethod
    def _local_preference_nodes_with_via_route(
        cls,
        rows: list[dict[str, Any]],
        topology_plan: TopologyPlan,
        configs: dict[str, str],
        asn: int | None,
        prefix: str,
        via_as: int | None,
    ) -> list[str]:
        nodes: list[str] = []
        for row in rows:
            node = str(row.get("node") or "")
            if not node or node in nodes:
                continue
            if asn is not None and topology_plan.as_map.get(node) != int(asn):
                continue
            if str(row.get("prefix") or "") != prefix or row.get("resolution_status") == "unresolved":
                continue
            if cls._local_preference_route_matches(row, "", via_as, topology_plan, configs):
                nodes.append(node)
        return nodes

    @classmethod
    def _local_preference_prefix_nodes_in_as(
        cls,
        rows: list[dict[str, Any]],
        topology_plan: TopologyPlan,
        prefix: str,
        asn: int | None,
        forbidden_as_in_path: int | None = None,
    ) -> list[str]:
        nodes: list[str] = []
        for row in rows:
            node = str(row.get("node") or "")
            if not node or node in nodes:
                continue
            if asn is not None and topology_plan.as_map.get(node) != int(asn):
                continue
            if str(row.get("prefix") or "") != prefix or row.get("resolution_status") == "unresolved":
                continue
            if forbidden_as_in_path is not None and cls._route_as_path_contains_as(row, int(forbidden_as_in_path)):
                continue
            if str(row.get("protocol") or "").lower() in {"bgp", "ibgp", "aggregatebgp", "connectedbgp"}:
                nodes.append(node)
        return nodes

    @classmethod
    def _local_preference_preferred_via_reachability_diagnosis(
        cls,
        rows: list[dict[str, Any]],
        topology_plan: TopologyPlan,
        configs: dict[str, str],
        prefix: str,
        target_as: int | None,
        prefer_via: int | None,
        prefer_egress: str,
    ) -> dict[str, Any]:
        if target_as is None or prefer_via is None:
            return {}
        target_as_int = int(target_as)
        prefer_via_int = int(prefer_via)
        route_nodes_by_as: dict[int, list[str]] = {}
        for row in rows:
            node = str(row.get("node") or "")
            if not node or str(row.get("prefix") or "") != prefix or row.get("resolution_status") == "unresolved":
                continue
            if cls._route_as_path_contains_as(row, target_as_int):
                continue
            asn = topology_plan.as_map.get(node)
            if asn is None:
                continue
            route_nodes_by_as.setdefault(int(asn), [])
            if node not in route_nodes_by_as[int(asn)]:
                route_nodes_by_as[int(asn)].append(node)

        origin_asns = cls._locally_originated_asns(rows, topology_plan, configs, prefix)
        origin_asns = [
            asn for asn in origin_asns
            if asn not in {target_as_int, prefer_via_int}
        ]
        for origin_as in origin_asns:
            path = cls._as_shortest_path(topology_plan, origin_as, prefer_via_int, avoid_as={target_as_int})
            if len(path) < 2:
                continue
            diagnosis = cls._diagnose_as_path_route_gap(
                rows=rows,
                topology_plan=topology_plan,
                configs=configs,
                prefix=prefix,
                as_path=path,
                route_nodes_by_as=route_nodes_by_as,
                stage_prefix="preferred_via",
            )
            if diagnosis:
                diagnosis["origin_as"] = origin_as
                diagnosis["preferred_via_as_path"] = path
                return diagnosis

        via_to_target_path = cls._as_shortest_path(topology_plan, prefer_via_int, target_as_int)
        if len(via_to_target_path) >= 2:
            diagnosis = cls._diagnose_as_path_route_gap(
                rows=rows,
                topology_plan=topology_plan,
                configs=configs,
                prefix=prefix,
                as_path=via_to_target_path,
                route_nodes_by_as=route_nodes_by_as,
                stage_prefix="preferred_via",
                final_target_node=prefer_egress,
            )
            if diagnosis:
                diagnosis["preferred_via_to_target_as_path"] = via_to_target_path
                return diagnosis
        return {}

    @classmethod
    def _diagnose_as_path_route_gap(
        cls,
        rows: list[dict[str, Any]],
        topology_plan: TopologyPlan,
        configs: dict[str, str],
        prefix: str,
        as_path: list[int],
        route_nodes_by_as: dict[int, list[str]],
        stage_prefix: str,
        final_target_node: str = "",
    ) -> dict[str, Any]:
        for index, asn in enumerate(as_path[:-1]):
            next_as = as_path[index + 1]
            route_nodes = route_nodes_by_as.get(int(asn), [])
            if not route_nodes:
                continue
            edges = cls._external_bgp_edges_between_as(topology_plan, configs, int(asn), int(next_as), prefix)
            if not edges:
                continue
            route_border_edges = [edge for edge in edges if edge.get("source_node") in route_nodes]
            if not route_border_edges:
                border_nodes = [str(edge.get("source_node") or "") for edge in edges if edge.get("source_node")]
                route_node, border_node, neighbor_ip = cls._internal_visibility_target(
                    topology_plan, int(asn), route_nodes, border_nodes
                )
                if not route_node or not border_node:
                    continue
                if final_target_node and index == 0:
                    stage = "via_internal_visibility_missing"
                elif index == 0:
                    stage = "preferred_via_origin_internal_visibility_missing"
                else:
                    stage = "preferred_via_transit_internal_visibility_missing"
                return {
                    "stage": stage,
                    "block_reason": "route_present_in_as_but_absent_on_next_as_border",
                    "block_as": asn,
                    "next_as": next_as,
                    "route_nodes": route_nodes,
                    "border_nodes": border_nodes,
                    "target_node": route_node,
                    "target_border_node": border_node,
                    "target_neighbor_ip": neighbor_ip,
                    "candidate_repair_nodes": list(dict.fromkeys(route_nodes + border_nodes)),
                    "direction": "out",
                    "repair_guidance": (
                        "The preferred-via route exists inside an AS on the AS-level path, but it is absent "
                        "from the border router toward the next AS. Repair internal iBGP propagation from "
                        "target_node toward target_border_node using the evidenced target_neighbor_ip. Do not "
                        "originate the prefix again and do not change local-preference while the route is absent."
                    ),
                }
            next_route_nodes = route_nodes_by_as.get(int(next_as), [])
            if next_route_nodes:
                continue
            edge = route_border_edges[0]
            target_node = str(edge.get("source_node") or "")
            if final_target_node and int(next_as) == topology_plan.as_map.get(final_target_node):
                target_node = str(edge.get("source_node") or target_node)
            return {
                "stage": "preferred_via_as_edge_export_missing",
                "block_reason": "route_present_on_border_but_absent_in_next_as",
                "block_as": asn,
                "next_as": next_as,
                "target_node": target_node,
                "target_neighbor_ip": str(edge.get("outbound_neighbor_ip") or ""),
                "candidate_repair_nodes": list(dict.fromkeys([
                    str(edge.get("source_node") or ""),
                    str(edge.get("neighbor_node") or ""),
                ])),
                "direction": "out",
                "preferred_via_edge": edge,
                "repair_guidance": (
                    "The preferred-via route is present on the border toward the next AS, but absent after "
                    "that eBGP edge. Repair only the evidenced export/import edge; do not add a network "
                    "statement or static route for this prefix."
                ),
            }
        return {}

    @classmethod
    def _internal_visibility_target(
        cls,
        topology_plan: TopologyPlan,
        asn: int,
        route_nodes: list[str],
        border_nodes: list[str],
    ) -> tuple[str, str, str]:
        best: tuple[int, str, str, str] | None = None
        for route_node in route_nodes:
            for border_node in border_nodes:
                path = cls._ibgp_shortest_path(topology_plan, asn, route_node, border_node)
                if len(path) >= 2:
                    candidate = (len(path), route_node, border_node, cls._neighbor_ip(topology_plan, route_node, path[1]) or "")
                    if best is None or candidate < best:
                        best = candidate
        if best is not None:
            _, route_node, border_node, neighbor_ip = best
            return route_node, border_node, neighbor_ip
        return "", "", ""

    @classmethod
    def _external_bgp_edges_between_as(
        cls,
        topology_plan: TopologyPlan,
        configs: dict[str, str],
        source_as: int,
        target_as: int,
        prefix: str,
    ) -> list[dict[str, Any]]:
        edges: list[dict[str, Any]] = []
        for source_node, neighbors in topology_plan.bgp_neighbors.items():
            if topology_plan.as_map.get(source_node) != int(source_as):
                continue
            source_config = configs.get(source_node, "")
            for neighbor in neighbors:
                if int(neighbor.remote_as) != int(target_as):
                    continue
                target_node = neighbor.neighbor
                target_config = configs.get(target_node, "")
                inbound_neighbor_ip = cls._neighbor_ip(topology_plan, target_node, source_node) or ""
                outbound_route_map = cls._find_neighbor_route_map(source_config, neighbor.neighbor_ip, "out")
                inbound_route_map = cls._find_neighbor_route_map(target_config, inbound_neighbor_ip, "in")
                edges.append({
                    "source_node": source_node,
                    "source_as": source_as,
                    "neighbor_node": target_node,
                    "neighbor_as": target_as,
                    "prefix": prefix,
                    "outbound_neighbor_ip": neighbor.neighbor_ip,
                    "inbound_neighbor_ip": inbound_neighbor_ip,
                    "outbound_route_map": outbound_route_map,
                    "inbound_route_map": inbound_route_map,
                    "outbound_route_map_block": cls._extract_route_map_block(source_config, outbound_route_map),
                    "inbound_route_map_block": cls._extract_route_map_block(target_config, inbound_route_map),
                })
        return edges

    @classmethod
    def _locally_originated_asns(
        cls,
        rows: list[dict[str, Any]],
        topology_plan: TopologyPlan,
        configs: dict[str, str],
        prefix: str,
    ) -> list[int]:
        asns: list[int] = []
        for row in rows:
            node = str(row.get("node") or "")
            if not node or str(row.get("prefix") or "") != prefix or row.get("resolution_status") == "unresolved":
                continue
            if not cls._local_preference_route_originated_by_node(row, node, configs):
                continue
            asn = topology_plan.as_map.get(node)
            if asn is not None and int(asn) not in asns:
                asns.append(int(asn))
        if asns:
            return asns
        for node, config_text in configs.items():
            if not (
                cls._config_has_bgp_network_for_prefix(config_text, prefix)
                and cls._config_has_local_route_for_prefix(config_text, prefix)
            ):
                continue
            asn = topology_plan.as_map.get(node)
            if asn is not None and int(asn) not in asns:
                asns.append(int(asn))
        return sorted(asns)

    @staticmethod
    def _as_shortest_path(
        topology_plan: TopologyPlan,
        start_as: int,
        end_as: int,
        avoid_as: set[int] | None = None,
    ) -> list[int]:
        if int(start_as) == int(end_as):
            return [int(start_as)]
        avoided = {int(asn) for asn in (avoid_as or set()) if int(asn) not in {int(start_as), int(end_as)}}
        graph: dict[int, set[int]] = {}
        for node, neighbors in topology_plan.bgp_neighbors.items():
            source_as = topology_plan.as_map.get(node)
            if source_as is None or int(source_as) in avoided:
                continue
            graph.setdefault(int(source_as), set())
            for neighbor in neighbors:
                if int(neighbor.remote_as) in avoided:
                    continue
                graph[int(source_as)].add(int(neighbor.remote_as))
        queue = [int(start_as)]
        visited = {int(start_as)}
        parent: dict[int, int] = {}
        while queue:
            current = queue.pop(0)
            if current == int(end_as):
                path = [int(end_as)]
                while path[-1] != int(start_as):
                    path.append(parent[path[-1]])
                path.reverse()
                return path
            for neighbor_as in sorted(graph.get(current, set())):
                if neighbor_as in visited:
                    continue
                visited.add(neighbor_as)
                parent[neighbor_as] = current
                queue.append(neighbor_as)
        return []

    @classmethod
    def _local_preference_transit_policy_target(
        cls,
        rows: list[dict[str, Any]],
        topology_plan: TopologyPlan,
        configs: dict[str, str],
        asn: int | None,
        prefix: str,
        prefer_egress: str,
        over_egress: str,
        prefer_via: int | None,
        over_via: int | None,
        at_node: str,
    ) -> dict[str, Any]:
        path = cls._ibgp_shortest_path(topology_plan, asn, prefer_egress, at_node)
        if len(path) < 2:
            return {}
        for node in path[1:-1]:
            node_rows = cls._matching_route_rows_from(rows, node, prefix)
            preferred = cls._best_local_preference_candidate(node_rows, prefer_egress, prefer_via, topology_plan, configs)
            over = cls._best_local_preference_candidate(node_rows, over_egress, over_via, topology_plan, configs)
            preferred_lp = cls._coerce_int((preferred or {}).get("local_preference"))
            over_lp = cls._coerce_int((over or {}).get("local_preference"))
            if preferred is None or over is None or preferred_lp is None or over_lp is None:
                continue
            if preferred_lp > over_lp:
                continue
            neighbor_ip = cls._local_preference_candidate_neighbor_ip(preferred, topology_plan, node, prefer_egress)
            over_neighbor_ip = cls._local_preference_candidate_neighbor_ip(over, topology_plan, node, over_egress)
            target_route_map_name = cls._config_neighbor_route_map_name(configs.get(node, ""), neighbor_ip, "in")
            over_route_map_name = cls._config_neighbor_route_map_name(configs.get(node, ""), over_neighbor_ip, "in")
            set_local_preference = max(preferred_lp, over_lp) + 100
            return {
                "target_node": node,
                "target_neighbor_ip": neighbor_ip,
                "over_neighbor_ip": over_neighbor_ip,
                "target_neighbor_has_route_map": bool(target_route_map_name),
                "over_neighbor_has_route_map": bool(over_route_map_name),
                "target_route_map_name": target_route_map_name,
                "over_route_map_name": over_route_map_name,
                "shared_route_map_with_over_neighbor": bool(target_route_map_name and target_route_map_name == over_route_map_name),
                "preferred_route": cls._json_safe_row(preferred),
                "over_route": cls._json_safe_row(over),
                "preferred_local_preference": preferred_lp,
                "over_local_preference": over_lp,
                "set_local_preference": set_local_preference,
                "propagation_path": path,
            }
        return {}

    @classmethod
    def _local_preference_preferred_via_border_policy_target(
        cls,
        rows: list[dict[str, Any]],
        topology_plan: TopologyPlan,
        configs: dict[str, str],
        prefix: str,
        target_as: int | None,
        border_nodes: list[str],
    ) -> dict[str, Any]:
        if target_as is None:
            return {}
        for node in border_nodes:
            node_rows = cls._matching_route_rows_from(rows, node, prefix)
            if not node_rows:
                continue
            best_rows = [row for row in node_rows if bool(row.get("is_best", False))]
            best_route = best_rows[0] if best_rows else max(
                node_rows,
                key=lambda row: cls._coerce_int(row.get("local_preference")) or 0,
            )
            if not cls._route_as_path_contains_as(best_route, int(target_as)):
                continue
            usable_rows = [
                row for row in node_rows
                if not cls._route_as_path_contains_as(row, int(target_as))
            ]
            if not usable_rows:
                continue
            preferred = max(
                usable_rows,
                key=lambda row: (
                    cls._coerce_int(row.get("local_preference")) or 0,
                    1 if bool(row.get("is_best", False)) else 0,
                ),
            )
            preferred_lp = cls._coerce_int(preferred.get("local_preference")) or 100
            over_lp = cls._coerce_int(best_route.get("local_preference")) or 100
            neighbor_ip = cls._local_preference_candidate_neighbor_ip(preferred, topology_plan, node, "")
            over_neighbor_ip = cls._local_preference_candidate_neighbor_ip(best_route, topology_plan, node, "")
            target_route_map_name = cls._config_neighbor_route_map_name(configs.get(node, ""), neighbor_ip, "in")
            over_route_map_name = cls._config_neighbor_route_map_name(configs.get(node, ""), over_neighbor_ip, "in")
            return {
                "target_node": node,
                "target_neighbor_ip": neighbor_ip,
                "over_neighbor_ip": over_neighbor_ip,
                "target_route_map_name": target_route_map_name,
                "over_route_map_name": over_route_map_name,
                "shared_route_map_with_over_neighbor": bool(
                    target_route_map_name and target_route_map_name == over_route_map_name
                ),
                "preferred_route": cls._json_safe_row(preferred),
                "over_route": cls._json_safe_row(best_route),
                "preferred_local_preference": preferred_lp,
                "over_local_preference": over_lp,
                "set_local_preference": max(preferred_lp, over_lp) + 100,
                "block_reason": "preferred_via_border_best_route_contains_target_as",
            }
        return {}

    @staticmethod
    def _route_as_path_contains_as(row: dict[str, Any], asn: int) -> bool:
        return str(asn) in {
            token
            for token in re.split(r"\s+", str(row.get("as_path") or "").strip())
            if token
        }

    @staticmethod
    def _ibgp_shortest_path(
        topology_plan: TopologyPlan,
        asn: int | None,
        start: str,
        end: str,
    ) -> list[str]:
        if not start or not end:
            return []
        asn_int = int(asn) if asn is not None else None
        queue = [start]
        visited = {start}
        parent: dict[str, str] = {}
        while queue:
            current = queue.pop(0)
            if current == end:
                path = [end]
                while path[-1] != start:
                    path.append(parent[path[-1]])
                path.reverse()
                return path
            for neighbor in topology_plan.bgp_neighbors.get(current, []):
                if asn_int is not None and topology_plan.as_map.get(current) != asn_int:
                    continue
                if asn_int is not None and neighbor.remote_as != asn_int:
                    continue
                if neighbor.neighbor in visited:
                    continue
                visited.add(neighbor.neighbor)
                parent[neighbor.neighbor] = current
                queue.append(neighbor.neighbor)
        return []

    @staticmethod
    def _config_neighbor_route_map_attachment(config_text: str, neighbor_ip: str, direction: str) -> str:
        if not neighbor_ip:
            return ""
        match = re.search(
            rf"^\s*neighbor\s+{re.escape(neighbor_ip)}\s+route-map\s+\S+\s+{re.escape(direction)}\s*$",
            config_text,
            re.MULTILINE,
        )
        return match.group(0).strip() if match else ""

    @staticmethod
    def _config_neighbor_route_map_name(config_text: str, neighbor_ip: str, direction: str) -> str:
        if not neighbor_ip:
            return ""
        match = re.search(
            rf"^\s*neighbor\s+{re.escape(neighbor_ip)}\s+route-map\s+(\S+)\s+{re.escape(direction)}\s*$",
            config_text,
            re.MULTILINE,
        )
        return match.group(1).strip() if match else ""

    @classmethod
    def _med_route_ingress_node(
        cls,
        row: dict[str, Any] | None,
        topology_plan: TopologyPlan,
        configs: dict[str, str],
    ) -> str:
        if not row:
            return ""
        originator_id = cls._row_originator_id(row)
        if originator_id:
            for node, config_text in configs.items():
                if cls._config_bgp_router_id(config_text) == originator_id:
                    return node
        return cls._route_next_hop_node(row, topology_plan)

    @staticmethod
    def _row_originator_id(row: dict[str, Any]) -> str:
        raw = row.get("raw_row_json") if isinstance(row.get("raw_row_json"), dict) else {}
        if not raw and isinstance(row.get("raw_row"), dict):
            raw = row.get("raw_row") or {}
        return str(row.get("originator_id") or raw.get("Originator_Id") or raw.get("Originator_ID") or "").strip()

    @staticmethod
    def _config_bgp_router_id(config_text: str) -> str:
        match = re.search(r"(?im)^\s*bgp\s+router-id\s+(\S+)\s*$", config_text or "")
        return match.group(1).strip() if match else ""

    def _best_local_pref_for_next_hop(
        self,
        rows: list[dict[str, Any]],
        next_hop_node: str,
        topology_plan: TopologyPlan,
    ) -> int | None:
        values = []
        for row in rows:
            if self._route_next_hop_node(row, topology_plan) != next_hop_node:
                continue
            value = self._coerce_int(row.get("local_preference"))
            if value is not None:
                values.append(value)
        return max(values) if values else None

    @staticmethod
    def _build_ip_to_as_lookup(topology_plan: TopologyPlan) -> tuple[dict[str, int], dict[str, int]]:
        ip_to_local_as: dict[str, int] = {}
        neighbor_ip_to_as: dict[str, int] = {}
        for node, neighbors in topology_plan.bgp_neighbors.items():
            asn = topology_plan.as_map.get(node)
            if asn is None:
                continue
            for neighbor in neighbors:
                if neighbor.local_ip:
                    ip_to_local_as[neighbor.local_ip] = int(asn)
                if neighbor.neighbor_ip:
                    remote_as = neighbor.remote_as if neighbor.remote_as is not None else int(topology_plan.as_map.get(neighbor.neighbor, -1))
                    if remote_as is not None and remote_as >= 0:
                        neighbor_ip_to_as[neighbor.neighbor_ip] = int(remote_as)
        return ip_to_local_as, neighbor_ip_to_as

    @staticmethod
    def _route_as_path_starts_with(row: dict[str, Any], asn: int) -> bool:
        as_path = str(row.get("as_path") or "").strip()
        return bool(as_path and as_path.split()[0] == str(asn))

    @classmethod
    def _source_originated_prefix_nodes(
        cls,
        configs: dict[str, str],
        batfish_facts: BatfishFactBundle,
        source_as_nodes: list[str],
        prefix: str,
    ) -> list[str]:
        nodes: set[str] = set()
        source_set = set(source_as_nodes)
        for node in source_as_nodes:
            if cls._config_has_bgp_network_for_prefix(configs.get(node, ""), prefix):
                nodes.add(node)
        for row in batfish_facts.routes_or_bgp_rib:
            if row.get("resolution_status") == "unresolved":
                continue
            node = str(row.get("node") or "")
            if node not in source_set or str(row.get("prefix") or "") != prefix:
                continue
            if str(row.get("protocol") or "").lower() not in {"bgp", "aggregatebgp", "connectedbgp"}:
                continue
            received_from_ip = str(row.get("received_from_ip") or "").strip()
            as_path = str(row.get("as_path") or "").strip()
            origin_protocol = str(row.get("origin_protocol") or row.get("Origin_Protocol") or "").lower()
            if received_from_ip in {"", "0.0.0.0"} and (not as_path or origin_protocol in {"static", "connected", "aggregate"}):
                nodes.add(node)
        return sorted(nodes)

    @staticmethod
    def _nodes_with_bgp_route(
        batfish_facts: BatfishFactBundle,
        nodes: list[str],
        prefix: str,
    ) -> list[str]:
        node_set = set(nodes)
        matched: set[str] = set()
        for row in batfish_facts.routes_or_bgp_rib:
            if row.get("resolution_status") == "unresolved":
                continue
            node = str(row.get("node") or "")
            if node not in node_set or str(row.get("prefix") or "") != prefix:
                continue
            if str(row.get("protocol") or "").lower() in {"bgp", "ibgp", "aggregatebgp", "connectedbgp"}:
                matched.add(node)
        return sorted(matched)

    def _export_permit_evidence_result(
        self,
        *,
        batfish_facts: BatfishFactBundle,
        source_borders_to_target: list[dict[str, str]],
        source_originated_nodes: list[str],
        source_border_route_nodes: list[str],
        target_routes_for_prefix: list[dict[str, Any]],
    ) -> EvidenceResult:
        if not source_originated_nodes:
            return EvidenceResult(
                intent_type="export_constraint",
                level="source_origination",
                source="routes_or_bgp_rib",
                status="FAIL",
                confidence="high",
                reason="source AS has no locally originated route for the prefix",
                rows=[],
            )
        if not source_border_route_nodes:
            return EvidenceResult(
                intent_type="export_constraint",
                level="source_border_rib",
                source="routes_or_bgp_rib",
                status="FAIL",
                confidence="high",
                reason="source border has no BGP route for the prefix",
                rows=[],
            )
        established_links = self._established_border_links(batfish_facts, source_borders_to_target)
        export_policies = self._source_border_export_policies(batfish_facts, source_borders_to_target)
        return EvidenceResult(
            intent_type="export_constraint",
            level="target_rib_fallback",
            source="routes_or_bgp_rib",
            status="INCONCLUSIVE",
            confidence="medium" if established_links else "low",
            reason=(
                "source border has the route and target RIB lacks a source-AS path; "
                "bgpRib/routes cannot distinguish missing advertisement from a non-selected or hidden path"
            ),
            rows=[
                {
                    "established_border_links": established_links,
                    "source_border_export_policies": export_policies,
                    "target_route_count": len(target_routes_for_prefix),
                }
            ],
        )

    @staticmethod
    def _established_border_links(
        batfish_facts: BatfishFactBundle,
        source_borders_to_target: list[dict[str, str]],
    ) -> list[dict[str, str]]:
        links: list[dict[str, str]] = []
        link_pairs = {
            (item.get("source_node", ""), item.get("target_node", ""))
            for item in source_borders_to_target
            if item.get("source_node") and item.get("target_node")
        }
        for row in batfish_facts.bgp_session_status:
            node = str(row.get("node") or "")
            neighbor = str(row.get("neighbor") or "")
            status = str(row.get("status") or "").upper()
            if status != "ESTABLISHED":
                continue
            if (node, neighbor) in link_pairs or (neighbor, node) in link_pairs:
                links.append({"source_node": node, "target_node": neighbor, "status": status})
        return sorted(links, key=lambda item: (item["source_node"], item["target_node"]))

    @staticmethod
    def _source_border_export_policies(
        batfish_facts: BatfishFactBundle,
        source_borders_to_target: list[dict[str, str]],
    ) -> list[dict[str, str]]:
        policies: list[dict[str, str]] = []
        expected = {
            (item.get("source_node", ""), item.get("target_ip", ""))
            for item in source_borders_to_target
            if item.get("source_node") and item.get("target_ip")
        }
        for row in batfish_facts.bgp_peers:
            node = str(row.get("node") or "")
            peer_ip = str(row.get("peer_ip") or row.get("remote_ip") or "")
            if (node, peer_ip) not in expected:
                continue
            export_policy = str(row.get("export_policy") or "")
            if export_policy:
                policies.append({"node": node, "peer_ip": peer_ip, "export_policy": export_policy})
        return sorted(policies, key=lambda item: (item["node"], item["peer_ip"], item["export_policy"]))

    @classmethod
    def _config_has_bgp_network_for_prefix(cls, config_text: str, prefix: str) -> bool:
        for line in config_text.splitlines():
            match = re.fullmatch(r"\s*network\s+(\S+)\s+mask\s+(\S+)(?:\s+.*)?", line)
            if not match:
                continue
            if cls._network_from_address_mask(match.group(1), match.group(2)) == prefix:
                return True
        return False

    @classmethod
    def _config_has_local_route_for_prefix(cls, config_text: str, prefix: str) -> bool:
        return cls._config_has_static_route_for_prefix(config_text, prefix) or cls._config_has_connected_route_for_prefix(config_text, prefix)

    @classmethod
    def _config_has_static_route_for_prefix(cls, config_text: str, prefix: str) -> bool:
        for line in config_text.splitlines():
            match = re.fullmatch(r"\s*ip route\s+(\S+)\s+(\S+)\s+\S+(?:\s+.*)?", line)
            if match and cls._network_from_address_mask(match.group(1), match.group(2)) == prefix:
                return True
        return False

    @classmethod
    def _config_has_connected_route_for_prefix(cls, config_text: str, prefix: str) -> bool:
        for line in config_text.splitlines():
            match = re.fullmatch(r"\s*ip address\s+(\S+)\s+(\S+)(?:\s+.*)?", line)
            if match and cls._network_from_address_mask(match.group(1), match.group(2)) == prefix:
                return True
        return False

    @staticmethod
    def _network_from_address_mask(address: str, mask: str) -> str:
        try:
            return str(ipaddress.ip_network(f"{address}/{mask}", strict=False))
        except ValueError:
            return ""

    @staticmethod
    def _static_null_route_statement(prefix: str) -> str:
        try:
            network = ipaddress.ip_network(prefix, strict=False)
        except ValueError:
            return ""
        if network.version != 4:
            return ""
        return f"ip route {network.network_address} {network.netmask} Null0"

    @staticmethod
    def _bgp_network_statement(prefix: str) -> str:
        try:
            network = ipaddress.ip_network(prefix, strict=False)
        except ValueError:
            return ""
        if network.version != 4:
            return ""
        return f"network {network.network_address} mask {network.netmask}"

    @classmethod
    def _summarize_export_route(
        cls,
        row: dict[str, Any],
        ip_to_local_as: dict[str, int],
        neighbor_ip_to_as: dict[str, int],
        topology_plan: TopologyPlan,
    ) -> dict[str, Any]:
        received_from_ip = str(row.get("received_from_ip") or "").strip()
        received_from_node = cls._ip_owner_node(topology_plan, received_from_ip)
        received_from_as = ip_to_local_as.get(received_from_ip) or neighbor_ip_to_as.get(received_from_ip)
        return {
            "node": str(row.get("node") or ""),
            "prefix": str(row.get("prefix") or ""),
            "protocol": str(row.get("protocol") or ""),
            "received_from_ip": received_from_ip,
            "received_from_node": received_from_node,
            "received_from_as": received_from_as,
            "as_path": str(row.get("as_path") or ""),
            "next_hop_ip": str(row.get("next_hop_ip") or ""),
            "is_best": bool(row.get("is_best", True)),
        }

    @staticmethod
    def _resolve_as_border_links(topology_plan: TopologyPlan, from_as: int, to_as: int) -> list[dict[str, str]]:
        links: list[dict[str, str]] = []
        for node, neighbors in topology_plan.bgp_neighbors.items():
            if int(topology_plan.as_map.get(node, -1)) != from_as:
                continue
            for neighbor in neighbors:
                if int(topology_plan.as_map.get(neighbor.neighbor, -1)) != to_as:
                    continue
                links.append(
                    {
                        "source_node": node,
                        "source_ip": neighbor.local_ip,
                        "source_interface": neighbor.local_interface,
                        "target_node": neighbor.neighbor,
                        "target_ip": neighbor.neighbor_ip,
                        "target_interface": neighbor.remote_interface,
                    }
                )
        return sorted(links, key=lambda item: (item["source_node"], item["target_node"], item["target_ip"]))

    @staticmethod
    def _ip_owner_node(topology_plan: TopologyPlan, ip: str) -> str:
        if not ip:
            return ""
        for node, interfaces in topology_plan.interfaces.items():
            for cidr in interfaces.values():
                if str(cidr).split("/", 1)[0].strip() == ip:
                    return node
        return ""

    @staticmethod
    def _normalize_sequence(value: Any) -> list[str]:
        if value is None:
            return []
        if isinstance(value, (list, tuple, set)):
            return [str(item) for item in value]
        if isinstance(value, str):
            return [item.strip() for item in value.split(",") if item.strip()]
        return [str(value)]

    @staticmethod
    def _coerce_int(value: Any) -> int | None:
        if value in (None, ""):
            return None
        try:
            return int(value)
        except (TypeError, ValueError):
            return None

    @staticmethod
    def _looks_like_ip(value: str) -> bool:
        try:
            ipaddress.ip_address(value)
        except ValueError:
            return False
        return True

    @staticmethod
    def _route_sort_key(row: dict) -> tuple[int, int]:
        local_pref = int(row.get("local_preference") or 0)
        metric = int(row.get("metric") or 0)
        return local_pref, -metric

    @staticmethod
    def _next_hop_neighbor_name(source: str, topology_plan: TopologyPlan, row: dict) -> str | None:
        next_hop_ip = str(row.get("next_hop_ip") or "")
        if not next_hop_ip:
            return None
        for neighbor in topology_plan.bgp_neighbors.get(source, []):
            if neighbor.neighbor_ip == next_hop_ip or neighbor.local_ip == next_hop_ip:
                return neighbor.neighbor
        return None

    @classmethod
    def _select_best_row(cls, candidate_rows: list[dict]) -> tuple[dict, str]:
        preferred_rows = [row for row in candidate_rows if row.get("is_best") is True]
        if preferred_rows:
            return preferred_rows[0], "batfish_best_flag"
        return sorted(candidate_rows, key=cls._route_sort_key, reverse=True)[0], "local_pref_med_fallback"

    @classmethod
    def _destination_prefixes_originated_with_batfish(
        cls,
        configs: dict[str, str],
        prefixes: list[str],
        destination: str,
        batfish_facts: BatfishFactBundle,
    ) -> bool:
        if not prefixes:
            return True
        missing_prefixes = [
            prefix
            for prefix in prefixes
            if not cls._has_network_statement(configs.get(destination, ""), prefix)
            and not cls._has_bgp_route_row(batfish_facts.routes_or_bgp_rib, destination, prefix)
        ]
        return not missing_prefixes

    @staticmethod
    def _has_network_statement(config: str, prefix: str) -> bool:
        if not config:
            return False
        try:
            network = ipaddress.ip_network(prefix, strict=False)
        except ValueError:
            return False
        cidr_command = f"network {network.with_prefixlen}"
        mask_command = f"network {network.network_address} mask {network.netmask}"
        return (
            re.search(rf"^\s*{re.escape(cidr_command)}\s*$", config, re.MULTILINE) is not None
            or re.search(rf"^\s*{re.escape(mask_command)}\s*$", config, re.MULTILINE) is not None
        )

    @staticmethod
    def _has_bgp_route_row(rows: list[dict], destination: str, prefix: str) -> bool:
        for row in rows:
            if str(row.get("node") or "") != destination:
                continue
            if str(row.get("prefix") or "") != prefix:
                continue
            if row.get("resolution_status") == "unresolved":
                continue
            return True
        return False

    @staticmethod
    def _expected_policy_attachment(
        policy_plan: PolicyPlan,
        source: str,
        neighbor_name: str,
        direction: str,
        prefixes: list[str] | None = None,
        intent_id: str = "",
        destination: str = "",
    ) -> dict[str, str]:
        attachment = policy_plan.attachments_by_node.get(source, {}).get(neighbor_name, {})
        policy_name = ""
        expected_direction = ""
        if str(attachment.get("direction") or "").strip() == direction:
            policy_name = str(attachment.get("route_map") or "").strip()
            expected_direction = direction
        policy_definition = ""
        matching_rule = next(
            (
                rule
                for rule in policy_plan.policy_rules
                if rule.node == source
                and rule.neighbor == neighbor_name
                and rule.direction == direction
                and (not destination or not rule.destination or rule.destination == destination)
                and (not intent_id or not rule.intent_id or rule.intent_id == intent_id)
            ),
            None,
        )
        if prefixes and policy_name:
            local_preference = matching_rule.local_preference if matching_rule else None
            if local_preference is None:
                local_preference = GlobalIntentVerifier._route_map_set_local_preference(
                    policy_plan.policy_config_by_node.get(source, ""),
                    policy_name,
                )
            if local_preference is None:
                local_preference = 200
            prefix_list = (
                matching_rule.prefix_list
                if matching_rule and matching_rule.prefix_list
                else f"PL_{GlobalIntentVerifier._safe_policy_name(intent_id or 'intent')}_{GlobalIntentVerifier._safe_policy_name(destination or 'destination')}"
            )
            policy_definition = GlobalIntentVerifier._render_prefix_scoped_policy_definition(
                policy_name=policy_name,
                prefix_list=prefix_list,
                prefixes=prefixes,
                local_preference=local_preference,
            )
        else:
            policy_definition = GlobalIntentVerifier._extract_route_map_block(
                policy_plan.policy_config_by_node.get(source, ""),
                policy_name,
            )
        return {
            "policy_name": policy_name,
            "direction": expected_direction,
            "policy_definition": policy_definition,
        }

    @staticmethod
    def _render_prefix_scoped_policy_definition(
        policy_name: str,
        prefix_list: str,
        prefixes: list[str],
        local_preference: int,
    ) -> str:
        lines = [f"ip prefix-list {prefix_list} permit {prefix}" for prefix in prefixes]
        lines.extend(
            [
                "!",
                f"route-map {policy_name} permit 10",
                f" match ip address prefix-list {prefix_list}",
                f" set local-preference {local_preference}",
                "!",
            ]
        )
        return "\n".join(lines)

    @staticmethod
    def _safe_policy_name(value: str) -> str:
        cleaned = re.sub(r"[^A-Za-z0-9]+", "_", value or "UNKNOWN").strip("_")
        return cleaned.upper() or "UNKNOWN"

    def _attachment_summary(
        self,
        source: str,
        neighbor: str,
        neighbor_ip: str,
        direction: str,
        expected_attachment: dict[str, str],
        policy_exists_in_config: bool,
        actual_behavior: str,
        batfish_policy: str = "",
        batfish_policy_status: str = "",
        config_policy: str = "",
        candidate_config_anchors: list[str] | None = None,
        attachment_anchors: list[str] | None = None,
        policy_definition_mode: str = "insert_after",
        policy_definition_anchors: list[str] | None = None,
    ) -> dict[str, Any]:
        expected_policy_name = expected_attachment["policy_name"]
        policy_definition = expected_attachment["policy_definition"]
        combined_anchors = list(candidate_config_anchors or [])
        for anchor in attachment_anchors or []:
            if anchor and anchor not in combined_anchors:
                combined_anchors.append(anchor)
        for anchor in policy_definition_anchors or []:
            normalized = anchor.splitlines()[0].strip() if "\n" in anchor else anchor
            if normalized and normalized not in combined_anchors:
                combined_anchors.append(normalized)
        return {
            "target_node": source,
            "target_neighbor": neighbor,
            "policy_name": expected_policy_name or config_policy or batfish_policy,
            "direction": direction,
            "expected_change": f"attach a defined {direction}bound route-map on {source} for {neighbor}",
            "actual_behavior": actual_behavior,
            "candidate_config_anchors": combined_anchors or [f"neighbor {neighbor_ip} remote-as"],
            "expected_policy_name": expected_policy_name,
            "expected_attachment_direction": expected_attachment["direction"],
            "policy_exists_in_config": policy_exists_in_config,
            "policy_defined_in_plan": bool(policy_definition),
            "expected_policy_definition": policy_definition,
            "attachment_requires_defined_policy": bool(expected_policy_name) and not policy_exists_in_config,
            "batfish_policy_status": batfish_policy_status or "missing",
            "batfish_policy": batfish_policy,
            "config_policy": config_policy,
            "attachment_anchors": attachment_anchors or [f"neighbor {neighbor_ip} remote-as"],
            "policy_definition_mode": policy_definition_mode,
            "policy_definition_anchors": policy_definition_anchors or ([f"hostname {source}"] if source else []),
        }

    def _resolve_grounded_prefixes(
        self,
        configs: dict[str, str],
        topology_plan: TopologyPlan,
        destination: str,
    ) -> GroundedPrefixData:
        networks_by_node = {node: self._extract_network_statements(config) for node, config in configs.items()}
        destination_owned_prefixes = sorted(networks_by_node.get(destination, []))
        external_peer_prefixes: dict[str, list[str]] = {}
        for neighbor in topology_plan.bgp_neighbors.get(destination, []):
            if not self._is_external_peer_node(neighbor.neighbor):
                continue
            prefixes = sorted(networks_by_node.get(neighbor.neighbor, []))
            if prefixes:
                external_peer_prefixes[neighbor.neighbor] = prefixes

        if not destination_owned_prefixes and not external_peer_prefixes:
            topology_interfaces = topology_plan.interfaces.get(destination, {})
            loopback_prefixes = sorted(
                str(ipaddress.ip_interface(cidr).network)
                for interface_name, cidr in topology_interfaces.items()
                if interface_name.lower().startswith("lo")
            )
            destination_owned_prefixes = loopback_prefixes or sorted(topology_plan.advertised_networks.get(destination, []))

        if destination_owned_prefixes and not external_peer_prefixes:
            return GroundedPrefixData(
                destination=destination,
                candidate_prefixes=destination_owned_prefixes,
                destination_owned_prefixes=destination_owned_prefixes,
                external_peer_prefixes={},
                origin_nodes=[destination],
                confidence="high",
            )

        if not destination_owned_prefixes and len(external_peer_prefixes) == 1:
            peer_name, peer_prefixes = next(iter(sorted(external_peer_prefixes.items())))
            return GroundedPrefixData(
                destination=destination,
                candidate_prefixes=peer_prefixes,
                destination_owned_prefixes=[],
                external_peer_prefixes={peer_name: peer_prefixes},
                origin_nodes=[peer_name],
                confidence="high",
            )

        candidate_prefixes = sorted(
            set(destination_owned_prefixes).union(*(set(prefixes) for prefixes in external_peer_prefixes.values()))
        )
        origin_nodes = ([destination] if destination_owned_prefixes else []) + sorted(external_peer_prefixes)
        return GroundedPrefixData(
            destination=destination,
            candidate_prefixes=candidate_prefixes,
            destination_owned_prefixes=destination_owned_prefixes,
            external_peer_prefixes=external_peer_prefixes,
            origin_nodes=origin_nodes,
            confidence="low" if not candidate_prefixes else "ambiguous",
        )

    def _grounding_ambiguous_issue(
        self,
        index: int,
        source: str,
        destination: str,
        neighbor: str | None,
        grounded: GroundedPrefixData,
    ) -> Diagnostic:
        return Diagnostic(
            diagnostic_id=f"global-prefix-grounding-{index}-{source}-{destination}",
            stage_detected="global",
            code="global.policy.grounding.prefix_origin_ambiguous",
            source="rule_fallback",
            question_name="grounded_prefix_resolution",
            scope=DiagnosticScope(node=source, neighbor=neighbor),
            evidence={
                "normalized_row": {
                    "destination": destination,
                    "candidate_prefixes": grounded.candidate_prefixes,
                    "destination_owned_prefixes": grounded.destination_owned_prefixes,
                    "external_peer_prefixes": grounded.external_peer_prefixes,
                    "origin_nodes": grounded.origin_nodes,
                    "confidence": grounded.confidence,
                }
            },
            message=f"Could not uniquely ground business prefixes for destination {destination}",
            repair_intent=RepairIntent(strategy="manual_only"),
        )

    @staticmethod
    def _extract_network_statements(config: str) -> list[str]:
        prefixes: list[str] = []
        for raw_line in config.splitlines():
            line = raw_line.strip()
            if not line.startswith("network "):
                continue
            prefix = GlobalIntentVerifier._network_command_to_prefix(line)
            if prefix and prefix not in prefixes:
                prefixes.append(prefix)
        return prefixes

    @staticmethod
    def _network_command_to_prefix(line: str) -> str | None:
        try:
            if " mask " in line:
                match = re.fullmatch(r"network\s+(\S+)\s+mask\s+(\S+)", line)
                if not match:
                    return None
                return str(ipaddress.ip_network(f"{match.group(1)}/{match.group(2)}", strict=False))
            match = re.fullmatch(r"network\s+(\S+)", line)
            if not match:
                return None
            return str(ipaddress.ip_network(match.group(1), strict=False))
        except ValueError:
            return None

    @staticmethod
    def _is_external_peer_node(node_name: str) -> bool:
        return bool(node_name) and node_name.startswith("Peer")

    @staticmethod
    def _extract_route_map_block(config: str, policy_name: str) -> str:
        if not config or not policy_name:
            return ""
        policy_block = re.search(
            rf"(?ms)^route-map {re.escape(policy_name)} \S+ \d+\s*$[\s\S]*?(?=^route-map |\Z)",
            config,
            re.MULTILINE,
        )
        return policy_block.group(0).strip() if policy_block else ""

    @staticmethod
    def _route_map_exists(config: str, policy_name: str) -> bool:
        return bool(GlobalIntentVerifier._extract_route_map_block(config, policy_name))

    @staticmethod
    def _sanitize_policy_name(value: Any) -> tuple[str, str]:
        if value in (None, "", [], ()):
            return "", "missing"
        if isinstance(value, (list, tuple, set)):
            for item in value:
                policy_name, status = GlobalIntentVerifier._sanitize_policy_name(item)
                if policy_name:
                    return policy_name, status
            return "", "missing"
        text = str(value).strip()
        if not text or text == "[]":
            return "", "missing"
        if text.endswith("~undefined"):
            return text[: -len("~undefined")], "undefined_reference"
        return text, "defined"
