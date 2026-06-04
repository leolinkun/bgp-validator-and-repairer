from __future__ import annotations

from bgp_validator.models import Property, TopologyPlan


def build_property_checks(
    properties: list[Property],
    topology_plan: TopologyPlan,
) -> dict:
    """Convert structured properties into the verifier check-dict contract."""
    if not properties:
        raise ValueError("No properties provided to build_property_checks")

    checks: list[dict] = []
    for prop in properties:
        if prop.type == "export_constraint":
            checks.append(_build_export_constraint_check(prop, topology_plan))
        elif prop.type == "isolation":
            checks.append(_build_isolation_check(prop))
        elif prop.type == "community_tagging":
            checks.append(_build_community_tagging_check(prop))
        elif prop.type == "path_preference":
            checks.append(_build_path_preference_check(prop))
        elif prop.type == "route_aggregation":
            checks.append(_build_route_aggregation_check(prop))
        elif prop.type == "med_manipulation":
            checks.append(_build_med_manipulation_check(prop))
        elif prop.type == "no_transit":
            checks.append(_build_no_transit_check(prop, topology_plan))
        elif prop.type == "local_preference":
            checks.append(_build_local_preference_check(prop))
        elif prop.type == "as_path_prepend":
            checks.append(_build_as_path_prepend_check(prop, topology_plan))
        else:
            raise ValueError(f"Unsupported property type: {prop.type}")
    return {"checks": checks}


def _build_export_constraint_check(prop: Property, topology_plan: TopologyPlan) -> dict:
    from_as = prop.scope.get("from_as")
    to_as = prop.scope.get("to_as")
    if from_as is None or to_as is None:
        raise ValueError(
            f"export_constraint property {prop.property_id} requires scope.from_as and scope.to_as"
        )

    prefix = prop.predicate.get("prefix")
    action = prop.predicate.get("action")
    if not prefix or action not in ("permit", "deny"):
        raise ValueError(
            f"export_constraint property {prop.property_id} requires predicate.prefix (CIDR) "
            f'and predicate.action in ("permit", "deny")'
        )

    from_as_int = int(from_as)
    to_as_int = int(to_as)
    return {
        "intent_id": prop.property_id,
        "intent_type": "bgp_export_constraint",
        "from_as": from_as_int,
        "from_as_borders": _resolve_as_borders(topology_plan, from_as_int),
        "to_as": to_as_int,
        "to_as_borders": _resolve_as_borders(topology_plan, to_as_int),
        "prefix": prefix,
        "action": action,
    }


def _build_isolation_check(prop: Property) -> dict:
    at_node = prop.scope.get("at")
    prefix = prop.predicate.get("prefix")
    if not at_node or not prefix:
        raise ValueError(
            f"isolation property {prop.property_id} requires scope.at and predicate.prefix"
        )

    return {
        "intent_id": prop.property_id,
        "intent_type": "bgp_isolation",
        "at": at_node,
        "prefix": prefix,
        "expect_isolated": bool(prop.expect),
    }


def _build_community_tagging_check(prop: Property) -> dict:
    at_node = prop.scope.get("at")
    prefix = prop.predicate.get("prefix")
    community = prop.predicate.get("community")
    if not at_node or not prefix or not community:
        raise ValueError(f"community_tagging property {prop.property_id} requires scope.at, predicate.prefix, and predicate.community")
    return {
        "intent_id": prop.property_id,
        "intent_type": "bgp_community_tagging",
        "at": at_node,
        "prefix": prefix,
        "community": str(community),
        "expect": bool(prop.expect),
    }


def _build_path_preference_check(prop: Property) -> dict:
    at_node = prop.scope.get("at")
    prefix = prop.predicate.get("prefix")
    prefer_egress = prop.predicate.get("prefer_egress")
    over_egress = prop.predicate.get("over_egress")
    if not at_node or not prefix or not prefer_egress or not over_egress:
        raise ValueError(
            f"path_preference property {prop.property_id} requires scope.at, predicate.prefix, "
            "predicate.prefer_egress, and predicate.over_egress"
        )
    return {
        "intent_id": prop.property_id,
        "intent_type": "bgp_path_preference_v2",
        "at": at_node,
        "prefix": prefix,
        "prefer_egress": prefer_egress,
        "over_egress": over_egress,
        "expect": bool(prop.expect),
    }


def _build_route_aggregation_check(prop: Property) -> dict:
    at_node = prop.scope.get("at")
    aggregate = prop.predicate.get("aggregate")
    components = prop.predicate.get("components") or []
    if not at_node or not aggregate or not components:
        raise ValueError(f"route_aggregation property {prop.property_id} requires scope.at, predicate.aggregate, and predicate.components")
    return {
        "intent_id": prop.property_id,
        "intent_type": "bgp_route_aggregation",
        "at": at_node,
        "aggregate": aggregate,
        "components": list(components),
        "suppress_components": bool(prop.predicate.get("suppress_components", True)),
        "expect": bool(prop.expect),
    }


def _build_med_manipulation_check(prop: Property) -> dict:
    at_node = prop.scope.get("at")
    prefix = prop.predicate.get("prefix")
    preferred_ingress = prop.predicate.get("preferred_ingress")
    other_ingress = prop.predicate.get("other_ingress")
    if not at_node or not prefix or not preferred_ingress or not other_ingress:
        raise ValueError(
            f"med_manipulation property {prop.property_id} requires scope.at, predicate.prefix, "
            "predicate.preferred_ingress, and predicate.other_ingress"
        )
    return {
        "intent_id": prop.property_id,
        "intent_type": "bgp_med_manipulation",
        "at": at_node,
        "prefix": prefix,
        "from_as": prop.scope.get("from_as"),
        "to_as": prop.scope.get("to_as"),
        "preferred_ingress": preferred_ingress,
        "other_ingress": other_ingress,
        "src_border_preferred": prop.predicate.get("src_border_preferred"),
        "src_border_other": prop.predicate.get("src_border_other"),
        "expect": bool(prop.expect),
    }


def _build_no_transit_check(prop: Property, topology_plan: TopologyPlan) -> dict:
    src_as = int(prop.scope.get("src_as"))
    dst_as = int(prop.scope.get("dst_as"))
    forbidden_as = int(prop.scope.get("forbidden_as"))
    prefixes = prop.predicate.get("prefixes") or []
    if isinstance(prefixes, str):
        prefixes = [prefixes]
    if not prefixes:
        raise ValueError(f"no_transit property {prop.property_id} requires predicate.prefixes")
    return {
        "intent_id": prop.property_id,
        "intent_type": "bgp_no_transit",
        "src_as": src_as,
        "dst_as": dst_as,
        "forbidden_as": forbidden_as,
        "src_as_borders": _resolve_as_borders(topology_plan, src_as),
        "dst_as_borders": _resolve_as_borders(topology_plan, dst_as),
        "forbidden_as_borders": _resolve_as_borders(topology_plan, forbidden_as),
        "prefixes": list(prefixes),
        "expect": bool(prop.expect),
    }


def _build_local_preference_check(prop: Property) -> dict:
    check = _build_path_preference_check(prop)
    check["intent_type"] = "bgp_local_preference_global"
    check["prefer_via"] = prop.predicate.get("prefer_via")
    check["over_via"] = prop.predicate.get("over_via")
    return check


def _build_as_path_prepend_check(prop: Property, topology_plan: TopologyPlan) -> dict:
    from_as = int(prop.scope.get("from_as"))
    to_as = int(prop.scope.get("to_as"))
    prefix = prop.predicate.get("prefix")
    prepend_count = int(prop.predicate.get("prepend_count", 1))
    if not prefix:
        raise ValueError(f"as_path_prepend property {prop.property_id} requires predicate.prefix")
    return {
        "intent_id": prop.property_id,
        "intent_type": "bgp_as_path_prepend",
        "from_as": from_as,
        "to_as": to_as,
        "from_as_borders": _resolve_as_borders(topology_plan, from_as),
        "to_as_borders": _resolve_as_borders(topology_plan, to_as),
        "prefix": prefix,
        "prepend_count": prepend_count,
        "expect": bool(prop.expect),
    }


def _resolve_as_borders(topology_plan: TopologyPlan, as_num: int) -> list[str]:
    borders = sorted(node for node, asn in topology_plan.as_map.items() if int(asn) == as_num)
    if not borders:
        raise ValueError(f"AS {as_num} has no nodes in topology_plan.as_map")
    return borders
