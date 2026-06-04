from __future__ import annotations

import ipaddress
import re

from bgp_validator.models import IntentSpec


def build_intent_checks(
    intents: list[IntentSpec],
    *,
    structured_property_types: set[str] | None = None,
) -> dict:
    checks: list[dict] = []
    has_structured_policy = bool(structured_property_types)
    for intent in intents:
        if intent.preferred_paths:
            preferred_path = intent.preferred_paths[0]
            if len(preferred_path) < 2:
                raise ValueError(f"Intent {intent.intent_id} does not contain a usable preferred path")
            source = intent.sources[0] if intent.sources else preferred_path[0]
            destination = intent.destinations[0] if intent.destinations else preferred_path[-1]
            if not source or not destination:
                raise ValueError(f"Intent {intent.intent_id} is missing a source or destination")
            if has_structured_policy or _is_cidr_prefix(destination) or _is_as_level_path(source, destination, preferred_path):
                continue
            checks.append(
                {
                    "intent_id": intent.intent_id,
                    "intent_type": "bgp_path_preference",
                    "source": source,
                    "destination": destination,
                    "preferred_path": preferred_path,
                    "disfavored_paths": [path for path in intent.disfavored_paths if len(path) >= 2],
                }
            )
            continue

        if intent.intent_type == "bgp_reachability" or intent.required_reachability:
            reachability_pairs = _expand_reachability_pairs(intent)
            for source, destination in reachability_pairs:
                checks.append(
                    {
                        "intent_id": intent.intent_id,
                        "intent_type": "bgp_reachability",
                        "source": source,
                        "destination": destination,
                    }
                )
            continue

        raise ValueError(f"Intent {intent.intent_id} could not be transformed into a verifiable check")

    if not checks:
        raise ValueError("No verifiable BGP intent checks could be derived from intent.txt")
    return {"checks": checks}


def _expand_reachability_pairs(intent: IntentSpec) -> list[tuple[str, str]]:
    pairs: list[tuple[str, str]] = []
    seen: set[tuple[str, str]] = set()
    for requirement in intent.required_reachability:
        text = str(requirement).strip()
        if "->" not in text:
            continue
        source, destination = (part.strip() for part in text.split("->", 1))
        if not source or not destination or source == destination:
            continue
        pair = (source, destination)
        if pair not in seen:
            seen.add(pair)
            pairs.append(pair)

    if pairs:
        return pairs

    source = intent.sources[0] if len(intent.sources) == 1 else ""
    destination = intent.destinations[0] if len(intent.destinations) == 1 else ""
    if source and destination and source != destination and intent.intent_type == "bgp_reachability":
        return [(source, destination)]

    return []


def _is_cidr_prefix(value: str) -> bool:
    try:
        ipaddress.ip_network(str(value).strip(), strict=False)
    except ValueError:
        return False
    return "/" in str(value)


def _is_as_level_path(source: str, destination: str, preferred_path: list[str]) -> bool:
    candidates = [source, destination, *preferred_path]
    return any(re.fullmatch(r"AS\d+", str(candidate).strip(), flags=re.IGNORECASE) for candidate in candidates)
