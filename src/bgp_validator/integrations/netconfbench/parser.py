from __future__ import annotations

import copy
import json
import re
from collections import Counter
from pathlib import Path
from typing import Any

from pydantic import BaseModel, Field

from bgp_validator.models import Property


SUPPORTED_PROPERTY_TYPES = {
    "export_constraint",
    "isolation",
    "community_tagging",
    "path_preference",
    "route_aggregation",
    "med_manipulation",
    "no_transit",
    "local_preference",
    "as_path_prepend",
}

_LOOPBACK_RE = re.compile(r"^\s*(?P<node>AS\d+_R\d+):\s*(?P<cidr>\S+)\s*$")
_EDGE_RE = re.compile(
    r"(?P<left>AS\d+_R\d+)\((?P<left_ip>[^)]+)\)\s*<->\s*"
    r"(?P<right>AS\d+_R\d+)\((?P<right_ip>[^)]+)\)"
)
_PREFIX_ORIGIN_RE = re.compile(r"^\s*(?P<node>AS\d+_R\d+)\s+originates:\s*(?P<prefixes>.+?)\s*$")
_PREFIX_ROLE_RE = re.compile(r"(?P<prefix>\d+\.\d+\.\d+\.\d+/\d+)\((?P<role>[^)]+)\)")
_CONFIG_START_RE = re.compile(r"^\s*===\s*CONFIG:\s*(?P<node>[A-Za-z0-9_.-]+)\s*===\s*$")
_CONFIG_END_RE = re.compile(r"^\s*===\s*END CONFIG\s*===\s*$")


class NetConfBenchTask(BaseModel):
    task_id: str
    topo_id: str
    difficulty: str
    topology: dict
    loopbacks: dict[str, str] = Field(default_factory=dict)
    prefix_origins: dict[str, dict[str, str]] = Field(default_factory=dict)
    prefix_origin_nodes: dict[str, dict[str, str]] = Field(default_factory=dict)
    properties: list[dict[str, Any]] = Field(default_factory=list)
    requirements_text: str = ""
    prompt_text: str = ""
    metadata: dict[str, Any] = Field(default_factory=dict)


def parse_task(task_id: str | int, netconfbench_root: str | Path | None = None) -> NetConfBenchTask:
    root = _netconfbench_root(netconfbench_root)
    normalized_id = _normalize_task_id(task_id)
    prompt_path = root / "prompts" / f"{normalized_id}.txt"
    metadata_path = root / "metadata" / f"{normalized_id}.json"
    if not prompt_path.exists():
        raise FileNotFoundError(f"NetConfBench prompt not found: {prompt_path}")
    if not metadata_path.exists():
        raise FileNotFoundError(f"NetConfBench metadata not found: {metadata_path}")

    prompt_text = prompt_path.read_text(encoding="utf-8")
    metadata = json.loads(metadata_path.read_text(encoding="utf-8"))
    if metadata.get("task_id") != normalized_id:
        raise ValueError(f"{normalized_id}: metadata.task_id mismatch: {metadata.get('task_id')!r}")

    loopbacks = _parse_loopbacks(prompt_text, normalized_id)
    prefix_origins, prefix_origin_nodes = _parse_prefix_origins(prompt_text, normalized_id)
    topology = _build_topology(prompt_text, metadata, loopbacks, normalized_id)
    requirements_text = _parse_requirements(prompt_text, normalized_id)

    return NetConfBenchTask(
        task_id=normalized_id,
        topo_id=str(metadata.get("topo_id", "")),
        difficulty=str(metadata.get("difficulty", "")),
        topology=topology,
        loopbacks=loopbacks,
        prefix_origins=prefix_origins,
        prefix_origin_nodes=prefix_origin_nodes,
        properties=list(metadata.get("properties", [])),
        requirements_text=requirements_text,
        prompt_text=prompt_text,
        metadata=metadata,
    )


def resolve_prefix(symbolic: Any, prefix_origins: dict[str, dict[str, str]]) -> str | None:
    if isinstance(symbolic, str):
        return symbolic
    if not isinstance(symbolic, dict):
        return None
    if symbolic.get("type") != "external_role":
        return None
    as_key = str(symbolic.get("as_num"))
    role = str(symbolic.get("role", "")).upper()
    return prefix_origins.get(as_key, {}).get(role)


def resolve_prefix_value(value: Any, prefix_origins: dict[str, dict[str, str]]) -> Any:
    if isinstance(value, dict):
        selector_type = value.get("type")
        if selector_type in {"external_role", "cidr"}:
            if selector_type == "cidr":
                return value.get("cidr")
            resolved = resolve_prefix(value, prefix_origins)
            if resolved is None:
                raise ValueError(f"unresolved_prefix:{value!r}")
            return resolved
        if selector_type == "external_roles":
            as_key = str(value.get("as_num"))
            prefixes = []
            for role in value.get("roles", []):
                resolved = prefix_origins.get(as_key, {}).get(str(role).upper())
                if resolved is None:
                    raise ValueError(f"unresolved_prefix_role:{value!r}:{role!r}")
                prefixes.append(resolved)
            return prefixes
        if selector_type == "cidr_list":
            return list(value.get("cidr_list") or [])
        return {key: resolve_prefix_value(item, prefix_origins) for key, item in value.items()}
    if isinstance(value, list):
        resolved_items = [resolve_prefix_value(item, prefix_origins) for item in value]
        flattened = []
        for item in resolved_items:
            if isinstance(item, list):
                flattened.extend(item)
            else:
                flattened.append(item)
        return flattened
    return value


def expand_property_prefixes(prop: dict[str, Any], task: NetConfBenchTask) -> tuple[Property | None, str]:
    prop_type = prop.get("type")
    prop_id = str(prop.get("id") or prop.get("property_id") or "")
    if prop_type not in SUPPORTED_PROPERTY_TYPES:
        return None, f"unsupported_property_type:{prop_type}"
    if not prop_id:
        return None, "missing_property_id"

    expanded = copy.deepcopy(prop)
    expanded["property_id"] = prop_id
    expanded.pop("id", None)
    predicate = expanded.setdefault("predicate", {})
    try:
        for key in ("prefix", "prefixes", "components", "aggregate"):
            if key in predicate:
                predicate[key] = resolve_prefix_value(predicate[key], task.prefix_origins)
    except ValueError as exc:
        return None, str(exc)
    try:
        return Property.model_validate(expanded), ""
    except Exception as exc:
        return None, f"invalid_property:{exc}"


def parse_config_blocks(text: str) -> dict[str, str]:
    configs: dict[str, list[str]] = {}
    current_node: str | None = None
    current_lines: list[str] = []
    for line in text.splitlines():
        start_match = _CONFIG_START_RE.match(line)
        if start_match:
            if current_node is not None:
                raise ValueError(f"nested_config_block: {current_node}")
            current_node = start_match.group("node")
            current_lines = []
            continue
        if _CONFIG_END_RE.match(line):
            if current_node is None:
                raise ValueError("end_config_without_start")
            configs[current_node] = list(current_lines)
            current_node = None
            current_lines = []
            continue
        if current_node is not None:
            current_lines.append(line)
    if current_node is not None:
        raise ValueError(f"unterminated_config_block: {current_node}")
    if not configs:
        raise ValueError("no_config_blocks_found")
    return {node: "\n".join(lines).strip() + "\n" for node, lines in configs.items()}


def _netconfbench_root(root: str | Path | None) -> Path:
    if root is not None:
        return Path(root).resolve()
    return Path(__file__).resolve().parents[4] / "NetConfBench"


def _normalize_task_id(task_id: str | int) -> str:
    if isinstance(task_id, int):
        return f"task_{task_id:03d}"
    value = str(task_id).strip()
    if value.isdigit():
        return f"task_{int(value):03d}"
    if re.fullmatch(r"task_\d{3}", value):
        return value
    raise ValueError(f"invalid_netconfbench_task_id: {task_id!r}")


def _parse_loopbacks(prompt_text: str, task_id: str) -> dict[str, str]:
    block = _section_between(prompt_text, "Loopback Addresses:", ["Route Reflectors"])
    loopbacks: dict[str, str] = {}
    for line in block.splitlines():
        match = _LOOPBACK_RE.match(line)
        if match:
            loopbacks[match.group("node")] = match.group("cidr")
    if not loopbacks:
        raise ValueError(f"{task_id}: no loopback addresses parsed")
    return loopbacks


def _parse_prefix_origins(prompt_text: str, task_id: str) -> tuple[dict[str, dict[str, str]], dict[str, dict[str, str]]]:
    block = _section_between(prompt_text, "Prefix Origins:", ["## Requirements"])
    prefixes_by_as: dict[str, dict[str, str]] = {}
    nodes_by_as: dict[str, dict[str, str]] = {}
    for line in block.splitlines():
        match = _PREFIX_ORIGIN_RE.match(line)
        if not match:
            continue
        node = match.group("node")
        as_match = re.match(r"AS(?P<asn>\d+)_", node)
        if as_match is None:
            raise ValueError(f"{task_id}: cannot derive AS from prefix origin node {node}")
        as_key = as_match.group("asn")
        prefixes_by_as.setdefault(as_key, {})
        nodes_by_as.setdefault(as_key, {})
        for role_match in _PREFIX_ROLE_RE.finditer(match.group("prefixes")):
            role = role_match.group("role").upper()
            prefixes_by_as[as_key][role] = role_match.group("prefix")
            nodes_by_as[as_key][role] = node
    if not prefixes_by_as:
        raise ValueError(f"{task_id}: no prefix origins parsed")
    return prefixes_by_as, nodes_by_as


def _parse_requirements(prompt_text: str, task_id: str) -> str:
    marker = "## Requirements"
    if marker not in prompt_text:
        raise ValueError(f"{task_id}: missing requirements section")
    return prompt_text.split(marker, 1)[1].strip()


def _build_topology(prompt_text: str, metadata: dict[str, Any], loopbacks: dict[str, str], task_id: str) -> dict:
    topo_ctx = metadata.get("topo_ctx") or {}
    node_to_as = topo_ctx.get("node_to_as") or {}
    if not node_to_as:
        raise ValueError(f"{task_id}: metadata.topo_ctx.node_to_as is required")

    nodes = []
    for node in sorted(node_to_as):
        item = {"name": node, "AS": int(node_to_as[node])}
        if node in loopbacks:
            item["lo0"] = loopbacks[node]
        nodes.append(item)

    edge_counters: Counter[str] = Counter()
    edges: list[dict[str, dict[str, str]]] = []
    seen: set[tuple[str, str, str, str]] = set()
    for line in prompt_text.splitlines():
        match = _EDGE_RE.search(line)
        if not match:
            continue
        left = match.group("left")
        right = match.group("right")
        left_ip = match.group("left_ip")
        right_ip = match.group("right_ip")
        if left not in node_to_as or right not in node_to_as:
            raise ValueError(f"{task_id}: edge references unknown node: {line.strip()}")
        key = (left, left_ip, right, right_ip)
        if key in seen:
            continue
        seen.add(key)
        edge_counters[left] += 1
        edge_counters[right] += 1
        edges.append(
            {
                "node1": {
                    "name": left,
                    "interface": f"GigabitEthernet0/{edge_counters[left]}",
                    "ip address": left_ip,
                },
                "node2": {
                    "name": right,
                    "interface": f"GigabitEthernet0/{edge_counters[right]}",
                    "ip address": right_ip,
                },
            }
        )
    if not edges:
        raise ValueError(f"{task_id}: no topology edges parsed")
    return {"nodes": nodes, "edges": edges}


def _section_between(text: str, start: str, end_markers: list[str]) -> str:
    if start not in text:
        raise ValueError(f"missing section marker: {start}")
    tail = text.split(start, 1)[1]
    end_positions = [tail.find(marker) for marker in end_markers if tail.find(marker) >= 0]
    if end_positions:
        return tail[: min(end_positions)]
    return tail
