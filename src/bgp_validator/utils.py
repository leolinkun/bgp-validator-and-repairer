from __future__ import annotations

import dataclasses
import difflib
import enum
import ipaddress
import json
from collections import defaultdict
from collections.abc import Mapping
from datetime import date, datetime, time
from pathlib import Path

from pydantic import BaseModel

try:
    import attr
except Exception:  # pragma: no cover - attrs is available in runtime, but keep utils defensive.
    attr = None


def cidr_to_ip_mask(cidr: str) -> tuple[str, str]:
    interface = ipaddress.ip_interface(cidr)
    return str(interface.ip), str(interface.network.netmask)


def diff_text(before: str, after: str, fromfile: str = "before", tofile: str = "after") -> str:
    return "".join(
        difflib.unified_diff(
            before.splitlines(keepends=True),
            after.splitlines(keepends=True),
            fromfile=fromfile,
            tofile=tofile,
        )
    )


def build_interface_map(topology: dict) -> dict[str, dict[str, str]]:
    interfaces: dict[str, dict[str, str]] = defaultdict(dict)
    for node in topology.get("nodes", []):
        name = node["name"]
        for key, value in node.items():
            if key.startswith("lo"):
                interfaces[name][key] = value
    for edge in topology.get("edges", []):
        left = edge["node1"]
        right = edge["node2"]
        interfaces[left["name"]][left["interface"]] = left["ip address"]
        interfaces[right["name"]][right["interface"]] = right["ip address"]
    return {node: dict(values) for node, values in interfaces.items()}


def build_as_map(topology: dict) -> dict[str, int]:
    return {node["name"]: int(node["AS"]) for node in topology.get("nodes", [])}


def to_json_safe(value):
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    if isinstance(value, Path):
        return str(value)
    if isinstance(value, (datetime, date, time)):
        return value.isoformat()
    if isinstance(value, enum.Enum):
        return to_json_safe(value.value)
    if isinstance(value, BaseModel):
        return to_json_safe(value.model_dump(mode="json"))
    if dataclasses.is_dataclass(value) and not isinstance(value, type):
        return to_json_safe(dataclasses.asdict(value))
    if attr is not None and attr.has(type(value)):
        fields = {}
        for field in attr.fields(type(value)):
            fields[field.name] = to_json_safe(getattr(value, field.name))
        return {"_type": value.__class__.__name__, **fields}
    for method_name in ("to_dict", "as_dict", "dict"):
        method = getattr(value, method_name, None)
        if callable(method):
            try:
                return to_json_safe(method())
            except TypeError:
                continue
    if isinstance(value, Mapping):
        return {str(key): to_json_safe(item) for key, item in value.items()}
    if isinstance(value, (list, tuple, set, frozenset)):
        return [to_json_safe(item) for item in value]
    return {"_type": value.__class__.__name__, "_repr": repr(value)}


def _find_non_json_safe_path(value, path: str = "$") -> tuple[str, str] | None:
    if value is None or isinstance(value, (str, int, float, bool)):
        return None
    if isinstance(value, list):
        for index, item in enumerate(value):
            problem = _find_non_json_safe_path(item, f"{path}[{index}]")
            if problem is not None:
                return problem
        return None
    if isinstance(value, dict):
        for key, item in value.items():
            if not isinstance(key, str):
                return path, f"dict key {key!r} of type {type(key).__name__}"
            problem = _find_non_json_safe_path(item, f"{path}.{key}")
            if problem is not None:
                return problem
        return None
    return path, type(value).__name__


def assert_json_safe(value, context: str) -> None:
    problem = _find_non_json_safe_path(value)
    if problem is not None:
        path, type_name = problem
        raise TypeError(f"{context} contains non-JSON-safe value at {path}: {type_name}")
    json.dumps(value, ensure_ascii=False)
