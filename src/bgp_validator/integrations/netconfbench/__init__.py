from __future__ import annotations

from bgp_validator.integrations.netconfbench.parser import (
    NetConfBenchTask,
    expand_property_prefixes,
    parse_config_blocks,
    parse_task,
    resolve_prefix,
)

__all__ = [
    "NetConfBenchTask",
    "expand_property_prefixes",
    "parse_config_blocks",
    "parse_task",
    "resolve_prefix",
]
