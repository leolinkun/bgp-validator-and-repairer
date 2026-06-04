from __future__ import annotations

from typing import Any


def row_get(row: dict[str, Any], *keys: str) -> Any:
    lowered = {str(key).lower(): value for key, value in row.items()}
    for key in keys:
        if key in row:
            return row[key]
        lkey = key.lower()
        if lkey in lowered:
            return lowered[lkey]
    return None
