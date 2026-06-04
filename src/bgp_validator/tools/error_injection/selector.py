from __future__ import annotations

import random
from typing import Any


class MutationSelector:
    def __init__(self, seed: int):
        self.seed = seed

    def for_level(self, level: int, candidates: list[Any]) -> list[Any]:
        if not candidates:
            raise ValueError(f"No eligible mutations available for level {level}")
        rng = random.Random(self.seed * 100 + level)
        shuffled = list(candidates)
        rng.shuffle(shuffled)

        if level == 1:
            return [shuffled[0]]
        if level == 2:
            return shuffled[: min(2, len(shuffled))]
        if level == 3:
            strategy = [item for item in shuffled if item.family == "policy"]
            if strategy:
                return strategy[: min(2, len(strategy))]
            return [shuffled[0]]
        if level == 4:
            return self._select_level4(shuffled)
        raise ValueError(f"Unsupported level: {level}")

    @staticmethod
    def _select_level4(candidates: list[Any]) -> list[Any]:
        selected: list[Any] = []
        used_nodes: set[str] = set()
        required_families = ("syntax", "local_semantic", "policy")

        for family in required_families:
            family_candidates = [item for item in candidates if item.family == family]
            family_candidates.sort(
                key=lambda item: (
                    any(node in used_nodes for node in item.target_nodes),
                    len(item.target_nodes),
                    item.name,
                )
            )
            if not family_candidates:
                continue
            chosen = family_candidates[0]
            selected.append(chosen)
            used_nodes.update(chosen.target_nodes)

        if len(selected) >= 3 and len(used_nodes) >= 2:
            return selected

        for candidate in candidates:
            if candidate in selected:
                continue
            selected.append(candidate)
            used_nodes.update(candidate.target_nodes)
            if len(selected) >= 3 and len(used_nodes) >= 2:
                return selected
        raise ValueError("Level 4 requires at least three mutations spanning two nodes")
