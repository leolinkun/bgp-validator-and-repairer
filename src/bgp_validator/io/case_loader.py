from __future__ import annotations

import json
from pathlib import Path

from bgp_validator.models import CaseData, Property


class CaseLoader:
    def load(self, case_path: str | Path) -> CaseData:
        case_dir = Path(case_path).resolve()
        intent_path = case_dir / "intent.txt"
        topology_path = case_dir / "topology.json"
        configs_dir = case_dir / "configs"
        properties_path = case_dir / "properties.json"
        if not intent_path.exists():
            raise FileNotFoundError(f"Missing intent file: {intent_path}")
        if not topology_path.exists():
            raise FileNotFoundError(f"Missing topology file: {topology_path}")
        if not configs_dir.exists():
            raise FileNotFoundError(f"Missing config directory: {configs_dir}")
        config_paths = sorted(configs_dir.glob("*.cfg"))
        if not config_paths:
            raise FileNotFoundError(f"No config files found under: {configs_dir}")
        return CaseData(
            case_name=case_dir.name,
            case_dir=str(case_dir),
            intent_text=intent_path.read_text(encoding="utf-8").strip(),
            topology=json.loads(topology_path.read_text(encoding="utf-8")),
            configs={path.stem: path.read_text(encoding="utf-8") for path in config_paths},
            properties=_load_properties(properties_path),
        )


def _load_properties(properties_path: Path) -> list[Property]:
    if not properties_path.exists():
        return []
    payload = json.loads(properties_path.read_text(encoding="utf-8"))
    if not isinstance(payload, list):
        raise ValueError(f"properties.json must contain a list: {properties_path}")
    return [Property.model_validate(item) for item in payload]
