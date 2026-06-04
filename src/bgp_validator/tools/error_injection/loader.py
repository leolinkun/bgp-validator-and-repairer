from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class ErrorInjectionCase:
    case_dir: Path
    source_case: str
    source_example_id: str | None
    intent_text: str
    topology: dict
    expected_paths: dict | None
    configs: dict[str, str]


class ErrorInjectionCaseLoader:
    def load(self, case_dir: str | Path) -> ErrorInjectionCase:
        root = Path(case_dir).resolve()
        intent_path = root / "intent.txt"
        topology_path = root / "topology.json"
        expected_paths_path = root / "expected_paths.json"
        configs_dir = root / "golden_configs"

        if not intent_path.exists():
            raise FileNotFoundError(f"Missing intent file: {intent_path}")
        if not topology_path.exists():
            raise FileNotFoundError(f"Missing topology file: {topology_path}")
        if not configs_dir.exists():
            raise FileNotFoundError(f"Missing golden config directory: {configs_dir}")

        config_paths = sorted(configs_dir.glob("*.cfg"))
        if not config_paths:
            raise FileNotFoundError(f"No golden config files found under: {configs_dir}")

        configs = {path.stem: path.read_text(encoding="utf-8") for path in config_paths}
        expected_paths = (
            json.loads(expected_paths_path.read_text(encoding="utf-8"))
            if expected_paths_path.exists()
            else None
        )
        metadata = self._read_optional_metadata(root / "metadata.json")

        return ErrorInjectionCase(
            case_dir=root,
            source_case=root.name,
            source_example_id=self._detect_source_example_id(root, metadata),
            intent_text=intent_path.read_text(encoding="utf-8").strip(),
            topology=json.loads(topology_path.read_text(encoding="utf-8")),
            expected_paths=expected_paths,
            configs=configs,
        )

    @staticmethod
    def _read_optional_metadata(path: Path) -> dict:
        if not path.exists():
            return {}
        try:
            return json.loads(path.read_text(encoding="utf-8"))
        except json.JSONDecodeError:
            return {}

    @staticmethod
    def _detect_source_example_id(case_dir: Path, metadata: dict) -> str | None:
        for key in ("source_example_id", "source_example", "example_id"):
            value = metadata.get(key)
            if isinstance(value, str) and value.strip():
                return value.strip()
        match = re.search(r"(example\d+)", case_dir.name, re.IGNORECASE)
        if match:
            return match.group(1)
        return None
