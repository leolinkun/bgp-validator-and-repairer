from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from pathlib import Path


class ErrorCaseWriter:
    def __init__(self, output_root: str | Path, overwrite: bool = False):
        self.output_root = Path(output_root).resolve()
        self.overwrite = overwrite
        self._case_dir: Path | None = None

    def _next_case_number(self) -> int:
        """Find the next available case number in cases/ directory."""
        if not self.output_root.exists():
            return 1
        max_num = 0
        for item in self.output_root.iterdir():
            if item.is_dir():
                match = re.match(r"^case(\d+)$", item.name)
                if match:
                    max_num = max(max_num, int(match.group(1)))
        return max_num + 1

    def _find_existing_case_dir(self, source_case: str, seed: int) -> Path | None:
        """Find existing case directory for same source/seed."""
        if not self.output_root.exists():
            return None
        for item in self.output_root.iterdir():
            if not item.is_dir():
                continue
            # Check any level directory for metadata
            for level_dir in item.iterdir():
                if not level_dir.is_dir():
                    continue
                metadata_file = level_dir / "metadata.json"
                if not metadata_file.exists():
                    continue
                try:
                    meta = json.loads(metadata_file.read_text(encoding="utf-8"))
                    if (meta.get("source_case") == source_case
                        and meta.get("seed") == seed):
                        return item
                except (json.JSONDecodeError, IOError):
                    continue
        return None

    def init_case_dir(self, source_case: str, seed: int) -> Path:
        """Initialize or find the case directory (case0x/)."""
        existing = self._find_existing_case_dir(source_case, seed)
        if existing:
            if not self.overwrite:
                raise FileExistsError(f"Output case already exists: {existing}")
            self._case_dir = existing
            # Clear existing level subdirectories
            for item in list(existing.iterdir()):
                if item.is_dir() and re.match(r"^level\d+$", item.name):
                    for path in sorted(item.rglob("*"), reverse=True):
                        if path.is_file():
                            path.unlink()
                        elif path.is_dir():
                            path.rmdir()
                    item.rmdir()
                elif item.is_file():
                    item.unlink()
        else:
            case_num = self._next_case_number()
            self._case_dir = self.output_root / f"case{case_num:02d}"
            self._case_dir.mkdir(parents=True, exist_ok=True)

        return self._case_dir

    def write_case(
        self,
        level: int,
        intent_text: str,
        topology: dict,
        configs: dict[str, str],
        metadata: dict,
    ) -> Path:
        if self._case_dir is None:
            source_case = metadata.get("source_case", "unknown")
            seed = metadata.get("seed", 42)
            self.init_case_dir(source_case, seed)

        level_dir = self._case_dir / f"level{level}"
        configs_dir = level_dir / "configs"
        configs_dir.mkdir(parents=True, exist_ok=True)

        (level_dir / "intent.txt").write_text(intent_text.strip() + "\n", encoding="utf-8")
        (level_dir / "topology.json").write_text(
            json.dumps(topology, indent=2, ensure_ascii=False),
            encoding="utf-8",
        )
        for node, config in sorted(configs.items()):
            (configs_dir / f"{node}.cfg").write_text(config, encoding="utf-8")

        payload = dict(metadata)
        payload["generated_at"] = datetime.now(timezone.utc).isoformat()
        (level_dir / "metadata.json").write_text(
            json.dumps(payload, indent=2, ensure_ascii=False),
            encoding="utf-8",
        )
        return level_dir
