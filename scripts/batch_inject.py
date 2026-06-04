from __future__ import annotations

import argparse
import hashlib
import sys
from pathlib import Path

from bgp_validator.tools.error_injection.injector import ErrorInjectionOrchestrator
from bgp_validator.tools.error_injection.loader import ErrorInjectionCaseLoader


def _stable_seed(source_id: str) -> int:
    digest = hashlib.sha256(source_id.encode("utf-8")).digest()
    return int.from_bytes(digest[:8], "big") % (2**31 - 1)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Batch-generate injected error cases using the native caseXX/levelN layout")
    parser.add_argument("--sources-root", default="cases/bgp_examples", help="Root containing example1..example30")
    parser.add_argument("--target-root", default="cases", help="Target cases root directory (default: cases)")
    parser.add_argument("--examples", type=int, default=30, help="Number of examples to generate (default: 30)")
    parser.add_argument("--levels", default="1,2,3,4", help="Comma-separated levels to generate")
    parser.add_argument("--overwrite", action="store_true", help="Overwrite existing example directories")
    return parser


def parse_levels(raw: str) -> list[int]:
    levels: list[int] = []
    for item in raw.split(","):
        text = item.strip()
        if not text:
            continue
        value = int(text)
        if value not in {1, 2, 3, 4}:
            raise ValueError(f"Unsupported level: {value}")
        if value not in levels:
            levels.append(value)
    if not levels:
        raise ValueError("At least one level must be requested")
    return levels


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    sources_root = Path(args.sources_root).resolve()
    target_root = Path(args.target_root).resolve()
    levels = parse_levels(args.levels)
    examples = int(args.examples)
    overwrite = bool(args.overwrite)

    ok = 0
    failed = 0

    loader = ErrorInjectionCaseLoader()
    for example_id in range(1, examples + 1):
        source_dir = sources_root / f"example{example_id}"
        if not source_dir.exists():
            print(f"warn: missing source {source_dir}", file=sys.stderr)
            failed += len(levels)
            continue

        source_id = f"example{example_id}"
        seed = _stable_seed(source_id)
        try:
            case = loader.load(source_dir)
            written = ErrorInjectionOrchestrator(seed=seed, overwrite=overwrite).generate(
                case=case,
                output_root=str(target_root),
                levels=levels,
                profile="cisco_bgp",
            )
            if len(written) != len(levels):
                raise RuntimeError(f"incomplete_output: expected {len(levels)} levels, got {len(written)}")
            ok += len(written)
        except Exception as exc:
            failed += len(levels)
            print(f"warn: inject failed for {source_id}: {exc.__class__.__name__}: {exc}", file=sys.stderr)
            continue

    print(f"done: ok={ok} failed={failed}")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as exc:  # pragma: no cover
        print(f"error: {exc}", file=sys.stderr)
        raise SystemExit(2)
