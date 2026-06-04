from __future__ import annotations

import argparse
import sys
from pathlib import Path

from bgp_validator.tools.error_injection.injector import ErrorInjectionOrchestrator
from bgp_validator.tools.error_injection.loader import ErrorInjectionCaseLoader


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Generate erroneous BGP configs from a golden case")
    parser.add_argument("--case", required=True, help="Golden case directory containing golden_configs/")
    parser.add_argument("--out", default="", help="Output root directory for generated error cases (default: cases/)")
    parser.add_argument("--seed", type=int, default=42, help="Random seed for deterministic selection")
    parser.add_argument("--levels", default="1,2,3,4", help="Comma-separated levels to generate, e.g. 1,2,4")
    parser.add_argument("--overwrite", action="store_true", help="Overwrite existing output case directories")
    parser.add_argument("--profile", default="cisco_bgp", help="Reserved profile name")
    return parser


def parse_levels(raw: str) -> list[int]:
    levels: list[int] = []
    for item in raw.split(","):
        value = item.strip()
        if not value:
            continue
        level = int(value)
        if level not in {1, 2, 3, 4}:
            raise ValueError(f"Unsupported level: {level}")
        if level not in levels:
            levels.append(level)
    if not levels:
        raise ValueError("At least one level must be requested")
    return levels


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    case = ErrorInjectionCaseLoader().load(Path(args.case))
    levels = parse_levels(args.levels)
    output_root = args.out if args.out else "cases"
    written = ErrorInjectionOrchestrator(seed=args.seed, overwrite=args.overwrite).generate(
        case=case,
        output_root=output_root,
        levels=levels,
        profile=args.profile,
    )
    for path in written:
        print(path)
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as exc:  # pragma: no cover - CLI error path
        print(f"error: {exc}", file=sys.stderr)
        raise SystemExit(2)
