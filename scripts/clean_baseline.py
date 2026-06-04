#!/usr/bin/env python3
"""Delete task directories under runs/baseline by property type."""
from __future__ import annotations

import json
import shutil
import sys
from pathlib import Path


BASELINE = Path("runs/baseline")
BY_TYPE = BASELINE / "_by_type"
SKIP_FILES = {"_empty.json", "_index.json"}


def load_property_types() -> dict[str, dict]:
    buckets = {}
    for f in sorted(BY_TYPE.glob("*.json")):
        if f.name in SKIP_FILES:
            continue
        data = json.loads(f.read_text(encoding="utf-8"))
        buckets[f.stem] = data
    return buckets


def existing_dirs(task_ids: list[str]) -> list[Path]:
    return [BASELINE / tid for tid in task_ids if (BASELINE / tid).is_dir()]


def main() -> None:
    buckets = load_property_types()
    if not buckets:
        print("no property type buckets found", file=sys.stderr)
        sys.exit(1)

    entries = []
    for name, data in buckets.items():
        task_ids = data.get("task_ids", [])
        existing = existing_dirs(task_ids)
        entries.append((name, task_ids, existing))

    print("Property types:\n")
    for i, (name, task_ids, existing) in enumerate(entries, 1):
        tag = " [ALL DELETED]" if not existing else ""
        print(f"  {i:>2}. {name}  (total: {len(task_ids)}, dirs on disk: {len(existing)}){tag}")

    print(f"\n  0. exit")

    try:
        choice = input("\nEnter number to delete: ").strip()
    except (EOFError, KeyboardInterrupt):
        print()
        sys.exit(0)

    if not choice.isdigit():
        print("invalid input", file=sys.stderr)
        sys.exit(1)

    idx = int(choice)
    if idx == 0:
        print("exiting")
        sys.exit(0)

    if not (1 <= idx <= len(entries)):
        print(f"number out of range (1-{len(entries)})", file=sys.stderr)
        sys.exit(1)

    name, task_ids, existing = entries[idx - 1]
    if not existing:
        print(f"no directories on disk for '{name}'")
        sys.exit(0)

    print(f"\nWill delete {len(existing)} directories for '{name}':")
    for d in sorted(existing)[:10]:
        print(f"  {d.name}")
    if len(existing) > 10:
        print(f"  ... and {len(existing) - 10} more")

    try:
        confirm = input("\nType 'yes' to confirm: ").strip()
    except (EOFError, KeyboardInterrupt):
        print()
        sys.exit(0)

    if confirm != "yes":
        print("cancelled")
        sys.exit(0)

    for d in existing:
        shutil.rmtree(d)
        print(f"  deleted {d.name}")

    print(f"\ndone — {len(existing)} directories removed")


if __name__ == "__main__":
    main()
