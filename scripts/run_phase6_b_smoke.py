#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
import sys
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
SRC_ROOT = PROJECT_ROOT / "src"
if str(SRC_ROOT) not in sys.path:
    sys.path.insert(0, str(SRC_ROOT))

from bgp_validator.io.case_loader import CaseLoader
from bgp_validator.integrations.netconfbench import expand_property_prefixes, parse_task
from bgp_validator.planner.property_checks import build_property_checks
from bgp_validator.planner.topology_planner import TopologyPlanner
from bgp_validator.verifiers.global_intent import GlobalIntentVerifier


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Run Phase 6B verifier trigger smoke")
    parser.add_argument("--cases-root", default=str(PROJECT_ROOT / "cases" / "netconf"))
    parser.add_argument("--netconfbench-root", default=str(PROJECT_ROOT / "NetConfBench"))
    parser.add_argument("--sample", default="_phase6_b_sample.json")
    parser.add_argument("--output", default=str(PROJECT_ROOT / "reports" / "phase6_b_trigger.json"))
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    cases_root = Path(args.cases_root)
    netconfbench_root = Path(args.netconfbench_root)
    sample_path = Path(args.sample)
    if not sample_path.is_absolute():
        sample_path = cases_root / sample_path
    payload = json.loads(sample_path.read_text(encoding="utf-8"))
    sample = payload.get("sample", payload)
    loader = CaseLoader()
    verifier = GlobalIntentVerifier()
    stats = defaultdict(lambda: {"fire": 0, "no_fire": 0, "error": 0, "tasks": []})

    for property_type, task_ids in sample.items():
        for task_id in task_ids:
            entry = {"task_id": task_id, "issues": [], "error": ""}
            try:
                case = loader.load(cases_root / task_id)
                topology_plan = TopologyPlanner().build(case.topology)
                properties = [prop for prop in case.properties if prop.type == property_type]
                if not properties:
                    task = parse_task(task_id, netconfbench_root)
                    for raw_property in task.properties:
                        if raw_property.get("type") != property_type:
                            continue
                        expanded, reason = expand_property_prefixes(raw_property, task)
                        if expanded is None:
                            raise ValueError(reason)
                        properties.append(expanded)
                if not properties:
                    stats[property_type]["no_fire"] += 1
                    entry["error"] = "no_property_in_case"
                    stats[property_type]["tasks"].append(entry)
                    continue
                property_checks = build_property_checks(properties, topology_plan)
                # This smoke is verifier-only. Without Batfish facts on disk, use an empty bundle shape
                # and count internal exceptions separately; real trigger runs should pass normalized facts.
                from bgp_validator.models import BatfishFactBundle, PolicyPlan

                issues = verifier.verify(
                    configs=dict(case.configs),
                    topology_plan=topology_plan,
                    intent_checks=property_checks,
                    policy_plan=PolicyPlan(),
                    batfish_facts=BatfishFactBundle(available=True, source="batfish", snapshot_name="phase6-b", routes_or_bgp_rib=[]),
                )
                entry["issues"] = [issue.code for issue in issues]
                if issues:
                    stats[property_type]["fire"] += 1
                else:
                    stats[property_type]["no_fire"] += 1
            except Exception as exc:
                stats[property_type]["error"] += 1
                entry["error"] = str(exc)
            stats[property_type]["tasks"].append(entry)

    output = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "stats": stats,
    }
    output_path = Path(args.output)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(output, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"Wrote {output_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
