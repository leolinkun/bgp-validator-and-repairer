#!/usr/bin/env python3
from __future__ import annotations

import argparse
import concurrent.futures
import ipaddress
import json
import os
import sys
import threading
import time
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parents[1]
SRC_ROOT = PROJECT_ROOT / "src"
if str(SRC_ROOT) not in sys.path:
    sys.path.insert(0, str(SRC_ROOT))

from bgp_validator.config import AppConfig
from bgp_validator.integrations.netconfbench import parse_config_blocks, parse_task
from bgp_validator.langchain.llm_adapter import LLMAdapter
from bgp_validator.langchain.llm_factory import build_chat_model
from bgp_validator.models import Property
from bgp_validator.planner.property_checks import build_property_checks
from bgp_validator.planner.topology_planner import TopologyPlanner
from bgp_validator.utils import cidr_to_ip_mask
from bgp_validator.verifiers.batfish_syntax import BatfishSyntaxVerifier
from bgp_validator.verifiers.global_intent import GlobalIntentVerifier


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Generate Cisco configs for imported NetConfBench cases")
    selector = parser.add_mutually_exclusive_group(required=True)
    selector.add_argument("--task-id")
    selector.add_argument("--task-ids")
    selector.add_argument("--all", action="store_true")
    parser.add_argument("--netconfbench-root", default=str(PROJECT_ROOT / "NetConfBench"))
    parser.add_argument("--target-root", default=str(PROJECT_ROOT / "cases" / "netconf"))
    parser.add_argument("--llm-provider", choices=["OPENAI", "GOOGLE", "DEEPSEEK"])
    parser.add_argument("--max-retries", type=int, default=3)
    parser.add_argument("--generation-mode", choices=["per-node", "whole-task"], default="per-node")
    parser.add_argument("--jobs", type=int, default=1, help="Number of NetConfBench tasks to generate concurrently")
    parser.add_argument("--node-jobs", type=int, default=1, help="Number of nodes to generate concurrently within each task")
    parser.add_argument("--validate-with-batfish", action=argparse.BooleanOptionalAction, default=True)
    parser.add_argument("--accept-property-pass", action="store_true")
    parser.add_argument("--resume", action="store_true")
    parser.add_argument("--baseline-only", action="store_true")
    return parser.parse_args()


def discover_task_ids(target_root: Path, netconfbench_root: Path) -> list[str]:
    if target_root.exists():
        imported = sorted(path.name for path in target_root.iterdir() if path.is_dir() and path.name.startswith("task_"))
        if imported:
            return imported
    return sorted(path.stem for path in (netconfbench_root / "metadata").glob("task_*.json"))


def selected_task_ids(args: argparse.Namespace) -> list[str]:
    if args.all:
        return _dedupe_preserve_order(discover_task_ids(Path(args.target_root), Path(args.netconfbench_root)))
    if args.task_ids:
        return _dedupe_preserve_order([item.strip() for item in args.task_ids.split(",") if item.strip()])
    return _dedupe_preserve_order([args.task_id])


def generate_for_task(
    task_id: str,
    netconfbench_root: Path,
    target_root: Path,
    adapter: LLMAdapter | None,
    max_retries: int,
    validate_with_batfish: bool,
    accept_property_pass: bool,
    resume: bool,
    baseline_only: bool,
    app_config: AppConfig | None,
    generation_mode: str = "per-node",
    node_jobs: int = 1,
    log=None,
) -> dict[str, Any]:
    log = log or (lambda message: None)
    started_at = time.time()
    log(f"[{task_id}] loading task")
    task = parse_task(task_id, netconfbench_root)
    case_dir = target_root / task.task_id
    topology_path = case_dir / "topology.json"
    if not topology_path.exists():
        raise FileNotFoundError(f"imported case is missing topology.json: {case_dir}")
    topology = json.loads(topology_path.read_text(encoding="utf-8"))
    expected_nodes = sorted(node["name"] for node in topology.get("nodes", []))
    configs_dir = case_dir / "configs"
    log(
        f"[{task.task_id}] nodes={len(expected_nodes)} mode="
        f"{'baseline' if baseline_only else generation_mode} validate_with_batfish={validate_with_batfish}"
    )
    if resume and _has_complete_configs(configs_dir, expected_nodes):
        log(f"[{task.task_id}] skipped_existing configs_dir={configs_dir}")
        return {"task_id": task.task_id, "status": "skipped_existing", "attempts": 0}

    errors: list[str] = []
    attempts = 1 if baseline_only else max(1, max_retries)
    try:
        if baseline_only:
            log(f"[{task.task_id}] generating deterministic baseline")
            configs = generate_baseline_configs(topology, task.prefix_origin_nodes, task.prefix_origins)
        elif generation_mode == "whole-task":
            configs = _generate_whole_task_configs(task, topology, adapter, attempts, errors, log)
        else:
            configs = _generate_per_node_configs(task, topology, adapter, attempts, errors, log, node_jobs)
        _validate_config_set(configs, expected_nodes)
        log(f"[{task.task_id}] parsed {len(configs)} configs")
        if validate_with_batfish:
            if app_config is None:
                raise ValueError("app_config_required_for_batfish_validation")
            log(f"[{task.task_id}] validating with Batfish")
            _validate_with_batfish(configs, topology, case_dir, app_config, accept_property_pass)
        _write_configs(configs_dir, configs)
        elapsed = time.time() - started_at
        log(f"[{task.task_id}] generated config_count={len(configs)} elapsed={elapsed:.1f}s output={configs_dir}")
        return {
            "task_id": task.task_id,
            "status": "generated",
            "attempts": attempts,
            "config_count": len(configs),
            "baseline_only": baseline_only,
            "generation_mode": generation_mode,
            "duration_seconds": round(elapsed, 3),
        }
    except Exception as exc:
        if not errors or not errors[-1].startswith("attempt"):
            errors.append(f"final: {exc.__class__.__name__}: {exc}")
        log(f"[{task.task_id}] failed attempts={attempts} elapsed={time.time() - started_at:.1f}s")
    elapsed = time.time() - started_at
    return {
        "task_id": task.task_id,
        "status": "failed",
        "attempts": attempts,
        "errors": errors,
        "baseline_only": baseline_only,
        "generation_mode": generation_mode,
        "duration_seconds": round(elapsed, 3),
    }


def generate_baseline_configs(
    topology: dict,
    prefix_origin_nodes: dict[str, dict[str, str]],
    prefix_origins: dict[str, dict[str, str]],
) -> dict[str, str]:
    as_map = {node["name"]: int(node["AS"]) for node in topology.get("nodes", [])}
    loopbacks = {node["name"]: node.get("lo0", "") for node in topology.get("nodes", [])}
    interfaces_by_node: dict[str, list[tuple[str, str]]] = defaultdict(list)
    neighbors_by_node: dict[str, list[tuple[str, int]]] = defaultdict(list)
    for edge in topology.get("edges", []):
        left = edge["node1"]
        right = edge["node2"]
        interfaces_by_node[left["name"]].append((left["interface"], left["ip address"]))
        interfaces_by_node[right["name"]].append((right["interface"], right["ip address"]))
        neighbors_by_node[left["name"]].append((right["ip address"].split("/")[0], as_map[right["name"]]))
        neighbors_by_node[right["name"]].append((left["ip address"].split("/")[0], as_map[left["name"]]))

    origin_prefixes_by_node: dict[str, list[str]] = defaultdict(list)
    for as_key, roles in prefix_origin_nodes.items():
        for role, node in roles.items():
            prefix = prefix_origins.get(str(as_key), {}).get(role)
            if prefix:
                origin_prefixes_by_node[node].append(prefix)

    configs = {}
    for node in sorted(as_map):
        lines = [f"hostname {node}", "!"]
        loopback = loopbacks.get(node)
        if loopback:
            ip, mask = cidr_to_ip_mask(loopback)
            lines.extend(["interface Loopback0", f" ip address {ip} {mask}", " no shutdown", "!"])
        for interface, cidr in interfaces_by_node.get(node, []):
            ip, mask = cidr_to_ip_mask(cidr)
            lines.extend([f"interface {interface}", f" ip address {ip} {mask}", " no shutdown", "!"])
        lines.extend([f"router bgp {as_map[node]}", " bgp log-neighbor-changes"])
        if loopback:
            loopback_ip, loopback_mask = cidr_to_ip_mask(loopback)
            lines.extend([f" bgp router-id {loopback_ip}", f" network {loopback_ip} mask {loopback_mask}"])
        for prefix in origin_prefixes_by_node.get(node, []):
            network = ipaddress.ip_network(prefix, strict=False)
            lines.insert(-2 if loopback else len(lines), f"ip route {network.network_address} {network.netmask} Null0")
            lines.append(f" network {network.network_address} mask {network.netmask}")
        for neighbor_ip, remote_as in sorted(neighbors_by_node.get(node, [])):
            lines.append(f" neighbor {neighbor_ip} remote-as {remote_as}")
        lines.extend(["!", "end", ""])
        configs[node] = "\n".join(lines)
    return configs


def _generate_whole_task_configs(
    task,
    topology: dict,
    adapter: LLMAdapter | None,
    attempts: int,
    errors: list[str],
    log,
) -> dict[str, str]:
    if adapter is None:
        raise ValueError("llm_adapter_required")
    for attempt in range(1, attempts + 1):
        try:
            log(f"[{task.task_id}] task attempt {attempt}/{attempts} invoking LLM")
            response_text = adapter.invoke_text(_build_whole_task_prompt(task, topology, attempt))
            log(f"[{task.task_id}] task attempt {attempt}/{attempts} parsing LLM output")
            configs = parse_config_blocks(response_text)
            log(f"[{task.task_id}] task attempt {attempt}/{attempts} parsed {len(configs)} configs")
            return configs
        except Exception as exc:
            error = f"task attempt {attempt}: {exc.__class__.__name__}: {exc}"
            errors.append(error)
            log(f"[{task.task_id}] {error}")
    raise ValueError(f"whole_task_generation_failed: {errors[-1] if errors else 'unknown'}")


def _generate_per_node_configs(
    task,
    topology: dict,
    adapter: LLMAdapter | None,
    attempts: int,
    errors: list[str],
    log,
    node_jobs: int,
) -> dict[str, str]:
    if adapter is None:
        raise ValueError("llm_adapter_required")
    node_jobs = max(1, int(node_jobs))
    configs: dict[str, str] = {}
    node_names = _topology_node_names(topology)
    if node_jobs == 1:
        for node_name in node_names:
            node_config = _generate_single_node_config(task, topology, node_name, adapter, attempts, errors, log)
            configs[node_name] = node_config
        return configs

    log(f"[{task.task_id}] generating nodes concurrently node_jobs={node_jobs}")
    with concurrent.futures.ThreadPoolExecutor(max_workers=node_jobs) as executor:
        futures = {
            executor.submit(_generate_single_node_config, task, topology, node_name, adapter, attempts, errors, log): node_name
            for node_name in node_names
        }
        for future in concurrent.futures.as_completed(futures):
            node_name = futures[future]
            configs[node_name] = future.result()
    return configs


def _generate_single_node_config(
    task,
    topology: dict,
    node_name: str,
    adapter: LLMAdapter,
    attempts: int,
    errors: list[str],
    log,
) -> str:
    for attempt in range(1, attempts + 1):
        try:
            log(f"[{task.task_id}] node={node_name} attempt {attempt}/{attempts} invoking LLM")
            response_text = adapter.invoke_text(_build_node_prompt(task, topology, node_name, attempt))
            log(f"[{task.task_id}] node={node_name} attempt {attempt}/{attempts} parsing LLM output")
            configs = parse_config_blocks(response_text)
            if node_name not in configs:
                raise ValueError(f"missing_config_block: {node_name}")
            if len(configs) != 1:
                raise ValueError(f"unexpected_config_block_count: expected 1 got {len(configs)}")
            log(f"[{task.task_id}] node={node_name} attempt {attempt}/{attempts} parsed config")
            return configs[node_name]
        except Exception as exc:
            error = f"node {node_name} attempt {attempt}: {exc.__class__.__name__}: {exc}"
            errors.append(error)
            log(f"[{task.task_id}] {error}")
    raise ValueError(f"node_generation_failed: {node_name}")


def _build_whole_task_prompt(task, topology: dict, attempt: int) -> str:
    return "\n".join(
        [
            task.prompt_text.strip(),
            "",
            "## Output Format Constraint",
            "Generate Cisco IOS router configs for every device in the imported topology.",
            "Use the exact node names and interface names from this JSON topology:",
            json.dumps(topology, ensure_ascii=False, indent=2),
            "",
            "Return only config blocks in this exact marker format:",
            "=== CONFIG: <node_name> ===",
            "<full Cisco IOS config>",
            "=== END CONFIG ===",
            "",
            "Do not include markdown fences, explanations, or missing nodes.",
            f"Retry attempt: {attempt}",
        ]
    )


def _build_node_prompt(task, topology: dict, node_name: str, attempt: int) -> str:
    node_context = _build_node_context(task, topology, node_name)
    return "\n".join(
        [
            task.prompt_text.strip(),
            "",
            "## Generation Scope",
            f"Generate the Cisco IOS config for exactly one node: {node_name}.",
            "Do not output any config for any other node.",
            "Use the node context below as the source of truth for interfaces and neighbors.",
            json.dumps(node_context, ensure_ascii=False, indent=2),
            "",
            "## Output Format Constraint",
            "Return exactly one config block in this exact marker format:",
            f"=== CONFIG: {node_name} ===",
            "<full Cisco IOS config>",
            "=== END CONFIG ===",
            "",
            "Do not include markdown fences, explanations, or extra blocks.",
            f"Retry attempt: {attempt}",
        ]
    )


def _build_node_context(task, topology: dict, node_name: str) -> dict[str, Any]:
    as_map = {node["name"]: int(node["AS"]) for node in topology.get("nodes", [])}
    node_entry = next((node for node in topology.get("nodes", []) if node["name"] == node_name), None)
    if node_entry is None:
        raise ValueError(f"unknown_node: {node_name}")
    loopback = node_entry.get("lo0") or node_entry.get("Loopback0") or node_entry.get("loopback")
    interfaces: list[dict[str, str]] = []
    neighbors: list[dict[str, Any]] = []
    for edge in topology.get("edges", []):
        left = edge["node1"]
        right = edge["node2"]
        if left["name"] == node_name:
            interfaces.append({"name": left["interface"], "ip": left["ip address"]})
            neighbors.append(
                {
                    "neighbor": right["name"],
                    "neighbor_as": as_map[right["name"]],
                    "local_interface": left["interface"],
                    "local_ip": left["ip address"],
                    "neighbor_ip": right["ip address"],
                }
            )
        elif right["name"] == node_name:
            interfaces.append({"name": right["interface"], "ip": right["ip address"]})
            neighbors.append(
                {
                    "neighbor": left["name"],
                    "neighbor_as": as_map[left["name"]],
                    "local_interface": right["interface"],
                    "local_ip": right["ip address"],
                    "neighbor_ip": left["ip address"],
                }
            )
    origin_prefixes = task.prefix_origins.get(str(as_map[node_name]), {})
    origin_nodes = task.prefix_origin_nodes.get(str(as_map[node_name]), {})
    return {
        "node": node_name,
        "asn": as_map[node_name],
        "loopback": loopback,
        "interfaces": sorted(interfaces, key=lambda item: item["name"]),
        "neighbors": sorted(neighbors, key=lambda item: item["neighbor"]),
        "origin_prefixes": origin_prefixes,
        "origin_nodes": origin_nodes,
        "requirements": task.requirements_text,
    }


def _topology_node_names(topology: dict) -> list[str]:
    return sorted(node["name"] for node in topology.get("nodes", []))


def _dedupe_preserve_order(items: list[str]) -> list[str]:
    seen: set[str] = set()
    deduped: list[str] = []
    for item in items:
        if item and item not in seen:
            deduped.append(item)
            seen.add(item)
    return deduped


def _validate_config_set(configs: dict[str, str], expected_nodes: list[str]) -> None:
    expected = set(expected_nodes)
    actual = set(configs)
    missing = sorted(expected - actual)
    unknown = sorted(actual - expected)
    if missing or unknown:
        raise ValueError(f"config_node_mismatch: missing={missing} unknown={unknown}")
    for node, config in configs.items():
        if not config.strip():
            raise ValueError(f"empty_config: {node}")


def _validate_with_batfish(
    configs: dict[str, str],
    topology: dict,
    case_dir: Path,
    app_config: AppConfig,
    accept_property_pass: bool,
) -> None:
    verifier = BatfishSyntaxVerifier(
        batfish_host=app_config.batfish_host,
        batfish_network=app_config.batfish_network,
    )
    issues, snapshot_context = verifier.verify(configs, run_dir=case_dir / ".batfish_validate")
    if issues:
        raise ValueError("batfish_parse_failed: " + "; ".join(issue.message for issue in issues[:3]))
    if not accept_property_pass:
        return
    properties_path = case_dir / "properties.json"
    if not properties_path.exists():
        return
    properties = [Property.model_validate(item) for item in json.loads(properties_path.read_text(encoding="utf-8"))]
    if not properties:
        return
    topology_plan = TopologyPlanner().build(topology)
    checks = build_property_checks(properties, topology_plan)
    facts = verifier.collect_fact_bundle(snapshot_context)
    issues = GlobalIntentVerifier().verify(
        configs,
        topology_plan,
        checks,
        batfish_facts=facts,
        batfish_query_service=verifier.query_service,
        snapshot_context=snapshot_context,
    )
    if issues:
        raise ValueError("property_acceptance_failed: " + "; ".join(issue.message for issue in issues[:3]))


def _has_complete_configs(configs_dir: Path, expected_nodes: list[str]) -> bool:
    return configs_dir.exists() and sorted(path.stem for path in configs_dir.glob("*.cfg")) == sorted(expected_nodes)


def _write_configs(configs_dir: Path, configs: dict[str, str]) -> None:
    configs_dir.mkdir(parents=True, exist_ok=True)
    for path in configs_dir.glob("*.cfg"):
        path.unlink()
    for node, config in configs.items():
        (configs_dir / f"{node}.cfg").write_text(config, encoding="utf-8")


def _build_llm_adapter(args: argparse.Namespace) -> tuple[LLMAdapter | None, AppConfig | None]:
    if args.baseline_only:
        return None, None
    if args.llm_provider:
        os.environ["BGP_VALIDATOR_LLM_PROVIDER"] = args.llm_provider
    config = AppConfig.from_env(PROJECT_ROOT)
    llm = build_chat_model(config.llm_provider, config.llm_model, config.active_llm_api_key)
    return LLMAdapter(llm), config


def write_report(target_root: Path, results: list[dict[str, Any]]) -> None:
    payload = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "task_count": len(results),
        "statuses": dict(Counter(item.get("status", "") for item in results)),
        "results": results,
    }
    target_root.mkdir(parents=True, exist_ok=True)
    (target_root / "_generate_report.json").write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")


def main() -> int:
    args = parse_args()
    netconfbench_root = Path(args.netconfbench_root).resolve()
    target_root = Path(args.target_root).resolve()
    task_ids = selected_task_ids(args)
    jobs = max(1, int(args.jobs))
    node_jobs = max(1, int(args.node_jobs))
    log = _terminal_logger()
    if args.validate_with_batfish and jobs > 1:
        log("Batfish validation uses a shared network/snapshot; forcing task-level jobs=1")
        jobs = 1
    log(
        "NetConfBench config generation started: "
        f"tasks={len(task_ids)} target_root={target_root} "
        f"provider={args.llm_provider or os.getenv('BGP_VALIDATOR_LLM_PROVIDER', 'auto')} "
        f"resume={args.resume} validate_with_batfish={args.validate_with_batfish} "
        f"jobs={jobs} node_jobs={node_jobs}"
    )
    adapter, app_config = _build_llm_adapter(args)
    if args.validate_with_batfish and app_config is None:
        app_config = SimpleNamespace(
            batfish_host=os.getenv("BGP_VALIDATOR_BATFISH_HOST", "localhost"),
            batfish_network=os.getenv("BGP_VALIDATOR_BATFISH_NETWORK", "langchain-bgp-validator"),
        )
    results = []
    if jobs == 1:
        for index, task_id in enumerate(task_ids, start=1):
            log(f"[{index}/{len(task_ids)}] task {task_id}")
            result = _run_task_generation(
                task_id,
                netconfbench_root,
                target_root,
                adapter,
                args,
                app_config,
                node_jobs,
                log,
            )
            results.append(result)
            log(f"[{index}/{len(task_ids)}] task {task_id} status={result.get('status')} attempts={result.get('attempts')}")
            write_report(target_root, results)
            log(f"Progress report updated: {target_root / '_generate_report.json'}")
    else:
        with concurrent.futures.ThreadPoolExecutor(max_workers=jobs) as executor:
            futures = {
                executor.submit(
                    _run_task_generation,
                    task_id,
                    netconfbench_root,
                    target_root,
                    adapter,
                    args,
                    app_config,
                    node_jobs,
                    log,
                ): (index, task_id)
                for index, task_id in enumerate(task_ids, start=1)
            }
            for future in concurrent.futures.as_completed(futures):
                index, task_id = futures[future]
                try:
                    result = future.result()
                except Exception as exc:
                    result = _task_failure_result(task_id, exc)
                    log(f"[{index}/{len(task_ids)}] task {task_id} crashed: {exc.__class__.__name__}: {exc}")
                results.append(result)
                log(f"[{index}/{len(task_ids)}] task {task_id} status={result.get('status')} attempts={result.get('attempts')}")
                write_report(target_root, results)
                log(f"Progress report updated: {target_root / '_generate_report.json'}")
    write_report(target_root, results)
    generated = sum(1 for item in results if item.get("status") == "generated")
    skipped = sum(1 for item in results if item.get("status") == "skipped_existing")
    failed = sum(1 for item in results if item.get("status") == "failed")
    log(f"Generated configs for {generated}/{len(results)} NetConfBench tasks")
    log(f"Skipped existing: {skipped}; failed: {failed}")
    log(f"Report: {target_root / '_generate_report.json'}")
    return 0 if generated + skipped == len(results) else 1


def _run_task_generation(
    task_id: str,
    netconfbench_root: Path,
    target_root: Path,
    adapter: LLMAdapter | None,
    args: argparse.Namespace,
    app_config: AppConfig | None,
    node_jobs: int,
    log,
) -> dict[str, Any]:
    return generate_for_task(
        task_id=task_id,
        netconfbench_root=netconfbench_root,
        target_root=target_root,
        adapter=adapter,
        max_retries=args.max_retries,
        validate_with_batfish=args.validate_with_batfish,
        accept_property_pass=args.accept_property_pass,
        resume=args.resume,
        baseline_only=args.baseline_only,
        app_config=app_config,
        generation_mode=args.generation_mode,
        node_jobs=node_jobs,
        log=log,
    )


def _task_failure_result(task_id: str, exc: Exception) -> dict[str, Any]:
    return {
        "task_id": task_id,
        "status": "failed",
        "attempts": 0,
        "errors": [f"task_crashed: {exc.__class__.__name__}: {exc}"],
        "duration_seconds": 0.0,
    }


def _terminal_logger():
    lock = threading.Lock()

    def log(message: str) -> None:
        with lock:
            print(f"{datetime.now().strftime('%H:%M:%S')} {message}", flush=True)

    return log


if __name__ == "__main__":
    raise SystemExit(main())
