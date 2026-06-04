from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
import ipaddress
from pathlib import Path
import re
from typing import Any

from bgp_validator.diagnostics.accessors import (
    diagnostic_code as issue_code,
    diagnostic_code_alias as issue_code_alias,
    diagnostic_evidence as issue_evidence_map,
    diagnostic_id as issue_id,
    diagnostic_message as issue_message,
    diagnostic_neighbor as issue_neighbor,
    diagnostic_node as issue_node,
    diagnostic_stage as issue_stage,
)
from bgp_validator.models import (
    ConfigPatch,
    DeterministicSkip,
    Diagnostic,
    NeighborPlan,
    PatchRejection,
    PatchOperation,
    RepairHistoryEntry,
    StrategyDecisionLog,
    SyntaxRewriteRequest,
    SyntaxRewriteResult,
    SyntaxRewriteRound,
)
from bgp_validator.langchain.llm_adapter import LLMStructuredOutputError
from bgp_validator.repair_strategy import RepairStrategySelector, StrategyDecision
from bgp_validator.utils import diff_text


@dataclass
class RepairContext:
    state: Any
    syntax_verifier: Any
    local_verifier: Any
    global_verifier: Any
    run_dir: Path | None = None
    syntax_rewriter: Any = None
    patch_planner: Any = None
    strategy_selector: RepairStrategySelector | None = None
    strategy_decisions: dict[str, StrategyDecision] = field(default_factory=dict)
    disable_feedback: bool = False
    disable_multi_patch: bool = False
    agent_mode: str = "standard"
    ablation_label: str = "baseline"
    last_patch: ConfigPatch | None = None
    last_patches: list[ConfigPatch] = field(default_factory=list)
    last_diff: dict[str, str] = field(default_factory=dict)
    last_rejection: PatchRejection | None = None
    last_deterministic_skip: PatchRejection | None = None
    last_deterministic_skip_candidates: list[str] = field(default_factory=list)
    last_deterministic_skip_details: dict[str, Any] = field(default_factory=dict)
    recent_rejections: list[PatchRejection] = field(default_factory=list)
    last_applied_patches: list[ConfigPatch] = field(default_factory=list)
    agent_trace: list[dict[str, Any]] = field(default_factory=list)


def _rejection_payload(rejection: PatchRejection) -> dict[str, Any]:
    return rejection.model_dump(mode="json")


def build_patch_rejection(
    reason: str,
    *,
    patch: ConfigPatch | None = None,
    reason_code: str | None = None,
    offending_op_index: int | None = None,
    offending_node: str | None = None,
) -> PatchRejection:
    lowered = reason.lower()
    code = reason_code
    if code is None:
        if "unknown nodes" in lowered or "unknown node" in lowered:
            code = "validator.target_node_unknown"
        elif "unsupported operation" in lowered:
            code = "validator.unsupported_op"
        elif "issue ids" in lowered or "active global issue ids" in lowered or "reference issue ids" in lowered:
            code = "validator.matched_issue_missing"
        elif "could not match search text" in lowered or "not found" in lowered:
            code = "applier.search_not_found"
        elif "empty" in lowered and "replacement" in lowered:
            code = "applier.empty_replacement"
        elif "global" in lowered or "destination origination" in lowered or "policy repair" in lowered:
            code = "validator.global_constraint_violation"
        elif "planner returned none" in lowered or "no patch" in lowered:
            code = "llm.no_patch_returned"
        else:
            code = "validator.minimal_patch_violation"
    return PatchRejection(
        reason_code=code,
        message=reason,
        offending_op_index=offending_op_index,
        offending_node=offending_node,
        matched_issue_ids=list(patch.matched_issue_ids) if patch is not None else [],
        raw_patch=patch.model_dump(mode="json") if patch is not None else None,
    )


class TraceRecorder:
    def __init__(self, context: RepairContext):
        self.context = context

    def record_trace(self, event: str, payload: dict[str, Any]) -> None:
        self.context.agent_trace.append(
            {
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "stage": self.context.state.stage,
                "event": event,
                "payload": payload,
            }
        )

    def diff_configs(self) -> dict[str, str]:
        self.record_trace("diff_configs", {"changed_nodes": sorted(self.context.last_diff)})
        return dict(self.context.last_diff)

    def record_history(self, round_index: int) -> None:
        patches = self.context.last_patches or ([self.context.last_patch] if self.context.last_patch is not None else [])
        if not patches or not self.context.last_diff:
            return
        for patch in patches:
            patch_nodes = set(patch.target_nodes)
            diff = {
                node: text
                for node, text in self.context.last_diff.items()
                if node in patch_nodes
            }
            if not diff:
                continue
            self.context.state.repair_history.append(
                RepairHistoryEntry(
                    round_index=round_index,
                    stage=self.context.state.stage,
                    patch=patch,
                    diff=diff,
                    applied_at=datetime.now(timezone.utc),
                )
            )


class VerificationCoordinator:
    def __init__(self, context: RepairContext, tracing: TraceRecorder):
        self.context = context
        self.tracing = tracing

    def init_batfish_snapshot(self) -> dict[str, Any]:
        previous_snapshot = self.context.state.batfish_snapshot_context
        delete_snapshot = getattr(self.context.syntax_verifier, "delete_snapshot", None)
        if previous_snapshot is not None and callable(delete_snapshot):
            try:
                delete_snapshot(previous_snapshot)
            except Exception:
                pass
        snapshot_context = self.context.syntax_verifier.init_snapshot(self.context.state.configs, run_dir=self.context.run_dir)
        self.context.state.batfish_snapshot_context = snapshot_context
        self.context.state.batfish_question_rows = {}
        self.tracing.record_trace(
            "init_batfish_snapshot",
            {
                "initialized": snapshot_context.initialized,
                "snapshot_name": snapshot_context.snapshot_name,
                "error": snapshot_context.error,
            },
        )
        return snapshot_context.model_dump()

    def read_batfish_facts(self) -> dict[str, Any]:
        if self.context.state.batfish_snapshot_context is None:
            self.init_batfish_snapshot()
        fact_bundle = self.context.syntax_verifier.collect_fact_bundle(self.context.state.batfish_snapshot_context)
        self.context.state.batfish_fact_bundle = fact_bundle
        self.context.state.batfish_question_rows.update(self.context.syntax_verifier.get_recorded_question_rows())
        self.tracing.record_trace(
            "read_batfish_facts",
            {
                "available": fact_bundle.available,
                "snapshot_name": fact_bundle.snapshot_name,
                "error": fact_bundle.error,
                "route_rows": len(fact_bundle.routes_or_bgp_rib),
            },
        )
        return fact_bundle.model_dump()

    def run_syntax_verifier(self) -> list[dict[str, Any]]:
        self.context.state.stage = "syntax"
        self.init_batfish_snapshot()
        parse_issues = self.context.syntax_verifier.run_parse_checks(
            self.context.state.configs,
            self.context.state.batfish_snapshot_context,
        )
        self.context.state.batfish_question_rows.update(self.context.syntax_verifier.get_recorded_question_rows())
        self.context.state.issues = parse_issues
        self.tracing.record_trace(
            "run_syntax_verifier",
            {
                "issue_count": len(self.context.state.issues),
                "batfish_initialized": bool(
                    self.context.state.batfish_snapshot_context
                    and self.context.state.batfish_snapshot_context.initialized
                ),
            },
        )
        return [issue.model_dump() for issue in self.context.state.issues]

    def run_local_verifier(self) -> list[dict[str, Any]]:
        self.context.state.stage = "local"
        self.init_batfish_snapshot()
        self.read_batfish_facts()
        local_issues = self.context.local_verifier.verify(
            self.context.state.configs,
            self.context.state.topology_plan,
            self.context.state.policy_plan,
            batfish_facts=self.context.state.batfish_fact_bundle,
        )
        reference_issues = [
            issue.model_copy(update={"stage_detected": "local"})
            for issue in self.context.syntax_verifier.run_reference_checks(self.context.state.batfish_snapshot_context)
        ]
        self.context.state.batfish_question_rows.update(self.context.syntax_verifier.get_recorded_question_rows())
        self.context.state.issues = reference_issues + local_issues
        self.tracing.record_trace("run_local_verifier", {"issue_count": len(self.context.state.issues)})
        return [issue.model_dump() for issue in self.context.state.issues]

    def run_global_verifier(self) -> list[dict[str, Any]]:
        self.context.state.stage = "global"
        self.init_batfish_snapshot()
        self.read_batfish_facts()
        self.context.state.issues = self.context.global_verifier.verify(
            self.context.state.configs,
            self.context.state.topology_plan,
            self.context.state.case.intent_checks,
            self.context.state.policy_plan,
            batfish_facts=self.context.state.batfish_fact_bundle,
            batfish_query_service=self.context.syntax_verifier.query_service,
            snapshot_context=self.context.state.batfish_snapshot_context,
        )
        self.tracing.record_trace("run_global_verifier", {"issue_count": len(self.context.state.issues)})
        return [issue.model_dump() for issue in self.context.state.issues]


class IssueClassifier:
    def __init__(self, context: RepairContext, tracing: TraceRecorder):
        self.context = context
        self.tracing = tracing

    def classify_issues(self) -> dict[str, Any]:
        decisions: list[StrategyDecision] = []
        if self.context.strategy_selector is not None:
            decisions = self.context.strategy_selector.decide_batch(list(self.context.state.issues))
            self.context.strategy_decisions = {decision.issue_id: decision for decision in decisions}
            self.context.state.strategy_decisions.append(
                StrategyDecisionLog(
                    round_index=self.context.state.rounds,
                    stage=self.context.state.stage,
                    decisions=[decision.model_dump(mode="json") for decision in decisions],
                )
            )
        grouped: dict[str, list[str]] = {}
        by_source: dict[str, int] = {}
        for issue in self.context.state.issues:
            grouped.setdefault(issue_code(issue), []).append(issue_id(issue))
            by_source[issue.source] = by_source.get(issue.source, 0) + 1
        payload = {
            "stage": self.context.state.stage,
            "count": len(self.context.state.issues),
            "by_type": grouped,
            "by_source": by_source,
            "strategy_decisions": [decision.model_dump(mode="json") for decision in decisions],
        }
        self.tracing.record_trace("classify_issues", payload)
        return payload


class PatchSupport:
    def __init__(self, context: RepairContext):
        self.context = context

    def build_node_topology_context(self, node: str) -> dict[str, Any]:
        if self.context.state.topology_plan is None:
            return {}
        return {
            "node": node,
            "neighbors": [
                neighbor.model_dump(mode="json")
                for neighbor in self.context.state.topology_plan.bgp_neighbors.get(node, [])
            ],
            "interfaces": self.context.state.topology_plan.interfaces.get(node, {}),
            "advertised_networks": self.context.state.topology_plan.advertised_networks.get(node, []),
            "as_number": self.context.state.topology_plan.as_map.get(node),
        }

    def resolve_named_structure_target(self, issue) -> tuple[str, str]:
        evidence = issue_evidence_map(issue)
        normalized_row = evidence.get("normalized_row", {})
        structure_name = str(
            normalized_row.get("structure_name")
            or evidence.get("Structure_Name")
            or evidence.get("StructureName")
            or evidence.get("Name")
            or ""
        ).strip()
        structure_type = str(normalized_row.get("structure_type") or "").strip().lower()
        usage = str(normalized_row.get("usage") or "").strip().lower()

        if "community-list" in structure_type:
            return "community-list", structure_name
        if "route-map" in structure_type:
            return "route-map", structure_name
        if "prefix-list" in structure_type:
            return "prefix-list", structure_name
        if "ipv4 acl" in structure_type or structure_type in {"acl", "access-list", "access list"}:
            return "ipv4 acl", structure_name
        if "as-path" in structure_type:
            return "as-path access-list", structure_name
        if not structure_type and ("community-list" in usage or "match community" in usage):
            return "community-list", structure_name
        if not structure_type and "route-map" in usage:
            return "route-map", structure_name
        if not structure_type and "prefix-list" in usage:
            return "prefix-list", structure_name
        if not structure_type and ("distribute-list access-list" in usage or "access-list" in usage):
            return "ipv4 acl", structure_name
        if not structure_type and "as-path" in usage:
            return "as-path access-list", structure_name
        return "", structure_name

    def has_named_structure_definition(self, node: str, target_type: str, structure_name: str) -> bool:
        config_text = self.context.state.configs.get(node, "")
        if not config_text or not structure_name:
            return False
        if target_type == "community-list":
            pattern = rf"(?im)^\s*ip\s+community-list\s+(?:(?:standard|expanded)\s+)?{re.escape(structure_name)}\b"
            return re.search(pattern, config_text) is not None
        if target_type == "route-map":
            pattern = rf"(?im)^\s*route-map\s+{re.escape(structure_name)}\b"
            return re.search(pattern, config_text) is not None
        if target_type == "prefix-list":
            pattern = rf"(?im)^\s*ip\s+prefix-list\s+{re.escape(structure_name)}\b"
            return re.search(pattern, config_text) is not None
        if target_type == "ipv4 acl":
            pattern = rf"(?im)^\s*(?:ip\s+access-list\s+\S+\s+{re.escape(structure_name)}|access-list\s+{re.escape(structure_name)})\b"
            return re.search(pattern, config_text) is not None
        if target_type == "as-path access-list":
            pattern = rf"(?im)^\s*ip\s+as-path\s+access-list\s+{re.escape(structure_name)}\b"
            return re.search(pattern, config_text) is not None
        return False

    def find_neighbor_remote_as_line(self, node: str, neighbor_name: str) -> str | None:
        for neighbor in self.context.state.topology_plan.bgp_neighbors.get(node, []):
            if neighbor.neighbor != neighbor_name:
                continue
            peer_ips = [neighbor.neighbor_ip]
            peer_ips.extend(
                sorted(
                    ip
                    for ip in self.topology_ips_for_node(neighbor.neighbor)
                    if ip and ip != neighbor.neighbor_ip
                )
            )
            for peer_ip in peer_ips:
                match = re.search(
                    rf"^\s*neighbor {re.escape(peer_ip)} remote-as \d+\s*$",
                    self.context.state.configs.get(node, ""),
                    re.MULTILINE,
                )
                if match:
                    return match.group(0)
            break
        return None

    def find_wrong_neighbor_remote_as_line(self, node: str, remote_as: int) -> str | None:
        config_text = self.context.state.configs.get(node, "")
        if not config_text:
            return None
        expected_ips = {
            neighbor.neighbor_ip
            for neighbor in self.context.state.topology_plan.bgp_neighbors.get(node, [])
        }
        for neighbor in self.context.state.topology_plan.bgp_neighbors.get(node, []):
            expected_ips.update(self.topology_ips_for_node(neighbor.neighbor))
        candidates: list[str] = []
        for match in re.finditer(r"^\s*neighbor\s+(\S+)\s+remote-as\s+(\d+)\s*$", config_text, re.MULTILINE):
            neighbor_ip, configured_as = match.group(1), int(match.group(2))
            if configured_as == remote_as and neighbor_ip not in expected_ips:
                candidates.append(match.group(0))
        if len(candidates) != 1:
            self.context.last_deterministic_skip_candidates = list(candidates)
            self.context.last_deterministic_skip_details = {
                "node": node,
                "remote_as": remote_as,
                "candidate_count": len(candidates),
            }
            return None
        return candidates[0]

    def topology_ips_for_node(self, node: str, include_fallback: str = "") -> set[str]:
        ips = {
            str(cidr).split("/", 1)[0].strip()
            for cidr in self.context.state.topology_plan.interfaces.get(node, {}).values()
            if str(cidr).strip()
        }
        if include_fallback:
            ips.add(include_fallback)
        return {ip for ip in ips if ip}

    def topology_ip_owner(self, ip: str) -> str:
        if not ip:
            return ""
        for node, interfaces in self.context.state.topology_plan.interfaces.items():
            for cidr in interfaces.values():
                if str(cidr).split("/", 1)[0].strip() == ip:
                    return node
        return ""

    def find_interface_ip_line(self, node: str, interface_name: str, actual_ip: str) -> str | None:
        config_text = self.context.state.configs.get(node, "")
        if not config_text or not interface_name or not actual_ip:
            return None
        in_interface = False
        candidates: list[str] = []
        for line in config_text.splitlines():
            stripped = line.strip()
            if stripped == f"interface {interface_name}":
                in_interface = True
                continue
            if in_interface and (line.startswith("interface ") or stripped == "!"):
                in_interface = False
            if in_interface and stripped.startswith("ip address "):
                candidates.append(line)
                if actual_ip in stripped.split():
                    return line
        self.context.last_deterministic_skip_candidates = list(candidates)
        self.context.last_deterministic_skip_details = {
            "node": node,
            "interface_name": interface_name,
            "actual_ip": actual_ip,
            "candidate_count": len(candidates),
        }
        return None

    def find_router_bgp_line(self, node: str) -> str:
        for line in self.context.state.configs.get(node, "").splitlines():
            stripped = line.strip()
            if stripped.startswith("router bgp "):
                return stripped
        return ""

    def find_last_bgp_network_line(self, node: str) -> str:
        bgp_block = self.extract_router_bgp_block(self.context.state.configs.get(node, ""))
        last_network_line = ""
        for line in bgp_block.splitlines():
            stripped = line.strip()
            if stripped.startswith("network "):
                last_network_line = line
        return last_network_line.strip()

    def find_line_indent(self, node: str, stripped_anchor: str) -> str:
        target = (stripped_anchor or "").strip()
        if not target:
            return ""
        for line in self.context.state.configs.get(node, "").splitlines():
            if line.strip() == target:
                return line[: len(line) - len(line.lstrip())]
        return ""

    def find_route_map_attachment(self, node: str, neighbor_ip: str) -> str | None:
        match = re.search(
            rf"^\s*neighbor {re.escape(neighbor_ip)} route-map .+$",
            self.context.state.configs[node],
            re.MULTILINE,
        )
        return match.group(0) if match else None

    def anchor_exists(self, node: str, anchor: str) -> bool:
        config_text = self.context.state.configs.get(node, "")
        if not anchor:
            return False
        if "\n" in anchor:
            return anchor.strip() in config_text
        return any(line.strip() == anchor.strip() for line in config_text.splitlines())

    def first_existing_anchor(self, node: str, anchors: list[str]) -> str | None:
        for anchor in anchors:
            if self.anchor_exists(node, str(anchor)):
                return str(anchor)
        return None

    @staticmethod
    def extract_route_map_block(config: str, policy_name: str) -> str:
        if not config or not policy_name:
            return ""
        match = re.search(
            rf"(?ms)^route-map {re.escape(policy_name)} \S+ \d+\s*$[\s\S]*?(?=^route-map |\Z)",
            config,
            re.MULTILINE,
        )
        return match.group(0).strip() if match else ""

    @staticmethod
    def extract_router_bgp_block(config: str) -> str:
        match = re.search(r"(?ms)^router bgp \d+\s*$.*?(?=^\S|\Z)", config)
        return match.group(0) if match else ""

    @staticmethod
    def search_text_in_bgp_block(search: str, bgp_block: str) -> bool:
        if not search:
            return False
        return search in bgp_block

    @staticmethod
    def is_valid_network_command(line: str, allowed_prefixes: set[str]) -> bool:
        try:
            if " mask " in line:
                match = re.fullmatch(r"network\s+(\S+)\s+mask\s+(\S+)", line)
                if not match:
                    return False
                prefix = str(ipaddress.ip_network(f"{match.group(1)}/{match.group(2)}", strict=False))
            else:
                match = re.fullmatch(r"network\s+(\S+)", line)
                if not match:
                    return False
                prefix = str(ipaddress.ip_network(match.group(1), strict=False))
        except ValueError:
            return False
        return prefix in allowed_prefixes


class DeterministicPatchBuilder:
    _SESSION_ISSUE_CODES = {
        "local.bgp.session.peer_unresolved",
        "local.bgp.session.incompatible",
        "local.bgp.session.not_established",
    }

    def __init__(self, context: RepairContext, support: PatchSupport):
        self.context = context
        self.support = support

    def build_patch(self) -> ConfigPatch | None:
        self.context.last_deterministic_skip = None
        self.context.last_deterministic_skip_candidates = []
        self.context.last_deterministic_skip_details = {}
        patch = self._build_patch()
        if patch is None and self.context.state.stage in {"local", "global"}:
            self.context.last_deterministic_skip = self._build_skip_rejection()
            self._record_skip_signal(self.context.last_deterministic_skip)
        return patch

    def _record_skip_signal(self, rejection: PatchRejection) -> None:
        if self.context.disable_feedback:
            return
        stage = self.context.state.stage
        if stage not in {"syntax", "local", "global"}:
            return
        issue_ids = list(rejection.matched_issue_ids)
        existing = self.context.state.repair_memory.deterministic_skipped
        if existing:
            latest = existing[-1]
            if (
                latest.round_index == self.context.state.rounds
                and latest.stage == stage
                and latest.issue_ids == issue_ids
                and latest.reason_code == rejection.reason_code
            ):
                return
        self.context.state.repair_memory.deterministic_skipped.append(
            DeterministicSkip(
                round_index=self.context.state.rounds,
                stage=stage,
                issue_ids=issue_ids,
                reason_code=rejection.reason_code,
                message=rejection.message,
                candidates=list(self.context.last_deterministic_skip_candidates),
                details=dict(self.context.last_deterministic_skip_details),
            )
        )

    def _build_patch(self) -> ConfigPatch | None:
        if self.context.state.stage == "local":
            return (
                self._build_orphan_bgp_peer_attachment_patch()
                or self._build_named_structure_patch()
                or self._build_local_bgp_asn_patch()
                or self._build_missing_neighbor_patch()
                or self._build_bgp_session_patch()
                or self._build_interface_ip_patch()
            )
        if self.context.state.stage != "global":
            return None
        issue = next(
            (item for item in self.context.state.issues if issue_code_alias(item) == "destination_origination_missing" and issue_node(item)),
            None,
        )
        if issue is not None:
            missing_prefixes = issue_evidence_map(issue).get("normalized_row", {}).get("missing_prefixes", [])
            if not missing_prefixes:
                return None
            node = issue_node(issue)
            search_text = self.support.find_last_bgp_network_line(node) or self.support.find_router_bgp_line(node)
            if not search_text:
                return None
            network_lines = [f" network {prefix}" for prefix in missing_prefixes]
            return ConfigPatch(
                target_nodes=[node],
                target_section="router bgp",
                matched_issue_ids=[issue_id(issue)],
                operations=[
                    PatchOperation(
                        op_type="insert_after",
                        search=search_text,
                        replacement="\n".join(network_lines),
                    )
                ],
                rationale="Advertise only the missing destination prefixes inside the existing router bgp section",
                source_tool="deterministic_destination_origination_builder",
            )

        positive_propagation_issue = next(
            (
                item
                for item in self.context.state.issues
                if (item.details or {}).get("repair_kind") == "positive_propagation"
                and item.repair_intent is not None
                and item.repair_intent.strategy in {"deterministic", "hybrid"}
            ),
            None,
        )
        if positive_propagation_issue is not None:
            patch = self._build_positive_propagation_patch(positive_propagation_issue)
            if patch is not None:
                return patch

        attachment_issue = next(
            (
                item
                for item in self.context.state.issues
                if issue_code(item) == "global.policy.attachment.missing"
                and issue_node(item)
                and item.repair_intent is not None
                and item.repair_intent.strategy == "deterministic"
            ),
            None,
        )
        if attachment_issue is not None:
            return self._build_policy_attachment_patch(attachment_issue)
        export_issue = next(
            (
                item
                for item in self.context.state.issues
                if issue_code(item) == "global.policy.export_constraint.violated"
                and item.repair_intent is not None
                and item.repair_intent.strategy == "deterministic"
            ),
            None,
        )
        if export_issue is not None:
            return self._build_export_constraint_deny_patch(export_issue)
        isolation_issue = next(
            (
                item
                for item in self.context.state.issues
                if issue_code(item) == "global.policy.isolation.violated"
                and item.repair_intent is not None
                and item.repair_intent.strategy == "deterministic"
            ),
            None,
        )
        if isolation_issue is not None:
            return self._build_isolation_deny_patch(isolation_issue)
        no_transit_issue = next(
            (
                item
                for item in self.context.state.issues
                if issue_code(item) == "global.policy.no_transit.violated"
                and item.repair_intent is not None
                and item.repair_intent.strategy == "deterministic"
            ),
            None,
        )
        if no_transit_issue is not None:
            return self._build_no_transit_deny_patch(no_transit_issue)
        set_attribute_issue = next(
            (
                item
                for item in self.context.state.issues
                if issue_code(item)
                in {
                    "global.policy.community_tagging.violated",
                    "global.policy.as_path_prepend.violated",
                    "global.policy.med_manipulation.violated",
                    "global.policy.local_preference.violated",
                }
                and item.repair_intent is not None
                and item.repair_intent.strategy == "deterministic"
            ),
            None,
        )
        if set_attribute_issue is not None:
            return self._build_property_set_attribute_patch(set_attribute_issue)
        route_aggregation_issue = next(
            (
                item
                for item in self.context.state.issues
                if issue_code(item) == "global.policy.route_aggregation.violated"
                and item.repair_intent is not None
                and item.repair_intent.strategy == "deterministic"
            ),
            None,
        )
        if route_aggregation_issue is not None:
            return self._build_route_aggregation_patch(route_aggregation_issue)
        return None

    def _build_skip_rejection(self) -> PatchRejection:
        issue_ids = [issue_id(issue) for issue in self.context.state.issues]
        unresolved_targets = [
            issue_id(issue)
            for issue in self.context.state.issues
            if issue.severity != "warning" and not issue_node(issue)
        ]
        if unresolved_targets:
            code = "deterministic.missing_context"
            message = f"deterministic builder skipped issues with unresolved target nodes: {unresolved_targets}"
        elif self.context.last_deterministic_skip_details.get("session_topology_satisfied"):
            code = "deterministic.unsupported_issue"
            message = "deterministic session repair found topology-grounded neighbor/source config already satisfied; LLM fallback should not invert it"
        elif self.context.last_deterministic_skip_candidates:
            code = "deterministic.ambiguous_target"
            message = "deterministic builder skipped because target candidates were ambiguous"
        else:
            codes = sorted({issue_code(issue) for issue in self.context.state.issues if issue.severity != "warning"})
            code = "deterministic.unsupported_issue"
            message = f"deterministic builder has no rule for active issue codes: {codes}"
        return PatchRejection(
            reason_code=code,
            message=message,
            matched_issue_ids=issue_ids,
        )

    def _build_named_structure_patch(self) -> ConfigPatch | None:
        candidates: list[tuple[Diagnostic, str, str]] = []
        for issue in self.context.state.issues:
            if issue.severity == "warning":
                continue
            if issue_code(issue) not in {
                "syntax.named_structure.missing_definition",
                "syntax.named_structure.undefined_reference",
            }:
                continue
            node = issue_node(issue)
            if not node or node not in self.context.state.configs:
                continue
            target_type, structure_name = self.support.resolve_named_structure_target(issue)
            if not target_type or not structure_name:
                continue
            if target_type not in {"community-list", "route-map", "prefix-list", "ipv4 acl", "as-path access-list"}:
                continue
            if self.support.has_named_structure_definition(node, target_type, structure_name):
                continue
            candidates.append((issue, target_type, structure_name))
        if not candidates:
            return None

        node = issue_node(candidates[0][0])
        if not node:
            return None
        anchor = f"hostname {node}"
        if not self.support.anchor_exists(node, anchor):
            return None

        seen: set[tuple[str, str]] = set()
        replacement_blocks: list[str] = []
        matched_issue_ids: list[str] = []
        target_types: list[str] = []
        for issue, target_type, structure_name in candidates:
            if issue_node(issue) != node:
                continue
            key = (target_type, structure_name)
            if key in seen:
                continue
            seen.add(key)
            matched_issue_ids.append(issue_id(issue))
            target_types.append(target_type)
            replacement_blocks.append(self._render_named_structure_definition(target_type, structure_name))
        if not replacement_blocks:
            return None

        target_section = target_types[0] if len(set(target_types)) == 1 else "named_structure_definition"
        return ConfigPatch(
            target_nodes=[node],
            target_section=target_section,
            matched_issue_ids=matched_issue_ids,
            operations=[
                PatchOperation(
                    op_type="insert_after",
                    search=anchor,
                    replacement="\n".join(replacement_blocks),
                )
            ],
            rationale="Define missing top-level named structures before protocol blocks so BGP configuration remains intact",
            source_tool="deterministic_named_structure_builder",
        )

    @staticmethod
    def _render_named_structure_definition(target_type: str, structure_name: str) -> str:
        if target_type == "community-list":
            return f"!\nip community-list {structure_name} permit 100:0\n!"
        if target_type == "route-map":
            return f"!\nroute-map {structure_name} permit 10\n!"
        if target_type == "prefix-list":
            return f"!\nip prefix-list {structure_name} permit 0.0.0.0/0 le 32\n!"
        if target_type == "ipv4 acl":
            return f"!\nip access-list standard {structure_name}\n permit any\n!"
        return f"!\nip as-path access-list {structure_name} permit .*\n!"

    def _build_orphan_bgp_peer_attachment_patch(self) -> ConfigPatch | None:
        issue = next(
            (
                item
                for item in self.context.state.issues
                if item.severity != "warning"
                and issue_code(item) == "syntax.named_structure.undefined_reference"
                and issue_node(item) in self.context.state.configs
                and self._undefined_reference_is_bgp_peer(item)
            ),
            None,
        )
        if issue is None:
            return None
        node = issue_node(issue)
        peer_ip = self._undefined_reference_peer_ip(issue)
        if not node or not peer_ip:
            return None
        topology_neighbor_ips = self._topology_neighbor_ips_for_node(node)
        if peer_ip in topology_neighbor_ips:
            return None
        lines = self._find_neighbor_lines_by_ip(node, peer_ip)
        if not lines:
            return None
        if self._neighbor_lines_have_policy_attachment(lines):
            rehome_candidates = self._orphan_peer_rehome_candidates(node, peer_ip)
            if len(rehome_candidates) == 1:
                self.context.last_deterministic_skip_candidates = [
                    self._format_orphan_rehome_candidate(rehome_candidates[0])
                ]
                self.context.last_deterministic_skip_details = {
                    "issue_id": issue_id(issue),
                    "node": node,
                    "peer_ip": peer_ip,
                    "reason": "orphan policy peer belongs to another topology edge",
                    "rehome_candidates": rehome_candidates,
                }
                return self._build_orphan_peer_delete_patch(
                    issue,
                    node,
                    lines,
                    "Remove policy-attached BGP peer lines from the wrong node; topology identifies a unique edge where policy can be reattached by the global repair stage",
                    "deterministic_orphan_bgp_peer_rehome_cleanup_builder",
                )
            self.context.last_deterministic_skip_candidates = [
                self._format_orphan_rehome_candidate(candidate) for candidate in rehome_candidates
            ]
            self.context.last_deterministic_skip_details = {
                "issue_id": issue_id(issue),
                "node": node,
                "peer_ip": peer_ip,
                "reason": "orphan peer has policy attachment but no unique topology rehome target",
                "rehome_candidates": rehome_candidates,
            }
            return None
        return self._build_orphan_peer_delete_patch(
            issue,
            node,
            lines,
            "Remove BGP neighbor policy lines for a peer that is not a topology neighbor of this node",
            "deterministic_orphan_bgp_peer_builder",
        )

    def _build_orphan_peer_delete_patch(
        self,
        issue: Diagnostic,
        node: str,
        lines: list[str],
        rationale: str,
        source_tool: str,
    ) -> ConfigPatch:
        return ConfigPatch(
            target_nodes=[node],
            target_section="bgp_neighbor",
            matched_issue_ids=[issue_id(issue)],
            operations=[
                PatchOperation(op_type="delete_line", search=line, replacement="")
                for line in lines
            ],
            rationale=rationale,
            source_tool=source_tool,
        )

    def _orphan_peer_rehome_candidates(self, current_node: str, peer_ip: str) -> list[dict[str, str]]:
        topology_plan = self.context.state.topology_plan
        if topology_plan is None or not peer_ip:
            return []
        candidates: list[dict[str, str]] = []
        seen: set[tuple[str, str, str]] = set()
        for source_node, neighbors in topology_plan.bgp_neighbors.items():
            if source_node == current_node:
                continue
            for neighbor in neighbors:
                if neighbor.neighbor_ip != peer_ip:
                    continue
                key = (source_node, neighbor.neighbor, neighbor.neighbor_ip)
                if key in seen:
                    continue
                seen.add(key)
                candidates.append(
                    {
                        "source_node": source_node,
                        "target_node": neighbor.neighbor,
                        "neighbor_ip": neighbor.neighbor_ip,
                        "local_ip": neighbor.local_ip,
                        "local_interface": neighbor.local_interface,
                        "remote_as": str(neighbor.remote_as),
                    }
                )
        return candidates

    @staticmethod
    def _format_orphan_rehome_candidate(candidate: dict[str, str]) -> str:
        return (
            f"{candidate.get('source_node', '')}->{candidate.get('target_node', '')} "
            f"neighbor {candidate.get('neighbor_ip', '')}"
        ).strip()

    @staticmethod
    def _undefined_reference_is_bgp_peer(issue: Diagnostic) -> bool:
        evidence = issue_evidence_map(issue)
        normalized_row = evidence.get("normalized_row", {})
        structure_type = str(normalized_row.get("structure_type") or "").strip().lower()
        usage = str(normalized_row.get("usage") or "").strip().lower()
        return "undeclared bgp peer" in structure_type and "bgp neighbor without remote-as" in usage

    @staticmethod
    def _undefined_reference_peer_ip(issue: Diagnostic) -> str:
        evidence = issue_evidence_map(issue)
        normalized_row = evidence.get("normalized_row", {})
        structure_name = str(normalized_row.get("structure_name") or "").strip()
        match = re.search(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", structure_name)
        return match.group(0) if match else ""

    def _build_positive_propagation_patch(self, issue: Diagnostic) -> ConfigPatch | None:
        details = issue.details or {}
        prefix = str(details.get("prefix") or "").strip()
        if not prefix:
            return None
        try:
            expected_prefix = str(ipaddress.ip_network(prefix, strict=False))
        except ValueError:
            return None
        subtype = str(details.get("repair_subtype") or "")
        if subtype in {"target_preference_wins_other_path", "competing_target_route"}:
            patch = self._build_positive_competing_target_preference_patch(issue, expected_prefix)
            if patch is not None:
                return patch
        if subtype == "preferred_via_route_missing":
            self.context.last_deterministic_skip_candidates = [
                str(node)
                for node in details.get("candidate_repair_nodes") or []
                if str(node)
            ]
            self.context.last_deterministic_skip_details = {
                "issue_id": issue_id(issue),
                "repair_kind": "positive_propagation",
                "repair_subtype": subtype,
                "prefix": expected_prefix,
                "preferred_via_stage": details.get("preferred_via_stage"),
                "preferred_via_as": details.get("preferred_via_as"),
                "preferred_via_borders": details.get("preferred_via_borders") or [],
                "preferred_via_route_nodes": details.get("preferred_via_route_nodes") or [],
                "preferred_via_border_route_nodes": details.get("preferred_via_border_route_nodes") or [],
                "reason": "preferred via route is absent; deterministic local origination would violate the via-AS intent",
            }
            return None
        candidate_nodes = [
            str(node)
            for node in (
                details.get("candidate_repair_nodes")
                or details.get("source_as_nodes")
                or details.get("source_border_nodes")
                or []
            )
            if str(node) in self.context.state.configs
        ]
        source_border_nodes = [
            str(node)
            for node in details.get("source_border_nodes") or []
            if str(node) in self.context.state.configs
        ]
        border_origin_candidates = [
            node
            for node in dict.fromkeys(source_border_nodes)
            if self._config_has_local_route_for_prefix(self.context.state.configs.get(node, ""), expected_prefix)
            and not self._config_has_bgp_network_for_prefix(self.context.state.configs.get(node, ""), expected_prefix)
        ]
        origin_candidates = [
            node
            for node in dict.fromkeys(candidate_nodes)
            if self._config_has_local_route_for_prefix(self.context.state.configs.get(node, ""), expected_prefix)
            and not self._config_has_bgp_network_for_prefix(self.context.state.configs.get(node, ""), expected_prefix)
        ]
        full_origination_candidates = [
            node
            for node in dict.fromkeys([str(details.get("target_node") or "")] + candidate_nodes)
            if node in self.context.state.configs
            and not self._config_has_local_route_for_prefix(self.context.state.configs.get(node, ""), expected_prefix)
            and not self._config_has_bgp_network_for_prefix(self.context.state.configs.get(node, ""), expected_prefix)
        ]
        network_without_route_candidates = [
            node
            for node in dict.fromkeys(candidate_nodes)
            if self._config_has_bgp_network_for_prefix(self.context.state.configs.get(node, ""), expected_prefix)
            and not self._config_has_local_route_for_prefix(self.context.state.configs.get(node, ""), expected_prefix)
        ]
        if subtype == "source_origination_missing" and full_origination_candidates:
            return self._build_positive_full_origination_patch(
                issue,
                full_origination_candidates[0],
                expected_prefix,
            )
        if len(network_without_route_candidates) == 1:
            return self._build_positive_static_origination_route_patch(
                issue,
                network_without_route_candidates[0],
                expected_prefix,
            )
        if len(border_origin_candidates) == 1 and len(origin_candidates) > 1:
            return self._build_positive_network_origination_patch(
                issue,
                border_origin_candidates[0],
                expected_prefix,
                "Originate the missing export prefix on the source border that already has a matching local route",
                "deterministic_positive_source_border_builder",
            )

        if len(origin_candidates) != 1:
            patch = self._build_positive_border_reorigination_patch(issue, expected_prefix)
            if patch is not None:
                return patch
            self.context.last_deterministic_skip_candidates = origin_candidates
            self.context.last_deterministic_skip_details = {
                "issue_id": issue_id(issue),
                "repair_kind": "positive_propagation",
                "prefix": expected_prefix,
                "candidate_nodes": candidate_nodes,
                "source_border_nodes": source_border_nodes,
                "source_border_origin_candidate_count": len(border_origin_candidates),
                "origin_candidate_count": len(origin_candidates),
            }
            return None
        return self._build_positive_network_origination_patch(
            issue,
            origin_candidates[0],
            expected_prefix,
            "Originate the missing export prefix on the source-AS node that already has a matching local route",
            "deterministic_positive_propagation_builder",
        )

    def _build_positive_full_origination_patch(
        self,
        issue: Diagnostic,
        node: str,
        prefix: str,
    ) -> ConfigPatch | None:
        route_line = self._static_null_route_statement(prefix)
        network_line = self._bgp_network_statement(prefix)
        if not route_line or not network_line:
            return None
        hostname_anchor = f"hostname {node}"
        network_anchor = self.support.find_last_bgp_network_line(node) or self.support.find_router_bgp_line(node)
        if not self.support.anchor_exists(node, hostname_anchor) or not network_anchor:
            return None
        indent = self.support.find_line_indent(node, network_anchor) or " "
        return ConfigPatch(
            target_nodes=[node],
            target_section="full_config",
            matched_issue_ids=[issue_id(issue)],
            operations=[
                PatchOperation(
                    op_type="insert_after",
                    search=hostname_anchor,
                    replacement=route_line,
                ),
                PatchOperation(
                    op_type="insert_after",
                    search=network_anchor,
                    replacement=f"{indent}{network_line}",
                ),
            ],
            rationale="Add both the local Null0 route and BGP network statement required to originate the missing prefix",
            source_tool="deterministic_positive_full_origination_builder",
        )

    def _build_positive_static_origination_route_patch(
        self,
        issue: Diagnostic,
        node: str,
        prefix: str,
    ) -> ConfigPatch | None:
        route_line = self._static_null_route_statement(prefix)
        if not route_line:
            return None
        hostname_anchor = f"hostname {node}"
        if not self.support.anchor_exists(node, hostname_anchor):
            return None
        return ConfigPatch(
            target_nodes=[node],
            target_section="full_config",
            matched_issue_ids=[issue_id(issue)],
            operations=[
                PatchOperation(
                    op_type="insert_after",
                    search=hostname_anchor,
                    replacement=route_line,
                )
            ],
            rationale="Add the missing local route required for the existing BGP network statement to originate the prefix",
            source_tool="deterministic_positive_static_origination_builder",
        )

    def _build_positive_network_origination_patch(
        self,
        issue: Diagnostic,
        node: str,
        prefix: str,
        rationale: str,
        source_tool: str,
    ) -> ConfigPatch | None:
        anchor = self.support.find_last_bgp_network_line(node) or self.support.find_router_bgp_line(node)
        if not anchor:
            return None
        network_line = self._bgp_network_statement(prefix)
        if not network_line:
            return None
        indent = self.support.find_line_indent(node, anchor) or " "
        return ConfigPatch(
            target_nodes=[node],
            target_section="router_bgp",
            matched_issue_ids=[issue_id(issue)],
            operations=[
                PatchOperation(
                    op_type="insert_after",
                    search=anchor,
                    replacement=f"{indent}{network_line}",
                )
            ],
            rationale=rationale,
            source_tool=source_tool,
        )

    def _build_positive_competing_target_preference_patch(self, issue: Diagnostic, prefix: str) -> ConfigPatch | None:
        details = issue.details or {}
        if details.get("repair_subtype") not in {"target_preference_wins_other_path", "competing_target_route"}:
            return None
        source_borders_to_target = [
            item for item in details.get("source_borders_to_target") or []
            if isinstance(item, dict)
        ]
        target_as_nodes = {str(node) for node in details.get("target_as_nodes") or [] if str(node)}
        target_border_nodes = {str(node) for node in details.get("target_border_nodes") or [] if str(node)}
        candidates: list[tuple[str, str]] = []
        for link in source_borders_to_target:
            target_node = str(link.get("target_node") or "")
            source_ip = str(link.get("source_ip") or "")
            if not target_node or not source_ip:
                continue
            if target_node not in target_as_nodes and target_node not in target_border_nodes:
                continue
            if target_node not in self.context.state.configs:
                continue
            if source_ip not in self._topology_neighbor_ips_for_node(target_node):
                continue
            candidates.append((target_node, source_ip))
        candidates = list(dict.fromkeys(candidates))
        if len(candidates) != 1:
            self.context.last_deterministic_skip_details = {
                "issue_id": issue_id(issue),
                "repair_kind": "positive_propagation",
                "repair_subtype": "competing_target_route",
                "prefix": prefix,
                "candidate_count": len(candidates),
            }
            return None
        target_node, source_ip = candidates[0]
        if self._neighbor_has_route_map_direction(target_node, source_ip, "in"):
            return None
        anchor = self.support.find_router_bgp_line(target_node)
        if not anchor:
            return None
        prefix_list_name = self._policy_name_for_prefix("PREFER_SRC", prefix)
        route_map_name = self._policy_name_for_prefix("PREFER_SRC", prefix)
        return ConfigPatch(
            target_nodes=[target_node],
            target_section="route_map",
            matched_issue_ids=[issue_id(issue)],
            operations=[
                PatchOperation(
                    op_type="insert_after",
                    search=anchor,
                    replacement="\n".join(
                        [
                            f"ip prefix-list {prefix_list_name} seq 5 permit {prefix}",
                            f"route-map {route_map_name} permit 10",
                            f" match ip address prefix-list {prefix_list_name}",
                            " set local-preference 250",
                            f" neighbor {source_ip} route-map {route_map_name} in",
                        ]
                    ),
                )
            ],
            rationale="Prefer the source-AS route at the target border when an equal prefix from another AS masks the required export path",
            source_tool="deterministic_positive_target_preference_builder",
        )

    @staticmethod
    def _policy_name_for_prefix(prefix_name: str, prefix: str) -> str:
        token = re.sub(r"[^A-Za-z0-9_]", "_", prefix)
        return f"{prefix_name}_{token}"

    def _neighbor_has_route_map_direction(self, node: str, neighbor_ip: str, direction: str) -> bool:
        pattern = rf"(?im)^\s*neighbor\s+{re.escape(neighbor_ip)}\s+route-map\s+\S+\s+{re.escape(direction)}\s*$"
        return re.search(pattern, self.context.state.configs.get(node, "")) is not None

    def _build_positive_border_reorigination_patch(self, issue: Diagnostic, prefix: str) -> ConfigPatch | None:
        details = issue.details or {}
        source_border_nodes = [
            str(node)
            for node in details.get("source_border_nodes") or []
            if str(node) in self.context.state.configs
        ]
        if not source_border_nodes:
            return None
        rows = getattr(self.context.state.batfish_fact_bundle, "routes_or_bgp_rib", []) if self.context.state.batfish_fact_bundle else []
        candidates: list[tuple[str, str]] = []
        for node in source_border_nodes:
            config_text = self.context.state.configs.get(node, "")
            if self._config_has_bgp_network_for_prefix(config_text, prefix):
                continue
            for row in rows:
                if str(row.get("node") or "") != node or str(row.get("prefix") or "") != prefix:
                    continue
                if str(row.get("protocol") or "").lower() not in {"bgp", "ibgp"}:
                    continue
                next_hop = str(row.get("next_hop_ip") or "").strip()
                if not self._usable_next_hop_ip(next_hop):
                    continue
                if self._next_hop_belongs_to_target_as(next_hop, details):
                    continue
                candidates.append((node, next_hop))
                break
        if len(candidates) != 1:
            self.context.last_deterministic_skip_details = {
                "issue_id": issue_id(issue),
                "repair_kind": "positive_propagation",
                "prefix": prefix,
                "source_border_nodes": source_border_nodes,
                "border_reorigination_candidate_count": len(candidates),
            }
            return None
        node, next_hop = candidates[0]
        network_line = self._bgp_network_statement(prefix)
        route_line = self._static_route_statement(prefix, next_hop)
        if not network_line or not route_line:
            return None
        config_text = self.context.state.configs.get(node, "")
        operations: list[PatchOperation] = []
        if not self._config_has_static_route_for_prefix(config_text, prefix):
            hostname_anchor = f"hostname {node}"
            if not self.support.anchor_exists(node, hostname_anchor):
                return None
            operations.append(
                PatchOperation(
                    op_type="insert_after",
                    search=hostname_anchor,
                    replacement=route_line,
                )
            )
        anchor = self.support.find_last_bgp_network_line(node) or self.support.find_router_bgp_line(node)
        if not anchor:
            return None
        indent = self.support.find_line_indent(node, anchor) or " "
        operations.append(
            PatchOperation(
                op_type="insert_after",
                search=anchor,
                replacement=f"{indent}{network_line}",
            )
        )
        return ConfigPatch(
            target_nodes=[node],
            target_section="router_bgp",
            matched_issue_ids=[issue_id(issue)],
            operations=operations,
            rationale="Re-originate a learned source-AS prefix at the source border when export to the target AS is still absent",
            source_tool="deterministic_positive_border_reorigination_builder",
        )

    def _next_hop_belongs_to_target_as(self, next_hop: str, details: dict[str, Any]) -> bool:
        target_as = details.get("to_as")
        if target_as is None or self.context.state.topology_plan is None:
            return False
        owner = self.support.topology_ip_owner(next_hop)
        if not owner:
            return False
        try:
            return int(self.context.state.topology_plan.as_map.get(owner, -1)) == int(target_as)
        except (TypeError, ValueError):
            return False

    @classmethod
    def _config_has_local_route_for_prefix(cls, config_text: str, prefix: str) -> bool:
        return cls._config_has_static_route_for_prefix(config_text, prefix) or cls._config_has_connected_route_for_prefix(config_text, prefix)

    @classmethod
    def _config_has_static_route_for_prefix(cls, config_text: str, prefix: str) -> bool:
        for line in config_text.splitlines():
            match = re.fullmatch(r"ip route\s+(\S+)\s+(\S+)\s+\S+(?:\s+.*)?", line.strip())
            if match and cls._network_from_address_mask(match.group(1), match.group(2)) == prefix:
                return True
        return False

    @classmethod
    def _config_has_connected_route_for_prefix(cls, config_text: str, prefix: str) -> bool:
        for line in config_text.splitlines():
            match = re.fullmatch(r"ip address\s+(\S+)\s+(\S+)(?:\s+.*)?", line.strip())
            if match and cls._network_from_address_mask(match.group(1), match.group(2)) == prefix:
                return True
        return False

    @classmethod
    def _config_has_bgp_network_for_prefix(cls, config_text: str, prefix: str) -> bool:
        for line in config_text.splitlines():
            match = re.fullmatch(r"network\s+(\S+)\s+mask\s+(\S+)(?:\s+.*)?", line.strip())
            if match and cls._network_from_address_mask(match.group(1), match.group(2)) == prefix:
                return True
        return False

    @staticmethod
    def _network_from_address_mask(address: str, mask: str) -> str:
        try:
            return str(ipaddress.ip_network(f"{address}/{mask}", strict=False))
        except ValueError:
            return ""

    @staticmethod
    def _bgp_network_statement(prefix: str) -> str:
        try:
            network = ipaddress.ip_network(prefix, strict=False)
        except ValueError:
            return ""
        if network.version != 4:
            return ""
        return f"network {network.network_address} mask {network.netmask}"

    @staticmethod
    def _static_route_statement(prefix: str, next_hop: str) -> str:
        try:
            network = ipaddress.ip_network(prefix, strict=False)
            ipaddress.ip_address(next_hop)
        except ValueError:
            return ""
        if network.version != 4:
            return ""
        return f"ip route {network.network_address} {network.netmask} {next_hop}"

    @staticmethod
    def _static_null_route_statement(prefix: str) -> str:
        try:
            network = ipaddress.ip_network(prefix, strict=False)
        except ValueError:
            return ""
        if network.version != 4:
            return ""
        return f"ip route {network.network_address} {network.netmask} Null0"

    @staticmethod
    def _usable_next_hop_ip(next_hop: str) -> bool:
        try:
            ip = ipaddress.ip_address(next_hop)
        except ValueError:
            return False
        return ip.version == 4 and not ip.is_unspecified

    def _build_local_bgp_asn_patch(self) -> ConfigPatch | None:
        local_asn_issue = next(
            (
                issue
                for issue in self.context.state.issues
                if issue.severity != "warning"
                and issue_code(issue) == "local.bgp.asn.local_mismatch"
                and issue_node(issue) in self.context.state.configs
            ),
            None,
        )
        if local_asn_issue is not None:
            node = issue_node(local_asn_issue)
            search_text = self.support.find_router_bgp_line(node)
            expected_as = self.context.state.topology_plan.as_map.get(node)
            if search_text and expected_as is not None:
                replacement = f"router bgp {expected_as}"
                if search_text.strip() != replacement:
                    return ConfigPatch(
                        target_nodes=[node],
                        target_section="router_bgp",
                        matched_issue_ids=[issue_id(local_asn_issue)],
                        operations=[
                            PatchOperation(
                                op_type="replace_line",
                                search=search_text,
                                replacement=replacement,
                            )
                        ],
                        rationale="Restore the router BGP local AS from topology ground truth",
                        source_tool="deterministic_local_asn_builder",
                    )

        remote_asn_issue = next(
            (
                issue
                for issue in self.context.state.issues
                if issue.severity != "warning"
                and issue_code(issue) == "local.bgp.asn.remote_mismatch"
                and issue_node(issue) in self.context.state.configs
                and issue_neighbor(issue)
            ),
            None,
        )
        if remote_asn_issue is None:
            return None
        node = issue_node(remote_asn_issue)
        neighbor_name = issue_neighbor(remote_asn_issue)
        neighbor = next(
            (
                item
                for item in self.context.state.topology_plan.bgp_neighbors.get(node, [])
                if item.neighbor == neighbor_name
            ),
            None,
        )
        if neighbor is None:
            return None
        evidence_peer_ip = self._issue_bgp_peer_ip(remote_asn_issue)
        topology_peer_ips = self._topology_neighbor_ips_for_node(node)
        if evidence_peer_ip and evidence_peer_ip != neighbor.neighbor_ip:
            if evidence_peer_ip not in topology_peer_ips:
                return self._build_orphan_peer_cleanup_patch(
                    remote_asn_issue,
                    node,
                    evidence_peer_ip,
                    "Remove non-topology BGP peer lines that were reported with a remote-as mismatch",
                    "deterministic_remote_asn_orphan_builder",
                )
            self.context.last_deterministic_skip_details = {
                "issue_id": issue_id(remote_asn_issue),
                "node": node,
                "evidence_peer_ip": evidence_peer_ip,
                "expected_neighbor_ip": neighbor.neighbor_ip,
                "reason": "remote-as evidence points at a different topology peer",
            }
            return None
        search_text = (
            self._find_neighbor_remote_as_by_ip(node, neighbor.neighbor_ip)
            if evidence_peer_ip
            else self.support.find_neighbor_remote_as_line(node, neighbor_name)
        )
        if not search_text:
            return None
        current_peer_ip = self._neighbor_ip_from_remote_as_line(search_text)
        if current_peer_ip and current_peer_ip != neighbor.neighbor_ip:
            self.context.last_deterministic_skip_details = {
                "issue_id": issue_id(remote_asn_issue),
                "node": node,
                "current_peer_ip": current_peer_ip,
                "expected_neighbor_ip": neighbor.neighbor_ip,
                "reason": "refusing to replace a different peer with the expected topology peer",
            }
            return None
        indent = self._line_indent(search_text) or self._router_bgp_child_indent(node)
        replacement = f"{indent}neighbor {neighbor.neighbor_ip} remote-as {neighbor.remote_as}"
        if search_text == replacement:
            return None
        return ConfigPatch(
            target_nodes=[node],
            target_section="bgp_neighbor",
            matched_issue_ids=[issue_id(remote_asn_issue)],
            operations=[
                PatchOperation(
                    op_type="replace_line",
                    search=search_text,
                    replacement=replacement,
                )
            ],
            rationale="Restore the BGP neighbor remote-as from topology ground truth",
            source_tool="deterministic_remote_asn_builder",
        )

    def _build_orphan_peer_cleanup_patch(
        self,
        issue: Diagnostic,
        node: str,
        peer_ip: str,
        rationale: str,
        source_tool: str,
    ) -> ConfigPatch | None:
        lines = self._find_neighbor_lines_by_ip(node, peer_ip)
        if not lines:
            return None
        if self._neighbor_lines_have_policy_attachment(lines):
            rehome_candidates = self._orphan_peer_rehome_candidates(node, peer_ip)
            if len(rehome_candidates) == 1:
                self.context.last_deterministic_skip_candidates = [
                    self._format_orphan_rehome_candidate(rehome_candidates[0])
                ]
                self.context.last_deterministic_skip_details = {
                    "issue_id": issue_id(issue),
                    "node": node,
                    "peer_ip": peer_ip,
                    "reason": "orphan policy peer belongs to another topology edge",
                    "rehome_candidates": rehome_candidates,
                }
                return self._build_orphan_peer_delete_patch(
                    issue,
                    node,
                    lines,
                    "Remove policy-attached BGP peer lines from the wrong node; topology identifies a unique edge where policy can be reattached by the global repair stage",
                    "deterministic_orphan_bgp_peer_rehome_cleanup_builder",
                )
            self.context.last_deterministic_skip_candidates = [
                self._format_orphan_rehome_candidate(candidate) for candidate in rehome_candidates
            ]
            self.context.last_deterministic_skip_details = {
                "issue_id": issue_id(issue),
                "node": node,
                "peer_ip": peer_ip,
                "reason": "orphan peer has policy attachment but no unique topology rehome target",
                "rehome_candidates": rehome_candidates,
            }
            return None
        return self._build_orphan_peer_delete_patch(issue, node, lines, rationale, source_tool)

    @staticmethod
    def _issue_bgp_peer_ip(issue: Diagnostic) -> str:
        evidence = issue_evidence_map(issue)
        normalized = evidence.get("normalized_row", {})
        for key in ("remote_ip", "peer_ip"):
            value = evidence.get(key) or (normalized.get(key) if isinstance(normalized, dict) else "")
            if value:
                return str(value).strip()
        row = DeterministicPatchBuilder._session_raw_row(issue)
        for key in ("Remote_IP", "Peer_IP"):
            value = row.get(key)
            if isinstance(value, dict):
                value = value.get("value")
            if value:
                return str(value).strip()
        return ""

    def _build_missing_neighbor_patch(self) -> ConfigPatch | None:
        missing_issue = next(
            (
                issue
                for issue in self.context.state.issues
                if issue.severity != "warning"
                and issue_code(issue) == "local.bgp.neighbor.missing"
                and issue_node(issue) in self.context.state.configs
                and issue_neighbor(issue)
            ),
            None,
        )
        if missing_issue is None:
            return None
        node = issue_node(missing_issue)
        neighbor_name = issue_neighbor(missing_issue)
        neighbor = next(
            (
                item
                for item in self.context.state.topology_plan.bgp_neighbors.get(node, [])
                if item.neighbor == neighbor_name
            ),
            None,
        )
        if neighbor is None:
            return None
        existing_line = self.support.find_neighbor_remote_as_line(node, neighbor_name)
        if existing_line and self._remote_as_line_matches(existing_line, neighbor.remote_as):
            return None
        expected = f" neighbor {neighbor.neighbor_ip} remote-as {neighbor.remote_as}"
        if expected in self.context.state.configs.get(node, ""):
            return None
        wrong_line = self.support.find_wrong_neighbor_remote_as_line(node, neighbor.remote_as)
        if not wrong_line:
            return self._build_missing_neighbor_insert_patch(missing_issue, neighbor)
        wrong_neighbor_ip = wrong_line.strip().split()[1]
        if self.support.topology_ip_owner(wrong_neighbor_ip) == neighbor.neighbor:
            return None
        operations = [
            PatchOperation(
                op_type="replace_line",
                search=wrong_line,
                replacement=expected,
            )
        ]
        for line in self._find_neighbor_lines_by_ip(node, wrong_neighbor_ip):
            stripped = line.strip()
            if stripped.startswith(f"neighbor {wrong_neighbor_ip} remote-as "):
                continue
            replacement = line.replace(wrong_neighbor_ip, neighbor.neighbor_ip, 1)
            if stripped.startswith(f"neighbor {wrong_neighbor_ip} update-source "):
                replacement = f"{self._line_indent(line)}neighbor {neighbor.neighbor_ip} update-source {neighbor.local_interface}"
            operations.append(
                PatchOperation(
                    op_type="replace_line",
                    search=line,
                    replacement=replacement,
                )
            )
        return ConfigPatch(
            target_nodes=[node],
            target_section="bgp_neighbor",
            matched_issue_ids=[issue_id(missing_issue)],
            operations=operations,
            rationale="Replace a neighbor remote-as line whose IP does not match topology ground truth",
            source_tool="deterministic_missing_neighbor_builder",
        )

    def _find_neighbor_lines_by_ip(self, node: str, neighbor_ip: str) -> list[str]:
        lines = []
        for line in self.context.state.configs.get(node, "").splitlines():
            if re.match(rf"^\s*neighbor\s+{re.escape(neighbor_ip)}\b", line):
                lines.append(line)
        return lines

    def _topology_neighbor_ips_for_node(self, node: str) -> set[str]:
        if not node or self.context.state.topology_plan is None:
            return set()
        return {
            neighbor.neighbor_ip
            for neighbor in self.context.state.topology_plan.bgp_neighbors.get(node, [])
            if neighbor.neighbor_ip
        }

    def _build_missing_neighbor_insert_patch(self, missing_issue: Any, neighbor: NeighborPlan) -> ConfigPatch | None:
        node = issue_node(missing_issue)
        if not node:
            return None
        anchor = self._find_router_bgp_insert_anchor(node)
        if not anchor:
            return None
        peer_lines: list[str] = []
        if not self._find_neighbor_remote_as_by_ip(node, neighbor.neighbor_ip):
            peer_lines.append(f" neighbor {neighbor.neighbor_ip} remote-as {neighbor.remote_as}")
        if neighbor.local_interface and not self._find_neighbor_update_source_line(node, neighbor.neighbor_ip):
            peer_lines.append(f" neighbor {neighbor.neighbor_ip} update-source {neighbor.local_interface}")

        operations: list[PatchOperation] = []
        if peer_lines:
            operations.append(
                PatchOperation(
                    op_type="insert_after",
                    search=anchor,
                    replacement="\n".join(peer_lines),
                )
            )
        af_anchor = self._find_ipv4_address_family_line(self.context.state.configs.get(node, ""))
        if af_anchor and not self._find_neighbor_activate_line(node, neighbor.neighbor_ip):
            operations.append(
                PatchOperation(
                    op_type="insert_after",
                    search=af_anchor,
                    replacement=f"  neighbor {neighbor.neighbor_ip} activate",
                )
            )
        if not operations:
            return None
        return ConfigPatch(
            target_nodes=[node],
            target_section="bgp_neighbor",
            matched_issue_ids=[issue_id(missing_issue)],
            operations=operations,
            rationale="Insert missing BGP neighbor from topology ground truth",
            source_tool="deterministic_missing_neighbor_builder",
        )

    def _find_neighbor_update_source_line(self, node: str, neighbor_ip: str) -> str | None:
        match = re.search(
            rf"^\s*neighbor\s+{re.escape(neighbor_ip)}\s+update-source\s+\S+\s*$",
            self.context.state.configs.get(node, ""),
            re.MULTILINE,
        )
        return match.group(0) if match else None

    def _find_neighbor_activate_line(self, node: str, neighbor_ip: str) -> str | None:
        match = re.search(
            rf"^\s*neighbor\s+{re.escape(neighbor_ip)}\s+activate\s*$",
            self.context.state.configs.get(node, ""),
            re.MULTILINE,
        )
        return match.group(0) if match else None

    @staticmethod
    def _find_ipv4_address_family_line(config: str) -> str:
        for line in config.splitlines():
            stripped = line.strip()
            if stripped in {"address-family ipv4", "address-family ipv4 unicast"}:
                return line
        return ""

    def _build_bgp_session_patch(self) -> ConfigPatch | None:
        session_issues = [
            issue
            for issue in self.context.state.issues
            if issue.severity != "warning"
            and issue_code(issue) in self._SESSION_ISSUE_CODES
            and issue_node(issue) in self.context.state.configs
        ]
        if not session_issues:
            return None
        node = issue_node(session_issues[0])
        if not node:
            return None

        operations: list[PatchOperation] = []
        matched_issue_ids: list[str] = []
        node_session_issue_ids: list[str] = []
        topology_satisfied_issue_ids: list[str] = []
        seen: set[tuple[str, str, str]] = set()
        for issue in session_issues:
            if issue_node(issue) != node:
                continue
            node_session_issue_ids.append(issue_id(issue))
            resolved_neighbor = self._resolve_session_neighbor(node, issue)
            issue_operations = self._build_bgp_session_issue_operations(node, issue)
            if not issue_operations:
                if resolved_neighbor is not None and self._topology_neighbor_session_satisfied(node, resolved_neighbor):
                    topology_satisfied_issue_ids.append(issue_id(issue))
                continue
            matched_issue_ids.append(issue_id(issue))
            for operation in issue_operations:
                key = (operation.op_type, operation.search, operation.replacement)
                if key in seen:
                    continue
                seen.add(key)
                operations.append(operation)

        if not operations:
            if topology_satisfied_issue_ids and set(topology_satisfied_issue_ids) == set(node_session_issue_ids):
                self.context.last_deterministic_skip_details = {
                    "session_topology_satisfied": True,
                    "issue_ids": topology_satisfied_issue_ids,
                    "node": node,
                }
            return None
        return ConfigPatch(
            target_nodes=[node],
            target_section="bgp_neighbor",
            matched_issue_ids=matched_issue_ids,
            operations=operations,
            rationale="Repair BGP session configuration from topology-grounded neighbor/source evidence",
            source_tool="deterministic_bgp_session_builder",
        )

    def _build_bgp_session_issue_operations(self, node: str, issue: Diagnostic) -> list[PatchOperation]:
        neighbor = self._resolve_session_neighbor(node, issue)
        if neighbor is not None:
            return self._build_topology_neighbor_session_operations(node, neighbor)
        remote_ip = self._session_remote_ip(issue)
        remote_as = self._session_remote_as(issue)
        if remote_ip:
            return self._build_stale_session_neighbor_delete_operations(node, remote_ip, remote_as)
        return []

    def _resolve_session_neighbor(self, node: str, issue: Diagnostic) -> NeighborPlan | None:
        neighbors = self.context.state.topology_plan.bgp_neighbors.get(node, [])
        neighbor_name = issue_neighbor(issue)
        if neighbor_name:
            by_name = next((item for item in neighbors if item.neighbor == neighbor_name), None)
            if by_name is not None:
                return by_name
        remote_ip = self._session_remote_ip(issue)
        if remote_ip:
            by_ip = next(
                (
                    item
                    for item in neighbors
                    if item.neighbor_ip == remote_ip
                    or self.support.topology_ip_owner(remote_ip) == item.neighbor
                ),
                None,
            )
            if by_ip is not None:
                return by_ip
        return None

    def _build_topology_neighbor_session_operations(self, node: str, neighbor: NeighborPlan) -> list[PatchOperation]:
        operations: list[PatchOperation] = []
        remote_as_line = self.support.find_neighbor_remote_as_line(node, neighbor.neighbor)
        peer_ip = self._neighbor_ip_from_remote_as_line(remote_as_line) if remote_as_line else neighbor.neighbor_ip
        expected_remote_as_line = f" neighbor {peer_ip} remote-as {neighbor.remote_as}"
        if remote_as_line and not self._remote_as_line_matches(remote_as_line, neighbor.remote_as):
            operations.append(
                PatchOperation(
                    op_type="replace_line",
                    search=remote_as_line,
                    replacement=expected_remote_as_line,
                )
            )

        update_source = self._find_neighbor_update_source_line(node, peer_ip)
        if update_source is None:
            return operations
        if peer_ip != neighbor.neighbor_ip:
            return operations
        line, actual_source = update_source
        expected_source = neighbor.local_interface
        if not self._interface_names_equivalent(actual_source, expected_source):
            operations.append(
                PatchOperation(
                    op_type="replace_line",
                    search=line,
                    replacement=f" neighbor {neighbor.neighbor_ip} update-source {expected_source}",
                )
            )
        return operations

    def _topology_neighbor_session_satisfied(self, node: str, neighbor: NeighborPlan) -> bool:
        remote_as_line = self.support.find_neighbor_remote_as_line(node, neighbor.neighbor)
        if not remote_as_line:
            return False
        if not self._remote_as_line_matches(remote_as_line, neighbor.remote_as):
            return False
        peer_ip = self._neighbor_ip_from_remote_as_line(remote_as_line)
        if peer_ip and peer_ip != neighbor.neighbor_ip:
            return True
        update_source = self._find_neighbor_update_source_line(node, neighbor.neighbor_ip)
        if update_source is None:
            return True
        _, actual_source = update_source
        return self._interface_names_equivalent(actual_source, neighbor.local_interface)

    def _build_stale_session_neighbor_delete_operations(
        self,
        node: str,
        remote_ip: str,
        remote_as: int | None,
    ) -> list[PatchOperation]:
        topology_neighbor_ips = {
            neighbor.neighbor_ip
            for neighbor in self.context.state.topology_plan.bgp_neighbors.get(node, [])
        }
        for neighbor in self.context.state.topology_plan.bgp_neighbors.get(node, []):
            topology_neighbor_ips.update(self.support.topology_ips_for_node(neighbor.neighbor))
        if remote_ip in topology_neighbor_ips:
            return []
        hoist_operations = self._build_address_family_remote_as_hoist_operations(node, remote_ip, remote_as)
        if hoist_operations:
            return hoist_operations
        lines = self._find_neighbor_lines_by_ip(node, remote_ip)
        if not lines:
            return []
        if self.support.topology_ip_owner(remote_ip):
            return []
        if self._neighbor_lines_have_policy_attachment(lines):
            return []
        if remote_as is not None:
            remote_as_lines = [
                line
                for line in lines
                if re.match(rf"^\s*neighbor\s+{re.escape(remote_ip)}\s+remote-as\s+{remote_as}\s*$", line)
            ]
            if not remote_as_lines:
                return []
        return [
            PatchOperation(
                op_type="delete_line",
                search=line,
                replacement="",
            )
            for line in lines
        ]

    def _build_address_family_remote_as_hoist_operations(
        self,
        node: str,
        remote_ip: str,
        remote_as: int | None,
    ) -> list[PatchOperation]:
        if remote_as is None or not remote_ip:
            return []
        if self._find_top_level_neighbor_remote_as_line(node, remote_ip):
            return []
        af_line = self._find_address_family_remote_as_line(node, remote_ip, remote_as)
        if not af_line:
            return []
        anchor = self._find_router_bgp_insert_anchor(node)
        if not anchor:
            return []
        return [
            PatchOperation(
                op_type="insert_after",
                search=anchor,
                replacement=f" neighbor {remote_ip} remote-as {remote_as}",
            ),
            PatchOperation(
                op_type="delete_line",
                search=af_line,
                replacement="",
            ),
        ]

    def _find_address_family_remote_as_line(self, node: str, remote_ip: str, remote_as: int) -> str | None:
        in_bgp = False
        in_af = False
        for line in self.context.state.configs.get(node, "").splitlines():
            stripped = line.strip()
            if stripped.startswith("router bgp "):
                in_bgp = True
                in_af = False
                continue
            if not in_bgp:
                continue
            if stripped == "!":
                in_af = False
                continue
            if stripped.startswith("address-family "):
                in_af = True
                continue
            if stripped == "exit-address-family":
                in_af = False
                continue
            if in_af and re.match(rf"^neighbor\s+{re.escape(remote_ip)}\s+remote-as\s+{remote_as}\s*$", stripped):
                return line
        return None

    def _find_top_level_neighbor_remote_as_line(self, node: str, remote_ip: str) -> str | None:
        in_bgp = False
        in_af = False
        for line in self.context.state.configs.get(node, "").splitlines():
            stripped = line.strip()
            if stripped.startswith("router bgp "):
                in_bgp = True
                in_af = False
                continue
            if not in_bgp:
                continue
            if stripped == "!":
                in_af = False
                continue
            if stripped.startswith("address-family "):
                in_af = True
                continue
            if stripped == "exit-address-family":
                in_af = False
                continue
            if not in_af and re.match(rf"^neighbor\s+{re.escape(remote_ip)}\s+remote-as\s+\d+\s*$", stripped):
                return line
        return None

    def _find_router_bgp_insert_anchor(self, node: str) -> str:
        bgp_seen = False
        fallback = ""
        for line in self.context.state.configs.get(node, "").splitlines():
            stripped = line.strip()
            if stripped.startswith("router bgp "):
                bgp_seen = True
                fallback = line
                continue
            if not bgp_seen:
                continue
            if stripped == "!":
                return fallback
            if stripped.startswith("bgp router-id ") or stripped == "bgp log-neighbor-changes":
                fallback = line
        return fallback

    @staticmethod
    def _neighbor_lines_have_policy_attachment(lines: list[str]) -> bool:
        policy_tokens = (
            " route-map ",
            " prefix-list ",
            " filter-list ",
            " distribute-list ",
            " unsuppress-map ",
            " advertise-map ",
            " send-community",
        )
        return any(any(token in f" {line.strip()} " for token in policy_tokens) for line in lines)

    @staticmethod
    def _neighbor_ip_from_remote_as_line(line: str | None) -> str:
        if not line:
            return ""
        match = re.match(r"\s*neighbor\s+(\S+)\s+remote-as\s+\d+\s*$", line)
        return match.group(1) if match else ""

    @staticmethod
    def _remote_as_line_matches(line: str, expected_remote_as: int) -> bool:
        match = re.match(r"\s*neighbor\s+\S+\s+remote-as\s+(\d+)\s*$", line)
        return bool(match and str(match.group(1)) == str(expected_remote_as))

    def _find_neighbor_remote_as_by_ip(self, node: str, neighbor_ip: str) -> str | None:
        match = re.search(
            rf"^\s*neighbor\s+{re.escape(neighbor_ip)}\s+remote-as\s+\d+\s*$",
            self.context.state.configs.get(node, ""),
            re.MULTILINE,
        )
        return match.group(0) if match else None

    def _find_neighbor_update_source_line(self, node: str, neighbor_ip: str) -> tuple[str, str] | None:
        match = re.search(
            rf"^\s*neighbor\s+{re.escape(neighbor_ip)}\s+update-source\s+(\S+)\s*$",
            self.context.state.configs.get(node, ""),
            re.MULTILINE,
        )
        if not match:
            return None
        return match.group(0), match.group(1)

    @staticmethod
    def _line_indent(line: str) -> str:
        match = re.match(r"^(\s*)", line)
        return match.group(1) if match else ""

    def _router_bgp_child_indent(self, node: str) -> str:
        in_bgp = False
        for line in self.context.state.configs.get(node, "").splitlines():
            stripped = line.strip()
            if re.match(r"^router\s+bgp\s+\d+", stripped):
                in_bgp = True
                continue
            if not in_bgp:
                continue
            if stripped == "!" or (stripped and not line.startswith((" ", "\t"))):
                break
            if stripped and line.startswith((" ", "\t")):
                return self._line_indent(line)
        return " "

    @staticmethod
    def _session_remote_ip(issue: Diagnostic) -> str:
        row = DeterministicPatchBuilder._session_raw_row(issue)
        value = row.get("Remote_IP")
        if isinstance(value, dict):
            return str(value.get("value") or "").strip()
        return str(value or "").strip()

    @staticmethod
    def _session_remote_as(issue: Diagnostic) -> int | None:
        row = DeterministicPatchBuilder._session_raw_row(issue)
        value = row.get("Remote_AS")
        try:
            return int(str(value).strip())
        except (TypeError, ValueError):
            return None

    @staticmethod
    def _session_raw_row(issue: Diagnostic) -> dict[str, Any]:
        evidence = issue_evidence_map(issue)
        normalized = evidence.get("normalized_row", {})
        raw = normalized.get("raw_row_json") if isinstance(normalized, dict) else None
        if isinstance(raw, dict):
            return raw
        raw = evidence.get("raw_row")
        return raw if isinstance(raw, dict) else {}

    @staticmethod
    def _interface_names_equivalent(left: str, right: str) -> bool:
        return DeterministicPatchBuilder._canonical_interface_name(left) == DeterministicPatchBuilder._canonical_interface_name(right)

    @staticmethod
    def _canonical_interface_name(name: str) -> str:
        lowered = re.sub(r"\s+", "", name.strip().lower())
        replacements = (
            ("gigabitethernet", "gi"),
            ("fastethernet", "fa"),
            ("ethernet", "eth"),
            ("loopback", "lo"),
        )
        for old, new in replacements:
            if lowered.startswith(old):
                return new + lowered[len(old) :]
        return lowered

    def _build_interface_ip_patch(self) -> ConfigPatch | None:
        interface_issue = next(
            (
                issue
                for issue in self.context.state.issues
                if issue.severity != "warning"
                and issue_code(issue) == "local.interface.ip_mismatch"
                and issue_node(issue) in self.context.state.configs
            ),
            None,
        )
        if interface_issue is None:
            return None
        node = issue_node(interface_issue)
        evidence = issue_evidence_map(interface_issue)
        normalized = evidence.get("normalized_row", {})
        interface_name = str(
            evidence.get("interface_name")
            or evidence.get("interface")
            or normalized.get("interface_name")
            or normalized.get("interface")
            or ""
        ).strip()
        expected_ip = str(
            evidence.get("expected_ip")
            or normalized.get("expected_ip")
            or ""
        ).strip()
        actual_ip = str(
            evidence.get("actual_ip")
            or normalized.get("actual_ip")
            or ""
        ).strip()
        mask = str(
            evidence.get("expected_mask")
            or evidence.get("mask")
            or normalized.get("expected_mask")
            or normalized.get("mask")
            or ""
        ).strip()
        primary_address = str(normalized.get("primary_address") or evidence.get("primary_address") or "").strip()
        if not actual_ip and primary_address:
            actual_ip = primary_address.split("/", 1)[0].strip()
        if not all([interface_name, expected_ip, actual_ip, mask]):
            match = re.search(
                r"(?P<interface>\S+)\s+expected\s+(?P<expected_ip>\d+(?:\.\d+){3})\s+"
                r"(?P<mask>\d+(?:\.\d+){3}),\s+got\s+(?P<actual_ip>\d+(?:\.\d+){3})",
                issue_message(interface_issue),
                re.IGNORECASE,
            )
            if match:
                interface_name = interface_name or match.group("interface")
                expected_ip = expected_ip or match.group("expected_ip")
                mask = mask or match.group("mask")
                actual_ip = actual_ip or match.group("actual_ip")
        if not all([interface_name, expected_ip, actual_ip, mask]):
            return None
        search_text = self.support.find_interface_ip_line(node, interface_name, actual_ip)
        if not search_text:
            return None
        replacement = f" ip address {expected_ip} {mask}"
        if search_text == replacement:
            return None
        return ConfigPatch(
            target_nodes=[node],
            target_section=f"interface {interface_name}",
            matched_issue_ids=[issue_id(interface_issue)],
            operations=[
                PatchOperation(
                    op_type="replace_line",
                    search=search_text,
                    replacement=replacement,
                )
            ],
            rationale="Restore the interface IP from topology ground truth",
            source_tool="deterministic_interface_ip_builder",
        )

    def _build_policy_attachment_patch(self, issue) -> ConfigPatch | None:
        node = issue_node(issue)
        neighbor_name = issue_neighbor(issue)
        if not node or not neighbor_name:
            return None
        summary = issue_evidence_map(issue).get("policy_evidence_summary", {})
        expected_policy_name = str(summary.get("expected_policy_name") or "").strip()
        expected_policy_definition = str(summary.get("expected_policy_definition") or "").strip()
        direction = str(summary.get("expected_attachment_direction") or summary.get("direction") or "in").strip() or "in"
        attachment_anchors = [str(anchor).strip() for anchor in summary.get("attachment_anchors", []) if str(anchor).strip()]
        definition_mode = str(summary.get("policy_definition_mode") or "insert_after").strip() or "insert_after"
        policy_definition_anchors = [
            str(anchor).strip() for anchor in summary.get("policy_definition_anchors", []) if str(anchor).strip()
        ]
        if not expected_policy_name:
            return None
        attachment_plan = self.context.state.policy_plan.attachments_by_node.get(node, {}).get(neighbor_name, {})
        if str(attachment_plan.get("route_map") or "").strip() != expected_policy_name:
            return None
        neighbor = next(
            (item for item in self.context.state.topology_plan.bgp_neighbors.get(node, []) if item.neighbor == neighbor_name),
            None,
        )
        if neighbor is None:
            return None
        config_text = self.context.state.configs.get(node, "")
        operations: list[PatchOperation] = []
        current_policy_block = self.support.extract_route_map_block(config_text, expected_policy_name)
        needs_definition_repair = bool(expected_policy_definition) and (
            definition_mode == "replace_block" or not current_policy_block
        )
        if needs_definition_repair:
            if definition_mode == "replace_block":
                block_first_line = current_policy_block.splitlines()[0].strip() if current_policy_block else ""
                if not current_policy_block or block_first_line not in policy_definition_anchors:
                    return None
                operations.append(
                    PatchOperation(
                        op_type="replace_block",
                        search=current_policy_block,
                        replacement=expected_policy_definition,
                    )
                )
            else:
                definition_anchor = self.support.first_existing_anchor(node, policy_definition_anchors)
                if not definition_anchor:
                    return None
                operations.append(
                    PatchOperation(
                        op_type="insert_after",
                        search=definition_anchor,
                        replacement=f"!\n{expected_policy_definition}",
                    )
                )
        expected_attachment = f"neighbor {neighbor.neighbor_ip} route-map {expected_policy_name} {direction}"
        existing_attachment = self.support.find_route_map_attachment(node, neighbor.neighbor_ip)
        if not existing_attachment:
            attachment_anchor = self.support.first_existing_anchor(node, attachment_anchors)
            if not attachment_anchor:
                return None
            operations.append(
                PatchOperation(
                    op_type="insert_after",
                    search=attachment_anchor,
                    replacement=f" {expected_attachment}",
                )
            )
        if not operations:
            return None
        return ConfigPatch(
            target_nodes=[node],
            target_section="route_map",
            matched_issue_ids=[issue_id(issue)],
            operations=operations,
            rationale=f"Restore the expected {direction}bound route-map {expected_policy_name} for {neighbor_name} using policy_plan truth",
            source_tool="deterministic_policy_attachment_builder",
        )

    def _build_export_constraint_deny_patch(self, issue: Diagnostic) -> ConfigPatch | None:
        return self._build_outbound_deny_patch(issue, source_tool="deterministic_export_constraint_deny_builder")

    def _build_isolation_deny_patch(self, issue: Diagnostic) -> ConfigPatch | None:
        return self._build_outbound_deny_patch(issue, source_tool="deterministic_isolation_deny_builder")

    def _build_no_transit_deny_patch(self, issue: Diagnostic) -> ConfigPatch | None:
        return self._build_directional_deny_patch(
            issue,
            source_tool="deterministic_no_transit_inbound_deny_builder",
            direction="in",
            node_key="inbound_filter_node",
            neighbor_ip_key="inbound_neighbor_ip",
        )

    def _build_outbound_deny_patch(self, issue: Diagnostic, *, source_tool: str) -> ConfigPatch | None:
        return self._build_directional_deny_patch(
            issue,
            source_tool=source_tool,
            direction="out",
            node_key="outbound_filter_node",
            neighbor_ip_key="outbound_neighbor_ip",
        )

    def _build_directional_deny_patch(
        self,
        issue: Diagnostic,
        *,
        source_tool: str,
        direction: str,
        node_key: str,
        neighbor_ip_key: str,
    ) -> ConfigPatch | None:
        details = issue.details or {}
        node = str(details.get(node_key) or issue_node(issue) or "").strip()
        neighbor_ip = str(details.get(neighbor_ip_key) or "").strip()
        prefixes = self._deny_patch_prefixes(issue)
        if not node or node not in self.context.state.configs or not neighbor_ip or not prefixes:
            self.context.last_deterministic_skip_details = {
                "node": node,
                "neighbor_ip": neighbor_ip,
                "prefixes": prefixes,
                "issue_id": issue_id(issue),
            }
            return None

        route_map_name = self._deny_route_map_name(issue)
        prefix_list_name = self._deny_prefix_list_name_for_issue(issue, prefixes)
        config_text = self.context.state.configs.get(node, "")
        hostname_anchor = f"hostname {node}"
        if not self.support.anchor_exists(node, hostname_anchor):
            return None
        remote_as_anchor = self._find_neighbor_remote_as_by_ip(node, neighbor_ip)
        if not remote_as_anchor:
            return None

        operations: list[PatchOperation] = []
        has_prefix_list = self.support.has_named_structure_definition(node, "prefix-list", prefix_list_name)
        prefix_lines = self._missing_prefix_list_lines(config_text, prefix_list_name, prefixes)
        route_map_block = self.support.extract_route_map_block(config_text, route_map_name)
        attachment_line = f"neighbor {neighbor_ip} route-map {route_map_name} {direction}"
        existing_attachment = self._find_neighbor_route_map_attachment(node, neighbor_ip, direction)
        if existing_attachment and existing_attachment.strip() != attachment_line:
            self.context.last_deterministic_skip_details = {
                "node": node,
                "neighbor_ip": neighbor_ip,
                "existing_attachment": existing_attachment,
                "expected_attachment": attachment_line,
            }
            return None

        if not route_map_block:
            replacement = "\n".join(
                ["!"]
                + prefix_lines
                + [
                    f"route-map {route_map_name} deny 10",
                    f" match ip address prefix-list {prefix_list_name}",
                    f"route-map {route_map_name} permit 20",
                    "!",
                ]
            )
            operations.append(PatchOperation(op_type="insert_after", search=hostname_anchor, replacement=replacement))
        else:
            if prefix_lines:
                operations.append(PatchOperation(op_type="insert_after", search=hostname_anchor, replacement="\n".join(prefix_lines)))
            if not self._route_map_denies_prefix_list(route_map_block, route_map_name, prefix_list_name):
                updated_block = self._insert_route_map_deny(route_map_block, route_map_name, prefix_list_name)
                if not updated_block or updated_block == route_map_block:
                    return None
                operations.append(PatchOperation(op_type="replace_block", search=route_map_block, replacement=updated_block))

        if not existing_attachment:
            operations.append(
                PatchOperation(
                    op_type="insert_after",
                    search=remote_as_anchor,
                    replacement=f" {attachment_line}",
                )
            )
        if not operations:
            return None
        return ConfigPatch(
            target_nodes=[node],
            target_section="route_map",
            matched_issue_ids=[issue_id(issue)],
            operations=operations,
            rationale=f"Block leaked prefixes {', '.join(prefixes)} on {direction}bound BGP updates for neighbor {neighbor_ip}",
            source_tool=source_tool,
        )

    def _build_route_aggregation_patch(self, issue: Diagnostic) -> ConfigPatch | None:
        details = issue.details or {}
        node = str(details.get("at_node") or issue_node(issue) or "").strip()
        aggregate = str(details.get("aggregate") or "").strip()
        aggregate_parts = self._aggregate_address_parts(aggregate)
        if not node or node not in self.context.state.configs or aggregate_parts is None:
            return None
        aggregate_ip, aggregate_mask = aggregate_parts
        config_text = self.context.state.configs.get(node, "")
        bgp_line = self.support.find_router_bgp_line(node)
        bgp_block = self.support.extract_router_bgp_block(config_text)
        if not bgp_line or not bgp_block:
            return None
        suppress_components = bool(details.get("suppress_components", True))
        command = f"aggregate-address {aggregate_ip} {aggregate_mask}"
        desired_line = f" {command}{' summary-only' if suppress_components else ''}"
        existing_line = self._find_aggregate_address_line(bgp_block, aggregate_ip, aggregate_mask)

        if existing_line is None:
            if desired_line.strip() in {line.strip() for line in bgp_block.splitlines()}:
                return None
            return ConfigPatch(
                target_nodes=[node],
                target_section="router bgp",
                matched_issue_ids=[issue_id(issue)],
                operations=[PatchOperation(op_type="insert_after", search=bgp_line, replacement=desired_line)],
                rationale=f"Advertise aggregate prefix {aggregate} from the target BGP process",
                source_tool="deterministic_route_aggregation_builder",
            )

        if not suppress_components or re.search(r"\bsummary-only\b", existing_line):
            return None
        return ConfigPatch(
            target_nodes=[node],
            target_section="router bgp",
            matched_issue_ids=[issue_id(issue)],
            operations=[PatchOperation(op_type="replace_line", search=existing_line, replacement=f"{existing_line.rstrip()} summary-only")],
            rationale=f"Suppress component prefixes for aggregate {aggregate}",
            source_tool="deterministic_route_aggregation_builder",
        )

    def _build_property_set_attribute_patch(self, issue: Diagnostic) -> ConfigPatch | None:
        details = issue.details or {}
        if (
            issue_code(issue) == "global.policy.local_preference.violated"
            and str(details.get("repair_subtype") or "") == "preferred_transit_policy_missing"
        ):
            patch = self._build_local_preference_transit_policy_patch(issue)
            if patch is not None:
                return patch
        if (
            issue_code(issue) == "global.policy.local_preference.violated"
            and str(details.get("repair_kind") or "") == "set_attribute"
        ):
            patch = self._build_local_preference_neighbor_policy_patch(issue)
            if patch is not None:
                return patch
        return self._build_set_attribute_patch(
            issue,
            attribute=str(details.get("attribute") or ""),
            value=str(details.get("set_value") or ""),
            direction=str(details.get("direction") or ""),
            target_node=str(details.get("target_node") or issue_node(issue) or ""),
            neighbor_ip=str(details.get("target_neighbor_ip") or ""),
            prefixes=self._deny_patch_prefixes(issue),
            route_map_name_hint=str(details.get("route_map_name") or ""),
        )

    def _build_set_attribute_patch(
        self,
        issue: Diagnostic,
        *,
        attribute: str,
        value: str,
        direction: str,
        target_node: str,
        neighbor_ip: str,
        prefixes: list[str],
        route_map_name_hint: str = "",
    ) -> ConfigPatch | None:
        attribute = attribute.strip()
        value = value.strip()
        direction = direction.strip()
        target_node = target_node.strip()
        neighbor_ip = neighbor_ip.strip()
        if not self._valid_set_attribute_value(attribute, value):
            return None
        if direction not in {"in", "out"} or not target_node or target_node not in self.context.state.configs or not neighbor_ip or not prefixes:
            return None

        remote_as_anchor = self._find_neighbor_remote_as_by_ip(target_node, neighbor_ip)
        if not remote_as_anchor:
            return None
        peer_as_match = re.search(r"remote-as\s+(\d+)", remote_as_anchor)
        peer_as = peer_as_match.group(1) if peer_as_match else "PEER"
        route_map_name = route_map_name_hint.strip() or self._set_route_map_name(attribute, direction, peer_as)
        prefix_list_name = f"{route_map_name}_PFX"
        config_text = self.context.state.configs.get(target_node, "")
        hostname_anchor = f"hostname {target_node}"
        if not self.support.anchor_exists(target_node, hostname_anchor):
            return None
        route_map_block = self.support.extract_route_map_block(config_text, route_map_name)
        if route_map_block:
            # A later set clause may be shadowed by an existing broad permit. Keep deterministic conservative.
            return None
        attachment_line = f"neighbor {neighbor_ip} route-map {route_map_name} {direction}"
        existing_attachment = self._find_neighbor_route_map_attachment(target_node, neighbor_ip, direction)
        if existing_attachment and existing_attachment.strip() != attachment_line:
            return None

        prefix_lines = self._missing_prefix_list_lines(config_text, prefix_list_name, prefixes)
        replacement_lines = (
            ["!"]
            + prefix_lines
            + [
                f"route-map {route_map_name} permit 10",
                f" match ip address prefix-list {prefix_list_name}",
                f" set {value}",
                f"route-map {route_map_name} permit 20",
                "!",
            ]
        )
        operations = [
            PatchOperation(
                op_type="insert_after",
                search=hostname_anchor,
                replacement="\n".join(replacement_lines),
            )
        ]
        if not existing_attachment:
            operations.append(
                PatchOperation(
                    op_type="insert_after",
                    search=remote_as_anchor,
                    replacement=f" {attachment_line}",
                )
            )
        return ConfigPatch(
            target_nodes=[target_node],
            target_section="route_map",
            matched_issue_ids=[issue_id(issue)],
            operations=operations,
            rationale=f"Set BGP {attribute} for prefixes {', '.join(prefixes)} on {direction}bound updates for neighbor {neighbor_ip}",
            source_tool="deterministic_set_attribute_builder",
        )

    def _build_local_preference_transit_policy_patch(self, issue: Diagnostic) -> ConfigPatch | None:
        details = issue.details or {}
        target_node = str(details.get("target_node") or issue_node(issue) or "").strip()
        neighbor_ip = str(details.get("target_neighbor_ip") or "").strip()
        prefixes = self._deny_patch_prefixes(issue)
        set_value = str(details.get("set_value") or "local-preference 250").strip()
        if (
            not target_node
            or target_node not in self.context.state.configs
            or not neighbor_ip
            or not prefixes
            or not self._valid_set_attribute_value("local-preference", set_value)
        ):
            return None
        remote_as_anchor = self._find_neighbor_remote_as_by_ip(target_node, neighbor_ip)
        if not remote_as_anchor:
            return None
        existing_attachment = self._find_neighbor_route_map_attachment(target_node, neighbor_ip, "in")
        if existing_attachment:
            return None
        hostname_anchor = f"hostname {target_node}"
        if not self.support.anchor_exists(target_node, hostname_anchor):
            return None
        prefix_key = "_".join(re.sub(r"[^A-Za-z0-9]+", "_", prefix).strip("_") for prefix in prefixes)
        neighbor_key = re.sub(r"[^A-Za-z0-9]+", "_", neighbor_ip).strip("_")
        route_map_name = f"SET_LP_PREF_{prefix_key}_FROM_{neighbor_key}".strip("_")
        prefix_list_name = f"{route_map_name}_PFX"
        config_text = self.context.state.configs.get(target_node, "")
        if self.support.extract_route_map_block(config_text, route_map_name):
            return None
        prefix_lines = self._missing_prefix_list_lines(config_text, prefix_list_name, prefixes)
        route_map_replacement = "\n".join(
            ["!"]
            + prefix_lines
            + [
                f"route-map {route_map_name} permit 10",
                f" match ip address prefix-list {prefix_list_name}",
                f" set {set_value}",
                f"route-map {route_map_name} permit 20",
                "!",
            ]
        )
        operations = [
            PatchOperation(
                op_type="insert_after",
                search=hostname_anchor,
                replacement=route_map_replacement,
            )
        ]
        activate_anchor = self._find_neighbor_activate_line(target_node, neighbor_ip)
        if activate_anchor:
            attachment_line = f"  neighbor {neighbor_ip} route-map {route_map_name} in"
            operations.append(
                PatchOperation(
                    op_type="insert_after",
                    search=activate_anchor,
                    replacement=attachment_line,
                )
            )
        else:
            operations.append(
                PatchOperation(
                    op_type="insert_after",
                    search=remote_as_anchor,
                    replacement=f" neighbor {neighbor_ip} route-map {route_map_name} in",
                )
            )
        return ConfigPatch(
            target_nodes=[target_node],
            target_section="route_map",
            matched_issue_ids=[issue_id(issue)],
            operations=operations,
            rationale=f"Prefer the evidenced transit route by applying an inbound local-preference policy only on neighbor {neighbor_ip}",
            source_tool="deterministic_local_preference_transit_policy_builder",
        )

    def _build_local_preference_neighbor_policy_patch(self, issue: Diagnostic) -> ConfigPatch | None:
        details = issue.details or {}
        target_node = str(details.get("target_node") or issue_node(issue) or "").strip()
        neighbor_ip = str(details.get("target_neighbor_ip") or "").strip()
        direction = str(details.get("direction") or "in").strip() or "in"
        set_value = str(details.get("set_value") or "").strip()
        prefixes = self._deny_patch_prefixes(issue)
        if (
            not target_node
            or target_node not in self.context.state.configs
            or not neighbor_ip
            or direction not in {"in", "out"}
            or not prefixes
            or not self._valid_set_attribute_value("local-preference", set_value)
        ):
            return None
        existing_attachment = self._find_neighbor_route_map_attachment_line(target_node, neighbor_ip, direction)
        if not existing_attachment:
            return None
        attachment_match = re.fullmatch(r"\s*neighbor\s+\S+\s+route-map\s+(\S+)\s+(?:in|out)", existing_attachment)
        if not attachment_match:
            return None
        existing_route_map = attachment_match.group(1)
        config_text = self.context.state.configs.get(target_node, "")
        existing_block = self._extract_complete_route_map_block(config_text, existing_route_map)
        if not existing_block:
            return None
        new_route_map = self._unique_local_preference_route_map_name(config_text, existing_route_map, neighbor_ip)
        if not new_route_map:
            return None
        prefix_key = "_".join(re.sub(r"[^A-Za-z0-9]+", "_", prefix).strip("_") for prefix in prefixes)
        prefix_list_name = f"{new_route_map}_PFX_{prefix_key}".strip("_")
        prefix_lines = self._missing_prefix_list_lines(config_text, prefix_list_name, prefixes)
        copied_block = self._rename_route_map_block_with_sequence_offset(
            existing_block,
            old_name=existing_route_map,
            new_name=new_route_map,
            offset=100,
        )
        if not copied_block:
            return None
        new_policy_parts = (
            prefix_lines
            + [
                "!",
                f"route-map {new_route_map} permit 10",
                f" match ip address prefix-list {prefix_list_name}",
                f" set {set_value}",
            ]
        )
        replacement = "\n".join([
            existing_block,
            "!",
            *new_policy_parts,
            copied_block,
        ])
        replacement_attachment = existing_attachment.replace(f" route-map {existing_route_map} ", f" route-map {new_route_map} ")
        return ConfigPatch(
            target_nodes=[target_node],
            target_section="route_map",
            matched_issue_ids=[issue_id(issue)],
            operations=[
                PatchOperation(
                    op_type="replace_block",
                    search=existing_block,
                    replacement=replacement,
                ),
                PatchOperation(
                    op_type="replace_line",
                    search=existing_attachment,
                    replacement=replacement_attachment,
                ),
            ],
            rationale=(
                "Copy the existing inbound local-preference policy for the preferred neighbor, add an "
                "evidenced prefix-specific higher local-preference rule, and move only that neighbor to "
                "the copied policy so other paths keep their current policy."
            ),
            source_tool="deterministic_local_preference_neighbor_policy_builder",
        )

    @staticmethod
    def _deny_prefix_list_name(prefix: str) -> str:
        return "BLOCK_" + re.sub(r"[^A-Za-z0-9]+", "_", prefix).strip("_")

    @staticmethod
    def _deny_prefix_list_name_for_issue(issue: Diagnostic, prefixes: list[str]) -> str:
        details = issue.details or {}
        if issue_code(issue) == "global.policy.no_transit.violated":
            src_as = re.sub(r"[^A-Za-z0-9]+", "_", str(details.get("src_as") or "SRC")).strip("_")
            dst_as = re.sub(r"[^A-Za-z0-9]+", "_", str(details.get("dst_as") or "DST")).strip("_")
            return f"BLOCK_NO_TRANSIT_{src_as}_TO_{dst_as}"
        return DeterministicPatchBuilder._deny_prefix_list_name(prefixes[0])

    @staticmethod
    def _deny_route_map_name(issue: Diagnostic) -> str:
        details = issue.details or {}
        if issue_code(issue) == "global.policy.export_constraint.violated":
            to_as = str(details.get("to_as") or "").strip()
            if to_as:
                return f"BLOCK_TO_AS{to_as}"
        if issue_code(issue) == "global.policy.no_transit.violated":
            src_as = re.sub(r"[^A-Za-z0-9]+", "_", str(details.get("src_as") or "SRC")).strip("_")
            dst_as = re.sub(r"[^A-Za-z0-9]+", "_", str(details.get("dst_as") or "DST")).strip("_")
            return f"BLOCK_NO_TRANSIT_{src_as}_TO_{dst_as}"
        at_node = re.sub(r"[^A-Za-z0-9]+", "_", str(details.get("at_node") or issue_node(issue) or "NODE")).strip("_")
        return f"BLOCK_ISOLATION_{at_node}"

    @staticmethod
    def _deny_patch_prefixes(issue: Diagnostic) -> list[str]:
        details = issue.details or {}
        raw_prefixes = details.get("repair_prefixes") or details.get("violated_prefixes") or details.get("prefixes")
        if raw_prefixes is None:
            raw_prefixes = [details.get("prefix")]
        if isinstance(raw_prefixes, str):
            raw_prefixes = [raw_prefixes]
        prefixes = []
        for prefix in raw_prefixes or []:
            text = str(prefix or "").strip()
            if text and text not in prefixes:
                prefixes.append(text)
        return prefixes

    @staticmethod
    def _missing_prefix_list_lines(config_text: str, prefix_list_name: str, prefixes: list[str]) -> list[str]:
        present = DeterministicPatchBuilder._prefix_list_permitted_prefixes(config_text, prefix_list_name)
        next_seq = DeterministicPatchBuilder._next_prefix_list_seq(config_text, prefix_list_name)
        lines = []
        for prefix in prefixes:
            if prefix in present:
                continue
            lines.append(f"ip prefix-list {prefix_list_name} seq {next_seq} permit {prefix}")
            next_seq += 10
        return lines

    @staticmethod
    def _prefix_list_permitted_prefixes(config_text: str, prefix_list_name: str) -> set[str]:
        prefixes: set[str] = set()
        for match in re.finditer(
            rf"(?im)^\s*ip\s+prefix-list\s+{re.escape(prefix_list_name)}\s+seq\s+\d+\s+permit\s+(\S+)\s*$",
            config_text,
        ):
            prefixes.add(match.group(1))
        return prefixes

    @staticmethod
    def _next_prefix_list_seq(config_text: str, prefix_list_name: str) -> int:
        seqs = [
            int(match.group(1))
            for match in re.finditer(
                rf"(?im)^\s*ip\s+prefix-list\s+{re.escape(prefix_list_name)}\s+seq\s+(\d+)\s+",
                config_text,
            )
        ]
        return (max(seqs) + 10) if seqs else 10

    @staticmethod
    def _extract_complete_route_map_block(config_text: str, route_map_name: str) -> str:
        if not config_text or not route_map_name:
            return ""
        lines = config_text.splitlines()
        block: list[str] = []
        in_block = False
        for line in lines:
            stripped = line.strip()
            starts_same_map = re.match(rf"^route-map\s+{re.escape(route_map_name)}\s+\S+\s+\d+\s*$", stripped)
            starts_other_map = stripped.startswith("route-map ") and not starts_same_map
            is_top_level = bool(line) and not line.startswith((" ", "\t"))
            if starts_same_map:
                in_block = True
                block.append(line)
                continue
            if not in_block:
                continue
            if starts_other_map or (is_top_level and stripped and stripped != "!" and not starts_same_map):
                break
            block.append(line)
        return "\n".join(block).strip()

    @staticmethod
    def _rename_route_map_block_with_sequence_offset(
        block: str,
        *,
        old_name: str,
        new_name: str,
        offset: int,
    ) -> str:
        renamed: list[str] = []
        for line in block.splitlines():
            match = re.match(rf"^route-map\s+{re.escape(old_name)}\s+(\S+)\s+(\d+)\s*$", line.strip())
            if match:
                renamed.append(f"route-map {new_name} {match.group(1)} {int(match.group(2)) + offset}")
            else:
                renamed.append(line)
        return "\n".join(renamed).strip()

    @staticmethod
    def _unique_local_preference_route_map_name(config_text: str, existing_route_map: str, neighbor_ip: str) -> str:
        base = re.sub(r"[^A-Za-z0-9]+", "_", f"{existing_route_map}_PREF_{neighbor_ip}").strip("_").upper()
        base = base[:52] or "SET_LP_PREF"
        existing_names = {
            match.group(1)
            for match in re.finditer(r"(?im)^\s*route-map\s+(\S+)\s+\S+\s+\d+\s*$", config_text)
        }
        if base not in existing_names:
            return base
        for suffix in range(2, 100):
            candidate = f"{base}_{suffix}"
            if candidate not in existing_names:
                return candidate
        return ""

    @staticmethod
    def _aggregate_address_parts(prefix: str) -> tuple[str, str] | None:
        try:
            network = ipaddress.ip_network(prefix, strict=False)
        except ValueError:
            return None
        return str(network.network_address), str(network.netmask)

    @staticmethod
    def _find_aggregate_address_line(bgp_block: str, aggregate_ip: str, aggregate_mask: str) -> str | None:
        matches = []
        for line in bgp_block.splitlines():
            match = re.match(
                rf"^\s*aggregate-address\s+{re.escape(aggregate_ip)}\s+{re.escape(aggregate_mask)}(?:\s+(.*))?\s*$",
                line,
            )
            if not match:
                continue
            suffix = str(match.group(1) or "").strip()
            if suffix and suffix != "summary-only":
                return None
            matches.append(line)
        if len(matches) != 1:
            return None
        return matches[0]

    @staticmethod
    def _set_route_map_name(attribute: str, direction: str, peer_as: str) -> str:
        normalized_attribute = {
            "community": "COMMUNITY",
            "as-path-prepend": "AS_PATH_PREPEND",
            "metric": "METRIC",
            "local-preference": "LOCAL_PREFERENCE",
        }.get(attribute, re.sub(r"[^A-Za-z0-9]+", "_", attribute).strip("_").upper() or "ATTRIBUTE")
        normalized_peer = re.sub(r"[^A-Za-z0-9]+", "_", str(peer_as)).strip("_") or "PEER"
        return f"SET_{normalized_attribute}_{direction.upper()}_AS{normalized_peer}"

    @staticmethod
    def _valid_set_attribute_value(attribute: str, value: str) -> bool:
        if attribute == "community":
            return re.fullmatch(r"community\s+\d+:\d+(?:\s+additive)?", value) is not None
        if attribute == "as-path-prepend":
            match = re.fullmatch(r"as-path\s+prepend((?:\s+\d+){1,9})", value)
            return match is not None
        if attribute == "metric":
            return re.fullmatch(r"metric\s+\d+", value) is not None
        if attribute == "local-preference":
            return re.fullmatch(r"local-preference\s+\d+", value) is not None
        return False

    def _find_neighbor_remote_as_by_ip(self, node: str, neighbor_ip: str) -> str | None:
        match = re.search(
            rf"^\s*neighbor\s+{re.escape(neighbor_ip)}\s+remote-as\s+\d+\s*$",
            self.context.state.configs.get(node, ""),
            re.MULTILINE,
        )
        return match.group(0).strip() if match else None

    def _find_neighbor_route_map_attachment(self, node: str, neighbor_ip: str, direction: str) -> str | None:
        match = re.search(
            rf"^\s*neighbor\s+{re.escape(neighbor_ip)}\s+route-map\s+\S+\s+{re.escape(direction)}\s*$",
            self.context.state.configs.get(node, ""),
            re.MULTILINE,
        )
        return match.group(0).strip() if match else None

    def _find_neighbor_route_map_attachment_line(self, node: str, neighbor_ip: str, direction: str) -> str | None:
        match = re.search(
            rf"^\s*neighbor\s+{re.escape(neighbor_ip)}\s+route-map\s+\S+\s+{re.escape(direction)}\s*$",
            self.context.state.configs.get(node, ""),
            re.MULTILINE,
        )
        return match.group(0) if match else None

    def _find_neighbor_activate_line(self, node: str, neighbor_ip: str) -> str | None:
        match = re.search(
            rf"^\s+neighbor\s+{re.escape(neighbor_ip)}\s+activate\s*$",
            self.context.state.configs.get(node, ""),
            re.MULTILINE,
        )
        return match.group(0) if match else None

    @staticmethod
    def _route_map_denies_prefix_list(route_map_block: str, route_map_name: str, prefix_list_name: str) -> bool:
        current_action = ""
        for line in route_map_block.splitlines():
            match = re.match(rf"^\s*route-map\s+{re.escape(route_map_name)}\s+(\S+)\s+\d+\s*$", line)
            if match:
                current_action = match.group(1).lower()
                continue
            if current_action == "deny" and line.strip() == f"match ip address prefix-list {prefix_list_name}":
                return True
        return False

    @staticmethod
    def _insert_route_map_deny(route_map_block: str, route_map_name: str, prefix_list_name: str) -> str:
        lines = route_map_block.splitlines()
        entries: list[tuple[int, str, int]] = []
        for index, line in enumerate(lines):
            match = re.match(rf"^\s*route-map\s+{re.escape(route_map_name)}\s+(\S+)\s+(\d+)\s*$", line)
            if match:
                entries.append((index, match.group(1).lower(), int(match.group(2))))
        if not entries:
            return ""
        permit_entries = [(index, seq) for index, action, seq in entries if action == "permit"]
        if permit_entries:
            insert_index, permit_seq = permit_entries[0]
            deny_seq = max(1, permit_seq - 1)
        else:
            insert_index = len(lines)
            deny_seq = max(seq for _, _, seq in entries) + 10
        deny_lines = [
            f"route-map {route_map_name} deny {deny_seq}",
            f" match ip address prefix-list {prefix_list_name}",
        ]
        return "\n".join(lines[:insert_index] + deny_lines + lines[insert_index:])


class PatchValidator:
    def __init__(self, context: RepairContext, support: PatchSupport):
        self.context = context
        self.support = support

    @staticmethod
    def normalize_patch(patch: ConfigPatch) -> ConfigPatch:
        target_section = patch.target_section.strip()
        if re.fullmatch(r"router bgp \d+", target_section):
            return patch.model_copy(update={"target_section": "router bgp"})
        if target_section.lower().replace("-", "_") == "global" and PatchValidator._patch_looks_like_policy_structure(patch):
            return patch.model_copy(update={"target_section": "policy_structure"})
        return patch

    @staticmethod
    def _patch_looks_like_policy_structure(patch: ConfigPatch) -> bool:
        allowed_prefixes = (
            "route-map ",
            "ip prefix-list ",
            "ip access-list ",
            "neighbor ",
            "match ip address prefix-list ",
            "set ",
            "exit-address-family",
            "exit",
        )
        saw_policy_line = False
        for operation in patch.operations:
            for line in operation.replacement.splitlines():
                stripped = line.strip()
                if not stripped or stripped == "!":
                    continue
                if stripped.startswith(("route-map ", "ip prefix-list ", "ip access-list ", "neighbor ")):
                    saw_policy_line = True
                if not stripped.startswith(allowed_prefixes):
                    return False
        return saw_policy_line

    def validate_minimal_patch(self, patch: ConfigPatch) -> tuple[bool, str]:
        if len(patch.target_nodes) != 1:
            return False, "syntax/local stages may target only one node"
        if any(not node for node in patch.target_nodes):
            return False, "patch target node must be resolved"
        for operation in patch.operations:
            if operation.op_type not in {"replace_line", "insert_after", "delete_line", "replace_block"}:
                return False, f"unsupported operation for minimal change stage: {operation.op_type}"
        if not patch.matched_issue_ids:
            return False, "patch must reference issue ids"
        if self.context.state.stage == "local":
            reason = self._validate_local_non_destructive_patch(patch)
            if reason:
                return False, reason
        return True, ""

    def _validate_local_non_destructive_patch(self, patch: ConfigPatch) -> str:
        if patch.source_tool in {
            "deterministic_bgp_session_builder",
            "deterministic_orphan_bgp_peer_builder",
            "deterministic_orphan_bgp_peer_rehome_cleanup_builder",
        }:
            return ""
        node = patch.target_nodes[0] if patch.target_nodes else ""
        config_text = self.context.state.configs.get(node, "")
        for operation in patch.operations:
            if operation.op_type != "delete_line":
                continue
            search = operation.search.strip()
            route_map_match = re.match(r"neighbor\s+(\S+)\s+route-map\s+\S+\s+(?:in|out)\s*$", search)
            if route_map_match:
                return "local patch may not delete a policy-attached BGP neighbor route-map line"
            neighbor_match = re.match(r"neighbor\s+(\S+)\s+(?:remote-as|activate|update-source)\b", search)
            if neighbor_match and self._config_has_neighbor_policy_attachment(config_text, neighbor_match.group(1)):
                return "local patch may not delete BGP neighbor lines for a policy-attached peer"
        return ""

    @staticmethod
    def _config_has_neighbor_policy_attachment(config_text: str, peer_ip: str) -> bool:
        if not peer_ip:
            return False
        return re.search(
            rf"(?im)^\s*neighbor\s+{re.escape(peer_ip)}\s+route-map\s+\S+\s+(?:in|out)\s*$",
            config_text,
        ) is not None

    def validate_global_patch(self, patch: ConfigPatch) -> tuple[bool, str]:
        issues_by_id = {issue_id(issue): issue for issue in self.context.state.issues}
        matched_issues = [issues_by_id[issue_id] for issue_id in patch.matched_issue_ids if issue_id in issues_by_id]
        if not matched_issues:
            return False, "patch must reference active global issue ids"
        if any(
            issue.repair_intent is None or issue.repair_intent.strategy == "manual_only" for issue in matched_issues
        ):
            return False, "global patch cannot target manual_only issues"
        if any(issue_code_alias(issue) == "destination_origination_missing" for issue in matched_issues):
            return self.validate_destination_origination_patch(patch, matched_issues)
        if any((issue.details or {}).get("repair_kind") == "positive_propagation" for issue in matched_issues):
            if any((issue.details or {}).get("repair_kind") != "positive_propagation" for issue in matched_issues):
                return False, "positive propagation repair cannot be batched with other global issue types"
            return self.validate_positive_propagation_patch(patch, matched_issues)
        property_deny_codes = {
            "global.policy.export_constraint.violated",
            "global.policy.isolation.violated",
            "global.policy.no_transit.violated",
        }
        if any(issue_code(issue) in property_deny_codes for issue in matched_issues):
            if any(issue_code(issue) not in property_deny_codes for issue in matched_issues):
                return False, "property deny repair cannot be batched with other global issue types"
            return self.validate_property_deny_patch(patch, matched_issues)
        route_aggregation_codes = {"global.policy.route_aggregation.violated"}
        if any(issue_code(issue) in route_aggregation_codes for issue in matched_issues):
            if any(issue_code(issue) not in route_aggregation_codes for issue in matched_issues):
                return False, "route aggregation repair cannot be batched with other global issue types"
            return self.validate_route_aggregation_patch(patch, matched_issues)
        set_attribute_codes = {
            "global.policy.community_tagging.violated",
            "global.policy.as_path_prepend.violated",
            "global.policy.med_manipulation.violated",
            "global.policy.local_preference.violated",
            "global.policy.path_preference.violated",
        }
        if any(issue_code(issue) in set_attribute_codes for issue in matched_issues):
            if any(issue_code(issue) not in set_attribute_codes for issue in matched_issues):
                return False, "set-attribute repair cannot be batched with other global issue types"
            return self.validate_set_attribute_patch(patch, matched_issues)
        supported_codes = {
            "global.policy.attachment.missing",
            "global.policy.attachment.mismatch",
            "global.policy.semantics.permit_not_met",
            "global.policy.semantics.attribute_not_met",
            "global.policy.semantics.counterexample_found",
        }
        unsupported_codes = [issue_code(issue) for issue in matched_issues if issue_code(issue) not in supported_codes]
        if unsupported_codes:
            return False, f"unsupported global patch issue types: {sorted(set(unsupported_codes))}"
        return self.validate_global_policy_patch(patch, matched_issues)

    def validate_property_deny_patch(self, patch: ConfigPatch, matched_issues: list[Any]) -> tuple[bool, str]:
        if len(patch.target_nodes) != 1:
            return False, "property deny repair may target only one node"
        issue_nodes = sorted({issue_node(issue) for issue in matched_issues if issue_node(issue)})
        if len(issue_nodes) != 1 or patch.target_nodes != [issue_nodes[0]]:
            return False, "property deny repair must target the exporter node only"
        normalized_target = patch.target_section.strip().lower().replace("-", "_")
        if normalized_target not in {"route_map", "bgp_neighbor", "prefix_list"}:
            return False, "property deny repair must target route_map, bgp_neighbor, or prefix_list"
        if any(operation.op_type not in {"insert_after", "replace_block"} for operation in patch.operations):
            return False, "property deny repair only supports insert_after or replace_block"
        target_node = patch.target_nodes[0]
        allowed_prefixes: set[str] = set()
        for issue in matched_issues:
            details = issue.details or {}
            for key in ("prefix", "prefixes", "violated_prefixes", "repair_prefixes"):
                value = details.get(key)
                if isinstance(value, str):
                    allowed_prefixes.add(value.strip())
                elif isinstance(value, (list, tuple, set)):
                    allowed_prefixes.update(str(item).strip() for item in value if str(item).strip())
        allowed_prefixes.discard("")
        allowed_neighbor_ips = {str((issue.details or {}).get("outbound_neighbor_ip") or "").strip() for issue in matched_issues}
        allowed_neighbor_ips.update(str((issue.details or {}).get("inbound_neighbor_ip") or "").strip() for issue in matched_issues)
        allowed_neighbor_ips.discard("")
        if not allowed_prefixes or not allowed_neighbor_ips:
            return False, "property deny repair requires prefix and outbound neighbor evidence"
        config_text = self.context.state.configs.get(target_node, "")
        bgp_block = self.support.extract_router_bgp_block(config_text)
        for operation in patch.operations:
            search = operation.search.strip()
            replacement = operation.replacement.strip()
            if not search:
                return False, "property deny repair requires anchored operations"
            if operation.op_type == "replace_block":
                if not re.match(r"^route-map\s+\S+\s+\S+\s+\d+", search):
                    return False, "property deny replace_block must replace a route-map block"
                current_block = self.support.extract_route_map_block(config_text, search.split()[1])
                if search != current_block:
                    return False, "property deny replace_block must match the current route-map block"
            else:
                search_is_hostname = search == f"hostname {target_node}"
                search_is_bgp_neighbor = self.support.search_text_in_bgp_block(search, bgp_block)
                if not (search_is_hostname or search_is_bgp_neighbor):
                    return False, "property deny insert_after must use hostname or BGP neighbor evidence"
            for line in replacement.splitlines():
                stripped = line.strip()
                if not stripped or stripped == "!":
                    continue
                if stripped.startswith("ip prefix-list "):
                    match = re.fullmatch(r"ip prefix-list \S+ seq \d+ (?:permit|deny) (\S+)", stripped)
                    if not match or match.group(1) not in allowed_prefixes:
                        return False, "property deny prefix-list may only match the violated prefix"
                    continue
                if stripped.startswith("route-map "):
                    if not re.fullmatch(r"route-map \S+ (?:permit|deny) \d+", stripped):
                        return False, "property deny route-map line is malformed"
                    continue
                if stripped.startswith("match ip address prefix-list "):
                    continue
                if stripped.startswith("neighbor "):
                    match = re.fullmatch(r"neighbor (\S+) route-map \S+ (?:in|out)", stripped)
                    if not match or match.group(1) not in allowed_neighbor_ips:
                        return False, "property deny attachment may only target the evidenced BGP neighbor"
                    continue
                return False, f"property deny repair contains unsupported line: {stripped}"
        return True, ""

    def validate_positive_propagation_patch(self, patch: ConfigPatch, matched_issues: list[Any]) -> tuple[bool, str]:
        if len(patch.target_nodes) != 1:
            return False, "positive propagation repair may target only one node"
        target_node = patch.target_nodes[0]
        allowed_nodes: set[str] = set()
        forbidden_nodes: set[str] = set()
        allowed_prefixes: set[str] = set()
        allowed_static_delete_lines: set[str] = set()
        for issue in matched_issues:
            details = issue.details or {}
            allowed_nodes.update(str(node) for node in details.get("candidate_repair_nodes") or [] if str(node))
            allowed_nodes.update(str(node) for node in details.get("source_as_nodes") or [] if str(node))
            allowed_nodes.update(str(node) for node in details.get("source_border_nodes") or [] if str(node))
            forbidden_nodes.update(str(node) for node in details.get("target_as_nodes") or [] if str(node))
            prefix = str(details.get("prefix") or "").strip()
            if prefix:
                allowed_prefixes.add(prefix)
            static_route = (
                ((details.get("target_visibility_diagnosis") or {}).get("block_hop") or {}).get("blocking_static_route")
                or {}
            )
            static_line = str(static_route.get("line") or "").strip()
            if static_line:
                allowed_static_delete_lines.add(static_line)
        if target_node in forbidden_nodes:
            repair_subtypes = {
                str((issue.details or {}).get("repair_subtype") or "")
                for issue in matched_issues
            }
            if not repair_subtypes.issubset({"competing_target_route", "target_preference_wins_other_path"}):
                return False, "positive propagation repair must not modify the target AS receiver"
        if allowed_nodes and target_node not in allowed_nodes:
            repair_subtypes = {
                str((issue.details or {}).get("repair_subtype") or "")
                for issue in matched_issues
            }
            target_border_nodes = {
                str(node)
                for issue in matched_issues
                for node in ((issue.details or {}).get("target_border_nodes") or [])
                if str(node)
            }
            if not repair_subtypes.issubset({"competing_target_route", "target_preference_wins_other_path"}) or target_node not in target_border_nodes:
                return False, "positive propagation repair must target the source AS or source border"
        normalized_target = patch.target_section.strip().lower().replace("-", "_").replace(" ", "_")
        if normalized_target not in {"router_bgp", "address_family", "bgp_neighbor", "route_map", "prefix_list", "full_config"}:
            return False, "positive propagation repair must target router_bgp, address_family, bgp_neighbor, route_map, prefix_list, or full_config"
        if any(operation.op_type not in {"insert_after", "replace_line", "replace_block", "delete_line"} for operation in patch.operations):
            return False, "positive propagation repair only supports insert_after, replace_line, replace_block, or delete_line"
        if not allowed_prefixes:
            return False, "positive propagation repair requires prefix evidence"

        config_text = self.context.state.configs.get(target_node, "")
        candidate_text = "\n".join([config_text, *(operation.replacement for operation in patch.operations)])
        defined_route_maps = self._route_map_names_defined_in_text(candidate_text)
        allowed_neighbor_ips = self._positive_propagation_allowed_neighbor_ips(target_node, matched_issues)
        replaced_neighbor_ips = self._patch_replaced_bgp_neighbor_ips(patch)
        for operation in patch.operations:
            if not operation.search.strip():
                return False, "positive propagation repair requires anchored operations"
            repeated, repeat_reason = self._insert_after_repeats_search_text(operation)
            if repeated:
                return False, repeat_reason
            allowed_activate_neighbor_ips = set()
            if self._operation_creates_new_ipv4_af(config_text, operation):
                if self._new_ipv4_af_inserted_before_existing_bgp_neighbors(config_text, operation):
                    return False, "positive propagation new address-family ipv4 block must be inserted after existing router-bgp neighbor remote-as lines, not immediately after router bgp"
                allowed_activate_neighbor_ips = self._operation_bgp_neighbor_ips(config_text, operation)
                missing = self._missing_existing_neighbor_activations_for_new_af(config_text, operation)
                activated = self._operation_activated_neighbor_ips(operation)
                for old_peer, new_peer in replaced_neighbor_ips.items():
                    if old_peer in missing and new_peer in activated:
                        missing.discard(old_peer)
                if missing:
                    return False, "positive propagation must activate all existing BGP neighbors when creating a new address-family ipv4 block: " + ", ".join(sorted(missing))
            if operation.op_type == "delete_line":
                removed_lines = [line.strip() for line in operation.search.splitlines() if line.strip() and line.strip() != "!"]
                if not removed_lines:
                    return False, "positive propagation delete_line requires an evidenced static route line"
                for stripped in removed_lines:
                    if stripped not in allowed_static_delete_lines:
                        return False, "positive propagation may delete only the evidenced blocking static route"
                    route_prefix = self._static_route_prefix(stripped)
                    if route_prefix not in allowed_prefixes:
                        return False, "positive propagation deleted static route must cover the violated prefix"
                continue
            search_stripped_lines = {l.strip() for l in operation.search.splitlines() if l.strip()}
            for line in operation.replacement.splitlines():
                stripped = line.strip()
                if not stripped or stripped in {"!", "exit-address-family"}:
                    continue
                if stripped in search_stripped_lines:
                    continue
                if stripped.startswith("ip prefix-list "):
                    match = re.fullmatch(r"ip prefix-list \S+(?: seq \d+)? permit (\S+)(?: .*)?", stripped)
                    if not match or match.group(1) not in allowed_prefixes:
                        return False, "positive propagation prefix-list may only permit the missing prefix"
                    continue
                if stripped.startswith("route-map "):
                    if not re.fullmatch(r"route-map \S+ (?:permit|deny) \d+", stripped):
                        return False, "positive propagation route-map line is malformed"
                    continue
                if stripped.startswith("match ip address prefix-list "):
                    continue
                if stripped.startswith("set local-preference "):
                    local_pref_issue = any(issue_code(issue) == "global.policy.local_preference.violated" for issue in matched_issues)
                    at_nodes = {str((issue.details or {}).get("at_node") or "") for issue in matched_issues}
                    allowed_local_pref_subtypes = {
                        "competing_target_route",
                        "target_preference_wins_other_path",
                        "path_preference_preferred_path_lost_upstream",
                    }
                    if (
                        not local_pref_issue
                        and not any((issue.details or {}).get("repair_subtype") in allowed_local_pref_subtypes for issue in matched_issues)
                    ):
                        return False, "positive propagation may set local-preference only for local-preference or competing target-route repairs"
                    if local_pref_issue and target_node in at_nodes:
                        return False, "positive propagation must not set local-preference on the receiver while the preferred route is absent"
                    if not re.fullmatch(r"set local-preference\s+\d+", stripped):
                        return False, "positive propagation local-preference line is malformed"
                    continue
                if stripped.startswith("set metric ") or stripped.startswith("set metric\t"):
                    if all((issue.details or {}).get("repair_subtype") == "target_route_visibility_missing" for issue in matched_issues):
                        return False, "positive propagation must not change MED for target_route_visibility_missing; source MED is already correct — fix internal propagation instead"
                    continue
                if stripped.startswith("neighbor "):
                    if not self._positive_propagation_neighbor_line_allowed(
                        stripped,
                        allowed_neighbor_ips,
                        allowed_activate_neighbor_ips,
                    ):
                        return False, "positive propagation BGP neighbor edit must target a topology neighbor of the source AS node"
                    requires_address_family = self._positive_propagation_neighbor_requires_address_family(stripped)
                    if (
                        all((issue.details or {}).get("repair_subtype") == "target_preference_wins_other_path" for issue in matched_issues)
                        and re.fullmatch(r"neighbor\s+\S+\s+route-map\s+\S+\s+out", stripped)
                    ):
                        return False, "target_preference_wins_other_path must attach local-preference route-maps inbound on the evidenced preferred neighbor; outbound local-preference is ineffective"
                    if requires_address_family and operation.op_type == "insert_after" and "exit-address-family" in operation.search:
                        return False, "positive propagation address-family neighbor commands must be anchored before exit-address-family; do not include exit-address-family in insert_after search"
                    if (
                        requires_address_family
                        and not self._neighbor_line_has_address_family_placement(operation, line, stripped)
                    ):
                        return False, "positive propagation address-family neighbor commands must use address-family indentation"
                    if (
                        all((issue.details or {}).get("repair_subtype") == "target_preference_wins_other_path" for issue in matched_issues)
                        and requires_address_family
                    ):
                        return False, "target_preference_wins_other_path must repair local-preference on the evidenced preferred neighbor; do not change activate/next-hop-self/route-reflector-client"
                    if requires_address_family and not self._operation_has_ipv4_af_context(config_text, operation):
                        return False, "positive propagation activate/next-hop-self/route-reflector-client must be placed inside address-family ipv4"
                    route_map_name = self._neighbor_route_map_name(stripped)
                    if route_map_name and route_map_name not in defined_route_maps:
                        injected = self._try_inject_route_map_definition(
                            patch, target_node, route_map_name, matched_issues, allowed_prefixes,
                        )
                        if not injected:
                            return False, f"positive propagation route-map attachment references undefined route-map {route_map_name} on this router; you must also insert the route-map definition block (route-map {route_map_name} permit 10 with match/set) on the same router before attaching it"
                        config_text = self.context.state.configs.get(target_node, "")
                        candidate_text = "\n".join([config_text, *(op.replacement for op in patch.operations)])
                        defined_route_maps = self._route_map_names_defined_in_text(candidate_text)
                    continue
                if stripped.startswith("network "):
                    if stripped in search_stripped_lines:
                        continue
                    network_prefix = self._network_statement_prefix(stripped)
                    if network_prefix not in allowed_prefixes:
                        return False, "positive propagation network statement may only advertise the missing prefix"
                    if not self._config_has_static_route_for_prefix(candidate_text, network_prefix):
                        return False, "positive propagation network statement requires a matching local/static route"
                    continue
                if stripped.startswith("ip route "):
                    if stripped in search_stripped_lines:
                        continue
                    route_prefix = self._static_route_prefix(stripped)
                    if route_prefix not in allowed_prefixes:
                        return False, "positive propagation static route may only cover the missing prefix"
                    if stripped in {line.strip() for line in config_text.splitlines()}:
                        return False, "positive propagation static route already exists on this node; move to the next propagation layer"
                    continue
                if stripped.startswith("address-family "):
                    if stripped not in {"address-family ipv4", "address-family ipv4 unicast"}:
                        return False, "positive propagation only supports IPv4 unicast address-family edits"
                    continue
                if stripped.startswith("router bgp ") or stripped.startswith("bgp "):
                    continue
                return False, f"positive propagation repair contains unsupported line: {stripped}"
        return True, ""

    @staticmethod
    def _insert_after_repeats_search_text(operation: PatchOperation) -> tuple[bool, str]:
        if operation.op_type != "insert_after":
            return False, ""
        ignored = {"!", "end", "exit", "exit-address-family"}
        search_stripped_lines = {
            line.strip()
            for line in operation.search.splitlines()
            if line.strip() and line.strip() not in ignored
        }
        if len(search_stripped_lines) <= 1:
            return False, ""
        replacement_stripped_lines = {
            line.strip()
            for line in operation.replacement.splitlines()
            if line.strip() and line.strip() not in ignored
        }
        overlap = search_stripped_lines & replacement_stripped_lines
        if len(overlap) > len(search_stripped_lines) * 0.5:
            return True, "insert_after replacement must not repeat the search text; use replace_block if you intend to rewrite the matched block, or put only new lines in replacement"
        return False, ""

    def _topology_neighbor_ips_for_node(self, node: str) -> set[str]:
        if not node or self.context.state.topology_plan is None:
            return set()
        return {
            neighbor.neighbor_ip
            for neighbor in self.context.state.topology_plan.bgp_neighbors.get(node, [])
            if neighbor.neighbor_ip
        }

    def _positive_propagation_allowed_neighbor_ips(self, target_node: str, matched_issues: list[Any]) -> set[str]:
        allowed = self._topology_neighbor_ips_for_node(target_node)
        evidence_keys = {
            "target_neighbor_ip",
            "target_configured_neighbor_ip",
            "target_topology_neighbor_ip",
            "preferred_neighbor_ip",
        }
        for issue in matched_issues:
            details = issue.details or {}
            evidence_node = str(details.get("target_node") or "")
            if evidence_node and evidence_node != target_node:
                continue
            for key in evidence_keys:
                value = str(details.get(key) or "").strip()
                if value:
                    allowed.add(value)
            visibility_block = details.get("preferred_visibility_block") or {}
            if isinstance(visibility_block, dict):
                block_target = str(visibility_block.get("target_node") or evidence_node or "")
                if block_target and block_target != target_node:
                    continue
                for key in evidence_keys:
                    value = str(visibility_block.get(key) or "").strip()
                    if value:
                        allowed.add(value)
        return allowed

    @staticmethod
    def _existing_bgp_neighbor_ips(config_text: str) -> set[str]:
        return {
            match.group(1)
            for match in re.finditer(r"(?im)^\s*neighbor\s+(\S+)\s+remote-as\s+\d+\s*$", config_text or "")
        }

    @staticmethod
    def _operation_bgp_neighbor_ips(config_text: str, operation: PatchOperation) -> set[str]:
        if operation.op_type == "replace_block" and re.search(
            r"(?im)^\s*neighbor\s+\S+\s+remote-as\s+\d+\s*$",
            operation.replacement or "",
        ):
            return PatchValidator._existing_bgp_neighbor_ips(operation.replacement)
        return PatchValidator._existing_bgp_neighbor_ips(config_text)

    @staticmethod
    def _new_ipv4_af_inserted_before_existing_bgp_neighbors(config_text: str, operation: PatchOperation) -> bool:
        if operation.op_type != "insert_after":
            return False
        if not re.fullmatch(r"\s*router\s+bgp\s+\d+\s*", operation.search or ""):
            return False
        router_match = re.search(rf"(?m)^{re.escape(operation.search)}\s*$", config_text or "")
        if not router_match:
            return False
        remainder = (config_text or "")[router_match.end():]
        block = remainder.split("\n!", 1)[0]
        return re.search(r"(?im)^\s*neighbor\s+\S+\s+remote-as\s+\d+\s*$", block) is not None

    @staticmethod
    def _operation_activated_neighbor_ips(operation: PatchOperation) -> set[str]:
        return {
            match.group(1)
            for match in re.finditer(r"(?im)^\s*neighbor\s+(\S+)\s+activate\s*$", operation.replacement or "")
        }

    @staticmethod
    def _patch_replaced_bgp_neighbor_ips(patch: ConfigPatch) -> dict[str, str]:
        replacements: dict[str, str] = {}
        for operation in patch.operations:
            if operation.op_type != "replace_line":
                continue
            search_match = re.fullmatch(r"\s*neighbor\s+(\S+)\s+remote-as\s+\d+\s*", operation.search or "")
            replacement_match = re.fullmatch(r"\s*neighbor\s+(\S+)\s+remote-as\s+\d+\s*", operation.replacement or "")
            if search_match and replacement_match and search_match.group(1) != replacement_match.group(1):
                replacements[search_match.group(1)] = replacement_match.group(1)
        return replacements

    @staticmethod
    def _positive_propagation_neighbor_line_allowed(
        stripped: str,
        allowed_neighbor_ips: set[str],
        allowed_activate_neighbor_ips: set[str] | None = None,
    ) -> bool:
        match = re.match(r"neighbor\s+(\S+)\s+", stripped)
        if not match:
            return False
        neighbor_ip = match.group(1)
        if re.fullmatch(r"neighbor\s+\S+\s+activate", stripped):
            return neighbor_ip in allowed_neighbor_ips or neighbor_ip in (allowed_activate_neighbor_ips or set())
        if neighbor_ip not in allowed_neighbor_ips:
            return False
        return bool(
            re.fullmatch(r"neighbor\s+\S+\s+route-map\s+\S+\s+(?:in|out)", stripped)
            or re.fullmatch(r"neighbor\s+\S+\s+next-hop-self", stripped)
            or re.fullmatch(r"neighbor\s+\S+\s+update-source\s+\S+", stripped)
            or re.fullmatch(r"neighbor\s+\S+\s+remote-as\s+\d+", stripped)
            or re.fullmatch(r"neighbor\s+\S+\s+route-reflector-client", stripped)
        )

    @staticmethod
    def _positive_propagation_neighbor_requires_address_family(stripped: str) -> bool:
        return bool(
            re.fullmatch(r"neighbor\s+\S+\s+activate", stripped)
            or re.fullmatch(r"neighbor\s+\S+\s+next-hop-self", stripped)
            or re.fullmatch(r"neighbor\s+\S+\s+route-reflector-client", stripped)
        )

    @staticmethod
    def _neighbor_line_has_address_family_placement(
        operation: PatchOperation,
        raw_line: str,
        stripped: str,
    ) -> bool:
        if re.match(r"^\s{2,}neighbor\s+", raw_line):
            return True
        if operation.op_type == "replace_line":
            search_stripped = operation.search.strip()
            search_suffix = re.sub(r"^neighbor\s+\S+\s+", "", search_stripped)
            replacement_suffix = re.sub(r"^neighbor\s+\S+\s+", "", stripped)
            if search_suffix == replacement_suffix == "route-reflector-client":
                return True
        in_ipv4_af = False
        for line in (operation.replacement or "").splitlines():
            current = line.strip()
            if re.fullmatch(r"address-family\s+ipv4(?:\s+unicast)?", current):
                in_ipv4_af = True
                continue
            if current == "exit-address-family":
                in_ipv4_af = False
                continue
            if in_ipv4_af and current == stripped and re.match(r"^\s+neighbor\s+", line):
                return True
        return False

    @staticmethod
    def _operation_has_ipv4_af_context(config_text: str, operation: PatchOperation) -> bool:
        if re.search(r"(?im)^\s*address-family\s+ipv4(?:\s+unicast)?\s*$", operation.search or ""):
            return True
        if re.search(r"(?im)^\s*address-family\s+ipv4(?:\s+unicast)?\s*$", operation.replacement or ""):
            return True
        search = (operation.search or "").strip()
        if not search:
            return False
        in_af = False
        af_lines: list[str] = []
        for line in (config_text or "").splitlines():
            stripped = line.strip()
            if re.fullmatch(r"address-family\s+ipv4(?:\s+unicast)?", stripped, flags=re.IGNORECASE):
                in_af = True
                af_lines = [line]
                if stripped == search:
                    return True
                continue
            if in_af:
                if stripped == "exit-address-family" or stripped == "!":
                    af_text = "\n".join(af_lines)
                    if search in af_text:
                        return True
                    in_af = False
                    af_lines = []
                    continue
                af_lines.append(line)
                if stripped == search:
                    return True
        return search in "\n".join(af_lines) if af_lines else False

    @staticmethod
    def _operation_creates_new_ipv4_af(config_text: str, operation: PatchOperation) -> bool:
        if re.search(r"(?im)^\s*address-family\s+ipv4(?:\s+unicast)?\s*$", config_text or ""):
            return False
        return bool(re.search(r"(?im)^\s*address-family\s+ipv4(?:\s+unicast)?\s*$", operation.replacement or ""))

    @staticmethod
    def _missing_existing_neighbor_activations_for_new_af(config_text: str, operation: PatchOperation) -> set[str]:
        existing_neighbors = PatchValidator._operation_bgp_neighbor_ips(config_text, operation)
        activated_neighbors = {
            match.group(1)
            for match in re.finditer(r"(?im)^\s*neighbor\s+(\S+)\s+activate\s*$", operation.replacement or "")
        }
        return existing_neighbors - activated_neighbors

    @staticmethod
    def _neighbor_route_map_name(stripped: str) -> str:
        match = re.fullmatch(r"neighbor\s+\S+\s+route-map\s+(\S+)\s+(?:in|out)", stripped)
        return match.group(1) if match else ""

    def _try_inject_route_map_definition(
        self,
        patch: ConfigPatch,
        target_node: str,
        route_map_name: str,
        matched_issues: list[Any],
        allowed_prefixes: set[str],
    ) -> bool:
        """Auto-inject a route-map definition when the LLM only generated the neighbor attachment."""
        prefix = ""
        set_value = ""
        repair_subtype = ""
        for issue in matched_issues:
            details = issue.details or {}
            prefix = str(details.get("prefix") or "").strip()
            if str(details.get("attribute") or "") == "local-preference":
                set_value = str(details.get("set_value") or "").strip()
            else:
                set_value = str(details.get("preferred_set_value") or details.get("set_value") or "").strip()
            repair_subtype = str(details.get("repair_subtype") or "").strip()
            if prefix and set_value:
                break
        if not prefix or not set_value:
            return False
        if repair_subtype == "target_route_visibility_missing":
            return False
        if prefix not in allowed_prefixes:
            return False
        config_text = self.context.state.configs.get(target_node, "")
        prefix_list_name = f"PL-{prefix.replace('/', '-')}"
        has_prefix_list = bool(re.search(
            rf"(?m)^\s*ip\s+prefix-list\s+{re.escape(prefix_list_name)}\s+", config_text,
        ))
        lines: list[str] = []
        if not has_prefix_list:
            lines.append(f"ip prefix-list {prefix_list_name} seq 5 permit {prefix}")
            lines.append("!")
        lines.append(f"route-map {route_map_name} permit 10")
        lines.append(f" match ip address prefix-list {prefix_list_name}")
        lines.append(f" set {set_value}")
        lines.append("!")
        lines.append(f"route-map {route_map_name} permit 20")
        lines.append("!")
        hostname = f"hostname {target_node}"
        anchor = hostname if hostname in config_text else ""
        if not anchor:
            return False
        inject_op = PatchOperation(
            op_type="insert_after",
            search=anchor,
            replacement="\n".join(lines),
        )
        patch.operations = list(patch.operations) + [inject_op]
        return True

    @staticmethod
    def _route_map_names_defined_in_text(text: str) -> set[str]:
        return {
            match.group(1)
            for match in re.finditer(r"(?im)^\s*route-map\s+(\S+)\s+(?:permit|deny)\s+\d+\s*$", text)
        }

    @staticmethod
    def _network_statement_prefix(line: str) -> str:
        match = re.fullmatch(r"network\s+(\S+)\s+mask\s+(\S+)", line)
        if not match:
            return ""
        try:
            return str(ipaddress.ip_network(f"{match.group(1)}/{match.group(2)}", strict=False))
        except ValueError:
            return ""

    @staticmethod
    def _static_route_prefix(line: str) -> str:
        match = re.fullmatch(r"ip route\s+(\S+)\s+(\S+)\s+\S+(?:\s+.*)?", line)
        if not match:
            return ""
        try:
            return str(ipaddress.ip_network(f"{match.group(1)}/{match.group(2)}", strict=False))
        except ValueError:
            return ""

    @classmethod
    def _config_has_static_route_for_prefix(cls, config_text: str, prefix: str) -> bool:
        return any(cls._static_route_prefix(line.strip()) == prefix for line in config_text.splitlines())

    def validate_route_aggregation_patch(self, patch: ConfigPatch, matched_issues: list[Any]) -> tuple[bool, str]:
        if len(patch.target_nodes) != 1:
            return False, "route aggregation repair may target only one node"
        issue_nodes = sorted({issue_node(issue) for issue in matched_issues if issue_node(issue)})
        if len(issue_nodes) != 1 or patch.target_nodes != [issue_nodes[0]]:
            return False, "route aggregation repair must target the aggregation node only"
        if patch.target_section.strip().lower() != "router bgp":
            return False, "route aggregation repair must target router bgp"
        if len(patch.operations) != 1:
            return False, "route aggregation repair must contain exactly one operation"
        operation = patch.operations[0]
        if operation.op_type not in {"insert_after", "replace_line"}:
            return False, "route aggregation repair only supports insert_after or replace_line"
        target_node = patch.target_nodes[0]
        bgp_block = self.support.extract_router_bgp_block(self.context.state.configs.get(target_node, ""))
        if not bgp_block:
            return False, "route aggregation repair requires an existing router bgp section"
        if operation.op_type == "insert_after" and not self.support.search_text_in_bgp_block(operation.search.strip(), bgp_block):
            return False, "route aggregation insert_after must use router bgp evidence"
        if operation.op_type == "replace_line" and not self.support.search_text_in_bgp_block(operation.search, bgp_block):
            return False, "route aggregation replace_line must replace an existing BGP line"
        replacement_lines = [line.strip() for line in operation.replacement.splitlines() if line.strip()]
        if len(replacement_lines) != 1:
            return False, "route aggregation repair may only write one aggregate-address line"
        if not re.fullmatch(
            r"aggregate-address\s+\d+\.\d+\.\d+\.\d+\s+\d+\.\d+\.\d+\.\d+(?:\s+summary-only)?",
            replacement_lines[0],
        ):
            return False, "route aggregation repair may only write aggregate-address commands"
        if operation.op_type == "replace_line" and not operation.search.strip().startswith("aggregate-address "):
            return False, "route aggregation replace_line may only replace aggregate-address commands"
        return True, ""

    def validate_set_attribute_patch(self, patch: ConfigPatch, matched_issues: list[Any]) -> tuple[bool, str]:
        if len(patch.target_nodes) != 1:
            return False, "set-attribute repair may target only one node"
        issue_nodes = sorted({issue_node(issue) for issue in matched_issues if issue_node(issue)})
        allowed_issue_nodes = set(issue_nodes)
        for issue in matched_issues:
            details = issue.details or {}
            allowed_issue_nodes.update(str(node) for node in details.get("candidate_repair_nodes") or [] if str(node))
            for candidate in details.get("candidate_exporters") or []:
                if isinstance(candidate, dict) and candidate.get("node"):
                    allowed_issue_nodes.add(str(candidate.get("node")))
        if patch.target_nodes[0] not in allowed_issue_nodes:
            return False, "set-attribute repair must target the evidenced node only"
        normalized_target = patch.target_section.strip().lower().replace("-", "_")
        if normalized_target not in {"route_map", "bgp_neighbor", "prefix_list", "full_config", "policy_structure"}:
            return False, "set-attribute repair must target route_map, bgp_neighbor, prefix_list, full_config, or policy_structure"
        if any(operation.op_type not in {"insert_after", "replace_block", "replace_line", "delete_line"} for operation in patch.operations):
            return False, "set-attribute repair only supports insert_after, replace_block, replace_line, or delete_line"
        target_node = patch.target_nodes[0]
        config_text = self.context.state.configs.get(target_node, "")
        current_lines = {line.strip() for line in config_text.splitlines() if line.strip()}
        candidate_text = "\n".join([config_text, *(operation.replacement for operation in patch.operations)])
        defined_route_maps = self._route_map_names_defined_in_text(candidate_text)
        allowed_prefixes: set[str] = set()
        allowed_neighbor_ips: set[str] = set()
        allowed_set_values: set[str] = set()
        allow_neighbor_activate = False
        shared_med_route_maps: list[tuple[str, str]] = []
        missing_outbound_med_neighbors: set[str] = set()
        required_local_pref_attachments: set[tuple[str, str]] = set()
        forbidden_local_pref_route_map_attachments: set[tuple[str, str, str]] = set()
        shared_local_pref_route_maps: set[tuple[str, str, str]] = set()
        for issue in matched_issues:
            details = issue.details or {}
            for key in ("prefix", "prefixes", "repair_prefixes"):
                value = details.get(key)
                if isinstance(value, str):
                    allowed_prefixes.add(value.strip())
                elif isinstance(value, (list, tuple, set)):
                    allowed_prefixes.update(str(item).strip() for item in value if str(item).strip())
            for key in ("target_neighbor_ip", "inbound_neighbor_ip", "outbound_neighbor_ip", "learned_from_neighbor_ip"):
                value = str(details.get(key) or "").strip()
                if value:
                    allowed_neighbor_ips.add(value)
            for candidate in details.get("candidate_exporters") or []:
                if isinstance(candidate, dict):
                    value = str(candidate.get("neighbor_ip") or "").strip()
                    if value:
                        allowed_neighbor_ips.add(value)
            for key in ("set_value", "preferred_set_value", "other_set_value"):
                value = str(details.get(key) or "").strip()
                if value:
                    allowed_set_values.add(value)
            for candidate in details.get("candidate_exporters") or []:
                if isinstance(candidate, dict):
                    value = str(candidate.get("set_value") or "").strip()
                    if value:
                        allowed_set_values.add(value)
                    if str(candidate.get("repair_reason") or "") == "source_neighbor_not_activated":
                        allow_neighbor_activate = True
                    if str(candidate.get("repair_reason") or "") == "missing_outbound_route_map":
                        neighbor_ip = str(candidate.get("neighbor_ip") or "").strip()
                        if neighbor_ip:
                            missing_outbound_med_neighbors.add(neighbor_ip)
                    if candidate.get("repair_requires_per_neighbor_route_map"):
                        shared_map = str(candidate.get("shared_outbound_route_map") or "").strip()
                        neighbor_ip = str(candidate.get("neighbor_ip") or "").strip()
                        if shared_map and neighbor_ip:
                            shared_med_route_maps.append((neighbor_ip, shared_map))
            if (
                issue_code(issue) == "global.policy.local_preference.violated"
                and str(details.get("repair_kind") or "") == "set_attribute"
            ):
                neighbor_ip = str(details.get("target_neighbor_ip") or "").strip()
                direction = str(details.get("direction") or "in").strip() or "in"
                if (
                    str(details.get("repair_subtype") or "") == "preferred_transit_policy_missing"
                    and
                    neighbor_ip
                    and target_node == str(details.get("target_node") or target_node)
                    and not self._config_has_neighbor_route_map_attachment(config_text, neighbor_ip, direction)
                ):
                    required_local_pref_attachments.add((neighbor_ip, direction))
                over_neighbor_ip = str(details.get("over_neighbor_ip") or "").strip()
                over_route_map = str(details.get("over_route_map_name") or "").strip()
                if neighbor_ip and over_route_map:
                    forbidden_local_pref_route_map_attachments.add((neighbor_ip, over_route_map, direction))
                target_route_map = str(details.get("target_route_map_name") or "").strip()
                if (
                    neighbor_ip
                    and over_neighbor_ip
                    and target_route_map
                    and target_route_map == over_route_map
                ):
                    allowed_neighbor_ips.add(over_neighbor_ip)
                    shared_local_pref_route_maps.add((neighbor_ip, target_route_map, direction))
        if not allowed_neighbor_ips:
            allowed_neighbor_ips.update(neighbor.neighbor_ip for neighbor in self.context.state.topology_plan.bgp_neighbors.get(target_node, []))
        if required_local_pref_attachments and not self._patch_attaches_directional_route_map(patch, required_local_pref_attachments):
            expected = ", ".join(
                f"neighbor {neighbor_ip} route-map <route-map-name> {direction}"
                for neighbor_ip, direction in sorted(required_local_pref_attachments)
            )
            return False, "local-preference preferred_transit_policy_missing must attach an inbound policy to the evidenced target neighbor in the same patch: " + expected
        if forbidden_local_pref_route_map_attachments and self._patch_attaches_forbidden_route_map(patch, forbidden_local_pref_route_map_attachments):
            return False, "local-preference preferred_transit_policy_missing must not attach the over-neighbor route-map to the target neighbor; create a separate per-neighbor route-map"
        if shared_local_pref_route_maps and self._patch_edits_shared_route_map_without_split(patch, shared_local_pref_route_maps):
            return False, "local-preference preferred_transit_policy_missing must split the target neighbor onto a separate route-map before editing local-preference; shared route-map edits also raise the over path"
        if missing_outbound_med_neighbors and not self._patch_attaches_outbound_route_map(patch, missing_outbound_med_neighbors):
            expected = ", ".join(
                f"neighbor {neighbor_ip} route-map <route-map-name> out"
                for neighbor_ip in sorted(missing_outbound_med_neighbors)
            )
            return False, "MED repair for missing_outbound_route_map must include an outbound BGP attachment in the same patch: " + expected
        if shared_med_route_maps and not self._patch_splits_shared_med_route_map(patch, shared_med_route_maps):
            return False, "MED repair for a shared outbound route-map must create or reuse a separate per-neighbor route-map and attach it to the evidenced neighbor; do not only edit the shared route-map"
        has_misnested_policy = self._config_has_misnested_policy_structure(config_text)
        if has_misnested_policy and not any(operation.op_type in {"replace_block", "delete_line"} for operation in patch.operations):
            return False, "set-attribute repair must remove or replace the misnested policy block"
        for operation in patch.operations:
            if not operation.search.strip():
                return False, "set-attribute repair requires anchored operations"
            repeated, repeat_reason = self._insert_after_repeats_search_text(operation)
            if repeated:
                return False, repeat_reason
            if (
                has_misnested_policy
                and operation.op_type == "insert_after"
                and self._replacement_contains_policy_definition_line(operation.replacement)
                and self._search_anchor_contains_config_end(operation.search)
            ):
                return False, "set-attribute repair must not insert policy definitions after end; use insert_after on a top-level anchor before router bgp, such as the hostname line"
            if (
                has_misnested_policy
                and operation.op_type == "insert_after"
                and self._replacement_contains_policy_definition_line(operation.replacement)
                and not self._search_anchor_is_top_level(config_text, operation.search)
            ):
                return False, "set-attribute repair must not insert policy definitions inside a misnested policy block"
            if (
                has_misnested_policy
                and operation.op_type == "replace_block"
                and self._replacement_contains_global_policy_definition(operation.replacement)
                and "exit-address-family" not in operation.search
                and self._search_anchor_is_inside_bgp(config_text, operation.search)
            ):
                return False, "set-attribute repair must not leave global policy definitions before a remaining exit-address-family"
            if operation.op_type in {"delete_line", "replace_block"}:
                removed_lines = [line.strip() for line in operation.search.splitlines() if line.strip() and line.strip() not in {"!"}]
                replacement_lines = {line.strip() for line in operation.replacement.splitlines() if line.strip()}
                for stripped in removed_lines:
                    if stripped in replacement_lines:
                        continue
                    if not self._is_safe_set_attribute_policy_line(stripped, allowed_prefixes, allowed_neighbor_ips, allowed_set_values):
                        return False, f"set-attribute repair may not remove unrelated line: {stripped}"
            replacement_stripped_lines = [
                line.strip()
                for line in operation.replacement.splitlines()
                if line.strip() and line.strip() != "!"
            ]
            if (
                operation.op_type in {"insert_after", "replace_line"}
                and replacement_stripped_lines
                and all(line.startswith("set ") for line in replacement_stripped_lines)
                and has_misnested_policy
            ):
                return False, "set-attribute repair must fix policy structure before changing set lines"
            if (
                operation.op_type == "insert_after"
                and replacement_stripped_lines
                and all(line.startswith("set ") and line in current_lines for line in replacement_stripped_lines)
            ):
                return False, "set-attribute repair must not duplicate existing set lines"
            for line in operation.replacement.splitlines():
                stripped = line.strip()
                if not stripped or stripped == "!":
                    continue
                if stripped.startswith("neighbor ") and " route-map " in stripped and not line.startswith((" ", "\t")):
                    return False, "set-attribute neighbor route-map attachments must remain under router bgp"
                if stripped in current_lines:
                    continue
                if stripped.startswith("ip prefix-list "):
                    match = re.fullmatch(r"ip prefix-list \S+ seq \d+ (?:permit|deny) (\S+)", stripped)
                    if not match:
                        return False, "set-attribute prefix-list line is malformed"
                    if allowed_prefixes and match.group(1) not in allowed_prefixes:
                        return False, "set-attribute prefix-list may only match evidenced prefixes"
                    continue
                if stripped.startswith("route-map "):
                    if not re.fullmatch(r"route-map \S+ (?:permit|deny) \d+", stripped):
                        return False, "set-attribute route-map line is malformed"
                    continue
                if stripped.startswith("match ip address prefix-list "):
                    continue
                if stripped.startswith("set "):
                    if not re.fullmatch(
                        r"set (?:community \d+:\d+(?: additive)?|as-path prepend(?: \d+){1,9}|metric \d+|local-preference \d+)",
                        stripped,
                    ):
                        return False, "set-attribute set line is unsupported"
                    continue
                if stripped.startswith("neighbor "):
                    match = re.fullmatch(r"neighbor (\S+) route-map (\S+) (?:in|out)", stripped)
                    activate_match = re.fullmatch(r"neighbor (\S+) activate", stripped)
                    if (
                        allow_neighbor_activate
                        and activate_match
                        and activate_match.group(1) in allowed_neighbor_ips
                    ):
                        if not re.match(r"^\s{2,}neighbor\s+", line):
                            return False, "set-attribute address-family neighbor commands must use address-family indentation"
                        if not self._operation_has_ipv4_af_context(config_text, operation):
                            return False, "set-attribute neighbor activate must be placed inside address-family ipv4"
                        continue
                    if not match or match.group(1) not in allowed_neighbor_ips:
                        return False, "set-attribute attachment may only target evidenced BGP neighbors"
                    if match.group(2) not in defined_route_maps:
                        return False, f"set-attribute route-map attachment references undefined route-map {match.group(2)} on this router"
                    continue
                if stripped in {"exit-address-family", "exit"}:
                    continue
                return False, f"set-attribute repair contains unsupported line: {stripped}"
        return True, ""

    @staticmethod
    def _patch_attaches_outbound_route_map(patch: ConfigPatch, neighbor_ips: set[str]) -> bool:
        replacement_text = "\n".join(operation.replacement for operation in patch.operations)
        return any(
            re.search(
                rf"(?im)^\s*neighbor\s+{re.escape(neighbor_ip)}\s+route-map\s+\S+\s+out\s*$",
                replacement_text,
            )
            for neighbor_ip in neighbor_ips
        )

    @staticmethod
    def _patch_attaches_directional_route_map(patch: ConfigPatch, attachments: set[tuple[str, str]]) -> bool:
        replacement_text = "\n".join(operation.replacement for operation in patch.operations)
        return any(
            re.search(
                rf"(?im)^\s*neighbor\s+{re.escape(neighbor_ip)}\s+route-map\s+\S+\s+{re.escape(direction)}\s*$",
                replacement_text,
            )
            for neighbor_ip, direction in attachments
        )

    @staticmethod
    def _config_has_neighbor_route_map_attachment(config_text: str, neighbor_ip: str, direction: str) -> bool:
        return bool(
            re.search(
                rf"(?im)^\s*neighbor\s+{re.escape(neighbor_ip)}\s+route-map\s+\S+\s+{re.escape(direction)}\s*$",
                config_text,
            )
        )

    @staticmethod
    def _patch_attaches_forbidden_route_map(patch: ConfigPatch, attachments: set[tuple[str, str, str]]) -> bool:
        replacement_text = "\n".join(operation.replacement for operation in patch.operations)
        return any(
            re.search(
                rf"(?im)^\s*neighbor\s+{re.escape(neighbor_ip)}\s+route-map\s+{re.escape(route_map)}\s+{re.escape(direction)}\s*$",
                replacement_text,
            )
            for neighbor_ip, route_map, direction in attachments
        )

    @staticmethod
    def _patch_edits_shared_route_map_without_split(patch: ConfigPatch, shared_maps: set[tuple[str, str, str]]) -> bool:
        replacement_text = "\n".join(operation.replacement for operation in patch.operations)
        for neighbor_ip, route_map, direction in shared_maps:
            edits_shared_map = any(
                re.search(rf"(?im)^\s*route-map\s+{re.escape(route_map)}\s+", operation.search)
                or re.search(rf"(?im)^\s*route-map\s+{re.escape(route_map)}\s+", operation.replacement)
                or re.search(r"(?im)^\s*set\s+local-preference\s+\d+\s*$", operation.replacement)
                for operation in patch.operations
            )
            if not edits_shared_map:
                continue
            splits_target = re.search(
                rf"(?im)^\s*neighbor\s+{re.escape(neighbor_ip)}\s+route-map\s+(?!{re.escape(route_map)}\b)\S+\s+{re.escape(direction)}\s*$",
                replacement_text,
            )
            if not splits_target:
                return True
        return False

    @staticmethod
    def _patch_splits_shared_med_route_map(patch: ConfigPatch, shared_route_maps: list[tuple[str, str]]) -> bool:
        replacement_text = "\n".join(operation.replacement for operation in patch.operations)
        for neighbor_ip, shared_map in shared_route_maps:
            attachment_pattern = re.compile(
                rf"(?im)^\s*neighbor\s+{re.escape(neighbor_ip)}\s+route-map\s+(\S+)\s+out\s*$"
            )
            for match in attachment_pattern.finditer(replacement_text):
                if match.group(1) != shared_map:
                    return True
        return False

    @staticmethod
    def _config_has_misnested_policy_structure(config_text: str) -> bool:
        in_router_bgp = False
        for line in config_text.splitlines():
            stripped = line.strip()
            if not stripped:
                continue
            is_top_level = bool(line) and not line.startswith((" ", "\t"))
            if stripped.startswith("router bgp "):
                in_router_bgp = True
                continue
            if is_top_level and not stripped.startswith(("!", "router bgp ")):
                in_router_bgp = False
            if in_router_bgp and stripped.startswith(("ip prefix-list ", "route-map ", "ip access-list ")):
                return True
        return False

    @staticmethod
    def _replacement_contains_policy_definition_line(replacement: str) -> bool:
        for line in replacement.splitlines():
            stripped = line.strip()
            if stripped.startswith(("ip prefix-list ", "route-map ", "ip access-list ", "match ip address prefix-list ", "set ")):
                return True
        return False

    @staticmethod
    def _replacement_contains_global_policy_definition(replacement: str) -> bool:
        for line in replacement.splitlines():
            stripped = line.strip()
            if stripped.startswith(("ip prefix-list ", "route-map ", "ip access-list ")):
                return True
        return False

    @staticmethod
    def _search_anchor_contains_config_end(search: str) -> bool:
        return any(line.strip() == "end" for line in search.splitlines())

    @staticmethod
    def _search_anchor_is_top_level(config_text: str, search: str) -> bool:
        position = config_text.find(search)
        if position >= 0:
            line_start = config_text.rfind("\n", 0, position) + 1
            line_end = config_text.find("\n", position)
            if line_end < 0:
                line_end = len(config_text)
            line = config_text[line_start:line_end]
            return not line.startswith((" ", "\t"))
        for line in config_text.splitlines():
            if search in line:
                return not line.startswith((" ", "\t"))
        return False

    @staticmethod
    def _search_anchor_is_inside_bgp(config_text: str, search: str) -> bool:
        position = config_text.find(search)
        if position < 0:
            return False
        in_router_bgp = False
        for line in config_text[:position].splitlines():
            stripped = line.strip()
            if not stripped:
                continue
            is_top_level = bool(line) and not line.startswith((" ", "\t"))
            if stripped.startswith("router bgp "):
                in_router_bgp = True
                continue
            if is_top_level and not stripped.startswith(("!", "router bgp ")):
                in_router_bgp = False
        return in_router_bgp

    @staticmethod
    def _is_safe_set_attribute_policy_line(
        stripped: str,
        allowed_prefixes: set[str],
        allowed_neighbor_ips: set[str],
        allowed_set_values: set[str],
    ) -> bool:
        if not stripped or stripped.startswith("!"):
            return True
        if stripped.startswith("ip prefix-list "):
            match = re.fullmatch(r"ip prefix-list \S+ seq \d+ (?:permit|deny) (\S+)", stripped)
            return bool(match and (not allowed_prefixes or match.group(1) in allowed_prefixes))
        if stripped.startswith("route-map "):
            return re.fullmatch(r"route-map \S+ (?:permit|deny) \d+", stripped) is not None
        if stripped.startswith("match ip address prefix-list "):
            return True
        if stripped.startswith("set "):
            value = stripped.removeprefix("set ").strip()
            if allowed_set_values and value in allowed_set_values:
                return True
            return re.fullmatch(
                r"set (?:community \d+:\d+(?: additive)?|as-path prepend(?: \d+){1,9}|metric \d+|local-preference \d+)",
                stripped,
            ) is not None
        if stripped.startswith("neighbor "):
            match = re.fullmatch(r"neighbor (\S+) route-map \S+ (?:in|out)", stripped)
            return bool(match and match.group(1) in allowed_neighbor_ips)
        return False

    def validate_global_policy_patch(self, patch: ConfigPatch, matched_issues: list[Any]) -> tuple[bool, str]:
        if len(patch.target_nodes) != 1:
            return False, "global policy repair may target only one node"
        issue_nodes = sorted({issue_node(issue) for issue in matched_issues if issue_node(issue)})
        if len(issue_nodes) != 1 or patch.target_nodes != [issue_nodes[0]]:
            return False, "global policy repair must target the issue node only"
        normalized_target = patch.target_section.strip().lower().replace("-", "_")
        if normalized_target not in {"route_map", "bgp_neighbor"}:
            return False, "global policy repair must target route_map or bgp_neighbor"
        allowed_ops = {"replace_line", "insert_after", "replace_block"}
        if any(operation.op_type not in allowed_ops for operation in patch.operations):
            return False, "global policy repair only supports replace_line, insert_after, or replace_block"
        if any("network " in operation.replacement for operation in patch.operations):
            return False, "global policy repair may not add router bgp network commands"
        if len(matched_issues) == 1 and issue_code(matched_issues[0]) == "global.policy.attachment.missing":
            return self._validate_attachment_missing_patch(patch, matched_issues[0])

        anchors: list[str] = []
        expected_policy_names: set[str] = set()
        required_defined_policies: set[str] = set()
        for issue in matched_issues:
            evidence = issue_evidence_map(issue)
            policy_summary = evidence.get("policy_evidence_summary", {})
            anchors.extend(
                str(anchor).strip()
                for anchor in policy_summary.get("candidate_config_anchors", [])
                if str(anchor).strip()
            )
            expected_policy_name = str(policy_summary.get("expected_policy_name") or "").strip()
            if expected_policy_name:
                expected_policy_names.add(expected_policy_name)
                if policy_summary.get("attachment_requires_defined_policy"):
                    required_defined_policies.add(expected_policy_name)
        anchors = list(dict.fromkeys(anchors))
        if not anchors:
            return False, "global policy repair requires candidate config anchors"
        for operation in patch.operations:
            search = operation.search.strip()
            replacement = operation.replacement.strip()
            if not any(
                anchor in search
                or anchor in replacement
                or search in anchor
                or replacement in anchor
                for anchor in anchors
            ):
                return False, "global policy repair must anchor every operation to verified policy evidence"
        referenced_policies = self._attachment_route_maps_from_patch(patch)
        if expected_policy_names and referenced_policies and not referenced_policies.issubset(expected_policy_names):
            return False, "global policy repair must use the expected policy-plan route-map name"
        created_policies = self._created_route_maps_from_patch(patch)
        target_node = patch.target_nodes[0]
        for policy_name in referenced_policies | required_defined_policies:
            if self.support.has_named_structure_definition(target_node, "route-map", policy_name):
                continue
            if policy_name in created_policies:
                continue
            return False, f"global policy repair must define referenced route-map {policy_name}"
        return True, ""

    def _validate_attachment_missing_patch(self, patch: ConfigPatch, issue: Any) -> tuple[bool, str]:
        summary = issue_evidence_map(issue).get("policy_evidence_summary", {})
        expected_policy_name = str(summary.get("expected_policy_name") or "").strip()
        expected_policy_definition = str(summary.get("expected_policy_definition") or "").strip()
        attachment_anchors = [str(anchor).strip() for anchor in summary.get("attachment_anchors", []) if str(anchor).strip()]
        definition_mode = str(summary.get("policy_definition_mode") or "insert_after").strip() or "insert_after"
        definition_anchors = [str(anchor).strip() for anchor in summary.get("policy_definition_anchors", []) if str(anchor).strip()]
        requires_definition = bool(summary.get("attachment_requires_defined_policy"))
        target_node = patch.target_nodes[0]
        created_attachment = False
        created_definition = False

        for operation in patch.operations:
            search = operation.search.strip()
            replacement = operation.replacement.strip()
            attachment_names = set()
            for text in (operation.search, operation.replacement):
                for match in re.finditer(r"neighbor \S+ route-map (\S+) (?:in|out)", text):
                    attachment_names.add(match.group(1).strip())
            touches_definition = bool(re.search(rf"route-map {re.escape(expected_policy_name)} \S+ \d+", replacement))

            if attachment_names:
                if attachment_names != {expected_policy_name}:
                    return False, "global policy repair must use the expected policy-plan route-map name"
                if operation.op_type not in {"insert_after", "replace_line"}:
                    return False, "attachment repair must use insert_after or replace_line"
                if search not in attachment_anchors:
                    return False, "attachment repair must use verified attachment anchors"
                created_attachment = True
                continue

            if touches_definition:
                if expected_policy_definition and expected_policy_definition not in replacement:
                    return False, "global policy repair must apply the expected policy-plan definition"
                if definition_mode == "replace_block":
                    if operation.op_type != "replace_block":
                        return False, "definition repair must use replace_block for existing route-map blocks"
                    current_block = self.support.extract_route_map_block(self.context.state.configs.get(target_node, ""), expected_policy_name)
                    current_first_line = current_block.splitlines()[0].strip() if current_block else ""
                    if not current_block or current_first_line not in definition_anchors:
                        return False, "definition repair requires a verified route-map block anchor"
                    if search != current_block:
                        return False, "definition repair must replace the current verified route-map block"
                else:
                    if operation.op_type != "insert_after":
                        return False, "definition repair must use insert_after when creating a new route-map block"
                    if search not in definition_anchors:
                        return False, "definition repair must use verified policy definition anchors"
                created_definition = True
                continue

            return False, "global policy repair must anchor every operation to verified policy evidence"

        if requires_definition and not (
            self.support.has_named_structure_definition(target_node, "route-map", expected_policy_name) or created_definition
        ):
            return False, f"global policy repair must define referenced route-map {expected_policy_name}"
        if not (
            self.support.find_route_map_attachment(
                target_node,
                next(
                    (
                        neighbor.neighbor_ip
                        for neighbor in self.context.state.topology_plan.bgp_neighbors.get(target_node, [])
                        if neighbor.neighbor == issue_neighbor(issue)
                    ),
                    "",
                ),
            )
            or created_attachment
        ):
            return False, "global policy repair must create the missing route-map attachment"
        return True, ""

    @staticmethod
    def _attachment_route_maps_from_patch(patch: ConfigPatch) -> set[str]:
        names: set[str] = set()
        for operation in patch.operations:
            for text in (operation.search, operation.replacement):
                for match in re.finditer(r"neighbor \S+ route-map (\S+) (?:in|out)", text):
                    names.add(match.group(1).strip())
        return names

    @staticmethod
    def _created_route_maps_from_patch(patch: ConfigPatch) -> set[str]:
        names: set[str] = set()
        for operation in patch.operations:
            for text in (operation.search, operation.replacement):
                for match in re.finditer(r"route-map (\S+) \S+ \d+", text):
                    names.add(match.group(1).strip())
        return names

    def validate_destination_origination_patch(self, patch: ConfigPatch, matched_issues: list[Any]) -> tuple[bool, str]:
        if len(patch.target_nodes) != 1:
            return False, "destination origination repair may target only one node"
        destination = next((issue_node(issue) for issue in matched_issues if issue_code_alias(issue) == "destination_origination_missing"), "")
        if not destination or patch.target_nodes != [destination]:
            return False, "destination origination repair must target the destination node only"
        if patch.target_section != "router bgp":
            return False, "destination origination repair must target router bgp"
        allowed_prefixes = set()
        for issue in matched_issues:
            normalized = issue_evidence_map(issue).get("normalized_row", {})
            allowed_prefixes.update(normalized.get("missing_prefixes", []))
        if not allowed_prefixes:
            return False, "destination origination repair is missing prefix evidence"
        config = self.context.state.configs.get(destination, "")
        bgp_block = self.support.extract_router_bgp_block(config)
        if not bgp_block:
            return False, "destination origination repair requires an existing router bgp section"
        for operation in patch.operations:
            if operation.op_type != "insert_after":
                return False, "destination origination repair only supports insert_after operations"
            if not self.support.search_text_in_bgp_block(operation.search, bgp_block):
                return False, "destination origination repair must insert inside router bgp section"
            network_commands = [line.strip() for line in operation.replacement.splitlines() if line.strip()]
            if not network_commands:
                return False, "destination origination repair must add network commands"
            for line in network_commands:
                if not self.support.is_valid_network_command(line, allowed_prefixes):
                    return False, "destination origination repair may only add missing network commands"
        return True, ""


class PatchApplier:
    def __init__(self, context: RepairContext, tracing: TraceRecorder, validator: PatchValidator):
        self.context = context
        self.tracing = tracing
        self.validator = validator

    def apply_patch(self, patch: ConfigPatch) -> dict[str, Any]:
        patch = self.validator.normalize_patch(patch)
        self.context.last_rejection = None
        self.context.last_applied_patches = []
        invalid_nodes = [node for node in patch.target_nodes if node not in self.context.state.configs]
        if invalid_nodes:
            rejection = build_patch_rejection(
                f"patch targets unknown nodes: {invalid_nodes}",
                patch=patch,
                reason_code="validator.target_node_unknown",
                offending_node=invalid_nodes[0] if invalid_nodes else None,
            )
            self.context.last_rejection = rejection
            result = {"applied": False, "reason": rejection.message, "rejection": _rejection_payload(rejection)}
            self.tracing.record_trace("apply_patch", result)
            return result
        if self.context.state.stage in {"syntax", "local"}:
            valid, reason = self.validator.validate_minimal_patch(patch)
            if not valid:
                rejection = build_patch_rejection(reason, patch=patch)
                self.context.last_rejection = rejection
                result = {"applied": False, "reason": reason, "rejection": _rejection_payload(rejection)}
                self.tracing.record_trace("apply_patch", result)
                return result
        if self.context.state.stage == "global":
            valid, reason = self.validator.validate_global_patch(patch)
            if not valid:
                rejection = build_patch_rejection(reason, patch=patch, reason_code="validator.global_constraint_violation")
                self.context.last_rejection = rejection
                result = {"applied": False, "reason": reason, "rejection": _rejection_payload(rejection)}
                self.tracing.record_trace("apply_patch", result)
                return result
        before = dict(self.context.state.configs)
        updated = dict(self.context.state.configs)
        for node in patch.target_nodes:
            text = updated[node]
            for operation_index, operation in enumerate(patch.operations):
                text, changed = self.apply_operation(text, operation)
                if not changed:
                    rejection = build_patch_rejection(
                        f"operation {operation.op_type} could not match search text",
                        patch=patch,
                        reason_code="applier.search_not_found",
                        offending_op_index=operation_index,
                        offending_node=node,
                    )
                    self.context.last_rejection = rejection
                    result = {
                        "applied": False,
                        "reason": rejection.message,
                        "rejection": _rejection_payload(rejection),
                    }
                    self.tracing.record_trace("apply_patch", result)
                    return result
            updated[node] = text
        if self.context.state.stage in {"syntax", "local"}:
            untouched_nodes = sorted(set(before) - set(patch.target_nodes))
            leaked_changes = [node for node in untouched_nodes if before[node] != updated[node]]
            if leaked_changes:
                rejection = build_patch_rejection(
                    f"patch changed untouched nodes: {leaked_changes}",
                    patch=patch,
                    reason_code="validator.minimal_patch_violation",
                    offending_node=leaked_changes[0] if leaked_changes else None,
                )
                self.context.last_rejection = rejection
                result = {"applied": False, "reason": rejection.message, "rejection": _rejection_payload(rejection)}
                self.tracing.record_trace("apply_patch", result)
                return result
        self.context.state.configs = updated
        self.context.last_patch = patch
        self.context.last_patches = [patch]
        self.context.last_diff = {
            node: diff_text(before[node], updated[node], fromfile=f"{node}:before", tofile=f"{node}:after")
            for node in patch.target_nodes
            if before[node] != updated[node]
        }
        if not self.context.last_diff:
            rejection = build_patch_rejection(
                "patch produced no config diff",
                patch=patch,
                reason_code="applier.empty_replacement",
            )
            self.context.last_rejection = rejection
            result = {"applied": False, "reason": rejection.message, "rejection": _rejection_payload(rejection)}
            self.tracing.record_trace("apply_patch", result)
            return result
        self.context.last_applied_patches = [patch]
        result = {"applied": True, "target_nodes": patch.target_nodes}
        self.tracing.record_trace("apply_patch", result)
        return result

    def apply_patches(self, patches: list[ConfigPatch]) -> dict[str, Any]:
        before_all = dict(self.context.state.configs)
        applied_patches: list[ConfigPatch] = []
        rejections: list[PatchRejection] = []
        rolled_back = False
        for patch in patches:
            result = self.apply_patch(patch)
            if not result.get("applied"):
                if result.get("rejection"):
                    rejections.append(PatchRejection.model_validate(result["rejection"]))
                elif self.context.last_rejection is not None:
                    rejections.append(self.context.last_rejection)
                self.context.state.configs = dict(before_all)
                rolled_back = True
                break
            applied_patches.append(patch)

        successful_batch = bool(applied_patches) and not rejections and len(applied_patches) == len(patches)
        aggregate_diff = (
            {
                node: diff_text(
                    before_all[node],
                    self.context.state.configs[node],
                    fromfile=f"{node}:before",
                    tofile=f"{node}:after",
                )
                for node in self.context.state.configs
                if node in before_all and before_all[node] != self.context.state.configs[node]
            }
            if successful_batch
            else {}
        )
        self.context.last_patch = applied_patches[-1] if successful_batch else None
        self.context.last_patches = list(applied_patches) if successful_batch else []
        self.context.last_applied_patches = list(applied_patches) if successful_batch else []
        self.context.last_diff = aggregate_diff
        if rejections:
            self.context.last_rejection = rejections[0]
        payload = {
            "applied": successful_batch,
            "applied_count": len(applied_patches) if successful_batch else 0,
            "rejected_count": len(rejections),
            "batch_rolled_back": rolled_back,
            "rejections": [item.model_dump(mode="json") for item in rejections],
            "applied_patches": [item.model_dump(mode="json") for item in applied_patches] if successful_batch else [],
        }
        if rejections:
            payload["rejection"] = rejections[0].model_dump(mode="json")
            payload["reason"] = rejections[0].message
        self.tracing.record_trace("apply_patches", payload)
        return payload

    @staticmethod
    def _dedent_block(block: str) -> str:
        """Strip the common leading whitespace from all non-empty lines."""
        block_lines = block.splitlines()
        indents = []
        for line in block_lines:
            stripped = line.lstrip()
            if stripped:
                indents.append(len(line) - len(stripped))
        if not indents:
            return block
        min_indent = min(indents)
        if min_indent == 0:
            return block
        return "\n".join(line[min_indent:] if line.strip() else "" for line in block_lines)

    @staticmethod
    def apply_operation(text: str, operation: Any) -> tuple[str, bool]:
        lines = text.splitlines()
        if operation.op_type == "replace_line":
            for index, line in enumerate(lines):
                if operation.search in line:
                    lines[index] = operation.replacement
                    return "\n".join(lines), True
            return text, False
        if operation.op_type == "delete_line":
            for index, line in enumerate(lines):
                if operation.search in line:
                    del lines[index]
                    return "\n".join(lines), True
            return text, False
        if operation.op_type == "insert_after":
            if operation.search == "":
                return f"{operation.replacement}\n{text}".strip(), True
            if "\n" in operation.search:
                block_search = operation.search.rstrip("\n")
                if block_search not in text:
                    dedented_search = PatchApplier._dedent_block(block_search)
                    dedented_text = PatchApplier._dedent_block(text)
                    if dedented_search not in dedented_text:
                        return text, False
                    # Find the original text corresponding to the dedented match
                    search_lines = block_search.splitlines()
                    first_content = next((l for l in search_lines if l.strip()), "")
                    if not first_content:
                        return text, False
                    first_dedented = first_content.lstrip()
                    for idx, line in enumerate(lines):
                        if line.lstrip() == first_dedented:
                            end = idx + len(search_lines)
                            if end <= len(lines):
                                original_block = "\n".join(lines[idx:end])
                                replacement = f"{original_block}\n{operation.replacement}"
                                new_lines = lines[:idx] + replacement.splitlines() + lines[end:]
                                return "\n".join(new_lines), True
                    return text, False
                replacement = f"{block_search}\n{operation.replacement}"
                return text.replace(block_search, replacement, 1), True
            for index, line in enumerate(lines):
                if operation.search in line:
                    lines.insert(index + 1, operation.replacement)
                    return "\n".join(lines), True
            search_stripped = operation.search.strip()
            for index, line in enumerate(lines):
                if line.strip() == search_stripped:
                    lines.insert(index + 1, operation.replacement)
                    return "\n".join(lines), True
            return text, False
        if operation.op_type == "replace_block":
            if operation.search not in text:
                dedented_search = PatchApplier._dedent_block(operation.search)
                dedented_text = PatchApplier._dedent_block(text)
                if dedented_search not in dedented_text:
                    return text, False
                search_lines = operation.search.splitlines()
                first_content = next((l for l in search_lines if l.strip()), "")
                if not first_content:
                    return text, False
                first_dedented = first_content.lstrip()
                for idx, line in enumerate(lines):
                    if line.lstrip() == first_dedented:
                        end = idx + len(search_lines)
                        if end <= len(lines):
                            original_block = "\n".join(lines[idx:end])
                            new_lines = lines[:idx] + operation.replacement.splitlines() + lines[end:]
                            return "\n".join(new_lines), True
                return text, False
            return text.replace(operation.search, operation.replacement, 1), True
        return text, False


class SyntaxRewriteCoordinator:
    def __init__(self, context: RepairContext, tracing: TraceRecorder, patch_support: PatchSupport):
        self.context = context
        self.tracing = tracing
        self.patch_support = patch_support

    def actionable_syntax_issues(self) -> list[Any]:
        return [
            issue
            for issue in self.context.state.issues
            if issue_stage(issue) == "syntax" and issue.severity != "warning" and issue_code_alias(issue) != "unused_structure"
        ]

    def build_syntax_rewrite_requests(self, round_index: int) -> list[SyntaxRewriteRequest]:
        grouped: dict[str, list[Any]] = {}
        priority = {"parse_error": 0, "unknown_command": 1}
        for issue in self.actionable_syntax_issues():
            node = issue_node(issue)
            if issue_stage(issue) != "syntax" or not node:
                continue
            grouped.setdefault(node, []).append(issue)

        requests: list[SyntaxRewriteRequest] = []
        for node, issues in sorted(grouped.items()):
            actionable = [issue for issue in issues if issue_code_alias(issue) in priority]
            if not actionable:
                continue
            selected_priority = min(priority[issue_code_alias(issue)] for issue in actionable)
            selected_issues = [issue for issue in actionable if priority[issue_code_alias(issue)] == selected_priority]
            trigger_reasons = sorted({issue_code_alias(issue) for issue in selected_issues}, key=lambda item: priority[item])
            requests.append(
                SyntaxRewriteRequest(
                    round_index=round_index,
                    node=node,
                    issue_types=sorted({issue_code_alias(issue) for issue in selected_issues}, key=lambda item: priority[item]),
                    trigger_reasons=trigger_reasons,
                    raw_issues=[issue.model_dump(mode="json") for issue in selected_issues],
                    current_config=self.context.state.configs.get(node, ""),
                    topology_context=self.patch_support.build_node_topology_context(node),
                    batfish_context={
                        "snapshot_name": (
                            self.context.state.batfish_snapshot_context.snapshot_name
                            if self.context.state.batfish_snapshot_context
                            else ""
                        ),
                        "question_rows": self.context.state.batfish_question_rows,
                    },
                )
            )
        self.tracing.record_trace(
            "build_syntax_rewrite_requests",
            {
                "round_index": round_index,
                "node_count": len(requests),
                "nodes": [request.node for request in requests],
            },
        )
        return requests

    def rewrite_syntax_nodes(self, round_index: int) -> dict[str, Any]:
        requests = self.build_syntax_rewrite_requests(round_index)
        if not requests:
            return self._record_syntax_rewrite_failure(round_index, requests, [], "no_actionable_syntax_nodes")

        before = dict(self.context.state.configs)
        results: list[dict[str, Any]] = []
        pending_configs: dict[str, str] = {}
        request_by_node = {request.node: request for request in requests}
        expected_nodes = set(request_by_node)

        for request in requests:
            try:
                result = self._deterministic_syntax_rewrite(request)
                if result is None:
                    if self.context.syntax_rewriter is None:
                        return self._record_syntax_rewrite_failure(
                            round_index,
                            requests,
                            results,
                            "syntax_rewriter_unavailable",
                        )
                    result = self.context.syntax_rewriter.rewrite(request)
            except Exception as exc:
                return self._record_syntax_rewrite_failure(
                    round_index,
                    requests,
                    results,
                    f"syntax_rewriter_exception:{request.node}:{exc.__class__.__name__}",
                )

            result_payload = result.model_dump(mode="json")
            results.append(result_payload)
            if result.node != request.node:
                return self._record_syntax_rewrite_failure(
                    round_index,
                    requests,
                    results,
                    f"syntax rewrite returned mismatched node {result.node!r} for {request.node}",
                )
            rewritten_config = result.rewritten_config.strip()
            if not rewritten_config:
                return self._record_syntax_rewrite_failure(
                    round_index,
                    requests,
                    results,
                    f"syntax rewrite returned empty config for {request.node}",
                )
            pending_configs[request.node] = rewritten_config + "\n"

        if set(pending_configs) != expected_nodes:
            return self._record_syntax_rewrite_failure(
                round_index,
                requests,
                results,
                "syntax rewrite did not produce results for all requested nodes",
            )

        updated = dict(before)
        updated.update(pending_configs)
        diff_by_node = {
            node: diff_text(before[node], updated[node], fromfile=f"{node}:before", tofile=f"{node}:after")
            for node in sorted(pending_configs)
        }
        no_diff_nodes = [
            node
            for node in sorted(pending_configs)
            if before.get(node, "").strip() == updated.get(node, "").strip()
        ]
        if no_diff_nodes:
            if self._all_batfish_unsupported(no_diff_nodes, requests):
                return self._record_syntax_rewrite_failure(
                    round_index,
                    requests,
                    results,
                    "batfish_unsupported_syntax",
                    diff_by_node=diff_by_node,
                )
            return self._record_syntax_rewrite_failure(
                round_index,
                requests,
                results,
                f"syntax rewrite produced no config changes for nodes: {', '.join(no_diff_nodes)}",
                diff_by_node=diff_by_node,
            )
        self.context.state.configs = updated
        self.context.last_diff = diff_by_node

        round_payload = SyntaxRewriteRound(
            round_index=round_index,
            issue_count=len(self.context.state.issues),
            rewritten_nodes=sorted(pending_configs),
            trigger_reasons_by_node={request.node: list(request.trigger_reasons) for request in requests},
            request_payloads=[request.model_dump(mode="json") for request in requests],
            result_payloads=results,
            diff_by_node=diff_by_node,
            status="applied",
        )
        self.context.state.syntax_rewrite_rounds.append(round_payload)
        self.tracing.record_trace(
            "rewrite_syntax_nodes",
            {
                "applied": True,
                "round_index": round_index,
                "rewritten_nodes": round_payload.rewritten_nodes,
            },
        )
        return {
            "applied": True,
            "rewritten_nodes": round_payload.rewritten_nodes,
            "trigger_reasons_by_node": round_payload.trigger_reasons_by_node,
        }

    @staticmethod
    def _all_batfish_unsupported(no_diff_nodes: list[str], requests: list[SyntaxRewriteRequest]) -> bool:
        unsupported_indicators = {"PARTIALLY_UNRECOGNIZED", "not currently supported"}
        request_map = {r.node: r for r in requests}
        for node in no_diff_nodes:
            request = request_map.get(node)
            if not request:
                return False
            has_unsupported = False
            for issue in request.raw_issues:
                evidence = issue.get("evidence") or {}
                normalized = evidence.get("normalized_row") or {}
                parse_status = str(normalized.get("status") or "").upper()
                if "PARTIALLY_UNRECOGNIZED" in parse_status:
                    has_unsupported = True
                    break
                for wt in evidence.get("warning_texts") or []:
                    if any(indicator in str(wt) for indicator in unsupported_indicators):
                        has_unsupported = True
                        break
                if not has_unsupported:
                    for w in evidence.get("warnings") or []:
                        comment = str((w.get("normalized_row") or {}).get("comment") or "")
                        if any(indicator in comment for indicator in unsupported_indicators):
                            has_unsupported = True
                            break
            if not has_unsupported:
                return False
        return True

    def _deterministic_syntax_rewrite(self, request: SyntaxRewriteRequest) -> SyntaxRewriteResult | None:
        warning_texts = self._syntax_warning_texts(request)
        if not warning_texts:
            return None
        rewritten = request.current_config
        changes: list[str] = []
        for warning_text in warning_texts:
            stripped = warning_text.strip()
            prefix_any = re.fullmatch(r"ip prefix-list\s+(\S+)\s+seq\s+(\d+)\s+permit\s+any", stripped)
            if prefix_any:
                replacement = (
                    f"ip prefix-list {prefix_any.group(1)} seq {prefix_any.group(2)} "
                    "permit 0.0.0.0/0 le 32"
                )
                rewritten, changed = self._replace_config_line_by_stripped_text(rewritten, stripped, replacement)
                if changed:
                    changes.append("normalized_prefix_list_any")
                continue

            neighbor_prefix_list = re.fullmatch(
                r"neighbor\s+(\S+)\s+prefix-list\s+(\S+)\s+(in|out)",
                stripped,
            )
            if neighbor_prefix_list:
                peer, prefix_list_name, direction = neighbor_prefix_list.groups()
                route_map_name = f"RM_{prefix_list_name}"
                replacement = f"neighbor {peer} route-map {route_map_name} {direction}"
                rewritten, changed = self._replace_config_line_by_stripped_text(rewritten, stripped, replacement)
                if changed:
                    route_map_pattern = rf"(?m)^\s*route-map\s+{re.escape(route_map_name)}\b"
                    if not re.search(route_map_pattern, rewritten):
                        block = f"route-map {route_map_name} permit 10\n match ip address prefix-list {prefix_list_name}"
                        rewritten = self._insert_top_level_block_before_end(rewritten, block)
                    changes.append("wrapped_neighbor_prefix_list")
                continue

            neighbor_route_map = re.fullmatch(
                r"neighbor\s+(\S+)\s+route-map\s+(\S+)\s+(in|out)",
                stripped,
            )
            if neighbor_route_map:
                rewritten, changed = self._move_top_level_neighbor_route_map_into_bgp(rewritten, stripped)
                if changed:
                    changes.append("moved_top_level_neighbor_route_map")
                continue

            if stripped == "exit-address-family":
                rewritten, changed = self._delete_top_level_line_by_stripped_text(rewritten, stripped)
                if changed:
                    changes.append("removed_orphan_exit_address_family")
                continue

            if stripped.startswith(("ip prefix-list ", "route-map ", "ip access-list ")):
                rewritten, changed = self._hoist_global_structure_line(rewritten, stripped)
                if changed:
                    changes.append("hoisted_global_structure")

        rewritten, changed = self._hoist_misnested_policy_blocks_from_address_family(rewritten)
        if changed:
            changes.append("hoisted_misnested_policy_blocks")

        if not changes:
            return None
        return SyntaxRewriteResult(
            node=request.node,
            rewritten_config=rewritten,
            rationale="; ".join(sorted(set(changes))),
            provider="deterministic",
        )

    @staticmethod
    def _syntax_warning_texts(request: SyntaxRewriteRequest) -> list[str]:
        texts: list[str] = []
        for raw_issue in request.raw_issues:
            if not isinstance(raw_issue, dict):
                continue
            message = str(raw_issue.get("message") or "").strip()
            if message:
                texts.append(message)
            evidence = raw_issue.get("evidence")
            if isinstance(evidence, dict):
                for key in ("warning_text", "line_text", "command", "text"):
                    value = evidence.get(key)
                    if isinstance(value, str) and value.strip():
                        texts.append(value)
                values = evidence.get("warning_texts")
                if isinstance(values, list):
                    texts.extend(str(value) for value in values if str(value).strip())
                normalized = evidence.get("normalized_row")
                if isinstance(normalized, dict):
                    for key in ("text", "line_text", "warning_text"):
                        value = normalized.get(key)
                        if isinstance(value, str) and value.strip():
                            texts.append(value)
        return texts

    @staticmethod
    def _replace_config_line_by_stripped_text(config: str, stripped_search: str, stripped_replacement: str) -> tuple[str, bool]:
        lines = config.splitlines()
        for index, line in enumerate(lines):
            if line.strip() != stripped_search:
                continue
            indent = line[: len(line) - len(line.lstrip())]
            lines[index] = f"{indent}{stripped_replacement}"
            return "\n".join(lines) + ("\n" if config.endswith("\n") else ""), True
        return config, False

    @staticmethod
    def _hoist_misnested_policy_blocks_from_address_family(config: str) -> tuple[str, bool]:
        lines = config.splitlines()
        remove_indexes: set[int] = set()
        blocks: list[str] = []
        inside_bgp = False
        inside_af = False
        index = 0
        while index < len(lines):
            line = lines[index]
            stripped = line.strip()
            indent = line[: len(line) - len(line.lstrip())]
            if re.fullmatch(r"router\s+bgp\s+\d+", stripped):
                inside_bgp = True
                inside_af = False
                index += 1
                continue
            if inside_bgp and stripped == "!" and not indent:
                inside_bgp = False
                inside_af = False
                index += 1
                continue
            if inside_bgp and stripped.startswith("address-family "):
                inside_af = True
                index += 1
                continue
            if inside_af and stripped == "exit-address-family":
                inside_af = False
                index += 1
                continue
            if not inside_af or not indent:
                index += 1
                continue

            if stripped.startswith("ip prefix-list "):
                remove_indexes.add(index)
                blocks.append(stripped)
                index += 1
                continue

            if re.fullmatch(r"route-map\s+\S+\s+(?:permit|deny)\s+\d+", stripped):
                block_lines: list[str] = []
                cursor = index
                while cursor < len(lines):
                    current = lines[cursor]
                    current_stripped = current.strip()
                    if cursor > index and (
                        current_stripped == "!"
                        or current_stripped == "exit-address-family"
                        or current_stripped.startswith(("neighbor ", "network ", "address-family ", "ip prefix-list ", "ip access-list "))
                        or re.fullmatch(r"route-map\s+\S+\s+(?:permit|deny)\s+\d+", current_stripped)
                    ):
                        break
                    block_lines.append(current_stripped if cursor == index else f" {current_stripped}")
                    remove_indexes.add(cursor)
                    cursor += 1
                if block_lines:
                    blocks.append("\n".join(block_lines))
                    index = cursor
                    continue
            index += 1

        if not blocks:
            return config, False
        kept_lines = [line for idx, line in enumerate(lines) if idx not in remove_indexes]
        insert_index = len(kept_lines)
        for idx, line in enumerate(kept_lines):
            if line.strip() == "end":
                insert_index = idx
                break
        insert_lines: list[str] = []
        for block in blocks:
            if insert_lines and insert_lines[-1] != "!":
                insert_lines.append("!")
            insert_lines.extend(block.splitlines())
            insert_lines.append("!")
        kept_lines[insert_index:insert_index] = insert_lines
        return "\n".join(kept_lines) + ("\n" if config.endswith("\n") else ""), True

    @staticmethod
    def _delete_top_level_line_by_stripped_text(config: str, stripped_search: str) -> tuple[str, bool]:
        lines = config.splitlines()
        for index, line in enumerate(lines):
            if line.strip() == stripped_search and not line[: len(line) - len(line.lstrip())]:
                del lines[index]
                return "\n".join(lines) + ("\n" if config.endswith("\n") else ""), True
        return config, False

    @staticmethod
    def _move_top_level_neighbor_route_map_into_bgp(config: str, stripped_line: str) -> tuple[str, bool]:
        match = re.fullmatch(r"neighbor\s+(\S+)\s+route-map\s+\S+\s+(in|out)", stripped_line)
        if not match:
            return config, False
        peer_ip = match.group(1)
        lines = config.splitlines()
        source_index: int | None = None
        for index, line in enumerate(lines):
            if line.strip() == stripped_line and not line[: len(line) - len(line.lstrip())]:
                source_index = index
                break
        if source_index is None:
            return config, False

        bgp_start: int | None = None
        bgp_end = len(lines)
        for index, line in enumerate(lines):
            if re.fullmatch(r"\s*router\s+bgp\s+\d+\s*", line):
                bgp_start = index
                continue
            if (
                bgp_start is not None
                and index > bgp_start
                and line.strip() == "!"
                and not line[: len(line) - len(line.lstrip())]
            ):
                bgp_end = index
                break
        if bgp_start is None:
            return config, False

        has_peer = any(
            re.fullmatch(rf"\s*neighbor\s+{re.escape(peer_ip)}\s+remote-as\s+\d+\s*", line)
            for line in lines[bgp_start:bgp_end]
        )
        if not has_peer:
            return config, False

        insert_index = bgp_end
        insert_indent = " "
        af_start: int | None = None
        for index in range(bgp_start + 1, bgp_end):
            if re.fullmatch(r"\s*address-family\s+ipv4(?:\s+unicast)?\s*", lines[index]):
                af_start = index
                insert_indent = lines[index][: len(lines[index]) - len(lines[index].lstrip())] + " "
                continue
            if af_start is not None and lines[index].strip() == "exit-address-family":
                insert_index = index
                break
        if af_start is None:
            for index in range(bgp_start + 1, bgp_end):
                if re.fullmatch(rf"\s*neighbor\s+{re.escape(peer_ip)}\s+remote-as\s+\d+\s*", lines[index]):
                    insert_index = index + 1
                    insert_indent = lines[index][: len(lines[index]) - len(lines[index].lstrip())]
                    break

        del lines[source_index]
        if source_index < insert_index:
            insert_index -= 1
        candidate = f"{insert_indent}{stripped_line}"
        if candidate.strip() not in {line.strip() for line in lines[bgp_start:bgp_end]}:
            lines.insert(insert_index, candidate)
        return "\n".join(lines) + ("\n" if config.endswith("\n") else ""), True

    @staticmethod
    def _insert_top_level_block_before_end(config: str, block: str) -> str:
        lines = config.splitlines()
        block_lines = ["!", *block.splitlines(), "!"]
        for index, line in enumerate(lines):
            if line.strip() == "end":
                lines[index:index] = block_lines
                return "\n".join(lines) + ("\n" if config.endswith("\n") else "")
        if lines and lines[-1].strip() != "!":
            lines.append("!")
        lines.extend(block.splitlines())
        lines.append("!")
        return "\n".join(lines) + "\n"

    @staticmethod
    def _hoist_global_structure_line(config: str, stripped_line: str) -> tuple[str, bool]:
        lines = config.splitlines()
        source_index: int | None = None
        for index, line in enumerate(lines):
            if line.strip() == stripped_line and line[: len(line) - len(line.lstrip())]:
                source_index = index
                break
        if source_index is None:
            return config, False
        del lines[source_index]
        insert_index = len(lines)
        for index, line in enumerate(lines):
            if line.strip() == "end":
                insert_index = index
                break
        lines[insert_index:insert_index] = ["!", stripped_line]
        return "\n".join(lines) + ("\n" if config.endswith("\n") else ""), True

    def _record_syntax_rewrite_failure(
        self,
        round_index: int,
        requests: list[SyntaxRewriteRequest],
        results: list[dict[str, Any]],
        reason: str,
        diff_by_node: dict[str, str] | None = None,
    ) -> dict[str, Any]:
        round_payload = SyntaxRewriteRound(
            round_index=round_index,
            issue_count=len(self.context.state.issues),
            rewritten_nodes=[],
            trigger_reasons_by_node={request.node: list(request.trigger_reasons) for request in requests},
            request_payloads=[request.model_dump(mode="json") for request in requests],
            result_payloads=list(results),
            diff_by_node=diff_by_node or {},
            status="failed",
            failure_reason=reason,
        )
        self.context.state.syntax_rewrite_rounds.append(round_payload)
        result = {"applied": False, "reason": reason}
        self.tracing.record_trace(
            "rewrite_syntax_nodes",
            {
                **result,
                "round_index": round_index,
                "requested_nodes": [request.node for request in requests],
            },
        )
        return result


class PatchCoordinator:
    def __init__(
        self,
        context: RepairContext,
        tracing: TraceRecorder,
        patch_support: PatchSupport,
        deterministic_builder: DeterministicPatchBuilder,
        validator: PatchValidator,
        applier: PatchApplier,
    ):
        self.context = context
        self.tracing = tracing
        self.patch_support = patch_support
        self.deterministic_builder = deterministic_builder
        self.validator = validator
        self.applier = applier

    def generate_patch(self) -> dict[str, Any]:
        self.context.last_rejection = None
        selected_issues = list(self.context.state.issues)
        if self.context.state.stage == "global":
            selected_issues = self._route_global_issues()
        patch = self._build_patch_from_issues(selected_issues)
        if patch is not None:
            patch = self.validator.normalize_patch(patch)
        self.context.last_patch = patch
        self.context.last_patches = [patch] if patch is not None else []
        if patch is None and selected_issues:
            rejection = self.context.last_rejection or self.context.last_deterministic_skip or PatchRejection(
                reason_code="llm.no_patch_returned",
                message="planner returned None",
                matched_issue_ids=[issue_id(issue) for issue in selected_issues],
            )
            self.context.last_rejection = rejection
            payload = {"rejection": _rejection_payload(rejection)}
        else:
            payload = patch.model_dump(mode="json") if patch else {}
        self.tracing.record_trace("generate_patch", payload)
        return patch.model_dump(mode="json") if patch else {}

    def _build_patch_from_issues(self, selected_issues: list[Diagnostic]) -> ConfigPatch | None:
        route = self._strategy_route(selected_issues)
        original_issues = self.context.state.issues
        self.context.state.issues = list(selected_issues)
        try:
            patch: ConfigPatch | None = None
            if route["deterministic_attempted"]:
                patch = self.deterministic_builder.build_patch()
                if patch is not None:
                    self._record_strategy_route(selected_issues, route, "applied", False, patch.source_tool)
                    return patch
                if not route["allow_llm"] or self._deterministic_skip_blocks_llm():
                    self._record_strategy_route(selected_issues, route, "skipped", False, "")
                    return None
            if not self.context.state.issues:
                self._record_strategy_route(selected_issues, route, "skipped", False, "")
                return None
            if not route["allow_llm"]:
                self._record_strategy_route(selected_issues, route, "skipped", False, "")
                return None
            if self.context.patch_planner is None:
                raise ValueError("llm_patch_planner_unavailable: patch planner is required")
            try:
                patch = self.context.patch_planner.plan_with_runtime(
                    self.context,
                    self.tracing,
                    self.patch_support,
                )
                self._record_strategy_route(
                    selected_issues,
                    route,
                    "skipped" if route["deterministic_attempted"] else "",
                    route["deterministic_attempted"],
                    patch.source_tool if patch is not None else "",
                )
                return patch
            except LLMStructuredOutputError as exc:
                self.context.last_rejection = PatchRejection(
                    reason_code="llm.parse_error",
                    message=str(exc),
                    matched_issue_ids=[issue_id(issue) for issue in self.context.state.issues],
                )
                self._record_strategy_route(
                    selected_issues,
                    route,
                    "skipped" if route["deterministic_attempted"] else "",
                    route["deterministic_attempted"],
                    "",
                )
                return None
        finally:
            self.context.state.issues = original_issues

    def generate_patches_per_node(self) -> list[ConfigPatch]:
        if self.context.state.stage != "local":
            patch = self.generate_patch()
            return [ConfigPatch.model_validate(patch)] if patch else []
        if self.context.disable_multi_patch:
            patch = self.generate_patch()
            return [ConfigPatch.model_validate(patch)] if patch else []

        grouped: dict[str, list[Diagnostic]] = {}
        for issue in self.context.state.issues:
            node = issue_node(issue)
            if issue.severity == "warning" or not node or node not in self.context.state.configs:
                continue
            if self._issue_strategy(issue) == "manual_only":
                continue
            grouped.setdefault(node, []).append(issue)

        patches: list[ConfigPatch] = []
        self.context.last_rejection = None
        for node, issues in sorted(grouped.items()):
            patch = self._build_patch_from_issues(issues)
            if patch is None:
                continue
            patches.append(self.validator.normalize_patch(patch))

        accepted = self._reject_conflicting_patches(patches)
        self.context.last_patch = accepted[-1] if accepted else None
        self.context.last_patches = list(accepted)
        if not accepted and grouped:
            rejection = self.context.last_rejection or self.context.last_deterministic_skip or PatchRejection(
                reason_code="llm.no_patch_returned",
                message="planner returned None for all local node groups",
                matched_issue_ids=[issue_id(issue) for issues in grouped.values() for issue in issues],
            )
            self.context.last_rejection = rejection
        self.tracing.record_trace(
            "generate_patches_per_node",
            {
                "patch_count": len(accepted),
                "target_nodes": [node for patch in accepted for node in patch.target_nodes],
                "rejection": _rejection_payload(self.context.last_rejection) if self.context.last_rejection else None,
            },
        )
        return accepted

    def _reject_conflicting_patches(self, patches: list[ConfigPatch]) -> list[ConfigPatch]:
        seen_nodes: set[str] = set()
        accepted: list[ConfigPatch] = []
        for patch in patches:
            nodes = set(patch.target_nodes)
            if nodes & seen_nodes:
                self.tracing.record_trace(
                    "patch_conflict_dropped",
                    {
                        "target_nodes": sorted(nodes),
                        "matched_issue_ids": patch.matched_issue_ids,
                    },
                )
                continue
            seen_nodes |= nodes
            accepted.append(patch)
        return accepted

    def _route_global_issues(self) -> list[Diagnostic]:
        actionable: list[Diagnostic] = []
        exploratory: list[Diagnostic] = []
        for issue in self.context.state.issues:
            if issue.repair_intent is None:
                continue
            strategy = self._issue_strategy(issue)
            if strategy == "manual_only":
                continue
            if strategy == "exploratory":
                exploratory.append(issue)
                continue
            actionable.append(issue)
        selected = actionable + exploratory
        self.tracing.record_trace(
            "global_issue_routed",
            {
                "actionable_ids": [issue_id(issue) for issue in actionable],
                "selected_ids": [issue_id(issue) for issue in selected],
                "exploratory_ids": [issue_id(issue) for issue in exploratory],
                "strategies": {issue_id(issue): self._issue_strategy(issue) for issue in selected},
            },
        )
        return selected

    def _issue_strategy(self, issue: Diagnostic) -> str:
        decision = self.context.strategy_decisions.get(issue_id(issue))
        if decision is not None:
            return decision.strategy
        if self.context.strategy_selector is not None:
            decision = self.context.strategy_selector.decide(issue)
            self.context.strategy_decisions[decision.issue_id] = decision
            return decision.strategy
        if issue.repair_intent is None:
            return "exploratory"
        if issue.repair_intent.strategy == "manual_only":
            return "manual_only"
        if issue.repair_intent.strategy == "deterministic":
            return "deterministic"
        return "llm"

    def _strategy_route(self, issues: list[Diagnostic]) -> dict[str, Any]:
        strategies = [self._issue_strategy(issue) for issue in issues if self._issue_strategy(issue) != "manual_only"]
        deterministic_attempted = any(strategy in {"deterministic", "hybrid"} for strategy in strategies)
        allow_llm = any(strategy in {"hybrid", "llm", "exploratory"} for strategy in strategies)
        if deterministic_attempted and allow_llm and self._policy_structure_context_requires_llm(issues):
            deterministic_attempted = False
        return {
            "strategies": strategies,
            "deterministic_attempted": deterministic_attempted,
            "allow_llm": allow_llm,
        }

    def _policy_structure_context_requires_llm(self, issues: list[Diagnostic]) -> bool:
        set_attribute_codes = {
            "global.policy.community_tagging.violated",
            "global.policy.as_path_prepend.violated",
            "global.policy.med_manipulation.violated",
            "global.policy.local_preference.violated",
            "global.policy.path_preference.violated",
        }
        target_nodes = {issue_node(issue) for issue in issues if issue_code(issue) in set_attribute_codes and issue_node(issue)}
        if not target_nodes:
            return False
        for node in target_nodes:
            if self._config_has_misnested_policy_structure(self.context.state.configs.get(node, "")):
                return True
        for round_payload in getattr(self.context.state, "syntax_rewrite_rounds", [])[-3:]:
            for request in getattr(round_payload, "request_payloads", []) or []:
                if str(request.get("node") or "") not in target_nodes:
                    continue
                for raw_issue in request.get("raw_issues") or []:
                    evidence = raw_issue.get("evidence") or {}
                    warning_texts = [str(item) for item in evidence.get("warning_texts") or []]
                    if any(" route-map " in item or item.startswith("exit-address-family") for item in warning_texts):
                        return True
        return False

    @staticmethod
    def _config_has_misnested_policy_structure(config_text: str) -> bool:
        in_router_bgp = False
        for line in config_text.splitlines():
            stripped = line.strip()
            if not stripped:
                continue
            is_top_level = bool(line) and not line.startswith((" ", "\t"))
            if stripped.startswith("router bgp "):
                in_router_bgp = True
                continue
            if is_top_level and not stripped.startswith(("!", "router bgp ")):
                in_router_bgp = False
            if in_router_bgp and stripped.startswith(("ip prefix-list ", "route-map ", "ip access-list ")):
                return True
        return False

    def _deterministic_skip_blocks_llm(self) -> bool:
        skip = self.context.last_deterministic_skip
        if skip is None:
            return False
        raw_details = skip.raw_patch if isinstance(skip.raw_patch, dict) else None
        details = self.context.last_deterministic_skip_details
        if raw_details:
            details = {**raw_details, **details}
        return bool(details.get("session_topology_satisfied"))

    def _record_strategy_route(
        self,
        issues: list[Diagnostic],
        route: dict[str, Any],
        deterministic_result: str,
        fallback_to_llm: bool,
        final_patch_source: str,
    ) -> None:
        decisions = {
            issue_id(issue): self.context.strategy_decisions.get(issue_id(issue))
            for issue in issues
        }
        self.tracing.record_trace(
            "strategy_route",
            {
                "issues": [
                    {
                        "issue_id": issue_id(issue),
                        "code": issue_code(issue),
                        "selected_strategy": self._issue_strategy(issue),
                        "rule_name": decisions[issue_id(issue)].rule_name if decisions[issue_id(issue)] else "",
                    }
                    for issue in issues
                ],
                "deterministic_attempted": route["deterministic_attempted"],
                "deterministic_result": deterministic_result,
                "fallback_to_llm": fallback_to_llm,
                "final_patch_source": final_patch_source,
            },
        )

    def apply_patch(self) -> dict[str, Any]:
        if self.context.last_patch is None:
            rejection = PatchRejection(
                reason_code="llm.no_patch_returned",
                message="no patch generated",
                matched_issue_ids=[issue_id(issue) for issue in self.context.state.issues],
            )
            self.context.last_rejection = rejection
            result = {"applied": False, "reason": rejection.message, "rejection": _rejection_payload(rejection)}
            self.tracing.record_trace("apply_patch", result)
            return result
        return self.applier.apply_patch(self.context.last_patch)

    def apply_patches(self, patches: list[ConfigPatch]) -> dict[str, Any]:
        if not patches:
            rejection = self.context.last_rejection or PatchRejection(
                reason_code="llm.no_patch_returned",
                message="no patches generated",
                matched_issue_ids=[issue_id(issue) for issue in self.context.state.issues],
            )
            self.context.last_rejection = rejection
            result = {
                "applied": False,
                "applied_count": 0,
                "reason": rejection.message,
                "rejection": _rejection_payload(rejection),
            }
            self.tracing.record_trace("apply_patches", result)
            return result
        return self.applier.apply_patches(patches)

    def current_issue_fingerprint(self) -> tuple[str, ...]:
        return tuple(sorted(issue_id(issue) for issue in self.context.state.issues))

    def current_config_fingerprint(self) -> tuple[tuple[str, int], ...]:
        return tuple(sorted((node, hash(config)) for node, config in self.context.state.configs.items()))


@dataclass
class RepairRuntime:
    context: RepairContext
    tracing: TraceRecorder
    verification: VerificationCoordinator
    issue_classifier: IssueClassifier
    syntax_rewrite: SyntaxRewriteCoordinator
    patching: PatchCoordinator
    patch_support: PatchSupport
    deterministic_builder: DeterministicPatchBuilder
    patch_validator: PatchValidator
    patch_applier: PatchApplier
