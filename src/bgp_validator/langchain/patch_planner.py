from __future__ import annotations

import ipaddress
import json
import re
from pathlib import Path
from typing import Any

from bgp_validator.diagnostics.accessors import (
    diagnostic_code as issue_code,
    diagnostic_evidence as issue_evidence_map,
    diagnostic_id as issue_id,
    diagnostic_message as issue_message,
    diagnostic_neighbor as issue_neighbor,
    diagnostic_node as issue_node,
)
from bgp_validator.langchain.batfish_tools import BatfishQueryToolRuntime, build_batfish_query_tool
from bgp_validator.langchain.llm_adapter import LLMAdapter
from bgp_validator.langchain.prompts import PATCH_PLANNER_FIELD_SPEC, PATCH_PLANNER_PROMPT_TEMPLATE
from bgp_validator.models import ConfigPatch, Diagnostic

MAX_PATCH_PROMPT_CHARS = 300000


class PromptBudgetExceeded(ValueError):
    def __init__(self, prompt_chars: int, max_chars: int, removed_sections: list[str], kept_sections: list[str]):
        self.prompt_chars = prompt_chars
        self.max_chars = max_chars
        self.removed_sections = removed_sections
        self.kept_sections = kept_sections
        super().__init__(
            "prompt_budget_exceeded: "
            f"prompt_chars={prompt_chars} max_chars={max_chars} "
            f"removed_sections={removed_sections} kept_sections={kept_sections}"
        )


class LLMPatchPlanner:
    def __init__(self, llm: Any):
        if llm is None:
            raise ValueError("llm_required: patch planner requires an LLM")
        self.adapter = llm if isinstance(llm, LLMAdapter) else LLMAdapter(llm)
        self._neighbor_extractors = {
            "local.bgp.asn.remote_mismatch": self._extract_bgp_neighbor_context,
            "local.bgp.neighbor.missing": self._extract_bgp_neighbor_context,
            "local.bgp.session.peer_unresolved": self._extract_bgp_neighbor_context,
            "local.bgp.session.incompatible": self._extract_bgp_neighbor_context,
            "local.bgp.session.not_established": self._extract_bgp_neighbor_context,
            "local.interface.ip_mismatch": self._extract_interface_neighbor_context,
            "syntax.named_structure.undefined_reference": self._extract_policy_neighbor_context,
        }

    def plan_with_runtime(self, context, tracing, patch_support) -> ConfigPatch | None:
        if not context.state.issues:
            return None
        prompt_context = self._build_context(context, patch_support)
        if not prompt_context["target_nodes"] or not prompt_context["issues"]:
            return None
        tracing.record_trace(
            "patch_planning_context_built",
            {
                "stage": prompt_context["stage"],
                "target_nodes": prompt_context["target_nodes"],
                "config_nodes": sorted(prompt_context["configs"]),
                "main_issue_id": prompt_context.get("main_issue_id", ""),
                "main_issue_code": prompt_context.get("main_issue_code", ""),
                "issue_count": len(prompt_context["issues"]),
                "batfish_issue_count": len(prompt_context["batfish_evidence"]),
                "syntax_context_count": len(prompt_context["syntax_context"]),
                "neighbor_context_count": len(prompt_context["neighbor_context"]),
                "ground_truth_node_count": len(prompt_context["ground_truth"]),
                "intent_check_count": len(prompt_context["intent_context"]),
                "policy_node_count": len(prompt_context["policy_context"]),
            },
        )
        prompt = self._fit_prompt_to_budget(tracing, prompt_context)
        if getattr(context, "agent_mode", "standard") == "batfish_tools":
            prompt = (
                f"{prompt}\n\nAvailable tool:\n"
                "You may use `batfish_query` only when a missing snapshot fact can directly change the patch. "
                "Prefer zero tool calls. Use at most two tool calls total. Never repeat the same question_name and kwargs. "
                "If the tool returns empty rows or non-actionable evidence, stop querying and return final ConfigPatch JSON only. "
                "Do not output analysis or prose after tool use."
            )
            tool = self._build_batfish_tool(context, tracing)
            return self.adapter.invoke_json_with_tools(
                prompt=prompt,
                schema_name="ConfigPatch",
                field_spec=PATCH_PLANNER_FIELD_SPEC,
                validator=ConfigPatch.model_validate,
                tools=[tool],
            )
        return self.adapter.invoke_json(
            prompt=prompt,
            schema_name="ConfigPatch",
            field_spec=PATCH_PLANNER_FIELD_SPEC,
            validator=ConfigPatch.model_validate,
        )

    @staticmethod
    def _build_batfish_tool(context, tracing):
        snapshot_context = context.state.batfish_snapshot_context
        if snapshot_context is None:
            snapshot_context = context.syntax_verifier.init_snapshot(
                context.state.configs,
                run_dir=context.run_dir,
            )
            context.state.batfish_snapshot_context = snapshot_context
            context.state.batfish_question_rows = {}
        return build_batfish_query_tool(
            BatfishQueryToolRuntime(
                query_service=context.syntax_verifier.query_service,
                snapshot_context=snapshot_context,
                state=context.state,
                tracing=tracing,
            )
        )

    def _fit_prompt_to_budget(self, tracing, context: dict[str, Any]) -> str:
        removed_sections: list[str] = []
        for optional_section in ("policy_context", "intent_context", "neighbor_context", "topology"):
            prompt = self._render_prompt(context)
            prompt_chars = len(prompt)
            tracing.record_trace(
                "patch_prompt_budget_checked",
                {
                    "prompt_chars": prompt_chars,
                    "max_chars": MAX_PATCH_PROMPT_CHARS,
                    "removed_sections": list(removed_sections),
                    "target_nodes": context["target_nodes"],
                },
            )
            if prompt_chars <= MAX_PATCH_PROMPT_CHARS:
                return prompt
            if context.get(optional_section):
                context = dict(context)
                context[optional_section] = {}
                removed_sections.append(optional_section)
                tracing.record_trace(
                    "patch_prompt_budget_trimmed",
                    {
                        "removed_section": optional_section,
                        "remaining_sections": [key for key in ("topology", "batfish_evidence", "intent_context", "policy_context") if context.get(key)],
                        "target_nodes": context["target_nodes"],
                    },
                )
                continue
            removed_sections.append(optional_section)
        final_prompt = self._render_prompt(context)
        final_prompt_chars = len(final_prompt)
        tracing.record_trace(
            "patch_prompt_budget_checked",
            {
                "prompt_chars": final_prompt_chars,
                "max_chars": MAX_PATCH_PROMPT_CHARS,
                "removed_sections": list(removed_sections),
                "target_nodes": context["target_nodes"],
            },
        )
        if final_prompt_chars > MAX_PATCH_PROMPT_CHARS:
            raise PromptBudgetExceeded(
                prompt_chars=final_prompt_chars,
                max_chars=MAX_PATCH_PROMPT_CHARS,
                removed_sections=removed_sections,
                kept_sections=[key for key in ("issues", "configs", "batfish_evidence") if context.get(key)],
            )
        return final_prompt

    def _build_context(self, context, patch_support) -> dict[str, Any]:
        state = context.state
        main_issue = self.select_main_issue(context) if state.stage == "local" else None
        target_nodes = self._select_target_nodes(context, main_issue=main_issue)
        selected_issues = self._select_context_issues(context, main_issue)
        return {
            "stage": state.stage,
            "target_nodes": target_nodes,
            "main_issue_id": issue_id(main_issue) if main_issue is not None else "",
            "main_issue_code": issue_code(main_issue) if main_issue is not None else "",
            "issues": [self._serialize_issue_for_prompt(issue) for issue in selected_issues],
            "recent_rejections": []
            if getattr(context, "disable_feedback", False)
            else self._serialize_rejections(getattr(context, "recent_rejections", []), include_deterministic=getattr(context, "last_deterministic_skip", None)),
            "repair_memory": {}
            if getattr(context, "disable_feedback", False)
            else state.repair_memory.render_for_prompt(max_entries=5),
            "exploratory_issues": [
                self._serialize_issue_for_prompt(issue)
                for issue in selected_issues
                if self._is_exploratory_issue(context, issue)
            ],
            "configs": {node: state.configs[node] for node in target_nodes if node in state.configs},
            "topology": self._build_topology_context(context, patch_support, target_nodes),
            "batfish_evidence": self._build_batfish_context(context, selected_issues, target_nodes),
            "syntax_context": self._build_syntax_context(context, target_nodes),
            "ground_truth": self._build_ground_truth(context, main_issue),
            "neighbor_context": self._build_neighbor_context(context, main_issue),
            "intent_context": self._build_intent_context(context, target_nodes),
            "policy_context": self._build_policy_context(context, target_nodes),
        }

    @staticmethod
    def _serialize_rejections(rejections: list[Any], include_deterministic: Any = None) -> list[dict[str, Any]]:
        items = list(rejections)
        if include_deterministic is not None:
            items.append(include_deterministic)
        payloads: list[dict[str, Any]] = []
        for item in items:
            payload = item.model_dump(mode="json") if hasattr(item, "model_dump") else dict(item)
            raw_patch = payload.get("raw_patch")
            if raw_patch is not None:
                raw_patch_text = json.dumps(raw_patch, ensure_ascii=False)
                payload["raw_patch"] = raw_patch_text[:600]
            payloads.append(payload)
        return payloads

    def _select_target_nodes(self, context, main_issue: Diagnostic | None = None) -> list[str]:
        state = context.state
        if state.stage == "local" and main_issue is not None:
            node = issue_node(main_issue)
            return [node] if node and node in state.configs else []
        explicit_nodes = [issue_node(issue) for issue in state.issues if issue_node(issue) and issue_node(issue) in state.configs]
        target_nodes = sorted(dict.fromkeys(explicit_nodes))
        if state.stage in {"syntax", "local"} and target_nodes:
            return target_nodes[:1]
        if state.stage == "global":
            expanded_nodes = list(target_nodes)
            for issue in state.issues:
                details = issue.details or {}
                if details.get("repair_kind") == "positive_propagation":
                    expanded_nodes.extend(
                        node
                        for node in details.get("candidate_repair_nodes") or []
                        if node in state.configs
                    )
                expanded_nodes.extend(
                    node
                    for node in details.get("candidate_repair_nodes") or []
                    if node in state.configs
                )
                for candidate in details.get("candidate_exporters") or []:
                    if isinstance(candidate, dict):
                        node = str(candidate.get("node") or "")
                        if node in state.configs:
                            expanded_nodes.append(node)
                neighbor = issue_neighbor(issue)
                if neighbor and neighbor in state.configs:
                    expanded_nodes.append(neighbor)
            target_nodes = sorted(dict.fromkeys(expanded_nodes))
        return target_nodes

    def select_main_issue(self, context) -> Diagnostic | None:
        if context.state.stage != "local":
            return None
        return self._default_main_issue_selector(context.state.issues, context.state.configs)

    @staticmethod
    def _is_exploratory_issue(context, issue: Diagnostic) -> bool:
        decision = getattr(context, "strategy_decisions", {}).get(issue_id(issue))
        if decision is not None:
            return decision.strategy == "exploratory"
        return issue.repair_intent is not None and issue.repair_intent.exploratory

    @staticmethod
    def _is_actionable_issue(issue: Diagnostic, configs: dict[str, str], prefix: str) -> bool:
        node = issue_node(issue)
        repair_intent = issue.repair_intent
        return (
            issue.severity != "warning"
            and repair_intent is not None
            and repair_intent.strategy in {"llm", "deterministic"}
            and bool(node)
            and node in configs
            and issue_code(issue).startswith(prefix)
        )

    def _default_main_issue_selector(self, issues: list[Diagnostic], configs: dict[str, str]) -> Diagnostic | None:
        for prefix in ("local.", "syntax.named_structure."):
            for issue in issues:
                if self._is_actionable_issue(issue, configs, prefix):
                    return issue
        return None

    def _select_context_issues(self, context, main_issue: Diagnostic | None) -> list[Diagnostic]:
        if context.state.stage != "local" or main_issue is None:
            return list(context.state.issues)
        node = issue_node(main_issue)
        return [
            issue
            for issue in context.state.issues
            if issue_node(issue) == node and self._is_actionable_issue(issue, context.state.configs, "")
        ]

    def _build_topology_context(self, context, patch_support, target_nodes: list[str]) -> dict[str, Any]:
        if not target_nodes or context.state.topology_plan is None:
            return {}
        topology: dict[str, Any] = {}
        for node in target_nodes:
            node_context = patch_support.build_node_topology_context(node)
            if not node_context:
                continue
            include_neighbors = context.state.stage == "global" or any(
                issue_neighbor(issue) for issue in context.state.issues if issue_node(issue) == node
            )
            if not include_neighbors:
                node_context = dict(node_context)
                node_context["neighbors"] = []
            topology[node] = node_context
        return topology

    def _build_batfish_context(self, context, issues: list[Diagnostic], target_nodes: list[str]) -> list[dict[str, Any]]:
        evidence_rows: list[dict[str, Any]] = []
        for issue in issues:
            node = issue_node(issue)
            if target_nodes and node and node not in target_nodes:
                continue
            structured_evidence = issue_evidence_map(issue)
            policy_summary = structured_evidence.get("policy_evidence_summary")
            if policy_summary:
                structured_evidence = {"policy_evidence_summary": policy_summary}
            evidence_rows.append(
                {
                    "issue_id": issue_id(issue),
                    "node": node,
                    "neighbor": issue_neighbor(issue),
                    "issue_type": issue_code(issue),
                    "question_name": issue.question_name,
                    "evidence": issue_message(issue),
                    "structured_evidence": structured_evidence,
                    "repair_intent": getattr(issue, "repair_intent", None).model_dump(mode="json")
                    if getattr(issue, "repair_intent", None) is not None
                    else None,
                }
            )
        return evidence_rows

    def _build_syntax_context(self, context, target_nodes: list[str]) -> list[dict[str, Any]]:
        nodes = set(target_nodes)
        rows: list[dict[str, Any]] = []
        rows.extend(self._syntax_rewrite_history_context(context, nodes))
        rows.extend(self._current_parse_warning_context(context, nodes))
        rows.extend(self._config_scope_analysis_context(context, nodes))
        return rows

    @staticmethod
    def _syntax_rewrite_history_context(context, nodes: set[str]) -> list[dict[str, Any]]:
        items: list[dict[str, Any]] = []
        for round_payload in getattr(context.state, "syntax_rewrite_rounds", [])[-3:]:
            request_payloads = getattr(round_payload, "request_payloads", []) or []
            result_payloads = getattr(round_payload, "result_payloads", []) or []
            for request in request_payloads:
                node = str(request.get("node") or "")
                if nodes and node not in nodes:
                    continue
                warning_texts: list[str] = []
                warning_lines: list[int] = []
                for raw_issue in request.get("raw_issues") or []:
                    evidence = raw_issue.get("evidence") or {}
                    warning_texts.extend(str(item) for item in evidence.get("warning_texts") or [] if str(item))
                    warning_lines.extend(int(item) for item in evidence.get("warning_lines") or [] if str(item).isdigit())
                    for warning in evidence.get("warnings") or []:
                        normalized = warning.get("normalized_row") or {}
                        text = str(normalized.get("text") or "").strip()
                        if text:
                            warning_texts.append(text)
                        line = normalized.get("line")
                        if isinstance(line, int):
                            warning_lines.append(line)
                matching_results = [item for item in result_payloads if str(item.get("node") or "") == node]
                items.append(
                    {
                        "source": "syntax_rewrite_history",
                        "round_index": round_payload.round_index,
                        "status": round_payload.status,
                        "failure_reason": round_payload.failure_reason,
                        "node": node,
                        "trigger_reasons": request.get("trigger_reasons") or [],
                        "warning_lines": sorted(set(warning_lines)),
                        "warning_texts": sorted(set(warning_texts)),
                        "result_rationales": [str(item.get("rationale") or "") for item in matching_results if item.get("rationale")],
                    }
                )
        return items

    @staticmethod
    def _current_parse_warning_context(context, nodes: set[str]) -> list[dict[str, Any]]:
        warnings = context.state.batfish_question_rows.get("parseWarning", [])
        items: list[dict[str, Any]] = []
        for warning in warnings:
            filename = str(warning.get("Filename") or warning.get("filename") or "")
            raw_node = warning.get("Node") or warning.get("node") or {}
            node = Path(filename).stem if filename else (
                str(raw_node.get("name") or "") if isinstance(raw_node, dict) else str(raw_node)
            )
            if nodes and node not in nodes:
                continue
            items.append(
                {
                    "source": "batfish_parse_warning",
                    "node": node,
                    "line": warning.get("Line") or warning.get("line"),
                    "text": warning.get("Text") or warning.get("text"),
                    "comment": warning.get("Comment") or warning.get("comment"),
                    "parser_context": warning.get("Parser_Context") or warning.get("parser_context"),
                }
            )
        return items

    @staticmethod
    def _config_scope_analysis_context(context, nodes: set[str]) -> list[dict[str, Any]]:
        items: list[dict[str, Any]] = []
        for node in sorted(nodes):
            config = context.state.configs.get(node)
            if config is None:
                continue
            for finding in LLMPatchPlanner._find_policy_scope_findings(config):
                items.append({"source": "config_scope_analysis", "node": node, **finding})
        return items

    @staticmethod
    def _find_policy_scope_findings(config: str) -> list[dict[str, Any]]:
        findings: list[dict[str, Any]] = []
        in_router_bgp = False
        in_address_family = False
        active_global_structure: str | None = None
        for index, line in enumerate(config.splitlines(), start=1):
            stripped = line.strip()
            if not stripped:
                continue
            is_top_level = bool(line) and not line.startswith((" ", "\t"))
            if stripped.startswith("router bgp "):
                in_router_bgp = True
                in_address_family = False
                active_global_structure = None
                continue
            if is_top_level and not stripped.startswith(("!", "router bgp ")):
                in_router_bgp = False
                in_address_family = False
                active_global_structure = None
            if in_router_bgp and stripped.startswith("address-family "):
                in_address_family = True
                active_global_structure = None
                continue
            if stripped == "!":
                active_global_structure = None
                continue
            if in_router_bgp and stripped.startswith(("ip prefix-list ", "route-map ", "ip access-list ")):
                active_global_structure = stripped.split()[0] if stripped.startswith("route-map ") else " ".join(stripped.split()[:2])
                findings.append(
                    {
                        "kind": "global_policy_structure_inside_bgp",
                        "line": index,
                        "text": stripped,
                        "scope": "address-family" if in_address_family else "router bgp",
                        "why_it_matters": "Batfish/Cisco policy definitions are global; child neighbor policy attachments may not bind as intended until this is moved.",
                    }
                )
                continue
            if active_global_structure and in_router_bgp and stripped.startswith("neighbor ") and " route-map " in stripped:
                findings.append(
                    {
                        "kind": "neighbor_route_map_after_misnested_policy_structure",
                        "line": index,
                        "text": stripped,
                        "scope": "address-family" if in_address_family else "router bgp",
                        "why_it_matters": "This attachment appears after a misnested global policy block, so parser context may be wrong even if the line is semantically valid.",
                    }
                )
        return findings

    def _serialize_issue_for_prompt(self, issue: Diagnostic) -> dict[str, Any]:
        payload = issue.model_dump(mode="json")
        evidence = dict(payload.get("evidence") or {})
        policy_summary = evidence.get("policy_evidence_summary")
        if policy_summary:
            payload["evidence"] = {"policy_evidence_summary": policy_summary}
            return payload
        candidate_line = self._candidate_line_from_issue(issue)
        if candidate_line:
            evidence["candidate_line"] = candidate_line
            payload["evidence"] = evidence
        return payload

    @staticmethod
    def _candidate_line_from_issue(issue: Diagnostic) -> str:
        if issue_code(issue) != "local.bgp.asn.remote_mismatch":
            return ""
        normalized = issue_evidence_map(issue).get("normalized_row", {})
        peer_ip = str(normalized.get("peer_ip", "")).strip()
        remote_as = str(normalized.get("remote_as", "")).strip()
        if not peer_ip or not remote_as:
            return ""
        return f"neighbor {peer_ip} remote-as {remote_as}"

    def _build_ground_truth(self, context, main_issue: Diagnostic | None) -> dict[str, Any]:
        if main_issue is None or context.state.topology_plan is None:
            return {}
        topology_plan = context.state.topology_plan
        main_node = issue_node(main_issue)
        if not main_node:
            return {}
        neighbor_name = issue_neighbor(main_issue)
        relevant_nodes = [main_node]
        if neighbor_name and neighbor_name in topology_plan.devices:
            relevant_nodes.append(neighbor_name)
        ground_truth: dict[str, Any] = {}
        for node in relevant_nodes:
            node_truth: dict[str, Any] = {}
            local_as = topology_plan.as_map.get(node)
            if local_as is not None:
                node_truth["local_as"] = local_as
            bgp_neighbors = {
                neighbor.neighbor_ip: {"remote_as": neighbor.remote_as, "neighbor_name": neighbor.neighbor}
                for neighbor in topology_plan.bgp_neighbors.get(node, [])
            }
            if bgp_neighbors:
                node_truth["bgp_neighbors"] = bgp_neighbors
            interfaces: dict[str, dict[str, str]] = {}
            for interface_name, cidr in topology_plan.interfaces.get(node, {}).items():
                parsed = ipaddress.ip_interface(cidr)
                interfaces[interface_name] = {"ip": str(parsed.ip), "mask": str(parsed.network.netmask)}
            if interfaces:
                node_truth["interfaces"] = interfaces
            if node_truth:
                ground_truth[node] = node_truth
        return ground_truth

    def _build_neighbor_context(self, context, main_issue: Diagnostic | None) -> dict[str, Any]:
        if main_issue is None or context.state.topology_plan is None:
            return {}
        extractor = self._neighbor_extractors.get(issue_code(main_issue))
        if extractor is None:
            return {}
        return extractor(context, main_issue)

    def _extract_bgp_neighbor_context(self, context, main_issue: Diagnostic) -> dict[str, Any]:
        related_neighbors = self._related_neighbor_plans(context, main_issue)
        return self._build_neighbor_entries(
            context,
            issue_node(main_issue),
            related_neighbors,
            include_router_bgp=True,
            include_interfaces=True,
        )

    def _extract_interface_neighbor_context(self, context, main_issue: Diagnostic) -> dict[str, Any]:
        related_neighbors = self._related_neighbor_plans(context, main_issue)
        return self._build_neighbor_entries(
            context,
            issue_node(main_issue),
            related_neighbors,
            include_router_bgp=False,
            include_interfaces=True,
        )

    def _extract_policy_neighbor_context(self, context, main_issue: Diagnostic) -> dict[str, Any]:
        related_neighbors = self._related_neighbor_plans(context, main_issue)
        return self._build_neighbor_entries(
            context,
            issue_node(main_issue),
            related_neighbors,
            include_router_bgp=False,
            include_interfaces=False,
            include_route_map_attachments=True,
        )

    def _related_neighbor_plans(self, context, main_issue: Diagnostic) -> list[Any]:
        topology_plan = context.state.topology_plan
        if topology_plan is None:
            return []
        node = issue_node(main_issue)
        direct_neighbors = topology_plan.bgp_neighbors.get(node, [])
        target_neighbor = issue_neighbor(main_issue)
        if target_neighbor:
            matched = [neighbor for neighbor in direct_neighbors if neighbor.neighbor == target_neighbor]
            if matched:
                return matched
        interface_name = self._issue_interface_name(main_issue)
        if interface_name:
            matched = [neighbor for neighbor in direct_neighbors if neighbor.local_interface == interface_name]
            if matched:
                return matched
        return direct_neighbors

    @staticmethod
    def _issue_interface_name(issue: Diagnostic) -> str:
        evidence = issue_evidence_map(issue)
        normalized = evidence.get("normalized_row", {})
        for candidate in (
            evidence.get("interface"),
            normalized.get("interface"),
            normalized.get("Interface"),
        ):
            if candidate:
                return str(candidate)
        message_match = re.match(r"(\S+)\s+expected\s+", issue_message(issue))
        return message_match.group(1) if message_match else ""

    def _build_neighbor_entries(
        self,
        context,
        main_node: str,
        neighbor_plans: list[Any],
        *,
        include_router_bgp: bool,
        include_interfaces: bool,
        include_route_map_attachments: bool = False,
    ) -> dict[str, Any]:
        entries: dict[str, Any] = {}
        topology_plan = context.state.topology_plan
        if topology_plan is None:
            return entries
        for neighbor_plan in neighbor_plans:
            neighbor_node = neighbor_plan.neighbor
            if neighbor_node not in context.state.configs:
                continue
            neighbor_config = context.state.configs[neighbor_node]
            snippets: dict[str, Any] = {}
            reverse_plan = self._reverse_neighbor_plan(
                topology_plan,
                issue_node_from_plan=neighbor_node,
                target_node=main_node,
            )
            if include_router_bgp:
                bgp_lines = self._extract_neighbor_bgp_lines(
                    neighbor_config,
                    reverse_plan.neighbor_ip if reverse_plan is not None else neighbor_plan.neighbor_ip,
                )
                if bgp_lines:
                    snippets["bgp_neighbor_lines"] = bgp_lines
            if include_interfaces and reverse_plan is not None:
                interface_block = self._extract_interface_block(neighbor_config, reverse_plan.local_interface)
                if interface_block:
                    snippets["interface_block"] = interface_block
            if include_route_map_attachments:
                route_map_lines = self._extract_route_map_lines(neighbor_config)
                if route_map_lines:
                    snippets["route_map_attachments"] = route_map_lines
            if snippets:
                entries[neighbor_node] = snippets
        return entries

    @staticmethod
    def _reverse_neighbor_plan(topology_plan, issue_node_from_plan: str, target_node: str):
        for neighbor in topology_plan.bgp_neighbors.get(issue_node_from_plan, []):
            if neighbor.neighbor == target_node:
                return neighbor
        return None

    @staticmethod
    def _extract_neighbor_bgp_lines(config: str, neighbor_ip: str) -> list[str]:
        pattern = re.compile(rf"^\s*neighbor {re.escape(neighbor_ip)} .+$", re.MULTILINE)
        return pattern.findall(config)

    @staticmethod
    def _extract_route_map_lines(config: str) -> list[str]:
        pattern = re.compile(r"^\s*neighbor \S+ route-map \S+ (?:in|out)\s*$", re.MULTILINE)
        return pattern.findall(config)

    @staticmethod
    def _extract_interface_block(config: str, interface_name: str) -> str:
        match = re.search(rf"(?ms)^interface {re.escape(interface_name)}\s*$.*?(?=^\S|\Z)", config)
        return match.group(0).strip() if match else ""

    def _build_intent_context(self, context, target_nodes: list[str]) -> list[dict[str, Any]]:
        if context.state.stage == "syntax":
            return []
        checks = context.state.case.intent_checks.get("checks", [])
        if not target_nodes:
            return list(checks)
        selected_checks: list[dict[str, Any]] = []
        for check in checks:
            preferred_path = check.get("preferred_path", [])
            disfavored_paths = check.get("disfavored_paths", [])
            related_nodes = {
                check.get("source", ""),
                check.get("destination", ""),
                *preferred_path,
                *(node for path in disfavored_paths for node in path),
            }
            if related_nodes.intersection(target_nodes):
                selected_checks.append(check)
        return selected_checks

    def _build_policy_context(self, context, target_nodes: list[str]) -> dict[str, Any]:
        if not target_nodes:
            return {}
        policy_plan = context.state.policy_plan
        return {
            node: {
                "policy_config": policy_plan.policy_config_by_node.get(node, ""),
                "attachments": policy_plan.attachments_by_node.get(node, {}),
            }
            for node in target_nodes
            if node in policy_plan.policy_config_by_node or node in policy_plan.attachments_by_node
        }

    @staticmethod
    def _render_prompt(context: dict[str, Any]) -> str:
        return PATCH_PLANNER_PROMPT_TEMPLATE.format(
            stage=context["stage"],
            target_nodes_json=json.dumps(context["target_nodes"], ensure_ascii=False, indent=2),
            issues_json=json.dumps(context["issues"], ensure_ascii=False, indent=2),
            recent_rejections_json=json.dumps(context["recent_rejections"], ensure_ascii=False, indent=2),
            repair_memory_json=json.dumps(context["repair_memory"], ensure_ascii=False, indent=2),
            configs_json=json.dumps(context["configs"], ensure_ascii=False, indent=2),
            topology_json=json.dumps(context["topology"], ensure_ascii=False, indent=2),
            batfish_json=json.dumps(context["batfish_evidence"], ensure_ascii=False, indent=2),
            syntax_context_json=json.dumps(context["syntax_context"], ensure_ascii=False, indent=2),
            ground_truth_json=json.dumps(context["ground_truth"], ensure_ascii=False, indent=2),
            neighbor_context_json=json.dumps(context["neighbor_context"], ensure_ascii=False, indent=2),
            intent_json=json.dumps(context["intent_context"], ensure_ascii=False, indent=2),
            policy_json=json.dumps(context["policy_context"], ensure_ascii=False, indent=2),
            exploratory_issues_json=json.dumps(context["exploratory_issues"], ensure_ascii=False, indent=2),
        )
