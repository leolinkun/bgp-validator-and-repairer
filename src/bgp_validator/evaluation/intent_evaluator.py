from __future__ import annotations

from dataclasses import dataclass
import ipaddress
from pathlib import Path
import re
from typing import Any
from uuid import uuid4

from bgp_validator.models import IntentEvalDetail, IntentEvalResult, IntentSpec
from bgp_validator.planner.intent_checks import build_intent_checks
from bgp_validator.verifiers.batfish_normalizer import BatfishRowNormalizer


COVERED_INTENT_TYPES: frozenset[str] = frozenset({
    "bgp_as_path_prepend",
    "bgp_med_manipulation",
    "bgp_local_preference_global",
    "bgp_reachability",
    "bgp_path_preference",
})


def has_covered_intent_type(intent_checks: dict | None) -> bool:
    """Return True iff intent_checks contains at least one intent_type the oracle covers.

    Used by Pipeline to skip evaluator construction entirely on tasks whose intent_types
    all fall outside the oracle's scope (see thesis §7.1).
    """
    if not isinstance(intent_checks, dict):
        return False
    for check in intent_checks.get("checks", []) or []:
        if not isinstance(check, dict):
            continue
        if str(check.get("intent_type", "")) in COVERED_INTENT_TYPES:
            return True
    return False


@dataclass(frozen=True)
class _TraceSummary:
    disposition: str
    hops: list[str]


@dataclass(frozen=True)
class _InterfaceTargets:
    loopbacks: dict[str, str]
    ip_owners: dict[str, str]


@dataclass(frozen=True)
class _DestinationTarget:
    ip: str
    node: str
    via_external_peer: bool = False


class IntentEvaluator:
    def __init__(self, batfish_backend: Any):
        self._backend = batfish_backend
        self._normalizer = BatfishRowNormalizer()

    def evaluate(
        self,
        intents: list[IntentSpec],
        configs: dict[str, str],
        snapshot_dir: Path,
        *,
        prebuilt_checks: list[dict] | None = None,
    ) -> IntentEvalResult:
        if prebuilt_checks:
            checks = list(prebuilt_checks)
        else:
            try:
                checks = build_intent_checks(intents).get("checks", [])
            except Exception as exc:
                return IntentEvalResult(
                    case_satisfied=False,
                    intent_satisfaction_rate=0.0,
                    evaluator_error=f"{exc.__class__.__name__}: {exc}",
                )

        if not checks:
            return IntentEvalResult(case_satisfied=False, intent_satisfaction_rate=0.0, evaluator_error="no_intent_checks")

        snapshot_context = None
        try:
            snapshot_context = self._init_snapshot(configs, snapshot_dir)
            interface_targets = self._load_interface_targets(snapshot_context)
            details: list[IntentEvalDetail] = []
            passed = 0
            for check in checks:
                intent_id = str(check.get("intent_id", ""))
                intent_type = str(check.get("intent_type", ""))
                source = str(check.get("source", ""))
                destination = str(check.get("destination", ""))
                preferred_path = list(check.get("preferred_path") or [])

                if intent_type == "bgp_as_path_prepend":
                    detail = self._evaluate_as_path_prepend(snapshot_context, check)
                    if detail.satisfied:
                        passed += 1
                    details.append(detail)
                    continue

                if intent_type == "bgp_med_manipulation":
                    detail = self._evaluate_med_manipulation(snapshot_context, check, interface_targets)
                    if detail.satisfied:
                        passed += 1
                    details.append(detail)
                    continue

                if intent_type == "bgp_local_preference_global":
                    detail = self._evaluate_local_preference(snapshot_context, check, interface_targets)
                    if detail.satisfied:
                        passed += 1
                    details.append(detail)
                    continue

                if intent_type not in {"bgp_reachability", "bgp_path_preference"}:
                    details.append(
                        IntentEvalDetail(
                            intent_id=intent_id,
                            intent_type=intent_type,
                            satisfied=False,
                            expected_path=[],
                            reason="unsupported_intent_type",
                        )
                    )
                    continue

                target = self._resolve_destination_target(destination, interface_targets, configs, snapshot_context)
                if not target.ip:
                    details.append(
                        IntentEvalDetail(
                            intent_id=intent_id,
                            intent_type=intent_type,
                            satisfied=False,
                            expected_path=preferred_path if intent_type == "bgp_path_preference" else [],
                            reason=f"destination_ip_unresolved: {destination}",
                        )
                    )
                    continue

                trace = self._run_traceroute(snapshot_context, source, target.ip)
                satisfied, actual_path, expected_path, reason = self._judge(check, trace, target)
                if satisfied:
                    passed += 1
                details.append(
                    IntentEvalDetail(
                        intent_id=intent_id,
                        intent_type=intent_type,
                        satisfied=satisfied,
                        actual_path=actual_path,
                        expected_path=expected_path,
                        disposition=trace.disposition,
                        reason=reason,
                    )
                )

            total = len(details)
            rate = round(passed / total, 3) if total else 0.0
            case_satisfied = total > 0 and passed == total
            return IntentEvalResult(
                case_satisfied=case_satisfied,
                intent_satisfaction_rate=rate,
                intent_details=details,
            )
        except Exception as exc:
            return IntentEvalResult(
                case_satisfied=False,
                intent_satisfaction_rate=0.0,
                evaluator_error=f"{exc.__class__.__name__}: {exc}",
            )
        finally:
            self._delete_snapshot(snapshot_context)

    def _init_snapshot(self, configs: dict[str, str], run_dir: Path) -> Any:
        snapshot_root = Path(run_dir).resolve() / "batfish_snapshot_eval"
        configs_dir = snapshot_root / "configs"
        configs_dir.mkdir(parents=True, exist_ok=True)
        for node, config in configs.items():
            (configs_dir / f"{node}.cfg").write_text(config, encoding="utf-8")
        return self._backend.init_snapshot(snapshot_root, self._snapshot_name(run_dir))

    def _delete_snapshot(self, snapshot_context: Any) -> None:
        if snapshot_context is None:
            return
        snapshot_name = str(getattr(snapshot_context, "snapshot_name", "") or "")
        if not snapshot_name:
            return
        delete = getattr(self._backend, "delete_snapshot", None)
        if not callable(delete):
            return
        try:
            delete(snapshot_name)
        except Exception:
            return

    @staticmethod
    def _snapshot_name(run_dir: Path) -> str:
        run_label = Path(run_dir).name if run_dir else "adhoc"
        safe_label = "".join(char.lower() if char.isalnum() else "-" for char in run_label).strip("-")
        safe_label = safe_label[:48] or "adhoc"
        return f"snapshot-eval-{safe_label}-{uuid4().hex[:8]}"

    def _load_interface_targets(self, snapshot_context: Any) -> _InterfaceTargets:
        rows = self._backend.query_rows(snapshot_context, "interfaceProperties")
        loopbacks: dict[str, str] = {}
        ip_owners: dict[str, str] = {}
        for row in rows or []:
            normalized = self._normalizer.flatten_normalized_row(
                self._normalizer._normalize_interface_properties_row("interfaceProperties", row)  # noqa: SLF001
            )
            node = str(normalized.get("node", "")).strip()
            interface = str(normalized.get("interface", "")).strip()
            primary_address = str(normalized.get("primary_address", "")).strip()
            if not node or not interface or not primary_address:
                continue
            ip = self._parse_ip(primary_address)
            if not ip:
                continue
            ip_owners.setdefault(ip, node)
            if interface.lower().startswith("lo") and node not in loopbacks:
                loopbacks[node] = ip
        return _InterfaceTargets(loopbacks=loopbacks, ip_owners=ip_owners)

    def _resolve_destination_target(
        self,
        destination: str,
        interface_targets: _InterfaceTargets,
        configs: dict[str, str],
        snapshot_context: Any,
    ) -> _DestinationTarget:
        destination_ip = self._lookup_node_value(interface_targets.loopbacks, destination)
        if destination_ip:
            return _DestinationTarget(ip=destination_ip, node=destination)

        peer = self._resolve_peer_loopback_target(destination, interface_targets, configs, snapshot_context)
        if peer:
            return peer
        return _DestinationTarget(ip="", node=destination)

    def _resolve_peer_loopback_target(
        self,
        destination: str,
        interface_targets: _InterfaceTargets,
        configs: dict[str, str],
        snapshot_context: Any,
    ) -> _DestinationTarget | None:
        candidates: set[str] = set()

        for row in self._load_bgp_peer_rows(snapshot_context):
            normalized = self._normalizer.flatten_normalized_row(
                self._normalizer._normalize_bgp_peer_row("bgpPeerConfiguration", row)  # noqa: SLF001
            )
            node = str(normalized.get("node", "")).strip()
            neighbor = str(normalized.get("neighbor") or "").strip()
            peer_ip = self._parse_ip(str(normalized.get("peer_ip", "")))
            if node.lower() != destination.lower():
                continue
            if neighbor:
                candidates.add(neighbor)
            if peer_ip and peer_ip in interface_targets.ip_owners:
                candidates.add(interface_targets.ip_owners[peer_ip])

        for neighbor_ip in self._extract_bgp_neighbor_ips(configs.get(destination, "")):
            owner = interface_targets.ip_owners.get(neighbor_ip, "")
            if owner:
                candidates.add(owner)

        ranked = sorted(
            (
                node
                for node in candidates
                if node.lower() != destination.lower() and self._lookup_node_value(interface_targets.loopbacks, node)
            ),
            key=lambda node: (
                0 if self._is_external_peer_name(node) else 1,
                0 if self._extract_network_statements(self._lookup_node_value(configs, node)) else 1,
                node.lower(),
            ),
        )
        if not ranked:
            return None
        target_node = ranked[0]
        return _DestinationTarget(
            ip=self._lookup_node_value(interface_targets.loopbacks, target_node),
            node=target_node,
            via_external_peer=True,
        )

    def _load_bgp_peer_rows(self, snapshot_context: Any) -> list[dict[str, Any]]:
        try:
            rows = self._backend.query_rows(snapshot_context, "bgpPeerConfiguration")
        except Exception:
            return []
        return [row for row in rows or [] if isinstance(row, dict)]

    @staticmethod
    def _extract_bgp_neighbor_ips(config: str) -> list[str]:
        neighbors: list[str] = []
        seen: set[str] = set()
        for match in re.finditer(r"(?m)^\s*neighbor\s+(\d+(?:\.\d+){3})\s+remote-as\s+\d+\s*$", config or ""):
            ip = match.group(1)
            if ip not in seen:
                seen.add(ip)
                neighbors.append(ip)
        return neighbors

    @staticmethod
    def _extract_network_statements(config: str) -> list[str]:
        networks: list[str] = []
        for match in re.finditer(r"(?m)^\s*network\s+(\d+(?:\.\d+){3})(?:\s+mask\s+(\d+(?:\.\d+){3}))?", config or ""):
            network_ip = match.group(1)
            mask = match.group(2) or "255.255.255.255"
            try:
                networks.append(str(ipaddress.ip_network(f"{network_ip}/{mask}", strict=False)))
            except Exception:
                continue
        return networks

    @staticmethod
    def _is_external_peer_name(node: str) -> bool:
        return node.strip().lower().startswith("peer")

    @staticmethod
    def _lookup_node_value(values: dict[str, str], node: str) -> str:
        if node in values:
            return values[node]
        target = node.strip().lower()
        for key, value in values.items():
            if key.strip().lower() == target:
                return value
        return ""

    @staticmethod
    def _parse_ip(value: str) -> str:
        text = str(value).strip()
        if not text:
            return ""
        candidate = text.split()[0]
        try:
            return str(ipaddress.ip_interface(candidate).ip)
        except Exception:
            return ""

    def _run_traceroute(self, snapshot_context: Any, source: str, destination_ip: str) -> _TraceSummary:
        headers = self._build_header_constraints(destination_ip)
        rows = self._backend.query_rows(snapshot_context, "traceroute", startLocation=source, headers=headers)
        return self._summarize_trace(rows)

    def _evaluate_as_path_prepend(self, snapshot_context: Any, check: dict[str, Any]) -> IntentEvalDetail:
        intent_id = str(check.get("intent_id", ""))
        intent_type = str(check.get("intent_type", ""))
        prefix = str(check.get("prefix", "")).strip()
        from_as = str(check.get("from_as", "")).strip()
        prepend_count = int(check.get("prepend_count") or 1)
        expected_occurrences = prepend_count + 1
        to_borders = {str(node).strip().lower() for node in check.get("to_as_borders", []) if str(node).strip()}

        rows = [
            row for row in self._load_route_rows(snapshot_context)
            if self._row_prefix(row) == prefix
            and (not to_borders or self._row_node(row).strip().lower() in to_borders)
        ]
        ranked = sorted(
            ((self._as_occurrences(row, from_as), self._row_as_path_numbers(row)) for row in rows),
            key=lambda item: item[0],
            reverse=True,
        )
        actual_count = ranked[0][0] if ranked else 0
        actual_path = ranked[0][1] if ranked else []
        satisfied = actual_count >= expected_occurrences
        reason = "" if satisfied else (
            f"as_path_prepend_missing: expected >= {expected_occurrences} occurrences "
            f"of AS{from_as} for {prefix}, actual={actual_count}"
        )
        return IntentEvalDetail(
            intent_id=intent_id,
            intent_type=intent_type,
            satisfied=satisfied,
            actual_path=actual_path,
            expected_path=[from_as] * expected_occurrences,
            reason=reason,
        )

    def _evaluate_med_manipulation(
        self,
        snapshot_context: Any,
        check: dict[str, Any],
        interface_targets: _InterfaceTargets,
    ) -> IntentEvalDetail:
        intent_id = str(check.get("intent_id", ""))
        intent_type = str(check.get("intent_type", ""))
        at_node = str(check.get("at", "")).strip()
        prefix = str(check.get("prefix", "")).strip()
        preferred = str(check.get("preferred_ingress", "")).strip()
        rows = [
            row for row in self._load_route_rows(snapshot_context)
            if self._row_node(row).strip().lower() == at_node.lower()
            and self._row_prefix(row) == prefix
        ]
        best = self._select_best_route_row(rows)
        actual_next_hop_ip = self._row_next_hop_ip(best) if best else ""
        actual_next_hop_node = interface_targets.ip_owners.get(actual_next_hop_ip, "")
        satisfied = bool(best and preferred and actual_next_hop_node.lower() == preferred.lower())
        reason = ""
        if not best:
            reason = f"med_route_absent: no BGP route for {prefix} at {at_node}"
        elif not actual_next_hop_node:
            reason = f"med_next_hop_unresolved: {actual_next_hop_ip or 'UNKNOWN'}"
        elif not satisfied:
            reason = f"med_preference_mismatch: expected {preferred}, actual {actual_next_hop_node or 'UNKNOWN'}"
        return IntentEvalDetail(
            intent_id=intent_id,
            intent_type=intent_type,
            satisfied=satisfied,
            actual_path=[at_node, actual_next_hop_node] if actual_next_hop_node else [at_node],
            expected_path=[at_node, preferred] if preferred else [at_node],
            reason=reason,
        )

    def _evaluate_local_preference(
        self,
        snapshot_context: Any,
        check: dict[str, Any],
        interface_targets: _InterfaceTargets,
    ) -> IntentEvalDetail:
        intent_id = str(check.get("intent_id", ""))
        intent_type = str(check.get("intent_type", ""))
        at_node = str(check.get("at", "")).strip()
        prefix = str(check.get("prefix", "")).strip()
        prefer_egress = str(check.get("prefer_egress", "")).strip()
        over_egress = str(check.get("over_egress", "")).strip()

        rows = [
            row for row in self._load_route_rows(snapshot_context)
            if self._row_node(row).strip().lower() == at_node.lower()
            and self._row_prefix(row) == prefix
        ]

        prefer_lp: int | None = None
        over_lp: int | None = None
        for row in rows:
            nh_ip = self._row_next_hop_ip(row)
            nh_node = interface_targets.ip_owners.get(nh_ip, "")
            if not nh_node:
                continue
            lp = self._row_local_preference(row)
            if nh_node.strip().lower() == prefer_egress.lower():
                prefer_lp = max(prefer_lp, lp) if prefer_lp is not None else lp
            elif nh_node.strip().lower() == over_egress.lower():
                over_lp = max(over_lp, lp) if over_lp is not None else lp

        satisfied = prefer_lp is not None and (over_lp is None or prefer_lp > over_lp)
        reason = ""
        if prefer_lp is None:
            reason = f"lp_route_absent: no route from {prefer_egress} for {prefix} at {at_node}"
        elif not satisfied:
            reason = f"lp_not_preferred: {prefer_egress} lp={prefer_lp} <= {over_egress} lp={over_lp}"

        return IntentEvalDetail(
            intent_id=intent_id,
            intent_type=intent_type,
            satisfied=satisfied,
            actual_path=[at_node, prefer_egress] if prefer_lp is not None else [at_node],
            expected_path=[at_node, prefer_egress],
            reason=reason,
        )

    def _load_route_rows(self, snapshot_context: Any) -> list[dict[str, Any]]:
        rows: list[dict[str, Any]] = []
        for question_name in ("bgpRib", "routes"):
            try:
                if question_name == "bgpRib":
                    question_rows = self._backend.query_rows(snapshot_context, question_name, status=".*")
                else:
                    question_rows = self._backend.query_rows(snapshot_context, question_name)
            except Exception:
                continue
            rows.extend(row for row in question_rows or [] if isinstance(row, dict))
            if rows:
                break
        return rows

    @staticmethod
    def _row_node(row: dict[str, Any]) -> str:
        value = row.get("node") or row.get("Node") or ""
        return IntentEvaluator._trace_node_name(value)

    @staticmethod
    def _row_prefix(row: dict[str, Any]) -> str:
        value = row.get("prefix") or row.get("Prefix") or row.get("network") or row.get("Network") or ""
        return str(value).strip()

    @staticmethod
    def _row_as_path_numbers(row: dict[str, Any]) -> list[str]:
        value = row.get("as_path") or row.get("AS_Path") or row.get("As_Path") or row.get("AS Path") or ""
        if isinstance(value, (list, tuple)):
            text = " ".join(str(item) for item in value)
        else:
            text = str(value)
        return re.findall(r"\d+", text)

    @staticmethod
    def _as_occurrences(row: dict[str, Any], asn: str) -> int:
        if not asn:
            return 0
        return IntentEvaluator._row_as_path_numbers(row).count(asn)

    @staticmethod
    def _row_next_hop_ip(row: dict[str, Any] | None) -> str:
        if not row:
            return ""
        value = row.get("next_hop_ip") or row.get("Next_Hop_IP") or row.get("nextHopIp") or row.get("NextHopIp") or ""
        return IntentEvaluator._parse_ip(str(value)) or str(value).strip()

    @staticmethod
    def _row_local_preference(row: dict[str, Any]) -> int:
        value = row.get("local_preference") or row.get("Local_Pref") or row.get("LocalPreference") or 0
        try:
            return int(value)
        except (TypeError, ValueError):
            return 0

    @staticmethod
    def _row_metric(row: dict[str, Any]) -> int:
        value = row.get("metric") or row.get("Metric") or row.get("MED") or 0
        try:
            return int(value)
        except (TypeError, ValueError):
            return 0

    @staticmethod
    def _row_is_best(row: dict[str, Any]) -> bool:
        value = row.get("is_best")
        if value is None:
            value = row.get("Is_Best") or row.get("Best")
        if isinstance(value, bool):
            return value
        return str(value).strip().lower() == "true"

    @classmethod
    def _select_best_route_row(cls, rows: list[dict[str, Any]]) -> dict[str, Any] | None:
        if not rows:
            return None
        for row in rows:
            if cls._row_is_best(row):
                return row
        return sorted(rows, key=lambda row: (cls._row_local_preference(row), -cls._row_metric(row)), reverse=True)[0]

    @staticmethod
    def _build_header_constraints(destination_ip: str) -> Any:
        try:
            from pybatfish.datamodel.flow import HeaderConstraints  # type: ignore

            return HeaderConstraints(dstIps=destination_ip)
        except Exception:
            return {"dstIps": destination_ip}

    @staticmethod
    def _summarize_trace(rows: list[dict[str, Any]] | None) -> _TraceSummary:
        if not rows:
            return _TraceSummary(disposition="", hops=[])
        first = rows[0] if isinstance(rows[0], dict) else {}
        trace: dict[str, Any] = {}
        traces = first.get("Traces") or first.get("traces") or first.get("Trace") or first.get("trace")
        if isinstance(traces, list) and traces and isinstance(traces[0], dict):
            trace = traces[0]
        elif isinstance(first, dict):
            trace = first

        disposition = str(trace.get("disposition") or trace.get("Disposition") or "").strip()
        raw_hops = trace.get("hops") or trace.get("Hops") or []
        hops: list[str] = []
        if isinstance(raw_hops, list):
            for hop in raw_hops:
                if isinstance(hop, str):
                    node = hop.strip()
                elif isinstance(hop, dict):
                    node = IntentEvaluator._trace_node_name(
                        hop.get("node") or hop.get("Node") or hop.get("hostname") or hop.get("Hostname") or ""
                    )
                else:
                    node = ""
                if node:
                    hops.append(node)
        return _TraceSummary(disposition=disposition, hops=hops)

    @staticmethod
    def _trace_node_name(value: Any) -> str:
        if isinstance(value, dict):
            return str(value.get("name") or value.get("hostname") or value.get("value") or "").strip()
        return str(value).strip()

    @staticmethod
    def _judge(
        check: dict[str, Any],
        trace: _TraceSummary,
        target: _DestinationTarget | None = None,
    ) -> tuple[bool, list[str], list[str], str]:
        intent_type = str(check.get("intent_type", ""))
        preferred_path = list(check.get("preferred_path") or [])
        if intent_type == "bgp_reachability":
            satisfied = trace.disposition == "ACCEPTED"
            reason = "" if satisfied else f"traceroute_disposition={trace.disposition or 'UNKNOWN'}"
            return satisfied, [], [], reason
        if intent_type == "bgp_path_preference":
            accepted_paths = [preferred_path]
            if target and target.via_external_peer and target.node and preferred_path and preferred_path[-1] != target.node:
                accepted_paths.append(preferred_path + [target.node])
            satisfied = bool(preferred_path) and any(IntentEvaluator._paths_equal(trace.hops, path) for path in accepted_paths)
            reason = "" if satisfied else "path_mismatch"
            return satisfied, list(trace.hops), list(preferred_path), reason
        return False, [], preferred_path if preferred_path else [], "unsupported_intent_type"

    @staticmethod
    def _paths_equal(left: list[str], right: list[str]) -> bool:
        return [str(item).strip().lower() for item in left] == [str(item).strip().lower() for item in right]


__all__ = ["IntentEvaluator"]
