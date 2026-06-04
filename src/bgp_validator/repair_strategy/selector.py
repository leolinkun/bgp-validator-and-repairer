from __future__ import annotations

from typing import Literal

from pydantic import BaseModel

from bgp_validator.diagnostics.accessors import diagnostic_code as issue_code
from bgp_validator.diagnostics.accessors import diagnostic_evidence as issue_evidence_map
from bgp_validator.diagnostics.accessors import diagnostic_id as issue_id
from bgp_validator.models import Diagnostic


RepairStrategy = Literal["deterministic", "hybrid", "llm", "exploratory", "manual_only"]


class StrategyDecision(BaseModel):
    issue_id: str
    code: str
    strategy: RepairStrategy
    rule_name: str
    rationale: str
    forced_by_ablation: bool = False


_STRATEGY_TABLE: dict[str, tuple[RepairStrategy, str]] = {
    "syntax.parse_error": ("llm", "syntax rewrite handles full-node syntax repair"),
    "syntax.named_structure.undefined_reference": ("deterministic", "named structure stubs are locally derivable"),
    "syntax.named_structure.missing_definition": ("deterministic", "named structure stubs are locally derivable"),
    "syntax.named_structure.unused_definition": ("manual_only", "unused definitions are not repair blockers"),
    "local.interface.missing": ("manual_only", "missing interfaces require topology/config intent judgment"),
    "local.interface.ip_mismatch": ("deterministic", "topology interface IP is ground truth"),
    "local.bgp.asn.local_mismatch": ("deterministic", "topology local AS is ground truth"),
    "local.bgp.asn.remote_mismatch": ("deterministic", "topology neighbor AS is ground truth"),
    "local.bgp.neighbor.missing": ("hybrid", "topology neighbor tuple is deterministic when fully grounded; otherwise LLM fallback"),
    "local.bgp.session.peer_unresolved": ("hybrid", "topology can ground direct BGP session repairs before LLM fallback"),
    "local.bgp.session.incompatible": ("hybrid", "topology can ground direct BGP session repairs before LLM fallback"),
    "local.bgp.session.not_established": ("hybrid", "topology can ground direct BGP session repairs before LLM fallback"),
    "global.bgp.origination.missing": ("deterministic", "missing advertised prefixes are derivable"),
    "global.bgp.policy.preference_not_met": ("exploratory", "legacy policy outcome issue needs semantic repair"),
    "global.bgp.reachability.not_met": ("exploratory", "reachability outcome may need semantic repair"),
    "global.policy.attachment.missing": ("hybrid", "policy-plan evidence can be deterministic, otherwise LLM"),
    "global.policy.attachment.mismatch": ("llm", "attachment mismatch needs policy semantics"),
    "global.policy.semantics.witness_unavailable": ("manual_only", "missing witness cannot be safely patched"),
    "global.policy.semantics.permit_not_met": ("llm", "permit behavior needs semantic policy editing"),
    "global.policy.semantics.attribute_not_met": ("llm", "route attributes need semantic policy editing"),
    "global.policy.semantics.counterexample_found": ("llm", "counterexample repair needs semantic synthesis"),
    "global.policy.semantics.baseline_unavailable": ("manual_only", "baseline absence is not a config edit"),
    "global.policy.outcome.preference_not_met": ("exploratory", "outcome issue needs policy investigation"),
    "global.policy.outcome.path_hop_not_met": ("exploratory", "outcome issue needs policy investigation"),
    "global.policy.outcome.reachability_not_met": ("exploratory", "outcome issue needs policy investigation"),
    "global.policy.evidence.inconclusive": ("manual_only", "available evidence cannot safely prove or disprove the intent"),
    "global.policy.export_constraint.violated": ("hybrid", "deny can be deterministically filtered at the leaking exporter; permit falls back to LLM"),
    "global.policy.isolation.violated": ("hybrid", "isolation leaks can be deterministically filtered; missing reachability falls back to LLM"),
    "global.policy.no_transit.violated": ("hybrid", "forbidden-transit routes can be filtered inbound at the source AS border"),
    "global.policy.route_aggregation.violated": ("hybrid", "aggregate-address repairs are deterministic when node and prefix are grounded"),
    "global.policy.community_tagging.violated": ("hybrid", "standard community tagging can be set on a grounded route-map"),
    "global.policy.as_path_prepend.violated": ("hybrid", "AS-path prepend can be set outbound when exporter and peer are grounded"),
    "global.policy.med_manipulation.violated": ("hybrid", "MED repair is deterministic only when an explicit metric value is available"),
    "global.policy.local_preference.violated": ("hybrid", "local-preference repair is deterministic only for grounded inbound values"),
    "global.policy.path_preference.violated": ("llm", "path preference repairs are not uniquely determined"),
    "global.policy.plan.conflict": ("manual_only", "policy plan contains conflicting requirements"),
    "global.policy.propagation.outbound_missing": ("manual_only", "propagation repair is not uniquely grounded"),
    "global.policy.propagation.outbound_semantics_not_met": ("manual_only", "propagation semantics are not uniquely grounded"),
    "global.policy.grounding.prefix_origin_ambiguous": ("manual_only", "ambiguous prefix origin has no unique edit"),
    "global.policy.structure.send_community_missing": ("exploratory", "send-community can be repaired but needs validation"),
    "internal.unresolved_batfish_row": ("manual_only", "unresolved Batfish rows lack a safe target"),
    "internal.pipeline_error": ("manual_only", "pipeline errors are not config repairs"),
}


class RepairStrategySelector:
    def __init__(
        self,
        table: dict[str, tuple[RepairStrategy, str]] | None = None,
        *,
        disable_deterministic: bool = False,
        disable_strategy_selector: bool = False,
    ):
        self._table = table or _STRATEGY_TABLE
        self.disable_deterministic = disable_deterministic
        self.disable_strategy_selector = disable_strategy_selector

    def decide(self, issue: Diagnostic) -> StrategyDecision:
        if self.disable_strategy_selector and issue_code(issue) != "internal.pipeline_error":
            return StrategyDecision(
                issue_id=issue_id(issue),
                code=issue_code(issue),
                strategy="llm",
                rule_name="ablation:strategy_selector_disabled",
                rationale="strategy selector disabled by ablation; forcing LLM repair",
                forced_by_ablation=True,
            )
        if issue.repair_intent is not None and issue.repair_intent.strategy == "manual_only":
            return StrategyDecision(
                issue_id=issue_id(issue),
                code=issue_code(issue),
                strategy="manual_only",
                rule_name="repair_intent.manual_only",
                rationale="issue metadata marks this as manual-only",
            )
        if (
            issue.repair_intent is not None
            and issue_code(issue) in {"global.policy.export_constraint.violated", "global.policy.isolation.violated"}
            and issue.repair_intent.strategy in {"deterministic", "llm"}
        ):
            # Map verifier-provided "deterministic" to "hybrid" so the LLM still gets a
            # fallback when the deterministic deny-filter builder rejects a case it cannot
            # cleanly handle (e.g. an existing-but-broken route-map already attached on the
            # exporter neighbor under a different name). Without this mapping the issue would
            # short-circuit to "deterministic.unsupported_issue" and the round loops with no
            # repair, even though the LLM could rewrite the wrong filter.
            strategy: RepairStrategy = (
                "hybrid" if issue.repair_intent.strategy == "deterministic" else issue.repair_intent.strategy
            )
            rationale = "issue metadata carries property-specific repair strategy"
            forced = False
            if self.disable_deterministic and strategy in {"deterministic", "hybrid"}:
                strategy = "llm"
                forced = True
                rationale = f"{rationale}; deterministic disabled by ablation"
            return StrategyDecision(
                issue_id=issue_id(issue),
                code=issue_code(issue),
                strategy=strategy,
                rule_name="repair_intent.property_specific",
                rationale=rationale,
                forced_by_ablation=forced,
            )
        if issue_code(issue) == "syntax.named_structure.undefined_reference" and self._is_bgp_peer_undefined_reference(issue):
            strategy: RepairStrategy = "hybrid"
            rationale = "undeclared BGP peer may require topology-aware cleanup or LLM rehome"
            forced = False
            if self.disable_deterministic:
                strategy = "llm"
                forced = True
                rationale = f"{rationale}; deterministic disabled by ablation"
            return StrategyDecision(
                issue_id=issue_id(issue),
                code=issue_code(issue),
                strategy=strategy,
                rule_name="table:syntax.named_structure.undefined_reference.bgp_peer",
                rationale=rationale,
                forced_by_ablation=forced,
            )
        if (
            issue.repair_intent is not None
            and issue_code(issue)
            in {
                "global.policy.no_transit.violated",
                "global.policy.route_aggregation.violated",
                "global.policy.community_tagging.violated",
                "global.policy.as_path_prepend.violated",
                "global.policy.med_manipulation.violated",
                "global.policy.local_preference.violated",
                "global.policy.path_preference.violated",
            }
            and issue.repair_intent.strategy == "llm"
        ):
            return StrategyDecision(
                issue_id=issue_id(issue),
                code=issue_code(issue),
                strategy="llm",
                rule_name="repair_intent.property_specific",
                rationale="issue metadata marks property evidence as insufficient for deterministic repair",
            )

        strategy, rationale = self._table.get(
            issue_code(issue),
            ("exploratory", "unregistered issue code falls back to exploratory LLM repair"),
        )
        forced = False
        if self.disable_deterministic and strategy in {"deterministic", "hybrid"}:
            strategy = "llm"
            forced = True
            rationale = f"{rationale}; deterministic disabled by ablation"
        return StrategyDecision(
            issue_id=issue_id(issue),
            code=issue_code(issue),
            strategy=strategy,
            rule_name=f"table:{issue_code(issue)}" if issue_code(issue) in self._table else "default_exploratory",
            rationale=rationale,
            forced_by_ablation=forced,
        )

    @staticmethod
    def _is_bgp_peer_undefined_reference(issue: Diagnostic) -> bool:
        evidence = issue_evidence_map(issue)
        normalized = evidence.get("normalized_row", {})
        structure_type = str(normalized.get("structure_type") or "").lower() if isinstance(normalized, dict) else ""
        usage = str(normalized.get("usage") or "").lower() if isinstance(normalized, dict) else ""
        return "undeclared bgp peer" in structure_type and "bgp neighbor without remote-as" in usage

    def decide_batch(self, issues: list[Diagnostic]) -> list[StrategyDecision]:
        return [self.decide(issue) for issue in issues]
