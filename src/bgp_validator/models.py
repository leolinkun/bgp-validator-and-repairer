from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, Field


IntentFailureMode = Literal[
    "convergence_failed",
    "intent_unsatisfied_after_repair",
    "regression_introduced",
    "llm_repeat_failure",
    "unknown_issue_uncovered",
]


class IntentEvalDetail(BaseModel):
    intent_id: str
    intent_type: str
    satisfied: bool
    actual_path: list[str] = Field(default_factory=list)
    expected_path: list[str] = Field(default_factory=list)
    disposition: str = ""
    reason: str = ""


class IntentEvalResult(BaseModel):
    case_satisfied: bool
    intent_satisfaction_rate: float
    failure_mode: IntentFailureMode | None = None
    intent_details: list[IntentEvalDetail] = Field(default_factory=list)
    evaluator_error: str = ""


class IntentSpec(BaseModel):
    intent_id: str
    intent_type: str
    sources: list[str] = Field(default_factory=list)
    destinations: list[str] = Field(default_factory=list)
    preferred_paths: list[list[str]] = Field(default_factory=list)
    disfavored_paths: list[list[str]] = Field(default_factory=list)
    required_reachability: list[str] = Field(default_factory=list)


class IntentSpecSet(BaseModel):
    intents: list[IntentSpec] = Field(default_factory=list)


class Property(BaseModel):
    """Structured property input parallel to natural-language IntentSpec."""

    property_id: str
    type: Literal[
        "export_constraint",
        "isolation",
        "community_tagging",
        "path_preference",
        "route_aggregation",
        "med_manipulation",
        "no_transit",
        "local_preference",
        "as_path_prepend",
    ]
    scope: dict
    predicate: dict
    expect: bool = True


class NeighborPlan(BaseModel):
    neighbor: str
    local_ip: str
    neighbor_ip: str
    local_interface: str
    remote_interface: str
    remote_as: int


class TopologyPlan(BaseModel):
    devices: list[str]
    interfaces: dict[str, dict[str, str]]
    as_map: dict[str, int]
    bgp_neighbors: dict[str, list[NeighborPlan]]
    advertised_networks: dict[str, list[str]]


class PolicyRule(BaseModel):
    intent_id: str = ""
    destination: str = ""
    node: str
    neighbor: str
    direction: Literal["in", "out"] = "in"
    route_map: str
    prefix_list: str = ""
    local_preference: int | None = None
    role: Literal["preferred", "disfavored", "propagation"] = "preferred"


class PolicyConflict(BaseModel):
    node: str
    neighbor: str
    direction: Literal["in", "out"] = "in"
    destination: str = ""
    existing_local_preference: int | None = None
    requested_local_preference: int | None = None
    existing_intent_id: str = ""
    requested_intent_id: str = ""
    reason: str = ""


class PolicyPlan(BaseModel):
    policy_config_by_node: dict[str, str] = Field(default_factory=dict)
    attachments_by_node: dict[str, dict[str, dict[str, str]]] = Field(default_factory=dict)
    policy_rules: list[PolicyRule] = Field(default_factory=list)
    conflicts: list[PolicyConflict] = Field(default_factory=list)


DiagnosticCode = Literal[
    "syntax.parse_error",
    "syntax.named_structure.undefined_reference",
    "syntax.named_structure.missing_definition",
    "syntax.named_structure.unused_definition",
    "local.interface.missing",
    "local.interface.ip_mismatch",
    "local.bgp.asn.local_mismatch",
    "local.bgp.asn.remote_mismatch",
    "local.bgp.neighbor.missing",
    "local.bgp.session.peer_unresolved",
    "local.bgp.session.incompatible",
    "local.bgp.session.not_established",
    "global.bgp.origination.missing",
    "global.bgp.policy.preference_not_met",
    "global.bgp.reachability.not_met",
    "global.policy.attachment.missing",
    "global.policy.attachment.mismatch",
    "global.policy.semantics.witness_unavailable",
    "global.policy.semantics.permit_not_met",
    "global.policy.semantics.attribute_not_met",
    "global.policy.semantics.counterexample_found",
    "global.policy.semantics.baseline_unavailable",
    "global.policy.outcome.preference_not_met",
    "global.policy.outcome.path_hop_not_met",
    "global.policy.outcome.reachability_not_met",
    "global.policy.evidence.inconclusive",
    "global.policy.export_constraint.violated",
    "global.policy.isolation.violated",
    "global.policy.community_tagging.violated",
    "global.policy.path_preference.violated",
    "global.policy.route_aggregation.violated",
    "global.policy.med_manipulation.violated",
    "global.policy.no_transit.violated",
    "global.policy.local_preference.violated",
    "global.policy.as_path_prepend.violated",
    "global.policy.plan.conflict",
    "global.policy.propagation.outbound_missing",
    "global.policy.propagation.outbound_semantics_not_met",
    "global.policy.grounding.prefix_origin_ambiguous",
    "global.policy.structure.send_community_missing",
    "internal.unresolved_batfish_row",
    "internal.pipeline_error",
]

PatchOperationType = Literal["replace_line", "insert_after", "delete_line", "replace_block"]


class DiagnosticScope(BaseModel):
    node: str = ""
    neighbor: str | None = None


class RepairIntent(BaseModel):
    allowed_nodes: list[str] = Field(default_factory=list)
    allowed_sections: list[str] = Field(default_factory=list)
    allowed_operations: list[PatchOperationType] = Field(default_factory=list)
    strategy: Literal["llm", "deterministic", "hybrid", "manual_only"] = "llm"
    exploratory: bool = False


class Diagnostic(BaseModel):
    diagnostic_id: str
    stage_detected: Literal["syntax", "local", "global"]
    code: DiagnosticCode
    severity: Literal["error", "warning"] = "error"
    source: Literal["batfish", "rule_fallback"] = "rule_fallback"
    question_name: str = ""
    scope: DiagnosticScope = Field(default_factory=DiagnosticScope)
    evidence: dict = Field(default_factory=dict)
    details: dict | None = None
    message: str
    repair_intent: RepairIntent | None = None


class NormalizedBatfishRow(BaseModel):
    question_name: str
    node: str = ""
    neighbor: str | None = None
    filename: str = ""
    resolution_status: Literal["resolved", "partially_resolved", "unresolved"] = "unresolved"
    raw_row_json: dict = Field(default_factory=dict)
    normalized_row: dict = Field(default_factory=dict)


class PatchOperation(BaseModel):
    op_type: PatchOperationType
    search: str
    replacement: str = ""


class ConfigPatch(BaseModel):
    target_nodes: list[str]
    target_section: str
    matched_issue_ids: list[str]
    operations: list[PatchOperation]
    rationale: str
    source_tool: str


PatchRejectionReason = Literal[
    "validator.target_node_unknown",
    "validator.minimal_patch_violation",
    "validator.global_constraint_violation",
    "validator.unsupported_op",
    "validator.matched_issue_missing",
    "applier.search_not_found",
    "applier.search_ambiguous",
    "applier.empty_replacement",
    "deterministic.unsupported_issue",
    "deterministic.missing_context",
    "deterministic.ambiguous_target",
    "llm.no_patch_returned",
    "llm.parse_error",
    "applier.batch_rolled_back",
]


class PatchRejection(BaseModel):
    reason_code: PatchRejectionReason
    message: str
    offending_op_index: int | None = None
    offending_node: str | None = None
    matched_issue_ids: list[str] = Field(default_factory=list)
    raw_patch: dict[str, Any] | None = None


class RejectionSignal(BaseModel):
    round_index: int
    stage: Literal["syntax", "local", "global"]
    attempts: list[PatchRejection] = Field(default_factory=list)


class IneffectiveSignal(BaseModel):
    round_index: int
    stage: Literal["syntax", "local", "global"]
    applied_patch_summary: str
    matched_issue_ids: list[str] = Field(default_factory=list)
    issue_fingerprint: tuple[str, ...] = Field(default_factory=tuple)


class RegressionSignal(BaseModel):
    round_index: int
    stage: Literal["syntax", "local", "global"]
    removed_issue_ids: list[str] = Field(default_factory=list)
    added_issue_ids: list[str] = Field(default_factory=list)
    added_issue_codes: list[str] = Field(default_factory=list)


class DeterministicSkip(BaseModel):
    round_index: int
    stage: Literal["syntax", "local", "global"]
    issue_ids: list[str] = Field(default_factory=list)
    reason_code: str
    message: str = ""
    candidates: list[str] = Field(default_factory=list)
    details: dict[str, Any] = Field(default_factory=dict)


class RepairMemory(BaseModel):
    rejections: list[RejectionSignal] = Field(default_factory=list)
    ineffective: list[IneffectiveSignal] = Field(default_factory=list)
    regressions: list[RegressionSignal] = Field(default_factory=list)
    deterministic_skipped: list[DeterministicSkip] = Field(default_factory=list)

    def render_for_prompt(self, max_entries: int = 5) -> dict[str, list[dict]]:
        return {
            "rejections": [
                item.model_dump(mode="json")
                for item in self.rejections[-max_entries:][::-1]
            ],
            "ineffective": [
                item.model_dump(mode="json")
                for item in self.ineffective[-max_entries:][::-1]
            ],
            "regressions": [
                item.model_dump(mode="json")
                for item in self.regressions[-max_entries:][::-1]
            ],
            "deterministic_skipped": [
                item.model_dump(mode="json")
                for item in self.deterministic_skipped[-max_entries:][::-1]
            ],
        }

    def is_empty(self) -> bool:
        return not (self.rejections or self.ineffective or self.regressions or self.deterministic_skipped)


class StrategyDecisionLog(BaseModel):
    round_index: int
    stage: Literal["syntax", "local", "global"]
    decisions: list[dict[str, Any]] = Field(default_factory=list)


class SyntaxRewriteRequest(BaseModel):
    round_index: int
    node: str
    issue_types: list[str] = Field(default_factory=list)
    trigger_reasons: list[str] = Field(default_factory=list)
    raw_issues: list[dict] = Field(default_factory=list)
    current_config: str = ""
    topology_context: dict = Field(default_factory=dict)
    batfish_context: dict = Field(default_factory=dict)


class SyntaxRewriteResult(BaseModel):
    node: str
    rewritten_config: str
    rationale: str = ""
    provider: str = ""
    trigger_reasons: list[str] = Field(default_factory=list)


class SyntaxRewriteRound(BaseModel):
    round_index: int
    issue_count: int = 0
    rewritten_nodes: list[str] = Field(default_factory=list)
    trigger_reasons_by_node: dict[str, list[str]] = Field(default_factory=dict)
    request_payloads: list[dict] = Field(default_factory=list)
    result_payloads: list[dict] = Field(default_factory=list)
    diff_by_node: dict[str, str] = Field(default_factory=dict)
    status: str = ""
    failure_reason: str = ""


class RunReport(BaseModel):
    case_name: str
    status: str
    agent_mode: str = "standard"
    rounds: int
    syntax_passed: bool
    local_passed: bool
    global_passed: bool
    issues: list[Diagnostic] = Field(default_factory=list)
    syntax_rewrite_rounds: list[SyntaxRewriteRound] = Field(default_factory=list)
    repair_memory: RepairMemory = Field(default_factory=RepairMemory)
    strategy_decisions: list[StrategyDecisionLog] = Field(default_factory=list)
    ablation_label: str = "baseline"
    duration_seconds: float
    intent_eval: IntentEvalResult | None = None
    intent_check_count: int = 0
    intent_check_types: list[str] = Field(default_factory=list)


class CaseData(BaseModel):
    case_name: str
    case_dir: str
    intent_text: str
    topology: dict
    configs: dict[str, str] = Field(default_factory=dict)
    intent_checks: dict = Field(default_factory=dict)
    properties: list[Property] = Field(default_factory=list)


class BatfishSnapshotContext(BaseModel):
    network_name: str
    snapshot_name: str
    snapshot_dir: str
    initialized: bool = False
    available_questions: list[str] = Field(default_factory=list)
    error: str = ""


class BatfishFactBundle(BaseModel):
    available: bool = False
    source: Literal["batfish", "rule_fallback"] = "rule_fallback"
    snapshot_name: str = ""
    error: str = ""
    raw_questions: dict[str, list[dict]] = Field(default_factory=dict)
    normalized_questions: dict[str, list[dict]] = Field(default_factory=dict)
    node_properties: list[dict] = Field(default_factory=list)
    interface_properties: list[dict] = Field(default_factory=list)
    bgp_processes: list[dict] = Field(default_factory=list)
    bgp_peers: list[dict] = Field(default_factory=list)
    bgp_session_compatibility: list[dict] = Field(default_factory=list)
    bgp_session_status: list[dict] = Field(default_factory=list)
    routes_or_bgp_rib: list[dict] = Field(default_factory=list)
    all_bgp_routes: list[dict] = Field(default_factory=list)


class RepairHistoryEntry(BaseModel):
    round_index: int
    stage: str
    patch: ConfigPatch
    diff: dict[str, str]
    applied_at: datetime


class PipelineState(BaseModel):
    case: CaseData
    intents: list[IntentSpec] = Field(default_factory=list)
    topology_plan: TopologyPlan | None = None
    policy_plan: PolicyPlan = Field(default_factory=PolicyPlan)
    configs: dict[str, str] = Field(default_factory=dict)
    stage: Literal["syntax", "local", "global", "done"] = "syntax"
    rounds: int = 0
    issues: list[Diagnostic] = Field(default_factory=list)
    repair_history: list[RepairHistoryEntry] = Field(default_factory=list)
    repair_memory: RepairMemory = Field(default_factory=RepairMemory)
    strategy_decisions: list[StrategyDecisionLog] = Field(default_factory=list)
    syntax_rewrite_rounds: list[SyntaxRewriteRound] = Field(default_factory=list)
    batfish_snapshot_context: BatfishSnapshotContext | None = None
    batfish_fact_bundle: BatfishFactBundle | None = None
    batfish_question_rows: dict[str, list[dict]] = Field(default_factory=dict)
    batfish_tool_calls: list[dict] = Field(default_factory=list)
    global_investigation_history: dict[str, dict] = Field(default_factory=dict)
