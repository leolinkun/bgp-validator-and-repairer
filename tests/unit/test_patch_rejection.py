from __future__ import annotations

import sys
import unittest
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[2]
SRC_ROOT = PROJECT_ROOT / "src"
if str(SRC_ROOT) not in sys.path:
    sys.path.insert(0, str(SRC_ROOT))

from bgp_validator.langchain.llm_adapter import LLMStructuredOutputError
from bgp_validator.langchain.runtime_factory import build_repair_runtime
from bgp_validator.models import CaseData, ConfigPatch, Diagnostic, DiagnosticScope, PatchOperation, PipelineState, RepairIntent, TopologyPlan
from bgp_validator.repair_strategy import RepairStrategySelector
from bgp_validator.verifiers.batfish_syntax import BatfishSyntaxVerifier
from tests.helpers.batfish import FakeBatfishBackend


class NoopVerifier:
    def verify(self, *args, **kwargs):
        return []


class RaisingPatchPlanner:
    def plan_with_runtime(self, context, tracing, patch_support):
        raise LLMStructuredOutputError(
            schema_name="ConfigPatch",
            attempts=[{"attempt": "1", "response_excerpt": "{bad", "error": "invalid"}],
        )


def make_state() -> PipelineState:
    case = CaseData(case_name="case", case_dir="", intent_text="", topology={})
    return PipelineState(
        case=case,
        topology_plan=TopologyPlan(devices=["R1"], interfaces={}, as_map={"R1": 65001}, bgp_neighbors={}, advertised_networks={}),
        configs={"R1": "hostname R1\nrouter bgp 65111\n"},
        stage="local",
    )


def make_issue(code: str = "local.bgp.asn.local_mismatch", node: str = "R1") -> Diagnostic:
    return Diagnostic(
        diagnostic_id=f"{code}-{node}",
        stage_detected="local",
        code=code,
        scope=DiagnosticScope(node=node),
        message=code,
        repair_intent=RepairIntent(strategy="llm"),
    )


class PatchRejectionTests(unittest.TestCase):
    def build_runtime(self, state: PipelineState, patch_planner=None):
        return build_repair_runtime(
            state=state,
            syntax_verifier=BatfishSyntaxVerifier(backend=FakeBatfishBackend()),
            local_verifier=NoopVerifier(),
            global_verifier=NoopVerifier(),
            patch_planner=patch_planner,
        )

    def test_applier_rejects_unknown_target_with_structured_reason(self):
        state = make_state()
        runtime = self.build_runtime(state)
        runtime.context.last_patch = ConfigPatch(
            target_nodes=["missing"],
            target_section="bgp",
            matched_issue_ids=["x"],
            operations=[PatchOperation(op_type="replace_line", search="a", replacement="b")],
            rationale="bad node",
            source_tool="test",
        )

        result = runtime.patching.apply_patch()

        self.assertFalse(result["applied"])
        self.assertEqual(result["rejection"]["reason_code"], "validator.target_node_unknown")
        self.assertEqual(runtime.context.last_rejection.reason_code, "validator.target_node_unknown")

    def test_applier_rejects_missing_search_with_structured_reason(self):
        state = make_state()
        runtime = self.build_runtime(state)
        runtime.context.last_patch = ConfigPatch(
            target_nodes=["R1"],
            target_section="bgp",
            matched_issue_ids=["x"],
            operations=[PatchOperation(op_type="replace_line", search="not present", replacement="b")],
            rationale="bad search",
            source_tool="test",
        )

        result = runtime.patching.apply_patch()

        self.assertFalse(result["applied"])
        self.assertEqual(result["rejection"]["reason_code"], "applier.search_not_found")
        self.assertEqual(result["rejection"]["offending_op_index"], 0)

    def test_deterministic_skip_records_reason(self):
        state = make_state()
        state.issues = [make_issue(code="local.bgp.neighbor.missing")]
        runtime = self.build_runtime(state)

        patch = runtime.deterministic_builder.build_patch()

        self.assertIsNone(patch)
        self.assertEqual(runtime.context.last_deterministic_skip.reason_code, "deterministic.unsupported_issue")
        self.assertEqual(len(state.repair_memory.deterministic_skipped), 1)
        self.assertEqual(state.repair_memory.deterministic_skipped[0].reason_code, "deterministic.unsupported_issue")

    def test_llm_parse_error_becomes_rejection(self):
        state = make_state()
        state.issues = [make_issue(code="local.bgp.neighbor.missing")]
        runtime = self.build_runtime(state, patch_planner=RaisingPatchPlanner())
        runtime.context.strategy_selector = RepairStrategySelector(disable_deterministic=True)

        patch = runtime.patching.generate_patch()

        self.assertEqual(patch, {})
        self.assertEqual(runtime.context.last_rejection.reason_code, "llm.parse_error")


if __name__ == "__main__":
    unittest.main()
