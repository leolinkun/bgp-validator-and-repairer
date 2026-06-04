from __future__ import annotations

import sys
import unittest
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[2]
SRC_ROOT = PROJECT_ROOT / "src"
if str(SRC_ROOT) not in sys.path:
    sys.path.insert(0, str(SRC_ROOT))

from bgp_validator.models import Diagnostic, DiagnosticScope, RepairIntent
from bgp_validator.repair_strategy import RepairStrategySelector


def make_issue(code: str, *, strategy: str = "llm") -> Diagnostic:
    return Diagnostic(
        diagnostic_id=f"issue-{code}",
        stage_detected="local" if code.startswith("local.") else "global",
        code=code,
        scope=DiagnosticScope(node="R1"),
        message="issue",
        repair_intent=RepairIntent(strategy=strategy),
    )


class RepairStrategySelectorTests(unittest.TestCase):
    def test_table_codes_hit_expected_strategy(self):
        cases = {
            "local.interface.ip_mismatch": "deterministic",
            "local.bgp.asn.local_mismatch": "deterministic",
            "local.bgp.asn.remote_mismatch": "deterministic",
            "local.bgp.neighbor.missing": "hybrid",
            "local.bgp.session.peer_unresolved": "hybrid",
            "local.bgp.session.incompatible": "hybrid",
            "local.bgp.session.not_established": "hybrid",
            "syntax.named_structure.undefined_reference": "deterministic",
            "global.bgp.origination.missing": "deterministic",
            "global.policy.attachment.missing": "hybrid",
            "global.policy.attachment.mismatch": "llm",
            "global.policy.semantics.attribute_not_met": "llm",
            "global.policy.outcome.path_hop_not_met": "exploratory",
            "global.policy.plan.conflict": "manual_only",
            "internal.pipeline_error": "manual_only",
        }
        selector = RepairStrategySelector()

        for code, expected in cases.items():
            with self.subTest(code=code):
                self.assertEqual(selector.decide(make_issue(code)).strategy, expected)

    def test_manual_only_repair_intent_wins_over_table(self):
        issue = make_issue("local.bgp.asn.remote_mismatch", strategy="manual_only")

        decision = RepairStrategySelector().decide(issue)

        self.assertEqual(decision.strategy, "manual_only")
        self.assertEqual(decision.rule_name, "repair_intent.manual_only")

    def test_undefined_bgp_peer_reference_uses_hybrid_strategy(self):
        issue = Diagnostic(
            diagnostic_id="undefined-peer",
            stage_detected="local",
            code="syntax.named_structure.undefined_reference",
            scope=DiagnosticScope(node="R1"),
            evidence={
                "normalized_row": {
                    "structure_type": "undeclared bgp peer",
                    "usage": "bgp neighbor without remote-as",
                }
            },
            message="undefined peer",
            repair_intent=RepairIntent(strategy="llm"),
        )

        decision = RepairStrategySelector().decide(issue)

        self.assertEqual(decision.strategy, "hybrid")
        self.assertEqual(decision.rule_name, "table:syntax.named_structure.undefined_reference.bgp_peer")

    def test_property_specific_repair_intent_wins_for_export_and_isolation(self):
        export_issue = make_issue("global.policy.export_constraint.violated", strategy="deterministic")
        isolation_issue = make_issue("global.policy.isolation.violated", strategy="llm")
        isolation_det_issue = make_issue("global.policy.isolation.violated", strategy="deterministic")

        selector = RepairStrategySelector()

        # Verifier-provided "deterministic" maps to "hybrid" so the LLM gets a fallback
        # when the deny-filter builder cannot cleanly fix existing-but-broken filters.
        self.assertEqual(selector.decide(export_issue).strategy, "hybrid")
        self.assertEqual(selector.decide(export_issue).rule_name, "repair_intent.property_specific")
        self.assertEqual(selector.decide(isolation_det_issue).strategy, "hybrid")
        # Verifier-provided "llm" passes through unchanged.
        self.assertEqual(selector.decide(isolation_issue).strategy, "llm")

    def test_property_specific_llm_intent_wins_for_phase7a_properties(self):
        no_transit_issue = make_issue("global.policy.no_transit.violated", strategy="llm")
        aggregation_issue = make_issue("global.policy.route_aggregation.violated", strategy="llm")
        community_issue = make_issue("global.policy.community_tagging.violated", strategy="llm")
        prepend_issue = make_issue("global.policy.as_path_prepend.violated", strategy="llm")
        path_issue = make_issue("global.policy.path_preference.violated", strategy="llm")

        selector = RepairStrategySelector()

        self.assertEqual(selector.decide(no_transit_issue).strategy, "llm")
        self.assertEqual(selector.decide(no_transit_issue).rule_name, "repair_intent.property_specific")
        self.assertEqual(selector.decide(aggregation_issue).strategy, "llm")
        self.assertEqual(selector.decide(community_issue).strategy, "llm")
        self.assertEqual(selector.decide(prepend_issue).strategy, "llm")
        self.assertEqual(selector.decide(path_issue).strategy, "llm")

    def test_disable_deterministic_demotes_export_isolation_hybrid_to_llm(self):
        export_issue = make_issue("global.policy.export_constraint.violated", strategy="deterministic")
        isolation_issue = make_issue("global.policy.isolation.violated", strategy="deterministic")

        selector = RepairStrategySelector(disable_deterministic=True)

        export_decision = selector.decide(export_issue)
        isolation_decision = selector.decide(isolation_issue)
        self.assertEqual(export_decision.strategy, "llm")
        self.assertTrue(export_decision.forced_by_ablation)
        self.assertEqual(isolation_decision.strategy, "llm")
        self.assertTrue(isolation_decision.forced_by_ablation)

    def test_property_specific_deterministic_intent_uses_hybrid_table_for_phase7a_properties(self):
        no_transit_issue = make_issue("global.policy.no_transit.violated", strategy="deterministic")
        aggregation_issue = make_issue("global.policy.route_aggregation.violated", strategy="deterministic")

        selector = RepairStrategySelector()

        self.assertEqual(selector.decide(no_transit_issue).strategy, "hybrid")
        self.assertEqual(selector.decide(aggregation_issue).strategy, "hybrid")

    def test_property_codes_have_hybrid_table_fallback(self):
        selector = RepairStrategySelector()

        self.assertEqual(selector._table["global.policy.export_constraint.violated"][0], "hybrid")
        self.assertEqual(selector._table["global.policy.isolation.violated"][0], "hybrid")
        self.assertEqual(selector._table["global.policy.no_transit.violated"][0], "hybrid")
        self.assertEqual(selector._table["global.policy.route_aggregation.violated"][0], "hybrid")
        self.assertEqual(selector._table["global.policy.community_tagging.violated"][0], "hybrid")
        self.assertEqual(selector._table["global.policy.as_path_prepend.violated"][0], "hybrid")
        self.assertEqual(selector._table["global.policy.med_manipulation.violated"][0], "hybrid")
        self.assertEqual(selector._table["global.policy.local_preference.violated"][0], "hybrid")
        self.assertEqual(selector._table["global.policy.path_preference.violated"][0], "llm")

    def test_unknown_code_falls_back_to_exploratory(self):
        issue = Diagnostic.model_construct(
            diagnostic_id="unknown",
            stage_detected="global",
            code="global.future.issue",
            severity="error",
            source="rule_fallback",
            question_name="",
            scope=DiagnosticScope(node="R1"),
            evidence={},
            message="future",
            repair_intent=RepairIntent(strategy="llm"),
        )

        decision = RepairStrategySelector().decide(issue)

        self.assertEqual(decision.strategy, "exploratory")
        self.assertFalse(issue.repair_intent.exploratory)
        self.assertEqual(issue.repair_intent.strategy, "llm")

    def test_disable_deterministic_forces_llm_without_changing_repair_intent(self):
        issue = make_issue("local.bgp.asn.remote_mismatch", strategy="deterministic")

        decision = RepairStrategySelector(disable_deterministic=True).decide(issue)

        self.assertEqual(decision.strategy, "llm")
        self.assertTrue(decision.forced_by_ablation)
        self.assertEqual(issue.repair_intent.strategy, "deterministic")

    def test_disable_strategy_selector_forces_llm_without_changing_repair_intent(self):
        issue = make_issue("global.policy.plan.conflict", strategy="manual_only")

        decision = RepairStrategySelector(disable_strategy_selector=True).decide(issue)

        self.assertEqual(decision.strategy, "llm")
        self.assertEqual(decision.rule_name, "ablation:strategy_selector_disabled")
        self.assertTrue(decision.forced_by_ablation)
        self.assertEqual(issue.repair_intent.strategy, "manual_only")

    def test_decide_batch_preserves_order(self):
        issues = [
            make_issue("local.bgp.asn.local_mismatch"),
            make_issue("global.policy.attachment.missing"),
            make_issue("global.policy.outcome.path_hop_not_met"),
        ]

        decisions = RepairStrategySelector().decide_batch(issues)

        self.assertEqual([decision.issue_id for decision in decisions], [issue.diagnostic_id for issue in issues])


if __name__ == "__main__":
    unittest.main()
