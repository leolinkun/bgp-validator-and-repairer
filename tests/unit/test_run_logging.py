from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[2]
SRC_ROOT = PROJECT_ROOT / "src"
if str(SRC_ROOT) not in sys.path:
    sys.path.insert(0, str(SRC_ROOT))

from bgp_validator.models import Diagnostic, DiagnosticScope, RunReport, SyntaxRewriteRound
from bgp_validator.run_logging import RunLogger, build_eval_summary, format_run_summary


def make_issue(diagnostic_id: str, stage_detected: str, code: str, node: str, message: str) -> Diagnostic:
    return Diagnostic(
        diagnostic_id=diagnostic_id,
        stage_detected=stage_detected,
        code=code,
        scope=DiagnosticScope(node=node),
        message=message,
    )


def make_warning(diagnostic_id: str, stage_detected: str, code: str, node: str, message: str) -> Diagnostic:
    issue = make_issue(diagnostic_id, stage_detected, code, node, message)
    issue.severity = "warning"
    return issue


class RunLoggingTests(unittest.TestCase):
    def test_run_logger_writes_run_and_error_logs(self):
        with tempfile.TemporaryDirectory() as tmp_dir:
            run_dir = Path(tmp_dir) / "case01-1"
            logger = RunLogger(run_dir, "case01-1", "case01")
            logger.event("case_loaded", case_name="case01")
            logger.error_event("run_failed", status="no_patch")

            run_log = run_dir / "run.log"
            error_log = run_dir / "error.log"
            self.assertTrue(run_log.exists())
            self.assertTrue(error_log.exists())
            self.assertIn("case_loaded", run_log.read_text(encoding="utf-8"))
            self.assertIn("run_failed", error_log.read_text(encoding="utf-8"))

    def test_format_run_summary_for_failure_includes_guidance(self):
        report = RunReport(
            case_name="case01",
            status="no_patch",
            rounds=2,
            syntax_passed=True,
            local_passed=False,
            global_passed=False,
            issues=[
                make_issue("local-1", "local", "local.bgp.neighbor.missing", "R2", "neighbor missing on R2")
            ],
            duration_seconds=1.0,
        )

        summary = format_run_summary(report, Path("/tmp/case01-1"))
        self.assertIn("Failed stage: local", summary)
        self.assertIn("Top reason: neighbor missing on R2", summary)
        self.assertIn("error.log", summary)

    def test_format_run_summary_prefers_error_over_warning(self):
        report = RunReport(
            case_name="case01",
            status="manual_only_repair_required",
            rounds=2,
            syntax_passed=True,
            local_passed=False,
            global_passed=False,
            issues=[
                make_warning("warn-1", "local", "syntax.named_structure.unused_definition", "R1", "unused route-map"),
                make_issue("err-1", "local", "local.bgp.session.not_established", "R2", "BGP session status NOT_ESTABLISHED"),
            ],
            duration_seconds=1.0,
        )

        summary = format_run_summary(report, Path("/tmp/case01-1"))

        self.assertIn("Failed stage: local", summary)
        self.assertIn("Top reason: BGP session status NOT_ESTABLISHED", summary)
        self.assertNotIn("Top reason: unused route-map", summary)

    def test_format_run_summary_mentions_latest_syntax_rewrite_round(self):
        report = RunReport(
            case_name="case01",
            status="syntax_rewrite_applied",
            rounds=1,
            syntax_passed=False,
            local_passed=False,
            global_passed=False,
            issues=[
                make_issue("syntax-1", "syntax", "syntax.parse_error", "R1", "lines=10")
            ],
            syntax_rewrite_rounds=[
                SyntaxRewriteRound(
                    round_index=1,
                    issue_count=1,
                    rewritten_nodes=["R1"],
                    trigger_reasons_by_node={"R1": ["parse_error"]},
                    status="applied",
                )
            ],
            duration_seconds=1.0,
        )

        summary = format_run_summary(report, Path("/tmp/case01-1"))
        self.assertIn("Last syntax rewrite: round 1 nodes=R1", summary)

    def test_format_run_summary_mentions_latest_syntax_rewrite_failure_reason(self):
        report = RunReport(
            case_name="case01",
            status="syntax_rewriter_unavailable",
            rounds=1,
            syntax_passed=False,
            local_passed=False,
            global_passed=False,
            issues=[],
            syntax_rewrite_rounds=[
                SyntaxRewriteRound(
                    round_index=1,
                    issue_count=1,
                    rewritten_nodes=[],
                    trigger_reasons_by_node={"R1": ["parse_error"]},
                    status="failed",
                    failure_reason="syntax_rewriter_unavailable",
                )
            ],
            duration_seconds=1.0,
        )

        summary = format_run_summary(report, Path("/tmp/case01-1"))
        self.assertIn("reason=syntax_rewriter_unavailable", summary)

    def test_build_eval_summary_returns_human_and_machine_outputs(self):
        success_report = RunReport(
            case_name="case01",
            status="success",
            rounds=1,
            syntax_passed=True,
            local_passed=True,
            global_passed=True,
            issues=[],
            duration_seconds=1.0,
        )
        failed_report = RunReport(
            case_name="case02",
            status="no_patch",
            rounds=2,
            syntax_passed=True,
            local_passed=False,
            global_passed=False,
            issues=[
                make_issue("local-2", "local", "global.bgp.origination.missing", "R3", "network statement missing")
            ],
            duration_seconds=1.0,
        )

        payload, text = build_eval_summary(
            [
                {
                    "case": "case01",
                    "run_dir": "/tmp/run1",
                    "status": "success",
                    "rounds": 1,
                    "report": success_report,
                },
                {
                    "case": "case02",
                    "run_dir": "/tmp/run2",
                    "status": "no_patch",
                    "rounds": 2,
                    "report": failed_report,
                },
            ],
            Path("/tmp/eval-1"),
        )

        self.assertEqual(payload["total_cases"], 2)
        self.assertEqual(payload["failure_count"], 1)
        self.assertIn("Eval summary: 2 cases", text)
        self.assertIn("case02: no_patch (local)", text)


if __name__ == "__main__":
    unittest.main()
