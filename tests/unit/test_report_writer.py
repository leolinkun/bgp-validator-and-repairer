from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[2]
SRC_ROOT = PROJECT_ROOT / "src"
if str(SRC_ROOT) not in sys.path:
    sys.path.insert(0, str(SRC_ROOT))

from bgp_validator.models import CaseData, PipelineState, RunReport
from bgp_validator.reporting.report_writer import ReportWriter


class ReportWriterTests(unittest.TestCase):
    def test_writer_emits_agent_mode_and_batfish_tool_calls(self):
        state = PipelineState(
            case=CaseData(case_name="case-1", case_dir=".", intent_text="", topology={}),
            configs={"R1": "hostname R1\n"},
        )
        state.batfish_tool_calls = [{"question_name": "routes", "ok": True, "rows": []}]
        report = RunReport(
            case_name="case-1",
            status="success",
            agent_mode="batfish_tools",
            rounds=1,
            syntax_passed=True,
            local_passed=True,
            global_passed=True,
            duration_seconds=0.1,
        )

        with tempfile.TemporaryDirectory() as tmpdir:
            run_dir = Path(tmpdir) / "run"
            ReportWriter().write(run_dir, state, report, [])
            tool_calls = json.loads((run_dir / "batfish_tool_calls.json").read_text(encoding="utf-8"))
            final_report = (run_dir / "final_report.md").read_text(encoding="utf-8")

        self.assertEqual(tool_calls[0]["question_name"], "routes")
        self.assertIn("- agent_mode: batfish_tools", final_report)


if __name__ == "__main__":
    unittest.main()
