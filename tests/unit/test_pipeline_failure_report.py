from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from pybatfish.datamodel.primitives import FileLines

PROJECT_ROOT = Path(__file__).resolve().parents[2]
SIMPLE_CASE = PROJECT_ROOT / "tests" / "fixtures" / "simple_case"
SRC_ROOT = PROJECT_ROOT / "src"
if str(SRC_ROOT) not in sys.path:
    sys.path.insert(0, str(SRC_ROOT))

from bgp_validator.config import AppConfig
from bgp_validator.pipeline import Pipeline
from tests.helpers.batfish import FakeBatfishBackend
from tests.helpers.fakes import FakeTextResponse


class FailingSecondInvokeLLM:
    def __init__(self):
        self.calls = 0

    def invoke(self, prompt: str):
        self.calls += 1
        if self.calls == 1:
            return FakeTextResponse(
                '{"intents": [{"intent_id": "intent-1", "intent_type": "bgp_path_preference", '
                '"sources": ["R1"], "destinations": ["R4"], "preferred_paths": [["R1", "R2", "R4"]], '
                '"disfavored_paths": [["R1", "R3", "R4"]], "required_reachability": ["R1->R4"]}]}'
            )
        raise RuntimeError("planner exploded")


class PipelineFailureReportTests(unittest.TestCase):
    def test_run_case_preserves_progress_when_local_stage_raises(self):
        case = SIMPLE_CASE
        configs = sorted((case / "configs").glob("*.cfg"))
        backend = FakeBatfishBackend(
            rows_by_question={
                "fileParseStatus": [
                    {"File_Name": f"configs/{path.name}", "Status": "PASSED", "Details": ""}
                    for path in configs
                ],
                "parseWarning": [],
                "undefinedReferences": [
                    {
                        "File_Name": "configs/R1.cfg",
                        "Struct_Type": "policy-statement",
                        "Ref_Name": "MISSING_RM",
                        "Context": "unsupported policy reference",
                        "Lines": FileLines(filename="configs/R1.cfg", lines=[27]),
                    }
                ],
                "referencedStructures": [],
                "definedStructures": [],
                "unusedStructures": [],
                "nodeProperties": [],
                "interfaceProperties": [],
                "bgpProcessConfiguration": [],
                "bgpPeerConfiguration": [],
                "bgpSessionCompatibility": [],
                "bgpSessionStatus": [],
                "bgpRib": [],
                "routes": [],
            }
        )

        with tempfile.TemporaryDirectory() as tmpdir:
            config = AppConfig(
                project_root=PROJECT_ROOT,
                runs_dir=Path(tmpdir) / "runs",
                llm_provider="OPENAI",
                llm_model="test-model",
                openai_api_key="test-key",
                google_api_key=None,
                deepseek_api_key=None,
                mimo_api_key=None,
                active_llm_api_key="test-key",
                max_repair_rounds=5,
                batfish_host="localhost",
                batfish_network="test-network",
                disable_deterministic=True,
            )
            with patch("bgp_validator.pipeline.AppConfig.from_env", return_value=config), patch(
                "bgp_validator.pipeline.build_chat_model", return_value=FailingSecondInvokeLLM()
            ):
                pipeline = Pipeline(PROJECT_ROOT, batfish_backend=backend)
                report, run_dir = pipeline.run_case(case)
                summary = (Path(run_dir) / "stage_summary.json").read_text(encoding="utf-8")

        self.assertEqual(report.status, "internal_error")
        self.assertTrue(report.syntax_passed)
        self.assertFalse(report.local_passed)
        self.assertEqual(report.rounds, 2)
        self.assertGreater(report.duration_seconds, 0.0)
        self.assertEqual(report.issues[0].code, "syntax.named_structure.undefined_reference")
        self.assertEqual(report.issues[0].scope.node, "R1")
        self.assertCountEqual(
            backend.deleted_snapshots,
            [item["snapshot_name"] for item in backend.init_log],
        )
        self.assertIn('"syntax_passed": true', summary)
        self.assertIn('"status": "internal_error"', summary)
        self.assertIn('"agent_mode": "standard"', summary)


if __name__ == "__main__":
    unittest.main()
