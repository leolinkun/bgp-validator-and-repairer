from __future__ import annotations

import contextlib
import io
import os
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

PROJECT_ROOT = Path(__file__).resolve().parents[2]
SIMPLE_CASE = PROJECT_ROOT / "tests" / "fixtures" / "simple_case"
SRC_ROOT = PROJECT_ROOT / "src"
if str(SRC_ROOT) not in sys.path:
    sys.path.insert(0, str(SRC_ROOT))

from bgp_validator import cli
from bgp_validator.models import BatfishSnapshotContext
from bgp_validator.verifiers.batfish_syntax import BatfishConnectionError
from bgp_validator.verifiers.batfish_syntax import BatfishSyntaxVerifier
from tests.helpers.fakes import FakeTextLLM


def build_cli_llm():
    return FakeTextLLM(
        lambda prompt: (
            '{"intents": [{"intent_id": "intent-1", "intent_type": "bgp_path_preference", '
            '"sources": ["R1"], "destinations": ["R4"], "preferred_paths": [["R1", "R2", "R4"]], '
            '"disfavored_paths": [["R1", "R3", "R4"]], "required_reachability": ["R1->R4"]}]}'
        )
    )


class FakeCliBatfishBackend:
    def probe(self) -> None:
        return None

    def init_snapshot(self, snapshot_dir: Path, snapshot_name: str) -> BatfishSnapshotContext:
        return BatfishSnapshotContext(
            network_name="test-network",
            snapshot_name=snapshot_name,
            snapshot_dir=str(snapshot_dir),
            initialized=True,
            available_questions=[
                "fileParseStatus",
                "parseWarning",
                "undefinedReferences",
                "referencedStructures",
                "definedStructures",
                "unusedStructures",
                "nodeProperties",
                "interfaceProperties",
                "bgpProcessConfiguration",
                "bgpPeerConfiguration",
                "bgpSessionCompatibility",
                "bgpSessionStatus",
                "bgpRib",
                "routes",
            ],
        )

    def query_rows(self, snapshot_context: BatfishSnapshotContext, question_name: str, **kwargs):
        if question_name in {"bgpRib", "routes"}:
            return [
                {
                    "Node": "R1",
                    "Network": "172.16.4.0/24",
                    "Next_Hop_IP": "10.0.12.2",
                    "Protocol": "bgp",
                    "Local_Pref": 200,
                    "Metric": 0,
                    "Best": True,
                },
                {
                    "Node": "R2",
                    "Network": "172.16.4.0/24",
                    "Next_Hop_IP": "10.0.24.2",
                    "Protocol": "bgp",
                    "Local_Pref": 100,
                    "Metric": 0,
                    "Best": True,
                },
            ]
        return []


def build_cli_syntax_verifier():
    return BatfishSyntaxVerifier(backend=FakeCliBatfishBackend())


class CliE2ETests(unittest.TestCase):
    def test_cmd_run_creates_run_artifacts_and_human_summary(self):
        runs_root = PROJECT_ROOT / "runs"
        before = set(path.name for path in runs_root.iterdir()) if runs_root.exists() else set()
        stdout = io.StringIO()
        with patch.dict(os.environ, {"BGP_VALIDATOR_OPENAI_API_KEY": "test-key"}, clear=True):
            with patch("bgp_validator.pipeline.build_chat_model", return_value=build_cli_llm()):
                with patch("bgp_validator.config.load_dotenv", return_value=False):
                    with patch("bgp_validator.pipeline.Pipeline._build_syntax_verifier", return_value=build_cli_syntax_verifier()):
                        with contextlib.redirect_stdout(stdout):
                            rc = cli.cmd_run(str(SIMPLE_CASE))
        after = set(path.name for path in runs_root.iterdir())
        created = sorted(after - before)
        self.assertEqual(rc, 0)
        self.assertTrue(created)
        latest = runs_root / created[-1]
        output = stdout.getvalue()
        self.assertIn("Case: simple_case", output)
        self.assertIn("Status: success", output)
        self.assertIn("Run dir:", output)
        self.assertTrue((latest / "stage_summary.json").exists())
        self.assertTrue((latest / "final_report.md").exists())
        self.assertTrue((latest / "run.log").exists())
        self.assertTrue((latest / "console_summary.txt").exists())

    def test_main_fails_fast_without_llm_credentials(self):
        stderr = io.StringIO()
        with patch.dict(os.environ, {}, clear=True):
            with patch.object(sys, "argv", ["bgp_validator.cli", "run", "--case", str(SIMPLE_CASE)]):
                with patch("bgp_validator.config.load_dotenv", return_value=False):
                    with contextlib.redirect_stderr(stderr):
                        rc = cli.main()
        self.assertEqual(rc, 1)
        self.assertIn("missing_llm_credentials", stderr.getvalue())

    def test_main_fails_fast_when_batfish_unreachable(self):
        stderr = io.StringIO()
        with patch.dict(os.environ, {"BGP_VALIDATOR_OPENAI_API_KEY": "test-key"}, clear=True):
            with patch.object(sys, "argv", ["bgp_validator.cli", "run", "--case", str(SIMPLE_CASE)]):
                with patch("bgp_validator.config.load_dotenv", return_value=False):
                    with patch("bgp_validator.pipeline.build_chat_model", return_value=build_cli_llm()):
                        with patch(
                            "bgp_validator.pipeline.Pipeline.ensure_batfish_ready",
                            side_effect=BatfishConnectionError("batfish_unreachable: connect failed"),
                        ):
                            with contextlib.redirect_stderr(stderr):
                                rc = cli.main()
        self.assertEqual(rc, 1)
        self.assertIn("batfish_unreachable", stderr.getvalue())


if __name__ == "__main__":
    unittest.main()
