from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

PROJECT_ROOT = Path(__file__).resolve().parents[2]
SRC_ROOT = PROJECT_ROOT / "src"
if str(SRC_ROOT) not in sys.path:
    sys.path.insert(0, str(SRC_ROOT))

from bgp_validator.config import AppConfig
from bgp_validator.pipeline import Pipeline
from tests.helpers.fakes import FakeTextLLM


class PipelineBootstrapTests(unittest.TestCase):
    def test_ensure_batfish_ready_is_idempotent(self):
        class StubVerifier:
            def probe_connection(self):
                return None

        with tempfile.TemporaryDirectory() as tmpdir:
            config = AppConfig(
                project_root=PROJECT_ROOT,
                runs_dir=Path(tmpdir) / "runs",
                llm_provider="OPENAI",
                llm_model="test-model",
                openai_api_key="test-key",
                google_api_key=None,
                deepseek_api_key=None,
                active_llm_api_key="test-key",
                max_repair_rounds=5,
                batfish_host="localhost",
                batfish_network="test-network",
            )
            verifier = StubVerifier()
            with patch("bgp_validator.pipeline.AppConfig.from_env", return_value=config), patch(
                "bgp_validator.pipeline.build_chat_model", return_value=FakeTextLLM(lambda prompt: "{}")
            ), patch("bgp_validator.pipeline.Pipeline._build_syntax_verifier", return_value=verifier), patch.object(
                verifier, "probe_connection"
            ) as probe:
                pipeline = Pipeline(PROJECT_ROOT)
                pipeline.ensure_batfish_ready()
                pipeline.ensure_batfish_ready()

        probe.assert_called_once_with()

    def test_pipeline_fails_fast_when_batfish_tools_mode_without_bind_tools(self):
        class StubVerifier:
            def probe_connection(self):
                return None

        with tempfile.TemporaryDirectory() as tmpdir:
            config = AppConfig(
                project_root=PROJECT_ROOT,
                runs_dir=Path(tmpdir) / "runs",
                llm_provider="OPENAI",
                llm_model="test-model",
                openai_api_key="test-key",
                google_api_key=None,
                deepseek_api_key=None,
                active_llm_api_key="test-key",
                max_repair_rounds=5,
                max_patch_retries=3,
                max_parse_retries=2,
                agent_mode="batfish_tools",
                batfish_host="localhost",
                batfish_network="test-network",
            )
            with patch("bgp_validator.pipeline.AppConfig.from_env", return_value=config), patch(
                "bgp_validator.pipeline.build_chat_model", return_value=FakeTextLLM(lambda prompt: "{}")
            ), patch("bgp_validator.pipeline.Pipeline._build_syntax_verifier", return_value=StubVerifier()):
                with self.assertRaisesRegex(ValueError, "llm_bind_tools_unavailable"):
                    Pipeline(PROJECT_ROOT)


if __name__ == "__main__":
    unittest.main()
