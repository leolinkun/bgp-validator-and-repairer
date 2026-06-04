from __future__ import annotations

import os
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
from bgp_validator.langchain.llm_factory import build_chat_model


class LLMConfigTests(unittest.TestCase):
    def test_app_config_loads_dotenv_when_env_file_exists(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            Path(temp_dir, ".env").write_text("BGP_VALIDATOR_OPENAI_API_KEY=from-dotenv\n", encoding="utf-8")
            with patch.dict(os.environ, {}, clear=True):
                with patch("bgp_validator.config.load_dotenv", return_value=True) as load_dotenv:
                    with self.assertRaisesRegex(ValueError, "missing_llm_credentials"):
                        AppConfig.from_env(temp_dir)
        load_dotenv.assert_called_once_with(Path(temp_dir) / ".env")

    def test_app_config_requires_at_least_one_key(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            with patch.dict(os.environ, {}, clear=True):
                with self.assertRaisesRegex(ValueError, "missing_llm_credentials"):
                    AppConfig.from_env(temp_dir)

    def test_app_config_auto_selects_openai_first(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            with patch.dict(
                os.environ,
                {
                    "BGP_VALIDATOR_OPENAI_API_KEY": "sk-openai",
                    "BGP_VALIDATOR_GOOGLE_API_KEY": "google-key",
                },
                clear=True,
            ):
                config = AppConfig.from_env(temp_dir)
        self.assertEqual(config.llm_provider, "OPENAI")
        self.assertEqual(config.openai_api_key, "sk-openai")

    def test_app_config_honors_provider_override(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            with patch.dict(
                os.environ,
                {
                    "BGP_VALIDATOR_LLM_PROVIDER": "GOOGLE",
                    "BGP_VALIDATOR_OPENAI_API_KEY": "sk-openai",
                    "BGP_VALIDATOR_GOOGLE_API_KEY": "google-key",
                },
                clear=True,
            ):
                config = AppConfig.from_env(temp_dir)
        self.assertEqual(config.llm_provider, "GOOGLE")
        self.assertEqual(config.google_api_key, "google-key")

    def test_app_config_rejects_provider_override_without_matching_key(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            with patch.dict(
                os.environ,
                {
                    "BGP_VALIDATOR_LLM_PROVIDER": "DEEPSEEK",
                    "BGP_VALIDATOR_OPENAI_API_KEY": "sk-openai",
                },
                clear=True,
            ):
                with self.assertRaisesRegex(ValueError, "provider_key_mismatch"):
                    AppConfig.from_env(temp_dir)

    def test_build_chat_model_rejects_unsupported_provider(self):
        with self.assertRaisesRegex(ValueError, "unsupported_llm_provider"):
            build_chat_model(provider="bogus", model="", api_key="x")

    def test_app_config_loads_ablation_switches_and_runs_dir(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            with patch.dict(
                os.environ,
                {
                    "BGP_VALIDATOR_OPENAI_API_KEY": "sk-openai",
                    "BGP_VALIDATOR_DISABLE_FEEDBACK": "true",
                    "BGP_VALIDATOR_DISABLE_DETERMINISTIC": "1",
                    "BGP_VALIDATOR_DISABLE_MULTI_PATCH": "yes",
                    "BGP_VALIDATOR_DISABLE_STRATEGY_SELECTOR": "true",
                    "BGP_VALIDATOR_MAX_PARSE_RETRIES": "4",
                    "BGP_VALIDATOR_AGENT_MODE": "batfish_tools",
                    "BGP_VALIDATOR_ABLATION_LABEL": "no_feedback",
                    "BGP_VALIDATOR_RUNS_DIR": "runs/custom",
                },
                clear=True,
            ):
                config = AppConfig.from_env(temp_dir)

        self.assertTrue(config.disable_feedback)
        self.assertTrue(config.disable_deterministic)
        self.assertTrue(config.disable_multi_patch)
        self.assertTrue(config.disable_strategy_selector)
        self.assertEqual(config.max_parse_retries, 4)
        self.assertEqual(config.agent_mode, "batfish_tools")
        self.assertEqual(config.ablation_label, "no_feedback")
        self.assertEqual(config.runs_dir, Path(temp_dir).resolve() / "runs" / "custom")


if __name__ == "__main__":
    unittest.main()
