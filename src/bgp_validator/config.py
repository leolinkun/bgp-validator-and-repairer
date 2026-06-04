from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

try:
    from dotenv import load_dotenv
except ImportError:  # pragma: no cover - optional dependency
    def load_dotenv(*args, **kwargs):
        return False


@dataclass(slots=True)
class AppConfig:
    project_root: Path
    runs_dir: Path
    llm_provider: str
    llm_model: str
    openai_api_key: str | None
    google_api_key: str | None
    deepseek_api_key: str | None
    active_llm_api_key: str
    max_repair_rounds: int
    batfish_host: str
    batfish_network: str
    mimo_api_key: str | None = None
    max_patch_retries: int = 3
    max_parse_retries: int = 2
    agent_mode: str = "standard"
    disable_feedback: bool = False
    disable_deterministic: bool = False
    disable_multi_patch: bool = False
    disable_strategy_selector: bool = False
    keep_batfish_snapshots: bool = False
    ablation_label: str = "baseline"
    langsmith_api_key: str | None = None
    langsmith_project: str = "bgp-validator"
    langsmith_enabled: bool = False

    @classmethod
    def from_env(cls, project_root: str | Path) -> "AppConfig":
        raw_root = Path(project_root)
        env_file = raw_root / ".env"
        if env_file.exists():
            load_dotenv(env_file)
        root = raw_root.resolve()
        provider_override = os.getenv("BGP_VALIDATOR_LLM_PROVIDER", "").upper().strip()
        openai_api_key = os.getenv("BGP_VALIDATOR_OPENAI_API_KEY")
        google_api_key = os.getenv("BGP_VALIDATOR_GOOGLE_API_KEY")
        deepseek_api_key = os.getenv("BGP_VALIDATOR_DEEPSEEK_API_KEY")
        mimo_api_key = os.getenv("BGP_VALIDATOR_MIMO_API_KEY")
        llm_provider, active_llm_api_key = resolve_llm_credentials(
            provider_override=provider_override,
            openai_api_key=openai_api_key,
            google_api_key=google_api_key,
            deepseek_api_key=deepseek_api_key,
            mimo_api_key=mimo_api_key,
        )
        langsmith_api_key = os.getenv("BGP_VALIDATOR_LANGSMITH_API_KEY")
        langsmith_project = os.getenv("BGP_VALIDATOR_LANGSMITH_PROJECT", "bgp-validator")
        langsmith_enabled = os.getenv("BGP_VALIDATOR_LANGSMITH_ENABLED", "false").strip().lower() in {"1", "true", "yes", "on"}
        runs_dir = Path(os.getenv("BGP_VALIDATOR_RUNS_DIR", str(root / "runs"))).expanduser()
        if not runs_dir.is_absolute():
            runs_dir = root / runs_dir
        return cls(
            project_root=root,
            runs_dir=runs_dir,
            llm_provider=llm_provider,
            llm_model=os.getenv("BGP_VALIDATOR_LLM_MODEL", ""),
            openai_api_key=openai_api_key,
            google_api_key=google_api_key,
            deepseek_api_key=deepseek_api_key,
            mimo_api_key=mimo_api_key,
            active_llm_api_key=active_llm_api_key,
            max_repair_rounds=int(os.getenv("BGP_VALIDATOR_MAX_REPAIR_ROUNDS", "10")),
            max_patch_retries=int(os.getenv("BGP_VALIDATOR_MAX_PATCH_RETRIES", "3")),
            max_parse_retries=int(os.getenv("BGP_VALIDATOR_MAX_PARSE_RETRIES", "2")),
            agent_mode=_env_str("BGP_VALIDATOR_AGENT_MODE", "standard"),
            batfish_host=os.getenv("BGP_VALIDATOR_BATFISH_HOST", "localhost"),
            batfish_network=os.getenv("BGP_VALIDATOR_BATFISH_NETWORK", "langchain-bgp-validator"),
            disable_feedback=_env_bool("BGP_VALIDATOR_DISABLE_FEEDBACK"),
            disable_deterministic=_env_bool("BGP_VALIDATOR_DISABLE_DETERMINISTIC"),
            disable_multi_patch=_env_bool("BGP_VALIDATOR_DISABLE_MULTI_PATCH"),
            disable_strategy_selector=_env_bool("BGP_VALIDATOR_DISABLE_STRATEGY_SELECTOR"),
            ablation_label=os.getenv("BGP_VALIDATOR_ABLATION_LABEL", "baseline").strip() or "baseline",
            langsmith_api_key=langsmith_api_key,
            langsmith_project=langsmith_project,
            langsmith_enabled=langsmith_enabled,
        )

    def ensure_runs_dir(self) -> Path:
        self.runs_dir.mkdir(parents=True, exist_ok=True)
        return self.runs_dir


def _env_bool(name: str) -> bool:
    return os.getenv(name, "").strip().lower() in {"1", "true", "yes", "on"}


def _env_str(name: str, default: str) -> str:
    value = os.getenv(name, "").strip().lower()
    return value or default


def resolve_llm_credentials(
    provider_override: str,
    openai_api_key: str | None,
    google_api_key: str | None,
    deepseek_api_key: str | None,
    mimo_api_key: str | None = None,
) -> tuple[str, str]:
    keys_by_provider = {
        "OPENAI": openai_api_key,
        "GOOGLE": google_api_key,
        "DEEPSEEK": deepseek_api_key,
        "MIMO": mimo_api_key,
    }
    supported_providers = tuple(keys_by_provider)
    if provider_override and provider_override not in keys_by_provider:
        raise ValueError(f"unsupported_llm_provider: {provider_override}")
    available = {provider: key for provider, key in keys_by_provider.items() if key}
    if not available:
        raise ValueError("missing_llm_credentials: configure at least one BGP_VALIDATOR_*_API_KEY")
    if provider_override:
        provider_key = keys_by_provider.get(provider_override)
        if not provider_key:
            raise ValueError(f"provider_key_mismatch: {provider_override} selected but matching API key is missing")
        return provider_override, provider_key
    for provider in supported_providers:
        provider_key = available.get(provider)
        if provider_key:
            return provider, provider_key
    raise ValueError("missing_llm_credentials: no usable LLM provider key found")
