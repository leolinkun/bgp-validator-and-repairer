from __future__ import annotations

from typing import Any


def build_chat_model(provider: str, model: str, api_key: str) -> Any:
    provider = provider.upper()
    if not api_key:
        raise ValueError(f"missing_llm_credentials: API key required for provider {provider}")

    if provider == "OPENAI":
        try:
            from langchain_openai import ChatOpenAI
        except Exception as exc:
            raise ValueError("missing_provider_dependency: langchain-openai is required for OPENAI") from exc
        return ChatOpenAI(model=model or "gpt-4o-mini", api_key=api_key, temperature=0)

    if provider == "GOOGLE":
        try:
            from langchain_google_genai import ChatGoogleGenerativeAI
        except Exception as exc:
            raise ValueError("missing_provider_dependency: langchain-google-genai is required for GOOGLE") from exc
        return ChatGoogleGenerativeAI(
            model=model or "gemini-2.0-flash",
            google_api_key=api_key,
            temperature=0,
        )

    if provider == "DEEPSEEK":
        try:
            from langchain_openai import ChatOpenAI
        except Exception as exc:
            raise ValueError("missing_provider_dependency: langchain-openai is required for DEEPSEEK") from exc
        return ChatOpenAI(
            model=model or "deepseek-v4-flash",
            api_key=api_key,
            base_url="https://api.deepseek.com",
            temperature=0,
        )

    if provider == "MIMO":
        try:
            from langchain_openai import ChatOpenAI
        except Exception as exc:
            raise ValueError("missing_provider_dependency: langchain-openai is required for MIMO") from exc
        return ChatOpenAI(
            model=model or "mimo-v2.5",
            api_key=api_key,
            base_url="https://token-plan-cn.xiaomimimo.com/v1",
            temperature=0,
        )
    raise ValueError(f"unsupported_llm_provider: {provider}")
