from __future__ import annotations

import re
import json
from collections.abc import Callable
from typing import Any

from pydantic import BaseModel


def strip_code_fences(text: str) -> str:
    cleaned = text.strip()
    if cleaned.startswith("```"):
        cleaned = re.sub(r"^```[a-zA-Z0-9_-]*\n?", "", cleaned)
        cleaned = re.sub(r"\n?```$", "", cleaned)
    return cleaned.strip()


def _normalize_output(output: Any) -> str:
    content = getattr(output, "content", output)
    if isinstance(content, list):
        parts: list[str] = []
        for item in content:
            if isinstance(item, dict):
                parts.append(str(item.get("text", "")))
            else:
                parts.append(str(getattr(item, "text", item)))
        content = "\n".join(part for part in parts if part)
    return strip_code_fences(str(content))


def _truncate_text(text: str, limit: int = 500) -> str:
    if len(text) <= limit:
        return text
    return f"{text[:limit]}...(truncated)"


class LLMStructuredOutputError(ValueError):
    def __init__(self, schema_name: str, attempts: list[dict[str, str]]):
        self.schema_name = schema_name
        self.attempts = attempts
        summary = " | ".join(
            f"attempt {item['attempt']} response_excerpt={item['response_excerpt']!r} error={item['error']}"
            for item in attempts
        )
        super().__init__(f"llm_structured_output_error: {schema_name} validation failed; {summary}")


class LLMAdapter:
    def __init__(self, llm: Any):
        if llm is None:
            raise ValueError("llm_required: adapter requires an LLM")
        self.llm = llm

    def invoke_text(self, prompt: str) -> str:
        return _normalize_output(self.llm.invoke(prompt))

    def supports_bind_tools(self) -> bool:
        explicit = getattr(self.llm, "supports_bind_tools", None)
        if explicit is not None:
            return bool(explicit)
        return callable(getattr(self.llm, "bind_tools", None))

    def invoke_json(
        self,
        prompt: str,
        schema_name: str,
        field_spec: str,
        validator: Callable[[Any], Any],
    ) -> Any:
        parser, fixing_parser = self._build_structured_parsers(validator)
        attempts: list[dict[str, str]] = []
        retry_context = ""
        for attempt_index in range(2):
            response_text = self.invoke_text(
                self._build_json_prompt(
                    prompt,
                    schema_name,
                    field_spec,
                    retry_context,
                    parser.get_format_instructions() if parser is not None else "",
                )
            )
            try:
                if parser is not None:
                    return parser.parse(response_text)
                return validator(_parse_json_text(response_text))
            except Exception as exc:
                if attempt_index == 1 and fixing_parser is not None:
                    try:
                        return fixing_parser.parse(response_text)
                    except Exception as fix_exc:
                        exc = fix_exc
                attempts.append(
                    {
                        "attempt": str(attempt_index + 1),
                        "response_excerpt": _truncate_text(response_text),
                        "error": str(exc),
                    }
                )
                retry_context = (
                    "Previous response failed validation. "
                    f"Error: {exc}. Return valid JSON only, matching the required fields exactly."
                )
        raise LLMStructuredOutputError(schema_name=schema_name, attempts=attempts)

    def invoke_json_with_tools(
        self,
        prompt: str,
        schema_name: str,
        field_spec: str,
        validator: Callable[[Any], Any],
        tools: list[Any],
        max_tool_rounds: int = 4,
    ) -> Any:
        if not tools:
            return self.invoke_json(
                prompt=prompt,
                schema_name=schema_name,
                field_spec=field_spec,
                validator=validator,
            )
        binder = getattr(self.llm, "bind_tools", None)
        if not callable(binder):
            raise ValueError("llm_bind_tools_unavailable: model does not support bind_tools")
        bound_llm = binder(tools)
        parser, fixing_parser = self._build_structured_parsers(validator)
        attempts: list[dict[str, str]] = []
        retry_context = ""
        for attempt_index in range(2):
            messages: list[Any] = [self._system_or_human_message(
                self._build_json_prompt(
                    prompt,
                    schema_name,
                    field_spec,
                    retry_context,
                    parser.get_format_instructions() if parser is not None else "",
                )
            )]
            response_text = ""
            for _ in range(max_tool_rounds + 1):
                response = bound_llm.invoke(messages)
                tool_calls = list(getattr(response, "tool_calls", None) or [])
                if tool_calls:
                    messages.append(response)
                    for tool_call in tool_calls:
                        messages.append(self._invoke_bound_tool(tool_call, tools))
                    continue
                response_text = _normalize_output(response)
                break
            else:
                attempts.append(
                    {
                        "attempt": str(attempt_index + 1),
                        "response_excerpt": "tool loop exceeded",
                        "error": f"tool_call_limit_exceeded: max_tool_rounds={max_tool_rounds}",
                    }
                )
                retry_context = "Previous response exceeded the tool-call limit. Return final JSON directly."
                continue
            try:
                if parser is not None:
                    return parser.parse(response_text)
                return validator(_parse_json_text(response_text))
            except Exception as exc:
                if attempt_index == 1 and fixing_parser is not None:
                    try:
                        return fixing_parser.parse(response_text)
                    except Exception as fix_exc:
                        exc = fix_exc
                attempts.append(
                    {
                        "attempt": str(attempt_index + 1),
                        "response_excerpt": _truncate_text(response_text),
                        "error": str(exc),
                    }
                )
                retry_context = (
                    "Previous tool-assisted response failed validation. "
                    f"Error: {exc}. Return valid JSON only, matching the required fields exactly."
                )
        raise LLMStructuredOutputError(schema_name=schema_name, attempts=attempts)

    @staticmethod
    def _build_json_prompt(
        prompt: str,
        schema_name: str,
        field_spec: str,
        retry_context: str,
        format_instructions: str,
    ) -> str:
        parts = [
            prompt.strip(),
            "",
            f"Return JSON only for schema {schema_name}.",
            "Do not include markdown, code fences, prose, comments, or any extra text.",
            f"Required fields: {field_spec}",
        ]
        if format_instructions:
            parts.extend(["", "Format instructions:", format_instructions.strip()])
        if retry_context:
            parts.extend(["", retry_context])
        return "\n".join(parts).strip()

    def _build_structured_parsers(self, validator: Callable[[Any], Any]) -> tuple[Any, Any]:
        schema_cls = getattr(validator, "__self__", None)
        if not isinstance(schema_cls, type) or not issubclass(schema_cls, BaseModel):
            return None, None
        try:
            from langchain.output_parsers import OutputFixingParser, PydanticOutputParser
        except Exception:
            return None, None
        parser = PydanticOutputParser(pydantic_object=schema_cls)
        try:
            fixing_parser = OutputFixingParser.from_llm(parser=parser, llm=self.llm)
        except Exception:
            fixing_parser = None
        return parser, fixing_parser

    @staticmethod
    def _system_or_human_message(prompt: str):
        try:
            from langchain_core.messages import HumanMessage
        except Exception:  # pragma: no cover
            return prompt
        return HumanMessage(content=prompt)

    @staticmethod
    def _invoke_bound_tool(tool_call: dict[str, Any], tools: list[Any]):
        try:
            from langchain_core.messages import ToolMessage
        except Exception as exc:  # pragma: no cover
            raise ValueError("langchain_tools_unavailable: ToolMessage import failed") from exc
        tool_name = str(tool_call.get("name") or "")
        for tool in tools:
            if getattr(tool, "name", "") != tool_name:
                continue
            result = tool.invoke(tool_call.get("args") or {})
            return ToolMessage(
                content=_normalize_output(result if isinstance(result, str) else json.dumps(result, ensure_ascii=False)),
                tool_call_id=str(tool_call.get("id") or ""),
                name=tool_name,
            )
        return ToolMessage(
            content='{"ok": false, "error": "unknown_tool"}',
            tool_call_id=str(tool_call.get("id") or ""),
            name=tool_name or "unknown_tool",
        )


def _parse_json_text(text: str) -> Any:
    import json

    return json.loads(text)
