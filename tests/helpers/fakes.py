from __future__ import annotations

import json
from collections.abc import Callable
from typing import Any

from bgp_validator.models import ConfigPatch


class FakeStructuredLLM:
    def __init__(self, payload_factory: Callable[[dict[str, Any]], dict[str, Any] | Any]):
        self.payload_factory = payload_factory

    def with_structured_output(self, schema):
        def runner(payload: dict[str, Any]):
            result = self.payload_factory(payload)
            if isinstance(result, schema):
                return result
            return schema.model_validate(result)

        return runner


class FakeTextResponse:
    def __init__(self, content: str):
        self.content = content


class FakeTextLLM:
    def __init__(self, responder: Callable[[str], str], *, supports_bind_tools: bool = False):
        self.responder = responder
        self.prompts: list[str] = []
        self.supports_bind_tools = supports_bind_tools
        self.bound_tools: list[Any] = []

    def invoke(self, prompt: str):
        self.prompts.append(str(prompt))
        if isinstance(prompt, list):
            content = self.responder(json.dumps([self._message_to_json(item) for item in prompt], ensure_ascii=False))
        else:
            content = self.responder(str(prompt))
        if isinstance(content, FakeToolCallingResponse):
            return content
        return FakeTextResponse(content)

    def invoke_text(self, prompt: str) -> str:
        self.prompts.append(prompt)
        return self.responder(prompt)

    def bind_tools(self, tools: list[Any]):
        if not self.supports_bind_tools:
            raise AttributeError("bind_tools unsupported")
        self.bound_tools = list(tools)
        return self

    @staticmethod
    def _message_to_json(message: Any) -> dict[str, Any]:
        payload: dict[str, Any] = {"type": message.__class__.__name__}
        content = getattr(message, "content", None)
        if content is not None:
            payload["content"] = content
        tool_calls = getattr(message, "tool_calls", None)
        if tool_calls is not None:
            payload["tool_calls"] = tool_calls
        name = getattr(message, "name", None)
        if name:
            payload["name"] = name
        tool_call_id = getattr(message, "tool_call_id", None)
        if tool_call_id:
            payload["tool_call_id"] = tool_call_id
        return payload


class FakeSequenceTextLLM:
    def __init__(self, responses: list[str]):
        self.responses = list(responses)
        self.prompts: list[str] = []

    def invoke(self, prompt: str):
        self.prompts.append(prompt)
        if self.responses:
            return FakeTextResponse(self.responses.pop(0))
        return FakeTextResponse("")

    def invoke_text(self, prompt: str) -> str:
        self.prompts.append(prompt)
        if self.responses:
            return self.responses.pop(0)
        return ""


class FakeToolCallingResponse:
    def __init__(self, content: str = "", tool_calls: list[dict[str, Any]] | None = None):
        self.content = content
        self.tool_calls = list(tool_calls or [])


class FakePatchPlanner:
    def __init__(self, planner: Callable[[Any], ConfigPatch | None]):
        self.planner = planner
        self.requests: list[dict[str, Any]] = []

    def plan_with_runtime(self, context, tracing, patch_support) -> ConfigPatch | None:
        self.requests.append(
            {
                "stage": context.state.stage,
                "issue_ids": [issue.diagnostic_id for issue in context.state.issues],
                "nodes": sorted(context.state.configs),
            }
        )
        return self.planner(context, tracing, patch_support)
