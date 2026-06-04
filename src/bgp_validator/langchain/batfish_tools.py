from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any

from pydantic import BaseModel, Field

from bgp_validator.utils import to_json_safe
from bgp_validator.verifiers.batfish_query import BatfishConnectionError, BatfishQueryError, BatfishQueryService

MAX_BATFISH_TOOL_ROWS = 50
MAX_BATFISH_TOOL_CHARS = 20000


class BatfishQueryInput(BaseModel):
    question_name: str
    kwargs: dict[str, Any] = Field(default_factory=dict)
    max_rows: int = MAX_BATFISH_TOOL_ROWS


@dataclass
class BatfishQueryToolRuntime:
    query_service: BatfishQueryService
    snapshot_context: Any
    state: Any
    tracing: Any
    max_calls: int = 8
    max_rows_limit: int = MAX_BATFISH_TOOL_ROWS
    max_chars_limit: int = MAX_BATFISH_TOOL_CHARS
    call_count: int = 0

    def run_query(self, question_name: str, kwargs: dict[str, Any] | None = None, max_rows: int = MAX_BATFISH_TOOL_ROWS) -> dict[str, Any]:
        kwargs = dict(kwargs or {})
        available_questions = list(getattr(self.snapshot_context, "available_questions", []) or [])
        if self.snapshot_context is None or not getattr(self.snapshot_context, "initialized", False):
            raise BatfishConnectionError("batfish_unreachable: snapshot unavailable")
        if self.call_count >= self.max_calls:
            payload = {
                "ok": False,
                "question_name": question_name,
                "kwargs": to_json_safe(kwargs),
                "error": f"batfish_tool_call_limit_exceeded: max_calls={self.max_calls}",
            }
            self._record_tool_call(payload)
            return payload
        if available_questions and question_name not in set(available_questions):
            payload = {
                "ok": False,
                "question_name": question_name,
                "kwargs": to_json_safe(kwargs),
                "error": "batfish_unsupported_question",
                "available_questions": available_questions,
            }
            self._record_tool_call(payload)
            return payload

        self.call_count += 1
        try:
            rows = self.query_service.query_required(self.snapshot_context, question_name, **kwargs)
        except (BatfishQueryError, BatfishConnectionError) as exc:
            payload = {
                "ok": False,
                "question_name": question_name,
                "kwargs": to_json_safe(kwargs),
                "error": str(exc),
            }
            self._record_tool_call(payload)
            return payload

        safe_rows = to_json_safe(rows)
        if not isinstance(safe_rows, list):
            safe_rows = []
        row_limit = max(1, min(int(max_rows or self.max_rows_limit), self.max_rows_limit))
        truncated_rows = safe_rows[:row_limit]
        payload = {
            "ok": True,
            "question_name": question_name,
            "kwargs": to_json_safe(kwargs),
            "row_count": len(safe_rows),
            "truncated": len(safe_rows) > len(truncated_rows),
            "rows": truncated_rows,
        }
        payload = self._enforce_char_budget(payload)
        self._record_tool_call(payload)
        return payload

    def _enforce_char_budget(self, payload: dict[str, Any]) -> dict[str, Any]:
        rendered = json.dumps(payload, ensure_ascii=False)
        if len(rendered) <= self.max_chars_limit:
            return payload
        rows = list(payload.get("rows") or [])
        while rows:
            rows = rows[:-1]
            candidate = dict(payload)
            candidate["rows"] = rows
            candidate["truncated"] = True
            rendered = json.dumps(candidate, ensure_ascii=False)
            if len(rendered) <= self.max_chars_limit:
                return candidate
        payload = dict(payload)
        payload["rows"] = []
        payload["truncated"] = True
        payload["error"] = payload.get("error", "") or "batfish_tool_output_truncated"
        return payload

    def _record_tool_call(self, payload: dict[str, Any]) -> None:
        safe_payload = to_json_safe(payload)
        self.state.batfish_question_rows.update(self.query_service.get_recorded_question_rows())
        self.state.batfish_tool_calls.append(safe_payload)
        self.tracing.record_trace("batfish_tool_call", safe_payload)


def build_batfish_query_tool(runtime: BatfishQueryToolRuntime):
    try:
        from langchain_core.tools import StructuredTool
    except Exception as exc:  # pragma: no cover
        raise ValueError("langchain_tools_unavailable: StructuredTool import failed") from exc

    def _query(question_name: str, kwargs: dict[str, Any] | None = None, max_rows: int = MAX_BATFISH_TOOL_ROWS) -> dict[str, Any]:
        return runtime.run_query(question_name=question_name, kwargs=kwargs, max_rows=max_rows)

    return StructuredTool.from_function(
        func=_query,
        name="batfish_query",
        description=(
            "Query the current Batfish snapshot. "
            "Use any question_name supported by the snapshot and provide JSON kwargs accepted by that question. "
            "Returns structured rows and truncation metadata."
        ),
        args_schema=BatfishQueryInput,
    )
