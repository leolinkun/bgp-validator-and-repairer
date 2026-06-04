from __future__ import annotations

import sys
import unittest
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[2]
SRC_ROOT = PROJECT_ROOT / "src"
if str(SRC_ROOT) not in sys.path:
    sys.path.insert(0, str(SRC_ROOT))

from bgp_validator.langchain.llm_adapter import LLMAdapter, LLMStructuredOutputError
from bgp_validator.models import ConfigPatch, IntentSpecSet
from tests.helpers.fakes import FakeSequenceTextLLM, FakeTextLLM, FakeToolCallingResponse


class LLMAdapterTests(unittest.TestCase):
    def test_invoke_text_strips_code_fences(self):
        adapter = LLMAdapter(FakeTextLLM(lambda prompt: "```json\n{\"ok\": true}\n```"))
        self.assertEqual(adapter.invoke_text("say"), '{"ok": true}')

    def test_invoke_json_parses_valid_json(self):
        adapter = LLMAdapter(
            FakeTextLLM(
                lambda prompt: (
                    '{"intents": [{"intent_id": "intent-1", "intent_type": "bgp_path_preference", '
                    '"sources": ["R1"], "destinations": ["R4"], "preferred_paths": [["R1", "R2", "R4"]], '
                    '"disfavored_paths": [["R1", "R3", "R4"]], "required_reachability": ["R1->R4"]}]}'
                )
            )
        )
        result = adapter.invoke_json(
            prompt="intent parse",
            schema_name="IntentSpecSet",
            field_spec="intents: list of intent objects",
            validator=IntentSpecSet.model_validate,
        )
        self.assertEqual(result.intents[0].sources, ["R1"])

    def test_invoke_json_retries_once_on_invalid_json(self):
        llm = FakeSequenceTextLLM(
            [
                "not-json",
                '{"intents": [{"intent_id": "intent-1", "intent_type": "bgp_path_preference", "sources": ["R1"], '
                '"destinations": ["R4"], "preferred_paths": [["R1", "R2", "R4"]], '
                '"disfavored_paths": [["R1", "R3", "R4"]], "required_reachability": ["R1->R4"]}]}',
            ]
        )
        adapter = LLMAdapter(llm)
        result = adapter.invoke_json(
            prompt="intent parse",
            schema_name="IntentSpecSet",
            field_spec="intents: list of intent objects",
            validator=IntentSpecSet.model_validate,
        )
        self.assertEqual(len(llm.prompts), 2)
        self.assertIn("Previous response failed validation", llm.prompts[1])
        self.assertEqual(result.intents[0].intent_id, "intent-1")

    def test_invoke_json_raises_with_response_excerpts_after_second_failure(self):
        llm = FakeSequenceTextLLM(["```json\n[]\n```", '{"target_nodes": "R1"}'])
        adapter = LLMAdapter(llm)
        with self.assertRaises(LLMStructuredOutputError) as ctx:
            adapter.invoke_json(
                prompt="plan patch",
                schema_name="ConfigPatch",
                field_spec="target_nodes, target_section, matched_issue_ids, operations, rationale, source_tool",
                validator=ConfigPatch.model_validate,
            )
        message = str(ctx.exception)
        self.assertIn("llm_structured_output_error", message)
        self.assertIn("attempt 1 response_excerpt", message)
        self.assertIn("attempt 2 response_excerpt", message)
        self.assertIn("validation failed", message)

    def test_supports_bind_tools_reflects_model_capability(self):
        self.assertFalse(LLMAdapter(FakeTextLLM(lambda prompt: "{}")).supports_bind_tools())
        self.assertTrue(LLMAdapter(FakeTextLLM(lambda prompt: "{}", supports_bind_tools=True)).supports_bind_tools())

    def test_invoke_json_with_tools_executes_tool_then_parses_patch(self):
        def responder(prompt: str):
            if '"type": "ToolMessage"' not in prompt:
                return FakeToolCallingResponse(
                    tool_calls=[{"id": "call-1", "name": "echo_tool", "args": {"value": "R1"}}]
                )
            return (
                '{"target_nodes": ["R1"], "target_section": "bgp_neighbor", '
                '"matched_issue_ids": ["i1"], "operations": [], '
                '"rationale": "ok", "source_tool": "llm"}'
            )

        llm = FakeTextLLM(responder, supports_bind_tools=True)
        adapter = LLMAdapter(llm)

        class EchoTool:
            name = "echo_tool"

            @staticmethod
            def invoke(args):
                return {"echo": args["value"]}

        patch = adapter.invoke_json_with_tools(
            prompt="plan patch",
            schema_name="ConfigPatch",
            field_spec="target_nodes, target_section, matched_issue_ids, operations, rationale, source_tool",
            validator=ConfigPatch.model_validate,
            tools=[EchoTool()],
        )

        self.assertEqual(patch.target_nodes, ["R1"])
        self.assertEqual(len(llm.prompts), 2)

    def test_invoke_json_with_tools_raises_when_tool_loop_exceeded(self):
        llm = FakeTextLLM(
            lambda prompt: FakeToolCallingResponse(
                tool_calls=[{"id": "call-1", "name": "echo_tool", "args": {"value": "R1"}}]
            ),
            supports_bind_tools=True,
        )
        adapter = LLMAdapter(llm)

        class EchoTool:
            name = "echo_tool"

            @staticmethod
            def invoke(args):
                return {"echo": args["value"]}

        with self.assertRaises(LLMStructuredOutputError) as ctx:
            adapter.invoke_json_with_tools(
                prompt="plan patch",
                schema_name="ConfigPatch",
                field_spec="target_nodes, target_section, matched_issue_ids, operations, rationale, source_tool",
                validator=ConfigPatch.model_validate,
                tools=[EchoTool()],
                max_tool_rounds=1,
            )
        self.assertIn("tool_call_limit_exceeded", str(ctx.exception))


if __name__ == "__main__":
    unittest.main()
