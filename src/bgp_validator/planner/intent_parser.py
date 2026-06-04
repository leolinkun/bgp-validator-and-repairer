from __future__ import annotations

from bgp_validator.langchain.llm_adapter import LLMAdapter
from bgp_validator.langchain.prompts import INTENT_PARSE_FIELD_SPEC, INTENT_PARSE_SYSTEM_PROMPT
from bgp_validator.models import IntentSpec
from bgp_validator.models import IntentSpecSet


class IntentParser:
    def __init__(self, llm=None):
        if llm is None:
            raise ValueError("LLM is required for intent parsing")
        self.adapter = llm if isinstance(llm, LLMAdapter) else LLMAdapter(llm)

    def parse(self, intent_text: str) -> list[IntentSpec]:
        prompt = f"{INTENT_PARSE_SYSTEM_PROMPT}\n\nIntent text:\n{intent_text}"
        result = self.adapter.invoke_json(
            prompt=prompt,
            schema_name="IntentSpecSet",
            field_spec=INTENT_PARSE_FIELD_SPEC,
            validator=IntentSpecSet.model_validate,
        )
        return result.intents
