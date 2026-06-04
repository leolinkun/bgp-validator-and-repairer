from __future__ import annotations

from typing import Any

from bgp_validator.langchain.llm_adapter import LLMAdapter
from bgp_validator.models import SyntaxRewriteRequest, SyntaxRewriteResult
from bgp_validator.langchain.prompts import SYNTAX_REWRITE_PROMPT_TEMPLATE


class LLMSyntaxRewriter:
    def __init__(self, llm: Any):
        if llm is None:
            raise ValueError("llm_required: syntax rewriter requires an LLM")
        self.adapter = llm if isinstance(llm, LLMAdapter) else LLMAdapter(llm)

    def rewrite(self, request: SyntaxRewriteRequest) -> SyntaxRewriteResult:
        prompt = self._build_prompt(request)
        rewritten_config = self.adapter.invoke_text(prompt)
        return SyntaxRewriteResult(
            node=request.node,
            rewritten_config=rewritten_config,
            rationale="LLM syntax rewrite",
            provider="llm",
            trigger_reasons=list(request.trigger_reasons),
        )

    @staticmethod
    def _build_prompt(request: SyntaxRewriteRequest) -> str:
        issue_lines = []
        for issue in request.raw_issues:
            issue_lines.append(
                f"- {issue.get('code', issue.get('issue_type'))}: {issue.get('message', issue.get('evidence'))} "
                f"(question={issue.get('question_name') or 'unknown'})"
            )
            evidence = issue.get("evidence") or {}
            warning_lines = evidence.get("warning_lines") or []
            warning_texts = evidence.get("warning_texts") or []
            if warning_texts:
                issue_lines.append("  Batfish warnings:")
                for idx, text in enumerate(warning_texts):
                    line_num = warning_lines[idx] if idx < len(warning_lines) else "?"
                    issue_lines.append(f"    line {line_num}: {text}")
        return SYNTAX_REWRITE_PROMPT_TEMPLATE.format(
            node=request.node,
            trigger_reasons=", ".join(request.trigger_reasons),
            topology_context=request.topology_context,
            batfish_context=request.batfish_context,
            issues=chr(10).join(issue_lines),
            current_config=request.current_config,
        )
