from __future__ import annotations

from typing import Any

from bgp_validator.models import Diagnostic, DiagnosticScope


def diagnostic_id(issue: Diagnostic) -> str:
    return issue.diagnostic_id


def diagnostic_code(issue: Diagnostic) -> str:
    return issue.code


def diagnostic_stage(issue: Diagnostic) -> str:
    return issue.stage_detected


def diagnostic_scope(issue: Diagnostic) -> DiagnosticScope:
    return issue.scope


def diagnostic_node(issue: Diagnostic) -> str:
    return issue.scope.node


def diagnostic_neighbor(issue: Diagnostic) -> str | None:
    return issue.scope.neighbor


def diagnostic_message(issue: Diagnostic) -> str:
    return issue.message


def diagnostic_evidence(issue: Diagnostic) -> dict[str, Any]:
    return issue.evidence


def diagnostic_code_alias(issue: Diagnostic) -> str:
    aliases = {
        "syntax.parse_error": "parse_error",
        "syntax.named_structure.unused_definition": "unused_structure",
        "global.bgp.origination.missing": "destination_origination_missing",
        "internal.unresolved_batfish_row": "unresolved_batfish_issue",
    }
    return aliases.get(issue.code, issue.code)
