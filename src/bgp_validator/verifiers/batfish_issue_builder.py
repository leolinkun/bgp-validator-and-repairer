from __future__ import annotations

from typing import Any

from bgp_validator.models import Diagnostic, DiagnosticScope, NormalizedBatfishRow, RepairIntent
from bgp_validator.verifiers.batfish_normalizer import BatfishRowNormalizer


class BatfishIssueBuilder:
    def __init__(self, normalizer: BatfishRowNormalizer):
        self.normalizer = normalizer

    def parse_rows_to_issues(
        self,
        parse_rows: list[dict[str, Any]],
        warning_rows: list[dict[str, Any]],
    ) -> list[Diagnostic]:
        warning_map: dict[str, list[NormalizedBatfishRow]] = {}
        for row in warning_rows:
            normalized = self.normalizer.normalize_warning_row(row)
            comment = self.normalizer.safe_str(normalized.normalized_row.get("comment"))
            if self.normalizer.contains_unsupported_comment(comment):
                continue
            warning_map.setdefault(normalized.filename, []).append(normalized)

        issues: list[Diagnostic] = []
        for row in parse_rows:
            normalized = self.normalizer.normalize_parse_row("fileParseStatus", row)
            status = self.normalizer.safe_str(normalized.normalized_row.get("status")).upper()
            if status == "PASSED":
                continue
            related_warnings = warning_map.get(normalized.filename, [])
            detail = self.normalizer.safe_str(normalized.normalized_row.get("detail"))
            lines = [
                str(item.normalized_row.get("line"))
                for item in related_warnings
                if item.normalized_row.get("line") is not None
            ]
            warning_lines = [
                int(item.normalized_row.get("line"))
                for item in related_warnings
                if item.normalized_row.get("line") is not None
            ]
            warning_texts = [
                self.normalizer.safe_str(item.normalized_row.get("text"))
                or self.normalizer.safe_str(item.normalized_row.get("comment"))
                for item in related_warnings
                if self.normalizer.safe_str(item.normalized_row.get("text"))
                or self.normalizer.safe_str(item.normalized_row.get("comment"))
            ]
            if lines:
                detail = f"{detail} lines={','.join(lines)}".strip()
            if not normalized.node:
                issues.append(
                    self.make_unresolved_issue(
                        stage="syntax",
                        question_name="fileParseStatus",
                        normalized=normalized,
                        reason="could not infer node from parse status row",
                        evidence=detail or "Batfish parse status row could not be mapped to a device",
                    )
                )
                continue
            issues.append(
                Diagnostic(
                    diagnostic_id=f"syntax-batfish-{normalized.node}-{len(issues)+1}",
                    stage_detected="syntax",
                    code="syntax.parse_error",
                    source="batfish",
                    question_name="fileParseStatus",
                    scope=DiagnosticScope(node=normalized.node),
                    evidence={
                        "raw_row": normalized.raw_row_json,
                        "normalized_row": normalized.normalized_row,
                        "warning_lines": warning_lines,
                        "warning_texts": warning_texts,
                        "warnings": [item.model_dump() for item in related_warnings],
                    },
                    message=detail or f"{normalized.filename} parse failed",
                    repair_intent=RepairIntent(
                        allowed_nodes=[normalized.node],
                        allowed_sections=["full_config"],
                        allowed_operations=["replace_line", "delete_line", "replace_block"],
                        strategy="llm",
                    ),
                )
            )
        return issues

    def reference_rows_to_issues(
        self,
        undefined_rows: list[dict[str, Any]],
        referenced_rows: list[dict[str, Any]],
        defined_rows: list[dict[str, Any]],
        unused_rows: list[dict[str, Any]],
    ) -> list[Diagnostic]:
        issues: list[Diagnostic] = []
        normalized_undefined = [self.normalizer.normalize_reference_row("undefinedReferences", row) for row in undefined_rows]
        normalized_referenced = [self.normalizer.normalize_reference_row("referencedStructures", row) for row in referenced_rows]
        normalized_defined = [self.normalizer.normalize_reference_row("definedStructures", row) for row in defined_rows]
        normalized_unused = [self.normalizer.normalize_reference_row("unusedStructures", row) for row in unused_rows]

        supported_named_structure_types = {
            "route-map",
            "prefix-list",
            "community-list",
            "as-path access-list",
        }
        undefined_keys: set[tuple[str, str, str]] = set()
        for item in normalized_undefined:
            structure_type = self.normalizer.safe_str(item.normalized_row.get("structure_type")).lower()
            structure_name = self.normalizer.safe_str(item.normalized_row.get("structure_name"))
            usage = self.normalizer.safe_str(item.normalized_row.get("usage"))
            evidence = ", ".join(part for part in [structure_name, usage] if part) or str(item.raw_row_json)
            if not item.node or not structure_name:
                issues.append(
                    self.make_unresolved_issue(
                        stage="syntax",
                        question_name="undefinedReferences",
                        normalized=item,
                        reason="could not resolve node or structure name for undefined reference",
                        evidence=evidence or "Undefined reference row could not be mapped to a device",
                    )
                )
                continue
            undefined_keys.add((item.node, structure_type, structure_name))
            issues.append(
                Diagnostic(
                    diagnostic_id=f"syntax-undefinedReferences-{item.node}-{len(issues)+1}",
                    stage_detected="syntax",
                    code="syntax.named_structure.undefined_reference",
                    source="batfish",
                    question_name="undefinedReferences",
                    scope=DiagnosticScope(node=item.node),
                    evidence={
                        "raw_row": item.raw_row_json,
                        "normalized_row": item.normalized_row,
                    },
                    message=evidence,
                    repair_intent=RepairIntent(
                        allowed_nodes=[item.node],
                        allowed_sections=["named_structure_definition"],
                        allowed_operations=["insert_after", "replace_line"],
                        strategy="llm",
                    ),
                )
            )

        defined_keys: set[tuple[str, str, str]] = set()
        for item in normalized_defined:
            structure_type = self.normalizer.safe_str(item.normalized_row.get("structure_type")).lower()
            structure_name = self.normalizer.safe_str(item.normalized_row.get("structure_name"))
            if structure_type not in supported_named_structure_types:
                continue
            if structure_name.lower() == "default":
                continue
            if not item.node or not structure_name:
                continue
            defined_keys.add((item.node, structure_type, structure_name))

        referenced_keys: set[tuple[str, str, str]] = set()
        for item in normalized_referenced:
            structure_type = self.normalizer.safe_str(item.normalized_row.get("structure_type")).lower()
            structure_name = self.normalizer.safe_str(item.normalized_row.get("structure_name"))
            usage = self.normalizer.safe_str(item.normalized_row.get("usage"))
            if structure_type not in supported_named_structure_types:
                continue
            if not item.node or not structure_name:
                continue
            referenced_keys.add((item.node, structure_type, structure_name))
            if (item.node, structure_type, structure_name) in defined_keys or (item.node, structure_type, structure_name) in undefined_keys:
                continue
            issues.append(
                Diagnostic(
                    diagnostic_id=f"syntax-referencedStructures-{item.node}-{len(issues)+1}",
                    stage_detected="syntax",
                    code="syntax.named_structure.missing_definition",
                    source="batfish",
                    question_name="referencedStructures",
                    scope=DiagnosticScope(node=item.node),
                    evidence={
                        "raw_row": item.raw_row_json,
                        "normalized_row": item.normalized_row,
                    },
                    message=", ".join(part for part in [structure_name, usage] if part),
                    repair_intent=RepairIntent(
                        allowed_nodes=[item.node],
                        allowed_sections=["named_structure_definition"],
                        allowed_operations=["insert_after", "replace_line"],
                        strategy="llm",
                    ),
                )
            )
        for item in normalized_unused:
            structure_type = self.normalizer.safe_str(item.normalized_row.get("structure_type")).lower()
            structure_name = self.normalizer.safe_str(item.normalized_row.get("structure_name"))
            usage = self.normalizer.safe_str(item.normalized_row.get("usage"))
            if structure_type not in supported_named_structure_types:
                continue
            if structure_name.lower() == "default":
                continue
            if not item.node or not structure_name:
                continue
            if (item.node, structure_type, structure_name) in referenced_keys:
                continue
            issues.append(
                Diagnostic(
                    diagnostic_id=f"syntax-unusedStructures-{item.node}-{len(issues)+1}",
                    stage_detected="syntax",
                    code="syntax.named_structure.unused_definition",
                    severity="warning",
                    source="batfish",
                    question_name="unusedStructures",
                    scope=DiagnosticScope(node=item.node),
                    evidence={
                        "raw_row": item.raw_row_json,
                        "normalized_row": item.normalized_row,
                    },
                    message=", ".join(part for part in [structure_name, usage] if part) or structure_name,
                    repair_intent=RepairIntent(
                        allowed_nodes=[item.node],
                        allowed_sections=["named_structure_definition"],
                        allowed_operations=[],
                        strategy="manual_only",
                    ),
                )
            )
        return issues

    @staticmethod
    def make_unresolved_issue(
        stage: str,
        question_name: str,
        normalized: NormalizedBatfishRow,
        reason: str,
        evidence: str,
    ) -> Diagnostic:
        return Diagnostic(
            diagnostic_id=f"{stage}-{question_name}-unresolved",
            stage_detected=stage,
            code="internal.unresolved_batfish_row",
            source="batfish",
            question_name=question_name,
            scope=DiagnosticScope(),
            evidence={
                "raw_row": normalized.raw_row_json,
                "normalized_row": normalized.normalized_row,
                "resolution_status": normalized.resolution_status,
                "reason": reason,
            },
            message=evidence,
            repair_intent=RepairIntent(
                allowed_nodes=[],
                allowed_sections=[],
                allowed_operations=[],
                strategy="manual_only",
            ),
        )
