from __future__ import annotations

import sys
import unittest
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[2]
SRC_ROOT = PROJECT_ROOT / "src"
if str(SRC_ROOT) not in sys.path:
    sys.path.insert(0, str(SRC_ROOT))

from bgp_validator.verifiers.batfish_issue_builder import BatfishIssueBuilder
from bgp_validator.verifiers.batfish_normalizer import BatfishRowNormalizer


def issue_code(issue) -> str:
    return issue.code


def issue_node(issue) -> str:
    return issue.scope.node


def issue_evidence(issue) -> dict:
    return issue.evidence


class BatfishIssueBuilderTests(unittest.TestCase):
    def setUp(self):
        normalizer = BatfishRowNormalizer({"r1": "R1", "r2": "R2"})
        self.builder = BatfishIssueBuilder(normalizer)

    def test_parse_rows_create_parse_error_with_warning_context(self):
        issues = self.builder.parse_rows_to_issues(
            parse_rows=[{"File_Name": "configs/R1.cfg", "Status": "FAILED", "Details": "parse failed"}],
            warning_rows=[{"Filename": "configs/R1.cfg", "Line": 7, "Comment": "bad line", "Text": "neighbor x"}],
        )

        self.assertEqual(len(issues), 1)
        self.assertEqual(issue_code(issues[0]), "syntax.parse_error")
        self.assertEqual(issue_node(issues[0]), "R1")
        self.assertEqual(issue_evidence(issues[0])["warning_lines"], [7])
        self.assertEqual(issue_evidence(issues[0])["warning_texts"], ["neighbor x"])

    def test_parse_rows_ignore_unsupported_warning_comments(self):
        issues = self.builder.parse_rows_to_issues(
            parse_rows=[{"File_Name": "configs/R1.cfg", "Status": "FAILED", "Details": "parse failed"}],
            warning_rows=[
                {
                    "Filename": "configs/R1.cfg",
                    "Line": 9,
                    "Comment": "This feature is not currently supported",
                }
            ],
        )

        self.assertEqual(issue_evidence(issues[0])["warnings"], [])

    def test_reference_rows_create_unresolved_issue_when_node_missing(self):
        issues = self.builder.reference_rows_to_issues(
            undefined_rows=[{"Structure_Name": "RM_IN_R2", "Usage": "route-map"}],
            referenced_rows=[],
            defined_rows=[],
            unused_rows=[],
        )

        self.assertEqual(len(issues), 1)
        self.assertEqual(issue_code(issues[0]), "internal.unresolved_batfish_row")
        self.assertEqual(issue_node(issues[0]), "")

    def test_reference_rows_create_missing_named_structure(self):
        issues = self.builder.reference_rows_to_issues(
            undefined_rows=[],
            referenced_rows=[
                {
                    "Node": "R1",
                    "Structure_Type": "route-map",
                    "Structure_Name": "RM_MISSING",
                    "Usage": "route-map",
                }
            ],
            defined_rows=[],
            unused_rows=[],
        )

        self.assertEqual(len(issues), 1)
        self.assertEqual(issue_code(issues[0]), "syntax.named_structure.missing_definition")
        self.assertEqual(issue_node(issues[0]), "R1")

    def test_reference_rows_create_unused_structure_warning(self):
        issues = self.builder.reference_rows_to_issues(
            undefined_rows=[],
            referenced_rows=[],
            defined_rows=[],
            unused_rows=[
                {
                    "Node": "R1",
                    "Structure_Type": "route-map",
                    "Structure_Name": "UNUSED_POLICY",
                    "Usage": "route-map",
                }
            ],
        )

        self.assertEqual(len(issues), 1)
        self.assertEqual(issue_code(issues[0]), "syntax.named_structure.unused_definition")
        self.assertEqual(issues[0].severity, "warning")


if __name__ == "__main__":
    unittest.main()
