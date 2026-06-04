from __future__ import annotations

import sys
import unittest
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[2]
SRC_ROOT = PROJECT_ROOT / "src"
if str(SRC_ROOT) not in sys.path:
    sys.path.insert(0, str(SRC_ROOT))

from bgp_validator.models import (
    DeterministicSkip,
    IneffectiveSignal,
    PatchRejection,
    RegressionSignal,
    RepairMemory,
    RejectionSignal,
    RunReport,
)


class RepairMemoryTests(unittest.TestCase):
    def test_render_for_prompt_keeps_latest_entries(self):
        memory = RepairMemory()
        for index in range(7):
            memory.rejections.append(
                RejectionSignal(
                    round_index=index,
                    stage="local",
                    attempts=[
                        PatchRejection(
                            reason_code="applier.search_not_found",
                            message=f"missing {index}",
                        )
                    ],
                )
            )

        rendered = memory.render_for_prompt(max_entries=3)

        self.assertEqual([item["round_index"] for item in rendered["rejections"]], [6, 5, 4])
        self.assertEqual(rendered["ineffective"], [])
        self.assertEqual(rendered["deterministic_skipped"], [])
        self.assertFalse(memory.is_empty())

    def test_three_signal_types_are_json_serializable(self):
        memory = RepairMemory(
            rejections=[
                RejectionSignal(
                    round_index=1,
                    stage="local",
                    attempts=[PatchRejection(reason_code="llm.no_patch_returned", message="none")],
                )
            ],
            ineffective=[
                IneffectiveSignal(
                    round_index=2,
                    stage="global",
                    applied_patch_summary="nodes=['R1']; ops=replace_line",
                    matched_issue_ids=["i1"],
                    issue_fingerprint=("a",),
                )
            ],
            regressions=[
                RegressionSignal(
                    round_index=3,
                    stage="local",
                    removed_issue_ids=[],
                    added_issue_ids=["i2"],
                    added_issue_codes=["local.bgp.session.not_established"],
                )
            ],
            deterministic_skipped=[
                DeterministicSkip(
                    round_index=4,
                    stage="local",
                    issue_ids=["i3"],
                    reason_code="deterministic.ambiguous_target",
                    candidates=[" neighbor 10.0.0.1 remote-as 65002"],
                )
            ],
        )

        payload = memory.model_dump(mode="json")

        self.assertEqual(payload["rejections"][0]["attempts"][0]["reason_code"], "llm.no_patch_returned")
        self.assertEqual(payload["ineffective"][0]["issue_fingerprint"], ["a"])
        self.assertEqual(payload["regressions"][0]["added_issue_ids"], ["i2"])
        self.assertEqual(payload["deterministic_skipped"][0]["issue_ids"], ["i3"])

    def test_run_report_includes_repair_memory(self):
        report = RunReport(
            case_name="case",
            status="patch_repeat_failure",
            rounds=1,
            syntax_passed=True,
            local_passed=False,
            global_passed=False,
            repair_memory=RepairMemory(
                rejections=[
                    RejectionSignal(
                        round_index=1,
                        stage="local",
                        attempts=[PatchRejection(reason_code="applier.search_not_found", message="missing")],
                    )
                ]
            ),
            duration_seconds=0.1,
        )

        payload = report.model_dump(mode="json")

        self.assertEqual(payload["repair_memory"]["rejections"][0]["round_index"], 1)


if __name__ == "__main__":
    unittest.main()
