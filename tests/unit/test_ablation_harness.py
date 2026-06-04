from __future__ import annotations

import importlib.util
import csv
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

PROJECT_ROOT = Path(__file__).resolve().parents[2]


def load_run_ablation():
    spec = importlib.util.spec_from_file_location("run_ablation", PROJECT_ROOT / "scripts" / "run_ablation.py")
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


def load_aggregate_ablation():
    spec = importlib.util.spec_from_file_location("aggregate_ablation", PROJECT_ROOT / "scripts" / "aggregate_ablation.py")
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


def write_task_dir(path: Path) -> None:
    (path / "configs").mkdir(parents=True)
    (path / "intent.txt").write_text("intent", encoding="utf-8")
    (path / "topology.json").write_text("{}", encoding="utf-8")


class AblationHarnessTests(unittest.TestCase):
    def test_discover_cases_reads_flat_netconf_tasks_only(self):
        module = load_run_ablation()
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir) / "cases" / "netconf"
            write_task_dir(root / "task_001")
            write_task_dir(root / "task_002")
            (root / "not_a_task").mkdir(parents=True)

            cases = module.discover_cases(root)

        self.assertEqual([item[0] for item in cases], ["task_001", "task_002"])

    def test_existing_summary_is_used_for_resume_skip(self):
        module = load_run_ablation()
        with tempfile.TemporaryDirectory() as temp_dir:
            run_dir = Path(temp_dir) / "baseline" / "task_001" / "baseline-task-1"
            run_dir.mkdir(parents=True)
            (run_dir / "stage_summary.json").write_text(json.dumps({"status": "success"}), encoding="utf-8")

            summary = module.existing_summary(run_dir.parent)

        self.assertEqual(summary, run_dir / "stage_summary.json")

    def test_baseline_group_uses_external_baseline_root(self):
        module = load_run_ablation()
        with tempfile.TemporaryDirectory() as temp_dir:
            output_root = Path(temp_dir) / "ablation"
            baseline_root = Path(temp_dir) / "baseline"

            baseline_path = module.group_run_root(output_root, baseline_root, "baseline", "task_001")
            ablation_path = module.group_run_root(output_root, baseline_root, "no_feedback", "task_001")

        self.assertEqual(baseline_path, baseline_root / "task_001")
        self.assertEqual(ablation_path, output_root / "no_feedback" / "task_001")

    def test_baseline_progress_row_never_requests_execution(self):
        module = load_run_ablation()
        with tempfile.TemporaryDirectory() as temp_dir:
            summary = Path(temp_dir) / "baseline" / "task_001" / "run-1" / "stage_summary.json"
            summary.parent.mkdir(parents=True)
            summary.write_text(json.dumps({"status": "success"}), encoding="utf-8")

            row = module.baseline_progress_row("baseline", "task_001", summary)
            missing = module.baseline_progress_row("baseline", "task_002", None)

        self.assertEqual(row["attempt"], "external_baseline")
        self.assertEqual(row["status"], "success")
        self.assertEqual(missing["attempt"], "external_baseline")
        self.assertEqual(missing["status"], "baseline_missing")
        self.assertEqual(missing["run_dir"], "")

    def test_run_one_records_timeout(self):
        module = load_run_ablation()

        class _FakeProc:
            def __init__(self) -> None:
                self.pid = 99999
                self.returncode = None

            def communicate(self, timeout=None):  # noqa: ARG002
                if self.returncode is None:
                    raise subprocess.TimeoutExpired(["cmd"], timeout=timeout or 1)
                return ("", "")

            def terminate(self) -> None:
                self.returncode = -15

            def kill(self) -> None:
                self.returncode = -9

        fake_proc = _FakeProc()
        with tempfile.TemporaryDirectory() as temp_dir:
            with patch("subprocess.Popen", return_value=fake_proc):
                status, duration, run_dir = module.run_one(
                    Path(temp_dir) / "cases" / "netconf" / "task_001",
                    Path(temp_dir) / "runs",
                    "baseline",
                    {},
                    1,
                    8,
                )

        self.assertEqual(status, "timeout")
        self.assertGreaterEqual(duration, 0.0)
        self.assertEqual(run_dir, "")

    def test_run_one_reads_stage_summary_status_after_subprocess(self):
        module = load_run_ablation()

        def fake_popen(*_args, **kwargs):
            runs_dir = Path(kwargs["env"]["BGP_VALIDATOR_RUNS_DIR"])
            self.assertEqual(kwargs["env"]["BGP_VALIDATOR_MAX_REPAIR_ROUNDS"], "9")
            run_dir = runs_dir / "baseline-task-1"
            run_dir.mkdir(parents=True)
            (run_dir / "stage_summary.json").write_text(json.dumps({"status": "patch_repeat_failure"}), encoding="utf-8")

            class _FakeProc:
                def __init__(self) -> None:
                    self.pid = 12345
                    self.returncode = 0

                def communicate(self, timeout=None):  # noqa: ARG002
                    return ("", "")

                def terminate(self) -> None:  # pragma: no cover - not triggered
                    self.returncode = -15

                def kill(self) -> None:  # pragma: no cover - not triggered
                    self.returncode = -9

            return _FakeProc()

        with tempfile.TemporaryDirectory() as temp_dir:
            with patch("subprocess.Popen", side_effect=fake_popen):
                status, _duration, run_dir = module.run_one(
                    Path(temp_dir) / "cases" / "netconf" / "task_001",
                    Path(temp_dir) / "runs",
                    "baseline",
                    {},
                    10,
                    9,
                )

        self.assertEqual(status, "patch_repeat_failure")
        self.assertTrue(run_dir.endswith("baseline-task-1"))

    def test_ablation_groups_include_naive_llm_and_exclude_intent_evaluator(self):
        module = load_run_ablation()

        self.assertNotIn("no_intent_evaluator", module.GROUP_ENVS)
        self.assertEqual(module.GROUP_ENVS["naive_llm"]["BGP_VALIDATOR_DISABLE_STRATEGY_SELECTOR"], "true")
        self.assertIn("batfish_tools", module.GROUP_ENVS)
        self.assertEqual(module.GROUP_ENVS["batfish_tools"]["BGP_VALIDATOR_AGENT_MODE"], "batfish_tools")

    def test_aggregate_ablation_reads_group_task_layout_and_counts_unsupported_intents(self):
        module = load_aggregate_ablation()
        with tempfile.TemporaryDirectory() as temp_dir:
            input_root = Path(temp_dir) / "ablation"
            baseline_root = Path(temp_dir) / "baseline"
            output_root = Path(temp_dir) / "aggregate"
            run_dir = baseline_root / "task_001" / "baseline-task-1"
            run_dir.mkdir(parents=True)
            (run_dir / "stage_summary.json").write_text(
                json.dumps(
                    {
                        "status": "success",
                        "rounds": 2,
                        "syntax_passed": True,
                        "local_passed": True,
                        "global_passed": True,
                        "duration_seconds": 1.2,
                        "intent_check_count": 1,
                        "intent_check_types": ["bgp_export_constraint"],
                        "intent_eval": {
                            "case_satisfied": False,
                            "intent_satisfaction_rate": 0.0,
                            "intent_details": [
                                {
                                    "intent_type": "bgp_export_constraint",
                                    "reason": "unsupported_intent_type",
                                }
                            ],
                        },
                        "repair_memory": {"rejections": [], "deterministic_skipped": [{}]},
                    }
                ),
                encoding="utf-8",
            )

            with patch.object(
                sys,
                "argv",
                [
                    "aggregate_ablation.py",
                    "--input-root",
                    str(input_root),
                    "--baseline-root",
                    str(baseline_root),
                    "--output-root",
                    str(output_root),
                ],
            ):
                self.assertEqual(module.main(), 0)

            with (output_root / "results.csv").open(encoding="utf-8", newline="") as handle:
                rows = list(csv.DictReader(handle))
            with (output_root / "summary.csv").open(encoding="utf-8", newline="") as handle:
                summary_rows = list(csv.DictReader(handle))

        self.assertEqual(rows[0]["task_id"], "task_001")
        self.assertEqual(rows[0]["unsupported_intent_types"], "bgp_export_constraint")
        self.assertEqual(summary_rows[0]["group"], "baseline")
        self.assertEqual(summary_rows[0]["unsupported_intent_type_count"], "1")


if __name__ == "__main__":
    unittest.main()
