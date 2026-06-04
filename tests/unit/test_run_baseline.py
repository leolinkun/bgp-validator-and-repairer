from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

PROJECT_ROOT = Path(__file__).resolve().parents[2]
SRC_ROOT = PROJECT_ROOT / "src"
if str(SRC_ROOT) not in sys.path:
    sys.path.insert(0, str(SRC_ROOT))

from scripts import run_baseline


class RunBaselineInteractiveTests(unittest.TestCase):
    def test_prompt_for_next_property_type_accepts_only_y(self):
        self.assertTrue(
            run_baseline.prompt_for_next_property_type(
                "export_constraint",
                read_input=lambda _prompt: "y",
                print_fn=lambda *args, **kwargs: None,
            )
        )
        self.assertFalse(
            run_baseline.prompt_for_next_property_type(
                "export_constraint",
                read_input=lambda _prompt: "n",
                print_fn=lambda *args, **kwargs: None,
            )
        )

    def test_main_prompts_and_continues_on_y(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            output_root = tmp / "runs"
            bucket_dir = output_root / "_by_type"
            bucket_dir.mkdir(parents=True, exist_ok=True)
            (bucket_dir / "export_constraint.json").write_text(
                json.dumps({"task_ids": ["task_001"]}, indent=2) + "\n",
                encoding="utf-8",
            )

            with patch("builtins.input", return_value="y") as mock_input:
                with patch.object(
                    sys,
                    "argv",
                    [
                        "run_baseline.py",
                        "--property-type",
                        "export_constraint",
                        "--cases-root",
                        str(tmp / "cases"),
                        "--output-root",
                        str(output_root),
                    ],
                ):
                    exit_code = run_baseline.main()

            self.assertEqual(exit_code, 0)
            self.assertEqual(mock_input.call_count, 1)
            self.assertIn("export_constraint", mock_input.call_args.args[0])

    def test_main_stops_when_confirmation_is_not_y(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            output_root = tmp / "runs"
            bucket_dir = output_root / "_by_type"
            bucket_dir.mkdir(parents=True, exist_ok=True)
            (bucket_dir / "export_constraint.json").write_text(
                json.dumps({"task_ids": ["task_001"]}, indent=2) + "\n",
                encoding="utf-8",
            )

            with patch("builtins.input", return_value="n") as mock_input:
                with patch.object(
                    sys,
                    "argv",
                    [
                        "run_baseline.py",
                        "--property-type",
                        "export_constraint",
                        "--cases-root",
                        str(tmp / "cases"),
                        "--output-root",
                        str(output_root),
                    ],
                ):
                    exit_code = run_baseline.main()

            self.assertEqual(exit_code, 1)
            self.assertEqual(mock_input.call_count, 1)


if __name__ == "__main__":
    unittest.main()
