from __future__ import annotations

import sys
import unittest
from pathlib import Path
from unittest.mock import patch

PROJECT_ROOT = Path(__file__).resolve().parents[2]
SRC_ROOT = PROJECT_ROOT / "src"
if str(SRC_ROOT) not in sys.path:
    sys.path.insert(0, str(SRC_ROOT))

from bgp_validator import cli


class CliBootstrapTests(unittest.TestCase):
    def test_project_root_points_to_repository_root(self):
        self.assertEqual(cli._project_root(), PROJECT_ROOT)

    def test_create_pipeline_uses_project_root(self):
        sentinel = object()
        with patch("bgp_validator.cli.Pipeline", return_value=sentinel) as pipeline_cls:
            pipeline = cli._create_pipeline()

        self.assertIs(pipeline, sentinel)
        pipeline_cls.assert_called_once_with(PROJECT_ROOT)


if __name__ == "__main__":
    unittest.main()
