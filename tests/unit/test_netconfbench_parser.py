from __future__ import annotations

import sys
import unittest
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[2]
SRC_ROOT = PROJECT_ROOT / "src"
if str(SRC_ROOT) not in sys.path:
    sys.path.insert(0, str(SRC_ROOT))

from bgp_validator.integrations.netconfbench import expand_property_prefixes, parse_config_blocks, parse_task, resolve_prefix


class NetConfBenchParserTests(unittest.TestCase):
    def test_parse_task_000_resolves_export_constraint_prefix(self):
        task = parse_task("task_000", PROJECT_ROOT / "NetConfBench")

        self.assertEqual(task.task_id, "task_000")
        self.assertEqual(task.prefix_origins["3"]["SERV"], "10.3.2.0/24")
        self.assertEqual(len(task.topology["nodes"]), 9)
        self.assertGreater(len(task.topology["edges"]), 0)

        export_prop = next(prop for prop in task.properties if prop["type"] == "export_constraint")
        expanded, reason = expand_property_prefixes(export_prop, task)
        self.assertEqual(reason, "")
        self.assertIsNotNone(expanded)
        self.assertEqual(expanded.predicate["prefix"], "10.3.2.0/24")

    def test_parse_isolation_task(self):
        task = parse_task("task_085", PROJECT_ROOT / "NetConfBench")
        isolation_prop = next(prop for prop in task.properties if prop["type"] == "isolation")
        expanded, reason = expand_property_prefixes(isolation_prop, task)

        self.assertEqual(reason, "")
        self.assertIsNotNone(expanded)
        self.assertEqual(expanded.type, "isolation")
        self.assertEqual(expanded.predicate["prefix"], "10.4.3.0/24")

    def test_parse_task_117_keeps_requirements_text(self):
        task = parse_task("task_117", PROJECT_ROOT / "NetConfBench")

        self.assertIn("Ensure community", task.requirements_text)
        self.assertEqual(resolve_prefix({"type": "external_role", "as_num": "1", "role": "SERV"}, task.prefix_origins), "10.1.2.0/24")

    def test_parse_all_metadata_tasks_smoke(self):
        metadata_paths = sorted((PROJECT_ROOT / "NetConfBench" / "metadata").glob("task_*.json"))
        self.assertEqual(len(metadata_paths), 500)
        for path in metadata_paths:
            task = parse_task(path.stem, PROJECT_ROOT / "NetConfBench")
            self.assertEqual(len(task.properties), len(task.metadata.get("properties", [])))
            self.assertGreater(len(task.topology["nodes"]), 0)

    def test_parse_config_blocks(self):
        configs = parse_config_blocks(
            """
=== CONFIG: AS1_R1 ===
hostname AS1_R1
!
=== END CONFIG ===
=== CONFIG: AS2_R1 ===
hostname AS2_R1
!
=== END CONFIG ===
"""
        )

        self.assertEqual(sorted(configs), ["AS1_R1", "AS2_R1"])
        self.assertIn("hostname AS1_R1", configs["AS1_R1"])


if __name__ == "__main__":
    unittest.main()
