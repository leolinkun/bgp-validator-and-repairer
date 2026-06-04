from __future__ import annotations

import importlib.util
import json
import re
import sys
import tempfile
import unittest
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[2]
SRC_ROOT = PROJECT_ROOT / "src"
if str(SRC_ROOT) not in sys.path:
    sys.path.insert(0, str(SRC_ROOT))

from tests.helpers.fakes import FakeTextLLM


def _load_import_script():
    script_path = PROJECT_ROOT / "scripts" / "import_netconfbench_tasks.py"
    spec = importlib.util.spec_from_file_location("import_netconfbench_tasks", script_path)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


def _load_generate_script():
    script_path = PROJECT_ROOT / "scripts" / "generate_netconfbench_configs.py"
    spec = importlib.util.spec_from_file_location("generate_netconfbench_configs", script_path)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


class NetConfBenchImportTests(unittest.TestCase):
    def test_import_task_000_writes_case_structure(self):
        module = _load_import_script()
        with tempfile.TemporaryDirectory() as tmpdir:
            result = module.import_task(
                "task_000",
                PROJECT_ROOT / "NetConfBench",
                Path(tmpdir),
                overwrite=False,
            )
            case_dir = Path(tmpdir) / "task_000"

            self.assertEqual(result["status"], "imported")
            self.assertTrue((case_dir / "intent.txt").exists())
            self.assertTrue((case_dir / "topology.json").exists())
            self.assertTrue((case_dir / "metadata.json").exists())
            self.assertTrue((case_dir / "properties.json").exists())
            self.assertTrue((case_dir / "configs").is_dir())

            properties = json.loads((case_dir / "properties.json").read_text(encoding="utf-8"))
            self.assertEqual([prop["type"] for prop in properties], ["route_aggregation", "community_tagging", "export_constraint"])
            self.assertEqual(properties[0]["predicate"]["components"], ["10.1.1.0/24", "10.1.2.0/24", "10.1.3.0/24"])
            self.assertEqual(properties[1]["predicate"]["prefix"], "10.2.2.0/24")
            self.assertEqual(properties[2]["predicate"]["prefix"], "10.3.2.0/24")

    def test_import_task_085_writes_isolation_property(self):
        module = _load_import_script()
        with tempfile.TemporaryDirectory() as tmpdir:
            module.import_task("task_085", PROJECT_ROOT / "NetConfBench", Path(tmpdir), overwrite=False)
            properties = json.loads((Path(tmpdir) / "task_085" / "properties.json").read_text(encoding="utf-8"))

            self.assertEqual(len(properties), 1)
            self.assertEqual(properties[0]["type"], "isolation")
            self.assertEqual(properties[0]["predicate"]["prefix"], "10.4.3.0/24")

    def test_generate_baseline_configs_for_imported_task(self):
        importer = _load_import_script()
        generator = _load_generate_script()
        with tempfile.TemporaryDirectory() as tmpdir:
            output_root = Path(tmpdir)
            importer.import_task("task_000", PROJECT_ROOT / "NetConfBench", output_root, overwrite=False)
            result = generator.generate_for_task(
                task_id="task_000",
                netconfbench_root=PROJECT_ROOT / "NetConfBench",
                target_root=output_root,
                adapter=None,
                max_retries=1,
                validate_with_batfish=False,
                accept_property_pass=False,
                resume=False,
                baseline_only=True,
                app_config=None,
            )

            configs = sorted((output_root / "task_000" / "configs").glob("*.cfg"))
            self.assertEqual(result["status"], "generated")
            self.assertEqual(len(configs), 9)
            self.assertIn("router bgp", configs[0].read_text(encoding="utf-8"))

    def test_generate_per_node_configs_uses_one_block_per_node(self):
        importer = _load_import_script()
        generator = _load_generate_script()

        def responder(prompt: str) -> str:
            match = re.search(r"one node:\s*(AS\d+_R\d+)\.", prompt)
            assert match is not None, prompt
            node = match.group(1)
            return (
                f"=== CONFIG: {node} ===\n"
                f"hostname {node}\n"
                "!\n"
                f"=== END CONFIG ===\n"
            )

        with tempfile.TemporaryDirectory() as tmpdir:
            output_root = Path(tmpdir)
            importer.import_task("task_000", PROJECT_ROOT / "NetConfBench", output_root, overwrite=False)
            result = generator.generate_for_task(
                task_id="task_000",
                netconfbench_root=PROJECT_ROOT / "NetConfBench",
                target_root=output_root,
                adapter=FakeTextLLM(responder),
                max_retries=1,
                generation_mode="per-node",
                validate_with_batfish=False,
                accept_property_pass=False,
                resume=False,
                baseline_only=False,
                app_config=None,
            )

            configs = sorted((output_root / "task_000" / "configs").glob("*.cfg"))
            self.assertEqual(result["status"], "generated")
            self.assertEqual(result["generation_mode"], "per-node")
            self.assertEqual(len(configs), 9)
            self.assertIn("hostname AS1_R1", configs[0].read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
