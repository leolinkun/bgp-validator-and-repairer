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

from bgp_validator.config import AppConfig
from bgp_validator.pipeline import Pipeline
from tests.helpers.batfish import FakeBatfishBackend
from tests.helpers.fakes import FakeTextLLM


class NetConfBenchPipelineTests(unittest.TestCase):
    def test_properties_json_checks_are_merged_into_stage_summary(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            case_dir = tmp / "task_test"
            configs_dir = case_dir / "configs"
            configs_dir.mkdir(parents=True)
            (case_dir / "intent.txt").write_text("No natural-language checks.", encoding="utf-8")
            (case_dir / "topology.json").write_text(
                json.dumps(
                    {
                        "nodes": [{"name": "AS1_R1", "AS": 1}, {"name": "AS2_R1", "AS": 2}],
                        "edges": [
                            {
                                "node1": {
                                    "name": "AS1_R1",
                                    "interface": "GigabitEthernet0/1",
                                    "ip address": "172.16.12.1/30",
                                },
                                "node2": {
                                    "name": "AS2_R1",
                                    "interface": "GigabitEthernet0/1",
                                    "ip address": "172.16.12.2/30",
                                },
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )
            (case_dir / "properties.json").write_text(
                json.dumps(
                    [
                        {
                            "property_id": "prop_iso",
                            "type": "isolation",
                            "scope": {"at": "AS1_R1"},
                            "predicate": {"prefix": "10.2.3.0/24"},
                            "expect": True,
                        }
                    ]
                ),
                encoding="utf-8",
            )
            (configs_dir / "AS1_R1.cfg").write_text(
                "\n".join(
                    [
                        "hostname AS1_R1",
                        "interface GigabitEthernet0/1",
                        " ip address 172.16.12.1 255.255.255.252",
                        "!",
                        "router bgp 1",
                        " neighbor 172.16.12.2 remote-as 2",
                        "!",
                        "end",
                        "",
                    ]
                ),
                encoding="utf-8",
            )
            (configs_dir / "AS2_R1.cfg").write_text(
                "\n".join(
                    [
                        "hostname AS2_R1",
                        "interface GigabitEthernet0/1",
                        " ip address 172.16.12.2 255.255.255.252",
                        "!",
                        "router bgp 2",
                        " neighbor 172.16.12.1 remote-as 1",
                        "!",
                        "end",
                        "",
                    ]
                ),
                encoding="utf-8",
            )
            config = AppConfig(
                project_root=PROJECT_ROOT,
                runs_dir=tmp / "runs",
                llm_provider="OPENAI",
                llm_model="test-model",
                openai_api_key="test-key",
                google_api_key=None,
                deepseek_api_key=None,
                active_llm_api_key="test-key",
                max_repair_rounds=5,
                batfish_host="localhost",
                batfish_network="test-network",
            )
            backend = FakeBatfishBackend(
                rows_by_question={
                    "fileParseStatus": [],
                    "parseWarning": [],
                    "undefinedReferences": [],
                    "referencedStructures": [],
                    "definedStructures": [],
                    "unusedStructures": [],
                    "nodeProperties": [],
                    "interfaceProperties": [],
                    "bgpProcessConfiguration": [],
                    "bgpPeerConfiguration": [],
                    "bgpSessionCompatibility": [],
                    "bgpSessionStatus": [],
                    "bgpRib": [],
                    "routes": [],
                }
            )

            with patch("bgp_validator.pipeline.AppConfig.from_env", return_value=config), patch(
                "bgp_validator.pipeline.build_chat_model",
                return_value=FakeTextLLM(lambda prompt: '{"intents": []}'),
            ):
                pipeline = Pipeline(PROJECT_ROOT, batfish_backend=backend)
                report, run_dir = pipeline.run_case(case_dir)

            summary = json.loads((run_dir / "stage_summary.json").read_text(encoding="utf-8"))
            self.assertEqual(report.status, "success", [issue.message for issue in report.issues])
            self.assertIn("bgp_isolation", summary["intent_check_types"])
            self.assertEqual(summary["intent_check_count"], 1)


if __name__ == "__main__":
    unittest.main()
