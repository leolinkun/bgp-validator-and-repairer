from __future__ import annotations

import json
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[2]
SRC_ROOT = PROJECT_ROOT / "src"
if str(SRC_ROOT) not in sys.path:
    sys.path.insert(0, str(SRC_ROOT))

from bgp_validator.io.case_loader import CaseLoader
from bgp_validator.tools.inject_errors import main


class ErrorInjectionTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = Path(tempfile.mkdtemp(prefix="error-injection-test-"))
        self.case_dir = self.temp_dir / "golden_case_example55"
        (self.case_dir / "golden_configs").mkdir(parents=True, exist_ok=True)
        (self.case_dir / "intent.txt").write_text(
            "1. Each device runs BGP. Prefer traffic from R1 to R4 via (R1, R2, R4) over (R1, R3, R4).",
            encoding="utf-8",
        )
        topology = {
            "nodes": [
                {"name": "R1", "AS": 65001, "lo0": "172.16.1.1/24"},
                {"name": "R2", "AS": 65002, "lo0": "172.16.2.1/24"},
                {"name": "R3", "AS": 65003, "lo0": "172.16.3.1/24"},
                {"name": "R4", "AS": 65004, "lo0": "172.16.4.1/24"},
            ],
            "edges": [
                {
                    "node1": {"name": "R1", "interface": "Gig0/0", "ip address": "10.0.12.1/30"},
                    "node2": {"name": "R2", "interface": "Gig0/0", "ip address": "10.0.12.2/30"},
                },
                {
                    "node1": {"name": "R1", "interface": "Gig0/1", "ip address": "10.0.13.1/30"},
                    "node2": {"name": "R3", "interface": "Gig0/0", "ip address": "10.0.13.2/30"},
                },
                {
                    "node1": {"name": "R2", "interface": "Gig0/1", "ip address": "10.0.24.1/30"},
                    "node2": {"name": "R4", "interface": "Gig0/0", "ip address": "10.0.24.2/30"},
                },
                {
                    "node1": {"name": "R3", "interface": "Gig0/1", "ip address": "10.0.34.1/30"},
                    "node2": {"name": "R4", "interface": "Gig0/1", "ip address": "10.0.34.2/30"},
                },
            ],
        }
        (self.case_dir / "topology.json").write_text(json.dumps(topology, indent=2), encoding="utf-8")
        expected_paths = {
            "checks": [
                {
                    "source": "R1",
                    "destination": "R4",
                    "preferred_path": ["R1", "R2", "R4"],
                    "disfavored_paths": [["R1", "R3", "R4"]],
                }
            ]
        }
        (self.case_dir / "expected_paths.json").write_text(
            json.dumps(expected_paths, indent=2),
            encoding="utf-8",
        )
        (self.case_dir / "metadata.json").write_text(
            json.dumps({"source_example_id": "example55"}, indent=2),
            encoding="utf-8",
        )
        configs = {
            "R1": """hostname R1
!
interface Gig0/0
 ip address 10.0.12.1 255.255.255.252
 description "To R2"
!
interface Gig0/1
 ip address 10.0.13.1 255.255.255.252
 description "To R3"
!
ip community-list 1 permit 100:0
!
route-map RM_IN_R2 permit 10
 match community 1
 set local-preference 200
 set community 100:0 additive
!
route-map RM_IN_R3 permit 10
 match community 1
 set local-preference 50
 set community 100:0 additive
!
router bgp 65001
 no synchronization
 bgp log-neighbor-changes
 neighbor 10.0.12.2 remote-as 65002
 neighbor 10.0.12.2 description "To R2"
 neighbor 10.0.12.2 send-community
 neighbor 10.0.12.2 route-map RM_IN_R2 in
 neighbor 10.0.13.2 remote-as 65003
 neighbor 10.0.13.2 description "To R3"
 neighbor 10.0.13.2 send-community
 neighbor 10.0.13.2 route-map RM_IN_R3 in
 network 172.16.1.0 mask 255.255.255.0
!""",
            "R2": """hostname R2
!
interface Gig0/0
 ip address 10.0.12.2 255.255.255.252
 description "To R1"
!
interface Gig0/1
 ip address 10.0.24.1 255.255.255.252
 description "To R4"
!
route-map RM_R2_FROM_R4 permit 10
 match community 1
 set community 100:0 additive
!
router bgp 65002
 no synchronization
 bgp log-neighbor-changes
 neighbor 10.0.12.1 remote-as 65001
 neighbor 10.0.12.1 send-community
 neighbor 10.0.24.2 remote-as 65004
 neighbor 10.0.24.2 send-community
 neighbor 10.0.24.2 route-map RM_R2_FROM_R4 in
 network 172.16.2.0 mask 255.255.255.0
!""",
            "R3": """hostname R3
!
interface Gig0/0
 ip address 10.0.13.2 255.255.255.252
 description "To R1"
!
interface Gig0/1
 ip address 10.0.34.1 255.255.255.252
 description "To R4"
!
route-map RM_R3_FROM_R4 permit 10
 match community 1
 set community 100:0 additive
!
router bgp 65003
 no synchronization
 bgp log-neighbor-changes
 neighbor 10.0.13.1 remote-as 65001
 neighbor 10.0.13.1 send-community
 neighbor 10.0.34.2 remote-as 65004
 neighbor 10.0.34.2 send-community
 neighbor 10.0.34.2 route-map RM_R3_FROM_R4 in
 network 172.16.3.0 mask 255.255.255.0
!""",
            "R4": """hostname R4
!
interface Gig0/0
 ip address 10.0.24.2 255.255.255.252
 description "To R2"
!
interface Gig0/1
 ip address 10.0.34.2 255.255.255.252
 description "To R3"
!
router bgp 65004
 no synchronization
 bgp log-neighbor-changes
 neighbor 10.0.24.1 remote-as 65002
 neighbor 10.0.24.1 send-community
 neighbor 10.0.34.1 remote-as 65003
 neighbor 10.0.34.1 send-community
 network 172.16.4.0 mask 255.255.255.0
!""",
        }
        for node, text in configs.items():
            (self.case_dir / "golden_configs" / f"{node}.cfg").write_text(text, encoding="utf-8")

    def tearDown(self):
        shutil.rmtree(self.temp_dir)

    def test_generates_all_levels_and_metadata(self):
        out_dir = self.temp_dir / "generated"
        rc = main(["--case", str(self.case_dir), "--out", str(out_dir), "--seed", "7", "--overwrite"])
        self.assertEqual(rc, 0)
        case_root = out_dir / "case01"
        for level in range(1, 5):
            case_dir = case_root / f"level{level}"
            self.assertTrue((case_dir / "configs").exists())
            self.assertTrue((case_dir / "intent.txt").exists())
            self.assertTrue((case_dir / "topology.json").exists())
            self.assertTrue((case_dir / "metadata.json").exists())
            metadata = json.loads((case_dir / "metadata.json").read_text(encoding="utf-8"))
            self.assertEqual(metadata["level"], level)
            self.assertEqual(metadata["source_example_id"], "example55")
            self.assertTrue(metadata["error_operations"])
            loaded = CaseLoader().load(case_dir)
            self.assertEqual(sorted(loaded.configs), ["R1", "R2", "R3", "R4"])

    def test_same_seed_is_reproducible(self):
        out_dir_a = self.temp_dir / "generated_a"
        out_dir_b = self.temp_dir / "generated_b"
        main(["--case", str(self.case_dir), "--out", str(out_dir_a), "--seed", "11", "--overwrite"])
        main(["--case", str(self.case_dir), "--out", str(out_dir_b), "--seed", "11", "--overwrite"])

        config_a = (out_dir_a / "case01" / "level3" / "configs" / "R1.cfg").read_text(encoding="utf-8")
        config_b = (out_dir_b / "case01" / "level3" / "configs" / "R1.cfg").read_text(encoding="utf-8")
        self.assertEqual(config_a, config_b)

        meta_a = json.loads((out_dir_a / "case01" / "level4" / "metadata.json").read_text(encoding="utf-8"))
        meta_b = json.loads((out_dir_b / "case01" / "level4" / "metadata.json").read_text(encoding="utf-8"))
        meta_a.pop("generated_at", None)
        meta_b.pop("generated_at", None)
        self.assertEqual(meta_a, meta_b)

    def test_different_seeds_change_selected_faults(self):
        out_dir_a = self.temp_dir / "generated_seed_a"
        out_dir_b = self.temp_dir / "generated_seed_b"
        main(["--case", str(self.case_dir), "--out", str(out_dir_a), "--seed", "1", "--overwrite"])
        main(["--case", str(self.case_dir), "--out", str(out_dir_b), "--seed", "99", "--overwrite"])
        meta_a = json.loads((out_dir_a / "case01" / "level2" / "metadata.json").read_text(encoding="utf-8"))
        meta_b = json.loads((out_dir_b / "case01" / "level2" / "metadata.json").read_text(encoding="utf-8"))
        self.assertNotEqual(
            [(item["node"], item["rule"]) for item in meta_a["error_operations"]],
            [(item["node"], item["rule"]) for item in meta_b["error_operations"]],
        )

    def test_missing_expected_paths_blocks_policy_levels(self):
        (self.case_dir / "expected_paths.json").unlink()
        out_dir = self.temp_dir / "generated_missing_policy"
        with self.assertRaises(ValueError):
            main(["--case", str(self.case_dir), "--out", str(out_dir), "--levels", "3", "--overwrite"])

    def test_injected_cases_do_not_remove_hostname(self):
        out_dir = self.temp_dir / "generated_no_hostname_fault"
        rc = main(["--case", str(self.case_dir), "--out", str(out_dir), "--seed", "7", "--overwrite"])
        self.assertEqual(rc, 0)

        case_root = out_dir / "case01"
        for level in range(1, 5):
            case_dir = case_root / f"level{level}"
            metadata = json.loads((case_dir / "metadata.json").read_text(encoding="utf-8"))
            self.assertFalse(any(item["rule"].startswith("delete-hostname-") for item in metadata["error_operations"]))
            for config_path in (case_dir / "configs").glob("*.cfg"):
                config = config_path.read_text(encoding="utf-8")
                self.assertRegex(config, r"(?m)^hostname\s+\S+$")

    def test_level3_has_fallback_for_strict_path_cases_without_route_maps(self):
        strict_case = self.temp_dir / "strict_case"
        (strict_case / "golden_configs").mkdir(parents=True, exist_ok=True)
        (strict_case / "intent.txt").write_text(
            "1. The BGP protocol is running on every device. Form BGP connections among the devices and "
            "adjust routing policies accordingly to mandate that packets sent from A to C follow the predefined "
            "path (A, B, C).",
            encoding="utf-8",
        )
        topology = {
            "nodes": [{"name": "A", "AS": 10}, {"name": "B", "AS": 20}, {"name": "C", "AS": 30}],
            "edges": [
                {
                    "node1": {"name": "A", "interface": "Fa0/0", "ip address": "10.0.0.1/31"},
                    "node2": {"name": "B", "interface": "Fa0/0", "ip address": "10.0.0.0/31"},
                },
                {
                    "node1": {"name": "B", "interface": "Fa0/1", "ip address": "10.0.0.3/31"},
                    "node2": {"name": "C", "interface": "Fa0/0", "ip address": "10.0.0.2/31"},
                },
            ],
        }
        (strict_case / "topology.json").write_text(json.dumps(topology, indent=2), encoding="utf-8")
        (strict_case / "expected_paths.json").write_text(
            json.dumps(
                {"checks": [{"source": "A", "destination": "C", "preferred_path": ["A", "B", "C"], "disfavored_paths": []}]},
                indent=2,
            ),
            encoding="utf-8",
        )
        for node, config in {
            "A": "hostname A\n!\nrouter bgp 10\n neighbor 10.0.0.0 remote-as 20\n neighbor 10.0.0.0 send-community\n!",
            "B": "hostname B\n!\nrouter bgp 20\n neighbor 10.0.0.1 remote-as 10\n neighbor 10.0.0.1 send-community\n neighbor 10.0.0.2 remote-as 30\n neighbor 10.0.0.2 send-community\n!",
            "C": "hostname C\n!\nrouter bgp 30\n neighbor 10.0.0.3 remote-as 20\n neighbor 10.0.0.3 send-community\n!",
        }.items():
            (strict_case / "golden_configs" / f"{node}.cfg").write_text(config, encoding="utf-8")

        out_dir = self.temp_dir / "strict_generated"
        rc = main(["--case", str(strict_case), "--out", str(out_dir), "--levels", "3", "--overwrite"])
        self.assertEqual(rc, 0)
        metadata = json.loads((out_dir / "case01" / "level3" / "metadata.json").read_text(encoding="utf-8"))
        self.assertEqual(metadata["error_families"], ["policy"])
        self.assertTrue(any(item["target"].startswith("send-community toward") for item in metadata["error_operations"]))


if __name__ == "__main__":
    unittest.main()
