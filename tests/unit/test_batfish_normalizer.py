from __future__ import annotations

import sys
import unittest
from pathlib import Path

from pybatfish.datamodel.primitives import FileLines

PROJECT_ROOT = Path(__file__).resolve().parents[2]
SRC_ROOT = PROJECT_ROOT / "src"
if str(SRC_ROOT) not in sys.path:
    sys.path.insert(0, str(SRC_ROOT))

from bgp_validator.verifiers.batfish_normalizer import BatfishRowNormalizer


class _InterfaceObject:
    def __init__(self, hostname: str, interface: str):
        self.hostname = hostname
        self.interface = interface


class BatfishRowNormalizerTests(unittest.TestCase):
    def setUp(self):
        self.normalizer = BatfishRowNormalizer({"r1": "R1", "r2": "R2"})

    def test_normalize_parse_row_uses_filename_to_resolve_node(self):
        row = {
            "File_Name": "configs/R1.cfg",
            "Status": "FAILED",
            "Details": "parse failed",
        }

        normalized = self.normalizer.normalize_parse_row("fileParseStatus", row)

        self.assertEqual(normalized.node, "R1")
        self.assertEqual(normalized.filename, "configs/R1.cfg")
        self.assertEqual(normalized.normalized_row["status"], "FAILED")
        self.assertEqual(normalized.normalized_row["detail"], "parse failed")

    def test_normalize_warning_row_extracts_source_lines_and_text(self):
        row = {
            "Filename": "configs/R1.cfg",
            "Line": 7,
            "Comment": "bad line",
            "Text": " neighbor x remote-as y",
            "Source_Lines": FileLines(filename="configs/R1.cfg", lines=[7]),
        }

        normalized = self.normalizer.normalize_warning_row(row)

        self.assertEqual(normalized.node, "R1")
        self.assertEqual(normalized.normalized_row["line"], 7)
        self.assertEqual(normalized.normalized_row["comment"], "bad line")
        self.assertEqual(normalized.normalized_row["text"], "neighbor x remote-as y")
        self.assertEqual(normalized.normalized_row["source_lines"]["lines"], [7])

    def test_normalize_reference_row_maps_structure_fields(self):
        row = {
            "Node": "r1",
            "Structure_Type": "Routing_Policy",
            "Structure_Name": "RM_IN_R2",
            "Usage": "route-map",
            "Remote_Node": "r2",
        }

        normalized = self.normalizer.normalize_reference_row("referencedStructures", row)

        self.assertEqual(normalized.node, "R1")
        self.assertEqual(normalized.neighbor, "R2")
        self.assertEqual(normalized.normalized_row["structure_type"], "route-map")
        self.assertEqual(normalized.normalized_row["structure_name"], "RM_IN_R2")

    def test_normalize_fact_rows_supports_route_and_peer_questions(self):
        route_rows = self.normalizer.normalize_fact_rows(
            "routes",
            [
                {
                    "Node": "r1",
                    "Network": "10.0.0.0/24",
                    "Best": True,
                    "As_Path": "65002 65003",
                    "Received_From_IP": "10.0.12.2",
                }
            ],
        )
        peer_rows = self.normalizer.normalize_fact_rows(
            "bgpPeerConfiguration",
            [{"Node": "r1", "Remote_Node": "r2", "Peer_Address": "10.0.12.2"}],
        )

        self.assertEqual(route_rows[0].node, "R1")
        self.assertEqual(route_rows[0].normalized_row["prefix"], "10.0.0.0/24")
        self.assertTrue(route_rows[0].normalized_row["is_best"])
        self.assertEqual(route_rows[0].normalized_row["as_path"], "65002 65003")
        self.assertEqual(route_rows[0].normalized_row["received_from_ip"], "10.0.12.2")
        self.assertEqual(peer_rows[0].node, "R1")
        self.assertEqual(peer_rows[0].neighbor, "R2")
        self.assertEqual(peer_rows[0].normalized_row["peer_ip"], "10.0.12.2")

    def test_normalize_interface_properties_supports_batfish_interface_object(self):
        rows = self.normalizer.normalize_fact_rows(
            "interfaceProperties",
            [
                {
                    "Interface": {"hostname": "r1", "interface": "Loopback0"},
                    "Primary_Address": "1.1.1.1/32",
                }
            ],
        )

        self.assertEqual(rows[0].node, "R1")
        self.assertEqual(rows[0].normalized_row["interface"], "Loopback0")
        self.assertEqual(rows[0].normalized_row["primary_address"], "1.1.1.1/32")

    def test_normalize_interface_properties_supports_pybatfish_interface_value(self):
        rows = self.normalizer.normalize_fact_rows(
            "interfaceProperties",
            [
                {
                    "Interface": _InterfaceObject(hostname="r1", interface="Loopback0"),
                    "Primary_Address": "1.1.1.1/32",
                }
            ],
        )

        self.assertEqual(rows[0].node, "R1")
        self.assertEqual(rows[0].normalized_row["interface"], "Loopback0")
        self.assertEqual(rows[0].normalized_row["primary_address"], "1.1.1.1/32")

    def test_normalize_raw_json_node_objects_from_batfish_rows(self):
        peer_rows = self.normalizer.normalize_fact_rows(
            "bgpPeerConfiguration",
            [
                {
                    "Node": {"id": "node-r1", "name": "r1"},
                    "Remote_Node": {"id": "node-r2", "name": "r2"},
                    "Remote_IP": {"schema": "Ip", "value": "10.0.12.2"},
                    "Remote_AS": "2",
                }
            ],
        )
        session_rows = self.normalizer.normalize_fact_rows(
            "bgpSessionCompatibility",
            [
                {
                    "Node": {"id": "node-r1", "name": "r1"},
                    "Remote_Node": {"id": "node-r2", "name": "r2"},
                    "Configured_Status": "UNIQUE_MATCH",
                }
            ],
        )

        self.assertEqual(peer_rows[0].node, "R1")
        self.assertEqual(peer_rows[0].neighbor, "R2")
        self.assertEqual(peer_rows[0].normalized_row["peer_ip"], "10.0.12.2")
        self.assertEqual(session_rows[0].node, "R1")
        self.assertEqual(session_rows[0].neighbor, "R2")
        self.assertEqual(session_rows[0].normalized_row["status"], "UNIQUE_MATCH")

    def test_flatten_normalized_row_preserves_core_fields(self):
        normalized = self.normalizer.normalize_parse_row(
            "fileParseStatus",
            {"File_Name": "configs/R1.cfg", "Status": "FAILED", "Details": "parse failed"},
        )

        flattened = self.normalizer.flatten_normalized_row(normalized)

        self.assertEqual(flattened["question_name"], "fileParseStatus")
        self.assertEqual(flattened["node"], "R1")
        self.assertEqual(flattened["filename"], "configs/R1.cfg")
        self.assertEqual(flattened["status"], "FAILED")

    def test_normalize_bgp_peer_row_keeps_empty_policy_lists_empty(self):
        rows = self.normalizer.normalize_fact_rows(
            "bgpPeerConfiguration",
            [
                {
                    "Node": "r1",
                    "Remote_Node": "r2",
                    "Peer_Address": "10.0.12.2",
                    "Import_Policy": [],
                    "Export_Policy": [],
                }
            ],
        )

        self.assertEqual(rows[0].normalized_row["import_policy"], "")
        self.assertEqual(rows[0].normalized_row["export_policy"], "")

    def test_contains_unsupported_comment_filters_expected_phrase(self):
        self.assertTrue(self.normalizer.contains_unsupported_comment("This feature is not currently supported"))
        self.assertFalse(self.normalizer.contains_unsupported_comment("regular parser warning"))


if __name__ == "__main__":
    unittest.main()
