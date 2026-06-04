from __future__ import annotations

from pathlib import Path
from typing import Any

from bgp_validator.models import NormalizedBatfishRow
from bgp_validator.utils import to_json_safe
from bgp_validator.verifiers.common import row_get


class BatfishRowNormalizer:
    def __init__(self, canonical_nodes: dict[str, str] | None = None):
        self.canonical_nodes = canonical_nodes or {}

    def normalize_parse_row(self, question_name: str, row: dict[str, Any]) -> NormalizedBatfishRow:
        source_lines = self.extract_source_lines(row_get(row, "Source_Lines", "SourceLines"))
        filename = self.first_nonempty(row_get(row, "File_Name", "Filename"), source_lines.get("filename"))
        node = self.canonicalize_node(self.filename_to_node(filename))
        status = self.first_nonempty(row_get(row, "Status"))
        detail = self.first_nonempty(row_get(row, "Details", "Detail", "Error"))
        normalized = {
            "filename": filename,
            "status": status,
            "detail": detail,
            "source_lines": source_lines,
            "canonical_node": node,
        }
        resolution_status = "resolved" if filename and node else "unresolved"
        return NormalizedBatfishRow(
            question_name=question_name,
            node=node,
            filename=filename,
            resolution_status=resolution_status,
            raw_row_json=to_json_safe(row),
            normalized_row=to_json_safe(normalized),
        )

    def normalize_warning_row(self, row: dict[str, Any]) -> NormalizedBatfishRow:
        source_lines = self.extract_source_lines(row_get(row, "Source_Lines", "SourceLines"))
        filename = self.first_nonempty(row_get(row, "Filename", "File_Name"), source_lines.get("filename"))
        node = self.canonicalize_node(self.filename_to_node(filename))
        comment = self.first_nonempty(row_get(row, "Comment", "Details", "Detail"))
        line = row_get(row, "Line", "Lines")
        text = self.first_nonempty(row_get(row, "Text", "Line_Text", "LineText"))
        normalized = {
            "filename": filename,
            "line": line,
            "text": text,
            "comment": comment,
            "source_lines": source_lines,
            "canonical_node": node,
        }
        resolution_status = "resolved" if filename and node else "unresolved"
        return NormalizedBatfishRow(
            question_name="parseWarning",
            node=node,
            filename=filename,
            resolution_status=resolution_status,
            raw_row_json=to_json_safe(row),
            normalized_row=to_json_safe(normalized),
        )

    def normalize_reference_row(self, question_name: str, row: dict[str, Any]) -> NormalizedBatfishRow:
        source_lines = self.extract_source_lines(row_get(row, "Source_Lines", "SourceLines"))
        filename = self.first_nonempty(row_get(row, "File_Name", "Filename"), source_lines.get("filename"))
        raw_node = self.first_nonempty(
            row_get(row, "Node", "Hostname", "Source_Node", "Local_Node", "Device", "Nodes"),
            self.filename_to_node(filename),
        )
        node = self.canonicalize_node(raw_node)
        structure_type = self.normalize_structure_type(row_get(row, "Structure_Type", "StructureType", "Struct_Type", "Type"))
        structure_name = self.first_nonempty(row_get(row, "Structure_Name", "StructureName", "Name", "Ref_Name"))
        neighbor = self.canonicalize_node(self.first_nonempty(row_get(row, "Remote_Node", "RemoteNode"))) or None
        usage = self.first_nonempty(row_get(row, "Context", "Usage", "Type"))
        normalized = {
            "structure_type": structure_type,
            "structure_name": structure_name,
            "usage": usage,
            "filename": filename,
            "source_lines": source_lines,
            "canonical_node": node,
        }
        resolution_status = "resolved" if node and structure_name else ("partially_resolved" if node or structure_name else "unresolved")
        return NormalizedBatfishRow(
            question_name=question_name,
            node=node,
            neighbor=neighbor,
            filename=filename,
            resolution_status=resolution_status,
            raw_row_json=to_json_safe(row),
            normalized_row=to_json_safe(normalized),
        )

    def normalize_fact_rows(self, question_name: str, rows: list[dict[str, Any]]) -> list[NormalizedBatfishRow]:
        normalizer = {
            "nodeProperties": self._normalize_node_properties_row,
            "interfaceProperties": self._normalize_interface_properties_row,
            "bgpProcessConfiguration": self._normalize_bgp_process_row,
            "bgpPeerConfiguration": self._normalize_bgp_peer_row,
            "bgpSessionCompatibility": self._normalize_bgp_session_compatibility_row,
            "bgpSessionStatus": self._normalize_bgp_session_status_row,
            "bgpRib": self._normalize_route_row,
            "routes": self._normalize_route_row,
        }.get(question_name)
        if normalizer is None:
            return []
        return [normalizer(question_name, row) for row in rows]

    @staticmethod
    def flatten_normalized_row(row: NormalizedBatfishRow) -> dict[str, Any]:
        return {
            "question_name": row.question_name,
            "node": row.node,
            "neighbor": row.neighbor,
            "filename": row.filename,
            "resolution_status": row.resolution_status,
            "raw_row": row.raw_row_json,
            "raw_row_json": row.raw_row_json,
            **row.normalized_row,
        }

    @staticmethod
    def contains_unsupported_comment(comment: str) -> bool:
        return "not currently supported" in comment.lower()

    def canonicalize_node(self, node: str) -> str:
        safe_node = to_json_safe(node)
        if isinstance(safe_node, dict):
            text = self.first_nonempty(
                safe_node.get("name"),
                safe_node.get("hostname"),
                safe_node.get("value"),
                safe_node.get("Node"),
                safe_node.get("Hostname"),
            )
        else:
            text = self.safe_str(safe_node).strip()
        if not text:
            return ""
        if not self.canonical_nodes:
            return text
        return self.canonical_nodes.get(text.lower(), text if text in self.canonical_nodes.values() else "")

    @staticmethod
    def safe_str(value: Any) -> str:
        if value is None:
            return ""
        return str(value)

    def first_nonempty(self, *values: Any) -> str:
        for value in values:
            text = self.safe_str(value).strip()
            if text:
                return text
        return ""

    def scalar_str(self, value: Any) -> str:
        safe_value = to_json_safe(value)
        if isinstance(safe_value, dict):
            return self.first_nonempty(
                safe_value.get("value"),
                safe_value.get("name"),
                safe_value.get("hostname"),
                safe_value.get("interface"),
                safe_value.get("_repr"),
            )
        return self.first_nonempty(safe_value)

    def normalize_policy_value(self, value: Any) -> str:
        safe_value = to_json_safe(value)
        if safe_value in (None, "", [], ()):
            return ""
        if isinstance(safe_value, (list, tuple)):
            for item in safe_value:
                text = self.safe_str(item).strip()
                if text:
                    return text
            return ""
        text = self.safe_str(safe_value).strip()
        return "" if text == "[]" else text

    @staticmethod
    def filename_to_node(filename: str) -> str:
        if not filename:
            return ""
        return Path(filename).stem

    def extract_source_lines(self, value: Any) -> dict[str, Any]:
        safe_value = to_json_safe(value)
        if isinstance(safe_value, dict):
            filename = self.first_nonempty(
                safe_value.get("filename"),
                safe_value.get("Filename"),
                safe_value.get("file_name"),
                safe_value.get("File_Name"),
            )
            lines = safe_value.get("lines") or safe_value.get("Lines") or []
            if not isinstance(lines, list):
                lines = [lines] if lines else []
            return {
                "filename": filename,
                "lines": lines,
            }
        return {"filename": "", "lines": []}

    def bool_or_none(self, value: Any) -> bool | None:
        if isinstance(value, bool):
            return value
        text = self.safe_str(value).strip().lower()
        if text in {"true", "yes", "1", "best", "selected"}:
            return True
        if text in {"false", "no", "0"}:
            return False
        return None

    def normalize_structure_type(self, value: Any) -> str:
        text = self.safe_str(value).strip().lower().replace("_", "-")
        aliases = {
            "routing-policy": "route-map",
        }
        normalized = aliases.get(text, text)
        if "community-list" in normalized:
            return "community-list"
        return normalized

    def _normalize_node_properties_row(self, question_name: str, row: dict[str, Any]) -> NormalizedBatfishRow:
        node = self.canonicalize_node(self.first_nonempty(row_get(row, "Node", "Hostname", "Name")))
        normalized = {"name": node}
        return NormalizedBatfishRow(
            question_name=question_name,
            node=node,
            resolution_status="resolved" if node else "unresolved",
            raw_row_json=to_json_safe(row),
            normalized_row=to_json_safe(normalized),
        )

    def _normalize_interface_properties_row(self, question_name: str, row: dict[str, Any]) -> NormalizedBatfishRow:
        raw_interface = row_get(row, "Interface", "Interface_Name", "Name")
        interface_node = ""
        interface_name = ""
        if isinstance(raw_interface, dict):
            interface_node = self.first_nonempty(row_get(raw_interface, "hostname", "Hostname", "Node"))
            interface_name = self.first_nonempty(row_get(raw_interface, "interface", "Interface", "Name"))
        elif raw_interface is not None:
            interface_node = self.first_nonempty(
                getattr(raw_interface, "hostname", ""),
                getattr(raw_interface, "Hostname", ""),
                getattr(raw_interface, "node", ""),
            )
            interface_name = self.first_nonempty(
                getattr(raw_interface, "interface", ""),
                getattr(raw_interface, "Interface", ""),
                getattr(raw_interface, "name", ""),
            )
        node = self.canonicalize_node(self.first_nonempty(row_get(row, "Node", "Hostname"), interface_node))
        interface = self.first_nonempty(interface_name, raw_interface)
        primary_address = self.first_nonempty(
            row_get(row, "Primary_Address", "PrimaryAddress", "All_Prefixes", "Prefixes")
        )
        normalized = {
            "interface": interface,
            "primary_address": primary_address,
        }
        resolution_status = "resolved" if node and interface else ("partially_resolved" if node or interface else "unresolved")
        return NormalizedBatfishRow(
            question_name=question_name,
            node=node,
            resolution_status=resolution_status,
            raw_row_json=to_json_safe(row),
            normalized_row=to_json_safe(normalized),
        )

    def _normalize_bgp_process_row(self, question_name: str, row: dict[str, Any]) -> NormalizedBatfishRow:
        node = self.canonicalize_node(row_get(row, "Node", "Hostname"))
        local_as = self.scalar_str(row_get(row, "Local_AS", "LocalAs", "LocalAsn", "AS_Number"))
        normalized = {"local_as": local_as}
        resolution_status = "resolved" if node and local_as else ("partially_resolved" if node or local_as else "unresolved")
        return NormalizedBatfishRow(
            question_name=question_name,
            node=node,
            resolution_status=resolution_status,
            raw_row_json=to_json_safe(row),
            normalized_row=to_json_safe(normalized),
        )

    def _normalize_bgp_peer_row(self, question_name: str, row: dict[str, Any]) -> NormalizedBatfishRow:
        node = self.canonicalize_node(row_get(row, "Node", "Hostname", "Local_Node"))
        neighbor = self.canonicalize_node(row_get(row, "Remote_Node", "RemoteNode", "Remote_Hostname")) or None
        local_ip = self.scalar_str(row_get(row, "Local_IP", "LocalIp", "LocalAddress"))
        remote_ip = self.scalar_str(row_get(row, "Remote_IP", "RemoteIp", "RemoteAddress", "Peer_Address"))
        peer_ip = self.first_nonempty(row_get(row, "Peer_Address", "PeerAddress"), remote_ip, local_ip)
        remote_as = self.scalar_str(row_get(row, "Remote_AS", "RemoteAs", "RemoteAsn", "Remote_AS_Number"))
        import_policy = self.normalize_policy_value(row_get(row, "Import_Policy", "ImportPolicy"))
        export_policy = self.normalize_policy_value(row_get(row, "Export_Policy", "ExportPolicy"))
        normalized = {
            "local_ip": local_ip,
            "remote_ip": remote_ip,
            "peer_ip": peer_ip,
            "remote_as": remote_as,
            "import_policy": import_policy,
            "export_policy": export_policy,
        }
        resolution_status = "resolved" if node and peer_ip else ("partially_resolved" if node or peer_ip else "unresolved")
        return NormalizedBatfishRow(
            question_name=question_name,
            node=node,
            neighbor=neighbor,
            resolution_status=resolution_status,
            raw_row_json=to_json_safe(row),
            normalized_row=to_json_safe(normalized),
        )

    def _normalize_bgp_session_compatibility_row(self, question_name: str, row: dict[str, Any]) -> NormalizedBatfishRow:
        node = self.canonicalize_node(row_get(row, "Node", "Local_Node", "Hostname"))
        neighbor = self.canonicalize_node(row_get(row, "Remote_Node", "RemoteNode")) or None
        status = self.scalar_str(row_get(row, "Configured_Status", "ConfiguredStatus", "Status"))
        normalized = {"status": status}
        resolution_status = "resolved" if node and neighbor and status else ("partially_resolved" if node and status else "unresolved")
        return NormalizedBatfishRow(
            question_name=question_name,
            node=node,
            neighbor=neighbor,
            resolution_status=resolution_status,
            raw_row_json=to_json_safe(row),
            normalized_row=to_json_safe(normalized),
        )

    def _normalize_bgp_session_status_row(self, question_name: str, row: dict[str, Any]) -> NormalizedBatfishRow:
        node = self.canonicalize_node(row_get(row, "Node", "Local_Node", "Hostname"))
        neighbor = self.canonicalize_node(row_get(row, "Remote_Node", "RemoteNode")) or None
        status = row_get(row, "Established_Status", "Session_Status", "Status")
        if isinstance(status, bool):
            status = "ESTABLISHED" if status else "NOT_ESTABLISHED"
        else:
            status = self.scalar_str(status)
        normalized = {"status": status}
        resolution_status = "resolved" if node and status else ("partially_resolved" if node else "unresolved")
        return NormalizedBatfishRow(
            question_name=question_name,
            node=node,
            neighbor=neighbor,
            resolution_status=resolution_status,
            raw_row_json=to_json_safe(row),
            normalized_row=to_json_safe(normalized),
        )

    def _normalize_route_row(self, question_name: str, row: dict[str, Any]) -> NormalizedBatfishRow:
        node = self.canonicalize_node(row_get(row, "Node", "Hostname"))
        prefix = self.scalar_str(row_get(row, "Network", "Prefix"))
        next_hop_ip = self.scalar_str(row_get(row, "Next_Hop_IP", "NextHopIp", "Next_Hop", "NextHop"))
        local_preference = self.scalar_str(row_get(row, "Local_Pref", "LocalPreference", "Local_Preference"))
        metric = self.scalar_str(row_get(row, "Metric", "MED", "Med"))
        protocol = self.scalar_str(row_get(row, "Protocol"))
        route_source = self.scalar_str(row_get(row, "Route_Source", "RouteSource", "From"))
        is_best = self.bool_or_none(row_get(row, "Best", "BestPath", "Best_Path", "Selected", "Is_Best", "Primary"))
        if is_best is None:
            status_val = row_get(row, "Status")
            if isinstance(status_val, list):
                is_best = "BEST" in status_val
        as_path = self.scalar_str(row_get(row, "As_Path", "AS_Path", "AsPath", "ASPath"))
        communities = row_get(row, "Communities", "Community", "Communities_Set")
        received_from_ip = self.scalar_str(row_get(row, "Received_From_IP", "ReceivedFromIp"))
        normalized = {
            "prefix": prefix,
            "next_hop_ip": next_hop_ip,
            "local_preference": local_preference,
            "metric": metric,
            "protocol": protocol,
            "route_source": route_source,
            "is_best": is_best,
            "as_path": as_path,
            "communities": to_json_safe(communities),
            "received_from_ip": received_from_ip,
        }
        resolution_status = "resolved" if node and prefix else ("partially_resolved" if node or prefix else "unresolved")
        return NormalizedBatfishRow(
            question_name=question_name,
            node=node,
            resolution_status=resolution_status,
            raw_row_json=to_json_safe(row),
            normalized_row=to_json_safe(normalized),
        )
