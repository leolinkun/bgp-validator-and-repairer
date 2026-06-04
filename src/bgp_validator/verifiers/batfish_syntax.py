from __future__ import annotations

from pathlib import Path
from typing import Any

from bgp_validator.models import (
    BatfishFactBundle,
    BatfishSnapshotContext,
    Diagnostic,
)
from bgp_validator.utils import to_json_safe
from bgp_validator.verifiers.batfish_issue_builder import BatfishIssueBuilder
from bgp_validator.verifiers.batfish_normalizer import BatfishRowNormalizer
from bgp_validator.verifiers.batfish_query import (
    BatfishConnectionError,
    BatfishError,
    BatfishQueryError,
    BatfishQueryService,
    DefaultBatfishBackend,
)


class BatfishSyntaxVerifier:
    def __init__(
        self,
        batfish_host: str = "localhost",
        batfish_network: str = "langchain-bgp-validator",
        backend: DefaultBatfishBackend | None = None,
    ):
        self.batfish_host = batfish_host
        self.batfish_network = batfish_network
        self.backend = backend or DefaultBatfishBackend(batfish_host, batfish_network)
        self.query_service = BatfishQueryService(self.backend)
        self.normalizer = BatfishRowNormalizer()
        self.issue_builder = BatfishIssueBuilder(self.normalizer)

    def probe_connection(self) -> None:
        self.query_service.probe_connection()

    def init_snapshot(self, configs: dict[str, str], run_dir: str | Path | None = None) -> BatfishSnapshotContext:
        snapshot = self.query_service.init_snapshot(configs, run_dir=run_dir)
        self.normalizer.canonical_nodes = dict(self.query_service.canonical_nodes)
        return snapshot

    def delete_snapshot(self, snapshot_context: BatfishSnapshotContext | None = None) -> None:
        self.query_service.delete_snapshot(snapshot_context)

    def get_recorded_question_rows(self) -> dict[str, list[dict[str, Any]]]:
        return self.query_service.get_recorded_question_rows()

    def run_parse_checks(self, configs: dict[str, str], snapshot_context: BatfishSnapshotContext | None = None) -> list[Diagnostic]:
        parse_rows = self.query_service.query_required(snapshot_context, "fileParseStatus")
        warning_rows = self.query_service.query_required(snapshot_context, "parseWarning")
        return self.issue_builder.parse_rows_to_issues(parse_rows, warning_rows)

    def run_reference_checks(self, snapshot_context: BatfishSnapshotContext | None = None) -> list[Diagnostic]:
        undefined_rows = self.query_service.query_required(snapshot_context, "undefinedReferences")
        referenced_rows = self.query_service.query_required(snapshot_context, "referencedStructures")
        defined_rows = self.query_service.query_optional(snapshot_context, "definedStructures")
        unused_rows = self.query_service.query_optional(snapshot_context, "unusedStructures")
        return self.issue_builder.reference_rows_to_issues(
            undefined_rows,
            referenced_rows,
            defined_rows,
            unused_rows,
        )

    def collect_fact_bundle(self, snapshot_context: BatfishSnapshotContext | None = None) -> BatfishFactBundle:
        queries = {
            "nodeProperties": "node_properties",
            "interfaceProperties": "interface_properties",
            "bgpProcessConfiguration": "bgp_processes",
            "bgpPeerConfiguration": "bgp_peers",
            "bgpSessionCompatibility": "bgp_session_compatibility",
            "bgpSessionStatus": "bgp_session_status",
        }
        payload: dict[str, Any] = {
            "available": True,
            "source": "batfish",
            "snapshot_name": snapshot_context.snapshot_name,
            "error": "",
            "raw_questions": {},
            "normalized_questions": {},
        }
        for question_name, field_name in queries.items():
            rows = self.query_service.query_required(snapshot_context, question_name)
            normalized_rows = [
                self.normalizer.flatten_normalized_row(item)
                for item in self.normalizer.normalize_fact_rows(question_name, rows)
            ]
            payload["raw_questions"][question_name] = to_json_safe(rows)
            payload["normalized_questions"][question_name] = normalized_rows
            payload[field_name] = normalized_rows

        routes_question, routes_rows = self.query_service.query_route_rows(snapshot_context)
        normalized_routes = [
            self.normalizer.flatten_normalized_row(item)
            for item in self.normalizer.normalize_fact_rows(routes_question or "routes", routes_rows)
        ]
        payload["raw_questions"][routes_question or "routes"] = to_json_safe(routes_rows)
        payload["normalized_questions"][routes_question or "routes"] = normalized_routes
        payload["routes_or_bgp_rib"] = normalized_routes

        all_question, all_rows = self.query_service.query_all_route_rows(snapshot_context)
        if all_rows:
            normalized_all = [
                self.normalizer.flatten_normalized_row(item)
                for item in self.normalizer.normalize_fact_rows(all_question or "bgpRib", all_rows)
            ]
            payload["all_bgp_routes"] = normalized_all

        return BatfishFactBundle(**payload)

    def verify(self, configs: dict[str, str], run_dir: str | Path | None = None) -> tuple[list[Diagnostic], BatfishSnapshotContext]:
        snapshot_context = self.init_snapshot(configs, run_dir=run_dir)
        issues = self.run_parse_checks(configs, snapshot_context) + self.run_reference_checks(snapshot_context)
        return issues, snapshot_context


__all__ = [
    "BatfishConnectionError",
    "BatfishError",
    "BatfishQueryError",
    "BatfishSyntaxVerifier",
    "DefaultBatfishBackend",
]
