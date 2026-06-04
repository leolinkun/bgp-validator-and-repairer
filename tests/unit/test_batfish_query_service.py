from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[2]
SRC_ROOT = PROJECT_ROOT / "src"
if str(SRC_ROOT) not in sys.path:
    sys.path.insert(0, str(SRC_ROOT))

from bgp_validator.langchain.batfish_tools import BatfishQueryToolRuntime
from bgp_validator.models import CaseData, PipelineState
from bgp_validator.verifiers.batfish_query import BatfishQueryService
from bgp_validator.verifiers.batfish_syntax import BatfishConnectionError, BatfishQueryError
from tests.helpers.batfish import FakeBatfishBackend


class BatfishQueryServiceTests(unittest.TestCase):
    def test_init_snapshot_populates_canonical_nodes_and_writes_configs(self):
        backend = FakeBatfishBackend()
        service = BatfishQueryService(backend)
        configs = {"R1": "hostname R1\n", "R2": "hostname R2\n"}

        with tempfile.TemporaryDirectory() as tmpdir:
            snapshot = service.init_snapshot(configs, run_dir=Path(tmpdir))

            self.assertTrue(snapshot.initialized)
            self.assertTrue(snapshot.snapshot_name.startswith("snapshot-"))
            self.assertNotEqual(snapshot.snapshot_name, "snapshot")
            self.assertEqual(service.canonical_nodes, {"r1": "R1", "r2": "R2"})
            self.assertTrue((Path(tmpdir) / "batfish_snapshot" / "configs" / "R1.cfg").exists())
            self.assertTrue((Path(tmpdir) / "batfish_snapshot" / "configs" / "R2.cfg").exists())

    def test_init_snapshot_uses_unique_snapshot_names(self):
        backend = FakeBatfishBackend()
        service = BatfishQueryService(backend)
        configs = {"R1": "hostname R1\n"}

        with tempfile.TemporaryDirectory() as tmpdir:
            first = service.init_snapshot(configs, run_dir=Path(tmpdir))
            second = service.init_snapshot(configs, run_dir=Path(tmpdir))

        self.assertNotEqual(first.snapshot_name, second.snapshot_name)
        self.assertEqual([item["snapshot_name"] for item in backend.init_log], [first.snapshot_name, second.snapshot_name])

    def test_delete_snapshot_delegates_to_backend(self):
        backend = FakeBatfishBackend()
        service = BatfishQueryService(backend)
        snapshot = backend.init_snapshot(PROJECT_ROOT / "runs" / "test-batfish", "snapshot-test")

        service.delete_snapshot(snapshot)

        self.assertEqual(backend.deleted_snapshots, ["snapshot-test"])

    def test_query_required_records_rows(self):
        backend = FakeBatfishBackend(rows_by_question={"fileParseStatus": [{"Status": "PASSED"}]})
        service = BatfishQueryService(backend)
        snapshot = backend.init_snapshot(PROJECT_ROOT / "runs" / "test-batfish", "snapshot")

        rows = service.query_required(snapshot, "fileParseStatus")

        self.assertEqual(rows, [{"Status": "PASSED"}])
        self.assertEqual(service.get_recorded_question_rows()["fileParseStatus"], [{"Status": "PASSED"}])

    def test_query_required_passes_kwargs_to_backend(self):
        backend = FakeBatfishBackend(rows_by_question={"testRoutePolicies": [{"Action": "PERMIT"}]})
        service = BatfishQueryService(backend)
        snapshot = backend.init_snapshot(PROJECT_ROOT / "runs" / "test-batfish", "snapshot")

        rows = service.query_required(snapshot, "testRoutePolicies", nodes="R1", policies="RM_IN", direction="in")

        self.assertEqual(rows, [{"Action": "PERMIT"}])
        self.assertEqual(
            backend.query_log[-1],
            {
                "question_name": "testRoutePolicies",
                "kwargs": {"nodes": "R1", "policies": "RM_IN", "direction": "in"},
            },
        )

    def test_query_required_wraps_backend_errors(self):
        backend = FakeBatfishBackend(query_errors={"fileParseStatus": RuntimeError("parse query failed")})
        service = BatfishQueryService(backend)
        snapshot = backend.init_snapshot(PROJECT_ROOT / "runs" / "test-batfish", "snapshot")

        with self.assertRaisesRegex(BatfishQueryError, "fileParseStatus"):
            service.query_required(snapshot, "fileParseStatus")

    def test_query_optional_returns_empty_when_question_not_supported(self):
        backend = FakeBatfishBackend(available_questions=["undefinedReferences"])
        service = BatfishQueryService(backend)
        snapshot = backend.init_snapshot(PROJECT_ROOT / "runs" / "test-batfish", "snapshot")

        rows = service.query_optional(snapshot, "definedStructures")

        self.assertEqual(rows, [])
        self.assertEqual(service.get_recorded_question_rows()["definedStructures"], [])

    def test_query_route_rows_falls_back_from_bgprib_to_routes(self):
        backend = FakeBatfishBackend(
            rows_by_question={
                "bgpRib": [],
                "routes": [{"Node": "R1", "Network": "10.0.0.0/24"}],
            }
        )
        service = BatfishQueryService(backend)
        snapshot = backend.init_snapshot(PROJECT_ROOT / "runs" / "test-batfish", "snapshot")

        question_name, rows = service.query_route_rows(snapshot)

        self.assertEqual(question_name, "routes")
        self.assertEqual(rows, [{"Node": "R1", "Network": "10.0.0.0/24"}])
        self.assertEqual(service.get_recorded_question_rows()["bgpRib"], [])
        self.assertEqual(service.get_recorded_question_rows()["routes"], [{"Node": "R1", "Network": "10.0.0.0/24"}])

    def test_query_route_rows_raises_when_all_route_queries_fail(self):
        backend = FakeBatfishBackend(
            query_errors={
                "bgpRib": RuntimeError("bgprib failed"),
                "routes": RuntimeError("routes failed"),
            }
        )
        service = BatfishQueryService(backend)
        snapshot = backend.init_snapshot(PROJECT_ROOT / "runs" / "test-batfish", "snapshot")

        with self.assertRaisesRegex(BatfishQueryError, "bgpRib/routes"):
            service.query_route_rows(snapshot)

    def test_query_requires_initialized_snapshot(self):
        backend = FakeBatfishBackend()
        service = BatfishQueryService(backend)

        with self.assertRaisesRegex(BatfishConnectionError, "snapshot unavailable"):
            service.query_required(None, "fileParseStatus")

    def test_batfish_tool_runtime_rejects_unsupported_question(self):
        backend = FakeBatfishBackend(available_questions=["routes"])
        service = BatfishQueryService(backend)
        snapshot = backend.init_snapshot(PROJECT_ROOT / "runs" / "test-batfish", "snapshot")
        state = PipelineState(case=CaseData(case_name="c", case_dir=".", intent_text="", topology={}))

        class _Tracing:
            def __init__(self):
                self.items = []

            def record_trace(self, event, payload):
                self.items.append((event, payload))

        runtime = BatfishQueryToolRuntime(service, snapshot, state, _Tracing())
        result = runtime.run_query("bgpRib")

        self.assertFalse(result["ok"])
        self.assertEqual(result["error"], "batfish_unsupported_question")
        self.assertEqual(len(state.batfish_tool_calls), 1)


if __name__ == "__main__":
    unittest.main()
