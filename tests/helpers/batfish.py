from __future__ import annotations

from pathlib import Path

from bgp_validator.models import BatfishSnapshotContext


class FakeBatfishBackend:
    def __init__(self, rows_by_question=None, init_error: Exception | None = None, query_errors=None, available_questions=None):
        self.rows_by_question = rows_by_question or {}
        self.init_error = init_error
        self.query_errors = query_errors or {}
        self.available_questions = available_questions
        self.query_log: list[dict] = []
        self.init_log: list[dict] = []
        self.deleted_snapshots: list[str] = []

    def probe(self) -> None:
        if self.init_error is not None:
            raise self.init_error

    def init_snapshot(self, snapshot_dir: Path, snapshot_name: str) -> BatfishSnapshotContext:
        if self.init_error is not None:
            raise self.init_error
        self.init_log.append({"snapshot_dir": str(snapshot_dir), "snapshot_name": snapshot_name})
        return BatfishSnapshotContext(
            network_name="test-network",
            snapshot_name=snapshot_name,
            snapshot_dir=str(snapshot_dir),
            initialized=True,
            available_questions=list(self.available_questions) if self.available_questions is not None else sorted(self.rows_by_question),
        )

    def delete_snapshot(self, snapshot_name: str) -> None:
        self.deleted_snapshots.append(snapshot_name)

    def query_rows(self, snapshot_context: BatfishSnapshotContext, question_name: str, **kwargs):
        self.query_log.append({"question_name": question_name, "kwargs": dict(kwargs)})
        if question_name in self.query_errors:
            raise self.query_errors[question_name]
        rows = self.rows_by_question.get(question_name, [])
        if callable(rows):
            rows = rows(question_name=question_name, kwargs=dict(kwargs))
        return list(rows)
