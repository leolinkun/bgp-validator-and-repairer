from __future__ import annotations

from pathlib import Path
from typing import Any
from uuid import uuid4

from bgp_validator.models import BatfishSnapshotContext
from bgp_validator.utils import to_json_safe


class BatfishError(RuntimeError):
    pass


class BatfishConnectionError(BatfishError):
    pass


class BatfishQueryError(BatfishError):
    def __init__(self, question_name: str, original_error: Exception):
        self.question_name = question_name
        self.original_error = original_error
        message = f"Batfish question {question_name} failed: {original_error.__class__.__name__}: {original_error}"
        super().__init__(message)


class DefaultBatfishBackend:
    def __init__(self, host: str, network_name: str):
        self.host = host
        self.network_name = network_name

    def probe(self) -> None:
        session = self._session()
        _ = dir(session.q)

    def init_snapshot(self, snapshot_dir: Path, snapshot_name: str) -> BatfishSnapshotContext:
        from pybatfish.client.session import Session

        session = Session(host=self.host)
        session.set_network(self.network_name)
        session.init_snapshot(str(snapshot_dir), name=snapshot_name, overwrite=True)
        available_questions = sorted(dir(session.q))
        return BatfishSnapshotContext(
            network_name=self.network_name,
            snapshot_name=snapshot_name,
            snapshot_dir=str(snapshot_dir),
            initialized=True,
            available_questions=available_questions,
        )

    def delete_snapshot(self, snapshot_name: str) -> None:
        from pybatfish.client.session import Session

        session = Session(host=self.host)
        session.set_network(self.network_name)
        session.delete_snapshot(snapshot_name)

    def _session(self):
        from pybatfish.client.session import Session

        session = Session(host=self.host)
        session.set_network(self.network_name)
        return session

    def query_rows(self, snapshot_context: BatfishSnapshotContext, question_name: str, **kwargs) -> list[dict]:
        session = self._session()
        question = getattr(session.q, question_name)
        answer = question(**kwargs).answer(snapshot=snapshot_context.snapshot_name)
        raw_rows = self._extract_table_rows(answer)
        if raw_rows is not None:
            return self._json_rows(raw_rows)
        frame = answer.frame() if hasattr(answer, "frame") else answer
        if frame is None:
            return []
        if hasattr(frame, "to_dict"):
            try:
                return self._json_rows(frame.to_dict(orient="records"))
            except Exception:
                return []
        if isinstance(frame, list):
            return self._json_rows(frame)
        return []

    @staticmethod
    def _extract_table_rows(answer: Any) -> list[Any] | None:
        payload = None
        method = getattr(answer, "dict", None)
        if callable(method):
            try:
                payload = method()
            except Exception:
                payload = None
        if payload is None and isinstance(answer, dict):
            payload = answer
        if not isinstance(payload, dict):
            return None
        elements = payload.get("answerElements")
        if not isinstance(elements, list) or not elements or not isinstance(elements[0], dict):
            return None
        rows = elements[0].get("rows")
        return rows if isinstance(rows, list) else None

    @staticmethod
    def _json_rows(rows: Any) -> list[dict]:
        safe_rows = to_json_safe(rows)
        if not isinstance(safe_rows, list):
            return []
        return [row for row in safe_rows if isinstance(row, dict)]


class BatfishQueryService:
    def __init__(self, backend: DefaultBatfishBackend):
        self.backend = backend
        self.last_question_rows: dict[str, list[dict]] = {}
        self.canonical_nodes: dict[str, str] = {}

    def probe_connection(self) -> None:
        try:
            self.backend.probe()
        except Exception as exc:
            raise BatfishConnectionError(f"batfish_unreachable: {exc}") from exc

    def init_snapshot(self, configs: dict[str, str], run_dir: str | Path | None = None) -> BatfishSnapshotContext:
        self.last_question_rows = {}
        self.canonical_nodes = {node.lower(): node for node in configs}
        snapshot_dir = Path(run_dir or ".").resolve() / "batfish_snapshot"
        configs_dir = snapshot_dir / "configs"
        configs_dir.mkdir(parents=True, exist_ok=True)
        for node, config in configs.items():
            (configs_dir / f"{node}.cfg").write_text(config, encoding="utf-8")

        try:
            snapshot_name = self._snapshot_name(run_dir)
            return self.backend.init_snapshot(snapshot_dir, snapshot_name)
        except Exception as exc:
            raise BatfishConnectionError(f"batfish_unreachable: {exc}") from exc

    def delete_snapshot(self, snapshot_context: BatfishSnapshotContext | None) -> None:
        if snapshot_context is None or not snapshot_context.initialized or not snapshot_context.snapshot_name:
            return
        delete = getattr(self.backend, "delete_snapshot", None)
        if not callable(delete):
            return
        delete(snapshot_context.snapshot_name)

    @staticmethod
    def _snapshot_name(run_dir: str | Path | None = None) -> str:
        run_label = Path(run_dir).name if run_dir else "adhoc"
        safe_label = "".join(char.lower() if char.isalnum() else "-" for char in run_label).strip("-")
        safe_label = safe_label[:48] or "adhoc"
        return f"snapshot-{safe_label}-{uuid4().hex[:8]}"

    def get_recorded_question_rows(self) -> dict[str, list[dict]]:
        return {name: list(rows) for name, rows in self.last_question_rows.items()}

    def query_required(
        self,
        snapshot_context: BatfishSnapshotContext | None,
        question_name: str,
        **kwargs,
    ) -> list[dict]:
        self._assert_snapshot_ready(snapshot_context)
        try:
            rows = self.backend.query_rows(snapshot_context, question_name, **kwargs)
        except Exception as exc:
            raise BatfishQueryError(question_name, exc) from exc
        self.last_question_rows[question_name] = to_json_safe(rows)
        return rows

    def query_optional(
        self,
        snapshot_context: BatfishSnapshotContext | None,
        question_name: str,
        **kwargs,
    ) -> list[dict]:
        self._assert_snapshot_ready(snapshot_context)
        if not self._snapshot_supports_question(snapshot_context, question_name):
            self.last_question_rows.setdefault(question_name, [])
            return []
        try:
            rows = self.backend.query_rows(snapshot_context, question_name, **kwargs)
        except Exception as exc:
            self.last_question_rows[question_name] = []
            raise BatfishQueryError(question_name, exc) from exc
        self.last_question_rows[question_name] = to_json_safe(rows)
        return rows

    def query_route_rows(self, snapshot_context: BatfishSnapshotContext | None) -> tuple[str, list[dict]]:
        self._assert_snapshot_ready(snapshot_context)
        last_route_error: Exception | None = None
        for question_name in ("bgpRib", "routes"):
            try:
                rows = self.backend.query_rows(snapshot_context, question_name)
                self.last_question_rows[question_name] = to_json_safe(rows)
            except Exception as exc:
                last_route_error = exc
                continue
            if rows:
                return question_name, rows
            if question_name == "routes":
                return question_name, rows
        if last_route_error is not None:
            raise BatfishQueryError("bgpRib/routes", last_route_error) from last_route_error
        return "routes", []

    def query_all_route_rows(self, snapshot_context: BatfishSnapshotContext | None) -> tuple[str, list[dict]]:
        """Query all BGP routes including non-best/hidden routes."""
        self._assert_snapshot_ready(snapshot_context)
        try:
            rows = self.backend.query_rows(snapshot_context, "bgpRib", status=".*")
            self.last_question_rows["bgpRib_all"] = to_json_safe(rows)
            return "bgpRib", rows
        except Exception:
            return "bgpRib", []

    @staticmethod
    def _assert_snapshot_ready(snapshot_context: BatfishSnapshotContext | None) -> None:
        if snapshot_context is None or not snapshot_context.initialized:
            raise BatfishConnectionError("batfish_unreachable: snapshot unavailable")

    @staticmethod
    def _snapshot_supports_question(snapshot_context: BatfishSnapshotContext, question_name: str) -> bool:
        available = snapshot_context.available_questions or []
        if not available:
            return True
        return question_name in set(available)
