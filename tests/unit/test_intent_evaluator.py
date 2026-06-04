from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock

PROJECT_ROOT = Path(__file__).resolve().parents[2]
SRC_ROOT = PROJECT_ROOT / "src"
if str(SRC_ROOT) not in sys.path:
    sys.path.insert(0, str(SRC_ROOT))

from bgp_validator.evaluation.intent_evaluator import (
    COVERED_INTENT_TYPES,
    IntentEvaluator,
    has_covered_intent_type,
)
from bgp_validator.models import BatfishSnapshotContext, IntentSpec


def _snapshot_context(snapshot_dir: Path) -> BatfishSnapshotContext:
    return BatfishSnapshotContext(
        network_name="test",
        snapshot_name="snapshot_eval",
        snapshot_dir=str(snapshot_dir),
        initialized=True,
        available_questions=["interfaceProperties", "traceroute"],
        error="",
    )


class IntentEvaluatorTests(unittest.TestCase):
    def test_reachability_passed_when_traceroute_accepted(self):
        backend = Mock()
        with tempfile.TemporaryDirectory() as td:
            snapshot_dir = Path(td)
            backend.init_snapshot.return_value = _snapshot_context(snapshot_dir)

            def query_rows(ctx, question_name: str, **kwargs):
                if question_name == "interfaceProperties":
                    return [{"Node": "R4", "Interface": "Loopback0", "Primary_Address": "4.4.4.4/32"}]
                if question_name == "traceroute":
                    return [{"disposition": "ACCEPTED"}]
                return []

            backend.query_rows.side_effect = query_rows
            evaluator = IntentEvaluator(backend)
            result = evaluator.evaluate(
                intents=[IntentSpec(intent_id="i1", intent_type="bgp_reachability", sources=["R1"], destinations=["R4"])],
                configs={"R1": "hostname R1\n", "R4": "hostname R4\n"},
                snapshot_dir=snapshot_dir,
            )
            self.assertTrue(result.case_satisfied)
            self.assertEqual(result.intent_satisfaction_rate, 1.0)
            self.assertEqual(result.intent_details[0].disposition, "ACCEPTED")

    def test_reachability_failed_when_traceroute_no_route(self):
        backend = Mock()
        with tempfile.TemporaryDirectory() as td:
            snapshot_dir = Path(td)
            backend.init_snapshot.return_value = _snapshot_context(snapshot_dir)

            def query_rows(ctx, question_name: str, **kwargs):
                if question_name == "interfaceProperties":
                    return [{"Node": "R4", "Interface": "Loopback0", "Primary_Address": "4.4.4.4/32"}]
                if question_name == "traceroute":
                    return [{"disposition": "NO_ROUTE"}]
                return []

            backend.query_rows.side_effect = query_rows
            evaluator = IntentEvaluator(backend)
            result = evaluator.evaluate(
                intents=[IntentSpec(intent_id="i1", intent_type="bgp_reachability", sources=["R1"], destinations=["R4"])],
                configs={"R1": "hostname R1\n", "R4": "hostname R4\n"},
                snapshot_dir=snapshot_dir,
            )
            self.assertFalse(result.case_satisfied)
            self.assertEqual(result.intent_satisfaction_rate, 0.0)
            self.assertEqual(result.intent_details[0].disposition, "NO_ROUTE")

    def test_path_preference_matched(self):
        backend = Mock()
        with tempfile.TemporaryDirectory() as td:
            snapshot_dir = Path(td)
            backend.init_snapshot.return_value = _snapshot_context(snapshot_dir)

            def query_rows(ctx, question_name: str, **kwargs):
                if question_name == "interfaceProperties":
                    return [{"Node": "R4", "Interface": "Loopback0", "Primary_Address": "4.4.4.4/32"}]
                if question_name == "traceroute":
                    return [
                        {
                            "disposition": "ACCEPTED",
                            "hops": [{"node": "R1"}, {"node": "R2"}, {"node": "R4"}],
                        }
                    ]
                return []

            backend.query_rows.side_effect = query_rows
            evaluator = IntentEvaluator(backend)
            intent = IntentSpec(
                intent_id="i1",
                intent_type="bgp_path_preference",
                sources=["R1"],
                destinations=["R4"],
                preferred_paths=[["R1", "R2", "R4"]],
            )
            result = evaluator.evaluate(intents=[intent], configs={"R1": "x", "R2": "y", "R4": "z"}, snapshot_dir=snapshot_dir)
            self.assertTrue(result.case_satisfied)
            self.assertEqual(result.intent_details[0].actual_path, ["R1", "R2", "R4"])
            self.assertEqual(result.intent_details[0].expected_path, ["R1", "R2", "R4"])

    def test_med_manipulation_uses_bgp_rib_next_hop_owner(self):
        backend = Mock()
        with tempfile.TemporaryDirectory() as td:
            snapshot_dir = Path(td)
            backend.init_snapshot.return_value = _snapshot_context(snapshot_dir)

            def query_rows(ctx, question_name: str, **kwargs):
                if question_name == "interfaceProperties":
                    return [
                        {"Node": "R1", "Interface": "GigabitEthernet0/0", "Primary_Address": "10.0.0.1/30"},
                        {"Node": "R2", "Interface": "GigabitEthernet0/0", "Primary_Address": "10.0.0.2/30"},
                    ]
                if question_name == "bgpRib":
                    self.assertEqual(kwargs.get("status"), ".*")
                    return [
                        {
                            "Node": "R1",
                            "Prefix": "10.2.2.0/24",
                            "Next_Hop_IP": "10.0.0.2",
                            "Is_Best": True,
                            "Metric": 50,
                        }
                    ]
                return []

            backend.query_rows.side_effect = query_rows
            evaluator = IntentEvaluator(backend)
            result = evaluator.evaluate(
                intents=[],
                configs={"R1": "hostname R1\n", "R2": "hostname R2\n"},
                snapshot_dir=snapshot_dir,
                prebuilt_checks=[
                    {
                        "intent_id": "med1",
                        "intent_type": "bgp_med_manipulation",
                        "at": "R1",
                        "prefix": "10.2.2.0/24",
                        "preferred_ingress": "R2",
                        "other_ingress": "R3",
                    }
                ],
            )

            self.assertTrue(result.case_satisfied)
            self.assertEqual(result.intent_details[0].actual_path, ["R1", "R2"])

    def test_path_preference_resolves_destination_external_peer_loopback(self):
        backend = Mock()
        with tempfile.TemporaryDirectory() as td:
            snapshot_dir = Path(td)
            backend.init_snapshot.return_value = _snapshot_context(snapshot_dir)

            def query_rows(ctx, question_name: str, **kwargs):
                if question_name == "interfaceProperties":
                    return [
                        {"Interface": {"hostname": "sydney2", "interface": "FastEthernet1/1"}, "Primary_Address": "10.0.0.16/31"},
                        {"Interface": {"hostname": "peersydney2", "interface": "FastEthernet0/0"}, "Primary_Address": "10.0.0.17/31"},
                        {"Interface": {"hostname": "peersydney2", "interface": "Loopback0"}, "Primary_Address": "128.0.0.1/24"},
                    ]
                if question_name == "bgpPeerConfiguration":
                    return []
                if question_name == "traceroute":
                    headers = kwargs.get("headers")
                    if isinstance(headers, dict):
                        self.assertEqual(headers.get("dstIps"), "128.0.0.1")
                    return [
                        {
                            "disposition": "ACCEPTED",
                            "hops": [
                                {"node": {"id": "node-sydney1", "name": "sydney1"}},
                                {"node": {"id": "node-canberra2", "name": "canberra2"}},
                                {"node": {"id": "node-canberra1", "name": "canberra1"}},
                                {"node": {"id": "node-melbourne1", "name": "melbourne1"}},
                                {"node": {"id": "node-melbourne2", "name": "melbourne2"}},
                                {"node": {"id": "node-sydney2", "name": "sydney2"}},
                                {"node": {"id": "node-peersydney2", "name": "peersydney2"}},
                            ],
                        }
                    ]
                return []

            backend.query_rows.side_effect = query_rows
            evaluator = IntentEvaluator(backend)
            intent = IntentSpec(
                intent_id="i1",
                intent_type="bgp_path_preference",
                sources=["Sydney1"],
                destinations=["Sydney2"],
                preferred_paths=[
                    ["Sydney1", "Canberra2", "Canberra1", "Melbourne1", "Melbourne2", "Sydney2"],
                ],
            )
            result = evaluator.evaluate(
                intents=[intent],
                configs={
                    "Sydney1": "hostname Sydney1\n",
                    "Sydney2": "hostname Sydney2\nrouter bgp 180\n neighbor 10.0.0.17 remote-as 10010\n",
                    "PeerSydney2": (
                        "hostname PeerSydney2\n"
                        "interface lo0\n ip address 128.0.0.1 255.255.255.0\n"
                        "router bgp 10010\n network 128.0.0.0 mask 255.255.255.0\n"
                    ),
                },
                snapshot_dir=snapshot_dir,
            )
            self.assertTrue(result.case_satisfied)
            self.assertEqual(result.intent_satisfaction_rate, 1.0)
            self.assertEqual(result.intent_details[0].expected_path, ["Sydney1", "Canberra2", "Canberra1", "Melbourne1", "Melbourne2", "Sydney2"])
            self.assertEqual(
                result.intent_details[0].actual_path,
                ["sydney1", "canberra2", "canberra1", "melbourne1", "melbourne2", "sydney2", "peersydney2"],
            )

    def test_path_preference_mismatched(self):
        backend = Mock()
        with tempfile.TemporaryDirectory() as td:
            snapshot_dir = Path(td)
            backend.init_snapshot.return_value = _snapshot_context(snapshot_dir)

            def query_rows(ctx, question_name: str, **kwargs):
                if question_name == "interfaceProperties":
                    return [{"Node": "R4", "Interface": "Loopback0", "Primary_Address": "4.4.4.4/32"}]
                if question_name == "traceroute":
                    return [
                        {
                            "disposition": "ACCEPTED",
                            "hops": [{"node": "R1"}, {"node": "R3"}, {"node": "R4"}],
                        }
                    ]
                return []

            backend.query_rows.side_effect = query_rows
            evaluator = IntentEvaluator(backend)
            intent = IntentSpec(
                intent_id="i1",
                intent_type="bgp_path_preference",
                sources=["R1"],
                destinations=["R4"],
                preferred_paths=[["R1", "R2", "R4"]],
            )
            result = evaluator.evaluate(intents=[intent], configs={"R1": "x", "R3": "y", "R4": "z"}, snapshot_dir=snapshot_dir)
            self.assertFalse(result.case_satisfied)
            self.assertEqual(result.intent_satisfaction_rate, 0.0)
            self.assertEqual(result.intent_details[0].actual_path, ["R1", "R3", "R4"])

    def test_evaluator_error_caught(self):
        backend = Mock()
        with tempfile.TemporaryDirectory() as td:
            snapshot_dir = Path(td)
            backend.init_snapshot.return_value = _snapshot_context(snapshot_dir)

            def query_rows(ctx, question_name: str, **kwargs):
                raise RuntimeError("batfish_down")

            backend.query_rows.side_effect = query_rows
            evaluator = IntentEvaluator(backend)
            result = evaluator.evaluate(
                intents=[IntentSpec(intent_id="i1", intent_type="bgp_reachability", sources=["R1"], destinations=["R4"])],
                configs={"R1": "hostname R1\n", "R4": "hostname R4\n"},
                snapshot_dir=snapshot_dir,
            )
            self.assertFalse(result.case_satisfied)
            self.assertNotEqual(result.evaluator_error, "")

    def test_prebuilt_checks_bypass_intent_text_derivation(self):
        backend = Mock()
        with tempfile.TemporaryDirectory() as td:
            snapshot_dir = Path(td)
            backend.init_snapshot.return_value = _snapshot_context(snapshot_dir)

            def query_rows(ctx, question_name: str, **kwargs):
                if question_name == "interfaceProperties":
                    return [{"Node": "R4", "Interface": "Loopback0", "Primary_Address": "4.4.4.4/32"}]
                if question_name == "traceroute":
                    return [{"disposition": "ACCEPTED"}]
                return []

            backend.query_rows.side_effect = query_rows
            evaluator = IntentEvaluator(backend)
            result = evaluator.evaluate(
                intents=[],
                configs={"R1": "hostname R1\n", "R4": "hostname R4\n"},
                snapshot_dir=snapshot_dir,
                prebuilt_checks=[
                    {
                        "intent_id": "loopback-r1-r4",
                        "intent_type": "bgp_reachability",
                        "source": "R1",
                        "destination": "R4",
                    },
                    {
                        "intent_id": "export-as3-as4",
                        "intent_type": "bgp_export_constraint",
                        "from_as": 3,
                        "to_as": 4,
                        "prefix": "10.2.2.0/24",
                        "action": "permit",
                    },
                ],
            )
            self.assertEqual(result.evaluator_error, "")
            self.assertEqual(len(result.intent_details), 2)
            reachability_detail = next(d for d in result.intent_details if d.intent_id == "loopback-r1-r4")
            self.assertTrue(reachability_detail.satisfied)
            export_detail = next(d for d in result.intent_details if d.intent_id == "export-as3-as4")
            self.assertFalse(export_detail.satisfied)
            self.assertEqual(export_detail.reason, "unsupported_intent_type")
            self.assertFalse(result.case_satisfied)

    def test_as_path_prepend_prebuilt_check_uses_bgp_rib(self):
        backend = Mock()
        with tempfile.TemporaryDirectory() as td:
            snapshot_dir = Path(td)
            backend.init_snapshot.return_value = _snapshot_context(snapshot_dir)

            def query_rows(ctx, question_name: str, **kwargs):
                if question_name == "interfaceProperties":
                    return []
                if question_name == "bgpRib":
                    return [
                        {
                            "Node": "AS3_R1",
                            "Network": "10.2.2.0/24",
                            "AS_Path": "2 2 2 2",
                        }
                    ]
                return []

            backend.query_rows.side_effect = query_rows
            evaluator = IntentEvaluator(backend)
            result = evaluator.evaluate(
                intents=[],
                configs={"AS2_R1": "hostname AS2_R1\n", "AS3_R1": "hostname AS3_R1\n"},
                snapshot_dir=snapshot_dir,
                prebuilt_checks=[
                    {
                        "intent_id": "prop-prepend",
                        "intent_type": "bgp_as_path_prepend",
                        "from_as": 2,
                        "to_as": 3,
                        "to_as_borders": ["AS3_R1"],
                        "prefix": "10.2.2.0/24",
                        "prepend_count": 3,
                    }
                ],
            )

            self.assertTrue(result.case_satisfied)
            self.assertEqual(result.intent_satisfaction_rate, 1.0)
            self.assertEqual(result.intent_details[0].actual_path, ["2", "2", "2", "2"])
            self.assertEqual(result.intent_details[0].reason, "")

    def test_as_path_prepend_prebuilt_check_uses_non_best_bgp_rib(self):
        backend = Mock()
        with tempfile.TemporaryDirectory() as td:
            snapshot_dir = Path(td)
            backend.init_snapshot.return_value = _snapshot_context(snapshot_dir)

            def query_rows(ctx, question_name: str, **kwargs):
                if question_name == "interfaceProperties":
                    return []
                if question_name == "bgpRib":
                    self.assertEqual(kwargs.get("status"), ".*")
                    return [
                        {
                            "Node": "AS3_R1",
                            "Network": "10.2.2.0/24",
                            "AS_Path": "4 2",
                            "Status": ["BEST"],
                        },
                        {
                            "Node": "AS3_R1",
                            "Network": "10.2.2.0/24",
                            "AS_Path": "2 2 2",
                            "Status": ["BACKUP"],
                        },
                    ]
                return []

            backend.query_rows.side_effect = query_rows
            evaluator = IntentEvaluator(backend)
            result = evaluator.evaluate(
                intents=[],
                configs={"AS2_R1": "hostname AS2_R1\n", "AS3_R1": "hostname AS3_R1\n"},
                snapshot_dir=snapshot_dir,
                prebuilt_checks=[
                    {
                        "intent_id": "prop-prepend",
                        "intent_type": "bgp_as_path_prepend",
                        "from_as": 2,
                        "to_as": 3,
                        "to_as_borders": ["AS3_R1"],
                        "prefix": "10.2.2.0/24",
                        "prepend_count": 2,
                    }
                ],
            )

            self.assertTrue(result.case_satisfied)
            self.assertEqual(result.intent_details[0].actual_path, ["2", "2", "2"])
            self.assertEqual(result.intent_details[0].reason, "")

    def test_intent_satisfaction_rate_partial(self):
        backend = Mock()
        with tempfile.TemporaryDirectory() as td:
            snapshot_dir = Path(td)
            backend.init_snapshot.return_value = _snapshot_context(snapshot_dir)

            def query_rows(ctx, question_name: str, **kwargs):
                if question_name == "interfaceProperties":
                    return [{"Node": "R4", "Interface": "Loopback0", "Primary_Address": "4.4.4.4/32"}]
                if question_name == "traceroute":
                    start = kwargs.get("startLocation")
                    return [{"disposition": "ACCEPTED" if start in {"R1", "R2"} else "NO_ROUTE"}]
                return []

            backend.query_rows.side_effect = query_rows
            evaluator = IntentEvaluator(backend)
            intents = [
                IntentSpec(intent_id="i1", intent_type="bgp_reachability", sources=["R1"], destinations=["R4"]),
                IntentSpec(intent_id="i2", intent_type="bgp_reachability", sources=["R2"], destinations=["R4"]),
                IntentSpec(intent_id="i3", intent_type="bgp_reachability", sources=["R3"], destinations=["R4"]),
            ]
            result = evaluator.evaluate(intents=intents, configs={"R1": "x", "R2": "y", "R3": "z", "R4": "w"}, snapshot_dir=snapshot_dir)
            self.assertFalse(result.case_satisfied)
            self.assertEqual(result.intent_satisfaction_rate, 0.667)


class HasCoveredIntentTypeTests(unittest.TestCase):
    def test_returns_true_when_any_check_is_covered(self):
        intent_checks = {
            "checks": [
                {"intent_type": "bgp_export_constraint"},
                {"intent_type": "bgp_as_path_prepend"},
            ]
        }
        self.assertTrue(has_covered_intent_type(intent_checks))

    def test_returns_false_when_all_checks_are_outside_oracle_scope(self):
        intent_checks = {
            "checks": [
                {"intent_type": "bgp_export_constraint"},
                {"intent_type": "bgp_isolation"},
                {"intent_type": "bgp_community_tagging"},
            ]
        }
        self.assertFalse(has_covered_intent_type(intent_checks))

    def test_returns_false_on_empty_or_invalid_payload(self):
        self.assertFalse(has_covered_intent_type(None))
        self.assertFalse(has_covered_intent_type({}))
        self.assertFalse(has_covered_intent_type({"checks": []}))
        self.assertFalse(has_covered_intent_type({"checks": [{}, "not a dict"]}))

    def test_covered_set_matches_evaluator_dispatch_branches(self):
        # Sanity: keep COVERED_INTENT_TYPES in sync with the if-chain in
        # IntentEvaluator.evaluate. If a new branch is added there, this set must grow.
        self.assertEqual(
            COVERED_INTENT_TYPES,
            frozenset({
                "bgp_as_path_prepend",
                "bgp_med_manipulation",
                "bgp_local_preference_global",
                "bgp_reachability",
                "bgp_path_preference",
            }),
        )


if __name__ == "__main__":
    unittest.main()
