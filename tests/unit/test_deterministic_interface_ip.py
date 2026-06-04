from __future__ import annotations

import sys
import unittest
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[2]
SRC_ROOT = PROJECT_ROOT / "src"
if str(SRC_ROOT) not in sys.path:
    sys.path.insert(0, str(SRC_ROOT))

from bgp_validator.langchain.runtime_factory import build_repair_runtime
from bgp_validator.models import CaseData, Diagnostic, DiagnosticScope, PipelineState, RepairIntent, TopologyPlan
from bgp_validator.verifiers.batfish_syntax import BatfishSyntaxVerifier
from tests.helpers.batfish import FakeBatfishBackend


class NoopVerifier:
    def verify(self, *args, **kwargs):
        return []


def make_state(config: str) -> PipelineState:
    return PipelineState(
        case=CaseData(case_name="case", case_dir="", intent_text="", topology={}),
        topology_plan=TopologyPlan(
            devices=["R1"],
            interfaces={"R1": {"Ethernet0": "10.0.0.1/24"}},
            as_map={"R1": 65001},
            bgp_neighbors={"R1": []},
            advertised_networks={"R1": ["10.0.0.0/24"]},
        ),
        configs={"R1": config},
        stage="local",
    )


def make_issue(evidence: dict) -> Diagnostic:
    return Diagnostic(
        diagnostic_id="if-ip-R1",
        stage_detected="local",
        code="local.interface.ip_mismatch",
        scope=DiagnosticScope(node="R1"),
        evidence=evidence,
        message="interface ip mismatch",
        repair_intent=RepairIntent(strategy="llm"),
    )


def build_runtime(state: PipelineState):
    return build_repair_runtime(
        state=state,
        syntax_verifier=BatfishSyntaxVerifier(backend=FakeBatfishBackend()),
        local_verifier=NoopVerifier(),
        global_verifier=NoopVerifier(),
    )


class DeterministicInterfaceIpTests(unittest.TestCase):
    def test_builds_replace_line_patch_for_interface_ip_mismatch(self):
        state = make_state("hostname R1\ninterface Ethernet0\n ip address 10.0.0.9 255.255.255.0\n!\n")
        state.issues = [
            make_issue(
                {
                    "interface_name": "Ethernet0",
                    "actual_ip": "10.0.0.9",
                    "expected_ip": "10.0.0.1",
                    "expected_mask": "255.255.255.0",
                }
            )
        ]
        runtime = build_runtime(state)
        runtime.issue_classifier.classify_issues()

        patches = runtime.patching.generate_patches_per_node()

        self.assertEqual(len(patches), 1)
        self.assertEqual(patches[0].source_tool, "deterministic_interface_ip_builder")
        self.assertEqual(patches[0].operations[0].search, " ip address 10.0.0.9 255.255.255.0")
        self.assertEqual(patches[0].operations[0].replacement, " ip address 10.0.0.1 255.255.255.0")

    def test_returns_none_when_interface_is_missing(self):
        state = make_state("hostname R1\ninterface Ethernet1\n ip address 10.0.0.9 255.255.255.0\n!\n")
        state.issues = [
            make_issue(
                {
                    "interface_name": "Ethernet0",
                    "actual_ip": "10.0.0.9",
                    "expected_ip": "10.0.0.1",
                    "expected_mask": "255.255.255.0",
                }
            )
        ]
        runtime = build_runtime(state)
        runtime.issue_classifier.classify_issues()

        patches = runtime.patching.generate_patches_per_node()

        self.assertEqual(patches, [])

    def test_returns_none_when_actual_ip_no_longer_matches(self):
        state = make_state("hostname R1\ninterface Ethernet0\n ip address 10.0.0.8 255.255.255.0\n!\n")
        state.issues = [
            make_issue(
                {
                    "interface_name": "Ethernet0",
                    "actual_ip": "10.0.0.9",
                    "expected_ip": "10.0.0.1",
                    "expected_mask": "255.255.255.0",
                }
            )
        ]
        runtime = build_runtime(state)
        runtime.issue_classifier.classify_issues()

        patches = runtime.patching.generate_patches_per_node()

        self.assertEqual(patches, [])

    def test_returns_none_when_expected_fields_are_missing(self):
        state = make_state("hostname R1\ninterface Ethernet0\n ip address 10.0.0.9 255.255.255.0\n!\n")
        state.issues = [make_issue({"interface_name": "Ethernet0", "actual_ip": "10.0.0.9"})]
        runtime = build_runtime(state)
        runtime.issue_classifier.classify_issues()

        patches = runtime.patching.generate_patches_per_node()

        self.assertEqual(patches, [])


if __name__ == "__main__":
    unittest.main()
