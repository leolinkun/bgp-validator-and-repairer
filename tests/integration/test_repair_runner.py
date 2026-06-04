from __future__ import annotations

import sys
import unittest
import re
from pathlib import Path

from pybatfish.datamodel.primitives import FileLines

PROJECT_ROOT = Path(__file__).resolve().parents[2]
SIMPLE_CASE = PROJECT_ROOT / "tests" / "fixtures" / "simple_case"
SRC_ROOT = PROJECT_ROOT / "src"
if str(SRC_ROOT) not in sys.path:
    sys.path.insert(0, str(SRC_ROOT))

from bgp_validator.diagnostics.accessors import (
    diagnostic_evidence as issue_evidence_map,
    diagnostic_id as issue_id,
    diagnostic_message as issue_message,
    diagnostic_neighbor as issue_neighbor,
    diagnostic_node as issue_node,
)
from bgp_validator.generator.policy_generator import PolicyGenerator
from bgp_validator.io.case_loader import CaseLoader
from bgp_validator.langchain.agent import RepairAgentRunner
from bgp_validator.langchain.runtime_factory import build_repair_runtime
from bgp_validator.models import ConfigPatch, Diagnostic, PatchOperation, PipelineState
from bgp_validator.planner.intent_checks import build_intent_checks
from bgp_validator.planner.intent_parser import IntentParser
from bgp_validator.planner.topology_planner import TopologyPlanner
from bgp_validator.reporting.report_writer import ReportWriter
from bgp_validator.verifiers.batfish_syntax import BatfishQueryError, BatfishSyntaxVerifier
from bgp_validator.verifiers.global_intent import GlobalIntentVerifier
from bgp_validator.verifiers.local_semantic import LocalSemanticVerifier
from tests.helpers.batfish import FakeBatfishBackend
from tests.helpers.fakes import FakePatchPlanner, FakeTextLLM


def issue_type(issue: Diagnostic) -> str:
    aliases = {
        "syntax.parse_error": "parse_error",
        "syntax.named_structure.undefined_reference": "undefined_reference",
        "syntax.named_structure.missing_definition": "missing_named_structure",
        "syntax.named_structure.unused_definition": "unused_structure",
        "local.bgp.asn.local_mismatch": "wrong_as_number",
        "local.bgp.asn.remote_mismatch": "wrong_remote_as",
        "local.interface.missing": "missing_interface",
        "local.bgp.neighbor.missing": "missing_neighbor",
        "local.bgp.session.incompatible": "bgp_session_incompatible",
        "local.bgp.session.not_established": "bgp_session_not_established",
        "local.bgp.session.peer_unresolved": "bgp_session_peer_unresolved",
        "global.bgp.origination.missing": "destination_origination_missing",
        "global.bgp.policy.preference_not_met": "path_preference_not_met",
        "global.policy.outcome.path_hop_not_met": "path_preference_not_met",
        "global.policy.semantics.counterexample_found": "path_preference_not_met",
        "global.policy.semantics.attribute_not_met": "path_preference_not_met",
        "internal.unresolved_batfish_row": "unresolved_batfish_issue",
    }
    return aliases.get(issue.code, issue.code)


def expected_router_bgp_replacement(context, issue) -> str:
    node = issue_node(issue)
    if node and node in context.state.topology_plan.as_map:
        return f"router bgp {context.state.topology_plan.as_map[node]}"
    return issue_evidence_map(issue).get("suggested_fix", "")


def expected_neighbor_remote_as_replacement(context, issue) -> str:
    node = issue_node(issue)
    neighbor_name = issue_neighbor(issue)
    for neighbor in context.state.topology_plan.bgp_neighbors.get(node, []):
        if neighbor.neighbor == neighbor_name:
            return f" neighbor {neighbor.neighbor_ip} remote-as {neighbor.remote_as}"
    return issue_evidence_map(issue).get("suggested_fix", "")


class NoopVerifier:
    def verify(self, *args, **kwargs):
        return []


class FakeSyntaxRewriter:
    def __init__(self, rewritten_by_node):
        self.rewritten_by_node = rewritten_by_node
        self.requests = []

    def rewrite(self, request):
        self.requests.append(request)
        rewritten_config = self.rewritten_by_node[request.node]
        from bgp_validator.models import SyntaxRewriteResult

        return SyntaxRewriteResult(
            node=request.node,
            rewritten_config=rewritten_config,
            rationale="rewrite for test",
            provider="mock",
            trigger_reasons=list(request.trigger_reasons),
        )


class DummyRunLogger:
    def stage_started(self, *args, **kwargs):
        return None

    def stage_completed(self, *args, **kwargs):
        return None

    def event(self, *args, **kwargs):
        return None

    def error_event(self, *args, **kwargs):
        return None


def build_intent_llm():
    return FakeTextLLM(
        lambda prompt: (
            '{"intents": [{"intent_id": "intent-1", "intent_type": "bgp_path_preference", '
            '"sources": ["R1"], "destinations": ["R4"], "preferred_paths": [["R1", "R2", "R4"]], '
            '"disfavored_paths": [["R1", "R3", "R4"]], "required_reachability": ["R1->R4"]}]}'
        )
    )


def build_global_policy_patch(context, patch_support, issue):
    source = issue_node(issue)
    checks = context.state.case.intent_checks.get("checks", [])
    preferred_neighbor = issue_neighbor(issue)
    disfavored_neighbors: list[str] = []
    for check in checks:
        preferred_path = check.get("preferred_path", [])
        if (
            check.get("intent_type") == "bgp_path_preference"
            and check.get("source") == source
            and len(preferred_path) > 1
        ):
            preferred_neighbor = preferred_path[1]
            disfavored_neighbors = [path[1] for path in check.get("disfavored_paths", []) if len(path) > 1]
            break

    if issue.code == "global.policy.semantics.attribute_not_met":
        policy_name = f"RM_IN_{preferred_neighbor}"
        block = patch_support.extract_route_map_block(context.state.configs.get(source, ""), policy_name)
        current_line = _local_pref_line(block)
        if current_line:
            return ConfigPatch(
                target_nodes=[source],
                target_section="route-map",
                matched_issue_ids=[issue_id(issue)],
                operations=[
                    PatchOperation(
                        op_type="replace_line",
                        search=current_line,
                        replacement=" set local-preference 200",
                    )
                ],
                rationale="test planner",
                source_tool="fake_llm_patch_planner",
            )

    if issue.code == "global.policy.semantics.counterexample_found":
        alt_neighbor = issue_neighbor(issue)
        policy_name = f"RM_IN_{alt_neighbor}"
        block = patch_support.extract_route_map_block(context.state.configs.get(source, ""), policy_name)
        current_line = _local_pref_line(block)
        if current_line:
            return ConfigPatch(
                target_nodes=[source],
                target_section="route-map",
                matched_issue_ids=[issue_id(issue)],
                operations=[
                    PatchOperation(
                        op_type="replace_line",
                        search=current_line,
                        replacement=" set local-preference 50",
                    )
                ],
                rationale="test planner",
                source_tool="fake_llm_patch_planner",
            )

    operations = [
        PatchOperation(
            op_type="insert_after",
            search=f"hostname {source}",
            replacement="!\n"
            + "\n".join(
                [f"route-map RM_IN_{preferred_neighbor} permit 10\n set local-preference 200\n!"]
                + [f"route-map RM_IN_{neighbor} permit 10\n set local-preference 50\n!" for neighbor in disfavored_neighbors]
            ),
        )
    ]
    for neighbor in context.state.topology_plan.bgp_neighbors.get(source, []):
        if neighbor.neighbor == preferred_neighbor:
            attachment = f" neighbor {neighbor.neighbor_ip} route-map RM_IN_{preferred_neighbor} in"
            existing = patch_support.find_route_map_attachment(source, neighbor.neighbor_ip)
            operations.append(
                PatchOperation(
                    op_type="replace_line" if existing else "insert_after",
                    search=existing or f" neighbor {neighbor.neighbor_ip} remote-as {neighbor.remote_as}",
                    replacement=attachment,
                )
            )
        if neighbor.neighbor in disfavored_neighbors:
            attachment = f" neighbor {neighbor.neighbor_ip} route-map RM_IN_{neighbor.neighbor} in"
            existing = patch_support.find_route_map_attachment(source, neighbor.neighbor_ip)
            operations.append(
                PatchOperation(
                    op_type="replace_line" if existing else "insert_after",
                    search=existing or f" neighbor {neighbor.neighbor_ip} remote-as {neighbor.remote_as}",
                    replacement=attachment,
                )
            )
    return ConfigPatch(
        target_nodes=[source],
        target_section="route-map",
        matched_issue_ids=[issue_id(issue)],
        operations=operations,
        rationale="test planner",
        source_tool="fake_llm_patch_planner",
    )


def _local_pref_line(route_map_block: str) -> str:
    for line in route_map_block.splitlines():
        if line.strip().startswith("set local-preference "):
            return line
    return ""


def build_patch_from_issue(context, patch_support, issue):
    if issue_type(issue) in {"wrong_as_number", "wrong_remote_as"}:
        search_text = issue_message(issue).strip()
        if issue_type(issue) == "wrong_as_number":
            search_text = patch_support.find_router_bgp_line(issue_node(issue)) or search_text
        if issue_type(issue) == "wrong_remote_as" and issue_neighbor(issue):
            search_text = patch_support.find_neighbor_remote_as_line(issue_node(issue), issue_neighbor(issue)) or search_text
        replacement = (
            expected_router_bgp_replacement(context, issue)
            if issue_type(issue) == "wrong_as_number"
            else expected_neighbor_remote_as_replacement(context, issue)
        )
        return ConfigPatch(
            target_nodes=[issue_node(issue)],
            target_section="line",
            matched_issue_ids=[issue_id(issue)],
            operations=[
                PatchOperation(
                    op_type="replace_line",
                    search=search_text,
                    replacement=replacement,
                )
            ],
            rationale="test planner",
            source_tool="fake_llm_patch_planner",
        )
    if issue_type(issue) in {"missing_neighbor", "missing_interface"}:
        if issue_type(issue) == "missing_interface":
            return ConfigPatch(
                target_nodes=[issue_node(issue)],
                target_section="interface",
                matched_issue_ids=[issue_id(issue)],
                operations=[
                    PatchOperation(
                        op_type="insert_after",
                        search=f"hostname {issue_node(issue)}",
                        replacement=f"!\n{issue_evidence_map(issue).get('suggested_fix', '')}",
                    )
                ],
                rationale="test planner",
                source_tool="fake_llm_patch_planner",
            )
        return ConfigPatch(
            target_nodes=[issue_node(issue)],
            target_section="bgp",
            matched_issue_ids=[issue_id(issue)],
                operations=[
                    PatchOperation(
                        op_type="insert_after",
                        search="bgp log-neighbor-changes",
                        replacement=expected_neighbor_remote_as_replacement(context, issue),
                    )
                ],
                rationale="test planner",
                source_tool="fake_llm_patch_planner",
            )
    if issue_type(issue) in {"bgp_session_incompatible", "bgp_session_not_established", "bgp_session_peer_unresolved"}:
        suggested_fix = expected_neighbor_remote_as_replacement(context, issue)
        if issue_neighbor(issue) and suggested_fix.startswith(" neighbor "):
            search_text = patch_support.find_neighbor_remote_as_line(issue_node(issue), issue_neighbor(issue))
            if not search_text:
                return None
            return ConfigPatch(
                target_nodes=[issue_node(issue)],
                target_section="bgp",
                matched_issue_ids=[issue_id(issue)],
                operations=[PatchOperation(op_type="replace_line", search=search_text, replacement=suggested_fix)],
                rationale="test planner",
                source_tool="fake_llm_patch_planner",
            )
    if issue_type(issue) in {"undefined_reference", "missing_named_structure"}:
        target_type, structure_name = patch_support.resolve_named_structure_target(issue)
        if not target_type or not structure_name or patch_support.has_named_structure_definition(issue_node(issue), target_type, structure_name):
            return None
        if target_type == "community-list":
            replacement = f"!\nip community-list {structure_name} permit 100:0\n!"
        elif target_type == "route-map":
            replacement = f"!\nroute-map {structure_name} permit 10\n!"
        elif target_type == "prefix-list":
            replacement = f"!\nip prefix-list {structure_name} permit 0.0.0.0/0 le 32\n!"
        else:
            replacement = f"!\nip as-path access-list {structure_name} permit .*\n!"
        return ConfigPatch(
            target_nodes=[issue_node(issue)],
            target_section=target_type,
            matched_issue_ids=[issue_id(issue)],
            operations=[
                PatchOperation(
                    op_type="insert_after",
                    search=f"hostname {issue_node(issue)}",
                    replacement=replacement,
                )
            ],
            rationale="test planner",
            source_tool="fake_llm_patch_planner",
        )
    if issue_type(issue) == "destination_origination_missing":
        missing_prefixes = issue_evidence_map(issue).get("normalized_row", {}).get("missing_prefixes", [])
        network_lines = [f" network {prefix}" for prefix in missing_prefixes]
        if not network_lines:
            return None
        return ConfigPatch(
            target_nodes=[issue_node(issue)],
            target_section="router bgp",
            matched_issue_ids=[issue_id(issue)],
            operations=[
                PatchOperation(
                    op_type="insert_after",
                    search=patch_support.find_router_bgp_line(issue_node(issue)),
                    replacement="\n".join(network_lines),
                )
            ],
            rationale="test planner",
            source_tool="fake_llm_patch_planner",
        )
    if issue_type(issue) == "path_preference_not_met":
        return build_global_policy_patch(context, patch_support, issue)
    if issue_type(issue) in {"unknown_command", "parse_error"}:
        evidence_map = issue_evidence_map(issue)
        line_text = evidence_map.get("text", "") or evidence_map.get("normalized_row", {}).get("text", "")
        line_text = line_text or issue_message(issue).split(":", 1)[-1].strip()
        if not line_text:
            return None
        return ConfigPatch(
            target_nodes=[issue_node(issue)],
            target_section="full",
            matched_issue_ids=[issue_id(issue)],
            operations=[PatchOperation(op_type="delete_line", search=line_text)],
            rationale="test planner",
            source_tool="fake_llm_patch_planner",
        )
    return None


def build_patch_planner():
    return FakePatchPlanner(
        lambda context, tracing, patch_support: next(
            (
                patch
                for patch in (
                    build_patch_from_issue(context, patch_support, issue) for issue in context.state.issues
                )
                if patch is not None
            ),
            None,
        )
    )


class DynamicDefaultBatfishBackend(FakeBatfishBackend):
    def query_rows(self, snapshot_context, question_name: str, **kwargs):
        if question_name in {"bgpRib", "routes"}:
            configs_dir = Path(snapshot_context.snapshot_dir) / "configs"
            r1_config = (configs_dir / "R1.cfg").read_text(encoding="utf-8")
            preferred_pref = self._route_map_local_pref(r1_config, "RM_IN_R2", 200)
            alternate_pref = self._route_map_local_pref(r1_config, "RM_IN_R3", 50)
            return [
                {
                    "Node": "R1",
                    "Network": "172.16.4.0/24",
                    "Next_Hop_IP": "10.0.12.2",
                    "Protocol": "bgp",
                    "Local_Pref": preferred_pref,
                    "Metric": 0,
                    "Best": preferred_pref >= alternate_pref,
                },
                {
                    "Node": "R1",
                    "Network": "172.16.4.0/24",
                    "Next_Hop_IP": "10.0.13.2",
                    "Protocol": "bgp",
                    "Local_Pref": alternate_pref,
                    "Metric": 0,
                    "Best": alternate_pref > preferred_pref,
                },
                {
                    "Node": "R2",
                    "Network": "172.16.4.0/24",
                    "Next_Hop_IP": "10.0.24.2",
                    "Protocol": "bgp",
                    "Local_Pref": 100,
                    "Metric": 0,
                    "Best": True,
                },
            ]
        if question_name == "testRoutePolicies":
            configs_dir = Path(snapshot_context.snapshot_dir) / "configs"
            r1_config = (configs_dir / "R1.cfg").read_text(encoding="utf-8")
            policy_name = str(kwargs.get("policies") or "")
            return [
                {
                    "Node": kwargs.get("nodes", "R1"),
                    "Policy_Name": policy_name,
                    "Action": "PERMIT",
                    "Output_Route": {"localPreference": self._route_map_local_pref(r1_config, policy_name, 100)},
                }
            ]
        return super().query_rows(snapshot_context, question_name, **kwargs)

    @staticmethod
    def _route_map_local_pref(config: str, policy_name: str, default: int) -> int:
        blocks = list(
            re.finditer(
                rf"(?ms)^route-map {re.escape(policy_name)} \S+ \d+\s*$[\s\S]*?(?=^route-map |\Z)",
                config,
                re.MULTILINE,
            )
        )
        if not blocks:
            return default
        match = re.search(r"^\s*set local-preference (\d+)\s*$", blocks[0].group(0), re.MULTILINE)
        return int(match.group(1)) if match else default


def build_default_batfish_backend(configs: dict[str, str]) -> FakeBatfishBackend:
    rows = {
        "fileParseStatus": [
            {"File_Name": f"configs/{node}.cfg", "Status": "PASSED", "Details": ""}
            for node in sorted(configs)
        ],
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
        "testRoutePolicies": [],
        "bgpRib": [],
        "routes": [],
    }
    return DynamicDefaultBatfishBackend(rows_by_question=rows)


class DynamicSyntaxBatfishBackend(DynamicDefaultBatfishBackend):
    def query_rows(self, snapshot_context, question_name: str, **kwargs):
        if question_name == "fileParseStatus":
            rows = []
            configs_dir = Path(snapshot_context.snapshot_dir) / "configs"
            for config_path in sorted(configs_dir.glob("*.cfg")):
                text = config_path.read_text(encoding="utf-8")
                if "bogus command" in text or "route-mp " in text or "neigbor " in text:
                    rows.append(
                        {
                            "File_Name": f"configs/{config_path.name}",
                            "Status": "FAILED",
                            "Details": "synthetic parse failure",
                        }
                    )
            return rows
        if question_name == "parseWarning":
            return []
        return super().query_rows(snapshot_context, question_name, **kwargs)


def build_syntax_issue_backend(configs: dict[str, str]) -> FakeBatfishBackend:
    return DynamicSyntaxBatfishBackend(rows_by_question=build_default_batfish_backend(configs).rows_by_question)


class DynamicOriginationBatfishBackend(FakeBatfishBackend):
    def query_rows(self, snapshot_context, question_name: str, **kwargs):
        if question_name != "bgpRib":
            return super().query_rows(snapshot_context, question_name, **kwargs)
        r4_config = (Path(snapshot_context.snapshot_dir) / "configs" / "R4.cfg").read_text(encoding="utf-8")
        if "network 172.16.4.0/24" in r4_config:
            return [
                {
                    "Node": "R1",
                    "Network": "172.16.4.0/24",
                    "Next_Hop_IP": "10.0.12.2",
                    "Protocol": "bgp",
                    "Local_Pref": 200,
                    "Best": True,
                },
                {
                    "Node": "R2",
                    "Network": "172.16.4.0/24",
                    "Next_Hop_IP": "10.0.24.2",
                    "Protocol": "bgp",
                    "Local_Pref": 100,
                    "Best": True,
                },
            ]
        return [
            {
                "Node": "R2",
                "Network": "203.0.113.0/24",
                "Next_Hop_IP": "10.0.12.1",
                "Protocol": "bgp",
                "Local_Pref": 100,
                "Best": True,
            }
        ]


class RepairRunnerTests(unittest.TestCase):
    def _build_state(self) -> PipelineState:
        case = CaseLoader().load(SIMPLE_CASE)
        intents = IntentParser(llm=build_intent_llm()).parse(case.intent_text)
        case.intent_checks = build_intent_checks(intents)
        topology_plan = TopologyPlanner().build(case.topology)
        policy_plan = PolicyGenerator().generate(intents, topology_plan)
        return PipelineState(
            case=case,
            intents=intents,
            topology_plan=topology_plan,
            policy_plan=policy_plan,
            configs=dict(case.configs),
        )

    def _build_runtime(
        self,
        state: PipelineState,
        backend,
        local_verifier=None,
        global_verifier=None,
        run_dir=None,
        syntax_rewriter=None,
        patch_planner=None,
    ):
        return build_repair_runtime(
            state=state,
            syntax_verifier=BatfishSyntaxVerifier(backend=backend),
            local_verifier=local_verifier or LocalSemanticVerifier(),
            global_verifier=global_verifier or GlobalIntentVerifier(),
            run_dir=run_dir,
            syntax_rewriter=syntax_rewriter,
            patch_planner=patch_planner,
        )

    def test_runner_repairs_syntax_error_with_minimal_change(self):
        state = self._build_state()
        state.configs["R1"] = state.configs["R1"].replace(" bgp log-neighbor-changes", " bgp log-neighbor-changes\n bogus command")
        runtime = self._build_runtime(
            state,
            build_syntax_issue_backend(state.configs),
            syntax_rewriter=FakeSyntaxRewriter({"R1": state.configs["R1"].replace("\n bogus command", "", 1)}),
            patch_planner=build_patch_planner(),
        )
        report = RepairAgentRunner(max_rounds=10).run(runtime)
        self.assertEqual(report.status, "success")
        self.assertTrue(state.syntax_rewrite_rounds)
        self.assertEqual(state.syntax_rewrite_rounds[0].rewritten_nodes, ["R1"])
        self.assertNotIn("bogus command", state.configs["R1"])

    def test_runner_repairs_wrong_remote_as(self):
        state = self._build_state()
        state.configs["R1"] = state.configs["R1"].replace("neighbor 10.0.12.2 remote-as 65002", "neighbor 10.0.12.2 remote-as 65199", 1)
        runtime = self._build_runtime(state, build_default_batfish_backend(state.configs), patch_planner=build_patch_planner())
        report = RepairAgentRunner(max_rounds=10).run(runtime)
        self.assertEqual(report.status, "success")
        self.assertIn("neighbor 10.0.12.2 remote-as 65002", state.configs["R1"])

    def test_runner_repairs_path_preference_violation(self):
        state = self._build_state()
        state.configs["R1"] = state.configs["R1"].replace(" set local-preference 200", " set local-preference 40", 1)
        state.configs["R1"] = state.configs["R1"].replace(" set local-preference 50", " set local-preference 300", 1)
        runtime = self._build_runtime(state, build_default_batfish_backend(state.configs), patch_planner=build_patch_planner())
        report = RepairAgentRunner(max_rounds=10).run(runtime)
        self.assertEqual(report.status, "success")
        self.assertIn(" set local-preference 200", state.configs["R1"])
        self.assertIn(" set local-preference 50", state.configs["R1"])

    def test_runner_repairs_destination_origination_missing(self):
        state = self._build_state()
        state.configs["R4"] = state.configs["R4"].replace(" network 172.16.4.0/24\n", "", 1)
        backend = DynamicOriginationBatfishBackend(
            rows_by_question=build_default_batfish_backend(state.configs).rows_by_question,
        )
        runtime = self._build_runtime(state, backend, patch_planner=build_patch_planner())
        report = RepairAgentRunner(max_rounds=10).run(runtime)
        self.assertEqual(report.status, "success")
        self.assertIn(" network 172.16.4.0/24", state.configs["R4"])

    def test_runner_repairs_destination_origination_missing_without_patch_planner(self):
        state = self._build_state()
        state.configs["R4"] = state.configs["R4"].replace(" network 172.16.4.0/24\n", "", 1)
        backend = DynamicOriginationBatfishBackend(
            rows_by_question=build_default_batfish_backend(state.configs).rows_by_question,
        )
        runtime = self._build_runtime(state, backend, patch_planner=None)

        report = RepairAgentRunner(max_rounds=10).run(runtime)

        self.assertEqual(report.status, "success")
        self.assertIn(" network 172.16.4.0/24", state.configs["R4"])

    def test_runner_does_not_block_on_normal_batfish_reference_rows(self):
        state = self._build_state()
        backend = FakeBatfishBackend(
            rows_by_question={
                "fileParseStatus": [
                    {"File_Name": "configs/R1.cfg", "Status": "PASSED", "Details": ""},
                    {"File_Name": "configs/R2.cfg", "Status": "PASSED", "Details": ""},
                    {"File_Name": "configs/R3.cfg", "Status": "PASSED", "Details": ""},
                    {"File_Name": "configs/R4.cfg", "Status": "PASSED", "Details": ""},
                ],
                "parseWarning": [],
                "referencedStructures": [
                    {
                        "Structure_Type": "bgp neighbor",
                        "Structure_Name": "10.0.12.2 (VRF default)",
                        "Context": "bgp neighbor self ref",
                        "Source_Lines": FileLines(filename="configs/R1.cfg", lines=[25, 26, 27]),
                    },
                    {
                        "Structure_Type": "route-map",
                        "Structure_Name": "RM_IN_R2",
                        "Context": "bgp inbound route-map",
                        "Source_Lines": FileLines(filename="configs/R1.cfg", lines=[27]),
                    },
                ],
                "definedStructures": [
                    {"Node": "r1", "Structure_Type": "route-map", "Structure_Name": "RM_IN_R2", "Usage": "route-map"},
                    {"Node": "r1", "Structure_Type": "routing-policy", "Structure_Name": "default", "Usage": "routing-policy"},
                ],
                "unusedStructures": [],
            }
        )
        runtime = self._build_runtime(
            state,
            backend,
            local_verifier=NoopVerifier(),
            global_verifier=NoopVerifier(),
            run_dir=PROJECT_ROOT / "runs" / "test-batfish-runner",
            patch_planner=build_patch_planner(),
        )
        report = RepairAgentRunner(max_rounds=3).run(runtime)
        self.assertEqual(report.status, "success")
        self.assertFalse(any(issue_type(issue) == "unresolved_batfish_issue" for issue in report.issues))

    def test_runner_with_run_logger_handles_patch_payloads(self):
        state = self._build_state()
        state.configs["R1"] = state.configs["R1"].replace("neighbor 10.0.13.2 remote-as 65003", "neighbor 10.0.13.2 remote-as 65099", 1)
        runtime = self._build_runtime(state, build_default_batfish_backend(state.configs), patch_planner=build_patch_planner())
        report = RepairAgentRunner(max_rounds=10).run(runtime, run_logger=DummyRunLogger())
        self.assertEqual(report.status, "success")
        self.assertIn("neighbor 10.0.13.2 remote-as 65003", state.configs["R1"])

    def test_runner_local_reference_repair_uses_community_list_not_numeric_route_map(self):
        case = CaseLoader().load(PROJECT_ROOT / "cases" / "case01" / "level1")
        intents = IntentParser(llm=build_intent_llm()).parse(case.intent_text)
        case.intent_checks = build_intent_checks(intents)
        topology_plan = TopologyPlanner().build(case.topology)
        policy_plan = PolicyGenerator().generate(intents, topology_plan)
        state = PipelineState(
            case=case,
            intents=intents,
            topology_plan=topology_plan,
            policy_plan=policy_plan,
            configs=dict(case.configs),
        )
        state.configs["Adelaide1"] = state.configs["Adelaide1"].replace("ip community-list 2 permit 100:0\n!\n", "", 1)
        backend = FakeBatfishBackend(
            rows_by_question={
                "fileParseStatus": [
                    {"File_Name": f"configs/{node}.cfg", "Status": "PASSED", "Details": ""}
                    for node in sorted(state.configs)
                ],
                "parseWarning": [],
                "undefinedReferences": [],
                "referencedStructures": [
                    {
                        "Structure_Type": "community-list",
                        "Structure_Name": "2",
                        "Context": "route-map match community-list",
                        "Source_Lines": FileLines(filename="configs/Adelaide1.cfg", lines=[35]),
                    }
                ],
                "definedStructures": [],
                "unusedStructures": [],
                "interfaceProperties": [],
                "bgpProcessConfiguration": [],
                "bgpPeerConfiguration": [],
                "bgpSessionCompatibility": [],
                "bgpSessionStatus": [],
                "bgpRib": [],
                "routes": [],
            }
        )
        runtime = self._build_runtime(
            state,
            backend,
            global_verifier=NoopVerifier(),
            run_dir=PROJECT_ROOT / "runs" / "test-batfish-runner",
            patch_planner=build_patch_planner(),
        )

        runtime.verification.run_local_verifier()
        patch = runtime.patching.generate_patch()
        self.assertEqual(patch["target_nodes"], ["Adelaide1"])
        self.assertEqual(patch["target_section"], "community-list")
        self.assertIn("ip community-list 2 permit 100:0", patch["operations"][0]["replacement"])
        self.assertNotIn("route-map 2 permit 10", patch["operations"][0]["replacement"])

    def test_runner_repairs_syntax_issues_via_node_rewrite(self):
        state = self._build_state()
        broken = state.configs["R1"].replace("route-map RM_IN_R2 permit 10", "route-mp RM_IN_R2 permit 10", 1)
        rewritten = broken.replace("route-mp RM_IN_R2 permit 10", "route-map RM_IN_R2 permit 10", 1)
        state.configs["R1"] = broken
        rewriter = FakeSyntaxRewriter({"R1": rewritten})
        runtime = self._build_runtime(
            state,
            build_syntax_issue_backend(state.configs),
            syntax_rewriter=rewriter,
            patch_planner=build_patch_planner(),
        )

        report = RepairAgentRunner(max_rounds=10).run(runtime)
        self.assertEqual(report.status, "success")
        self.assertEqual(len(rewriter.requests), 1)
        self.assertEqual(rewriter.requests[0].node, "R1")
        self.assertTrue(
            any(reason in {"parse_error", "unknown_command"} for reason in rewriter.requests[0].trigger_reasons)
        )
        self.assertTrue(state.syntax_rewrite_rounds)
        self.assertEqual(state.syntax_rewrite_rounds[0].rewritten_nodes, ["R1"])
        self.assertIn("route-map RM_IN_R2 permit 10", state.configs["R1"])

    def test_runner_ignores_warning_only_syntax_issues(self):
        state = self._build_state()
        backend = FakeBatfishBackend(
            rows_by_question={
                "fileParseStatus": [
                    {"File_Name": "configs/R1.cfg", "Status": "PASSED", "Details": ""},
                    {"File_Name": "configs/R2.cfg", "Status": "PASSED", "Details": ""},
                    {"File_Name": "configs/R3.cfg", "Status": "PASSED", "Details": ""},
                    {"File_Name": "configs/R4.cfg", "Status": "PASSED", "Details": ""},
                ],
                "parseWarning": [],
                "referencedStructures": [],
                "definedStructures": [],
                "unusedStructures": [
                    {"Node": "r1", "Structure_Type": "route-map", "Structure_Name": "UNUSED_POLICY", "Usage": "route-map"},
                ],
            }
        )
        rewriter = FakeSyntaxRewriter({"R1": "should not be used"})
        runtime = self._build_runtime(
            state,
            backend,
            local_verifier=NoopVerifier(),
            global_verifier=NoopVerifier(),
            run_dir=PROJECT_ROOT / "runs" / "test-warning-only-syntax",
            syntax_rewriter=rewriter,
            patch_planner=build_patch_planner(),
        )

        report = RepairAgentRunner(max_rounds=3).run(runtime)
        self.assertEqual(report.status, "success")
        self.assertEqual(len(rewriter.requests), 0)
        self.assertTrue(report.syntax_passed)
        self.assertFalse(report.syntax_rewrite_rounds)

    def test_runner_local_reference_checks_use_defined_structures_not_named_structures(self):
        case = CaseLoader().load(PROJECT_ROOT / "cases" / "case01" / "level1")
        intents = IntentParser(llm=build_intent_llm()).parse(case.intent_text)
        case.intent_checks = build_intent_checks(intents)
        topology_plan = TopologyPlanner().build(case.topology)
        policy_plan = PolicyGenerator().generate(intents, topology_plan)
        state = PipelineState(
            case=case,
            intents=intents,
            topology_plan=topology_plan,
            policy_plan=policy_plan,
            configs=dict(case.configs),
        )
        backend = FakeBatfishBackend(
            rows_by_question={
                "fileParseStatus": [
                    {"File_Name": f"configs/{node}.cfg", "Status": "PASSED", "Details": ""}
                    for node in sorted(state.configs)
                ],
                "parseWarning": [],
                "undefinedReferences": [],
                "referencedStructures": [
                    {
                        "Structure_Type": "community-list",
                        "Structure_Name": "2",
                        "Context": "route-map match community-list",
                        "Source_Lines": FileLines(filename="configs/Adelaide1.cfg", lines=[35]),
                    }
                ],
                "definedStructures": [
                    {
                        "Node": "Adelaide1",
                        "Structure_Type": "standard community-list",
                        "Structure_Name": "2",
                        "Source_Lines": FileLines(filename="configs/Adelaide1.cfg", lines=[30]),
                    }
                ],
                "namedStructures": [],
                "unusedStructures": [],
                "interfaceProperties": [],
                "bgpProcessConfiguration": [],
                "bgpPeerConfiguration": [],
                "bgpSessionCompatibility": [],
                "bgpSessionStatus": [],
                "bgpRib": [],
                "routes": [],
            }
        )
        runtime = self._build_runtime(
            state,
            backend,
            global_verifier=NoopVerifier(),
            run_dir=PROJECT_ROOT / "runs" / "test-batfish-runner",
            patch_planner=build_patch_planner(),
        )

        issues = runtime.verification.run_local_verifier()
        self.assertFalse(any(issue["code"] == "syntax.named_structure.missing_definition" for issue in issues))

    def test_runner_blocks_local_stage_when_defined_structures_query_fails(self):
        case = CaseLoader().load(PROJECT_ROOT / "cases" / "case01" / "level1")
        intents = IntentParser(llm=build_intent_llm()).parse(case.intent_text)
        case.intent_checks = build_intent_checks(intents)
        topology_plan = TopologyPlanner().build(case.topology)
        policy_plan = PolicyGenerator().generate(intents, topology_plan)
        state = PipelineState(
            case=case,
            intents=intents,
            topology_plan=topology_plan,
            policy_plan=policy_plan,
            configs=dict(case.configs),
        )
        backend = FakeBatfishBackend(
            rows_by_question={
                "fileParseStatus": [
                    {"File_Name": f"configs/{node}.cfg", "Status": "PASSED", "Details": ""}
                    for node in sorted(state.configs)
                ],
                "parseWarning": [],
                "undefinedReferences": [],
                "referencedStructures": [
                    {
                        "Structure_Type": "community-list",
                        "Structure_Name": "2",
                        "Context": "route-map match community-list",
                        "Source_Lines": FileLines(filename="configs/Adelaide1.cfg", lines=[35]),
                    }
                ],
                "interfaceProperties": [],
                "bgpProcessConfiguration": [],
                "bgpPeerConfiguration": [],
                "bgpSessionCompatibility": [],
                "bgpSessionStatus": [],
                "bgpRib": [],
                "routes": [],
            },
            query_errors={"definedStructures": RuntimeError("defined query failed")},
            available_questions=[],
        )
        runtime = self._build_runtime(
            state,
            backend,
            global_verifier=NoopVerifier(),
            run_dir=PROJECT_ROOT / "runs" / "test-batfish-runner",
            patch_planner=build_patch_planner(),
        )

        with self.assertRaisesRegex(BatfishQueryError, "definedStructures"):
            RepairAgentRunner(max_rounds=3).run(runtime)

    def test_build_syntax_rewrite_requests_only_uses_highest_priority_issue_type_per_node(self):
        state = self._build_state()
        state.configs["R1"] = state.configs["R1"].replace("route-map RM_IN_R2 permit 10", "route-mp RM_IN_R2 permit 10", 1)
        backend = FakeBatfishBackend(
            rows_by_question={
                "fileParseStatus": [
                    {"File_Name": "configs/R1.cfg", "Status": "FAILED", "Details": "parse failed"},
                    {"File_Name": "configs/R2.cfg", "Status": "PASSED", "Details": ""},
                    {"File_Name": "configs/R3.cfg", "Status": "PASSED", "Details": ""},
                    {"File_Name": "configs/R4.cfg", "Status": "PASSED", "Details": ""},
                ],
                "parseWarning": [
                    {"Filename": "configs/R1.cfg", "Line": 15, "Text": "route-mp RM_IN_R2 permit 10", "Comment": "bad line"},
                ],
                "undefinedReferences": [
                    {"Node": "R1", "Struct_Type": "route-map", "Structure_Name": "RM_IN_R2", "Usage": "route-map"},
                ],
                "referencedStructures": [
                    {"Node": "R1", "Structure_Type": "route-map", "Structure_Name": "RM_IN_R2", "Usage": "route-map"},
                ],
            }
        )
        runtime = self._build_runtime(
            state,
            backend,
            local_verifier=NoopVerifier(),
            global_verifier=NoopVerifier(),
            run_dir=PROJECT_ROOT / "runs" / "test-batfish-runner",
            patch_planner=build_patch_planner(),
        )

        runtime.verification.run_syntax_verifier()
        requests = runtime.syntax_rewrite.build_syntax_rewrite_requests(1)
        self.assertEqual(len(requests), 1)
        self.assertEqual(requests[0].trigger_reasons, ["parse_error"])
        self.assertEqual([issue["code"] for issue in requests[0].raw_issues], ["syntax.parse_error"])

    def test_runner_fails_syntax_stage_without_rewriter(self):
        state = self._build_state()
        state.configs["R1"] = state.configs["R1"].replace("route-map RM_IN_R2 permit 10", "route-mp RM_IN_R2 permit 10", 1)
        original_config = state.configs["R1"]
        runtime = self._build_runtime(state, build_syntax_issue_backend(state.configs), patch_planner=build_patch_planner())

        report = RepairAgentRunner(max_rounds=10).run(runtime)
        self.assertEqual(report.status, "syntax_rewriter_unavailable")
        self.assertEqual(state.configs["R1"], original_config)
        self.assertTrue(report.syntax_rewrite_rounds)
        self.assertEqual(report.syntax_rewrite_rounds[0].status, "failed")
        self.assertEqual(report.syntax_rewrite_rounds[0].failure_reason, "syntax_rewriter_unavailable")

    def test_runner_rewrite_failure_is_atomic_across_nodes(self):
        state = self._build_state()
        original_r1 = state.configs["R1"]
        original_r2 = state.configs["R2"]
        state.configs["R1"] = state.configs["R1"].replace("route-map RM_IN_R2 permit 10", "route-mp RM_IN_R2 permit 10", 1)
        state.configs["R2"] = state.configs["R2"].replace("neighbor 10.0.12.1 remote-as 65001", "neigbor 10.0.12.1 remote-as 65001", 1)
        rewriter = FakeSyntaxRewriter(
            {
                "R1": state.configs["R1"].replace("route-mp RM_IN_R2 permit 10", "route-map RM_IN_R2 permit 10", 1),
                "R2": "",
            }
        )
        runtime = self._build_runtime(
            state,
            build_syntax_issue_backend(state.configs),
            syntax_rewriter=rewriter,
            patch_planner=build_patch_planner(),
        )

        report = RepairAgentRunner(max_rounds=10).run(runtime)
        self.assertEqual(report.status, "syntax rewrite returned empty config for R2")
        self.assertEqual(state.configs["R1"], original_r1.replace("route-map RM_IN_R2 permit 10", "route-mp RM_IN_R2 permit 10", 1))
        self.assertEqual(state.configs["R2"], original_r2.replace("neighbor 10.0.12.1 remote-as 65001", "neigbor 10.0.12.1 remote-as 65001", 1))
        self.assertEqual(report.syntax_rewrite_rounds[-1].status, "failed")
        self.assertEqual(
            report.syntax_rewrite_rounds[-1].failure_reason,
            "syntax rewrite returned empty config for R2",
        )


if __name__ == "__main__":
    unittest.main()
