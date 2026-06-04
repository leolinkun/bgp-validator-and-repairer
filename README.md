# BGP Validator and Repairer

LLM-driven BGP configuration verification and repair pipeline. Validates Cisco-style BGP configs against structured intent specifications through a 3-stage pipeline (syntax, local semantic, global intent) and iteratively repairs them using deterministic rules and LLM patch planning.

## Features

- 3-stage verification pipeline: syntax, local semantic, global intent
- 9 structured property types: `export_constraint`, `isolation`, `community_tagging`, `path_preference`, `route_aggregation`, `med_manipulation`, `no_transit`, `local_preference`, `as_path_prepend`
- Deterministic repair for uniquely-solvable issues (ASN, remote-as, missing neighbor, interface IP, missing network, policy attachment, route-preference)
- LLM patch planning with minimal-patch constraints for semantic issues
- Feedback memory: rejected, ineffective, regression, and deterministic skip signals are recorded and injected into subsequent LLM prompts
- Multi-node atomic patching at local stage (batch rollback on failure)
- Explicit strategy routing per issue: `deterministic`, `hybrid`, `llm`, `exploratory`, `manual_only`
- IntentEvaluator cross-validation via independent Batfish traceroute snapshots
- Full run artifacts: trace, repair history, strategy decisions, final report
- Batch baseline and ablation experiment scripts with aggregation

## Quick Start

```bash
git clone https://github.com/leolinkun/bgp-validator-and-repairer.git
cd bgp-validator-and-repairer
./setup.sh
```

See [CLAUDE.md](CLAUDE.md) for detailed commands and architecture.

## Prerequisites

- Python 3.10+
- [uv](https://docs.astral.sh/uv/) (Python package manager)
- [Batfish](https://batfish.org/) (BGP analysis engine)
- At least one LLM API key (OpenAI, Google Gemini, or DeepSeek)

### Starting Batfish

```bash
docker run -d --name batfish -p 9997:9997 batfish/batfish
```

## Configuration

```bash
cp .env.example .env
```

Key settings:

| Variable | Description |
|----------|-------------|
| `BGP_VALIDATOR_OPENAI_API_KEY` | OpenAI API key (at least one key required) |
| `BGP_VALIDATOR_GOOGLE_API_KEY` | Google Gemini API key |
| `BGP_VALIDATOR_DEEPSEEK_API_KEY` | DeepSeek API key |
| `BGP_VALIDATOR_BATFISH_HOST` | Batfish server address (default: `localhost`) |
| `BGP_VALIDATOR_LLM_PROVIDER` | Force provider: `OPENAI` / `GOOGLE` / `DEEPSEEK` |
| `BGP_VALIDATOR_MAX_REPAIR_ROUNDS` | Max repair rounds per case (default: `10`) |

See `.env.example` for the full list of configuration variables.

## Usage

### Run a Single Case

```bash
export BGP_VALIDATOR_OPENAI_API_KEY=sk-...
export BGP_VALIDATOR_BATFISH_HOST=localhost

PYTHONPATH=src uv run python -m bgp_validator.cli run --case cases/netconf/task_000
```

### Batch Evaluation

```bash
PYTHONPATH=src uv run python -m bgp_validator.cli eval --cases-root cases/netconf
```

### Inspect Past Results

```bash
PYTHONPATH=src uv run python -m bgp_validator.cli inspect --run-id <run-id>
```

### NetConfBench Integration

Import tasks and generate configs:

```bash
PYTHONPATH=src uv run python scripts/import_netconfbench_tasks.py --all --overwrite
PYTHONPATH=src uv run python scripts/generate_netconfbench_configs.py --all
```

### Baseline and Ablation Experiments

```bash
# Run baseline for a property type
PYTHONPATH=src uv run python scripts/run_baseline.py \
  --property-type export_constraint \
  --cases-root cases/netconf --output-root runs/baseline

# Aggregate results
PYTHONPATH=src uv run python scripts/aggregate_baseline.py --baseline-root runs/baseline

# Ablation experiment
PYTHONPATH=src uv run python scripts/run_ablation.py \
  --cases-root cases --output-root runs/ablation \
  --groups baseline,no_feedback,no_deterministic \
  --timeout-sec 1500 --resume

PYTHONPATH=src uv run python scripts/aggregate_ablation.py \
  --input-root runs/ablation --output-root reports/ablation
```

## Architecture

```
                   Input: properties.json + topology.json + configs/*.cfg
                                    |
                            Pipeline.run_case()
                                    |
                     IntentParser + PropertyChecks
                            -> intent_checks
                                    |
            +----------+----------+-----------+
            |          |                      |
       Syntax       Local              Global Intent
       Verifier     Semantic Verifier   Verifier
            |          |                      |
       Rewrite     DeterministicPatch   DeterministicPatch
       Nodes       or LLMPatchPlanner   or LLMPatchPlanner
            |          |                      |
            +----------+----------+-----------+
                                    |
                          RepairStrategySelector
                                    |
                            PatchValidator + Applier
                                    |
                              Convergence?
                                    |
                           Run Output (runs/<id>/)
```

**Pipeline flow:** `cli.py` -> `Pipeline.run_case()` -> `RepairAgentRunner.run()` cycles through syntax, local semantic, and global intent stages. Each stage verifies, classifies issues, and applies patches. The loop converges when issue fingerprints stabilize or max rounds are reached.

**Key components:**
- `Pipeline` orchestrates case loading, intent parsing, and stage execution
- `RepairAgentRunner` drives the repair loop with convergence detection
- `RepairStrategySelector` routes each issue to the best repair strategy
- `DeterministicPatchBuilder` handles uniquely-solvable repairs
- `LLMPatchPlanner` generates patches for semantic issues under minimal-patch constraints
- `BatfishSyntaxVerifier` is the sole Batfish client, collecting fact bundles for all verifiers

## Case Structure

Each case contains:

```
cases/netconf/task_NNN/
  properties.json     # Structured intent assertions (9 property types)
  topology.json       # Node / link / AS topology
  metadata.json       # Source task metadata
  configs/            # Cisco-style configs to verify and repair
    <node1>.cfg
    <node2>.cfg
  intent.txt          # (Optional) Natural language intent
```

## Run Output

Each run writes to `runs/<run-id>/`:

```
configs/                      # Final repaired configs
stage_summary.json            # Complete run report (status, rounds, issues, memory, strategy)
intent_spec.json              # Parsed intent
topology_plan.json            # Topology truth
final_report.md               # Human-readable summary
repair_history.jsonl          # Repair history entries
agent_trace.jsonl             # Agent execution trace
repair_memory.json            # Feedback signals (rejection, ineffective, regression)
run.log                       # Full run log
```

## Testing

```bash
# Run all tests
PYTHONPATH=src uv run python -m unittest discover -s tests -t . -v

# Run specific test file
PYTHONPATH=src uv run python -m unittest tests.integration.test_repair_runner -v

# Coverage
uv pip install coverage
PYTHONPATH=src uv run coverage run -m unittest discover -s tests -t .
PYTHONPATH=src uv run python scripts/check_module_coverage.py --coverage-json coverage.json --fail-under 80
```

## Using with Claude Code

This project includes a `CLAUDE.md` that gives Claude Code full context about commands, architecture, and key files.

```bash
claude    # Start Claude Code — reads CLAUDE.md automatically
```

## License

MIT -- see [LICENSE](LICENSE)

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md)
