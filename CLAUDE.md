# BGP Validator and Repairer

**Version:** 0.1.0 | **Stack:** Python 3.10+ / LangChain / Batfish

## What

LLM-driven BGP configuration verification and repair pipeline. Validates Cisco-style BGP configs against structured intent specifications through a 3-stage pipeline (syntax, local semantic, global intent) and iteratively repairs them using deterministic rules and LLM patch planning.

## Quick Start

```bash
./setup.sh                                    # First-time setup
PYTHONPATH=src uv run python -m bgp_validator.cli run --case cases/netconf/task_000
PYTHONPATH=src uv run python -m unittest discover -s tests -t . -v
```

## Commands

```bash
# Development
uv sync                                        # Install dependencies (creates .venv)
PYTHONPATH=src uv run python -m bgp_validator.cli --help   # CLI help

# Testing
PYTHONPATH=src uv run python -m unittest discover -s tests -t . -v   # All tests
PYTHONPATH=src uv run python -m unittest tests.integration.test_repair_runner -v  # Single file
uv pip install coverage && PYTHONPATH=src uv run coverage run -m unittest discover -s tests -t .

# Run validator
PYTHONPATH=src uv run python -m bgp_validator.cli run --case <case-path>     # Single case
PYTHONPATH=src uv run python -m bgp_validator.cli eval --cases-root <dir>    # Batch eval
PYTHONPATH=src uv run python -m bgp_validator.cli inspect --run-id <id>      # Inspect results

# NetConfBench
PYTHONPATH=src uv run python scripts/import_netconfbench_tasks.py --all --overwrite
PYTHONPATH=src uv run python scripts/generate_netconfbench_configs.py --all

# Baseline / Ablation
PYTHONPATH=src uv run python scripts/run_baseline.py --property-type export_constraint --cases-root cases/netconf --output-root runs/baseline
PYTHONPATH=src uv run python scripts/aggregate_baseline.py --baseline-root runs/baseline
PYTHONPATH=src uv run python scripts/run_ablation.py --cases-root cases --output-root runs/ablation --groups baseline,no_feedback --resume
PYTHONPATH=src uv run python scripts/aggregate_ablation.py --input-root runs/ablation --output-root reports/ablation
```

## Architecture

```
src/bgp_validator/
  cli.py                    # CLI entry point (run / eval / inspect)
  pipeline.py               # Pipeline orchestrator: load case, build intent, run stages
  models.py                 # Pydantic models: PipelineState, Diagnostic, ConfigPatch, Property
  config.py                 # AppConfig from env vars
  langchain/
    agent.py                # RepairAgentRunner: main repair loop
    runtime_factory.py      # RepairRuntime coordinator
    toolkit_components.py   # Patch validation, application, feedback logic
    patch_planner.py        # LLMPatchPlanner
    syntax_rewriter.py      # LLMSyntaxRewriter
    llm_factory.py          # LLM provider selection (OpenAI / Google / DeepSeek)
    prompts.py              # Prompt templates
  verifiers/
    batfish_syntax.py       # Syntax verifier (Batfish client)
    local_semantic.py       # Local semantic verifier
    global_intent.py        # Global intent verifier
    batfish_query.py        # Batfish question execution
    batfish_normalizer.py   # Fact bundle normalization
  planner/
    intent_parser.py        # NL intent parsing
    property_checks.py      # properties.json -> intent_checks conversion
    topology_planner.py     # Topology truth extraction
  repair_strategy/
    selector.py             # RepairStrategySelector (deterministic/hybrid/llm/exploratory/manual_only)
  integrations/netconfbench/ # NetConfBench import and config generation
  diagnostics/              # Diagnostic code registry
  evaluation/               # IntentEvaluator (Batfish traceroute oracle)
  reporting/                # Report writer (final_report.md, console_summary.txt)
  io/                       # Case loader
  tools/                    # Error injection utilities
scripts/                    # Batch run, aggregation, import, coverage scripts
```

Pipeline flow: `cli.py` -> `Pipeline.run_case()` -> `RepairAgentRunner.run()` which cycles through syntax, local semantic, and global intent stages, applying deterministic fixes or LLM-generated patches at each stage.

## Key Files

```
src/bgp_validator/pipeline.py        # Main orchestrator
src/bgp_validator/models.py          # Core data models (Diagnostic, ConfigPatch, Property)
src/bgp_validator/langchain/agent.py # Repair loop with convergence detection
src/bgp_validator/verifiers/batfish_syntax.py  # Batfish client and fact collection
src/bgp_validator/planner/property_checks.py   # Structured intent conversion
src/bgp_validator/repair_strategy/selector.py  # Strategy routing per issue
src/bgp_validator/config.py          # Environment configuration
src/bgp_validator/cli.py             # CLI entry point
```

## Configuration

All configuration via environment variables. See `.env.example`:

| Variable | Required | Description |
|----------|----------|-------------|
| `BGP_VALIDATOR_OPENAI_API_KEY` | At least one key | OpenAI API key |
| `BGP_VALIDATOR_GOOGLE_API_KEY` | At least one key | Google Gemini API key |
| `BGP_VALIDATOR_DEEPSEEK_API_KEY` | At least one key | DeepSeek API key |
| `BGP_VALIDATOR_BATFISH_HOST` | Yes | Batfish server address (default: `localhost`) |
| `BGP_VALIDATOR_BATFISH_NETWORK` | No | Batfish network name |
| `BGP_VALIDATOR_LLM_PROVIDER` | No | Force provider: `OPENAI` / `GOOGLE` / `DEEPSEEK` |
| `BGP_VALIDATOR_LLM_MODEL` | No | Override default model |
| `BGP_VALIDATOR_MAX_REPAIR_ROUNDS` | No | Max repair rounds per case (default: `10`) |
| `BGP_VALIDATOR_RUNS_DIR` | No | Output directory (default: `runs/`) |

## Supported Property Types

9 structured intent types in `properties.json`: `export_constraint`, `isolation`, `community_tagging`, `path_preference`, `route_aggregation`, `med_manipulation`, `no_transit`, `local_preference`, `as_path_prepend`.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md).
