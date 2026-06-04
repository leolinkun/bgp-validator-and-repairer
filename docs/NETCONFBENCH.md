# NetConfBench Integration

Phase 5 imports NetConfBench tasks into the existing case pipeline.

## Import Tasks

Import one task:

```bash
PYTHONPATH=src uv run python scripts/import_netconfbench_tasks.py --task-id task_000
```

Import all tasks:

```bash
PYTHONPATH=src uv run python scripts/import_netconfbench_tasks.py --all --overwrite
```

Imported cases are written to `cases/netconf/task_NNN/`.

## Generate Configs

Generate configs with the configured LLM provider and Batfish syntax validation:

```bash
PYTHONPATH=src uv run python scripts/generate_netconfbench_configs.py --all --validate-with-batfish
```

The default generation mode is now `per-node`, which is safer for large tasks because each router is generated and retried independently.
If you want the old one-shot behavior, pass `--generation-mode whole-task`.
Use `--jobs N` to run multiple tasks concurrently, and `--node-jobs N` to generate multiple routers concurrently inside one task.
When Batfish validation is enabled, task-level concurrency is forced back to 1 to avoid shared snapshot conflicts.

For a deterministic parse-only baseline:

```bash
PYTHONPATH=src uv run python scripts/generate_netconfbench_configs.py --task-id task_000 --baseline-only --no-validate-with-batfish
```

The generator writes per-node `.cfg` files under each task's `configs/` directory and records failures in `_generate_report.json`.

## Evaluate

Run the imported cases with the existing CLI:

```bash
PYTHONPATH=src uv run python -m bgp_validator.cli eval --cases-root cases/netconf
```

Each run writes `stage_summary.json`; `intent_check_types` shows which structured checks entered the verifier.

## Current Limits

Only `export_constraint` and `isolation` properties are converted into verifier checks in this phase.
The other NetConfBench property types are preserved in import reports as skipped counts and are planned for later verifier expansion.
