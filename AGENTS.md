# Repository Guidelines

## Project Structure & Module Organization
This repository is a Python prototype for BGP validation and repair using LangChain, Batfish, deterministic repair rules, and structured patch planning. Source code lives under `src/bgp_validator/`. Key areas include `langchain/` for agent orchestration, `verifiers/` for syntax/local/global checks, `planner/` and `generator/` for intent and topology planning, `evaluation/` for intent evaluation, and `reporting/` for run outputs.

Tests live in `tests/`, split into `unit/`, `integration/`, `e2e/`, and shared helpers. Input datasets and generated examples live in `cases/`. Batch and experiment helpers live in `scripts/`. Runtime output is written to `runs/` and should not be treated as source input.

## Build, Test, and Development Commands
Use the `uv`-managed virtual environment from the repository root:

```bash
uv sync
```

Run the full regression suite:

```bash
PYTHONPATH=src uv run python -m unittest discover -s tests -t . -v
```

Run a single case:

```bash
PYTHONPATH=src uv run python -m bgp_validator.cli run --case cases/case01/level1
```

Run ablation experiments with:

```bash
PYTHONPATH=src uv run python scripts/run_ablation.py --cases-root cases --output-root runs/ablation_smoke --groups baseline --levels level1 --resume
```

## Coding Style & Naming Conventions
Use Python 3.10+ with type annotations on public function signatures. Follow existing module style: small focused helpers, explicit error handling, and Pydantic models for structured data. Use `snake_case` for functions, variables, and modules; use `PascalCase` for classes. Keep comments short and only where they clarify non-obvious logic.

## Testing Guidelines
Use `unittest`, not pytest. Name test files `test_<module>.py` and place them in the matching test tier. Add focused unit tests for pure logic and integration tests for pipeline behavior. If coverage is needed, install it into the uv environment with `uv pip install coverage`, then run `uv run coverage` plus `scripts/check_module_coverage.py`; target at least 80% where enforced.

## Commit & Pull Request Guidelines
Follow the existing commit style: `feat:`, `fix:`, `refactor:`, `docs:`, `test:`, or `chore:` followed by a concise description. Pull requests should explain the motivation, summarize behavior changes, list commands run, and mention any required LLM or Batfish environment assumptions.

## Security & Configuration Tips
Do not commit API keys, `.env` secrets, or generated run artifacts. `run` and `eval` require a reachable Batfish service and at least one configured LLM provider key. Keep environment details in local shell variables or untracked `.env` files.
