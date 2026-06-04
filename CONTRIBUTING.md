# Contributing to BGP Validator and Repairer

Thank you for considering contributing to this project.

## Development Setup

1. Fork and clone the repository:

```bash
git clone https://github.com/<your-username>/bgp-validator-and-repairer.git
cd bgp-validator-and-repairer
```

2. Run the setup script:

```bash
./setup.sh
```

3. Copy `.env.example` to `.env` and configure your API keys and Batfish host.

4. Run the tests to verify your setup:

```bash
PYTHONPATH=src uv run python -m unittest discover -s tests -t . -v
```

## Project Structure

```
src/bgp_validator/         # Main source package
  cli.py                   # CLI entry point
  pipeline.py              # Pipeline orchestrator
  models.py                # Core Pydantic models
  langchain/               # LLM orchestration (agent, patches, rewrites)
  verifiers/               # Batfish-based verification (syntax, semantic, intent)
  planner/                 # Intent parsing, property checks, topology
  repair_strategy/         # Strategy routing (deterministic, hybrid, llm, etc.)
  integrations/netconfbench/ # NetConfBench import and config generation
  evaluation/              # IntentEvaluator (Batfish traceroute oracle)
  reporting/               # Report generation
  diagnostics/             # Diagnostic code registry
  io/                      # Case loading
scripts/                   # Batch run, aggregation, import, coverage scripts
tests/                     # Unit, integration, E2E tests
cases/                     # Sample cases and datasets
```

## Branch and PR Workflow

1. Create a feature branch from `master`:

```bash
git checkout -b feature/your-feature-name
```

2. Make your changes in small, focused commits.

3. Run tests before pushing:

```bash
PYTHONPATH=src uv run python -m unittest discover -s tests -t . -v
```

4. Push your branch and create a pull request against `master`.

## Commit Message Format

```
<type>: <description>
```

Types: `feat`, `fix`, `refactor`, `docs`, `test`, `chore`, `perf`, `ci`

Examples:
- `feat: add support for new property type`
- `fix: handle missing neighbor in deterministic patch builder`
- `docs: update environment variable documentation`
- `test: add unit tests for property_checks module`

## Code Style

- Follow PEP 8 conventions
- Use descriptive variable and function names
- Prefer immutable data patterns where practical
- Keep functions focused (under 50 lines when possible)
- Keep files cohesive (under 800 lines)
- Handle errors explicitly; do not silently swallow exceptions
- Validate inputs at system boundaries

## Testing

The project uses `unittest` (not pytest). All test commands use `uv run`:

```bash
# All tests
PYTHONPATH=src uv run python -m unittest discover -s tests -t . -v

# Single test file
PYTHONPATH=src uv run python -m unittest tests.unit.test_models -v

# Single test method
PYTHONPATH=src uv run python -m unittest tests.unit.test_models.TestDiagnostic.test_creation -v

# Coverage
uv pip install coverage
PYTHONPATH=src uv run coverage run -m unittest discover -s tests -t .
```

When adding new features:
- Write tests alongside implementation
- Aim for meaningful coverage, not just line coverage
- Test both success paths and error handling

## Environment Variables

All configuration is via environment variables. When adding new configuration:
- Add the variable to `config.py` with a sensible default
- Document it in `.env.example`
- Never hardcode secrets or credentials in source code

## Using Claude Code

This project includes a `CLAUDE.md` file that provides Claude Code with full context about the codebase. If you use Claude Code:

```bash
claude    # Reads CLAUDE.md automatically
```

## Reporting Issues

When reporting bugs, include:
- Steps to reproduce the issue
- Expected behavior vs actual behavior
- Python version and OS
- Relevant environment variables (redact API keys)
- Error messages or stack traces

## Questions

Open an issue for questions about the codebase, architecture, or contribution process.
