#!/usr/bin/env bash
set -euo pipefail

# BGP Validator and Repairer — First-time setup
# Usage: ./setup.sh

echo "=== BGP Validator and Repairer Setup ==="

# Check prerequisites
command -v uv >/dev/null 2>&1 || {
  echo "Error: uv is required. Install it from https://docs.astral.sh/uv/"
  echo "  curl -LsSf https://astral.sh/uv/install.sh | sh"
  exit 1
}

echo "Detected uv $(uv --version)"

# Environment
if [ ! -f .env ]; then
  cp .env.example .env
  echo "Created .env from .env.example — edit it with your API keys"
else
  echo ".env already exists, skipping"
fi

# Dependencies
echo ""
echo "Installing dependencies (uv sync)..."
uv sync

echo ""
echo "=== Setup complete! ==="
echo ""
echo "Next steps:"
echo "  1. Edit .env with at least one LLM API key (OpenAI / Google / DeepSeek)"
echo "  2. Start Batfish:  docker run -d --name batfish -p 9997:9997 batfish/batfish"
echo "  3. Run tests:      PYTHONPATH=src uv run python -m unittest discover -s tests -t . -v"
echo "  4. Run validator:  PYTHONPATH=src uv run python -m bgp_validator.cli run --case cases/netconf/task_000"
echo "  5. Using Claude Code? CLAUDE.md has all the context."
