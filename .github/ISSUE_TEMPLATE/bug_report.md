---
name: Bug Report
about: Report a bug to help us improve
title: "[Bug] "
labels: bug
assignees: ""
---

## Description

A clear and concise description of the bug.

## Steps to Reproduce

1. Run command: `PYTHONPATH=src uv run python -m bgp_validator.cli ...`
2. With case: `cases/...`
3. Observe error at step ...

## Expected Behavior

What you expected to happen.

## Actual Behavior

What actually happened. Include error messages or stack traces if available.

## Environment

- **OS:** (e.g., macOS 14, Ubuntu 22.04)
- **Python version:** (e.g., 3.11.5)
- **uv version:** (e.g., 0.4.0)
- **Batfish version:** (e.g., 2025.7.0)
- **LLM provider:** (e.g., OpenAI / Google / DeepSeek)

## Relevant Configuration

```
# Paste relevant env vars (redact API keys)
BGP_VALIDATOR_BATFISH_HOST=localhost
BGP_VALIDATOR_LLM_PROVIDER=OPENAI
```

## Run Output (if applicable)

If the issue occurred during a run, attach the relevant contents of `runs/<run-id>/run.log` or `stage_summary.json`.

## Additional Context

Add any other context about the problem here (screenshots, related cases, etc.).
