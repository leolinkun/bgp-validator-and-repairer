# Fork Report: langchain-bgp-validator

**Source:** /Users/leo/Project/bgpvalidator
**Target:** /Users/leo/opensource-staging/bgp-validator-and-repairer
**Date:** 2026-06-04
**License:** MIT

## Files Removed

- `.env` (contained 2 secrets: BGP_VALIDATOR_DEEPSEEK_API_KEY, BGP_VALIDATOR_MIMO_API_KEY)
- `.claude/` (AI assistant configuration)
- `.codex/` (empty development file)
- `.tours/` (development tours)
- `runs/` (runtime output directory)
- `batfish_snapshot/` (Batfish working directory)
- `reports/` (experiment reports)
- `NetConfBench/` (external dataset, import separately)
- `docs/thesis/` (thesis documents, 20+ files)
- `docs/毕设/` (thesis documents, 30+ files)
- `docs/林坤成-本科毕业设计.docx` (personal thesis)
- `docs/林坤成-本科毕业设计-修复版.docx` (personal thesis)
- `docs/Liu 等 - 2025 - CEGS Configuration Example Generalizing Synthesizer_副本.pdf` (reference paper)
- `codex_phase[1-9].md` (development notes)
- `issue.md`, `command.md`, `writing.md`, `plan.md` (development notes)
- `fig3-1_live_bgp_architecture.html` (thesis figure)
- `*.DS_Store`, `*.pyc`, `__pycache__/`, `*.egg-info/` (generated files)
- `cases/case02..case30/` (kept only case01 as example)
- `cases/netconf/task_*` (kept only task_000, task_002, task_012 as samples)

## Secrets Extracted -> .env.example

- `BGP_VALIDATOR_DEEPSEEK_API_KEY` (was in .env)
- `BGP_VALIDATOR_MIMO_API_KEY` (was in .env)
- `BGP_VALIDATOR_OPENAI_API_KEY` (documented in .env.example)
- `BGP_VALIDATOR_GOOGLE_API_KEY` (documented in .env.example)
- `BGP_VALIDATOR_LANGSMITH_API_KEY` (documented in .env.example)
- `BGP_VALIDATOR_BATFISH_HOST` (documented in .env.example)
- `BGP_VALIDATOR_BATFISH_NETWORK` (documented in .env.example)
- `BGP_VALIDATOR_MAX_REPAIR_ROUNDS` (documented in .env.example)
- `BGP_VALIDATOR_MAX_PATCH_RETRIES` (documented in .env.example)
- `BGP_VALIDATOR_MAX_PARSE_RETRIES` (documented in .env.example)
- `BGP_VALIDATOR_RUNS_DIR` (documented in .env.example)
- `BGP_VALIDATOR_ABLATION_LABEL` (documented in .env.example)
- `BGP_VALIDATOR_DISABLE_FEEDBACK` (documented in .env.example)
- `BGP_VALIDATOR_DISABLE_DETERMINISTIC` (documented in .env.example)
- `BGP_VALIDATOR_DISABLE_MULTI_PATCH` (documented in .env.example)
- `BGP_VALIDATOR_DISABLE_STRATEGY_SELECTOR` (documented in .env.example)
- `BGP_VALIDATOR_LANGSMITH_ENABLED` (documented in .env.example)
- `BGP_VALIDATOR_LANGSMITH_PROJECT` (documented in .env.example)

## Internal References Replaced

- Removed all references to `docs/thesis/ch3_overview.md` and `docs/thesis/ch8_experiments.md`
- Removed personal name references (林坤成)
- Removed thesis-specific language ("论文", "毕设", "毕业设计")
- Generalized descriptions to be project-neutral

## Files Modified

- `README.md` - Removed thesis references, updated data section for sample cases
- `CLAUDE.md` - Removed thesis reference in IntentEvaluator section
- `run.md` - Removed thesis references in aggregation and troubleshooting sections
- `.gitignore` - Updated to allow sample cases, removed duplicate entries

## Files Added

- `.env.example` - Template for all environment variables
- `LICENSE` - MIT License

## Warnings

- [ ] MIMO provider uses a specific base URL (`https://token-plan-cn.xiaomimimo.com/v1`) in `src/bgp_validator/langchain/llm_factory.py` - verify this is appropriate for open-source release
- [ ] Only 3 sample NetConfBench tasks included (task_000, task_002, task_012) - full dataset requires separate import from NetConfBench repository
- [ ] Only case01 included from legacy cases (case02..case30 excluded)

## Verification

- No hardcoded secrets found in source files
- No personal references (names, emails) found
- No internal domain references found
- No private IP addresses found (10.x.x.x in tests are BGP network addresses, not internal IPs)
- All environment variables documented in .env.example

## Statistics

- Files copied: 848
- Python source files: 113
- Markdown documentation files: 7
- Sample cases: 3 netconf tasks + case01 + bgp_examples

## Next Step

Run opensource-sanitizer to verify sanitization is complete.
