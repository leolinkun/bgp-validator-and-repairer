# langchain-bgp-validator

基于 LangChain、Batfish 和结构化补丁约束的 BGP 配置验证-修复反馈原型。项目把 BGP 意图规范、拓扑真值、Batfish 证据、确定性修复规则和 LLM 补丁规划放进同一个可追踪 pipeline，目标是在"给定意图规范"的前提下做诊断-修复-再验证的闭环，而不是让 LLM 任意改配置。

> `properties.json` 作为结构化意图规范输入，与 IBN 框架下 Batfish/Minesweeper/Propane 等 spec-driven verification 工作的输入假设一致。

## 功能说明

- 主数据集为 NetConfBench 500 个 task（`cases/netconf/task_NNN/`），每个 task 输入由结构化意图规范 `properties.json`、拓扑 `topology.json` 与 Cisco 风格配置 `configs/*.cfg` 三部分组成。
- `properties.json` 用 9 类 property 表达意图：`export_constraint` / `isolation` / `community_tagging` / `path_preference` / `route_aggregation` / `med_manipulation` / `no_transit` / `local_preference` / `as_path_prepend`。
- `Pipeline.run_case` 通过 `build_property_checks` 把 `properties.json` 转为全局阶段消费的 `intent_checks`；若同时存在 `intent.txt` 自然语言意图，与已有结构化 property 冲突部分会被丢弃。
- 使用 Batfish 做三阶段验证：syntax、local semantic、global intent。
- 对唯一解问题使用确定性修复（ASN、remote-as、missing neighbor、interface IP、缺失 network、可推导 policy attachment、destination_origination_missing、策略偏好违反等）。
- 对语义性策略问题使用 LLM patch planner，并通过最小补丁约束限制修改面。
- patch 失败会进入反馈机制：validator 拒绝、apply 后无效、引入回归、deterministic skip 都会写入结构化 repair memory；LLM 解析错误独立计入 parse retry 预算。
- local 阶段支持多节点同轮 patch，采用原子语义，任一失败整批回滚。
- 显式 `RepairStrategySelector` 记录每个 issue 的策略路由：`deterministic`、`hybrid`、`llm`、`exploratory`、`manual_only`。
- 辅助 oracle `IntentEvaluator` 仅在 3 类可端到端追踪的 intent_type（`as_path_prepend` / `med_manipulation` / `local_preference`）上独立用 Batfish 快照 + traceroute 做交叉印证；主指标以 verifier `pipeline_status == "success"` 为准。
- 输出完整运行产物：trace、repair history、repair memory、strategy decisions、intent evaluator 结果和 final report。
- 提供 NetConfBench 导入与配置生成、baseline 批跑、ablation 批跑、聚合脚本，支持实验。

## 快速开始

推荐在项目根目录执行。

### 环境同步（uv）

```bash
uv sync

export BGP_VALIDATOR_OPENAI_API_KEY=sk-...
export BGP_VALIDATOR_BATFISH_HOST=localhost

PYTHONPATH=src uv run python -m unittest discover -s tests -t . -v
PYTHONPATH=src uv run python -m bgp_validator.cli run --case cases/netconf/task_000
```

### 直接运行源码

```bash
export BGP_VALIDATOR_OPENAI_API_KEY=sk-...
export BGP_VALIDATOR_BATFISH_HOST=localhost

PYTHONPATH=src uv run python -m unittest discover -s tests -t . -v
PYTHONPATH=src uv run python -m bgp_validator.cli run --case cases/netconf/task_000
```

运行 `run` / `eval` 前必须满足：

- 至少配置一个 LLM key：OpenAI、Google 或 DeepSeek。
- Batfish 服务可联通；CLI 会在加载 case 前先探测。

## 命令速查

| 命令 | 说明 |
|------|------|
| `PYTHONPATH=src uv run python -m bgp_validator.cli run --case <path>` | 运行单个 case |
| `PYTHONPATH=src uv run python -m bgp_validator.cli eval --cases-root <path>` | 批量运行一个目录下的直接子 case |
| `PYTHONPATH=src uv run python -m bgp_validator.cli inspect --run-id <id>` | 查看 `runs/<id>` 的历史运行摘要 |
| `PYTHONPATH=src uv run python scripts/import_netconfbench_tasks.py --all` | 从 `NetConfBench/` 子集导入 task 到 `cases/netconf/` |
| `PYTHONPATH=src uv run python scripts/generate_netconfbench_configs.py --all` | 用 LLM 为导入后的 task 生成 `configs/*.cfg` |
| `PYTHONPATH=src uv run python scripts/group_by_property_type.py ...` | 按 property 类型分桶生成清单 |
| `PYTHONPATH=src uv run python scripts/run_baseline.py ...` | 按 property bucket 跑 baseline，独占目录、可断点续跑 |
| `PYTHONPATH=src uv run python scripts/aggregate_baseline.py ...` | 聚合 baseline 的 `stage_summary.json` 到 `_aggregate.{json,md}` |
| `PYTHONPATH=src uv run python scripts/run_ablation.py ...` | 按实验组并行批量运行 ablation |
| `PYTHONPATH=src uv run python scripts/aggregate_ablation.py ...` | 聚合 ablation 的 `stage_summary.json` |
| `PYTHONPATH=src uv run python scripts/clean_baseline.py ...` | 清理某次失败 run 的产物 |
| `PYTHONPATH=src uv run python scripts/check_module_coverage.py ...` | 检查指定模块 coverage JSON 是否达标 |
| `PYTHONPATH=src uv run python -m bgp_validator.tools.inject_errors --case <path>` | （遗留）从正确配置母本生成错误 case，用于 `cases/case01..30` 历史数据集 |
| `PYTHONPATH=src uv run python scripts/batch_inject.py ...` | （遗留）按 `cases/caseXX/levelN` 布局批量生成错误 case |

详见 [docs/CONTRIBUTING.md](./docs/CONTRIBUTING.md) 和 [docs/ENV.md](./docs/ENV.md)。

## 环境变量

常用变量如下，完整说明见 [docs/ENV.md](./docs/ENV.md)。

| 变量 | 说明 | 默认值 |
|------|------|--------|
| `BGP_VALIDATOR_LLM_PROVIDER` | 可选 provider override：`OPENAI`、`GOOGLE`、`DEEPSEEK` | 按密钥自动选择 |
| `BGP_VALIDATOR_LLM_MODEL` | 指定 provider model；为空时使用 provider 默认值 | 空 |
| `BGP_VALIDATOR_OPENAI_API_KEY` | OpenAI API key | 空 |
| `BGP_VALIDATOR_GOOGLE_API_KEY` | Google API key | 空 |
| `BGP_VALIDATOR_DEEPSEEK_API_KEY` | DeepSeek API key | 空 |
| `BGP_VALIDATOR_MAX_REPAIR_ROUNDS` | 每个 case 最大修复轮数 | `10` |
| `BGP_VALIDATOR_MAX_PATCH_RETRIES` | 单轮 patch 失败后的最大重试次数 | `3` |
| `BGP_VALIDATOR_MAX_PARSE_RETRIES` | 单轮 LLM 结构化输出解析错误的额外重试次数 | `2` |
| `BGP_VALIDATOR_BATFISH_HOST` | Batfish 服务地址 | `localhost` |
| `BGP_VALIDATOR_BATFISH_NETWORK` | Batfish network 名称 | `langchain-bgp-validator` |
| `BGP_VALIDATOR_RUNS_DIR` | run 输出目录 | `<project>/runs` |
| `BGP_VALIDATOR_ABLATION_LABEL` | 写入报告的实验标签；非 baseline 时也作为 run id 前缀 | `baseline` |
| `BGP_VALIDATOR_DISABLE_FEEDBACK` | Ablation：关闭反馈注入和 repair memory 更新 | `false` |
| `BGP_VALIDATOR_DISABLE_DETERMINISTIC` | Ablation：把 deterministic/hybrid 强制路由到 LLM | `false` |
| `BGP_VALIDATOR_DISABLE_MULTI_PATCH` | Ablation：local 阶段退回单 patch | `false` |
| `BGP_VALIDATOR_DISABLE_STRATEGY_SELECTOR` | Ablation：关闭策略路由，强制 issue 走 LLM | `false` |

## 修复流水线

每个 case 会经历：

```text
properties.json (+可选 intent.txt) / topology.json / configs/*.cfg
  -> IntentParser + build_property_checks → intent_checks
  -> TopologyPlanner
  -> PolicyGenerator
  -> syntax verifier
  -> local verifier
  -> global verifier
  -> RepairStrategySelector
  -> DeterministicPatchBuilder 或 LLMPatchPlanner
  -> PatchValidator
  -> PatchApplier
  -> IntentEvaluator（仅在 case 包含 3 类可达性相关 intent_type 时启动独立 Batfish 快照）
```

策略路由的原则：

- `deterministic`：唯一解问题，优先由确定性规则生成 patch。
- `hybrid`：先尝试 deterministic，失败后 fallback 到 LLM。
- `llm`：直接进入 LLM patch planner。
- `exploratory`：超出已知策略表，但仍可让 LLM 在最小补丁约束下尝试。
- `manual_only`：不进入 patch planner，报告中保留原因。

selector 不覆盖 verifier 产生的 `RepairIntent.strategy`，也不反写 `repair_intent.exploratory`。运行时策略只写入 `strategy_decisions`，prompt 侧按该日志识别 exploratory issue。

## 运行产物

每次 `run` 会写入 `runs/<run-id>/`，`<run-id>` 默认为 `<case_name>-<UTC_timestamp>`，`BGP_VALIDATOR_ABLATION_LABEL` 非 baseline 时作为前缀。

```text
runs/<run-id>/
├── configs/                         # 修复后的最终 Cisco 配置（一个节点一个 .cfg）
├── intent_spec.json                 # IntentParser 解析后的结构化意图列表
├── topology_plan.json               # TopologyPlanner 输出的拓扑真值（设备、接口、AS、邻居、宣告网段）
├── verification_issues.json         # 末轮 verifier 残留的 Diagnostic 列表（成功 case 通常为空）
├── batfish_snapshot_context.json    # 当前 Batfish snapshot 的元信息（名称、是否就绪、错误）
├── batfish_question_rows.json       # 每个 Batfish question 的原始行（按 question 名分桶）
├── batfish_fact_bundle.json         # 归一化后的 Batfish 事实包（节点属性、接口、BGP 进程/邻居/会话/RIB）
├── syntax_rewrite_rounds.json       # syntax 阶段每轮 LLM 整节点重写的请求/结果/diff
├── repair_memory.json               # 单 run 反馈：rejection / ineffective / regression / deterministic_skipped
├── repair_history.jsonl             # 状态机视角的修复历史（每行一个 RepairHistoryEntry）
├── agent_trace.jsonl                # 每次 runtime 调用的 trace（每行一个事件）
├── stage_summary.json               # RunReport 的完整 JSON（status、rounds、issues、repair_memory、strategy_decisions、intent_eval、ablation_label 等）
├── final_report.md                  # 人读 markdown 摘要（status + 时间线 + issues + 设备列表）
├── console_summary.txt              # CLI 终端友好的速览版（status / rounds）
├── run.log                          # 本次 run 的运行日志
├── batfish_snapshot/                # Batfish 主验证快照工作目录（含 configs 副本）
└── batfish_snapshot_eval/           # IntentEvaluator 独立 Batfish 快照（含 configs 副本）
```

`stage_summary.json` 关键字段：

- `status`：最终状态，例如 `success`、`patch_repeat_failure`、`manual_only_repair_required`、`policy_plan_conflict`、`internal_error`。
- `rounds` / `syntax_passed` / `local_passed` / `global_passed`：进度指标。
- `issues`：末轮 verifier 残留的 Diagnostic（与 `verification_issues.json` 内容一致）。
- `syntax_rewrite_rounds`：syntax 阶段每轮重写元数据（与 `syntax_rewrite_rounds.json` 内容一致）。
- `repair_memory`：rejection、ineffective、regression、deterministic skip 反馈（与 `repair_memory.json` 内容一致）。
- `strategy_decisions`：每轮 `RepairStrategySelector` 对每个 issue 的策略路由决策。
- `ablation_label`：实验组标签，便于聚合脚本分组。
- `intent_eval`：独立 `IntentEvaluator`（基于 Batfish traceroute）对 3 类可达性相关 intent_type 的交叉印证结果，仅作为辅助 oracle 与主指标对照；其它 intent_type 直接返回 `unsupported_intent_type`，不进入主指标统计。

### 已知冗余与裁剪建议

为了便于排查，部分产物在不同视角下重复落盘。调试场景建议保留全部；批量实验（数百 run）时按需裁剪：

- `batfish_snapshot/configs/` 与 `batfish_snapshot_eval/configs/` 的 `.cfg` 文件与 `runs/<run-id>/configs/` 完全相同——它们是 Batfish 客户端为本次验证和 evaluator 各自维护的工作目录副本。如需节省空间，可在 run 结束后整目录删除两个 `batfish_snapshot*/`，对再次离线分析无影响（重跑需要从 `configs/` 重建 snapshot）。
- `batfish_question_rows.json` 大部分内容会再次出现在 `batfish_fact_bundle.raw_questions` 中。前者按 question 名分桶、便于直接定位某个 Batfish 问题的原始行；后者集中保存所有 raw + normalized 数据。两者之一可在 ablation 聚合后删除。
- `verification_issues.json` / `syntax_rewrite_rounds.json` / `repair_memory.json` 是 `stage_summary.json` 同名字段的镜像。体积可忽略，保留是为了支持「只读其中一个信号」的聚合脚本。

聚合脚本（`scripts/aggregate_ablation.py`）目前只读 `stage_summary.json`，不依赖镜像文件或 Batfish snapshot 工作目录。

## 数据集与 Case 结构

仓库包含以下示例数据集：

- `cases/netconf/task_NNN/`：NetConfBench 示例 task（本仓库含 task_000、task_002、task_012 作为演示）。完整 500 个 task 需从 NetConfBench 仓库导入并由 LLM 生成 `configs/*.cfg`。
- `cases/case01/`：遗留手工注入数据集示例，含 `level1` ~ `level4`，对应 syntax / local semantic / policy / 组合错误。
- `cases/bgp_examples/`：30 个正确配置母本。

NetConfBench task 结构：

```text
cases/netconf/task_NNN/
├── properties.json    # 结构化意图断言（9 类 property），主输入
├── topology.json      # 节点 / 链路 / AS 拓扑
├── metadata.json      # 来源任务元信息
├── intent.txt         # （可选）保留的自然语言意图，与 properties.json 冲突部分会被丢弃
└── configs/
    ├── <node1>.cfg
    ├── <node2>.cfg
    └── ...
```

> `properties.json` 作为结构化意图规范输入，与 IBN 框架下 spec-driven verification 工作的输入假设一致。

### NetConfBench 导入与配置生成

```bash
# 导入任务（单条 / 全部）
PYTHONPATH=src uv run python scripts/import_netconfbench_tasks.py --task-id task_000
PYTHONPATH=src uv run python scripts/import_netconfbench_tasks.py --all --overwrite

# 用配置好的 LLM 生成 configs；默认 per-node，可 --node-jobs N 并发，--validate-with-batfish 启用语法校验
PYTHONPATH=src uv run python scripts/generate_netconfbench_configs.py --all --validate-with-batfish

# 按 property 类型分桶导入清单 / 抽样
PYTHONPATH=src uv run python scripts/group_by_property_type.py --cases-root cases/netconf --output-root runs/baseline
PYTHONPATH=src uv run python scripts/sample_netconfbench_by_property.py --help
```

`scripts/import_netconfbench_tasks.py` 与 `scripts/generate_netconfbench_configs.py` 都会写 `_*_report.json`，记录跳过项与失败原因；只支持已实现的 9 种 property，其它会进入 skipped 计数。

### Baseline 端到端运行

```bash
# 1. 生成 property 分桶 _by_type/*.json + _index.json
PYTHONPATH=src uv run python scripts/group_by_property_type.py \
  --cases-root cases/netconf --output-root runs/baseline

# 2. 跑某个 property bucket（每 task 通过 BGP_VALIDATOR_RUNS_DIR=runs/baseline/<task_id> 独占目录，可 --resume）
PYTHONPATH=src uv run python scripts/run_baseline.py \
  --property-type export_constraint \
  --cases-root cases/netconf --output-root runs/baseline \
  --timeout-sec 1500 --max-rounds 8 --max-parallel 1

# 3. 聚合所有 task 的 stage_summary.json -> runs/baseline/_aggregate.{json,md}
PYTHONPATH=src uv run python scripts/aggregate_baseline.py \
  --baseline-root runs/baseline
```

### 遗留数据集（仅历史）

仓库内仍保留早期手工注入数据集：

- `cases/case01/`：示例 case，含 `level1` ~ `level4`，对应 syntax / local semantic / policy / 组合错误。
- `cases/bgp_examples/`：正确配置母本。
- 关联工具：`src/bgp_validator/tools/inject_errors.py`、`scripts/batch_inject.py`。

这些数据集与 NetConfBench 流水线兼容（直接传 `--case cases/caseXX/levelY` 即可运行）。

## Ablation 实验

项目内置 5 组实验配置（baseline + 4 组消融）：

- `baseline`
- `no_feedback`
- `no_deterministic`
- `no_multi_patch`
- `naive_llm`

小规模运行示例：

```bash
PYTHONPATH=src uv run python scripts/run_ablation.py \
  --cases-root cases/netconf \
  --output-root runs/ablation_smoke \
  --groups baseline,no_feedback \
  --timeout-sec 1500 \
  --max-parallel 1 \
  --resume
```

全量实验示例：

```bash
PYTHONPATH=src uv run python scripts/run_ablation.py \
  --cases-root cases/netconf \
  --output-root runs/ablation_2026_05 \
  --baseline-root runs/baseline \
  --groups baseline,no_feedback,no_deterministic,no_multi_patch,naive_llm \
  --timeout-sec 1500 \
  --max-parallel 4 \
  --resume
```

聚合结果：

```bash
PYTHONPATH=src uv run python scripts/aggregate_ablation.py \
  --input-root runs/ablation_2026_05 \
  --output-root reports/ablation_2026_05
```

输出：

- `progress.csv`：运行进度和每个 task 的最终状态。
- `results.csv`：逐 run 结果。
- `summary.csv`：按 group 聚合的成功率、平均轮数、parse error、deterministic skip 和失败模式分布。

## 测试与验证

当前回归测试使用 `unittest`：

```bash
PYTHONPATH=src uv run python -m unittest discover -s tests -t . -v
```

最近一次本地回归结果：

```text
Ran 388 tests
```

> 当前存在 3 个先前遗留的 `AppConfig.__init__() missing 1 required positional argument: 'mimo_api_key'` 错误（`test_pipeline_failure_report.py` / `test_pipeline_bootstrap.py` / `test_netconfbench_pipeline.py`），与近期改动无关，待后续修复。

如果需要 coverage，先装进 uv 环境：

```bash
uv pip install coverage
PYTHONPATH=src uv run coverage run -m unittest discover -s tests -t .
uv run coverage json
PYTHONPATH=src uv run python scripts/check_module_coverage.py --coverage-json coverage.json --fail-under 80
```

## 目录结构

- `cases/netconf/`：NetConfBench 示例 task（完整数据集需从 NetConfBench 仓库导入）。
- `cases/case01/`、`cases/bgp_examples/`：遗留手工注入数据集与母本。
- `docs/`：环境变量、贡献说明、NetConfBench 流程 `docs/NETCONFBENCH.md`。
- `scripts/`：NetConfBench 导入 / 生成（`import_netconfbench_tasks.py`、`generate_netconfbench_configs.py`）、抽样与分桶（`sample_netconfbench_by_property.py`、`group_by_property_type.py`）、baseline 运行 / 聚合 / 清理（`run_baseline.py`、`aggregate_baseline.py`、`clean_baseline.py`）、ablation 运行 / 聚合（`run_ablation.py`、`aggregate_ablation.py`）、coverage 辅助（`check_module_coverage.py`）、遗留错误注入（`batch_inject.py`）。
- `src/bgp_validator/`：源码包，包含 `langchain/`、`verifiers/`、`generator/`、`planner/`、`evaluation/`、`repair_memory/`、`repair_strategy/`、`reporting/`、`diagnostics/`、`integrations/netconfbench/`、`tools/`、`io/`。
- `tests/`：`unit/`、`integration/`、`e2e/`、`fixtures/`、`helpers/`。
- `runs/`：运行输出目录，默认不作为输入源。

## 说明

- LLM 仍是 `run` / `eval` 的前置条件：用于语法重写和非唯一解 patch planning；意图本身由 `properties.json` 提供，不依赖 LLM 推断。
- deterministic repair 只处理可由拓扑或 Batfish 证据唯一确定的配置修复。
- Batfish 是强制依赖；不可达时 CLI 会快速失败。
- `IntentEvaluator` 仅作为辅助 oracle 在 3 类可达性相关 intent_type 上跑独立 Batfish 快照，修复成功率以 verifier `pipeline_status == "success"` 为准。
- Ablation 脚本不会自动启动 N×group 任务；运行规模由命令行 `--groups` / `--max-parallel` 等参数决定。
