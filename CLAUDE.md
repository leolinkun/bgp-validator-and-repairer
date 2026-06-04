# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

本文件为 Claude Code 提供在该仓库中工作的指引（中文）。

## 项目概述

`langchain-bgp-validator` 是一个基于 LangChain 编排的 BGP 配置校验与修复原型。它通过三阶段流水线（语法 → 本地语义 → 全局意图）对 Cisco 风格的 BGP 配置进行校验，并以 LLM 驱动的方式迭代修复。

当前唯一的输入数据集是引入并落地到 `cases/netconf/task_NNN/` 的 NetConfBench 任务：以结构化 `properties.json` 表达 9 种 property（`export_constraint` / `isolation` / `community_tagging` / `path_preference` / `route_aggregation` / `med_manipulation` / `no_transit` / `local_preference` / `as_path_prepend`），在 `Pipeline.run_case` 通过 `build_property_checks` 转成全局意图阶段消费的 `intent_checks`。

## 常用命令

### 环境搭建（uv）
本仓库使用 [`uv`](https://docs.astral.sh/uv/) 管理虚拟环境与依赖（已存在 `uv.lock`、`pyproject.toml`）。**不要**手动用 `python -m venv` + `pip install`。

```bash
# 同步环境（创建/更新 .venv，按 uv.lock 安装依赖；可编辑安装本包）
uv sync

# 在已同步的环境里运行任何命令（自动注入 .venv，无需手动 activate）
PYTHONPATH=src uv run python -m bgp_validator.cli --help
```

如确实需要进入交互式 shell：`source .venv/bin/activate`，但脚本/CI/示例命令一律走 `uv run` 前缀。

### 测试
项目使用 `unittest`（非 pytest）。所有命令统一通过 `uv run` 执行；`uv run` 会自动设置项目根，`PYTHONPATH=src` 仍需显式给出，因为包安装在 `src/` 布局下，子进程发现路径需要它。

```bash
# 运行全部测试
PYTHONPATH=src uv run python -m unittest discover -s tests -t . -v

# 运行单个测试文件
PYTHONPATH=src uv run python -m unittest tests.integration.test_repair_runner -v

# 运行单个测试方法
PYTHONPATH=src uv run python -m unittest tests.integration.test_repair_runner.RepairRunnerTests.test_runner_repairs_wrong_remote_as -v
```

可选 coverage 检查（先把 `coverage` 装进环境）：

```bash
uv pip install coverage
PYTHONPATH=src uv run coverage run -m unittest discover -s tests -t .
uv run coverage json
PYTHONPATH=src uv run python scripts/check_module_coverage.py --coverage-json coverage.json --fail-under 80
```

### 运行校验器
`run` 和 `eval` 命令**必须**同时满足：Batfish 可达、至少一个 LLM API Key 已配置。

```bash
export BGP_VALIDATOR_OPENAI_API_KEY=sk-...
export BGP_VALIDATOR_BATFISH_HOST=localhost

# 运行单个 case
PYTHONPATH=src uv run python -m bgp_validator.cli run --case cases/case01/level1

# 批量运行
PYTHONPATH=src uv run python -m bgp_validator.cli eval --cases-root cases/case01

# 查看历史运行结果
PYTHONPATH=src uv run python -m bgp_validator.cli inspect --run-id <run-id>
```

### NetConfBench 导入与配置生成
NetConfBench 任务从 `NetConfBench/` 仓库子集导入到 `cases/netconf/`，包含 `properties.json`、`topology.json`、`metadata.json`，并通过 LLM 生成 `configs/*.cfg`。完整流程见 `docs/NETCONFBENCH.md`。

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

### Baseline 端到端运行（`cases/netconf`）
`run.md` 中固化了 Phase 9 baseline 方案；脚本已就位（`group_by_property_type.py` / `run_baseline.py` / `aggregate_baseline.py` / `clean_baseline.py`）。判定主依据 **不是子进程退出码**，而是 task 目录下是否产出 `stage_summary.json`（`manual_only_repair_required` / `ineffective_loop` / `patch_repeat_failure` 不算崩溃）。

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

# 4.（可选）清理某次失败的 run 产物
PYTHONPATH=src uv run python scripts/clean_baseline.py --help
```

### Ablation 实验
```bash
# 运行实验组（支持 --resume 断点续跑）
PYTHONPATH=src uv run python scripts/run_ablation.py \
  --cases-root cases --output-root runs/ablation_smoke \
  --groups baseline,no_feedback,no_deterministic,no_multi_patch,naive_llm \
  --levels level1,level2,level3,level4 --timeout-sec 1500 --resume

# 聚合 stage_summary.json
PYTHONPATH=src uv run python scripts/aggregate_ablation.py \
  --input-root runs/ablation_smoke --output-root reports/ablation_smoke
```

## 高层架构

### 入口流程
`cli.py` → `Pipeline.run_case()` → `RepairAgentRunner.run()` 操作 `RepairRuntime`。

- `Pipeline`（`pipeline.py`）负责初始化：加载 case、解析 `intent.txt` 为 `IntentSpec`、把 `properties.json` 通过 `planner/property_checks.build_property_checks` 转成结构化 checks，并与 NL intents 合并为 `intent_checks`；再构建 `topology_plan`、`policy_plan`，创建 runtime 并启动 agent runner。NL intent 若与已存在的结构化 property 冲突，会被静默丢弃（`intent_checks_skipped`）。
- `RepairAgentRunner`（`langchain/agent.py`）驱动主循环：每轮执行当前阶段的 verifier、分类问题、应用修复，并通过 issue 指纹 + config 指纹检测收敛。最大轮数由 `BGP_VALIDATOR_MAX_REPAIR_ROUNDS` 控制（默认 10）。
- `RepairRuntime`（`langchain/runtime_factory.py`）是一个协调器组合，具体实现在 `langchain/toolkit_components.py` 中。

### 三阶段流水线

1. **语法阶段**：使用 `BatfishSyntaxVerifier` 执行 `fileParseStatus`、`parseWarning`、`undefinedReferences`、`referencedStructures`。如果存在可操作的语法问题，runner 调用 `SyntaxRewriteCoordinator.rewrite_syntax_nodes()`，由 `LLMSyntaxRewriter` 重写整个节点的配置。语法重写对所有节点是原子的。
2. **本地语义阶段**：`LocalSemanticVerifier` 结合 Batfish 引用检查生成问题。`PatchCoordinator` 负责生成 patch：先尝试 `DeterministicPatchBuilder`，失败则回退到 `LLMPatchPlanner`。
3. **全局意图阶段**：`GlobalIntentVerifier` 基于 `intent_checks`（NL intents + 结构化 properties 两路合并）和 Batfish 路由事实校验。当前支持的 check 类型与 `Property.type` 一一对应：`export_constraint`、`isolation`、`community_tagging`、`path_preference`、`route_aggregation`、`med_manipulation`、`no_transit`、`local_preference`、`as_path_prepend`。patch 机制与本地阶段相同。

### 策略路由（`RepairStrategySelector`）
位于 `repair_strategy/selector.py`。每个 issue 在生成 patch 之前都会经过 selector，得到一个策略标签写入 `strategy_decisions`：
- `deterministic`：唯一解问题，由 `DeterministicPatchBuilder` 直接产出 patch。
- `hybrid`：先尝试 deterministic，失败回退到 LLM。
- `llm`：直接进入 `LLMPatchPlanner`。
- `exploratory`：超出已知策略表，仍允许 LLM 在最小补丁约束下尝试。
- `manual_only`：跳过 patch planner，写入报告。

selector 不覆盖 verifier 自带的 `RepairIntent.strategy`，也不反写 `repair_intent.exploratory`。运行时策略只追加到 `strategy_decisions`，prompt 侧应读取该日志判断 exploratory issue。

### Patch 应用规则
Patch 逻辑位于 `toolkit_components.py`：
- **语法/本地阶段**：patch 必须且只能 targeting 一个节点（`validate_minimal_patch`）。只允许 `replace_line`、`insert_after`、`delete_line`、`replace_block`，并且必须引用 matched issue IDs。如果 patch 泄漏到未指定的节点，会被拒绝。本地阶段支持多节点同轮 patch：独立节点并行生成，应用时按 batch atomic 语义处理；任一 patch 失败会恢复整批应用前配置（受 `BGP_VALIDATOR_DISABLE_MULTI_PATCH` 控制）。
- **全局阶段**：`validate_global_patch` 生效。对于 `destination_origination_missing`，patch 必须 targeting `router bgp`，且只能插入缺失前缀对应的 `network` 命令。
- `DeterministicPatchBuilder` 处理可由拓扑或 Batfish 证据唯一确定的修复：ASN、remote-as、缺失 neighbor、interface IP、缺失 `network`、可推导的 policy attachment、`destination_origination_missing`、策略偏好违反（route-map local-preference）。

### 反馈记忆（`repair_memory`）
patch 失败的所有信号都会被结构化记录并在下一轮注入 LLM prompt：
- `rejected`：validator 拒绝（最小补丁约束、未匹配 issue、目标节点错误等）。
- `ineffective`：apply 后 issue 未消除。
- `regression`：apply 后引入新 issue。
- `deterministic_skipped`：确定性修复因缺少唯一目标或候选歧义跳过。
- `LLM parse error`：结构化输出解析错误，独立受 `BGP_VALIDATOR_MAX_PARSE_RETRIES` 控制，不消耗 patch retry 预算。

由 `BGP_VALIDATOR_DISABLE_FEEDBACK` 关闭（ablation 用）。

### IntentEvaluator
辅助 oracle，仅作用于与端到端可达性/路径偏好直接相关的 3 类 intent_type（`as_path_prepend` / `med_manipulation` / `local_preference`），其余 intent_type 直接返回 `unsupported_intent_type`，不进入主指标统计。修复结束后启动一个**独立的 Batfish 快照**（`runs/<run-id>/batfish_snapshot_eval/`），通过 traceroute 复评意图，结果写入 `stage_summary.json` 的 `intent_eval` 字段，作为对主指标的交叉印证。修复成功率以 verifier `pipeline_status == "success"` 为准。

### Batfish 集成
`BatfishSyntaxVerifier`（`verifiers/batfish_syntax.py`）是唯一的 Batfish 客户端。它从当前的 `configs` 字典创建快照，执行解析/引用检查，并收集 `BatfishFactBundle`（节点属性、接口、BGP 邻居、会话状态、RIB/路由）。该 fact bundle 被缓存在 `PipelineState` 中，在同一轮内被各个 verifier 复用。

### Case 结构（NetConfBench 任务）
唯一活跃数据集是 `cases/netconf/task_NNN/`，每个 task 至少包含：
- `properties.json`：结构化 property 列表（必填，驱动全局阶段 check）
- `topology.json`：节点 / 链路 / AS 拓扑
- `metadata.json`：来源任务元信息
- `configs/*.cfg`：由 `scripts/generate_netconfbench_configs.py` 生成的待修复 Cisco 风格配置
- `intent.txt`（可选）：保留的自然语言意图，若结构化 property 已覆盖会被自动忽略

导入与生成在 `src/bgp_validator/integrations/netconfbench/` 完成（parser + 写入器），相应 CLI 见上文 NetConfBench 章节。

### 核心模型
`models.py` 中的关键 Pydantic 模型：
- `PipelineState`：贯穿 runner 的可变世界状态（configs、issues、history、Batfish context）。
- `Diagnostic`：统一的问题表示，包含 `stage_detected`、`code`、`scope`、`repair_intent`。
- `ConfigPatch` + `PatchOperation`：修复载荷。
- `SyntaxRewriteRequest` / `SyntaxRewriteResult`：语法阶段使用的整节点配置重写。
- `Property`：NetConfBench 结构化输入，`type` 必为前述 9 种之一；`scope` / `predicate` 由 `planner/property_checks.py` 转成 verifier 消费的 dict 结构。

### 运行输出
每次运行都会写入 `runs/<run-id>/`（默认 `<case_name>-<UTC_timestamp>`，非 baseline 的 `BGP_VALIDATOR_ABLATION_LABEL` 会作为前缀）：
- `configs/`：最终修复后的配置
- `intent_spec.json` / `topology_plan.json`：解析后的结构化意图与拓扑真值
- `stage_summary.json`：完整 RunReport（status、rounds、issues、`repair_memory`、`strategy_decisions`、`intent_eval`、`ablation_label`、`intent_check_types` 等）。baseline / ablation 聚合脚本只读它
- `console_summary.txt` / `final_report.md`：人读摘要
- `repair_history.jsonl`、`agent_trace.jsonl`、`run.log`：状态机视角与 trace
- `verification_issues.json`、`syntax_rewrite_rounds.json`、`repair_memory.json`：`stage_summary` 同名字段镜像（聚合脚本只读 `stage_summary.json`，可裁剪）
- `batfish_snapshot_context.json`、`batfish_question_rows.json`、`batfish_fact_bundle.json`：Batfish 原始与归一化数据
- `batfish_snapshot/`、`batfish_snapshot_eval/`：主验证与 IntentEvaluator 各自的快照工作目录（再次离线分析可删）

## 环境变量
完整参考见 `docs/ENV.md`。最常用的：
- `BGP_VALIDATOR_OPENAI_API_KEY` / `BGP_VALIDATOR_GOOGLE_API_KEY` / `BGP_VALIDATOR_DEEPSEEK_API_KEY`（至少配置一个）
- `BGP_VALIDATOR_LLM_PROVIDER` / `BGP_VALIDATOR_LLM_MODEL`：覆盖自动选择规则（自动优先级：`OPENAI` > `GOOGLE` > `DEEPSEEK`）
- `BGP_VALIDATOR_BATFISH_HOST`（默认 `localhost`）/ `BGP_VALIDATOR_BATFISH_NETWORK`
- `BGP_VALIDATOR_MAX_REPAIR_ROUNDS`（默认 `10`）/ `BGP_VALIDATOR_MAX_PATCH_RETRIES`（默认 `3`）/ `BGP_VALIDATOR_MAX_PARSE_RETRIES`（默认 `2`）
- `BGP_VALIDATOR_RUNS_DIR`：覆盖默认 `runs/` 输出目录
- Ablation 开关（用于 `scripts/run_ablation.py`，正常 run 不要打开）：
  - `BGP_VALIDATOR_ABLATION_LABEL`：实验标签，非 baseline 时也作为 run id 前缀
  - `BGP_VALIDATOR_DISABLE_FEEDBACK`：关闭反馈注入和 repair memory 更新
  - `BGP_VALIDATOR_DISABLE_DETERMINISTIC`：把 deterministic/hybrid 强制路由到 LLM
  - `BGP_VALIDATOR_DISABLE_MULTI_PATCH`：local 阶段退回单 patch
  - `BGP_VALIDATOR_DISABLE_STRATEGY_SELECTOR`：关闭策略路由，强制 issue 走 LLM（`naive_llm` baseline）
