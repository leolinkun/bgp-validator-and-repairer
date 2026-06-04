# 环境变量

本文档描述 `langchain-bgp-validator` 使用的所有环境变量。

<!-- AUTO-GENERATED: 从 config.py 和 .env 生成 -->

## LLM 配置

| 变量 | 必填 | 说明 | 默认值 |
|----------|----------|-------------|---------|
| `BGP_VALIDATOR_LLM_PROVIDER` | 否 | 可选 provider override。可选值：`OPENAI`、`GOOGLE`、`DEEPSEEK` | 按密钥自动选择 |
| `BGP_VALIDATOR_LLM_MODEL` | 否 | 使用的具体模型名称；为空时按 provider 使用默认模型 | (空) |
| `BGP_VALIDATOR_OPENAI_API_KEY` | 条件必填 | OpenAI API 密钥。`run` / `eval` 至少要有一个 provider key | (空) |
| `BGP_VALIDATOR_GOOGLE_API_KEY` | 条件必填 | Google API 密钥。`run` / `eval` 至少要有一个 provider key | (空) |
| `BGP_VALIDATOR_DEEPSEEK_API_KEY` | 条件必填 | DeepSeek API 密钥。`run` / `eval` 至少要有一个 provider key | (空) |
| `BGP_VALIDATOR_LANGSMITH_ENABLED` | 否 | 是否开启 LangSmith tracing（`true` 才启用） | `false` |
| `BGP_VALIDATOR_LANGSMITH_API_KEY` | 否 | LangSmith API key（启用 tracing 时透传到 `LANGCHAIN_API_KEY`） | (空) |
| `BGP_VALIDATOR_LANGSMITH_PROJECT` | 否 | LangSmith project（透传到 `LANGCHAIN_PROJECT`） | `bgp-validator` |

自动选择规则：

- 若设置 `BGP_VALIDATOR_LLM_PROVIDER`，必须同时提供对应 key，否则直接失败
- 若未设置 provider，则按 `OPENAI > GOOGLE > DEEPSEEK` 选择首个存在的 key
- 若没有任何 key，`run` / `eval` 在加载 case 前直接失败

## 流水线配置

| 变量 | 必填 | 说明 | 默认值 |
|----------|----------|-------------|---------|
| `BGP_VALIDATOR_MAX_REPAIR_ROUNDS` | 否 | 每个阶段的最大修复迭代次数 | `10` |
| `BGP_VALIDATOR_MAX_PATCH_RETRIES` | 否 | 单轮 patch 被拒后的最多重试次数（不含 LLM 解析错误） | `3` |
| `BGP_VALIDATOR_MAX_PARSE_RETRIES` | 否 | LLM 结构化输出解析错误的额外重试次数；独立计数，不消耗 patch retry 预算 | `2` |
| `BGP_VALIDATOR_RUNS_DIR` | 否 | run 输出目录，可用于隔离 ablation 分组 | `<project>/runs` |

## Ablation 开关

仅用于 `scripts/run_ablation.py` 的实验组对照；正常 `run` / `eval` 不要开启。

| 变量 | 必填 | 说明 | 默认值 |
|----------|----------|-------------|---------|
| `BGP_VALIDATOR_ABLATION_LABEL` | 否 | 写入报告的实验组标签，非 baseline 时作为 run id 前缀 | `baseline` |
| `BGP_VALIDATOR_DISABLE_FEEDBACK` | 否 | 关闭 patch retry feedback 和 repair memory prompt 注入 | `false` |
| `BGP_VALIDATOR_DISABLE_DETERMINISTIC` | 否 | 把 deterministic / hybrid 策略强制路由到 LLM | `false` |
| `BGP_VALIDATOR_DISABLE_MULTI_PATCH` | 否 | local 阶段退回单 patch 生成 | `false` |
| `BGP_VALIDATOR_DISABLE_STRATEGY_SELECTOR` | 否 | 关闭策略路由表，所有 issue 强制走 LLM（`naive_llm` baseline 用） | `false` |

`scripts/run_ablation.py` 内置以下实验组（`GROUP_ENVS`）：

| 实验组 | 启用的开关 |
|---------|-------------|
| `baseline` | 全部默认 |
| `no_feedback` | `BGP_VALIDATOR_DISABLE_FEEDBACK=true` |
| `no_deterministic` | `BGP_VALIDATOR_DISABLE_DETERMINISTIC=true` |
| `no_multi_patch` | `BGP_VALIDATOR_DISABLE_MULTI_PATCH=true` |
| `naive_llm` | `BGP_VALIDATOR_DISABLE_FEEDBACK` + `BGP_VALIDATOR_DISABLE_DETERMINISTIC` + `BGP_VALIDATOR_DISABLE_MULTI_PATCH` + `BGP_VALIDATOR_DISABLE_STRATEGY_SELECTOR` |

## Batfish 校验

| 变量 | 必填 | 说明 | 默认值 |
|----------|----------|-------------|---------|
| `BGP_VALIDATOR_BATFISH_HOST` | 否 | Batfish 服务主机地址 | `localhost` |
| `BGP_VALIDATOR_BATFISH_NETWORK` | 否 | Batfish 快照的网络名称 | `langchain-bgp-validator` |

说明：

- `run` / `eval` 必须依赖 Batfish；启动前会先检查联通性
- Batfish 不可达时，流程会在加载 case 前直接失败

## 使用示例

### 使用 OpenAI
```bash
export BGP_VALIDATOR_LLM_PROVIDER=OPENAI
export BGP_VALIDATOR_LLM_MODEL=gpt-4o
export BGP_VALIDATOR_OPENAI_API_KEY=sk-...
uv run python -m bgp_validator.cli run --case cases/case01/level1
```

### 配置 Batfish
```bash
export BGP_VALIDATOR_BATFISH_HOST=localhost
uv run python -m bgp_validator.cli run --case cases/case01/level1
```

### 组合配置
```bash
# 在项目根目录创建 .env 文件
BGP_VALIDATOR_LLM_PROVIDER=OPENAI
BGP_VALIDATOR_LLM_MODEL=gpt-4o
BGP_VALIDATOR_OPENAI_API_KEY=sk-...
BGP_VALIDATOR_MAX_REPAIR_ROUNDS=10
BGP_VALIDATOR_MAX_PATCH_RETRIES=3
BGP_VALIDATOR_MAX_PARSE_RETRIES=2
BGP_VALIDATOR_BATFISH_HOST=localhost
BGP_VALIDATOR_BATFISH_NETWORK=langchain-bgp-validator
```

### 仅靠密钥自动选择 provider
```bash
export BGP_VALIDATOR_OPENAI_API_KEY=sk-...
uv run python -m bgp_validator.cli run --case cases/case01/level1
```

### 启动 ablation 对照组
```bash
# baseline 之外的实验组通过环境变量切换
BGP_VALIDATOR_ABLATION_LABEL=no_feedback \
BGP_VALIDATOR_DISABLE_FEEDBACK=true \
uv run python -m bgp_validator.cli run --case cases/case01/level2

# 或者直接走批量脚本（推荐，支持断点续跑）
PYTHONPATH=src uv run python scripts/run_ablation.py \
  --cases-root cases --output-root runs/ablation_smoke \
  --groups baseline,no_feedback --levels level2 --resume
```
<!-- END AUTO-GENERATED -->
