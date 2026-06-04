# 贡献指南

本指南帮助你搭建开发环境并为 `langchain-bgp-validator` 做出贡献。

<!-- AUTO-GENERATED: 从 pyproject.toml 和源码分析生成 -->

## 前置要求

- Python >= 3.10
- [`uv`](https://docs.astral.sh/uv/) 用于管理虚拟环境与依赖（仓库已含 `uv.lock` / `pyproject.toml`）
- （可选）Batfish 用于网络校验

## 开发环境搭建

### 1. 克隆仓库并同步环境

```bash
# uv sync 会按 uv.lock 创建/更新 .venv，并以可编辑模式安装本包
uv sync
```

不要手动 `python -m venv` + `pip install`；脚本和 CI 一律走 `uv run` 前缀。如需进入交互式 shell 可执行 `source .venv/bin/activate`，但仅作调试用途。

### 2. 验证安装

```bash
PYTHONPATH=src uv run python -m bgp_validator.cli --help
```

`PYTHONPATH=src` 在子进程发现路径时仍需要显式给出（包安装在 `src/` 布局下）。

## 可用命令

### 主命令行工具 (`uv run python -m bgp_validator.cli`)

| 命令 | 说明 |
|---------|-------------|
| `run --case <path>` | 运行单个测试用例 |
| `eval --cases-root <path>` | 运行目录下的所有测试用例 |
| `inspect --run-id <id>` | 查看历史运行结果 |

### 错误注入工具 (`uv run python -m bgp_validator.tools.inject_errors`)

| 选项 | 必填 | 默认值 | 说明 |
|--------|------|--------|------|
| `--case <path>` | 是 | - | 输入正确配置目录，必须包含 `golden_configs/` |
| `--out <path>` | 否 | `cases/` | 输出根目录 |
| `--seed <int>` | 否 | `42` | 随机种子，保证结果可复现 |
| `--levels <str>` | 否 | `1,2,3,4` | 逗号分隔的级别列表，如 `1,2,4` |
| `--overwrite` | 否 | - | 允许覆盖现有输出目录 |
| `--profile <name>` | 否 | `cisco_bgp` | 预留配置文件名 |

### 批量错误注入与 Ablation 实验

```bash
# 把 cases/bgp_examples/example1..N 展开为 caseXX/level1..level4
PYTHONPATH=src uv run python scripts/batch_inject.py \
  --sources-root cases/bgp_examples --target-root cases \
  --examples 30 --levels 1,2,3,4 --overwrite

# 跑 ablation 实验（支持 --resume 断点续跑）
PYTHONPATH=src uv run python scripts/run_ablation.py \
  --cases-root cases --output-root runs/ablation_smoke \
  --groups baseline,no_feedback,no_deterministic,no_multi_patch,naive_llm \
  --levels level1,level2,level3,level4 --timeout-sec 1500 --resume

# 聚合 stage_summary.json 生成 CSV 报告
PYTHONPATH=src uv run python scripts/aggregate_ablation.py \
  --input-root runs/ablation_smoke --output-root reports/ablation_smoke
```

## 测试

项目使用 `unittest`（非 pytest）。

### 运行所有测试

```bash
PYTHONPATH=src uv run python -m unittest discover -s tests -t . -v
```

### 运行特定类别的测试

```bash
# 仅单元测试
PYTHONPATH=src uv run python -m unittest discover -s tests/unit -v

# 集成测试
PYTHONPATH=src uv run python -m unittest discover -s tests/integration -v

# 端到端测试
PYTHONPATH=src uv run python -m unittest discover -s tests/e2e -v
```

### 运行单个测试文件 / 测试方法

```bash
PYTHONPATH=src uv run python -m unittest tests.integration.test_repair_runner -v
PYTHONPATH=src uv run python -m unittest tests.integration.test_repair_runner.RepairRunnerTests.test_runner_repairs_wrong_remote_as -v
```

### 测试覆盖率

最低要求覆盖率：**80%**

```bash
uv pip install coverage
PYTHONPATH=src uv run coverage run -m unittest discover -s tests -t .
uv run coverage json
PYTHONPATH=src uv run python scripts/check_module_coverage.py \
  --coverage-json coverage.json --fail-under 80
```

## 项目结构

```
langchain_bgp_validator/
├── src/bgp_validator/          # 主源代码
│   ├── cli.py                  # 主命令行入口（run / eval / inspect）
│   ├── pipeline.py             # 编排流水线（Pipeline.run_case）
│   ├── config.py               # AppConfig 与环境变量解析
│   ├── models.py               # Pydantic 数据模型
│   ├── planner/                # 意图解析、拓扑规划
│   ├── verifiers/              # 三阶段校验后端（syntax/local/global）
│   ├── langchain/              # agent / runtime / patch_planner / syntax_rewriter / toolkit_components
│   ├── repair_strategy/        # RepairStrategySelector 策略表
│   ├── evaluation/             # IntentEvaluator（独立 oracle）
│   ├── diagnostics/            # 诊断访问器与 issue 构建
│   ├── reporting/              # 报告生成
│   ├── tools/                  # 错误注入与命令行工具
│   │   └── error_injection/    # 错误注入实现
│   └── io/                     # I/O 工具（case_loader 等）
├── tests/                      # 测试套件
│   ├── unit/                   # 单元测试
│   ├── integration/            # 集成测试
│   ├── e2e/                    # 端到端测试
│   └── helpers/                # 测试辅助类（fakes/batfish）
├── scripts/                    # batch_inject / run_ablation / aggregate_ablation 等脚本
├── cases/                      # 测试用例与错误注入输出
├── runs/                       # 运行输出目录（自动生成，可被 BGP_VALIDATOR_RUNS_DIR 覆盖）
├── docs/                       # 文档
├── pyproject.toml              # 包配置
├── uv.lock                     # uv 依赖锁
└── README.md                   # 项目概览
```

## 代码风格

### 通用规范

- **不可变性**：创建新对象，绝不修改现有对象
- **小函数**：保持函数在 50 行以内
- **小文件**：保持文件在 800 行以内
- **错误处理**：在每个层级显式处理错误
- **类型注解**：为函数签名添加类型注解

### 运行代码检查

```bash
# 把 ruff / mypy 装进 uv 环境
uv pip install ruff mypy

# 代码检查
uv run ruff check src/

# 类型检查
uv run mypy src/
```

## 编写测试

### 测试驱动开发流程

1. **先写测试**（红）
2. **运行测试 - 应该失败**
3. **编写最小实现**（绿）
4. **运行测试 - 应该通过**
5. **重构**（改进）
6. **验证覆盖率**（80%+）

### 测试文件命名

- 单元测试：`test_<module_name>.py`
- 放置在对应的 `tests/unit/`、`tests/integration/` 或 `tests/e2e/` 目录下

### 测试结构示例

```python
import unittest
from bgp_validator.models import IntentSpec

class TestIntentSpec(unittest.TestCase):
    def test_parse_valid_intent(self):
        # 准备
        intent_text = "traffic from R1 to R4 prefers path (R1,R2,R4)"

        # 执行
        spec = IntentSpec.from_text(intent_text)

        # 断言
        self.assertEqual(spec.source, "R1")
        self.assertEqual(spec.destination, "R4")
```

## 提交变更

### 提交前检查清单

- [ ] 所有测试通过（`PYTHONPATH=src uv run python -m unittest discover -s tests -t .`）
- [ ] 代码覆盖率 >= 80%
- [ ] 无硬编码的密钥或凭证
- [ ] 错误处理完整
- [ ] 代码符合风格规范

### 提交信息格式

```
<type>: <description>

<optional body>
```

类型：
- `feat`：新功能
- `fix`：Bug 修复
- `refactor`：代码重构
- `docs`：文档变更
- `test`：测试增改
- `chore`：维护任务

示例：
```
feat: 添加 DeepSeek LLM 提供商支持

fix: 优雅处理缺失的 topology.json

docs: 更新环境变量文档
```

## 获取帮助

- 查看 [ENV.md](./ENV.md) 了解环境变量参考
- 查看 [README.md](../README.md) 了解使用示例
- 查看现有测试了解使用模式
<!-- END AUTO-GENERATED -->
