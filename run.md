# Phase 9 Baseline 执行方案：cases/netconf 端到端测试

## 目标

验证 Phase 6/7a/8 后，当前系统对 `cases/netconf` 中 500 个 NetConfBench 任务的真实端到端修复能力。

本方案只跑 baseline，不做 ablation。核心判据不是子进程退出码，而是每个 task 是否产出 `stage_summary.json`。原因是 CLI 在 `manual_only_repair_required`、`ineffective_loop`、`patch_repeat_failure` 等“流程跑通但未修复成功”的状态下会返回非零退出码，不能把它们误判为脚本崩溃。

## 当前优化结论

原方案方向正确，但需要三处修正：

| 问题 | 修正版 |
|---|---|
| 原方案依赖尚不存在的脚本 | 已补齐 `group_by_property_type.py`、`run_baseline.py`、`aggregate_baseline.py` |
| 原方案用 `metadata.json.property_types` 分组 | 修正为优先按 `properties.json` 分组，因为 pipeline 实际消费的是导入后的 `properties.json` |
| 原方案隐含用进程退出码判断失败 | 修正为以 `stage_summary.json` 为主判据；仅 timeout、无 summary crash、`internal_error` 触发 fail-fast |

## 输出结构

```text
runs/baseline/
  _by_type/
    _index.json
    export_constraint.json
    isolation.json
    route_aggregation.json
    no_transit.json
    community_tagging.json
    as_path_prepend.json
    med_manipulation.json
    local_preference.json
    path_preference.json
    _mixed.json
    _empty.json
  _progress.json
  _failures.json
  _aggregate.json
  _aggregate.md
  task_147/
    task_147-YYYYMMDDHHMMSS/
      stage_summary.json
      final_report.md
      verification_issues.json
      repair_history.jsonl
      agent_trace.jsonl
      configs/
```

每个 task 的真实运行目录由 `BGP_VALIDATOR_RUNS_DIR=runs/baseline/<task_id>` 控制，因此互不覆盖，支持断点续跑。

## 失败定义

| 类型 | 是否停止 | 理由 |
|---|---:|---|
| `success` | 否 | 端到端修复成功 |
| `manual_only_repair_required` | 否 | 流程跑通，只是当前策略无法自动修 |
| `ineffective_loop` | 否 | 流程跑通，修复未收敛 |
| `patch_repeat_failure` | 否 | 流程跑通，补丁重复或无效 |
| `internal_error` | 是 | 框架异常，需要先修代码 |
| timeout | 是 | 可能死循环或外部服务卡住 |
| 无 `stage_summary.json` | 是 | 子进程崩溃或启动失败 |

## 按顺序执行的命令

以下命令都从仓库根目录执行：`/Users/leo/Project/bgpvalidator`。

### 1. 基础回归测试

```bash
PYTHONPATH=src uv run python -m unittest discover -s tests -t . -v
```

### 2. 生成 property type 分组清单

```bash
PYTHONPATH=src uv run python scripts/group_by_property_type.py \
  --cases-root cases/netconf \
  --output-root runs/baseline
```

检查分组结果：

```bash
cat runs/baseline/_by_type/_index.json
```

### 3. 可选烟测：每类只跑 1 个 task

先跑烟测能提前发现 Batfish、LLM key、代理、路径和 summary 写入问题，避免直接跑 500 个任务后才发现框架级错误。

```bash
for TYPE in export_constraint isolation route_aggregation no_transit \
            community_tagging as_path_prepend \
            med_manipulation local_preference path_preference _mixed; do
  echo "===== Smoke $TYPE ====="
  NO_PROXY=localhost,127.0.0.1,::1 \
  PYTHONPATH=src uv run python scripts/run_baseline.py \
    --property-type "$TYPE" \
    --cases-root cases/netconf \
    --output-root runs/baseline_smoke \
    --limit 1 \
    --fail-fast \
    --timeout-sec 1500 \
    --max-rounds 8 || break
done
```

烟测汇总：

```bash
PYTHONPATH=src uv run python scripts/aggregate_baseline.py \
  --output-root runs/baseline_smoke
```

### 4. 全量跑批

先生成正式分组清单：

```bash
PYTHONPATH=src uv run python scripts/group_by_property_type.py \
  --cases-root cases/netconf \
  --output-root runs/baseline
```

按从确定性到 LLM fallback 的顺序执行：

```bash
for TYPE in export_constraint isolation route_aggregation no_transit \
            community_tagging as_path_prepend \
            med_manipulation local_preference path_preference _mixed; do
  echo "===== Running $TYPE at $(date) ====="
  PYTHONPATH=src uv run python scripts/run_baseline.py \
    --property-type "$TYPE" \
    --cases-root cases/netconf \
    --output-root runs/baseline \
    --resume \
    --fail-fast \
    --timeout-sec 1500 \
    --max-rounds 12 \
    --max-parallel 2 || break
done
```

后台执行版本：

```bash
mkdir -p runs/baseline

nohup bash -c '
for TYPE in export_constraint isolation route_aggregation no_transit \
            community_tagging as_path_prepend \
            med_manipulation local_preference path_preference _mixed; do
  echo "===== Running $TYPE at $(date) ====="
  NO_PROXY=localhost,127.0.0.1,::1 \
  PYTHONPATH=src uv run python scripts/run_baseline.py \
    --property-type "$TYPE" \
    --cases-root cases/netconf \
    --output-root runs/baseline \
    --resume \
    --fail-fast \
    --timeout-sec 1500 \
    --max-rounds 8 || break
done
' > runs/baseline/_driver.log 2>&1 &
```

监控：

```bash
tail -f runs/baseline/_driver.log
```

### 5. 聚合结果

```bash
PYTHONPATH=src uv run python scripts/aggregate_baseline.py \
  --output-root runs/baseline
```

查看聚合结果表：

```bash
cat runs/baseline/_aggregate.md
```

查看完整 JSON：

```bash
cat runs/baseline/_aggregate.json
```

## 中断后的续跑

直接重复执行第 4 步即可。`run_baseline.py` 默认 `--resume`，只要 `runs/baseline/<task_id>/*/stage_summary.json` 已存在，就跳过该 task。

如果修复了框架 bug，需要强制重跑某个 task，不要删整个 `runs/baseline`，只删该 task 的输出目录，例如：

```bash
rm -rf runs/baseline/task_147
```

然后重新执行对应 property type：

```bash
NO_PROXY=localhost,127.0.0.1,::1 \
PYTHONPATH=src uv run python scripts/run_baseline.py \
  --property-type export_constraint \
  --cases-root cases/netconf \
  --output-root runs/baseline \
  --resume \
  --fail-fast \
  --timeout-sec 1500 \
  --max-rounds 8
```

## fail-fast 后如何定位

1. 查看停止点：

```bash
cat runs/baseline/_failures.json
```

2. 查看该 task 的运行摘要：

```bash
find runs/baseline/<task_id> -name stage_summary.json -print
cat runs/baseline/<task_id>/*/stage_summary.json
```

3. 查看最后 stdout/stderr：

```bash
tail -200 runs/baseline/<task_id>/_last_stdout.txt
tail -200 runs/baseline/<task_id>/_last_stderr.txt
```

4. 判断根因：

| 现象 | 处理 |
|---|---|
| Python exception、字段 KeyError、normalizer 解析缺字段 | 修代码，删除该 task 输出目录，重跑该 type |
| Batfish/LLM 服务不可用 | 修环境，直接重跑，已完成 task 会跳过 |
| `manual_only_repair_required` / `ineffective_loop` | 不属于脚本失败，进入聚合统计 |
| task 数据本身缺失配置或 property 空 | 可用 `--skip-tasks task_xxx,task_yyy` 临时跳过，并在报告中说明 |

## 脚本说明

`scripts/group_by_property_type.py`：

- 优先读取 `cases/netconf/<task>/properties.json`。
- 单一 property type 归入对应 bucket。
- 多 property task 归入 `_mixed`。
- 无 property task 归入 `_empty`，默认不跑，只统计。

`scripts/run_baseline.py`：

- 子进程使用当前 `uv run python` 对应的 `sys.executable`，避免嵌套调用 `uv`。
- 每个 task 设置独立 `BGP_VALIDATOR_RUNS_DIR`。
- 自动设置 `NO_PROXY/no_proxy` 包含 `localhost,127.0.0.1,::1`，避免本机 Batfish 被代理劫持。
- 每个 task 完成后立即写回 `_by_type/<type>.json` 和 `_progress.json`。

`scripts/aggregate_baseline.py`：

- 读取 `_by_type/*.json` 和各 task 的最新 `stage_summary.json`。
- 输出整体成功率、各类状态分布、deterministic/hybrid 决策数、LLM/exploratory 决策数、intent pass rate、rounds P50/P95。

## 最小验收标准

执行方案本身通过以下检查即可进入全量跑批：

```bash
PYTHONPATH=src uv run python scripts/group_by_property_type.py \
  --cases-root cases/netconf \
  --output-root /tmp/bgpvalidator_baseline_check

PYTHONPATH=src uv run python scripts/run_baseline.py \
  --property-type export_constraint \
  --cases-root cases/netconf \
  --output-root /tmp/bgpvalidator_baseline_check \
  --dry-run \
  --limit 3

PYTHONPATH=src uv run python scripts/aggregate_baseline.py \
  --output-root /tmp/bgpvalidator_baseline_check
```

全量测试前仍建议先跑一次完整 unittest：

```bash
PYTHONPATH=src uv run python -m unittest discover -s tests -t . -v
```
