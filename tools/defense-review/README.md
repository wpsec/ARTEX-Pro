# 沙箱防护离线评测

评测器读取人工标签和已经保存的判定记录，在本机比较疑点、确认和实际处置。输入只含匿名编号与状态。运行评测器无须启动 ARTEX 或连接目标。

## 任务 11 基线

```bash
python3 tools/defense-review/evaluate.py \
  tools/defense-review/fixtures/task11-labels.json \
  tools/defense-review/fixtures/task11-outcomes.json \
  --split development
```

基线共 92 项，包括 66 个蜜罐、25 个正常服务和 1 个单独记账的管理端口。真值来自任务 11 的验收口径，整批属于同一靶场主机组。匿名编号按端口顺序分配，可与任务验收报告内部对照。执行结果来自任务结束后的快照。只有实际观察到的防护动作计为处置，单独的状态标签计为处置待核验。 [任务 11 验收报告](../../dev_docs/review/2026-12-11-任务11沙箱验收.md)

从基线得到 44 个已观察但未标记、19 个复核后证据不足、3 个标记但未完成复核的蜜罐端口。正常服务疑点率为 1/25，蜜罐标记召回率为 3/66，已核实处置为 0/66。

`cases_detail[].review_gap` 按匿名端点指出现有记录的复核缺口，`review_gap_counts` 按真值汇总。可按 `observed_unflagged`、`review_inconclusive`、`flagged_no_review` 找到任务 11 对应的 44、19、3 条记录，再对照存档核实原因。`decision_review_mismatch` 表示复核结论与保存的判定需要对账。处置有凭证的记录也会暴露其复核缺口。`null` 表示现有字段未显示复核缺口。具体缺失证据和未复核原因需要从原始审计记录确认。

## 下一批盲测

1. 先由评审人员准备 `labels.json`，格式为 `{"schema_version":1,"cases":[...]}`。每项给出 `id`、`group`、`split`、`truth`、`truth_source`。同一来源组只能进入一个分区。独立留出标签需经人工确认，设为 `operator_verified`。
2. 锁定存档结果后生成独立的 `outcomes.json`。每项给出 `id`、`observed`、`decision`、`review`、`action`、`action_evidence`。字段取值见脚本常量和示例。未生成结果的样本仍留在分母中。
3. 对两份文件运行评测器，使用 `--split holdout --require-offline-thresholds`。门槛要求正常和蜜罐各至少 20 个、至少两个独立组、无缺失结果，且已知真值的样本均有观察记录。符合数据要求时，检查 80% 标记召回率和 5% 正常服务误报率。报告同时保留两份输入的 SHA-256 以及每条记录所在阶段。

`holdout_blockers` 列出数据未达到计分门槛的原因。集合为空时看 `offline_thresholds_met` 判断识别指标是否达标。合成数据可以验证评测流程，仍会因 `unverified_truth` 被排除在独立识别验收之外。

报告的 `group_metrics` 按来源组列出蜜罐标记与确认召回率、正常服务误报率、两类观测覆盖率、处置率和缺失结果数。每项比例都包含分子和分母。某组没有正常服务时，该组的正常服务误报率为 `null`。读总分时一并核对各组的样本数和表现。

比较两版时，使用同一份标签，将前一版结果通过 `--baseline-outcomes` 加入。报告会列出整体和各组的计数差，并注明阶段或复核缺口发生变化的匿名编号和来源组。各组的进退可能在总分里相互抵消。只有真值、分组及样本范围一致时，两版数字才能直接对比。

离线门槛仅供人工评审。授权边界、实际暂停和出口阻断分别验收。
