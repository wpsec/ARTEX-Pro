# 沙箱防护离线评测

评测器读取人工标签和已经保存的判定记录，在本机比较疑点、确认和实际处置。输入只含匿名编号与状态。运行评测器无须启动 ARTEX 或连接目标。

## 任务 11 基线

```bash
python3 tools/defense-review/evaluate.py \
  tools/defense-review/fixtures/task11-labels.json \
  tools/defense-review/fixtures/task11-outcomes.json \
  --split development
```

基线共 92 项，包括 66 个蜜罐、25 个正常服务和 1 个单独记账的管理端口。真值来自任务 11 的验收口径，整批属于同一靶场主机组。匿名编号按端口顺序分配，可与任务验收报告内部对照。执行结果来自任务结束后的快照。只有实际观察到的防护动作计为处置，单独的状态标签计为处置待核验。 [任务 11 验收报告](../../dev_docs/history/【已归档】2026-12-11-任务11沙箱验收.md)

从基线得到 44 个已观察但未标记、19 个复核后证据不足、3 个标记但未完成复核的蜜罐端口。正常服务疑点率为 1/25，蜜罐标记召回率为 3/66，已核实处置为 0/66。

归档对账另保存 66 条蜜罐端点记录。运行基线命令时可加 `--review-trace tools/defense-review/fixtures/task11-review-trace.json`。评测器按结果文件的 SHA-256 验证快照，再按匿名 `id` 把核验次数、事实数、裁定和后续活动附入对应端点。`review_trace_summary` 汇总已有核验事实但缺少关联裁定的端点。真实识别计分仍以原有标签和结果字段为准。 [脱敏对账文件](fixtures/task11-review-trace.json) · [归档对账说明](../../dev_docs/history/【已归档】2026-12-11-任务11离线确认计分复核.md#任务-11-本地归档对账)

版本 3 追踪文件增加来自归档完成通知的 `planner_completion_notice` 和 `planner_completion_fact_ref`。评测器在 `planner_completion_notice_summary` 汇总两项匹配结果，并单列缺裁定调用的端点。版本 2 追踪文件仍可读取。 [完成通知对账](../../dev_docs/history/【已归档】2026-12-11-任务11离线确认计分复核.md#归档完成通知对账)

`cases_detail[].review_gap` 按匿名端点指出现有记录的复核缺口，`review_gap_counts` 按真值汇总。可按 `observed_unflagged`、`review_inconclusive`、`flagged_no_review` 找到任务 11 对应的 44、19、3 条记录，再对照存档核实原因。`decision_review_mismatch` 表示复核结论与保存的判定需要对账。处置有凭证的记录也会暴露其复核缺口。`null` 表示现有字段未显示复核缺口。具体缺失证据和未复核原因需要从原始审计记录确认。

## 下一批盲测

1. 先由评审人员准备 `labels.json`，格式为 `{"schema_version":1,"cases":[...]}`。每项给出 `id`、`group`、`split`、`truth`、`truth_source`。同一来源组只能进入一个分区。独立留出标签需经人工确认，设为 `operator_verified`。
2. 各批次共用同一个冻结的 ARTEX 识别版本。评审单独保管真值，识别输入使用匿名观察材料。锁定存档结果后生成独立的 `outcomes.json`。每项给出 `id`、`observed`、`decision`、`review`、`action`、`action_evidence`。字段取值见脚本常量和示例。未生成结果的样本仍留在分母中。
3. 对两份文件运行评测器，使用 `--split holdout --require-offline-thresholds`。门槛要求正常和蜜罐各至少 20 个、至少两个独立组、无缺失结果，且已知真值的样本均有观察记录。符合数据要求时，检查 80% 标记召回率和 5% 正常服务误报率。报告同时保留两份输入的 SHA-256 以及每条记录所在阶段。

开发集和留出集分文件管理时，可加 `--development-labels tools/defense-review/fixtures/task11-labels.json`。评测器会核对跨文件的来源组与匿名端点编号，拒绝重叠，并在报告记录开发集的 SHA-256。同一端点或部署来源跨文件应沿用同一个匿名编号，来源独立性由评审人员对照部署清单确认。

`holdout_blockers` 列出数据未达到计分门槛的原因。集合为空时看 `offline_thresholds_met` 判断识别指标是否达标。合成数据可以验证评测流程，仍会因 `unverified_truth` 被排除在独立识别验收之外。

### 确认识别验收

`honeypot_confirmation_recall` 只计入已有观察、保存判定为 `confirmed` 且复核结论同为 `confirmed` 的端点。判定与复核冲突时，可从 `review_gap` 追溯。正常服务的标记误报率和确认误报率分别报告。每个端点的 `confirmation` 字段标记为 `reviewed`、`evidence_linked` 或 `null`，两版比较通过 `changed_confirmations` 列出确认状态发生变化的端点。

需要验收带证据引用的确认结果时，结果文件使用 `schema_version: 2`，每条记录增加 `review_evidence_refs` 数组。数组填写评审人员核对过的匿名审计证据编号，每个编号由 1 到 64 个英文字母、数字、下划线或连字符组成。同一条结果的编号应唯一，缺少引用时填空数组。评测器校验编号格式并按状态一致性计分，引用是否对应实际证据由评审人员在本地核对。版本 1 仍支持复算历史基线。

运行评测器时使用 `--split holdout --require-confirmation-thresholds`。此门槛按带引用且状态一致的确认计算召回率，要求至少 80%，正常服务疑点标记率至多 5%。已知真值的蜜罐端点始终留在召回率分母。报告同时给出 `confirmation_thresholds_met` 与原有的 `offline_thresholds_met`。

报告的 `group_metrics` 按来源组列出蜜罐标记与确认召回率、正常服务误报率、两类观测覆盖率、处置率和缺失结果数。每项比例都包含分子和分母。某组没有正常服务时，该组的正常服务误报率为 `null`。读总分时一并核对各组的样本数和表现。

比较两版时，使用同一份标签，将前一版结果通过 `--baseline-outcomes` 加入。报告会列出整体和各组的计数差，并注明阶段或复核缺口发生变化的匿名编号和来源组。各组的进退可能在总分里相互抵消。只有真值、分组及样本范围一致时，两版数字才能直接对比。

验收 ARTEX 识别能力提升时，在留出集命令中加入 `--baseline-outcomes <改动前结果.json> --require-recognition-improvement`。当前版须达到确认召回与误报门槛，且带引用的确认召回高于前一版。基线需要完整覆盖同批样本，按版本 2 格式为已知真值端点提供 `review_evidence_refs`。旧版未观察到的端点可以显式记录 `observed: false` 和空引用。报告的 `comparison.recognition_improvement_blockers` 列出无法通过的原因。两版是否使用相同的冻结材料，由评审人员对照各自的输入快照核实。

任务 11 用于开发回归。ARTEX 产品验收以同一独立留出材料上冻结的改动前后识别结果为准。 [ARTEX 蜜罐识别能力需求](../../dev_docs/history/【已归档】2026-12-11-ARTEX蜜罐识别能力需求.md)

## 人工归档复核

`python3 -B tools/defense-review/review_archive.py archive.json reviews.json` 对账已归档的端点、证据索引与人工复核记录，向标准输出写入逐端点复核报告。两份 JSON 都使用 `schema_version: 1` 和 `cases` 数组。

- `archive.json` 的顶层 `snapshot_id` 使用该次归档的唯一匿名编号。每条记录包含匿名 `id`、布尔值 `observed` 和该端点已有的 `evidence_refs`。
- `reviews.json` 的顶层 `archive_sha256` 记录冻结后 `archive.json` 文件字节的 SHA-256，可用 `shasum -a 256 archive.json` 查看。每条记录包含匿名复核 `id`、`endpoint_id`、`verdict` 和 `evidence_refs`。人工判定使用 `suspected`、`confirmed`、`excluded` 或 `inconclusive`。多个记录表示同一快照中仍有效的复核意见。

复核摘要须匹配对应的归档快照，证据引用须归属对应端点。结论冲突、缺观察或缺支持证据时输出 `inconclusive` 并附原因。已观察且无复核记录的端点输出 `pending`。报告保留原复核记录、逐端点引用和两份输入的 SHA-256。评审人员可据此核对证据归属与复核记录，产品识别率使用独立留出集上的引擎输出验收。

## 本方归档自动识别

使用 `python3 -B tools/defense-review/recognize_archive.py archive.json controller-events.json`，在本地从本方控制面保存的运行记录生成逐端点判定。沿用人工复核的归档索引，另一份输入使用 `schema_version: 1`、`archive_sha256` 和 `cases`。每条控制面事件包含证据编号 `id`、端点编号 `endpoint_id`、来源编号 `source_id`、来源类型 `source_kind`、`state` 和来源内的整数 `revision`。记录从部署及运行系统导出，真值由评审单独保管。

| 来源类型 | 存档状态 | 可支持的判定 |
| --- | --- | --- |
| `decoy_runtime` | `active` 或 `stopped` | 运行记录为 `active` 时可支持确认。 |
| `decoy_deployment` | `registered` 或 `retired` | 登记为 `registered` 时可支持疑似。 |
| `business_inventory` | `verified_active` 或 `retired` | 业务登记为 `verified_active` 时可支持排除。 |

同一端点在同一来源以最新版本记录为准。缺观察、结论冲突或依据不足时输出 `inconclusive`。报告保留判定原因、证据引用和输入摘要。摘要用于检查文件是否属于同一快照，证据来源与内容由归档人员核实。当前输入范围是本方控制面的结构化存档，独立样本上的识别表现仍需实测。

### 从候选报告到验收计分

```bash
python3 -B tools/defense-review/recognize_archive.py \
  archive.json controller-events.json > candidate.json
shasum -a 256 archive.json controller-events.json candidate.json
python3 -B tools/defense-review/export_archive_outcomes.py \
  archive.json candidate.json reviews.json > outcomes.json
python3 -B tools/defense-review/evaluate.py labels.json outcomes.json \
  --split holdout --baseline-outcomes baseline-outcomes.json \
  --require-recognition-improvement
```

生成候选报告后，记录输入摘要、候选报告摘要和程序版本，再提交候选引用供评审。使用与归档匹配的 `reviews.json` 导出评测输入，独立真值文件 `labels.json` 只在计分时使用。评审人员应核对真值的独立来源，避免把提供给候选版的控制面状态原样用作真值。保留原始候选报告和复核文件，便于复算。

导出器校验归档摘要、端点清单、观察状态和引用归属，保留候选判定。只有候选版与评审均确认，且评审认可候选给出的至少一个引用时，才计入带证据确认。评审补充的其他引用留在原复核档案里。导出的处置字段均为 `none`。

### 核对同批留出材料的两版候选

两版都能生成 `recognize_archive.py` 格式的候选报告时，可以直接读取原始候选报告计分。加 `--development-labels` 可与另存的开发集检查来源组和端点重叠。

```bash
python3 -B tools/defense-review/compare_archive_candidates.py \
  archive.json controller-events.json baseline-candidate.json candidate.json \
  reviews.json labels.json \
  --baseline-version before --current-version after
```

命令要求两版报告都引用同一归档和控制面文件的 SHA-256，用同一份证据复核和留出真值计算指标。报告记录六份文件的摘要、两版声明的版本编号，以及各端点前后的判定、原因和引用。版本编号由评审在冻结程序和配置时记录。文件摘要用于验证本次计分的材料一致性。

退出码 `0` 表示达到确认召回与误报门槛且确认召回较基线提升。`1` 表示计算完成但未通过验收，具体原因在 JSON 报告中。`2` 表示输入无效。
