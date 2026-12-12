# 任务 Token 限额 Provider 准入复核

日期：2026-12-12

## 发现与修复

任务绑定 LLM 配置时，Provider 构造前会重新读取配置名称。原逻辑忽略这次读取错误；若配置在两次读取间被删除，或第二次读取临时失败，可能把未包装的 Provider 放入缓存，使任务调用绕过用量记录和 Token 限额准入。

现在配置读取失败或配置已不存在时不缓存该 Provider，调用方按既有逻辑回退到全局 Provider。有效绑定配置始终经过用量记录和任务 Token 准入包装。

## 复核结论

- 预算单位按输入与输出 Token 合计；cache read/write 是输入用量的分项，不重复加到预算中。
- 同一任务的 Provider 调用在用量持久化和预算检查结束前串行化；达到限额后持久化暂停、取消运行中对话，并登记任务通知事件。
- 启用并匹配任务范围的通知渠道会通过现有 dispatcher 投递告警；未配置渠道时不产生外部投递。
- 若用量无法持久化，任务按失败关闭策略暂停。

## 验证

- `go test ./llmrec -run 'Test(TaskAdmission|UsageObserver)' -count=1`：通过。
- `go test ./server -run '^TestTaskTokenUsageUnavailablePausesInMemory$' -count=1`：通过。
- `go vet ./server ./llmrec`、`git diff --check`：通过。
- `pnpm --dir web exec vitest run src/lib/token-limit.test.ts` 未运行：当前 web workspace 未安装 `vitest` 命令。
- `go test ./server -run '^(TestTaskTokenBudgetPausesAndCreatesAlertAtLimit|TestTokenLimitPauseNotificationIsDeliveredToConfiguredChannel)$' -count=1 -v` 未通过：通知测试初始化因缺少 `ARTEX_PG_DSN` / `server/config.json` 数据库配置而退出；预算暂停集成测试被跳过。
- 本地 PostgreSQL 集成测试与通知 Webhook 端到端验收未完成；Docker Engine 不可用。本次没有部署或发送真实通知。
