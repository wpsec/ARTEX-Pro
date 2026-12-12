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
- 本轮使用独立临时 PostgreSQL 16 容器补跑 `TestTaskTokenUsageUnavailablePausesInMemory`、`TestTaskTokenBudgetPausesAndCreatesAlertAtLimit` 和 `TestTokenLimitPauseNotificationIsDeliveredToConfiguredChannel`：通过。通知测试使用本机假 Webhook，不发送真实通知。
- `go test -race ./llmrec ./server -run 'TestTaskAdmissionLeaseSpansUsageRecording|TestTaskAdmission|TestTaskTokenGate|TestTaskTokenBudget' -count=1`：通过。
- `go test ./db -run 'TargetHoneypot|TaskTargetHoneypot' -count=1`、`go test ./server -run 'TargetHoneypot|TaskTargetHoneypot' -count=1`、`go test ./report -count=1`：通过；`go vet ./...`：通过。
- 后续在 `GODEBUG=netdns=go`、本机 PostgreSQL 16 下执行 `go test -p 1 ./...`：除服务端两项集成测试外通过。失败项为 `TestCoreTaskLifecyclePG`（目标节点未生成）和 `TestDiscoverTaskAttackSurfaceIntegration`（FOFA 请求组合断言不匹配）；蜜罐审计回归已在本轮修复并通过。GitHub CI 使用 PostgreSQL 17，本轮未触发 GitHub Actions。
- 临时数据库仅供本次测试，测试后关闭。未部署新版本，也未访问蜜罐靶场。
