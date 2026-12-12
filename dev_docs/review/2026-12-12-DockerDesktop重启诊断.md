# Docker Desktop 重启诊断

## 当日复查（截至 14:45 Asia/Shanghai）

- Docker Desktop CLI 显示 `running`，Docker Engine Server 版本为 29.10.1。
- PostgreSQL 容器健康，数据位于命名卷 `artex-local_pgdata`，重启策略为 `unless-stopped`。
- ARTEX 容器仍为 `created`，`RestartCount=0`；`127.0.0.1:8787/api/health` 仍不可用。
- 数据库中 7 个未终态任务均为 `paused=true`、`queued=false`，未触发扫描。

## 诊断依据与处理

- 本机同时存在两套 Docker Desktop：`/Applications/Docker.app` 为 4.83.0，`~/Applications/Docker.app` 为 4.102.0。`/usr/local/bin/docker`、backend 和 virtualization 均来自 4.102.0；报错窗口进程来自 4.83.0。
- 4.102.0 VM 日志记录 `12:31` watchdog 发现 VM 父进程消失，约一分钟后重新启动。Docker Desktop backend 随后在 `13:02–13:05` 处于停止过程，`13:09` 又从 4.102.0 路径启动。日志没有给出父进程消失的原因。
- 此前执行 `docker start artex-local-artex-1` 等待约一分钟后失败，Docker API 没有返回底层原因，容器仍为 `created`；本轮没有再次启动它。
- 为避免旧版界面继续报告新 backend 状态，向 4.83.0 界面发送退出请求后无响应，随后仅结束该界面进程。普通 LaunchServices 启动没有拉起新版界面；用 `--reason=already-running --name=dashboard` 启动参数后，4.102.0 Dashboard 进程于 `14:45` 出现。切换后 Docker Engine 与 PostgreSQL 检查正常。
- PostgreSQL 的持久卷没有删除或重建。没有执行 factory reset，也没有重复尝试启动 ARTEX 容器。

## 判断与限制

4.83.0 界面与 4.102.0 backend 混用，是当前最有力的状态错报解释；截图中的报错不能证明当前 VM 仍然停止。VM 父进程为何消失尚未定位，混装是否造成第一次 VM 退出也尚未证实。

当前 Engine、PostgreSQL 和 4.102.0 Dashboard 进程均正常；ARTEX 服务仍未运行，需继续单独诊断其容器启动失败。未读取或输出数据库密码、Token 等配置值。
