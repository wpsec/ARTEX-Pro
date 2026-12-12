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

## 再次异常后的恢复（15:13 Asia/Shanghai）

- `docker desktop restart` 未能正常退出：backend 的 VM shutdown IPC 等待 2 分钟超时。CLI 随后报告 Dashboard/backend 进程仍在运行。该超时发生在本次手动重启过程中，不能用来解释更早的 VM 异常。
- `docker desktop stop --force` 成功结束卡住的 Desktop 进程；`docker desktop start` 因尝试打开 `/Applications/Docker.app` 超时失败。直接从已配置的 `~/Applications/Docker.app` 启动后，4.102.0、Docker Engine 29.10.1 和 PostgreSQL 均恢复，PostgreSQL 健康，数据卷仍挂载。
- 这次异常涉及 `linux/virtualization-framework` 引擎。macOS 的 Hypervisor Framework 可用，宿主盘尚有约 92 GiB 可用空间，系统内存空闲比例约 58%；现有日志没有记录导致此前 VM 停止的底层 VMM 错误或崩溃报告，具体触发原因未定位。
- ARTEX 容器仍处于 `created`，`docker compose start artex` 等待期间未启动成功，`127.0.0.1:8787` 不可用。PostgreSQL 与 ARTEX 的容器启动情况分开处理；本次没有删除容器、镜像或数据卷，也没有启动扫描。
- 诊断时新增的 `artex-local-artex-recovery` 与 `artex-docker-start-check` 容器仍处于 `created`。它们未启动、未挂载数据卷；按仓库破坏性操作要求，未擅自删除。

## 当前判断

Docker Desktop/VM 异常与 ARTEX 容器启动失败是两个已观察到的故障层次。Docker Desktop 已恢复运行，但根因尚不能仅凭当前日志确认；重复出现时需要保留异常窗口中的原始 VM 日志或 Docker Diagnostics，才能区分 Apple 虚拟化层崩溃、宿主进程退出及其他原因。ARTEX 容器尚未通过功能验收。

Docker 本地诊断包（未上传）采集时记录 `vmRunning=true`，同时 ARTEX 容器的 Docker API `/start` 调用仍在 Compose 请求中等待；容器状态仍为 `created`。诊断包内没有找到 `Internal Virtualization error` 或 `VM has stopped` 记录，未能补足更早异常的根因。

## 15:37 状态复核

- Docker Engine 29.10.1 可响应。`com.docker.backend` 与 `com.docker.virtualization` 进程来自 `~/Applications/Docker.app` 4.102.0，启动时间仍为 15:13；PostgreSQL 从 15:13 运行且健康。没有发现 15:13 之后 VM 再次退出的记录。
- 当前只有 PostgreSQL 容器在运行；`artex-local-artex-1` 仍是 `created`，`127.0.0.1:8787` 不可用。数据卷没有改动，也没有启动任务或扫描。
- 本地 `hypervisor.error.json` 的创建时间为 09:25，早于本次截图，不能解释当前弹窗。当前宿主日志仍未记录 `Internal Virtualization error` 的底层原因。
- 本机仍安装 Docker Desktop 4.83.0 与 4.102.0 两个版本；本轮运行中的 backend/VM 属于 4.102.0。版本混用可能造成界面状态混淆，但这次弹窗对应哪个 Dashboard 进程、VM 错误的具体触发原因均未证实。

## 15:42 Dashboard 启动

- 外层 `Docker.app` 的 `CFBundleExecutable` 是 `com.docker.backend`；真正的桌面界面位于 `Contents/MacOS/Docker Desktop.app`。之前打开外层 bundle 没有启动 Dashboard。
- 从内嵌的 4.102.0 bundle 启动 Dashboard 后，主界面与 Helper 进程均出现。Docker Engine 29.10.1 继续响应，虚拟机 PID 和 PostgreSQL 启动时间未变化，因此本次只是恢复界面，没有重启 VM 或数据库。
- PostgreSQL 仍健康；ARTEX 容器仍为 `created`，8787 端口不可用。VM 在 15:13 前为何停止仍未从现有日志中定位；截图错误窗是否来自旧版界面也无法确认。

## 16:40 状态复核

- Docker Engine 29.10.1 仍可响应，PostgreSQL 健康运行；`artex-local-artex-1` 和 `artex-local-artex-recovery` 仍为 `created`，沙箱 supervisor 与出口容器已退出。
- `~/Applications/Docker.app` 4.102.0 的 backend 日志记录 15:07:20 进入 `Docker Desktop is resuming`，并请求停止 `linux/virtualization-framework` VM；关闭 IPC 等待两分钟后超时，虚拟化进程于 15:09:20 被显式取消。新 VM 于 15:13 启动，目前 backend、VM 和 Engine 仍在运行，未发现 15:13 后再次退出。
- 这说明弹窗对应恢复流程期间 VM 停止；日志没有记录触发恢复或 VM 停止的底层 VMM 错误。没有证据表明 ARTEX 扫描导致这次 VM 停止。
- 本轮没有启动 ARTEX 容器或扫描任务。既有目标扫描授权窗口已结束，启动服务前需避免恢复过期任务。

## 18:57 启动状态复核

- Docker Engine socket 不存在，`docker ps` 无法连接；Docker Desktop backend 进程仍在，但未发现 virtualization VM 进程。
- Desktop 启动流程仍有 `osascript` 等待 macOS 管理员授权“配置特权端口映射”。授权尚未完成，因此 Engine 和容器状态当前不可查询。
- 本轮没有找到新的 VM 崩溃报告。这个启动授权等待解释了当前 Engine 未恢复，但不能据此解释截图中更早的 `Internal Virtualization error` 根因。
- 本次没有重置 Docker、删除容器或修改数据卷，也没有启动 ARTEX 任务或扫描。恢复启动仍需完成本机 macOS 授权。

## 19:13 本机日志追查

- Docker Engine socket 仍不存在，`docker info` 无法连接；Docker Desktop 的日志显示 Engine 状态为 `stopped`。
- 18:32:02，`com.docker.backend` 收到 `docker-desktop-cli` 发来的 `/app/quit`；随后 `linux/virtualization-framework` 进入停止流程并向 VM 发送 `/shutdown`。该请求等待 2 分钟后超时，backend 显式取消 `com.docker.virtualization` 进程，Engine 状态转为 `stopped`。
- 现有日志能证明退出流程及 VM 关闭超时，未记录最初触发 `/app/quit` 的调用者动作；也没有找到对应时刻的 VM 内核 panic、宿主崩溃报告或底层虚拟化错误。因此不能认定是 ARTEX 容器或蜜罐扫描导致。
- 18:39 的再次启动流程停在配置 `vmnetd`/Docker socket 的管理员授权；本机 `osascript` 仍等待系统授权，Docker API socket 尚未恢复。
- 没有确认管理员授权、重置 Docker、删除容器或数据卷，也没有启动 ARTEX 任务或扫描。
