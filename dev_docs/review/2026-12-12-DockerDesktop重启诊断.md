# Docker Desktop 重启诊断

## 当前状态

- Docker API 可响应，Server 版本为 29.10.1。
- PostgreSQL 容器运行且健康；ARTEX 容器创建于 2026-12-12 04:48 UTC，但一直处于 `created`，`StartedAt` 为空。
- `127.0.0.1:8787/api/health` 无法连接，ARTEX 当前不可用。
- 数据库中 7 个未终态任务均为 `paused=true`、`queued=false`。

## 诊断依据

- 本机同时安装并运行两套 Docker Desktop：`/Applications/Docker.app` 为 4.83.0，`~/Applications/Docker.app` 为 4.102.0。当前 GUI 来自旧安装，Docker backend 和 virtualization 进程来自新安装。
- Docker Desktop 弹窗报告 `Internal Virtualization error`。最近 24 小时未找到匹配的 Docker Desktop crash report。
- `docker start artex-local-artex-1` 等待约一分钟后失败，Docker API 返回启动失败但没有底层错误文本；容器状态仍为 `created`，没有产生 ARTEX 服务。

## 判断与限制

两套不同版本同时运行是目前最明显的环境异常，可能造成 GUI 与 Docker backend 状态错位；但现有证据不足以确认它就是虚拟机停止的根因。Docker daemon 目前健康，问题集中在 ARTEX 容器启动失败及旧版 GUI 报错。

没有重建网络、删除镜像或容器，也没有再次启动扫描。启动失败后容器状态未变。下一步应先统一只使用 4.102.0 安装，再根据 Docker Desktop backend 日志定位容器启动失败原因；任务仍保持暂停。
