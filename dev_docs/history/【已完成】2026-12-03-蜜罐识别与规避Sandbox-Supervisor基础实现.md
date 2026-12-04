# 蜜罐识别与规避 Sandbox Supervisor 基础实现

## 已实现

- 新增 `sandbox` 包。`DockerSupervisor` 只接受部署侧固定的镜像 Digest、网络、公钥路径、egress 代理和 CPU/内存/PID 上限；任务请求不能指定镜像、挂载、网络、UID 或启动命令。
- 每个任务容器复用同一已预置镜像，以 `artex-sandbox-<Supervisor实例>-<taskID>` 命名。实例间的任务 ID 可以重复。启动时使用 `--pull=never`，镜像缺失则明确失败。Runner 使用非 root UID `65532:65532`、只读根、`cap-drop=ALL`、`no-new-privileges` 和仅含 `/tmp`、`/workspace` 的受限 tmpfs。
- 容器只挂载 Runner 能力公钥、可选的公开 egress CA，以及可选的每任务只读 skills 快照；Docker socket、控制面数据、私钥和可写 skills 不进入容器。
- Supervisor 网关验证既有 Ed25519 能力票据后，才按其中任务 ID 创建或路由到任务 Runner；控制面继续使用原有 Runner API，不直接访问 Docker 或容器私有 IP。
- `closeRunnerTask` 通过 `/v1/tasks/close` 关闭任务容器。Supervisor 校验容器用途、所属实例与任务标签，随后按 Docker 容器 ID 操作。出口授权撤销成功后才能删除容器，启动失败也遵循同样的清理顺序。
- Supervisor 正常退出时仅销毁它自身跟踪的任务容器；不执行 Docker 全局清理，不影响其他服务或镜像。
- Supervisor 启动时以 `io.artex.supervisor=<实例名>` 精确筛选并回收上一次异常退出遗留的同实例任务容器，随后由任务请求按需重建；不匹配其它 Supervisor 的容器。
- 新增 `artex -sandbox-supervisor` 独立进程模式。它与 `-runner` 互斥，默认仅监听 `127.0.0.1:8791`。
- 健康协议仅由 Sandbox Supervisor 网关声明任务级容器管理能力；控制面开启蜜罐识别与规避或创建对应任务时必须验证该声明，普通 `-runner` 端点不能通过预检。
- Supervisor 就绪检查同时确认 Docker 守护进程、固定 Digest 镜像和指定 Sandbox 网络均已存在，且网络必须为 Docker `internal` 网络；出口代理应是该网络中唯一连接外部网络的双宿主服务。镜像缺失、网络缺失或网络允许 Runner 直接出网时，蜜罐识别与规避开关与任务创建会被明确拒绝，不会等到首个任务再触发隐式拉取或失败。
- 蜜罐识别与规避任务中，Worker、规划 Agent 与任务主 Agent 的 Bash、`Read`、`Write`、`Edit`、`LS` 均使用同一个任务容器；规划 Agent 和主 Agent 使用任务根 scratch，Worker 使用 Intent 子目录。协议中的 `intent_id=0` 代表任务根 scratch，正数仍代表 Worker Intent 目录。
- 隔离任务不启用控制面 WebFetch、宿主 WAF 预检或控制面 MCP；目标侧命令与文件处理进入 Runner。宿主扩展复用任务范围过滤器，普通模式不受影响。
- 三类任务 Agent 在蜜罐识别与规避模式下均不接收控制面 `data` 或任务目录路径，即使操作员自定义的提示模板引用 `DataDir`，也只会得到空值；产物指引统一为 Runner scratch。
- 自定义 HTTP 工具在蜜罐识别与规避任务中由 Runner 原生执行：控制面仅渲染并签发绑定 method、URL、headers、body、timeout 和显式代理的单次能力票据，绝不代发目标请求。响应保持既有 `status`/`body` 形状，并在首跳重定向时附加 `redirect_url`；Runner 不自动访问下一跳，后续请求必须重新签名。
- Runner HTTP 操作与命令一样可撤销：任务熔断、取消或关闭会取消同任务在途 HTTP，再等待任务工作全部退出后删除 scratch。该 HTTP 路由纳入能力协议 v3，旧 v2 Supervisor 或 Runner 不能通过蜜罐识别与规避预检。
- 配置 `-sandbox-skills-source` 与 `-sandbox-skills-snapshot-root` 后，Supervisor 会在启动任务容器前创建技能树私有副本，仅接受常规文件与目录、拒绝符号链接和特殊文件，单任务上限 64 MiB。副本挂载到 `/run/artex/skills` 并由 Runner 以 `ARTEX_SKILL_DIR` 暴露给任务命令；容器销毁、启动失败与 Supervisor 恢复时均会回收该副本。

## 部署前提

- Supervisor 是唯一持有 Docker 访问能力的独立 Linux x86_64 组件；主服务和 Worker Runner 均不得挂载 Docker socket。
- `-sandbox-image` 必须使用 Digest，不接受可变标签。
- 同一 Docker 主机上的每个 Supervisor 必须使用唯一 `-sandbox-instance`，避免两个独立部署共享 orphan 回收范围。
- `-sandbox-network` 必须是 Docker `internal` 网络，且不能连接控制面；出口代理作为该网络中唯一连接外部网络的双宿主服务，Runner 只能经 `-sandbox-egress-proxy` 动态访问授权目标。Supervisor 会拒绝非 internal 网络；代理自身的目标授权策略仍须由部署层配置和审计。
- 如需让任务命令使用本地技能文件，`-sandbox-skills-source` 与 `-sandbox-skills-snapshot-root` 必须同时提供；快照根必须是此 Supervisor 专用、可由其回收的目录，且不得与技能源目录重叠。
- 跨主机或跨容器的控制面到 Supervisor 通道必须经 HTTPS/mTLS；不能使用非回环 HTTP。

## 验证

- `go test ./runner ./sandbox ./agent ./server -run 'Test(Runner|Sandbox|RemoteRunner|Isolated|TripHoneypot|StopTaskClosesRunner|TaskRuntimeAvailable|CheckAntiHoneypotRunner)' -count=1`
- `TestDockerSupervisorSnapshotsSkillsReadOnlyPerTask` 与 `TestDockerSupervisorRejectsLinkedSkillsSource` 覆盖快照只读挂载、回收与符号链接拒绝。
- 测试以替身命令执行器验证 Docker 参数，不会调用 Docker、构建镜像或启动容器。
