# ARTEX-Pro 开发分支

`artex-dev` 是 ARTEX-Pro 的日常开发分支。面向部署使用者的说明以 `main` 分支的 [README](https://github.com/wpsec/ARTEX-Pro/tree/main#readme) 为准。

| 分支 | 用途 |
| --- | --- |
| `main` | 正式发布与使用者文档 |
| `artex-dev` | 功能开发、回归验证与发布准备 |
| `artex-native-backup` | 原生 ARTEX 源码基线，只读保留 |

## 开发环境

需要 Docker Engine、Docker Compose、Go 1.26.12+、Node.js/npm 和 `rsync`。开发和测试只使用隔离的 PostgreSQL，禁止连接生产数据库。

创建本地 Compose 配置：

```bash
cp .env.example .env
chmod 600 .env
```

在 `.env` 设置本机随机的 `POSTGRES_PASSWORD`，然后启动 PostgreSQL 与应用：

```bash
docker compose -f docker-compose.yml -f docker-compose.local.yml up -d
```

此本地开发组合不启动 Sandbox。需要测试反蜜罐沙箱时，按下方 Sandbox 配置说明运行 `scripts/deploy.sh`；不要用本地开发组合替代完整隔离部署，否则 Supervisor 与 egress 会被 Compose 视为孤儿服务。

`ARTEX_DATA_DIR` 是实例的文件数据根目录，默认是项目下的 `data/`，保存流量、任务与聊天文件、认证和加密材料。不同 ARTEX 实例必须配置不同目录；PostgreSQL 则由 Compose 项目名隔离在 `pgdata` 命名卷中。如果从同一 checkout 启动多个实例，还要给每个实例设置唯一的 `COMPOSE_PROJECT_NAME`，否则它们会共用 PostgreSQL 卷。启用 Sandbox 的多实例还需为每个实例配置独立容器名、宿主机状态目录和不重叠网络。迁移或完整备份时要同时保存该目录和对应的 PostgreSQL 卷。只重建 PostgreSQL 卷不会清除流量、工作区或任务文件。使用 Sandbox 时，`.env.sandbox` 的 `ARTEX_SANDBOX_DATA_HOST_DIR` 必须指向同一个绝对目录。

## 生产部署

生产部署默认启用 Sandbox Supervisor 与受控 egress；它们是反蜜罐任务的执行边界，不是可选附加组件。支持 Linux amd64/arm64 Docker daemon；macOS 或 Windows 上的 Docker Desktop 使用其 Linux daemon 自动选择匹配镜像：

首次 Docker 安装运行 `./install.sh` 并选择 `1`。安装器默认准备并启动 ARTEX-Pro、Sandbox Supervisor 与受控 egress；首次运行会创建本地 Sandbox 配置、从 ARTEX-Pro 镜像固定 Sandbox digest，并初始化 mTLS 证书与随机令牌。已有 `.env.sandbox` 和完整证书材料会沿用；检测到不完整材料时会停止，避免覆盖。选项 `2` 是本地开发运行，不部署 Sandbox。

需要手动部署或自定义 Sandbox 路径时，先准备以下配置与证书，再运行 `scripts/deploy.sh`：

```bash
cp .env.example .env
cp .env.sandbox.example .env.sandbox
chmod 600 .env .env.sandbox
```

在 `.env` 设置数据库密码；在 `.env.sandbox` 填写绝对宿主机路径、受保护网段和带 Digest 的发布镜像。初始化一次 mTLS 证书与令牌后，使用默认部署入口：

```bash
sudo scripts/generate-sandbox-tls.sh <ARTEX_SANDBOX_HOST_DIR 的绝对路径>
scripts/deploy.sh config
scripts/deploy.sh
```

发布镜像必须先通过 `build.sh` 生成：该脚本会执行前端静态构建并以 `-tags embedui` 编译二进制。不要直接以普通 `go build ./cmd/artex` 产物构建发布容器；该二进制只适合搭配 Next.js 开发服务器，会使容器内的页面路由返回“前端未内嵌”。

该入口会先做不输出凭据的 Compose 校验，再同时启动 `postgres`、`artex`、`sandbox-egress` 与 `sandbox-supervisor`。四者位于固定控制网络：Supervisor 仅负责创建和回收任务 Runner，egress 是 Runner 唯一的目标访问出口；每个 Runner 另外使用独立内部网络，不能直接访问控制面。生产部署不应使用单独的 `docker-compose.yml` 启动；后者与 `docker-compose.local.yml` 的组合只保留给本地开发。

部署入口会在容器健康后继续验证 ARTEX 到 Sandbox Supervisor 的 mTLS 连接和沙箱依赖状态，通过后才报告启动成功。证书缺失、过期或控制网络异常时，启动命令会返回失败并指出检查方向；可用 `scripts/deploy.sh doctor` 重试诊断。本地开发镜像覆盖配置需要在启动和诊断命令中都加 `--local`。

沙箱部署使用控制网络的固定地址解析内部服务名，原有 mTLS 继续校验服务身份。Docker 恢复后，常驻容器按重启策略启动，Supervisor 清理遗留 Runner 并重新检查依赖。创建隔离任务时，控制面会为临时连接故障或 Supervisor 尚未就绪等待最多 30 秒。只有就绪检查通过才会创建任务。Docker 停机期间沙箱无法执行，已经中断的 Runner 命令需要按任务状态处理。

如果页面提示沙箱未就绪，在安装目录执行 `bash scripts/deploy.sh doctor` 查看容器状态和 mTLS 就绪结果。诊断只查询现有服务，失败时返回非零退出码。

确认任务已结束或暂停后，执行 `bash scripts/deploy.sh recover` 恢复服务。脚本发现沙箱已就绪时直接退出。需要恢复时，脚本会检查活动 Runner，启动 PostgreSQL 并沿用现有容器和数据卷，再按当前配置重建三个沙箱相关服务。证书已过期时，管理员需先更新证书，再执行恢复。使用本地开发镜像部署沙箱时，恢复命令加 `--local`。

本地直接运行后端时，需通过 `ARTEX_PG_DSN` 或 `config.json` 指向隔离数据库；不要将数据库凭据、LLM Key 或 Token 写入源码和文档。

## 本地开发

`dev.sh` 同时启动 Go 后端、流量代理和 Next.js 开发服务器。它会占用 `8787`、`8788` 和 `5173` 端口，因此先停掉 Compose 中的 ARTEX 服务：

```bash
docker compose -f docker-compose.yml -f docker-compose.local.yml stop artex
./dev.sh
```

浏览器访问 `http://localhost:5173`。退出 `dev.sh` 后恢复容器：

```bash
docker compose -f docker-compose.yml -f docker-compose.local.yml up -d artex
```

前端代码位于 `web/`，API 请求在开发时代理到 `:8787`。后端使用 `go run ./cmd/artex` 启动，未嵌入前端静态资源。

## 本地镜像构建

本地 Docker 镜像统一使用版本标签，避免无标签镜像堆积：

```bash
version="$(tr -d '[:space:]' < VERSION)"
arch="$(go env GOARCH)"
NEXT_PUBLIC_ARTEX_IMAGE_NAME=artex-pro-dev ARTEX_BUILD_VERSION="$version" ARTEX_OUTPUT="dist/${arch}/artex" ./build.sh --target "linux/${arch}" --no-compress
ARTEX_VERSION="$version" docker compose -f docker-compose.yml -f docker-compose.local.yml build artex
ARTEX_VERSION="$version" docker compose -f docker-compose.yml -f docker-compose.local.yml up -d --no-deps artex
```

构建完成后确认健康状态：

```bash
curl --fail --silent --show-error http://127.0.0.1:8787/api/health
```

开发镜像为 `artex-pro-dev:<VERSION>`。测试完成、确认旧镜像没有容器引用后，再按需清理指定旧镜像；不要执行宽泛的 Docker prune。

## 检查与测试

提交前至少运行与改动对应的检查：

```bash
gofmt -w <修改的 Go 文件>
go test ./agent ./server ./sandbox
(cd web && npm run check)
git diff --check
```

需要 PostgreSQL 的集成测试须显式连接隔离测试库；未配置时部分用例会跳过。前端检查若出现既有基线问题，应在提交说明中区分新增问题与既有问题，避免无关的全文件格式化。

## 架构与开发文档

ARTEX-Pro 由 Go 控制面、Next.js 前端、PostgreSQL、Sandbox Supervisor 与受控 egress 组成。Planner/Worker 围绕资产图和探索图推进任务，流量记录、范围规则和拦截审批共同约束执行。蜜罐识别与规避启用后，Supervisor 为任务创建非 root、只读根文件系统的独立 Runner；Runner 的命令、文件和目标访问经受限能力协议与 egress 策略处理。明确的高置信度目标侧蜜罐线索会立即规避关联资产并停止相关工作，中低置信度线索只上报操作员复核，不会尝试反制或绕过目标防护。

沙箱出口拦截内网和受保护地址、已配置的任务拦截目标，以及命中蜜罐捕获规则的服务或 URL 特征。百度、YY、微博等普通公网服务不会仅因服务类别被拦。蜜罐命中记录会显示具体规则原因，并由已启用且筛选条件匹配的通知渠道投递。撤销出口登记会阻止新连接；已经建立的连接不会因此被主动断开。

### 沙箱部署架构

```mermaid
flowchart LR
  subgraph control["控制网络 · 四个常驻容器"]
    artex["ARTEX 控制面与流量记录"]
    pg["PostgreSQL"]
    supervisor["Sandbox Supervisor"]
    egress["Sandbox egress"]
  end

  subgraph task["任务专用内部网桥 · 每任务一张"]
    runner["Worker Runner · 按需启动"]
  end

  docker["Docker Engine"]
  artex -->|"任务与审计记录"| pg
  artex -->|"mTLS · 短期能力票据"| supervisor
  supervisor -->|"唯一挂载 Docker socket"| docker
  docker -.->|"创建与回收"| runner
  supervisor -->|"Runner 协议"| runner
  runner -->|"唯一网络出口"| egress
  egress -->|"策略校验与流量记录"| artex
```

启用「沙箱隔离与蜜罐捕获对抗」的任务在需要执行时最多创建一个 Runner。Supervisor 和 egress 接入该任务的内部网桥，ARTEX 和 PostgreSQL 留在控制网络。

在任务总览中，点击全任务端点统计可筛选对应记录，再点一次取消。展开「核验与任务 Token 用量」可按用途查看输入、输出、缓存读和缓存写。

### 开发文档

| 目录 | 内容 |
| --- | --- |
| `dev_docs/plan/` | 需求、方案与实施计划 |
| `dev_docs/review/` | 评审、风险和复核记录 |
| `dev_docs/dev/` | 实现说明与迁移说明 |
| `dev_docs/history/` | 已完成或已取代的记录 |
| `docs/` | 面向使用者的架构与操作文档 |

提交前同步影响到的文档。有关当前蜜罐识别与规避 Sandbox 和报告恢复的实现，参见 [0.3.21 架构说明](docs/2026-12-03-0.3.21-架构说明.md)。

## 分支与提交

在 `artex-dev` 完成功能、测试和评审后，通过 Pull Request 合入 `main`。提交信息使用 `<type>(<scope>): <简体中文主题>`，例如：

```text
feat(security): 增加任务级蜜罐识别与规避执行边界
```

不要提交 `.env`、`config.json`、本地数据库、测试目标、API Key、密码或 Token。对外测试仅限于明确授权的范围。
