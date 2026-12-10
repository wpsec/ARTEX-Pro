#!/usr/bin/env bash
set -euo pipefail

root_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
base_env="$root_dir/.env"
sandbox_env="$root_dir/.env.sandbox"

usage() {
  cat <<'EOF'
用法: scripts/deploy.sh [up|config|doctor] [--local]

up       启动完整沙箱部署（默认）
config   校验部署配置
doctor   查看服务状态并验证沙箱的实际就绪状态

--local  诊断时使用本地开发镜像的 Compose 覆盖配置
支持 Linux amd64/arm64 Docker daemon；Docker Desktop 使用其 Linux daemon 自动选择匹配镜像。
EOF
}

action="${1:-up}"
case "$action" in
  up|config|doctor) ;;
  -h|--help) usage; exit 0 ;;
  *) usage >&2; exit 2 ;;
esac

use_local=0
if [[ ${2:-} == --local && $action == doctor ]]; then
  use_local=1
elif [[ $# -gt 1 ]]; then
  usage >&2
  exit 2
fi
if [[ $# -gt 2 ]]; then
  usage >&2
  exit 2
fi

for required in docker; do
  command -v "$required" >/dev/null 2>&1 || {
    echo "缺少依赖: $required" >&2
    exit 1
  }
done

docker compose version >/dev/null 2>&1 || {
  echo "缺少 Docker Compose v2。" >&2
  exit 1
}

# 宿主机可以是 macOS/Windows 的 Docker Desktop；真正运行 Supervisor、egress
# 和 Runner 的是 Docker daemon。因此以 daemon 平台而不是 uname 判断架构。
if ! docker_platform=$(docker version --format '{{.Server.Os}}/{{.Server.Arch}}' 2>/dev/null); then
  echo '无法连接 Docker。请启动 Docker 或 Docker Desktop，并确认当前用户可以访问 Docker，再重试。' >&2
  exit 1
fi
case "$docker_platform" in
  linux/amd64|linux/x86_64|linux/arm64|linux/aarch64) ;;
  *)
    echo "Sandbox 隔离部署需要 Linux amd64 或 arm64 Docker daemon；当前 daemon 为 ${docker_platform:-未知}。" >&2
    exit 1
    ;;
esac

for required in "$base_env" "$sandbox_env"; do
  if [[ ! -f "$required" ]]; then
    echo "缺少部署配置: $required。请分别从 .env.example 与 .env.sandbox.example 创建。" >&2
    exit 1
  fi
done

compose=(
  docker compose
  --project-directory "$root_dir"
  --env-file "$base_env"
  --env-file "$sandbox_env"
  -f "$root_dir/docker-compose.yml"
  -f "$root_dir/docker-compose.sandbox.yml"
)
if [[ $use_local == 1 ]]; then
  compose+=(-f "$root_dir/docker-compose.local.yml")
fi

# config --quiet 会验证必填变量和 Compose 结构，但不把凭据写到终端。
"${compose[@]}" config --quiet

images=$("${compose[@]}" config --images)
if ! grep -Eq '@sha256:[[:xdigit:]]{64}$' <<<"$images"; then
  echo "ARTEX_SANDBOX_IMAGE 必须是带 sha256 Digest 的发布镜像，不能使用占位符或标签。" >&2
  exit 1
fi

sandbox_ready() {
  "${compose[@]}" exec -T artex sh -c '
    if ! curl -q --noproxy "*" --max-time 3 --fail --silent http://127.0.0.1:8787/api/health >/dev/null; then
      echo "ARTEX 接口尚未就绪。" >&2
      exit 1
    fi
    response=$(curl -q --noproxy "*" --max-time 6 --fail --silent \
      --cacert /run/artex/sandbox/supervisor-ca.crt \
      --cert /run/artex/sandbox/control-plane-client.crt \
      --key /run/artex/sandbox/control-plane-client.key \
      https://sandbox-supervisor:8791/health) || {
      case $? in
        35|51|58|60|77) echo "沙箱证书校验或加载失败，请检查证书有效期、信任链及挂载权限。" >&2 ;;
        22) echo "Sandbox Supervisor 健康接口返回 HTTP 错误。" >&2 ;;
        *) echo "ARTEX 无法连接 Sandbox Supervisor，请检查服务和控制网络。" >&2 ;;
      esac
      exit 1
    }
    if ! printf "%s\n" "$response" | jq -es "length == 1 and (.[0] | type == \"object\" and ([.ready, .workspace_ready, .sandbox_supervisor, .non_root_required, .read_only_root_required, .root_filesystem_read_only] | all(. == true)))" >/dev/null 2>&1; then
      echo "Supervisor 已连接，沙箱依赖尚未就绪。请检查 Docker、固定镜像、egress 和任务网络。" >&2
      exit 1
    fi
  '
}

report_status() {
  printf '%-20s %-12s %s\n' SERVICE STATE HEALTH
  "${compose[@]}" ps -a --format '{{printf "%-20s %-12s %s" .Service .State .Health}}' postgres artex sandbox-egress sandbox-supervisor
}

case "$action" in
  up) exec "${compose[@]}" up -d --wait --wait-timeout 180 ;;
  config) echo '沙箱部署配置校验通过。' ;;
  doctor)
    report_status
    sandbox_ready
    echo '沙箱 mTLS 就绪检查通过。'
    ;;
esac
