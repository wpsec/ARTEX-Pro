#!/usr/bin/env bash
set -euo pipefail

root_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
base_env="$root_dir/.env"
sandbox_env="$root_dir/.env.sandbox"

usage() {
  cat <<'EOF'
用法: scripts/deploy.sh [up|config]

生产部署默认同时启动 ARTEX、PostgreSQL、Sandbox Supervisor 和 Sandbox egress。
支持 Linux amd64/arm64 Docker daemon；Docker Desktop 使用其 Linux daemon 自动选择匹配镜像。
EOF
}

case "${1:-up}" in
  up|config) action="${1:-up}" ;;
  -h|--help) usage; exit 0 ;;
  *) usage >&2; exit 2 ;;
esac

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
docker_platform="$(docker version --format '{{.Server.Os}}/{{.Server.Arch}}' 2>/dev/null || true)"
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

# config --quiet 会验证必填变量和 Compose 结构，但不把凭据写到终端。
"${compose[@]}" config --quiet

images=$("${compose[@]}" config --images)
if ! grep -Eq '@sha256:[[:xdigit:]]{64}$' <<<"$images"; then
  echo "ARTEX_SANDBOX_IMAGE 必须是带 sha256 Digest 的发布镜像，不能使用占位符或标签。" >&2
  exit 1
fi

if [[ $action == config ]]; then
  echo "生产隔离部署配置校验通过。"
  exit 0
fi

exec "${compose[@]}" up -d --wait --wait-timeout 180
