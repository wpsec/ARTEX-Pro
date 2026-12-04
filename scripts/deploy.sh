#!/usr/bin/env bash
set -euo pipefail

root_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
base_env="$root_dir/.env"
sandbox_env="$root_dir/.env.sandbox"

usage() {
  cat <<'EOF'
用法: scripts/deploy.sh [up|config]

生产部署默认同时启动 ARTEX、PostgreSQL、Sandbox Supervisor 和 Sandbox egress。
仅支持已完成 TLS/令牌初始化的 Linux x86_64 Docker 主机。
EOF
}

case "${1:-up}" in
  up|config) action="${1:-up}" ;;
  -h|--help) usage; exit 0 ;;
  *) usage >&2; exit 2 ;;
esac

if [[ $(uname -s) != Linux || $(uname -m) != x86_64 ]]; then
  echo "生产隔离部署仅支持 Linux x86_64 Docker 主机；本机开发请使用 docker-compose.local.yml。" >&2
  exit 1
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

exec "${compose[@]}" up -d
