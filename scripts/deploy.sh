#!/usr/bin/env bash
set -euo pipefail

root_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
base_env="$root_dir/.env"
sandbox_env="$root_dir/.env.sandbox"

usage() {
  cat <<'EOF'
用法: scripts/deploy.sh [up|config|doctor|recover] [--local]

up       启动完整沙箱部署，并确认 mTLS 与沙箱依赖就绪（默认）
config   校验部署配置
doctor   查看服务状态并验证沙箱的实际就绪状态
recover  沙箱未就绪时恢复服务，有活动 Runner 时停止

--local  使用本地开发镜像的 Compose 覆盖配置
支持 Linux amd64/arm64 Docker daemon；Docker Desktop 使用其 Linux daemon 自动选择匹配镜像。
EOF
}

action="${1:-up}"
case "$action" in
  up|config|doctor|recover) ;;
  -h|--help) usage; exit 0 ;;
  *) usage >&2; exit 2 ;;
esac

use_local=0
if [[ ${2:-} == --local ]]; then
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
pinned_compose=("${compose[@]}")
if [[ $use_local == 1 ]]; then
  compose+=(-f "$root_dir/docker-compose.local.yml")
fi
sandbox_tls_changed=0

sandbox_host_dir() {
  local value
  value=$(awk -F= '$1 == "ARTEX_SANDBOX_HOST_DIR" { sub(/^[^=]*=/, ""); print; exit }' "$sandbox_env")
  value=${value%$'\r'}
  if [[ "$value" == \"*\" ]]; then
    value=${value#\"}
    value=${value%\"}
  elif [[ "$value" == \'*\' ]]; then
    value=${value#\'}
    value=${value%\'}
  fi
  printf '%s\n' "$value"
}

ensure_sandbox_tls() {
  local host_dir output generator="$root_dir/scripts/generate-sandbox-tls.sh"
  host_dir=$(sandbox_host_dir)
  if [[ -z "$host_dir" || "$host_dir" != /* ]]; then
    echo 'ARTEX_SANDBOX_HOST_DIR 必须是 .env.sandbox 中的绝对路径。' >&2
    return 1
  fi
  if "$generator" --check "$host_dir" >/dev/null 2>&1; then
    return 0
  fi

  if ! require_no_active_runners; then
    echo '当前 Sandbox 证书材料需要修复；任务结束后重新运行部署脚本，未替换现有材料。' >&2
    return 1
  fi
  echo '正在自动初始化或修复 Sandbox 证书与令牌材料。'
  if [[ $(id -u) == 0 || $(uname -s) == Darwin ]]; then
    output=$("$generator" --ensure "$host_dir" 2>&1) || {
      printf '%s\n' "$output" >&2
      return 1
    }
  elif command -v sudo >/dev/null 2>&1; then
    output=$(sudo "$generator" --ensure "$host_dir" 2>&1) || {
      printf '%s\n' "$output" >&2
      return 1
    }
  else
    echo 'Sandbox 证书与令牌材料需要管理员权限，当前环境没有 sudo。' >&2
    return 1
  fi
  printf '%s\n' "$output"
  if [[ "$output" == *'已初始化或更新 Sandbox TLS'* ]]; then
    sandbox_tls_changed=1
  fi
}

verify_sandbox_tls_privileged() {
  local host_dir output generator="$root_dir/scripts/generate-sandbox-tls.sh"
  host_dir=$(sandbox_host_dir)
  if [[ $(id -u) == 0 || $(uname -s) == Darwin ]]; then
    output=$("$generator" --ensure "$host_dir" 2>&1) || {
      printf '%s\n' "$output" >&2
      return 1
    }
  elif command -v sudo >/dev/null 2>&1; then
    output=$(sudo "$generator" --ensure "$host_dir" 2>&1) || {
      printf '%s\n' "$output" >&2
      return 1
    }
  else
    echo 'Sandbox 证书与令牌材料需要管理员权限，当前环境没有 sudo。' >&2
    return 1
  fi
  printf '%s\n' "$output"
  if [[ "$output" == *'已初始化或更新 Sandbox TLS'* ]]; then
    sandbox_tls_changed=1
  fi
}

# config --quiet 会验证必填变量和 Compose 结构，但不把凭据写到终端。
"${compose[@]}" config --quiet

image_compose=("${compose[@]}")
if [[ $use_local == 1 ]]; then
  image_compose=("${pinned_compose[@]}")
fi
images=$("${image_compose[@]}" config --images)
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
        35|51|58|60|77) echo "Sandbox mTLS 握手失败。" >&2 ;;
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

wait_sandbox_ready() {
  local attempt output=""
  for ((attempt = 1; attempt <= 5; attempt++)); do
    if output=$(sandbox_ready 2>&1); then
      if [[ -n "$output" ]]; then
        printf '%s\n' "$output"
      fi
      return 0
    fi
    if (( attempt < 5 )); then
      sleep 2
    fi
  done
  printf '%s\n' "$output" >&2
  return 1
}

report_status() {
  printf '%-20s %-12s %s\n' SERVICE STATE HEALTH
  "${compose[@]}" ps -a --format '{{printf "%-20s %-12s %s" .Service .State .Health}}' postgres artex sandbox-egress sandbox-supervisor
}

require_no_active_runners() {
  local runners
  if ! runners=$(docker ps --filter label=io.artex.sandbox=worker-runner --format '{{.ID}}'); then
    echo '无法确认是否存在活动 Runner，请恢复 Docker 后重试。' >&2
    return 1
  fi
  if [[ -n "$runners" ]]; then
    echo '检测到活动 Runner。请等任务结束或由管理员暂停任务后再执行恢复。' >&2
    return 1
  fi
}

retry_deployment_after_failure() {
  echo '正在自动复核 Sandbox 证书与令牌，并尝试安全重建服务。' >&2
  require_no_active_runners || return 1
  verify_sandbox_tls_privileged || return 1
  require_no_active_runners || return 1
  if ! "${compose[@]}" up -d --wait --wait-timeout 180 --force-recreate artex sandbox-egress sandbox-supervisor; then
    return 1
  fi
  wait_sandbox_ready
}

recover_sandbox() {
  if sandbox_ready && [[ $sandbox_tls_changed == 0 ]]; then
    echo '沙箱已就绪，无需恢复。'
    return 0
  fi
  require_no_active_runners || return 1
  echo '恢复 PostgreSQL 服务并等待就绪。'
  "${compose[@]}" up -d --no-recreate --no-build --wait --wait-timeout 90 postgres
  require_no_active_runners || return 1
  echo '暂停 ARTEX 准入，关闭检查与重建之间启动新 Runner 的窗口。'
  "${compose[@]}" stop artex
  if ! require_no_active_runners; then
    echo '暂停准入后仍检测到活动 Runner，恢复 ARTEX 并中止重建。' >&2
    if ! "${compose[@]}" start artex; then
      report_status
      echo 'ARTEX 未能恢复启动，请检查 Docker 服务状态。' >&2
    fi
    return 1
  fi
  echo '按现有配置重建 ARTEX、egress 和 Supervisor，重新挂载证书。'
  if ! "${compose[@]}" up -d --no-deps --no-build --force-recreate --wait --wait-timeout 120 artex sandbox-egress sandbox-supervisor; then
    report_status
    echo '沙箱服务启动失败，请根据上方 Docker 错误排查。' >&2
    return 1
  fi
  if wait_sandbox_ready; then
    echo '沙箱服务已恢复，mTLS 就绪检查通过。'
    return 0
  fi
  report_status
  echo '沙箱仍未就绪，请根据检查结果修复依赖后重试。' >&2
  return 1
}

case "$action" in
  up)
    ensure_sandbox_tls
    if (( sandbox_tls_changed )); then
      require_no_active_runners || exit 1
      up_command=("${compose[@]}" up -d --wait --wait-timeout 180 --force-recreate artex sandbox-egress sandbox-supervisor)
    else
      up_command=("${compose[@]}" up -d --wait --wait-timeout 180)
    fi
    if ! "${up_command[@]}"; then
      if retry_deployment_after_failure; then
        echo '服务自动复核与重建完成，沙箱 mTLS 就绪检查通过。'
        exit 0
      fi
      report_status
      echo '容器启动失败，已自动复核证书并重试；请查看上方服务状态。' >&2
      exit 1
    fi
    if ! wait_sandbox_ready; then
      if retry_deployment_after_failure; then
        echo '证书复核与服务重建完成，沙箱 mTLS 就绪检查通过。'
        exit 0
      fi
      report_status
      echo '容器已启动，但自动复核与重试后沙箱依赖仍未就绪；请查看上方服务状态。' >&2
      exit 1
    fi
    echo '沙箱 mTLS 就绪检查通过。'
    ;;
  config) echo '沙箱部署配置校验通过。' ;;
  doctor)
    report_status
    wait_sandbox_ready
    echo '沙箱 mTLS 就绪检查通过。'
    ;;
  recover)
    ensure_sandbox_tls
    recover_sandbox
    ;;
esac
