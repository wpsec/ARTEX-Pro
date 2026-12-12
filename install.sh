#!/usr/bin/env bash
# ARTEX 安装脚本：① 全部 Docker  ② 本地编译运行
set -euo pipefail
root_dir="$(cd "$(dirname "$0")" && pwd)"
cd "$root_dir"

info(){ printf '\033[36m[*]\033[0m %s\n' "$*"; }
ok(){   printf '\033[32m[+]\033[0m %s\n' "$*"; }
warn(){ printf '\033[33m[!]\033[0m %s\n' "$*"; }
die(){  printf '\033[31m[x]\033[0m %s\n' "$*" >&2; exit 1; }
ask(){  local p="$1" d="${2:-}" a; read -rp "$p${d:+ [$d]}: " a; echo "${a:-$d}"; }
rand(){ od -An -N24 -tx1 /dev/urandom | tr -d ' \n'; }

env_value(){
  awk -F= -v key="$1" '$1 == key { sub(/^[^=]*=/, ""); print; found=1; exit } END { if (!found) print "" }' .env
}

config_value(){
  local file="$1" key="$2"
  awk -F= -v key="$key" '$1 == key { sub(/^[^=]*=/, ""); print; found=1; exit } END { if (!found) print "" }' "$file"
}

set_config_value(){
  local file="$1" key="$2" value="$3" escaped
  escaped="$(printf '%s' "$value" | sed 's/[&|\\]/\\&/g')"
  if grep -q "^${key}=" "$file"; then
    sed -i.bak "s|^${key}=.*|${key}=${escaped}|" "$file"
    rm -f "${file}.bak"
  else
    printf '\n%s=%s\n' "$key" "$value" >> "$file"
  fi
}

set_env_value(){
  local key="$1" value="$2"
  if grep -q "^${key}=" .env; then
    sed -i.bak "s|^${key}=.*|${key}=${value}|" .env
    rm -f .env.bak
  else
    printf '\n%s=%s\n' "$key" "$value" >> .env
  fi
}

resolve_data_dir(){
  local data_dir
  data_dir="$(env_value ARTEX_DATA_DIR)"
  data_dir="${data_dir:-./data}"
  [[ "$data_dir" = /* ]] || data_dir="$root_dir/$data_dir"
  mkdir -p "$data_dir"
  (cd "$data_dir" && pwd -P)
}

ensure_env_default(){
  local key="$1" value="$2"
  if ! grep -q "^${key}=" .env; then
    set_env_value "$key" "$value"
  fi
}

ensure_env_secret(){
  local key="$1" current
  current="$(env_value "$key")"
  if [ -z "$current" ]; then
    set_env_value "$key" "$(rand)"
  fi
}

# ── docker 环境检测 / 自动安装 ───────────────────
ensure_docker(){
  if command -v docker >/dev/null 2>&1 && docker compose version >/dev/null 2>&1; then
    ok "已检测到 docker 与 docker compose"; return
  fi
  warn "未检测到 docker / docker compose"
  case "$(uname -s)" in
    Linux)
      if [ "$(ask '自动安装 Docker? (y/n)' y)" = y ]; then
        curl -fsSL https://get.docker.com | sh
        sudo usermod -aG docker "$USER" || true
        ok "Docker 安装完成（用户组变更需重新登录后免 sudo）"
      else
        die "请自行安装 docker 后重试"
      fi ;;
    Darwin) die "macOS 请安装 Docker Desktop：https://www.docker.com/products/docker-desktop/" ;;
    *)      die "请自行安装 docker 后重试" ;;
  esac
}

prepare_docker_env(){
  if [ ! -f .env ]; then
    cp .env.example .env 2>/dev/null || true
    local key
    key="$(ask 'ANTHROPIC_API_KEY（可留空，后续在 UI 配）' '')"
    set_env_value ANTHROPIC_API_KEY "$key"
  else
    info "沿用已存在的 .env"
  fi
  ensure_env_secret POSTGRES_PASSWORD
  ensure_env_default ARTEX_VERSION "$(tr -d '[:space:]' < VERSION)"
  ensure_env_default ARTEX_DATA_DIR ./data
  ensure_env_default ARTEX_ZAP_ENABLED true
  ensure_env_default ARTEX_BUNDLED_MCP_DEFAULTS true
  chmod 600 .env
  ok "已准备本机数据库凭据（.env 权限为 0600）"
}

prepare_sandbox_env(){
  local sandbox_env="$root_dir/.env.sandbox" created=0 image image_ref image_digest data_dir sandbox_data_dir
  data_dir="$(resolve_data_dir)"
  if [ ! -f "$sandbox_env" ]; then
    cp "$root_dir/.env.sandbox.example" "$sandbox_env"
    chmod 600 "$sandbox_env"
    created=1
  fi

  if [ "$created" = 1 ]; then
    set_config_value "$sandbox_env" ARTEX_SANDBOX_HOST_DIR "$root_dir/.sandbox"
    set_config_value "$sandbox_env" ARTEX_SANDBOX_DATA_HOST_DIR "$data_dir"
    set_config_value "$sandbox_env" ARTEX_SANDBOX_SKILLS_SOURCE "$root_dir/skills"
  else
    [ -n "$(config_value "$sandbox_env" ARTEX_SANDBOX_HOST_DIR)" ] || set_config_value "$sandbox_env" ARTEX_SANDBOX_HOST_DIR "$root_dir/.sandbox"
    [ -n "$(config_value "$sandbox_env" ARTEX_SANDBOX_DATA_HOST_DIR)" ] || set_config_value "$sandbox_env" ARTEX_SANDBOX_DATA_HOST_DIR "$data_dir"
    [ -n "$(config_value "$sandbox_env" ARTEX_SANDBOX_SKILLS_SOURCE)" ] || set_config_value "$sandbox_env" ARTEX_SANDBOX_SKILLS_SOURCE "$root_dir/skills"
  fi

  sandbox_data_dir="$(config_value "$sandbox_env" ARTEX_SANDBOX_DATA_HOST_DIR)"
  [[ "$sandbox_data_dir" = /* ]] || die "ARTEX_SANDBOX_DATA_HOST_DIR 必须是绝对路径"
  [ "$sandbox_data_dir" = "$data_dir" ] || die "ARTEX_SANDBOX_DATA_HOST_DIR 必须与 .env 中 ARTEX_DATA_DIR 指向同一目录"

  image="$(config_value "$sandbox_env" ARTEX_SANDBOX_IMAGE)"
  if [[ "$image" == *REPLACE_WITH_RELEASE_DIGEST* || -z "$image" ]]; then
    local base_compose=(docker compose --project-directory "$root_dir" --env-file "$root_dir/.env" -f "$root_dir/docker-compose.yml")
    image_ref="$("${base_compose[@]}" config --images | awk '/^ghcr.io\/wpsec\/artex-pro:/ { print; exit }')"
    [ -n "$image_ref" ] || die "无法从默认 Compose 配置确定 ARTEX-Pro 镜像"
    info "拉取 ARTEX-Pro 镜像并固定 Sandbox 镜像 digest…"
    docker pull "$image_ref" >/dev/null
    image_digest="$(docker image inspect --format '{{range .RepoDigests}}{{println .}}{{end}}' "$image_ref" | awk '/^ghcr.io\/wpsec\/artex-pro@sha256:[[:xdigit:]]{64}$/ { print; exit }')"
    [[ "$image_digest" =~ ^ghcr\.io/wpsec/artex-pro@sha256:[[:xdigit:]]{64}$ ]] || die "无法获取 ARTEX-Pro 镜像 digest；请检查镜像仓库访问并重试"
    set_config_value "$sandbox_env" ARTEX_SANDBOX_IMAGE "$image_digest"
  fi
  chmod 600 "$sandbox_env"
}

ensure_sandbox_tls(){
  local host_dir="$1" material path found=0 complete=1
  [[ "$host_dir" = /* ]] || die "ARTEX_SANDBOX_HOST_DIR 必须是绝对路径"

  local required_materials=(
    certs/supervisor-ca.crt
    certs/control-plane-client.crt certs/control-plane-client.key
    certs/policy-server.crt certs/policy-server.key certs/policy-client-ca.crt
    certs/egress-admin-server.crt certs/egress-admin-server.key certs/egress-admin-client-ca.crt
    certs/policy-ca.crt certs/egress-policy-client.crt certs/egress-policy-client.key
    certs/supervisor-server.crt certs/supervisor-server.key certs/supervisor-client-ca.crt
    certs/egress-admin-ca.crt certs/supervisor-egress-client.crt certs/supervisor-egress-client.key
    secrets/egress-admin.token secrets/policy.token
  )
  for material in "${required_materials[@]}"; do
    [ -s "$host_dir/$material" ] || complete=0
  done
  [ -d "$host_dir/shared" ] && [ -d "$host_dir/snapshots" ] || complete=0
  if [ "$complete" = 1 ]; then
    return
  fi

  for path in certs secrets shared snapshots; do
    if [ -e "$host_dir/$path" ]; then
      found=1
    fi
  done
  [ "$found" = 0 ] || die "Sandbox TLS/令牌目录不完整，拒绝覆盖；请检查 $host_dir 后再运行"

  info "初始化 Sandbox mTLS 证书与随机令牌…"
  if [ "$(id -u)" = 0 ]; then
    "$root_dir/scripts/generate-sandbox-tls.sh" "$host_dir"
  else
    sudo "$root_dir/scripts/generate-sandbox-tls.sh" "$host_dir"
  fi
}

# ── ① 全部 Docker ───────────────────────────────
install_docker(){
  ensure_docker
  prepare_docker_env
  prepare_sandbox_env
  ensure_sandbox_tls "$(config_value .env.sandbox ARTEX_SANDBOX_HOST_DIR)"
  info "启动 ARTEX-Pro、Sandbox Supervisor 与受控 egress…"
  "$root_dir/scripts/deploy.sh"
  ok "启动完成 → http://localhost:8787"
  info "查看日志：docker compose --env-file .env --env-file .env.sandbox -f docker-compose.yml -f docker-compose.sandbox.yml logs -f artex"
}

if [ "${1:-}" = "--prepare-only" ]; then
  prepare_docker_env
  exit 0
fi

# ── ② 本地开发运行（不启动 Sandbox 服务）──────────
install_local(){
  echo "数据库安装方式："
  echo "  1) 连接已有 PostgreSQL"
  echo "  2) 用 Docker 起一个 PostgreSQL（需要 docker）"
  case "$(ask '选择' 1)" in
    2)
      ensure_docker
      local pw; pw="$(ask 'Postgres 密码（回车随机）' "$(rand)")"
      docker run -d --name artex-pg -p 5432:5432 \
        -e POSTGRES_USER=artex -e POSTGRES_PASSWORD="$pw" -e POSTGRES_DB=artex \
        -v artex-pg:/var/lib/postgresql/data postgres:16-alpine
      DB_HOST=127.0.0.1 DB_PORT=5432 DB_USER=artex DB_PASS="$pw" DB_NAME=artex DB_SSL=disable ;;
    *)
      DB_HOST="$(ask '数据库地址' 127.0.0.1)"
      DB_PORT="$(ask '端口' 5432)"
      DB_USER="$(ask '账号' artex)"
      DB_PASS="$(ask '密码' '')"
      DB_NAME="$(ask '数据库名' artex)"
      DB_SSL="$(ask 'sslmode (disable/require)' disable)" ;;
  esac

  # 生成 config.json
  cat > config.json <<JSON
{
  "database": {
    "host": "${DB_HOST}",
    "port": ${DB_PORT},
    "user": "${DB_USER}",
    "password": "${DB_PASS}",
    "dbname": "${DB_NAME}",
    "sslmode": "${DB_SSL}"
  }
}
JSON
  ok "已生成 config.json"

  # go 环境检查
  command -v go >/dev/null 2>&1 || die "未检测到 Go，请先安装 Go（>=1.26.12）：https://go.dev/dl/"
  ok "Go: $(go version)"

  # 内嵌前端需要 node 出静态产物
  if command -v npm >/dev/null 2>&1; then
    info "构建前端静态产物…"
    ( cd web && npm ci && npm run build:static )
    rm -rf server/webui/dist && cp -r web/out server/webui/dist
    info "编译内嵌单二进制…"
    CGO_ENABLED=0 go build -tags embedui -trimpath -o artex ./cmd/artex
  else
    warn "未检测到 npm：将编译**不内嵌前端**的后端（前端需另跑 npm run dev）"
    CGO_ENABLED=0 go build -o artex ./cmd/artex
  fi
  ok "编译完成 → ./artex"

  info "启动…（Ctrl-C 退出）"
  ./artex
}

echo "=============================="
echo "  ARTEX 安装"
echo "  1) 全部 Docker 安装"
echo "  2) 本地开发运行（go 编译，不含 Sandbox 服务）"
echo "=============================="
case "$(ask '选择' 1)" in
  1) install_docker ;;
  2) install_local ;;
  *) die "无效选择" ;;
esac
