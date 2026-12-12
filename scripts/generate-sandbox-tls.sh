#!/usr/bin/env bash
set -euo pipefail

mode="${1:-}"
if [[ "$mode" == --check || "$mode" == --ensure ]]; then
  shift
else
  mode=--ensure
fi

if [[ $# -ne 1 || "$1" != /* ]]; then
  echo "用法: $0 [--check|--ensure] <绝对路径的 ARTEX_SANDBOX_HOST_DIR>" >&2
  exit 2
fi

base_dir=${1%/}
base_dir=${base_dir:-/}
if [[ "$base_dir" == / ]]; then
  echo 'ARTEX_SANDBOX_HOST_DIR 不能是文件系统根目录。' >&2
  exit 2
fi
cert_dir="$base_dir/certs"
secret_dir="$base_dir/secrets"
host_os=$(uname -s)
validation_reason=''

for required in openssl; do
  command -v "$required" >/dev/null 2>&1 || {
    echo "缺少依赖: $required" >&2
    exit 1
  }
done

file_metadata() {
  stat -c '%u:%g:%a' -- "$1" 2>/dev/null || stat -f '%u:%g:%Lp' "$1" 2>/dev/null
}

has_metadata() {
  local path=$1 expected=$2 actual expected_mode actual_mode
  actual=$(file_metadata "$path") || return 1
  if [[ "$host_os" == Darwin ]]; then
    # Docker Desktop maps bind-mounted ownership into the Linux VM; host UID/GID is not authoritative.
    expected_mode=${expected##*:}
    actual_mode=${actual##*:}
    [[ "$actual_mode" == "$expected_mode" ]] && return 0
    return 1
  fi
  [[ "$actual" == "$expected" ]]
}

matches_key() {
  local cert=$1 key=$2 cert_public key_public
  cert_public=$(openssl x509 -in "$cert" -pubkey -noout 2>/dev/null \
    | openssl pkey -pubin -outform DER 2>/dev/null \
    | openssl dgst -sha256 2>/dev/null) || return 1
  key_public=$(openssl pkey -in "$key" -pubout -outform DER 2>/dev/null \
    | openssl dgst -sha256 2>/dev/null) || return 1
  [[ "$cert_public" == "$key_public" ]]
}

valid_materials() {
  local name hostname cert key ca="$cert_dir/internal-ca.crt"
  local ca_key="$cert_dir/internal-ca.key" token alias expected_token
  local server_pairs=("supervisor-server:sandbox-supervisor" "egress-admin-server:sandbox-egress" "policy-server:artex")
  local client_pairs=("control-plane-client:artex-control-plane" "supervisor-egress-client:artex-sandbox-supervisor" "egress-policy-client:artex-sandbox-egress")
  local ca_aliases=(supervisor-ca supervisor-client-ca egress-admin-ca egress-admin-client-ca policy-ca policy-client-ca)

  validation_reason='目录结构'
  [[ -d "$cert_dir" && -d "$secret_dir" && -d "$base_dir/shared" && -d "$base_dir/snapshots" ]] || return 1
  [[ ! -L "$cert_dir" && ! -L "$secret_dir" ]] || return 1
  validation_reason='CA 证书与私钥'
  [[ -s "$ca" && -s "$ca_key" ]] || return 1
  openssl x509 -in "$ca" -noout -checkend 0 >/dev/null 2>&1 || return 1
  openssl verify -CAfile "$ca" -purpose any "$ca" >/dev/null 2>&1 || return 1
  if [[ -r "$ca_key" ]]; then
    matches_key "$ca" "$ca_key" || return 1
  fi
  has_metadata "$ca_key" '0:0:600' || return 1
  has_metadata "$ca" '0:0:644' || return 1

  validation_reason='服务端证书'
  for pair in "${server_pairs[@]}"; do
    name=${pair%%:*}
    hostname=${pair#*:}
    cert="$cert_dir/$name.crt"
    key="$cert_dir/$name.key"
    [[ -s "$cert" && -s "$key" ]] || return 1
    openssl x509 -in "$cert" -noout -checkend 0 >/dev/null 2>&1 || return 1
    openssl verify -purpose sslserver -verify_hostname "$hostname" -CAfile "$ca" "$cert" >/dev/null 2>&1 || return 1
    if [[ -r "$key" ]]; then
      matches_key "$cert" "$key" || return 1
    fi
    has_metadata "$cert" '0:0:644' || return 1
    has_metadata "$key" '0:0:600' || return 1
  done

  validation_reason='客户端证书'
  for pair in "${client_pairs[@]}"; do
    name=${pair%%:*}
    cert="$cert_dir/$name.crt"
    key="$cert_dir/$name.key"
    [[ -s "$cert" && -s "$key" ]] || return 1
    openssl x509 -in "$cert" -noout -checkend 0 >/dev/null 2>&1 || return 1
    openssl verify -purpose sslclient -CAfile "$ca" "$cert" >/dev/null 2>&1 || return 1
    if [[ -r "$key" ]]; then
      matches_key "$cert" "$key" || return 1
    fi
    has_metadata "$cert" '0:0:644' || return 1
    if [[ "$name" == egress-policy-client ]]; then
      has_metadata "$key" '65532:65532:600' || return 1
    else
      has_metadata "$key" '0:0:600' || return 1
    fi
  done

  validation_reason='egress 服务权限'
  has_metadata "$cert_dir/egress-admin-server.key" '65532:65532:600' || return 1
  validation_reason='CA 信任别名'
  for alias in "${ca_aliases[@]}"; do
    [[ -s "$cert_dir/$alias.crt" ]] || return 1
    cmp -s "$ca" "$cert_dir/$alias.crt" || return 1
    has_metadata "$cert_dir/$alias.crt" '0:0:644' || return 1
  done

  validation_reason='egress 令牌格式与权限'
  for token in egress-admin.token policy.token; do
    [[ -s "$secret_dir/$token" ]] || return 1
    if [[ -r "$secret_dir/$token" ]]; then
      expected_token=$(<"$secret_dir/$token")
      [[ "$expected_token" =~ ^[[:xdigit:]]{64}$ ]] || return 1
    fi
    has_metadata "$secret_dir/$token" '0:65532:640' || return 1
  done
}

valid_materials_for_stage() {
  local saved_cert_dir=$cert_dir saved_secret_dir=$secret_dir result=0
  cert_dir=$1
  secret_dir=$2
  valid_materials || result=$?
  cert_dir=$saved_cert_dir
  secret_dir=$saved_secret_dir
  return "$result"
}

if [[ "$mode" == --check ]]; then
  if valid_materials; then
    echo 'Sandbox TLS 与令牌材料有效。'
    exit 0
  fi
  echo "Sandbox TLS 与令牌材料需要初始化或更新（校验项：${validation_reason:-未知}）。"
  exit 1
fi

if [[ $host_os != Linux && $host_os != Darwin ]]; then
  echo "Sandbox 证书目前支持 Linux 或 macOS Docker 主机。" >&2
  exit 1
fi
if [[ $host_os == Linux && $(id -u) != 0 ]]; then
  echo "Linux Sandbox 证书初始化需要管理员权限，以设置非 root egress 的文件所有权。" >&2
  exit 1
fi

if valid_materials; then
  echo "Sandbox TLS 与令牌材料有效: $base_dir"
  exit 0
fi

for path in "$base_dir" "$cert_dir" "$secret_dir"; do
  if [[ -L "$path" ]]; then
    echo "拒绝写入符号链接路径: $path" >&2
    exit 1
  fi
done

umask 077
mkdir -p "$cert_dir" "$secret_dir" "$base_dir/shared" "$base_dir/snapshots"
stage_dir=$(mktemp -d "$base_dir/.sandbox-tls.XXXXXX")
stage_cert_dir="$stage_dir/certs"
stage_secret_dir="$stage_dir/secrets"
backup_dir="$stage_dir/backup"
mkdir -p "$stage_cert_dir" "$stage_secret_dir" "$backup_dir"

cleanup() {
  if [[ -n "${stage_dir:-}" && -d "$stage_dir" ]]; then
    rm -rf "$stage_dir"
  fi
}
trap cleanup EXIT

if ! openssl req -x509 -newkey rsa:3072 -nodes -sha256 -days 365 \
  -subj "/CN=ARTEX Sandbox Internal CA" \
  -addext "basicConstraints=critical,CA:TRUE" \
  -addext "keyUsage=critical,keyCertSign,cRLSign" \
  -keyout "$stage_cert_dir/internal-ca.key" \
  -out "$stage_cert_dir/internal-ca.crt" >/dev/null 2>&1; then
  echo 'Sandbox 内部 CA 生成失败。' >&2
  exit 1
fi

issue_server() {
  local name=$1 dns_name=$2
  if ! openssl req -new -newkey rsa:2048 -nodes -sha256 \
    -subj "/CN=$dns_name" \
    -keyout "$stage_cert_dir/$name.key" \
    -out "$stage_cert_dir/$name.csr" >/dev/null 2>&1; then
    echo "Sandbox 服务端证书请求生成失败: $name" >&2
    return 1
  fi
  printf 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nsubjectAltName=DNS:%s\nextendedKeyUsage=serverAuth\n' "$dns_name" >"$stage_cert_dir/$name.ext"
  if ! openssl x509 -req -sha256 -days 365 \
    -in "$stage_cert_dir/$name.csr" \
    -CA "$stage_cert_dir/internal-ca.crt" -CAkey "$stage_cert_dir/internal-ca.key" -CAcreateserial \
    -extfile "$stage_cert_dir/$name.ext" \
    -out "$stage_cert_dir/$name.crt" >/dev/null 2>&1; then
    echo "Sandbox 服务端证书签发失败: $name" >&2
    return 1
  fi
}

issue_client() {
  local name=$1 common_name=$2
  if ! openssl req -new -newkey rsa:2048 -nodes -sha256 \
    -subj "/CN=$common_name" \
    -keyout "$stage_cert_dir/$name.key" \
    -out "$stage_cert_dir/$name.csr" >/dev/null 2>&1; then
    echo "Sandbox 客户端证书请求生成失败: $name" >&2
    return 1
  fi
  printf 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=clientAuth\n' >"$stage_cert_dir/$name.ext"
  if ! openssl x509 -req -sha256 -days 365 \
    -in "$stage_cert_dir/$name.csr" \
    -CA "$stage_cert_dir/internal-ca.crt" -CAkey "$stage_cert_dir/internal-ca.key" -CAcreateserial \
    -extfile "$stage_cert_dir/$name.ext" \
    -out "$stage_cert_dir/$name.crt" >/dev/null 2>&1; then
    echo "Sandbox 客户端证书签发失败: $name" >&2
    return 1
  fi
}

issue_server supervisor-server sandbox-supervisor
issue_client control-plane-client artex-control-plane
issue_server egress-admin-server sandbox-egress
issue_client supervisor-egress-client artex-sandbox-supervisor
issue_server policy-server artex
issue_client egress-policy-client artex-sandbox-egress

for alias in supervisor-ca supervisor-client-ca egress-admin-ca egress-admin-client-ca policy-ca policy-client-ca; do
  cp "$stage_cert_dir/internal-ca.crt" "$stage_cert_dir/$alias.crt"
done

openssl rand -hex 32 >"$stage_secret_dir/egress-admin.token"
openssl rand -hex 32 >"$stage_secret_dir/policy.token"
rm -f "$stage_cert_dir"/*.csr "$stage_cert_dir"/*.ext "$stage_cert_dir"/*.srl
chmod 0600 "$stage_cert_dir"/*.key "$stage_secret_dir"/*.token
chmod 0644 "$stage_cert_dir"/*.crt
if [[ "$host_os" == Linux ]]; then
  chown 65532:65532 "$stage_cert_dir/egress-admin-server.key" "$stage_cert_dir/egress-policy-client.key"
  chown 0:65532 "$stage_secret_dir/egress-admin.token" "$stage_secret_dir/policy.token"
fi
chmod 0640 "$stage_secret_dir"/*.token

if ! valid_materials_for_stage "$stage_cert_dir" "$stage_secret_dir"; then
  echo '生成的 Sandbox TLS 材料自检失败，保留现有材料。' >&2
  exit 1
fi

had_certs=0
had_secrets=0
installed_certs=0
installed_secrets=0
restore_previous_materials() {
  local restore_failed=0
  if (( installed_certs )) && [[ -e "$cert_dir" ]]; then
    rm -rf "$cert_dir"
  fi
  if (( installed_secrets )) && [[ -e "$secret_dir" ]]; then
    rm -rf "$secret_dir"
  fi
  if (( had_certs )) && [[ -e "$backup_dir/certs" ]] && ! mv "$backup_dir/certs" "$cert_dir"; then
    restore_failed=1
  fi
  if (( had_secrets )) && [[ -e "$backup_dir/secrets" ]] && ! mv "$backup_dir/secrets" "$secret_dir"; then
    restore_failed=1
  fi
  return "$restore_failed"
}

if [[ -e "$cert_dir" ]]; then
  if ! mv "$cert_dir" "$backup_dir/certs"; then
    echo '无法暂存现有 Sandbox 证书目录，未修改部署材料。' >&2
    exit 1
  fi
  had_certs=1
fi
if [[ -e "$secret_dir" ]]; then
  if ! mv "$secret_dir" "$backup_dir/secrets"; then
    if (( had_certs )) && ! mv "$backup_dir/certs" "$cert_dir"; then
      echo "无法恢复旧证书目录，旧材料保留在 $backup_dir。" >&2
      stage_dir=''
      exit 1
    fi
    echo '无法暂存现有 Sandbox 令牌目录，已恢复原证书材料。' >&2
    exit 1
  fi
  had_secrets=1
fi

if ! mv "$stage_cert_dir" "$cert_dir"; then
  if ! restore_previous_materials; then
    echo "Sandbox TLS 更新失败，旧材料备份保留在 $backup_dir。" >&2
    stage_dir=''
    exit 1
  fi
  echo 'Sandbox TLS 证书替换失败，已恢复原有材料。' >&2
  exit 1
fi
installed_certs=1

if ! mv "$stage_secret_dir" "$secret_dir"; then
  if ! restore_previous_materials; then
    echo "Sandbox TLS 更新失败，旧材料备份保留在 $backup_dir。" >&2
    stage_dir=''
    exit 1
  fi
  echo 'Sandbox TLS 令牌替换失败，已恢复原有材料。' >&2
  exit 1
fi
installed_secrets=1

if ! valid_materials; then
  if ! restore_previous_materials; then
    echo "Sandbox TLS 更新后自检失败，旧材料备份保留在 $backup_dir。" >&2
    stage_dir=''
    exit 1
  fi
  echo 'Sandbox TLS 更新后自检失败，已恢复原有材料。' >&2
  exit 1
fi

echo "已初始化或更新 Sandbox TLS 与令牌材料: $base_dir"
echo '部署脚本会自动重建使用这些材料的服务。'
