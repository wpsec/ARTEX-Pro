#!/usr/bin/env bash
set -euo pipefail

if [[ $# -ne 1 || "$1" != /* ]]; then
  echo "用法: $0 <绝对路径的 ARTEX_SANDBOX_HOST_DIR>" >&2
  exit 2
fi

host_os=$(uname -s)
if [[ ( $host_os != Linux && $host_os != Darwin ) || $(id -u) != 0 ]]; then
  echo "请在 Linux Docker 主机或 macOS Docker Desktop 主机上使用 sudo 生成材料，以设置非 root egress 服务的文件权限。" >&2
  exit 1
fi

base_dir=${1%/}
cert_dir="$base_dir/certs"
secret_dir="$base_dir/secrets"
shared_dir="$base_dir/shared"
snapshot_dir="$base_dir/snapshots"

for required in openssl; do
  command -v "$required" >/dev/null 2>&1 || {
    echo "缺少依赖: $required" >&2
    exit 1
  }
done

for path in "$cert_dir" "$secret_dir" "$shared_dir" "$snapshot_dir"; do
  if [[ -e "$path" ]]; then
    echo "拒绝覆盖已有路径: $path" >&2
    exit 1
  fi
done

umask 077
mkdir -p "$cert_dir" "$secret_dir" "$shared_dir" "$snapshot_dir"

cleanup() {
  rm -f "$cert_dir"/*.csr "$cert_dir"/*.ext "$cert_dir"/*.srl
}
trap cleanup EXIT

openssl req -x509 -newkey rsa:3072 -nodes -sha256 -days 365 \
  -subj "/CN=ARTEX Sandbox Internal CA" \
  -addext "basicConstraints=critical,CA:TRUE" \
  -addext "keyUsage=critical,keyCertSign,cRLSign" \
  -keyout "$cert_dir/internal-ca.key" \
  -out "$cert_dir/internal-ca.crt"

issue_server() {
  local name=$1 dns_name=$2
  openssl req -new -newkey rsa:2048 -nodes -sha256 \
    -subj "/CN=$dns_name" \
    -keyout "$cert_dir/$name.key" \
    -out "$cert_dir/$name.csr"
  printf 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nsubjectAltName=DNS:%s\nextendedKeyUsage=serverAuth\n' "$dns_name" >"$cert_dir/$name.ext"
  openssl x509 -req -sha256 -days 365 \
    -in "$cert_dir/$name.csr" \
    -CA "$cert_dir/internal-ca.crt" -CAkey "$cert_dir/internal-ca.key" -CAcreateserial \
    -extfile "$cert_dir/$name.ext" \
    -out "$cert_dir/$name.crt"
}

issue_client() {
  local name=$1 common_name=$2
  openssl req -new -newkey rsa:2048 -nodes -sha256 \
    -subj "/CN=$common_name" \
    -keyout "$cert_dir/$name.key" \
    -out "$cert_dir/$name.csr"
  printf 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=clientAuth\n' >"$cert_dir/$name.ext"
  openssl x509 -req -sha256 -days 365 \
    -in "$cert_dir/$name.csr" \
    -CA "$cert_dir/internal-ca.crt" -CAkey "$cert_dir/internal-ca.key" -CAcreateserial \
    -extfile "$cert_dir/$name.ext" \
    -out "$cert_dir/$name.crt"
}

issue_server supervisor-server sandbox-supervisor
issue_client control-plane-client artex-control-plane
issue_server egress-admin-server sandbox-egress
issue_client supervisor-egress-client artex-sandbox-supervisor
issue_server policy-server artex
issue_client egress-policy-client artex-sandbox-egress

for alias in supervisor-ca supervisor-client-ca egress-admin-ca egress-admin-client-ca policy-ca policy-client-ca; do
  cp "$cert_dir/internal-ca.crt" "$cert_dir/$alias.crt"
done

openssl rand -hex 32 >"$secret_dir/egress-admin.token"
openssl rand -hex 32 >"$secret_dir/policy.token"
chmod 0600 "$cert_dir"/*.key "$secret_dir"/*.token
chmod 0644 "$cert_dir"/*.crt
# Individual bind mounts retain host ownership; the egress process runs as 65532.
chown 65532:65532 "$cert_dir/egress-admin-server.key" "$cert_dir/egress-policy-client.key"
# Shared tokens must remain readable by UID 0 after the Supervisor drops DAC capabilities.
chown 0:65532 "$secret_dir/egress-admin.token" "$secret_dir/policy.token"
chmod 0640 "$secret_dir/egress-admin.token" "$secret_dir/policy.token"

echo "已生成 Sandbox TLS 与令牌材料: $base_dir"
echo "请保护该目录；不要提交证书私钥或令牌。"
