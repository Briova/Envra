#!/usr/bin/env bash
set -euo pipefail

# Install from a reviewed checkout. Build as an unprivileged user first.
#   cargo build --release --locked -p envra-server
#   sudo bash scripts/install.sh --binary ./target/release/envra-server --domain chat.company.com

LOCAL_BIN=""
EXPECTED_SHA256="${ENVRA_BINARY_SHA256:-}"
BIND_PORT="${ENVRA_PORT:-8080}"
DATA_DIR="${ENVRA_DATA_DIR:-/var/lib/envra}"
DOMAIN=""
SKIP_CADDY="0"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --domain|--port|--data-dir|--binary|--binary-url|--sha256)
      [[ -n "${2:-}" && "$2" != --* ]] || { echo "Expected a value for $1." >&2; exit 2; }
      ;;
  esac
  case "$1" in
    --domain)
      DOMAIN="${2:-}"
      shift 2
      ;;
    --port)
      BIND_PORT="${2:-8080}"
      shift 2
      ;;
    --data-dir)
      DATA_DIR="${2:-/var/lib/envra}"
      shift 2
      ;;
    --no-caddy)
      SKIP_CADDY="1"
      shift
      ;;
    --binary)
      LOCAL_BIN="${2:-}"
      shift 2
      ;;
    --sha256)
      EXPECTED_SHA256="${2:-}"
      shift 2
      ;;
    --binary-url)
      ENVRA_BINARY_URL="${2:-}"
      shift 2
      ;;
    -h|--help)
      echo "Envra Self-Hosted Installer"
      echo "  --domain <host>      Configure automatic HTTPS reverse proxy via Caddy"
      echo "  --port <port>        Internal/HTTP port (default: 8080)"
      echo "  --data-dir <dir>     SQLite data directory (default: /var/lib/envra)"
      echo "  --binary <file>      Install a trusted, locally built envra-server binary"
      echo "  --binary-url <url>   Download over HTTPS (requires --sha256)"
      echo "  --sha256 <digest>    Expected binary hash from an independent trusted source"
      echo "  --no-caddy           Skip automatic Caddy HTTPS setup"
      exit 0
      ;;
    *)
      echo "Unknown option: $1" >&2
      exit 1
      ;;
  esac
done

if [[ -n "$LOCAL_BIN" && -n "${ENVRA_BINARY_URL:-}" ]]; then
  echo "Choose either --binary or --binary-url." >&2
  exit 1
fi
if [[ -n "$LOCAL_BIN" ]]; then
  if [[ ! -f "$LOCAL_BIN" || ! -x "$LOCAL_BIN" ]]; then
    echo "The --binary path must be an executable file." >&2
    exit 1
  fi
elif [[ "${ENVRA_BINARY_URL:-}" != https://* || ! "$EXPECTED_SHA256" =~ ^[0-9a-fA-F]{64}$ ]]; then
  echo "Provide --binary <local-file>, or --binary-url <https-url> and --sha256 <trusted-digest>." >&2
  exit 1
fi
if [[ ! "$BIND_PORT" =~ ^[1-9][0-9]{0,4}$ ]] || (( BIND_PORT > 65535 )); then
  echo "Invalid --port value." >&2
  exit 1
fi
if [[ ! "$DATA_DIR" =~ ^/[A-Za-z0-9._/-]+$ || "$DATA_DIR" == *"/.."* || "$DATA_DIR" == */. || "$DATA_DIR" == *"//"* ]]; then
  echo "Use a dedicated absolute --data-dir without spaces or parent references." >&2
  exit 1
fi
if [[ -n "$DOMAIN" ]] && { (( ${#DOMAIN} > 253 )) ||
    [[ ! "$DOMAIN" =~ ^([A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$ ]]; }; then
  echo "Use a DNS hostname for --domain." >&2
  exit 1
fi
if [[ "$(uname -s)" != "Linux" ]]; then
  echo "Error: scripts/install.sh is for Linux VPS hosts (systemd)." >&2
  exit 1
fi
if [[ "$(id -u)" -ne 0 ]]; then
  echo "Run sudo bash scripts/install.sh --binary <local-file>." >&2
  exit 1
fi

die() { echo "Error: $*" >&2; exit 1; }
command -v curl >/dev/null || die "Install curl before running this script."
[[ -d /run/systemd/system ]] || die "This installer needs a running systemd host."
BIND_ADDR="127.0.0.1:${BIND_PORT}"
PUBLIC_URL="http://localhost:${BIND_PORT}"
if [[ -n "$DOMAIN" ]]; then PUBLIC_URL="https://${DOMAIN}"; fi
CONFIG=/etc/envra/envra.env
# Treat the file as data. Never source settings as root, or silently change
# the unit's writable directory while the server is still using the old one.
[[ ! -L /etc/envra && ! -L "$CONFIG" ]] || die "Refusing a symlinked configuration."
if [[ -e "$CONFIG" ]]; then
  check_setting() {
    [[ "$(grep "^$1=" "$CONFIG" || true)" == "$1=$2" ]] ||
      die "Existing $1 differs in $CONFIG. Reuse the original options or migrate the configuration first."
  }
  check_setting ENVRA_MODE self_hosted
  check_setting ENVRA_DATA_DIR "$DATA_DIR"
  check_setting ENVRA_BIND "$BIND_ADDR"
  check_setting ENVRA_PUBLIC_URL "$PUBLIC_URL"
fi
[[ "$(realpath -m -- "$DATA_DIR")" == "$DATA_DIR" && ! -L "$DATA_DIR" ]] ||
  die "Use a canonical data path without symlinks."
# A privileged installer must never take ownership of an existing unrelated
# directory, or follow a writable parent into another part of the host.
parent="$(dirname "$DATA_DIR")"
while true; do
  if [[ -e "$parent" ]]; then
    [[ "$(stat -c %u "$parent")" == 0 ]] && (( (8#$(stat -c %a "$parent") & 0022) == 0 )) ||
      die "Data directory parents must be root-owned and not writable by group or others."
  fi
  [[ "$parent" != / ]] || break
  parent="$(dirname "$parent")"
done
if [[ -e "$DATA_DIR" ]]; then
  [[ -d "$DATA_DIR" && "$(stat -c %U "$DATA_DIR")" == envra ]] ||
    die "Choose a new data directory or an existing directory owned by envra."
fi

echo "[1/5] Staging envra-server..."
STAGE_DIR="$(mktemp -d)"
trap 'rm -f "$STAGE_DIR/envra-server"; rmdir "$STAGE_DIR"' EXIT
if [[ -n "$LOCAL_BIN" ]]; then
  cp -- "$LOCAL_BIN" "$STAGE_DIR/envra-server"
else
  curl --proto '=https' --proto-redir '=https' -fsSL "$ENVRA_BINARY_URL" -o "$STAGE_DIR/envra-server"
fi
if [[ ! -s "$STAGE_DIR/envra-server" ]]; then
  echo "Refusing to install an empty file." >&2
  exit 1
fi
if [[ -n "$EXPECTED_SHA256" ]]; then
  if [[ ! "$EXPECTED_SHA256" =~ ^[0-9a-fA-F]{64}$ ]] ||
     ! printf '%s  envra-server\n' "$EXPECTED_SHA256" | (cd "$STAGE_DIR" && sha256sum --check --strict -); then
    echo "Binary verification failed. Nothing was installed." >&2
    exit 1
  fi
fi

echo "[2/5] Installing the service account and binary..."
if ! id -u envra >/dev/null 2>&1; then
  useradd --system --user-group --home-dir "$DATA_DIR" --shell /usr/sbin/nologin envra
fi
[[ "$(id -u envra)" != 0 && "$(id -gn envra)" == envra ]] ||
  die "Expected a dedicated non-root envra account with primary group envra."
install -d -o envra -g envra -m 0750 "$DATA_DIR"
# Preserve optional signed in-place updates. Perform all writes within the
# service-owned tree as the service user, including on repeat installations.
INSTALL_BIN="${DATA_DIR}/bin/envra-server"
runuser -u envra -- bash -eu -c '
  cd "$1"
  [[ ! -L bin ]] || exit 1
  mkdir -p -m 0750 bin
  staged="$(mktemp bin/.envra-server.XXXXXXXX)"
  cat > "$staged"
  chmod 0755 "$staged"
  mv -fT -- "$staged" bin/envra-server
' bash "$DATA_DIR" < "$STAGE_DIR/envra-server"
ln -sfnT "$INSTALL_BIN" /usr/local/bin/envra-server

echo "[3/5] Writing /etc/envra/envra.env and systemd unit..."
install -d -o root -g root -m 0755 /etc/envra
if [[ ! -f "$CONFIG" ]]; then
  install -m 0600 /dev/null "$CONFIG"
  cat >/etc/envra/envra.env <<EOF
ENVRA_MODE=self_hosted
ENVRA_BIND=${BIND_ADDR}
ENVRA_DATA_DIR=${DATA_DIR}
ENVRA_PUBLIC_URL=${PUBLIC_URL}
RUST_LOG=info
EOF
fi
chown root:root "$CONFIG"
chmod 0600 "$CONFIG"

cat >/etc/systemd/system/envra-server.service <<EOF
[Unit]
Description=Envra Relay and self-hosted admin console
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=envra
Group=envra
EnvironmentFile=/etc/envra/envra.env
ExecStart=${INSTALL_BIN}
Restart=always
RestartSec=1
LimitNOFILE=65535
UMask=0077
NoNewPrivileges=true
ProtectSystem=strict
ReadWritePaths=${DATA_DIR}

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable envra-server
systemctl restart envra-server

if [[ -n "$DOMAIN" && "$SKIP_CADDY" != "1" ]]; then
  echo "[4/5] Configuring Caddy automatic HTTPS for ${DOMAIN}..."
  HAD_CADDY_CONFIG="0"
  if [[ -s /etc/caddy/Caddyfile ]]; then HAD_CADDY_CONFIG="1"; fi
  if ! command -v caddy >/dev/null 2>&1; then
    if command -v apt-get >/dev/null 2>&1; then
      apt-get update -qq && apt-get install -y -qq caddy
    elif command -v dnf >/dev/null 2>&1; then
      dnf install -y -q 'dnf-command(copr)' && dnf copr enable -y @caddy/caddy && dnf install -y -q caddy
    elif command -v yum >/dev/null 2>&1; then
      yum install -y -q yum-plugin-copr && yum copr enable -y @caddy/caddy && yum install -y -q caddy
    else
      echo "Warning: caddy not found and package manager unsupported. Please reverse proxy ${DOMAIN} -> 127.0.0.1:${BIND_PORT}."
    fi
  fi
  if [[ -s /etc/caddy/Caddyfile && "$HAD_CADDY_CONFIG" == "1" ]]; then
    echo "Keeping your existing /etc/caddy/Caddyfile. Configure ${DOMAIN} to proxy to 127.0.0.1:${BIND_PORT}." >&2
  elif command -v caddy >/dev/null 2>&1; then
    cat >/etc/caddy/Caddyfile <<EOF
${DOMAIN} {
    encode zstd gzip
    request_body {
        max_size 134217728
    }
    reverse_proxy 127.0.0.1:${BIND_PORT} {
        flush_interval -1
        header_up X-Real-IP {remote_host}
        header_up -CF-Connecting-IP
    }
}
EOF
    caddy validate --config /etc/caddy/Caddyfile
    systemctl enable --now caddy
    systemctl reload caddy || systemctl restart caddy
  fi
else
  echo "[4/5] Skipping Caddy setup."
fi

echo "[5/5] Waiting for Envra server to pass /health on port ${BIND_PORT}..."
HEALTH_OK="0"
for _ in $(seq 1 20); do
  if systemctl is-active --quiet envra-server &&
      curl --noproxy '*' -fsS --max-time 2 "http://${BIND_ADDR}/health" 2>/dev/null |
        grep -Eq '"service"[[:space:]]*:[[:space:]]*"envra-server"'; then
    HEALTH_OK="1"
    break
  fi
  sleep 0.5
done
if [[ "$HEALTH_OK" != "1" ]]; then
  echo "Error: /health did not respond within 10s. Check: journalctl -u envra-server -n 50 --no-pager" >&2
  exit 1
fi
echo "Relay is healthy at http://${BIND_ADDR}/health"
if [[ -n "$DOMAIN" ]]; then
  echo "Check HTTPS and WebSocket forwarding before sharing ${PUBLIC_URL} with clients."
else
  echo "Loopback only. Configure HTTPS before inviting remote clients."
fi
echo "Admin console: ${PUBLIC_URL}/admin"
echo "Read the initial setup token privately: sudo journalctl -u envra-server -n 50 --no-pager"
