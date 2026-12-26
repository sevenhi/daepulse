#!/bin/sh
# DaePulse universal one-click installer for Linux (systemd) and OpenWrt (procd: 24 opkg / 25 apk).
# Strictly POSIX sh (compatible with BusyBox ash and dash).
#
# Options:
#   --all-in-one        Install dae + geodata if missing, then DaePulse (default)
#   --panel-only        Install DaePulse only (keep existing dae / geodata untouched)
#   --binary PATH       Install DaePulse from a local prebuilt binary
#   --addr ADDR         Listen address (default: 0.0.0.0:8765)
#   --mirror MODE       GitHub download route: auto | direct | <prefix-url> (default: auto)
#   --readonly          Initialize config with studio.deploy_mode: "readonly"
#   --repo OWNER/REPO   GitHub repository (default: sevenhi/daepulse)
#   --uninstall         Stop, disable, and remove DaePulse binary/service (preserves config & data)
#   -h, --help          Show this help message
set -eu

MODE="all-in-one"
LOCAL_BIN=""
ADDR="0.0.0.0:8765"
MIRROR="${DAEPULSE_MIRROR:-auto}"
READONLY=0
UNINSTALL=0
REPO="${DAEPULSE_REPO:-sevenhi/daepulse}"

CONF_DIR="/etc/daepulse"
CONF_FILE="/etc/daepulse/config.yaml"
INSTALL_BIN="/usr/local/bin/daepulse"
DATA_DIR="/var/lib/daepulse"
BATCH_SIZE=20
IS_OPENWRT=0

while [ $# -gt 0 ]; do
  case "$1" in
    --all-in-one) MODE="all-in-one" ;;
    --panel-only) MODE="panel-only" ;;
    --binary)
      [ $# -ge 2 ] || { echo "[daepulse] --binary requires a path" >&2; exit 1; }
      shift
      LOCAL_BIN="$1"
      ;;
    --addr)
      [ $# -ge 2 ] || { echo "[daepulse] --addr requires host:port" >&2; exit 1; }
      shift
      ADDR="$1"
      ;;
    --mirror)
      [ $# -ge 2 ] || { echo "[daepulse] --mirror requires auto, direct, or a URL prefix" >&2; exit 1; }
      shift
      MIRROR="$1"
      ;;
    --readonly) READONLY=1 ;;
    --repo)
      [ $# -ge 2 ] || { echo "[daepulse] --repo requires OWNER/REPO" >&2; exit 1; }
      shift
      REPO="$1"
      ;;
    --uninstall) UNINSTALL=1 ;;
    -h|--help)
      sed -n '2,14p' "$0" | sed 's/^# \{0,1\}//'
      exit 0
      ;;
    *) echo "[daepulse] Unknown option: $1" >&2; exit 1 ;;
  esac
  shift
done

[ "$(id -u)" -eq 0 ] || { echo "[daepulse] Please run as root (sudo sh install.sh)." >&2; exit 1; }

if [ -f /etc/openwrt_release ]; then
  IS_OPENWRT=1
  INSTALL_BIN="/usr/bin/daepulse"
  DATA_DIR="/etc/daepulse/data"
  BATCH_SIZE=10
fi

uninstall_daepulse() {
  echo "[daepulse] Uninstalling DaePulse service and binary..."
  if [ "$IS_OPENWRT" -eq 1 ]; then
    if [ -x /etc/init.d/daepulse ]; then
      /etc/init.d/daepulse stop >/dev/null 2>&1 || true
      /etc/init.d/daepulse disable >/dev/null 2>&1 || true
      rm -f /etc/init.d/daepulse
    fi
  else
    if command -v systemctl >/dev/null 2>&1; then
      systemctl stop daepulse.service >/dev/null 2>&1 || true
      systemctl disable daepulse.service >/dev/null 2>&1 || true
      rm -f /etc/systemd/system/daepulse.service
      systemctl daemon-reload >/dev/null 2>&1 || true
    fi
  fi
  rm -f "$INSTALL_BIN"
  echo "[daepulse] Removed $INSTALL_BIN and service unit."
  echo "[daepulse] Preserved config ($CONF_FILE), data ($DATA_DIR), and /etc/dae/."
  exit 0
}

if [ "$UNINSTALL" -eq 1 ]; then
  uninstall_daepulse
fi

UNAME_M="$(uname -m)"
case "$UNAME_M" in
  x86_64|amd64) ARCH="amd64" ;;
  aarch64|arm64) ARCH="arm64" ;;
  *) echo "[daepulse] Unsupported architecture: $UNAME_M" >&2; exit 1 ;;
esac

fetch_url() {
  url="$1"
  out="$2"
  timeout="${3:-60}"
  if command -v curl >/dev/null 2>&1; then
    curl -fsSL --connect-timeout 6 --max-time "$timeout" "$url" -o "$out"
  elif command -v wget >/dev/null 2>&1; then
    wget -q -T "$timeout" -O "$out" "$url"
  else
    echo "[daepulse] Neither curl nor wget found." >&2
    return 1
  fi
}

probe_url() {
  url="$1"
  if command -v curl >/dev/null 2>&1; then
    curl -fsSI --connect-timeout 4 --max-time 6 "$url" >/dev/null 2>&1
  elif command -v wget >/dev/null 2>&1; then
    wget -q --spider -T 5 "$url" >/dev/null 2>&1
  else
    return 1
  fi
}

GH_PREFIX=""
GH_FALLBACKS=""

normalize_prefix() {
  p="$1"
  case "$p" in
    ""|direct) printf '' ;;
    */) printf '%s' "$p" ;;
    *) printf '%s/' "$p" ;;
  esac
}

pick_github_mirror() {
  if [ "$MIRROR" = "direct" ]; then
    GH_PREFIX=""
    GH_FALLBACKS=""
    echo "[daepulse] GitHub route: direct"
    return 0
  fi
  if [ "$MIRROR" != "auto" ]; then
    GH_PREFIX="$(normalize_prefix "$MIRROR")"
    GH_FALLBACKS=""
    echo "[daepulse] GitHub route: custom mirror (${GH_PREFIX})"
    return 0
  fi

  test_direct="https://github.com/${REPO}"
  if probe_url "$test_direct"; then
    GH_PREFIX=""
    GH_FALLBACKS="https://gh-proxy.com/ https://ghfast.top/"
    echo "[daepulse] GitHub route: direct (reachable)"
    return 0
  fi

  for cand in "https://gh-proxy.com/" "https://ghfast.top/"; do
    if probe_url "${cand}https://raw.githubusercontent.com/${REPO}/main/README.md"; then
      GH_PREFIX="$cand"
      case "$cand" in
        "https://gh-proxy.com/") GH_FALLBACKS="https://ghfast.top/ direct" ;;
        *) GH_FALLBACKS="https://gh-proxy.com/ direct" ;;
      esac
      echo "[daepulse] GitHub route: auto-selected mirror ${GH_PREFIX}"
      return 0
    fi
  done

  GH_PREFIX=""
  GH_FALLBACKS="https://gh-proxy.com/ https://ghfast.top/"
  echo "[daepulse] Warning: GitHub probe inconclusive; will try direct then mirrors."
}

download_gh() {
  gh_url="$1"
  out="$2"
  timeout="${3:-90}"

  if fetch_url "${GH_PREFIX}${gh_url}" "$out" "$timeout"; then
    return 0
  fi
  for fb in $GH_FALLBACKS; do
    if [ "$fb" = "direct" ]; then
      prefix=""
      label="direct"
    else
      prefix="$(normalize_prefix "$fb")"
      label="$prefix"
    fi
    echo "[daepulse] Retrying download via ${label}..."
    if fetch_url "${prefix}${gh_url}" "$out" "$timeout"; then
      return 0
    fi
  done
  return 1
}

verify_sha256_file() {
  file="$1"
  sumfile="$2"
  match_name="${3:-}"
  if ! command -v sha256sum >/dev/null 2>&1; then
    echo "[daepulse] Warning: sha256sum not found, skipping checksum verification."
    return 0
  fi
  if [ -n "$match_name" ]; then
    expected="$(awk -v n="$match_name" '$2 == n || $2 == ("*" n) {print tolower($1); exit}' "$sumfile")"
  else
    expected="$(awk 'NF >= 1 && length($1) == 64 {print tolower($1); exit}' "$sumfile")"
  fi
  if [ -z "$expected" ]; then
    echo "[daepulse] Could not parse expected SHA-256 checksum." >&2
    return 1
  fi
  actual="$(sha256sum "$file" | awk '{print tolower($1)}')"
  if [ "$actual" != "$expected" ]; then
    echo "[daepulse] SHA-256 mismatch for $file (expected $expected, got $actual)" >&2
    return 1
  fi
  return 0
}

find_geo_file() {
  name="$1"
  for p in "/usr/share/dae/${name}" "/usr/share/v2ray/${name}" "/etc/dae/${name}"; do
    if [ -s "$p" ]; then
      return 0
    fi
  done
  return 1
}

ensure_geodata() {
  mkdir -p /usr/share/dae
  base="https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download"
  tmp_dir="$(mktemp -d)"
  for f in geoip.dat geosite.dat; do
    if find_geo_file "$f"; then
      echo "[daepulse] Found existing ${f}"
      continue
    fi
    echo "[daepulse] Downloading ${f}..."
    if download_gh "${base}/${f}.sha256sum" "${tmp_dir}/${f}.sha256sum" 30 && \
       download_gh "${base}/${f}" "${tmp_dir}/${f}" 120 && \
       verify_sha256_file "${tmp_dir}/${f}" "${tmp_dir}/${f}.sha256sum"; then
      install -m 644 "${tmp_dir}/${f}" "/usr/share/dae/${f}" 2>/dev/null || {
        cp "${tmp_dir}/${f}" "/usr/share/dae/${f}"
        chmod 644 "/usr/share/dae/${f}"
      }
      echo "[daepulse] Installed /usr/share/dae/${f}"
    else
      echo "[daepulse] Warning: failed to fetch/verify ${f}; you can update it later inside DaePulse."
    fi
  done
  rm -rf "$tmp_dir"
}

write_minimal_dae_config_if_absent() {
  if [ -f /etc/dae/config.dae ]; then
    echo "[daepulse] Keeping existing /etc/dae/config.dae untouched."
    return 0
  fi
  mkdir -p /etc/dae
  umask 077
  cat > /etc/dae/config.dae <<'EOF'
global {
    wan_interface: auto
    log_level: info
    allow_insecure: false
    auto_config_kernel_parameter: true
}

api {
    enabled: true
    listen: '127.0.0.1:9527'
    allow_anonymous_loopback: true
}

node {
}

group {
    proxy {
        policy: min_moving_avg
    }
}

dns {
    upstream {
        localdns: 'udp://127.0.0.1:53'
    }
    routing {
        request {
            fallback: localdns
        }
    }
}

routing {
    fallback: direct
}
EOF
  chmod 600 /etc/dae/config.dae
  echo "[daepulse] Wrote minimal /etc/dae/config.dae with native API enabled on 127.0.0.1:9527"
}

install_dae_if_missing() {
  if command -v dae >/dev/null 2>&1; then
    echo "[daepulse] Found existing dae: $(command -v dae)"
    return 0
  fi
  echo "[daepulse] dae not found. Installing dae..."
  if [ "$IS_OPENWRT" -eq 1 ]; then
    if command -v apk >/dev/null 2>&1; then
      apk update && apk add dae || echo "[daepulse] Warning: apk could not install dae; install dae from your OpenWrt feed."
    elif command -v opkg >/dev/null 2>&1; then
      opkg update && opkg install dae || echo "[daepulse] Warning: opkg could not install dae; install dae from your OpenWrt feed."
    fi
  else
    if [ ! -e /sys/kernel/btf/vmlinux ]; then
      echo "[daepulse] Warning: /sys/kernel/btf/vmlinux not found; dae eBPF may require a newer kernel."
    fi
    tmp_inst="$(mktemp)"
    if download_gh "https://github.com/daeuniverse/dae-installer/raw/main/installer.sh" "$tmp_inst" 60; then
      sh "$tmp_inst" install || echo "[daepulse] Warning: dae-installer exited non-zero; verify dae installation."
    else
      echo "[daepulse] Warning: could not download dae-installer; install dae manually."
    fi
    rm -f "$tmp_inst"
  fi
  write_minimal_dae_config_if_absent
}

install_daepulse_bin() {
  mkdir -p "$(dirname "$INSTALL_BIN")" "$CONF_DIR" "$DATA_DIR"
  chmod 700 "$CONF_DIR" "$DATA_DIR"
  tmp_bin="$(mktemp)"
  if [ -n "$LOCAL_BIN" ]; then
    [ -f "$LOCAL_BIN" ] || { echo "[daepulse] Local binary not found: $LOCAL_BIN" >&2; rm -f "$tmp_bin"; exit 1; }
    cp "$LOCAL_BIN" "$tmp_bin"
  else
    base_url="https://github.com/${REPO}/releases/latest/download"
    bin_name="daepulse-linux-${ARCH}"
    tmp_sum="$(mktemp)"
    echo "[daepulse] Downloading ${bin_name}..."
    if ! download_gh "${base_url}/${bin_name}" "$tmp_bin" 180; then
      echo "[daepulse] Failed to download ${bin_name}" >&2
      rm -f "$tmp_bin" "$tmp_sum"
      exit 1
    fi
    if download_gh "${base_url}/SHA256SUMS" "$tmp_sum" 30; then
      verify_sha256_file "$tmp_bin" "$tmp_sum" "$bin_name" || { rm -f "$tmp_bin" "$tmp_sum"; exit 1; }
      echo "[daepulse] SHA-256 verified for ${bin_name}"
    else
      echo "[daepulse] Warning: could not download SHA256SUMS; skipping checksum verification."
    fi
    rm -f "$tmp_sum"
  fi
  chmod 755 "$tmp_bin"
  mv -f "$tmp_bin" "$INSTALL_BIN"
}

write_default_config_if_absent() {
  if [ -f "$CONF_FILE" ]; then
    echo "[daepulse] Keeping existing ${CONF_FILE} untouched."
    return 0
  fi
  LISTEN_HOST="${ADDR%:*}"
  LISTEN_PORT="${ADDR##*:}"
  if [ "$LISTEN_HOST" = "$ADDR" ] || [ -z "$LISTEN_HOST" ]; then
    LISTEN_HOST="0.0.0.0"
  fi
  case "$LISTEN_PORT" in
    ''|*[!0-9]*) LISTEN_PORT="8765" ;;
  esac

  DEPLOY_MODE="local"
  ROUTING_CHANGES="true"
  if [ "$READONLY" -eq 1 ]; then
    DEPLOY_MODE="readonly"
    ROUTING_CHANGES="false"
  fi

  mkdir -p "$CONF_DIR"
  umask 077
  cat > "$CONF_FILE" <<EOF
server:
  host: "${LISTEN_HOST}"
  port: ${LISTEN_PORT}
  cors_origins: []

dae:
  api_url: "http://127.0.0.1:9527/api/v1"
  api_secret: ""
  host_header: ""
  timeout_seconds: 6.0
  node_cache_ttl_seconds: 60

auth:
  viewer_token: ""
  admin_token: ""

devices:
  aliases: {}
  dhcp_cmd: []
  dhcp_cache_ttl_seconds: 60

telemetry:
  enabled: false

quality:
  enabled: false
  core_type: "mihomo"
  bypass_dscp: 4
  batch_size: ${BATCH_SIZE}

storage:
  data_dir: "${DATA_DIR}"

studio:
  deploy_mode: "${DEPLOY_MODE}"
  config_path: "/etc/dae/config.dae"
  routing_changes: ${ROUTING_CHANGES}
EOF
  chmod 600 "$CONF_FILE"
  echo "[daepulse] Wrote default config ${CONF_FILE} (deploy_mode=${DEPLOY_MODE}, batch_size=${BATCH_SIZE})"
}

setup_service() {
  if [ "$IS_OPENWRT" -eq 1 ]; then
    cat > /etc/init.d/daepulse <<EOF
#!/bin/sh /etc/rc.common

USE_PROCD=1
START=96
STOP=10

PROG=${INSTALL_BIN}
CONF=${CONF_FILE}
DATA_DIR=${DATA_DIR}

start_service() {
	mkdir -p /etc/daepulse "\$DATA_DIR"
	chmod 700 /etc/daepulse "\$DATA_DIR" 2>/dev/null || true

	procd_open_instance daepulse
	procd_set_param command "\$PROG" -config "\$CONF"
	procd_set_param respawn 3600 5 5
	procd_set_param oom_adj 100
	procd_set_param stdout 1
	procd_set_param stderr 1
	procd_set_param file "\$CONF"
	procd_close_instance
}

service_triggers() {
	procd_add_reload_trigger "daepulse"
}
EOF
    chmod 755 /etc/init.d/daepulse
    /etc/init.d/daepulse enable >/dev/null 2>&1 || true
    /etc/init.d/daepulse restart
  else
    cat > /etc/systemd/system/daepulse.service <<EOF
[Unit]
Description=DaePulse web control plane for dae
After=network-online.target dae.service
Wants=network-online.target

[Service]
Type=simple
ExecStart=${INSTALL_BIN} -config ${CONF_FILE}
Restart=on-failure
RestartSec=5
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target
EOF
    systemctl daemon-reload
    systemctl enable --now daepulse.service
  fi
}

if [ -z "$LOCAL_BIN" ] || [ "$MODE" = "all-in-one" ]; then
  pick_github_mirror
fi

if [ "$MODE" = "all-in-one" ]; then
  install_dae_if_missing
  ensure_geodata
fi

install_daepulse_bin
write_default_config_if_absent
setup_service

PORT="${ADDR##*:}"
case "$PORT" in
  ''|*[!0-9]*) PORT="8765" ;;
esac
LAN_IP="$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="src") print $(i+1)}' | head -n 1 || true)"
echo ""
echo "[daepulse] Installed successfully!"
echo "  Open in browser: http://${LAN_IP:-<your-device-ip>}:${PORT}"
echo "  Config file:     ${CONF_FILE}"
echo "  Data directory:  ${DATA_DIR}"
echo "  First visit launches the Setup Wizard to configure password or LAN-open mode."
