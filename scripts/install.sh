#!/bin/sh
# DaePulse one-click installer for Linux (systemd) and OpenWrt (procd).
# Supports:
#   --all-in-one  Install dae (+ geodata) if missing, plus DaePulse (default)
#   --panel-only  Install DaePulse only (ideal for sidecar hosts managing a router)
#   --binary PATH Install DaePulse from a local prebuilt binary
#   --addr ADDR   Listen address (default: 0.0.0.0:8765)
#   --repo OWNER/REPO  GitHub repo for releases (default: sevenhi/daepulse)
set -eu

MODE="all-in-one"
LOCAL_BIN=""
ADDR="0.0.0.0:8765"
REPO="${DAEPULSE_REPO:-sevenhi/daepulse}"
INSTALL_BIN="/usr/local/bin/daepulse"
DATA_DIR="/var/lib/daepulse"

while [ $# -gt 0 ]; do
  case "$1" in
    --all-in-one) MODE="all-in-one" ;;
    --panel-only) MODE="panel-only" ;;
    --binary) shift; LOCAL_BIN="$1" ;;
    --addr) shift; ADDR="$1" ;;
    --repo) shift; REPO="$1" ;;
    -h|--help)
      echo "Usage: $0 [--all-in-one|--panel-only] [--binary /path/to/daepulse] [--addr 0.0.0.0:8765]"
      exit 0
      ;;
    *) echo "Unknown option: $1" >&2; exit 1 ;;
  esac
  shift
done

[ "$(id -u)" -eq 0 ] || { echo "Please run as root (sudo sh install.sh)." >&2; exit 1; }

UNAME_M="$(uname -m)"
case "$UNAME_M" in
  x86_64|amd64) ARCH="amd64" ;;
  aarch64|arm64) ARCH="arm64" ;;
  *) echo "Unsupported architecture: $UNAME_M" >&2; exit 1 ;;
esac

IS_OPENWRT=0
if [ -f /etc/openwrt_release ]; then
  IS_OPENWRT=1
  INSTALL_BIN="/usr/bin/daepulse"
  DATA_DIR="/etc/daepulse"
fi

download() {
  url="$1"
  out="$2"
  if command -v curl >/dev/null 2>&1; then
    curl -fsSL "$url" -o "$out"
  elif command -v wget >/dev/null 2>&1; then
    wget -qO "$out" "$url"
  else
    echo "Neither curl nor wget found." >&2
    exit 1
  fi
}

install_dae_if_missing() {
  if command -v dae >/dev/null 2>&1; then
    echo "[daepulse] Found existing dae: $(command -v dae)"
    return 0
  fi
  echo "[daepulse] dae not found. Installing dae..."
  if [ "$IS_OPENWRT" -eq 1 ]; then
    if command -v apk >/dev/null 2>&1; then
      apk update && apk add dae || echo "[daepulse] Warning: apk could not install dae automatically; install dae from your OpenWrt feed."
    elif command -v opkg >/dev/null 2>&1; then
      opkg update && opkg install dae || echo "[daepulse] Warning: opkg could not install dae automatically; install dae from your OpenWrt feed."
    fi
  else
    if [ ! -e /sys/kernel/btf/vmlinux ]; then
      echo "[daepulse] Warning: /sys/kernel/btf/vmlinux not found; dae eBPF may require a newer kernel."
    fi
    tmp_inst="$(mktemp)"
    download "https://github.com/daeuniverse/dae-installer/raw/main/installer.sh" "$tmp_inst"
    sh "$tmp_inst" install
    rm -f "$tmp_inst"
  fi

  if [ ! -f /etc/dae/config.dae ]; then
    mkdir -p /etc/dae
    umask 077
    cat > /etc/dae/config.dae <<'EOF'
global {
  log_level: info
  allow_insecure: false
  auto_config_kernel_parameter: true
}

api {
  enabled: true
  listen: '127.0.0.1:9527'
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
    echo "[daepulse] Wrote minimal /etc/dae/config.dae with native API enabled on 127.0.0.1:9527"
  else
    echo "[daepulse] Keeping existing /etc/dae/config.dae untouched."
  fi
}

install_daepulse_bin() {
  mkdir -p "$(dirname "$INSTALL_BIN")" "$DATA_DIR"
  chmod 700 "$DATA_DIR"
  if [ -n "$LOCAL_BIN" ]; then
    cp "$LOCAL_BIN" "$INSTALL_BIN"
  else
    url="https://github.com/${REPO}/releases/latest/download/daepulse-linux-${ARCH}"
    echo "[daepulse] Downloading $url"
    tmp_bin="$(mktemp)"
    download "$url" "$tmp_bin"
    mv "$tmp_bin" "$INSTALL_BIN"
  fi
  chmod 755 "$INSTALL_BIN"
}

setup_service() {
  if [ "$IS_OPENWRT" -eq 1 ]; then
    cat > /etc/init.d/daepulse <<EOF
#!/bin/sh /etc/rc.common
USE_PROCD=1
START=95
STOP=10

start_service() {
  mkdir -p "$DATA_DIR"
  procd_open_instance
  procd_set_param command "$INSTALL_BIN" -addr "$ADDR" -data-dir "$DATA_DIR"
  procd_set_param respawn
  procd_set_param stdout 1
  procd_set_param stderr 1
  procd_close_instance
}
EOF
    chmod 755 /etc/init.d/daepulse
    /etc/init.d/daepulse enable
    /etc/init.d/daepulse restart
  else
    cat > /etc/systemd/system/daepulse.service <<EOF
[Unit]
Description=DaePulse web control plane for dae
After=network-online.target dae.service
Wants=network-online.target

[Service]
Type=simple
ExecStart=$INSTALL_BIN -addr $ADDR -data-dir $DATA_DIR
Restart=always
RestartSec=3

[Install]
WantedBy=multi-user.target
EOF
    systemctl daemon-reload
    systemctl enable --now daepulse.service
  fi
}

if [ "$MODE" = "all-in-one" ]; then
  install_dae_if_missing
fi
install_daepulse_bin
setup_service

PORT="$(echo "$ADDR" | awk -F: '{print $NF}')"
LAN_IP="$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="src") print $(i+1)}' | head -n 1 || true)"
echo ""
echo "[daepulse] Installed successfully!"
echo "  Open in browser: http://${LAN_IP:-<your-device-ip>}:${PORT}"
echo "  First visit launches the Setup Wizard to auto-detect dae and set password or LAN-open mode."
