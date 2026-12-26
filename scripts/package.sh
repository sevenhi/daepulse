#!/usr/bin/env bash
# Build native packages (.deb, OpenWrt 24 .ipk, OpenWrt 25 .apk) for DaePulse.
# Usage: bash scripts/package.sh <version> <bin_dir> <out_dir>
set -euo pipefail

VERSION_RAW="${1:?usage: package.sh <version> <bin_dir> <out_dir>}"
VERSION="${VERSION_RAW#v}"
BIN_DIR="$(cd "${2:?missing bin_dir}" && pwd)"
OUT_DIR="$(mkdir -p "${3:?missing out_dir}" && cd "$3" && pwd)"

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
PKG_REV="r1"
APK_VERSION="${VERSION}-${PKG_REV}"
DESC="Single-binary web control plane for dae Native API v1"
HOMEPAGE="https://github.com/sevenhi/daepulse"
MAINTAINER="DaePulse Maintainers <noreply@github.com>"

AMD64_BIN="${BIN_DIR}/daepulse-linux-amd64"
ARM64_BIN="${BIN_DIR}/daepulse-linux-arm64"
[ -f "$AMD64_BIN" ] || { echo "missing $AMD64_BIN" >&2; exit 1; }
[ -f "$ARM64_BIN" ] || { echo "missing $ARM64_BIN" >&2; exit 1; }

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

stage_debian_scripts() {
  local dir="$1"
  mkdir -p "$dir"
  cat > "$dir/postinst" <<'EOF'
#!/bin/sh
set -e
mkdir -p /etc/daepulse /var/lib/daepulse
chmod 700 /etc/daepulse /var/lib/daepulse
if [ ! -f /etc/daepulse/config.yaml ] && [ -f /usr/share/daepulse/config.default.yaml ]; then
  umask 077
  cp /usr/share/daepulse/config.default.yaml /etc/daepulse/config.yaml
  chmod 600 /etc/daepulse/config.yaml
fi
if [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; then
  systemctl daemon-reload >/dev/null 2>&1 || true
  systemctl enable daepulse.service >/dev/null 2>&1 || true
  systemctl restart daepulse.service >/dev/null 2>&1 || true
fi
exit 0
EOF
  cat > "$dir/prerm" <<'EOF'
#!/bin/sh
set -e
if [ "$1" = "remove" ] && [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; then
  systemctl stop daepulse.service >/dev/null 2>&1 || true
  systemctl disable daepulse.service >/dev/null 2>&1 || true
fi
exit 0
EOF
  chmod 755 "$dir/postinst" "$dir/prerm"
}

stage_openwrt_scripts() {
  local dir="$1"
  mkdir -p "$dir"
  cat > "$dir/postinst" <<'EOF'
#!/bin/sh
[ -n "${IPKG_INSTROOT:-}" ] && exit 0
mkdir -p /etc/daepulse /etc/daepulse/data
chmod 700 /etc/daepulse /etc/daepulse/data 2>/dev/null || true
if [ ! -f /etc/daepulse/config.yaml ] && [ -f /usr/share/daepulse/config.default.yaml ]; then
  umask 077
  cp /usr/share/daepulse/config.default.yaml /etc/daepulse/config.yaml
  chmod 600 /etc/daepulse/config.yaml 2>/dev/null || true
fi
if [ -x /etc/init.d/daepulse ]; then
  /etc/init.d/daepulse enable >/dev/null 2>&1 || true
  if /etc/init.d/daepulse running >/dev/null 2>&1; then
    /etc/init.d/daepulse restart >/dev/null 2>&1 || true
  fi
fi
exit 0
EOF
  cat > "$dir/prerm" <<'EOF'
#!/bin/sh
[ -n "${IPKG_INSTROOT:-}" ] && exit 0
if [ -x /etc/init.d/daepulse ]; then
  /etc/init.d/daepulse stop >/dev/null 2>&1 || true
  /etc/init.d/daepulse disable >/dev/null 2>&1 || true
fi
exit 0
EOF
  chmod 755 "$dir/postinst" "$dir/prerm"
}

build_deb() {
  local arch="$1"
  local bin="$2"
  local stage="$WORK/deb-${arch}"
  local out="$OUT_DIR/daepulse_${VERSION}_${arch}.deb"
  mkdir -p "$stage/DEBIAN" \
           "$stage/usr/bin" \
           "$stage/usr/share/daepulse" \
           "$stage/lib/systemd/system" \
           "$stage/etc/daepulse" \
           "$stage/var/lib/daepulse"
  chmod 755 "$stage" "$stage/etc" "$stage/lib" "$stage/lib/systemd" "$stage/lib/systemd/system" \
            "$stage/usr" "$stage/usr/bin" "$stage/usr/share" "$stage/usr/share/daepulse" "$stage/var" "$stage/var/lib"
  chmod 700 "$stage/etc/daepulse" "$stage/var/lib/daepulse"

  install -m 755 "$bin" "$stage/usr/bin/daepulse"
  install -m 644 "$REPO_ROOT/packaging/config.debian.yaml" "$stage/usr/share/daepulse/config.default.yaml"
  install -m 644 "$REPO_ROOT/packaging/systemd/daepulse.service" "$stage/lib/systemd/system/daepulse.service"

  local installed_size
  installed_size="$(du -sk "$stage" | awk '{print $1}')"
  cat > "$stage/DEBIAN/control" <<EOF
Package: daepulse
Version: ${VERSION}
Section: net
Priority: optional
Architecture: ${arch}
Installed-Size: ${installed_size}
Maintainer: ${MAINTAINER}
Homepage: ${HOMEPAGE}
Description: ${DESC}
 Single-host real-time monitoring and safe config control panel for dae.
EOF
  stage_debian_scripts "$stage/DEBIAN"
  dpkg-deb --root-owner-group --build "$stage" "$out" >/dev/null
  echo "[deb] built $(basename "$out")"
}

stage_openwrt_rootfs() {
  local rootfs="$1"
  local bin="$2"
  mkdir -p "$rootfs/usr/bin" \
           "$rootfs/usr/share/daepulse" \
           "$rootfs/etc/init.d" \
           "$rootfs/etc/daepulse" \
           "$rootfs/etc/daepulse/data"
  chmod 755 "$rootfs" "$rootfs/etc" "$rootfs/etc/init.d" \
            "$rootfs/usr" "$rootfs/usr/bin" "$rootfs/usr/share" "$rootfs/usr/share/daepulse"
  chmod 700 "$rootfs/etc/daepulse" "$rootfs/etc/daepulse/data"

  install -m 755 "$bin" "$rootfs/usr/bin/daepulse"
  install -m 644 "$REPO_ROOT/packaging/config.openwrt.yaml" "$rootfs/usr/share/daepulse/config.default.yaml"
  install -m 755 "$REPO_ROOT/packaging/openwrt/daepulse.init" "$rootfs/etc/init.d/daepulse"
}

build_ipk() {
  local owrt_arch="$1"
  local bin="$2"
  local pkg_dir="$WORK/ipk-${owrt_arch}"
  local rootfs="$pkg_dir/data"
  local ctrl="$pkg_dir/control"
  local out="$OUT_DIR/daepulse_${VERSION}_${owrt_arch}.ipk"

  stage_openwrt_rootfs "$rootfs" "$bin"
  mkdir -p "$ctrl"

  local installed_size
  installed_size="$(du -sb "$rootfs" | awk '{print $1}')"
  cat > "$ctrl/control" <<EOF
Package: daepulse
Version: ${VERSION}-1
Section: net
Architecture: ${owrt_arch}
Installed-Size: ${installed_size}
Maintainer: ${MAINTAINER}
License: MIT
Source: ${HOMEPAGE}
Description: ${DESC}
EOF
  stage_openwrt_scripts "$ctrl"

  printf '2.0\n' > "$pkg_dir/debian-binary"
  (cd "$ctrl" && tar --numeric-owner --owner=0 --group=0 -cf - . | gzip -n > "$pkg_dir/control.tar.gz")
  (cd "$rootfs" && tar --numeric-owner --owner=0 --group=0 -cf - . | gzip -n > "$pkg_dir/data.tar.gz")
  (cd "$pkg_dir" && tar --numeric-owner --owner=0 --group=0 -cf - ./debian-binary ./control.tar.gz ./data.tar.gz | gzip -n > "$out")
  echo "[ipk] built $(basename "$out")"
}

apk_v3_available() {
  command -v apk >/dev/null 2>&1 && apk --version 2>/dev/null | grep -q 'apk-tools 3'
}

build_apk() {
  local owrt_arch="$1"
  local bin="$2"
  local pkg_dir="$WORK/apk-${owrt_arch}"
  local rootfs="$pkg_dir/files"
  local scripts="$pkg_dir/scripts"
  local out_name="daepulse-${VERSION}-${PKG_REV}-${owrt_arch}.apk"
  local out="$OUT_DIR/${out_name}"

  stage_openwrt_rootfs "$rootfs" "$bin"
  stage_openwrt_scripts "$scripts"

  if apk_v3_available; then
    apk mkpkg \
      --compat 3.0.0 \
      --info "name:daepulse" \
      --info "version:${APK_VERSION}" \
      --info "arch:${owrt_arch}" \
      --info "description:${DESC}" \
      --info "url:${HOMEPAGE}" \
      --info "license:MIT" \
      --info "maintainer:${MAINTAINER}" \
      --script "post-install:${scripts}/postinst" \
      --script "post-upgrade:${scripts}/postinst" \
      --script "pre-deinstall:${scripts}/prerm" \
      --files "${rootfs}" \
      --output "${out}"
  elif command -v docker >/dev/null 2>&1; then
    local host_uid host_gid
    host_uid="$(id -u)"
    host_gid="$(id -g)"
    docker run --rm \
      -v "$pkg_dir:/pkg:ro" \
      -v "$OUT_DIR:/out" \
      alpine:edge sh -eu -c '
        cp -a /pkg/files /tmp/apk-files
        chown -R 0:0 /tmp/apk-files
        chmod 755 /tmp/apk-files /tmp/apk-files/etc /tmp/apk-files/etc/init.d \
                  /tmp/apk-files/usr /tmp/apk-files/usr/bin /tmp/apk-files/usr/share /tmp/apk-files/usr/share/daepulse
        chmod 700 /tmp/apk-files/etc/daepulse /tmp/apk-files/etc/daepulse/data
        apk mkpkg \
          --compat 3.0.0 \
          --info "name:daepulse" \
          --info "version:'"${APK_VERSION}"'" \
          --info "arch:'"${owrt_arch}"'" \
          --info "description:'"${DESC}"'" \
          --info "url:'"${HOMEPAGE}"'" \
          --info "license:MIT" \
          --info "maintainer:'"${MAINTAINER}"'" \
          --script "post-install:/pkg/scripts/postinst" \
          --script "post-upgrade:/pkg/scripts/postinst" \
          --script "pre-deinstall:/pkg/scripts/prerm" \
          --files /tmp/apk-files \
          --output "/out/'"${out_name}"'"
        chown "'"${host_uid}:${host_gid}"'" "/out/'"${out_name}"'"
      '
  else
    echo "Neither apk-tools v3 nor docker is available to build ${out_name}" >&2
    exit 1
  fi
  echo "[apk] built $(basename "$out")"
}

# Debian / Ubuntu / Mint / Armbian
build_deb amd64 "$AMD64_BIN"
build_deb arm64 "$ARM64_BIN"

# OpenWrt 24 (opkg .ipk)
build_ipk aarch64_cortex-a53 "$ARM64_BIN"
build_ipk aarch64_generic "$ARM64_BIN"
build_ipk x86_64 "$AMD64_BIN"

# OpenWrt 25 (apk-tools v3 .apk)
build_apk aarch64_cortex-a53 "$ARM64_BIN"
build_apk aarch64_generic "$ARM64_BIN"
build_apk x86_64 "$AMD64_BIN"

# Include raw static binaries in output dir if different from bin_dir
if [ "$BIN_DIR" != "$OUT_DIR" ]; then
  cp -f "$AMD64_BIN" "$OUT_DIR/daepulse-linux-amd64"
  cp -f "$ARM64_BIN" "$OUT_DIR/daepulse-linux-arm64"
fi

# Generate SHA256SUMS
(
  cd "$OUT_DIR"
  sha256sum daepulse-linux-* daepulse_*.deb daepulse_*.ipk daepulse-*.apk > SHA256SUMS
)
echo "[done] wrote $(wc -l < "$OUT_DIR/SHA256SUMS") checksums to $OUT_DIR/SHA256SUMS"
