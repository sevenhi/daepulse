# DaePulse

A single-binary, Apple-inspired, zero-CDN real-time monitoring and safe runtime control dashboard for **`daeuniverse/dae` Native API v1**.

Powered by a **pure-Go static binary (`CGO_ENABLED=0`)** with the **React 19 + TypeScript SPA embedded inside**, DaePulse is designed as a **single-host control plane** running right next to `dae`:
- **OpenWrt 25** (`apk` packages, `aarch64_cortex-a53` / `aarch64_generic` / `x86_64`, native `procd`)
- **OpenWrt 24** (`ipk` packages, `aarch64_cortex-a53` / `aarch64_generic` / `x86_64`, native `procd`)
- **Debian / Ubuntu / Mint / Armbian** (`.deb` packages, `amd64` / `arm64`, `systemd`)
- **Docker All-in-One** (`dae` + `daepulse` via `docker compose up -d`)

## Quick Start

### Option 1: Install Release Packages (Recommended)

Download the matching package from GitHub Releases and install directly:

**OpenWrt 25 (`apk-tools v3`)**:
```sh
apk add --allow-untrusted ./daepulse-<version>-aarch64_cortex-a53.apk
/etc/init.d/daepulse enable && /etc/init.d/daepulse start
```

**OpenWrt 24 (`opkg`)**:
```sh
opkg install ./daepulse_<version>_aarch64_cortex-a53.ipk
/etc/init.d/daepulse enable && /etc/init.d/daepulse start
```

**Debian / Ubuntu / Linux Mint / Armbian (`.deb`)**:
```sh
sudo dpkg -i ./daepulse_<version>_amd64.deb
sudo systemctl status daepulse
```

### Option 2: One-Click Installer (OpenWrt & Linux)
Automatically installs `dae` if missing (official `daeuniverse/dae-installer` on Linux or package feed on OpenWrt) and sets up DaePulse as a system service:

```sh
curl -fsSL https://raw.githubusercontent.com/sevenhi/daepulse/main/scripts/install.sh | sudo sh
```

To install only the panel:
```sh
curl -fsSL https://raw.githubusercontent.com/sevenhi/daepulse/main/scripts/install.sh | sudo sh -s -- --panel-only
```

### Option 3: Docker Compose All-in-One
```sh
docker compose up -d
```

### Option 4: Build from Source
```sh
make build
./bin/daepulse -addr 0.0.0.0:8765 -data-dir ./data
```

## Zero-Config First Run

Open `http://<device-ip>:8765` in your browser. The **Setup Wizard** automatically:
1. Probes reachable DAE API endpoints (local `127.0.0.1:9527` or custom URL).
2. Lets you choose between:
   - **Admin Password (Recommended)**: PBKDF2-HMAC-SHA256 hashed locally with a 30-day `HttpOnly` session cookie.
   - **Trusted LAN Open Mode**: No login prompt on your private home network; toggle back to password protection anytime in Settings.

No manual editing of `config.yaml` or copying random tokens required.

## Features

- **Overview Cockpit**: Live SVG traffic flow topology, KPI tiles, real-time dual-line throughput & DAE memory curves (5m / 30m / 1h), and Top Exits / Top Domains / Top Devices rankings.
- **Groups & Nodes**: Health & latency sorting, Hide Unavailable toggle, in-memory **TCP / UDP / Both** switching, and on-demand active probing.
- **4-Tab Live & Diagnostics Hub**: Active Connections (pause / quick filter / close), Recent Flows (15m window), DNS Monitor (log, inline query tester, cache viewer & flush), Routing Trace simulator, and live SSE logs.
- **Web Settings**: Switch auth mode, change password, auto-detect / edit DAE API endpoint, view audit logs & system capabilities, and manage friendly device IP aliases directly in the browser.
- **Local DHCP Resolution**: Automatically reads local `/tmp/dhcp.leases` when `devices.dhcp_cmd` is empty.
- **Optional Adapters**: Read-only integration with offline monitoring reports (`telemetry`).
- **PWA + Dark/Light Mode**: Responsive desktop sidebar and mobile bottom navigation.

## Security Model

- `config.yaml`, `data/state.json`, and `data/audit.jsonl` are gitignored (`0600` permissions).
- DAE node credentials never leave the router.
- Mutating endpoints require a valid session cookie, optional Bearer `admin_token`, or explicit `lan_open` mode selected in the Setup Wizard / Settings.
- All outputs from optional telemetry adapters and audit logs are redacted.

## Roadmap

- **Phase 3**: Config-first layered override studio (`Sub-Store` node pool + locked DNS baseline + personal prepend rules) with invariant linting, redacted diff preview, and watchdog-protected rollback.

## License

MIT — note that `dae` itself is licensed separately under AGPLv3 and is installed externally by `scripts/install.sh` / Docker image rather than vendored into this repository.

## 中文升级说明

[设计审查、实施方案及验收记录](docs/UI-PLAN.zh-CN.md)

升级前请检查监控脚本。密码模式下匿名访问监控接口会收到 HTTP 401。访客可以查看服务健康与登录状态。显式启用的内网免密模式仍授予管理员权限。首次运行请在受信环境中完成初始化。

- 观察者使用可选的 `auth.viewer_token` 或 `DAEPULSE_VIEWER_TOKEN`。请使用与管理员令牌不同的随机值，至少 12 个字符，建议按 config.example.yaml 生成。观察者可读取网络活动、DNS、日志、订阅摘要和策略信息，仅向可信用户授权。
- 管理员使用密码或 `auth.admin_token`。管理操作、主动 DNS 查询、路由模拟和审计日志需要管理员权限。
- 脚本使用 `Authorization: Bearer <token>`。浏览器令牌登录改为 HttpOnly 会话，升级后旧版保存在本机的令牌会清除，需要重新登录。更改管理员密码会使旧会话失效。
- 订阅剩余流量与到期时间在下次成功刷新时更新，取决于服务商是否返回有效的 `Subscription-Userinfo` 字段。
- 从源码验证时，在 frontend 目录运行 `npm ci`、`npm test` 和 `npm run build`，再在仓库根目录运行 `go test -race ./...` 和 `go vet ./...`。使用 `make build` 生成带界面的静态程序。

### 智能分流与规则中心

在「管理 → 规则中心」查看运行时流量、DNS 顺序和广告防护。草稿可保存到浏览器或导出。选择「保存并审查变更」进入配置管理，按勾选项生成相对现有文件的差异。管理员可在显式启用的本地环境（`deploy_mode: local` 且 `routing_changes: true`，无管理脚本）校验、发布、查看最近 5 版快照并回滚。默认关闭，不进入自动发布队列。详见[实施方案、优先级与验收记录](docs/RULE-CENTER.zh-CN.md)。
