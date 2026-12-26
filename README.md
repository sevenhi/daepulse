# DaePulse

A single-binary, Apple-inspired, zero-CDN real-time monitoring and safe runtime control dashboard for **`daeuniverse/dae` Native API v1**.

Powered by a **pure-Go static binary (`CGO_ENABLED=0`)** with the **React 19 + TypeScript SPA embedded inside**, DaePulse runs smoothly on:
- **OpenWrt routers** (`arm64` / `amd64`, ~12–18 MB RAM, native `procd` init script)
- **Linux hosts / soft routers** (Debian / Ubuntu / Mint / Armbian, `systemd`)
- **Docker All-in-One** (`dae` + `daepulse` via `docker compose up -d`)
- **Sidecar mode** (manage a router's loopback-only DAE API over an SSH tunnel without touching the router)

## Quick Start

### Option 1: One-Click Installer (OpenWrt & Linux)
Automatically installs `dae` if missing (official `daeuniverse/dae-installer` on Linux or package feed on OpenWrt) and sets up DaePulse as a system service:

```sh
curl -fsSL https://raw.githubusercontent.com/sevenhi/daepulse/main/scripts/install.sh | sudo sh
```

To install only the panel (e.g., sidecar host connecting to a router over SSH):
```sh
curl -fsSL https://raw.githubusercontent.com/sevenhi/daepulse/main/scripts/install.sh | sudo sh -s -- --panel-only
```

### Option 2: Docker Compose All-in-One
```sh
docker compose up -d
```

### Option 3: Build from Source
```sh
make build
./bin/daepulse -addr 0.0.0.0:8765 -data-dir ./data
```

## Zero-Config First Run

Open `http://<device-ip>:8765` in your browser. The **Setup Wizard** automatically:
1. Probes reachable DAE API endpoints (local `127.0.0.1:9527`, SSH tunnel `127.0.0.1:19527`, or custom URL).
2. Lets you choose between:
   - **Admin Password (Recommended)**: PBKDF2-HMAC-SHA256 hashed locally with a 30-day `HttpOnly` session cookie.
   - **Trusted LAN Open Mode**: No login prompt on your private home network; toggle back to password protection anytime in Settings.

No manual editing of `config.yaml` or copying random tokens required.

## Features

- **Overview Cockpit**: Live SVG traffic flow topology, KPI tiles, real-time dual-line throughput & DAE memory curves (5m / 30m / 1h), and Top Exits / Top Domains / Top Devices rankings.
- **Groups & Nodes**: Health & latency sorting, Hide Unavailable toggle, in-memory **TCP / UDP / Both** switching, and on-demand active probing.
- **4-Tab Live & Diagnostics Hub**: Active Connections (pause / quick filter / close), Recent Flows (15m window), DNS Monitor (log, inline query tester, cache viewer & flush), Routing Trace simulator, and live SSE logs.
- **Web Settings**: Switch auth mode, change password, auto-detect / edit DAE API endpoint & Host header, and manage friendly device IP aliases directly in the browser.
- **Optional Adapters**: Read-only integration with offline monitoring reports (`telemetry`) and router/NAS hardware health commands (`infra`).
- **PWA + Dark/Light Mode**: Responsive desktop sidebar and mobile bottom navigation.

## Security Model

- `config.yaml`, `data/state.json`, and `data/audit.jsonl` are gitignored (`0600` permissions).
- DAE node credentials never leave the router.
- Mutating endpoints require a valid session cookie, optional Bearer `admin_token`, or explicit `lan_open` mode selected in the Setup Wizard / Settings.
- All outputs from optional telemetry/infra adapters and audit logs are redacted.

## Roadmap

- **Phase 3**: Config-first layered override studio (`Sub-Store` node pool + locked DNS baseline + personal prepend rules) with invariant linting, redacted diff preview, and watchdog-protected rollback.

## License

MIT — note that `dae` itself is licensed separately under AGPLv3 and is installed externally by `scripts/install.sh` / Docker image rather than vendored into this repository.
