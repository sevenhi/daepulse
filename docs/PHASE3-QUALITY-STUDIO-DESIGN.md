# DaePulse Phase 3 完整方案设计：节点质量评测与分层配置工作台

- **版本**：v1.3（统一订阅管理 + 新设备渐进式引导 + 按需界面启用评测内核，2026-12-26）
- **适用仓库**：`github.com/sevenhi/daepulse`（当前基线 `v0.2.0`，Go 1.24 + React 19 SPA，`CGO_ENABLED=0`）
- **目标场景**：覆盖“全新设备从零添加订阅并连通代理”到“老手环境保护现有规则 + 300+ 节点定期评测与安全发布/回滚”的完整闭环，保持 OpenWrt 轻量部署能力。
- **当前状态**：Phase 3A（`internal/quality` + `QualityPage`）已完成；正在推进 Step 1（统一订阅管理 `internal/subscriptions` + `SetupWizard` 渐进式引导），未改动路由器生产配置。

---

## 1. 背景与设计目标

### 1.1 现有痛点
1. **脚本孤立且环境强绑定**：历史脚本 `proxy-quality-v2.3.py` 依赖 `sudo nft`、`cgroupv2` 路径、硬编码网卡 `eno2` 与固定机场前缀（`OIX/WGET/TAG`），无法打包进通用的 DaePulse 二进制或 Docker 镜像。
2. **评测与生产脱节**：300+ 节点历史评测库停留在手动运行状态；路由器 `dae-manager.sh` 只同步已有节点的地址/凭据，不负责择优筛选分组。
3. **踩坑教训要求强护栏**：
   - 低延迟 ≠ AI 可用（部分 HK 出口返回 HTTP 200 但业务触发地区不支持）；
   - 自建节点（如 `SELF_SG_GCP_01 [add_latency: -1000ms]`）必须锁定不被自动覆盖；
   - `dae` 核心不变量（DNS A+F、Google 兜底、IPv6 关闭、Tailscale UDP 直连等）绝不能因自动生成配置而丢失；
   - 任何默认 `rollback` 必须校验 `previous.meta` 防止漂移误回滚。

### 1.2 设计目标
- **单一轻量分发 + 界面按需启用深度评测**：主程序、安装脚本与 Docker 镜像均**不打包**第三方大内核；默认关闭深度评测，用户在界面选择内核（`mihomo` / `sing-box`）后，支持通过 GitHub 加速源、代理或本地已有文件复用并强制校验官方 SHA-256 后启用。
- **保持零 CGO 与轻量化**：继续维持 `CGO_ENABLED=0` 纯 Go 静态编译与 `gopkg.in/yaml.v3` 最小依赖，OpenWrt `arm64` / `amd64` 仍可轻量运行。
- **免特权直连评测**：用纯 Go DSCP 回环中继替代 `sudo nft` + `cgroupv2`，不再需要 root 提权或硬编码网卡名。
- **零凭据泄露**：订阅 URI、UUID、密码、公网出口 IP 绝不进入前端 API、浏览器、日志或仓库。
- **可逆发布**：发布链路直接复用已加固的路由器 `/root/dae-manager.sh`（`validate → apply → previous.meta → 验收 → 自动回滚`）。

### 1.3 非目标
- 不在 Go 进程内从零重写 `ss` / `vless` / `anytls` 代理协议栈，也不静态链接 GPLv3 代理内核。
- 不在 GL-MT6000 等内存/闪存受限路由器上跑 300+ 节点重度并发测速（低配设备自动降级，路由器只消费筛选后的精英小池）。
- 自动发布必须在五重硬护栏通过后才允许触发，禁止无校验、无回滚的盲目覆盖。

---

## 2. 总体架构与两种部署形态

```mermaid
flowchart TD
    Sub["Sub-Store / 订阅源 (300+ 节点)"] --> Q["internal/quality (调度 + DSCP 中继 + 两级漏斗探针 + EWMA 评分)"]
    Core["外部评测内核 (mihomo / sing-box, 临时 0700 目录)"] <--> Q
    Q --> Store["data/quality/* (原子 JSON/JSONL, 0600, 无明文凭据/IP)"]
    Store --> UI1["前端: QualityPage (评分榜 / 在线对比 / 历史)"]
    Store --> Studio["internal/studio (分层渲染 + 8 项不变量 Lint + 脱敏 Diff)"]
    Policy["data/quality/policy.json (锁定基线 + 置顶节点 + 分组策略)"] --> Studio
    Studio --> UI2["前端: StudioPage (预览 / 发布 / 一键回滚)"]
    Studio --> Deploy["deployer.go (本地或 SSH 调用 dae-manager.sh)"]
    Deploy --> Router["GL-MT6000: /root/dae-manager.sh + previous.meta"]
    Router --> DAE["dae Native API v1 (127.0.0.1:9527)"]
    DAE --> Q
```

### 两种运行状态对比

| 维度 | 默认轻量状态（深度评测未启用） | 按需启用深度评测后（界面下载或指定内核） |
|---|---|---|
| 运行二进制 / 镜像 | 单一纯 Go 静态二进制 / 单一轻量镜像（约 12–18 MB RAM） | 主程序不变，按需在 `data/bin/` 放置经 SHA-256 校验的 `mihomo` / `sing-box` |
| 评测后端 | 仅启用 `dae-native`（采集在线节点延迟/健康历史） | 同时启用 `dae-native` + `external-core`（300+ 全量评测） |
| 适用分组治理 | 监控当前池健康、手动选路、只读查看 Studio 策略 | 全量 300+ 测速、双源地区/ASN 识别、自动安全发布与一键回滚 |
| 特权要求 | 无需 `sudo` | 无需 `sudo`（纯 Go `IP_TOS` 设置 DSCP 4） |

---

## 3. 核心模块一：`internal/quality`（300+ 节点评测引擎）

建议目录结构：

```text
internal/quality/
├── bypass.go       # 纯 Go 非特权 DSCP 回环 TCP 中继（替代 sudo nft）
├── backend.go      # ProbeBackend 接口 + dae-native 后端 + external-core 后端
├── feed.go         # Sub-Store 订阅拉取、格式校验与节点规范化（不落盘明文）
├── probes.go       # Stage 1 快筛 + Stage 2 深度探针（出口/AI/流媒体/通用/测速）
├── scorer.go       # 多周期 EWMA 滑动评分 + 分组约束 + 滞回防抖
├── store.go        # 0600 原子 JSON/JSONL 持久化与自动轮转（保留最近 30 次）
├── scheduler.go    # 内置定时器 + 黑窗避让（如 19:30–23:30）+ 取消控制
└── manager.go      # 协调单次运行、进度快照与 SSE 事件广播
```

### 3.1 免 `sudo nft` 的纯 Go DSCP 回环中继（`bypass.go`）
- **原理**：在 Linux 上普通用户可以直接对 TCP socket 设置 `IP_TOS`（`dscp << 2`），只要路由器规则中保留 `dscp(4) -> must_direct`，中继连向候选节点真实 `server:port` 的流量就会直连出站，不会被透明代理二次套娃。
- **流程**：
  1. 对每个待测批次节点，在 `127.0.0.1:0` 开启临时 TCP 监听端口；
  2. 生成临时候选配置时，将该节点 `server:port` 替换为 `127.0.0.1:<relay_port>`；
  3. 中继在 `net.Dialer.Control` 中调用 `syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IP, syscall.IP_TOS, dscp<<2)`（默认 `dscp: 4`，可配 `0` 关闭）；
  4. 批次结束后立即关闭所有监听与连接。
- **收益**：彻底移除 `sudo`、`nftables`、`cgroupv2` 路径和 `eno2` 网卡名硬编码，跨 Linux 发行版与 Docker 容器开箱即用。

### 3.2 评测内核选型对比与 `ProbeBackend` 接口

| 方案 | 订阅/协议兼容性 | 体积与资源 | 许可证风险 | 结论 |
|---|---|---|---|---|
| **`mihomo`（独立子进程）** | 原生兼容 Sub-Store `ClashMeta` 导出，完整支持 `ss`/`anytls`/`vless`（含 REALITY）；可复用现有 `proxy-quality` 实测经验 | ~60 MB 二进制（解压后）；分批运行峰值内存可控 | GPLv3，以外部独立进程调用，不污染 DaePulse MIT 许可证 | **默认首选** |
| **`sing-box`（独立子进程）** | 同样支持主流协议，但需维护独立的订阅格式转换与参数映射；当前仓库尚无实测沉淀 | ~30–40 MB 二进制，内存略低 | GPLv3，同样需独立进程调用 | **接口预留扩展** |
| **静态编译内嵌 Go 二进制** | 同上 | 主二进制暴涨至 60 MB+，OpenWrt 闪存与 OOM 风险高 | 静态链接会触发 GPLv3 传染，破坏 MIT 协议边界 | **不采用** |

- `dae-native` 后端：读取 `dae` Native API v1 的 `/groups`、`/nodes` 实时状态与历史探测延迟，零额外资源开销（OpenWrt / 低内存设备自动降级时仍可用）。
- `external-core` 后端（默认 `mihomo`，接口预留 `sing-box`）：
  1. 启动前校验内核二进制路径与可选 SHA-256 指纹；
  2. 在 `os.MkdirTemp("", "daepulse-pq-*")`（权限 `0700`）写入最小临时配置（仅监听 `127.0.0.1` 随机端口，禁用控制接口与日志）；
  3. 分批（默认每批 `20–30` 个节点）并发测试，避免同时打开数百个连接造成路由器 conntrack 或本机内存尖峰；
  4. 通过 `defer os.RemoveAll(tmpDir)` 与 `context.Context` 超时终止，确保任何异常退出都不残留节点凭据。

#### 内核按需安装与下载加速（`core_installer.go`）
- **默认不启用**：深度评测默认关闭，用户打开 `QualityPage` 点击“启用深度评测”后进入极简向导，选择 `mihomo`（默认推荐）或 `sing-box`。
- **资源预体检**：安装前自动检查当前可用磁盘（建议 ≥ `150 MB`）与可用内存（建议 ≥ `256 MB`）；低配路由器给出明确提示并阻止盲目下载，防止撑爆闪存或触发 OOM。
- **三种获取方式**（解决国内环境 GitHub 下载困难）：
  1. **GitHub 加速源**：内置默认镜像选项并支持自定义加速前缀（如 `https://gh-proxy.com/` 等）或直连官方 Release，支持超时自动回退；
  2. **走代理下载**：可选直连、复用当前路由/系统代理或填写自定义 HTTP/SOCKS 代理；
  3. **复用本机已有内核**：直接填写本地二进制绝对路径（如 Mint 上已有的 `mihomo`），校验通过即刻启用，零下载流量。
- **强制 SHA-256 安全红线**：无论走直连还是第三方 GitHub 加速源，都必须校验**锁定版本的官方 SHA-256**（防止镜像篡改），原子写入 `data/bin/<core>`（权限 `0700`）后才允许激活，下载进度通过 SSE 实时推送至界面。

### 3.3 两级漏斗探测（控制耗时与流量）

| 阶段 | 对象 | 探测目标与口径 | 超时/并发建议 |
|---|---|---|---|
| **Stage 1：快筛** | 全部 300+ 节点 | `https://cp.cloudflare.com/generate_204`（连通性 + TCP/TLS/TTFB） | 单请求 6s，批次 25，约 30–45s |
| **Stage 2A：出口身份** | Stage 1 存活池 | Cloudflare Trace + IPinfo（或本地 GeoIP）双源国家校验 + ASN 提取；出口 IP 用 `data/quality/exit.key`（32 字节 `0600`）做 **HMAC-SHA256 截断哈希**，不保存明文公网 IP | 单请求 8s |
| **Stage 2B：通用与下载** | Stage 1 存活池 | `github.com`、`storage.googleapis.com`；可选小样本测速（`2MB`，仅对 Top 20 候选执行，控制流量消耗） | 通用 10s，测速 15s |
| **Stage 2C：AI 专项** | 双源非 HK/CN/RU 节点 | `chatgpt.com`（200）、`api.openai.com/v1/models`（401）、`gemini.google.com`（200）、`generativelanguage.googleapis.com`（401/403 unregistered）、`daily-cloudcode-pa.googleapis.com`（404）、`api.anthropic.com/v1/models`（401） | 单请求 10s |
| **Stage 2D：流媒体专项** | Stage 1 存活池 | `www.youtube.com/generate_204`（204）、`www.netflix.com`（200/301/405） | 单请求 10s |

> **语义边界**：匿名探测中的 `401 / 403 / 404` 仅证明协议可达、证书正常且未被明显封锁，**不等价于**已登录账号的真实对话、WebSocket 长连接或配额可用；UI 与报告必须明确标注这一口径。

### 3.4 多周期滑动评分与滞回防抖（`scorer.go`）
- **历史窗口**：取最近 `5` 次有效评测记录做 EWMA 滑动加权（最近一次权重更高），计算：
  - 可用率 `uptime`
  - 延迟中位数 `p50_ms`、尾延迟 `p95_ms` 与抖动惩罚
  - 双源地区一致性 `geo_consistent`
  - 吞吐（仅 `download` 组计入权重）
- **分组差异化选池规则**：
  - `ai_service`：强约束双源国家均不在禁用集合（默认禁用 `HK/CN/RU/MO`）、AI 核心探针通过率达标、**按 ASN 分散去重**（优先不同 ASN 防止联动故障）、**强制保留置顶节点**（如 `SELF_SG_GCP_01 [add_latency: -1000ms]`）；
  - `proxy`：亚太低延迟优先（默认 Top 8–9）；
  - `streaming`：YouTube / Netflix 可达 + 稳定度（默认 Top 8）；
  - `download`：小样本吞吐 + 稳定性（默认 Top 2）。
- **滞回防抖（Hysteresis）**：
  - 仅当某候选比当前在用最差节点高出 **`min_score_delta`（默认 15 分）**，或在用节点连续 **`replace_after_failures`（默认 2 次）** 评测不健康时，才进入建议替换列表，避免因偶发抖动频繁改配置。

### 3.5 内置调度与黑窗避让（`scheduler.go`）
- 纯 Go `time.Timer` 调度（不依赖系统 `crontab` 或外部 `systemd timer`），开箱即用：
  - **默认计划**：**每周六 `03:00`（本地时区）执行一次**全量评测；
  - **界面自定义**：在 `QualityPage` / `Settings` 中开放可视化配置（支持按周多选星期 / 按周期天/小时、执行时刻、以及禁用/自定义时间）；
  - **晚高峰黑窗避让**：默认 `19:30–23:30` 不自动发起全量评测（避免与日常高频用网争抢带宽）；手动点击“立即评测”时前端弹出提示但允许确认执行；
  - 同一时刻最多运行 1 个评测任务，支持 `POST /api/quality/runs/{id}/cancel` 优雅终止并清理临时目录。

---

## 4. 存储设计（零 CGO，复用 `internal/state` 风格）

为保持 `CGO_ENABLED=0`、最小二进制体积与 OpenWrt 兼容性，**不引入 CGO SQLite，也不强行引入大型纯 Go 数据库驱动**；直接沿用 `internal/state/store.go` 的原子临时文件写入 + `rename` 模式（全部 `0600` 权限）：

```text
data/quality/
├── exit.key                 # 32 字节 HMAC 密钥（0600，用于出口 IP 脱敏哈希）
├── policy.json              # 锁定策略、置顶节点、地区白黑名单、评分权重、调度黑窗
├── scores.json              # 当前 300+ 节点最新多周期滑动评分汇总（约 150–300 KB）
└── runs/
    ├── index.json           # 运行索引（时间、模式、状态、统计摘要）
    └── <run_id>.json        # 单次脱敏明细，自动保留最近 30 次
```

### 核心 Go 数据结构草案

```go
type QualityConfig struct {
    Enabled           bool     `yaml:"enabled"`             // 默认 false（界面一键启用）
    Mode              string   `yaml:"mode"`                // "dae_native"（默认）| "full"（安装内核后自动切换）
    SubStoreURL       string   `yaml:"substore_url"`
    CoreType          string   `yaml:"core_type"`           // 默认 "mihomo"；可选 "sing-box"
    CorePath          string   `yaml:"core_path"`
    CoreSHA256        string   `yaml:"core_sha256"`
    DownloadMirror    string   `yaml:"download_mirror"`     // 可选 GitHub 加速前缀（留空直连）
    DownloadProxy     string   `yaml:"download_proxy"`      // 可选下载代理（留空直连）
    BypassDSCP        int      `yaml:"bypass_dscp"`         // default 4; 0 disables
    BatchSize         int      `yaml:"batch_size"`          // default 25
    ScheduleMode      string   `yaml:"schedule_mode"`       // "weekly"（默认）| "interval" | "manual"
    ScheduleWeekdays  []int    `yaml:"schedule_weekdays"`   // 默认 [6]（周六，0=周日..6=周六）
    ScheduleTimeHHMM  string   `yaml:"schedule_time_hhmm"`  // 默认 "03:00"
    ScheduleIntervalH int      `yaml:"schedule_interval_h"` // interval 模式使用，如 168
    BlackoutWindows   []string `yaml:"blackout_windows"`    // default ["19:30-23:30"]
    PublishMode       string   `yaml:"publish_mode"`        // 默认 "auto_safe"；可选 "assisted" | "manual"
    CooldownHours     int      `yaml:"cooldown_hours"`      // 默认 6 小时，防止频繁自动变更
    MaxRunsRetained   int      `yaml:"max_runs_retained"`   // default 30
}

type NodeScore struct {
    Name          string             `json:"name"`
    Provider      string             `json:"provider,omitempty"`
    Proto         string             `json:"proto"` // "ss" | "vless" | "anytls"
    CountryCF     string             `json:"country_cf,omitempty"`
    CountryIPInfo string             `json:"country_ipinfo,omitempty"`
    ASN           string             `json:"asn,omitempty"`
    ExitHash      string             `json:"exit_hash,omitempty"` // HMAC-SHA256[:16]
    Alive         bool               `json:"alive"`
    ConsecFails   int                `json:"consec_fails"`
    UptimeEWMA    float64            `json:"uptime_ewma"`
    P50MS         int                `json:"p50_ms"`
    P95MS         int                `json:"p95_ms"`
    SpeedMbps     float64            `json:"speed_mbps,omitempty"`
    GroupScores   map[string]float64 `json:"group_scores"` // proxy/ai_service/streaming/download
    InLiveGroups  []string           `json:"in_live_groups,omitempty"`
    LastCheckedAt string             `json:"last_checked_at"`
}

type QualityRun struct {
    ID          string      `json:"id"`
    Trigger     string      `json:"trigger"` // "schedule" | "manual"
    Backend     string      `json:"backend"` // "dae_native" | "external_core"
    Status      string      `json:"status"`  // "running" | "succeeded" | "failed" | "canceled"
    StartedAt   string      `json:"started_at"`
    FinishedAt  string      `json:"finished_at,omitempty"`
    TotalNodes  int         `json:"total_nodes"`
    Stage1Alive int         `json:"stage1_alive"`
    Stage2Done  int         `json:"stage2_done"`
    Error       string      `json:"error,omitempty"`
    Summary     map[string]any `json:"summary,omitempty"`
}
```

---

## 5. 核心模块二：`internal/studio`（分层配置工作台与安全发布）

```text
internal/studio/
├── layers.go       # 四层配置模型解析与合并（绝不回传 node URI 给前端）
├── linter.go       # 8 项生产不变量强制校验
├── diff.go         # 脱敏 Diff 生成（仅分组增删节点名、评分变化、SHA-256）
├── deployer.go     # 本地/SSH 对接 /root/dae-manager.sh + post-apply 验收 + 自动回滚
└── service.go      # 运行模式管理（manual / assisted / guarded_auto）与冷却期控制
```

### 5.1 四层配置模型
1. **锁定基线层**：保留线上 `global`、`dns`（A+F 结构）、基础直连/拦截规则与当前网络边界。
2. **固定覆盖层**：用户置顶节点（如 `My_SelfHost_01 [add_latency: -1000ms]`）与个人前置规则（如 `node.example.com` 直连、`dl.google.com`/`storage.googleapis.com` → `download`、`drive/photos.google.com` → `proxy`）。
3. **自动节点与分组层**：Sub-Store 最新节点池 + `internal/quality` 按分组评分与滞回防抖产出的推荐 `filter: name(...)`。
4. **渲染与校验层**：在受限临时目录生成候选 `.dae`（`0600`），通过全部 Linter 和 `dae validate` 后才允许进入发布。

### 5.2 8 项强制不变量 Linter（`linter.go`）
任一项失败即**硬阻断发布**：
1. **DNS A+F 完整**：存在预期 DNS 路由与 `localdns` / `cndns` 上游结构，回环 `53` 直连保留；
2. **Google 全域名兜底**：存在 `domain(geosite: google) -> ai_service` 且位于 `streaming` 规则之后；
3. **IPv6 防护基线**：不允许擅自引入开启路由器 IPv6 的改动，保留 `ipversion_prefer` / 既有约定；
4. **Tailscale UDP 直连**：保留 `pname(tailscaled) && l4proto(udp) -> must_direct`；
5. **自建节点防自环与主用偏置**：置顶节点（如 `SELF_SG_GCP_01`）对应 IP/域名直连规则存在，且其 `[add_latency: ...]` 标签未被自动覆盖；
6. **分组节点下限**：`proxy >= 4`、`ai_service >= 3`（含置顶节点）、`streaming >= 4`、`download >= 2`；
7. **AI 池地区合规**：除显式置顶的已核验节点外，自动选入 `ai_service` 的备用节点必须双源识别为非 `HK/CN/RU/MO`；
8. **官方语法校验**：目标路由器执行 `/usr/bin/dae validate -c <candidate.dae>` 返回 `0`。

### 5.3 脱敏 Diff 引擎
API 返回给前端的 Diff **严格不包含**任何 `node {}` 行的原始 URI、密码、UUID 或服务端明文 IP，仅返回：
- 目标配置 SHA-256 与基线 SHA-256；
- 各分组 `added` / `removed` / `kept` / `pinned` 节点名与各自滑动评分、双源国家、ASN；
- 8 项不变量 Lint 的逐项通过/失败明细。

### 5.4 安全发布执行器（`deployer.go`）
对接已加固的路由器 `/root/dae-manager.sh`（支持本地执行与 Sidecar SSH 执行）：
1. **前置检查**：调用 `sh /root/dae-manager.sh rollback-status`；若为 `STALE` / `UNVERIFIED`，默认拒绝自动发布并要求人工先核实与同步；
2. **暂存与校验**：通过 SSH 标准输入写入 `/root/dae-next.dae`（`0600`）与 `/root/dae-stage.sha256`，调用 `review` 与 Linter；
3. **热重载应用**：调用 `sh /root/dae-manager.sh apply`（内部执行 `backup → validate → put → hot_reload → sleep 8 → check → 更新 previous.meta`）；
4. **LAN 多目标验收**：从 DaePulse 所在主机校验国内（`baidu`）、DNS（PTR/TCP/UDP）、AI（`gemini` / `daily-cloudcode` / `chatgpt` / `openai_api`）及 `youtube`；
5. **自动回滚**：任一验收项失败立即调用 `sh /root/dae-manager.sh rollback`，并把完整脱敏过程写入 `data/audit.jsonl`。

### 5.5 三种运行模式（默认 `auto_safe` 面向新手全自动）

- **`auto_safe`（默认推荐，开箱即用，无需新手人工核验）**：每次定时评测结束后，通过以下 **五重自动化硬护栏** 代替人工审查：
  1. **滞回防抖**：仅当候选评分领先在用最差节点 ≥ `min_score_delta`（默认 15 分）或在用节点连续 `replace_after_failures`（默认 2 次）异常时才触发变更；
  2. **8 项不变量 Lint + `dae validate`**：任一项失败立即中止发布并记录原因；
  3. **前置安全与冷却期**：检查 `rollback-status` 非 `STALE` / `UNVERIFIED`、距上次自动发布已过冷却期（默认 ≥ 6h）、且处于非黑窗；
  4. **热重载后自动多目标验收**：执行 `dae-manager.sh apply` 后自动探测国内（`baidu`）、DNS（PTR/TCP/UDP）、AI（`gemini` / `daily-cloudcode` / `chatgpt` / `openai_api`）及 `youtube`；
  5. **失败秒级自动回滚 + 一键撤销**：任一验收项失败立即自动调用 `dae-manager.sh rollback` 恢复上一版并暂停下一次自动发布（在 UI 提示异常原因）；即使验收通过，UI 顶部仍显著保留 **“撤销上次自动更新”** 按钮。
- `assisted`（进阶可选）：自动定时评测并生成脱敏候选 Diff，等待管理员点击“验证并发布”。
- `manual`（进阶可选）：仅在手动点击时评测与生成候选。

---

## 6. REST / SSE API 与前端页面设计

### 6.1 API 设计（沿用 `internal/server/server.go` 鉴权模型）

| 方法 | 路径 | 鉴权 | 说明 |
|---|---|---|---|
| `GET` | `/api/quality/status` | 只读 | 当前后端模式、调度状态、最近一次任务摘要 |
| `GET` | `/api/quality/core/status` | 只读 | 本机可用磁盘/内存体检、当前内核状态与支持的版本清单 |
| `POST` | `/api/quality/core/install` | `requireAdmin` | 选择内核 + GitHub 加速/代理/本地路径下载或绑定并校验 SHA-256（进度走 SSE） |
| `GET` | `/api/quality/scores` | 只读 | 300+ 节点滑动评分列表（支持按组/地区/机场/ASN/在线筛选） |
| `GET` | `/api/quality/runs` | 只读 | 历史运行列表 |
| `GET` | `/api/quality/runs/{id}` | 只读 | 单次运行脱敏明细 |
| `POST` | `/api/quality/runs` | `requireAdmin` | 手动触发一次评测（可选 `stage1_only` / `full`） |
| `POST` | `/api/quality/runs/{id}/cancel` | `requireAdmin` | 取消运行中的评测 |
| `GET` | `/api/quality/policy` | `requireAdmin` | 读取评分权重、黑窗与置顶节点策略 |
| `PUT` | `/api/quality/policy` | `requireAdmin` | 更新策略 |
| `GET` | `/api/studio/candidate` | 只读 | 查看当前建议的脱敏 Diff、8 项 Lint 与 `rollback-status` |
| `POST` | `/api/studio/candidate/rebuild` | `requireAdmin` | 基于最新评分重新生成候选 Diff |
| `POST` | `/api/studio/publish` | `requireAdmin` | 执行校验、应用、验收（异常自动回滚） |
| `POST` | `/api/studio/rollback` | `requireAdmin` | 调用 `dae-manager.sh rollback` 安全回退至 `previous.dae` |
| `POST` | `/api/studio/rollback-sync` | `requireAdmin` | 校验并同步 `previous.meta`（需明确传入受控恢复点路径） |

> 运行进度与发布步骤通过现有 `GET /api/stream` SSE 通道推送增量事件（`quality.progress`、`studio.deploy`），前端无需轮询风暴。

### 6.2 前端新增 2 个页面（复用现有设计系统与暗/亮主题）
1. **`QualityPage.tsx`（节点评测）**：
   - 顶部状态条：评测引擎模式（`dae-native` / `full`）、下次定时任务、黑窗提示、“立即评测”按钮与实时进度条；
   - 过滤栏：按适用分组（`ai_service` / `proxy` / `streaming` / `download`）、机场、双源国家、ASN、仅看在线/推荐替换；
   - 评分排行榜：突出高亮当前路由器 `dae` 正在使用的节点、地区冲突警告（如 HK 标记）、EWMA 延迟/抖动/吞吐和推荐操作。
2. **`StudioPage.tsx`（配置工作台）**：
   - 顶部状态卡：线上配置指纹前缀、路由器 `rollback-status`（`SYNCED` / `STALE` 徽章）与运行模式切换；
   - 左侧策略编辑器：置顶节点列表、分组节点数上下限、AI 禁用地区、`min_score_delta` 滞回阈值；
   - 右侧预览与发布区：8 项不变量 Lint 检查灯、分组级脱敏 Diff 表格（增/删/留及分数对比）、“验证并发布”与“一键安全回滚”按钮（强制弹窗二次确认）。

---

## 7. 整体打包与分发方案（单一轻量产物 + 界面按需下载）

不再打包第三方评测内核，也无需维护 `slim` / `full` 双 Docker 镜像，全平台统一为**一套极致轻量的分发产物**：

1. **纯 Go 主二进制（`Makefile` 保持 `CGO_ENABLED=0`）**：
   - `daepulse-linux-amd64` / `daepulse-linux-arm64` 内置 `internal/quality`（含 `core_installer.go`）、`internal/studio` 与两个新页面，体积增量 **< 1 MB**。
2. **单一轻量 Docker 镜像（`daepulse:latest`）**：
   - 仅包含纯 Go 静态二进制与 CA 证书（镜像约 15–20 MB），无需再拆 `slim` / `full` 标签。
   - 用户如在容器内启用深度评测，内核直接下载至持久化挂载卷 `data/bin/`，升级容器镜像无需重复下载。
3. **一键安装脚本 `scripts/install.sh` 保持极简**：
   - 不再预装任何 60 MB 第三方大内核，OpenWrt 与 Linux 完全共用同一安装流程，秒级装完。
4. **Git 仓库与许可证边界**：
   - 仓库内零第三方大二进制，代码完全保持清晰的 **MIT 许可证**边界；GPLv3 评测内核仅在用户显式点击启用时作为外部可执行文件下载或复用。

---

## 8. 分阶段实施路线与验证标准

### 阶段 3A：纯只读评测闭环 + 内核按需安装（零路由器改动，可独立上线）
- 实现 `internal/quality`（`bypass.go`、`backend.go`、`core_installer.go`、`feed.go`、`probes.go`、`scorer.go`、`store.go`、`scheduler.go`、`manager.go`）；
- 接入 `/api/quality/*`（含 `/core/status`、`/core/install`）与 SSE 进度事件；
- 开发前端 `QualityPage.tsx`（含启用向导：资源体检 + 内核选择 + GitHub 加速/代理/本地复用）并接入导航；
- **验收标准**：
  - `go test ./...` 覆盖 DSCP 设置、HMAC 脱敏、SHA-256 强制校验与错包拒绝、EWMA 评分、滞回防抖、黑窗跳过与临时目录清理；
  - 在 Mint 上验证直接复用本地 `mihomo` 二进制启用，并跑通 1 次完整 Stage 1 + Stage 2，确认零明文凭据/IP 落盘、退出无临时文件残留、路由器生产配置 SHA-256 与 PID 不变。

### 阶段 3B：分层配置工作台与安全发布闭环
- 实现 `internal/studio`（`layers.go`、`linter.go`、`diff.go`、`deployer.go`、`service.go`）；
- 接入 `/api/studio/*` 并强制 `requireAdmin` 与 `audit.jsonl` 记录；
- 开发前端 `StudioPage.tsx`（含“撤销上次自动更新”与运行模式切换）；
- **验收标准**：
  - 单元测试覆盖全部 8 项不变量 Lint（任一缺失必阻断）与脱敏 Diff（不含任何 `://` / UUID）；
  - 隔离负向测试验证 `STALE` 阻断发布、验收失败自动触发 `rollback`；
  - 人工审批执行首次发布并复核 LAN 全链路（国内 + DNS + GPT/Gemini/agy + YouTube）与 `rollback-status == SYNCED`。

### 阶段 3C：体验增强与多周期趋势
- 增加在线池退化告警、多周期评分趋势图、定时计划可视化自定义及 `sing-box` 扩展后端评估。

---

## 9. 统一订阅管理与新设备渐进式引导（v1.3 新增）

为彻底符合小白用户“开箱即用、零前置工具知识”的体验路径，DaePulse 将「订阅管理」提升为全局**唯一数据源（Single Source of Truth）**，同时驱动新设备引导与节点质量评测。

### 9.1 渐进式生命周期
```text
打开 DaePulse 初始化向导（SetupWizard）
  └─ 1. 自动探测 DAE 控制面 + 设置访问方式（管理员密码 / 局域网免密）
       ├─【全新设备：group_count == 0 或无活跃分组】
       │    └─ 默认进入 fresh_managed（新设备托管模式）
       │         └─ 2. 添加订阅（机场链接 / Sub-Store / 手动单节点 URI，支持测试解析）
       │              └─ （Step 2）生成安全基线 config.dae → 校验启动 → 三项连通性自检
       │                   └─ 3. 日常使用代理（总览 / 切节点 / 设备流量）
       │                        └─ 4. 按需启用进阶功能（节点评测直接复用订阅库，无需重复填写）
       │
       └─【已有环境：group_count > 0，如 GL-MT6000】
            └─ 默认进入 existing_layered（保护现有配置模式）
                 └─ 严禁覆盖原有 global / dns / routing；订阅管理与节点评测按需复用
```

### 9.2 支持格式与零外部依赖解析（`internal/subscriptions`）
- **自动识别 3 类订阅格式**：
  1. `clash_yaml`：Clash / Mihomo YAML（兼容 Sub-Store `?target=ClashMeta`），校验协议白名单与端口范围，跳过 `dialer-proxy`；
  2. `plain_uri`：明文 URI 列表；
  3. `base64_uri`：Base64 编码 URI 列表（自动兼容 URL-safe / 无 padding / CRLF）。
- **支持协议 URI**：`ss://`（SIP002 & legacy）、`vless://`（含 REALITY/TLS/WS/gRPC）、`trojan://`、`vmess://`（Base64 JSON）、`hysteria2://` / `hy2://`、`anytls://`、`tuic://`。
- **手动单节点 URI 与置顶**：支持录入自建节点（如 GCP 节点），标记 `Pinned` 后在合并节点池中优先保留，并在后续配置生成中自动补齐防回环直连规则。
- **自动刷新与连通性自检**：URL 订阅源支持按周期自动更新（如 24h / 168h / 手动）；提供国内直连、国际代理、AI 可达性三目标并行自检。

### 9.3 双应用后端抽象（Step 2 实现）
- **同机部署（软路由 / Linux 网关直接运行 DaePulse）**：本地执行 `dae validate` + 备份 + `hot_reload`，零额外 SSH 配置；
- **旁路管理（如 Mint 管理 GL-MT6000）**：通过 SSH 调用 `/root/dae-manager.sh` 执行校验、备份、热重载与 `previous.meta` 安全回滚。

### 9.4 隐私与安全边界
- 原始订阅 URL（含 token）、单节点 URI（含密码/UUID）、`server:port` 仅落盘于 `data/subscriptions/sources.json` 与 `nodes_cache.json`（目录 `0700`、文件 `0600` 原子写入）；
- `PublicSource` / `PublicNode` / API 错误信息 / `audit.jsonl` 严禁包含明文订阅 URL、Token、UUID、密码或服务器 IP；
- `POST /api/subscriptions/preview` 仅在初始化未完成时开放匿名调用，完成后强制 `requireAdmin`。

---

## 10. 已确认设计定稿（v1.3）

| 决策项 | 定稿方案 | 说明 |
|---|---|---|
| **订阅唯一数据源** | **`internal/subscriptions` 统一托管** | 兼容机场 Base64 / 明文 URI / Clash YAML / Sub-Store / 手动节点 URI；`QualityPage` 自动复用，告别重复填写 |
| **双配置模式保护** | **`fresh_managed` / `existing_layered`** | 新设备自动进入托管引导；检测到现有活跃分组（如 MT6000）自动锁定现有规则 |
| **启用与内核打包** | **默认关闭、界面按需启用下载** | 全平台单一轻量二进制与单一轻量 Docker 镜像（~15–20 MB）；不打包第三方大内核；界面向导做资源预检 + 选择内核 + GitHub 加速/代理/本地文件复用 + 强制官方 SHA-256 校验 |
| **默认评测内核** | **`mihomo`（默认推荐）** | 兼容 Sub-Store `ClashMeta`、复用现有实测经验、隔离 GPLv3；接口与向导预留 `sing-box` |
| **默认运行模式** | **`auto_safe`（全自动安全模式）** | 启用后自动生效：五重硬护栏（滞回防抖 + 8 项 Lint/`dae validate` + `rollback-status` 前置检查 + 重载后多目标自动验收 + 失败自动回滚）+ UI 一键撤销；进阶用户可切 `assisted` / `manual` |
| **定时频率与自定义** | **默认每周六 `03:00` 执行一次** | 界面开放可视化自定义（星期/时间/周期/黑窗避让），默认避开 `19:30–23:30` 晚高峰 |

Phase 3A 已完成；当前正按 **v1.3 Step 1** 落地统一订阅管理与新设备引导流程。
