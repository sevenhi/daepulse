# MT6000 首装与受控升级物料说明（Item 15 Stage A2-1）

本文描述 `0.4.0` 前预置的首装/受控升级物料结构、安全边界、私有状态清单与操作约束。**本轮仅交付源码、脚本与文档（签名前物料结构），不在 MT6000 上部署或执行首装**。

## 1. 运行身份与权限边界（红线）

- `daepulse` 面板与 `daepulse-upgrader` 在 OpenWrt procd 下均以 **root（UID 0）** 运行（`deploy/openwrt/daepulse.init` 未设置 `procd_set_param user`，procd 默认以 root 运行）。
- 因为首装工具、升级器与 `daepulse` 同为 root（UID 0），与设备上其他 root 进程（如 `dae`）**属于同 UID，不存在任何权限隔离**：独立 procd 实例、独立进程或独立 cgroup **只提供生命周期与重启隔离**（崩溃隔离、独立停启、respawn 策略），不能防止同 UID 下的信号互发、内存读写或文件访问。
- 因此全程**绝不放宽任何目录、二进制、配置或凭证权限**：
  - 私有状态目录与备份目录保持 `0700`（属主 root）；面板可执行文件 `/usr/bin/daepulse` 权限 `0755`（经原子写入临时文件 0600 → fsync → chmod 0755 → fsync → `renameat` → 父目录 fsync 落地）；
  - 状态/配置/密钥文件保持 `0600`（如 `state.json`、`audit.jsonl`、`policy.json`、`exit.key`、`config.dae`、恢复凭证等）；严禁 `chmod -R 777` 或放宽组/其他用户写权限。

## 2. 当前硬关闭与信任锚状态

- `internal/server/upgrade.go` 的 `UpgradeExecutionEnabled` 与 `cmd/daepulse-upgrader/main.go` 的 `UpgradeExecutionEnabled` 均为**编译期硬关闭 `false`**，本阶段不打开。
- 面板版本号保持 **`0.4.1`**。
- 生产发布签名锚（`productionKeys()`）已嵌入唯一公钥（`KEY_ID = cb56dab67cecfd15eb1ffacba37ac6f495d2784083219f506c60730575d3a4fc`）。
- **独立恢复锚 `productionRecoveryKeys()` 已嵌入唯一恢复公钥 R（KEY_ID = `49ecc92cabd37040fd95a082d71957250e7497148f708b39d862309a231fd961`），与发布公钥 P 严格互斥（原始字节与 key_id 均零重合）；显式空恢复锚参数仍按 Fail-Closed 拒绝（`ErrRecoveryAnchorEmpty`）。** `mt6000-material` 8+5=13 白名单扩围、离线恢复授权凭证 A 签发与首装清单 F（`first-install-manifest.json`，域 `"daepulse-first-install-v1\n"`，严格字段含 `receipt_sha256` 与按文件名升序的 `files[5]`（面板 arm64 + X 四件，每项含必填 `scope`：`device_system`/`device_batch`/`operator_batch`））已按 Route O 工具链实现；确定性 `receipt.json` 覆盖 8 件未签构建集合并由 F 绑定其 SHA-256，不进入 Draft/13 件集合（详见 `docs/RELEASE-SIGNING.md`），正式发布仍须独立审批。`mt6000-v1` 恢复授权凭证 A 必填字段严格为 `schema=1`、`purpose="recovery"`、`key_id`、`product="daepulse"`、`os="linux"`、`arch="arm64"`、`version`、`commit`（40 位小写 hex）、`release_manifest_sha256`（64 位小写 hex）、`panel_name`、`panel_sha256`、`panel_size`（正整数）、`web_assets`（复用 `manifest.go`/`web.go` `validWeb` 完整路径白名单与逐项 sha256 规则）；签名方式固定为 `ed25519.Verify` 直接验 **ASCII `"daepulse-recovery-auth-v1\n"`（末尾单 LF `0x0a`）拼接未重排的原始字节 `raw_bytes(A)`**，配外部原始 **64 字节 `.sig`**，严禁重编码 JSON、严禁内嵌 hex 签名。严格解析使用 `utf8.Valid` + `json.NewDecoder` token 流逐层递归预检（拒绝精确重键、`strings.ToLower` 折叠重键、大小写别名键、`null`、空数组、非正/超限数值、非白名单路径与顶层对象后非空白尾随）并强制 P ≠ R（公钥原始字节与 `key_id` 零重合）。

## 3. 交付物与调用关系（`mt6000-v1` 精确 4 件白名单 X）

`mt6000-v1` 批准白名单 X **精确为 4 件**：`daepulse-upgrader-linux-arm64`、`daepulse-upgrader.init`、`daepulse-first-install-linux-arm64`、`mt6000-first-install`。**不存在、不安装也不调用任何独立的 `daepulse-upgrader-wrapper` 第 5 件脚本**（否则会在设备上形成 `8+5=13` 签名白名单之外的未签名可执行脚本）。

1. `packaging/openwrt/daepulse-upgrader.init`（安装目标 `/etc/init.d/daepulse-upgrader`，`START=95`、`STOP=11`、`USE_PROCD=1`）：
   - `boot()` 在系统开机阶段**前台同步**执行 `"$UPGRADER_BIN" --mode=boot-recover`（**只传这一个参数**，严格对齐 `cmd/daepulse-upgrader/main.go:parseMode` 的 `len(args)==1` 约定）并检查退出码。
   - `start_service()` 读取 vault `job` 文件中的 `<job> <nonce>`（严格校验各为 32 位小写 hex），生成唯一合法实例名 `upgrader-<job前12位>-<nonce前12位>`，通过 `procd_open_instance "$INSTANCE_NAME"` 直接以 `procd_set_param command /bin/sh -c '<内联脚本>' sh "$UPGRADER_BIN" "$INSTANCE_NAME" "$SERVICE_NAME"` 启动，并设置 `procd_set_param respawn 300 5 3`。
   - 内联脚本运行 `"$1" --mode=run`（单参数，对齐 `parseMode`）后执行 `sync` 终态刷盘；仅 rc=0 时调用 `ubus call service delete '{"name":"<service>","instance":"<唯一实例名>"}'`（**同时携带 `name` 与 `instance`**，绝不服务级通删；重试 3 次每次间隔 1s，3 次失败退出 70）；非零退出码原样返回交给 procd `respawn`；因此旧实例退出绝不会误删并发的新实例。
2. `cmd/daepulse-first-install/main.go`（交叉编译产物 `daepulse-first-install-linux-arm64`）与 `ops/mt6000-first-install`：
   - 独立静态 `linux/arm64` Go 二进制（无 `daepulse_vm_harness` tag，`CGO_ENABLED=0`），复用 `internal/upgrade` 的 `dirfd`/`O_NOFOLLOW`/fsync/`renameat` 共享原语；回滚不调用也不依赖设备上的 `daepulse-upgrader`。
   - `ops/mt6000-first-install` 在 `exec` 之前**强制先调用独立受审固定路径 `/usr/bin/daepulse-release-tool verify-device-material-13 "$HERE"`**，由该工具走**纯离线无 Git 核验路径**（不调用 `git`、不读取 `.git`、不要求仓库目录）验证同目录**精确 13 件发布物料 + `receipt.json`**（P(M)、P(F)、R(A) 三签与 `P≠R`、`F.receipt_sha256`、`F.recovery_auth_sha256`、3 行 `SHA256SUMS`、4 个 ELF 静态/平台/buildinfo 提交与版本、完整内嵌 `web_assets`、`F.files[5]` 精确路径/模式/SHA/长度等；不执行物料内任何程序，不要求旧 `mt6000-material.sha256` 格式），同时拒绝 `$HERE` 内验证器、根目录/文件软链与非普通文件；忽略一切 `DAEPULSE_*` 环境变量替代件且无本地未签回退二进制，全部通过后才 `exec` 唯一固定路径的已核验辅助件（`--verify-only <verifier>` 仅用于测试/CI 做非执行核验，仍由指定独立验证器校验精确 13 件 + receipt.json）；**严禁任何 SSH shell `cp`/`mv` 覆写受保护文件**。
   - `daepulse-first-install` 只接受**固定目标白名单** `/usr/bin/daepulse`、`/usr/libexec/daepulse-upgrader`（权限精确 `0755`，与 `deploy/openwrt/daepulse.init` 及 OpenWrt ELF 约定一致，不含秘密）与 `/etc/init.d/daepulse-upgrader`（`0755`），明确拒绝 `daepulse-upgrader-wrapper` 与任意目标路径；替换后**重新 open 文件描述符**复核 SHA-256/精确权限/属主，且私有状态恢复后复核 `0600`。安装前备份旧二进制与完整私有状态（**含 `quality/watch.json`**），E 回滚恢复这些私有状态（0600）但**硬排除 `/etc/daepulse/upgrade/operations.json`**（单调 `seq` 严禁随回滚倒退）；仅首装（文件不存在时）显式初始化初始高水位（`seq=1`），正常运行绝不自动补空文件。

## 4. D1 / D3 / E 私有状态清单与受保护项清单

以下清单基于 OpenWrt 部署脚本 `-data-dir /etc/daepulse`（`deploy/openwrt/daepulse.init`），其中 `DATA_DIR = /etc/daepulse`。备份/迁移时必须连同原子临时文件规则与权限一起保护，严禁把私有订阅 URI/密钥混入公开日志。

私有状态同时支持两种布局：旧布局 `<DATA_DIR>/<rel>` 与面板数据布局 `<DATA_DIR>/data/<rel>`；同一规范相对键 `<rel>` 若同时存在于两种布局，扫描/备份/还原均在**任何写盘之前** fail-closed 拒绝；归档通过 `state-layout.json` 记录每个条目的来源布局，还原时只写回原布局，并在还原目标/状态前再次做双布局冲突预检。所有状态路径共用统一上限：单文件 ≤16MiB、总文件数 ≤1024、总字节 ≤64MiB；非普通文件（含 FIFO/设备节点）、硬链接、软链接及越界路径一律拒绝。

### 4.1 面板私有本地状态（首装 D1 备份 → D3 切换后核对 → E 回退按原布局恢复；`policy.json` 为只读证据边界）

| 路径（相对 `DATA_DIR` 或 `DATA_DIR/data` 的规范相对键，或绝对路径） | 内容说明 | 权限要求 |
|---|---|---|
| `state.json` | 面板初始化向导、认证模式、设备别名、dae API secret | 文件 0600，目录 0700 |
| `audit.jsonl` | 审计操作日志（追加/压缩原子替换） | 0600 |
| `subscriptions/sources.json` | 订阅源 URL（含 token）与拉取元数据 | 0600 |
| `subscriptions/nodes_cache.json` | 解析后节点缓存（含节点地址/凭据） | 0600 |
| `quality/policy.json` | 质量评测策略配置（含 `PublishMode`、`EvidenceGeneration`）。**保护边界**：不进入 `state-manifest.json`/`state/` 归档，安装与回滚默认绝不覆盖/还原；备份时仅采集只读证据并另存独立 `0400` 只读副本 `policy-backup.json`（不回写 live） | live 文件 0600；备份只读副本 0400 |
| `quality/scores.json` | 节点评分与历史窗口 | 0600 |
| `quality/exit.key` | 质量报告历史绑定密钥（32 字节） | **0600** |
| `quality/runs/index.json` 与 `quality/runs/<run_id>.json` | 质量评测运行索引与每次运行结果 | 0600 |
| `quality/watch.json` | 受监控分组定时抽样时间槽配置（JSON `[]string`，`watch.go` 以 0600 权限读取，`Lstat` 拒绝组/其他权限位与 >4096 字节；抽样结果写内存 `m.watch` 并间接写 `scores.json`） | **0600**（`Perm()&0077==0`） |
| `studio/state.json` | Studio 候选/发布状态 | 0600 |
| `telemetry/config.json`、`telemetry/snapshots.jsonl` | 遥测运行配置与本地指标快照 | 0600 |
| `/etc/daepulse/upgrade/operations.json` | **新增固定路径**升级操作状态文件（`seq` 单调递增序号 + `phases`，严格 `DisallowUnknownFields`、防回退、目录 0700 逐级无软链接、文件 0600 `nlink==1`、dirfd 临时文件 fsync → `renameat` → 父目录 fsync；损坏/软链接/权限异常/序号倒退一律 fail-closed） | 目录 0700，文件 **0600** |
| `/etc/daepulse/upgrade/.first-install.lock` | **首装/回退共享维护 flock 固定路径**（`daepulse-first-install` install 与 rollback 全程持有 `LOCK_EX|LOCK_NB`，锁忙立即非零 fail-closed；回滚模式绝不创建目录或锁文件，仅以 `O_RDONLY\|O_NOFOLLOW` 打开并校验 `S_IFREG`、`nlink==1`、`fstat` 与 `fstatat(AT_SYMLINK_NOFOLLOW)` 的 dev+ino 一致、`uid==0`（测试前缀下为当前 euid）、`mode&07777==0600`；生产 CLI 强制 `--data-dir=/etc/daepulse` 防止换路径绕过锁） | 目录 0700，文件 0600 |
| `/etc/daepulse/upgrade/enablement.json` | **本机升级启用凭证**（严格 JSON 恰好 4 键：`"schema":1`（仅字面整数 `1`，拒绝 `0`/`1.0`/`1.5`/`1e0`）、`"install_id":"<A-Za-z0-9 开头 [A-Za-z0-9._-] 最长 64 位且不含 ..>"`、`"upgrader_sha256":"<64位小写hex>"`、`"upgrader_init_sha256":"<64位小写hex>"`；dirfd+`O_NOFOLLOW` 逐层目录打开（叶子目录 `mode&07777==0700`），文件以 `O_RDONLY\|O_NOFOLLOW\|O_NONBLOCK` 打开并立即 `Fstat` 拒绝 FIFO/非普通文件，`uid=0 gid=0 mode&07777=0600 nlink=1`；目标 `/usr/libexec/daepulse-upgrader` 与 `/etc/init.d/daepulse-upgrader` 均要求 `uid==0 && gid==0 && mode&07777==0755` 且 SHA-256 实算一致，并校验 P/R 双锚非空互斥；**不绑面板 SHA**，Web 永不签发或自动创建） | 目录 0700，文件 **0600 root:root** |
| 升级 vault（`upgrade-state.json`、`upgrade.lock`、`job-deadline`、`new-<job>`、`backup-<job>`、提交见证等） | 受管升级状态机持久状态与备份 vault（首装前若不存在则属全新状态） | 目录 0700，文件 0600 |

注：`quality/watch.json` 在代码中由 `internal/quality/watch.go` 的 `watchLoop`（第 45-65 行）每分钟读取一次（`filepath.Join(m.store.Dir(), "watch.json")`，第 60 行；权限校验在第 24-28 行 `watchDueIn`）；生产代码只读该配置文件，由管理员/工具预先放置，首装备份脚本必须将其纳入私有状态备份与 E 回退恢复列表。面板禁用时 `operations.json` **不会在正常启动中被主动创建或写盘**。

**明确不属于私有状态归档/还原范围且受保护**：`studio/rules.json`、`studio/previous.dae`、`studio/route-history.json`、`studio/route-pending.json`、`studio/route-snap-<id>.dae`、`studio/routing-<sha>.json`、`studio/routing.lock`、`/etc/dae/.daepulse-routing.lock`，以及任意 `*.dae` 与 `rules.json`。它们由 `dae`/Studio 管理；`daepulse-first-install` 白名单显式拒绝这些路径，安装与回滚绝不复制、归档、恢复或覆盖它们。

### 4.2 受保护项（D1/D3/E 全程绝不改动或必须原样保护）

- `dae` 二进制 `/usr/bin/dae`（及其软件包、procd 服务 `/etc/init.d/dae`）。
- `dae` 主配置 `/etc/dae/config.dae` 及 `/etc/dae/` 下规则/分组配置（规则、策略分组、`node`/`sub` 定义）。
- 地理数据文件：`/usr/share/dae/*`、`/usr/share/v2ray/*`、`/etc/dae/*.dat` 等（除非显式触发经审核的 GeoData 更新，首装绝不触碰）。
- 面板现有 init 脚本 `/etc/init.d/daepulse`（`deploy/openwrt/daepulse.init`）：本轮新增的 `daepulse-upgrader.init` 安装为独立 `/etc/init.d/daepulse-upgrader`，**绝不覆盖 `/etc/init.d/daepulse`**。
- 升级器目标路径 `/usr/libexec/daepulse-upgrader`（首装阶段若写入亦走静态辅助件原子 `renameat`）。设备上**不存在也不安装**独立的升级器 wrapper 脚本（严格 4 件白名单）。
- `/etc/daepulse/upgrade/enablement.json` 本机启用凭证及 `/etc/daepulse/upgrade/.first-install.lock` 锁 inode：**E 回退绝不覆盖、删除或重置**本机启用凭证与维护锁；D1/D3 升级准备/部署阶段亦不得绕过凭证直接写入。新增任务准入（`daepulse-upgrader` 的 `apply`/`rollback`/新 `run` 及面板写端点）强制校验该凭证；`boot-recover`、`clear-manual-failure` 与在途 `--mode=run` 恢复不受缺证阻断。
- 任何系统凭据、SSH key、ubus/procd 配置、防火墙/nftables 规则与网络接口配置。

**`enablement.json` 生命周期与首装工具边界（A2-2）**：首装工具 `daepulse-first-install` **不自动生成** `enablement.json`（最小变更，避免安装 0.4.0 候选前把尚不存在的升级器/init 摘要固化为错误值）。凭证在独立交付物 `/usr/libexec/daepulse-upgrader` 与 `/etc/init.d/daepulse-upgrader` 落盘并由离线/运维流程核验 SHA-256 后，以 `root:root` `0600` 显式写入 `/etc/daepulse/upgrade`（`0700`）；任何后续升级器/init 二进制或脚本替换都必须同步离线更新该凭证，否则面板写端点（匿名 `401`，认证后 `503 ERR_LOCAL_ENABLEMENT_REQUIRED`）与 `daepulse-upgrader` **新任务写准入**（新 `apply`/`rollback`/无在途新 `run`）一律 fail-closed；而 `daepulse-upgrader` 的恢复入口（`--mode=boot-recover`、`--mode=clear-manual-failure` 及盘上已有匹配 armed/in-flight 任务的 `--mode=run`）**不受 `enablement.json` 缺失阻断**，不可信在途任务按状态机契约转 `failed_manual_required`。`/etc/daepulse/upgrade/enablement.json`、`.first-install.lock` 与 `operations.json` 均为保留路径，绝不进入私有状态归档 `state-manifest.json`/`original.json` 或还原列表（归档/还原预检一旦发现保留键或路径穿越一律硬拒）。

**代次指针 `active-generation.json` 与 `pending-generation.json` 生命周期（位于 `<target-dir>/backups/` 根下）**：首装工具在替换目标二进制前先将规范 JSON `{"install_id":"<id>","payload_sha256":"<64位小写hex>"}` 原子写入 `pending-generation.json` 并 fsync 目录，全部安装成功并原子写入 `active-generation.json`（含显式 `"state":"active"`）后再删除 `pending-generation.json` 并二次 fsync。规范 JSON 空白策略为**严格禁止任何外围空白**（连一个尾随 `\n` 也不允许）：解析器要求原始字节与 `json.Marshal` 规范编码逐字节相等（`bytes.Equal(raw, canon)`，不做 `TrimSpace`），`payload_sha256` 严格 64 位小写 hex。`generation.marker` 与 `pending-generation.json` 为严格 2 键规范 JSON，`active-generation.json` 为带 `state`（`"active"` 或 `"rolled_back"`）的 3 键规范 JSON（兼容读取旧 2 键并视为 `"active"`）。**安装不覆盖 pending**：新装（install）看到已存在 `pending-generation.json` 一律非零退出拒写，原 pending 字节保持不变，只能先由回滚路径处理。**回滚 pending 处理（E.1 中断补偿）**：当 `pending-generation.json` 属于**不同 `install_id`**（或损坏/载荷 sha 与 `generation.marker` 不一致）时仍一律拒退；当 pending 属于**同一 `install_id`** 且与 `generation.marker` 匹配时，视为本代中途断电/中断安装，回滚依据盘上的 `original.json`、`state-manifest.json` 与 `generation.marker`/`__installed_sha__` 交叉校验（且先核验备份归档完整性与 sha）做 **E.1 逆序补偿**：有原件（非 `__absent__`）时，当前在位 SHA 已为原件则幂等跳过，等于已装载荷 sha（`marker`/`__installed_sha__`）则从 `target-<orig_sha>` 恢复原件，其余外部改动拒写；原本 `__absent__` 的目标仅当 `__installed_sha__` 存在且为严格 64 位小写 hex、等于 `generation.marker` 的载荷 sha、且当前在位文件 SHA 与之完全相等时才删除（已不存在则幂等跳过；`original.json` 缺失 `__installed_sha__`、非 hex64 或不匹配一律 fail-closed 拒删）；随后恢复私有状态、核验 `operations.json` 未被改动，原子写入 `active-generation.json` 的 `{"install_id":...,"payload_sha256":...,"state":"rolled_back"}` 并 fsync，最后删除 `pending-generation.json` 并 fsync。无 pending 的正常回滚仍要求 `active-generation.json` 存在且 `install_id`/`payload_sha256` 匹配本代 marker（拒绝跨代与同载荷不同 `install_id` 回滚）。**重复回退语义（显式 `rolled_back`）**：首次回滚或补偿成功后 `active-generation.json` 明确记录 `state:"rolled_back"`；再次对同一 `install_id` 执行回滚时**只做只读健康/原件核验**（核验目标在位文件仍为原件备份 sha 或已按 `__absent__` 删除，并只读核验备份归档/清单完整性），**绝不调用 `restorePrivateState` 覆盖或删除首次回滚之后新产生的私有状态**（例如新的 `quality/runs` 文件或更新后的 `state.json`），返回 0；其他旧代次仍被 `active-generation.json` 拒绝。

## 5. 启停副作用与首装屏障约束（避免 `dae reload`）

- 正常面板启动、`SIGINT`/`SIGTERM` 正常停机**不会**执行 `dae reload` 或重写 `config.dae`（`internal/studio/deployer.go:779-789` 仅在 `Publish`/`Rollback`/routing 提交/GeoData 更新路径被调用）。
- 但面板后台存在条件性任务（定时质量评测完成后的 `MaybeAutoPublish`、GeoData 1h 自动更新、订阅刷新、`SIGUSR1` 手动评测以及 SSE 流连接）。因此首装/切换停机前：
  1. 先阻断新业务写：匿名请求**始终先返回 401 再返回 503**（绝不向未认证请求泄露排空状态）；认证写请求在排空时返回 503；
  2. 通过 `Server.DrainWriters(ctx)` 统一排空 quality 评测与 `onRunCompleted` 回调 goroutine、subscriptions、studio/geodata（含 WaitGroup 等待）、telemetry（含立即执行 goroutine）、`SIGUSR1`/`RequestManualEvaluation` 审计写、全部在途写请求以及**两路 SSE**（`/api/stream` 与 `/api/logs/stream`）；
  3. 启动阶段严格只读屏障位于 `cmd/daepulse/main.go` 的 `config.Load` 之后、`state.Open` **之前**：先以 `O_RDONLY|O_NOFOLLOW` 打开既有 `upgrade.lock` 获取非阻塞 `LOCK_SH`（不 `O_CREAT`、不取排他锁）：持有 `LOCK_SH` 时正常读盘校验 witness/校验和/`failed`/`pending-`；遇到外部升级器/恢复器持有 `LOCK_EX`（`flock` 返回 `EWOULDBLOCK`）时进入**只读受限快照模式**（`Allowed=false`、`Restricted` 仅在签名面板与 `web_assets` 校验通过时为真），通过 `dirfd`+`O_NOFOLLOW` 原子快照读取并强制核对已提交 `witness(sid,b)`（不一致时重读一次仍不一致即闭锁）、拒绝任何 `pending-` 否决标记与 `failed-` 封印，绝不进入非受限开放态；只有成功获取 `LOCK_SH` 且相位为 `open` 才允许正常放行。非 `open` 相位或屏障异常时**绝不调用 `state.Open`**、不启动 `server.New` 后台 goroutine、不注册 `SIGUSR1`。受限服务仅对经核验的本机 **loopback 来源 IP**（并核验真实 `/proc/self/exe` 与签名 `panel` 的 SHA/Ed25519/web_assets 匹配）提供**含真实 `server.Version`（即编译版本 `0.4.1`）的 `GET`/`HEAD /api/health`** 与按签名 `web_assets` 指纹及严格 MIME 提供的静态资源（含根页 `/`）；`failed_manual_required`、封印标记、witness 未提交/损坏、签名面板或 `web_assets` 校验失败或期望身份为空等硬闭锁一律拒绝放行健康与未签静态（独占锁冲突但快照已提交且签名校验通过时进入受限态正常提供上述自检健康与签名静态）（健康 `503`、未签静态 `423`），业务/未知路由返回 `401`（与 `protocol_linux.go route()` 及 `healthy()` 自检契约一致）、非回环返回 `403`。

## 6. 静态辅助件 D1 / D3 / E 命令示例（仅占位符，无内网 IP）

构建与分发（构建端，离线 Go 1.24.13）：

```sh
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -o daepulse-first-install-linux-arm64 ./cmd/daepulse-first-install
```

设备侧首装发布会物料目录必须恰含 Route O 最终 13 件（B 4 + X 4 + 离线回传 5：`release-manifest.json.sig`、`first-install-manifest.json`、`first-install-manifest.json.sig`、`recovery-auth.json`、`recovery-auth.json.sig`）以及同目录单独的确定性 `receipt.json`（不计入 13 件 Release 集合）；其中 `mt6000-first-install` 是固定调用 `/usr/bin/daepulse-release-tool verify-device-material-13` 的验证包装脚本，`daepulse-first-install-linux-arm64` 是同目录已校验静态 helper ELF。不再存在旧 `mt6000-material.sha256` 4 件签名清单形式。在设备受控终端上运行（`--target` 仅限固定白名单路径）。设备侧首跳固定为物料目录内的 `./mt6000-first-install`（与 `ops/mt6000-first-install` 同源的包装脚本）：它在 `exec` 前固定调用 `/usr/bin/daepulse-release-tool verify-device-material-13 "$HERE"` 离线核验精确 13 件 + `receipt.json`，全部通过后才 `exec` 同目录已校验的 `daepulse-first-install-linux-arm64`；不接受任何环境变量覆盖（`--verify-only` 仅用于测试/CI）。以下命令均在已通过核验的物料目录内执行：

```sh
# D1 前：只读检查当前面板二进制与目标（inspect/verify 绝不写盘）
./mt6000-first-install --mode=inspect --target=/usr/bin/daepulse

# D1/D3 安装（必须显式给出与目标完全一致的确认参数 + 预期 sha256 + 批次 install_id）：
# --src 指向已通过 ./mt6000-first-install 离线核验的物料目录内 ./daepulse-linux-arm64；
# 备份按 <target-dir>/backups/<install_id>/ 隔离代次（0700，双 fsync，state-manifest.json 记录每个私有状态文件指纹，
# state-layout.json 记录每个条目来源布局）；
# 支持 <DATA_DIR>/ 与 <DATA_DIR>/data/ 双布局，同一相对键双布局冲突在任何写盘前 fail-closed，还原前同样先做冲突预检；
# 私有状态归档涵盖 state.json、audit.jsonl、subscriptions/sources.json、subscriptions/nodes_cache.json、
# quality/scores.json、quality/exit.key（32 字节原始本机密钥文件，非 JSON）、quality/watch.json、
# quality/runs/index.json 与 quality/runs/<run-id>.json、studio/state.json、telemetry/*（绝不包含 operations.json）；
# quality/policy.json 为只读证据边界：不进入 state-manifest/还原，安装/回滚默认不覆盖，原件另存独立 0400 只读副本 policy-backup.json；
# dae/规则文件（任意 *.dae、rules.json、studio/route-*、studio/routing-* 等）严禁备份/恢复/覆盖；
# 统一状态上限：单文件 16MiB、总文件数 1024、总字节 64MiB；容量预检按共享 st_dev 聚合旧制品+私有状态+回滚保留的字节与 inode；
# 所有权限修改均在已打开 FD 上 fchmod（绝不先 os.Chmod 跟随软链）；
# operations.json 高水位首装仅在不存在时于 operations.lock flock 内 O_EXCL 创建（绝不重置并发已写入的更高 seq）。
./mt6000-first-install \
  --mode=install \
  --target=/usr/bin/daepulse \
  --src=./daepulse-linux-arm64 \
  --install-id=<INSTALL_ID> \
  --expected-sha256=<NEW_BIN_SHA256_HEX> \
  --confirm-target=/usr/bin/daepulse

# D3 核验（只读）：
./mt6000-first-install --mode=verify --target=/usr/bin/daepulse --expected-sha256=<NEW_BIN_SHA256_HEX>

# E 回退（只读同一 install_id 代次备份目录并直接 renameat 还原，绝不调用 /usr/libexec/daepulse-upgrader，
# 回滚前后校验目标/私有状态指纹与 operations.json 不变，任何指纹意外变化均非零硬拒）：
./mt6000-first-install \
  --mode=rollback \
  --target=/usr/bin/daepulse \
  --install-id=<INSTALL_ID> \
  --expected-sha256=<OLD_BIN_SHA256_HEX> \
  --confirm-target=/usr/bin/daepulse
```

回退完成后按 procd 正常重启并观察 `ubus call service list` 状态。清理契约：任何一步哈希、权限、容量、布局冲突或指纹校验失败均 fail-closed，立即停止并保留现场；绝不自动重试、自动覆盖、自动删除备份目录/`policy-backup.json` 只读副本/`pending-generation.json`/锁文件，也绝不自动恢复或回写 `quality/policy.json`；仅在人工核验并完成显式批准的独立运维处置后，才可按受控流程手动清理。

## 7. 生产升级器替换后的 `enablement.json`（D6）重绑定与离线复核

`/etc/daepulse/upgrade/enablement.json` 是唯一的本机 D6 启用凭证（root:root `0600`，所在目录 `0700`），严格 4 字段规范 JSON（无未知字段/重复键/大小写变体/尾随数据）：

```json
{"schema":1,"install_id":"<INSTALL_ID>","upgrader_sha256":"<UPGRADER_SHA256>","upgrader_init_sha256":"<INIT_SHA256>"}
```

它只绑定两个交付物的当前磁盘 SHA-256：`/usr/libexec/daepulse-upgrader` 与 `/etc/init.d/daepulse-upgrader`（不绑定面板二进制）。首装工具不会生成或改写该凭证。任何一次升级器二进制或 S95 init 脚本被替换（包括受控 SSH 原子安装 0.4.1、手工替换或回退）后，旧凭证立即失效，面板写端点会在认证后返回 `503 ERR_LOCAL_ENABLEMENT_REQUIRED`（匿名始终先 `401`），`daepulse-upgrader` 的新任务写准入同样 fail-closed。重绑定必须在设备本机以 root 离线完成，绝不通过面板/网页接口：

1. 确认升级器与 init 已是最终落盘文件且 mode 为 `0755`、`root:root`、非符号链接、`nlink=1`，并记录其 SHA-256：
   ```sh
   sha256sum /usr/libexec/daepulse-upgrader /etc/init.d/daepulse-upgrader
   ```
2. 在 `/etc/daepulse/upgrade`（`0700`）内用固定 4 字段规范 JSON 原子写入新的 `enablement.json`（`root:root` `0600`，只含上述字段，`schema` 必须为数字 `1`），随后 `sync`；不得改动/删除 `/etc/daepulse/upgrade/upgrade.lock`、`/etc/daepulse/upgrade/vault` 或 `operations.json`。
3. 离线复核 D6 与滚动回退地板物料，确认两者彼此独立：
   - 复核 `/etc/daepulse/upgrade/material-0.4.0`（固定 13 件签名资产 + `receipt.json`）与 `/etc/daepulse/upgrade/vault` 内 `floor-*`、`original-panel`、`original-upgrader`、`original-init`、`floor-meta.json` 仍可由 P 签名的 `release-manifest.json`/`.sig` 与 R 签名的 `recovery-auth.json`/`.sig` 离线重新验证，且不存在指向 `/usr/bin/daepulse` 等的硬链接（每个文件 `nlink=1`、独立 0400 副本）。
   - 复核 `/etc/daepulse/upgrade/material` 中待升级目标物料的 P/R 签名与 `receipt.json`；目标元数据（`admit-<job>-*`）仅在有效准入后由面板写入，绝不信任本机自报摘要。
4. 复核面板认证请求：匿名请求仍为 `401`；D6 缺失/无效/与磁盘摘要不匹配时认证后写请求为 `503 ERR_LOCAL_ENABLEMENT_REQUIRED` 且不产生锁、任务、job 文件、下载或任何状态写入；锁冲突或手工锁仍为 `409`/手工锁拒绝状态；恢复入口 `--mode=boot-recover` 与在盘匹配的 `--mode=run` 不依赖 D6。

## 8. 条件性 `clear-manual-failure` 清理流程（仅本机 root，绝不提供网页解锁）

`failed_manual_required` 仅允许通过本机 root CLI 按**精确失败 job** 清理，面板不暴露任何网页/API 解锁入口。清理不会删除 `upgrade.lock`、`operations.lock`、`failed-<nonce>` 之外的失败证据或任何历史操作 ID；`operations.json`/vault 中 `job_id` 均以终态保留以防重放，且绝不启用或改写 `enablement.json`。

仅当同时满足以下条件时才执行（任一不满足必须保持锁定并人工核验现场）：

1. 通过面板只读 `status` 与本机 vault 记录确认当前为 `failed_manual_required`，且失败 job 为完整 32 位小写 hex `<FAILED_JOB_ID>`；不接受缺失、短名或模糊前缀。
2. 确认对应升级器/worker 进程已不存在（无 `--mode=run --job <FAILED_JOB_ID> --nonce ...` 实例、`ubus call service list` 中无对应 `upgrader-<job12>-<nonce12>` 实例）；记录中的 worker PID/ticks 已死亡且进程探测无 I/O 错误。
3. 确认没有未完成组件替换：vault 无 `restore-*` 残留、`record.Restore` 为空；vault `panel` 与托管目标 `/usr/bin/daepulse`（若存在）仍是 P 签名的旧镜像（若记录含备份则备份仍可读且校验通过）；无过程中断的交换文件。
4. 先核验 D6 与回退地板状态只读一致，然后仅执行一次精确命令：
   ```sh
   /usr/libexec/daepulse-upgrader --mode=clear-manual-failure --job=<FAILED_JOB_ID>
   ```
   该命令在同一把 `upgrade.lock` 内复核上述条件，仅将 vault 的失败记录恢复为干净 idle（保留 lock 文件本身），并将 `operations.json` 中**仅此 job** 的 `failed_manual_required` 原子映射为 `aborted_recovered`（保留全部历史 job ID，拒绝并保留任何其他无关失败记录），同时写入脱敏审计记录 `/etc/daepulse/upgrade/vault/manual-clear-audit.json` 与 `/etc/daepulse/upgrade/manual-clear-audit.json`（仅 opaque job_id、阶段转换、脱敏 nonce 摘要与 UTC 时间，不含 token/密钥/nonce 明文）。
5. 清理完成后重新读取 `status`，确认当前为 `idle`、可重新发起正常 token 流程；如仍有其他 `failed_manual_required` 或条件不满足，清理必须失败且不得继续手工删除锁文件或伪造状态。
