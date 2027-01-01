# Route O 发布与离线签名（`mt6000-material` 8 + 5 = 13）

生产发布信任锚 P（`productionKeys()`，KEY_ID `cb56dab67cecfd15eb1ffacba37ac6f495d2784083219f506c60730575d3a4fc`）与独立恢复锚 R（`productionRecoveryKeys()`，KEY_ID `49ecc92cabd37040fd95a082d71957250e7497148f708b39d862309a231fd961`）均已以 32 字节原始 Ed25519 公钥固化；P 与 R 必须严格互斥（原始字节与 key_id 均零重合）。云端只保存公钥的 SHA-256 小写十六进制指纹（仓库变量 `RELEASE_KEY_ID`），不得保存私钥、种子、可取钥的令牌或签名服务凭据。正式发布仍须逐项独立审批。

## 版本边界、精确资产集合与信任

核查基线 `211f48abdc33c8d2e8ceee135f47bd156d0a5d1f` 时，GitHub 仅有 v0.2.0、v0.3.0、v0.3.1，资产均为双架构二进制和 SHA256SUMS。受管恢复从 0.4.0 开始，未发现已发布或受管 v2。首次发行前在唯一的 internal/upgrade 清单定义中定稿 v2。所有新清单必须包含签名覆盖的 key_id 和非空 web_assets_sha256。key_id 是独立可信的 32 字节 Ed25519 公钥原始字节的 SHA-256。仅用有界 ID 选择唯一公钥，先验原始字节签名再严格解析。不得自动迁移无 ID 的历史证明。如发现此类受管设备，暂停发行并另审恢复策略。

`internal/upgrade/manifest.go` 保持零改动：旧清单 schema 2、`len(Assets) == 2` 与旧 `VerifyRelease`/`fetch` 行为不变。旧消费者（`internal/upgrade`、`internal/server`、`cmd/daepulse-upgrader`）**从不枚举 GitHub Release API 资产列表**，只按固定 `/releases/download/<tag>/<name>` 取原始两架构面板 ELF、`release-manifest.json`、`release-manifest.json.sig`；Release 中多出的资产不会被请求或计数（已由单元测试模拟 13 资产 Release 验证）。旧边界固定为 **4（未签草稿）/ 5（签名后）** 文件，新 `mt6000-material` 边界固定为 **8（构建 Artifact）/ 13（最终公开）**，两套模式绝不静默回退或混用。

精确定义（全部为精确文件名常量，禁止前缀通配）：

- 原构建集合 B（4）：`daepulse-linux-amd64`、`daepulse-linux-arm64`、`release-manifest.json`、`SHA256SUMS`。
- 白名单 X（4，`mt6000-material` 精确 4 件）：
  1. `daepulse-upgrader-linux-arm64` → `/usr/libexec/daepulse-upgrader`，mode `0755`；
  2. `daepulse-upgrader.init` → `/etc/init.d/daepulse-upgrader`，mode `0755`（源 `packaging/openwrt/daepulse-upgrader.init`）；
  3. `daepulse-first-install-linux-arm64` → `/etc/daepulse/first-install/<install_id>/daepulse-first-install`，mode `0700`（F 中记录精确模板字符串字面量）；
  4. `mt6000-first-install` → `ops/mt6000-first-install`（ops 批次目录），mode `0700`（源 `ops/mt6000-first-install`）。
  不存在、不安装也不调用任何独立的 `daepulse-upgrader-wrapper` 第 5 件脚本。
- 构建 Artifact 集合 8 = B(4) + X(4)：`daepulse-linux-amd64`、`daepulse-linux-arm64`、`release-manifest.json`、`SHA256SUMS`、`daepulse-upgrader-linux-arm64`、`daepulse-upgrader.init`、`daepulse-first-install-linux-arm64`、`mt6000-first-install`。其中 `release-manifest.json` 的 `assets` 仍只含两架构面板 ELF。
- 离线回传集合 5：`release-manifest.json.sig`（旧格式：P 对未改写的原始 `release-manifest.json` 字节直接签名，无域前缀）、`first-install-manifest.json`（F）、`first-install-manifest.json.sig`（P 对 F 的域分离签名）、`recovery-auth.json`（A）、`recovery-auth.json.sig`（R 对 A 的域分离签名）。
- 最终公开集合精确 13 = 8 + 5：`daepulse-linux-amd64`、`daepulse-linux-arm64`、`release-manifest.json`、`SHA256SUMS`、`daepulse-upgrader-linux-arm64`、`daepulse-upgrader.init`、`daepulse-first-install-linux-arm64`、`mt6000-first-install`、`release-manifest.json.sig`、`first-install-manifest.json`、`first-install-manifest.json.sig`、`recovery-auth.json`、`recovery-auth.json.sig`。
- `SHA256SUMS` 沿用既有规则：仅覆盖两架构面板 ELF 与 `release-manifest.json` 三个纯文件名条目，逐字节固定；不覆盖 X 或回传 5 件。
- `receipt.json` 仅是工具内部回执（`receipt-internal` 生成到发布集合目录之外），**绝不放入 Draft、绝不进入 13 件集合、绝不把自身摘要计入任何清单或自身哈希**；若被混入上传集合，13 件精确集合检查会直接拒绝。

### F 与 A 的签名域及严格解析

- 首装清单 F（`first-install-manifest.json`）字段严格为：`schema`（固定 `1`）、`purpose`（固定 `"first-install"`）、`key_id`（P 的 key_id，且必须等于 M 的 key_id）、`product`（固定 `"daepulse"`）、`os`（固定 `"linux"`）、`arch`（固定 `"arm64"`）、`version`、`commit`（40 位小写 hex）、`release_manifest_sha256`（原始 M 字节 SHA-256）、`recovery_auth_sha256`（原始 A 字节 SHA-256）、`files`（精确 4 个对象数组，每项严格 `{name, sha256, size, target_path, mode}`，依次对应 X 精确 4 件且路径/权限/名称逐字匹配）。签名固定在 ASCII 域 `"mt6000-material-v1\n"`（末尾单 LF `0x0a`）后直接拼接**未改写的原始字节 `raw_bytes(F)`**，外部原始 64 字节 `.sig`；任何签后空白改动都会使验签失败。严禁重编码 JSON 再签名或验签；严禁内嵌 hex 签名。
- 恢复授权凭证 A（`recovery-auth.json`）复用 `internal/upgrade` 的 `RecoveryCredential` 13 字段 schema（`schema=1`、`purpose="recovery"`、`key_id`=R key_id、`product="daepulse"`、`os="linux"`、`arch="arm64"`、`version`、`commit`、`release_manifest_sha256`、`panel_name="daepulse-linux-arm64"`、`panel_sha256`、`panel_size`、`web_assets`）；域为 ASCII `"daepulse-recovery-auth-v1\n"` 后直接拼接原始字节 `raw_bytes(A)`，外部原始 64 字节 `.sig`。R 侧只对已通过校验且原样传递的 raw A 字节调用 `SignRecoveryRaw`，绝不重新序列化 A。
- 严格解析（F 与 A 共用 `internal/upgrade` token 流预检与 `exactObject`）：`utf8.Valid`；拒绝精确重键、`strings.ToLower` 折叠重键、大小写别名/未知键；拒绝 `null`、空数组、非正或超限数值、非白名单 `files` 结构；顶层只能有单个对象，其后仅允许空白到 `io.EOF`；`size > 0` 且不超过上限；拒绝 63/65/128 等非 64 字节签名。
- 交叉一致性（完整 13 件校验强制）：`sha256(raw M) == A.release_manifest_sha256 == F.release_manifest_sha256`；`M.version == A.version == F.version`；`M.commit == A.commit == F.commit == 受审 commit`；`F.key_id == M.key_id == P key_id`；A 的 `panel_name/panel_sha256/panel_size/web_assets` 与 M 的 arm64 资产及面板实际字节一致；F 的 4 个 X 项名称、路径、mode、sha256、size 与 8 件中的实际 X 字节逐项一致；`F.recovery_auth_sha256 == sha256(raw A)`；13 件精确集合相等（缺一或额外第 14 件均拒绝）；`release-manifest.json.sig` 由 P 按旧格式验证、A 由 R 验证、F 由 P 按 F 域验证；P/R 互换、R 签 F、P 签 A、R=P 均拒绝；旧 5 件降级集合被 13 件校验拒绝，且 13 件模式绝不回退到旧 4/5 模式。

## 上线前的 GitHub 控制

在 Settings → Rules → Rulesets 分别创建两个 Active 的 Tag ruleset，都只 Include `refs/tags/v*`（界面输入标签模式 `v*`），无排除项。

1. A 只启用 Restrict creations。Bypass list 仅列经核准的专用发布 GitHub App，Always allow。其凭据由受控发布终端保管，工作流和一般维护者均无权取得。
2. B 只启用 Restrict updates 与 Restrict deletions。Bypass list 完全为空（No Bypass），包括管理员、发布主体、Actions 和所有 App。不得把 A 的例外复制到 B。
3. 用隔离验收仓复制规则。验证普通写入者与 Actions 无法创建，发布主体可创建受审测试标签。验证所有主体（含管理员与发布主体）更新、强推、删除均失败。保留规则导出、规则命中和审计记录。未验收不得创建正式标签。

正式启用前，隔离所有旧 ref 的新 dispatch 和历史运行重跑。清点所有分支、标签及其工作流版本，撤销一般用户、机器人、PAT 与 App 的工作流触发及重跑能力，只允许受控代理凭据调用经审核的 main dispatch，代理拒绝任意其他 ref 和 rerun 接口。验收时用旧标签与旧分支分别尝试新 dispatch，再尝试旧 run 重跑，证明均无法取得写令牌。若平台授权无法实现隔离，保持发布禁用。等待旧运行过期无法阻止旧 ref 上新建运行。

保护 main 及工作流修改，限制可写主体。清点并取消旧标签运行，等旧运行全部超过平台重跑窗口后才启用发布权限，期间保持 Actions 禁用或隔离旧工作流。禁止重跑旧工作流获取权限。新 YAML 无法约束历史 YAML，标签保护也无法撤销过去运行的写权限。新流程只接受首次运行，新建标签走 build 与 prepare-draft，手动 main 只走 finalize-publish。失败保留草稿，禁止重跑覆盖。工作流权限保持最小化：build 仅 `contents: read`；prepare-draft 沿用既有 `contents: write, actions: read`；finalize-publish 沿用既有 `contents: write`；所有 Action 固定 40 位 commit SHA，不新增权限。

发布主体在创建标签前独立获取受保护 main 和目标提交，核准剥离后的完整 SHA、祖先关系、版本、工具链、锁文件和全部 Action 40 位 SHA。复核以下证据并与批准记录逐字比较，拒绝历史工作流或工具差异。记录工具二进制摘要及源码树对象 ID，冷机从独立可信渠道取得这些记录和该提交的完整 Git 对象（可用已核验的 Git bundle）。

```sh
git merge-base --is-ancestor "$commit" origin/main
git show "$commit:.github/workflows/release.yml" | sha256sum
git rev-parse "$commit:cmd/daepulse-release-tool" "$commit:internal/upgrade"
git archive "$commit" cmd/daepulse-release-tool internal/upgrade | sha256sum
git diff --exit-code "$commit" origin/main -- .github/workflows/release.yml cmd/daepulse-release-tool internal/upgrade
git show "$commit:internal/server/server.go" | grep '^const Version = '
git show "$commit:frontend/package.json" | grep '"version"'
sha256sum "$tool"
```

## 独立受信验证器引导顺序（硬性）

**严禁先执行来稿 13 件物料中的任何可执行文件（包括 `mt6000-first-install`、`daepulse-first-install-linux-arm64`、`daepulse-upgrader-linux-arm64`、任何初始化脚本或设备侧包装脚本）来验证物料自身。** 顺序固定为：

1. 先由独立可信渠道取得受审源码提交构建的 `daepulse-release-tool` 二进制/源码（其摘要事先与批准记录比对），并独立核对 CI `prepare-draft` 的受保护日志、不可变 Artifact 身份与 Draft 元数据。工具只解析字节，不执行物料中的任何程序。
2. 用该独立工具对 8 件 Artifact / 5 件离线回传 / 最终 13 件逐字节校验 SHA-256、exact 13 文件集合、签名域、交叉一致性、`SHA256SUMS`、脚本 git blob 原样性以及面板 ELF/内嵌 web 指纹；在完成此步骤前不得在设备上执行物料。
3. 仅在独立验证全部通过后，才由设备侧受控流程按批准记录使用固定系统 `/usr/bin/openssl` 与物料完成设备执行；设备侧拒绝从物料目录内取验证器、拒绝软链与非普通文件、拒绝任何 `DAEPULSE_*` 替代件、拒绝未签回退。

## 冷机操作（P 与 R 物理隔离）

使用隔离、无网络、无交换区或转储的可信环境，禁止 shell tracing。所有输入和输出目录在源码树外，工具由独立受审源码构建。不可执行来稿中的程序。先在无钥环境以 Go 1.24.13、Node 22.22.1 和事先审核的离线依赖缓存复建前端，完成后再接入密钥介质。签名前独立复核源码提交和前端产物，禁止在接入密钥后运行 npm 或来稿脚本。

**P 机与 R 机必须是相互物理隔离的两台离线冷机**：P 机只接入发布签名种子（P）与发布公钥，永不见 R 种子；R 机只接入恢复签名种子（R）与恢复公钥，永不见 P 种子；两机之间仅通过离线介质传递原始字节文件（A、A.sig、F、返回目录），不传递种子、私钥或联网凭据。种子为 `0600` 普通文件、恰好 32 个原始字节，或路径为 `-` 从受保护 stdin 读取；禁止在参数、日志、环境或网络传递种子内容。任何错误立即停止，不得用测试锚替代生产验证。

1. `prepare-draft` 工作流从不可变 8 件 Artifact 校验后创建空 Draft，按固定顺序仅上传一次 8 件未签文件（`daepulse-linux-amd64`、`daepulse-linux-arm64`、`release-manifest.json`、`SHA256SUMS`、`daepulse-upgrader-linux-arm64`、`daepulse-upgrader.init`、`daepulse-first-install-linux-arm64`、`mt6000-first-install`），并经独立审批人从指定首次运行的受保护日志立即封存整行 `prepare-v1 tag commit draft_id manifest_sha256 inventory8_sha256 prepare_receipt inventory_json` 及运行身份。`prepare_receipt` 是前六列按单个 ASCII 空格连接且无换行的 SHA-256。经独立只读交接渠道送冷机，保留原件。禁止从待发布草稿重取、回填或重算任何批准值；若回执缺失或来源不可核实立即停报。
2. 在独立干净源码副本根目录核验 HEAD 等于受审 commit（P 机需前端构建产物；R 机仅需工具与字节）。以下命令中的 tool、unsigned、return、pub、seed 均用绝对路径；`unsigned` 尚不存在，`return` 为空或不存在。先由独立可信渠道取得 8 件 Artifact 原件或从指定 draft ID 按 asset_id 下载并核对 `prepare-v1` 回执。

```sh
set -euo pipefail
test "$(git rev-parse HEAD)" = "$commit"
(cd frontend && npm ci --offline --no-audit --no-fund && npm run build)
git restore internal/web/dist/.gitkeep
test -z "$(git status --porcelain)"
"$tool" verify-artifact-bundle-13 "$unsigned" "$tag" "$commit" "$bundle" "$bundle_sha256"
```

3. 生成确定性恢复授权原始字节 A（无密钥机器即可）：读取精确 8 件未签集合与 R 公钥原始 32 字节，输出 `recovery-auth.json` 到空返回目录；随后将 A 原始字节经离线介质送至 R 机。

```sh
"$tool" prepare-recovery-auth "$unsigned" "$tag" "$commit" "$rpub" "$return"
```

4. 生成确定性 F（可在 P 机或隔离准备机，仅需 A 原始字节与 P 公钥；不接触任何种子）：

```sh
"$tool" prepare-first-install-manifest "$unsigned" "$tag" "$commit" "$return" "$ppub"
```

5. **R 机**（仅接入 R 种子/公钥）：只读取并校验已存在的 `return/recovery-auth.json` 原始字节，以其 key_id 匹配 R 公钥后直接对 `"daepulse-recovery-auth-v1\n" || raw A` 签名，写出 64 字节 `return/recovery-auth.json.sig`；绝不重新 marshal A、绝不修改 A 任何字节。随后断开 R 种子介质并清理临时敏感材料，仅经离线介质回传 A、A.sig、F：

```sh
"$tool" sign-recovery-offline "$return" "$rseed" "$rpub"
```

6. **P 机**（仅接入 P 种子/公钥与 R 公钥，绝无 R 种子）：核对独立公钥指纹与固化锚一致、A 与 A.sig 已由 R 正确签名且与 M/X 交叉一致；工具先验旧清单格式与 F 域后，对原始 M 字节签出 `release-manifest.json.sig`（旧格式），并对原始 F 字节签出 `first-install-manifest.json.sig`（F 域 `"mt6000-material-v1\n"`）。两签名均直接对已存在 raw 字节运算，不重编码；最终在内存中复核完整 13 件后写出两签名，返回目录恰为 5 件：

```sh
"$tool" sign-p-offline "$unsigned" "$tag" "$commit" "$pseed" "$ppub" "$return" "$rpub"
```

7. 断开密钥介质并清理临时敏感材料。用独立工具（不执行物料程序）核验最终 13 件并生成**内部回执**到发布集合目录之外的路径（`receipt.json` 不进入 Draft、不参与任何上传资产集合、不哈希自身）：

```sh
"$tool" verify-release-13 "$unsigned_plus_return_13dir" "$tag" "$commit"
"$tool" receipt-internal "$unsigned_plus_return_13dir" "$tag" "$commit" "/secure/offline/receipt.json"
sha256sum "$unsigned_plus_return_13dir/release-manifest.json" "/secure/offline/receipt.json"
```

8. 上传回传 5 件前由唯一发布代理取得跨操作排他锁，锁定到公开后独立复核完成。撤销或冻结其他用户、App、令牌及自动化的写入与触发权限。代理只向指定草稿新增一次 5 件回传文件，封存 POST 请求中的草稿 ID 和原始响应的资产 ID、名称、状态、大小及 digest；只接受精确 5 个名称、`uploaded`、各文件大小与摘要同离线冷机一致，绝不覆盖已有同名资产，也不上传 `receipt.json`。形成独立 `return-v1 tag commit draft_id manifest_sha256 inventory5_sha256 full_inventory_sha256 return_receipt inventory_json` 批准行；64 位小写十六进制 `return_receipt` 为 `return-v1 tag commit draft_id inventory5_sha256` 按单个 ASCII 空格连接的 SHA-256。最终 13 件周期摘要 `full_inventory_sha256` 与 `receipt-internal` 输出的 `receipt_sha256` 一并封存。

```sh
DRAFT_ID="$draft_id" PREPARE_RECEIPT="$prepare_receipt" \
  "$tool" upload-return-13 "$unsigned" "$tag" "$commit" "$return"
```

9. 上传凭据撤销后才允许该代理从 main 调度唯一 `finalize-13` 运行，写权限仅交给该运行。`tag`、`expected_commit`、`draft_release_id`、`expected_manifest_sha256`、`prepare_receipt`、`return_receipt`、`expected_inventory_sha256`（13 件 `full_inventory_sha256`）、`receipt_sha256` 逐项取自独立封存记录，禁止调度者自行替换整套批准值。工具核对两项回执与首次快照，按 asset_id 下载全部 13 件并逐项核对大小/digest/内部回执/完整 13 件签名与交叉一致性，再次核查标签未漂移、唯一草稿与完整 13 件资产，最后紧接单次 PATCH 公开。任何缺失、额外文件、部分上传、摘要不符、标签漂移或回执篡改都必须使 `PATCH` 次数为 0 并立即冻结写入。公开后独立下载复验 `verify-release-13` 和资产身份，确认写令牌失效再解除锁。两次 API 操作没有原子性，外部并发写入窗口仍存在，工作流 concurrency 无法隔离外部写者。

## 轮换与泄露

通过独立审核将旧、新两把公钥同时固化，检查各自指纹唯一，先用旧钥签发包含双锚的过渡版本。同步人工更新并验证独立 daepulse-upgrader、冷机工具和历史恢复锚，核对设备覆盖后才切换 RELEASE_KEY_ID 和离线签名钥。保留已审历史恢复所需的可信证明，另行审核撤旧版本。禁止自动将候选锚变更传播到恢复路径。

泄露后立即停止发行、隔离密钥、冻结发布主体并审计受影响标签和资产。禁用旧钥 ≠ 已部署设备撤信。经独立可信通道人工部署撤信版本及 daepulse-upgrader，逐台确认锚和恢复基线，不用泄露钥证明新钥可信。无法确认的设备隔离处理。
