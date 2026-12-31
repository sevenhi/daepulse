# Route O 发布与离线签名

生产信任锚当前为空，禁止发布。仅允许本地演练。下列线上步骤须另行授权。云端只保存公钥的 SHA-256 小写十六进制指纹（仓库变量 `RELEASE_KEY_ID`），不得保存私钥、种子、可取钥的令牌或签名服务凭据。

## 版本边界与信任

核查基线 `211f48abdc33c8d2e8ceee135f47bd156d0a5d1f` 时，GitHub 仅有 v0.2.0、v0.3.0、v0.3.1，资产均为双架构二进制和 SHA256SUMS。受管恢复从 0.4.0 开始，未发现已发布或受管 v2。首次发行前在唯一的 internal/upgrade 清单定义中定稿 v2。所有新清单必须包含签名覆盖的 key_id 和非空 web_assets_sha256。key_id 是独立可信的 32 字节 Ed25519 公钥原始字节的 SHA-256。仅用有界 ID 选择唯一公钥，先验原始字节签名再严格解析。不得自动迁移无 ID 的历史证明。如发现此类受管设备，暂停发行并另审恢复策略。

## 上线前的 GitHub 控制

在 Settings → Rules → Rulesets 分别创建两个 Active 的 Tag ruleset，都只 Include `refs/tags/v*`（界面输入标签模式 `v*`），无排除项。

1. A 只启用 Restrict creations。Bypass list 仅列经核准的专用发布 GitHub App，Always allow。其凭据由受控发布终端保管，工作流和一般维护者均无权取得。
2. B 只启用 Restrict updates 与 Restrict deletions。Bypass list 完全为空（No Bypass），包括管理员、发布主体、Actions 和所有 App。不得把 A 的例外复制到 B。
3. 用隔离验收仓复制规则。验证普通写入者与 Actions 无法创建，发布主体可创建受审测试标签。验证所有主体（含管理员与发布主体）更新、强推、删除均失败。保留规则导出、规则命中和审计记录。未验收不得创建正式标签。

保护 main 及工作流修改，限制可写主体。清点并取消旧标签运行，等旧运行全部超过平台重跑窗口后才启用发布权限，期间保持 Actions 禁用或隔离旧工作流。禁止重跑旧工作流获取权限。新 YAML 无法约束历史 YAML，标签保护也无法撤销过去运行的写权限。新流程只接受首次运行，新建标签走 build 与 prepare-draft，手动 main 只走 finalize-publish。失败保留草稿，禁止重跑覆盖。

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

## 冷机操作

使用隔离、无网络、无交换区或转储的可信环境，禁止 shell tracing。所有输入和输出目录在源码树外，工具由独立受审源码构建。不可执行来稿中的程序。先在无钥环境以 Go 1.24.13、Node 22.22.1 和事先审核的离线依赖缓存复建前端，完成后再接入密钥介质。签名前独立复核源码提交和前端产物，禁止在接入密钥后运行 npm 或来稿脚本。

1. 从独立受审记录取得 tag、剥离 commit、草稿 ID、run_id、run_attempt、artifact_id 和原始 ZIP SHA-256。核对仓库、首次运行、事件、标签、构建提交和不可变 Artifact 名 `release-<run_id>-<run_attempt>`。取得原始 ZIP、由指定 draft ID 读取的完整 Release JSON 和四个按资产 ID 下载的未签文件。禁止使用解压后重打包的 ZIP。独立复查标签仍存在且未漂移，草稿唯一且未公开。
2. 在独立干净源码副本根目录核验 HEAD 等于受审 commit。以下命令中的 tool、bundle、draft_json、unsigned、draft_files、pub、seed 均用绝对路径。unsigned 必须尚不存在。draft_files 仅含四个草稿文件。先核实占位文件已恢复和源码干净。

```sh
set -euo pipefail
test "$(git rev-parse HEAD)" = "$commit"
(cd frontend && npm ci --offline --no-audit --no-fund && npm run build)
git restore internal/web/dist/.gitkeep
test -z "$(git status --porcelain)"
"$tool" verify-artifact-bundle "$unsigned" "$tag" "$commit" "$bundle" "$bundle_sha256"
for name in daepulse-linux-amd64 daepulse-linux-arm64 release-manifest.json SHA256SUMS; do
  cmp "$unsigned/$name" "$draft_files/$name"
done
"$tool" inventory "$draft_files" "$tag" "$commit" "$draft_json" "$draft_id"
sha256sum "$draft_files/release-manifest.json" "$pub"
```

3. 冷机独立记录 tag、剥离 commit、draft_id、原始清单 SHA-256、inventory 输出的未签资产集合摘要和各 ID、大小及 SHA-256。与受审记录、草稿和 build/prepare 证据交叉核对。SHA256SUMS 仅覆盖两个二进制与清单，只有纯文件名。工具分别从未剥离符号的两个 Linux ELF 解析 Go 1.24 embed.FS 表及实际字节，检查静态平台、版本和构建元数据。首页唯一映射到 /，忽略空 .gitkeep，其余文件含懒加载分块全部逐项核验。不得使用 -s 剥离符号。模板或工具链变化须重新审查。元数据无法证明完整源码等价，高保证发行另行用同一工具链和 Git 历史执行工作流中的仓外构建并逐字节比对两份二进制。
4. 独立公钥必须与线下批准的指纹及固化锚一致。seed 是 0600 普通文件，恰好 32 个原始字节，也可将路径替换为 - 并从受保护 stdin 提供。pub 是独立的原始 32 字节公钥。禁止在参数、日志、环境或网络上传递种子内容。签名前工具重新核对本地独立构建的 dist。任何错误即停，不得用测试锚替代生产验证。

```sh
"$tool" sign-offline "$draft_files" "$tag" "$commit" "$seed" "$pub"
"$tool" verify-release "$draft_files" "$tag" "$commit"
```

5. 断开密钥介质，清理临时敏感材料。只回传 release-manifest.json.sig 和上述非秘密交接信息。授权操作员仅向相同草稿新增 64 字节签名，禁覆盖。回读记录签名资产 ID 与摘要。手动从 main 调度，输入 tag、expected_commit、draft_release_id、expected_manifest_sha256、expected_inventory_sha256。全程冻结其他写入。工具重读标签、草稿、全部五项 ID、摘要和文件，核对冷机记录，验签后再次核验快照才 PATCH。GitHub 的读与写没有跨接口原子性，必须保持独占写入及双规则集。遇 PATCH 网络超时先只读确认状态，禁止盲重试。公开后独立下载并再次 verify-release。

## 轮换与泄露

通过独立审核将旧、新两把公钥同时固化，检查各自指纹唯一，先用旧钥签发包含双锚的过渡版本。同步人工更新并验证独立 daepulse-upgrader、冷机工具和历史恢复锚，核对设备覆盖后才切换 RELEASE_KEY_ID 和离线签名钥。保留已审历史恢复所需的可信证明，另行审核撤旧版本。禁止自动将候选锚变更传播到恢复路径。

泄露后立即停止发行、隔离密钥、冻结发布主体并审计受影响标签和资产。禁用旧钥 ≠ 已部署设备撤信。经独立可信通道人工部署撤信版本及 daepulse-upgrader，逐台确认锚和恢复基线，不用泄露钥证明新钥可信。无法确认的设备隔离处理。
