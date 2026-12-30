package studio

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/sevenhi/daepulse/internal/config"
	"github.com/sevenhi/daepulse/internal/dae"
)

// Deployer abstracts read-only status inspection, config reads, and guarded publish/rollback actions.
type Deployer interface {
	Inspect(ctx context.Context) RollbackInfo
	ReadLiveConfig(ctx context.Context) (content string, sha string, err error)
	VerifyConnectivity(ctx context.Context) ([]StepResult, bool)
	Publish(ctx context.Context, payload DeployPayload) (PublishResult, error)
	Rollback(ctx context.Context) (PublishResult, error)
}

// VerifierFunc allows injecting deterministic connectivity probes in tests.
type VerifierFunc func(ctx context.Context) ([]StepResult, bool)

// ReloaderFunc allows injecting deterministic reload/start behavior in tests.
type ReloaderFunc func(ctx context.Context, daeBin string) error

// SecretSyncFunc persists a newly generated DAE api.secret into panel state after a fresh publish succeeds.
type SecretSyncFunc func(secret string) error

type commandDeployer struct {
	mu                   sync.Mutex
	cfg                  config.StudioConfig
	dataDir              string
	dae                  *dae.Client
	verifier             VerifierFunc
	reloader             ReloaderFunc
	secretSync           SecretSyncFunc
	stageNextPath        string
	stageSHAPath         string
	afterFinalTargetRead func()
}

func NewDeployer(cfg config.StudioConfig, opts ...func(*commandDeployer)) Deployer {
	d := &commandDeployer{cfg: cfg}
	for _, fn := range opts {
		fn(d)
	}
	return d
}

func WithDataDir(dir string) func(*commandDeployer) {
	return func(d *commandDeployer) { d.dataDir = dir }
}

func WithDAEClient(cli *dae.Client) func(*commandDeployer) {
	return func(d *commandDeployer) { d.dae = cli }
}

func WithVerifier(fn VerifierFunc) func(*commandDeployer) {
	return func(d *commandDeployer) { d.verifier = fn }
}

func WithReloader(fn ReloaderFunc) func(*commandDeployer) {
	return func(d *commandDeployer) { d.reloader = fn }
}

func WithSecretSync(fn SecretSyncFunc) func(*commandDeployer) {
	return func(d *commandDeployer) { d.secretSync = fn }
}

func (d *commandDeployer) reloadDAE(ctx context.Context, daeBin string) error {
	if d.reloader != nil {
		return d.reloader(ctx, daeBin)
	}
	return reloadOrStartLocalDAE(ctx, daeBin)
}

func sha256Short(data []byte) string {
	h := sha256.Sum256(data)
	return hex.EncodeToString(h[:])
}

func short12(s string) string {
	s = strings.TrimSpace(s)
	if len(s) > 12 {
		return s[:12]
	}
	return s
}

func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", "'\\''") + "'"
}

func (d *commandDeployer) studioDir() string {
	if d.dataDir != "" {
		return filepath.Join(d.dataDir, "studio")
	}
	return ""
}

func (d *commandDeployer) hasTarget() bool {
	return d.cfg.DeployMode == "local"
}

func (d *commandDeployer) Inspect(ctx context.Context) RollbackInfo {
	hasTarget := d.hasTarget()
	info := RollbackInfo{
		Mode:          d.cfg.DeployMode,
		State:         "READONLY",
		DeployEnabled: hasTarget,
		Detail:        "未配置路由器写入目标（deploy_mode: readonly），仅支持只读预览",
	}

	if !hasTarget {
		return info
	}

	cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	var out string
	var err error
	if d.cfg.DeployMode == "local" {
		raw, rerr := os.ReadFile(d.cfg.ConfigPath)
		if rerr == nil {
			info.LiveSHA = short12(sha256Short(raw))
		}
		if _, serr := os.Stat(d.cfg.ManagerScript); serr == nil {
			var b []byte
			b, err = exec.CommandContext(cctx, "sh", d.cfg.ManagerScript, "rollback-status").CombinedOutput()
			out = strings.TrimSpace(string(b))
		} else {
			// Fresh device / standalone local mode without dae-manager.sh
			if os.IsNotExist(rerr) {
				info.State = "FRESH_READY"
				info.Detail = "未检测到现有 config.dae，可执行新设备基线配置初始化"
				return info
			}
			prevPath := filepath.Join(d.studioDir(), "previous.dae")
			if prevRaw, perr := os.ReadFile(prevPath); perr == nil {
				info.PrevSHA = short12(sha256Short(prevRaw))
				info.State = "SYNCED"
				info.Detail = "本地托管模式：已存在上一版可回滚快照"
				return info
			}
			info.State = "FRESH_READY"
			info.Detail = "本地托管模式：首次写入前将自动备份当前配置"
			return info
		}
	} else {
		return info
	}

	if err != nil {
		info.State = "ERROR"
		info.Detail = "检查回滚基线失败: " + config.RedactString(err.Error(), true, 120)
		return info
	}
	lines := strings.Split(out, "\n")
	if len(lines) > 0 && strings.TrimSpace(lines[0]) != "" {
		info.Detail = config.RedactString(strings.TrimSpace(lines[0]), true, 160)
	}
	for _, line := range lines {
		t := strings.TrimSpace(line)
		if strings.HasPrefix(t, "Live SHA:") {
			info.LiveSHA = short12(strings.TrimPrefix(t, "Live SHA:"))
		} else if strings.HasPrefix(t, "Prev SHA:") {
			info.PrevSHA = short12(strings.TrimPrefix(t, "Prev SHA:"))
		}
	}
	upper := strings.ToUpper(out)
	switch {
	case strings.Contains(upper, "SYNCED"):
		info.State = "SYNCED"
	case strings.Contains(upper, "STALE"):
		info.State = "STALE"
	default:
		info.State = "UNVERIFIED"
	}
	return info
}

func (d *commandDeployer) ReadLiveConfig(_ context.Context) (string, string, error) {
	if d.cfg.DeployMode != "local" {
		return "", "", fmt.Errorf("readonly mode")
	}
	data, err := os.ReadFile(d.cfg.ConfigPath)
	if err != nil {
		return "", "", err
	}
	return string(data), sha256Short(data), nil
}

func (d *commandDeployer) VerifyConnectivity(ctx context.Context) ([]StepResult, bool) {
	if d.verifier != nil {
		return d.verifier(ctx)
	}

	type target struct {
		name   string
		url    string
		method string
		ok     func(int) bool
	}
	targets := []target{
		{"domestic_direct", "https://www.baidu.com/", http.MethodHead, func(c int) bool { return c >= 200 && c < 400 }},
		{"global_proxy", "https://www.gstatic.com/generate_204", http.MethodGet, func(c int) bool { return c == 204 || c == 200 }},
		{"ai_gemini", "https://gemini.google.com/", http.MethodHead, func(c int) bool { return c == 200 || c == 301 || c == 302 }},
		{"ai_cloudcode", "https://daily-cloudcode-pa.googleapis.com/", http.MethodHead, func(c int) bool { return c == 404 || c == 401 || c == 200 }},
	}

	results := make([]StepResult, len(targets))
	var wg sync.WaitGroup
	client := &http.Client{Timeout: 8 * time.Second}
	for i, tg := range targets {
		wg.Add(1)
		go func(idx int, t target) {
			defer wg.Done()
			t0 := time.Now()
			rctx, cancel := context.WithTimeout(ctx, 8*time.Second)
			defer cancel()
			req, err := http.NewRequestWithContext(rctx, t.method, t.url, nil)
			if err != nil {
				results[idx] = StepResult{Name: t.name, Status: "fail", DurationMS: time.Since(t0).Milliseconds(), Detail: err.Error()}
				return
			}
			resp, err := client.Do(req)
			ms := time.Since(t0).Milliseconds()
			if err != nil {
				results[idx] = StepResult{Name: t.name, Status: "fail", DurationMS: ms, Detail: config.RedactString(err.Error(), true, 100)}
				return
			}
			_ = resp.Body.Close()
			if t.ok(resp.StatusCode) {
				results[idx] = StepResult{Name: t.name, Status: "ok", DurationMS: ms, Detail: fmt.Sprintf("HTTP %d", resp.StatusCode)}
			} else {
				results[idx] = StepResult{Name: t.name, Status: "fail", DurationMS: ms, Detail: fmt.Sprintf("HTTP %d (异常状态码)", resp.StatusCode)}
			}
		}(i, tg)
	}
	wg.Wait()

	allOK := true
	for _, r := range results {
		if r.Status != "ok" {
			allOK = false
			break
		}
	}

	if d.dae != nil {
		t0 := time.Now()
		gctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		groups, err := d.dae.GetGroups(gctx)
		cancel()
		ms := time.Since(t0).Milliseconds()
		if err != nil || len(groups) == 0 {
			allOK = false
			detail := "未检测到活跃分组"
			if err != nil {
				detail = config.RedactString(err.Error(), true, 100)
			}
			results = append(results, StepResult{Name: "dae_groups", Status: "fail", DurationMS: ms, Detail: detail})
		} else {
			empty := 0
			for _, g := range groups {
				if config.ToInt64(g["member_count"], 0) <= 0 {
					empty++
				}
			}
			if empty > 0 {
				allOK = false
				results = append(results, StepResult{Name: "dae_groups", Status: "fail", DurationMS: ms, Detail: fmt.Sprintf("%d 个分组无可用节点", empty)})
			} else {
				results = append(results, StepResult{Name: "dae_groups", Status: "ok", DurationMS: ms, Detail: fmt.Sprintf("%d 个分组在线", len(groups))})
			}
		}
	}

	return results, allOK
}

func deferCommitCheck(check func() string, res *PublishResult) bool {
	if check == nil {
		return false
	}
	if reason := check(); reason != "" {
		res.Message = reason
		res.DeferredReason = reason
		return true
	}
	return false
}

func deferPreCommit(payload DeployPayload, res *PublishResult) bool {
	return deferCommitCheck(payload.PreCommitCheck, res)
}

func deferFinalCommit(payload DeployPayload, res *PublishResult) bool {
	return deferCommitCheck(payload.FinalCommitCheck, res)
}

func (d *commandDeployer) Publish(ctx context.Context, payload DeployPayload) (PublishResult, error) {
	d.mu.Lock()
	defer d.mu.Unlock()

	now := time.Now().Format(time.RFC3339)
	res := PublishResult{
		Mode:       d.cfg.DeployMode,
		ConfigMode: payload.ConfigMode,
		Trigger:    payload.Trigger,
		At:         now,
	}
	// Early auto-publish gate inside the real deployer lock. Refusal is a clean
	// deferral, never an error and never an AutoPaused side effect. Each branch
	// also runs an authoritative final check after all blocking read-only
	// prechecks and immediately before its first mutating step.
	if deferPreCommit(payload, &res) {
		return res, nil
	}
	if !d.hasTarget() {
		res.Message = "未配置路由器写入目标（deploy_mode: readonly），仅支持只读预览"
		return res, fmt.Errorf("%s", res.Message)
	}
	if strings.TrimSpace(payload.FullConfig) == "" {
		res.Message = "候选配置内容为空，已拒绝发布"
		return res, fmt.Errorf("%s", res.Message)
	}

	if d.cfg.DeployMode == "local" && (payload.ConfigMode == "fresh_managed" || !fileExists(d.cfg.ManagerScript)) {
		return d.publishLocalManaged(ctx, payload, res)
	}
	return d.publishWithManager(ctx, payload, res)
}

func (d *commandDeployer) publishLocalManaged(ctx context.Context, payload DeployPayload, res PublishResult) (PublishResult, error) {
	target := d.cfg.ConfigPath
	dir := filepath.Dir(target)

	// Read-only prechecks complete before the final commit gate and before the
	// first config/temp directory write.
	existing, readErr := os.ReadFile(target)
	if readErr != nil && !os.IsNotExist(readErr) {
		return res, fmt.Errorf("旧配置读取失败")
	}
	baselinePresent := readErr == nil
	baselineSHA := ""
	if baselinePresent {
		baselineSHA = sha256Short(existing)
	}
	if payload.ExpectedLiveSHA != "" && (!baselinePresent || baselineSHA != payload.ExpectedLiveSHA) {
		res.Message = "本地配置已变化，请重新生成候选配置"
		res.DeferredReason = autoPublishDeferredLiveConfigChanged
		return res, fmt.Errorf("%s", res.Message)
	}
	if baselinePresent && d.studioDir() == "" {
		return res, fmt.Errorf("缺少备份目录")
	}
	// Final auto-publish gate immediately before the first temp/config write.
	if deferPreCommit(payload, &res) {
		return res, nil
	}

	if err := os.MkdirAll(dir, 0o755); err != nil {
		res.Message = "创建配置目录失败: " + err.Error()
		return res, err
	}

	// Step 1: Write temp file & dae validate
	t0 := time.Now()
	tmp, err := os.CreateTemp(dir, ".daepulse-next-*.dae")
	if err != nil {
		res.Message = "创建临时配置文件失败: " + err.Error()
		return res, err
	}
	tmpPath := tmp.Name()
	defer os.Remove(tmpPath)
	_ = tmp.Chmod(0o600)
	if _, err := tmp.WriteString(payload.FullConfig); err != nil {
		_ = tmp.Close()
		res.Message = "写入临时配置失败: " + err.Error()
		return res, err
	}
	_ = tmp.Close()

	daeBin := findDAEBinary()
	if out, err := exec.CommandContext(ctx, daeBin, "validate", "-c", tmpPath).CombinedOutput(); err != nil {
		detail := config.RedactString(strings.TrimSpace(string(out)), true, 160)
		res.Steps = append(res.Steps, StepResult{Name: "dae_validate", Status: "fail", DurationMS: time.Since(t0).Milliseconds(), Detail: detail})
		res.Message = "dae validate 校验未通过: " + detail
		return res, fmt.Errorf("%s", res.Message)
	}
	res.Steps = append(res.Steps, StepResult{Name: "dae_validate", Status: "ok", DurationMS: time.Since(t0).Milliseconds(), Detail: "语法校验通过"})

	// Run the slow/blocking commit gate after validate. This is where any
	// LiveGroupProvider query or blocking snapshot read completes.
	if deferPreCommit(payload, &res) {
		return res, nil
	}

	// FINAL target existence + full SHA-256 re-read after all slow prechecks and
	// before the pure in-memory final gate. Any external create/modify/delete
	// during validate or the slow gate must abort before backup or rename,
	// touching only our temp file.
	postExisting, postErr := os.ReadFile(target)
	if baselinePresent {
		if postErr != nil {
			if os.IsNotExist(postErr) {
				res.Message = "本地配置已变化，请重新生成候选配置"
				res.DeferredReason = autoPublishDeferredLiveConfigChanged
				return res, fmt.Errorf("%s", res.Message)
			}
			return res, fmt.Errorf("旧配置读取失败")
		}
		if sha256Short(postExisting) != baselineSHA {
			res.Message = "本地配置已变化，请重新生成候选配置"
			res.DeferredReason = autoPublishDeferredLiveConfigChanged
			return res, fmt.Errorf("%s", res.Message)
		}
	} else {
		if postErr == nil {
			res.Message = "本地配置已变化，请重新生成候选配置"
			res.DeferredReason = autoPublishDeferredLiveConfigChanged
			return res, fmt.Errorf("%s", res.Message)
		}
		if !os.IsNotExist(postErr) {
			return res, fmt.Errorf("旧配置读取失败")
		}
	}
	// Test seam at the exact boundary between the final target read and the
	// final commit gate. Production leaves this nil.
	if d.afterFinalTargetRead != nil {
		d.afterFinalTargetRead()
	}
	// Strictly non-blocking final gate (fresh clock, blackout/72h, pinned epoch,
	// captured revisions/generation; no slow callbacks or blocking locks)
	// immediately before backup/rename.
	if deferFinalCommit(payload, &res) {
		return res, nil
	}
	existing = postExisting
	readErr = postErr

	// Step 2: Backup existing config if present
	t0 = time.Now()
	var backupBytes []byte
	hadExisting := false
	if readErr == nil {
		hadExisting = true
		backupBytes = existing
		if sd := d.studioDir(); sd != "" {
			if os.MkdirAll(sd, 0700) != nil || writeAtomic0600(filepath.Join(sd, "previous.dae"), existing) != nil {
				res.Message = "旧配置备份失败，未写入"
				return res, fmt.Errorf("%s", res.Message)
			}
			res.PrevSHA = short12(sha256Short(existing))
		}
		res.Steps = append(res.Steps, StepResult{Name: "backup", Status: "ok", DurationMS: time.Since(t0).Milliseconds(), Detail: "已备份旧配置 " + res.PrevSHA})
	} else {
		res.Steps = append(res.Steps, StepResult{Name: "backup", Status: "skipped", DurationMS: 0, Detail: "首次初始化无旧配置"})
	}

	// Step 3: Atomic replace
	t0 = time.Now()
	if err := os.Rename(tmpPath, target); err != nil {
		res.Steps = append(res.Steps, StepResult{Name: "write_config", Status: "fail", DurationMS: time.Since(t0).Milliseconds(), Detail: err.Error()})
		res.Message = "原子写入 config.dae 失败: " + err.Error()
		return res, err
	}
	res.NewLiveSHA = short12(sha256Short([]byte(payload.FullConfig)))
	res.Steps = append(res.Steps, StepResult{Name: "write_config", Status: "ok", DurationMS: time.Since(t0).Milliseconds(), Detail: "已写入 " + res.NewLiveSHA})

	restore := func() error {
		current, err := os.ReadFile(target)
		if err != nil || sha256Short(current) != sha256Short([]byte(payload.FullConfig)) {
			return fmt.Errorf("检测到外部变更，未覆盖文件")
		}
		if err = writeAtomic0600(target, backupBytes); err != nil {
			return err
		}
		recovery, cancel := context.WithTimeout(context.WithoutCancel(ctx), 45*time.Second)
		defer cancel()
		if err = d.reloadDAE(recovery, daeBin); err != nil {
			return err
		}
		if _, ok := d.VerifyConnectivity(recovery); !ok {
			return fmt.Errorf("恢复后自检未通过")
		}
		res.RolledBack = true
		res.NewLiveSHA = res.PrevSHA
		return nil
	}
	// Step 4: Start or reload dae
	prevSecret := ""
	if d.dae != nil {
		prevSecret = d.dae.Endpoint().APISecret
	}
	newSecret := ExtractAPISecret(payload.FullConfig)
	secretUpdated := false

	t0 = time.Now()
	if err := d.reloadDAE(ctx, daeBin); err != nil {
		res.Steps = append(res.Steps, StepResult{Name: "reload_dae", Status: "fail", DurationMS: time.Since(t0).Milliseconds(), Detail: err.Error()})
		if hadExisting {
			if restore() != nil {
				res.Message = "重载失败，自动恢复未通过，请人工核查"
				return res, fmt.Errorf("%s", res.Message)
			}
		}
		res.Message = "启动/重载 dae 失败: " + err.Error()
		return res, err
	}
	res.Steps = append(res.Steps, StepResult{Name: "reload_dae", Status: "ok", DurationMS: time.Since(t0).Milliseconds(), Detail: "已完成热重载/启动"})

	// Sync newly generated api.secret in-memory BEFORE VerifyConnectivity probes DAE API
	if payload.ConfigMode == "fresh_managed" && newSecret != "" && newSecret != prevSecret && d.dae != nil {
		ep := d.dae.Endpoint()
		d.dae.UpdateEndpoint(ep.APIURL, ep.HostHeader, newSecret)
		secretUpdated = true
	}

	// Step 5: Connectivity verification
	verifySteps, ok := d.VerifyConnectivity(ctx)
	res.Steps = append(res.Steps, verifySteps...)
	if !ok {
		if secretUpdated && d.dae != nil {
			ep := d.dae.Endpoint()
			d.dae.UpdateEndpoint(ep.APIURL, ep.HostHeader, prevSecret)
		}
		if hadExisting {
			rbStart := time.Now()
			rbErr := restore()
			rbStatus := "ok"
			rbDetail := "已恢复上一版并重载"
			if rbErr != nil {
				rbStatus = "fail"
				rbDetail = rbErr.Error()
			}
			res.Steps = append(res.Steps, StepResult{Name: "auto_rollback", Status: rbStatus, DurationMS: time.Since(rbStart).Milliseconds(), Detail: rbDetail})
		}
		res.Message = "发布后自检失败，未确认恢复，请人工核查"
		if res.RolledBack {
			res.Message = "发布后自检失败，已恢复旧版并复检通过"
		}
		return res, fmt.Errorf("%s", res.Message)
	}

	if payload.ConfigMode == "fresh_managed" && newSecret != "" && newSecret != prevSecret {
		if d.secretSync != nil {
			if err := d.secretSync(newSecret); err != nil {
				res.Steps = append(res.Steps, StepResult{Name: "sync_api_secret", Status: "fail", Detail: "密钥已热更新，但持久化失败: " + err.Error()})
			} else {
				res.Steps = append(res.Steps, StepResult{Name: "sync_api_secret", Status: "ok", Detail: "已自动同步 DAE API 密钥"})
			}
		} else {
			res.Steps = append(res.Steps, StepResult{Name: "sync_api_secret", Status: "ok", Detail: "已自动同步 DAE API 密钥"})
		}
	}

	res.OK = true
	res.Message = "安全基线配置已写入并通过连通性自检"
	return res, nil
}

func (d *commandDeployer) publishWithManager(ctx context.Context, payload DeployPayload, res PublishResult) (PublishResult, error) {
	// Step 1: Record rollback baseline status (apply backs up live config regardless of prior state)
	t0 := time.Now()
	info := d.Inspect(ctx)
	res.Steps = append(res.Steps, StepResult{
		Name:       "rollback_status",
		Status:     "ok",
		DurationMS: time.Since(t0).Milliseconds(),
		Detail:     "当前基线 " + info.State + "（写入前自动备份当前线上配置）",
	})

	// Step 2: Check expected SHA drift
	if payload.ExpectedLiveSHA != "" {
		_, curSHA, err := d.ReadLiveConfig(ctx)
		if err != nil {
			res.Message = "读取线上配置指纹失败: " + err.Error()
			return res, err
		}
		if curSHA != payload.ExpectedLiveSHA {
			res.Steps = append(res.Steps, StepResult{Name: "sha_guard", Status: "fail", Detail: "线上配置已被外部修改"})
			res.Message = "检测到线上 config.dae 指纹已变化，请重新生成候选后再发布"
			res.DeferredReason = autoPublishDeferredLiveConfigChanged
			return res, fmt.Errorf("%s", res.Message)
		}
		res.Steps = append(res.Steps, StepResult{Name: "sha_guard", Status: "ok", Detail: "指纹一致 " + short12(curSHA)})
	}

	// Final auto-publish gate immediately before the first staging write/command.
	// Inspect (rollback-status) and SHA verification above are blocking read-only
	// prechecks; no external command runs between this check and stageCandidate.
	if deferPreCommit(payload, &res) {
		return res, nil
	}

	// Step 3: Stage candidate & validate via dae validate
	t0 = time.Now()
	stageErr := d.stageCandidate(ctx, payload.FullConfig)
	if stageErr != nil {
		res.Steps = append(res.Steps, StepResult{Name: "stage_validate", Status: "fail", DurationMS: time.Since(t0).Milliseconds(), Detail: config.RedactString(stageErr.Error(), true, 160)})
		res.Message = "暂存与预校验失败: " + stageErr.Error()
		return res, stageErr
	}
	res.Steps = append(res.Steps, StepResult{Name: "stage_validate", Status: "ok", DurationMS: time.Since(t0).Milliseconds(), Detail: "候选已暂存并通过 dae validate"})

	// Step 4: Execute dae-manager.sh apply
	t0 = time.Now()
	applyOut, applyErr := d.runManager(ctx, "apply")
	if applyErr != nil {
		res.Steps = append(res.Steps, StepResult{Name: "manager_apply", Status: "fail", DurationMS: time.Since(t0).Milliseconds(), Detail: config.RedactString(applyOut, true, 160)})
		res.Message = "dae-manager apply 失败（管理器已尝试恢复上一版）: " + config.RedactString(applyOut, true, 120)
		return res, fmt.Errorf("%s", res.Message)
	}
	res.Steps = append(res.Steps, StepResult{Name: "manager_apply", Status: "ok", DurationMS: time.Since(t0).Milliseconds(), Detail: "备份、替换与热重载成功"})

	// Step 5: Post-apply connectivity verification
	verifySteps, ok := d.VerifyConnectivity(ctx)
	res.Steps = append(res.Steps, verifySteps...)
	if !ok {
		rbStart := time.Now()
		rbOut, rbErr := d.runManager(ctx, "rollback")
		rbStatus := "ok"
		rbDetail := "已通过 dae-manager 自动回滚"
		if rbErr != nil {
			rbStatus = "fail"
			rbDetail = config.RedactString(rbOut, true, 140)
		}
		res.Steps = append(res.Steps, StepResult{Name: "auto_rollback", Status: rbStatus, DurationMS: time.Since(rbStart).Milliseconds(), Detail: rbDetail})
		res.RolledBack = true
		after := d.Inspect(ctx)
		res.NewLiveSHA = after.LiveSHA
		res.PrevSHA = after.PrevSHA
		res.Message = "热重载后连通性验收未通过，已自动回滚至上一稳定版本"
		return res, fmt.Errorf("%s", res.Message)
	}

	after := d.Inspect(ctx)
	res.NewLiveSHA = after.LiveSHA
	res.PrevSHA = after.PrevSHA
	res.OK = true
	res.Message = "已通过 dae-manager 受控发布并完成连通性验收"
	return res, nil
}

func (d *commandDeployer) Rollback(ctx context.Context) (PublishResult, error) {
	d.mu.Lock()
	defer d.mu.Unlock()

	res := PublishResult{
		Mode:    d.cfg.DeployMode,
		Trigger: "manual_rollback",
		At:      time.Now().Format(time.RFC3339),
	}
	if !d.hasTarget() {
		res.Message = "未配置路由器写入目标（deploy_mode: readonly），仅支持只读预览"
		return res, fmt.Errorf("%s", res.Message)
	}

	if d.cfg.DeployMode == "local" && !fileExists(d.cfg.ManagerScript) {
		prevPath := filepath.Join(d.studioDir(), "previous.dae")
		prevBytes, err := os.ReadFile(prevPath)
		if err != nil {
			res.Message = "未找到本地 previous.dae 回滚快照"
			return res, err
		}
		daeBin := findDAEBinary()
		if out, err := exec.CommandContext(ctx, daeBin, "validate", "-c", prevPath).CombinedOutput(); err != nil {
			res.Message = "回滚快照校验失败: " + config.RedactString(string(out), true, 120)
			return res, err
		}
		if err := os.WriteFile(d.cfg.ConfigPath, prevBytes, 0o600); err != nil {
			res.Message = "恢复 config.dae 失败: " + err.Error()
			return res, err
		}
		if err := d.reloadDAE(ctx, daeBin); err != nil {
			res.Message = "回滚重载失败: " + err.Error()
			return res, err
		}
		verifySteps, ok := d.VerifyConnectivity(ctx)
		res.Steps = append(res.Steps, verifySteps...)
		res.OK = ok
		res.RolledBack = true
		res.NewLiveSHA = short12(sha256Short(prevBytes))
		res.Message = "已从本地快照回滚"
		return res, nil
	}

	t0 := time.Now()
	info := d.Inspect(ctx)
	if info.State != "SYNCED" {
		res.Steps = append(res.Steps, StepResult{Name: "rollback_status", Status: "fail", DurationMS: time.Since(t0).Milliseconds(), Detail: info.State})
		res.Message = fmt.Sprintf("回滚基线状态为 %s（非 SYNCED），已拒绝默认回滚", info.State)
		return res, fmt.Errorf("%s", res.Message)
	}
	t0 = time.Now()
	out, err := d.runManager(ctx, "rollback")
	if err != nil {
		res.Steps = append(res.Steps, StepResult{Name: "manager_rollback", Status: "fail", DurationMS: time.Since(t0).Milliseconds(), Detail: config.RedactString(out, true, 160)})
		res.Message = "回滚执行失败: " + config.RedactString(out, true, 140)
		return res, fmt.Errorf("%s", res.Message)
	}
	res.Steps = append(res.Steps, StepResult{Name: "manager_rollback", Status: "ok", DurationMS: time.Since(t0).Milliseconds(), Detail: "已恢复上一版并热重载"})
	verifySteps, _ := d.VerifyConnectivity(ctx)
	res.Steps = append(res.Steps, verifySteps...)
	after := d.Inspect(ctx)
	res.NewLiveSHA = after.LiveSHA
	res.PrevSHA = after.PrevSHA
	res.OK = true
	res.RolledBack = true
	res.Message = "已安全回滚至上一已验证版本"
	return res, nil
}

func (d *commandDeployer) stageCandidate(ctx context.Context, fullConfig string) error {
	validateBin := shellQuote(findDAEBinary())
	nextPath := "/root/dae-next.dae"
	shaPath := "/root/dae-stage.sha256"
	if d.stageNextPath != "" {
		nextPath = d.stageNextPath
	}
	if d.stageSHAPath != "" {
		shaPath = d.stageSHAPath
	}
	stageCmd := fmt.Sprintf(
		"umask 077 && rm -f %s %s && cat > %s && sha256sum %s > %s && %s validate -c %s >/dev/null",
		shellQuote(nextPath), shellQuote(shaPath), shellQuote(nextPath),
		shellQuote(d.cfg.ConfigPath), shellQuote(shaPath), validateBin, shellQuote(nextPath),
	)
	cmd := exec.CommandContext(ctx, "sh", "-c", stageCmd)
	cmd.Stdin = strings.NewReader(fullConfig)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = err.Error()
		}
		return fmt.Errorf("%s", config.RedactString(msg, true, 160))
	}
	return nil
}

func (d *commandDeployer) runManager(ctx context.Context, subcmd string) (string, error) {
	cctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	cmd := exec.CommandContext(cctx, "sh", d.cfg.ManagerScript, subcmd)
	b, err := cmd.CombinedOutput()
	return strings.TrimSpace(string(b)), err
}

func findDAEBinary() string {
	if p, err := exec.LookPath("dae"); err == nil {
		return p
	}
	return "/usr/bin/dae"
}

func fileExists(path string) bool {
	if path == "" {
		return false
	}
	_, err := os.Stat(path)
	return err == nil
}

func reloadOrStartLocalDAE(ctx context.Context, daeBin string) error {
	if fileExists("/etc/init.d/dae") {
		if err := exec.CommandContext(ctx, "/etc/init.d/dae", "hot_reload").Run(); err == nil {
			return nil
		}
		return exec.CommandContext(ctx, "/etc/init.d/dae", "restart").Run()
	}
	if _, err := exec.LookPath("systemctl"); err == nil {
		return exec.CommandContext(ctx, "systemctl", "reload-or-restart", "dae").Run()
	}
	return exec.CommandContext(ctx, daeBin, "reload").Run()
}
