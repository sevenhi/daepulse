package studio

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

const maxRouteHistory = 5

type RouteSnapshotMeta struct {
	ID            string `json:"id"`
	At            string `json:"at"`
	Base          string `json:"base"`
	Published     string `json:"published"`
	BaseSHA       string `json:"base_sha"`
	RollbackToken string `json:"rollback_token,omitempty"`
	Summary       string `json:"summary,omitempty"`
}

type RouteReview struct {
	Enabled  bool                `json:"enabled"`
	Mode     string              `json:"mode,omitempty"` // "local"
	Base     string              `json:"base,omitempty"`
	Revision string              `json:"revision,omitempty"`
	Rollback string              `json:"rollback,omitempty"`
	History  []RouteSnapshotMeta `json:"history,omitempty"`
	Diff     []string            `json:"diff,omitempty"`
	Message  string              `json:"message,omitempty"`
}

type routeBackup struct {
	Base, Published string
	Config          []byte
}

type routePending struct {
	Base      string `json:"base"`
	Published string `json:"published"`
	At        string `json:"at"`
}

func stageRouting(dir string, data []byte) (string, error) {
	f, err := os.CreateTemp(dir, ".routing-*.dae")
	if err != nil {
		return "", err
	}
	if err = f.Chmod(0o600); err != nil {
		_ = f.Close()
		_ = os.Remove(f.Name())
		return "", err
	}
	_, err = f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		_ = os.Remove(f.Name())
		return "", err
	}
	return f.Name(), nil
}

func writeAtomic0600(path string, data []byte) error {
	tmp, err := stageRouting(filepath.Dir(path), data)
	if err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

func validateRouting(ctx context.Context, path string) error {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	// Validator diagnostics may echo the complete node URI.
	if exec.CommandContext(ctx, findDAEBinary(), "validate", "-c", path).Run() != nil {
		return errors.New("dae validate 未通过，请检查本地 dae、规则库和配置语法")
	}
	return nil
}

func loadRouteHistory(studioDir string) []RouteSnapshotMeta {
	raw, err := os.ReadFile(filepath.Join(studioDir, "route-history.json"))
	if err != nil {
		return nil
	}
	var list []RouteSnapshotMeta
	if json.Unmarshal(raw, &list) != nil {
		return nil
	}
	return list
}

func saveRouteHistory(studioDir string, list []RouteSnapshotMeta) {
	// Keep newest maxRouteHistory snapshots and remove pruned files.
	if len(list) > maxRouteHistory {
		for _, old := range list[maxRouteHistory:] {
			_ = os.Remove(filepath.Join(studioDir, "route-snap-"+old.ID+".dae"))
		}
		list = list[:maxRouteHistory]
	}
	if raw, err := json.MarshalIndent(list, "", "  "); err == nil {
		_ = writeAtomic0600(filepath.Join(studioDir, "route-history.json"), raw)
	}
}

func appendRouteSnapshot(studioDir, baseSHA, publishedSHA string, original []byte, summary string) {
	idBytes := make([]byte, 4)
	_, _ = rand.Read(idBytes)
	id := time.Now().UTC().Format("20060102150405") + "-" + hex.EncodeToString(idBytes)
	snapPath := filepath.Join(studioDir, "route-snap-"+id+".dae")
	if err := writeAtomic0600(snapPath, original); err != nil {
		return
	}
	meta := RouteSnapshotMeta{
		ID:        id,
		At:        time.Now().Format(time.RFC3339),
		Base:      short12(baseSHA),
		Published: short12(publishedSHA),
		BaseSHA:   baseSHA,
		Summary:   summary,
	}
	cur := loadRouteHistory(studioDir)
	saveRouteHistory(studioDir, append([]RouteSnapshotMeta{meta}, cur...))
}

func decorateHistoryTokens(list []RouteSnapshotMeta, liveBaseSHA string) []RouteSnapshotMeta {
	if len(list) == 0 {
		return nil
	}
	out := make([]RouteSnapshotMeta, len(list))
	for i, m := range list {
		m.RollbackToken = sha256Short([]byte(liveBaseSHA + m.ID))
		out[i] = m
	}
	return out
}

func readPending(studioDir string) *routePending {
	raw, err := os.ReadFile(filepath.Join(studioDir, "route-pending.json"))
	if err != nil {
		return nil
	}
	var p routePending
	if json.Unmarshal(raw, &p) != nil {
		return nil
	}
	return &p
}

func writePending(studioDir, baseSHA, pubSHA string) {
	raw, err := json.Marshal(routePending{Base: short12(baseSHA), Published: short12(pubSHA), At: time.Now().Format(time.RFC3339)})
	if err == nil {
		_ = writeAtomic0600(filepath.Join(studioDir, "route-pending.json"), raw)
	}
}

func clearPending(studioDir string) {
	_ = os.Remove(filepath.Join(studioDir, "route-pending.json"))
}

// Routing releases are manual, independent of the recommendation build.
// Supports local mode (no manager script) when studio.routing_changes is enabled.
func (s *Service) Routing(ctx context.Context, op string, c RouteChange) (RouteReview, error) {
	s.mu.RLock()
	d, ok := s.deployer.(*commandDeployer)
	s.mu.RUnlock()
	var result RouteReview
	isLocal := ok && d.cfg.RoutingChanges && d.cfg.DeployMode == "local" && !fileExists(d.cfg.ManagerScript) && d.studioDir() != ""
	if !isLocal {
		result.Message = "当前环境未启用规则增量发布。仅可编辑草稿，未连接写入目标。"
		if op == "status" {
			return result, nil
		}
		return result, errors.New(result.Message)
	}
	d.mu.Lock()
	defer d.mu.Unlock()

	if op == "publish" || op == "rollback" {
		unlockStudio, err := acquireLocalLock(filepath.Join(d.studioDir(), "routing.lock"))
		if err != nil {
			return result, err
		}
		defer unlockStudio()
		unlockCfg, err := acquireLocalLock(filepath.Join(filepath.Dir(d.cfg.ConfigPath), ".daepulse-routing.lock"))
		if err != nil {
			return result, err
		}
		defer unlockCfg()
	}

	path := d.cfg.ConfigPath
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() {
		return result, errors.New("需要已有的本地普通配置文件")
	}

	original, base, err := d.ReadLiveConfig(ctx)
	if err != nil || original == "" {
		return result, errors.New("无法读取现有配置")
	}

	mode := "local"
	result.Enabled = true
	result.Mode = mode
	result.Base = short12(base)

	backupFor := func(sha string) string { return filepath.Join(d.studioDir(), "routing-"+sha+".json") }
	backupPath := backupFor(base)
	var backup routeBackup
	if data, err := os.ReadFile(backupPath); err == nil && json.Unmarshal(data, &backup) == nil && backup.Published == base && backup.Base == sha256Short(backup.Config) {
		result.Rollback = sha256Short([]byte(base + backup.Base))
	}
	hist := loadRouteHistory(d.studioDir())
	result.History = decorateHistoryTokens(hist, base)

	if op == "status" {
		if pend := readPending(d.studioDir()); pend != nil {
			result.Message = fmt.Sprintf("检测到上次规则发布（%s → %s）未正常结束，请核对当前配置并按需回滚", pend.Base, pend.Published)
		}
		return result, nil
	}

	var next string
	var summary string
	switch op {
	case "preview", "publish":
		if slices.Contains(c.Sections, "customGroups") || slices.Contains(c.Sections, "customRules") {
			next, result.Diff, err = s.customPatch(ctx, original, c.Sections)
		} else {
			next, result.Diff, err = patchRoutes(original, c)
		}
		if err != nil {
			return result, err
		}
		summary = strings.Join(c.Sections, ", ")
		result.Revision = sha256Short([]byte(base + summary + sha256Short([]byte(next))))
		if op == "publish" && c.Revision != result.Revision {
			return result, errors.New("配置或草稿已变化，请重新预览")
		}
	case "rollback":
		if c.TargetID != "" {
			var chosen *RouteSnapshotMeta
			for i := range hist {
				if hist[i].ID == c.TargetID {
					chosen = &hist[i]
					break
				}
			}
			if chosen == nil {
				return result, errors.New("未找到指定的历史快照")
			}
			expectedTok := sha256Short([]byte(base + chosen.ID))
			if c.Revision != expectedTok {
				return result, errors.New("配置已变化，拒绝恢复指定快照")
			}
			snapBytes, rerr := os.ReadFile(filepath.Join(d.studioDir(), "route-snap-"+chosen.ID+".dae"))
			if rerr != nil || sha256Short(snapBytes) != chosen.BaseSHA {
				return result, errors.New("历史快照损坏或缺失，拒绝回滚")
			}
			next = string(snapBytes)
		} else {
			if result.Rollback == "" || result.Rollback != c.Revision {
				return result, errors.New("配置已变化或备份不可用，拒绝回滚")
			}
			next = string(backup.Config)
		}
	default:
		return result, errors.New("未知操作")
	}

	// Validate candidate & recovery target locally
	dir := filepath.Dir(path)
	tmp, err := stageRouting(dir, []byte(next))
	if err != nil {
		return result, errors.New("无法暂存候选配置")
	}
	defer os.Remove(tmp)
	if err = validateRouting(ctx, tmp); err != nil {
		return result, err
	}
	if op == "preview" {
		return result, nil
	}
	recovery, err := stageRouting(dir, []byte(original))
	if err != nil {
		return result, errors.New("无法暂存恢复文件")
	}
	defer os.Remove(recovery)
	if err = validateRouting(ctx, recovery); err != nil {
		return result, errors.New("原配置未通过校验，无法保证恢复")
	}
	published := sha256Short([]byte(next))
	if err = os.MkdirAll(d.studioDir(), 0o700); err != nil {
		return result, errors.New("备份目录不可用")
	}
	if op == "publish" {
		data, err := json.Marshal(routeBackup{base, published, []byte(original)})
		if err != nil {
			return result, err
		}
		if err = writeAtomic0600(backupFor(published), data); err != nil {
			return result, errors.New("保存备份失败")
		}
		defer func() {
			if _, actual, err := d.ReadLiveConfig(context.Background()); err == nil && actual == base {
				_ = os.Remove(backupFor(published))
			}
		}()
	}
	if _, actual, err := d.ReadLiveConfig(ctx); err != nil || actual != base || ctx.Err() != nil {
		return result, errors.New("配置已变化或请求已取消，请重新预览")
	}
	writePending(d.studioDir(), base, published)
	if err = os.Rename(tmp, path); err != nil {
		clearPending(d.studioDir())
		return result, errors.New("原子写入配置失败")
	}
	defer s.InvalidateCache()
	check := func() bool {
		checkCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 45*time.Second)
		defer cancel()
		if d.reloadDAE(checkCtx, findDAEBinary()) != nil {
			return false
		}
		_, ok := d.VerifyConnectivity(checkCtx)
		return ok
	}
	ok = check()
	if _, actual, err := d.ReadLiveConfig(ctx); err != nil || actual != published {
		return result, errors.New("写入后配置发生外部变化，已停止覆盖，请人工核对")
	}
	if !ok {
		if os.Rename(recovery, path) != nil || !check() {
			return result, errors.New("发布或回滚失败，自动恢复未通过，请立即检查配置和服务")
		}
		clearPending(d.studioDir())
		return result, errors.New("重载或自检失败，已自动恢复操作前配置并通过自检")
	}
	clearPending(d.studioDir())
	if op == "publish" {
		appendRouteSnapshot(d.studioDir(), base, published, []byte(original), summary)
	} else if backup.Published == base && c.TargetID == "" {
		_ = os.Remove(backupPath)
	}
	updatedHist := decorateHistoryTokens(loadRouteHistory(d.studioDir()), published)
	result = RouteReview{
		Enabled: true,
		Mode:    mode,
		Base:    short12(published),
		History: updatedHist,
		Message: "已回滚至上一版，重载和自检通过",
	}
	if op == "publish" {
		result.Message = "规则已发布，重载和自检通过"
		result.Rollback = sha256Short([]byte(published + base))
	}
	return result, nil
}
